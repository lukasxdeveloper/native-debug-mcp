#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#if defined(_WIN32)
  #include <windows.h>
#else
  #include <unistd.h>
#endif

#include <nlohmann/json.hpp>

#include "mcp/server.hpp"
#include "native_debug_bridge.hpp"
#include "platform/memory.hpp"
#include "tools/debug_tools.hpp"

namespace {

int g_failures = 0;

void check(bool cond, const std::string& msg) {
  if (!cond) {
    std::cerr << "[FAIL] " << msg << "\n";
    ++g_failures;
  } else {
    std::cout << "[PASS] " << msg << "\n";
  }
}

void test_aob_pattern() {
  auto pat = ndbg::parse_aob_pattern("48 8B ?? 05 ? 89");
  check(pat.ok() && pat.value().size() == 6, "parse_aob_pattern parses hex + wildcards");
  check(pat.value()[2].wildcard && pat.value()[4].wildcard, "wildcards marked properly");

  auto bad = ndbg::parse_aob_pattern("?? ??");
  check(!bad.ok(), "all-wildcard pattern rejected");

  auto bad2 = ndbg::parse_aob_pattern("ZZ 12");
  check(!bad2.ok(), "invalid hex rejected");

  std::vector<uint8_t> buf = {0x00, 0x48, 0x8B, 0xAA, 0x05, 0xBB, 0x89, 0xFF,
                              0x48, 0x8B, 0xCC, 0x05, 0xDD, 0x89};
  auto hits = ndbg::scan_buffer_pattern(buf, pat.value(), 10);
  check(hits.size() == 2 && hits[0] == 1 && hits[1] == 8,
        "scan_buffer_pattern finds both wildcard matches");
}

void test_shared_telemetry_bridge() {
#if defined(_WIN32)
  const uint32_t pid = static_cast<uint32_t>(GetCurrentProcessId());
#else
  const uint32_t pid = static_cast<uint32_t>(getpid());
#endif
  const std::string ch = "unit_test_" + std::to_string(pid);

  ndbg::NativeDebugBridge writer;
  check(writer.create(ch, "UnitTestEngine"), "NativeDebugBridge::create succeeds");

  writer.set_cvar_float("physics.gravity", -9.81f, 0x123400);
  writer.set_cvar_int32("ai.max_agents", 64);
  writer.set_cvar_vec3("cam.pos", 1.0f, 2.0f, 3.0f);
  writer.set_cvar_bool("debug.wireframe", true);
  for (uint64_t f = 1; f <= 10; ++f) {
    writer.publish_frame(f, 16.5, 2.1, 200 + static_cast<uint32_t>(f), 55, "tick");
  }
  const uint64_t fake_frames[2] = {0x401000, 0x402000};
  writer.record_crash(11, "Simulated SIGSEGV", fake_frames, 2);

  ndbg::NativeDebugBridge reader;
  check(reader.open_readonly(ch), "NativeDebugBridge::open_readonly succeeds");
  auto snap = reader.read_snapshot(5);
  check(snap.engine_name == "UnitTestEngine", "telemetry engine_name matches");
  check(snap.pid == pid, "telemetry pid matches");
  check(snap.frame_count == 10, "telemetry frame_count == 10");
  check(snap.cvars.size() == 4, "telemetry has 4 CVars");
  check(snap.recent_samples.size() == 5, "telemetry returns 5 recent samples");
  check(snap.has_crash && snap.crash_code == 11 && snap.crash_addresses.size() == 2,
        "telemetry crash record round-trip");
}

void test_mcp_protocol_and_self_tools() {
  ndbg::ProcessBackend backend;
  ndbg::mcp::Server server("native-debug-mcp", "1.0.0");
  ndbg::tools::register_debug_tools(server, backend);

  // 1. initialize
  auto init_str = server.handle_line(
      R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}})");
  check(init_str.has_value(), "initialize returns response");
  auto init_json = nlohmann::json::parse(*init_str);
  check(init_json["result"]["serverInfo"]["name"] == "native-debug-mcp",
        "initialize serverInfo.name matches");

  // 2. notifications/initialized -> nullopt
  auto notif = server.handle_line(
      R"({"jsonrpc":"2.0","method":"notifications/initialized"})");
  check(!notif.has_value(), "notifications/initialized emits no response");

  // 3. ping
  auto ping = server.handle_line(R"({"jsonrpc":"2.0","id":2,"method":"ping"})");
  check(ping.has_value() && nlohmann::json::parse(*ping).contains("result"),
        "ping returns empty result");

  // 4. tools/list
  auto list_str = server.handle_line(R"({"jsonrpc":"2.0","id":3,"method":"tools/list"})");
  auto list_json = nlohmann::json::parse(*list_str);
  check(list_json["result"]["tools"].size() == 7, "tools/list exposes all 7 tools");

  // 5. malformed JSON -> -32700
  auto bad_str = server.handle_line("{not valid json");
  auto bad_json = nlohmann::json::parse(*bad_str);
  check(bad_json["error"]["code"] == -32700, "malformed JSON returns -32700 parse error");

  // 6. unknown method -> -32601
  auto unk_str = server.handle_line(R"({"jsonrpc":"2.0","id":4,"method":"does/not/exist"})");
  auto unk_json = nlohmann::json::parse(*unk_str);
  check(unk_json["error"]["code"] == -32601, "unknown method returns -32601");

  // 7. self-attach + read_memory + write_memory + capture_crash_stack
#if defined(_WIN32)
  const uint32_t self_pid = static_cast<uint32_t>(GetCurrentProcessId());
#else
  const uint32_t self_pid = static_cast<uint32_t>(getpid());
#endif
  auto att_res = backend.attach(self_pid);
  check(att_res.ok() && !att_res.value().empty(), "ProcessBackend::attach(self) resolves modules");

  volatile float test_var = 42.25f;
  const uint64_t var_addr = reinterpret_cast<uint64_t>(&test_var);
  auto r1 = backend.read_bytes(var_addr, sizeof(float));
  float read_val = 0.0f;
  if (r1.ok()) std::memcpy(&read_val, r1.value().data(), sizeof(float));
  check(r1.ok() && std::fabs(read_val - 42.25f) < 1e-4f, "read_bytes reads self float accurately");

  float new_val = -7.5f;
  uint8_t raw[4];
  std::memcpy(raw, &new_val, sizeof(raw));
  auto w1 = backend.write_bytes(var_addr, raw);
  check(w1.ok() && std::fabs(test_var - (-7.5f)) < 1e-4f, "write_bytes patches self float");

  auto st = backend.capture_crash_stack(self_pid, {});
  check(st.ok() && !st.value().empty(), "capture_crash_stack resolves self stack frames");
}

}  // namespace

int main() {
  test_aob_pattern();
  test_shared_telemetry_bridge();
  test_mcp_protocol_and_self_tools();

  if (g_failures > 0) {
    std::cerr << "\nUnit tests failed: " << g_failures << " failure(s).\n";
    return 1;
  }
  std::cout << "\nAll unit tests passed!\n";
  return 0;
}

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#if defined(_WIN32)
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <csignal>
  #include <sys/types.h>
  #include <sys/wait.h>
  #include <unistd.h>
#endif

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

class ChildProcess {
 public:
  ChildProcess() = default;
  ~ChildProcess() { terminate(); }

  bool start(const std::string& exe, const std::vector<std::string>& args) {
#if defined(_WIN32)
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE in_r = nullptr, in_w = nullptr;
    HANDLE out_r = nullptr, out_w = nullptr;
    if (!CreatePipe(&in_r, &in_w, &sa, 0) || !CreatePipe(&out_r, &out_w, &sa, 0)) {
      return false;
    }
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    std::ostringstream cmd;
    cmd << "\"" << exe << "\"";
    for (const auto& a : args) {
      cmd << " \"" << a << "\"";
    }
    std::string cmd_str = cmd.str();

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessA(nullptr, cmd_str.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr,
                             &si, &pi);
    CloseHandle(in_r);
    CloseHandle(out_w);
    if (!ok) {
      CloseHandle(in_w);
      CloseHandle(out_r);
      return false;
    }
    CloseHandle(pi.hThread);
    proc_ = pi.hProcess;
    in_w_ = in_w;
    out_r_ = out_r;
    return true;
#else
    int in_pipe[2]{};
    int out_pipe[2]{};
    if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0) return false;

    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
      dup2(in_pipe[0], STDIN_FILENO);
      dup2(out_pipe[1], STDOUT_FILENO);
      close(in_pipe[0]);
      close(in_pipe[1]);
      close(out_pipe[0]);
      close(out_pipe[1]);

      std::vector<char*> argv;
      argv.push_back(const_cast<char*>(exe.c_str()));
      for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
      argv.push_back(nullptr);
      execv(exe.c_str(), argv.data());
      _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    pid_ = pid;
    in_fd_ = in_pipe[1];
    out_fd_ = out_pipe[0];
    return true;
#endif
  }

  bool write_line(const std::string& line) {
    std::string data = line + "\n";
#if defined(_WIN32)
    DWORD written = 0;
    return WriteFile(in_w_, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
           written == data.size();
#else
    ssize_t w = write(in_fd_, data.data(), data.size());
    return w == static_cast<ssize_t>(data.size());
#endif
  }

  std::string read_line() {
    std::string out;
    char ch = 0;
    while (true) {
#if defined(_WIN32)
      DWORD r = 0;
      if (!ReadFile(out_r_, &ch, 1, &r, nullptr) || r == 0) break;
#else
      ssize_t r = read(out_fd_, &ch, 1);
      if (r <= 0) break;
#endif
      if (ch == '\n') break;
      if (ch != '\r') out.push_back(ch);
    }
    return out;
  }

  void close_stdin() {
#if defined(_WIN32)
    if (in_w_) {
      CloseHandle(in_w_);
      in_w_ = nullptr;
    }
#else
    if (in_fd_ >= 0) {
      close(in_fd_);
      in_fd_ = -1;
    }
#endif
  }

  void terminate() {
    close_stdin();
#if defined(_WIN32)
    if (out_r_) {
      CloseHandle(out_r_);
      out_r_ = nullptr;
    }
    if (proc_) {
      if (WaitForSingleObject(proc_, 500) == WAIT_TIMEOUT) {
        TerminateProcess(proc_, 0);
        WaitForSingleObject(proc_, 2000);
      }
      CloseHandle(proc_);
      proc_ = nullptr;
    }
#else
    if (out_fd_ >= 0) {
      close(out_fd_);
      out_fd_ = -1;
    }
    if (pid_ > 0) {
      kill(pid_, SIGTERM);
      int status = 0;
      waitpid(pid_, &status, 0);
      pid_ = -1;
    }
#endif
  }

 private:
#if defined(_WIN32)
  HANDLE proc_ = nullptr;
  HANDLE in_w_ = nullptr;
  HANDLE out_r_ = nullptr;
#else
  pid_t pid_ = -1;
  int in_fd_ = -1;
  int out_fd_ = -1;
#endif
};

nlohmann::json call_tool(ChildProcess& mcp,
                         int id,
                         const std::string& name,
                         const nlohmann::json& arguments) {
  nlohmann::json req{
      {"jsonrpc", "2.0"},
      {"id", id},
      {"method", "tools/call"},
      {"params", {{"name", name}, {"arguments", arguments}}},
  };
  mcp.write_line(req.dump());
  std::string line = mcp.read_line();
  return nlohmann::json::parse(line);
}

nlohmann::json extract_tool_payload(const nlohmann::json& resp) {
  const std::string text = resp.at("result").at("content").at(0).at("text").get<std::string>();
  return nlohmann::json::parse(text);
}

}  // namespace

int main() {
#if defined(_WIN32)
  const uint32_t self_pid = static_cast<uint32_t>(GetCurrentProcessId());
#else
  const uint32_t self_pid = static_cast<uint32_t>(getpid());
#endif
  const std::string channel = "e2e_game_" + std::to_string(self_pid);

  ChildProcess game;
  check(game.start(DUMMY_GAME_BIN, {"--channel", channel, "--frames", "1200", "--tick-ms", "10"}),
        "Spawn dummy_game process");

  std::string ready_line = game.read_line();
  check(ready_line.rfind("READY ", 0) == 0, "dummy_game emitted READY banner");
  auto game_info = nlohmann::json::parse(ready_line.substr(6));
  const uint32_t game_pid = game_info.at("pid").get<uint32_t>();
  const std::string gravity_addr = game_info.at("gravity_addr").get<std::string>();
  const std::string pos_addr = game_info.at("player_pos_addr").get<std::string>();
  const std::string name_addr = game_info.at("player_name_addr").get<std::string>();
  const std::string sig_addr = game_info.at("signature_addr").get<std::string>();
  std::cout << "[INFO] dummy_game PID=" << game_pid << " gravity=" << gravity_addr
            << " sig=" << sig_addr << "\n";

  ChildProcess mcp;
  check(mcp.start(NATIVE_DEBUG_MCP_BIN, {}), "Spawn native-debug-mcp process");

  // 1. initialize + notifications/initialized
  mcp.write_line(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}})");
  auto init_resp = nlohmann::json::parse(mcp.read_line());
  check(init_resp["result"]["serverInfo"]["name"] == "native-debug-mcp",
        "MCP initialize succeeded over stdio");
  mcp.write_line(R"({"jsonrpc":"2.0","method":"notifications/initialized"})");

  // 2. tools/list
  mcp.write_line(R"({"jsonrpc":"2.0","id":2,"method":"tools/list"})");
  auto list_resp = nlohmann::json::parse(mcp.read_line());
  check(list_resp["result"]["tools"].size() == 7, "tools/list returned 7 tools");

  // 3. list_processes finds dummy_game PID
  auto lp_resp = call_tool(mcp, 3, "list_processes", {{"filter", "dummy_game"}, {"limit", 50}});
  check(!lp_resp["result"]["isError"].get<bool>(), "list_processes succeeded");
  auto lp_data = extract_tool_payload(lp_resp);
  bool found_game = false;
  for (const auto& p : lp_data["processes"]) {
    if (p["pid"].get<uint32_t>() == game_pid) {
      found_game = true;
      break;
    }
  }
  check(found_game, "list_processes located live dummy_game PID");

  // 4. attach_process
  auto att_resp = call_tool(mcp, 4, "attach_process", {{"pid", game_pid}});
  check(!att_resp["result"]["isError"].get<bool>(),
        "attach_process attached to dummy_game without permission error");
  auto att_data = extract_tool_payload(att_resp);
  check(att_data["attached"].get<bool>() && att_data["module_count"].get<size_t>() > 0,
        "attach_process resolved target modules");

  // 5. read_memory (float, vec3, string)
  auto rm_grav = call_tool(mcp, 5, "read_memory", {{"address", gravity_addr}, {"type", "float"}});
  check(!rm_grav["result"]["isError"].get<bool>(), "read_memory(gravity) succeeded");
  auto grav_data = extract_tool_payload(rm_grav);
  check(std::fabs(grav_data["value"].get<float>() - (-9.81f)) < 1e-3f,
        "read_memory read gravity == -9.81");

  auto rm_pos = call_tool(mcp, 6, "read_memory", {{"address", pos_addr}, {"type", "vec3"}});
  auto pos_data = extract_tool_payload(rm_pos);
  check(!rm_pos["result"]["isError"].get<bool>() &&
            std::fabs(pos_data["value"]["x"].get<float>() - 12.5f) < 1e-3f &&
            std::fabs(pos_data["value"]["y"].get<float>() - 1.8f) < 1e-3f &&
            std::fabs(pos_data["value"]["z"].get<float>() - (-4.25f)) < 1e-3f,
        "read_memory read player_pos vec3 == (12.5, 1.8, -4.25)");

  auto rm_name =
      call_tool(mcp, 7, "read_memory", {{"address", name_addr}, {"type", "string"}, {"size", 32}});
  auto name_data = extract_tool_payload(rm_name);
  check(!rm_name["result"]["isError"].get<bool>() &&
            name_data["value"].get<std::string>() == "LukasX_Runner",
        "read_memory read player_name == 'LukasX_Runner'");

  // 6. write_memory (live CVar patch: Earth gravity -> Mars gravity -3.71)
  auto wm_resp =
      call_tool(mcp, 8, "write_memory", {{"address", gravity_addr}, {"type", "float"}, {"value", -3.71f}});
  check(!wm_resp["result"]["isError"].get<bool>(), "write_memory patched gravity to -3.71");

  auto rm_grav2 = call_tool(mcp, 9, "read_memory", {{"address", gravity_addr}, {"type", "float"}});
  auto grav2_data = extract_tool_payload(rm_grav2);
  check(std::fabs(grav2_data["value"].get<float>() - (-3.71f)) < 1e-3f,
        "read_memory confirmed patched gravity == -3.71");

  // 7. scan_pattern with wildcards
  auto scan_resp = call_tool(
      mcp, 10, "scan_pattern",
      {{"pattern", "4E 44 42 47 ?? AD BE ?? 13 37 CA FE"}, {"module", "dummy_game"}, {"max_results", 8}});
  check(!scan_resp["result"]["isError"].get<bool>(), "scan_pattern succeeded");
  auto scan_data = extract_tool_payload(scan_resp);
  bool found_sig = false;
  for (const auto& m : scan_data["matches"]) {
    if (m["address"].get<std::string>() == sig_addr) {
      found_sig = true;
      break;
    }
  }
  check(found_sig, "scan_pattern found exact AOB signature address with wildcards");

  // 8. read_shared_telemetry
  auto tel_resp = call_tool(mcp, 11, "read_shared_telemetry", {{"channel", channel}, {"max_samples", 8}});
  check(!tel_resp["result"]["isError"].get<bool>(), "read_shared_telemetry succeeded");
  auto tel_data = extract_tool_payload(tel_resp);
  check(tel_data["pid"].get<uint32_t>() == game_pid &&
            tel_data["engine_name"].get<std::string>() == "LukasX DummyEngine 1.0" &&
            tel_data["frame_count"].get<uint64_t>() >= 1 &&
            tel_data["cvars"].size() >= 4,
        "read_shared_telemetry returned live engine stats and CVars");

  // 9. capture_crash_stack
  auto stack_resp = call_tool(mcp, 12, "capture_crash_stack", {{"pid", game_pid}});
  check(!stack_resp["result"]["isError"].get<bool>(), "capture_crash_stack succeeded on dummy_game");

  mcp.close_stdin();
  mcp.terminate();
  game.terminate();

  if (g_failures > 0) {
    std::cerr << "\nE2E tests failed: " << g_failures << " failure(s).\n";
    return 1;
  }
  std::cout << "\nAll E2E dummy_game tests passed!\n";
  return 0;
}

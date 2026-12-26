#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>

#if defined(_WIN32)
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <sys/prctl.h>
  #include <unistd.h>
#endif

#include "native_debug_bridge.hpp"

namespace {

std::atomic<bool> g_running{true};

void handle_signal(int) { g_running.store(false, std::memory_order_relaxed); }

std::string hex_addr(const volatile void* ptr) {
  std::ostringstream oss;
  oss << "0x" << std::hex << std::uppercase << reinterpret_cast<uintptr_t>(ptr);
  return oss.str();
}

struct Vec3 {
  float x;
  float y;
  float z;
};

struct GameState {
  volatile float gravity = -9.81f;
  volatile float player_speed = 6.5f;
  volatile float camera_fov = 75.0f;
  Vec3 player_pos{12.5f, 1.8f, -4.25f};
  char player_name[32] = "LukasX_Runner";
  uint32_t entity_count = 128;
  uint32_t draw_calls = 42;
};

// Known 12-byte AOB signature marker in static data for scan_pattern testing.
alignas(16) volatile uint8_t g_aob_signature[12] = {
    0x4E, 0x44, 0x42, 0x47, 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xCA, 0xFE};

}  // namespace

int main(int argc, char** argv) {
  std::signal(SIGINT, handle_signal);
  std::signal(SIGTERM, handle_signal);

#if defined(__linux__) && defined(PR_SET_PTRACER) && defined(PR_SET_PTRACER_ANY)
  // Allow sibling/debugger processes owned by the same user to attach cleanly
  // under Linux Yama ptrace_scope=1.
  prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
#endif

  std::string channel = "dummy_game";
  uint64_t max_frames = 0;  // 0 = run until terminated
  int tick_ms = 16;

  for (int i = 1; i < argc; ++i) {
    std::string_view arg(argv[i]);
    if (arg == "--channel" && i + 1 < argc) {
      channel = argv[++i];
    } else if (arg == "--frames" && i + 1 < argc) {
      max_frames = std::stoull(argv[++i]);
    } else if (arg == "--tick-ms" && i + 1 < argc) {
      tick_ms = std::max(1, std::stoi(argv[++i]));
    } else if (arg == "--help" || arg == "-h") {
      std::cout << "dummy_game — Simulated C++20 game loop for testing native-debug-mcp\n"
                << "Usage: dummy_game [--channel <name>] [--frames <N>] [--tick-ms <ms>]\n";
      return 0;
    }
  }

  GameState state;
  ndbg::NativeDebugBridge bridge;
  if (!bridge.create(channel, "LukasX DummyEngine 1.0")) {
    std::cerr << "[dummy_game] Failed to create shared telemetry channel '" << channel
              << "': " << bridge.last_error() << "\n";
    return 1;
  }

  // Publish initial CVars and first frame before announcing READY.
  bridge.set_cvar_float("physics.gravity", state.gravity,
                        reinterpret_cast<uint64_t>(&state.gravity));
  bridge.set_cvar_float("player.speed", state.player_speed,
                        reinterpret_cast<uint64_t>(&state.player_speed));
  bridge.set_cvar_float("camera.fov", state.camera_fov,
                        reinterpret_cast<uint64_t>(&state.camera_fov));
  bridge.set_cvar_vec3("player.pos", state.player_pos.x, state.player_pos.y, state.player_pos.z,
                       reinterpret_cast<uint64_t>(&state.player_pos));
  bridge.publish_frame(1, static_cast<double>(tick_ms), 1.25, state.entity_count, state.draw_calls,
                       "boot");

#if defined(_WIN32)
  const uint32_t pid = static_cast<uint32_t>(GetCurrentProcessId());
#else
  const uint32_t pid = static_cast<uint32_t>(getpid());
#endif

  // Emit single-line machine-readable READY banner for both developers and E2E tests.
  std::cout << "READY {"
            << "\"pid\":" << pid << ","
            << "\"channel\":\"" << channel << "\","
            << "\"gravity_addr\":\"" << hex_addr(&state.gravity) << "\","
            << "\"player_speed_addr\":\"" << hex_addr(&state.player_speed) << "\","
            << "\"camera_fov_addr\":\"" << hex_addr(&state.camera_fov) << "\","
            << "\"player_pos_addr\":\"" << hex_addr(&state.player_pos) << "\","
            << "\"player_name_addr\":\"" << hex_addr(state.player_name) << "\","
            << "\"signature_addr\":\"" << hex_addr(g_aob_signature) << "\""
            << "}\n"
            << std::flush;

  uint64_t frame = 1;
  while (g_running.load(std::memory_order_relaxed)) {
    if (max_frames > 0 && frame >= max_frames) break;

    const auto t0 = std::chrono::steady_clock::now();
    ++frame;

    // Gentle simulation tick that preserves patched gravity / speed / fov.
    const float dt = static_cast<float>(tick_ms) / 1000.0f;
    state.entity_count = 128 + static_cast<uint32_t>(frame % 16);
    state.draw_calls = 42 + static_cast<uint32_t>(frame % 8);
    (void)dt;
    // Touch signature so optimizer never strips it.
    if (g_aob_signature[0] == 0x00) {
      state.draw_calls += 1;
    }

    const auto t1 = std::chrono::steady_clock::now();
    const double cpu_ms =
        std::chrono::duration<double, std::milli>(t1 - t0).count() + 0.35;

    bridge.set_cvar_float("physics.gravity", state.gravity,
                          reinterpret_cast<uint64_t>(&state.gravity));
    bridge.set_cvar_float("player.speed", state.player_speed,
                          reinterpret_cast<uint64_t>(&state.player_speed));
    bridge.set_cvar_float("camera.fov", state.camera_fov,
                          reinterpret_cast<uint64_t>(&state.camera_fov));
    bridge.set_cvar_vec3("player.pos", state.player_pos.x, state.player_pos.y, state.player_pos.z,
                         reinterpret_cast<uint64_t>(&state.player_pos));
    bridge.publish_frame(frame, static_cast<double>(tick_ms), cpu_ms,
                         state.entity_count, state.draw_calls, "sim");

    std::this_thread::sleep_for(std::chrono::milliseconds(tick_ms));
  }

  return 0;
}

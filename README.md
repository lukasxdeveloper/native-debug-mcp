# native-debug-mcp

[![CI & Release](https://github.com/lukasxdeveloper/native-debug-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/lukasxdeveloper/native-debug-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](CMakeLists.txt)

**A zero-bloat, single-executable C++20 Model Context Protocol (MCP) server for live native process debugging, memory inspection, runtime CVar patching, AOB pattern scanning, and lock-free game engine telemetry.**

`native-debug-mcp` bridges AI coding agents (**Claude Code, Cursor, Windsurf, and any MCP-compatible AI agent**) directly to live running C/C++ processes and game engines over JSON-RPC 2.0 `stdio` — with **zero external runtime dependencies** (no Python, no Node.js, no Electron).

![native-debug-mcp architecture: an MCP client talks JSON-RPC 2.0 over stdio to the C++20 server with 7 tools, which reaches the live native process through Win32 or Linux backends and reads lock-free shared-memory telemetry published through native_debug_bridge.hpp](docs/assets/architecture.svg)

---

## Architecture

```text
+-----------------------------+        JSON-RPC 2.0 (stdio)        +-------------------------------+
|  AI Coding Agent            | <================================> |  native-debug-mcp (C++20)     |
|  Claude Code / Cursor / etc |   initialize, tools/list, call     |  Single Native Executable     |
+-----------------------------+                                    +---------------+---------------+
                                                                                   |
                                              +------------------------------------+------------------------------------+
                                              |                                                                         |
                                              v                                                                         v
                           +--------------------------------------+                              +--------------------------------------+
                           |  OS Process & Symbol Backend         |                              |  Lock-Free Shared Memory Reader      |
                           |  - Win32: Toolhelp32, OpenProcess,   |                              |  - Win32: OpenFileMappingA           |
                           |    Read/WriteProcessMemory, DbgHelp  |                              |  - Linux: shm_open / mmap            |
                           |  - Linux: /proc, process_vm_readv,   |                              |  - Atomic acquire/release snapshots  |
                           |    ptrace fallback, addr2line/dladdr |                              +------------------+-------------------+
                           +------------------+-------------------+                                                 |
                                              |                                                                     v
                                              v                                                  +--------------------------------------+
                           +--------------------------------------+                              |  Target C/C++ Game Engine / App      |
                           |  Live Native Process Memory          | <==========================> |  #include "native_debug_bridge.hpp"  |
                           |  Physics vars, CVars, AOB signatures |                              |  < 0.01 ms/frame ring-buffer stream  |
                           +--------------------------------------+                              +--------------------------------------+
```

---

## Features & MCP Tools

| Tool | Description |
| :--- | :--- |
| `list_processes` | Enumerates running native processes with PID, name, architecture (`x64`/`x86`/`arm64`), and memory usage (KB). |
| `attach_process` | Attaches to a target PID (RAII handle management) and resolves loaded module base addresses and sizes. |
| `read_memory` | Reads raw bytes or typed values (`int32`, `uint32`, `int64`, `float`, `double`, `vec3`, `string`) via hex address or `module + offset`. |
| `write_memory` | Live CVar patching — safely writes typed values (`bytes`, `int32`, `uint32`, `int64`, `float`, `double`, `vec3`) into running process memory without recompiling. |
| `scan_pattern` | Fast IDA-style AOB (Array of Bytes) signature scanner supporting `??` and `?` wildcards across a process or specific module. |
| `read_shared_telemetry` | Attaches read-only to a lock-free `NativeDebugBridge` shared memory channel to stream frame times, entity counts, draw calls, CVars, and ring-buffer samples. |
| `capture_crash_stack` | Captures and symbolizes crash or live call stacks with source file and line numbers (`DbgHelp` on Windows; `backtrace` + `dladdr` + `addr2line` on Linux). |

---

## Prebuilt Binaries

Download ready-to-run Windows (`.exe`) and Linux binaries from the [GitHub Releases](https://github.com/lukasxdeveloper/native-debug-mcp/releases) page — no compiler required:

- `native-debug-mcp-v1.0.0-windows-x64.zip` — `native-debug-mcp.exe`, `dummy_game.exe`, `include/native_debug_bridge.hpp`
- `native-debug-mcp-v1.0.0-linux-x64.tar.gz` — `native-debug-mcp`, `dummy_game`, `include/native_debug_bridge.hpp`

---

## Quickstart: Plug into Claude Code & Editors

Add the compiled binary path to `mcpServers` in `~/.claude.json` (Claude Code) or your editor's MCP configuration (e.g. `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "native-debug": {
      "command": "C:\\path\\to\\native-debug-mcp.exe"
    }
  }
}
```

On Linux:

```json
{
  "mcpServers": {
    "native-debug": {
      "command": "/path/to/native-debug-mcp"
    }
  }
}
```

---

## Build from Source

### Requirements
- CMake 3.20+
- C++20 compiler: MSVC (Visual Studio 2022+), MinGW-w64, GCC 11+, or Clang 14+
- `nlohmann/json` is fetched automatically via CMake `FetchContent` (header-only)

### Linux (GCC / Clang)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### Windows (MSVC x64)

```powershell
cmake -B build
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

---

## Live Verification with `dummy_game`

The repository ships with a standalone 60 Hz simulated game engine (`examples/dummy_game.cpp`) so you can verify the full debugging loop immediately:

```bash
./build/dummy_game --channel demo_game
```

On startup, `dummy_game` prints its PID and live memory addresses for `gravity`, `player_speed`, `camera_fov`, `player_pos`, `player_name`, and an AOB signature marker, while streaming live telemetry over shared memory.

Ask your AI agent:
1. *"List running processes matching `dummy_game` and attach to it."*
2. *"Read `physics.gravity` and `player.pos` from live memory."*
3. *"Patch gravity to `-3.71` (Mars gravity) and confirm the new value."*
4. *"Read the shared telemetry channel `demo_game` to check frame times and entity count."*

---

## Single-Header Engine SDK (`include/native_debug_bridge.hpp`)

Drop `include/native_debug_bridge.hpp` directly into any C++20 game engine or native runtime to stream telemetry and CVars to AI agents with **< 0.01 ms** per-frame overhead:

```cpp
#include "native_debug_bridge.hpp"

ndbg::NativeDebugBridge bridge;
bridge.create("my_game_engine", "LukasX Engine 2.1");

// Inside your game loop:
bridge.set_cvar_float("physics.gravity", gravity, reinterpret_cast<uint64_t>(&gravity));
bridge.set_cvar_vec3("camera.pos", cam.x, cam.y, cam.z, reinterpret_cast<uint64_t>(&cam));
bridge.publish_frame(frame_index, frame_time_ms, cpu_ms, entity_count, draw_calls, "main");
```

---

## Use Cases

- **Game Development:** Tune gravity, camera FOV, AI weights, and movement physics live in a running engine without recompiling or restarting levels.
- **Performance & Frame Profiling:** Let an AI agent inspect real-time frame time spikes, entity counts, and draw call telemetry directly from lock-free shared memory.
- **Systems Engineering & Crash Triage:** Inspect process layouts, scan for corrupted memory signatures, and resolve crash call stacks with file and line numbers in one tool call.

---

## License

MIT License — Copyright (c) 2026 [LukasX](https://lukasxgames.vercel.app) (`@lukasxdev`). See [LICENSE](LICENSE) for details.

#include "tools/debug_tools.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

#include "native_debug_bridge.hpp"

namespace ndbg::tools {

namespace {

std::string bytes_to_hex(std::span<const uint8_t> bytes) {
  std::ostringstream oss;
  oss << std::hex << std::uppercase << std::setfill('0');
  for (size_t i = 0; i < bytes.size(); ++i) {
    if (i > 0) oss << ' ';
    oss << std::setw(2) << static_cast<unsigned>(bytes[i]);
  }
  return oss.str();
}

Result<std::vector<uint8_t>> parse_hex_bytes(std::string_view hex_str) {
  auto parsed = parse_aob_pattern(hex_str);
  if (!parsed) return parsed.error();
  std::vector<uint8_t> out;
  out.reserve(parsed.value().size());
  for (const auto& pb : parsed.value()) {
    if (pb.wildcard) {
      return Error::invalid_argument("Wildcards are not allowed when writing raw bytes");
    }
    out.push_back(pb.value);
  }
  return out;
}

Result<uint64_t> resolve_target_address(const ProcessBackend& backend,
                                        const nlohmann::json& args) {
  if (args.contains("address") && !args["address"].is_null()) {
    if (args["address"].is_number_unsigned()) {
      return args["address"].get<uint64_t>();
    }
    if (args["address"].is_string()) {
      return parse_hex_or_dec(args["address"].get<std::string>());
    }
    return Error::invalid_argument("'address' must be a hex string or unsigned integer");
  }

  if (args.contains("module") && args["module"].is_string()) {
    uint64_t offset = 0;
    if (args.contains("offset") && !args["offset"].is_null()) {
      if (args["offset"].is_number_unsigned()) {
        offset = args["offset"].get<uint64_t>();
      } else if (args["offset"].is_string()) {
        auto parsed = parse_hex_or_dec(args["offset"].get<std::string>());
        if (!parsed) return parsed.error();
        offset = parsed.value();
      } else {
        return Error::invalid_argument("'offset' must be a hex string or unsigned integer");
      }
    }
    return backend.resolve_module_offset(args["module"].get<std::string>(), offset);
  }

  return Error::invalid_argument("Specify either 'address' or 'module' (+ optional 'offset')");
}

const char* cvar_type_name(CVarType t) {
  switch (t) {
    case CVarType::Float: return "float";
    case CVarType::Int32: return "int32";
    case CVarType::Double: return "double";
    case CVarType::Vec3: return "vec3";
    case CVarType::Bool: return "bool";
    default: return "empty";
  }
}

}  // namespace

void register_debug_tools(mcp::Server& server, ProcessBackend& backend) {
  // 1. list_processes
  server.register_tool(mcp::ToolDefinition{
      "list_processes",
      "List running native processes with PID, name, architecture, and memory usage (KB).",
      nlohmann::json{
          {"type", "object"},
          {"properties",
           {
               {"filter",
                {{"type", "string"},
                 {"description", "Optional case-insensitive substring filter for process name."}}},
               {"limit",
                {{"type", "integer"},
                 {"description", "Maximum number of processes to return (default 100)."},
                 {"default", 100}}},
           }},
      },
      [&backend](const nlohmann::json& args) -> Result<nlohmann::json> {
        std::string filter = args.value("filter", std::string{});
        size_t limit = static_cast<size_t>(std::max(1, args.value("limit", 100)));
        auto res = backend.list_processes(filter, limit);
        if (!res) return res.error();

        nlohmann::json procs = nlohmann::json::array();
        for (const auto& p : res.value()) {
          procs.push_back(nlohmann::json{
              {"pid", p.pid},
              {"name", p.name},
              {"arch", p.arch},
              {"memory_kb", p.memory_kb},
          });
        }
        return nlohmann::json{
            {"count", procs.size()},
            {"processes", std::move(procs)},
        };
      },
  });

  // 2. attach_process
  server.register_tool(mcp::ToolDefinition{
      "attach_process",
      "Attach to a target PID and resolve loaded module base addresses and sizes.",
      nlohmann::json{
          {"type", "object"},
          {"required", nlohmann::json::array({"pid"})},
          {"properties",
           {
               {"pid", {{"type", "integer"}, {"description", "Target process ID."}}},
           }},
      },
      [&backend](const nlohmann::json& args) -> Result<nlohmann::json> {
        if (!args.contains("pid") || !args["pid"].is_number_integer()) {
          return Error::invalid_argument("'pid' must be an integer");
        }
        const int64_t raw_pid = args["pid"].get<int64_t>();
        if (raw_pid <= 0) {
          return Error::invalid_argument("'pid' must be greater than 0");
        }
        auto res = backend.attach(static_cast<uint32_t>(raw_pid));
        if (!res) return res.error();

        nlohmann::json mods = nlohmann::json::array();
        for (const auto& m : res.value()) {
          mods.push_back(nlohmann::json{
              {"name", m.name},
              {"path", m.path},
              {"base_address", to_hex(m.base_address)},
              {"size", m.size},
          });
        }
        return nlohmann::json{
            {"attached", true},
            {"pid", static_cast<uint32_t>(raw_pid)},
            {"module_count", mods.size()},
            {"modules", std::move(mods)},
        };
      },
  });

  // 3. read_memory
  server.register_tool(mcp::ToolDefinition{
      "read_memory",
      "Read raw bytes or typed values (int32, uint32, int64, float, double, vec3, string) "
      "from a live attached process.",
      nlohmann::json{
          {"type", "object"},
          {"properties",
           {
               {"address",
                {{"type", "string"}, {"description", "Hex or decimal memory address (e.g. 0x7ff...)."}}},
               {"module",
                {{"type", "string"}, {"description", "Module name when using module+offset addressing."}}},
               {"offset",
                {{"type", "string"}, {"description", "Hex or decimal offset from module base."}}},
               {"type",
                {{"type", "string"},
                 {"enum",
                  nlohmann::json::array(
                      {"bytes", "int32", "uint32", "int64", "float", "double", "vec3", "string"})},
                 {"default", "bytes"}}},
               {"size",
                {{"type", "integer"},
                 {"description", "Byte count for 'bytes' or max length for 'string' (default 64)."},
                 {"default", 64}}},
           }},
      },
      [&backend](const nlohmann::json& args) -> Result<nlohmann::json> {
        auto addr_res = resolve_target_address(backend, args);
        if (!addr_res) return addr_res.error();
        const uint64_t addr = addr_res.value();
        const std::string type = args.value("type", std::string("bytes"));

        size_t read_size = 0;
        if (type == "int32" || type == "uint32" || type == "float") {
          read_size = 4;
        } else if (type == "int64" || type == "double") {
          read_size = 8;
        } else if (type == "vec3") {
          read_size = 12;
        } else if (type == "bytes" || type == "string") {
          read_size = static_cast<size_t>(std::clamp(args.value("size", 64), 1, 65536));
        } else {
          return Error::invalid_argument("Unsupported type: " + type);
        }

        auto bytes_res = backend.read_bytes(addr, read_size);
        if (!bytes_res) return bytes_res.error();
        const auto& b = bytes_res.value();

        nlohmann::json out{
            {"address", to_hex(addr)},
            {"type", type},
            {"size", read_size},
            {"hex", bytes_to_hex(b)},
        };

        if (type == "int32") {
          int32_t v = 0;
          std::memcpy(&v, b.data(), sizeof(v));
          out["value"] = v;
        } else if (type == "uint32") {
          uint32_t v = 0;
          std::memcpy(&v, b.data(), sizeof(v));
          out["value"] = v;
        } else if (type == "int64") {
          int64_t v = 0;
          std::memcpy(&v, b.data(), sizeof(v));
          out["value"] = v;
        } else if (type == "float") {
          float v = 0.0f;
          std::memcpy(&v, b.data(), sizeof(v));
          out["value"] = v;
        } else if (type == "double") {
          double v = 0.0;
          std::memcpy(&v, b.data(), sizeof(v));
          out["value"] = v;
        } else if (type == "vec3") {
          float v[3] = {};
          std::memcpy(v, b.data(), sizeof(v));
          out["value"] = nlohmann::json{{"x", v[0]}, {"y", v[1]}, {"z", v[2]}};
        } else if (type == "string") {
          size_t len = 0;
          while (len < b.size() && b[len] != 0) ++len;
          out["value"] = std::string(reinterpret_cast<const char*>(b.data()), len);
        } else {
          out["value"] = bytes_to_hex(b);
        }

        return out;
      },
  });

  // 4. write_memory
  server.register_tool(mcp::ToolDefinition{
      "write_memory",
      "Safely patch typed values (bytes, int32, uint32, int64, float, double, vec3) "
      "into live process memory for runtime CVar and physics tuning.",
      nlohmann::json{
          {"type", "object"},
          {"required", nlohmann::json::array({"type", "value"})},
          {"properties",
           {
               {"address", {{"type", "string"}, {"description", "Target memory address."}}},
               {"module", {{"type", "string"}, {"description", "Module name for module+offset."}}},
               {"offset", {{"type", "string"}, {"description", "Hex/dec offset from module base."}}},
               {"type",
                {{"type", "string"},
                 {"enum", nlohmann::json::array(
                              {"bytes", "int32", "uint32", "int64", "float", "double", "vec3"})}}},
               {"value",
                {{"description",
                  "Value to write (number, hex string for bytes, or {x,y,z} / [x,y,z] for vec3)."}}},
           }},
      },
      [&backend](const nlohmann::json& args) -> Result<nlohmann::json> {
        auto addr_res = resolve_target_address(backend, args);
        if (!addr_res) return addr_res.error();
        if (!args.contains("type") || !args["type"].is_string() || !args.contains("value")) {
          return Error::invalid_argument("'type' and 'value' are required");
        }

        const uint64_t addr = addr_res.value();
        const std::string type = args["type"].get<std::string>();
        const auto& val = args["value"];
        std::vector<uint8_t> payload;

        if (type == "int32") {
          int32_t v = val.get<int32_t>();
          payload.resize(sizeof(v));
          std::memcpy(payload.data(), &v, sizeof(v));
        } else if (type == "uint32") {
          uint32_t v = val.get<uint32_t>();
          payload.resize(sizeof(v));
          std::memcpy(payload.data(), &v, sizeof(v));
        } else if (type == "int64") {
          int64_t v = val.get<int64_t>();
          payload.resize(sizeof(v));
          std::memcpy(payload.data(), &v, sizeof(v));
        } else if (type == "float") {
          float v = val.get<float>();
          payload.resize(sizeof(v));
          std::memcpy(payload.data(), &v, sizeof(v));
        } else if (type == "double") {
          double v = val.get<double>();
          payload.resize(sizeof(v));
          std::memcpy(payload.data(), &v, sizeof(v));
        } else if (type == "vec3") {
          float v[3] = {};
          if (val.is_array() && val.size() == 3) {
            v[0] = val[0].get<float>();
            v[1] = val[1].get<float>();
            v[2] = val[2].get<float>();
          } else if (val.is_object() && val.contains("x") && val.contains("y") && val.contains("z")) {
            v[0] = val["x"].get<float>();
            v[1] = val["y"].get<float>();
            v[2] = val["z"].get<float>();
          } else {
            return Error::invalid_argument("vec3 value must be [x,y,z] or {x,y,z}");
          }
          payload.resize(sizeof(v));
          std::memcpy(payload.data(), v, sizeof(v));
        } else if (type == "bytes") {
          if (!val.is_string()) {
            return Error::invalid_argument("'bytes' value must be a space-separated hex string");
          }
          auto parsed = parse_hex_bytes(val.get<std::string>());
          if (!parsed) return parsed.error();
          payload = std::move(parsed.value());
        } else {
          return Error::invalid_argument("Unsupported write type: " + type);
        }

        auto write_res = backend.write_bytes(addr, payload);
        if (!write_res) return write_res.error();

        return nlohmann::json{
            {"written", true},
            {"address", to_hex(addr)},
            {"type", type},
            {"bytes_written", payload.size()},
            {"hex", bytes_to_hex(payload)},
        };
      },
  });

  // 5. scan_pattern
  server.register_tool(mcp::ToolDefinition{
      "scan_pattern",
      "Perform fast AOB (Array of Bytes) signature scanning with ?? wildcards across "
      "an attached process or specific module.",
      nlohmann::json{
          {"type", "object"},
          {"required", nlohmann::json::array({"pattern"})},
          {"properties",
           {
               {"pattern",
                {{"type", "string"},
                 {"description", "Space-separated hex byte pattern with ?? wildcards (e.g. 'DE AD ?? EF')."}}},
               {"module",
                {{"type", "string"},
                 {"description", "Optional module name substring to narrow the scan."}}},
               {"max_results",
                {{"type", "integer"}, {"default", 32}, {"description", "Max matches to return."}}},
           }},
      },
      [&backend](const nlohmann::json& args) -> Result<nlohmann::json> {
        if (!args.contains("pattern") || !args["pattern"].is_string()) {
          return Error::invalid_argument("'pattern' string is required");
        }
        const std::string pat = args["pattern"].get<std::string>();
        const std::string mod = args.value("module", std::string{});
        const size_t max_results =
            static_cast<size_t>(std::clamp(args.value("max_results", 32), 1, 1024));

        auto res = backend.scan_pattern(pat, mod, max_results);
        if (!res) return res.error();

        nlohmann::json matches = nlohmann::json::array();
        for (const auto& m : res.value()) {
          matches.push_back(nlohmann::json{
              {"address", to_hex(m.address)},
              {"module", m.module_name},
              {"module_offset", to_hex(m.module_offset)},
          });
        }
        return nlohmann::json{
            {"pattern", pat},
            {"match_count", matches.size()},
            {"matches", std::move(matches)},
        };
      },
  });

  // 6. read_shared_telemetry
  server.register_tool(mcp::ToolDefinition{
      "read_shared_telemetry",
      "Read live frame times, entity counts, CVars, and ring-buffer telemetry from a "
      "lock-free NativeDebugBridge shared memory channel.",
      nlohmann::json{
          {"type", "object"},
          {"required", nlohmann::json::array({"channel"})},
          {"properties",
           {
               {"channel",
                {{"type", "string"},
                 {"description", "Shared memory channel name passed to NativeDebugBridge::create()."}}},
               {"max_samples",
                {{"type", "integer"},
                 {"default", 16},
                 {"description", "Maximum recent ring-buffer samples to return."}}},
           }},
      },
      [](const nlohmann::json& args) -> Result<nlohmann::json> {
        if (!args.contains("channel") || !args["channel"].is_string()) {
          return Error::invalid_argument("'channel' string is required");
        }
        const std::string channel = args["channel"].get<std::string>();
        const size_t max_samples =
            static_cast<size_t>(std::clamp(args.value("max_samples", 16), 1, 256));

        NativeDebugBridge reader;
        if (!reader.open_readonly(channel)) {
          return Error::not_found("Failed to open shared telemetry channel '" + channel + "'",
                                  reader.last_error());
        }

        const auto snap = reader.read_snapshot(max_samples);
        nlohmann::json cvars = nlohmann::json::array();
        for (const auto& c : snap.cvars) {
          nlohmann::json val;
          if (c.type == CVarType::Vec3) {
            val = nlohmann::json{{"x", c.v0}, {"y", c.v1}, {"z", c.v2}};
          } else if (c.type == CVarType::Int32) {
            val = static_cast<int32_t>(c.v0);
          } else if (c.type == CVarType::Bool) {
            val = (c.v0 != 0.0);
          } else {
            val = c.v0;
          }
          nlohmann::json entry{
              {"name", c.name},
              {"type", cvar_type_name(c.type)},
              {"value", std::move(val)},
          };
          if (c.address != 0) {
            entry["address"] = to_hex(c.address);
          }
          cvars.push_back(std::move(entry));
        }

        nlohmann::json samples = nlohmann::json::array();
        for (const auto& s : snap.recent_samples) {
          samples.push_back(nlohmann::json{
              {"frame_index", s.frame_index},
              {"frame_time_ms", s.frame_time_ms},
              {"cpu_time_ms", s.cpu_time_ms},
              {"entity_count", s.entity_count},
              {"draw_calls", s.draw_calls},
              {"tag", std::string(s.tag)},
          });
        }

        return nlohmann::json{
            {"channel", channel},
            {"pid", snap.pid},
            {"engine_name", snap.engine_name},
            {"write_seq", snap.write_seq},
            {"frame_count", snap.frame_count},
            {"last_frame_time_ms", snap.last_frame_time_ms},
            {"entity_count", snap.entity_count},
            {"draw_calls", snap.draw_calls},
            {"has_crash", snap.has_crash},
            {"cvars", std::move(cvars)},
            {"recent_samples", std::move(samples)},
        };
      },
  });

  // 7. capture_crash_stack
  server.register_tool(mcp::ToolDefinition{
      "capture_crash_stack",
      "Capture and symbolize a crash or live call stack (DbgHelp on Windows, "
      "backtrace/dladdr/addr2line on Linux) from a PID, explicit addresses, or a telemetry channel.",
      nlohmann::json{
          {"type", "object"},
          {"properties",
           {
               {"pid",
                {{"type", "integer"},
                 {"description", "Optional target PID (defaults to attached PID or self)."}}},
               {"channel",
                {{"type", "string"},
                 {"description", "Optional NativeDebugBridge channel containing a recorded crash."}}},
               {"addresses",
                {{"type", "array"},
                 {"items", {{"type", "string"}}},
                 {"description", "Optional list of hex instruction addresses to symbolize."}}},
           }},
      },
      [&backend](const nlohmann::json& args) -> Result<nlohmann::json> {
        std::optional<uint32_t> pid;
        if (args.contains("pid") && args["pid"].is_number_integer()) {
          int64_t p = args["pid"].get<int64_t>();
          if (p > 0) pid = static_cast<uint32_t>(p);
        }

        std::vector<uint64_t> addrs;
        std::string crash_message;
        uint32_t crash_code = 0;

        if (args.contains("channel") && args["channel"].is_string()) {
          NativeDebugBridge reader;
          const std::string ch = args["channel"].get<std::string>();
          if (!reader.open_readonly(ch)) {
            return Error::not_found("Failed to open crash telemetry channel '" + ch + "'",
                                    reader.last_error());
          }
          auto snap = reader.read_snapshot(1);
          if (!pid.has_value() && snap.pid != 0) pid = snap.pid;
          if (snap.has_crash) {
            crash_code = snap.crash_code;
            crash_message = snap.crash_message;
            addrs = snap.crash_addresses;
          }
        }

        if (args.contains("addresses") && args["addresses"].is_array()) {
          addrs.clear();
          for (const auto& item : args["addresses"]) {
            if (item.is_string()) {
              auto parsed = parse_hex_or_dec(item.get<std::string>());
              if (!parsed) return parsed.error();
              addrs.push_back(parsed.value());
            } else if (item.is_number_unsigned()) {
              addrs.push_back(item.get<uint64_t>());
            }
          }
        }

        auto res = backend.capture_crash_stack(pid, addrs);
        if (!res) return res.error();

        nlohmann::json frames = nlohmann::json::array();
        for (const auto& f : res.value()) {
          frames.push_back(nlohmann::json{
              {"index", f.index},
              {"address", to_hex(f.address)},
              {"module", f.module_name},
              {"symbol", f.symbol_name},
              {"symbol_offset", to_hex(f.symbol_offset)},
              {"source_file", f.source_file},
              {"line", f.line_number},
          });
        }

        nlohmann::json out{
            {"frame_count", frames.size()},
            {"frames", std::move(frames)},
        };
        if (pid.has_value()) out["pid"] = *pid;
        if (!crash_message.empty()) {
          out["crash_code"] = crash_code;
          out["crash_message"] = crash_message;
        }
        return out;
      },
  });
}

}  // namespace ndbg::tools

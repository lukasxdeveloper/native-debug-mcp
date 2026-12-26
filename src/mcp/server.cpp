#include "mcp/server.hpp"

#include <cstdio>

#if defined(_WIN32)
  #include <fcntl.h>
  #include <io.h>
#endif

namespace ndbg::mcp {

Server::Server(std::string name, std::string version)
    : name_(std::move(name)), version_(std::move(version)) {}

void Server::register_tool(ToolDefinition tool) {
  const std::string key = tool.name;
  if (tools_.find(key) == tools_.end()) {
    tool_order_.push_back(key);
  }
  tools_.insert_or_assign(key, std::move(tool));
}

void Server::configure_binary_stdio() {
#if defined(_WIN32)
  _setmode(_fileno(stdin), _O_BINARY);
  _setmode(_fileno(stdout), _O_BINARY);
#endif
  std::setvbuf(stdout, nullptr, _IONBF, 0);
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);
}

nlohmann::json Server::make_result(const nlohmann::json& id, nlohmann::json result) const {
  return nlohmann::json{
      {"jsonrpc", "2.0"},
      {"id", id},
      {"result", std::move(result)},
  };
}

nlohmann::json Server::make_error(const nlohmann::json& id,
                                  int code,
                                  std::string message,
                                  std::optional<nlohmann::json> data) const {
  nlohmann::json err{
      {"code", code},
      {"message", std::move(message)},
  };
  if (data.has_value()) {
    err["data"] = std::move(*data);
  }
  return nlohmann::json{
      {"jsonrpc", "2.0"},
      {"id", id},
      {"error", std::move(err)},
  };
}

nlohmann::json Server::handle_initialize(const nlohmann::json& params) {
  std::string protocol_version = "2024-11-05";
  if (params.is_object() && params.contains("protocolVersion") &&
      params["protocolVersion"].is_string()) {
    protocol_version = params["protocolVersion"].get<std::string>();
  }
  return nlohmann::json{
      {"protocolVersion", protocol_version},
      {"capabilities",
       {
           {"tools", nlohmann::json::object()},
       }},
      {"serverInfo",
       {
           {"name", name_},
           {"version", version_},
       }},
  };
}

nlohmann::json Server::handle_tools_list() const {
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& name : tool_order_) {
    const auto& tool = tools_.at(name);
    arr.push_back(nlohmann::json{
        {"name", tool.name},
        {"description", tool.description},
        {"inputSchema", tool.input_schema},
    });
  }
  return nlohmann::json{{"tools", std::move(arr)}};
}

nlohmann::json Server::handle_tools_call(const nlohmann::json& id,
                                         const nlohmann::json& params) {
  if (!params.is_object() || !params.contains("name") || !params["name"].is_string()) {
    return make_error(id, -32602, "tools/call requires string parameter 'name'");
  }
  const std::string tool_name = params["name"].get<std::string>();
  auto it = tools_.find(tool_name);
  if (it == tools_.end()) {
    return make_error(id, -32601, "Unknown tool: " + tool_name);
  }

  nlohmann::json args = nlohmann::json::object();
  if (params.contains("arguments")) {
    if (!params["arguments"].is_object() && !params["arguments"].is_null()) {
      return make_error(id, -32602, "tools/call 'arguments' must be an object");
    }
    if (params["arguments"].is_object()) {
      args = params["arguments"];
    }
  }

  try {
    auto res = it->second.handler(args);
    if (!res) {
      nlohmann::json err_payload{
          {"error", res.error().message},
          {"code", res.error().code},
      };
      if (!res.error().details.empty()) {
        err_payload["details"] = res.error().details;
      }
      return make_result(id, nlohmann::json{
                                 {"content",
                                  nlohmann::json::array({{
                                      {"type", "text"},
                                      {"text", err_payload.dump()},
                                  }})},
                                 {"isError", true},
                             });
    }

    return make_result(id, nlohmann::json{
                               {"content",
                                nlohmann::json::array({{
                                    {"type", "text"},
                                    {"text", res.value().dump()},
                                }})},
                               {"isError", false},
                           });
  } catch (const std::exception& ex) {
    nlohmann::json err_payload{
        {"error", "Unhandled exception in tool '" + tool_name + "'"},
        {"details", ex.what()},
    };
    return make_result(id, nlohmann::json{
                               {"content",
                                nlohmann::json::array({{
                                    {"type", "text"},
                                    {"text", err_payload.dump()},
                                }})},
                               {"isError", true},
                           });
  }
}

std::optional<std::string> Server::handle_line(std::string_view line) {
  // Trim trailing CR/LF or whitespace.
  while (!line.empty() &&
         (line.back() == '\r' || line.back() == '\n' || line.back() == ' ' || line.back() == '\t')) {
    line.remove_suffix(1);
  }
  while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
    line.remove_prefix(1);
  }
  if (line.empty()) {
    return std::nullopt;
  }

  nlohmann::json req;
  try {
    req = nlohmann::json::parse(line);
  } catch (const std::exception& ex) {
    return make_error(nullptr, -32700, "Parse error", std::string(ex.what())).dump();
  }

  if (!req.is_object()) {
    return make_error(nullptr, -32600, "Invalid Request: expected JSON object").dump();
  }

  const bool has_id = req.contains("id") && !req["id"].is_null();
  const nlohmann::json id = has_id ? req["id"] : nlohmann::json(nullptr);

  if (!req.contains("jsonrpc") || req["jsonrpc"] != "2.0" ||
      !req.contains("method") || !req["method"].is_string()) {
    if (!has_id) return std::nullopt;
    return make_error(id, -32600, "Invalid Request: missing jsonrpc 2.0 or method").dump();
  }

  const std::string method = req["method"].get<std::string>();
  const nlohmann::json params =
      req.contains("params") ? req["params"] : nlohmann::json::object();

  // Notifications must not emit a response.
  if (method == "notifications/initialized" ||
      method == "notifications/cancelled" ||
      (!has_id && method.rfind("notifications/", 0) == 0)) {
    return std::nullopt;
  }

  if (!has_id) {
    return std::nullopt;
  }

  if (method == "initialize") {
    return make_result(id, handle_initialize(params)).dump();
  }
  if (method == "ping") {
    return make_result(id, nlohmann::json::object()).dump();
  }
  if (method == "tools/list") {
    return make_result(id, handle_tools_list()).dump();
  }
  if (method == "tools/call") {
    return handle_tools_call(id, params).dump();
  }

  return make_error(id, -32601, "Method not found: " + method).dump();
}

int Server::run_stdio(std::istream& in, std::ostream& out) {
  std::string line;
  while (std::getline(in, line)) {
    auto resp = handle_line(line);
    if (resp.has_value()) {
      out << *resp << '\n' << std::flush;
    }
  }
  return 0;
}

}  // namespace ndbg::mcp

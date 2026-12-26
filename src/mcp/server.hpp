#pragma once

#include <functional>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "common/result.hpp"

namespace ndbg::mcp {

struct ToolDefinition {
  std::string name;
  std::string description;
  nlohmann::json input_schema;
  std::function<Result<nlohmann::json>(const nlohmann::json&)> handler;
};

class Server {
 public:
  Server(std::string name, std::string version);

  void register_tool(ToolDefinition tool);

  // Process a single newline-delimited JSON-RPC 2.0 message.
  // Returns std::nullopt for notifications (messages without an "id").
  std::optional<std::string> handle_line(std::string_view line);

  // Blocking stdio loop (newline-delimited JSON-RPC 2.0 frames).
  int run_stdio(std::istream& in = std::cin, std::ostream& out = std::cout);

  static void configure_binary_stdio();

 private:
  nlohmann::json make_result(const nlohmann::json& id, nlohmann::json result) const;
  nlohmann::json make_error(const nlohmann::json& id,
                            int code,
                            std::string message,
                            std::optional<nlohmann::json> data = std::nullopt) const;

  nlohmann::json handle_initialize(const nlohmann::json& params);
  nlohmann::json handle_tools_list() const;
  nlohmann::json handle_tools_call(const nlohmann::json& id, const nlohmann::json& params);

  std::string name_;
  std::string version_;
  std::vector<std::string> tool_order_;
  std::unordered_map<std::string, ToolDefinition> tools_;
};

}  // namespace ndbg::mcp

#include <iostream>
#include <string_view>

#include "mcp/server.hpp"
#include "platform/memory.hpp"
#include "tools/debug_tools.hpp"

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    std::string_view arg(argv[i]);
    if (arg == "--version" || arg == "-v") {
      std::cout << "native-debug-mcp 1.0.0\n";
      return 0;
    }
    if (arg == "--help" || arg == "-h") {
      std::cout << "native-debug-mcp — Native C++20 MCP server for live process debugging\n"
                << "Usage: native-debug-mcp [--version | --help]\n"
                << "Communicates via JSON-RPC 2.0 over stdio (stdin/stdout).\n";
      return 0;
    }
  }

  ndbg::mcp::Server::configure_binary_stdio();

  ndbg::ProcessBackend backend;
  ndbg::mcp::Server server("native-debug-mcp", "1.0.0");
  ndbg::tools::register_debug_tools(server, backend);

  return server.run_stdio();
}

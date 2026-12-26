#pragma once

#include "mcp/server.hpp"
#include "platform/memory.hpp"

namespace ndbg::tools {

void register_debug_tools(mcp::Server& server, ProcessBackend& backend);

}  // namespace ndbg::tools

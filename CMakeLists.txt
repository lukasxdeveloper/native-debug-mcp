cmake_minimum_required(VERSION 3.20)
project(native-debug-mcp VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NATIVE_DEBUG_MCP_BUILD_EXAMPLES "Build dummy_game example" ON)
option(NATIVE_DEBUG_MCP_BUILD_TESTS "Build unit and E2E tests" ON)

include(FetchContent)
FetchContent_Declare(
  nlohmann_json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.3
  GIT_SHALLOW TRUE
)
set(JSON_BuildTests OFF CACHE INTERNAL "")
FetchContent_MakeAvailable(nlohmann_json)

set(PLATFORM_SOURCES
  src/platform/memory_common.cpp
)
if(WIN32)
  list(APPEND PLATFORM_SOURCES src/platform/memory_win32.cpp)
elseif(UNIX AND NOT APPLE)
  list(APPEND PLATFORM_SOURCES src/platform/memory_linux.cpp)
else()
  message(FATAL_ERROR "Unsupported platform: native-debug-mcp supports Windows and Linux.")
endif()

add_library(native_debug_core STATIC
  src/mcp/server.cpp
  src/tools/debug_tools.cpp
  ${PLATFORM_SOURCES}
)

target_include_directories(native_debug_core
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(native_debug_core
  PUBLIC
    nlohmann_json::nlohmann_json
)

if(WIN32)
  target_compile_definitions(native_debug_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
  target_link_libraries(native_debug_core PUBLIC dbghelp psapi)
  if(MSVC)
    target_compile_options(native_debug_core PRIVATE /W4 /permissive-)
  else()
    target_compile_options(native_debug_core PRIVATE -Wall -Wextra -Wpedantic)
  endif()
else()
  find_package(Threads REQUIRED)
  target_link_libraries(native_debug_core PUBLIC Threads::Threads rt dl)
  target_compile_options(native_debug_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(native-debug-mcp src/main.cpp)
target_link_libraries(native-debug-mcp PRIVATE native_debug_core)
if(NOT WIN32)
  target_link_options(native-debug-mcp PRIVATE -rdynamic)
endif()

if(NATIVE_DEBUG_MCP_BUILD_EXAMPLES)
  add_executable(dummy_game examples/dummy_game.cpp)
  target_include_directories(dummy_game PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
  if(WIN32)
    target_compile_definitions(dummy_game PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
  else()
    find_package(Threads REQUIRED)
    target_link_libraries(dummy_game PRIVATE Threads::Threads rt)
    target_link_options(dummy_game PRIVATE -rdynamic)
  endif()
endif()

if(NATIVE_DEBUG_MCP_BUILD_TESTS)
  enable_testing()

  add_executable(test_unit tests/test_unit.cpp)
  target_link_libraries(test_unit PRIVATE native_debug_core)
  if(NOT WIN32)
    target_link_options(test_unit PRIVATE -rdynamic)
  endif()
  add_test(NAME unit_tests COMMAND test_unit)

  if(NATIVE_DEBUG_MCP_BUILD_EXAMPLES)
    add_executable(test_e2e tests/test_e2e.cpp)
    target_link_libraries(test_e2e PRIVATE native_debug_core)
    target_compile_definitions(test_e2e PRIVATE
      NATIVE_DEBUG_MCP_BIN="$<TARGET_FILE:native-debug-mcp>"
      DUMMY_GAME_BIN="$<TARGET_FILE:dummy_game>"
    )
    add_test(NAME e2e_dummy_game COMMAND test_e2e)
  endif()
endif()

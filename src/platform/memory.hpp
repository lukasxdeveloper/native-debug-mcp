#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/result.hpp"

namespace ndbg {

struct ProcessInfo {
  uint32_t pid = 0;
  std::string name;
  std::string arch;
  uint64_t memory_kb = 0;
};

struct ModuleInfo {
  std::string name;
  std::string path;
  uint64_t base_address = 0;
  uint64_t size = 0;
};

struct MemoryRegion {
  uint64_t base_address = 0;
  uint64_t size = 0;
  bool readable = false;
  bool writable = false;
  bool executable = false;
  std::string module_path;
};

struct PatternByte {
  uint8_t value = 0;
  bool wildcard = false;
};

struct PatternMatch {
  uint64_t address = 0;
  std::string module_name;
  uint64_t module_offset = 0;
};

struct StackFrame {
  uint32_t index = 0;
  uint64_t address = 0;
  std::string module_name;
  std::string symbol_name;
  uint64_t symbol_offset = 0;
  std::string source_file;
  uint32_t line_number = 0;
};

// Cross-platform AOB pattern parsing and scanning helpers.
Result<std::vector<PatternByte>> parse_aob_pattern(std::string_view pattern_str);
std::vector<size_t> scan_buffer_pattern(std::span<const uint8_t> buffer,
                                        std::span<const PatternByte> pattern,
                                        size_t max_results);

class ProcessBackend {
 public:
  ProcessBackend();
  ~ProcessBackend();

  ProcessBackend(const ProcessBackend&) = delete;
  ProcessBackend& operator=(const ProcessBackend&) = delete;

  Result<std::vector<ProcessInfo>> list_processes(std::string_view filter = {},
                                                  size_t limit = 100);

  Result<std::vector<ModuleInfo>> attach(uint32_t pid);
  void detach();

  [[nodiscard]] bool is_attached() const noexcept;
  [[nodiscard]] uint32_t attached_pid() const noexcept;
  [[nodiscard]] const std::vector<ModuleInfo>& modules() const noexcept;

  Result<uint64_t> resolve_module_offset(std::string_view module_name,
                                         uint64_t offset) const;

  Result<std::vector<uint8_t>> read_bytes(uint64_t address, size_t size);
  Result<void> write_bytes(uint64_t address, std::span<const uint8_t> data);

  Result<std::vector<PatternMatch>> scan_pattern(std::string_view pattern_str,
                                                 std::string_view module_filter = {},
                                                 size_t max_results = 32);

  Result<std::vector<StackFrame>> capture_crash_stack(
      std::optional<uint32_t> pid,
      std::span<const uint64_t> explicit_addresses);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace ndbg

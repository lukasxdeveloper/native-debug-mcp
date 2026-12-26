#include "platform/memory.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>

namespace ndbg {

namespace {

namespace fs = std::filesystem;

std::string to_lower(std::string_view sv) {
  std::string out(sv);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string host_arch() {
#if defined(__x86_64__)
  return "x64";
#elif defined(__i386__)
  return "x86";
#elif defined(__aarch64__)
  return "arm64";
#else
  return "unknown";
#endif
}

std::string basename_of(std::string_view path) {
  auto pos = path.find_last_of('/');
  if (pos == std::string_view::npos) return std::string(path);
  return std::string(path.substr(pos + 1));
}

bool is_numeric(std::string_view s) {
  return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) {
    return std::isdigit(c) != 0;
  });
}

std::string read_first_line(const fs::path& p) {
  std::ifstream ifs(p);
  std::string line;
  if (ifs && std::getline(ifs, line)) {
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
      line.pop_back();
    }
    return line;
  }
  return {};
}

std::string detect_elf_arch(uint32_t pid) {
  std::ifstream ifs("/proc/" + std::to_string(pid) + "/exe", std::ios::binary);
  if (!ifs) return host_arch();
  std::array<uint8_t, 20> hdr{};
  ifs.read(reinterpret_cast<char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
  if (ifs.gcount() < 20 || hdr[0] != 0x7F || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
    return host_arch();
  }
  const uint16_t machine = static_cast<uint16_t>(hdr[18] | (hdr[19] << 8));
  switch (machine) {
    case 62: return "x64";
    case 3: return "x86";
    case 183: return "arm64";
    case 40: return "arm";
    default: return hdr[4] == 2 ? "64-bit" : "32-bit";
  }
}

uint64_t read_vm_rss_kb(uint32_t pid) {
  std::ifstream ifs("/proc/" + std::to_string(pid) + "/status");
  std::string line;
  while (std::getline(ifs, line)) {
    if (line.rfind("VmRSS:", 0) == 0) {
      std::istringstream iss(line.substr(6));
      uint64_t kb = 0;
      if (iss >> kb) return kb;
    }
  }
  return 0;
}

bool parse_proc_maps(uint32_t pid,
                     std::vector<MemoryRegion>& regions,
                     std::vector<ModuleInfo>& modules) {
  regions.clear();
  modules.clear();
  std::ifstream ifs("/proc/" + std::to_string(pid) + "/maps");
  if (!ifs) return false;

  std::unordered_map<std::string, size_t> mod_index;
  std::string line;
  while (std::getline(ifs, line)) {
    std::istringstream iss(line);
    std::string range, perms, offset_str, dev, inode;
    if (!(iss >> range >> perms >> offset_str >> dev >> inode)) continue;
    std::string path;
    std::getline(iss, path);
    size_t first_non_space = path.find_first_not_of(" \t");
    if (first_non_space != std::string::npos) {
      path = path.substr(first_non_space);
    } else {
      path.clear();
    }

    auto dash = range.find('-');
    if (dash == std::string::npos) continue;
    uint64_t start = 0;
    uint64_t end = 0;
    try {
      start = std::stoull(range.substr(0, dash), nullptr, 16);
      end = std::stoull(range.substr(dash + 1), nullptr, 16);
    } catch (...) {
      continue;
    }
    if (end <= start) continue;

    MemoryRegion reg;
    reg.base_address = start;
    reg.size = end - start;
    reg.readable = perms.size() >= 1 && perms[0] == 'r';
    reg.writable = perms.size() >= 2 && perms[1] == 'w';
    reg.executable = perms.size() >= 3 && perms[2] == 'x';
    reg.module_path = path;
    regions.push_back(reg);

    if (!path.empty() && path[0] == '/') {
      auto it = mod_index.find(path);
      if (it == mod_index.end()) {
        ModuleInfo m;
        m.name = basename_of(path);
        m.path = path;
        m.base_address = start;
        m.size = end - start;
        mod_index[path] = modules.size();
        modules.push_back(std::move(m));
      } else {
        ModuleInfo& m = modules[it->second];
        uint64_t new_start = std::min(m.base_address, start);
        uint64_t old_end = m.base_address + m.size;
        uint64_t new_end = std::max(old_end, end);
        m.base_address = new_start;
        m.size = new_end - new_start;
      }
    }
  }
  return true;
}

std::string format_permission_hint(uint32_t pid, int err) {
  std::string hint = std::string(std::strerror(err));
  if (err == EPERM || err == EACCES) {
    hint += " (Linux Yama ptrace_scope may block cross-process memory access to PID " +
            std::to_string(pid) +
            "; target can call prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY) or run with CAP_SYS_PTRACE)";
  }
  return hint;
}

void resolve_with_addr2line(const std::string& binary_path,
                            uint64_t offset,
                            StackFrame& frame) {
  if (binary_path.empty() || binary_path[0] != '/') return;
  for (char c : binary_path) {
    if (c == '\'' || c == '"' || c == ';' || c == '&' || c == '|' || c == '$' || c == 0x60) {
      return;
    }
  }
  std::ostringstream cmd;
  cmd << "addr2line -f -C -e '" << binary_path << "' 0x" << std::hex << offset << " 2>/dev/null";
  FILE* pipe = popen(cmd.str().c_str(), "r");
  if (!pipe) return;
  std::array<char, 512> buf{};
  std::string func_line;
  std::string file_line;
  if (fgets(buf.data(), static_cast<int>(buf.size()), pipe)) {
    func_line = buf.data();
  }
  if (fgets(buf.data(), static_cast<int>(buf.size()), pipe)) {
    file_line = buf.data();
  }
  pclose(pipe);

  auto trim = [](std::string& s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
  };
  trim(func_line);
  trim(file_line);

  if (!func_line.empty() && func_line != "??") {
    frame.symbol_name = func_line;
  }
  if (!file_line.empty() && file_line != "??:0" && file_line != "??:?") {
    auto colon = file_line.rfind(':');
    if (colon != std::string::npos) {
      frame.source_file = file_line.substr(0, colon);
      try {
        frame.line_number = static_cast<uint32_t>(std::stoul(file_line.substr(colon + 1)));
      } catch (...) {
        frame.line_number = 0;
      }
    }
  }
}

Result<std::vector<uint8_t>> ptrace_read_fallback(uint32_t pid, uint64_t address, size_t size) {
  if (ptrace(PTRACE_ATTACH, static_cast<pid_t>(pid), nullptr, nullptr) != 0) {
    int err = errno;
    return Error::permission_denied("ptrace(PTRACE_ATTACH) failed for PID " + std::to_string(pid),
                                    format_permission_hint(pid, err));
  }
  int status = 0;
  waitpid(static_cast<pid_t>(pid), &status, 0);

  std::vector<uint8_t> out(size, 0);
  size_t copied = 0;
  constexpr size_t word_size = sizeof(long);
  while (copied < size) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, static_cast<pid_t>(pid),
                       reinterpret_cast<void*>(address + copied), nullptr);
    if (word == -1 && errno != 0) {
      int err = errno;
      ptrace(PTRACE_DETACH, static_cast<pid_t>(pid), nullptr, nullptr);
      return Error::io_error("ptrace(PTRACE_PEEKDATA) failed at " + to_hex(address + copied),
                             std::strerror(err));
    }
    const size_t chunk = std::min(word_size, size - copied);
    std::memcpy(out.data() + copied, &word, chunk);
    copied += chunk;
  }

  ptrace(PTRACE_DETACH, static_cast<pid_t>(pid), nullptr, nullptr);
  return out;
}

Result<void> ptrace_write_fallback(uint32_t pid, uint64_t address, std::span<const uint8_t> data) {
  if (ptrace(PTRACE_ATTACH, static_cast<pid_t>(pid), nullptr, nullptr) != 0) {
    int err = errno;
    return Error::permission_denied("ptrace(PTRACE_ATTACH) failed for PID " + std::to_string(pid),
                                    format_permission_hint(pid, err));
  }
  int status = 0;
  waitpid(static_cast<pid_t>(pid), &status, 0);

  size_t written = 0;
  constexpr size_t word_size = sizeof(long);
  while (written < data.size()) {
    const size_t chunk = std::min(word_size, data.size() - written);
    long word = 0;
    if (chunk < word_size) {
      errno = 0;
      word = ptrace(PTRACE_PEEKDATA, static_cast<pid_t>(pid),
                    reinterpret_cast<void*>(address + written), nullptr);
      if (word == -1 && errno != 0) {
        int err = errno;
        ptrace(PTRACE_DETACH, static_cast<pid_t>(pid), nullptr, nullptr);
        return Error::io_error("ptrace(PTRACE_PEEKDATA) failed before write at " +
                                   to_hex(address + written),
                               std::strerror(err));
      }
    }
    std::memcpy(&word, data.data() + written, chunk);
    if (ptrace(PTRACE_POKEDATA, static_cast<pid_t>(pid),
               reinterpret_cast<void*>(address + written),
               reinterpret_cast<void*>(word)) != 0) {
      int err = errno;
      ptrace(PTRACE_DETACH, static_cast<pid_t>(pid), nullptr, nullptr);
      return Error::io_error("ptrace(PTRACE_POKEDATA) failed at " + to_hex(address + written),
                             std::strerror(err));
    }
    written += chunk;
  }

  ptrace(PTRACE_DETACH, static_cast<pid_t>(pid), nullptr, nullptr);
  return Result<void>::success();
}

}  // namespace

struct ProcessBackend::Impl {
  uint32_t pid = 0;
  bool attached = false;
  std::vector<ModuleInfo> modules;
  std::vector<MemoryRegion> regions;
};

ProcessBackend::ProcessBackend() : impl_(std::make_unique<Impl>()) {}
ProcessBackend::~ProcessBackend() { detach(); }

Result<std::vector<ProcessInfo>> ProcessBackend::list_processes(std::string_view filter,
                                                                size_t limit) {
  std::vector<ProcessInfo> procs;
  const std::string lower_filter = to_lower(filter);
  std::error_code ec;
  for (const auto& entry : fs::directory_iterator("/proc", ec)) {
    if (!entry.is_directory(ec)) continue;
    const std::string dir_name = entry.path().filename().string();
    if (!is_numeric(dir_name)) continue;

    uint32_t pid = 0;
    try {
      pid = static_cast<uint32_t>(std::stoul(dir_name));
    } catch (...) {
      continue;
    }

    std::string name = read_first_line(entry.path() / "comm");
    if (name.empty()) continue;

    if (!lower_filter.empty() && to_lower(name).find(lower_filter) == std::string::npos) {
      continue;
    }

    ProcessInfo info;
    info.pid = pid;
    info.name = std::move(name);
    info.arch = detect_elf_arch(pid);
    info.memory_kb = read_vm_rss_kb(pid);
    procs.push_back(std::move(info));

    if (limit > 0 && procs.size() >= limit) break;
  }

  std::sort(procs.begin(), procs.end(),
            [](const ProcessInfo& a, const ProcessInfo& b) { return a.pid < b.pid; });
  return procs;
}

Result<std::vector<ModuleInfo>> ProcessBackend::attach(uint32_t pid) {
  detach();
  if (pid == 0) {
    return Error::invalid_argument("PID must be greater than 0");
  }
  const fs::path proc_dir = fs::path("/proc") / std::to_string(pid);
  std::error_code ec;
  if (!fs::exists(proc_dir, ec)) {
    return Error::not_found("Process PID " + std::to_string(pid) + " does not exist");
  }

  std::vector<MemoryRegion> regions;
  std::vector<ModuleInfo> modules;
  if (!parse_proc_maps(pid, regions, modules)) {
    return Error::permission_denied(
        "Unable to read /proc/" + std::to_string(pid) + "/maps",
        format_permission_hint(pid, errno));
  }

  if (pid != static_cast<uint32_t>(getpid())) {
    for (const auto& reg : regions) {
      if (reg.readable && reg.size >= 4) {
        uint8_t probe[4] = {};
        struct iovec local_iov{probe, sizeof(probe)};
        struct iovec remote_iov{reinterpret_cast<void*>(reg.base_address), sizeof(probe)};
        ssize_t n = process_vm_readv(static_cast<pid_t>(pid), &local_iov, 1, &remote_iov, 1, 0);
        if (n < 0 && (errno == EPERM || errno == EACCES)) {
          return Error::permission_denied(
              "Permission denied attaching to PID " + std::to_string(pid),
              format_permission_hint(pid, errno));
        }
        break;
      }
    }
  }

  impl_->pid = pid;
  impl_->attached = true;
  impl_->regions = std::move(regions);
  impl_->modules = std::move(modules);
  return impl_->modules;
}

void ProcessBackend::detach() {
  if (!impl_) return;
  impl_->pid = 0;
  impl_->attached = false;
  impl_->modules.clear();
  impl_->regions.clear();
}

bool ProcessBackend::is_attached() const noexcept { return impl_ && impl_->attached; }
uint32_t ProcessBackend::attached_pid() const noexcept { return impl_ ? impl_->pid : 0; }
const std::vector<ModuleInfo>& ProcessBackend::modules() const noexcept { return impl_->modules; }

Result<uint64_t> ProcessBackend::resolve_module_offset(std::string_view module_name,
                                                       uint64_t offset) const {
  if (!is_attached()) {
    return Error::invalid_argument("No process attached; call attach_process first");
  }
  const std::string needle = to_lower(module_name);
  for (const auto& m : impl_->modules) {
    if (to_lower(m.name) == needle || to_lower(m.path).find(needle) != std::string::npos) {
      return m.base_address + offset;
    }
  }
  return Error::not_found("Module '" + std::string(module_name) + "' not found in PID " +
                          std::to_string(impl_->pid));
}

Result<std::vector<uint8_t>> ProcessBackend::read_bytes(uint64_t address, size_t size) {
  if (!is_attached()) {
    return Error::invalid_argument("No process attached; call attach_process first");
  }
  if (address == 0 || size == 0 || size > 16 * 1024 * 1024) {
    return Error::invalid_argument("Invalid read address or size (must be 1..16MB)");
  }

  std::vector<uint8_t> buf(size, 0);
  struct iovec local_iov{buf.data(), size};
  struct iovec remote_iov{reinterpret_cast<void*>(address), size};
  ssize_t n = process_vm_readv(static_cast<pid_t>(impl_->pid), &local_iov, 1, &remote_iov, 1, 0);
  if (n == static_cast<ssize_t>(size)) {
    return buf;
  }

  const int err = errno;
  if (err == EFAULT) {
    return Error::invalid_argument("Invalid or unreadable memory address " + to_hex(address));
  }
  if (err == ESRCH) {
    return Error::not_found("Target process PID " + std::to_string(impl_->pid) + " has exited");
  }

  std::string mem_path = "/proc/" + std::to_string(impl_->pid) + "/mem";
  int fd = ::open(mem_path.c_str(), O_RDONLY);
  if (fd >= 0) {
    ssize_t r = ::pread(fd, buf.data(), size, static_cast<off_t>(address));
    ::close(fd);
    if (r == static_cast<ssize_t>(size)) {
      return buf;
    }
  }

  if (impl_->pid != static_cast<uint32_t>(getpid())) {
    return ptrace_read_fallback(impl_->pid, address, size);
  }
  return Error::io_error("Failed to read memory at " + to_hex(address),
                         format_permission_hint(impl_->pid, err));
}

Result<void> ProcessBackend::write_bytes(uint64_t address, std::span<const uint8_t> data) {
  if (!is_attached()) {
    return Error::invalid_argument("No process attached; call attach_process first");
  }
  if (address == 0 || data.empty() || data.size() > 1024 * 1024) {
    return Error::invalid_argument("Invalid write address or data size");
  }

  struct iovec local_iov{const_cast<uint8_t*>(data.data()), data.size()};
  struct iovec remote_iov{reinterpret_cast<void*>(address), data.size()};
  ssize_t n = process_vm_writev(static_cast<pid_t>(impl_->pid), &local_iov, 1, &remote_iov, 1, 0);
  if (n == static_cast<ssize_t>(data.size())) {
    return Result<void>::success();
  }

  const int err = errno;
  if (err == EFAULT) {
    return Error::invalid_argument("Invalid or non-writable memory address " + to_hex(address));
  }
  if (err == ESRCH) {
    return Error::not_found("Target process PID " + std::to_string(impl_->pid) + " has exited");
  }

  std::string mem_path = "/proc/" + std::to_string(impl_->pid) + "/mem";
  int fd = ::open(mem_path.c_str(), O_RDWR);
  if (fd >= 0) {
    ssize_t w = ::pwrite(fd, data.data(), data.size(), static_cast<off_t>(address));
    ::close(fd);
    if (w == static_cast<ssize_t>(data.size())) {
      return Result<void>::success();
    }
  }

  if (impl_->pid != static_cast<uint32_t>(getpid())) {
    return ptrace_write_fallback(impl_->pid, address, data);
  }
  return Error::io_error("Failed to write memory at " + to_hex(address),
                         format_permission_hint(impl_->pid, err));
}

Result<std::vector<PatternMatch>> ProcessBackend::scan_pattern(std::string_view pattern_str,
                                                               std::string_view module_filter,
                                                               size_t max_results) {
  if (!is_attached()) {
    return Error::invalid_argument("No process attached; call attach_process first");
  }
  auto parsed = parse_aob_pattern(pattern_str);
  if (!parsed) return parsed.error();

  parse_proc_maps(impl_->pid, impl_->regions, impl_->modules);

  const std::string lower_mod = to_lower(module_filter);
  std::vector<PatternMatch> results;
  constexpr size_t kChunkSize = 2 * 1024 * 1024;
  const size_t overlap = parsed.value().size() > 1 ? parsed.value().size() - 1 : 0;

  for (const auto& reg : impl_->regions) {
    if (!reg.readable || reg.size < parsed.value().size()) continue;
    if (reg.module_path == "[vvar]" || reg.module_path == "[vsyscall]") continue;
    if (!lower_mod.empty()) {
      if (to_lower(reg.module_path).find(lower_mod) == std::string::npos) continue;
    }

    uint64_t offset = 0;
    while (offset < reg.size && results.size() < max_results) {
      const size_t to_read =
          static_cast<size_t>(std::min<uint64_t>(kChunkSize, reg.size - offset));
      auto chunk = read_bytes(reg.base_address + offset, to_read);
      if (!chunk) break;

      const size_t remaining = max_results - results.size();
      auto hits = scan_buffer_pattern(chunk.value(), parsed.value(), remaining);
      for (size_t hit_off : hits) {
        const uint64_t abs_addr = reg.base_address + offset + hit_off;
        PatternMatch pm;
        pm.address = abs_addr;
        pm.module_name = basename_of(reg.module_path);
        for (const auto& m : impl_->modules) {
          if (abs_addr >= m.base_address && abs_addr < m.base_address + m.size) {
            pm.module_name = m.name;
            pm.module_offset = abs_addr - m.base_address;
            break;
          }
        }
        results.push_back(std::move(pm));
      }

      if (to_read <= overlap) break;
      offset += (to_read - overlap);
    }
    if (results.size() >= max_results) break;
  }

  return results;
}

Result<std::vector<StackFrame>> ProcessBackend::capture_crash_stack(
    std::optional<uint32_t> pid_opt,
    std::span<const uint64_t> explicit_addresses) {
  const uint32_t target_pid =
      pid_opt.value_or(is_attached() ? attached_pid() : static_cast<uint32_t>(getpid()));

  std::vector<MemoryRegion> regions;
  std::vector<ModuleInfo> modules;
  parse_proc_maps(target_pid, regions, modules);

  std::vector<uint64_t> addrs(explicit_addresses.begin(), explicit_addresses.end());

  if (addrs.empty()) {
    if (target_pid == static_cast<uint32_t>(getpid())) {
      std::array<void*, 32> raw{};
      int count = ::backtrace(raw.data(), static_cast<int>(raw.size()));
      for (int i = 0; i < count; ++i) {
        addrs.push_back(reinterpret_cast<uint64_t>(raw[i]));
      }
    } else {
      std::string syscall_line = read_first_line(
          fs::path("/proc") / std::to_string(target_pid) / "syscall");
      std::istringstream iss(syscall_line);
      std::vector<std::string> toks;
      std::string tok;
      while (iss >> tok) toks.push_back(tok);
      if (toks.size() >= 2) {
        auto parsed_pc = parse_hex_or_dec(toks.back());
        if (parsed_pc && parsed_pc.value() != 0) {
          addrs.push_back(parsed_pc.value());
        }
      }
    }
  }

  std::vector<StackFrame> frames;
  frames.reserve(addrs.size());
  for (size_t i = 0; i < addrs.size(); ++i) {
    StackFrame f;
    f.index = static_cast<uint32_t>(i);
    f.address = addrs[i];

    std::string matched_path;
    uint64_t matched_offset = 0;
    for (const auto& m : modules) {
      if (f.address >= m.base_address && f.address < m.base_address + m.size) {
        f.module_name = m.name;
        matched_path = m.path;
        matched_offset = f.address - m.base_address;
        break;
      }
    }

    if (target_pid == static_cast<uint32_t>(getpid())) {
      Dl_info info{};
      if (dladdr(reinterpret_cast<void*>(f.address), &info) != 0) {
        if (info.dli_fname && f.module_name.empty()) {
          f.module_name = basename_of(info.dli_fname);
          matched_path = info.dli_fname;
        }
        if (info.dli_sname) {
          f.symbol_name = info.dli_sname;
          f.symbol_offset =
              f.address - reinterpret_cast<uint64_t>(info.dli_saddr);
        }
        if (info.dli_fbase) {
          matched_offset = f.address - reinterpret_cast<uint64_t>(info.dli_fbase);
        }
      }
    }

    if (!matched_path.empty()) {
      resolve_with_addr2line(matched_path, matched_offset, f);
    }

    if (f.symbol_name.empty()) {
      f.symbol_name = f.module_name.empty()
                          ? "<unknown>"
                          : (f.module_name + "+" + to_hex(matched_offset));
    }
    frames.push_back(std::move(f));
  }

  return frames;
}

}  // namespace ndbg

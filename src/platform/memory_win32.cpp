#include "platform/memory.hpp"

#ifndef NOMINMAX
  #define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dbghelp.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <mutex>
#include <sstream>

namespace ndbg {

namespace {

std::string to_lower(std::string_view sv) {
  std::string out(sv);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string win32_error_text(DWORD err) {
  char* msg = nullptr;
  DWORD len = FormatMessageA(
      FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
      nullptr, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
      reinterpret_cast<LPSTR>(&msg), 0, nullptr);
  std::string out = "Win32 error " + std::to_string(err);
  if (len > 0 && msg) {
    std::string desc(msg, len);
    while (!desc.empty() && (desc.back() == '\r' || desc.back() == '\n')) desc.pop_back();
    out += ": " + desc;
  }
  if (msg) LocalFree(msg);
  return out;
}

class UniqueHandle {
 public:
  UniqueHandle() = default;
  explicit UniqueHandle(HANDLE h) noexcept : handle_(h) {}
  ~UniqueHandle() { reset(); }

  UniqueHandle(const UniqueHandle&) = delete;
  UniqueHandle& operator=(const UniqueHandle&) = delete;

  UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
  }
  UniqueHandle& operator=(UniqueHandle&& other) noexcept {
    if (this != &other) {
      reset();
      handle_ = other.handle_;
      other.handle_ = nullptr;
    }
    return *this;
  }

  void reset(HANDLE h = nullptr) noexcept {
    if (handle_ && handle_ != INVALID_HANDLE_VALUE) {
      CloseHandle(handle_);
    }
    handle_ = h;
  }

  [[nodiscard]] HANDLE get() const noexcept { return handle_; }
  [[nodiscard]] bool valid() const noexcept {
    return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
  }

 private:
  HANDLE handle_ = nullptr;
};

std::string detect_process_arch(HANDLE h) {
#if defined(_M_ARM64)
  std::string native = "arm64";
#elif defined(_M_X64)
  std::string native = "x64";
#else
  std::string native = "x86";
#endif
  if (!h) return native;
  BOOL wow64 = FALSE;
  if (IsWow64Process(h, &wow64) && wow64) {
    return "x86";
  }
  return native;
}

std::string basename_of(std::string_view path) {
  auto pos = path.find_last_of("\\/");
  if (pos == std::string_view::npos) return std::string(path);
  return std::string(path.substr(pos + 1));
}

bool is_readable_protect(DWORD protect) {
  if (protect == 0 || (protect & PAGE_NOACCESS) || (protect & PAGE_GUARD)) {
    return false;
  }
  const DWORD base = protect & 0xFF;
  return base == PAGE_READONLY || base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
         base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

std::mutex g_dbghelp_mutex;

}  // namespace

struct ProcessBackend::Impl {
  uint32_t pid = 0;
  UniqueHandle handle;
  bool writable = false;
  std::vector<ModuleInfo> modules;
};

ProcessBackend::ProcessBackend() : impl_(std::make_unique<Impl>()) {}
ProcessBackend::~ProcessBackend() { detach(); }

Result<std::vector<ProcessInfo>> ProcessBackend::list_processes(std::string_view filter,
                                                                size_t limit) {
  UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
  if (!snap.valid()) {
    return Error::io_error("CreateToolhelp32Snapshot failed", win32_error_text(GetLastError()));
  }

  PROCESSENTRY32 pe{};
  pe.dwSize = sizeof(PROCESSENTRY32);
  if (!Process32First(snap.get(), &pe)) {
    return Error::io_error("Process32First failed", win32_error_text(GetLastError()));
  }

  const std::string lower_filter = to_lower(filter);
  std::vector<ProcessInfo> procs;
  do {
    std::string name(pe.szExeFile);
    if (!lower_filter.empty() && to_lower(name).find(lower_filter) == std::string::npos) {
      continue;
    }

    ProcessInfo info;
    info.pid = static_cast<uint32_t>(pe.th32ProcessID);
    info.name = std::move(name);
    info.arch = "x64";

    UniqueHandle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                                  FALSE, pe.th32ProcessID));
    if (!proc.valid()) {
      proc.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID));
    }
    if (proc.valid()) {
      info.arch = detect_process_arch(proc.get());
      PROCESS_MEMORY_COUNTERS pmc{};
      if (GetProcessMemoryInfo(proc.get(), &pmc, sizeof(pmc))) {
        info.memory_kb = static_cast<uint64_t>(pmc.WorkingSetSize / 1024);
      }
    }

    procs.push_back(std::move(info));
    if (limit > 0 && procs.size() >= limit) break;
  } while (Process32Next(snap.get(), &pe));

  std::sort(procs.begin(), procs.end(),
            [](const ProcessInfo& a, const ProcessInfo& b) { return a.pid < b.pid; });
  return procs;
}

Result<std::vector<ModuleInfo>> ProcessBackend::attach(uint32_t pid) {
  detach();
  if (pid == 0) {
    return Error::invalid_argument("PID must be greater than 0");
  }

  bool can_write = true;
  UniqueHandle proc(OpenProcess(
      PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
      FALSE, pid));
  if (!proc.valid()) {
    DWORD err = GetLastError();
    can_write = false;
    proc.reset(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!proc.valid()) {
      if (err == ERROR_ACCESS_DENIED) {
        return Error::permission_denied(
            "Access denied opening PID " + std::to_string(pid),
            win32_error_text(err));
      }
      return Error::not_found("Failed to open PID " + std::to_string(pid),
                              win32_error_text(err));
    }
  }

  std::vector<HMODULE> hmods(1024);
  DWORD needed = 0;
  std::vector<ModuleInfo> modules;
  if (EnumProcessModulesEx(proc.get(), hmods.data(),
                           static_cast<DWORD>(hmods.size() * sizeof(HMODULE)),
                           &needed, LIST_MODULES_ALL)) {
    const size_t count = std::min<size_t>(needed / sizeof(HMODULE), hmods.size());
    modules.reserve(count);
    for (size_t i = 0; i < count; ++i) {
      MODULEINFO mi{};
      char path_buf[MAX_PATH] = {};
      if (GetModuleInformation(proc.get(), hmods[i], &mi, sizeof(mi))) {
        GetModuleFileNameExA(proc.get(), hmods[i], path_buf, MAX_PATH);
        ModuleInfo m;
        m.path = path_buf;
        m.name = basename_of(m.path);
        m.base_address = reinterpret_cast<uint64_t>(mi.lpBaseOfDll);
        m.size = static_cast<uint64_t>(mi.SizeOfImage);
        modules.push_back(std::move(m));
      }
    }
  }

  impl_->pid = pid;
  impl_->handle = std::move(proc);
  impl_->writable = can_write;
  impl_->modules = std::move(modules);
  return impl_->modules;
}

void ProcessBackend::detach() {
  if (!impl_) return;
  impl_->handle.reset();
  impl_->pid = 0;
  impl_->writable = false;
  impl_->modules.clear();
}

bool ProcessBackend::is_attached() const noexcept { return impl_ && impl_->handle.valid(); }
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
  SIZE_T bytes_read = 0;
  if (!ReadProcessMemory(impl_->handle.get(), reinterpret_cast<LPCVOID>(address),
                         buf.data(), size, &bytes_read) ||
      bytes_read != size) {
    DWORD err = GetLastError();
    if (err == ERROR_ACCESS_DENIED) {
      return Error::permission_denied("ReadProcessMemory access denied at " + to_hex(address),
                                      win32_error_text(err));
    }
    return Error::io_error("ReadProcessMemory failed at " + to_hex(address),
                           win32_error_text(err));
  }
  return buf;
}

Result<void> ProcessBackend::write_bytes(uint64_t address, std::span<const uint8_t> data) {
  if (!is_attached()) {
    return Error::invalid_argument("No process attached; call attach_process first");
  }
  if (!impl_->writable) {
    return Error::permission_denied(
        "Process attached in read-only mode; write permission was denied");
  }
  if (address == 0 || data.empty() || data.size() > 1024 * 1024) {
    return Error::invalid_argument("Invalid write address or data size");
  }

  SIZE_T written = 0;
  if (WriteProcessMemory(impl_->handle.get(), reinterpret_cast<LPVOID>(address),
                         data.data(), data.size(), &written) &&
      written == data.size()) {
    return Result<void>::success();
  }

  DWORD err = GetLastError();
  DWORD old_protect = 0;
  if (VirtualProtectEx(impl_->handle.get(), reinterpret_cast<LPVOID>(address),
                       data.size(), PAGE_EXECUTE_READWRITE, &old_protect)) {
    BOOL ok = WriteProcessMemory(impl_->handle.get(), reinterpret_cast<LPVOID>(address),
                                 data.data(), data.size(), &written);
    DWORD restore_tmp = 0;
    VirtualProtectEx(impl_->handle.get(), reinterpret_cast<LPVOID>(address),
                     data.size(), old_protect, &restore_tmp);
    if (ok && written == data.size()) {
      return Result<void>::success();
    }
    err = GetLastError();
  }

  return Error::io_error("WriteProcessMemory failed at " + to_hex(address),
                         win32_error_text(err));
}

Result<std::vector<PatternMatch>> ProcessBackend::scan_pattern(std::string_view pattern_str,
                                                               std::string_view module_filter,
                                                               size_t max_results) {
  if (!is_attached()) {
    return Error::invalid_argument("No process attached; call attach_process first");
  }
  auto parsed = parse_aob_pattern(pattern_str);
  if (!parsed) return parsed.error();

  uint64_t scan_start = 0;
  uint64_t scan_end = 0x7FFFFFFFFFFFULL;
  if (!module_filter.empty()) {
    const std::string needle = to_lower(module_filter);
    bool found = false;
    for (const auto& m : impl_->modules) {
      if (to_lower(m.name) == needle || to_lower(m.path).find(needle) != std::string::npos) {
        scan_start = m.base_address;
        scan_end = m.base_address + m.size;
        found = true;
        break;
      }
    }
    if (!found) {
      return Error::not_found("Module '" + std::string(module_filter) + "' not found");
    }
  }

  std::vector<PatternMatch> results;
  constexpr size_t kChunkSize = 2 * 1024 * 1024;
  const size_t overlap = parsed.value().size() > 1 ? parsed.value().size() - 1 : 0;

  uint64_t addr = scan_start;
  MEMORY_BASIC_INFORMATION mbi{};
  while (addr < scan_end && results.size() < max_results &&
         VirtualQueryEx(impl_->handle.get(), reinterpret_cast<LPCVOID>(addr),
                        &mbi, sizeof(mbi)) == sizeof(mbi)) {
    const uint64_t region_base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
    const uint64_t region_size = static_cast<uint64_t>(mbi.RegionSize);
    const uint64_t next_addr = region_base + region_size;

    if (mbi.State == MEM_COMMIT && is_readable_protect(mbi.Protect)) {
      const uint64_t clamped_start = std::max(region_base, scan_start);
      const uint64_t clamped_end = std::min(next_addr, scan_end);
      uint64_t cursor = clamped_start;
      while (cursor < clamped_end && results.size() < max_results) {
        const size_t to_read =
            static_cast<size_t>(std::min<uint64_t>(kChunkSize, clamped_end - cursor));
        auto chunk = read_bytes(cursor, to_read);
        if (!chunk) break;

        const size_t remaining = max_results - results.size();
        auto hits = scan_buffer_pattern(chunk.value(), parsed.value(), remaining);
        for (size_t hit_off : hits) {
          const uint64_t abs_addr = cursor + hit_off;
          PatternMatch pm;
          pm.address = abs_addr;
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
        cursor += (to_read - overlap);
      }
    }

    if (next_addr <= addr) break;
    addr = next_addr;
  }

  return results;
}

Result<std::vector<StackFrame>> ProcessBackend::capture_crash_stack(
    std::optional<uint32_t> pid_opt,
    std::span<const uint64_t> explicit_addresses) {
  std::lock_guard<std::mutex> lock(g_dbghelp_mutex);

  const uint32_t target_pid =
      pid_opt.value_or(is_attached() ? attached_pid() : static_cast<uint32_t>(GetCurrentProcessId()));

  UniqueHandle owned_proc;
  HANDLE hproc = nullptr;
  if (target_pid == static_cast<uint32_t>(GetCurrentProcessId())) {
    hproc = GetCurrentProcess();
  } else if (is_attached() && target_pid == attached_pid()) {
    hproc = impl_->handle.get();
  } else {
    owned_proc.reset(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, target_pid));
    if (!owned_proc.valid()) {
      return Error::permission_denied(
          "Cannot open PID " + std::to_string(target_pid) + " for stack resolution",
          win32_error_text(GetLastError()));
    }
    hproc = owned_proc.get();
  }

  SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
  const BOOL sym_ok = SymInitialize(hproc, nullptr, TRUE);

  std::vector<uint64_t> addrs(explicit_addresses.begin(), explicit_addresses.end());
  if (addrs.empty()) {
    if (target_pid == static_cast<uint32_t>(GetCurrentProcessId())) {
      std::array<void*, 32> raw{};
      USHORT count = RtlCaptureStackBackTrace(0, static_cast<ULONG>(raw.size()), raw.data(), nullptr);
      for (USHORT i = 0; i < count; ++i) {
        addrs.push_back(reinterpret_cast<uint64_t>(raw[i]));
      }
    } else {
      UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
      if (snap.valid()) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(snap.get(), &te)) {
          do {
            if (te.th32OwnerProcessID == target_pid) {
              UniqueHandle hthread(OpenThread(
                  THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                  FALSE, te.th32ThreadID));
              if (hthread.valid()) {
                if (SuspendThread(hthread.get()) != static_cast<DWORD>(-1)) {
                  CONTEXT ctx{};
                  ctx.ContextFlags = CONTEXT_FULL;
                  if (GetThreadContext(hthread.get(), &ctx)) {
                    STACKFRAME64 sf{};
                    DWORD machine_type = 0;
#if defined(_M_X64)
                    machine_type = IMAGE_FILE_MACHINE_AMD64;
                    sf.AddrPC.Offset = ctx.Rip;
                    sf.AddrFrame.Offset = ctx.Rbp;
                    sf.AddrStack.Offset = ctx.Rsp;
#elif defined(_M_ARM64)
                    machine_type = IMAGE_FILE_MACHINE_ARM64;
                    sf.AddrPC.Offset = ctx.Pc;
                    sf.AddrFrame.Offset = ctx.Fp;
                    sf.AddrStack.Offset = ctx.Sp;
#else
                    machine_type = IMAGE_FILE_MACHINE_I386;
                    sf.AddrPC.Offset = ctx.Eip;
                    sf.AddrFrame.Offset = ctx.Ebp;
                    sf.AddrStack.Offset = ctx.Esp;
#endif
                    sf.AddrPC.Mode = AddrModeFlat;
                    sf.AddrFrame.Mode = AddrModeFlat;
                    sf.AddrStack.Mode = AddrModeFlat;

                    for (int depth = 0; depth < 32; ++depth) {
                      if (!StackWalk64(machine_type, hproc, hthread.get(), &sf, &ctx, nullptr,
                                       SymFunctionTableAccess64, SymGetModuleBase64, nullptr)) {
                        break;
                      }
                      if (sf.AddrPC.Offset == 0) break;
                      addrs.push_back(sf.AddrPC.Offset);
                    }
                  }
                  ResumeThread(hthread.get());
                }
              }
              break;
            }
          } while (Thread32Next(snap.get(), &te));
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

    if (sym_ok) {
      IMAGEHLP_MODULE64 mod_info{};
      mod_info.SizeOfStruct = sizeof(mod_info);
      if (SymGetModuleInfo64(hproc, f.address, &mod_info)) {
        f.module_name = mod_info.ModuleName;
      }

      alignas(SYMBOL_INFO) char sym_buf[sizeof(SYMBOL_INFO) + MAX_SYM_NAME] = {};
      auto* sym = reinterpret_cast<SYMBOL_INFO*>(sym_buf);
      sym->SizeOfStruct = sizeof(SYMBOL_INFO);
      sym->MaxNameLen = MAX_SYM_NAME;
      DWORD64 disp64 = 0;
      if (SymFromAddr(hproc, f.address, &disp64, sym)) {
        f.symbol_name = sym->Name;
        f.symbol_offset = disp64;
      }

      IMAGEHLP_LINE64 line_info{};
      line_info.SizeOfStruct = sizeof(line_info);
      DWORD disp32 = 0;
      if (SymGetLineFromAddr64(hproc, f.address, &disp32, &line_info)) {
        f.source_file = line_info.FileName ? line_info.FileName : "";
        f.line_number = line_info.LineNumber;
      }
    }

    if (f.symbol_name.empty()) {
      f.symbol_name = "<unresolved>";
    }
    frames.push_back(std::move(f));
  }

  if (sym_ok) {
    SymCleanup(hproc);
  }
  return frames;
}

}  // namespace ndbg

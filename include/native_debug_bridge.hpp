#pragma once

// native_debug_bridge.hpp — Single-header C++20 lock-free Shared Memory SDK
// Drop into any C/C++ game engine or native runtime to stream frame times,
// entity counts, live CVars, telemetry samples, and crash stacks to
// native-debug-mcp with < 0.01 ms per-frame overhead.
//
// License: MIT (Copyright (c) 2026 LukasX)

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <cerrno>
  #include <fcntl.h>
  #include <sys/mman.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

namespace ndbg {

inline constexpr uint32_t kBridgeMagic = 0x4E444247u;  // "NDBG"
inline constexpr uint32_t kBridgeVersion = 1u;
inline constexpr size_t kMaxCvars = 64;
inline constexpr size_t kRingCapacity = 256;
inline constexpr size_t kMaxCrashFrames = 32;

enum class CVarType : uint32_t {
  Empty = 0,
  Float = 1,
  Int32 = 2,
  Double = 3,
  Vec3 = 4,
  Bool = 5,
};

struct alignas(8) CVarEntry {
  char name[48];
  uint32_t type;      // CVarType
  uint32_t flags;
  double values[3];   // scalar in values[0], vec3 in values[0..2]
  uint64_t address;   // optional live process address of the backing variable
};

struct alignas(8) TelemetrySample {
  uint64_t frame_index;
  double frame_time_ms;
  double cpu_time_ms;
  uint32_t entity_count;
  uint32_t draw_calls;
  char tag[32];
};

struct alignas(8) CrashRecord {
  std::atomic<uint32_t> has_crash;
  uint32_t signal_or_code;
  uint64_t timestamp_ms;
  char message[128];
  uint32_t frame_count;
  uint32_t reserved;
  uint64_t frame_addresses[kMaxCrashFrames];
};

struct alignas(64) SharedTelemetryBlock {
  uint32_t magic;
  uint32_t version;
  uint32_t pid;
  uint32_t reserved0;
  char engine_name[64];

  std::atomic<uint64_t> write_seq;       // monotonic counter bumped per publish
  std::atomic<uint64_t> sample_write_idx;
  std::atomic<uint64_t> sample_read_idx;

  std::atomic<uint64_t> frame_count;
  std::atomic<uint64_t> last_frame_time_us;
  std::atomic<uint32_t> entity_count;
  std::atomic<uint32_t> draw_calls;

  std::atomic<uint32_t> cvar_count;
  uint32_t reserved1;
  CVarEntry cvars[kMaxCvars];

  TelemetrySample samples[kRingCapacity];
  CrashRecord crash;
};

struct CVarSnapshot {
  std::string name;
  CVarType type = CVarType::Empty;
  double v0 = 0.0;
  double v1 = 0.0;
  double v2 = 0.0;
  uint64_t address = 0;
};

struct TelemetrySnapshot {
  uint32_t pid = 0;
  uint32_t version = 0;
  std::string engine_name;
  uint64_t write_seq = 0;
  uint64_t frame_count = 0;
  double last_frame_time_ms = 0.0;
  uint32_t entity_count = 0;
  uint32_t draw_calls = 0;
  std::vector<CVarSnapshot> cvars;
  std::vector<TelemetrySample> recent_samples;
  bool has_crash = false;
  uint32_t crash_code = 0;
  std::string crash_message;
  std::vector<uint64_t> crash_addresses;
};

class NativeDebugBridge {
 public:
  NativeDebugBridge() = default;

  ~NativeDebugBridge() { close(); }

  NativeDebugBridge(const NativeDebugBridge&) = delete;
  NativeDebugBridge& operator=(const NativeDebugBridge&) = delete;

  NativeDebugBridge(NativeDebugBridge&& other) noexcept {
    move_from(std::move(other));
  }

  NativeDebugBridge& operator=(NativeDebugBridge&& other) noexcept {
    if (this != &other) {
      close();
      move_from(std::move(other));
    }
    return *this;
  }

  // Writer API: call once at engine startup.
  bool create(std::string_view channel_name, std::string_view engine_name) {
    close();
    channel_name_ = sanitize_channel(channel_name);
    is_owner_ = true;

#if defined(_WIN32)
    std::string win_name = "Local\\ndbg_" + channel_name_;
    HANDLE h = CreateFileMappingA(
        INVALID_HANDLE_VALUE,
        nullptr,
        PAGE_READWRITE,
        0,
        static_cast<DWORD>(sizeof(SharedTelemetryBlock)),
        win_name.c_str());
    if (!h) {
      last_error_ = "CreateFileMappingA failed (" + std::to_string(GetLastError()) + ")";
      return false;
    }
    void* mem = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedTelemetryBlock));
    if (!mem) {
      last_error_ = "MapViewOfFile failed (" + std::to_string(GetLastError()) + ")";
      CloseHandle(h);
      return false;
    }
    mapping_handle_ = h;
    block_ = static_cast<SharedTelemetryBlock*>(mem);
#else
    shm_path_ = "/ndbg_" + channel_name_;
    int fd = shm_open(shm_path_.c_str(), O_CREAT | O_RDWR, 0666);
    if (fd < 0) {
      last_error_ = "shm_open(create) failed: " + std::string(std::strerror(errno));
      return false;
    }
    if (ftruncate(fd, static_cast<off_t>(sizeof(SharedTelemetryBlock))) != 0) {
      last_error_ = "ftruncate failed: " + std::string(std::strerror(errno));
      ::close(fd);
      shm_unlink(shm_path_.c_str());
      return false;
    }
    void* mem = mmap(nullptr, sizeof(SharedTelemetryBlock), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ::close(fd);
    if (mem == MAP_FAILED) {
      last_error_ = "mmap failed: " + std::string(std::strerror(errno));
      shm_unlink(shm_path_.c_str());
      return false;
    }
    block_ = static_cast<SharedTelemetryBlock*>(mem);
#endif

    std::memset(static_cast<void*>(block_), 0, sizeof(SharedTelemetryBlock));
    block_->magic = kBridgeMagic;
    block_->version = kBridgeVersion;
#if defined(_WIN32)
    block_->pid = static_cast<uint32_t>(GetCurrentProcessId());
#else
    block_->pid = static_cast<uint32_t>(getpid());
#endif
    copy_str(block_->engine_name, sizeof(block_->engine_name), engine_name);
    block_->write_seq.store(1, std::memory_order_release);
    return true;
  }

  // Reader API: called by native-debug-mcp to attach to an existing channel.
  bool open_readonly(std::string_view channel_name) {
    close();
    channel_name_ = sanitize_channel(channel_name);
    is_owner_ = false;

#if defined(_WIN32)
    std::string win_name = "Local\\ndbg_" + channel_name_;
    HANDLE h = OpenFileMappingA(FILE_MAP_READ, FALSE, win_name.c_str());
    if (!h) {
      last_error_ = "OpenFileMappingA failed for channel '" + channel_name_ +
                    "' (" + std::to_string(GetLastError()) + ")";
      return false;
    }
    void* mem = MapViewOfFile(h, FILE_MAP_READ, 0, 0, sizeof(SharedTelemetryBlock));
    if (!mem) {
      last_error_ = "MapViewOfFile(read) failed (" + std::to_string(GetLastError()) + ")";
      CloseHandle(h);
      return false;
    }
    mapping_handle_ = h;
    block_ = static_cast<SharedTelemetryBlock*>(mem);
#else
    shm_path_ = "/ndbg_" + channel_name_;
    int fd = shm_open(shm_path_.c_str(), O_RDONLY, 0);
    if (fd < 0) {
      last_error_ = "shm_open(read) failed for '" + shm_path_ + "': " + std::strerror(errno);
      return false;
    }
    void* mem = mmap(nullptr, sizeof(SharedTelemetryBlock), PROT_READ, MAP_SHARED, fd, 0);
    ::close(fd);
    if (mem == MAP_FAILED) {
      last_error_ = "mmap(read) failed: " + std::string(std::strerror(errno));
      return false;
    }
    block_ = static_cast<SharedTelemetryBlock*>(mem);
#endif

    if (block_->magic != kBridgeMagic || block_->version != kBridgeVersion) {
      last_error_ = "Invalid telemetry block header (magic/version mismatch)";
      close();
      return false;
    }
    return true;
  }

  void close() {
    if (block_) {
#if defined(_WIN32)
      UnmapViewOfFile(block_);
      if (mapping_handle_) {
        CloseHandle(mapping_handle_);
        mapping_handle_ = nullptr;
      }
#else
      munmap(block_, sizeof(SharedTelemetryBlock));
      if (is_owner_ && !shm_path_.empty()) {
        shm_unlink(shm_path_.c_str());
      }
#endif
      block_ = nullptr;
    }
    is_owner_ = false;
  }

  [[nodiscard]] bool is_open() const noexcept { return block_ != nullptr; }
  [[nodiscard]] const std::string& last_error() const noexcept { return last_error_; }

  // Writer: record one frame sample (< 0.01 ms, lock-free).
  void publish_frame(uint64_t frame_index,
                     double frame_time_ms,
                     double cpu_time_ms,
                     uint32_t entity_count,
                     uint32_t draw_calls,
                     std::string_view tag = {}) {
    if (!block_ || !is_owner_) return;
    const uint64_t idx = block_->sample_write_idx.load(std::memory_order_relaxed);
    TelemetrySample& slot = block_->samples[idx % kRingCapacity];
    slot.frame_index = frame_index;
    slot.frame_time_ms = frame_time_ms;
    slot.cpu_time_ms = cpu_time_ms;
    slot.entity_count = entity_count;
    slot.draw_calls = draw_calls;
    copy_str(slot.tag, sizeof(slot.tag), tag);

    block_->frame_count.store(frame_index, std::memory_order_relaxed);
    block_->last_frame_time_us.store(
        static_cast<uint64_t>(frame_time_ms * 1000.0), std::memory_order_relaxed);
    block_->entity_count.store(entity_count, std::memory_order_relaxed);
    block_->draw_calls.store(draw_calls, std::memory_order_relaxed);
    block_->sample_write_idx.store(idx + 1, std::memory_order_release);
    block_->write_seq.fetch_add(1, std::memory_order_release);
  }

  // Writer: register or update a named CVar.
  void set_cvar_float(std::string_view name, float value, uint64_t address = 0) {
    upsert_cvar(name, CVarType::Float, static_cast<double>(value), 0.0, 0.0, address);
  }

  void set_cvar_int32(std::string_view name, int32_t value, uint64_t address = 0) {
    upsert_cvar(name, CVarType::Int32, static_cast<double>(value), 0.0, 0.0, address);
  }

  void set_cvar_double(std::string_view name, double value, uint64_t address = 0) {
    upsert_cvar(name, CVarType::Double, value, 0.0, 0.0, address);
  }

  void set_cvar_vec3(std::string_view name, float x, float y, float z, uint64_t address = 0) {
    upsert_cvar(name, CVarType::Vec3, x, y, z, address);
  }

  void set_cvar_bool(std::string_view name, bool value, uint64_t address = 0) {
    upsert_cvar(name, CVarType::Bool, value ? 1.0 : 0.0, 0.0, 0.0, address);
  }

  // Writer: publish a crash stack into shared memory for AI post-mortem analysis.
  void record_crash(uint32_t signal_or_code,
                    std::string_view message,
                    const uint64_t* frames,
                    size_t frame_count) {
    if (!block_ || !is_owner_) return;
    const size_t count = std::min(frame_count, kMaxCrashFrames);
    block_->crash.signal_or_code = signal_or_code;
    block_->crash.frame_count = static_cast<uint32_t>(count);
    copy_str(block_->crash.message, sizeof(block_->crash.message), message);
    for (size_t i = 0; i < count; ++i) {
      block_->crash.frame_addresses[i] = frames[i];
    }
    block_->crash.has_crash.store(1u, std::memory_order_release);
    block_->write_seq.fetch_add(1, std::memory_order_release);
  }

  // Reader: lock-free snapshot of current telemetry, CVars, and recent samples.
  [[nodiscard]] TelemetrySnapshot read_snapshot(size_t max_samples = 32) const {
    TelemetrySnapshot snap;
    if (!block_) return snap;

    snap.write_seq = block_->write_seq.load(std::memory_order_acquire);
    snap.pid = block_->pid;
    snap.version = block_->version;
    snap.engine_name = bounded_str(block_->engine_name, sizeof(block_->engine_name));
    snap.frame_count = block_->frame_count.load(std::memory_order_acquire);
    snap.last_frame_time_ms =
        static_cast<double>(block_->last_frame_time_us.load(std::memory_order_acquire)) / 1000.0;
    snap.entity_count = block_->entity_count.load(std::memory_order_acquire);
    snap.draw_calls = block_->draw_calls.load(std::memory_order_acquire);

    const uint32_t ccount =
        std::min<uint32_t>(block_->cvar_count.load(std::memory_order_acquire),
                           static_cast<uint32_t>(kMaxCvars));
    snap.cvars.reserve(ccount);
    for (uint32_t i = 0; i < ccount; ++i) {
      const CVarEntry& e = block_->cvars[i];
      if (e.type == static_cast<uint32_t>(CVarType::Empty)) continue;
      CVarSnapshot cs;
      cs.name = bounded_str(e.name, sizeof(e.name));
      cs.type = static_cast<CVarType>(e.type);
      cs.v0 = e.values[0];
      cs.v1 = e.values[1];
      cs.v2 = e.values[2];
      cs.address = e.address;
      snap.cvars.push_back(std::move(cs));
    }

    const uint64_t total_written = block_->sample_write_idx.load(std::memory_order_acquire);
    const size_t available = static_cast<size_t>(std::min<uint64_t>(total_written, kRingCapacity));
    const size_t to_read = std::min(available, max_samples);
    snap.recent_samples.reserve(to_read);
    const uint64_t start = total_written - to_read;
    for (size_t i = 0; i < to_read; ++i) {
      snap.recent_samples.push_back(block_->samples[(start + i) % kRingCapacity]);
    }

    if (block_->crash.has_crash.load(std::memory_order_acquire) != 0u) {
      snap.has_crash = true;
      snap.crash_code = block_->crash.signal_or_code;
      snap.crash_message = bounded_str(block_->crash.message, sizeof(block_->crash.message));
      const uint32_t fc = std::min<uint32_t>(block_->crash.frame_count,
                                             static_cast<uint32_t>(kMaxCrashFrames));
      snap.crash_addresses.reserve(fc);
      for (uint32_t i = 0; i < fc; ++i) {
        snap.crash_addresses.push_back(block_->crash.frame_addresses[i]);
      }
    }

    return snap;
  }

 private:
  void upsert_cvar(std::string_view name,
                   CVarType type,
                   double v0,
                   double v1,
                   double v2,
                   uint64_t address) {
    if (!block_ || !is_owner_) return;
    uint32_t count = block_->cvar_count.load(std::memory_order_relaxed);
    for (uint32_t i = 0; i < count && i < kMaxCvars; ++i) {
      if (bounded_str(block_->cvars[i].name, sizeof(block_->cvars[i].name)) == name) {
        block_->cvars[i].type = static_cast<uint32_t>(type);
        block_->cvars[i].values[0] = v0;
        block_->cvars[i].values[1] = v1;
        block_->cvars[i].values[2] = v2;
        if (address != 0) block_->cvars[i].address = address;
        block_->write_seq.fetch_add(1, std::memory_order_release);
        return;
      }
    }
    if (count >= kMaxCvars) return;
    CVarEntry& slot = block_->cvars[count];
    copy_str(slot.name, sizeof(slot.name), name);
    slot.type = static_cast<uint32_t>(type);
    slot.flags = 0;
    slot.values[0] = v0;
    slot.values[1] = v1;
    slot.values[2] = v2;
    slot.address = address;
    block_->cvar_count.store(count + 1, std::memory_order_release);
    block_->write_seq.fetch_add(1, std::memory_order_release);
  }

  static std::string sanitize_channel(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (char c : raw) {
      if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == '_' || c == '-') {
        out.push_back(c);
      } else {
        out.push_back('_');
      }
    }
    if (out.empty()) out = "default";
    return out;
  }

  static void copy_str(char* dst, size_t dst_size, std::string_view src) {
    if (dst_size == 0) return;
    const size_t n = std::min(src.size(), dst_size - 1);
    if (n > 0) std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
  }

  static std::string bounded_str(const char* src, size_t max_len) {
    size_t len = 0;
    while (len < max_len && src[len] != '\0') ++len;
    return std::string(src, len);
  }

  void move_from(NativeDebugBridge&& other) noexcept {
    block_ = other.block_;
    is_owner_ = other.is_owner_;
    channel_name_ = std::move(other.channel_name_);
    last_error_ = std::move(other.last_error_);
#if defined(_WIN32)
    mapping_handle_ = other.mapping_handle_;
    other.mapping_handle_ = nullptr;
#else
    shm_path_ = std::move(other.shm_path_);
#endif
    other.block_ = nullptr;
    other.is_owner_ = false;
  }

  SharedTelemetryBlock* block_ = nullptr;
  bool is_owner_ = false;
  std::string channel_name_;
  std::string last_error_;
#if defined(_WIN32)
  HANDLE mapping_handle_ = nullptr;
#else
  std::string shm_path_;
#endif
};

}  // namespace ndbg

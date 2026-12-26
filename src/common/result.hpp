#pragma once

#include <cstdint>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

namespace ndbg {

struct Error {
  int code = -32000;
  std::string message;
  std::string details;

  static Error invalid_argument(std::string msg, std::string det = {}) {
    return Error{-32602, std::move(msg), std::move(det)};
  }

  static Error permission_denied(std::string msg, std::string det = {}) {
    return Error{-32001, std::move(msg), std::move(det)};
  }

  static Error not_found(std::string msg, std::string det = {}) {
    return Error{-32002, std::move(msg), std::move(det)};
  }

  static Error io_error(std::string msg, std::string det = {}) {
    return Error{-32003, std::move(msg), std::move(det)};
  }

  static Error internal(std::string msg, std::string det = {}) {
    return Error{-32603, std::move(msg), std::move(det)};
  }
};

template <typename T>
class Result {
 public:
  Result(T value) : value_(std::move(value)) {}
  Result(Error error) : error_(std::move(error)) {}

  [[nodiscard]] bool ok() const noexcept { return value_.has_value(); }
  explicit operator bool() const noexcept { return ok(); }

  [[nodiscard]] const T& value() const& { return *value_; }
  [[nodiscard]] T& value() & { return *value_; }
  [[nodiscard]] T&& value() && { return std::move(*value_); }

  [[nodiscard]] const Error& error() const& { return *error_; }

 private:
  std::optional<T> value_;
  std::optional<Error> error_;
};

template <>
class Result<void> {
 public:
  Result() = default;
  Result(Error error) : error_(std::move(error)) {}

  [[nodiscard]] bool ok() const noexcept { return !error_.has_value(); }
  explicit operator bool() const noexcept { return ok(); }
  [[nodiscard]] const Error& error() const& { return *error_; }

  static Result<void> success() { return Result<void>{}; }

 private:
  std::optional<Error> error_;
};

inline std::string to_hex(uint64_t value) {
  std::ostringstream oss;
  oss << "0x" << std::hex << std::uppercase << value;
  return oss.str();
}

inline Result<uint64_t> parse_hex_or_dec(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) {
    text.remove_suffix(1);
  }
  if (text.empty()) {
    return Error::invalid_argument("Empty address string");
  }
  int base = 10;
  std::string s(text);
  if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    base = 16;
  }
  try {
    size_t idx = 0;
    uint64_t val = std::stoull(s, &idx, base);
    if (idx != s.size()) {
      return Error::invalid_argument("Invalid address format: " + s);
    }
    return val;
  } catch (const std::exception& ex) {
    return Error::invalid_argument("Failed to parse address: " + s, ex.what());
  }
}

}  // namespace ndbg

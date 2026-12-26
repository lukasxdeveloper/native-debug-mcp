#include "platform/memory.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace ndbg {

namespace {

int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

}  // namespace

Result<std::vector<PatternByte>> parse_aob_pattern(std::string_view pattern_str) {
  std::vector<PatternByte> out;
  std::istringstream iss{std::string(pattern_str)};
  std::string token;
  while (iss >> token) {
    if (token == "?" || token == "??" || token == "*") {
      out.push_back(PatternByte{0, true});
      continue;
    }
    if (token.size() == 4 && token[0] == '0' && (token[1] == 'x' || token[1] == 'X')) {
      token = token.substr(2);
    }
    if (token.size() != 2) {
      return Error::invalid_argument("Invalid AOB pattern token: '" + token +
                                     "' (expected 2-digit hex byte or wildcard)");
    }
    int hi = hex_nibble(token[0]);
    int lo = hex_nibble(token[1]);
    if (hi < 0 || lo < 0) {
      return Error::invalid_argument("Invalid hex byte in AOB pattern: '" + token + "'");
    }
    out.push_back(PatternByte{static_cast<uint8_t>((hi << 4) | lo), false});
  }

  if (out.empty()) {
    return Error::invalid_argument("AOB pattern cannot be empty");
  }
  bool any_concrete = std::any_of(out.begin(), out.end(),
                                  [](const PatternByte& b) { return !b.wildcard; });
  if (!any_concrete) {
    return Error::invalid_argument("AOB pattern must contain at least one non-wildcard byte");
  }
  return out;
}

std::vector<size_t> scan_buffer_pattern(std::span<const uint8_t> buffer,
                                        std::span<const PatternByte> pattern,
                                        size_t max_results) {
  std::vector<size_t> matches;
  if (pattern.empty() || buffer.size() < pattern.size() || max_results == 0) {
    return matches;
  }

  // Anchor on first non-wildcard byte for fast outer loop.
  size_t anchor_idx = 0;
  while (anchor_idx < pattern.size() && pattern[anchor_idx].wildcard) {
    ++anchor_idx;
  }
  const uint8_t anchor_val = pattern[anchor_idx].value;
  const size_t limit = buffer.size() - pattern.size();

  for (size_t i = 0; i <= limit; ++i) {
    if (buffer[i + anchor_idx] != anchor_val) {
      continue;
    }
    bool ok = true;
    for (size_t j = 0; j < pattern.size(); ++j) {
      if (!pattern[j].wildcard && buffer[i + j] != pattern[j].value) {
        ok = false;
        break;
      }
    }
    if (ok) {
      matches.push_back(i);
      if (matches.size() >= max_results) {
        break;
      }
    }
  }
  return matches;
}

}  // namespace ndbg

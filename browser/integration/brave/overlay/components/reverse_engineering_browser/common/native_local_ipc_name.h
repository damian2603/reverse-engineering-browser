// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LOCAL_IPC_NAME_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LOCAL_IPC_NAME_H_

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace reb {

// The Windows named-pipe derivation, shared verbatim with
// PipeNameForPath in src/transport/local_ipc.cpp: FNV-1a 64 over the
// UTF-16 code units of the absolute --socket path, ASCII lower-cased and
// '/' normalized to '\\'. A path already of the form \\.\pipe\NAME is used
// as given. The caller absolutizes; this header is platform-neutral so
// tests/native_local_ipc_name_test.cpp pins the vectors off Windows too.
// Identical absolute --socket strings on both sides are the contract;
// aliases (8.3, junctions, \\?\) hash differently and fail closed.
inline std::uint64_t NativeLocalIpcHashCanonicalPath(const std::u16string_view path) noexcept {
  std::uint64_t hash = 14695981039346656037ULL;
  for (char16_t character : path) {
    if (character >= u'A' && character <= u'Z') {
      character = static_cast<char16_t>(character - u'A' + u'a');
    }
    if (character == u'/') {
      character = u'\\';
    }
    hash ^= static_cast<std::uint64_t>(character);
    hash *= 1099511628211ULL;
  }
  return hash;
}

inline bool NativeLocalIpcIsPipePath(const std::u16string_view path) noexcept {
  constexpr std::u16string_view kPipePrefix = u"\\\\.\\pipe\\";
  if (path.size() <= kPipePrefix.size()) {
    return false;
  }
  for (std::size_t index = 0; index < kPipePrefix.size(); ++index) {
    char16_t character = path[index];
    if (character >= u'A' && character <= u'Z') {
      character = static_cast<char16_t>(character - u'A' + u'a');
    }
    if (character != kPipePrefix[index]) {
      return false;
    }
  }
  return true;
}

// `absolute_path` must already be absolute (or a \\.\pipe\ path, returned
// unchanged). Mirrors PipeNameForPath's sanitized base name + hash suffix.
inline std::u16string NativeLocalIpcPipeNameForAbsolutePath(
    const std::u16string_view absolute_path) {
  if (NativeLocalIpcIsPipePath(absolute_path)) {
    return std::u16string(absolute_path);
  }
  const std::size_t separator = absolute_path.find_last_of(u"\\/");
  const std::u16string_view base = separator == std::u16string_view::npos
                                       ? absolute_path
                                       : absolute_path.substr(separator + 1);
  std::u16string sanitized;
  for (const char16_t character : base) {
    const bool keep = (character >= u'a' && character <= u'z') ||
                      (character >= u'A' && character <= u'Z') ||
                      (character >= u'0' && character <= u'9') || character == u'.' ||
                      character == u'-' || character == u'_';
    sanitized.push_back(keep ? character : u'-');
    if (sanitized.size() >= 32) {
      break;
    }
  }
  if (sanitized.empty()) {
    sanitized = u"endpoint";
  }
  constexpr std::array<char16_t, 16> kHex = {u'0', u'1', u'2', u'3', u'4', u'5', u'6', u'7',
                                             u'8', u'9', u'a', u'b', u'c', u'd', u'e', u'f'};
  const std::uint64_t hash = NativeLocalIpcHashCanonicalPath(absolute_path);
  std::u16string name = u"\\\\.\\pipe\\reb-" + sanitized + u"-";
  for (int shift = 60; shift >= 0; shift -= 4) {
    name.push_back(kHex[(hash >> static_cast<unsigned>(shift)) & 0x0fU]);
  }
  return name;
}

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LOCAL_IPC_NAME_H_

#ifndef REB_SERVICES_STOP_RECORD_HPP_
#define REB_SERVICES_STOP_RECORD_HPP_

#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#else
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <span>

#include "reb/evidence_guard.hpp"

namespace reb::services {

// How far a sync got.
enum class SyncLevel : std::uint8_t {
  kFailed,
  // fsync: the data left the kernel. On macOS the drive may still hold it in its
  // cache.
  kFsync,
  // F_FULLFSYNC: the drive was asked to write it.
  kFull,
};

// Flushes `descriptor` to the medium. fsync alone leaves the data in the
// drive's cache on macOS, where only F_FULLFSYNC asks the drive to write it, at
// a cost of milliseconds to seconds. `full` is for the end of a session, once;
// the periodic sync during capture uses fsync. A volume or platform without
// F_FULLFSYNC still takes fsync, and the result says which one happened.
[[nodiscard]] inline SyncLevel DurableSync(const EvidenceNativeHandle descriptor,
                                            const bool full) noexcept {
#if defined(_WIN32)
  static_cast<void>(full);
  if (descriptor == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return SyncLevel::kFailed;
  }
  if (!FlushFileBuffers(descriptor)) {
    errno = EIO;
    return SyncLevel::kFailed;
  }
  // FlushFileBuffers is the documented per-file flush on Windows. The
  // backend publishes new names with MOVEFILE_WRITE_THROUGH; there is no
  // documented, unprivileged directory-handle flush equivalent.
  return SyncLevel::kFsync;
#else
  if (descriptor < 0) {
    return SyncLevel::kFailed;
  }
#if defined(F_FULLFSYNC)
  if (full && fcntl(descriptor, F_FULLFSYNC) == 0) {
    return SyncLevel::kFull;
  }
#endif
  static_cast<void>(full);
  return fsync(descriptor) == 0 ? SyncLevel::kFsync : SyncLevel::kFailed;
#endif
}

// Builds one JSON object a field at a time. Strings are escaped; the callers
// pass fixed vocabulary and a bounded detail, never a path, token or captured
// value.
class JsonObject final {
 public:
  JsonObject() { text_.push_back('{'); }

  JsonObject& String(const std::string_view key, const std::string_view value) {
    Key(key);
    Quote(value);
    return *this;
  }
  JsonObject& Number(const std::string_view key, const std::uint64_t value) {
    Key(key);
    text_ += std::to_string(value);
    return *this;
  }
  JsonObject& Bool(const std::string_view key, const bool value) {
    Key(key);
    text_ += value ? "true" : "false";
    return *this;
  }
  JsonObject& Null(const std::string_view key) {
    Key(key);
    text_ += "null";
    return *this;
  }
  // `object` must be a finished JsonObject text.
  JsonObject& Raw(const std::string_view key, const std::string_view object) {
    Key(key);
    text_.append(object);
    return *this;
  }
  [[nodiscard]] std::string Finish() const { return text_ + "}"; }

 private:
  void Key(const std::string_view key) {
    if (text_.size() > 1) {
      text_.push_back(',');
    }
    Quote(key);
    text_.push_back(':');
  }
  void Quote(const std::string_view value) {
    text_.push_back('"');
    for (const char character : value) {
      const auto byte = static_cast<unsigned char>(character);
      if (character == '"' || character == '\\') {
        text_.push_back('\\');
        text_.push_back(character);
      } else if (byte < 0x20 || byte >= 0x7f) {
        // Anything that is not printable ASCII is replaced, so a detail never
        // carries bytes a reader would have to trust.
        text_.push_back('?');
      } else {
        text_.push_back(character);
      }
    }
    text_.push_back('"');
  }

  std::string text_;
};

// The one small file a service rewrites in place as its last act.
//
// A service that fails because the disk is full cannot create a file to say
// so. This one is created and filled when the service starts, so its blocks
// exist, and the final record overwrites them: an overwrite of allocated
// blocks needs no new space, which is checked on a full APFS volume by
// tools/check-capture-completeness.py. The file is a fixed kSize bytes of one
// JSON object padded with spaces and a final newline, so a reader never sees
// a file whose length changed and a write that tore is not valid JSON.
//
// It is written through a descriptor opened relative to the pinned directory
// that holds the service's evidence guard, with the guard's rules: a regular
// file the current user owns, no link, no write bit for the group or others.
class StopRecordFile final {
 public:
  static constexpr std::size_t kSize = 4096;

  StopRecordFile() = default;
  StopRecordFile(const StopRecordFile&) = delete;
  StopRecordFile& operator=(const StopRecordFile&) = delete;

  [[nodiscard]] bool Open(const EvidenceNativeHandle directory,
                          const std::string& name,
                          const std::string& running) {
    if (IsOpen()) {
      return false;
    }
    file_.Open(EvidenceGuard::OpenFile(directory, name, EvidenceOpenMode::kWriteCreate), true);
    if (!file_ || !file_.Truncate(kSize) || !Write(running) ||
        DurableSync(file_.Descriptor(), false) == SyncLevel::kFailed) {
      file_.close();
      return false;
    }
    return SyncEvidenceDirectory(directory);
  }

  [[nodiscard]] bool Finish(const std::string& record, const bool full) noexcept {
    return IsOpen() && Write(record) &&
           DurableSync(file_.Descriptor(), full) != SyncLevel::kFailed;
  }

  [[nodiscard]] bool IsOpen() const noexcept {
    return file_.Descriptor() != kInvalidEvidenceHandle;
  }

  [[nodiscard]] static std::string ReadEarlier(const EvidenceNativeHandle directory,
                                               const std::string& name) {
    EvidenceFile file;
    file.Open(EvidenceGuard::OpenFile(directory, name, EvidenceOpenMode::kReadOnly), false);
    if (!file) {
      return {};
    }
    std::uint64_t file_size = 0;
    if (!file.Size(file_size)) {
      return {};
    }
    const std::size_t length =
        static_cast<std::size_t>(std::min<std::uint64_t>(file_size, kSize));
    std::string text(length, '\0');
    if (!file.ReadAt(std::as_writable_bytes(std::span(text)), 0)) {
      return {};
    }
    return text;
  }

  [[nodiscard]] static bool FindCount(const std::string_view record,
                                      const std::string_view group,
                                      const std::string_view key,
                                      std::uint64_t& value) {
    const std::string opening = "\"" + std::string(group) + "\":{";
    const std::size_t inside = record.find(opening);
    if (inside == std::string_view::npos) {
      return false;
    }
    const std::size_t closing = record.find('}', inside);
    const std::string_view body =
        record.substr(inside + opening.size(), closing == std::string_view::npos
                                                   ? std::string_view::npos
                                                   : closing - inside - opening.size());
    const std::string wanted = "\"" + std::string(key) + "\":";
    const std::size_t at = body.find(wanted);
    if (at == std::string_view::npos) {
      return false;
    }
    const std::string_view digits = body.substr(at + wanted.size());
    std::size_t used = 0;
    std::uint64_t parsed = 0;
    while (used < digits.size() && digits[used] >= '0' && digits[used] <= '9') {
      const std::uint64_t digit = static_cast<std::uint64_t>(digits[used] - '0');
      if (parsed > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
        parsed = std::numeric_limits<std::uint64_t>::max();
      } else {
        parsed = parsed * 10 + digit;
      }
      ++used;
    }
    if (used == 0) {
      return false;
    }
    value = parsed;
    return true;
  }

 private:
  [[nodiscard]] bool Write(const std::string& record) noexcept {
    if (record.size() >= kSize) {
      errno = EFBIG;
      return false;
    }
    std::array<std::byte, kSize> block{};
    block.fill(std::byte{' '});
    if (!record.empty()) {
      std::memcpy(block.data(), record.data(), record.size());
    }
    block[kSize - 1] = std::byte{'\n'};
    return file_.WriteAt(block, 0);
  }

  EvidenceFile file_;
};

}  // namespace reb::services

#endif  // REB_SERVICES_STOP_RECORD_HPP_

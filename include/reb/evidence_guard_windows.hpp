#ifndef REB_EVIDENCE_GUARD_WINDOWS_HPP_
#define REB_EVIDENCE_GUARD_WINDOWS_HPP_

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <span>
#include <streambuf>
#include <string>
#include <string_view>
#include <vector>

namespace reb {

using EvidenceNativeHandle = HANDLE;
inline EvidenceNativeHandle kInvalidEvidenceHandle = INVALID_HANDLE_VALUE;

enum class EvidenceOpenMode {
  kReadOnly,
  kReadWrite,
  kWriteCreate,
  kWriteCreateExclusive,
  kWriteAppend,
};

struct EvidenceFileInfo final {
  std::uint64_t size = 0;
  std::uint64_t link_count = 0;
};

// A cooperative per-store lock. The lock file is immutable, owned by the
// current user, protected by a current-user-only DACL, single-link and held
// with LockFileEx while the store is open.
class EvidenceGuard final {
 public:
  EvidenceGuard() noexcept = default;
  ~EvidenceGuard();
  EvidenceGuard(const EvidenceGuard&) = delete;
  EvidenceGuard& operator=(const EvidenceGuard&) = delete;

  [[nodiscard]] bool Acquire(const std::filesystem::path& root, const std::string& name) noexcept;
  [[nodiscard]] EvidenceNativeHandle Directory() const noexcept { return directory_; }

  [[nodiscard]] static bool SafeName(std::string_view name) noexcept;
  [[nodiscard]] static EvidenceNativeHandle OpenFile(EvidenceNativeHandle directory,
                                                     const std::string& name,
                                                     EvidenceOpenMode mode) noexcept;
  [[nodiscard]] static bool InspectFile(EvidenceNativeHandle directory,
                                        const std::string& name,
                                        EvidenceFileInfo& info) noexcept;
  [[nodiscard]] static bool RemoveFile(EvidenceNativeHandle directory,
                                       const std::string& name) noexcept;
  [[nodiscard]] static bool EnumerateFiles(EvidenceNativeHandle directory,
                                           std::vector<std::string>& names) noexcept;
  [[nodiscard]] static bool PublishFileNoReplace(EvidenceNativeHandle source_directory,
                                                 const std::string& source_name,
                                                 EvidenceNativeHandle target_directory,
                                                 const std::string& target_name) noexcept;
  [[nodiscard]] static bool AvailableBytes(EvidenceNativeHandle directory,
                                           std::uint64_t& available) noexcept;
  // POSIX uses fsync(directory). Windows has no documented, unprivileged
  // directory-fsync contract; file names created by this backend are published
  // using same-volume MOVEFILE_WRITE_THROUGH. This reports whether the volume
  // supports that publication strategy, not an fsync(dirfd) equivalent.
  [[nodiscard]] static bool SupportsDurableNamePublication(EvidenceNativeHandle directory) noexcept;

 private:
  HANDLE descriptor_ = INVALID_HANDLE_VALUE;
  HANDLE directory_ = INVALID_HANDLE_VALUE;
  OVERLAPPED lock_operation_{};
  bool locked_ = false;
};

class EvidenceFileBuffer final : public std::streambuf {
 public:
  EvidenceFileBuffer() = default;
  EvidenceFileBuffer(const EvidenceFileBuffer&) = delete;
  EvidenceFileBuffer& operator=(const EvidenceFileBuffer&) = delete;
  EvidenceFileBuffer(EvidenceFileBuffer&&) = delete;
  EvidenceFileBuffer& operator=(EvidenceFileBuffer&&) = delete;
  ~EvidenceFileBuffer() override;

  [[nodiscard]] bool Open(EvidenceNativeHandle handle, bool writing) noexcept;
  [[nodiscard]] bool Close() noexcept;
  [[nodiscard]] EvidenceNativeHandle Descriptor() const noexcept { return handle_; }
  [[nodiscard]] bool Failed() const noexcept { return failed_; }
  [[nodiscard]] int LastError() const noexcept { return last_error_; }

  [[nodiscard]] bool Truncate(std::uint64_t size) noexcept;
  [[nodiscard]] bool Size(std::uint64_t& size) const noexcept;
  [[nodiscard]] bool ReadAt(std::span<std::byte> output, std::uint64_t offset) const noexcept;
  [[nodiscard]] bool WriteAt(std::span<const std::byte> input, std::uint64_t offset) noexcept;
  [[nodiscard]] bool Flush(bool full) noexcept;

 protected:
  int sync() override;
  int_type overflow(int_type character) override;
  int_type underflow() override;

 private:
  void RecordError(DWORD error) noexcept;

  std::array<char, 8192> buffer_{};
  HANDLE handle_ = INVALID_HANDLE_VALUE;
  bool writing_ = false;
  bool failed_ = false;
  int last_error_ = 0;
};

class EvidenceFile final : public std::iostream {
 public:
  EvidenceFile() : std::iostream(nullptr) { rdbuf(&buffer_); }
  EvidenceFile(const EvidenceFile&) = delete;
  EvidenceFile& operator=(const EvidenceFile&) = delete;

  void Open(EvidenceNativeHandle handle, bool writing) noexcept;
  void close() noexcept;
  [[nodiscard]] EvidenceNativeHandle Descriptor() const noexcept { return buffer_.Descriptor(); }
  [[nodiscard]] bool Failed() const noexcept { return buffer_.Failed(); }
  [[nodiscard]] int LastError() const noexcept { return buffer_.LastError(); }
  [[nodiscard]] bool Truncate(std::uint64_t size) noexcept { return buffer_.Truncate(size); }
  [[nodiscard]] bool Size(std::uint64_t& size) const noexcept { return buffer_.Size(size); }
  [[nodiscard]] bool ReadAt(std::span<std::byte> output, std::uint64_t offset) const noexcept {
    return buffer_.ReadAt(output, offset);
  }
  [[nodiscard]] bool WriteAt(std::span<const std::byte> input, std::uint64_t offset) noexcept {
    return buffer_.WriteAt(input, offset);
  }
  [[nodiscard]] bool Flush(bool full) noexcept { return buffer_.Flush(full); }

 private:
  EvidenceFileBuffer buffer_;
};

class EvidenceDirectory final {
 public:
  EvidenceDirectory() noexcept = default;
  ~EvidenceDirectory();
  EvidenceDirectory(const EvidenceDirectory&) = delete;
  EvidenceDirectory& operator=(const EvidenceDirectory&) = delete;

  [[nodiscard]] bool Open(EvidenceNativeHandle parent, const std::string& name) noexcept;
  [[nodiscard]] EvidenceNativeHandle Descriptor() const noexcept { return handle_; }

 private:
  HANDLE handle_ = INVALID_HANDLE_VALUE;
};

// This succeeds only on filesystems for which the backend publishes each new
// directory/file name with MOVEFILE_WRITE_THROUGH. It is not a directory
// handle flush and must not be described as a POSIX fsync(directory) call.
[[nodiscard]] bool SyncEvidenceDirectory(EvidenceNativeHandle directory) noexcept;

}  // namespace reb

#endif  // REB_EVIDENCE_GUARD_WINDOWS_HPP_

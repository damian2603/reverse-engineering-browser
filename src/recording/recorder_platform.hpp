#ifndef REB_RECORDING_RECORDER_PLATFORM_HPP_
#define REB_RECORDING_RECORDER_PLATFORM_HPP_

// The operating-system surface of the recording code, in one place: files,
// mappings, locks and process liveness, with the same contract on POSIX and
// Windows so the recorder, the verifier and their tests share one reading of
// each operation. Descriptors are CRT descriptors on Windows (wrapping Win32
// handles) and file descriptors on POSIX; every descriptor handed out here is
// released with CloseFile, never a bare close. Failures set errno (Win32
// errors are mapped onto it) unless a function returns the errno value itself.
//
// The Windows readings of the POSIX rules:
// - A file or folder created here gets a protected DACL granting the current
//   user alone (mode 0600 / 0700). An existing folder is accepted only when
//   nobody but the current user and the trusted SYSTEM/Administrators
//   principals can write it; anything wider is refused, never silently used.
// - Files are shared for reading, writing and deletion, so a ring or chunk
//   another process holds can still be replaced or removed by name. A file
//   that is memory-mapped cannot be deleted or truncated until the last
//   mapping goes, though: removing one then fails and the caller leaves it
//   for a later recorder to clean up (see RetireStreams).
// - There is no directory flush; NTFS journals directory metadata, so
//   SyncDirectory succeeds and the file flushes around it (FlushFileBuffers)
//   carry the durability claim, as in the evidence guard.
// - A mapping is a file mapping object plus a view. A view cannot be partly
//   unmapped, so KeepMappingHeaderOnly keeps the whole view on Windows.

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#if defined(_WIN32) && !defined(EDQUOT)
// Windows has no quota errno; a quota refusal is a full disk to the
// recorder, which is what ENOSPC already means in its checks.
#define EDQUOT ENOSPC
#endif

namespace reb::recording::detail {

enum class FileAccess { kRead, kWrite, kReadWrite };

struct OpenOptions final {
  FileAccess access = FileAccess::kRead;
  bool create = false;     // make the file when it is missing (user-only)
  bool exclusive = false;  // with create: fail when the file already exists
  bool truncate = false;   // cut an existing file to nothing on open
  bool no_follow = false;  // refuse a link (symlink / reparse point) itself
  // With create on Windows: deny FILE_EXECUTE in the creation DACL. Ring
  // files are handed writable to an untrusted renderer over Mojo, whose
  // handle check kills the browser if the file can be opened executable.
  bool no_execute = false;
};

// Opens a regular file. -1 with errno set on failure; a directory is refused
// with EISDIR and, under no_follow, a link with ELOOP.
[[nodiscard]] int OpenFile(const std::string& path, const OpenOptions& options) noexcept;
bool CloseFile(int descriptor) noexcept;

// One read or write at the descriptor's position: bytes moved, 0 at end of
// file (read), or -1 with errno set (EINTR included on POSIX).
[[nodiscard]] std::ptrdiff_t ReadSome(int descriptor, void* buffer, std::size_t size) noexcept;
[[nodiscard]] std::ptrdiff_t WriteSome(int descriptor,
                                       const void* buffer,
                                       std::size_t size) noexcept;
// The same at an explicit offset, leaving the descriptor's position where it
// was. One thread uses a descriptor at a time, as the chunk writer does.
[[nodiscard]] std::ptrdiff_t ReadAt(int descriptor,
                                    void* buffer,
                                    std::size_t size,
                                    std::uint64_t offset) noexcept;
[[nodiscard]] std::ptrdiff_t WriteAt(int descriptor,
                                     const void* buffer,
                                     std::size_t size,
                                     std::uint64_t offset) noexcept;

[[nodiscard]] bool SeekToEnd(int descriptor) noexcept;
// Cuts or extends the file to `size`, leaving the position where it was.
[[nodiscard]] bool TruncateFile(int descriptor, std::uint64_t size) noexcept;
[[nodiscard]] bool TruncatePath(const std::string& path, std::uint64_t size) noexcept;
// A second descriptor for the same open file (dup / DuplicateHandle).
[[nodiscard]] int DuplicateDescriptor(int descriptor) noexcept;

struct FileInfo final {
  std::uint64_t size = 0;
  bool directory = false;
  bool regular = false;
};
[[nodiscard]] bool StatDescriptor(int descriptor, FileInfo& info) noexcept;
[[nodiscard]] bool StatPath(const std::string& path, FileInfo& info) noexcept;
// The names in a folder, "." and ".." left out. False when it cannot be read.
[[nodiscard]] bool ListDirectory(const std::string& path, std::vector<std::string>& names);

// Creates a user-only folder, or accepts an existing one that is already as
// private as the recording needs. False with `error` set otherwise.
[[nodiscard]] bool MakeDirectoryUserOnly(const std::string& path, std::string& error);
bool RemoveFile(const std::string& path) noexcept;
bool RemoveDirectory(const std::string& path) noexcept;
// Replaces `to` with `from` whole (rename / MoveFileEx with write-through).
[[nodiscard]] bool RenameReplace(const std::string& from, const std::string& to) noexcept;

// Flushes a file to the drive: F_FULLFSYNC on macOS when `full`, fsync on
// POSIX, FlushFileBuffers on Windows. Returns an errno value or 0.
[[nodiscard]] int SyncDescriptor(int descriptor, bool full) noexcept;
// The directory-entry half of a durable replace. A no-op success on Windows
// (see the header comment); best effort everywhere, as the caller treats it.
void SyncDirectory(const std::string& path, bool full) noexcept;
// Reserves `bytes` for a file and sizes it to them, so storing into it later
// cannot fail for want of space. Returns an errno value or 0.
[[nodiscard]] int Preallocate(int descriptor, std::uint64_t bytes) noexcept;
// An exclusive lock on the whole file, without waiting: flock on POSIX,
// LockFileEx on Windows. The kernel drops it however the holder ends.
// Returns an errno value or 0; EWOULDBLOCK when another holder has it.
[[nodiscard]] int LockFileExclusive(int descriptor) noexcept;

// Maps the first `bytes` of a file read and write, shared. The descriptor
// may be closed once the mapping exists. Nullptr with errno set on failure.
[[nodiscard]] void* MapFile(int descriptor, std::size_t bytes) noexcept;
// A shared anonymous mapping of `bytes`, for the ring tests.
[[nodiscard]] void* MapAnonymous(std::size_t bytes) noexcept;
void UnmapFile(void* map, std::size_t bytes) noexcept;
// Gives back all of a mapping but the page holding a ring header, and
// returns the bytes that stay mapped. Windows keeps the whole view (see the
// header comment) and returns `bytes`.
[[nodiscard]] std::size_t KeepMappingHeaderOnly(void* map,
                                                std::size_t bytes,
                                                std::size_t header_bytes) noexcept;

// Whether the process behind `pid` has exited, a zombie included. False for
// pid 0 and for a process that cannot be proven gone, so a live producer is
// never sealed early on a guess.
[[nodiscard]] bool ProcessGone(std::uint32_t pid) noexcept;
// Free bytes on the volume holding `path`, available to this user. 0 when
// the volume cannot be asked, so a space check fails closed.
[[nodiscard]] std::uint64_t FreeBytesOf(const std::string& path);

[[nodiscard]] std::uint32_t CurrentProcessId() noexcept;

// Raises the descriptor limit to what `max_rings` needs (two descriptors a
// ring and a margin) and returns the ring count the limit actually allows,
// which is `max_rings` unless the ceiling is lower. `limit_note` then says
// why, in the words the manifest gives for a refused ring. On Windows the
// limit is the CRT descriptor table (_setmaxstdio, at most 8192); the handle
// limit behind it is far higher and needs no raising.
[[nodiscard]] std::uint32_t DescriptorLimitForRings(std::uint32_t max_rings,
                                                    std::string& limit_note);

}  // namespace reb::recording::detail

#endif  // REB_RECORDING_RECORDER_PLATFORM_HPP_

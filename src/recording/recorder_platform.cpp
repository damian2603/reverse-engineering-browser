#include "recorder_platform.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <fcntl.h>
#include <io.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <libproc.h>
#include <sys/syslimits.h>
#endif
#endif

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>
#if defined(_WIN32)
#include <mutex>
#include <unordered_map>
#include <utility>

#include "reb/evidence_guard.hpp"
#endif

namespace reb::recording::detail {
namespace {

#if defined(_WIN32)

// Win32 errors as the errno values the recording code already reasons with:
// ENOSPC and EDQUOT stop a recording for a full disk, EWOULDBLOCK says the
// recorder lock is held, EEXIST and ENOENT drive the create and adopt paths.
void SetErrnoFromWin32(const DWORD error) noexcept {
  switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
      errno = ENOENT;
      break;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
      errno = EEXIST;
      break;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_USER_MAPPED_FILE:
      errno = EACCES;
      break;
    case ERROR_LOCK_VIOLATION:
      errno = EWOULDBLOCK;
      break;
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:
      errno = ENOSPC;
      break;
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
    case ERROR_FILENAME_EXCED_RANGE:
      errno = ENAMETOOLONG;
      break;
    case ERROR_TOO_MANY_OPEN_FILES:
      errno = EMFILE;
      break;
    case ERROR_WRITE_PROTECT:
      errno = EROFS;
      break;
    case ERROR_BROKEN_PIPE:
      errno = EPIPE;
      break;
    case ERROR_DIRECTORY:
      errno = ENOTDIR;
      break;
    default:
      errno = EIO;
      break;
  }
}

HANDLE HandleOf(const int descriptor) noexcept {
  const std::intptr_t handle = _get_osfhandle(descriptor);
  return handle == -1 ? INVALID_HANDLE_VALUE : reinterpret_cast<HANDLE>(handle);
}

int WrapHandle(const HANDLE handle) noexcept {
  const int descriptor = _open_osfhandle(reinterpret_cast<std::intptr_t>(handle), _O_BINARY);
  if (descriptor < 0) {
    const DWORD error = GetLastError();
    CloseHandle(handle);
    SetErrnoFromWin32(error != ERROR_SUCCESS ? error : ERROR_TOO_MANY_OPEN_FILES);
  }
  return descriptor;
}

// The mapping object behind each view, so UnmapFile can close it. A view
// alone does not name its section, and the section must outlive the view
// only until the view goes.
std::mutex& MappingMutex() {
  static std::mutex mutex;
  return mutex;
}

std::unordered_map<void*, HANDLE>& Mappings() {
  static std::unordered_map<void*, HANDLE> mappings;
  return mappings;
}

void* MapHandle(const HANDLE file, const std::size_t bytes) noexcept {
  evidence_detail::UserOnlySecurity security;
  const DWORD high = static_cast<DWORD>(bytes >> 32U);
  const DWORD low = static_cast<DWORD>(bytes & 0xFFFFFFFFU);
  const HANDLE mapping =
      CreateFileMappingW(file, security.attributes(), PAGE_READWRITE, high, low, nullptr);
  if (mapping == nullptr) {
    SetErrnoFromWin32(GetLastError());
    return nullptr;
  }
  void* const view = MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, bytes);
  if (view == nullptr) {
    const DWORD error = GetLastError();
    CloseHandle(mapping);
    SetErrnoFromWin32(error);
    return nullptr;
  }
  const std::lock_guard<std::mutex> lock(MappingMutex());
  Mappings()[view] = mapping;
  return view;
}

// One ReadFile/WriteFile, capped where a DWORD count stays exact. The chunk
// and manifest writes are far below the cap; it only keeps a huge request
// from wrapping.
DWORD CappedCount(const std::size_t size) noexcept {
  return static_cast<DWORD>(std::min<std::size_t>(size, std::size_t{1} << 30U));
}

#endif  // _WIN32

}  // namespace

int OpenFile(const std::string& path, const OpenOptions& options) noexcept {
#if defined(_WIN32)
  DWORD access = 0;
  switch (options.access) {
    case FileAccess::kRead:
      access = GENERIC_READ;
      break;
    case FileAccess::kWrite:
      access = GENERIC_WRITE;
      break;
    case FileAccess::kReadWrite:
      access = GENERIC_READ | GENERIC_WRITE;
      break;
  }
  DWORD disposition = OPEN_EXISTING;
  if (options.create && options.exclusive) {
    disposition = CREATE_NEW;
  } else if (options.create && options.truncate) {
    disposition = CREATE_ALWAYS;
  } else if (options.create) {
    disposition = OPEN_ALWAYS;
  } else if (options.truncate) {
    disposition = TRUNCATE_EXISTING;
  }
  evidence_detail::UserOnlySecurity security(options.no_execute);
  if (options.create && !security.valid()) {
    errno = EACCES;
    return -1;
  }
  const std::wstring wide = evidence_detail::WidePathForFileApi(path);
  if (wide.empty()) {
    errno = EINVAL;
    return -1;
  }
  // Shared for deletion as well as reading and writing: the recorder removes
  // and replaces names other processes still hold open, as unlink and rename
  // do on POSIX. A mapped file is the exception (see the header comment).
  const HANDLE handle = CreateFileW(
      wide.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      options.create ? security.attributes() : nullptr, disposition,
      FILE_ATTRIBUTE_NORMAL | (options.no_follow ? FILE_FLAG_OPEN_REPARSE_POINT : 0), nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    const DWORD error = GetLastError();
    // CREATE_ALWAYS and OPEN_ALWAYS report an existing file this way; it is
    // the file that was asked for, not a failure.
    if (error != ERROR_ALREADY_EXISTS) {
      SetErrnoFromWin32(error);
      return -1;
    }
    errno = EEXIST;
    return -1;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (GetFileInformationByHandle(handle, &info) == FALSE) {
    const DWORD error = GetLastError();
    CloseHandle(handle);
    SetErrnoFromWin32(error);
    return -1;
  }
  if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    CloseHandle(handle);
    errno = EISDIR;
    return -1;
  }
  if (options.no_follow && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    CloseHandle(handle);
    errno = ELOOP;
    return -1;
  }
  return WrapHandle(handle);
#else
  int flags = O_CLOEXEC;
  switch (options.access) {
    case FileAccess::kRead:
      flags |= O_RDONLY;
      break;
    case FileAccess::kWrite:
      flags |= O_WRONLY;
      break;
    case FileAccess::kReadWrite:
      flags |= O_RDWR;
      break;
  }
  if (options.create) {
    flags |= O_CREAT;
  }
  if (options.exclusive) {
    flags |= O_EXCL;
  }
  if (options.truncate) {
    flags |= O_TRUNC;
  }
  if (options.no_follow) {
    flags |= O_NOFOLLOW;
  }
  const int descriptor = open(path.c_str(), flags, 0600);
  if (descriptor < 0) {
    return -1;
  }
  struct stat info {};
  if (fstat(descriptor, &info) != 0) {
    const int error = errno;
    close(descriptor);
    errno = error;
    return -1;
  }
  if (S_ISDIR(info.st_mode)) {
    close(descriptor);
    errno = EISDIR;
    return -1;
  }
  return descriptor;
#endif
}

bool CloseFile(const int descriptor) noexcept {
  if (descriptor < 0) {
    return true;
  }
#if defined(_WIN32)
  return _close(descriptor) == 0;
#else
  return close(descriptor) == 0;
#endif
}

std::ptrdiff_t ReadSome(const int descriptor, void* const buffer, const std::size_t size) noexcept {
#if defined(_WIN32)
  DWORD count = 0;
  if (::ReadFile(HandleOf(descriptor), buffer, CappedCount(size), &count, nullptr) == FALSE) {
    const DWORD error = GetLastError();
    if (error == ERROR_HANDLE_EOF) {
      return 0;
    }
    SetErrnoFromWin32(error);
    return -1;
  }
  return static_cast<std::ptrdiff_t>(count);
#else
  return static_cast<std::ptrdiff_t>(read(descriptor, buffer, size));
#endif
}

std::ptrdiff_t WriteSome(const int descriptor,
                         const void* const buffer,
                         const std::size_t size) noexcept {
#if defined(_WIN32)
  DWORD count = 0;
  if (::WriteFile(HandleOf(descriptor), buffer, CappedCount(size), &count, nullptr) == FALSE) {
    SetErrnoFromWin32(GetLastError());
    return -1;
  }
  return static_cast<std::ptrdiff_t>(count);
#else
  return static_cast<std::ptrdiff_t>(write(descriptor, buffer, size));
#endif
}

namespace {

// The position-preserving offset access of ReadAt/WriteAt on Windows: seek,
// move the bytes, seek back. One thread uses a descriptor at a time.
#if defined(_WIN32)
bool SeekTo(const HANDLE handle, const std::uint64_t offset, std::uint64_t* previous) noexcept {
  LARGE_INTEGER distance{};
  distance.QuadPart = static_cast<LONGLONG>(offset);
  LARGE_INTEGER before{};
  if (SetFilePointerEx(handle, distance, previous != nullptr ? &before : nullptr, FILE_BEGIN) ==
      FALSE) {
    SetErrnoFromWin32(GetLastError());
    return false;
  }
  if (previous != nullptr) {
    *previous = static_cast<std::uint64_t>(before.QuadPart);
  }
  return true;
}
#endif

}  // namespace

std::ptrdiff_t ReadAt(const int descriptor,
                      void* const buffer,
                      const std::size_t size,
                      const std::uint64_t offset) noexcept {
#if defined(_WIN32)
  const HANDLE handle = HandleOf(descriptor);
  std::uint64_t previous = 0;
  if (!SeekTo(handle, offset, &previous)) {
    return -1;
  }
  const std::ptrdiff_t count = ReadSome(descriptor, buffer, size);
  const int error = errno;
  if (!SeekTo(handle, previous, nullptr) && count >= 0) {
    return -1;
  }
  errno = error;
  return count;
#else
  return static_cast<std::ptrdiff_t>(pread(descriptor, buffer, size, static_cast<off_t>(offset)));
#endif
}

std::ptrdiff_t WriteAt(const int descriptor,
                       const void* const buffer,
                       const std::size_t size,
                       const std::uint64_t offset) noexcept {
#if defined(_WIN32)
  const HANDLE handle = HandleOf(descriptor);
  std::uint64_t previous = 0;
  if (!SeekTo(handle, offset, &previous)) {
    return -1;
  }
  const std::ptrdiff_t count = WriteSome(descriptor, buffer, size);
  const int error = errno;
  if (!SeekTo(handle, previous, nullptr) && count >= 0) {
    return -1;
  }
  errno = error;
  return count;
#else
  return static_cast<std::ptrdiff_t>(pwrite(descriptor, buffer, size, static_cast<off_t>(offset)));
#endif
}

bool SeekToEnd(const int descriptor) noexcept {
#if defined(_WIN32)
  LARGE_INTEGER distance{};
  if (SetFilePointerEx(HandleOf(descriptor), distance, nullptr, FILE_END) == FALSE) {
    SetErrnoFromWin32(GetLastError());
    return false;
  }
  return true;
#else
  return lseek(descriptor, 0, SEEK_END) >= 0;
#endif
}

bool TruncateFile(const int descriptor, const std::uint64_t size) noexcept {
#if defined(_WIN32)
  const HANDLE handle = HandleOf(descriptor);
  std::uint64_t previous = 0;
  if (!SeekTo(handle, size, &previous)) {
    return false;
  }
  if (SetEndOfFile(handle) == FALSE) {
    const DWORD error = GetLastError();
    static_cast<void>(SeekTo(handle, previous, nullptr));
    SetErrnoFromWin32(error);
    return false;
  }
  return SeekTo(handle, previous, nullptr);
#else
  return ftruncate(descriptor, static_cast<off_t>(size)) == 0;
#endif
}

bool TruncatePath(const std::string& path, const std::uint64_t size) noexcept {
#if defined(_WIN32)
  const int descriptor = OpenFile(path, OpenOptions{FileAccess::kReadWrite});
  if (descriptor < 0) {
    return false;
  }
  const bool cut = TruncateFile(descriptor, size);
  const int error = errno;
  CloseFile(descriptor);
  errno = error;
  return cut;
#else
  return truncate(path.c_str(), static_cast<off_t>(size)) == 0;
#endif
}

int DuplicateDescriptor(const int descriptor) noexcept {
#if defined(_WIN32)
  HANDLE duplicate = INVALID_HANDLE_VALUE;
  if (DuplicateHandle(GetCurrentProcess(), HandleOf(descriptor), GetCurrentProcess(), &duplicate, 0,
                      FALSE, DUPLICATE_SAME_ACCESS) == FALSE) {
    SetErrnoFromWin32(GetLastError());
    return -1;
  }
  return WrapHandle(duplicate);
#else
  const int duplicate = dup(descriptor);
  if (duplicate >= 0) {
    const int flags = fcntl(duplicate, F_GETFD);
    if (flags >= 0) {
      static_cast<void>(fcntl(duplicate, F_SETFD, flags | FD_CLOEXEC));
    }
  }
  return duplicate;
#endif
}

bool StatDescriptor(const int descriptor, FileInfo& info) noexcept {
#if defined(_WIN32)
  BY_HANDLE_FILE_INFORMATION found{};
  if (GetFileInformationByHandle(HandleOf(descriptor), &found) == FALSE) {
    SetErrnoFromWin32(GetLastError());
    return false;
  }
  info.size = (static_cast<std::uint64_t>(found.nFileSizeHigh) << 32U) | found.nFileSizeLow;
  info.directory = (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  info.regular = !info.directory && (found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
  return true;
#else
  struct stat found {};
  if (fstat(descriptor, &found) != 0) {
    return false;
  }
  info.size = found.st_size < 0 ? 0 : static_cast<std::uint64_t>(found.st_size);
  info.directory = S_ISDIR(found.st_mode);
  info.regular = S_ISREG(found.st_mode);
  return true;
#endif
}

bool StatPath(const std::string& path, FileInfo& info) noexcept {
#if defined(_WIN32)
  const std::wstring wide = evidence_detail::WidePathForFileApi(path);
  WIN32_FILE_ATTRIBUTE_DATA found{};
  if (wide.empty() || GetFileAttributesExW(wide.c_str(), GetFileExInfoStandard, &found) == FALSE) {
    SetErrnoFromWin32(wide.empty() ? ERROR_INVALID_NAME : GetLastError());
    return false;
  }
  info.size = (static_cast<std::uint64_t>(found.nFileSizeHigh) << 32U) | found.nFileSizeLow;
  info.directory = (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  info.regular = !info.directory && (found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
  return true;
#else
  struct stat found {};
  if (stat(path.c_str(), &found) != 0) {
    return false;
  }
  info.size = found.st_size < 0 ? 0 : static_cast<std::uint64_t>(found.st_size);
  info.directory = S_ISDIR(found.st_mode);
  info.regular = S_ISREG(found.st_mode);
  return true;
#endif
}

bool ListDirectory(const std::string& path, std::vector<std::string>& names) {
  names.clear();
#if defined(_WIN32)
  const std::wstring wide = evidence_detail::WidePathForFileApi(path);
  if (wide.empty()) {
    errno = EINVAL;
    return false;
  }
  WIN32_FIND_DATAW found{};
  const HANDLE search = FindFirstFileW((wide + L"\\*").c_str(), &found);
  if (search == INVALID_HANDLE_VALUE) {
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND) {
      return true;  // an empty folder
    }
    SetErrnoFromWin32(error);
    return false;
  }
  do {
    const std::wstring name(found.cFileName);
    if (name != L"." && name != L"..") {
      names.push_back(evidence_detail::WideToUtf8(name));
    }
  } while (FindNextFileW(search, &found) != FALSE);
  FindClose(search);
  return true;
#else
  DIR* const directory = opendir(path.c_str());
  if (directory == nullptr) {
    return false;
  }
  while (const dirent* entry = readdir(directory)) {
    const std::string name(entry->d_name);
    if (name != "." && name != "..") {
      names.push_back(name);
    }
  }
  closedir(directory);
  return true;
#endif
}

bool MakeDirectoryUserOnly(const std::string& path, std::string& error) {
#if defined(_WIN32)
  evidence_detail::UserOnlySecurity security;
  if (!security.valid()) {
    error = "cannot create " + path + ": no user-only security descriptor";
    return false;
  }
  const std::wstring wide = evidence_detail::WidePathForFileApi(path);
  if (!wide.empty() && CreateDirectoryW(wide.c_str(), security.attributes()) != FALSE) {
    return true;
  }
  const DWORD failure = wide.empty() ? ERROR_INVALID_NAME : GetLastError();
  if (failure == ERROR_ALREADY_EXISTS) {
    // A folder someone else made, or an older one: it is used only when it is
    // already as private as the recording needs. The root itself may be a
    // reparse point the operator chose, as a symlinked folder is on POSIX;
    // what is created below it is user-only either way.
    const HANDLE handle =
        CreateFileW(wide.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
      const bool directory = evidence_detail::ValidateDirectoryHandle(handle, true);
      CloseHandle(handle);
      if (directory) {
        return true;
      }
      error =
          "cannot use " + path + ": it exists and is not a folder only the current user can write";
      return false;
    }
  }
  SetErrnoFromWin32(failure);
  error = "cannot create " + path + ": " + std::strerror(errno);
  return false;
#else
  if (mkdir(path.c_str(), 0700) == 0) {
    return true;
  }
  struct stat info {};
  if (errno == EEXIST && stat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode)) {
    // A folder someone else made, or an older one, is as private as the rest.
    if (info.st_uid == geteuid() && (info.st_mode & 0077) != 0) {
      static_cast<void>(chmod(path.c_str(), 0700));
    }
    return true;
  }
  error = "cannot create " + path + ": " + std::strerror(errno);
  return false;
#endif
}

bool RemoveFile(const std::string& path) noexcept {
#if defined(_WIN32)
  const std::wstring wide = evidence_detail::WidePathForFileApi(path);
  if (wide.empty() || DeleteFileW(wide.c_str()) == FALSE) {
    SetErrnoFromWin32(wide.empty() ? ERROR_INVALID_NAME : GetLastError());
    return false;
  }
  return true;
#else
  return unlink(path.c_str()) == 0;
#endif
}

bool RemoveDirectory(const std::string& path) noexcept {
#if defined(_WIN32)
  const std::wstring wide = evidence_detail::WidePathForFileApi(path);
  if (wide.empty() || RemoveDirectoryW(wide.c_str()) == FALSE) {
    SetErrnoFromWin32(wide.empty() ? ERROR_INVALID_NAME : GetLastError());
    return false;
  }
  return true;
#else
  return rmdir(path.c_str()) == 0;
#endif
}

bool RenameReplace(const std::string& from, const std::string& to) noexcept {
#if defined(_WIN32)
  const std::wstring wide_from = evidence_detail::WidePathForFileApi(from);
  const std::wstring wide_to = evidence_detail::WidePathForFileApi(to);
  if (wide_from.empty() || wide_to.empty()) {
    SetErrnoFromWin32(ERROR_INVALID_NAME);
    return false;
  }
  // A reader holding the destination without FILE_SHARE_DELETE (the backend
  // reading the manifest) refuses the replace with a sharing violation for
  // as long as its handle lives. That is transient, unlike a real access
  // refusal, so retry briefly with backoff; the bound keeps a permanently
  // held destination a visible failure, never a hang.
  DWORD delay_ms = 5;
  for (int attempt = 0; attempt < 8; ++attempt) {
    if (MoveFileExW(wide_from.c_str(), wide_to.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE) {
      return true;
    }
    const DWORD error = GetLastError();
    if (error != ERROR_SHARING_VIOLATION && error != ERROR_ACCESS_DENIED) {
      SetErrnoFromWin32(error);
      return false;
    }
    if (attempt == 7) {
      SetErrnoFromWin32(error);
      return false;
    }
    Sleep(delay_ms);
    delay_ms *= 2;
  }
  return false;
#else
  return rename(from.c_str(), to.c_str()) == 0;
#endif
}

int SyncDescriptor(const int descriptor, const bool full) noexcept {
#if defined(_WIN32)
  static_cast<void>(full);  // FlushFileBuffers is the full flush
  if (FlushFileBuffers(HandleOf(descriptor)) == FALSE) {
    SetErrnoFromWin32(GetLastError());
    return errno;
  }
  return 0;
#else
#if defined(__APPLE__)
  if (full && fcntl(descriptor, F_FULLFSYNC) == 0) {
    return 0;
  }
  // Some volumes cannot flush the drive's cache; fsync is the most they offer.
#else
  static_cast<void>(full);
#endif
  return fsync(descriptor) == 0 ? 0 : errno;
#endif
}

void SyncDirectory(const std::string& path, const bool full) noexcept {
#if defined(_WIN32)
  // No directory flush exists; NTFS journals the entry (header comment).
  static_cast<void>(path);
  static_cast<void>(full);
#else
  const int directory = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (directory >= 0) {
    static_cast<void>(SyncDescriptor(directory, full));
    close(directory);
  }
#endif
}

int Preallocate(const int descriptor, const std::uint64_t bytes) noexcept {
#if defined(_WIN32)
  const HANDLE handle = HandleOf(descriptor);
  // Allocation first, then the end of file: a page storing into the ring
  // later can fault neither for want of space nor past the end. SetEndOfFile
  // alone may leave the allocation to the first write on some volumes.
  FILE_ALLOCATION_INFO allocation{};
  allocation.AllocationSize.QuadPart = static_cast<LONGLONG>(bytes);
  if (SetFileInformationByHandle(handle, FileAllocationInfo, &allocation, sizeof(allocation)) ==
      FALSE) {
    SetErrnoFromWin32(GetLastError());
    return errno;
  }
  std::uint64_t previous = 0;
  if (!SeekTo(handle, bytes, &previous)) {
    return errno;
  }
  if (SetEndOfFile(handle) == FALSE) {
    const DWORD error = GetLastError();
    static_cast<void>(SeekTo(handle, previous, nullptr));
    SetErrnoFromWin32(error);
    return errno;
  }
  if (!SeekTo(handle, previous, nullptr)) {
    return errno;
  }
  return 0;
#elif defined(__APPLE__)
  fstore_t request{};
  request.fst_flags = F_ALLOCATEALL;
  request.fst_posmode = F_PEOFPOSMODE;
  request.fst_offset = 0;
  request.fst_length = static_cast<off_t>(bytes);
  if (fcntl(descriptor, F_PREALLOCATE, &request) != 0) {
    return errno;
  }
  return ftruncate(descriptor, static_cast<off_t>(bytes)) == 0 ? 0 : errno;
#else
  return posix_fallocate(descriptor, 0, static_cast<off_t>(bytes));
#endif
}

int LockFileExclusive(const int descriptor) noexcept {
#if defined(_WIN32)
  OVERLAPPED overlapped{};
  if (LockFileEx(HandleOf(descriptor), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0,
                 MAXDWORD, MAXDWORD, &overlapped) == FALSE) {
    SetErrnoFromWin32(GetLastError());
    return errno;
  }
  return 0;
#else
  return flock(descriptor, LOCK_EX | LOCK_NB) == 0 ? 0 : errno;
#endif
}

void* MapFile(const int descriptor, const std::size_t bytes) noexcept {
#if defined(_WIN32)
  return MapHandle(HandleOf(descriptor), bytes);
#else
  void* const map = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, descriptor, 0);
  return map == MAP_FAILED ? nullptr : map;
#endif
}

void* MapAnonymous(const std::size_t bytes) noexcept {
#if defined(_WIN32)
  return MapHandle(INVALID_HANDLE_VALUE, bytes);
#else
  void* const map = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);
  return map == MAP_FAILED ? nullptr : map;
#endif
}

void UnmapFile(void* const map, const std::size_t bytes) noexcept {
  if (map == nullptr) {
    return;
  }
#if defined(_WIN32)
  static_cast<void>(bytes);
  HANDLE mapping = nullptr;
  {
    const std::lock_guard<std::mutex> lock(MappingMutex());
    const auto found = Mappings().find(map);
    if (found != Mappings().end()) {
      mapping = found->second;
      Mappings().erase(found);
    }
  }
  UnmapViewOfFile(map);
  if (mapping != nullptr) {
    CloseHandle(mapping);
  }
#else
  munmap(map, bytes);
#endif
}

std::size_t KeepMappingHeaderOnly(void* const map,
                                  const std::size_t bytes,
                                  const std::size_t header_bytes) noexcept {
#if defined(_WIN32)
  // A view cannot be partly unmapped: the whole ring stays mapped, and its
  // blocks come back when the recorder ends or the producer lets go. The
  // header stays readable for `unserved_threads`, which is the point.
  static_cast<void>(map);
  static_cast<void>(header_bytes);
  return bytes;
#else
  const auto page = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
  const std::size_t keep = (header_bytes + page - 1) / page * page;
  if (map != nullptr && bytes > keep) {
    munmap(static_cast<char*>(map) + keep, bytes - keep);
    return keep;
  }
  return bytes;
#endif
}

bool ProcessGone(const std::uint32_t pid) noexcept {
  if (pid == 0) {
    return false;
  }
#if defined(_WIN32)
  const HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (process == nullptr) {
    // No such process is gone; one that exists but cannot be opened (a
    // protected process, another user's) is not proven gone.
    return GetLastError() == ERROR_INVALID_PARAMETER;
  }
  const bool gone = WaitForSingleObject(process, 0) == WAIT_OBJECT_0;
  CloseHandle(process);
  return gone;
#else
  if (kill(static_cast<pid_t>(pid), 0) != 0) {
    return errno == ESRCH;
  }
  // A process that exited and was not yet reaped still answers kill, but it
  // stores nothing more.
#if defined(__APPLE__)
  proc_bsdshortinfo info{};
  const int size = proc_pidinfo(static_cast<int>(pid), PROC_PIDT_SHORTBSDINFO, 0, &info,
                                static_cast<int>(sizeof(info)));
  constexpr std::uint32_t kZombieStatus = 5;  // SZOMB in <sys/proc.h>
  return size == static_cast<int>(sizeof(info)) && info.pbsi_status == kZombieStatus;
#elif defined(__linux__)
  std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
  std::string line;
  if (!std::getline(stat, line)) {
    return false;
  }
  const std::size_t close_paren = line.rfind(')');
  return close_paren != std::string::npos && close_paren + 2 < line.size() &&
         (line[close_paren + 2] == 'Z' || line[close_paren + 2] == 'X');
#else
  return false;
#endif
#endif
}

std::uint64_t FreeBytesOf(const std::string& path) {
#if defined(_WIN32)
  const std::wstring wide = evidence_detail::WidePathForFileApi(path);
  ULARGE_INTEGER available{};
  if (wide.empty() || GetDiskFreeSpaceExW(wide.c_str(), &available, nullptr, nullptr) == FALSE) {
    return 0;
  }
  return available.QuadPart;
#else
  struct statvfs volume {};
  if (statvfs(path.c_str(), &volume) != 0) {
    return 0;
  }
  return static_cast<std::uint64_t>(volume.f_bavail) * static_cast<std::uint64_t>(volume.f_frsize);
#endif
}

std::uint32_t CurrentProcessId() noexcept {
#if defined(_WIN32)
  return static_cast<std::uint32_t>(GetCurrentProcessId());
#else
  return static_cast<std::uint32_t>(getpid());
#endif
}

std::uint32_t DescriptorLimitForRings(const std::uint32_t max_rings, std::string& limit_note) {
  // Two descriptors for each stream (the chunk being written and the copy the
  // commit thread syncs) and the files of the recorder itself.
  constexpr std::uint64_t kOwnDescriptors = 128;
  const std::uint64_t wanted = std::uint64_t{max_rings} * 2 + kOwnDescriptors;
  std::uint64_t current = 0;
#if defined(_WIN32)
  constexpr std::uint64_t kCeiling = 8192;  // the CRT descriptor table's most
  current = static_cast<std::uint64_t>(_getmaxstdio());
  if (current < wanted) {
    const int raised = _setmaxstdio(static_cast<int>(std::min(wanted, kCeiling)));
    if (raised > 0) {
      current = static_cast<std::uint64_t>(raised);
    }
  }
#else
  struct rlimit limit {};
  if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
    return max_rings;
  }
  current = static_cast<std::uint64_t>(limit.rlim_cur);
  if (limit.rlim_cur < wanted) {
    rlim_t ceiling = limit.rlim_max;
#ifdef OPEN_MAX
    // macOS refuses a soft limit above OPEN_MAX, whatever the hard limit says.
    ceiling = std::min<rlim_t>(ceiling, OPEN_MAX);
#endif
    if (ceiling > limit.rlim_cur) {
      struct rlimit raised = limit;
      raised.rlim_cur = std::min<rlim_t>(static_cast<rlim_t>(wanted), ceiling);
      if (setrlimit(RLIMIT_NOFILE, &raised) == 0) {
        current = static_cast<std::uint64_t>(raised.rlim_cur);
      }
    }
  }
#endif
  if (current >= wanted) {
    return max_rings;
  }
  const std::uint64_t usable = current > kOwnDescriptors + 2 ? (current - kOwnDescriptors) / 2 : 1;
  limit_note = " (the limit of " + std::to_string(current) + " open files lets the recorder keep " +
               std::to_string(usable) + ")";
  return static_cast<std::uint32_t>(std::min<std::uint64_t>(max_rings, usable));
}

}  // namespace reb::recording::detail

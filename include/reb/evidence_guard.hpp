#ifndef REB_EVIDENCE_GUARD_HPP_
#define REB_EVIDENCE_GUARD_HPP_

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <limits>
#include <span>
#include <streambuf>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <vector>
#if defined(_WIN32)
#include <atomic>
#include <mutex>
#include <unordered_map>
#include <utility>
#endif

namespace reb {

#if defined(_WIN32)
namespace evidence_detail {

// Windows has no openat, ownership modes or flock. The equivalents used here
// are pathname joins under a directory whose DACL grants write access to no
// one but the current user (and the trusted SYSTEM/Administrators principals,
// the Windows counterpart of root bypassing a 0600 mode), owner and DACL
// checks on every opened entry, reparse-point refusal below the configured
// root, and a LockFileEx range lock on the guard file. Directory and file
// descriptors are CRT descriptors wrapping Win32 handles; a registry remembers
// each descriptor's path so directory-relative operations and a flush of a
// read-only descriptor can find their entry again. The registry is also why
// every descriptor from this header must be released through
// CloseEvidenceDescriptor (or a class below that does), never a bare close.

struct RegisteredPath final {
  std::wstring path;
  bool directory = false;
  // Set only for synthetic descriptors (see WrapHandle): the Win32 handle
  // itself, which no CRT descriptor wraps.
  HANDLE handle = INVALID_HANDLE_VALUE;
  bool synthetic = false;
};

inline std::mutex& RegistryMutex() {
  static std::mutex mutex;
  return mutex;
}

inline std::unordered_map<int, RegisteredPath>& Registry() {
  static std::unordered_map<int, RegisteredPath> registry;
  return registry;
}

inline void RegisterDescriptor(const int descriptor,
                               std::wstring path,
                               const bool directory,
                               const HANDLE handle = INVALID_HANDLE_VALUE,
                               const bool synthetic = false) {
  const std::lock_guard<std::mutex> lock(RegistryMutex());
  Registry()[descriptor] = RegisteredPath{std::move(path), directory, handle, synthetic};
}

inline bool LookupDescriptor(const int descriptor, RegisteredPath& entry) {
  const std::lock_guard<std::mutex> lock(RegistryMutex());
  const auto found = Registry().find(descriptor);
  if (found == Registry().end()) {
    return false;
  }
  entry = found->second;
  return true;
}

inline void UnregisterDescriptor(const int descriptor) {
  const std::lock_guard<std::mutex> lock(RegistryMutex());
  Registry().erase(descriptor);
}

inline HANDLE HandleFromDescriptor(const int descriptor) noexcept {
  RegisteredPath entry;
  if (LookupDescriptor(descriptor, entry) && entry.synthetic) {
    return entry.handle;
  }
  const std::intptr_t handle = _get_osfhandle(descriptor);
  return handle == -1 ? INVALID_HANDLE_VALUE : reinterpret_cast<HANDLE>(handle);
}

inline int WrapHandle(const HANDLE handle, std::wstring path, const bool directory) {
  const int descriptor = _open_osfhandle(reinterpret_cast<std::intptr_t>(handle), _O_BINARY);
  if (descriptor >= 0) {
    RegisterDescriptor(descriptor, std::move(path), directory);
    return descriptor;
  }
  // The CRT only wraps file, pipe and device handles; a directory handle
  // is refused with ERROR_INVALID_HANDLE. Directories are never read or
  // written through the descriptor, only looked up in the registry and
  // closed, so give them a synthetic descriptor far above any CRT range
  // and keep the handle in the registry.
  static std::atomic<int> next_synthetic{1 << 28};
  const int synthetic = next_synthetic.fetch_add(1);
  RegisterDescriptor(synthetic, std::move(path), directory, handle, true);
  return synthetic;
}

inline void SetErrnoFromWin32(const DWORD error) noexcept {
  switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
      errno = ENOENT;
      break;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
      errno = EEXIST;
      break;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
      errno = EACCES;
      break;
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:
      errno = ENOSPC;
      break;
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
      errno = EINVAL;
      break;
    default:
      errno = EIO;
      break;
  }
}

inline std::wstring Utf8ToWide(const std::string_view text) {
  if (text.empty()) {
    return {};
  }
  for (const UINT code_page : {static_cast<UINT>(CP_UTF8), static_cast<UINT>(CP_ACP)}) {
    const DWORD flags = code_page == CP_UTF8 ? MB_ERR_INVALID_CHARS : 0;
    const int size = MultiByteToWideChar(code_page, flags, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) {
      continue;
    }
    std::wstring wide(static_cast<std::size_t>(size), L'\0');
    if (MultiByteToWideChar(code_page, flags, text.data(), static_cast<int>(text.size()),
                            wide.data(), size) == size) {
      return wide;
    }
  }
  return {};
}

// A path for a Win32 file API, with the extended-length prefix when the
// path is absolute: without it a deep session folder plus streams/<n>/<chunk>
// crosses MAX_PATH and every open fails, however private the folder is. The
// prefix disables Win32 path normalization, so it is added only to absolute
// drive and UNC paths (separators normalized first, "." and ".." left to the
// caller, which builds these paths from validated names); relative paths
// and plain names keep the ordinary reading, and an already-prefixed path
// passes through. Empty when the UTF-8 does not convert.
inline std::wstring WidePathForFileApi(const std::string_view path) {
  std::wstring wide = Utf8ToWide(path);
  if (wide.empty()) {
    return wide;
  }
  for (wchar_t& character : wide) {
    if (character == L'/') {
      character = L'\\';
    }
  }
  const bool prefixed = wide.starts_with(L"\\\\?\\") || wide.starts_with(L"\\\\.\\");
  if (prefixed) {
    return wide;
  }
  const bool drive_absolute = wide.size() >= 3 &&
      ((wide[0] >= L'A' && wide[0] <= L'Z') || (wide[0] >= L'a' && wide[0] <= L'z')) &&
      wide[1] == L':' && wide[2] == L'\\';
  if (drive_absolute) {
    return L"\\\\?\\" + wide;
  }
  if (wide.starts_with(L"\\\\")) {
    return L"\\\\?\\UNC\\" + wide.substr(2);
  }
  return wide;
}

inline std::string WideToUtf8(const std::wstring_view text) {
  if (text.empty()) {
    return {};
  }
  const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
                                       static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
  if (size <= 0) {
    return {};
  }
  std::string utf8(static_cast<std::size_t>(size), '\0');
  if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                          utf8.data(), size, nullptr, nullptr) != size) {
    return {};
  }
  return utf8;
}

inline std::wstring JoinWide(const std::wstring& directory, const std::wstring& name) {
  if (directory.empty() || directory.back() == L'\\' || directory.back() == L'/') {
    return directory + name;
  }
  return directory + L'\\' + name;
}

// A name that is one plain entry on Windows too: no separator, drive or
// alternate-stream colon, trailing dot or space the filesystem would strip,
// or reserved device name.
inline bool WindowsSafeName(const std::string_view name) noexcept {
  if (name.empty() || name.back() == '.' || name.back() == ' ') {
    return false;
  }
  for (const char character : name) {
    if (character == '\\' || character == ':' || character == '/' ||
        static_cast<unsigned char>(character) < 0x20) {
      return false;
    }
  }
  std::string stem(name.substr(0, name.find('.')));
  for (char& character : stem) {
    if (character >= 'a' && character <= 'z') {
      character = static_cast<char>(character - 'a' + 'A');
    }
  }
  static constexpr std::array<std::string_view, 22> kReserved = {
      "CON",  "PRN",  "AUX",  "NUL",  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
      "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"};
  for (const std::string_view reserved : kReserved) {
    if (stem == reserved) {
      return false;
    }
  }
  return true;
}

inline const std::vector<std::byte>& CurrentUserSid() {
  static const std::vector<std::byte> sid = [] {
    std::vector<std::byte> result;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
      return result;
    }
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<std::byte> buffer(size);
    if (size != 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size) != FALSE) {
      const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
      const DWORD sid_size = GetLengthSid(user->User.Sid);
      const auto* begin = reinterpret_cast<const std::byte*>(user->User.Sid);
      result.assign(begin, begin + sid_size);
    }
    CloseHandle(token);
    return result;
  }();
  return sid;
}

inline bool IsTrustedSid(const PSID sid) noexcept {
  const std::vector<std::byte>& user = CurrentUserSid();
  if (!user.empty() && EqualSid(sid, const_cast<std::byte*>(user.data())) != FALSE) {
    return true;
  }
  // OWNER RIGHTS is not a principal: an ACE for it applies to whoever
  // owns the entry, and ownership is validated separately (exact user
  // for files, a trusted principal for directory roots). Temp folders
  // on Windows carry such an ACE by default.
  return IsWellKnownSid(sid, WinLocalSystemSid) != FALSE ||
         IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE ||
         IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != FALSE;
}

constexpr DWORD kWriteAccessMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                                   FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC |
                                   WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
constexpr DWORD kContentAccessMask = kWriteAccessMask | FILE_READ_DATA | FILE_EXECUTE |
                                     FILE_READ_EA | FILE_READ_ATTRIBUTES | GENERIC_READ |
                                     GENERIC_EXECUTE;

// The entry is owned by the current user and its DACL grants no write access
// (or, when `strict`, no content access at all) to anyone but the current
// user and the trusted principals. A missing DACL grants everyone everything,
// so it fails. This is the Windows reading of mode 0600 / not group-or-other
// writable.
inline bool ValidateHandleSecurity(const HANDLE handle,
                                   const bool strict,
                                   const bool allow_trusted_owner = false) noexcept {
  PSID owner = nullptr;
  PACL dacl = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (GetSecurityInfo(handle, SE_FILE_OBJECT,
                      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr,
                      &dacl, nullptr, &descriptor) != ERROR_SUCCESS) {
    return false;
  }
  // Files must be owned by the current user exactly. A directory root may
  // instead be owned by a trusted principal: an elevated token's default
  // owner is the Administrators group, so a store root an elevated shell
  // or launcher created is Administrators-owned through no fault of its
  // DACL, which the scan below still holds to user-only write access.
  bool valid =
      owner != nullptr && IsTrustedSid(owner) &&
      (allow_trusted_owner ||
       [&] {
         const std::vector<std::byte>& user = CurrentUserSid();
         return !user.empty() && EqualSid(owner, const_cast<std::byte*>(user.data())) != FALSE;
       }()) &&
      dacl != nullptr;
  if (valid) {
    ACL_SIZE_INFORMATION acl_info{};
    valid = GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation) != FALSE;
    for (DWORD index = 0; valid && index < acl_info.AceCount; ++index) {
      void* raw_ace = nullptr;
      if (GetAce(dacl, index, &raw_ace) == FALSE) {
        valid = false;
        break;
      }
      const auto* header = static_cast<const ACE_HEADER*>(raw_ace);
      if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
        continue;
      }
      const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
      const DWORD mask = strict ? kContentAccessMask : kWriteAccessMask;
      if ((ace->Mask & mask) != 0 &&
          !IsTrustedSid(static_cast<PSID>(const_cast<DWORD*>(&ace->SidStart)))) {
        valid = false;
      }
    }
  }
  LocalFree(descriptor);
  return valid;
}

// A protected DACL granting the current user full access and nobody else
// anything: the creation mode 0600 (files) / 0700 (directories) of Windows.
// With `deny_execute`, a deny ACE for Everyone's FILE_EXECUTE comes first and
// the user's grant omits it: a writable ring file the browser passes to an
// untrusted renderer over Mojo must not be openable with FILE_EXECUTE, or
// Mojo's handle check kills the browser (the deny ACE
// base::PreventExecuteMapping would add, which only allows temp/user-data
// paths, so the recorder marks the ring at creation instead).
class UserOnlySecurity final {
 public:
  explicit UserOnlySecurity(const bool deny_execute = false) noexcept {
    const std::vector<std::byte>& user = CurrentUserSid();
    if (user.empty()) {
      return;
    }
    PSID everyone = nullptr;
    if (deny_execute) {
      SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
      if (AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0,
                                   &everyone) == FALSE) {
        return;
      }
    }
    const DWORD acl_size = static_cast<DWORD>(
        sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) +
        GetLengthSid(const_cast<std::byte*>(user.data())) +
        (deny_execute ? sizeof(ACCESS_DENIED_ACE) - sizeof(DWORD) + GetLengthSid(everyone) : 0));
    acl_.resize(acl_size);
    auto* acl = reinterpret_cast<ACL*>(acl_.data());
    const bool initialized = InitializeAcl(acl, acl_size, ACL_REVISION) != FALSE;
    const bool denied = initialized && (!deny_execute ||
                                        AddAccessDeniedAce(acl, ACL_REVISION, FILE_EXECUTE,
                                                           everyone) != FALSE);
    if (everyone != nullptr) {
      FreeSid(everyone);
    }
    if (!denied ||
        AddAccessAllowedAce(acl, ACL_REVISION,
                            deny_execute ? (FILE_ALL_ACCESS & ~FILE_EXECUTE) : FILE_ALL_ACCESS,
                            const_cast<std::byte*>(user.data())) == FALSE ||
        InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION) == FALSE ||
        SetSecurityDescriptorOwner(&descriptor_, const_cast<std::byte*>(user.data()), FALSE) ==
            FALSE ||
        SetSecurityDescriptorDacl(&descriptor_, TRUE, acl, FALSE) == FALSE ||
        SetSecurityDescriptorControl(&descriptor_, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == FALSE) {
      return;
    }
    attributes_.nLength = sizeof(attributes_);
    attributes_.lpSecurityDescriptor = &descriptor_;
    attributes_.bInheritHandle = FALSE;
    valid_ = true;
  }
  UserOnlySecurity(const UserOnlySecurity&) = delete;
  UserOnlySecurity& operator=(const UserOnlySecurity&) = delete;

  [[nodiscard]] bool valid() const noexcept { return valid_; }
  [[nodiscard]] SECURITY_ATTRIBUTES* attributes() noexcept {
    return valid_ ? &attributes_ : nullptr;
  }

 private:
  std::vector<std::byte> acl_;
  SECURITY_DESCRIPTOR descriptor_{};
  SECURITY_ATTRIBUTES attributes_{};
  bool valid_ = false;
};

struct FileIdentity final {
  DWORD volume = 0;
  DWORD index_high = 0;
  DWORD index_low = 0;
  bool operator==(const FileIdentity&) const = default;
};

inline bool IdentityOf(const HANDLE handle, FileIdentity& identity) noexcept {
  BY_HANDLE_FILE_INFORMATION info{};
  if (GetFileInformationByHandle(handle, &info) == FALSE) {
    return false;
  }
  identity = FileIdentity{info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow};
  return true;
}

// The entry at `path` is the same file `handle` pins, reached without
// following a reparse point, so a swapped name cannot pass for it.
inline bool EntryMatchesHandle(const std::wstring& path,
                               const HANDLE handle,
                               const bool directory = false) noexcept {
  // Opening a directory by name needs FILE_FLAG_BACKUP_SEMANTICS; without
  // it CreateFileW refuses every directory, however safe it is.
  const HANDLE entry = CreateFileW(
      path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
  if (entry == INVALID_HANDLE_VALUE) {
    return false;
  }
  FileIdentity entry_identity;
  FileIdentity handle_identity;
  const bool matches = IdentityOf(entry, entry_identity) && IdentityOf(handle, handle_identity) &&
                       entry_identity == handle_identity;
  CloseHandle(entry);
  return matches;
}

inline bool ValidateRegularFileHandle(const HANDLE handle, const bool strict) noexcept {
  BY_HANDLE_FILE_INFORMATION info{};
  return GetFileInformationByHandle(handle, &info) != FALSE &&
         (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
         (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 && info.nNumberOfLinks == 1 &&
         ValidateHandleSecurity(handle, strict);
}

inline bool ValidateDirectoryHandle(const HANDLE handle, const bool allow_reparse_root) noexcept {
  BY_HANDLE_FILE_INFORMATION info{};
  return GetFileInformationByHandle(handle, &info) != FALSE &&
         (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
         (allow_reparse_root || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) &&
         ValidateHandleSecurity(handle, false, true);
}

inline std::wstring AbsoluteWidePath(const std::filesystem::path& path) {
  std::error_code error;
  const std::filesystem::path absolute = std::filesystem::absolute(path, error);
  return error ? path.wstring() : absolute.wstring();
}

}  // namespace evidence_detail
#endif

// One entry of a guarded directory, as much as a caller may act on.
struct EvidenceEntryInfo final {
  std::uint64_t size = 0;
  bool regular = false;
  // A regular file the current user owns, with one link and no write access
  // for anyone else: EvidenceGuard::SafeFile's reading on each platform.
  bool safe = false;
};

[[nodiscard]] inline bool CloseEvidenceDescriptor(const int descriptor) noexcept {
#if defined(_WIN32)
  evidence_detail::RegisteredPath entry;
  const bool registered = evidence_detail::LookupDescriptor(descriptor, entry);
  evidence_detail::UnregisterDescriptor(descriptor);
  if (registered && entry.synthetic) {
    return CloseHandle(entry.handle) != FALSE;
  }
  return _close(descriptor) == 0;
#else
  return close(descriptor) == 0;
#endif
}

[[nodiscard]] inline std::ptrdiff_t ReadEvidenceDescriptor(const int descriptor,
                                                           void* const buffer,
                                                           const std::size_t size) noexcept {
#if defined(_WIN32)
  const unsigned capped =
      static_cast<unsigned>(std::min<std::size_t>(size, std::numeric_limits<unsigned>::max()));
  return static_cast<std::ptrdiff_t>(_read(descriptor, buffer, capped));
#else
  return static_cast<std::ptrdiff_t>(read(descriptor, buffer, size));
#endif
}

[[nodiscard]] inline std::ptrdiff_t WriteEvidenceDescriptor(const int descriptor,
                                                            const void* const buffer,
                                                            const std::size_t size) noexcept {
#if defined(_WIN32)
  const unsigned capped =
      static_cast<unsigned>(std::min<std::size_t>(size, std::numeric_limits<unsigned>::max()));
  return static_cast<std::ptrdiff_t>(_write(descriptor, buffer, capped));
#else
  return static_cast<std::ptrdiff_t>(write(descriptor, buffer, size));
#endif
}

// Flushes a file descriptor to the medium. A directory descriptor is flushed
// too where the platform has that operation; Windows has no directory flush,
// and NTFS journals directory metadata, so a directory succeeds there and the
// file flushes around it carry the durability claim.
[[nodiscard]] inline bool SyncEvidenceDescriptor(const int descriptor) noexcept {
#if defined(_WIN32)
  evidence_detail::RegisteredPath entry;
  if (evidence_detail::LookupDescriptor(descriptor, entry) && entry.directory) {
    return true;
  }
  const HANDLE handle = evidence_detail::HandleFromDescriptor(descriptor);
  if (handle == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  if (FlushFileBuffers(handle) != FALSE) {
    return true;
  }
  const DWORD error = GetLastError();
  if (error != ERROR_ACCESS_DENIED || entry.path.empty()) {
    evidence_detail::SetErrnoFromWin32(error);
    return false;
  }
  // FlushFileBuffers needs write access, and a descriptor opened read-only to
  // prove durability (the manifest, a finished stream) has none. Flush the
  // same file through a write handle, proving by identity it is the same.
  const HANDLE writer = CreateFileW(entry.path.c_str(), GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (writer == INVALID_HANDLE_VALUE) {
    evidence_detail::SetErrnoFromWin32(GetLastError());
    return false;
  }
  evidence_detail::FileIdentity writer_identity;
  evidence_detail::FileIdentity handle_identity;
  const bool same = evidence_detail::IdentityOf(writer, writer_identity) &&
                    evidence_detail::IdentityOf(handle, handle_identity) &&
                    writer_identity == handle_identity;
  const bool flushed = same && FlushFileBuffers(writer) != FALSE;
  if (!flushed) {
    evidence_detail::SetErrnoFromWin32(same ? GetLastError() : ERROR_ACCESS_DENIED);
  }
  CloseHandle(writer);
  return flushed;
#else
  return fsync(descriptor) == 0;
#endif
}

[[nodiscard]] inline bool TruncateEvidenceDescriptor(const int descriptor,
                                                     const std::uint64_t size) noexcept {
#if defined(_WIN32)
  const HANDLE handle = evidence_detail::HandleFromDescriptor(descriptor);
  if (handle == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  LARGE_INTEGER position{};
  position.QuadPart = static_cast<LONGLONG>(size);
  if (SetFilePointerEx(handle, position, nullptr, FILE_BEGIN) == FALSE ||
      SetEndOfFile(handle) == FALSE) {
    evidence_detail::SetErrnoFromWin32(GetLastError());
    return false;
  }
  return true;
#else
  return ftruncate(descriptor, static_cast<off_t>(size)) == 0;
#endif
}

[[nodiscard]] inline bool ReadEvidenceAt(const int descriptor,
                                         const std::span<std::byte> output,
                                         const std::uint64_t offset) noexcept {
#if defined(_WIN32)
  const HANDLE handle = evidence_detail::HandleFromDescriptor(descriptor);
  if (handle == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  // pread leaves the descriptor offset alone; the seek below must not
  // move the caller's stream position, or a manifest scan for the last
  // newline would leave the following getline at end of file.
  LARGE_INTEGER saved{};
  if (SetFilePointerEx(handle, LARGE_INTEGER{}, &saved, FILE_CURRENT) == FALSE) {
    evidence_detail::SetErrnoFromWin32(GetLastError());
    return false;
  }
  LARGE_INTEGER position{};
  position.QuadPart = static_cast<LONGLONG>(offset);
  bool ok = SetFilePointerEx(handle, position, nullptr, FILE_BEGIN) != FALSE;
  std::size_t done = 0;
  while (ok && done < output.size()) {
    DWORD count = 0;
    const DWORD wanted = static_cast<DWORD>(std::min<std::size_t>(output.size() - done, 1U << 30U));
    if (ReadFile(handle, output.data() + done, wanted, &count, nullptr) == FALSE || count == 0) {
      evidence_detail::SetErrnoFromWin32(GetLastError());
      ok = false;
      break;
    }
    done += count;
  }
  if (!ok && done == 0) {
    evidence_detail::SetErrnoFromWin32(GetLastError());
  }
  const DWORD failure = GetLastError();
  static_cast<void>(SetFilePointerEx(handle, saved, nullptr, FILE_BEGIN));
  if (!ok) {
    evidence_detail::SetErrnoFromWin32(failure);
  }
  return ok;
#else
  std::size_t done = 0;
  while (done < output.size()) {
    const ssize_t count = pread(descriptor, output.data() + done, output.size() - done,
                                static_cast<off_t>(offset + done));
    if (count > 0) {
      done += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count == 0) {
      errno = EIO;
    }
    return false;
  }
  return true;
#endif
}

[[nodiscard]] inline bool WriteEvidenceAt(const int descriptor,
                                          const std::span<const std::byte> input,
                                          const std::uint64_t offset) noexcept {
#if defined(_WIN32)
  const HANDLE handle = evidence_detail::HandleFromDescriptor(descriptor);
  if (handle == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  LARGE_INTEGER saved{};
  if (SetFilePointerEx(handle, LARGE_INTEGER{}, &saved, FILE_CURRENT) == FALSE) {
    evidence_detail::SetErrnoFromWin32(GetLastError());
    return false;
  }
  LARGE_INTEGER position{};
  position.QuadPart = static_cast<LONGLONG>(offset);
  bool ok = SetFilePointerEx(handle, position, nullptr, FILE_BEGIN) != FALSE;
  std::size_t done = 0;
  while (ok && done < input.size()) {
    DWORD count = 0;
    const DWORD wanted = static_cast<DWORD>(std::min<std::size_t>(input.size() - done, 1U << 30U));
    if (WriteFile(handle, input.data() + done, wanted, &count, nullptr) == FALSE || count == 0) {
      ok = false;
      break;
    }
    done += count;
  }
  const DWORD failure = GetLastError();
  static_cast<void>(SetFilePointerEx(handle, saved, nullptr, FILE_BEGIN));
  if (!ok) {
    evidence_detail::SetErrnoFromWin32(failure);
  }
  return ok;
#else
  std::size_t done = 0;
  while (done < input.size()) {
    const ssize_t count = pwrite(descriptor, input.data() + done, input.size() - done,
                                 static_cast<off_t>(offset + done));
    if (count > 0) {
      done += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count == 0) {
      errno = EIO;
    }
    return false;
  }
  return true;
#endif
}

[[nodiscard]] inline bool EvidenceDescriptorSize(const int descriptor,
                                                 std::uint64_t& size) noexcept {
#if defined(_WIN32)
  const HANDLE handle = evidence_detail::HandleFromDescriptor(descriptor);
  LARGE_INTEGER file_size{};
  if (handle == INVALID_HANDLE_VALUE || GetFileSizeEx(handle, &file_size) == FALSE ||
      file_size.QuadPart < 0) {
    errno = EIO;
    return false;
  }
  size = static_cast<std::uint64_t>(file_size.QuadPart);
  return true;
#else
  struct stat metadata {};
  if (fstat(descriptor, &metadata) != 0 || metadata.st_size < 0) {
    return false;
  }
  size = static_cast<std::uint64_t>(metadata.st_size);
  return true;
#endif
}

// False with errno ENOENT when the entry is absent; a present but unsafe
// entry returns true with `safe` false, so absence and refusal stay distinct.
[[nodiscard]] inline bool StatEvidenceEntry(const int directory,
                                            const std::string& name,
                                            EvidenceEntryInfo& info) noexcept {
  info = EvidenceEntryInfo{};
#if defined(_WIN32)
  evidence_detail::RegisteredPath parent;
  if (!evidence_detail::LookupDescriptor(directory, parent) || !parent.directory ||
      !evidence_detail::WindowsSafeName(name)) {
    errno = EINVAL;
    return false;
  }
  const std::wstring path =
      evidence_detail::JoinWide(parent.path, evidence_detail::Utf8ToWide(name));
  const HANDLE entry = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                   OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (entry == INVALID_HANDLE_VALUE) {
    evidence_detail::SetErrnoFromWin32(GetLastError());
    return false;
  }
  BY_HANDLE_FILE_INFORMATION metadata{};
  const bool read = GetFileInformationByHandle(entry, &metadata) != FALSE;
  if (read) {
    info.size = (static_cast<std::uint64_t>(metadata.nFileSizeHigh) << 32U) | metadata.nFileSizeLow;
    info.regular = (metadata.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                   (metadata.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    info.safe = info.regular && metadata.nNumberOfLinks == 1 &&
                evidence_detail::ValidateHandleSecurity(entry, false);
  }
  CloseHandle(entry);
  if (!read) {
    errno = EIO;
  }
  return read;
#else
  struct stat metadata {};
  if (fstatat(directory, name.c_str(), &metadata, AT_SYMLINK_NOFOLLOW) != 0) {
    return false;
  }
  info.regular = S_ISREG(metadata.st_mode);
  info.size = metadata.st_size < 0 ? 0 : static_cast<std::uint64_t>(metadata.st_size);
  info.safe = info.regular && metadata.st_uid == geteuid() && metadata.st_nlink == 1 &&
              metadata.st_size >= 0 && (metadata.st_mode & 0022) == 0;
  return true;
#endif
}

[[nodiscard]] inline bool ListEvidenceDirectory(const int directory,
                                                std::vector<std::string>& names) {
  names.clear();
#if defined(_WIN32)
  evidence_detail::RegisteredPath parent;
  if (!evidence_detail::LookupDescriptor(directory, parent) || !parent.directory) {
    errno = EINVAL;
    return false;
  }
  WIN32_FIND_DATAW found{};
  const HANDLE search =
      FindFirstFileW(evidence_detail::JoinWide(parent.path, L"*").c_str(), &found);
  if (search == INVALID_HANDLE_VALUE) {
    if (GetLastError() == ERROR_FILE_NOT_FOUND) {
      return true;
    }
    evidence_detail::SetErrnoFromWin32(GetLastError());
    return false;
  }
  bool valid = true;
  for (;;) {
    const std::wstring name(found.cFileName);
    if (name != L"." && name != L"..") {
      std::string utf8 = evidence_detail::WideToUtf8(name);
      if (utf8.empty()) {
        valid = false;
        break;
      }
      names.push_back(std::move(utf8));
    }
    if (FindNextFileW(search, &found) == FALSE) {
      valid = GetLastError() == ERROR_NO_MORE_FILES;
      break;
    }
  }
  FindClose(search);
  return valid;
#else
  const int iterator = dup(directory);
  DIR* const entries = iterator < 0 ? nullptr : fdopendir(iterator);
  if (entries == nullptr) {
    if (iterator >= 0) {
      close(iterator);
    }
    return false;
  }
  bool valid = true;
  for (;;) {
    errno = 0;
    const dirent* const entry = readdir(entries);
    if (entry == nullptr) {
      valid = errno == 0;
      break;
    }
    const std::string name(entry->d_name);
    if (name != "." && name != "..") {
      names.push_back(name);
    }
  }
  closedir(entries);
  return valid;
#endif
}

[[nodiscard]] inline bool RemoveEvidenceEntry(const int directory,
                                              const std::string& name) noexcept {
#if defined(_WIN32)
  evidence_detail::RegisteredPath parent;
  if (!evidence_detail::LookupDescriptor(directory, parent) || !parent.directory ||
      !evidence_detail::WindowsSafeName(name)) {
    errno = EINVAL;
    return false;
  }
  const std::wstring path =
      evidence_detail::JoinWide(parent.path, evidence_detail::Utf8ToWide(name));
  if (DeleteFileW(path.c_str()) == FALSE) {
    evidence_detail::SetErrnoFromWin32(GetLastError());
    return false;
  }
  return true;
#else
  return unlinkat(directory, name.c_str(), 0) == 0;
#endif
}

enum class EvidenceLinkResult : std::uint8_t { kLinked, kExists, kFailed };

// Publishes `from` under a second name without replacing anything: the blob
// commit of the artifact store. kExists is the deduplication answer, not an
// error the caller must guess from errno.
[[nodiscard]] inline EvidenceLinkResult LinkEvidenceEntry(const int from_directory,
                                                          const std::string& from_name,
                                                          const int to_directory,
                                                          const std::string& to_name) noexcept {
#if defined(_WIN32)
  evidence_detail::RegisteredPath from_parent;
  evidence_detail::RegisteredPath to_parent;
  if (!evidence_detail::LookupDescriptor(from_directory, from_parent) || !from_parent.directory ||
      !evidence_detail::LookupDescriptor(to_directory, to_parent) || !to_parent.directory ||
      !evidence_detail::WindowsSafeName(from_name) || !evidence_detail::WindowsSafeName(to_name)) {
    errno = EINVAL;
    return EvidenceLinkResult::kFailed;
  }
  const std::wstring from =
      evidence_detail::JoinWide(from_parent.path, evidence_detail::Utf8ToWide(from_name));
  const std::wstring to =
      evidence_detail::JoinWide(to_parent.path, evidence_detail::Utf8ToWide(to_name));
  if (CreateHardLinkW(to.c_str(), from.c_str(), nullptr) != FALSE) {
    return EvidenceLinkResult::kLinked;
  }
  const DWORD error = GetLastError();
  evidence_detail::SetErrnoFromWin32(error);
  return error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS ? EvidenceLinkResult::kExists
                                                                     : EvidenceLinkResult::kFailed;
#else
  if (linkat(from_directory, from_name.c_str(), to_directory, to_name.c_str(), 0) == 0) {
    return EvidenceLinkResult::kLinked;
  }
  return errno == EEXIST ? EvidenceLinkResult::kExists : EvidenceLinkResult::kFailed;
#endif
}

// Bytes available to this user on the volume holding `directory`, so a
// root-only reserve never counts as space evidence may use.
[[nodiscard]] inline bool AvailableEvidenceBytes(const int directory,
                                                 std::uint64_t& bytes) noexcept {
#if defined(_WIN32)
  evidence_detail::RegisteredPath parent;
  if (!evidence_detail::LookupDescriptor(directory, parent) || !parent.directory) {
    errno = EINVAL;
    return false;
  }
  ULARGE_INTEGER available{};
  if (GetDiskFreeSpaceExW(parent.path.c_str(), &available, nullptr, nullptr) == FALSE) {
    evidence_detail::SetErrnoFromWin32(GetLastError());
    return false;
  }
  bytes = available.QuadPart;
  return true;
#else
  struct statvfs volume {};
  if (fstatvfs(directory, &volume) != 0) {
    return false;
  }
  const std::uint64_t blocks = volume.f_bavail;
  const std::uint64_t block_size = volume.f_frsize;
  constexpr std::uint64_t kMax = std::numeric_limits<std::uint64_t>::max();
  bytes = block_size != 0 && blocks > kMax / block_size ? kMax : blocks * block_size;
  return true;
#endif
}

// Cooperative store ownership, not authentication or protection from another
// same-user program. The immutable guard must never be removed or replaced.
class EvidenceGuard final {
 public:
  EvidenceGuard() = default;
  ~EvidenceGuard() {
    if (descriptor_ >= 0) {
#if defined(_WIN32)
      OVERLAPPED overlapped{};
      static_cast<void>(UnlockFileEx(evidence_detail::HandleFromDescriptor(descriptor_), 0,
                                     MAXDWORD, MAXDWORD, &overlapped));
#else
      static_cast<void>(flock(descriptor_, LOCK_UN));
#endif
      static_cast<void>(CloseEvidenceDescriptor(descriptor_));
    }
    if (directory_ >= 0) {
      static_cast<void>(CloseEvidenceDescriptor(directory_));
    }
  }
  EvidenceGuard(const EvidenceGuard&) = delete;
  EvidenceGuard& operator=(const EvidenceGuard&) = delete;

  [[nodiscard]] bool Acquire(const std::filesystem::path& root, const std::string& name) noexcept {
    if (descriptor_ >= 0 || !SafeName(name)) {
      return false;
    }
#if defined(_WIN32)
    if (!evidence_detail::WindowsSafeName(name)) {
      return false;
    }
    // An explicitly configured root may be a symlink or junction; all entries
    // below it, including the guard itself, must be direct entries.
    const std::wstring root_path = evidence_detail::AbsoluteWidePath(root);
    const HANDLE directory = CreateFileW(
        root_path.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
      return false;
    }
    if (!evidence_detail::ValidateDirectoryHandle(directory, true)) {
      CloseHandle(directory);
      return false;
    }
    const std::wstring guard_path =
        evidence_detail::JoinWide(root_path, evidence_detail::Utf8ToWide(name));
    evidence_detail::UserOnlySecurity security;
    if (!security.valid()) {
      CloseHandle(directory);
      return false;
    }
    HANDLE guard = CreateFileW(guard_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, security.attributes(),
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    const bool created = guard != INVALID_HANDLE_VALUE;
    if (!created &&
        (GetLastError() == ERROR_FILE_EXISTS || GetLastError() == ERROR_ALREADY_EXISTS)) {
      guard = CreateFileW(guard_path.c_str(), GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                          FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    }
    if (guard == INVALID_HANDLE_VALUE || !security.valid()) {
      if (guard != INVALID_HANDLE_VALUE) {
        CloseHandle(guard);
      }
      CloseHandle(directory);
      return false;
    }
    OVERLAPPED overlapped{};
    bool valid = evidence_detail::ValidateRegularFileHandle(guard, true) &&
                 LockFileEx(guard, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, MAXDWORD,
                            MAXDWORD, &overlapped) != FALSE;
    if (valid && created) {
      DWORD written = 0;
      valid = WriteFile(guard, kMarker.data(), static_cast<DWORD>(kMarker.size()), &written,
                        nullptr) != FALSE &&
              written == kMarker.size() && FlushFileBuffers(guard) != FALSE;
    }
    if (valid) {
      LARGE_INTEGER start{};
      std::array<char, kMarker.size()> marker{};
      DWORD count = 0;
      valid = SetFilePointerEx(guard, start, nullptr, FILE_BEGIN) != FALSE &&
              ReadFile(guard, marker.data(), static_cast<DWORD>(marker.size()), &count, nullptr) !=
                  FALSE &&
              count == marker.size() && std::string_view(marker.data(), marker.size()) == kMarker &&
              evidence_detail::EntryMatchesHandle(guard_path, guard);
    }
    if (!valid) {
      OVERLAPPED unlock{};
      static_cast<void>(UnlockFileEx(guard, 0, MAXDWORD, MAXDWORD, &unlock));
      CloseHandle(directory);
      CloseHandle(guard);
      return false;
    }
    descriptor_ = evidence_detail::WrapHandle(guard, guard_path, false);
    directory_ = evidence_detail::WrapHandle(directory, root_path, true);
    if (descriptor_ < 0 || directory_ < 0) {
      if (descriptor_ >= 0) {
        static_cast<void>(CloseEvidenceDescriptor(descriptor_));
        descriptor_ = -1;
      }
      if (directory_ >= 0) {
        static_cast<void>(CloseEvidenceDescriptor(directory_));
        directory_ = -1;
      }
      return false;
    }
    return true;
#else
    // An explicitly configured root may be a symlink; all entries below this
    // pinned directory, including the guard itself, must be direct entries.
    const int directory = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK);
    if (directory < 0) {
      return false;
    }
    struct stat root_stat {};
    if (fstat(directory, &root_stat) != 0 || !S_ISDIR(root_stat.st_mode) ||
        root_stat.st_uid != geteuid() || (root_stat.st_mode & 0022) != 0) {
      close(directory);
      return false;
    }
    int descriptor = openat(directory, name.c_str(),
                            O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    const bool created = descriptor >= 0;
    if (descriptor < 0 && errno == EEXIST) {
      descriptor = openat(directory, name.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    }
    if (descriptor < 0) {
      close(directory);
      return false;
    }
    struct stat guard_stat {};
    bool valid = fstat(descriptor, &guard_stat) == 0 && S_ISREG(guard_stat.st_mode) &&
                 guard_stat.st_uid == geteuid() && guard_stat.st_nlink == 1 &&
                 (guard_stat.st_mode & 0777) == 0600 && flock(descriptor, LOCK_EX | LOCK_NB) == 0;
    if (valid && created) {
      valid = write(descriptor, kMarker.data(), kMarker.size()) ==
                  static_cast<ssize_t>(kMarker.size()) &&
              fsync(descriptor) == 0 && fsync(directory) == 0;
    }
    std::array<char, kMarker.size() + 1> marker{};
    if (valid) {
      valid = pread(descriptor, marker.data(), marker.size(), 0) ==
                  static_cast<ssize_t>(kMarker.size()) &&
              std::string_view(marker.data(), kMarker.size()) == kMarker;
    }
    struct stat entry {};
    if (valid) {
      valid = fstatat(directory, name.c_str(), &entry, AT_SYMLINK_NOFOLLOW) == 0 &&
              entry.st_dev == guard_stat.st_dev && entry.st_ino == guard_stat.st_ino &&
              S_ISREG(entry.st_mode) && entry.st_nlink == 1;
    }
    if (!valid) {
      close(directory);
      close(descriptor);
      return false;
    }
    descriptor_ = descriptor;
    directory_ = directory;
    return true;
#endif
  }

  [[nodiscard]] int Directory() const noexcept { return directory_; }
  [[nodiscard]] static bool SafeName(const std::string_view name) noexcept {
    return !name.empty() && name != "." && name != ".." && name.find('/') == std::string_view::npos;
  }
#if !defined(_WIN32)
  [[nodiscard]] static bool SafeFile(const struct stat& metadata) noexcept {
    return S_ISREG(metadata.st_mode) && metadata.st_uid == geteuid() && metadata.st_nlink == 1 &&
           (metadata.st_mode & 0022) == 0;
  }
#endif
  // Do not pass O_TRUNC: validation must precede the first mutation. The caller
  // owns the returned descriptor and all I/O remains anchored to this inode.
  [[nodiscard]] static int OpenFile(const int directory,
                                    const std::string& name,
                                    const int flags) noexcept {
    if (!SafeName(name) || (flags & O_TRUNC) != 0) {
      errno = EINVAL;
      return -1;
    }
#if defined(_WIN32)
    evidence_detail::RegisteredPath parent;
    if (!evidence_detail::LookupDescriptor(directory, parent) || !parent.directory ||
        !evidence_detail::WindowsSafeName(name)) {
      errno = EINVAL;
      return -1;
    }
    DWORD access = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
    // MSVC's <fcntl.h> has no O_ACCMODE; the access-mode bits are the
    // three oldnames, and O_RDWR is 2 there rather than O_RDONLY|O_WRONLY.
    switch (flags & (O_RDONLY | O_WRONLY | O_RDWR)) {
      case O_RDONLY:
        access |= GENERIC_READ;
        break;
      case O_WRONLY:
        access |= (flags & O_APPEND) != 0 ? FILE_APPEND_DATA : GENERIC_WRITE;
        break;
      case O_RDWR:
        access |= GENERIC_READ | GENERIC_WRITE;
        break;
      default:
        errno = EINVAL;
        return -1;
    }
    const DWORD disposition =
        (flags & O_CREAT) != 0 ? ((flags & O_EXCL) != 0 ? CREATE_NEW : OPEN_ALWAYS) : OPEN_EXISTING;
    const std::wstring path =
        evidence_detail::JoinWide(parent.path, evidence_detail::Utf8ToWide(name));
    evidence_detail::UserOnlySecurity security;
    if ((flags & O_CREAT) != 0 && !security.valid()) {
      errno = EIO;
      return -1;
    }
    const HANDLE handle =
        CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    (flags & O_CREAT) != 0 ? security.attributes() : nullptr, disposition,
                    FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
      evidence_detail::SetErrnoFromWin32(GetLastError());
      return -1;
    }
    if (!evidence_detail::ValidateRegularFileHandle(handle, false) ||
        !evidence_detail::EntryMatchesHandle(path, handle)) {
      CloseHandle(handle);
      errno = EACCES;
      return -1;
    }
    return evidence_detail::WrapHandle(handle, path, false);
#else
    const int fd =
        openat(directory, name.c_str(), flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) {
      return -1;
    }
    struct stat metadata {};
    struct stat entry {};
    if (fstat(fd, &metadata) != 0 || !SafeFile(metadata) ||
        fstatat(directory, name.c_str(), &entry, AT_SYMLINK_NOFOLLOW) != 0 ||
        metadata.st_dev != entry.st_dev || metadata.st_ino != entry.st_ino) {
      close(fd);
      return -1;
    }
    return fd;
#endif
  }

 private:
  static constexpr std::string_view kMarker = "REB_EVIDENCE_GUARD_V1\n";
  int descriptor_ = -1;
  int directory_ = -1;
};

// Cold-path buffered descriptor I/O. Unlike reopening a pathname with fstream,
// this retains the safe openat inode through its last flush and close.
class EvidenceFileBuffer final : public std::streambuf {
 public:
  EvidenceFileBuffer() = default;
  EvidenceFileBuffer(const EvidenceFileBuffer&) = delete;
  EvidenceFileBuffer& operator=(const EvidenceFileBuffer&) = delete;
  EvidenceFileBuffer(EvidenceFileBuffer&&) = delete;
  EvidenceFileBuffer& operator=(EvidenceFileBuffer&&) = delete;
  ~EvidenceFileBuffer() override { static_cast<void>(Close()); }
  [[nodiscard]] bool Open(const int descriptor, const bool writing) noexcept {
    if (descriptor_ >= 0 || descriptor < 0) {
      return false;
    }
    descriptor_ = descriptor;
    writing_ = writing;
    if (writing_) {
      setp(buffer_.data(), buffer_.data() + buffer_.size());
    }
    return true;
  }
  [[nodiscard]] bool Close() noexcept {
    if (descriptor_ < 0) {
      return true;
    }
    const bool flushed = sync() == 0;
    const bool closed = CloseEvidenceDescriptor(descriptor_);
    descriptor_ = -1;
    setp(nullptr, nullptr);
    setg(nullptr, nullptr, nullptr);
    return flushed && closed;
  }
  [[nodiscard]] int Descriptor() const noexcept { return descriptor_; }
  [[nodiscard]] bool Failed() const noexcept { return failed_; }
  // The errno of the first write that failed, else 0. A stream's failbit says
  // a write failed; this says why, for the reason a service records.
  [[nodiscard]] int LastError() const noexcept { return last_error_; }

 protected:
  int sync() override {
    if (!writing_ || descriptor_ < 0) {
      return 0;
    }
    const char* begin = pbase();
    const char* const end = pptr();
    while (begin != end) {
      const std::ptrdiff_t count =
          WriteEvidenceDescriptor(descriptor_, begin, static_cast<std::size_t>(end - begin));
      if (count < 0 && errno == EINTR) {
        continue;
      }
      if (count <= 0) {
        if (last_error_ == 0) {
          last_error_ = count < 0 ? errno : EIO;
        }
        const auto remaining = static_cast<std::size_t>(end - begin);
        std::memmove(buffer_.data(), begin, remaining);
        setp(buffer_.data(), buffer_.data() + buffer_.size());
        pbump(static_cast<int>(remaining));
        failed_ = true;
        return -1;
      }
      begin += count;
    }
    setp(buffer_.data(), buffer_.data() + buffer_.size());
    return 0;
  }
  int_type overflow(const int_type character) override {
    if (!writing_ || descriptor_ < 0 || sync() != 0) {
      return traits_type::eof();
    }
    if (!traits_type::eq_int_type(character, traits_type::eof())) {
      *pptr() = traits_type::to_char_type(character);
      pbump(1);
    }
    return traits_type::not_eof(character);
  }
  int_type underflow() override {
    if (writing_ || descriptor_ < 0) {
      return traits_type::eof();
    }
    std::ptrdiff_t count;
    do {
      count = ReadEvidenceDescriptor(descriptor_, buffer_.data(), buffer_.size());
    } while (count < 0 && errno == EINTR);
    if (count <= 0) {
      failed_ = count < 0;
      return traits_type::eof();
    }
    setg(buffer_.data(), buffer_.data(), buffer_.data() + count);
    return traits_type::to_int_type(*gptr());
  }

 private:
  std::array<char, 8192> buffer_{};
  int descriptor_ = -1;
  bool writing_ = false;
  bool failed_ = false;
  int last_error_ = 0;
};
// Descriptor ownership and streambuf pointers cannot be copied or transferred
// without rebuilding their invariant. Keep that restriction compile-checked.
static_assert(!std::is_copy_constructible_v<EvidenceFileBuffer>);
static_assert(!std::is_copy_assignable_v<EvidenceFileBuffer>);
static_assert(!std::is_move_constructible_v<EvidenceFileBuffer>);
static_assert(!std::is_move_assignable_v<EvidenceFileBuffer>);

class EvidenceFile final : public std::iostream {
 public:
  EvidenceFile() : std::iostream(nullptr) { rdbuf(&buffer_); }
  void Open(const int descriptor, const bool writing) {
    if (!buffer_.Open(descriptor, writing)) {
      setstate(std::ios::badbit);
    }
  }
  void close() {
    if (!buffer_.Close()) {
      setstate(std::ios::badbit);
    }
  }
  [[nodiscard]] int Descriptor() const noexcept { return buffer_.Descriptor(); }
  [[nodiscard]] bool Failed() const noexcept { return buffer_.Failed(); }
  [[nodiscard]] int LastError() const noexcept { return buffer_.LastError(); }

 private:
  EvidenceFileBuffer buffer_;
};

class EvidenceDirectory final {
 public:
  ~EvidenceDirectory() {
    if (descriptor_ >= 0) {
      static_cast<void>(CloseEvidenceDescriptor(descriptor_));
    }
  }
  EvidenceDirectory() = default;
  EvidenceDirectory(const EvidenceDirectory&) = delete;
  EvidenceDirectory& operator=(const EvidenceDirectory&) = delete;
  [[nodiscard]] bool Open(const int parent, const std::string& name) noexcept {
    if (descriptor_ >= 0 || !EvidenceGuard::SafeName(name)) {
      return false;
    }
#if defined(_WIN32)
    evidence_detail::RegisteredPath parent_entry;
    if (!evidence_detail::LookupDescriptor(parent, parent_entry) || !parent_entry.directory ||
        !evidence_detail::WindowsSafeName(name)) {
      return false;
    }
    const std::wstring path =
        evidence_detail::JoinWide(parent_entry.path, evidence_detail::Utf8ToWide(name));
    evidence_detail::UserOnlySecurity security;
    if (!security.valid()) {
      return false;
    }
    if (CreateDirectoryW(path.c_str(), security.attributes()) == FALSE &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
      return false;
    }
    const HANDLE handle = CreateFileW(
        path.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE ||
        !evidence_detail::ValidateDirectoryHandle(handle, false) ||
        !evidence_detail::EntryMatchesHandle(path, handle, true)) {
      if (handle != INVALID_HANDLE_VALUE) {
        CloseHandle(handle);
      }
      return false;
    }
    descriptor_ = evidence_detail::WrapHandle(handle, path, true);
    return descriptor_ >= 0;
#else
    if (mkdirat(parent, name.c_str(), 0700) != 0 && errno != EEXIST) {
      return false;
    }
    const int fd =
        openat(parent, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
      return false;
    }
    struct stat metadata {};
    if (fstat(fd, &metadata) != 0 || !S_ISDIR(metadata.st_mode) || metadata.st_uid != geteuid() ||
        (metadata.st_mode & 0022) != 0) {
      close(fd);
      return false;
    }
    descriptor_ = fd;
    return true;
#endif
  }
  [[nodiscard]] int Descriptor() const noexcept { return descriptor_; }

 private:
  int descriptor_ = -1;
};

}  // namespace reb

#endif  // REB_EVIDENCE_GUARD_HPP_

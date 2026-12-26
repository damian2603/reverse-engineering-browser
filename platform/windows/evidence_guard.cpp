#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "reb/evidence_guard.hpp"

#if !defined(_WIN32)
#error "The Windows evidence guard backend is Windows-only."
#endif

#include "local_ipc.hpp"

#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <iterator>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace reb {
namespace {

class ScopedHandle final {
 public:
  explicit ScopedHandle(HANDLE value = INVALID_HANDLE_VALUE) noexcept : value_(value) {}
  ~ScopedHandle() {
    if (value_ != INVALID_HANDLE_VALUE && value_ != nullptr) {
      CloseHandle(value_);
    }
  }
  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;
  ScopedHandle(ScopedHandle&& other) noexcept
      : value_(std::exchange(other.value_, INVALID_HANDLE_VALUE)) {}
  ScopedHandle& operator=(ScopedHandle&& other) noexcept {
    if (this != &other) {
      if (value_ != INVALID_HANDLE_VALUE && value_ != nullptr) {
        CloseHandle(value_);
      }
      value_ = std::exchange(other.value_, INVALID_HANDLE_VALUE);
    }
    return *this;
  }
  [[nodiscard]] HANDLE get() const noexcept { return value_; }
  [[nodiscard]] HANDLE release() noexcept { return std::exchange(value_, INVALID_HANDLE_VALUE); }

 private:
  HANDLE value_ = INVALID_HANDLE_VALUE;
};

class ScopedLocalMemory final {
 public:
  explicit ScopedLocalMemory(void* value = nullptr) noexcept : value_(value) {}
  ~ScopedLocalMemory() {
    if (value_ != nullptr) {
      LocalFree(value_);
    }
  }
  ScopedLocalMemory(const ScopedLocalMemory&) = delete;
  ScopedLocalMemory& operator=(const ScopedLocalMemory&) = delete;
  ScopedLocalMemory(ScopedLocalMemory&& other) noexcept
      : value_(std::exchange(other.value_, nullptr)) {}
  ScopedLocalMemory& operator=(ScopedLocalMemory&& other) noexcept {
    if (this != &other) {
      if (value_ != nullptr) {
        LocalFree(value_);
      }
      value_ = std::exchange(other.value_, nullptr);
    }
    return *this;
  }
  [[nodiscard]] void* get() const noexcept { return value_; }

 private:
  void* value_ = nullptr;
};

std::atomic<std::uint64_t> g_temporary_counter{0};

int Win32ToErrno(const DWORD error) noexcept {
  switch (error) {
    case ERROR_SUCCESS:
      return 0;
    case ERROR_ACCESS_DENIED:
    case ERROR_PRIVILEGE_NOT_HELD:
      return EACCES;
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:
      return EEXIST;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
      return ENOENT;
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:
      return ENOSPC;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
      return EBUSY;
    case ERROR_INVALID_HANDLE:
      return EBADF;
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
      return EINVAL;
    case ERROR_TOO_MANY_LINKS:
      return EMLINK;
    default:
      return EIO;
  }
}

void SetErrnoFromLastError() noexcept {
  errno = Win32ToErrno(GetLastError());
}

bool Utf8ToWide(const std::string_view input, std::wstring& output) {
  if (input.empty() || input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
      input.find('\0') != std::string_view::npos) {
    errno = EINVAL;
    return false;
  }
  const int input_size = static_cast<int>(input.size());
  const int required =
      MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), input_size, nullptr, 0);
  if (required <= 0) {
    SetErrnoFromLastError();
    return false;
  }
  output.resize(static_cast<std::size_t>(required));
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), input_size, output.data(),
                          required) != required) {
    SetErrnoFromLastError();
    output.clear();
    return false;
  }
  return true;
}

bool CurrentSid(std::wstring& sid) {
  std::string error;
  if (!windows::CurrentUserSid(sid, error)) {
    errno = EACCES;
    return false;
  }
  return true;
}

bool PrivateSecurityDescriptor(const std::wstring& sid,
                               ScopedLocalMemory& descriptor,
                               SECURITY_ATTRIBUTES& attributes) {
  const std::wstring sddl = L"O:" + sid + L"D:P(A;;GA;;;" + sid + L")";
  PSECURITY_DESCRIPTOR raw = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &raw,
                                                            nullptr)) {
    SetErrnoFromLastError();
    return false;
  }
  descriptor = ScopedLocalMemory(raw);
  attributes = {};
  attributes.nLength = static_cast<DWORD>(sizeof(attributes));
  attributes.lpSecurityDescriptor = descriptor.get();
  attributes.bInheritHandle = FALSE;
  return true;
}

bool IsSystemOrAdministratorsSid(const PSID sid) noexcept {
  std::array<std::byte, SECURITY_MAX_SID_SIZE> storage{};
  DWORD size = static_cast<DWORD>(storage.size());
  if (CreateWellKnownSid(WinLocalSystemSid, nullptr, storage.data(), &size) &&
      EqualSid(sid, storage.data())) {
    return true;
  }
  size = static_cast<DWORD>(storage.size());
  if (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, storage.data(), &size) &&
      EqualSid(sid, storage.data())) {
    return true;
  }
  return false;
}

constexpr ACCESS_MASK kWriteRights = GENERIC_WRITE | GENERIC_ALL | WRITE_DAC | WRITE_OWNER |
                                     DELETE | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_ADD_FILE |
                                     FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD;

bool ValidateSecurity(const HANDLE handle,
                      const std::wstring& expected_sid,
                      const bool require_private_dacl) {
  PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
  PSID owner = nullptr;
  PACL dacl = nullptr;
  const DWORD status = GetSecurityInfo(handle, SE_FILE_OBJECT,
                                       OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                       &owner, nullptr, &dacl, nullptr, &raw_descriptor);
  if (status != ERROR_SUCCESS) {
    SetLastError(status);
    errno = Win32ToErrno(status);
    return false;
  }
  ScopedLocalMemory descriptor(raw_descriptor);

  PSID expected = nullptr;
  if (!ConvertStringSidToSidW(expected_sid.c_str(), &expected)) {
    SetErrnoFromLastError();
    return false;
  }
  ScopedLocalMemory expected_security(expected);
  BOOL present = FALSE;
  BOOL defaulted = FALSE;
  PACL checked_dacl = nullptr;
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  if (owner == nullptr || !EqualSid(owner, expected)) {
    SetLastError(ERROR_INVALID_OWNER);
    errno = EACCES;
    return false;
  }
  if (!GetSecurityDescriptorDacl(raw_descriptor, &present, &checked_dacl, &defaulted) || !present ||
      checked_dacl == nullptr || dacl == nullptr ||
      !GetSecurityDescriptorControl(raw_descriptor, &control, &revision)) {
    SetLastError(ERROR_INVALID_ACL);
    errno = EACCES;
    return false;
  }
  if (require_private_dacl) {
    ACL_SIZE_INFORMATION acl_info{};
    if ((control & SE_DACL_PROTECTED) == 0 ||
        !GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation) ||
        acl_info.AceCount != 1) {
      SetLastError(ERROR_INVALID_ACL);
      errno = EACCES;
      return false;
    }
    void* raw_ace = nullptr;
    if (!GetAce(dacl, 0, &raw_ace) || raw_ace == nullptr) {
      SetErrnoFromLastError();
      return false;
    }
    const auto* const header = static_cast<const ACE_HEADER*>(raw_ace);
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || header->AceFlags != 0) {
      SetLastError(ERROR_INVALID_ACL);
      errno = EACCES;
      return false;
    }
    const auto* const allowed = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
    const PSID ace_sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&allowed->SidStart));
    // Windows may store the SDDL GENERIC_ALL bit verbatim or map it to the
    // file object's FILE_ALL_ACCESS mask. Accept either exact grant, but not
    // a subset of write rights: the private guard/token files require a full
    // current-user-only ACL.
    const bool grants_all = (allowed->Mask & GENERIC_ALL) == GENERIC_ALL ||
                            (allowed->Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS;
    if (!EqualSid(ace_sid, expected) || !grants_all) {
      SetLastError(ERROR_ACCESS_DENIED);
      errno = EACCES;
      return false;
    }
    return true;
  }

  ACL_SIZE_INFORMATION acl_info{};
  if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
    SetErrnoFromLastError();
    return false;
  }
  for (DWORD index = 0; index < acl_info.AceCount; ++index) {
    void* raw_ace = nullptr;
    if (!GetAce(dacl, index, &raw_ace) || raw_ace == nullptr) {
      SetErrnoFromLastError();
      return false;
    }
    const auto* const ace_header = static_cast<const ACE_HEADER*>(raw_ace);
    if (ace_header->AceType == ACCESS_DENIED_ACE_TYPE) {
      continue;
    }
    if (ace_header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
      // Object/callback ACEs have different layouts and may grant rights. Do
      // not guess their meaning in a security boundary: reject the ACL.
      SetLastError(ERROR_INVALID_ACL);
      errno = EACCES;
      return false;
    }
    const auto* const allowed = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
    const PSID ace_sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&allowed->SidStart));
    if ((allowed->Mask & kWriteRights) != 0 && !EqualSid(ace_sid, expected) &&
        !IsSystemOrAdministratorsSid(ace_sid)) {
      SetLastError(ERROR_ACCESS_DENIED);
      errno = EACCES;
      return false;
    }
  }
  return true;
}

bool ValidateDirectoryHandle(const HANDLE handle, const std::wstring& sid, const bool private_acl) {
  if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
      GetFileType(handle) != FILE_TYPE_DISK) {
    errno = EBADF;
    return false;
  }
  FILE_ATTRIBUTE_TAG_INFO attributes{};
  if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &attributes,
                                    sizeof(attributes))) {
    SetErrnoFromLastError();
    return false;
  }
  FILE_STANDARD_INFO standard{};
  if (!GetFileInformationByHandleEx(handle, FileStandardInfo, &standard, sizeof(standard))) {
    SetErrnoFromLastError();
    return false;
  }
  if (!standard.Directory || (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    errno = EACCES;
    return false;
  }
  return ValidateSecurity(handle, sid, private_acl);
}

bool ValidateEvidenceFile(const HANDLE handle,
                          const std::wstring& sid,
                          const bool private_acl,
                          FILE_ID_INFO* file_id = nullptr) {
  if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
      GetFileType(handle) != FILE_TYPE_DISK) {
    errno = EBADF;
    return false;
  }
  FILE_ATTRIBUTE_TAG_INFO attributes{};
  if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &attributes,
                                    sizeof(attributes))) {
    SetErrnoFromLastError();
    return false;
  }
  FILE_STANDARD_INFO standard{};
  if (!GetFileInformationByHandleEx(handle, FileStandardInfo, &standard, sizeof(standard))) {
    SetErrnoFromLastError();
    return false;
  }
  if (standard.Directory || standard.NumberOfLinks != 1 ||
      (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
      standard.EndOfFile.QuadPart < 0) {
    errno = EACCES;
    return false;
  }
  if (!ValidateSecurity(handle, sid, private_acl)) {
    return false;
  }
  if (file_id != nullptr &&
      !GetFileInformationByHandleEx(handle, FileIdInfo, file_id, sizeof(*file_id))) {
    SetErrnoFromLastError();
    return false;
  }
  return true;
}

bool SameFileId(const FILE_ID_INFO& left, const FILE_ID_INFO& right) noexcept {
  return left.VolumeSerialNumber == right.VolumeSerialNumber &&
         std::memcmp(left.FileId.Identifier, right.FileId.Identifier,
                     sizeof(left.FileId.Identifier)) == 0;
}

bool FinalPath(const HANDLE directory, std::wstring& path) {
  const DWORD required = GetFinalPathNameByHandleW(directory, nullptr, 0, FILE_NAME_NORMALIZED);
  if (required == 0) {
    SetErrnoFromLastError();
    return false;
  }
  std::vector<wchar_t> buffer(static_cast<std::size_t>(required) + 1U);
  const DWORD received = GetFinalPathNameByHandleW(
      directory, buffer.data(), static_cast<DWORD>(buffer.size()), FILE_NAME_NORMALIZED);
  if (received == 0 || received >= buffer.size()) {
    SetErrnoFromLastError();
    return false;
  }
  path.assign(buffer.data(), received);
  return true;
}

bool ChildPath(const HANDLE directory, const std::wstring_view name, std::wstring& path) {
  if (!FinalPath(directory, path)) {
    return false;
  }
  if (!path.empty() && path.back() != L'\\') {
    path.push_back(L'\\');
  }
  path.append(name);
  return true;
}

std::wstring TemporaryName(const std::wstring_view prefix) {
  std::wstring name(prefix);
  name += L".reb-tmp-";
  name += std::to_wstring(GetCurrentProcessId());
  name += L"-";
  name += std::to_wstring(GetTickCount64());
  name += L"-";
  name += std::to_wstring(g_temporary_counter.fetch_add(1, std::memory_order_relaxed));
  return name;
}

bool WriteWholeFile(const HANDLE handle, const std::string_view bytes) {
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const DWORD requested =
        static_cast<DWORD>(std::min<std::size_t>(bytes.size() - offset, MAXDWORD));
    DWORD written = 0;
    if (!WriteFile(handle, bytes.data() + offset, requested, &written, nullptr)) {
      SetErrnoFromLastError();
      return false;
    }
    if (written == 0) {
      errno = EIO;
      return false;
    }
    offset += written;
  }
  if (!FlushFileBuffers(handle)) {
    SetErrnoFromLastError();
    return false;
  }
  return true;
}

bool ReadWholeFile(const HANDLE handle, const std::span<std::byte> bytes) {
  LARGE_INTEGER zero{};
  if (!SetFilePointerEx(handle, zero, nullptr, FILE_BEGIN)) {
    SetErrnoFromLastError();
    return false;
  }
  std::size_t offset = 0;
  while (offset < bytes.size()) {
    const DWORD requested =
        static_cast<DWORD>(std::min<std::size_t>(bytes.size() - offset, MAXDWORD));
    DWORD received = 0;
    if (!ReadFile(handle, bytes.data() + offset, requested, &received, nullptr)) {
      SetErrnoFromLastError();
      return false;
    }
    if (received == 0) {
      errno = EIO;
      return false;
    }
    offset += received;
  }
  return true;
}

bool OpenRootDirectory(const std::filesystem::path& root, const std::wstring& sid, HANDLE& output) {
  HANDLE raw = CreateFileW(root.c_str(),
                           FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  if (raw == INVALID_HANDLE_VALUE) {
    SetErrnoFromLastError();
    return false;
  }
  if (!ValidateDirectoryHandle(raw, sid, false)) {
    CloseHandle(raw);
    return false;
  }
  output = raw;
  return true;
}

bool FileSystemSupportsWriteThroughNames(const HANDLE directory) noexcept {
  try {
    std::wstring path;
    if (!FinalPath(directory, path)) {
      return false;
    }
    wchar_t volume_path[MAX_PATH + 1]{};
    if (!GetVolumePathNameW(path.c_str(), volume_path,
                            static_cast<DWORD>(std::size(volume_path)))) {
      SetErrnoFromLastError();
      return false;
    }
    wchar_t filesystem[MAX_PATH + 1]{};
    if (!GetVolumeInformationW(volume_path, nullptr, 0, nullptr, nullptr, nullptr, filesystem,
                               static_cast<DWORD>(std::size(filesystem)))) {
      SetErrnoFromLastError();
      return false;
    }
    const std::wstring_view name(filesystem);
    if (name != L"NTFS" && name != L"ReFS") {
      errno = ENOTSUP;
      return false;
    }
    return true;
  } catch (...) {
    errno = ENOMEM;
    return false;
  }
}

}  // namespace

bool EvidenceGuard::SafeName(const std::string_view name) noexcept {
  if (name.empty() || name == "." || name == ".." ||
      name.find_first_of("/\\:<>\"|?*") != std::string_view::npos ||
      name.find('\0') != std::string_view::npos || name.back() == '.' || name.back() == ' ') {
    return false;
  }
  for (const unsigned char character : name) {
    if (character < 0x20) {
      return false;
    }
  }

  const std::string_view stem = name.substr(0, name.find('.'));
  const auto equal_ascii = [](const std::string_view left, const std::string_view right) noexcept {
    if (left.size() != right.size()) {
      return false;
    }
    for (std::size_t index = 0; index < left.size(); ++index) {
      unsigned char character = static_cast<unsigned char>(left[index]);
      if (character >= 'a' && character <= 'z') {
        character = static_cast<unsigned char>(character - 'a' + 'A');
      }
      if (character != static_cast<unsigned char>(right[index])) {
        return false;
      }
    }
    return true;
  };
  if (equal_ascii(stem, "CON") || equal_ascii(stem, "PRN") || equal_ascii(stem, "AUX") ||
      equal_ascii(stem, "NUL") || equal_ascii(stem, "CONIN$") || equal_ascii(stem, "CONOUT$")) {
    return false;
  }
  if (stem.size() == 4) {
    const std::string_view prefix = stem.substr(0, 3);
    const char digit = stem[3];
    if ((equal_ascii(prefix, "COM") || equal_ascii(prefix, "LPT")) && digit >= '1' &&
        digit <= '9') {
      return false;
    }
  }
  return true;
}

EvidenceGuard::~EvidenceGuard() {
  if (locked_ && descriptor_ != INVALID_HANDLE_VALUE) {
    (void)UnlockFileEx(descriptor_, 0, 1, 0, &lock_operation_);
  }
  if (descriptor_ != INVALID_HANDLE_VALUE) {
    CloseHandle(descriptor_);
  }
  if (directory_ != INVALID_HANDLE_VALUE) {
    CloseHandle(directory_);
  }
}

bool EvidenceGuard::Acquire(const std::filesystem::path& root, const std::string& name) noexcept {
  try {
    if (descriptor_ != INVALID_HANDLE_VALUE || directory_ != INVALID_HANDLE_VALUE ||
        !SafeName(name)) {
      errno = EINVAL;
      return false;
    }
    std::wstring sid;
    if (!CurrentSid(sid)) {
      return false;
    }
    HANDLE raw_directory = INVALID_HANDLE_VALUE;
    if (!OpenRootDirectory(root, sid, raw_directory)) {
      return false;
    }
    ScopedHandle directory(raw_directory);

    std::wstring wide_name;
    std::wstring target_path;
    if (!Utf8ToWide(name, wide_name) || !ChildPath(raw_directory, wide_name, target_path)) {
      return false;
    }

    // Publish a newly created immutable lock file through a same-volume
    // write-through rename. If another process already created it, validate and
    // lock that file instead. No caller deletes or replaces the published guard.
    HANDLE raw_guard = CreateFileW(
        target_path.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
    bool created = false;
    FILE_ID_INFO expected_identity{};
    if (raw_guard == INVALID_HANDLE_VALUE &&
        (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND)) {
      std::wstring temporary_path;
      if (!ChildPath(raw_directory, TemporaryName(L".reb-evidence-guard"), temporary_path)) {
        return false;
      }
      ScopedLocalMemory descriptor;
      SECURITY_ATTRIBUTES security{};
      if (!PrivateSecurityDescriptor(sid, descriptor, security)) {
        return false;
      }
      HANDLE temporary = CreateFileW(
          temporary_path.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ,
          &security, CREATE_NEW,
          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
      if (temporary == INVALID_HANDLE_VALUE) {
        SetErrnoFromLastError();
        return false;
      }
      ScopedHandle temp_handle(temporary);
      constexpr std::string_view marker = "REB_EVIDENCE_GUARD_V1\n";
      if (!ValidateEvidenceFile(temporary, sid, true, &expected_identity) ||
          !WriteWholeFile(temporary, marker)) {
        temp_handle = ScopedHandle();
        (void)DeleteFileW(temporary_path.c_str());
        return false;
      }
      temp_handle = ScopedHandle();
      if (!MoveFileExW(temporary_path.c_str(), target_path.c_str(), MOVEFILE_WRITE_THROUGH)) {
        const DWORD move_error = GetLastError();
        (void)DeleteFileW(temporary_path.c_str());
        if (move_error != ERROR_ALREADY_EXISTS && move_error != ERROR_FILE_EXISTS) {
          errno = Win32ToErrno(move_error);
          return false;
        }
      } else {
        created = true;
      }
      raw_guard = CreateFileW(
          target_path.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ,
          nullptr, OPEN_EXISTING,
          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
    }
    if (raw_guard == INVALID_HANDLE_VALUE) {
      SetErrnoFromLastError();
      return false;
    }
    ScopedHandle guard(raw_guard);
    FILE_ID_INFO identity{};
    if (!ValidateEvidenceFile(raw_guard, sid, true, &identity)) {
      return false;
    }
    if (created && !SameFileId(expected_identity, identity)) {
      errno = EACCES;
      return false;
    }
    constexpr std::string_view marker = "REB_EVIDENCE_GUARD_V1\n";
    LARGE_INTEGER marker_size{};
    if (!GetFileSizeEx(raw_guard, &marker_size) ||
        marker_size.QuadPart != static_cast<LONGLONG>(marker.size())) {
      errno = EACCES;
      return false;
    }
    std::array<std::byte, marker.size()> actual{};
    if (!ReadWholeFile(raw_guard, actual) ||
        std::memcmp(actual.data(), marker.data(), marker.size()) != 0) {
      errno = EACCES;
      return false;
    }

    lock_operation_ = {};
    if (!LockFileEx(raw_guard, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0,
                    &lock_operation_)) {
      SetErrnoFromLastError();
      return false;
    }
    locked_ = true;
    descriptor_ = guard.release();
    directory_ = directory.release();
    return true;
  } catch (...) {
    errno = ENOMEM;
    return false;
  }
}

EvidenceNativeHandle EvidenceGuard::OpenFile(const EvidenceNativeHandle directory,
                                             const std::string& name,
                                             const EvidenceOpenMode mode) noexcept {
  try {
    if (directory == INVALID_HANDLE_VALUE || !SafeName(name)) {
      errno = EINVAL;
      return INVALID_HANDLE_VALUE;
    }
    std::wstring sid;
    if (!CurrentSid(sid)) {
      return INVALID_HANDLE_VALUE;
    }
    std::wstring target_path;
    std::wstring wide_name;
    if (!Utf8ToWide(name, wide_name) || !ChildPath(directory, wide_name, target_path)) {
      return INVALID_HANDLE_VALUE;
    }

    DWORD access = GENERIC_READ | READ_CONTROL;
    if (mode == EvidenceOpenMode::kReadWrite) {
      access |= GENERIC_WRITE;
    } else if (mode != EvidenceOpenMode::kReadOnly) {
      access = GENERIC_WRITE | READ_CONTROL;
    }
    const DWORD share_mode =
        mode == EvidenceOpenMode::kReadOnly || mode == EvidenceOpenMode::kReadWrite
            ? FILE_SHARE_READ | FILE_SHARE_WRITE
            : FILE_SHARE_READ;
    HANDLE raw = CreateFileW(
        target_path.c_str(), access, share_mode, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
    DWORD open_error = raw == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    ScopedHandle opened(raw);
    if (raw != INVALID_HANDLE_VALUE && mode == EvidenceOpenMode::kWriteCreateExclusive) {
      errno = EEXIST;
      return INVALID_HANDLE_VALUE;
    }

    if (raw == INVALID_HANDLE_VALUE && mode != EvidenceOpenMode::kReadOnly &&
        (open_error == ERROR_FILE_NOT_FOUND || open_error == ERROR_PATH_NOT_FOUND)) {
      const std::wstring temporary_name = TemporaryName(L".reb-evidence-file");
      std::wstring temporary_path;
      if (!ChildPath(directory, temporary_name, temporary_path)) {
        return INVALID_HANDLE_VALUE;
      }
      ScopedLocalMemory descriptor;
      SECURITY_ATTRIBUTES security{};
      if (!PrivateSecurityDescriptor(sid, descriptor, security)) {
        return INVALID_HANDLE_VALUE;
      }
      HANDLE temporary = CreateFileW(
          temporary_path.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ,
          &security, CREATE_NEW,
          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
      if (temporary == INVALID_HANDLE_VALUE) {
        SetErrnoFromLastError();
        return INVALID_HANDLE_VALUE;
      }
      ScopedHandle temp(temporary);
      FILE_ID_INFO expected{};
      if (!ValidateEvidenceFile(temporary, sid, true, &expected)) {
        temp = ScopedHandle();
        (void)DeleteFileW(temporary_path.c_str());
        return INVALID_HANDLE_VALUE;
      }
      if (!FlushFileBuffers(temporary)) {
        SetErrnoFromLastError();
        temp = ScopedHandle();
        (void)DeleteFileW(temporary_path.c_str());
        return INVALID_HANDLE_VALUE;
      }
      temp = ScopedHandle();

      bool published = true;
      if (!MoveFileExW(temporary_path.c_str(), target_path.c_str(), MOVEFILE_WRITE_THROUGH)) {
        const DWORD move_error = GetLastError();
        (void)DeleteFileW(temporary_path.c_str());
        if (move_error != ERROR_ALREADY_EXISTS && move_error != ERROR_FILE_EXISTS) {
          errno = Win32ToErrno(move_error);
          return INVALID_HANDLE_VALUE;
        }
        if (mode == EvidenceOpenMode::kWriteCreateExclusive) {
          errno = EEXIST;
          return INVALID_HANDLE_VALUE;
        }
        published = false;
      }

      raw = CreateFileW(
          target_path.c_str(), access, share_mode, nullptr, OPEN_EXISTING,
          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
      open_error = raw == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
      opened = ScopedHandle(raw);
      if (raw != INVALID_HANDLE_VALUE && published) {
        FILE_ID_INFO actual{};
        if (!ValidateEvidenceFile(raw, sid, false, &actual) || !SameFileId(expected, actual)) {
          errno = EACCES;
          return INVALID_HANDLE_VALUE;
        }
      }
    }

    if (opened.get() == INVALID_HANDLE_VALUE) {
      errno = Win32ToErrno(open_error);
      return INVALID_HANDLE_VALUE;
    }
    if (!ValidateEvidenceFile(opened.get(), sid, false)) {
      return INVALID_HANDLE_VALUE;
    }
    if (mode == EvidenceOpenMode::kWriteAppend) {
      LARGE_INTEGER zero{};
      if (!SetFilePointerEx(opened.get(), zero, nullptr, FILE_END)) {
        SetErrnoFromLastError();
        return INVALID_HANDLE_VALUE;
      }
    }
    return opened.release();
  } catch (...) {
    errno = ENOMEM;
    return INVALID_HANDLE_VALUE;
  }
}

bool EvidenceGuard::InspectFile(const EvidenceNativeHandle directory,
                                const std::string& name,
                                EvidenceFileInfo& info) noexcept {
  const HANDLE raw = OpenFile(directory, name, EvidenceOpenMode::kReadOnly);
  if (raw == INVALID_HANDLE_VALUE) {
    return false;
  }
  ScopedHandle file(raw);
  FILE_STANDARD_INFO standard{};
  if (!GetFileInformationByHandleEx(raw, FileStandardInfo, &standard, sizeof(standard))) {
    SetErrnoFromLastError();
    return false;
  }
  if (standard.Directory || standard.EndOfFile.QuadPart < 0 || standard.NumberOfLinks != 1) {
    errno = EACCES;
    return false;
  }
  info.size = static_cast<std::uint64_t>(standard.EndOfFile.QuadPart);
  info.link_count = static_cast<std::uint64_t>(standard.NumberOfLinks);
  return true;
}

bool EvidenceGuard::RemoveFile(const EvidenceNativeHandle directory,
                               const std::string& name) noexcept {
  try {
    if (directory == INVALID_HANDLE_VALUE || !SafeName(name)) {
      errno = EINVAL;
      return false;
    }
    std::wstring sid;
    std::wstring wide_name;
    std::wstring target_path;
    if (!CurrentSid(sid) || !Utf8ToWide(name, wide_name) ||
        !ChildPath(directory, wide_name, target_path) ||
        !ValidateDirectoryHandle(directory, sid, false)) {
      return false;
    }
    HANDLE raw = CreateFileW(target_path.c_str(), DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                             OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
      SetErrnoFromLastError();
      return false;
    }
    ScopedHandle file(raw);
    if (!ValidateEvidenceFile(raw, sid, false)) {
      return false;
    }
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    if (!SetFileInformationByHandle(raw, FileDispositionInfo, &disposition, sizeof(disposition))) {
      SetErrnoFromLastError();
      return false;
    }
    return true;
  } catch (...) {
    errno = ENOMEM;
    return false;
  }
}

bool EvidenceGuard::EnumerateFiles(const EvidenceNativeHandle directory,
                                   std::vector<std::string>& names) noexcept {
  try {
    if (directory == INVALID_HANDLE_VALUE) {
      errno = EBADF;
      return false;
    }
    std::wstring pattern;
    if (!FinalPath(directory, pattern)) {
      return false;
    }
    if (!pattern.empty() && pattern.back() != L'\\') {
      pattern.push_back(L'\\');
    }
    pattern.push_back(L'*');
    WIN32_FIND_DATAW entry{};
    HANDLE raw_find = FindFirstFileW(pattern.c_str(), &entry);
    if (raw_find == INVALID_HANDLE_VALUE) {
      const DWORD error = GetLastError();
      if (error == ERROR_FILE_NOT_FOUND) {
        names.clear();
        return true;
      }
      SetLastError(error);
      SetErrnoFromLastError();
      return false;
    }
    std::vector<std::string> collected;
    do {
      const std::wstring_view wide(entry.cFileName);
      if (wide == L"." || wide == L"..") {
        continue;
      }
      const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(),
                                               static_cast<int>(wide.size()), nullptr, 0,
                                               nullptr, nullptr);
      if (required <= 0) {
        const DWORD error = GetLastError();
        FindClose(raw_find);
        SetLastError(error);
        SetErrnoFromLastError();
        return false;
      }
      std::string name(static_cast<std::size_t>(required), '\0');
      if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(),
                              static_cast<int>(wide.size()), name.data(), required,
                              nullptr, nullptr) != required) {
        const DWORD error = GetLastError();
        FindClose(raw_find);
        SetLastError(error);
        SetErrnoFromLastError();
        return false;
      }
      collected.push_back(std::move(name));
    } while (FindNextFileW(raw_find, &entry));
    const DWORD error = GetLastError();
    FindClose(raw_find);
    if (error != ERROR_NO_MORE_FILES) {
      SetLastError(error);
      SetErrnoFromLastError();
      return false;
    }
    names = std::move(collected);
    return true;
  } catch (...) {
    errno = ENOMEM;
    return false;
  }
}

bool EvidenceGuard::PublishFileNoReplace(const EvidenceNativeHandle source_directory,
                                         const std::string& source_name,
                                         const EvidenceNativeHandle target_directory,
                                         const std::string& target_name) noexcept {
  try {
    if (source_directory == INVALID_HANDLE_VALUE || target_directory == INVALID_HANDLE_VALUE ||
        !SafeName(source_name) || !SafeName(target_name)) {
      errno = EINVAL;
      return false;
    }
    const HANDLE source = OpenFile(source_directory, source_name, EvidenceOpenMode::kReadOnly);
    if (source == INVALID_HANDLE_VALUE) {
      return false;
    }
    CloseHandle(source);
    std::wstring source_wide;
    std::wstring target_wide;
    std::wstring source_path;
    std::wstring target_path;
    if (!Utf8ToWide(source_name, source_wide) || !Utf8ToWide(target_name, target_wide) ||
        !ChildPath(source_directory, source_wide, source_path) ||
        !ChildPath(target_directory, target_wide, target_path)) {
      return false;
    }
    if (!MoveFileExW(source_path.c_str(), target_path.c_str(), MOVEFILE_WRITE_THROUGH)) {
      SetErrnoFromLastError();
      return false;
    }
    const HANDLE target = OpenFile(target_directory, target_name, EvidenceOpenMode::kReadOnly);
    if (target == INVALID_HANDLE_VALUE) {
      const int error = errno;
      static_cast<void>(RemoveFile(target_directory, target_name));
      errno = error;
      return false;
    }
    CloseHandle(target);
    return true;
  } catch (...) {
    errno = ENOMEM;
    return false;
  }
}

bool EvidenceGuard::AvailableBytes(const EvidenceNativeHandle directory,
                                   std::uint64_t& available) noexcept {
  try {
    if (directory == INVALID_HANDLE_VALUE) {
      errno = EBADF;
      return false;
    }
    std::wstring path;
    if (!FinalPath(directory, path)) {
      return false;
    }
    ULARGE_INTEGER free_to_caller{};
    if (!GetDiskFreeSpaceExW(path.c_str(), &free_to_caller, nullptr, nullptr)) {
      SetErrnoFromLastError();
      return false;
    }
    available = free_to_caller.QuadPart;
    return true;
  } catch (...) {
    errno = ENOMEM;
    return false;
  }
}

bool EvidenceGuard::SupportsDurableNamePublication(const EvidenceNativeHandle directory) noexcept {
  return FileSystemSupportsWriteThroughNames(directory);
}

EvidenceFileBuffer::~EvidenceFileBuffer() {
  static_cast<void>(Close());
}

void EvidenceFileBuffer::RecordError(const DWORD error) noexcept {
  failed_ = true;
  last_error_ = Win32ToErrno(error);
  errno = last_error_;
}

bool EvidenceFileBuffer::Open(const EvidenceNativeHandle handle, const bool writing) noexcept {
  if (handle == nullptr || handle == INVALID_HANDLE_VALUE || handle_ != INVALID_HANDLE_VALUE) {
    errno = EINVAL;
    return false;
  }
  handle_ = handle;
  writing_ = writing;
  failed_ = false;
  last_error_ = 0;
  if (writing_) {
    setp(buffer_.data(), buffer_.data() + buffer_.size());
  } else {
    setg(nullptr, nullptr, nullptr);
  }
  return true;
}

bool EvidenceFileBuffer::Close() noexcept {
  if (handle_ == INVALID_HANDLE_VALUE) {
    return true;
  }
  const bool flushed = !writing_ || Flush(false);
  const HANDLE handle = std::exchange(handle_, INVALID_HANDLE_VALUE);
  const bool closed = CloseHandle(handle) != FALSE;
  setp(nullptr, nullptr);
  setg(nullptr, nullptr, nullptr);
  if (!closed) {
    RecordError(GetLastError());
  }
  return flushed && closed;
}

int EvidenceFileBuffer::sync() {
  if (!writing_ || handle_ == INVALID_HANDLE_VALUE) {
    return 0;
  }
  const char* begin = pbase();
  const char* const end = pptr();
  while (begin != end) {
    const DWORD requested = static_cast<DWORD>(end - begin);
    DWORD written = 0;
    if (!WriteFile(handle_, begin, requested, &written, nullptr)) {
      const DWORD error = GetLastError();
      if (last_error_ == 0)
        last_error_ = Win32ToErrno(error);
      RecordError(error);
      const std::size_t remaining = static_cast<std::size_t>(end - begin);
      std::memmove(buffer_.data(), begin, remaining);
      setp(buffer_.data(), buffer_.data() + buffer_.size());
      pbump(static_cast<int>(remaining));
      return -1;
    }
    if (written == 0) {
      RecordError(ERROR_WRITE_FAULT);
      const std::size_t remaining = static_cast<std::size_t>(end - begin);
      std::memmove(buffer_.data(), begin, remaining);
      setp(buffer_.data(), buffer_.data() + buffer_.size());
      pbump(static_cast<int>(remaining));
      return -1;
    }
    begin += written;
  }
  setp(buffer_.data(), buffer_.data() + buffer_.size());
  return 0;
}

EvidenceFileBuffer::int_type EvidenceFileBuffer::overflow(const int_type character) {
  if (!writing_ || handle_ == INVALID_HANDLE_VALUE || sync() != 0) {
    return traits_type::eof();
  }
  if (!traits_type::eq_int_type(character, traits_type::eof())) {
    *pptr() = traits_type::to_char_type(character);
    pbump(1);
  }
  return traits_type::not_eof(character);
}

EvidenceFileBuffer::int_type EvidenceFileBuffer::underflow() {
  if (writing_ || handle_ == INVALID_HANDLE_VALUE) {
    return traits_type::eof();
  }
  DWORD received = 0;
  if (!ReadFile(handle_, buffer_.data(), static_cast<DWORD>(buffer_.size()), &received, nullptr)) {
    RecordError(GetLastError());
    return traits_type::eof();
  }
  if (received == 0) {
    return traits_type::eof();
  }
  setg(buffer_.data(), buffer_.data(), buffer_.data() + received);
  return traits_type::to_int_type(*gptr());
}

bool EvidenceFileBuffer::Truncate(const std::uint64_t size) noexcept {
  if (handle_ == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  if (!writing_ || size > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max())) {
    errno = EINVAL;
    return false;
  }
  if (sync() != 0) {
    return false;
  }
  LARGE_INTEGER position{};
  position.QuadPart = static_cast<LONGLONG>(size);
  if (!SetFilePointerEx(handle_, position, nullptr, FILE_BEGIN) || !SetEndOfFile(handle_)) {
    RecordError(GetLastError());
    return false;
  }
  return true;
}

bool EvidenceFileBuffer::Size(std::uint64_t& size) const noexcept {
  if (handle_ == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  LARGE_INTEGER length{};
  if (!GetFileSizeEx(handle_, &length) || length.QuadPart < 0) {
    SetErrnoFromLastError();
    return false;
  }
  size = static_cast<std::uint64_t>(length.QuadPart);
  return true;
}

bool EvidenceFileBuffer::ReadAt(const std::span<std::byte> output,
                                const std::uint64_t offset) const noexcept {
  if (handle_ == INVALID_HANDLE_VALUE ||
      offset > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max()) ||
      output.size() > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max()) - offset) {
    errno = EINVAL;
    return false;
  }
  LARGE_INTEGER zero{};
  LARGE_INTEGER original_position{};
  if (!SetFilePointerEx(handle_, zero, &original_position, FILE_CURRENT)) {
    SetErrnoFromLastError();
    return false;
  }
  LARGE_INTEGER position{};
  position.QuadPart = static_cast<LONGLONG>(offset);
  if (!SetFilePointerEx(handle_, position, nullptr, FILE_BEGIN)) {
    SetErrnoFromLastError();
    return false;
  }

  DWORD read_error = ERROR_SUCCESS;
  int read_errno = 0;
  std::size_t done = 0;
  while (done < output.size()) {
    const DWORD requested =
        static_cast<DWORD>(std::min<std::size_t>(output.size() - done, MAXDWORD));
    DWORD received = 0;
    if (!ReadFile(handle_, output.data() + done, requested, &received, nullptr)) {
      read_error = GetLastError();
      break;
    }
    if (received == 0) {
      read_errno = EIO;
      break;
    }
    done += received;
  }

  // ReadAt is position-independent, like POSIX pread. Restore the shared
  // synchronous file pointer even when the read itself fails.
  if (!SetFilePointerEx(handle_, original_position, nullptr, FILE_BEGIN)) {
    SetErrnoFromLastError();
    return false;
  }
  if (read_error != ERROR_SUCCESS) {
    SetLastError(read_error);
    SetErrnoFromLastError();
    return false;
  }
  if (read_errno != 0) {
    errno = read_errno;
    return false;
  }
  return true;
}

bool EvidenceFileBuffer::WriteAt(const std::span<const std::byte> input,
                                 const std::uint64_t offset) noexcept {
  if (handle_ == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  if (!writing_ || offset > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max()) ||
      input.size() > static_cast<std::uint64_t>(std::numeric_limits<LONGLONG>::max()) - offset) {
    errno = EINVAL;
    return false;
  }
  if (sync() != 0) {
    return false;
  }
  LARGE_INTEGER position{};
  position.QuadPart = static_cast<LONGLONG>(offset);
  if (!SetFilePointerEx(handle_, position, nullptr, FILE_BEGIN)) {
    SetErrnoFromLastError();
    return false;
  }
  std::size_t done = 0;
  while (done < input.size()) {
    const DWORD requested =
        static_cast<DWORD>(std::min<std::size_t>(input.size() - done, MAXDWORD));
    DWORD written = 0;
    if (!WriteFile(handle_, input.data() + done, requested, &written, nullptr)) {
      RecordError(GetLastError());
      return false;
    }
    if (written == 0) {
      RecordError(ERROR_WRITE_FAULT);
      return false;
    }
    done += written;
  }
  return true;
}

bool EvidenceFileBuffer::Flush(const bool full) noexcept {
  static_cast<void>(full);
  if (handle_ == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  if (sync() != 0) {
    return false;
  }
  if (!FlushFileBuffers(handle_)) {
    RecordError(GetLastError());
    return false;
  }
  return true;
}

void EvidenceFile::Open(const EvidenceNativeHandle handle, const bool writing) noexcept {
  if (!buffer_.Open(handle, writing)) {
    setstate(std::ios::badbit);
  }
}

void EvidenceFile::close() noexcept {
  if (!buffer_.Close()) {
    setstate(std::ios::badbit);
  }
}

EvidenceDirectory::~EvidenceDirectory() {
  if (handle_ != INVALID_HANDLE_VALUE) {
    CloseHandle(handle_);
  }
}

bool EvidenceDirectory::Open(const EvidenceNativeHandle parent, const std::string& name) noexcept {
  try {
    if (handle_ != INVALID_HANDLE_VALUE || parent == INVALID_HANDLE_VALUE ||
        !EvidenceGuard::SafeName(name)) {
      errno = EINVAL;
      return false;
    }
    std::wstring wide_name;
    if (!Utf8ToWide(name, wide_name)) {
      return false;
    }
    std::wstring parent_path;
    if (!FinalPath(parent, parent_path)) {
      return false;
    }
    if (!parent_path.empty() && parent_path.back() != L'\\') {
      parent_path.push_back(L'\\');
    }
    const std::wstring target_path = parent_path + wide_name;

    HANDLE raw =
        CreateFileW(target_path.c_str(),
                    FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    DWORD open_error = raw == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    ScopedHandle opened(raw);
    bool created_private = false;

    if (raw == INVALID_HANDLE_VALUE &&
        (open_error == ERROR_FILE_NOT_FOUND || open_error == ERROR_PATH_NOT_FOUND)) {
      std::wstring sid;
      if (!CurrentSid(sid)) {
        return false;
      }
      ScopedLocalMemory descriptor;
      SECURITY_ATTRIBUTES security{};
      if (!PrivateSecurityDescriptor(sid, descriptor, security)) {
        return false;
      }
      const std::wstring temporary_name = TemporaryName(L".reb-dir");
      const std::wstring temporary_path = parent_path + temporary_name;
      if (!CreateDirectoryW(temporary_path.c_str(), &security)) {
        SetErrnoFromLastError();
        return false;
      }
      if (!MoveFileExW(temporary_path.c_str(), target_path.c_str(), MOVEFILE_WRITE_THROUGH)) {
        const DWORD move_error = GetLastError();
        (void)RemoveDirectoryW(temporary_path.c_str());
        if (move_error != ERROR_ALREADY_EXISTS && move_error != ERROR_FILE_EXISTS) {
          errno = Win32ToErrno(move_error);
          return false;
        }
      } else {
        created_private = true;
      }

      raw = CreateFileW(target_path.c_str(),
                        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      open_error = raw == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
      opened = ScopedHandle(raw);
    }

    if (opened.get() == INVALID_HANDLE_VALUE) {
      errno = Win32ToErrno(open_error);
      return false;
    }
    std::wstring sid;
    if (!CurrentSid(sid) || !ValidateDirectoryHandle(opened.get(), sid, created_private)) {
      return false;
    }
    handle_ = opened.release();
    return true;
  } catch (...) {
    errno = ENOMEM;
    return false;
  }
}

bool SyncEvidenceDirectory(const EvidenceNativeHandle directory) noexcept {
  if (directory == INVALID_HANDLE_VALUE) {
    errno = EBADF;
    return false;
  }
  // Directory names created by this backend are published with
  // MOVEFILE_WRITE_THROUGH. Windows has no documented, unprivileged Win32
  // directory-handle flush equivalent to POSIX fsync(dirfd).
  if (!EvidenceGuard::SupportsDurableNamePublication(directory)) {
    errno = ENOTSUP;
    return false;
  }
  return true;
}

}  // namespace reb

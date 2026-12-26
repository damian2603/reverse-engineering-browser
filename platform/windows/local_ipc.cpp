#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "local_ipc.hpp"

#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <utility>
#include <vector>

namespace reb::windows {
namespace {

constexpr std::wstring_view kPipePrefix = L"\\\\.\\pipe\\";
constexpr DWORD kPipeBufferBytes = 64U * 1024U;

std::string ErrorText(const char* operation, const DWORD code) {
  return std::string(operation) + " failed with Win32 error " + std::to_string(code);
}

bool ValidPipeName(const std::wstring_view name, std::string& error) {
  if (name.size() <= kPipePrefix.size() || name.size() > 240 ||
      name.substr(0, kPipePrefix.size()) != kPipePrefix) {
    error = "Named Pipe name must be a local \\\\.\\pipe\\ endpoint no longer than 240 characters";
    return false;
  }
  for (const wchar_t character : name.substr(kPipePrefix.size())) {
    const bool accepted = (character >= L'a' && character <= L'z') ||
                          (character >= L'A' && character <= L'Z') ||
                          (character >= L'0' && character <= L'9') || character == L'-' ||
                          character == L'_' || character == L'.';
    if (!accepted) {
      error = "Named Pipe name contains a character outside the portable endpoint alphabet";
      return false;
    }
  }
  return true;
}

class ScopedHandle final {
 public:
  explicit ScopedHandle(const HANDLE handle = nullptr) noexcept : handle_(handle) {}
  ~ScopedHandle() {
    if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
      CloseHandle(handle_);
    }
  }
  ScopedHandle(const ScopedHandle&) = delete;
  ScopedHandle& operator=(const ScopedHandle&) = delete;
  [[nodiscard]] HANDLE get() const noexcept { return handle_; }
  [[nodiscard]] HANDLE release() noexcept {
    const HANDLE value = handle_;
    handle_ = nullptr;
    return value;
  }

 private:
  HANDLE handle_;
};

class ScopedLocalMemory final {
 public:
  explicit ScopedLocalMemory(void* value = nullptr) noexcept : value_(value) {}
  ~ScopedLocalMemory() {
    if (value_ != nullptr) {
      LocalFree(static_cast<HLOCAL>(value_));
    }
  }
  ScopedLocalMemory(const ScopedLocalMemory&) = delete;
  ScopedLocalMemory& operator=(const ScopedLocalMemory&) = delete;
  [[nodiscard]] void* get() const noexcept { return value_; }

 private:
  void* value_;
};

bool SidFromToken(const HANDLE token, std::wstring& sid, std::string& error) {
  DWORD required = 0;
  SetLastError(ERROR_SUCCESS);
  (void)GetTokenInformation(token, TokenUser, nullptr, 0, &required);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required < sizeof(TOKEN_USER)) {
    error = ErrorText("GetTokenInformation(TokenUser size)", GetLastError());
    return false;
  }

  std::vector<std::byte> storage(required);
  auto* const user = reinterpret_cast<TOKEN_USER*>(storage.data());
  if (!GetTokenInformation(token, TokenUser, user, required, &required)) {
    error = ErrorText("GetTokenInformation(TokenUser)", GetLastError());
    return false;
  }

  LPWSTR text = nullptr;
  if (!ConvertSidToStringSidW(user->User.Sid, &text)) {
    error = ErrorText("ConvertSidToStringSidW", GetLastError());
    return false;
  }
  ScopedLocalMemory release_text(text);
  sid.assign(text);
  return true;
}

bool PeerSid(const HANDLE pipe, std::wstring& sid, std::string& error) {
  if (!ImpersonateNamedPipeClient(pipe)) {
    error = ErrorText("ImpersonateNamedPipeClient", GetLastError());
    return false;
  }

  HANDLE raw_token = nullptr;
  const BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &raw_token);
  const DWORD open_error = opened ? ERROR_SUCCESS : GetLastError();
  const BOOL reverted = RevertToSelf();
  if (!reverted) {
    if (raw_token != nullptr) {
      CloseHandle(raw_token);
    }
    error = ErrorText("RevertToSelf", GetLastError());
    return false;
  }
  if (!opened) {
    error = ErrorText("OpenThreadToken(client)", open_error);
    return false;
  }

  ScopedHandle token(raw_token);
  return SidFromToken(token.get(), sid, error);
}

int HexValue(const char value) noexcept {
  if (value >= '0' && value <= '9')
    return value - '0';
  if (value >= 'a' && value <= 'f')
    return value - 'a' + 10;
  if (value >= 'A' && value <= 'F')
    return value - 'A' + 10;
  return -1;
}

std::string EncodeToken(const LocalIpcToken& token) {
  constexpr char kHex[] = "0123456789abcdef";
  std::string encoded(token.size() * 2, '\0');
  for (std::size_t index = 0; index < token.size(); ++index) {
    const unsigned value = std::to_integer<unsigned>(token[index]);
    encoded[index * 2] = kHex[value >> 4];
    encoded[index * 2 + 1] = kHex[value & 0x0fU];
  }
  return encoded;
}

bool DecodeToken(const std::string_view encoded, LocalIpcToken& token) noexcept {
  if (encoded.size() != token.size() * 2)
    return false;
  for (std::size_t index = 0; index < token.size(); ++index) {
    const int high = HexValue(encoded[index * 2]);
    const int low = HexValue(encoded[index * 2 + 1]);
    if (high < 0 || low < 0)
      return false;
    token[index] = static_cast<std::byte>((high << 4) | low);
  }
  return true;
}

bool ValidateTokenFileSecurity(const HANDLE file,
                               const std::wstring& expected_sid,
                               std::string& error) {
  PSID owner = nullptr;
  PACL dacl = nullptr;
  PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
  const DWORD status =
      GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                      &owner, nullptr, &dacl, nullptr, &raw_descriptor);
  if (status != ERROR_SUCCESS) {
    error = ErrorText("GetSecurityInfo(token file)", status);
    return false;
  }
  ScopedLocalMemory descriptor(raw_descriptor);

  PSID raw_expected_sid = nullptr;
  if (!ConvertStringSidToSidW(expected_sid.c_str(), &raw_expected_sid)) {
    error = ErrorText("ConvertStringSidToSidW(token owner)", GetLastError());
    return false;
  }
  ScopedLocalMemory expected_sid_storage(raw_expected_sid);
  if (owner == nullptr || !EqualSid(owner, raw_expected_sid)) {
    error = "Token file owner is not the current user";
    return false;
  }

  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  if (!GetSecurityDescriptorControl(raw_descriptor, &control, &revision) ||
      (control & SE_DACL_PROTECTED) == 0 || dacl == nullptr) {
    error = "Token file must have a protected, non-null DACL";
    return false;
  }

  ACL_SIZE_INFORMATION acl_info{};
  if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation) ||
      acl_info.AceCount != 1) {
    error = "Token file DACL must contain exactly one access entry";
    return false;
  }

  void* raw_ace = nullptr;
  if (!GetAce(dacl, 0, &raw_ace) || raw_ace == nullptr) {
    error = ErrorText("GetAce(token file DACL)", GetLastError());
    return false;
  }
  const auto* const ace = static_cast<const ACE_HEADER*>(raw_ace);
  if (ace->AceType != ACCESS_ALLOWED_ACE_TYPE || ace->AceFlags != 0) {
    error = "Token file DACL contains an unexpected ACE type or inheritance flag";
    return false;
  }
  const auto* const allowed = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
  if (!EqualSid(reinterpret_cast<PSID>(const_cast<DWORD*>(&allowed->SidStart)), raw_expected_sid)) {
    error = "Token file DACL grants access to an unexpected SID";
    return false;
  }
  return true;
}

bool ValidateTokenFileHandle(const HANDLE file,
                             const std::wstring& expected_sid,
                             std::uint64_t& file_size,
                             std::string& error,
                             const bool allow_empty = false) {
  if (GetFileType(file) != FILE_TYPE_DISK) {
    error = "Token handle is not a regular disk file";
    return false;
  }
  FILE_ATTRIBUTE_TAG_INFO attributes{};
  if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, &attributes, sizeof(attributes))) {
    error = ErrorText("GetFileInformationByHandleEx(FileAttributeTagInfo)", GetLastError());
    return false;
  }
  if ((attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
      (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    error = "Token path must refer to a regular file, not a directory or reparse point";
    return false;
  }

  FILE_STANDARD_INFO standard{};
  if (!GetFileInformationByHandleEx(file, FileStandardInfo, &standard, sizeof(standard))) {
    error = ErrorText("GetFileInformationByHandleEx(FileStandardInfo)", GetLastError());
    return false;
  }
  if (standard.Directory || standard.NumberOfLinks != 1 || standard.EndOfFile.QuadPart < 0) {
    error = "Token file must be a non-directory file with exactly one hard link";
    return false;
  }
  file_size = static_cast<std::uint64_t>(standard.EndOfFile.QuadPart);
  if ((allow_empty && file_size != 0) || (!allow_empty && file_size != 64 && file_size != 65)) {
    error = allow_empty
                ? "New token file unexpectedly contains data before the token write"
                : "Token file must contain 64 hexadecimal characters and an optional newline";
    return false;
  }
  return ValidateTokenFileSecurity(file, expected_sid, error);
}

bool ReadTokenFile(const HANDLE file, LocalIpcToken& token, std::string& error) {
  std::wstring sid;
  if (!CurrentUserSid(sid, error))
    return false;
  std::uint64_t size = 0;
  if (!ValidateTokenFileHandle(file, sid, size, error))
    return false;

  std::array<char, 65> buffer{};
  std::size_t offset = 0;
  while (offset < size) {
    DWORD received = 0;
    const DWORD requested = static_cast<DWORD>(size - offset);
    if (!ReadFile(file, buffer.data() + offset, requested, &received, nullptr)) {
      error = ErrorText("ReadFile(token file)", GetLastError());
      return false;
    }
    if (received == 0) {
      error = "Token file ended before its declared length";
      return false;
    }
    offset += received;
  }

  std::string_view encoded(buffer.data(), static_cast<std::size_t>(size));
  if (!encoded.empty() && encoded.back() == '\n')
    encoded.remove_suffix(1);
  if (!DecodeToken(encoded, token)) {
    error = "Token file must contain exactly 64 hexadecimal characters";
    return false;
  }
  return true;
}

bool WriteTokenFile(const HANDLE file, const LocalIpcToken& token, std::string& error) {
  const std::string encoded = EncodeToken(token) + '\n';
  std::size_t offset = 0;
  while (offset < encoded.size()) {
    DWORD written = 0;
    const DWORD requested = static_cast<DWORD>(encoded.size() - offset);
    if (!WriteFile(file, encoded.data() + offset, requested, &written, nullptr)) {
      error = ErrorText("WriteFile(token file)", GetLastError());
      return false;
    }
    if (written == 0) {
      error = "Token file write made no progress";
      return false;
    }
    offset += written;
  }
  if (!FlushFileBuffers(file)) {
    error = ErrorText("FlushFileBuffers(token file)", GetLastError());
    return false;
  }
  return true;
}

bool FillRandomToken(LocalIpcToken& token, std::string& error) {
  const NTSTATUS status =
      BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(token.data()),
                      static_cast<ULONG>(token.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (status < 0) {
    error = "BCryptGenRandom failed with NTSTATUS " +
            std::to_string(static_cast<std::uint32_t>(status));
    return false;
  }
  return true;
}

bool ConstantTimeTokenEquals(const LocalIpcToken& left, const LocalIpcToken& right) noexcept {
  unsigned difference = 0;
  for (std::size_t index = 0; index < left.size(); ++index) {
    difference |= std::to_integer<unsigned>(left[index] ^ right[index]);
  }
  return difference == 0;
}

bool ReservedBytesAreZero(const LocalIpcHello& hello) noexcept {
  return std::ranges::all_of(hello.reserved,
                             [](const std::byte value) { return value == std::byte{0}; });
}

using Deadline = std::chrono::steady_clock::time_point;

Deadline MakeDeadline(const DWORD timeout_ms) {
  if (timeout_ms == INFINITE) {
    return Deadline::max();
  }
  return std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
}

DWORD RemainingMs(const Deadline deadline) {
  if (deadline == Deadline::max()) {
    return INFINITE;
  }
  const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                             deadline - std::chrono::steady_clock::now())
                             .count();
  if (remaining <= 0) {
    return 0;
  }
  return static_cast<DWORD>(std::min<std::int64_t>(remaining, MAXDWORD - 1));
}

// Waits for one overlapped operation. On timeout, cancellation is completed
// before the OVERLAPPED/event storage leaves scope.
bool CompleteOverlapped(const HANDLE pipe,
                        OVERLAPPED& operation,
                        const DWORD timeout_ms,
                        DWORD& transferred,
                        std::string& error,
                        const HANDLE cancel_event = nullptr) {
  if (cancel_event != nullptr && cancel_event == operation.hEvent) {
    error = "Cancellation event must be distinct from the I/O event";
    return false;
  }

  HANDLE wait_handles[2] = {operation.hEvent, operation.hEvent};
  DWORD wait_count = 1;
  if (cancel_event != nullptr) {
    // Put cancellation first so stop takes priority if both are signaled.
    wait_handles[0] = cancel_event;
    wait_handles[1] = operation.hEvent;
    wait_count = 2;
  }
  const DWORD wait = WaitForMultipleObjects(wait_count, wait_handles, FALSE, timeout_ms);
  const bool cancelled = cancel_event != nullptr && wait == WAIT_OBJECT_0;
  const bool completed = wait == (cancel_event != nullptr ? WAIT_OBJECT_0 + 1U : WAIT_OBJECT_0);
  const bool timed_out = wait == WAIT_TIMEOUT;

  if (cancelled || timed_out || wait == WAIT_FAILED || !completed) {
    const DWORD code =
        wait == WAIT_FAILED ? GetLastError()
                            : (cancelled ? ERROR_CANCELLED
                                         : (timed_out ? ERROR_TIMEOUT : ERROR_GEN_FAILURE));
    (void)CancelIoEx(pipe, &operation);
    (void)WaitForSingleObject(operation.hEvent, INFINITE);
    // Cancellation races with a completed read/write. If the operation won
    // the race, preserve its bytes rather than reporting cancellation after
    // the kernel already transferred them.
    if (GetOverlappedResult(pipe, &operation, &transferred, FALSE)) {
      error.clear();
      return true;
    }
    const DWORD completion_error = GetLastError();
    if (!cancelled && !timed_out && wait != WAIT_FAILED && !completed) {
      error = ErrorText("WaitForMultipleObjects(unexpected result)", wait);
    } else if (cancelled && completion_error == ERROR_OPERATION_ABORTED) {
      error = "Named Pipe I/O cancelled by stop event";
    } else if (timed_out && completion_error == ERROR_OPERATION_ABORTED) {
      error = "Named Pipe I/O timed out";
    } else if (wait == WAIT_FAILED) {
      error = ErrorText("WaitForMultipleObjects(Named Pipe I/O)", code);
    } else {
      error = ErrorText("GetOverlappedResult after cancellation", completion_error);
    }
    return false;
  }
  if (!GetOverlappedResult(pipe, &operation, &transferred, FALSE)) {
    error = ErrorText("GetOverlappedResult", GetLastError());
    return false;
  }
  return true;
}

}  // namespace

bool CurrentUserSid(std::wstring& sid, std::string& error) {
  HANDLE raw_token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
    error = ErrorText("OpenProcessToken", GetLastError());
    return false;
  }
  ScopedHandle token(raw_token);
  return SidFromToken(token.get(), sid, error);
}

bool LoadLocalIpcToken(const std::wstring_view path, LocalIpcToken& token, std::string& error) {
  if (path.empty() || path.find(L'\0') != std::wstring_view::npos) {
    error = "Token file path is empty or contains an embedded null";
    return false;
  }
  const std::wstring file_path(path);
  HANDLE raw_file =
      CreateFileW(file_path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr,
                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (raw_file == INVALID_HANDLE_VALUE) {
    const DWORD open_error = GetLastError();
    error = ErrorText("CreateFileW(open token file)", open_error);
    SetLastError(open_error);
    return false;
  }
  ScopedHandle file(raw_file);
  return ReadTokenFile(file.get(), token, error);
}

bool LoadOrCreateLocalIpcToken(const std::wstring_view path,
                               LocalIpcToken& token,
                               std::string& error) {
  if (path.empty() || path.find(L'\0') != std::wstring_view::npos) {
    error = "Token file path is empty or contains an embedded null";
    return false;
  }
  const std::wstring file_path(path);

  std::wstring owner_sid;
  if (!CurrentUserSid(owner_sid, error))
    return false;
  const std::wstring sddl = L"O:" + owner_sid + L"D:P(A;;GA;;;" + owner_sid + L")";
  PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                            &raw_descriptor, nullptr)) {
    error = ErrorText("ConvertStringSecurityDescriptorToSecurityDescriptorW(token file)",
                      GetLastError());
    return false;
  }
  ScopedLocalMemory descriptor(raw_descriptor);
  SECURITY_ATTRIBUTES security{};
  security.nLength = static_cast<DWORD>(sizeof(security));
  security.lpSecurityDescriptor = descriptor.get();
  security.bInheritHandle = FALSE;

  HANDLE raw_file = CreateFileW(
      file_path.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE, 0, &security,
      CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (raw_file == INVALID_HANDLE_VALUE) {
    const DWORD open_error = GetLastError();
    if (open_error != ERROR_FILE_EXISTS && open_error != ERROR_ALREADY_EXISTS) {
      error = ErrorText("CreateFileW(create token file)", open_error);
      return false;
    }

    // Another session launcher may have won CREATE_NEW and still be flushing
    // the file. Retry only the sharing violation; malformed or insecure files
    // fail closed immediately.
    for (unsigned attempt = 0; attempt < 80; ++attempt) {
      if (LoadLocalIpcToken(path, token, error))
        return true;
      if (GetLastError() != ERROR_SHARING_VIOLATION)
        return false;
      Sleep(25);
    }
    error = "Timed out waiting for another process to finish creating the token file";
    return false;
  }

  ScopedHandle file(raw_file);
  std::uint64_t size = 0;
  if (!ValidateTokenFileHandle(file.get(), owner_sid, size, error, true)) {
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    (void)SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition,
                                     sizeof(disposition));
    return false;
  }

  if (!FillRandomToken(token, error) || !WriteTokenFile(file.get(), token, error)) {
    // Deletion is requested by handle, not by path, so cleanup cannot unlink a
    // replacement file supplied at the same path.
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    (void)SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition,
                                     sizeof(disposition));
    return false;
  }
  error.clear();
  return true;
}

NamedPipe::~NamedPipe() {
  Close();
}

NamedPipe::NamedPipe(NamedPipe&& other) noexcept
    : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)),
      server_(std::exchange(other.server_, false)),
      connected_(std::exchange(other.connected_, false)),
      authenticated_(std::exchange(other.authenticated_, false)),
      owner_sid_(std::move(other.owner_sid_)),
      pending_hello_(std::exchange(other.pending_hello_, LocalIpcHello{})),
      hello_offset_(std::exchange(other.hello_offset_, 0)),
      peer_identity_checked_(std::exchange(other.peer_identity_checked_, false)),
      client_process_id_(std::exchange(other.client_process_id_, 0)) {}

NamedPipe& NamedPipe::operator=(NamedPipe&& other) noexcept {
  if (this != &other) {
    Close();
    handle_ = std::exchange(other.handle_, INVALID_HANDLE_VALUE);
    server_ = std::exchange(other.server_, false);
    connected_ = std::exchange(other.connected_, false);
    authenticated_ = std::exchange(other.authenticated_, false);
    owner_sid_ = std::move(other.owner_sid_);
    pending_hello_ = std::exchange(other.pending_hello_, LocalIpcHello{});
    hello_offset_ = std::exchange(other.hello_offset_, 0);
    peer_identity_checked_ = std::exchange(other.peer_identity_checked_, false);
    client_process_id_ = std::exchange(other.client_process_id_, 0);
  }
  return *this;
}

bool NamedPipe::CreateServer(const std::wstring_view pipe_name,
                             NamedPipe& output,
                             std::string& error) {
  return CreateServerInstance(pipe_name, true, output, error);
}

bool NamedPipe::CreateServerInstance(const std::wstring_view pipe_name,
                                     const bool first_instance,
                                     NamedPipe& output,
                                     std::string& error) {
  if (output.valid()) {
    error = "Output Named Pipe already owns a handle";
    return false;
  }
  if (!ValidPipeName(pipe_name, error)) {
    return false;
  }

  std::wstring owner_sid;
  if (!CurrentUserSid(owner_sid, error)) {
    return false;
  }
  const std::wstring sddl = L"D:P(A;;GA;;;" + owner_sid + L")";
  PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                            &raw_descriptor, nullptr)) {
    error = ErrorText("ConvertStringSecurityDescriptorToSecurityDescriptorW", GetLastError());
    return false;
  }
  ScopedLocalMemory descriptor(raw_descriptor);
  SECURITY_ATTRIBUTES security{};
  security.nLength = static_cast<DWORD>(sizeof(security));
  security.lpSecurityDescriptor = descriptor.get();
  security.bInheritHandle = FALSE;

  const std::wstring name(pipe_name);
  const DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                          (first_instance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0U);
  const DWORD pipe_mode =
      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
  HANDLE pipe = CreateNamedPipeW(name.c_str(), open_mode, pipe_mode, PIPE_UNLIMITED_INSTANCES,
                                 kPipeBufferBytes, kPipeBufferBytes, 0, &security);
  if (pipe == INVALID_HANDLE_VALUE) {
    error = ErrorText("CreateNamedPipeW", GetLastError());
    return false;
  }

  output.handle_ = pipe;
  output.server_ = true;
  output.connected_ = false;
  output.authenticated_ = false;
  output.owner_sid_ = std::move(owner_sid);
  output.pending_hello_ = {};
  output.hello_offset_ = 0;
  output.peer_identity_checked_ = false;
  output.client_process_id_ = 0;
  error.clear();
  return true;
}

bool NamedPipe::ConnectClient(const std::wstring_view pipe_name,
                              const DWORD timeout_ms,
                              NamedPipe& output,
                              std::string& error,
                              const HANDLE cancel_event) {
  if (output.valid()) {
    error = "Output Named Pipe already owns a handle";
    return false;
  }
  if (!ValidPipeName(pipe_name, error)) {
    return false;
  }

  const Deadline deadline = MakeDeadline(timeout_ms);
  const std::wstring name(pipe_name);
  for (;;) {
    if (cancel_event != nullptr && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0) {
      error = "Named Pipe connect cancelled by stop event";
      return false;
    }
    const DWORD remaining = RemainingMs(deadline);
    if (remaining == 0) {
      error = "Timed out waiting for the local Named Pipe";
      return false;
    }
    const DWORD wait_slice = remaining == INFINITE ? 50U : std::min<DWORD>(remaining, 50U);
    if (!WaitNamedPipeW(name.c_str(), wait_slice)) {
      const DWORD code = GetLastError();
      if (code != ERROR_FILE_NOT_FOUND && code != ERROR_PIPE_BUSY && code != ERROR_SEM_TIMEOUT) {
        error = ErrorText("WaitNamedPipeW", code);
        return false;
      }
      if (RemainingMs(deadline) == 0) {
        error = "Timed out waiting for the local Named Pipe";
        return false;
      }
      if (cancel_event != nullptr && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0) {
        error = "Named Pipe connect cancelled by stop event";
        return false;
      }
      Sleep(1);
      continue;
    }

    HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                              FILE_FLAG_OVERLAPPED, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
      const DWORD code = GetLastError();
      if (code == ERROR_PIPE_BUSY || code == ERROR_FILE_NOT_FOUND) {
        if (RemainingMs(deadline) == 0) {
          error = "Timed out opening the local Named Pipe";
          return false;
        }
        Sleep(10);
        continue;
      }
      error = ErrorText("CreateFileW(Named Pipe)", code);
      return false;
    }

    DWORD mode = PIPE_READMODE_BYTE;
    if (!SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr)) {
      const DWORD code = GetLastError();
      CloseHandle(pipe);
      error = ErrorText("SetNamedPipeHandleState", code);
      return false;
    }

    if (cancel_event != nullptr && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0) {
      CloseHandle(pipe);
      error = "Named Pipe connect cancelled by stop event";
      return false;
    }

    output.handle_ = pipe;
    output.server_ = false;
    output.connected_ = true;
    output.authenticated_ = false;
    output.owner_sid_.clear();
    output.pending_hello_ = {};
    output.hello_offset_ = 0;
    output.peer_identity_checked_ = false;
    output.client_process_id_ = 0;
    error.clear();
    return true;
  }
}

bool NamedPipe::AcceptClient(const DWORD timeout_ms,
                             std::string& error,
                             const HANDLE cancel_event) {
  if (!valid() || !server_ || connected_) {
    error = "AcceptClient requires an unconnected server Named Pipe";
    return false;
  }

  ScopedHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (event.get() == nullptr) {
    error = ErrorText("CreateEventW(ConnectNamedPipe)", GetLastError());
    return false;
  }
  OVERLAPPED operation{};
  operation.hEvent = event.get();
  const BOOL connected = ConnectNamedPipe(handle_, &operation);
  if (connected) {
    connected_ = true;
    error.clear();
    return true;
  }

  const DWORD code = GetLastError();
  if (code == ERROR_PIPE_CONNECTED) {
    connected_ = true;
    error.clear();
    return true;
  }
  if (code != ERROR_IO_PENDING) {
    error = ErrorText("ConnectNamedPipe", code);
    return false;
  }

  DWORD transferred = 0;
  if (!CompleteOverlapped(handle_, operation, timeout_ms, transferred, error, cancel_event)) {
    return false;
  }
  connected_ = true;
  error.clear();
  return true;
}

bool NamedPipe::AuthenticateClient(const LocalIpcToken& expected_token,
                                   const std::uint64_t expected_session_id,
                                   std::uint32_t& client_process_id,
                                   const DWORD timeout_ms,
                                   std::string& error,
                                   const HANDLE cancel_event) {
  if (!valid() || !server_ || !connected_ || authenticated_ || expected_session_id == 0) {
    error = "AuthenticateClient requires a connected server pipe and nonzero session ID";
    return false;
  }

  if (client_process_id_ == 0) {
    ULONG process_id = 0;
    if (!GetNamedPipeClientProcessId(handle_, &process_id) || process_id == 0) {
      error = ErrorText("GetNamedPipeClientProcessId", GetLastError());
      return false;
    }
    client_process_id_ = static_cast<std::uint32_t>(process_id);
  }

  // Preserve partial hello bytes across stop/timeout. A broker can resume the
  // same authentication during its bounded drain instead of losing bytes
  // already consumed from the byte stream.
  const Deadline deadline = MakeDeadline(timeout_ms);
  auto hello_bytes =
      std::span<std::byte>(reinterpret_cast<std::byte*>(&pending_hello_), sizeof(pending_hello_));
  while (hello_offset_ < hello_bytes.size()) {
    const DWORD remaining = RemainingMs(deadline);
    if (remaining == 0) {
      error = "Named Pipe authentication timed out";
      return false;
    }
    std::size_t received = 0;
    if (!ReadSomeImpl(hello_bytes.subspan(hello_offset_), received, remaining, error,
                      cancel_event)) {
      return false;
    }
    hello_offset_ += received;
  }

  if (!peer_identity_checked_) {
    // Impersonation is only reliable after the client has sent data, which the
    // fixed-size hello above now guarantees.
    std::wstring peer_sid;
    if (!PeerSid(handle_, peer_sid, error)) {
      return false;
    }
    if (peer_sid != owner_sid_) {
      error = "Named Pipe client SID does not match the session owner";
      return false;
    }
    peer_identity_checked_ = true;
  }

  const LocalIpcHello& hello = pending_hello_;
  if (hello.magic != kLocalIpcMagic || hello.version != kLocalIpcVersion ||
      hello.size != sizeof(LocalIpcHello) || hello.session_id != expected_session_id ||
      !ReservedBytesAreZero(hello) || !ConstantTimeTokenEquals(hello.token, expected_token)) {
    error = "Named Pipe hello failed protocol, session or token validation";
    return false;
  }

  client_process_id = client_process_id_;
  authenticated_ = true;
  error.clear();
  return true;
}

bool NamedPipe::ReadSome(const std::span<std::byte> output,
                         std::size_t& bytes_read,
                         const DWORD timeout_ms,
                         std::string& error,
                         const HANDLE cancel_event) const {
  if (!valid() || !connected_ || (server_ && !authenticated_)) {
    error = "ReadSome requires a connected authenticated Named Pipe";
    return false;
  }
  return ReadSomeImpl(output, bytes_read, timeout_ms, error, cancel_event);
}

bool NamedPipe::ReadSomeImpl(const std::span<std::byte> output,
                             std::size_t& bytes_read,
                             const DWORD timeout_ms,
                             std::string& error,
                             const HANDLE cancel_event) const {
  bytes_read = 0;
  if (!valid() || !connected_) {
    error = "ReadSome requires a connected Named Pipe";
    return false;
  }
  if (output.size() > kMaxNamedPipeIoBytes) {
    error = "Named Pipe read exceeds the maximum I/O bound";
    return false;
  }
  if (output.empty()) {
    error.clear();
    return true;
  }

  ScopedHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
  if (event.get() == nullptr) {
    error = ErrorText("CreateEventW(ReadFile)", GetLastError());
    return false;
  }
  OVERLAPPED operation{};
  operation.hEvent = event.get();
  DWORD transferred = 0;
  const DWORD requested =
      static_cast<DWORD>(std::min<std::size_t>(output.size(), std::numeric_limits<DWORD>::max()));
  const BOOL read = ReadFile(handle_, output.data(), requested, &transferred, &operation);
  if (!read) {
    const DWORD code = GetLastError();
    if (code != ERROR_IO_PENDING) {
      error = ErrorText("ReadFile(Named Pipe)", code);
      return false;
    }
    if (!CompleteOverlapped(handle_, operation, timeout_ms, transferred, error, cancel_event)) {
      return false;
    }
  }
  if (transferred == 0) {
    error = "Named Pipe closed before a byte could be read";
    return false;
  }
  bytes_read = transferred;
  error.clear();
  return true;
}

bool NamedPipe::ReadExact(const std::span<std::byte> output,
                          const DWORD timeout_ms,
                          std::string& error,
                          const HANDLE cancel_event) const {
  if (server_ && !authenticated_) {
    error = "Server Named Pipe reads require a successfully authenticated client";
    return false;
  }
  return ReadExactImpl(output, timeout_ms, error, cancel_event);
}

bool NamedPipe::ReadExactImpl(const std::span<std::byte> output,
                              const DWORD timeout_ms,
                              std::string& error,
                              const HANDLE cancel_event) const {
  if (!valid() || !connected_) {
    error = "ReadExact requires a connected Named Pipe";
    return false;
  }
  if (output.size() > kMaxNamedPipeIoBytes) {
    error = "Named Pipe read exceeds the maximum exact-I/O bound";
    return false;
  }

  const Deadline deadline = MakeDeadline(timeout_ms);
  std::size_t offset = 0;
  while (offset < output.size()) {
    const DWORD remaining = RemainingMs(deadline);
    if (remaining == 0) {
      error = "Named Pipe read timed out";
      return false;
    }
    const DWORD chunk = static_cast<DWORD>(
        std::min<std::size_t>(output.size() - offset, std::numeric_limits<DWORD>::max()));

    ScopedHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (event.get() == nullptr) {
      error = ErrorText("CreateEventW(ReadFile)", GetLastError());
      return false;
    }
    OVERLAPPED operation{};
    operation.hEvent = event.get();
    DWORD transferred = 0;
    const BOOL read = ReadFile(handle_, output.data() + offset, chunk, &transferred, &operation);
    if (!read) {
      const DWORD code = GetLastError();
      if (code != ERROR_IO_PENDING) {
        error = ErrorText("ReadFile(Named Pipe)", code);
        return false;
      }
      if (!CompleteOverlapped(handle_, operation, remaining, transferred, error, cancel_event)) {
        return false;
      }
    }
    if (transferred == 0) {
      error = "Named Pipe closed before the exact read completed";
      return false;
    }
    offset += transferred;
  }
  error.clear();
  return true;
}

bool NamedPipe::WriteExact(const std::span<const std::byte> input,
                           const DWORD timeout_ms,
                           std::string& error,
                           const HANDLE cancel_event) const {
  if (server_ && !authenticated_) {
    error = "Server Named Pipe writes require a successfully authenticated client";
    return false;
  }
  return WriteExactImpl(input, timeout_ms, error, cancel_event);
}

bool NamedPipe::WriteExactImpl(const std::span<const std::byte> input,
                               const DWORD timeout_ms,
                               std::string& error,
                               const HANDLE cancel_event) const {
  if (!valid() || !connected_) {
    error = "WriteExact requires a connected Named Pipe";
    return false;
  }
  if (input.size() > kMaxNamedPipeIoBytes) {
    error = "Named Pipe write exceeds the maximum exact-I/O bound";
    return false;
  }

  const Deadline deadline = MakeDeadline(timeout_ms);
  std::size_t offset = 0;
  while (offset < input.size()) {
    const DWORD remaining = RemainingMs(deadline);
    if (remaining == 0) {
      error = "Named Pipe write timed out";
      return false;
    }
    const DWORD chunk = static_cast<DWORD>(
        std::min<std::size_t>(input.size() - offset, std::numeric_limits<DWORD>::max()));

    ScopedHandle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (event.get() == nullptr) {
      error = ErrorText("CreateEventW(WriteFile)", GetLastError());
      return false;
    }
    OVERLAPPED operation{};
    operation.hEvent = event.get();
    DWORD transferred = 0;
    const BOOL written = WriteFile(handle_, input.data() + offset, chunk, &transferred, &operation);
    if (!written) {
      const DWORD code = GetLastError();
      if (code != ERROR_IO_PENDING) {
        error = ErrorText("WriteFile(Named Pipe)", code);
        return false;
      }
      if (!CompleteOverlapped(handle_, operation, remaining, transferred, error, cancel_event)) {
        return false;
      }
    }
    if (transferred == 0) {
      error = "Named Pipe accepted zero bytes during an exact write";
      return false;
    }
    offset += transferred;
  }
  error.clear();
  return true;
}

void NamedPipe::Close() noexcept {
  if (valid()) {
    (void)CancelIoEx(handle_, nullptr);
    if (server_ && connected_) {
      (void)DisconnectNamedPipe(handle_);
    }
    (void)CloseHandle(handle_);
  }
  handle_ = INVALID_HANDLE_VALUE;
  server_ = false;
  connected_ = false;
  authenticated_ = false;
  owner_sid_.clear();
  pending_hello_ = {};
  hello_offset_ = 0;
  peer_identity_checked_ = false;
  client_process_id_ = 0;
}

NamedPipeListener::~NamedPipeListener() {
  Close();
}

NamedPipeListener::NamedPipeListener(NamedPipeListener&& other) noexcept
    : pipe_name_(std::move(other.pipe_name_)), pending_(std::move(other.pending_)) {
  other.pipe_name_.clear();
}

NamedPipeListener& NamedPipeListener::operator=(NamedPipeListener&& other) noexcept {
  if (this != &other) {
    Close();
    pipe_name_ = std::move(other.pipe_name_);
    pending_ = std::move(other.pending_);
    other.pipe_name_.clear();
  }
  return *this;
}

bool NamedPipeListener::Open(const std::wstring_view pipe_name,
                             NamedPipeListener& output,
                             std::string& error) {
  if (output.valid() || !output.pipe_name_.empty()) {
    error = "Output Named Pipe listener is already open";
    return false;
  }
  if (!NamedPipe::CreateServerInstance(pipe_name, true, output.pending_, error)) {
    return false;
  }
  output.pipe_name_.assign(pipe_name);
  error.clear();
  return true;
}

bool NamedPipeListener::Accept(const DWORD timeout_ms,
                               NamedPipe& connection,
                               std::string& error,
                               const HANDLE cancel_event) {
  if (!valid() || pipe_name_.empty() || connection.valid()) {
    error = "Accept requires an open listener and an empty connection output";
    return false;
  }

  NamedPipe accepted(std::move(pending_));
  if (!accepted.AcceptClient(timeout_ms, error, cancel_event)) {
    pending_ = std::move(accepted);
    return false;
  }

  // Keep the pipe name reserved while this client is active and have a
  // listening instance ready for the next sequential/concurrent client.
  NamedPipe next_instance;
  if (!NamedPipe::CreateServerInstance(pipe_name_, false, next_instance, error)) {
    accepted.Close();
    Close();
    return false;
  }

  pending_ = std::move(next_instance);
  connection = std::move(accepted);
  error.clear();
  return true;
}

void NamedPipeListener::Close() noexcept {
  pending_.Close();
  pipe_name_.clear();
}

bool ConnectAuthenticatedLocalIpc(const std::wstring_view pipe_name,
                                  const LocalIpcToken& token,
                                  const std::uint64_t session_id,
                                  const DWORD timeout_ms,
                                  NamedPipe& output,
                                  std::string& error,
                                  const HANDLE cancel_event) {
  if (session_id == 0) {
    error = "Local IPC session ID must be nonzero";
    return false;
  }
  if (!NamedPipe::ConnectClient(pipe_name, timeout_ms, output, error, cancel_event)) {
    return false;
  }

  LocalIpcHello hello{};
  hello.session_id = session_id;
  hello.token = token;
  const auto bytes =
      std::span<const std::byte>(reinterpret_cast<const std::byte*>(&hello), sizeof(hello));
  if (!output.WriteExact(bytes, timeout_ms, error, cancel_event)) {
    output.Close();
    return false;
  }
  return true;
}

}  // namespace reb::windows

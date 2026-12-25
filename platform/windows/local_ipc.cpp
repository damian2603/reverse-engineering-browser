#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "local_ipc.hpp"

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
                          (character >= L'0' && character <= L'9') ||
                          character == L'-' || character == L'_' || character == L'.';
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
  const BOOL opened =
      OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &raw_token);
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

bool ConstantTimeTokenEquals(const LocalIpcToken& left,
                             const LocalIpcToken& right) noexcept {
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
      deadline - std::chrono::steady_clock::now()).count();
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
                        std::string& error) {
  const DWORD wait = WaitForSingleObject(operation.hEvent, timeout_ms);
  if (wait == WAIT_TIMEOUT) {
    (void)CancelIoEx(pipe, &operation);
    (void)WaitForSingleObject(operation.hEvent, INFINITE);
    DWORD ignored = 0;
    (void)GetOverlappedResult(pipe, &operation, &ignored, FALSE);
    error = "Named Pipe I/O timed out";
    return false;
  }
  if (wait != WAIT_OBJECT_0) {
    const DWORD code = wait == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE;
    (void)CancelIoEx(pipe, &operation);
    (void)WaitForSingleObject(operation.hEvent, INFINITE);
    DWORD ignored = 0;
    (void)GetOverlappedResult(pipe, &operation, &ignored, FALSE);
    error = ErrorText("WaitForSingleObject(Named Pipe I/O)", code);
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

NamedPipe::~NamedPipe() { Close(); }

NamedPipe::NamedPipe(NamedPipe&& other) noexcept
    : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)),
      server_(std::exchange(other.server_, false)),
      connected_(std::exchange(other.connected_, false)),
      authenticated_(std::exchange(other.authenticated_, false)),
      owner_sid_(std::move(other.owner_sid_)) {}

NamedPipe& NamedPipe::operator=(NamedPipe&& other) noexcept {
  if (this != &other) {
    Close();
    handle_ = std::exchange(other.handle_, INVALID_HANDLE_VALUE);
    server_ = std::exchange(other.server_, false);
    connected_ = std::exchange(other.connected_, false);
    authenticated_ = std::exchange(other.authenticated_, false);
    owner_sid_ = std::move(other.owner_sid_);
  }
  return *this;
}

bool NamedPipe::CreateServer(const std::wstring_view pipe_name,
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
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl.c_str(), SDDL_REVISION_1, &raw_descriptor, nullptr)) {
    error = ErrorText("ConvertStringSecurityDescriptorToSecurityDescriptorW", GetLastError());
    return false;
  }
  ScopedLocalMemory descriptor(raw_descriptor);
  SECURITY_ATTRIBUTES security{};
  security.nLength = static_cast<DWORD>(sizeof(security));
  security.lpSecurityDescriptor = descriptor.get();
  security.bInheritHandle = FALSE;

  const std::wstring name(pipe_name);
  const DWORD open_mode =
      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE;
  const DWORD pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                          PIPE_REJECT_REMOTE_CLIENTS;
  HANDLE pipe = CreateNamedPipeW(name.c_str(), open_mode, pipe_mode, 1,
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
  error.clear();
  return true;
}

bool NamedPipe::ConnectClient(const std::wstring_view pipe_name,
                              const DWORD timeout_ms,
                              NamedPipe& output,
                              std::string& error) {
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
    const DWORD remaining = RemainingMs(deadline);
    if (remaining == 0) {
      error = "Timed out waiting for the local Named Pipe";
      return false;
    }
    if (!WaitNamedPipeW(name.c_str(), remaining)) {
      const DWORD code = GetLastError();
      if (code != ERROR_FILE_NOT_FOUND && code != ERROR_PIPE_BUSY &&
          code != ERROR_SEM_TIMEOUT) {
        error = ErrorText("WaitNamedPipeW", code);
        return false;
      }
      if (RemainingMs(deadline) == 0) {
        error = "Timed out waiting for the local Named Pipe";
        return false;
      }
      Sleep(10);
      continue;
    }

    HANDLE pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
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

    output.handle_ = pipe;
    output.server_ = false;
    output.connected_ = true;
    output.authenticated_ = false;
    output.owner_sid_.clear();
    error.clear();
    return true;
  }
}

bool NamedPipe::AcceptClient(const DWORD timeout_ms, std::string& error) {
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
  if (!CompleteOverlapped(handle_, operation, timeout_ms, transferred, error)) {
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
                                   std::string& error) {
  if (!valid() || !server_ || !connected_ || authenticated_ || expected_session_id == 0) {
    error = "AuthenticateClient requires a connected server pipe and nonzero session ID";
    return false;
  }

  ULONG process_id = 0;
  if (!GetNamedPipeClientProcessId(handle_, &process_id) || process_id == 0) {
    error = ErrorText("GetNamedPipeClientProcessId", GetLastError());
    return false;
  }

  // Impersonation is only reliable after the client has sent data. Read
  // exactly the fixed-size hello first; no application record is consumed
  // before the peer identity and token are authenticated.
  LocalIpcHello hello{};
  auto hello_bytes = std::span<std::byte>(
      reinterpret_cast<std::byte*>(&hello), sizeof(hello));
  if (!ReadExactImpl(hello_bytes, timeout_ms, error)) {
    return false;
  }

  std::wstring peer_sid;
  if (!PeerSid(handle_, peer_sid, error)) {
    return false;
  }
  if (peer_sid != owner_sid_) {
    error = "Named Pipe client SID does not match the session owner";
    return false;
  }

  if (hello.magic != kLocalIpcMagic || hello.version != kLocalIpcVersion ||
      hello.size != sizeof(LocalIpcHello) || hello.session_id != expected_session_id ||
      !ReservedBytesAreZero(hello) || !ConstantTimeTokenEquals(hello.token, expected_token)) {
    error = "Named Pipe hello failed protocol, session or token validation";
    return false;
  }

  client_process_id = static_cast<std::uint32_t>(process_id);
  authenticated_ = true;
  error.clear();
  return true;
}

bool NamedPipe::ReadExact(const std::span<std::byte> output,
                          const DWORD timeout_ms,
                          std::string& error) const {
  if (server_ && !authenticated_) {
    error = "Server Named Pipe reads require a successfully authenticated client";
    return false;
  }
  return ReadExactImpl(output, timeout_ms, error);
}

bool NamedPipe::ReadExactImpl(const std::span<std::byte> output,
                              const DWORD timeout_ms,
                              std::string& error) const {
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
      if (!CompleteOverlapped(handle_, operation, remaining, transferred, error)) {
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
                           std::string& error) const {
  if (server_ && !authenticated_) {
    error = "Server Named Pipe writes require a successfully authenticated client";
    return false;
  }
  return WriteExactImpl(input, timeout_ms, error);
}

bool NamedPipe::WriteExactImpl(const std::span<const std::byte> input,
                               const DWORD timeout_ms,
                               std::string& error) const {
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
      if (!CompleteOverlapped(handle_, operation, remaining, transferred, error)) {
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
  if (!valid()) {
    return;
  }
  (void)CancelIoEx(handle_, nullptr);
  if (server_ && connected_) {
    (void)DisconnectNamedPipe(handle_);
  }
  (void)CloseHandle(handle_);
  handle_ = INVALID_HANDLE_VALUE;
  server_ = false;
  connected_ = false;
  authenticated_ = false;
  owner_sid_.clear();
}

bool ConnectAuthenticatedLocalIpc(const std::wstring_view pipe_name,
                                  const LocalIpcToken& token,
                                  const std::uint64_t session_id,
                                  const DWORD timeout_ms,
                                  NamedPipe& output,
                                  std::string& error) {
  if (session_id == 0) {
    error = "Local IPC session ID must be nonzero";
    return false;
  }
  if (!NamedPipe::ConnectClient(pipe_name, timeout_ms, output, error)) {
    return false;
  }

  LocalIpcHello hello{};
  hello.session_id = session_id;
  hello.token = token;
  const auto bytes = std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(&hello), sizeof(hello));
  if (!output.WriteExact(bytes, timeout_ms, error)) {
    output.Close();
    return false;
  }
  return true;
}

}  // namespace reb::windows

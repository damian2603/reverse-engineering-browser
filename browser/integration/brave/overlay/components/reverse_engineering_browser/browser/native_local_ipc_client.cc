// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/components/reverse_engineering_browser/browser/native_local_ipc_client.h"

#include "build/build_config.h"

#if BUILDFLAG(IS_POSIX)
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <string>

#include "base/containers/span.h"
#include "brave/components/reverse_engineering_browser/common/native_probe_ipc.h"

namespace reb {
namespace {

int HexValue(const char value) noexcept {
  if (value >= '0' && value <= '9') {
    return value - '0';
  }
  if (value >= 'a' && value <= 'f') {
    return value - 'a' + 10;
  }
  if (value >= 'A' && value <= 'F') {
    return value - 'A' + 10;
  }
  return -1;
}

bool LoadToken(const base::FilePath& path, NativeProbeLocalIpcToken& token) {
  const int descriptor = open(path.value().c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (descriptor < 0) {
    return false;
  }
  struct stat status {};
  if (fstat(descriptor, &status) != 0 || !S_ISREG(status.st_mode) || status.st_uid != geteuid() ||
      (status.st_mode & 0777) != 0600) {
    close(descriptor);
    return false;
  }

  std::array<char, kNativeProbeLocalIpcTokenSize * 2 + 2> buffer{};
  std::size_t size = 0;
  while (size < buffer.size()) {
    const base::span<char> remaining = base::span(buffer).subspan(size);
    const ssize_t count = read(descriptor, remaining.data(), remaining.size());
    if (count > 0) {
      size += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count < 0) {
      close(descriptor);
      return false;
    }
    break;
  }
  if (close(descriptor) != 0) {
    return false;
  }
  std::string encoded(buffer.data(), size);
  if (!encoded.empty() && encoded.back() == '\n') {
    encoded.pop_back();
  }
  if (encoded.size() != token.size() * 2) {
    return false;
  }
  for (std::size_t index = 0; index < token.size(); ++index) {
    const int high = HexValue(encoded[index * 2]);
    const int low = HexValue(encoded[index * 2 + 1]);
    if (high < 0 || low < 0) {
      return false;
    }
    token[index] = static_cast<std::byte>((high << 4) | low);
  }
  return true;
}

bool SendAll(const int descriptor, base::span<const std::uint8_t> bytes) {
  while (!bytes.empty()) {
#if defined(MSG_NOSIGNAL)
    const ssize_t count = send(descriptor, bytes.data(), bytes.size(), MSG_NOSIGNAL);
#else
    const ssize_t count = send(descriptor, bytes.data(), bytes.size(), 0);
#endif
    if (count > 0) {
      bytes = bytes.subspan(static_cast<std::size_t>(count));
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    return false;
  }
  return true;
}

}  // namespace

int ConnectNativeLocalIpc(const std::string& socket_path,
                          const base::FilePath& token_path,
                          const std::uint64_t session_id,
                          const bool non_blocking) {
  sockaddr_un address{};
  NativeProbeLocalIpcHello hello;
  hello.session_id = session_id;
  if (session_id == 0 || socket_path.empty() || socket_path.size() >= sizeof(address.sun_path) ||
      !LoadToken(token_path, hello.token)) {
    return -1;
  }

  const int descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
  if (descriptor < 0) {
    return -1;
  }
#if defined(SO_NOSIGPIPE)
  const int enabled = 1;
  if (setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled,
                 static_cast<socklen_t>(sizeof(enabled))) != 0) {
    close(descriptor);
    return -1;
  }
#endif
  // Startup must not wait for a saturated local listener or an unread hello.
  // A pending connection/partial hello fails closed; callers never retry from
  // request hooks. The artifact writer may switch back after this admission.
  const int flags = fcntl(descriptor, F_GETFL, 0);
  if (flags < 0 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) != 0) {
    close(descriptor);
    return -1;
  }
  address.sun_family = AF_UNIX;
  std::copy(socket_path.begin(), socket_path.end(), address.sun_path);
  if (connect(descriptor, reinterpret_cast<const sockaddr*>(&address),
              static_cast<socklen_t>(sizeof(address))) != 0 ||
      !SendAll(descriptor, base::byte_span_from_ref(hello))) {
    close(descriptor);
    return -1;
  }
  if (!non_blocking && fcntl(descriptor, F_SETFL, flags) != 0) {
    close(descriptor);
    return -1;
  }
  return descriptor;
}


bool CloseNativeLocalIpc(const int descriptor) noexcept {
  return descriptor >= 0 && close(descriptor) == 0;
}

std::ptrdiff_t ReadNativeLocalIpc(const int descriptor,
                                  const std::span<std::byte> output,
                                  const int timeout_ms) noexcept {
  pollfd wait{descriptor, static_cast<short>(POLLIN), 0};
  int ready = 0;
  do {
    ready = poll(&wait, 1, timeout_ms);
  } while (ready < 0 && errno == EINTR);
  if (ready <= 0) {
    return -1;
  }
  ssize_t count = 0;
  do {
    count = recv(descriptor, output.data(), output.size(), 0);
  } while (count < 0 && errno == EINTR);
  return static_cast<std::ptrdiff_t>(count);
}

NativeLocalIpcWriteResult WriteNativeLocalIpc(const int descriptor,
                                              const std::span<const std::byte> input,
                                              const int timeout_ms) noexcept {
  NativeLocalIpcWriteResult result;
  std::span<const std::byte> remaining = input;
  while (!remaining.empty()) {
    pollfd wait{descriptor, static_cast<short>(POLLOUT), 0};
    int ready = 0;
    do {
      ready = poll(&wait, 1, timeout_ms);
    } while (ready < 0 && errno == EINTR);
    if (ready <= 0) {
      break;
    }
#if defined(MSG_NOSIGNAL)
    const ssize_t count = send(descriptor, remaining.data(), remaining.size(), MSG_NOSIGNAL);
#else
    const ssize_t count = send(descriptor, remaining.data(), remaining.size(), 0);
#endif
    if (count > 0) {
      result.written += static_cast<std::size_t>(count);
      remaining = remaining.subspan(static_cast<std::size_t>(count));
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
  result.status = remaining.empty() ? NativeLocalIpcWriteStatus::kComplete
                    : result.written > 0 ? NativeLocalIpcWriteStatus::kPartial
                                         : NativeLocalIpcWriteStatus::kFailed;
  return result;
}

bool WriteNativeLocalIpcAll(const int descriptor,
                            const std::span<const std::byte> input,
                            const int timeout_ms) noexcept {
  return WriteNativeLocalIpc(descriptor, input, timeout_ms).status ==
         NativeLocalIpcWriteStatus::kComplete;
}

bool NativeLocalIpcReadableNow(const int descriptor) noexcept {
  pollfd wait{descriptor, static_cast<short>(POLLIN), 0};
  return poll(&wait, 1, 0) > 0;
}

}  // namespace reb


#elif BUILDFLAG(IS_WIN)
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

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "base/compiler_specific.h"
#include "base/containers/span.h"
#include "base/no_destructor.h"
#include "brave/components/reverse_engineering_browser/common/native_local_ipc_name.h"
#include "brave/components/reverse_engineering_browser/common/native_probe_ipc.h"

namespace reb {
namespace {

int HexValue(const char value) noexcept {
  if (value >= '0' && value <= '9') {
    return value - '0';
  }
  if (value >= 'a' && value <= 'f') {
    return value - 'a' + 10;
  }
  if (value >= 'A' && value <= 'F') {
    return value - 'A' + 10;
  }
  return -1;
}

const std::vector<std::byte>& CurrentUserSid() {
  static const base::NoDestructor<std::vector<std::byte>> sid([] {
    std::vector<std::byte> result;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
      return result;
    }
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<std::byte> buffer(size);
    if (size != 0 && GetTokenInformation(token, TokenUser, UNSAFE_BUFFERS(buffer.data()), size, &size) != FALSE) {
      const auto* user = reinterpret_cast<const TOKEN_USER*>(UNSAFE_BUFFERS(buffer.data()));
      const DWORD sid_size = GetLengthSid(user->User.Sid);
      const auto* begin = reinterpret_cast<const std::byte*>(user->User.Sid);
      const std::span<const std::byte> sid_bytes(begin, sid_size);
      result.assign(sid_bytes.begin(), sid_bytes.end());
    }
    CloseHandle(token);
    return result;
  }());
  return *sid;
}

bool IsTrustedSid(const PSID sid) noexcept {
  const std::vector<std::byte>& user = CurrentUserSid();
  if (!user.empty() && EqualSid(sid, const_cast<std::byte*>(UNSAFE_BUFFERS(user.data()))) != FALSE) {
    return true;
  }
  // Same trusted set as evidence_guard.hpp: SYSTEM, Administrators and
  // OWNER RIGHTS (not a principal; ownership is checked exactly below).
  return IsWellKnownSid(sid, WinLocalSystemSid) != FALSE ||
         IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE ||
         IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != FALSE;
}

// The Windows reading of mode 0600, mirroring ValidateRegularFileHandle
// (strict) in include/reb/evidence_guard.hpp, which the overlay cannot
// include: regular file, one link, no reparse point, owned by the current
// user exactly, DACL granting content access to nobody untrusted.
bool TokenFileIsUserOnly(const HANDLE handle) noexcept {
  BY_HANDLE_FILE_INFORMATION info{};
  if (GetFileInformationByHandle(handle, &info) == FALSE ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || info.nNumberOfLinks != 1) {
    return false;
  }
  PSID owner = nullptr;
  PACL dacl = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (GetSecurityInfo(handle, SE_FILE_OBJECT,
                      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr,
                      &dacl, nullptr, &descriptor) != ERROR_SUCCESS) {
    return false;
  }
  constexpr DWORD kContentAccessMask = FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA |
                                       FILE_EXECUTE | FILE_READ_EA | FILE_WRITE_EA |
                                       FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                                       FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER |
                                       GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE |
                                       GENERIC_ALL;
  const std::vector<std::byte>& user = CurrentUserSid();
  bool valid = owner != nullptr && dacl != nullptr && !user.empty() &&
               EqualSid(owner, const_cast<std::byte*>(UNSAFE_BUFFERS(user.data()))) != FALSE;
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
      if ((ace->Mask & kContentAccessMask) != 0 &&
          !IsTrustedSid(static_cast<PSID>(const_cast<DWORD*>(&ace->SidStart)))) {
        valid = false;
      }
    }
  }
  LocalFree(descriptor);
  return valid;
}

bool LoadToken(const base::FilePath& path, NativeProbeLocalIpcToken& token) {
  const HANDLE handle =
      CreateFileW(path.value().c_str(), GENERIC_READ | READ_CONTROL,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                  FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }
  if (!TokenFileIsUserOnly(handle)) {
    CloseHandle(handle);
    return false;
  }
  std::array<char, kNativeProbeLocalIpcTokenSize * 2 + 2> buffer{};
  std::size_t size = 0;
  while (size < buffer.size()) {
    DWORD count = 0;
    if (ReadFile(handle, UNSAFE_BUFFERS(buffer.data() + size), static_cast<DWORD>(buffer.size() - size), &count,
                 nullptr) == FALSE) {
      CloseHandle(handle);
      return false;
    }
    if (count == 0) {
      break;
    }
    size += count;
  }
  if (CloseHandle(handle) == FALSE) {
    return false;
  }
  std::string encoded(buffer.data(), size);
  if (!encoded.empty() && encoded.back() == '\n') {
    encoded.pop_back();
  }
  if (encoded.size() != token.size() * 2) {
    return false;
  }
  for (std::size_t index = 0; index < token.size(); ++index) {
    const int high = HexValue(encoded[index * 2]);
    const int low = HexValue(encoded[index * 2 + 1]);
    if (high < 0 || low < 0) {
      return false;
    }
    token[index] = static_cast<std::byte>((high << 4) | low);
  }
  return true;
}

std::wstring Utf8ToWide(const std::string& text) {
  if (text.empty()) {
    return {};
  }
  const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                       static_cast<int>(text.size()), nullptr, 0);
  if (size <= 0) {
    return {};
  }
  std::wstring wide(static_cast<std::size_t>(size), L'\0');
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                          static_cast<int>(text.size()), wide.data(), size) != size) {
    return {};
  }
  return wide;
}

std::wstring PipeNameForSocketPath(const std::string& socket_path) {
  const std::wstring wide = Utf8ToWide(socket_path);
  if (wide.empty()) {
    return {};
  }
  const std::u16string units(wide.begin(), wide.end());
  if (NativeLocalIpcIsPipePath(units)) {
    return wide;
  }
  std::wstring absolute = wide;
  const DWORD needed = GetFullPathNameW(wide.c_str(), 0, nullptr, nullptr);
  if (needed != 0) {
    std::vector<wchar_t> buffer(needed);
    if (GetFullPathNameW(wide.c_str(), needed, buffer.data(), nullptr) != 0) {
      absolute.assign(buffer.data());
    }
  }
  const std::u16string name =
      NativeLocalIpcPipeNameForAbsolutePath(std::u16string(absolute.begin(), absolute.end()));
  return std::wstring(name.begin(), name.end());
}

struct PipeConnection final {
  HANDLE handle = INVALID_HANDLE_VALUE;
  HANDLE read_event = nullptr;
  HANDLE write_event = nullptr;
};

std::mutex& PipeMutex() {
  static base::NoDestructor<std::mutex> mutex;
  return *mutex;
}

std::unordered_map<int, std::unique_ptr<PipeConnection>>& Connections() {
  static base::NoDestructor<std::unordered_map<int, std::unique_ptr<PipeConnection>>> connections;
  return *connections;
}

PipeConnection* FindConnection(const int descriptor) {
  const std::lock_guard<std::mutex> lock(PipeMutex());
  const auto found = Connections().find(descriptor);
  return found == Connections().end() ? nullptr : found->second.get();
}

int RegisterConnection(const HANDLE handle) {
  auto connection = std::make_unique<PipeConnection>();
  connection->handle = handle;
  connection->read_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  connection->write_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  const int descriptor = _open_osfhandle(reinterpret_cast<std::intptr_t>(handle), _O_BINARY);
  if (connection->read_event == nullptr || connection->write_event == nullptr || descriptor < 0) {
    if (connection->read_event != nullptr) {
      CloseHandle(connection->read_event);
    }
    if (connection->write_event != nullptr) {
      CloseHandle(connection->write_event);
    }
    if (descriptor >= 0) {
      _close(descriptor);
    } else {
      CloseHandle(handle);
    }
    return -1;
  }
  const std::lock_guard<std::mutex> lock(PipeMutex());
  Connections()[descriptor] = std::move(connection);
  return descriptor;
}

// One overlapped transfer with a bound; timeout_ms < 0 waits unbounded.
bool Transfer(const HANDLE handle,
              const HANDLE event,
              const bool write,
              void* const buffer,
              const DWORD size,
              DWORD& count,
              const int timeout_ms) noexcept {
  ResetEvent(event);
  OVERLAPPED overlapped{};
  overlapped.hEvent = event;
  count = 0;
  const BOOL started = write ? WriteFile(handle, buffer, size, &count, &overlapped)
                             : ReadFile(handle, buffer, size, &count, &overlapped);
  if (started != FALSE) {
    return true;
  }
  if (GetLastError() != ERROR_IO_PENDING) {
    return false;
  }
  const DWORD wait = timeout_ms < 0 ? INFINITE : static_cast<DWORD>(timeout_ms);
  if (WaitForSingleObject(event, wait) != WAIT_OBJECT_0) {
    CancelIoEx(handle, &overlapped);
    // A cancelled write may still have taken bytes; the count it reports is
    // what keeps the caller's partial-write accounting exact.
    DWORD transferred = 0;
    if (GetOverlappedResult(handle, &overlapped, &transferred, TRUE) != FALSE ||
        transferred != 0) {
      count = transferred;
    }
    return false;
  }
  DWORD transferred = 0;
  const BOOL completed = GetOverlappedResult(handle, &overlapped, &transferred, FALSE);
  count = transferred;
  return completed != FALSE;
}

}  // namespace

int ConnectNativeLocalIpc(const std::string& socket_path,
                          const base::FilePath& token_path,
                          const std::uint64_t session_id,
                          const bool non_blocking) {
  NativeProbeLocalIpcHello hello;
  hello.session_id = session_id;
  if (session_id == 0 || socket_path.empty() || !LoadToken(token_path, hello.token)) {
    return -1;
  }
  const std::wstring name = PipeNameForSocketPath(socket_path);
  if (name.empty()) {
    return -1;
  }
  HANDLE handle = INVALID_HANDLE_VALUE;
  // Every instance busy means a peer connected and is not yet accepted; the
  // listen backlog a socket would queue in is this bounded wait instead.
  // A missing pipe fails at once: launcher ordering starts the service
  // first, and a probe-connect must never consume the helper's accept.
  const int attempts = non_blocking ? 1 : 21;
  for (int attempt = 0; attempt < attempts; ++attempt) {
    handle =
        CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
      break;
    }
    if (GetLastError() != ERROR_PIPE_BUSY || attempt + 1 == attempts ||
        (WaitNamedPipeW(name.c_str(), 100) == FALSE && GetLastError() != ERROR_SEM_TIMEOUT)) {
      return -1;
    }
  }
  if (handle == INVALID_HANDLE_VALUE) {
    return -1;
  }
  const int descriptor = RegisterConnection(handle);
  if (descriptor < 0) {
    return -1;
  }
  if (!WriteNativeLocalIpcAll(descriptor, std::as_bytes(std::span(&hello, 1)), 1000)) {
    CloseNativeLocalIpc(descriptor);
    return -1;
  }
  return descriptor;
}

bool CloseNativeLocalIpc(const int descriptor) noexcept {
  std::unique_ptr<PipeConnection> connection;
  {
    const std::lock_guard<std::mutex> lock(PipeMutex());
    const auto found = Connections().find(descriptor);
    if (found == Connections().end()) {
      return false;
    }
    connection = std::move(found->second);
    Connections().erase(found);
  }
  CloseHandle(connection->read_event);
  CloseHandle(connection->write_event);
  // The CRT descriptor owns the pipe handle from _open_osfhandle on.
  return _close(descriptor) == 0;
}

std::ptrdiff_t ReadNativeLocalIpc(const int descriptor,
                                  const std::span<std::byte> output,
                                  const int timeout_ms) noexcept {
  PipeConnection* const connection = FindConnection(descriptor);
  if (connection == nullptr || output.empty()) {
    return -1;
  }
  DWORD count = 0;
  const DWORD wanted = static_cast<DWORD>(std::min<std::size_t>(output.size(), 1U << 30U));
  if (!Transfer(connection->handle, connection->read_event, false, output.data(), wanted, count,
                timeout_ms)) {
    const DWORD failure = GetLastError();
    if (failure == ERROR_BROKEN_PIPE || failure == ERROR_PIPE_NOT_CONNECTED) {
      return 0;
    }
    return -1;
  }
  return static_cast<std::ptrdiff_t>(count);
}

NativeLocalIpcWriteResult WriteNativeLocalIpc(const int descriptor,
                                              const std::span<const std::byte> input,
                                              const int timeout_ms) noexcept {
  NativeLocalIpcWriteResult result;
  PipeConnection* const connection = FindConnection(descriptor);
  if (connection == nullptr) {
    result.status = input.empty() ? NativeLocalIpcWriteStatus::kComplete
                                   : NativeLocalIpcWriteStatus::kFailed;
    return result;
  }
  std::span<const std::byte> remaining = input;
  while (!remaining.empty()) {
    DWORD count = 0;
    const DWORD wanted = static_cast<DWORD>(std::min<std::size_t>(remaining.size(), 1U << 30U));
    const bool transferred = Transfer(connection->handle, connection->write_event, true,
                                      const_cast<std::byte*>(remaining.data()), wanted, count,
                                      timeout_ms);
    // Count whatever the pipe took, including on a cancelled transfer, so
    // `written` stays exact when the batch fails midway.
    const std::size_t taken = std::min<std::size_t>(count, wanted);
    result.written += taken;
    remaining = remaining.subspan(taken);
    if (!transferred || taken == 0) {
      break;
    }
  }
  result.status = remaining.empty() ? NativeLocalIpcWriteStatus::kComplete
                    : result.written > 0 ? NativeLocalIpcWriteStatus::kPartial
                                         : NativeLocalIpcWriteStatus::kFailed;
  return result;
}

bool WriteNativeLocalIpcAll(const int descriptor,
                            const std::span<const std::byte> input,
                            const int timeout_ms) noexcept {
  return WriteNativeLocalIpc(descriptor, input, timeout_ms).status ==
         NativeLocalIpcWriteStatus::kComplete;
}

bool NativeLocalIpcReadableNow(const int descriptor) noexcept {
  PipeConnection* const connection = FindConnection(descriptor);
  if (connection == nullptr) {
    return false;
  }
  DWORD available = 0;
  if (PeekNamedPipe(connection->handle, nullptr, 0, nullptr, &available, nullptr) != FALSE) {
    return available > 0;
  }
  const DWORD failure = GetLastError();
  // End of stream is readable: the read that follows reports it.
  return failure == ERROR_BROKEN_PIPE || failure == ERROR_PIPE_NOT_CONNECTED;
}

}  // namespace reb

#else

namespace reb {

int ConnectNativeLocalIpc(const std::string&,
                          const base::FilePath&,
                          const std::uint64_t,
                          const bool) {
  return -1;
}

bool CloseNativeLocalIpc(const int) noexcept {
  return false;
}

std::ptrdiff_t ReadNativeLocalIpc(const int, const std::span<std::byte>, const int) noexcept {
  return -1;
}

NativeLocalIpcWriteResult WriteNativeLocalIpc(const int,
                                              const std::span<const std::byte> input,
                                              const int) noexcept {
  return {input.empty() ? NativeLocalIpcWriteStatus::kComplete
                        : NativeLocalIpcWriteStatus::kFailed,
          0};
}

bool WriteNativeLocalIpcAll(const int descriptor,
                            const std::span<const std::byte> input,
                            const int timeout_ms) noexcept {
  return WriteNativeLocalIpc(descriptor, input, timeout_ms).status ==
         NativeLocalIpcWriteStatus::kComplete;
}

bool NativeLocalIpcReadableNow(const int) noexcept {
  return false;
}

}  // namespace reb

#endif

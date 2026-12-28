// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LOCAL_IPC_SERVER_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LOCAL_IPC_SERVER_H_

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "native_local_ipc_name.h"

#if __has_include("base/compiler_specific.h")
#include "base/compiler_specific.h"  // UNSAFE_BUFFERS in Chromium builds.
#endif
#ifndef UNSAFE_BUFFERS
#define UNSAFE_BUFFERS(...) __VA_ARGS__
#endif

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <aclapi.h>
#else
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <fcntl.h>
#endif

namespace reb {

// The server half of the tokenless command transports (live Wasm and the
// pausing debugger): the backend is the client
// (apps/origin-trace-backend/src/local_pipe.rs) and the browser serves.
// These protocols carry no hello and no token, and none is added here: a
// token sent to an unverified peer leaks to a squatter that took the name,
// so the peer is proved to run as the current user before a single command
// byte is read or a reply byte written, and an unverified peer is dropped
// having received nothing. Same-user parity is the bound, exactly like the
// Unix 0600 socket in a 0700 directory.
//
// Windows: the pipe name is PipeNameForPath(--socket) (a literal
// \\.\pipe\NAME is used as given; any other path is absolutized and named
// \\.\pipe\reb-<sanitized base>-<fnv1a64(canonical absolute)>; both sides
// receive the identical absolute string, and aliases that absolutize
// differently fail closed with a missing pipe). The first instance is
// FILE_FLAG_FIRST_PIPE_INSTANCE with a protected user-only DACL and
// PIPE_REJECT_REMOTE_CLIENTS, so a squatter holding the name makes the real
// server refuse to start instead of silently sharing the endpoint. The
// client proof is the client process's token user SID
// (GetNamedPipeClientProcessId + OpenProcessToken), which needs no client
// write first; impersonation would, and the backend connects with
// identification-level SQOS precisely so no peer can impersonate it.
//
// POSIX: a Unix-domain socket at the path itself, mode 0600, replacing only
// a stale socket this user already owns, and the client proof is the peer
// credential (SO_PEERCRED on Linux, getpeereid on Apple); a platform that
// cannot prove the peer refuses it rather than guessing.
//
// Header-only and free of base/ so tests/native_local_ipc_server_test.cpp
// pins the contract standalone in CMake, off a Brave checkout. The deadline
// is steady_clock; its max() waits without a bound, ended by the peer
// closing or the owner closing the connection.
using NativeLocalIpcServerDeadline = std::chrono::steady_clock::time_point;

// Whether Listen can serve `socket_path` at all: non-empty with no interior
// NUL, and on POSIX short enough for sockaddr_un. A caller that advertises
// the endpoint (the debugger switch) checks this before promising it.
inline bool NativeLocalIpcServerPathIsUsable(const std::string& socket_path) noexcept {
  if (socket_path.empty() || socket_path.find('\0') != std::string::npos) {
    return false;
  }
#if defined(_WIN32)
  return true;
#else
  return socket_path.size() + 1 < sizeof(sockaddr_un::sun_path);
#endif
}

// Whether process `pid` runs as the current user, by its token user SID.
// This is the Windows peer proof, exposed so the standalone test can pin it
// (own pid accepted, SYSTEM and 0 refused). POSIX has no equivalent proof
// by pid alone and answers false; there the accepted socket's peer
// credential is the proof, inside AcceptVerified.
inline bool NativeLocalIpcProcessIsCurrentUser(const std::uint32_t pid) noexcept;

namespace native_local_ipc_server_detail {

#if defined(_WIN32)

inline const std::vector<std::byte>& CurrentUserSid() {
  static const std::vector<std::byte>* sid = new std::vector<std::byte>([] {
    std::vector<std::byte> result;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
      return result;
    }
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<std::byte> buffer(size);
    if (size != 0 && GetTokenInformation(token, TokenUser, UNSAFE_BUFFERS(buffer.data()), size, &size) != FALSE) {
      const auto* user = UNSAFE_BUFFERS(reinterpret_cast<const TOKEN_USER*>(buffer.data()));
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

// A protected DACL granting the current user alone, owned by the current
// user: the backend's pipe proof (owner trusted, no allow ACE outside
// {current user, SYSTEM, Administrators}) accepts exactly this, and no
// other user can open or create an instance of the pipe.
class UserOnlySecurity final {
 public:
  UserOnlySecurity() noexcept {
    const std::vector<std::byte>& user = CurrentUserSid();
    if (user.empty()) {
      return;
    }
    const DWORD acl_size =
        static_cast<DWORD>(sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) +
                           GetLengthSid(UNSAFE_BUFFERS(const_cast<std::byte*>(user.data()))));
    acl_.resize(acl_size);
    auto* acl = UNSAFE_BUFFERS(reinterpret_cast<ACL*>(acl_.data()));
    if (InitializeAcl(acl, acl_size, ACL_REVISION) == FALSE ||
        AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS,
                            UNSAFE_BUFFERS(const_cast<std::byte*>(user.data()))) == FALSE ||
        InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION) == FALSE ||
        SetSecurityDescriptorOwner(&descriptor_, UNSAFE_BUFFERS(const_cast<std::byte*>(user.data())), FALSE) ==
            FALSE ||
        SetSecurityDescriptorDacl(&descriptor_, TRUE, acl, FALSE) == FALSE ||
        SetSecurityDescriptorControl(&descriptor_, SE_DACL_PROTECTED, SE_DACL_PROTECTED) ==
            FALSE) {
      return;
    }
    attributes_.nLength = sizeof(attributes_);
    attributes_.lpSecurityDescriptor = &descriptor_;
    // The endpoint is the browser process's own; no child inherits it.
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

inline std::wstring Utf8ToWide(const std::string& text) {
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

// PipeNameForPath for a --socket argument, the same derivation the overlay
// client and src/transport/local_ipc.cpp use: a pipe path as given, any
// other path absolutized first (the contract is the identical absolute
// string on both sides).
inline std::wstring PipeNameForSocketPath(const std::string& socket_path) {
  const std::wstring wide = Utf8ToWide(socket_path);
  if (wide.empty()) {
    return {};
  }
  if (NativeLocalIpcIsPipePath(std::u16string(wide.begin(), wide.end()))) {
    return wide;
  }
  std::wstring absolute = wide;
  const DWORD needed = GetFullPathNameW(wide.c_str(), 0, nullptr, nullptr);
  if (needed != 0) {
    std::vector<wchar_t> buffer(needed);
    if (GetFullPathNameW(wide.c_str(), needed, UNSAFE_BUFFERS(buffer.data()), nullptr) != 0) {
      absolute.assign(UNSAFE_BUFFERS(buffer.data()));
    }
  }
  const std::u16string name =
      NativeLocalIpcPipeNameForAbsolutePath(std::u16string(absolute.begin(), absolute.end()));
  return std::wstring(name.begin(), name.end());
}

// One byte-mode pipe instance, refusing remote clients. `first` refuses a
// name another process already holds; later instances of our own name are
// how the next client finds an endpoint while earlier ones are served.
inline HANDLE CreatePipeInstance(const std::wstring& name, const bool first) noexcept {
  UserOnlySecurity security;
  if (!security.valid()) {
    return INVALID_HANDLE_VALUE;
  }
  const DWORD open_mode =
      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
  // 1 MiB each way, as the service listener asks: a whole command or reply
  // frame fits, so the bounded transfer below is about the peer, not the
  // buffer.
  return CreateNamedPipeW(name.c_str(), open_mode,
                          PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                              PIPE_REJECT_REMOTE_CLIENTS,
                          PIPE_UNLIMITED_INSTANCES, 1024 * 1024, 1024 * 1024, 0,
                          security.attributes());
}

inline bool WaitForEvent(const HANDLE event,
                         const NativeLocalIpcServerDeadline deadline) noexcept {
  for (;;) {
    DWORD wait = INFINITE;
    if (deadline != NativeLocalIpcServerDeadline::max()) {
      const auto remaining = deadline - std::chrono::steady_clock::now();
      if (remaining <= decltype(remaining)::zero()) {
        return false;
      }
      const auto millis = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
      wait = static_cast<DWORD>((std::min)(millis, decltype(millis){1} << 30));
    }
    const DWORD waited = WaitForSingleObject(event, wait);
    if (waited == WAIT_OBJECT_0) {
      return true;
    }
    if (waited != WAIT_TIMEOUT || deadline == NativeLocalIpcServerDeadline::max()) {
      return false;
    }
  }
}

// One overlapped transfer, exact count out. False on error or the deadline;
// a cancelled transfer is reaped before the buffer can go away, and its
// count still says what the pipe took.
inline bool Transfer(const HANDLE handle,
                     const HANDLE event,
                     const bool write,
                     void* const buffer,
                     const DWORD size,
                     DWORD& count,
                     const NativeLocalIpcServerDeadline deadline) noexcept {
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
  if (!WaitForEvent(event, deadline)) {
    CancelIoEx(handle, &overlapped);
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

#else  // !defined(_WIN32)

inline bool Ready(const int socket,
                  const short events,
                  const NativeLocalIpcServerDeadline deadline) noexcept {
  const bool forever = deadline == NativeLocalIpcServerDeadline::max();
  for (;;) {
    int timeout = -1;
    if (!forever) {
      const auto remaining = deadline - std::chrono::steady_clock::now();
      if (remaining <= decltype(remaining)::zero()) {
        return false;
      }
      const auto millis = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
      timeout = static_cast<int>((std::min)(millis, decltype(millis){1} << 30));
    }
    pollfd descriptor{socket, events, 0};
    const int result = poll(&descriptor, 1, timeout);
    if (result > 0) {
      // POLLHUP may accompany the last readable bytes; let recv tell those
      // bytes from EOF instead of discarding a complete final command.
      return (descriptor.revents & events) != 0;
    }
    if (result == 0 || errno != EINTR) {
      return false;
    }
  }
}

// The same check the backend makes from its side, with the same platform
// split: Linux reads SO_PEERCRED, Apple reads getpeereid, and anything else
// refuses rather than guessing who connected.
inline bool SameUser(const int socket) noexcept {
#if defined(__linux__) || defined(__ANDROID__)
  ucred credentials = {};
  socklen_t length = sizeof(credentials);
  return getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &credentials, &length) == 0 &&
         credentials.uid == getuid();
#elif defined(__APPLE__)
  uid_t uid = 0;
  gid_t gid = 0;
  return getpeereid(socket, &uid, &gid) == 0 && uid == getuid();
#else
  static_cast<void>(socket);
  return false;
#endif
}

inline void CloseOnExec(const int descriptor) noexcept {
  const int flags = fcntl(descriptor, F_GETFD);
  if (flags >= 0) {
    static_cast<void>(fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC));
  }
}

#endif  // defined(_WIN32)

}  // namespace native_local_ipc_server_detail

inline bool NativeLocalIpcProcessIsCurrentUser(const std::uint32_t pid) noexcept {
#if defined(_WIN32)
  if (pid == 0) {
    return false;
  }
  const std::vector<std::byte>& user = native_local_ipc_server_detail::CurrentUserSid();
  if (user.empty()) {
    return false;
  }
  if (pid == GetCurrentProcessId()) {
    return true;
  }
  const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (process == nullptr) {
    return false;
  }
  HANDLE token = nullptr;
  bool current = false;
  if (OpenProcessToken(process, TOKEN_QUERY, &token) != FALSE) {
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<std::byte> buffer(size);
    if (size != 0 && GetTokenInformation(token, TokenUser, UNSAFE_BUFFERS(buffer.data()), size, &size) != FALSE) {
      const auto* peer = UNSAFE_BUFFERS(reinterpret_cast<const TOKEN_USER*>(buffer.data()));
      current = GetLengthSid(peer->User.Sid) != 0 &&
                EqualSid(peer->User.Sid, UNSAFE_BUFFERS(const_cast<std::byte*>(user.data()))) != FALSE;
    }
    CloseHandle(token);
  }
  CloseHandle(process);
  return current;
#else
  static_cast<void>(pid);
  return false;
#endif
}

// One accepted, verified connection. Move-only; closing is idempotent and
// the destructor closes. ReadExact/WriteExact move the whole span or fail:
// a short count is the peer going away or the deadline passing, and either
// way the stream is done.
class NativeLocalIpcServerConnection final {
 public:
  NativeLocalIpcServerConnection() = default;
  NativeLocalIpcServerConnection(const NativeLocalIpcServerConnection&) = delete;
  NativeLocalIpcServerConnection& operator=(const NativeLocalIpcServerConnection&) = delete;
  NativeLocalIpcServerConnection(NativeLocalIpcServerConnection&& other) noexcept
      : native_(std::exchange(other.native_, -1)),
        read_event_(std::exchange(other.read_event_, nullptr)),
        write_event_(std::exchange(other.write_event_, nullptr)) {}
  NativeLocalIpcServerConnection& operator=(NativeLocalIpcServerConnection&& other) noexcept {
    if (this != &other) {
      Close();
      native_ = std::exchange(other.native_, -1);
      read_event_ = std::exchange(other.read_event_, nullptr);
      write_event_ = std::exchange(other.write_event_, nullptr);
    }
    return *this;
  }
  ~NativeLocalIpcServerConnection() { Close(); }

  [[nodiscard]] bool valid() const noexcept { return native_ >= 0; }

  [[nodiscard]] bool ReadExact(std::span<std::byte> bytes,
                               const NativeLocalIpcServerDeadline deadline) noexcept {
    if (!valid()) {
      return false;
    }
#if defined(_WIN32)
    while (!bytes.empty()) {
      DWORD count = 0;
      const DWORD wanted = static_cast<DWORD>(
          (std::min)(bytes.size(), std::size_t{1} << 30));
      if (!native_local_ipc_server_detail::Transfer(Handle(), static_cast<HANDLE>(read_event_),
                                                    false, bytes.data(), wanted, count,
                                                    deadline) ||
          count == 0) {
        return false;
      }
      bytes = bytes.subspan((std::min)(static_cast<std::size_t>(count), bytes.size()));
    }
    return true;
#else
    const int socket = static_cast<int>(native_);
    while (!bytes.empty()) {
      if (!native_local_ipc_server_detail::Ready(socket, POLLIN, deadline)) {
        return false;
      }
      const ssize_t count = recv(socket, bytes.data(), bytes.size(), MSG_DONTWAIT);
      if (count > 0) {
        bytes = bytes.subspan(static_cast<std::size_t>(count));
      } else if (count == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
        return false;
      }
    }
    return true;
#endif
  }

  [[nodiscard]] bool WriteExact(std::span<const std::byte> bytes,
                                const NativeLocalIpcServerDeadline deadline) noexcept {
    if (!valid()) {
      return false;
    }
#if defined(_WIN32)
    // An overlapped pipe write completes only when its whole buffer has
    // been accepted, so one huge write would hide the deadline until it
    // finished; bounded chunks keep the bound real at socket-send grain.
    constexpr std::size_t kChunkBytes = 64 * 1024;
    while (!bytes.empty()) {
      DWORD count = 0;
      const std::size_t chunk = (std::min)(bytes.size(), kChunkBytes);
      if (!native_local_ipc_server_detail::Transfer(
              Handle(), static_cast<HANDLE>(write_event_), true,
              const_cast<std::byte*>(bytes.data()), static_cast<DWORD>(chunk), count, deadline) ||
          count == 0) {
        return false;
      }
      bytes = bytes.subspan((std::min)(static_cast<std::size_t>(count), bytes.size()));
    }
    return true;
#else
    const int socket = static_cast<int>(native_);
    while (!bytes.empty()) {
      if (!native_local_ipc_server_detail::Ready(socket, POLLOUT, deadline)) {
        return false;
      }
      int flags = MSG_DONTWAIT;
#if defined(MSG_NOSIGNAL)
      flags |= MSG_NOSIGNAL;
#endif
      const ssize_t count = send(socket, bytes.data(), bytes.size(), flags);
      if (count > 0) {
        bytes = bytes.subspan(static_cast<std::size_t>(count));
      } else if (count == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
        return false;
      }
    }
    return true;
#endif
  }

  void Close() noexcept {
#if defined(_WIN32)
    if (read_event_ != nullptr) {
      CloseHandle(static_cast<HANDLE>(read_event_));
      read_event_ = nullptr;
    }
    if (write_event_ != nullptr) {
      CloseHandle(static_cast<HANDLE>(write_event_));
      write_event_ = nullptr;
    }
    if (native_ >= 0) {
      // Disconnect first so the client sees the end now, not when the last
      // handle to the instance goes away.
      DisconnectNamedPipe(Handle());
      CloseHandle(Handle());
      native_ = -1;
    }
#else
    if (native_ >= 0) {
      close(static_cast<int>(native_));
      native_ = -1;
    }
#endif
  }

 private:
  friend class NativeLocalIpcServer;

#if defined(_WIN32)
  [[nodiscard]] HANDLE Handle() const noexcept {
    return reinterpret_cast<HANDLE>(static_cast<std::intptr_t>(native_));
  }
  // Takes ownership of the connected instance. Invalid if its transfer
  // events cannot be made; the instance is closed either way it fails.
  explicit NativeLocalIpcServerConnection(const HANDLE handle) noexcept
      : native_(reinterpret_cast<std::intptr_t>(handle)) {
    read_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    write_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (read_event_ == nullptr || write_event_ == nullptr) {
      Close();
    }
  }
#else
  explicit NativeLocalIpcServerConnection(const int descriptor) noexcept : native_(descriptor) {}
#endif

  std::intptr_t native_ = -1;
  void* read_event_ = nullptr;
  void* write_event_ = nullptr;
};

enum class NativeLocalIpcAcceptStatus {
  kAccepted,        // A verified current-user peer; serve the connection.
  kRefusedPeer,     // Dropped unverified (or gone); nothing read or written.
  kListenerFailed,  // The endpoint itself is done; stop accepting.
};

struct NativeLocalIpcAcceptResult {
  NativeLocalIpcAcceptStatus status = NativeLocalIpcAcceptStatus::kListenerFailed;
  NativeLocalIpcServerConnection connection;
};

// The listening endpoint. Move-only; the destructor closes it (and unlinks
// the POSIX socket path). AcceptVerified blocks for the next peer and
// proves it before returning it, so a command is never read from, and a
// reply never written to, an unverified peer.
class NativeLocalIpcServer final {
 public:
  NativeLocalIpcServer(const NativeLocalIpcServer&) = delete;
  NativeLocalIpcServer& operator=(const NativeLocalIpcServer&) = delete;
  NativeLocalIpcServer(NativeLocalIpcServer&&) noexcept = default;
  NativeLocalIpcServer& operator=(NativeLocalIpcServer&&) noexcept = default;
  ~NativeLocalIpcServer() = default;

  // Nullopt when the endpoint cannot be taken: an unusable path, a name a
  // squatter already holds (Windows first-instance), a POSIX path that is
  // not a stale socket of this user's, or the platform refusing. Nothing
  // listens then, and the caller fails closed.
  [[nodiscard]] static std::optional<NativeLocalIpcServer> Listen(const std::string& socket_path) {
    if (!NativeLocalIpcServerPathIsUsable(socket_path)) {
      return std::nullopt;
    }
    NativeLocalIpcServer server;
    server.state_ = std::make_unique<State>();
    State& state = *server.state_;
    state.path = socket_path;
#if defined(_WIN32)
    state.pipe_name = native_local_ipc_server_detail::PipeNameForSocketPath(socket_path);
    if (state.pipe_name.empty() || state.pipe_name.size() > 256) {
      return std::nullopt;
    }
    state.connect_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const HANDLE instance =
        native_local_ipc_server_detail::CreatePipeInstance(state.pipe_name, true);
    if (state.connect_event == nullptr || instance == INVALID_HANDLE_VALUE) {
      if (instance != INVALID_HANDLE_VALUE) {
        CloseHandle(instance);
      }
      return std::nullopt;
    }
    state.pending = reinterpret_cast<std::intptr_t>(instance);
    state.failed = false;
    if (!state.ArmConnect()) {
      return std::nullopt;
    }
#else
    // Only a socket this user already owns is replaced. The switch names a
    // path; it does not license deleting whatever is there.
    struct stat existing = {};
    if (lstat(socket_path.c_str(), &existing) == 0) {
      if (!S_ISSOCK(existing.st_mode) || existing.st_uid != geteuid() ||
          unlink(socket_path.c_str()) != 0) {
        return std::nullopt;
      }
    }
    const int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) {
      return std::nullopt;
    }
    native_local_ipc_server_detail::CloseOnExec(listener);
#if defined(SO_NOSIGPIPE)
    const int enabled = 1;
    static_cast<void>(setsockopt(listener, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)));
#endif
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::copy(socket_path.begin(), socket_path.end(), address.sun_path);
    // User-only, set on the socket itself rather than by changing this
    // process's umask while its other threads are running. The directory
    // the switch names is the backend's own, created 0700, so no other user
    // can reach the socket in between; the backend then refuses a socket
    // that is not 0600.
    if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
        listen(listener, 32) != 0 || chmod(socket_path.c_str(), S_IRUSR | S_IWUSR) != 0) {
      close(listener);
      unlink(socket_path.c_str());
      return std::nullopt;
    }
    state.listener = listener;
    state.failed = false;
#endif
    return server;
  }

  [[nodiscard]] NativeLocalIpcAcceptResult AcceptVerified() {
    NativeLocalIpcAcceptResult result;
    if (!state_ || state_->failed) {
      return result;
    }
    State& state = *state_;
#if defined(_WIN32)
    if (!native_local_ipc_server_detail::WaitForEvent(
            static_cast<HANDLE>(state.connect_event), NativeLocalIpcServerDeadline::max())) {
      state.failed = true;
      return result;
    }
    bool connected = true;
    if (state.connect_pending) {
      DWORD transferred = 0;
      if (GetOverlappedResult(state.Pending(), &state.connect_overlapped, &transferred, FALSE) ==
          FALSE) {
        connected = GetLastError() == ERROR_PIPE_CONNECTED;
      }
      state.connect_pending = false;
    }
    const HANDLE instance = state.Pending();
    state.pending = -1;
    if (!connected) {
      // The peer went away before being accepted. Arm the next instance so
      // the listener keeps serving, and say the peer was refused.
      CloseHandle(instance);
      result.status = state.ArmNextInstance() ? NativeLocalIpcAcceptStatus::kRefusedPeer
                                              : NativeLocalIpcAcceptStatus::kListenerFailed;
      return result;
    }
    // The proof, before any command byte is read: the client process's
    // token user SID is the current user's. The client need not write
    // first, and an unverified client is disconnected having received
    // nothing; whatever it may have written sits unread in the discarded
    // instance.
    DWORD client_pid = 0;
    const bool verified = GetNamedPipeClientProcessId(instance, &client_pid) != FALSE &&
                          NativeLocalIpcProcessIsCurrentUser(client_pid);
    if (!verified) {
      DisconnectNamedPipe(instance);
      CloseHandle(instance);
      result.status = state.ArmNextInstance() ? NativeLocalIpcAcceptStatus::kRefusedPeer
                                              : NativeLocalIpcAcceptStatus::kListenerFailed;
      return result;
    }
    result.connection = NativeLocalIpcServerConnection(instance);
    // The next instance is armed before this connection is served, so a
    // reconnecting peer finds an endpoint as a listen backlog would hold
    // it. Failing to arm ends the listener after this connection, never
    // the connection itself.
    static_cast<void>(state.ArmNextInstance());
    result.status = result.connection.valid() ? NativeLocalIpcAcceptStatus::kAccepted
                                              : NativeLocalIpcAcceptStatus::kListenerFailed;
    return result;
#else
    int accepted = -1;
    do {
      accepted = accept(state.listener, nullptr, nullptr);
    } while (accepted < 0 && errno == EINTR);
    if (accepted < 0) {
      // A peer that connected and went away before being accepted is a
      // reason to wait for the next peer, not to stop serving.
      result.status = errno == ECONNABORTED ? NativeLocalIpcAcceptStatus::kRefusedPeer
                                            : NativeLocalIpcAcceptStatus::kListenerFailed;
      state.failed = result.status == NativeLocalIpcAcceptStatus::kListenerFailed;
      return result;
    }
    native_local_ipc_server_detail::CloseOnExec(accepted);
#if defined(SO_NOSIGPIPE)
    const int enabled = 1;
    static_cast<void>(setsockopt(accepted, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)));
#endif
    if (!native_local_ipc_server_detail::SameUser(accepted)) {
      close(accepted);
      result.status = NativeLocalIpcAcceptStatus::kRefusedPeer;
      return result;
    }
    result.connection = NativeLocalIpcServerConnection(accepted);
    result.status = NativeLocalIpcAcceptStatus::kAccepted;
    return result;
#endif
  }

  void Close() noexcept { state_.reset(); }

 private:
  NativeLocalIpcServer() = default;

  // Heap-held so the Windows OVERLAPPED keeps one address across moves of
  // the server (Listen returns it, the host moves it to its thread) while
  // a connect is pending on it.
  struct State final {
    State() = default;
    State(const State&) = delete;
    State& operator=(const State&) = delete;
    ~State() {
#if defined(_WIN32)
      if (pending >= 0) {
        if (connect_pending) {
          CancelIoEx(Pending(), &connect_overlapped);
          DWORD transferred = 0;
          static_cast<void>(
              GetOverlappedResult(Pending(), &connect_overlapped, &transferred, TRUE));
        }
        CloseHandle(Pending());
      }
      if (connect_event != nullptr) {
        CloseHandle(static_cast<HANDLE>(connect_event));
      }
#else
      if (listener >= 0) {
        close(listener);
        unlink(path.c_str());
      }
#endif
    }

#if defined(_WIN32)
    [[nodiscard]] HANDLE Pending() const noexcept {
      return reinterpret_cast<HANDLE>(static_cast<std::intptr_t>(pending));
    }

    // Arms the overlapped connect on the pending instance. A client that
    // connected before the call completes it at once, which is a ready
    // listener, not an error.
    bool ArmConnect() noexcept {
      ResetEvent(static_cast<HANDLE>(connect_event));
      connect_overlapped = OVERLAPPED{};
      connect_overlapped.hEvent = static_cast<HANDLE>(connect_event);
      connect_pending = false;
      if (ConnectNamedPipe(Pending(), &connect_overlapped) != FALSE) {
        SetEvent(static_cast<HANDLE>(connect_event));
        return true;
      }
      const DWORD error = GetLastError();
      if (error == ERROR_PIPE_CONNECTED) {
        SetEvent(static_cast<HANDLE>(connect_event));
        return true;
      }
      if (error == ERROR_IO_PENDING) {
        connect_pending = true;
        return true;
      }
      failed = true;
      return false;
    }

    bool ArmNextInstance() noexcept {
      const HANDLE instance =
          native_local_ipc_server_detail::CreatePipeInstance(pipe_name, false);
      if (instance == INVALID_HANDLE_VALUE) {
        failed = true;
        return false;
      }
      pending = reinterpret_cast<std::intptr_t>(instance);
      if (!ArmConnect()) {
        CloseHandle(instance);
        pending = -1;
        return false;
      }
      return true;
    }

    std::wstring pipe_name;
    std::intptr_t pending = -1;
    void* connect_event = nullptr;
    OVERLAPPED connect_overlapped{};
    bool connect_pending = false;
#else
    int listener = -1;
#endif
    std::string path;
    bool failed = true;
  };

  std::unique_ptr<State> state_;
};

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LOCAL_IPC_SERVER_H_

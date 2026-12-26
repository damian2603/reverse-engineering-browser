#include "reb/local_ipc.hpp"

#if defined(_WIN32)
#include "local_ipc_windows.inc"
#else

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstring>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <limits>

namespace reb {

namespace {

constexpr std::array<char, 16> kHex = {'0', '1', '2', '3', '4', '5', '6', '7',
                                       '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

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

bool ValidateTokenFile(const int descriptor, const std::string& path, std::string& error) {
  struct stat status {};
  if (fstat(descriptor, &status) != 0) {
    error = "Unable to inspect token file " + path + ": " + std::strerror(errno);
    return false;
  }
  if (!S_ISREG(status.st_mode) || status.st_uid != geteuid() || (status.st_mode & 0777) != 0600) {
    error = "Token file must be a user-owned regular file with mode 0600: " + path;
    return false;
  }
  return true;
}

bool FillRandomToken(LocalIpcToken& token, std::string& error) {
  const int descriptor = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) {
    error = "Unable to open /dev/urandom: " + std::string(std::strerror(errno));
    return false;
  }
  const bool read = ReadExact(descriptor, token, error);
  const int close_result = close(descriptor);
  if (read && close_result != 0) {
    error = "Unable to close /dev/urandom: " + std::string(std::strerror(errno));
    return false;
  }
  return read;
}

// A name beside `path` that no other socket of this machine is using: the
// process and a count of its sockets, as short as they allow, because a socket
// path has a small limit.
std::string StagingSocketPath(const std::string& path) {
  static std::atomic<unsigned> count{0};
  const std::size_t slash = path.rfind('/');
  const std::string folder = slash == std::string::npos ? "" : path.substr(0, slash + 1);
  return folder + "." + std::to_string(getpid()) + "." + std::to_string(count.fetch_add(1));
}

// One step for whoever watches `to`, and it fails when `to` exists.
bool RenameWithoutReplacing(const std::string& from, const std::string& to) {
#if defined(__APPLE__)
  return renamex_np(from.c_str(), to.c_str(), RENAME_EXCL) == 0;
#else
  return renameat2(AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE) == 0;
#endif
}

}  // namespace

bool DecodeLocalIpcToken(const std::string_view encoded, LocalIpcToken& token) noexcept {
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

std::string EncodeLocalIpcToken(const LocalIpcToken& token) {
  std::string encoded;
  encoded.resize(token.size() * 2);
  for (std::size_t index = 0; index < token.size(); ++index) {
    const unsigned value = std::to_integer<unsigned>(token[index]);
    encoded[index * 2] = kHex[value >> 4];
    encoded[index * 2 + 1] = kHex[value & 0x0fU];
  }
  return encoded;
}

bool LoadLocalIpcToken(const std::string& path, LocalIpcToken& token, std::string& error) {
  const int descriptor = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (descriptor < 0) {
    error = "Unable to open token file " + path + ": " + std::strerror(errno);
    return false;
  }
  if (!ValidateTokenFile(descriptor, path, error)) {
    close(descriptor);
    return false;
  }

  std::array<char, kLocalIpcTokenSize * 2 + 2> buffer{};
  std::size_t size = 0;
  while (size < buffer.size()) {
    const ssize_t count = read(descriptor, buffer.data() + size, buffer.size() - size);
    if (count > 0) {
      size += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count < 0) {
      error = "Unable to read token file " + path + ": " + std::strerror(errno);
      close(descriptor);
      return false;
    }
    break;
  }
  if (close(descriptor) != 0) {
    error = "Unable to close token file " + path + ": " + std::strerror(errno);
    return false;
  }
  std::string_view encoded(buffer.data(), size);
  if (!encoded.empty() && encoded.back() == '\n') {
    encoded.remove_suffix(1);
  }
  if (!DecodeLocalIpcToken(encoded, token)) {
    error = "Token file must contain exactly 64 hexadecimal characters: " + path;
    return false;
  }
  return true;
}

bool LoadOrCreateLocalIpcToken(const std::string& path, LocalIpcToken& token, std::string& error) {
  struct stat status {};
  if (lstat(path.c_str(), &status) == 0) {
    return LoadLocalIpcToken(path, token, error);
  }
  if (errno != ENOENT) {
    error = "Unable to inspect token file " + path + ": " + std::strerror(errno);
    return false;
  }
  error.clear();

  if (!FillRandomToken(token, error)) {
    return false;
  }
  const int descriptor =
      open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (descriptor < 0) {
    error = "Unable to create token file " + path + ": " + std::strerror(errno);
    return false;
  }
  const std::string encoded = EncodeLocalIpcToken(token) + '\n';
  const auto bytes = std::as_bytes(std::span(encoded));
  const bool written = WriteExact(descriptor, bytes, error);
  if (written && fsync(descriptor) != 0) {
    error = "Unable to sync token file " + path + ": " + std::strerror(errno);
  }
  const bool closed = close(descriptor) == 0;
  if (written && !closed && error.empty()) {
    error = "Unable to close token file " + path + ": " + std::strerror(errno);
  }
  return written && closed && error.empty();
}

bool ConstantTimeTokenEquals(const LocalIpcToken& left, const LocalIpcToken& right) noexcept {
  unsigned difference = 0;
  for (std::size_t index = 0; index < left.size(); ++index) {
    difference |= std::to_integer<unsigned>(left[index] ^ right[index]);
  }
  return difference == 0;
}

int ListenOnLocalSocket(const std::string& path, std::string& error) {
  sockaddr_un address{};
  if (path.empty() || path.size() >= sizeof(address.sun_path)) {
    error = "Local socket path is invalid or too long";
    return -1;
  }
  struct stat existing {};
  if (lstat(path.c_str(), &existing) == 0 || errno != ENOENT) {
    error = "Local socket path already exists or is inaccessible: " + path;
    return -1;
  }
  // Who waits for the service waits for this file, and bind() would show it
  // before listen() accepts anyone. So the socket listens under a name nobody
  // looks for, and gets its own name when it is ready.
  const std::string staging = StagingSocketPath(path);
  if (staging.size() >= sizeof(address.sun_path)) {
    error = "Local socket path is invalid or too long";
    return -1;
  }
  const int descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
  if (descriptor < 0) {
    error = "Unable to create local socket: " + std::string(std::strerror(errno));
    return -1;
  }
  address.sun_family = AF_UNIX;
  std::copy(staging.begin(), staging.end(), address.sun_path);
  if (bind(descriptor, reinterpret_cast<const sockaddr*>(&address),
           static_cast<socklen_t>(sizeof(address))) != 0) {
    error = "Unable to bind local socket: " + std::string(std::strerror(errno));
    close(descriptor);
    return -1;
  }
  if (chmod(staging.c_str(), 0600) != 0 || listen(descriptor, 1) != 0 ||
      !RenameWithoutReplacing(staging, path)) {
    error = "Unable to prepare local socket: " + std::string(std::strerror(errno));
    close(descriptor);
    unlink(staging.c_str());
    return -1;
  }
  return descriptor;
}

int ConnectAuthenticatedLocalIpc(const std::string& socket_path,
                                 const std::string& token_path,
                                 const std::uint64_t session_id,
                                 std::string& error) {
  sockaddr_un address{};
  if (session_id == 0 || socket_path.empty() || socket_path.size() >= sizeof(address.sun_path)) {
    error = "Invalid local IPC connection configuration";
    return -1;
  }

  LocalIpcToken token{};
  if (!LoadLocalIpcToken(token_path, token, error)) {
    return -1;
  }

  const int descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
  if (descriptor < 0) {
    error = "Unable to create local IPC socket: " + std::string(std::strerror(errno));
    return -1;
  }
#if defined(SO_NOSIGPIPE)
  const int enabled = 1;
  if (setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0) {
    error = "Unable to protect local IPC socket: " + std::string(std::strerror(errno));
    close(descriptor);
    return -1;
  }
#endif

  address.sun_family = AF_UNIX;
  std::copy(socket_path.begin(), socket_path.end(), address.sun_path);
  if (connect(descriptor, reinterpret_cast<const sockaddr*>(&address),
              static_cast<socklen_t>(sizeof(address))) != 0) {
    error = "Unable to connect to broker socket: " + std::string(std::strerror(errno));
    close(descriptor);
    return -1;
  }

  LocalIpcHello hello;
  hello.session_id = session_id;
  hello.token = token;
  if (!WriteExact(descriptor, std::as_bytes(std::span(&hello, 1)), error)) {
    close(descriptor);
    return -1;
  }
  return descriptor;
}

bool ReadExact(const int descriptor, const std::span<std::byte> output, std::string& error) {
  std::size_t offset = 0;
  while (offset < output.size()) {
    const ssize_t count = read(descriptor, output.data() + offset, output.size() - offset);
    if (count > 0) {
      offset += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count == 0) {
      error = "Connection closed after " + std::to_string(offset) + " of " +
              std::to_string(output.size()) + " bytes";
    } else {
      error = "Read failed: " + std::string(std::strerror(errno));
    }
    return false;
  }
  return true;
}

bool WriteExact(const int descriptor, const std::span<const std::byte> input, std::string& error) {
  std::size_t offset = 0;
  while (offset < input.size()) {
    ssize_t count = -1;
#if defined(MSG_NOSIGNAL)
    count = send(descriptor, input.data() + offset, input.size() - offset, MSG_NOSIGNAL);
    if (count < 0 && errno == ENOTSOCK) {
      count = write(descriptor, input.data() + offset, input.size() - offset);
    }
#else
    count = write(descriptor, input.data() + offset, input.size() - offset);
#endif
    if (count > 0) {
      offset += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    error = "Write failed: " + std::string(std::strerror(errno));
    return false;
  }
  return true;
}

namespace {

using IpcClock = std::chrono::steady_clock;
using IpcDeadline = IpcClock::time_point;

IpcDeadline MakeDeadline(const std::uint32_t timeout_ms) {
  return timeout_ms == UINT32_MAX ? IpcDeadline::max()
                                  : IpcClock::now() + std::chrono::milliseconds(timeout_ms);
}

std::uint32_t RemainingTimeoutMs(const IpcDeadline deadline) noexcept {
  if (deadline == IpcDeadline::max()) {
    return UINT32_MAX;
  }
  const auto remaining =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - IpcClock::now()).count();
  if (remaining <= 0) {
    return 0;
  }
  return static_cast<std::uint32_t>(
      std::min<std::int64_t>(remaining, static_cast<std::int64_t>(UINT32_MAX - 1)));
}

bool ValidateCancellation(const int descriptor,
                          const LocalIpcCancelEvent cancel_event,
                          std::string& error) noexcept {
  if (cancel_event.native_handle != nullptr) {
    error = "POSIX local IPC cannot wait on a Windows cancellation handle";
    return false;
  }
  if (cancel_event.descriptor == descriptor) {
    error = "Local IPC descriptor and cancellation descriptor must be distinct";
    return false;
  }
  if (cancel_event.descriptor < -1) {
    error = "Local IPC cancellation descriptor is invalid";
    return false;
  }
  return true;
}

LocalIpcIoResult WaitForDescriptor(const int descriptor,
                                   const short events,
                                   const std::uint32_t timeout_ms,
                                   const IpcDeadline deadline,
                                   const LocalIpcCancelEvent cancel_event,
                                   std::string& error) {
  if (!ValidateCancellation(descriptor, cancel_event, error)) {
    return LocalIpcIoResult::kError;
  }

  for (;;) {
    const std::uint32_t remaining =
        timeout_ms == UINT32_MAX ? UINT32_MAX : RemainingTimeoutMs(deadline);
    const int wait_ms = remaining == UINT32_MAX ? -1 : static_cast<int>(remaining);
    pollfd waits[2] = {
        {descriptor, events, 0},
        {cancel_event.descriptor, static_cast<short>(POLLIN), 0},
    };
    const nfds_t wait_count = cancel_event.descriptor >= 0 ? 2 : 1;
    const int ready = poll(waits, wait_count, wait_ms);
    if (ready > 0) {
      // The stop pipe wins a race with socket readiness, matching the existing
      // services::StopSignal contract. It is intentionally never drained.
      if (wait_count == 2 && waits[1].revents != 0) {
        if ((waits[1].revents & (POLLERR | POLLNVAL)) != 0) {
          error = "Local IPC cancellation descriptor reported a poll error";
          return LocalIpcIoResult::kError;
        }
        return LocalIpcIoResult::kStopped;
      }
      if ((waits[0].revents & (POLLERR | POLLNVAL)) != 0) {
        error = "Local IPC descriptor reported a poll error";
        return LocalIpcIoResult::kError;
      }
      if (waits[0].revents != 0) {
        return LocalIpcIoResult::kComplete;
      }
      continue;
    }
    if (ready == 0) {
      return LocalIpcIoResult::kTimedOut;
    }
    if (errno == EINTR) {
      if (timeout_ms != UINT32_MAX && IpcClock::now() >= deadline) {
        return LocalIpcIoResult::kTimedOut;
      }
      continue;
    }
    error = "Local IPC poll failed: " + std::string(std::strerror(errno));
    return LocalIpcIoResult::kError;
  }
}

bool SetNonBlockingAndCloseOnExec(const int descriptor, std::string& error) noexcept {
  const int status_flags = fcntl(descriptor, F_GETFL);
  if (status_flags < 0 || fcntl(descriptor, F_SETFL, status_flags | O_NONBLOCK) != 0) {
    error = "Unable to set nonblocking local IPC socket: " + std::string(std::strerror(errno));
    return false;
  }
  const int descriptor_flags = fcntl(descriptor, F_GETFD);
  if (descriptor_flags < 0 || fcntl(descriptor, F_SETFD, descriptor_flags | FD_CLOEXEC) != 0) {
    error = "Unable to set close-on-exec on local IPC socket: " + std::string(std::strerror(errno));
    return false;
  }
#if defined(SO_NOSIGPIPE)
  const int enabled = 1;
  if (setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0) {
    error = "Unable to suppress SIGPIPE on local IPC socket: " + std::string(std::strerror(errno));
    return false;
  }
#endif
  return true;
}

bool PeerIsCurrentUser(const int descriptor,
                       std::uint32_t& process_id,
                       std::string& error) noexcept {
  process_id = 0;
#if defined(__APPLE__)
  uid_t user_id = 0;
  gid_t group_id = 0;
  if (getpeereid(descriptor, &user_id, &group_id) == 0 && user_id == geteuid()) {
    return true;
  }
  error = "Local IPC peer is not the current user";
  return false;
#elif defined(__linux__)
  struct ucred credentials {};
  socklen_t size = sizeof(credentials);
  if (getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
      size == sizeof(credentials) && credentials.uid == geteuid()) {
    process_id = static_cast<std::uint32_t>(credentials.pid);
    return true;
  }
  error = "Local IPC peer is not the current user";
  return false;
#else
  static_cast<void>(descriptor);
  error = "Peer credential validation is unsupported on this platform";
  return false;
#endif
}

LocalIpcIoResult ConnectSocket(const std::string_view endpoint,
                               const IpcDeadline deadline,
                               const std::uint32_t timeout_ms,
                               const LocalIpcCancelEvent cancel_event,
                               int& output_descriptor,
                               std::string& error) {
  output_descriptor = -1;
  sockaddr_un address{};
  if (endpoint.empty() || endpoint.find('\0') != std::string_view::npos ||
      endpoint.size() >= sizeof(address.sun_path)) {
    error = "Local IPC socket path is empty, contains a null byte or is too long";
    return LocalIpcIoResult::kError;
  }
  if (cancel_event.native_handle != nullptr || cancel_event.descriptor < -1) {
    error = "POSIX local IPC cancellation source is invalid";
    return LocalIpcIoResult::kError;
  }

  const int descriptor = socket(AF_UNIX, SOCK_STREAM, 0);
  if (descriptor < 0) {
    error = "Unable to create local IPC socket: " + std::string(std::strerror(errno));
    return LocalIpcIoResult::kError;
  }
  if (!SetNonBlockingAndCloseOnExec(descriptor, error)) {
    close(descriptor);
    return LocalIpcIoResult::kError;
  }

  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, endpoint.data(), endpoint.size());
  address.sun_path[endpoint.size()] = '\0';
  const socklen_t address_length =
      static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + endpoint.size() + 1);
  if (connect(descriptor, reinterpret_cast<const sockaddr*>(&address), address_length) == 0) {
    output_descriptor = descriptor;
    return LocalIpcIoResult::kComplete;
  }
  if (errno != EINPROGRESS && errno != EAGAIN && errno != EWOULDBLOCK) {
    error = "Unable to connect to local IPC socket: " + std::string(std::strerror(errno));
    close(descriptor);
    return LocalIpcIoResult::kError;
  }

  const LocalIpcIoResult wait =
      WaitForDescriptor(descriptor, POLLOUT, timeout_ms, deadline, cancel_event, error);
  if (wait != LocalIpcIoResult::kComplete) {
    if (wait == LocalIpcIoResult::kStopped) {
      error = "Local IPC connect stopped";
    } else if (wait == LocalIpcIoResult::kTimedOut) {
      error = "Local IPC connect timed out";
    }
    close(descriptor);
    return wait;
  }

  int socket_error = 0;
  socklen_t socket_error_size = sizeof(socket_error);
  if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socket_error, &socket_error_size) != 0) {
    error = "Unable to inspect local IPC connection: " + std::string(std::strerror(errno));
    close(descriptor);
    return LocalIpcIoResult::kError;
  }
  if (socket_error != 0) {
    error = "Unable to connect to local IPC socket: " + std::string(std::strerror(socket_error));
    close(descriptor);
    return LocalIpcIoResult::kError;
  }

  output_descriptor = descriptor;
  return LocalIpcIoResult::kComplete;
}

int SendFlags() noexcept {
  int flags = 0;
#if defined(MSG_NOSIGNAL)
  flags |= MSG_NOSIGNAL;
#endif
#if defined(MSG_DONTWAIT)
  flags |= MSG_DONTWAIT;
#endif
  return flags;
}

}  // namespace

struct LocalIpcConnection::Impl final {
  Impl(const int value, const bool server_side) noexcept
      : descriptor(value), server(server_side), authenticated(!server_side) {}
  ~Impl() {
    if (descriptor >= 0) {
      close(descriptor);
    }
  }

  int descriptor = -1;
  bool server = false;
  bool authenticated = false;
  bool peer_checked = false;
  std::uint32_t peer_process_id = 0;
  LocalIpcHello pending_hello{};
  std::size_t hello_offset = 0;
};

struct LocalIpcListener::Impl final {
  Impl(const int value, std::string socket_path)
      : descriptor(value), path(std::move(socket_path)) {}
  ~Impl() {
    if (descriptor >= 0) {
      close(descriptor);
    }
    if (!path.empty()) {
      unlink(path.c_str());
    }
  }
  int descriptor = -1;
  std::string path;
};

LocalIpcConnection::LocalIpcConnection() noexcept = default;
LocalIpcConnection::LocalIpcConnection(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}
LocalIpcConnection::~LocalIpcConnection() = default;
LocalIpcConnection::LocalIpcConnection(LocalIpcConnection&& other) noexcept = default;
LocalIpcConnection& LocalIpcConnection::operator=(LocalIpcConnection&& other) noexcept = default;

bool LocalIpcConnection::ConnectAuthenticated(const std::string_view endpoint,
                                              const std::string_view token_path,
                                              const std::uint64_t session_id,
                                              const std::uint32_t timeout_ms,
                                              LocalIpcConnection& output,
                                              std::string& error,
                                              const LocalIpcCancelEvent cancel_event) {
  if (output.valid() || endpoint.empty() || token_path.empty() ||
      endpoint.find('\0') != std::string_view::npos ||
      token_path.find('\0') != std::string_view::npos || session_id == 0) {
    error = "Invalid local IPC connection configuration";
    return false;
  }

  LocalIpcToken token{};
  const std::string token_path_string(token_path);
  if (!LoadLocalIpcToken(token_path_string, token, error)) {
    return false;
  }

  const IpcDeadline deadline = MakeDeadline(timeout_ms);
  int descriptor = -1;
  const LocalIpcIoResult connected =
      ConnectSocket(endpoint, deadline, timeout_ms, cancel_event, descriptor, error);
  if (connected != LocalIpcIoResult::kComplete) {
    return false;
  }

  output.impl_ = std::make_unique<Impl>(descriptor, false);
  LocalIpcHello hello{};
  hello.session_id = session_id;
  hello.token = token;
  const auto hello_bytes = std::as_bytes(std::span(&hello, 1));
  const std::uint32_t remaining =
      timeout_ms == UINT32_MAX ? UINT32_MAX : RemainingTimeoutMs(deadline);
  if (!output.WriteExact(hello_bytes, remaining, error, cancel_event)) {
    output.Close();
    return false;
  }
  error.clear();
  return true;
}

LocalIpcIoResult LocalIpcConnection::Authenticate(const LocalIpcToken& expected_token,
                                                  const std::uint64_t expected_session_id,
                                                  std::uint32_t& client_process_id,
                                                  const std::uint32_t timeout_ms,
                                                  std::string& error,
                                                  const LocalIpcCancelEvent cancel_event) {
  if (!valid() || !impl_->server || impl_->authenticated || expected_session_id == 0) {
    error = "Authentication requires a connected server socket and nonzero session ID";
    return LocalIpcIoResult::kError;
  }
  if (!impl_->peer_checked) {
    if (!PeerIsCurrentUser(impl_->descriptor, impl_->peer_process_id, error)) {
      return LocalIpcIoResult::kError;
    }
    impl_->peer_checked = true;
  }
  client_process_id = impl_->peer_process_id;

  const IpcDeadline deadline = MakeDeadline(timeout_ms);
  auto bytes = std::span<std::byte>(reinterpret_cast<std::byte*>(&impl_->pending_hello),
                                    sizeof(impl_->pending_hello));
  while (impl_->hello_offset < bytes.size()) {
    const std::uint32_t remaining =
        timeout_ms == UINT32_MAX ? UINT32_MAX : RemainingTimeoutMs(deadline);
    const LocalIpcIoResult wait =
        WaitForDescriptor(impl_->descriptor, POLLIN, remaining, deadline, cancel_event, error);
    if (wait != LocalIpcIoResult::kComplete) {
      if (wait == LocalIpcIoResult::kStopped) {
        error = "Local IPC authentication stopped";
      } else if (wait == LocalIpcIoResult::kTimedOut) {
        error = "Local IPC authentication timed out";
      }
      return wait;
    }

    const ssize_t count = read(impl_->descriptor, bytes.data() + impl_->hello_offset,
                               bytes.size() - impl_->hello_offset);
    if (count > 0) {
      impl_->hello_offset += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
      continue;
    }
    if (count == 0 && impl_->hello_offset == 0) {
      error = "Local IPC peer closed before authentication";
      return LocalIpcIoResult::kEndOfStream;
    }
    error = count == 0
                ? "Local IPC peer closed during a partial authentication hello"
                : "Local IPC authentication read failed: " + std::string(std::strerror(errno));
    return LocalIpcIoResult::kError;
  }

  const LocalIpcHello& hello = impl_->pending_hello;
  const bool reserved_clear = std::ranges::all_of(
      hello.reserved, [](const std::byte value) { return value == std::byte{0}; });
  if (hello.magic != kLocalIpcMagic || hello.version != kLocalIpcVersion ||
      hello.size != sizeof(LocalIpcHello) || hello.session_id != expected_session_id ||
      !reserved_clear || !ConstantTimeTokenEquals(hello.token, expected_token)) {
    error = "Local IPC authentication rejected an invalid hello";
    return LocalIpcIoResult::kError;
  }

  impl_->authenticated = true;
  error.clear();
  return LocalIpcIoResult::kComplete;
}

LocalIpcIoResult LocalIpcConnection::ReadSome(const std::span<std::byte> output,
                                              std::size_t& bytes_read,
                                              const std::uint32_t timeout_ms,
                                              std::string& error,
                                              const LocalIpcCancelEvent cancel_event) const {
  bytes_read = 0;
  if (!valid() || (impl_->server && !impl_->authenticated)) {
    error = "ReadSome requires a valid authenticated local IPC connection";
    return LocalIpcIoResult::kError;
  }
  if (output.empty()) {
    error.clear();
    return LocalIpcIoResult::kComplete;
  }

  const IpcDeadline deadline = MakeDeadline(timeout_ms);
  for (;;) {
    const std::uint32_t remaining =
        timeout_ms == UINT32_MAX ? UINT32_MAX : RemainingTimeoutMs(deadline);
    const LocalIpcIoResult wait =
        WaitForDescriptor(impl_->descriptor, POLLIN, remaining, deadline, cancel_event, error);
    if (wait != LocalIpcIoResult::kComplete) {
      return wait;
    }

    const ssize_t count = read(impl_->descriptor, output.data(), output.size());
    if (count > 0) {
      bytes_read = static_cast<std::size_t>(count);
      error.clear();
      return LocalIpcIoResult::kComplete;
    }
    if (count == 0) {
      error.clear();
      return LocalIpcIoResult::kEndOfStream;
    }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
      continue;
    }
    error = "Local IPC read failed: " + std::string(std::strerror(errno));
    return LocalIpcIoResult::kError;
  }
}

bool LocalIpcConnection::ReadExact(const std::span<std::byte> output,
                                   const std::uint32_t timeout_ms,
                                   std::string& error,
                                   const LocalIpcCancelEvent cancel_event) const {
  if (output.empty()) {
    error.clear();
    return true;
  }
  std::size_t offset = 0;
  const IpcDeadline deadline = MakeDeadline(timeout_ms);
  while (offset < output.size()) {
    const std::uint32_t remaining =
        timeout_ms == UINT32_MAX ? UINT32_MAX : RemainingTimeoutMs(deadline);
    std::size_t read_count = 0;
    const LocalIpcIoResult result =
        ReadSome(output.subspan(offset), read_count, remaining, error, cancel_event);
    if (result == LocalIpcIoResult::kComplete) {
      offset += read_count;
      continue;
    }
    if (result == LocalIpcIoResult::kEndOfStream) {
      error = "Local IPC peer closed after " + std::to_string(offset) + " of " +
              std::to_string(output.size()) + " bytes";
    } else if (result == LocalIpcIoResult::kTimedOut) {
      error = "Local IPC exact read timed out after " + std::to_string(offset) + " of " +
              std::to_string(output.size()) + " bytes";
    } else if (result == LocalIpcIoResult::kStopped) {
      error = "Local IPC exact read stopped after " + std::to_string(offset) + " of " +
              std::to_string(output.size()) + " bytes";
    }
    return false;
  }
  error.clear();
  return true;
}

bool LocalIpcConnection::WriteExact(const std::span<const std::byte> input,
                                    const std::uint32_t timeout_ms,
                                    std::string& error,
                                    const LocalIpcCancelEvent cancel_event) const {
  if (!valid() || (impl_->server && !impl_->authenticated)) {
    error = "WriteExact requires a valid authenticated local IPC connection";
    return false;
  }

  if (input.empty()) {
    error.clear();
    return true;
  }
  const IpcDeadline deadline = MakeDeadline(timeout_ms);
  std::size_t offset = 0;
  while (offset < input.size()) {
    const std::uint32_t remaining =
        timeout_ms == UINT32_MAX ? UINT32_MAX : RemainingTimeoutMs(deadline);
    const LocalIpcIoResult wait =
        WaitForDescriptor(impl_->descriptor, POLLOUT, remaining, deadline, cancel_event, error);
    if (wait != LocalIpcIoResult::kComplete) {
      if (wait == LocalIpcIoResult::kStopped) {
        error = "Local IPC write stopped after " + std::to_string(offset) + " of " +
                std::to_string(input.size()) + " bytes";
      } else if (wait == LocalIpcIoResult::kTimedOut) {
        error = "Local IPC write timed out after " + std::to_string(offset) + " of " +
                std::to_string(input.size()) + " bytes";
      }
      return false;
    }

    const ssize_t count =
        send(impl_->descriptor, input.data() + offset, input.size() - offset, SendFlags());
    if (count > 0) {
      offset += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
      continue;
    }
    error = count == 0 ? "Local IPC write made no progress"
                       : "Local IPC write failed: " + std::string(std::strerror(errno));
    return false;
  }
  error.clear();
  return true;
}

void LocalIpcConnection::Close() noexcept {
  impl_.reset();
}
bool LocalIpcConnection::valid() const noexcept {
  return impl_ != nullptr && impl_->descriptor >= 0;
}

LocalIpcListener::LocalIpcListener() noexcept = default;
LocalIpcListener::~LocalIpcListener() = default;
LocalIpcListener::LocalIpcListener(LocalIpcListener&& other) noexcept = default;
LocalIpcListener& LocalIpcListener::operator=(LocalIpcListener&& other) noexcept = default;

bool LocalIpcListener::Listen(const std::string_view endpoint,
                              LocalIpcListener& output,
                              std::string& error) {
  if (output.valid() || endpoint.empty() || endpoint.find('\0') != std::string_view::npos) {
    error = "Invalid local IPC listener configuration";
    return false;
  }
  const std::string path(endpoint);
  const int descriptor = ListenOnLocalSocket(path, error);
  if (descriptor < 0) {
    return false;
  }
  if (!SetNonBlockingAndCloseOnExec(descriptor, error)) {
    close(descriptor);
    unlink(path.c_str());
    return false;
  }
  output.impl_ = std::make_unique<Impl>(descriptor, path);
  error.clear();
  return true;
}

LocalIpcIoResult LocalIpcListener::Accept(const std::uint32_t timeout_ms,
                                          LocalIpcConnection& connection,
                                          std::string& error,
                                          const LocalIpcCancelEvent cancel_event) {
  if (!valid() || connection.valid()) {
    error = "Accept requires an open listener and an empty connection output";
    return LocalIpcIoResult::kError;
  }

  const IpcDeadline deadline = MakeDeadline(timeout_ms);
  for (;;) {
    const std::uint32_t remaining =
        timeout_ms == UINT32_MAX ? UINT32_MAX : RemainingTimeoutMs(deadline);
    const LocalIpcIoResult wait =
        WaitForDescriptor(impl_->descriptor, POLLIN, remaining, deadline, cancel_event, error);
    if (wait != LocalIpcIoResult::kComplete) {
      return wait;
    }

    const int descriptor = accept(impl_->descriptor, nullptr, nullptr);
    if (descriptor >= 0) {
      if (!SetNonBlockingAndCloseOnExec(descriptor, error)) {
        close(descriptor);
        return LocalIpcIoResult::kError;
      }
      connection.impl_ = std::make_unique<LocalIpcConnection::Impl>(descriptor, true);
      error.clear();
      return LocalIpcIoResult::kComplete;
    }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
      continue;
    }
    error = "Local IPC accept failed: " + std::string(std::strerror(errno));
    return LocalIpcIoResult::kError;
  }
}

void LocalIpcListener::Close() noexcept {
  impl_.reset();
}
bool LocalIpcListener::valid() const noexcept {
  return impl_ != nullptr && impl_->descriptor >= 0;
}

}  // namespace reb

#endif  // !defined(_WIN32)

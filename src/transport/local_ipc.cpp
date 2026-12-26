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

int RemainingPollTimeout(const IpcClock::time_point deadline,
                         const std::uint32_t timeout_ms) noexcept {
  if (timeout_ms == UINT32_MAX) {
    return -1;
  }
  const auto remaining =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - IpcClock::now()).count();
  if (remaining <= 0) {
    return 0;
  }
  return static_cast<int>(std::min<std::int64_t>(remaining, std::numeric_limits<int>::max()));
}

LocalIpcIoResult WaitForDescriptor(const int descriptor,
                                   const short events,
                                   const std::uint32_t timeout_ms,
                                   std::string& error) {
  const auto deadline = timeout_ms == UINT32_MAX
                            ? IpcClock::time_point::max()
                            : IpcClock::now() + std::chrono::milliseconds(timeout_ms);
  for (;;) {
    const int wait_ms = timeout_ms == UINT32_MAX ? -1 : RemainingPollTimeout(deadline, timeout_ms);
    pollfd wait{descriptor, events, 0};
    const int ready = poll(&wait, 1, wait_ms);
    if (ready > 0) {
      if ((wait.revents & (POLLERR | POLLNVAL)) != 0) {
        error = "Local IPC descriptor reported a poll error";
        return LocalIpcIoResult::kError;
      }
      return LocalIpcIoResult::kComplete;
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
  if (output.valid() || endpoint.empty() || token_path.empty() || session_id == 0) {
    error = "Invalid local IPC connection configuration";
    return false;
  }
  if (cancel_event != nullptr) {
    error = "POSIX local IPC uses StopSignal polling, not a native cancellation event";
    return false;
  }
  static_cast<void>(timeout_ms);  // The legacy POSIX connect path is blocking.
  const std::string endpoint_string(endpoint);
  const std::string token_path_string(token_path);
  const int descriptor =
      ConnectAuthenticatedLocalIpc(endpoint_string, token_path_string, session_id, error);
  if (descriptor < 0) {
    return false;
  }
  output.impl_ = std::make_unique<Impl>(descriptor, false);
  return true;
}

bool LocalIpcConnection::Authenticate(const LocalIpcToken& expected_token,
                                      const std::uint64_t expected_session_id,
                                      std::uint32_t& client_process_id,
                                      const std::uint32_t timeout_ms,
                                      std::string& error,
                                      const LocalIpcCancelEvent cancel_event) {
  if (!valid() || !impl_->server || impl_->authenticated || expected_session_id == 0) {
    error = "Authentication requires a connected server pipe and nonzero session ID";
    return false;
  }
  if (cancel_event != nullptr) {
    error = "POSIX local IPC uses StopSignal polling, not a native cancellation event";
    return false;
  }
  if (!PeerIsCurrentUser(impl_->descriptor, client_process_id, error)) {
    return false;
  }
  LocalIpcHello hello{};
  auto bytes = std::span<std::byte>(reinterpret_cast<std::byte*>(&hello), sizeof(hello));
  std::size_t offset = 0;
  const auto deadline = timeout_ms == UINT32_MAX
                            ? IpcClock::time_point::max()
                            : IpcClock::now() + std::chrono::milliseconds(timeout_ms);
  while (offset < bytes.size()) {
    const std::uint32_t remaining =
        timeout_ms == UINT32_MAX
            ? UINT32_MAX
            : static_cast<std::uint32_t>(std::max<std::int64_t>(
                  0,
                  std::chrono::duration_cast<std::chrono::milliseconds>(deadline - IpcClock::now())
                      .count()));
    const LocalIpcIoResult wait = WaitForDescriptor(impl_->descriptor, POLLIN, remaining, error);
    if (wait != LocalIpcIoResult::kComplete) {
      if (wait == LocalIpcIoResult::kTimedOut) {
        error = "Local IPC authentication timed out";
      }
      return false;
    }
    const ssize_t count = read(impl_->descriptor, bytes.data() + offset, bytes.size() - offset);
    if (count > 0) {
      offset += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    error = count == 0
                ? "Local IPC peer closed during authentication"
                : "Local IPC authentication read failed: " + std::string(std::strerror(errno));
    return false;
  }

  const bool reserved_clear = std::ranges::all_of(
      hello.reserved, [](const std::byte value) { return value == std::byte{0}; });
  if (hello.magic != kLocalIpcMagic || hello.version != kLocalIpcVersion ||
      hello.size != sizeof(LocalIpcHello) || hello.session_id != expected_session_id ||
      !reserved_clear || !ConstantTimeTokenEquals(hello.token, expected_token)) {
    error = "Local IPC authentication rejected an invalid hello";
    return false;
  }
  impl_->authenticated = true;
  error.clear();
  return true;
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
  if (cancel_event != nullptr) {
    error = "POSIX local IPC uses StopSignal polling, not a native cancellation event";
    return LocalIpcIoResult::kError;
  }
  if (output.empty()) {
    error.clear();
    return LocalIpcIoResult::kComplete;
  }
  const LocalIpcIoResult wait = WaitForDescriptor(impl_->descriptor, POLLIN, timeout_ms, error);
  if (wait != LocalIpcIoResult::kComplete) {
    return wait;
  }
  for (;;) {
    const ssize_t count = read(impl_->descriptor, output.data(), output.size());
    if (count > 0) {
      bytes_read = static_cast<std::size_t>(count);
      error.clear();
      return LocalIpcIoResult::kComplete;
    }
    if (count == 0) {
      return LocalIpcIoResult::kEndOfStream;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return LocalIpcIoResult::kTimedOut;
    }
    error = "Local IPC read failed: " + std::string(std::strerror(errno));
    return LocalIpcIoResult::kError;
  }
}

bool LocalIpcConnection::ReadExact(const std::span<std::byte> output,
                                   const std::uint32_t timeout_ms,
                                   std::string& error,
                                   const LocalIpcCancelEvent cancel_event) const {
  std::size_t offset = 0;
  const auto deadline = timeout_ms == UINT32_MAX
                            ? IpcClock::time_point::max()
                            : IpcClock::now() + std::chrono::milliseconds(timeout_ms);
  while (offset < output.size()) {
    const std::uint32_t remaining =
        timeout_ms == UINT32_MAX
            ? UINT32_MAX
            : static_cast<std::uint32_t>(std::max<std::int64_t>(
                  0,
                  std::chrono::duration_cast<std::chrono::milliseconds>(deadline - IpcClock::now())
                      .count()));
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
  if (cancel_event != nullptr) {
    error = "POSIX local IPC uses StopSignal polling, not a native cancellation event";
    return false;
  }
  static_cast<void>(timeout_ms);  // The legacy POSIX writer has no deadline.
  return reb::WriteExact(impl_->descriptor, input, error);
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
  if (output.valid() || endpoint.empty()) {
    error = "Invalid local IPC listener configuration";
    return false;
  }
  const std::string path(endpoint);
  const int descriptor = ListenOnLocalSocket(path, error);
  if (descriptor < 0) {
    return false;
  }
  output.impl_ = std::make_unique<Impl>(descriptor, path);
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
  if (cancel_event != nullptr) {
    error = "POSIX local IPC uses StopSignal polling, not a native cancellation event";
    return LocalIpcIoResult::kError;
  }
  const LocalIpcIoResult wait = WaitForDescriptor(impl_->descriptor, POLLIN, timeout_ms, error);
  if (wait != LocalIpcIoResult::kComplete) {
    return wait;
  }
  for (;;) {
    const int descriptor = accept(impl_->descriptor, nullptr, nullptr);
    if (descriptor >= 0) {
      connection.impl_ = std::make_unique<LocalIpcConnection::Impl>(descriptor, true);
      error.clear();
      return LocalIpcIoResult::kComplete;
    }
    if (errno == EINTR) {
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

#ifndef REB_LOCAL_IPC_HPP_
#define REB_LOCAL_IPC_HPP_

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace reb {

inline constexpr std::uint32_t kLocalIpcMagic = 0x52454249;
inline constexpr std::uint16_t kLocalIpcVersion = 1;
inline constexpr std::size_t kLocalIpcTokenSize = 32;

using LocalIpcToken = std::array<std::byte, kLocalIpcTokenSize>;

struct LocalIpcHello final {
  std::uint32_t magic = kLocalIpcMagic;
  std::uint16_t version = kLocalIpcVersion;
  std::uint16_t size = static_cast<std::uint16_t>(sizeof(LocalIpcHello));
  std::uint64_t session_id = 0;
  LocalIpcToken token{};
  std::array<std::byte, 16> reserved{};
};

static_assert(sizeof(LocalIpcHello) == 64);
static_assert(alignof(LocalIpcHello) == 8);

[[nodiscard]] bool DecodeLocalIpcToken(std::string_view encoded, LocalIpcToken& token) noexcept;
[[nodiscard]] std::string EncodeLocalIpcToken(const LocalIpcToken& token);

// The token file is a regular file only the current user can read or write
// (mode 0600 on POSIX, a protected user-only DACL on Windows), never a link.
[[nodiscard]] bool LoadLocalIpcToken(const std::string& path,
                                     LocalIpcToken& token,
                                     std::string& error);
[[nodiscard]] bool LoadOrCreateLocalIpcToken(const std::string& path,
                                             LocalIpcToken& token,
                                             std::string& error);

// The Windows capture-stop named event for a broker --socket path:
// Local\reb-capture-stop-<hash>, where the hash is FNV-1a 64 over the
// UTF-16 code units of the absolute path, ASCII lower-cased and with '/'
// normalized to '\\' -- the same canonicalization PipeNameForPath hashes,
// so the Rust backend derives the identical name from the same argument.
// A path already of the form \\.\pipe\NAME is hashed as given (lower-cased,
// separators normalized), never absolutized. Defined on every platform so
// the derivation is testable off Windows; only Windows creates the event.
[[nodiscard]] std::string CaptureStopEventNameForSocketPath(const std::string& path);

[[nodiscard]] bool ConstantTimeTokenEquals(const LocalIpcToken& left,
                                           const LocalIpcToken& right) noexcept;
// Creates a user-only listener without replacing an existing endpoint. On
// POSIX the path appears only once the socket listens, so whoever waits for
// the file can connect as soon as it is there, and the caller owns unlinking
// the path after success. On Windows the endpoint is a named pipe whose name
// is derived deterministically from the path (a path already of the form
// \\.\pipe\NAME is used as given); no file appears, the first pipe instance
// refuses a name another process already holds, and the endpoint vanishes
// when the listener closes. Either way the caller owns closing the returned
// descriptor with CloseLocalIpc.
[[nodiscard]] int ListenOnLocalSocket(const std::string& path, std::string& error);

// Takes the next connection from a listener. Callers wait for readability
// first; a peer that connected and went away before being accepted fails
// with errno ECONNABORTED, which is a reason to wait for the next peer, not
// to stop serving.
[[nodiscard]] int AcceptLocalIpc(int listener, std::string& error);

// Whether the connected peer runs as the current user: peer credentials on
// POSIX, named-pipe client impersonation on Windows. False when the platform
// cannot prove it, so an unverifiable peer is refused, never assumed.
[[nodiscard]] bool LocalIpcPeerIsCurrentUser(int descriptor) noexcept;

// The process id of the connected peer, or 0 when the platform cannot prove
// it. The recorder needs it on Windows to duplicate ring handles into the
// browser process (there is no SCM_RIGHTS on a named pipe); on POSIX it is
// the peer credential's pid where the platform gives one. A pid is a name,
// not a proof: callers still authenticate the peer and check its user.
[[nodiscard]] std::uint32_t LocalIpcPeerProcessId(int descriptor) noexcept;

// Whether a connection has bytes (or end of stream) to read, or a listener
// has a connection to accept, without waiting. `failed` distinguishes a
// broken endpoint from a merely quiet one.
[[nodiscard]] bool LocalIpcReadableNow(int descriptor, bool& failed) noexcept;

[[nodiscard]] int ConnectAuthenticatedLocalIpc(const std::string& socket_path,
                                               const std::string& token_path,
                                               std::uint64_t session_id,
                                               std::string& error);
// One read: bytes read, 0 at end of stream, or -1 with errno set (EINTR
// included, with `error` left empty so the caller can simply retry).
[[nodiscard]] std::ptrdiff_t ReadSomeLocalIpc(int descriptor,
                                              std::span<std::byte> output,
                                              std::string& error);
[[nodiscard]] bool ReadExact(int descriptor, std::span<std::byte> output, std::string& error);
[[nodiscard]] bool WriteExact(int descriptor, std::span<const std::byte> input, std::string& error);

// Bounds later reads and writes on a connection; a negative timeout leaves
// that direction unchanged and zero removes its bound. This is how an
// unauthenticated handshake is kept from waiting forever while an
// authenticated connection may idle.
[[nodiscard]] bool SetLocalIpcTimeouts(int descriptor,
                                       int read_timeout_ms,
                                       int write_timeout_ms,
                                       std::string& error);

// Closes a listener or connection from this header. On Windows a listener
// also holds the next pipe instance, so a bare descriptor close would leak
// the endpoint; everywhere else this is the plain close.
bool CloseLocalIpc(int descriptor) noexcept;

}  // namespace reb

#endif  // REB_LOCAL_IPC_HPP_

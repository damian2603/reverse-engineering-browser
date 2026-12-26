#ifndef REB_LOCAL_IPC_HPP_
#define REB_LOCAL_IPC_HPP_

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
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

[[nodiscard]] bool LoadLocalIpcToken(const std::string& path,
                                     LocalIpcToken& token,
                                     std::string& error);
[[nodiscard]] bool LoadOrCreateLocalIpcToken(const std::string& path,
                                             LocalIpcToken& token,
                                             std::string& error);

[[nodiscard]] bool ConstantTimeTokenEquals(const LocalIpcToken& left,
                                           const LocalIpcToken& right) noexcept;

// Result of one bounded local IPC operation. kComplete means bytes were read
// or a connection was accepted; bytes_read reports the exact amount. Timeout,
// EOF and stop are normal control-flow results, not generic I/O failures.
enum class LocalIpcIoResult {
  kComplete,
  kEndOfStream,
  kTimedOut,
  kStopped,
  kError,
};

// Borrowed cancellation source. Windows callers populate native_handle with
// an owned HANDLE (normally reb::windows::StopSignal); POSIX callers populate
// descriptor with the read end of their stop pipe. The transport never closes
// or stores either handle. Only the field for the current platform may be set.
struct LocalIpcCancelEvent final {
  void* native_handle = nullptr;
  int descriptor = -1;
};

// Cross-platform, move-only owner of one authenticated or accepted local IPC
// connection. The implementation hides a POSIX descriptor or Win32 HANDLE;
// callers must not cast or close a native handle themselves.
class LocalIpcConnection final {
 public:
  LocalIpcConnection() noexcept;
  ~LocalIpcConnection();

  LocalIpcConnection(const LocalIpcConnection&) = delete;
  LocalIpcConnection& operator=(const LocalIpcConnection&) = delete;
  LocalIpcConnection(LocalIpcConnection&& other) noexcept;
  LocalIpcConnection& operator=(LocalIpcConnection&& other) noexcept;

  [[nodiscard]] static bool ConnectAuthenticated(std::string_view endpoint,
                                                 std::string_view token_path,
                                                 std::uint64_t session_id,
                                                 std::uint32_t timeout_ms,
                                                 LocalIpcConnection& output,
                                                 std::string& error,
                                                 LocalIpcCancelEvent cancel_event = {});

  // The server validates current-user peer identity and the unchanged
  // 64-byte session/token hello before application reads or writes are allowed.
  // A timeout or stop preserves the bytes already consumed, so Authenticate
  // may be called again to resume that same hello during a bounded drain.
  [[nodiscard]] LocalIpcIoResult Authenticate(const LocalIpcToken& expected_token,
                                              std::uint64_t expected_session_id,
                                              std::uint32_t& client_process_id,
                                              std::uint32_t timeout_ms,
                                              std::string& error,
                                              LocalIpcCancelEvent cancel_event = {});

  [[nodiscard]] LocalIpcIoResult ReadSome(std::span<std::byte> output,
                                          std::size_t& bytes_read,
                                          std::uint32_t timeout_ms,
                                          std::string& error,
                                          LocalIpcCancelEvent cancel_event = {}) const;
  [[nodiscard]] bool ReadExact(std::span<std::byte> output,
                               std::uint32_t timeout_ms,
                               std::string& error,
                               LocalIpcCancelEvent cancel_event = {}) const;
  [[nodiscard]] bool WriteExact(std::span<const std::byte> input,
                                std::uint32_t timeout_ms,
                                std::string& error,
                                LocalIpcCancelEvent cancel_event = {}) const;

  void Close() noexcept;
  [[nodiscard]] bool valid() const noexcept;

 private:
  struct Impl;
  explicit LocalIpcConnection(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
  friend class LocalIpcListener;
};

class LocalIpcListener final {
 public:
  LocalIpcListener() noexcept;
  ~LocalIpcListener();

  LocalIpcListener(const LocalIpcListener&) = delete;
  LocalIpcListener& operator=(const LocalIpcListener&) = delete;
  LocalIpcListener(LocalIpcListener&& other) noexcept;
  LocalIpcListener& operator=(LocalIpcListener&& other) noexcept;

  [[nodiscard]] static bool Listen(std::string_view endpoint,
                                   LocalIpcListener& output,
                                   std::string& error);

  [[nodiscard]] LocalIpcIoResult Accept(std::uint32_t timeout_ms,
                                        LocalIpcConnection& connection,
                                        std::string& error,
                                        LocalIpcCancelEvent cancel_event = {});
  void Close() noexcept;
  [[nodiscard]] bool valid() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

#if !defined(_WIN32)
// Legacy descriptor API. New service code should use LocalIpcListener and
// LocalIpcConnection so native handles remain platform-owned.
[[nodiscard]] int ListenOnLocalSocket(const std::string& path, std::string& error);

[[nodiscard]] int ConnectAuthenticatedLocalIpc(const std::string& socket_path,
                                               const std::string& token_path,
                                               std::uint64_t session_id,
                                               std::string& error);
[[nodiscard]] bool ReadExact(int descriptor, std::span<std::byte> output, std::string& error);
[[nodiscard]] bool WriteExact(int descriptor, std::span<const std::byte> input, std::string& error);
#endif

}  // namespace reb

#endif  // REB_LOCAL_IPC_HPP_

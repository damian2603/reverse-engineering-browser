#ifndef REB_PLATFORM_WINDOWS_LOCAL_IPC_HPP_
#define REB_PLATFORM_WINDOWS_LOCAL_IPC_HPP_

#ifndef _WIN32
#error "The REB Windows IPC implementation is Windows-only."
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "reb/local_ipc.hpp"

namespace reb::windows {

// The shared event/artifact protocols are byte streams. Never rely on a
// Named Pipe read matching a protocol record boundary.
inline constexpr std::size_t kMaxNamedPipeIoBytes = 64U * 1024U * 1024U;
inline constexpr DWORD kDefaultNamedPipeTimeoutMs = 5'000;

// Owns one byte-mode Named Pipe instance. Server instances are created with a
// protected DACL for the current user and PIPE_REJECT_REMOTE_CLIENTS. Client
// and server I/O uses overlapped operations so deadlines and cancellation are
// explicit. This primitive is intentionally independent of the POSIX
// descriptor API; HANDLE must never be cast to int.
class NamedPipe final {
 public:
  NamedPipe() noexcept = default;
  ~NamedPipe();

  NamedPipe(const NamedPipe&) = delete;
  NamedPipe& operator=(const NamedPipe&) = delete;
  NamedPipe(NamedPipe&& other) noexcept;
  NamedPipe& operator=(NamedPipe&& other) noexcept;

  [[nodiscard]] static bool CreateServer(std::wstring_view pipe_name,
                                         NamedPipe& output,
                                         std::string& error);

  [[nodiscard]] static bool ConnectClient(std::wstring_view pipe_name,
                                          DWORD timeout_ms,
                                          NamedPipe& output,
                                          std::string& error,
                                          HANDLE cancel_event = nullptr);

  // Waits for one local client. A timeout cancels the pending ConnectNamedPipe
  // operation and leaves the instance safe to close or accept again.
  [[nodiscard]] bool AcceptClient(DWORD timeout_ms,
                                  std::string& error,
                                  HANDLE cancel_event = nullptr);

  // Checks the impersonated client's user SID, records its process ID, then
  // validates the unchanged 64-byte LocalIpcHello (magic/version/size/session,
  // token in constant time and zeroed reserved bytes).
  [[nodiscard]] bool AuthenticateClient(const LocalIpcToken& expected_token,
                                        std::uint64_t expected_session_id,
                                        std::uint32_t& client_process_id,
                                        DWORD timeout_ms,
                                        std::string& error,
                                        HANDLE cancel_event = nullptr);

  [[nodiscard]] bool ReadSome(std::span<std::byte> output,
                              std::size_t& bytes_read,
                              DWORD timeout_ms,
                              std::string& error,
                              HANDLE cancel_event = nullptr) const;
  [[nodiscard]] bool ReadExact(std::span<std::byte> output,
                               DWORD timeout_ms,
                               std::string& error,
                               HANDLE cancel_event = nullptr) const;
  [[nodiscard]] bool WriteExact(std::span<const std::byte> input,
                                DWORD timeout_ms,
                                std::string& error,
                                HANDLE cancel_event = nullptr) const;

  void Close() noexcept;
  [[nodiscard]] bool valid() const noexcept { return handle_ != INVALID_HANDLE_VALUE; }
  [[nodiscard]] bool connected() const noexcept { return connected_; }
  [[nodiscard]] bool authenticated() const noexcept { return authenticated_; }

 private:
  friend class NamedPipeListener;
  [[nodiscard]] static bool CreateServerInstance(std::wstring_view pipe_name,
                                                 bool first_instance,
                                                 NamedPipe& output,
                                                 std::string& error);
  [[nodiscard]] bool ReadSomeImpl(std::span<std::byte> output,
                                  std::size_t& bytes_read,
                                  DWORD timeout_ms,
                                  std::string& error,
                                  HANDLE cancel_event) const;
  [[nodiscard]] bool ReadExactImpl(std::span<std::byte> output,
                                   DWORD timeout_ms,
                                   std::string& error,
                                   HANDLE cancel_event) const;
  [[nodiscard]] bool WriteExactImpl(std::span<const std::byte> input,
                                    DWORD timeout_ms,
                                    std::string& error,
                                    HANDLE cancel_event) const;

  HANDLE handle_ = INVALID_HANDLE_VALUE;
  bool server_ = false;
  bool connected_ = false;
  bool authenticated_ = false;
  std::wstring owner_sid_;
  LocalIpcHello pending_hello_{};
  std::size_t hello_offset_ = 0;
  bool peer_identity_checked_ = false;
  std::uint32_t client_process_id_ = 0;
};

class NamedPipeListener final {
 public:
  NamedPipeListener() noexcept = default;
  ~NamedPipeListener();

  NamedPipeListener(const NamedPipeListener&) = delete;
  NamedPipeListener& operator=(const NamedPipeListener&) = delete;
  NamedPipeListener(NamedPipeListener&& other) noexcept;
  NamedPipeListener& operator=(NamedPipeListener&& other) noexcept;

  [[nodiscard]] static bool Open(std::wstring_view pipe_name,
                                 NamedPipeListener& output,
                                 std::string& error);
  // Accepts one connection and immediately provisions the next server
  // instance. Multiple returned NamedPipe connections may remain active.
  [[nodiscard]] bool Accept(DWORD timeout_ms,
                            NamedPipe& connection,
                            std::string& error,
                            HANDLE cancel_event = nullptr);
  void Close() noexcept;
  [[nodiscard]] bool valid() const noexcept { return pending_.valid(); }

 private:
  std::wstring pipe_name_;
  NamedPipe pending_;
};

// Converts the current process token's TokenUser SID to its canonical string.
[[nodiscard]] bool CurrentUserSid(std::wstring& sid, std::string& error);

// Secure token-file equivalents for the existing POSIX helpers. Files are
// opened without following reparse points and must have a protected DACL and
// a single current-user allow ACE. The parent session directory must itself
// be private to the current user.
[[nodiscard]] bool LoadLocalIpcToken(std::wstring_view path,
                                     LocalIpcToken& token,
                                     std::string& error);
[[nodiscard]] bool LoadOrCreateLocalIpcToken(std::wstring_view path,
                                             LocalIpcToken& token,
                                             std::string& error);

// Connects and sends the existing protocol hello. This does not change the
// wire structure or token format shared with macOS.
[[nodiscard]] bool ConnectAuthenticatedLocalIpc(std::wstring_view pipe_name,
                                                const LocalIpcToken& token,
                                                std::uint64_t session_id,
                                                DWORD timeout_ms,
                                                NamedPipe& output,
                                                std::string& error,
                                                HANDLE cancel_event = nullptr);

}  // namespace reb::windows

#endif  // REB_PLATFORM_WINDOWS_LOCAL_IPC_HPP_

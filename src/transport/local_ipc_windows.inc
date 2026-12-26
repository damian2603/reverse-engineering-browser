#if defined(_WIN32)

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "../../platform/windows/local_ipc.hpp"
#include "reb/local_ipc.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace reb {
namespace {

bool Utf8ToWide(const std::string_view input, std::wstring& output, std::string& error) {
  if (input.empty() || input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    error = "Local IPC endpoint or path is empty or too long";
    return false;
  }
  const int input_size = static_cast<int>(input.size());
  const int required =
      MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), input_size, nullptr, 0);
  if (required <= 0) {
    error = "Local IPC endpoint or path is not valid UTF-8 (Win32 error " +
            std::to_string(GetLastError()) + ")";
    return false;
  }
  output.resize(static_cast<std::size_t>(required));
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), input_size, output.data(),
                          required) != required) {
    error = "Unable to convert local IPC endpoint or path to UTF-16 (Win32 error " +
            std::to_string(GetLastError()) + ")";
    output.clear();
    return false;
  }
  return true;
}

bool ResolveCancelHandle(const LocalIpcCancelEvent cancel_event,
                         HANDLE& handle,
                         std::string& error) noexcept {
  if (cancel_event.descriptor != -1) {
    error = "Windows local IPC requires a native HANDLE cancellation event";
    return false;
  }
  handle = static_cast<HANDLE>(cancel_event.native_handle);
  if (handle == INVALID_HANDLE_VALUE) {
    error = "Windows local IPC cancellation HANDLE is invalid";
    return false;
  }
  return true;
}

LocalIpcIoResult ClassifyIoError(const std::string& error) {
  std::string normalized = error;
  std::ranges::transform(normalized, normalized.begin(), [](const unsigned char value) {
    return static_cast<char>(std::tolower(value));
  });
  if (normalized.find("timed out") != std::string::npos ||
      normalized.find("timeout") != std::string::npos) {
    return LocalIpcIoResult::kTimedOut;
  }
  if (normalized.find("cancelled by stop event") != std::string::npos ||
      normalized.find("cancelled by stop") != std::string::npos) {
    return LocalIpcIoResult::kStopped;
  }
  if (normalized.find("closed before") != std::string::npos ||
      normalized.find("broken pipe") != std::string::npos ||
      normalized.find("pipe is being closed") != std::string::npos) {
    return LocalIpcIoResult::kEndOfStream;
  }
  return LocalIpcIoResult::kError;
}

}  // namespace

struct LocalIpcConnection::Impl final {
  Impl(windows::NamedPipe value, const bool server_side) noexcept
      : pipe(std::move(value)), server(server_side), authenticated(!server_side) {}
  windows::NamedPipe pipe;
  bool server = false;
  bool authenticated = false;
};

struct LocalIpcListener::Impl final {
  explicit Impl(windows::NamedPipeListener value) noexcept : listener(std::move(value)) {}
  windows::NamedPipeListener listener;
};

bool DecodeLocalIpcToken(const std::string_view encoded, LocalIpcToken& token) noexcept {
  if (encoded.size() != token.size() * 2) {
    return false;
  }
  for (std::size_t index = 0; index < token.size(); ++index) {
    const auto hex_value = [](const char value) noexcept -> int {
      if (value >= '0' && value <= '9')
        return value - '0';
      if (value >= 'a' && value <= 'f')
        return value - 'a' + 10;
      if (value >= 'A' && value <= 'F')
        return value - 'A' + 10;
      return -1;
    };
    const int high = hex_value(encoded[index * 2]);
    const int low = hex_value(encoded[index * 2 + 1]);
    if (high < 0 || low < 0) {
      return false;
    }
    token[index] = static_cast<std::byte>((high << 4) | low);
  }
  return true;
}

std::string EncodeLocalIpcToken(const LocalIpcToken& token) {
  constexpr char hex[] = "0123456789abcdef";
  std::string encoded(token.size() * 2, '\0');
  for (std::size_t index = 0; index < token.size(); ++index) {
    const unsigned value = std::to_integer<unsigned>(token[index]);
    encoded[index * 2] = hex[value >> 4];
    encoded[index * 2 + 1] = hex[value & 0x0fU];
  }
  return encoded;
}

bool LoadLocalIpcToken(const std::string& path, LocalIpcToken& token, std::string& error) {
  std::wstring wide_path;
  return Utf8ToWide(path, wide_path, error) && windows::LoadLocalIpcToken(wide_path, token, error);
}

bool LoadOrCreateLocalIpcToken(const std::string& path, LocalIpcToken& token, std::string& error) {
  std::wstring wide_path;
  return Utf8ToWide(path, wide_path, error) &&
         windows::LoadOrCreateLocalIpcToken(wide_path, token, error);
}

bool ConstantTimeTokenEquals(const LocalIpcToken& left, const LocalIpcToken& right) noexcept {
  unsigned difference = 0;
  for (std::size_t index = 0; index < left.size(); ++index) {
    difference |= std::to_integer<unsigned>(left[index] ^ right[index]);
  }
  return difference == 0;
}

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
  if (output.valid() || session_id == 0) {
    error = "Invalid local IPC connection configuration";
    return false;
  }
  HANDLE cancel_handle = nullptr;
  if (!ResolveCancelHandle(cancel_event, cancel_handle, error)) {
    return false;
  }

  std::wstring wide_endpoint;
  std::wstring wide_token_path;
  if (!Utf8ToWide(endpoint, wide_endpoint, error) ||
      !Utf8ToWide(token_path, wide_token_path, error)) {
    return false;
  }

  LocalIpcToken token{};
  if (!windows::LoadLocalIpcToken(wide_token_path, token, error)) {
    return false;
  }

  windows::NamedPipe pipe;
  const auto timeout = timeout_ms == UINT32_MAX ? INFINITE : timeout_ms;
  if (!windows::ConnectAuthenticatedLocalIpc(wide_endpoint, token, session_id, timeout, pipe, error,
                                             cancel_handle)) {
    return false;
  }
  output.impl_ = std::make_unique<Impl>(std::move(pipe), false);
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
    error = "Authentication requires a connected server pipe and nonzero session ID";
    return LocalIpcIoResult::kError;
  }
  HANDLE cancel_handle = nullptr;
  if (!ResolveCancelHandle(cancel_event, cancel_handle, error)) {
    return LocalIpcIoResult::kError;
  }
  const auto timeout = timeout_ms == UINT32_MAX ? INFINITE : timeout_ms;
  if (!impl_->pipe.AuthenticateClient(expected_token, expected_session_id, client_process_id,
                                      timeout, error, cancel_handle)) {
    return ClassifyIoError(error);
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
  HANDLE cancel_handle = nullptr;
  if (!ResolveCancelHandle(cancel_event, cancel_handle, error)) {
    return LocalIpcIoResult::kError;
  }
  const auto timeout = timeout_ms == UINT32_MAX ? INFINITE : timeout_ms;
  if (impl_->pipe.ReadSome(output, bytes_read, timeout, error, cancel_handle)) {
    return LocalIpcIoResult::kComplete;
  }
  return ClassifyIoError(error);
}

bool LocalIpcConnection::ReadExact(const std::span<std::byte> output,
                                   const std::uint32_t timeout_ms,
                                   std::string& error,
                                   const LocalIpcCancelEvent cancel_event) const {
  if (!valid() || (impl_->server && !impl_->authenticated)) {
    error = "ReadExact requires a valid authenticated local IPC connection";
    return false;
  }
  HANDLE cancel_handle = nullptr;
  if (!ResolveCancelHandle(cancel_event, cancel_handle, error)) {
    return false;
  }
  const auto timeout = timeout_ms == UINT32_MAX ? INFINITE : timeout_ms;
  return impl_->pipe.ReadExact(output, timeout, error, cancel_handle);
}

bool LocalIpcConnection::WriteExact(const std::span<const std::byte> input,
                                    const std::uint32_t timeout_ms,
                                    std::string& error,
                                    const LocalIpcCancelEvent cancel_event) const {
  if (!valid() || (impl_->server && !impl_->authenticated)) {
    error = "WriteExact requires a valid authenticated local IPC connection";
    return false;
  }
  HANDLE cancel_handle = nullptr;
  if (!ResolveCancelHandle(cancel_event, cancel_handle, error)) {
    return false;
  }
  const auto timeout = timeout_ms == UINT32_MAX ? INFINITE : timeout_ms;
  return impl_->pipe.WriteExact(input, timeout, error, cancel_handle);
}

void LocalIpcConnection::Close() noexcept {
  impl_.reset();
}
bool LocalIpcConnection::valid() const noexcept {
  return impl_ != nullptr && impl_->pipe.valid();
}

LocalIpcListener::LocalIpcListener() noexcept = default;
LocalIpcListener::~LocalIpcListener() = default;
LocalIpcListener::LocalIpcListener(LocalIpcListener&& other) noexcept = default;
LocalIpcListener& LocalIpcListener::operator=(LocalIpcListener&& other) noexcept = default;

bool LocalIpcListener::Listen(const std::string_view endpoint,
                              LocalIpcListener& output,
                              std::string& error) {
  if (output.valid()) {
    error = "Output local IPC listener is already open";
    return false;
  }
  std::wstring wide_endpoint;
  if (!Utf8ToWide(endpoint, wide_endpoint, error)) {
    return false;
  }

  windows::NamedPipeListener listener;
  if (!windows::NamedPipeListener::Open(wide_endpoint, listener, error)) {
    return false;
  }
  output.impl_ = std::make_unique<Impl>(std::move(listener));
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
  HANDLE cancel_handle = nullptr;
  if (!ResolveCancelHandle(cancel_event, cancel_handle, error)) {
    return LocalIpcIoResult::kError;
  }
  windows::NamedPipe pipe;
  const auto timeout = timeout_ms == UINT32_MAX ? INFINITE : timeout_ms;
  if (!impl_->listener.Accept(timeout, pipe, error, cancel_handle)) {
    return ClassifyIoError(error);
  }
  connection.impl_ = std::make_unique<LocalIpcConnection::Impl>(std::move(pipe), true);
  error.clear();
  return LocalIpcIoResult::kComplete;
}

void LocalIpcListener::Close() noexcept {
  impl_.reset();
}
bool LocalIpcListener::valid() const noexcept {
  return impl_ != nullptr && impl_->listener.valid();
}

}  // namespace reb

#endif  // defined(_WIN32)

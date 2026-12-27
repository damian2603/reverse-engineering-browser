// Local IPC transport: POSIX sockets, and named pipes plus the
// capture-stop named event on Windows.
#include "reb/local_ipc.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <bcrypt.h>
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif
#include <cerrno>
#include <cstdio>
#include <cstring>

#include <algorithm>
#include <array>
#include <atomic>
#include <filesystem>
#include <limits>
#include <memory>
#if defined(_WIN32)
#include <mutex>
#include <unordered_map>
#include <utility>
#include <vector>

#include "reb/evidence_guard.hpp"
#endif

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

// The canonical hash both Windows endpoint names share: FNV-1a 64 over the
// UTF-16 code units of a path, ASCII lower-cased and '/' normalized to '\',
// so the same --socket argument names the same pipe and capture-stop event
// in every process that derives them, in either language.
std::uint64_t HashCanonicalPath(const std::u16string_view path) noexcept {
  std::uint64_t hash = 14695981039346656037ULL;
  for (char16_t character : path) {
    if (character >= u'A' && character <= u'Z') {
      character = static_cast<char16_t>(character - u'A' + u'a');
    }
    if (character == u'/') {
      character = u'\\';
    }
    hash ^= static_cast<std::uint64_t>(character);
    hash *= 1099511628211ULL;
  }
  return hash;
}

std::string Hex16(const std::uint64_t value) {
  std::string hex;
  for (int shift = 60; shift >= 0; shift -= 4) {
    hex.push_back(kHex[(value >> static_cast<unsigned>(shift)) & 0x0fU]);
  }
  return hex;
}

// UTF-8 to UTF-16, replacing an invalid sequence with U+FFFD: a socket path
// the operator typed is hashed the same way whatever it holds.
std::u16string Utf8ToUtf16(const std::string_view text) {
  std::u16string wide;
  std::size_t index = 0;
  while (index < text.size()) {
    const auto byte = static_cast<unsigned char>(text[index]);
    std::uint32_t code_point = 0;
    std::size_t length = 0;
    if (byte < 0x80) {
      code_point = byte;
      length = 1;
    } else if ((byte & 0xe0) == 0xc0) {
      code_point = byte & 0x1f;
      length = 2;
    } else if ((byte & 0xf0) == 0xe0) {
      code_point = byte & 0x0f;
      length = 3;
    } else if ((byte & 0xf8) == 0xf0) {
      code_point = byte & 0x07;
      length = 4;
    }
    bool valid = length != 0 && index + length <= text.size();
    for (std::size_t offset = 1; valid && offset < length; ++offset) {
      const auto next = static_cast<unsigned char>(text[index + offset]);
      valid = (next & 0xc0) == 0x80;
      code_point = (code_point << 6) | (next & 0x3f);
    }
    if (!valid || code_point > 0x10ffff || (code_point >= 0xd800 && code_point <= 0xdfff)) {
      wide.push_back(static_cast<char16_t>(0xfffd));
      ++index;
      continue;
    }
    index += length;
    if (code_point >= 0x10000) {
      code_point -= 0x10000;
      wide.push_back(static_cast<char16_t>(0xd800 + (code_point >> 10)));
      wide.push_back(static_cast<char16_t>(0xdc00 + (code_point & 0x3ff)));
    } else {
      wide.push_back(static_cast<char16_t>(code_point));
    }
  }
  return wide;
}

bool IsPipePath(const std::u16string_view path) noexcept {
  constexpr std::u16string_view kPipePrefix = u"\\\\.\\pipe\\";
  if (path.size() <= kPipePrefix.size()) {
    return false;
  }
  for (std::size_t index = 0; index < kPipePrefix.size(); ++index) {
    char16_t character = path[index];
    if (character >= u'A' && character <= u'Z') {
      character = static_cast<char16_t>(character - u'A' + u'a');
    }
    if (character != kPipePrefix[index]) {
      return false;
    }
  }
  return true;
}

#if defined(_WIN32)

std::string FormatWin32Error(const DWORD error) {
  LPWSTR message = nullptr;
  const DWORD size = FormatMessageW(
      FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
      nullptr, error, 0, reinterpret_cast<LPWSTR>(&message), 0, nullptr);
  std::string text;
  if (size != 0 && message != nullptr) {
    text = evidence_detail::WideToUtf8(std::wstring_view(message, size));
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ' ||
                             text.back() == '.')) {
      text.pop_back();
    }
  }
  if (message != nullptr) {
    LocalFree(message);
  }
  if (text.empty()) {
    text = "Windows error";
  }
  return text + " (Windows error " + std::to_string(error) + ")";
}

// The pipe name for an endpoint path. A \\.\pipe\ path is used as given; any
// other path names the pipe after its absolute form, so the listener and a
// client handed the same --socket argument meet, two sessions in different
// folders do not, and the name itself reveals no directory layout beyond the
// file name the operator chose.
std::wstring PipeNameForPath(const std::string& path) {
  const std::wstring wide = evidence_detail::Utf8ToWide(path);
  const std::u16string units(wide.begin(), wide.end());
  if (IsPipePath(units)) {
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
  const std::u16string absolute_units(absolute.begin(), absolute.end());
  const std::uint64_t hash = HashCanonicalPath(absolute_units);
  std::wstring base = absolute.substr(absolute.find_last_of(L"\\/") + 1);
  std::wstring sanitized;
  for (const wchar_t character : base) {
    const bool keep = (character >= L'a' && character <= L'z') ||
                      (character >= L'A' && character <= L'Z') ||
                      (character >= L'0' && character <= L'9') || character == L'.' ||
                      character == L'-' || character == L'_';
    sanitized.push_back(keep ? character : L'-');
    if (sanitized.size() >= 32) {
      break;
    }
  }
  if (sanitized.empty()) {
    sanitized = L"endpoint";
  }
  const std::string hex = Hex16(hash);
  return L"\\\\.\\pipe\\reb-" + sanitized + L"-" + std::wstring(hex.begin(), hex.end());
}

struct PipeConnection final {
  HANDLE handle = INVALID_HANDLE_VALUE;
  HANDLE read_event = nullptr;
  HANDLE write_event = nullptr;
  DWORD read_timeout_ms = INFINITE;
  DWORD write_timeout_ms = INFINITE;
};

struct PipeListener final {
  std::wstring name;
  HANDLE pending = INVALID_HANDLE_VALUE;
  HANDLE connect_event = nullptr;
  OVERLAPPED connect_overlapped{};
  bool connect_pending = false;
  bool failed = false;
};

std::mutex& PipeMutex() {
  static std::mutex mutex;
  return mutex;
}

std::unordered_map<int, std::unique_ptr<PipeConnection>>& Connections() {
  static std::unordered_map<int, std::unique_ptr<PipeConnection>> connections;
  return connections;
}

std::unordered_map<int, std::unique_ptr<PipeListener>>& Listeners() {
  static std::unordered_map<int, std::unique_ptr<PipeListener>> listeners;
  return listeners;
}

PipeConnection* FindConnection(const int descriptor) {
  const std::lock_guard<std::mutex> lock(PipeMutex());
  const auto found = Connections().find(descriptor);
  return found == Connections().end() ? nullptr : found->second.get();
}

PipeListener* FindListener(const int descriptor) {
  const std::lock_guard<std::mutex> lock(PipeMutex());
  const auto found = Listeners().find(descriptor);
  return found == Listeners().end() ? nullptr : found->second.get();
}

int RegisterConnection(const HANDLE handle, std::string& error) {
  auto connection = std::make_unique<PipeConnection>();
  connection->handle = handle;
  connection->read_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  connection->write_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  const int descriptor = _open_osfhandle(reinterpret_cast<std::intptr_t>(handle), _O_BINARY);
  if (connection->read_event == nullptr || connection->write_event == nullptr || descriptor < 0) {
    error = "Unable to prepare local IPC connection: " + FormatWin32Error(GetLastError());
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

// One pipe instance, byte-mode like the stream socket it replaces, refusing
// remote clients and granting access to the current user alone. The buffer
// holds a whole artifact frame, as the socket buffer sizing did.
HANDLE CreatePipeInstance(const std::wstring& name, const bool first, DWORD& error) {
  evidence_detail::UserOnlySecurity security;
  if (!security.valid()) {
    error = ERROR_ACCESS_DENIED;
    return INVALID_HANDLE_VALUE;
  }
  const DWORD open_mode =
      PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
  const HANDLE handle = CreateNamedPipeW(
      name.c_str(), open_mode,
      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
      PIPE_UNLIMITED_INSTANCES, 1024 * 1024, 1024 * 1024, 0, security.attributes());
  error = handle == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
  return handle;
}

// Arms the overlapped connect whose event readability waits on. A client that
// connected before the call completes it at once, which is a ready listener,
// not an error.
void StartConnect(PipeListener& listener) {
  ResetEvent(listener.connect_event);
  listener.connect_overlapped = OVERLAPPED{};
  listener.connect_overlapped.hEvent = listener.connect_event;
  listener.connect_pending = false;
  if (ConnectNamedPipe(listener.pending, &listener.connect_overlapped) != FALSE) {
    SetEvent(listener.connect_event);
    return;
  }
  const DWORD error = GetLastError();
  if (error == ERROR_PIPE_CONNECTED) {
    SetEvent(listener.connect_event);
  } else if (error == ERROR_IO_PENDING) {
    listener.connect_pending = true;
  } else {
    listener.failed = true;
  }
}

bool FillRandomToken(LocalIpcToken& token, std::string& error) {
  const NTSTATUS status =
      BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(token.data()),
                      static_cast<ULONG>(token.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (status != 0) {
    error = "Unable to generate a local IPC token (BCrypt status " +
            std::to_string(static_cast<long>(status)) + ")";
    return false;
  }
  return true;
}

#else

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

#endif

}  // namespace

std::string CaptureStopEventNameForSocketPath(const std::string& path) {
  std::u16string units = Utf8ToUtf16(path);
  if (!IsPipePath(units)) {
#if defined(_WIN32)
    const std::wstring wide = evidence_detail::Utf8ToWide(path);
    const DWORD needed = GetFullPathNameW(wide.c_str(), 0, nullptr, nullptr);
    if (needed != 0) {
      std::vector<wchar_t> buffer(needed);
      if (GetFullPathNameW(wide.c_str(), needed, buffer.data(), nullptr) != 0) {
        const std::wstring absolute(buffer.data());
        units.assign(absolute.begin(), absolute.end());
      }
    }
#else
    std::error_code absolute_error;
    const std::filesystem::path absolute =
        std::filesystem::absolute(std::filesystem::path(path), absolute_error);
    if (!absolute_error) {
      units = Utf8ToUtf16(absolute.lexically_normal().string());
    }
#endif
  }
  return "Local\\reb-capture-stop-" + Hex16(HashCanonicalPath(units));
}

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
#if defined(_WIN32)
  const HANDLE handle = CreateFileW(evidence_detail::Utf8ToWide(path).c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    error = "Unable to open token file " + path + ": " + FormatWin32Error(GetLastError());
    return false;
  }
  if (!evidence_detail::ValidateRegularFileHandle(handle, true)) {
    error =
        "Token file must be a user-owned regular file only the current user can access: " + path;
    CloseHandle(handle);
    return false;
  }
  std::array<char, kLocalIpcTokenSize * 2 + 2> buffer{};
  std::size_t size = 0;
  while (size < buffer.size()) {
    DWORD count = 0;
    if (ReadFile(handle, buffer.data() + size, static_cast<DWORD>(buffer.size() - size), &count,
                 nullptr) == FALSE) {
      error = "Unable to read token file " + path + ": " + FormatWin32Error(GetLastError());
      CloseHandle(handle);
      return false;
    }
    if (count == 0) {
      break;
    }
    size += count;
  }
  if (CloseHandle(handle) == FALSE) {
    error = "Unable to close token file " + path + ": " + FormatWin32Error(GetLastError());
    return false;
  }
#else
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
#endif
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
#if defined(_WIN32)
  if (!FillRandomToken(token, error)) {
    return false;
  }
  evidence_detail::UserOnlySecurity security;
  if (!security.valid()) {
    error = "Unable to create token file " + path + ": no user-only security descriptor";
    return false;
  }
  const HANDLE handle =
      CreateFileW(evidence_detail::Utf8ToWide(path).c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                  security.attributes(), CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    const DWORD failure = GetLastError();
    if (failure == ERROR_FILE_EXISTS || failure == ERROR_ALREADY_EXISTS) {
      error.clear();
      return LoadLocalIpcToken(path, token, error);
    }
    error = "Unable to create token file " + path + ": " + FormatWin32Error(failure);
    return false;
  }
  const std::string encoded = EncodeLocalIpcToken(token) + '\n';
  DWORD written = 0;
  const bool complete = WriteFile(handle, encoded.data(), static_cast<DWORD>(encoded.size()),
                                  &written, nullptr) != FALSE &&
                        written == encoded.size() && FlushFileBuffers(handle) != FALSE;
  if (!complete) {
    error = "Unable to write token file " + path + ": " + FormatWin32Error(GetLastError());
  }
  const bool closed = CloseHandle(handle) != FALSE;
  if (complete && !closed) {
    error = "Unable to close token file " + path + ": " + FormatWin32Error(GetLastError());
  }
  return complete && closed;
#else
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
#endif
}

bool ConstantTimeTokenEquals(const LocalIpcToken& left, const LocalIpcToken& right) noexcept {
  unsigned difference = 0;
  for (std::size_t index = 0; index < left.size(); ++index) {
    difference |= std::to_integer<unsigned>(left[index] ^ right[index]);
  }
  return difference == 0;
}

int ListenOnLocalSocket(const std::string& path, std::string& error) {
#if defined(_WIN32)
  if (path.empty()) {
    error = "Local socket path is invalid or too long";
    return -1;
  }
  auto listener = std::make_unique<PipeListener>();
  listener->name = PipeNameForPath(path);
  if (listener->name.size() > 256) {
    error = "Local socket path is invalid or too long";
    return -1;
  }
  listener->connect_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  DWORD failure = ERROR_SUCCESS;
  listener->pending = CreatePipeInstance(listener->name, true, failure);
  if (listener->connect_event == nullptr || listener->pending == INVALID_HANDLE_VALUE) {
    // A squatter holding every instance of the name answers PIPE_BUSY
    // rather than ACCESS_DENIED; both mean the name is already held.
    error = failure == ERROR_ACCESS_DENIED || failure == ERROR_PIPE_BUSY
                ? "Local socket path already exists or is inaccessible: " + path
                : "Unable to create local socket: " + FormatWin32Error(failure);
    if (listener->pending != INVALID_HANDLE_VALUE) {
      CloseHandle(listener->pending);
    }
    if (listener->connect_event != nullptr) {
      CloseHandle(listener->connect_event);
    }
    return -1;
  }
  StartConnect(*listener);
  if (listener->failed) {
    error = "Unable to prepare local socket: " + FormatWin32Error(GetLastError());
    CloseHandle(listener->pending);
    CloseHandle(listener->connect_event);
    return -1;
  }
  // The listener descriptor itself is a placeholder event; the pipe instance
  // a client will take lives in the registry until AcceptLocalIpc hands it
  // over and arms the next one.
  // A CRT descriptor can only wrap a file, pipe or device handle, so the
  // placeholder is the NUL device rather than an event.
  const HANDLE placeholder =
      CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  const int descriptor =
      placeholder == nullptr
          ? -1
          : _open_osfhandle(reinterpret_cast<std::intptr_t>(placeholder), _O_BINARY);
  if (descriptor < 0) {
    error = "Unable to prepare local socket: " + FormatWin32Error(GetLastError());
    if (placeholder != nullptr) {
      CloseHandle(placeholder);
    }
    CancelIoEx(listener->pending, nullptr);
    CloseHandle(listener->pending);
    CloseHandle(listener->connect_event);
    return -1;
  }
  const std::lock_guard<std::mutex> lock(PipeMutex());
  Listeners()[descriptor] = std::move(listener);
  return descriptor;
#else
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
#endif
}

int AcceptLocalIpc(const int listener, std::string& error) {
#if defined(_WIN32)
  PipeListener* const state = FindListener(listener);
  if (state == nullptr || state->failed) {
    errno = EINVAL;
    error = "Local IPC listener is not accepting";
    return -1;
  }
  if (WaitForSingleObject(state->connect_event, INFINITE) != WAIT_OBJECT_0) {
    errno = EIO;
    error = "Unable to wait for a local IPC connection: " + FormatWin32Error(GetLastError());
    return -1;
  }
  bool connected = true;
  DWORD transferred = 0;
  if (state->connect_pending && GetOverlappedResult(state->pending, &state->connect_overlapped,
                                                    &transferred, FALSE) == FALSE) {
    const DWORD failure = GetLastError();
    connected = failure == ERROR_PIPE_CONNECTED;
    if (!connected) {
      // The peer went away before being accepted. Arm the next instance so
      // the listener keeps serving, and say so in the errno a caller retries.
      CloseHandle(state->pending);
      DWORD create_error = ERROR_SUCCESS;
      state->pending = CreatePipeInstance(state->name, false, create_error);
      if (state->pending == INVALID_HANDLE_VALUE) {
        state->failed = true;
      } else {
        StartConnect(*state);
      }
      errno = ECONNABORTED;
      error = "Local IPC peer disconnected before being accepted: " + FormatWin32Error(failure);
      return -1;
    }
  }
  const HANDLE connection = state->pending;
  // The next instance is armed before this connection is served, so a
  // reconnecting peer finds an endpoint (and waits in ConnectAuthenticated
  // only while every instance is busy), as a listen backlog would hold it.
  DWORD create_error = ERROR_SUCCESS;
  state->pending = CreatePipeInstance(state->name, false, create_error);
  if (state->pending == INVALID_HANDLE_VALUE) {
    state->failed = true;
  } else {
    StartConnect(*state);
  }
  return RegisterConnection(connection, error);
#else
  const int descriptor = accept(listener, nullptr, nullptr);
  if (descriptor < 0) {
    error = "Unable to accept local IPC connection: " + std::string(std::strerror(errno));
  }
  return descriptor;
#endif
}

bool LocalIpcPeerIsCurrentUser(const int descriptor) noexcept {
#if defined(_WIN32)
  PipeConnection* const connection = FindConnection(descriptor);
  if (connection == nullptr || ImpersonateNamedPipeClient(connection->handle) == FALSE) {
    return false;
  }
  bool current = false;
  HANDLE token = nullptr;
  if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) != FALSE) {
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<std::byte> buffer(size);
    if (size != 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size) != FALSE) {
      const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
      const std::vector<std::byte>& own = evidence_detail::CurrentUserSid();
      current =
          !own.empty() && EqualSid(user->User.Sid, const_cast<std::byte*>(own.data())) != FALSE;
    }
    CloseHandle(token);
  }
  RevertToSelf();
  return current;
#elif defined(__APPLE__)
  uid_t user_id = 0;
  gid_t group_id = 0;
  return getpeereid(descriptor, &user_id, &group_id) == 0 && user_id == geteuid();
#elif defined(__linux__)
  struct ucred credentials {};
  socklen_t size = sizeof(credentials);
  return getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
         size == sizeof(credentials) && credentials.uid == geteuid();
#else
  static_cast<void>(descriptor);
  return false;
#endif
}

std::uint32_t LocalIpcPeerProcessId(const int descriptor) noexcept {
#if defined(_WIN32)
  PipeConnection* const connection = FindConnection(descriptor);
  ULONG process_id = 0;
  if (connection == nullptr ||
      GetNamedPipeClientProcessId(connection->handle, &process_id) == FALSE) {
    return 0;
  }
  return static_cast<std::uint32_t>(process_id);
#elif defined(__linux__)
  struct ucred credentials {};
  socklen_t size = sizeof(credentials);
  if (getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
      size != sizeof(credentials) || credentials.pid <= 0) {
    return 0;
  }
  return static_cast<std::uint32_t>(credentials.pid);
#elif defined(LOCAL_PEERPID)
  pid_t process_id = 0;
  socklen_t size = sizeof(process_id);
  if (getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &process_id, &size) != 0 ||
      size != sizeof(process_id) || process_id <= 0) {
    return 0;
  }
  return static_cast<std::uint32_t>(process_id);
#else
  static_cast<void>(descriptor);
  return 0;
#endif
}

bool LocalIpcReadableNow(const int descriptor, bool& failed) noexcept {
  failed = false;
#if defined(_WIN32)
  if (PipeListener* const listener = FindListener(descriptor); listener != nullptr) {
    if (listener->failed) {
      failed = true;
      return false;
    }
    return WaitForSingleObject(listener->connect_event, 0) == WAIT_OBJECT_0;
  }
  PipeConnection* const connection = FindConnection(descriptor);
  if (connection == nullptr) {
    failed = true;
    return false;
  }
  DWORD available = 0;
  if (PeekNamedPipe(connection->handle, nullptr, 0, nullptr, &available, nullptr) != FALSE) {
    return available > 0;
  }
  const DWORD error = GetLastError();
  if (error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED) {
    // End of stream is readable: the read that follows reports it.
    return true;
  }
  failed = true;
  return false;
#else
  pollfd wait{descriptor, static_cast<short>(POLLIN), 0};
  const int ready = poll(&wait, 1, 0);
  if (ready > 0) {
    return true;
  }
  failed = ready < 0 && errno != EINTR;
  return false;
#endif
}

int ConnectAuthenticatedLocalIpc(const std::string& socket_path,
                                 const std::string& token_path,
                                 const std::uint64_t session_id,
                                 std::string& error) {
#if defined(_WIN32)
  if (session_id == 0 || socket_path.empty()) {
    error = "Invalid local IPC connection configuration";
    return -1;
  }
  LocalIpcToken token{};
  if (!LoadLocalIpcToken(token_path, token, error)) {
    return -1;
  }
  const std::wstring name = PipeNameForPath(socket_path);
  HANDLE handle = INVALID_HANDLE_VALUE;
  // Every instance busy means a peer is connected and not yet accepted; the
  // listen backlog a socket would queue in is this bounded wait instead.
  for (int attempt = 0; attempt < 300; ++attempt) {
    handle =
        CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
      break;
    }
    const DWORD failure = GetLastError();
    if (failure != ERROR_PIPE_BUSY) {
      error = "Unable to connect to broker socket: " + FormatWin32Error(failure);
      return -1;
    }
    if (WaitNamedPipeW(name.c_str(), 100) == FALSE && GetLastError() != ERROR_SEM_TIMEOUT) {
      error = "Unable to connect to broker socket: " + FormatWin32Error(GetLastError());
      return -1;
    }
  }
  if (handle == INVALID_HANDLE_VALUE) {
    error = "Unable to connect to broker socket: every pipe instance stayed busy";
    return -1;
  }
  const int descriptor = RegisterConnection(handle, error);
  if (descriptor < 0) {
    return -1;
  }
#else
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
#endif

  LocalIpcHello hello;
  hello.session_id = session_id;
  hello.token = token;
  if (!WriteExact(descriptor, std::as_bytes(std::span(&hello, 1)), error)) {
    CloseLocalIpc(descriptor);
    return -1;
  }
  return descriptor;
}

std::ptrdiff_t ReadSomeLocalIpc(const int descriptor,
                                const std::span<std::byte> output,
                                std::string& error) {
#if defined(_WIN32)
  PipeConnection* const connection = FindConnection(descriptor);
  if (connection == nullptr) {
    const int count = _read(descriptor, output.data(),
                            static_cast<unsigned>(std::min<std::size_t>(
                                output.size(), std::numeric_limits<unsigned>::max())));
    if (count < 0) {
      error = "Read failed: " + std::string(std::strerror(errno));
    }
    return count;
  }
  ResetEvent(connection->read_event);
  OVERLAPPED overlapped{};
  overlapped.hEvent = connection->read_event;
  DWORD count = 0;
  const DWORD wanted = static_cast<DWORD>(std::min<std::size_t>(output.size(), 1U << 30U));
  if (ReadFile(connection->handle, output.data(), wanted, &count, &overlapped) == FALSE) {
    const DWORD failure = GetLastError();
    if (failure == ERROR_BROKEN_PIPE || failure == ERROR_PIPE_NOT_CONNECTED) {
      return 0;
    }
    if (failure != ERROR_IO_PENDING) {
      errno = EIO;
      error = "Read failed: " + FormatWin32Error(failure);
      return -1;
    }
    if (WaitForSingleObject(connection->read_event, connection->read_timeout_ms) != WAIT_OBJECT_0) {
      CancelIoEx(connection->handle, &overlapped);
      static_cast<void>(GetOverlappedResult(connection->handle, &overlapped, &count, TRUE));
      errno = ETIMEDOUT;
      error = "Read failed: timed out";
      return -1;
    }
    if (GetOverlappedResult(connection->handle, &overlapped, &count, FALSE) == FALSE) {
      const DWORD result_error = GetLastError();
      if (result_error == ERROR_BROKEN_PIPE || result_error == ERROR_PIPE_NOT_CONNECTED) {
        return 0;
      }
      errno = EIO;
      error = "Read failed: " + FormatWin32Error(result_error);
      return -1;
    }
  }
  return static_cast<std::ptrdiff_t>(count);
#else
  const ssize_t count = read(descriptor, output.data(), output.size());
  if (count < 0 && errno != EINTR) {
    error = "Read failed: " + std::string(std::strerror(errno));
  }
  return static_cast<std::ptrdiff_t>(count);
#endif
}

bool ReadExact(const int descriptor, const std::span<std::byte> output, std::string& error) {
  std::size_t offset = 0;
  while (offset < output.size()) {
    const std::ptrdiff_t count = ReadSomeLocalIpc(descriptor, output.subspan(offset), error);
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
    }
    return false;
  }
  return true;
}

bool WriteExact(const int descriptor, const std::span<const std::byte> input, std::string& error) {
  std::size_t offset = 0;
  while (offset < input.size()) {
#if defined(_WIN32)
    PipeConnection* const connection = FindConnection(descriptor);
    if (connection == nullptr) {
      const int count = _write(descriptor, input.data() + offset,
                               static_cast<unsigned>(std::min<std::size_t>(
                                   input.size() - offset, std::numeric_limits<unsigned>::max())));
      if (count > 0) {
        offset += static_cast<std::size_t>(count);
        continue;
      }
      error = "Write failed: " + std::string(std::strerror(errno));
      return false;
    }
    ResetEvent(connection->write_event);
    OVERLAPPED overlapped{};
    overlapped.hEvent = connection->write_event;
    DWORD count = 0;
    const DWORD wanted =
        static_cast<DWORD>(std::min<std::size_t>(input.size() - offset, 1U << 30U));
    if (WriteFile(connection->handle, input.data() + offset, wanted, &count, &overlapped) ==
        FALSE) {
      const DWORD failure = GetLastError();
      if (failure != ERROR_IO_PENDING) {
        errno = EIO;
        error = "Write failed: " + FormatWin32Error(failure);
        return false;
      }
      if (WaitForSingleObject(connection->write_event, connection->write_timeout_ms) !=
          WAIT_OBJECT_0) {
        CancelIoEx(connection->handle, &overlapped);
        static_cast<void>(GetOverlappedResult(connection->handle, &overlapped, &count, TRUE));
        errno = ETIMEDOUT;
        error = "Write failed: timed out";
        return false;
      }
      if (GetOverlappedResult(connection->handle, &overlapped, &count, FALSE) == FALSE) {
        errno = EIO;
        error = "Write failed: " + FormatWin32Error(GetLastError());
        return false;
      }
    }
    if (count == 0) {
      errno = EIO;
      error = "Write failed: pipe accepted no bytes";
      return false;
    }
    offset += count;
#else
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
#endif
  }
  return true;
}

bool SetLocalIpcTimeouts(const int descriptor,
                         const int read_timeout_ms,
                         const int write_timeout_ms,
                         std::string& error) {
#if defined(_WIN32)
  PipeConnection* const connection = FindConnection(descriptor);
  if (connection == nullptr) {
    errno = EINVAL;
    error = "Local IPC connection is not open";
    return false;
  }
  if (read_timeout_ms >= 0) {
    connection->read_timeout_ms =
        read_timeout_ms == 0 ? INFINITE : static_cast<DWORD>(read_timeout_ms);
  }
  if (write_timeout_ms >= 0) {
    connection->write_timeout_ms =
        write_timeout_ms == 0 ? INFINITE : static_cast<DWORD>(write_timeout_ms);
  }
  return true;
#else
  const auto apply = [descriptor](const int option, const int timeout_ms) {
    if (timeout_ms < 0) {
      return true;
    }
    const timeval value{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    // macOS answers EINVAL to any socket option on a connection whose peer
    // has already closed. Every read of such a connection returns its
    // buffered bytes and then end of file without waiting, so the missing
    // timeout bounds nothing.
    return setsockopt(descriptor, SOL_SOCKET, option, &value, sizeof(value)) == 0 ||
           errno == EINVAL;
  };
  if (!apply(SO_RCVTIMEO, read_timeout_ms) || !apply(SO_SNDTIMEO, write_timeout_ms)) {
    error = "Unable to bound local IPC I/O: " + std::string(std::strerror(errno));
    return false;
  }
  return true;
#endif
}

bool CloseLocalIpc(const int descriptor) noexcept {
  if (descriptor < 0) {
    return true;
  }
#if defined(_WIN32)
  std::unique_ptr<PipeListener> listener;
  std::unique_ptr<PipeConnection> connection;
  {
    const std::lock_guard<std::mutex> lock(PipeMutex());
    if (const auto found = Listeners().find(descriptor); found != Listeners().end()) {
      listener = std::move(found->second);
      Listeners().erase(found);
    }
    if (const auto found = Connections().find(descriptor); found != Connections().end()) {
      connection = std::move(found->second);
      Connections().erase(found);
    }
  }
  if (listener != nullptr) {
    CancelIoEx(listener->pending, nullptr);
    if (listener->connect_pending) {
      // CancelIoEx is asynchronous: wait for the connect IRP to finish
      // before the OVERLAPPED and event it writes are freed.
      DWORD transferred = 0;
      static_cast<void>(GetOverlappedResult(listener->pending, &listener->connect_overlapped,
                                            &transferred, TRUE));
    }
    CloseHandle(listener->pending);
    CloseHandle(listener->connect_event);
  }
  if (connection != nullptr) {
    CancelIoEx(connection->handle, nullptr);
    CloseHandle(connection->read_event);
    CloseHandle(connection->write_event);
  }
  return _close(descriptor) == 0;
#else
  return close(descriptor) == 0;
#endif
}

}  // namespace reb

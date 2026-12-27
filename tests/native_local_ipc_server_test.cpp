// Pins the overlay command-server contract
// (common/native_local_ipc_server.h) the backend client speaks
// (apps/origin-trace-backend/src/local_pipe.rs): the same PipeNameForPath
// name, a first-instance pipe with a protected user-only DACL on Windows
// (0600 socket on POSIX), the peer proved to run as the current user
// before any command byte moves, and no token or hello anywhere. The
// client below connects the way the backend does, identification-level
// SQOS included, and writes nothing until the server has accepted it.
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <span>
#include <string>

#include "components/reverse_engineering_browser/common/native_local_ipc_name.h"
#include "components/reverse_engineering_browser/common/native_local_ipc_server.h"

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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace {

int failures = 0;

void Expect(const bool condition, const std::string& what) {
  if (!condition) {
    std::cerr << "FAIL " << what << '\n';
    ++failures;
  }
}

std::span<const std::byte> Bytes(const std::string& text) {
  return std::as_bytes(std::span(text));
}

bool ReadExact(reb::NativeLocalIpcServerConnection& connection, std::string& out) {
  out.assign(4, '\0');
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  return connection.ReadExact(std::as_writable_bytes(std::span(out)), deadline);
}

bool WriteExact(reb::NativeLocalIpcServerConnection& connection, const std::string& text) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  return connection.WriteExact(Bytes(text), deadline);
}

#if defined(_WIN32)

// The backend client's connect shape: overlapped, identification-level
// SQOS, so the server may learn who it is but cannot impersonate it.
HANDLE ConnectClient(const std::wstring& pipe_name) {
  return CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                     FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION |
                         SECURITY_EFFECTIVE_ONLY,
                     nullptr);
}

bool ClientTransfer(const HANDLE handle, const bool write, void* const buffer, const DWORD size) {
  const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (event == nullptr) {
    return false;
  }
  OVERLAPPED overlapped{};
  overlapped.hEvent = event;
  DWORD count = 0;
  const BOOL started = write ? WriteFile(handle, buffer, size, &count, &overlapped)
                             : ReadFile(handle, buffer, size, &count, &overlapped);
  bool ok = started != FALSE;
  if (!ok && GetLastError() == ERROR_IO_PENDING) {
    ok = WaitForSingleObject(event, 5000) == WAIT_OBJECT_0 &&
         GetOverlappedResult(handle, &overlapped, &count, FALSE) != FALSE;
  }
  CloseHandle(event);
  return ok && count == size;
}

bool ClientEcho(const HANDLE client, reb::NativeLocalIpcServer& server, const std::string& what) {
  // Nothing is written before the accept: the server proves this process
  // by SID first, exactly as it must prove the backend.
  auto accepted = server.AcceptVerified();
  Expect(accepted.status == reb::NativeLocalIpcAcceptStatus::kAccepted &&
             accepted.connection.valid(),
         what + ": same-user client accepted by peer SID");
  if (!accepted.connection.valid()) {
    return false;
  }
  std::string request = "ping";
  Expect(ClientTransfer(client, true, request.data(), 4), what + ": client writes the command");
  std::string seen;
  Expect(ReadExact(accepted.connection, seen) && seen == "ping",
         what + ": server reads the command after the proof");
  Expect(WriteExact(accepted.connection, "pong"), what + ": server writes the reply");
  std::string reply(4, '\0');
  Expect(ClientTransfer(client, false, reply.data(), 4) && reply == "pong",
         what + ": client reads the reply");
  return true;
}

// The backend's pipe proof, from the client side: owner is the current
// user, the DACL is protected and grants nobody but the current user.
void ExpectUserOnlyPipe(const HANDLE client, const std::string& what) {
  PSID owner = nullptr;
  PACL dacl = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  DWORD status = GetSecurityInfo(client, SE_FILE_OBJECT,
                                 OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                                 nullptr, &dacl, nullptr, &descriptor);
  if (status != ERROR_SUCCESS) {
    // The backend client reads the pipe object the same two ways.
    status = GetSecurityInfo(client, SE_KERNEL_OBJECT,
                             OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                             nullptr, &dacl, nullptr, &descriptor);
  }
  Expect(status == ERROR_SUCCESS && owner != nullptr && dacl != nullptr,
         what + ": pipe security descriptor readable");
  if (status != ERROR_SUCCESS) {
    return;
  }
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  Expect(GetSecurityDescriptorControl(descriptor, &control, &revision) != FALSE &&
             (control & SE_DACL_PROTECTED) != 0,
         what + ": DACL is protected");
  ACL_SIZE_INFORMATION info{};
  Expect(GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation) != FALSE &&
             info.AceCount == 1,
         what + ": DACL grants the current user alone");
  if (info.AceCount == 1) {
    void* raw_ace = nullptr;
    Expect(GetAce(dacl, 0, &raw_ace) != FALSE, what + ": the one ACE is readable");
    if (raw_ace != nullptr) {
      const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw_ace);
      const PSID granted = const_cast<DWORD*>(&ace->SidStart);
      Expect(ace->Mask != 0 && EqualSid(granted, owner) != FALSE,
             what + ": the one grant is to the owner");
    }
  }
  LocalFree(descriptor);
}

std::wstring Wide(const std::u16string& units) {
  return {units.begin(), units.end()};
}

void RunWindows() {
  Expect(reb::NativeLocalIpcProcessIsCurrentUser(GetCurrentProcessId()),
         "peer SID proof accepts the current user");
  Expect(!reb::NativeLocalIpcProcessIsCurrentUser(0), "peer SID proof refuses pid 0");
  Expect(!reb::NativeLocalIpcProcessIsCurrentUser(4), "peer SID proof refuses SYSTEM");

  const std::string literal =
      "\\\\.\\pipe\\reb-local-ipc-server-test-" + std::to_string(GetCurrentProcessId());
  const std::wstring literal_wide(literal.begin(), literal.end());

  auto server = reb::NativeLocalIpcServer::Listen(literal);
  Expect(server.has_value(), "first instance binds a literal pipe path");
  if (!server.has_value()) {
    return;
  }
  // A second server on the held name refuses instead of sharing it.
  Expect(!reb::NativeLocalIpcServer::Listen(literal).has_value(),
         "second first-instance server refuses a held name");

  const HANDLE client = ConnectClient(literal_wide);
  Expect(client != INVALID_HANDLE_VALUE, "backend-shaped client connects");
  if (client != INVALID_HANDLE_VALUE) {
    ExpectUserOnlyPipe(client, "literal pipe");
    ClientEcho(client, *server, "literal pipe");
    CloseHandle(client);
  }
  // The next instance was armed before the first connection was served.
  const HANDLE second = ConnectClient(literal_wide);
  Expect(second != INVALID_HANDLE_VALUE, "second client finds the next instance");
  if (second != INVALID_HANDLE_VALUE) {
    ClientEcho(second, *server, "second connection");
    CloseHandle(second);
  }
  server->Close();
  Expect(server->AcceptVerified().status == reb::NativeLocalIpcAcceptStatus::kListenerFailed,
         "a closed listener fails instead of accepting");

  // A squatter holding the name makes the real server refuse to start.
  const std::string squatted = literal + "-squatted";
  const std::wstring squatted_wide(squatted.begin(), squatted.end());
  const HANDLE squatter = CreateNamedPipeW(
      squatted_wide.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
      PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nullptr);
  Expect(squatter != INVALID_HANDLE_VALUE, "squatter takes its name first");
  Expect(!reb::NativeLocalIpcServer::Listen(squatted).has_value(),
         "server refuses a squatted name");
  if (squatter != INVALID_HANDLE_VALUE) {
    CloseHandle(squatter);
  }

  // A --socket path names the pipe by derivation, and a client deriving
  // the same name from the same absolute string meets the server.
  const std::filesystem::path root =
      std::filesystem::temp_directory_path() / "reb-native-local-ipc-server-test";
  std::filesystem::create_directories(root);
  const std::string socket_path = (root / "debugger.sock").string();
  auto derived = reb::NativeLocalIpcServer::Listen(socket_path);
  Expect(derived.has_value(), "server binds a derived pipe name");
  if (derived.has_value()) {
    const std::wstring wide_path(socket_path.begin(), socket_path.end());
    const std::u16string units(wide_path.begin(), wide_path.end());
    const HANDLE derived_client =
        ConnectClient(Wide(reb::NativeLocalIpcPipeNameForAbsolutePath(units)));
    Expect(derived_client != INVALID_HANDLE_VALUE,
           "client deriving PipeNameForPath meets the server");
    if (derived_client != INVALID_HANDLE_VALUE) {
      ClientEcho(derived_client, *derived, "derived pipe");
      CloseHandle(derived_client);
    }
  }
  std::filesystem::remove_all(root);
}

#else  // !defined(_WIN32)

int ConnectClient(const std::string& socket_path) {
  const int client = socket(AF_UNIX, SOCK_STREAM, 0);
  if (client < 0) {
    return -1;
  }
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::copy(socket_path.begin(), socket_path.end(), address.sun_path);
  if (connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
    close(client);
    return -1;
  }
  return client;
}

bool ClientTransfer(const int client, const bool write, void* const buffer, const std::size_t size) {
  std::size_t moved = 0;
  while (moved < size) {
    const ssize_t count =
        write ? send(client, static_cast<const char*>(buffer) + moved, size - moved, 0)
              : recv(client, static_cast<char*>(buffer) + moved, size - moved, 0);
    if (count <= 0) {
      return false;
    }
    moved += static_cast<std::size_t>(count);
  }
  return true;
}

void ClientEcho(const int client, reb::NativeLocalIpcServer& server, const std::string& what) {
  auto accepted = server.AcceptVerified();
  Expect(accepted.status == reb::NativeLocalIpcAcceptStatus::kAccepted &&
             accepted.connection.valid(),
         what + ": same-user client accepted by peer credential");
  if (!accepted.connection.valid()) {
    return;
  }
  std::string request = "ping";
  Expect(ClientTransfer(client, true, request.data(), 4), what + ": client writes the command");
  std::string seen;
  Expect(ReadExact(accepted.connection, seen) && seen == "ping",
         what + ": server reads the command after the proof");
  Expect(WriteExact(accepted.connection, "pong"), what + ": server writes the reply");
  std::string reply(4, '\0');
  Expect(ClientTransfer(client, false, reply.data(), 4) && reply == "pong",
         what + ": client reads the reply");
  // A bounded read with nothing coming fails at its deadline, not forever.
  std::array<std::byte, 4> buffer{};
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(50);
  Expect(!accepted.connection.ReadExact(buffer, deadline),
         what + ": a silent peer fails at the deadline");
}

void RunPosix() {
  Expect(!reb::NativeLocalIpcProcessIsCurrentUser(1),
         "no peer proof by pid alone off Windows");
  const std::filesystem::path root =
      std::filesystem::temp_directory_path() / "reb-native-local-ipc-server-test";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  std::error_code permission_error;
  std::filesystem::permissions(root, std::filesystem::perms::owner_all,
                               std::filesystem::perm_options::replace, permission_error);
  const std::string socket_path = (root / "debugger.sock").string();

  auto server = reb::NativeLocalIpcServer::Listen(socket_path);
  Expect(server.has_value(), "server binds the socket path");
  if (!server.has_value()) {
    std::filesystem::remove_all(root);
    return;
  }
  struct stat status = {};
  Expect(stat(socket_path.c_str(), &status) == 0 && S_ISSOCK(status.st_mode) &&
             (status.st_mode & 0777) == 0600,
         "socket is user-only 0600");
  const int client = ConnectClient(socket_path);
  Expect(client >= 0, "client connects");
  if (client >= 0) {
    ClientEcho(client, *server, "unix socket");
    close(client);
  }
  const int second = ConnectClient(socket_path);
  Expect(second >= 0, "second client connects");
  if (second >= 0) {
    ClientEcho(second, *server, "second connection");
    close(second);
  }
  server->Close();
  Expect(server->AcceptVerified().status == reb::NativeLocalIpcAcceptStatus::kListenerFailed,
         "a closed listener fails instead of accepting");
  Expect(stat(socket_path.c_str(), &status) != 0, "closing unlinks the socket");
  std::filesystem::remove_all(root);
}

#endif  // defined(_WIN32)

}  // namespace

int main() {
  Expect(!reb::NativeLocalIpcServerPathIsUsable(""), "empty path is unusable");
  Expect(!reb::NativeLocalIpcServerPathIsUsable(std::string("a\0b", 3)),
         "interior NUL is unusable");
  Expect(!reb::NativeLocalIpcServer::Listen("").has_value(), "empty path does not listen");
#if defined(_WIN32)
  RunWindows();
#else
  RunPosix();
#endif
  if (failures != 0) {
    std::cerr << failures << " failures\n";
    return 1;
  }
  std::cout << "native_local_ipc_server_test passed\n";
  return 0;
}

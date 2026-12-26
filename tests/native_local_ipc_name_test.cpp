// Pins the overlay's Windows pipe-name derivation
// (common/native_local_ipc_name.h) to the service derivation in
// src/transport/local_ipc.cpp, and the hello wire contract the overlay
// client sends to a local_ipc server. Runs on every platform: the
// derivation is pure, the hello check uses the real listener.
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>

#include "components/reverse_engineering_browser/common/native_local_ipc_name.h"
#include "components/reverse_engineering_browser/common/native_probe_ipc.h"
#include "reb/local_ipc.hpp"

namespace {

int failures = 0;

void Expect(const bool condition, const std::string& what) {
  if (!condition) {
    std::cerr << "FAIL " << what << '\n';
    ++failures;
  }
}

std::string Narrow(const std::u16string& text) {
  std::string narrow;
  for (const char16_t character : text) {
    narrow.push_back(character < 0x80 ? static_cast<char>(character) : '?');
  }
  return narrow;
}

}  // namespace

int main() {
  // Same pinned path as the capture-stop vectors in local_ipc_test.cpp:
  // hash 93a6570f7eef5766 for C:\Sessions\Run1\broker.sock.
  Expect(Narrow(reb::NativeLocalIpcPipeNameForAbsolutePath(uR"(C:\Sessions\Run1\broker.sock)")) ==
             R"(\\.\pipe\reb-broker.sock-93a6570f7eef5766)",
         "absolute path derives the pinned pipe name");
  Expect(reb::NativeLocalIpcPipeNameForAbsolutePath(u"c:/sessions/run1/broker.sock") ==
             reb::NativeLocalIpcPipeNameForAbsolutePath(uR"(C:\Sessions\Run1\broker.sock)"),
         "case and separators normalize before hashing");
  Expect(Narrow(reb::NativeLocalIpcPipeNameForAbsolutePath(uR"(\\.\pipe\Reb-Test)")) ==
             R"(\\.\pipe\Reb-Test)",
         "a pipe path is used as given");
  Expect(Narrow(reb::NativeLocalIpcPipeNameForAbsolutePath(uR"(C:\Sessions\Run 1\my broker!.sock)"))
                 .starts_with(R"(\\.\pipe\reb-my-broker-.sock-)"),
         "base name is sanitized");
  Expect(reb::NativeLocalIpcHashCanonicalPath(uR"(\\.\pipe\Reb-Test)") == 0x4cb000c6f1edef59ULL,
         "hash matches the capture-stop pipe-path vector");

  // Hello contract: the overlay hello and the service hello are the same
  // 64 bytes, and a real listener accepts the overlay-shaped hello.
  static_assert(sizeof(reb::NativeProbeLocalIpcHello) == sizeof(reb::LocalIpcHello));
  const std::filesystem::path root =
      std::filesystem::temp_directory_path() / "reb-native-local-ipc-name-test";
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  std::error_code permission_error;
  std::filesystem::permissions(root, std::filesystem::perms::owner_all,
                               std::filesystem::perm_options::replace, permission_error);
  const std::string socket_path = (root / "broker.sock").string();
  const std::string token_path = (root / "token").string();
  reb::LocalIpcToken token{};
  std::string error;
  Expect(reb::LoadOrCreateLocalIpcToken(token_path, token, error), "token created: " + error);
  const int listener = reb::ListenOnLocalSocket(socket_path, error);
  Expect(listener >= 0, "listener created: " + error);
  const int client = reb::ConnectAuthenticatedLocalIpc(socket_path, token_path, 7, error);
  Expect(client >= 0, "client connected with hello: " + error);
  const int peer = listener >= 0 ? reb::AcceptLocalIpc(listener, error) : -1;
  Expect(peer >= 0, "peer accepted: " + error);
  if (peer >= 0) {
    Expect(reb::SetLocalIpcTimeouts(peer, 1000, 1000, error), "timeouts set: " + error);
    reb::LocalIpcHello hello;
    const auto bytes = std::as_writable_bytes(std::span(&hello, 1));
    Expect(reb::ReadExact(peer, bytes, error), "hello read: " + error);
    Expect(hello.magic == reb::kNativeProbeLocalIpcMagic &&
               hello.version == reb::kNativeProbeLocalIpcVersion && hello.size == 64 &&
               hello.session_id == 7 && reb::ConstantTimeTokenEquals(hello.token, token),
           "hello fields match the overlay contract");
    reb::CloseLocalIpc(peer);
  }
  if (client >= 0) {
    reb::CloseLocalIpc(client);
  }
  if (listener >= 0) {
    reb::CloseLocalIpc(listener);
  }
  std::filesystem::remove_all(root);
  if (failures != 0) {
    std::cerr << failures << " failures\n";
    return 1;
  }
  std::cout << "native_local_ipc_name_test passed\n";
  return 0;
}

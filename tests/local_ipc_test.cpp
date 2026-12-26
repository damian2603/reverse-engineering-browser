#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <span>
#include <string>
#include <string_view>

#include "reb/local_ipc.hpp"
#if defined(_WIN32)
#include "reb/evidence_guard.hpp"
#endif

namespace {

int failures = 0;

void Expect(const bool condition, const std::string_view message) {
  if (!condition) {
    std::cerr << message << '\n';
    ++failures;
  }
}

std::uint64_t ProcessId() {
#if defined(_WIN32)
  return GetCurrentProcessId();
#else
  return static_cast<std::uint64_t>(getpid());
#endif
}

bool ReadHello(const int descriptor,
               const std::uint64_t session_id,
               const reb::LocalIpcToken& token) {
  reb::LocalIpcHello hello;
  std::string error;
  return reb::ReadExact(descriptor, std::as_writable_bytes(std::span(&hello, 1)), error) &&
         hello.magic == reb::kLocalIpcMagic && hello.version == reb::kLocalIpcVersion &&
         hello.size == sizeof(reb::LocalIpcHello) && hello.session_id == session_id &&
         reb::ConstantTimeTokenEquals(hello.token, token);
}

}  // namespace

int main() {
  const std::filesystem::path root = std::filesystem::temp_directory_path() /
                                     ("reb-local-ipc-test-" + std::to_string(ProcessId()));
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  std::error_code permission_error;
  std::filesystem::permissions(root, std::filesystem::perms::owner_all,
                               std::filesystem::perm_options::replace, permission_error);
  // The capture-stop event name is a cross-language contract with the Rust
  // backend: pin the hash, the case/separator normalization and the pipe
  // path rule (hashed as given, never absolutized).
  Expect(reb::CaptureStopEventNameForSocketPath(R"(\\.\pipe\Reb-Test)") ==
             "Local\\reb-capture-stop-4cb000c6f1edef59",
         "a pipe path hashes as given");
  Expect(reb::CaptureStopEventNameForSocketPath(R"(\\.\PIPE\reb-test)") ==
             reb::CaptureStopEventNameForSocketPath(R"(\\.\pipe\Reb-Test)"),
         "the event name folds ASCII case");
#if defined(_WIN32)
  Expect(reb::CaptureStopEventNameForSocketPath(R"(C:\Sessions\Run1\broker.sock)") ==
             "Local\\reb-capture-stop-93a6570f7eef5766",
         "an absolute socket path hashes to the pinned event name");
  Expect(reb::CaptureStopEventNameForSocketPath("c:/sessions/run1/broker.sock") ==
             "Local\\reb-capture-stop-93a6570f7eef5766",
         "separators normalize before hashing");
  // Extended-length paths: absolute drive and UNC paths gain the prefix so
  // a deep session folder crosses MAX_PATH; relative paths, plain names and
  // already-prefixed paths keep their ordinary reading.
  Expect(reb::evidence_detail::WidePathForFileApi(R"(C:\Sessions\Run1\streams\1\chunk)") ==
             LR"(\\?\C:\Sessions\Run1\streams\1\chunk)",
         "an absolute drive path gains the extended-length prefix");
  Expect(reb::evidence_detail::WidePathForFileApi("c:/sessions/run1/chunk") ==
             LR"(\\?\c:\sessions\run1\chunk)",
         "separators normalize under the prefix");
  Expect(reb::evidence_detail::WidePathForFileApi(R"(\\server\share\session\chunk)") ==
             LR"(\\?\UNC\server\share\session\chunk)",
         "a UNC path gains the UNC extended-length prefix");
  Expect(reb::evidence_detail::WidePathForFileApi(R"(\\?\C:\Sessions\chunk)") ==
             LR"(\\?\C:\Sessions\chunk)",
         "an already-prefixed path passes through");
  Expect(reb::evidence_detail::WidePathForFileApi(R"(sessions\run1\chunk)") ==
             LR"(sessions\run1\chunk)",
         "a relative path is not prefixed");
  Expect(reb::evidence_detail::WidePathForFileApi("chunk") == L"chunk",
         "a plain name is not prefixed");
#endif
  const std::string socket_path = (root / "broker.sock").string();
  const std::string token_path = (root / "token").string();

  reb::LocalIpcToken token{};
  std::string error;
  Expect(reb::LoadOrCreateLocalIpcToken(token_path, token, error), "a token is created: " + error);
  reb::LocalIpcToken loaded{};
  Expect(reb::LoadLocalIpcToken(token_path, loaded, error) &&
             reb::ConstantTimeTokenEquals(token, loaded),
         "the created token loads back");
  reb::LocalIpcToken again{};
  Expect(reb::LoadOrCreateLocalIpcToken(token_path, again, error) &&
             reb::ConstantTimeTokenEquals(token, again),
         "an existing token is loaded, not replaced");
  reb::LocalIpcToken decoded{};
  Expect(reb::DecodeLocalIpcToken(reb::EncodeLocalIpcToken(token), decoded) &&
             reb::ConstantTimeTokenEquals(token, decoded),
         "the token encoding round-trips");
  Expect(!reb::DecodeLocalIpcToken("abcd", decoded), "a short token encoding is refused");
  Expect(!reb::LoadLocalIpcToken((root / "missing-token").string(), loaded, error),
         "a missing token file is refused");

  const int listener = reb::ListenOnLocalSocket(socket_path, error);
  Expect(listener >= 0, "the listener starts: " + error);
  if (listener < 0) {
    return 1;
  }
  std::string second_error;
  Expect(reb::ListenOnLocalSocket(socket_path, second_error) < 0,
         "a second listener on the same endpoint is refused");
  Expect(reb::ConnectAuthenticatedLocalIpc(socket_path, token_path, 0, error) < 0,
         "session zero cannot connect");
  Expect(
      reb::ConnectAuthenticatedLocalIpc((root / "absent.sock").string(), token_path, 7, error) < 0,
      "connecting to an absent endpoint fails");

  // Two sequential connections: the second proves the listener arms a fresh
  // endpoint instance after accepting the first, as a named pipe must.
  for (const std::uint64_t session_id : {7ULL, 8ULL}) {
    const int client =
        reb::ConnectAuthenticatedLocalIpc(socket_path, token_path, session_id, error);
    Expect(client >= 0, "the client connects and authenticates: " + error);
    if (client < 0) {
      break;
    }
    bool failed = false;
    Expect(reb::LocalIpcReadableNow(listener, failed) && !failed,
           "the listener reports the pending connection");
    const int connection = reb::AcceptLocalIpc(listener, error);
    Expect(connection >= 0, "the connection is accepted: " + error);
    if (connection < 0) {
      reb::CloseLocalIpc(client);
      break;
    }
    Expect(reb::LocalIpcPeerIsCurrentUser(connection), "the peer is the current user");
    Expect(ReadHello(connection, session_id, token), "the hello carries the token and session");

    constexpr std::string_view kPayload = "evidence-bytes";
    Expect(reb::WriteExact(client, std::as_bytes(std::span(kPayload)), error),
           "the client writes: " + error);
    std::array<std::byte, kPayload.size()> received{};
    Expect(reb::ReadExact(connection, received, error) &&
               std::string_view(reinterpret_cast<const char*>(received.data()), received.size()) ==
                   kPayload,
           "the server reads the payload intact");
    Expect(reb::WriteExact(connection, std::as_bytes(std::span(kPayload)), error),
           "the server answers: " + error);
    Expect(reb::ReadExact(client, received, error), "the client reads the answer");

    // A bounded read on a quiet connection times out instead of waiting for
    // the peer forever; this is the unauthenticated-handshake bound.
    Expect(reb::SetLocalIpcTimeouts(connection, 50, -1, error), "a read timeout is set: " + error);
    std::array<std::byte, 1> extra{};
    std::string read_error;
    const std::ptrdiff_t timed_out = reb::ReadSomeLocalIpc(connection, extra, read_error);
    Expect(timed_out < 0 && (errno == ETIMEDOUT || errno == EAGAIN),
           "a quiet bounded read times out");
    Expect(reb::SetLocalIpcTimeouts(connection, 0, -1, error), "the read timeout is removed");

    reb::CloseLocalIpc(client);
    // End of stream is readable, and the read itself reports it.
    bool eof_failed = false;
    bool readable = false;
    for (int attempt = 0; attempt < 200 && !readable; ++attempt) {
      readable = reb::LocalIpcReadableNow(connection, eof_failed);
    }
    Expect(readable && !eof_failed, "the closed peer is readable as end of stream");
    Expect(reb::ReadSomeLocalIpc(connection, extra, read_error) == 0,
           "the read after the peer closes is end of stream");
    reb::CloseLocalIpc(connection);
  }
  reb::CloseLocalIpc(listener);

  // The endpoint can be taken again once its owner is done: on POSIX the
  // socket file is unlinked first, on Windows the pipe vanished with the
  // listener.
  std::filesystem::remove(socket_path);
  const int relistened = reb::ListenOnLocalSocket(socket_path, error);
  Expect(relistened >= 0, "the endpoint listens again after closing: " + error);
  reb::CloseLocalIpc(relistened);
  std::filesystem::remove(socket_path);
  std::filesystem::remove_all(root);
  if (failures != 0) {
    std::cerr << failures << " local IPC check(s) failed\n";
    return 1;
  }
  std::cout << "local IPC checks passed\n";
  return 0;
}

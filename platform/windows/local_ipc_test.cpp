#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "local_ipc.hpp"
#include "../../services/stop_record.hpp"
#include "reb/artifact.hpp"
#include "reb/evidence_guard.hpp"
#include "stop_signal.hpp"

#include <aclapi.h>
#include <sddl.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using reb::LocalIpcConnection;
using reb::LocalIpcHello;
using reb::LocalIpcIoResult;
using reb::LocalIpcListener;
using reb::LocalIpcToken;
using reb::windows::ConnectAuthenticatedLocalIpc;
using reb::windows::LoadLocalIpcToken;
using reb::windows::LoadOrCreateLocalIpcToken;
using reb::windows::NamedPipe;
using reb::windows::NamedPipeListener;
using reb::windows::StopSignal;

enum class HelloCase { kWrongToken, kWrongSession, kWrongVersion, kReservedByte };

void Check(const bool condition, const char* message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    std::exit(1);
  }
}

std::wstring TestPipeName() {
  static std::atomic<unsigned long> counter{0};
  return L"\\\\.\\pipe\\reb-windows-ipc-test-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
         std::to_wstring(counter.fetch_add(1));
}

std::string WideToUtf8(const std::wstring_view input) {
  const int required =
      WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(),
                          static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr);
  Check(required > 0, "WideCharToMultiByte size query failed");
  std::string output(static_cast<std::size_t>(required), '\0');
  Check(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(),
                            static_cast<int>(input.size()), output.data(), required, nullptr,
                            nullptr) == required,
        "WideCharToMultiByte conversion failed");
  return output;
}

LocalIpcToken TestToken() {
  LocalIpcToken token{};
  for (std::size_t index = 0; index < token.size(); ++index) {
    token[index] = static_cast<std::byte>((index * 17U + 3U) & 0xffU);
  }
  return token;
}

void AuthenticateCase() {
  constexpr std::uint64_t kSession = 0x1020304050607080ULL;
  const LocalIpcToken token = TestToken();
  const std::wstring name = TestPipeName();
  NamedPipe server;
  std::string error;
  Check(NamedPipe::CreateServer(name, server, error), error.c_str());

  bool client_ok = false;
  std::string client_error;
  std::thread client([&] {
    NamedPipe connection;
    if (!ConnectAuthenticatedLocalIpc(name, token, kSession, 5'000, connection, client_error)) {
      return;
    }
    std::array<std::byte, 4> acknowledgement{};
    if (!connection.ReadExact(acknowledgement, 5'000, client_error)) {
      return;
    }
    const std::array<std::byte, 7> payload = {std::byte{0x10}, std::byte{0x20}, std::byte{0x30},
                                              std::byte{0x40}, std::byte{0x50}, std::byte{0x60},
                                              std::byte{0x70}};
    // Deliberately split writes: byte-mode pipes preserve a stream, not records.
    for (const std::byte value : payload) {
      const std::array<std::byte, 1> one{value};
      if (!connection.WriteExact(one, 5'000, client_error)) {
        return;
      }
    }
    std::array<std::byte, 7> echoed{};
    if (!connection.ReadExact(echoed, 5'000, client_error) || echoed != payload) {
      client_error = "Client received an incorrect echoed byte stream";
      return;
    }
    client_ok = true;
  });

  Check(server.AcceptClient(5'000, error), error.c_str());
  std::uint32_t client_pid = 0;
  const bool authenticated = server.AuthenticateClient(token, kSession, client_pid, 5'000, error);
  Check(authenticated, error.c_str());
  Check(client_pid == GetCurrentProcessId(), "authenticated peer PID did not match test process");
  const std::array<std::byte, 4> acknowledgement = {std::byte{0x52}, std::byte{0x45},
                                                    std::byte{0x42}, std::byte{0x31}};
  Check(server.WriteExact(acknowledgement, 5'000, error), error.c_str());
  std::array<std::byte, 7> payload{};
  std::size_t received = 0;
  while (received < payload.size()) {
    std::size_t chunk = 0;
    Check(server.ReadSome(std::span(payload).subspan(received), chunk, 5'000, error),
          error.c_str());
    Check(chunk > 0, "ReadSome returned no data");
    received += chunk;
  }
  Check(payload[0] == std::byte{0x10} && payload[6] == std::byte{0x70},
        "fragmented client writes were not reassembled");
  Check(server.WriteExact(payload, 5'000, error), error.c_str());

  client.join();
  Check(client_ok, client_error.empty() ? "client exchange failed" : client_error.c_str());
}

void TestInvalidHello(const HelloCase test_case) {
  constexpr std::uint64_t kSession = 0x8877665544332211ULL;
  const LocalIpcToken token = TestToken();
  const std::wstring name = TestPipeName();
  NamedPipe server;
  std::string error;
  Check(NamedPipe::CreateServer(name, server, error), error.c_str());

  bool sent = false;
  std::string client_error;
  std::thread client([&] {
    NamedPipe connection;
    if (!NamedPipe::ConnectClient(name, 5'000, connection, client_error)) {
      return;
    }
    LocalIpcHello hello{};
    hello.session_id = kSession;
    hello.token = token;
    if (test_case == HelloCase::kWrongToken) {
      hello.token[0] ^= std::byte{0x01};
    } else if (test_case == HelloCase::kWrongSession) {
      ++hello.session_id;
    } else if (test_case == HelloCase::kWrongVersion) {
      ++hello.version;
    } else if (test_case == HelloCase::kReservedByte) {
      hello.reserved[0] = std::byte{0x01};
    }
    const auto bytes =
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(&hello), sizeof(hello));
    sent = connection.WriteExact(bytes, 5'000, client_error);
  });

  Check(server.AcceptClient(5'000, error), error.c_str());

  // A connected but not yet authenticated peer must not exchange application
  // records; only AuthenticateClient may consume the 64-byte hello.
  std::array<std::byte, 1> guarded_read{};
  const std::array<std::byte, 1> guarded_write{std::byte{0x7f}};
  std::string guard_error;
  Check(!server.ReadExact(guarded_read, 25, guard_error),
        "server allowed an application read before authentication");
  guard_error.clear();
  Check(!server.WriteExact(guarded_write, 25, guard_error),
        "server allowed an application write before authentication");

  std::uint32_t client_pid = 0;
  const bool authenticated = server.AuthenticateClient(token, kSession, client_pid, 5'000, error);
  client.join();
  Check(sent, client_error.empty() ? "invalid hello was not sent" : client_error.c_str());
  Check(!authenticated, "invalid hello was accepted");
}

void TestInvalidPipeName() {
  NamedPipe server;
  std::string error;
  Check(!NamedPipe::CreateServer(L"\\\\.\\pipe\\bad name", server, error),
        "invalid Named Pipe name was accepted");
  Check(!server.valid(), "invalid endpoint unexpectedly created a pipe");
}

std::wstring TestEvidenceDirectoryPath() {
  std::array<wchar_t, 32768> buffer{};
  const DWORD size = GetTempPathW(static_cast<DWORD>(buffer.size()), buffer.data());
  Check(size > 0 && size < buffer.size(), "GetTempPathW(evidence test) failed");
  std::wstring path(buffer.data(), size);
  if (!path.empty() && path.back() != L'\\') {
    path.push_back(L'\\');
  }
  path += L"reb-evidence-test-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
          std::to_wstring(GetTickCount64());

  std::wstring sid;
  std::string sid_error;
  Check(reb::windows::CurrentUserSid(sid, sid_error),
        sid_error.empty() ? "CurrentUserSid(evidence test) failed" : sid_error.c_str());
  const std::wstring sddl = L"O:" + sid + L"D:P(A;;GA;;;" + sid + L")";
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                             &descriptor, nullptr) != FALSE,
        "ConvertStringSecurityDescriptorToSecurityDescriptorW(evidence test) failed");

  SECURITY_ATTRIBUTES security{};
  security.nLength = static_cast<DWORD>(sizeof(security));
  security.lpSecurityDescriptor = descriptor;
  security.bInheritHandle = FALSE;
  const BOOL created = CreateDirectoryW(path.c_str(), &security);
  const DWORD create_error = created ? ERROR_SUCCESS : GetLastError();
  if (descriptor != nullptr) {
    (void)LocalFree(descriptor);
  }
  Check(created != FALSE, "CreateDirectoryW(private evidence test root) failed");
  if (!created) {
    SetLastError(create_error);
  }
  return path;
}

void TestEvidenceGuardAndFiles() {
  const std::wstring root = TestEvidenceDirectoryPath();
  const std::wstring events_path = root + L"\\events.bin";
  const std::wstring hardlink_path = root + L"\\events-hardlink.bin";
  const std::wstring blobs_path = root + L"\\blobs";
  bool events_created = false;
  bool hardlink_created = false;
  bool blobs_created = false;

  {
    HANDLE root_handle = CreateFileW(
        root.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    const DWORD root_open_error =
        root_handle == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    Check(root_handle != INVALID_HANDLE_VALUE,
          ("open private evidence root for ACL inspection (win32=" +
           std::to_string(root_open_error) + ")")
              .c_str());
    if (root_handle != INVALID_HANDLE_VALUE) {
      PSID owner = nullptr;
      PACL dacl = nullptr;
      PSECURITY_DESCRIPTOR descriptor = nullptr;
      const DWORD security_status = GetSecurityInfo(
          root_handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          &owner, nullptr, &dacl, nullptr, &descriptor);
      Check(
          security_status == ERROR_SUCCESS,
          ("GetSecurityInfo(private evidence root) (win32=" + std::to_string(security_status) + ")")
              .c_str());
      if (security_status == ERROR_SUCCESS) {
        std::wstring expected_sid_text;
        std::string sid_error;
        const bool got_sid = reb::windows::CurrentUserSid(expected_sid_text, sid_error);
        PSID expected_sid = nullptr;
        const bool parsed_sid =
            got_sid && ConvertStringSidToSidW(expected_sid_text.c_str(), &expected_sid) != FALSE;
        Check(parsed_sid && owner != nullptr && EqualSid(owner, expected_sid),
              "private evidence test root is owned by the current user SID");
        if (expected_sid != nullptr) {
          (void)LocalFree(expected_sid);
        }
        if (descriptor != nullptr) {
          (void)LocalFree(descriptor);
        }
      }
      CloseHandle(root_handle);
    }

    reb::EvidenceGuard guard;
    errno = 0;
    SetLastError(ERROR_SUCCESS);
    const bool acquired = guard.Acquire(std::filesystem::path(root), "store.lock");
    const int acquire_errno = errno;
    const DWORD acquire_win32 = GetLastError();
    const std::string acquire_detail =
        "EvidenceGuard acquired a private store lock (errno=" + std::to_string(acquire_errno) +
        ", win32=" + std::to_string(acquire_win32) + ")";
    Check(acquired, acquire_detail.c_str());
    Check(reb::SyncEvidenceDirectory(guard.Directory()),
          "EvidenceGuard volume supports write-through name publication");

    {
      reb::EvidenceGuard contender;
      Check(!contender.Acquire(std::filesystem::path(root), "store.lock"),
            "EvidenceGuard rejects a second concurrent writer");
    }

    HANDLE raw = reb::EvidenceGuard::OpenFile(guard.Directory(), "events.bin",
                                              reb::EvidenceOpenMode::kWriteCreate);
    Check(raw != INVALID_HANDLE_VALUE, "EvidenceGuard creates a private evidence file");
    reb::EvidenceFile output;
    output.Open(raw, true);
    Check(static_cast<bool>(output), "EvidenceFile accepts its owned Windows handle");

    output << "partial-data";
    output.flush();
    Check(static_cast<bool>(output), "EvidenceFile buffered write succeeds");
    Check(output.Flush(true), "EvidenceFile flushes buffered content to the volume");

    std::uint64_t size = 0;
    Check(output.Size(size) && size == 12, "EvidenceFile reports the exact stream size");
    Check(output.Truncate(0), "EvidenceFile truncates only after flushing pending bytes");

    const std::array<std::byte, 6> payload = {std::byte{0x52}, std::byte{0x45}, std::byte{0x42},
                                              std::byte{0x31}, std::byte{0x32}, std::byte{0x33}};
    Check(output.WriteAt(payload, 0), "EvidenceFile writes bytes at an explicit offset");
    Check(output.Flush(true), "EvidenceFile durably flushes explicit-offset writes");
    Check(output.Size(size) && size == payload.size(),
          "EvidenceFile size reflects the truncated-and-rewritten bytes");

    HANDLE live_read_handle = reb::EvidenceGuard::OpenFile(guard.Directory(), "events.bin",
                                                           reb::EvidenceOpenMode::kReadOnly);
    Check(live_read_handle != INVALID_HANDLE_VALUE,
          "EvidenceGuard allows a reader while the writer remains open");
    reb::EvidenceFile live_reader;
    live_reader.Open(live_read_handle, false);
    std::array<std::byte, 6> live_bytes{};
    Check(live_reader.ReadAt(live_bytes, 0) && live_bytes == payload,
          "live EvidenceFile reader sees committed writer bytes");
    std::array<std::byte, 6> sequential_bytes{};
    live_reader.read(reinterpret_cast<char*>(sequential_bytes.data()),
                     static_cast<std::streamsize>(sequential_bytes.size()));
    Check(static_cast<bool>(live_reader) && sequential_bytes == payload,
          "EvidenceFile ReadAt preserves the sequential file position");
    live_reader.close();

    output.close();
    Check(output.Descriptor() == INVALID_HANDLE_VALUE,
          "EvidenceFile close releases its owned Windows handle");
    events_created = true;

    Check(CreateHardLinkW(hardlink_path.c_str(), events_path.c_str(), nullptr) != FALSE,
          "CreateHardLinkW(evidence hardlink test) succeeded");
    hardlink_created = true;
    HANDLE aliased = reb::EvidenceGuard::OpenFile(guard.Directory(), "events-hardlink.bin",
                                                  reb::EvidenceOpenMode::kReadOnly);
    Check(aliased == INVALID_HANDLE_VALUE,
          "EvidenceGuard rejects evidence files with more than one hard link");
    const BOOL removed_hardlink = DeleteFileW(hardlink_path.c_str());
    Check(removed_hardlink != FALSE,
          "DeleteFileW(evidence hardlink) restores the original single-link file");
    hardlink_created = removed_hardlink == FALSE;

    HANDLE read_handle = reb::EvidenceGuard::OpenFile(guard.Directory(), "events.bin",
                                                      reb::EvidenceOpenMode::kReadOnly);
    Check(read_handle != INVALID_HANDLE_VALUE,
          "EvidenceGuard reopens the original single-link evidence file");
    reb::EvidenceFile input;
    input.Open(read_handle, false);
    std::array<std::byte, 6> actual{};
    Check(input.ReadAt(actual, 0), "EvidenceFile reads the complete file at an explicit offset");
    Check(actual == payload, "EvidenceFile preserves evidence bytes exactly");
    input.close();

    reb::EvidenceDirectory blobs;
    Check(blobs.Open(guard.Directory(), "blobs"),
          "EvidenceDirectory creates and opens a private child directory");
    Check(blobs.Descriptor() != INVALID_HANDLE_VALUE,
          "EvidenceDirectory pins the child directory handle");
    blobs_created = true;

    HANDLE temporary_handle = reb::EvidenceGuard::OpenFile(
        guard.Directory(), "artifact.tmp", reb::EvidenceOpenMode::kWriteCreateExclusive);
    Check(temporary_handle != INVALID_HANDLE_VALUE,
          "EvidenceGuard creates a new artifact file exclusively");
    reb::EvidenceFile temporary;
    temporary.Open(temporary_handle, true);
    temporary << "artifact";
    temporary.flush();
    Check(static_cast<bool>(temporary) && temporary.Flush(true),
          "temporary artifact bytes are durably flushed");
    temporary.close();
    Check(static_cast<bool>(temporary), "temporary artifact file closes successfully");

    reb::EvidenceFileInfo artifact_info;
    Check(reb::EvidenceGuard::InspectFile(guard.Directory(), "artifact.tmp", artifact_info),
          "EvidenceGuard inspects a stored artifact");
    Check(artifact_info.size == 8 && artifact_info.link_count == 1,
          "artifact metadata reports exact size and one link");

    std::vector<std::string> root_entries;
    Check(reb::EvidenceGuard::EnumerateFiles(guard.Directory(), root_entries),
          "EvidenceGuard enumerates the private evidence directory");
    Check(std::find(root_entries.begin(), root_entries.end(), "artifact.tmp") != root_entries.end(),
          "evidence directory enumeration includes the temporary artifact");

    std::uint64_t available_bytes = 0;
    Check(reb::EvidenceGuard::AvailableBytes(guard.Directory(), available_bytes),
          "EvidenceGuard reads the volume's available byte count");

    Check(reb::EvidenceGuard::PublishFileNoReplace(guard.Directory(), "artifact.tmp",
                                                   blobs.Descriptor(), "published.bin"),
          "EvidenceGuard publishes an artifact without replacing a destination");
    Check(!reb::EvidenceGuard::InspectFile(guard.Directory(), "artifact.tmp", artifact_info) &&
              errno == ENOENT,
          "atomic publication retires the temporary source name");
    Check(reb::EvidenceGuard::InspectFile(blobs.Descriptor(), "published.bin", artifact_info) &&
              artifact_info.size == 8 && artifact_info.link_count == 1,
          "published artifact is present with the expected metadata");

    HANDLE duplicate_handle = reb::EvidenceGuard::OpenFile(
        guard.Directory(), "duplicate.tmp", reb::EvidenceOpenMode::kWriteCreateExclusive);
    Check(duplicate_handle != INVALID_HANDLE_VALUE,
          "EvidenceGuard creates a second temporary artifact");
    reb::EvidenceFile duplicate;
    duplicate.Open(duplicate_handle, true);
    duplicate << "duplicate";
    duplicate.flush();
    Check(static_cast<bool>(duplicate) && duplicate.Flush(true),
          "second temporary artifact is durably flushed");
    duplicate.close();
    Check(static_cast<bool>(duplicate), "second temporary artifact closes successfully");

    errno = 0;
    Check(!reb::EvidenceGuard::PublishFileNoReplace(guard.Directory(), "duplicate.tmp",
                                                    blobs.Descriptor(), "published.bin") &&
              errno == EEXIST,
          "publication refuses to overwrite an existing artifact");
    Check(reb::EvidenceGuard::InspectFile(guard.Directory(), "duplicate.tmp", artifact_info) &&
              artifact_info.size == 9,
          "failed publication keeps its temporary source intact");

    Check(reb::EvidenceGuard::RemoveFile(guard.Directory(), "duplicate.tmp"),
          "EvidenceGuard safely removes an unpublished temporary artifact");
    Check(reb::EvidenceGuard::RemoveFile(blobs.Descriptor(), "published.bin"),
          "EvidenceGuard safely removes a published artifact");
    errno = 0;
    Check(!reb::EvidenceGuard::InspectFile(blobs.Descriptor(), "published.bin", artifact_info) &&
              errno == ENOENT,
          "removed artifact is no longer visible");
  }

  if (hardlink_created) {
    Check(DeleteFileW(hardlink_path.c_str()) != FALSE, "DeleteFileW(evidence hardlink) succeeded");
  }
  if (events_created) {
    Check(DeleteFileW(events_path.c_str()) != FALSE, "DeleteFileW(evidence output) succeeded");
  }
  if (blobs_created) {
    Check(RemoveDirectoryW(blobs_path.c_str()) != FALSE,
          "RemoveDirectoryW(evidence child directory) succeeded");
  }
  Check(DeleteFileW((root + L"\\store.lock").c_str()) != FALSE,
        "DeleteFileW(evidence guard) succeeded after lock release");
  Check(RemoveDirectoryW(root.c_str()) != FALSE,
        "RemoveDirectoryW(evidence root) succeeded after handles closed");
}

void TestArtifactReceiverStorage() {
  const std::wstring root = TestEvidenceDirectoryPath();
  const std::filesystem::path store(root);
  const std::string payload = "window.__reb_windows_artifact_test__ = true;";
  const std::string url = "https://fixture.test/windows-artifact";
  const std::string mime = "text/javascript";

  reb::ArtifactHeader header{};
  header.session_id = 7;
  header.artifact_id = 0xA2026126ULL;
  header.kind = reb::ArtifactKind::kJavaScript;
  header.content_size = payload.size();
  header.url_size = static_cast<std::uint32_t>(url.size());
  header.mime_type_size = static_cast<std::uint32_t>(mime.size());
  const std::string frame =
      std::string(reinterpret_cast<const char*>(&header), sizeof(header)) + url + mime + payload;

  std::uint64_t manifest_bytes = 0;
  {
    reb::ArtifactReceiverLimits limits{};
    limits.expected_session_id = 7;
    limits.disk_reserve_bytes = 0;
    reb::ArtifactReceiver receiver(store, limits);

    std::istringstream input(frame);
    const reb::ArtifactReceiveStatus status = receiver.ReceiveOne(input);
    Check(status == reb::ArtifactReceiveStatus::kAccepted,
          receiver.LastError().empty() ? "ArtifactReceiver accepted a complete Windows artifact"
                                       : receiver.LastError().c_str());
    Check(receiver.StreamPosition() == reb::ArtifactStreamPosition::kFrameBoundary,
          "complete Windows artifact ends at a frame boundary");
    Check(receiver.StoredBytes() == payload.size(),
          "Windows artifact store accounts for the complete blob");
    manifest_bytes = receiver.ManifestBytes();
    Check(manifest_bytes > 0, "Windows artifact receiver wrote a non-empty manifest");
    Check(receiver.SyncStore(true), "Windows artifact store completes a full durable sync");

    std::size_t blob_count = 0;
    std::uintmax_t blob_bytes = 0;
    for (const auto& entry : std::filesystem::directory_iterator(store / "blobs")) {
      ++blob_count;
      blob_bytes += entry.file_size();
    }
    Check(blob_count == 1, "Windows artifact store published exactly one blob");
    Check(blob_bytes == payload.size(), "published Windows blob has the exact payload size");
    Check(std::filesystem::file_size(store / "manifest.jsonl") == manifest_bytes,
          "manifest file size matches the receiver's durable byte count");
  }

  {
    // Reopen the store through the production constructor: this validates
    // the Windows ACL/lock path, manifest parser and blob inventory together.
    reb::ArtifactReceiverLimits limits{};
    limits.expected_session_id = 7;
    limits.disk_reserve_bytes = 0;
    reb::ArtifactReceiver recovered(store, limits);
    Check(recovered.StoredBytes() == payload.size(),
          "reopened Windows artifact store recovers the existing blob inventory");
    Check(recovered.ManifestBytes() == manifest_bytes,
          "reopened Windows artifact store recovers the manifest length");

    std::istringstream duplicate(frame);
    Check(recovered.ReceiveOne(duplicate) == reb::ArtifactReceiveStatus::kConflict,
          "reopened Windows artifact store rejects a duplicate artifact identifier");
    Check(recovered.StreamPosition() == reb::ArtifactStreamPosition::kFrameBoundary,
          "duplicate artifact frame is fully consumed");
    Check(recovered.ManifestBytes() == manifest_bytes,
          "duplicate artifact does not append another manifest entry");
  }

  std::error_code cleanup_error;
  static_cast<void>(std::filesystem::remove_all(store, cleanup_error));
  Check(!cleanup_error && !std::filesystem::exists(store),
        "private Windows artifact fixture is removed after all handles close");
}

void TestNamedPipeArtifactAckRoundTrip() {
  constexpr std::uint64_t kSession = 0xA612202612260001ULL;
  const std::wstring pipe_name = TestPipeName();
  const std::string endpoint = WideToUtf8(pipe_name);
  const std::wstring root = TestEvidenceDirectoryPath();
  const std::filesystem::path store(root);

  std::array<wchar_t, 32768> temp_buffer{};
  const DWORD temp_size = GetTempPathW(static_cast<DWORD>(temp_buffer.size()), temp_buffer.data());
  Check(temp_size > 0 && temp_size < temp_buffer.size(),
        "GetTempPathW(Named Pipe artifact integration) failed");
  const std::wstring token_path_wide =
      std::wstring(temp_buffer.data(), temp_size) + L"reb-artifact-pipe-" +
      std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) + L".txt";
  const std::string token_path = WideToUtf8(token_path_wide);

  LocalIpcToken token{};
  std::string error;
  Check(reb::LoadOrCreateLocalIpcToken(token_path, token, error), error.c_str());

  LocalIpcListener listener;
  Check(LocalIpcListener::Listen(endpoint, listener, error), error.c_str());

  const std::string payload = "window.__reb_named_pipe_artifact_ack__ = 'persisted';";
  const std::string url = "https://fixture.test/named-pipe-artifact";
  const std::string mime = "text/javascript";
  reb::ArtifactHeader header{};
  header.session_id = kSession;
  header.artifact_id = 0xA202612600000001ULL;
  header.kind = reb::ArtifactKind::kJavaScript;
  header.content_size = payload.size();
  header.url_size = static_cast<std::uint32_t>(url.size());
  header.mime_type_size = static_cast<std::uint32_t>(mime.size());
  const std::string frame =
      std::string(reinterpret_cast<const char*>(&header), sizeof(header)) + url + mime + payload;
  const auto frame_bytes = std::as_bytes(std::span(frame.data(), frame.size()));

  bool client_ok = false;
  std::string client_error;
  std::thread client([&] {
    LocalIpcConnection connection;
    if (!LocalIpcConnection::ConnectAuthenticated(endpoint, token_path, kSession, 5'000, connection,
                                                  client_error)) {
      return;
    }

    // Split the application frame to exercise the stream semantics used by
    // the real browser client and by the receiver's ConnectionStreamBuffer.
    const std::size_t first_chunk = std::min<std::size_t>(17, frame_bytes.size());
    if (!connection.WriteExact(frame_bytes.first(first_chunk), 5'000, client_error) ||
        !connection.WriteExact(frame_bytes.subspan(first_chunk), 5'000, client_error)) {
      return;
    }

    reb::ArtifactAck ack{};
    if (!connection.ReadExact(std::as_writable_bytes(std::span(&ack, 1)), 5'000, client_error)) {
      return;
    }
    client_ok = ack.magic == reb::kArtifactAckMagic &&
                ack.protocol_version == reb::kArtifactProtocolVersion &&
                ack.ack_size == reb::kArtifactAckSize &&
                ack.status == reb::ArtifactReceiveStatus::kAccepted &&
                ack.artifact_id == header.artifact_id && ack.reserved0 == 0 &&
                std::all_of(ack.reserved1.begin(), ack.reserved1.end(),
                            [](const std::byte value) { return value == std::byte{0}; });
    if (!client_ok) {
      client_error = "Artifact ACK did not match the accepted frame";
    }
  });

  LocalIpcConnection server;
  Check(listener.Accept(5'000, server, error) == LocalIpcIoResult::kComplete, error.c_str());
  std::uint32_t client_pid = 0;
  Check(
      server.Authenticate(token, kSession, client_pid, 5'000, error) == LocalIpcIoResult::kComplete,
      error.c_str());
  Check(client_pid == GetCurrentProcessId(),
        "Named Pipe artifact connection authenticated an unexpected client process");

  std::vector<std::byte> received_frame(frame_bytes.size());
  Check(server.ReadExact(received_frame, 5'000, error), error.c_str());
  const std::string received_wire(reinterpret_cast<const char*>(received_frame.data()),
                                  received_frame.size());
  std::istringstream input(received_wire);

  std::uint64_t manifest_bytes = 0;
  {
    reb::ArtifactReceiverLimits limits{};
    limits.expected_session_id = kSession;
    limits.disk_reserve_bytes = 0;
    reb::ArtifactReceiver receiver(store, limits);
    const reb::ArtifactReceiveStatus status = receiver.ReceiveOne(input);
    Check(status == reb::ArtifactReceiveStatus::kAccepted,
          receiver.LastError().empty() ? "Named Pipe artifact reached the production receiver"
                                       : receiver.LastError().c_str());
    Check(receiver.StreamPosition() == reb::ArtifactStreamPosition::kFrameBoundary,
          "Named Pipe artifact was consumed at a frame boundary");
    Check(receiver.LastArtifactId() == header.artifact_id,
          "Named Pipe artifact receiver reported the correct artifact ID");
    Check(receiver.StoredBytes() == payload.size(),
          "Named Pipe artifact receiver persisted the exact payload byte count");
    manifest_bytes = receiver.ManifestBytes();
    Check(manifest_bytes > 0, "Named Pipe artifact receiver appended its manifest record");
    Check(receiver.SyncStore(true), "Named Pipe artifact receiver completed durable sync");

    reb::ArtifactAck ack{};
    ack.protocol_version = receiver.ProtocolVersion();
    ack.status = status;
    ack.artifact_id = receiver.LastArtifactId();
    Check(server.WriteExact(std::as_bytes(std::span(&ack, 1)), 5'000, error), error.c_str());

    std::size_t blobs = 0;
    std::uintmax_t blob_bytes = 0;
    for (const auto& entry : std::filesystem::directory_iterator(store / "blobs")) {
      ++blobs;
      blob_bytes += entry.file_size();
    }
    Check(blobs == 1, "Named Pipe artifact generated exactly one durable blob");
    Check(blob_bytes == payload.size(),
          "Named Pipe artifact blob contains the exact transmitted payload");
    Check(std::filesystem::file_size(store / "manifest.jsonl") == manifest_bytes,
          "Named Pipe artifact ACK follows a durable manifest append");
  }

  client.join();
  Check(client_ok, client_error.empty() ? "Named Pipe artifact client received the ACK"
                                        : client_error.c_str());

  {
    reb::ArtifactReceiverLimits limits{};
    limits.expected_session_id = kSession;
    limits.disk_reserve_bytes = 0;
    reb::ArtifactReceiver recovered(store, limits);
    Check(recovered.StoredBytes() == payload.size(),
          "Named Pipe artifact store recovered its blob after reopen");
    Check(recovered.ManifestBytes() == manifest_bytes,
          "Named Pipe artifact store recovered its manifest after reopen");
  }

  Check(DeleteFileW(token_path_wide.c_str()) != FALSE,
        "Named Pipe artifact token file cleanup succeeded");
  std::error_code cleanup_error;
  static_cast<void>(std::filesystem::remove_all(store, cleanup_error));
  Check(!cleanup_error && !std::filesystem::exists(store),
        "Named Pipe artifact store fixture cleanup succeeded");
}

void TestNamedStopEventReasons() {
  constexpr std::uint64_t kCaptureSession = 0xC4A7'2026'1226'0001ULL;
  constexpr std::uint64_t kSessionEndId = 0x5E55'2026'1226'0002ULL;
  std::string error;

  {
    StopSignal stop;
    Check(stop.Install(kCaptureSession, error), error.c_str());
    Check(stop.reason() == reb::windows::StopReason::kNone, "fresh named stop event has no reason");
    const std::wstring name = StopSignal::CaptureStopEventName(kCaptureSession);
    Check(name == L"Local\\REB.Stop.v1.14170330100429881345.capture",
          "capture-stop event name follows the documented per-session format");
    HANDLE sender = OpenEventW(EVENT_MODIFY_STATE, FALSE, name.c_str());
    Check(sender != nullptr, "same-user process can open the private capture-stop event");
    Check(SetEvent(sender) != FALSE, "external capture-stop request signals the named event");
    Check(
        stop.WaitForStop(5'000, error) == StopSignal::WaitResult::kStopRequested,
        error.empty() ? "capture-stop event reached the process-local stop event" : error.c_str());
    Check(stop.reason() == reb::windows::StopReason::kCaptureStop,
          "external capture-stop event preserves the capture-stop reason");
    CloseHandle(sender);

    const std::wstring end_name = StopSignal::SessionEndEventName(kCaptureSession);
    HANDLE end_sender = OpenEventW(EVENT_MODIFY_STATE, FALSE, end_name.c_str());
    Check(end_sender != nullptr, "same-user process can open session-end after capture-stop");
    Check(SetEvent(end_sender) != FALSE,
          "external session-end request can escalate an earlier capture-stop");
    for (int attempt = 0; attempt < 1'000 && stop.reason() != reb::windows::StopReason::kSessionEnd;
         ++attempt) {
      Sleep(1);
    }
    Check(stop.reason() == reb::windows::StopReason::kSessionEnd,
          "session-end supersedes capture-stop without reinstalling the monitor");
    CloseHandle(end_sender);
  }

  {
    StopSignal stop;
    Check(stop.Install(kSessionEndId, error), error.c_str());
    const std::wstring name = StopSignal::SessionEndEventName(kSessionEndId);
    HANDLE sender = OpenEventW(EVENT_MODIFY_STATE, FALSE, name.c_str());
    Check(sender != nullptr, "same-user process can open the private session-end event");
    Check(SetEvent(sender) != FALSE, "external session-end request signals the named event");
    Check(stop.WaitForStop(5'000, error) == StopSignal::WaitResult::kStopRequested,
          error.empty() ? "session-end event reached the process-local stop event" : error.c_str());
    Check(stop.reason() == reb::windows::StopReason::kSessionEnd,
          "external session-end event preserves the session-end reason");
    CloseHandle(sender);
  }
}

void TestPortableStopRecordFile() {
  const std::wstring root = TestEvidenceDirectoryPath();
  const std::string running = R"({"status":"running","stats":{"accepted":1}})";
  const std::string stopped = R"({"status":"stopped","stats":{"accepted":7}})";
  {
    reb::EvidenceGuard guard;
    Check(guard.Acquire(std::filesystem::path(root), "store.lock"),
          "StopRecordFile obtains the store guard");
    {
      reb::services::StopRecordFile record;
      Check(record.Open(guard.Directory(), "broker-stop.json", running),
            "StopRecordFile writes the fixed-size running record");
      Check(record.Finish(stopped, true), "StopRecordFile overwrites and flushes the final record");
    }

    const std::string earlier =
        reb::services::StopRecordFile::ReadEarlier(guard.Directory(), "broker-stop.json");
    std::uint64_t accepted = 0;
    Check(reb::services::StopRecordFile::FindCount(earlier, "stats", "accepted", accepted),
          "StopRecordFile reads its earlier JSON count");
    Check(accepted == 7, "StopRecordFile preserves the final count and JSON representation");
  }
  Check(DeleteFileW((root + L"\\broker-stop.json").c_str()) != FALSE,
        "DeleteFileW(StopRecordFile) succeeded");
  Check(DeleteFileW((root + L"\\store.lock").c_str()) != FALSE,
        "DeleteFileW(StopRecord guard) succeeded");
  Check(RemoveDirectoryW(root.c_str()) != FALSE, "RemoveDirectoryW(StopRecord root) succeeded");
}

void TestSecureTokenFile() {
  std::array<wchar_t, 32768> directory_buffer{};
  const DWORD written =
      GetTempPathW(static_cast<DWORD>(directory_buffer.size()), directory_buffer.data());
  Check(written > 0 && written < directory_buffer.size(), "GetTempPathW failed");
  const std::wstring directory(directory_buffer.data(), written);

  const std::wstring path = directory + L"reb-ipc-token-" + std::to_wstring(GetCurrentProcessId()) +
                            L"-" + std::to_wstring(GetTickCount64()) + L".txt";
  LocalIpcToken created{};
  LocalIpcToken loaded{};
  LocalIpcToken loaded_again{};
  std::string error;
  Check(LoadOrCreateLocalIpcToken(path, created, error), error.c_str());
  Check(LoadLocalIpcToken(path, loaded, error), error.c_str());
  Check(created == loaded, "loaded token differs from the generated token");
  Check(LoadOrCreateLocalIpcToken(path, loaded_again, error), error.c_str());
  Check(created == loaded_again, "LoadOrCreate unexpectedly replaced an existing token");

  HANDLE raw_file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  Check(raw_file != INVALID_HANDLE_VALUE, "could not open test token for corruption check");
  const char corrupt_byte = 'z';
  DWORD bytes_written = 0;
  Check(
      WriteFile(raw_file, &corrupt_byte, 1, &bytes_written, nullptr) != FALSE && bytes_written == 1,
      "could not corrupt test token file");
  Check(FlushFileBuffers(raw_file) != FALSE, "could not flush corrupted token");
  CloseHandle(raw_file);
  LocalIpcToken corrupt{};
  Check(!LoadLocalIpcToken(path, corrupt, error), "corrupted token file was accepted");
  Check(!LoadOrCreateLocalIpcToken(path, corrupt, error),
        "LoadOrCreate silently replaced a corrupt existing token");
  Check(DeleteFileW(path.c_str()) != FALSE, "test token file cleanup failed");
}

void TestListenerMultipleClients() {
  constexpr std::uint64_t kSession = 0x1122334455667788ULL;
  constexpr std::size_t kClients = 3;
  const LocalIpcToken token = TestToken();
  const std::wstring name = TestPipeName();
  NamedPipeListener listener;
  std::string error;
  Check(NamedPipeListener::Open(name, listener, error), error.c_str());

  for (std::size_t index = 0; index < kClients; ++index) {
    bool client_ok = false;
    std::string client_error;
    std::thread client([&] {
      NamedPipe connection;
      if (!ConnectAuthenticatedLocalIpc(name, token, kSession, 5'000, connection, client_error)) {
        return;
      }
      const std::array<std::byte, 5> payload = {static_cast<std::byte>(index), std::byte{0x21},
                                                std::byte{0x32}, std::byte{0x43}, std::byte{0x54}};
      if (!connection.WriteExact(payload, 5'000, client_error)) {
        return;
      }
      std::array<std::byte, 5> echoed{};
      if (!connection.ReadExact(echoed, 5'000, client_error)) {
        return;
      }
      client_ok = echoed == payload;
      if (!client_ok)
        client_error = "multi-instance echo payload mismatch";
    });

    NamedPipe server;
    Check(listener.Accept(5'000, server, error), error.c_str());
    std::uint32_t pid = 0;
    Check(server.AuthenticateClient(token, kSession, pid, 5'000, error), error.c_str());
    std::array<std::byte, 5> payload{};
    Check(server.ReadExact(payload, 5'000, error), error.c_str());
    Check(server.WriteExact(payload, 5'000, error), error.c_str());
    client.join();
    Check(client_ok, client_error.empty() ? "multi-instance client failed" : client_error.c_str());
  }
}

void TestSharedLocalIpcApi() {
  constexpr std::uint64_t kSession = 0xD102030405060708ULL;
  const std::wstring pipe_name = TestPipeName();
  const std::string endpoint = WideToUtf8(pipe_name);

  std::array<wchar_t, 32768> directory_buffer{};
  const DWORD directory_size =
      GetTempPathW(static_cast<DWORD>(directory_buffer.size()), directory_buffer.data());
  Check(directory_size > 0 && directory_size < directory_buffer.size(),
        "GetTempPathW failed for shared API test");
  const std::wstring token_path_wide = std::wstring(directory_buffer.data(), directory_size) +
                                       L"reb-shared-ipc-" + std::to_wstring(GetCurrentProcessId()) +
                                       L"-" + std::to_wstring(GetTickCount64()) + L".txt";
  const std::string token_path = WideToUtf8(token_path_wide);

  LocalIpcToken expected_token{};
  std::string error;
  Check(reb::LoadOrCreateLocalIpcToken(token_path, expected_token, error), error.c_str());

  LocalIpcListener listener;
  Check(LocalIpcListener::Listen(endpoint, listener, error), error.c_str());

  bool client_ok = false;
  std::string client_error;
  std::thread client([&] {
    LocalIpcConnection connection;
    if (!LocalIpcConnection::ConnectAuthenticated(endpoint, token_path, kSession, 5'000, connection,
                                                  client_error)) {
      return;
    }
    const std::array<std::byte, 6> payload = {std::byte{0x61}, std::byte{0x62}, std::byte{0x63},
                                              std::byte{0x64}, std::byte{0x65}, std::byte{0x66}};
    if (!connection.WriteExact(payload, 5'000, client_error)) {
      return;
    }
    std::array<std::byte, 4> reply{};
    if (!connection.ReadExact(reply, 5'000, client_error)) {
      return;
    }
    client_ok = reply == std::array<std::byte, 4>{std::byte{0x52}, std::byte{0x45}, std::byte{0x42},
                                                  std::byte{0x31}};
  });

  LocalIpcConnection server;
  Check(listener.Accept(5'000, server, error) == LocalIpcIoResult::kComplete, error.c_str());
  std::array<std::byte, 1> pre_auth_byte{};
  std::size_t pre_auth_count = 0;
  Check(server.ReadSome(pre_auth_byte, pre_auth_count, 25, error) == LocalIpcIoResult::kError,
        "shared API allowed application reads before authentication");
  Check(!server.WriteExact(pre_auth_byte, 25, error),
        "shared API allowed application writes before authentication");

  std::uint32_t client_pid = 0;
  Check(server.Authenticate(expected_token, kSession, client_pid, 5'000, error) ==
            LocalIpcIoResult::kComplete,
        error.c_str());
  Check(server.Authenticate(expected_token, kSession, client_pid, 25, error) ==
            LocalIpcIoResult::kError,
        "shared API allowed a second authentication");
  Check(client_pid == GetCurrentProcessId(),
        "shared IPC API reported an unexpected authenticated peer PID");

  std::array<std::byte, 6> payload{};
  std::size_t offset = 0;
  while (offset < payload.size()) {
    std::size_t received = 0;
    const auto result = server.ReadSome(std::span(payload).subspan(offset), received, 5'000, error);
    Check(result == LocalIpcIoResult::kComplete, error.c_str());
    Check(received > 0, "shared IPC ReadSome returned an empty chunk");
    offset += received;
  }
  Check(payload[0] == std::byte{0x61} && payload[5] == std::byte{0x66},
        "shared IPC API returned an incorrect stream payload");
  const std::array<std::byte, 4> reply = {std::byte{0x52}, std::byte{0x45}, std::byte{0x42},
                                          std::byte{0x31}};
  Check(server.WriteExact(reply, 5'000, error), error.c_str());

  client.join();
  Check(client_ok,
        client_error.empty() ? "shared IPC client exchange failed" : client_error.c_str());
  Check(DeleteFileW(token_path_wide.c_str()) != FALSE, "shared IPC token file cleanup failed");
}

void TestSharedLocalIpcPartialHelloResume() {
  constexpr std::uint64_t kSession = 0xD203040506070809ULL;
  const std::wstring pipe_name = TestPipeName();
  const std::string endpoint = WideToUtf8(pipe_name);

  std::array<wchar_t, 32768> directory_buffer{};
  const DWORD directory_size =
      GetTempPathW(static_cast<DWORD>(directory_buffer.size()), directory_buffer.data());
  Check(directory_size > 0 && directory_size < directory_buffer.size(),
        "GetTempPathW failed for partial hello test");
  const std::wstring token_path_wide =
      std::wstring(directory_buffer.data(), directory_size) + L"reb-partial-hello-" +
      std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) + L".txt";
  const std::string token_path = WideToUtf8(token_path_wide);

  LocalIpcToken token{};
  std::string error;
  Check(reb::LoadOrCreateLocalIpcToken(token_path, token, error), error.c_str());

  LocalIpcListener listener;
  Check(LocalIpcListener::Listen(endpoint, listener, error), error.c_str());

  HANDLE first_fragment_written = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  HANDLE send_remaining = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  HANDLE authentication_done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  Check(first_fragment_written != nullptr && send_remaining != nullptr &&
            authentication_done != nullptr,
        "CreateEventW(partial hello synchronization) failed");

  std::string client_error;
  bool client_ok = false;
  std::thread client([&] {
    HANDLE raw_pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                  OPEN_EXISTING, 0, nullptr);
    if (raw_pipe == INVALID_HANDLE_VALUE) {
      client_error =
          "CreateFileW(raw partial hello client) failed with " + std::to_string(GetLastError());
      (void)SetEvent(first_fragment_written);
      return;
    }

    LocalIpcHello hello{};
    hello.session_id = kSession;
    hello.token = token;
    constexpr DWORD first_fragment = 13;
    DWORD written = 0;
    if (!WriteFile(raw_pipe, &hello, first_fragment, &written, nullptr) ||
        written != first_fragment) {
      client_error =
          "WriteFile(first hello fragment) failed with " + std::to_string(GetLastError());
      (void)SetEvent(first_fragment_written);
      CloseHandle(raw_pipe);
      return;
    }
    (void)SetEvent(first_fragment_written);
    if (WaitForSingleObject(send_remaining, 5'000) != WAIT_OBJECT_0) {
      client_error = "Timed out waiting to send the remaining hello bytes";
      CloseHandle(raw_pipe);
      return;
    }

    const auto bytes = std::as_bytes(std::span(&hello, 1));
    const DWORD remaining = static_cast<DWORD>(bytes.size()) - first_fragment;
    written = 0;
    if (!WriteFile(raw_pipe, bytes.data() + first_fragment, remaining, &written, nullptr) ||
        written != remaining) {
      client_error = "WriteFile(remaining hello) failed with " + std::to_string(GetLastError());
      CloseHandle(raw_pipe);
      return;
    }
    if (WaitForSingleObject(authentication_done, 5'000) != WAIT_OBJECT_0) {
      client_error = "Timed out waiting for server-side peer authentication";
      CloseHandle(raw_pipe);
      return;
    }
    client_ok = true;
    CloseHandle(raw_pipe);
  });

  LocalIpcConnection server;
  Check(listener.Accept(5'000, server, error) == LocalIpcIoResult::kComplete, error.c_str());
  Check(WaitForSingleObject(first_fragment_written, 5'000) == WAIT_OBJECT_0,
        client_error.empty() ? "partial hello client did not write its first fragment"
                             : client_error.c_str());

  std::uint32_t client_pid = 0;
  const auto partial = server.Authenticate(token, kSession, client_pid, 100, error);
  Check(partial == LocalIpcIoResult::kTimedOut,
        "Windows typed IPC reports timeout after a partial hello");
  Check(SetEvent(send_remaining) != FALSE, "SetEvent(remaining hello) failed");
  const auto resumed = server.Authenticate(token, kSession, client_pid, 5'000, error);
  Check(resumed == LocalIpcIoResult::kComplete,
        error.empty() ? "Windows typed IPC resumes authentication after a partial hello"
                      : error.c_str());
  Check(client_pid == GetCurrentProcessId(),
        "partial hello test authenticated the expected client PID");
  Check(SetEvent(authentication_done) != FALSE, "SetEvent(authentication complete) failed");

  client.join();
  Check(client_ok, client_error.empty() ? "partial hello client finished" : client_error.c_str());
  Check(DeleteFileW(token_path_wide.c_str()) != FALSE, "partial hello token file cleanup failed");
  CloseHandle(authentication_done);
  CloseHandle(send_remaining);
  CloseHandle(first_fragment_written);
}

void TestStopSignal() {
  StopSignal stop;
  std::string error;
  Check(stop.Install(error), error.c_str());
  Check(!stop.Requested(), "fresh stop event is already signaled");

  HANDLE io_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  Check(io_event != nullptr, "CreateEventW(I/O test) failed");

  Check(stop.WaitForIoOrStop(io_event, 5, error) == StopSignal::WaitResult::kTimedOut,
        "stop/I/O wait did not time out");
  Check(SetEvent(io_event) != FALSE, "SetEvent(I/O test) failed");
  Check(stop.WaitForIoOrStop(io_event, 1'000, error) == StopSignal::WaitResult::kIoReady,
        "I/O event was not returned by the combined wait");
  Check(ResetEvent(io_event) != FALSE, "ResetEvent(I/O test) failed");

  std::thread requester([&] {
    Sleep(10);
    std::string request_error;
    Check(stop.RequestStop(request_error), request_error.c_str());
  });
  const auto result = stop.WaitForIoOrStop(io_event, 5'000, error);
  requester.join();
  Check(result == StopSignal::WaitResult::kStopRequested,
        "combined wait did not prioritize the stop event");
  Check(stop.Requested(), "stop event state did not remain signaled");
  CloseHandle(io_event);
}

void TestStopCancelsPendingAccept() {
  StopSignal stop;
  std::string error;
  Check(stop.Install(error), error.c_str());
  NamedPipeListener listener;
  Check(NamedPipeListener::Open(TestPipeName(), listener, error), error.c_str());

  bool accepted = true;
  std::string accept_error;
  std::thread accept_thread([&] {
    NamedPipe connection;
    accepted = listener.Accept(INFINITE, connection, accept_error, stop.native_handle());
  });

  Sleep(30);
  Check(stop.RequestStop(error), error.c_str());
  accept_thread.join();
  Check(!accepted, "pending Named Pipe accept was not cancelled by stop");
  Check(accept_error.find("cancelled by stop event") != std::string::npos,
        "pending accept did not report stop cancellation");
}

void TestStopCancelsActiveRead() {
  constexpr std::uint64_t kSession = 0xA1B2C3D4E5F60718ULL;
  const LocalIpcToken token = TestToken();
  const std::wstring name = TestPipeName();

  StopSignal stop;
  std::string error;
  Check(stop.Install(error), error.c_str());

  HANDLE client_ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  HANDLE release_client = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  Check(client_ready != nullptr && release_client != nullptr,
        "CreateEventW(client synchronization) failed");

  std::string client_error;
  bool client_connected = false;
  std::thread client([&] {
    NamedPipe connection;
    if (!ConnectAuthenticatedLocalIpc(name, token, kSession, 5'000, connection, client_error)) {
      return;
    }
    client_connected = true;
    (void)SetEvent(client_ready);
    (void)WaitForSingleObject(release_client, 5'000);
  });

  NamedPipeListener listener;
  Check(NamedPipeListener::Open(name, listener, error), error.c_str());
  NamedPipe server;
  Check(listener.Accept(5'000, server, error), error.c_str());
  std::uint32_t client_pid = 0;
  Check(server.AuthenticateClient(token, kSession, client_pid, 5'000, error), error.c_str());
  Check(WaitForSingleObject(client_ready, 5'000) == WAIT_OBJECT_0,
        client_error.empty() ? "client did not become ready" : client_error.c_str());

  bool read_ok = true;
  std::string read_error;
  std::thread reader([&] {
    std::array<std::byte, 8> payload{};
    read_ok = server.ReadExact(payload, INFINITE, read_error, stop.native_handle());
  });

  Sleep(30);
  Check(stop.RequestStop(error), error.c_str());
  reader.join();
  Check(!read_ok, "active Named Pipe read was not cancelled by stop");
  Check(read_error.find("cancelled by stop event") != std::string::npos,
        "active read did not report stop cancellation");
  Check(client_connected, "client did not connect successfully");

  (void)SetEvent(release_client);
  client.join();
  CloseHandle(client_ready);
  CloseHandle(release_client);
}

void TestAcceptTimeout() {
  NamedPipe server;
  std::string error;
  Check(NamedPipe::CreateServer(TestPipeName(), server, error), error.c_str());
  const ULONGLONG started = GetTickCount64();
  Check(!server.AcceptClient(25, error), "AcceptClient succeeded without a client");
  const ULONGLONG elapsed = GetTickCount64() - started;
  Check(elapsed < 2'000, "AcceptClient did not respect its bounded timeout");
}

}  // namespace

int main() {
  TestSecureTokenFile();
  TestEvidenceGuardAndFiles();
  TestArtifactReceiverStorage();
  TestNamedPipeArtifactAckRoundTrip();
  TestPortableStopRecordFile();
  TestSharedLocalIpcApi();
  TestSharedLocalIpcPartialHelloResume();
  AuthenticateCase();
  TestListenerMultipleClients();
  TestStopSignal();
  TestNamedStopEventReasons();
  TestStopCancelsPendingAccept();
  TestStopCancelsActiveRead();
  TestInvalidHello(HelloCase::kWrongToken);
  TestInvalidHello(HelloCase::kWrongSession);
  TestInvalidHello(HelloCase::kWrongVersion);
  TestInvalidHello(HelloCase::kReservedByte);
  TestInvalidPipeName();
  TestAcceptTimeout();
  std::cout << "PASS: Windows Named Pipe authentication, byte-stream I/O and timeout tests\n";
  return 0;
}

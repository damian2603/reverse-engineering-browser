#include "reb/recording_ipc.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <fcntl.h>
#include <io.h>
#else
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#endif

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

#include "reb/local_ipc.hpp"
#include "recorder_platform.hpp"

namespace reb::recording {
namespace {

#if !defined(_WIN32)
constexpr std::size_t kControlBytes = 256;
#endif

#if defined(_WIN32)
// Closes a handle this process duplicated into the client's, best effort:
// DuplicateHandle with DUPLICATE_CLOSE_SOURCE and no target closes the source
// handle in the client. Only used before any reply byte is written, while
// the client cannot yet have taken the handle for its own.
void CloseDuplicatedInClient(const HANDLE client, const HANDLE duplicated) noexcept {
  if (duplicated != nullptr && duplicated != INVALID_HANDLE_VALUE) {
    static_cast<void>(
        DuplicateHandle(client, duplicated, nullptr, nullptr, 0, FALSE, DUPLICATE_CLOSE_SOURCE));
  }
}
#endif

}  // namespace

bool SendReply(const int socket,
               const RecorderReply& reply,
               const std::vector<int>& descriptors,
               std::string& error) {
  if (descriptors.size() > kMaxRingsPerGrant || reply.ring_count != descriptors.size()) {
    error = "too many descriptors for one reply";
    return false;
  }
#if defined(_WIN32)
  // A named pipe has no ancillary data, so the rings travel as handle values
  // duplicated into the client process, trailing the reply struct: first the
  // reply, then ring_count uint64 values, each a handle valid in the client
  // alone. The client wraps them as descriptors. Duplication needs the
  // client's process id and PROCESS_DUP_HANDLE on it; a peer whose process
  // cannot be named or opened is refused rather than answered without its
  // rings. The peer was authenticated and proven the current user before
  // this, as on POSIX.
  std::vector<std::uint64_t> handles;
  handles.reserve(descriptors.size());
  if (!descriptors.empty()) {
    const std::uint32_t client_pid = LocalIpcPeerProcessId(socket);
    const HANDLE client =
        client_pid == 0 ? nullptr : OpenProcess(PROCESS_DUP_HANDLE, FALSE, client_pid);
    if (client == nullptr) {
      error = "cannot duplicate ring handles into the client process (Windows error " +
              std::to_string(GetLastError()) + ")";
      return false;
    }
    for (const int descriptor : descriptors) {
      const std::intptr_t raw = _get_osfhandle(descriptor);
      HANDLE duplicated = nullptr;
      if (raw == -1 || DuplicateHandle(GetCurrentProcess(), reinterpret_cast<HANDLE>(raw), client,
                                       &duplicated, 0, FALSE, DUPLICATE_SAME_ACCESS) == FALSE) {
        error = "cannot duplicate a ring handle into the client process (Windows error " +
                std::to_string(GetLastError()) + ")";
        for (const std::uint64_t handle : handles) {
          CloseDuplicatedInClient(client,
                                  reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(handle)));
        }
        CloseHandle(client);
        return false;
      }
      handles.push_back(static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(duplicated)));
    }
    CloseHandle(client);
  }
  // From here the handles are the client's: a write that fails part way may
  // still have delivered them, so they are not closed in the client. A
  // client that cannot read the whole reply closes its connection and the
  // handles it did not take leak until it exits, which is the safe side.
  if (!WriteExact(socket, std::as_bytes(std::span(&reply, 1)), error)) {
    return false;
  }
  if (!handles.empty() && !WriteExact(socket, std::as_bytes(std::span(handles)), error)) {
    return false;
  }
  return true;
#else
  iovec chunk{const_cast<RecorderReply*>(&reply), sizeof(reply)};
  alignas(cmsghdr) char control[kControlBytes] = {};
  msghdr message{};
  message.msg_iov = &chunk;
  message.msg_iovlen = 1;
  if (!descriptors.empty()) {
    const std::size_t payload = descriptors.size() * sizeof(int);
    message.msg_control = control;
    message.msg_controllen = static_cast<socklen_t>(CMSG_SPACE(payload));
    cmsghdr* header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = static_cast<socklen_t>(CMSG_LEN(payload));
    std::memcpy(CMSG_DATA(header), descriptors.data(), payload);
  }
  for (;;) {
    const ssize_t sent = sendmsg(socket, &message, 0);
    if (sent == static_cast<ssize_t>(sizeof(reply))) {
      return true;
    }
    if (sent < 0 && errno == EINTR) {
      continue;
    }
    error =
        sent < 0 ? std::string("send failed: ") + std::strerror(errno) : "a reply was sent in part";
    return false;
  }
#endif
}

bool ReceiveReply(const int socket,
                  RecorderReply& reply,
                  std::vector<int>& descriptors,
                  std::string& error) {
  descriptors.clear();
#if defined(_WIN32)
  if (!ReadExact(socket, std::as_writable_bytes(std::span(&reply, 1)), error)) {
    return false;
  }
  if (reply.magic != kRecorderMagic || reply.version != kRecorderProtocolVersion ||
      reply.ring_count > kMaxRingsPerGrant) {
    // The trailing handle values of a reply this client does not understand
    // cannot be counted, so they cannot be read or closed either: the
    // connection is out of step and the caller closes it. Handles the
    // recorder duplicated into this process leak until it exits.
    error = "the reply is not one this client understands";
    return false;
  }
  std::vector<std::uint64_t> handles(reply.ring_count);
  if (!handles.empty() && !ReadExact(socket, std::as_writable_bytes(std::span(handles)), error)) {
    return false;
  }
  for (const std::uint64_t handle : handles) {
    const int descriptor =
        _open_osfhandle(static_cast<std::intptr_t>(static_cast<std::uintptr_t>(handle)), _O_BINARY);
    if (descriptor < 0) {
      error = "cannot take a ring handle the recorder sent";
      const std::size_t taken = descriptors.size();
      for (const int descriptor_taken : descriptors) {
        detail::CloseFile(descriptor_taken);
      }
      descriptors.clear();
      // The handles not yet wrapped are this process's to close. The one
      // that failed to wrap is among them: _open_osfhandle did not take it.
      for (std::size_t index = taken; index < handles.size(); ++index) {
        CloseHandle(reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(handles[index])));
      }
      return false;
    }
    descriptors.push_back(descriptor);
  }
  return true;
#else
  iovec chunk{&reply, sizeof(reply)};
  alignas(cmsghdr) char control[kControlBytes] = {};
  msghdr message{};
  message.msg_iov = &chunk;
  message.msg_iovlen = 1;
  message.msg_control = control;
  message.msg_controllen = sizeof(control);
  ssize_t received = 0;
  for (;;) {
    received = recvmsg(socket, &message, 0);
    if (received < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
  // Take whatever descriptors arrived first, so none is left open on a refusal.
  for (cmsghdr* header = CMSG_FIRSTHDR(&message); header != nullptr;
       header = CMSG_NXTHDR(&message, header)) {
    if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS) {
      const std::size_t count = (header->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      for (std::size_t index = 0; index < count; ++index) {
        int descriptor = -1;
        std::memcpy(&descriptor, CMSG_DATA(header) + index * sizeof(int), sizeof(int));
        descriptors.push_back(descriptor);
      }
    }
  }
  if (received != static_cast<ssize_t>(sizeof(reply))) {
    error = received < 0 ? std::string("receive failed: ") + std::strerror(errno)
                         : "the recorder closed the connection or sent a short reply";
    for (const int descriptor : descriptors) {
      close(descriptor);
    }
    descriptors.clear();
    return false;
  }
  if (reply.magic != kRecorderMagic || reply.version != kRecorderProtocolVersion ||
      reply.ring_count > kMaxRingsPerGrant || descriptors.size() != reply.ring_count) {
    error = "the reply is not one this client understands";
    for (const int descriptor : descriptors) {
      close(descriptor);
    }
    descriptors.clear();
    return false;
  }
  return true;
#endif
}

bool SendRequest(const int socket, const RecorderRequest& request, std::string& error) {
  return WriteExact(socket, std::as_bytes(std::span(&request, 1)), error);
}

bool ReceiveRequest(const int socket, RecorderRequest& request, bool& closed, std::string& error) {
  closed = false;
  auto* bytes = reinterpret_cast<std::byte*>(&request);
  std::size_t have = 0;
  while (have < sizeof(request)) {
    std::string read_error;
    const std::ptrdiff_t count =
        ReadSomeLocalIpc(socket, std::span(bytes + have, sizeof(request) - have), read_error);
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count == 0 && have == 0) {
      closed = true;
      return false;
    }
    if (count <= 0) {
      error = count < 0 ? (read_error.empty() ? std::string("read failed: ") + std::strerror(errno)
                                              : read_error)
                        : "a request was cut short";
      return false;
    }
    have += static_cast<std::size_t>(count);
  }
  if (request.magic != kRecorderMagic || request.version != kRecorderProtocolVersion) {
    error = "a request with a wrong magic or version";
    return false;
  }
  return true;
}

RecorderClient::~RecorderClient() {
  if (socket_ >= 0) {
    CloseLocalIpc(socket_);
  }
}

bool RecorderClient::Connect(const std::string& socket_path,
                             const std::string& token_path,
                             const std::uint64_t session_id,
                             std::string& error) {
  socket_ = ConnectAuthenticatedLocalIpc(socket_path, token_path, session_id, error);
  return socket_ >= 0;
}

bool RecorderClient::Grant(const std::uint64_t owner,
                           const std::uint32_t main_rings,
                           const std::uint32_t worker_rings,
                           RecorderStatus& status,
                           std::vector<ReceivedRing>& rings,
                           std::string& error) {
  rings.clear();
  RecorderRequest request;
  request.kind = RecorderRequestKind::kGrant;
  request.owner = owner;
  request.main_rings = main_rings;
  request.worker_rings = worker_rings;
  RecorderReply reply;
  std::vector<int> descriptors;
  if (!SendRequest(socket_, request, error) || !ReceiveReply(socket_, reply, descriptors, error)) {
    return false;
  }
  status = reply.status;
  for (std::uint32_t index = 0; index < reply.ring_count; ++index) {
    rings.push_back({reply.rings[index], descriptors[index]});
  }
  return true;
}

bool RecorderClient::Release(const std::uint64_t owner, std::string& error, const bool unused) {
  RecorderRequest request;
  request.kind = RecorderRequestKind::kRelease;
  request.owner = owner;
  request.unused = unused ? 1 : 0;
  return SendRequest(socket_, request, error);
}

bool RecorderClient::Announce(const std::uint64_t owner,
                              const std::uint32_t process_id,
                              RecorderStatus& status,
                              std::string& error) {
  RecorderRequest request;
  request.kind = RecorderRequestKind::kAnnounce;
  request.owner = owner;
  request.process_id = process_id;
  RecorderReply reply;
  std::vector<int> descriptors;
  if (!SendRequest(socket_, request, error) || !ReceiveReply(socket_, reply, descriptors, error)) {
    return false;
  }
  status = reply.status;
  return true;
}

bool RecorderClient::Status(RecorderReply& reply, std::string& error) {
  RecorderRequest request;
  request.kind = RecorderRequestKind::kStatus;
  std::vector<int> descriptors;
  return SendRequest(socket_, request, error) && ReceiveReply(socket_, reply, descriptors, error);
}

}  // namespace reb::recording

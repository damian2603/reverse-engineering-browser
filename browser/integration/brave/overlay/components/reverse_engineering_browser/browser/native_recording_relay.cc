// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/components/reverse_engineering_browser/browser/native_recording_relay.h"

#include "build/build_config.h"

// The session, counter and status-file logic is one implementation for
// POSIX and Windows; only the transport primitives differ (SendRequestLocked,
// ReceiveReplyLocked, and how the connection is closed and made
// non-blocking). On Windows the connection is the named pipe behind
// ConnectNativeLocalIpc and a grant's rings arrive as HANDLE values the
// recorder duplicated into this process, trailing the reply; on POSIX they
// arrive as SCM_RIGHTS descriptors with it. Either way they leave here as
// the base::File rings Mojo duplicates into the renderer.
#if BUILDFLAG(IS_POSIX) || BUILDFLAG(IS_WIN)
#if BUILDFLAG(IS_POSIX)
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#endif

#include <algorithm>
#include <string>
#include <utility>

#include "base/command_line.h"
#include "base/containers/span.h"
#include "base/files/important_file_writer.h"
#include "base/functional/bind.h"
#include "base/logging.h"
#if BUILDFLAG(IS_POSIX)
#include "base/files/scoped_file.h"
#include "base/posix/unix_domain_socket.h"
#endif
#include "base/task/thread_pool.h"
#if BUILDFLAG(IS_WIN)
#include "base/win/security_util.h"
#endif
#include "brave/components/reverse_engineering_browser/browser/native_local_ipc_client.h"

namespace reb {
namespace {

// Defined and read here only: the launcher passes it, and a launcher that
// finds no browser code naming it knows this Brave cannot record completely.
constexpr char kRecorderSocketSwitch[] = "reb-recorder-socket";
constexpr char kBrokerTokenFileSwitch[] = "reb-broker-token-file";
// How long the thread that configures a renderer waits for the recorder. The
// recorder answers from its own thread and waits for nothing of the browser's,
// so a longer silence means it is gone or stalled; the renderer then runs
// without rings and says so.
constexpr int kReplyTimeoutMs = 5000;
constexpr base::TimeDelta kRetryAfterFailure = base::Seconds(10);

// Runs on a task that may block, in the order the counts were taken, so a file
// never holds an older count than one written before it.
void WriteStatusFile(const base::FilePath& path, const std::string& text) {
  if (!base::ImportantFileWriter::WriteFileAtomically(path, text, "RebRecordingBrowserStatus")) {
    LOG(ERROR) << "The recording status file could not be written";
  }
}

#if BUILDFLAG(IS_WIN)
// Reads exactly `output`, however the pipe parcels it out, within one
// deadline for the whole reply: each read gets what is left of the bound,
// never a fresh one. A read at or past the deadline is still tried with a
// zero wait, so bytes already in the pipe are taken; it cannot spin, as
// every success fills part of a fixed-size reply and every failure ends it.
bool ReadExactNativeLocalIpc(const int descriptor,
                             std::span<std::byte> output,
                             const base::TimeTicks deadline) {
  while (!output.empty()) {
    const std::int64_t remaining_ms = (deadline - base::TimeTicks::Now()).InMilliseconds();
    const int wait_ms = static_cast<int>(
        std::clamp<std::int64_t>(remaining_ms, 0, std::numeric_limits<int>::max()));
    const std::ptrdiff_t count = ReadNativeLocalIpc(descriptor, output, wait_ms);
    if (count <= 0) {
      return false;
    }
    output = output.subspan(static_cast<std::size_t>(count));
  }
  return true;
}

// A writable ring handle may only cross Mojo to the untrusted renderer if
// the file cannot be opened with FILE_EXECUTE; otherwise Mojo's handle
// check is fatal in the browser. The recorder marks rings no-execute at
// creation, and this is the same deny ACE base::PreventExecuteMapping adds
// -- spelled through DenyAccessToPath because PreventExecuteMapping (and
// File::FLAG_WIN_NO_EXECUTE) DCHECK on paths outside temp/the user data
// dir, and a session directory is neither (the MHTML manager's pattern).
// False means the grant is refused whole, never sent to crash the browser.
bool DenyExecuteOnRing(const HANDLE handle) {
  const DWORD needed = UNSAFE_BUFFERS(
      GetFinalPathNameByHandleW(handle, nullptr, 0, FILE_NAME_NORMALIZED));
  if (needed == 0) {
    return false;
  }
  std::wstring path(needed, L'\0');
  const DWORD written = UNSAFE_BUFFERS(GetFinalPathNameByHandleW(
      handle, path.data(), needed, FILE_NAME_NORMALIZED));
  if (written == 0 || written >= needed) {
    return false;
  }
  path.resize(written);
  static constexpr wchar_t kEveryoneSid[] = L"WD";
  const auto sids = base::win::Sid::FromSddlStringVector({kEveryoneSid});
  return sids.has_value() &&
         base::win::DenyAccessToPath(base::FilePath(path), *sids, FILE_EXECUTE,
                                     /*NO_INHERITANCE=*/0, /*recursive=*/false);
}

// Takes ownership of the HANDLE values a grant trailed its reply with, as
// the base::File of each ring. Every value is validated before any is
// wrapped -- present, not INVALID_HANDLE_VALUE, no wider than a HANDLE,
// and no value twice, as wrapping one handle in two files would close it
// twice -- so a refusal closes each unwrapped handle exactly once and
// leaves `rings` empty. No _open_osfhandle: base::File owns the HANDLE
// itself, with the DUPLICATE_SAME_ACCESS the recorder duplicated it with,
// which is the read/write access the renderer's mapping needs.
bool WrapGrantedHandles(const std::span<const std::uint64_t> values,
                        std::vector<base::File>& rings) {
  std::array<HANDLE, recording::kMaxRingsPerGrant> handles{};
  std::size_t taken = 0;
  bool whole = true;
  for (const std::uint64_t value : values) {
    const HANDLE handle = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(value));
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        value != static_cast<std::uint64_t>(static_cast<std::uintptr_t>(value))) {
      whole = false;
      continue;
    }
    if (std::find(handles.begin(), handles.begin() + taken, handle) != handles.begin() + taken) {
      whole = false;
      continue;
    }
    handles[taken++] = handle;
  }
  for (std::size_t index = 0; whole && index < taken; ++index) {
    whole = DenyExecuteOnRing(handles[index]);
  }
  if (!whole) {
    // Every distinct valid handle the recorder duplicated into this process
    // is this process's to close, exactly once, wrapped or not.
    for (std::size_t index = 0; index < taken; ++index) {
      CloseHandle(handles[index]);
    }
    return false;
  }
  rings.reserve(values.size());
  for (std::size_t index = 0; index < taken; ++index) {
    rings.emplace_back(handles[index]);
  }
  return true;
}
#endif  // BUILDFLAG(IS_WIN)

}  // namespace

// static
NativeRecordingRelay& NativeRecordingRelay::Get() {
  static NativeRecordingRelay* const relay = new NativeRecordingRelay();
  return *relay;
}

NativeRecordingRelay::NativeRecordingRelay() = default;
NativeRecordingRelay::~NativeRecordingRelay() = default;

bool NativeRecordingRelay::StartSession(const std::uint64_t session_id) {
  const base::CommandLine& command_line = *base::CommandLine::ForCurrentProcess();
  base::AutoLock lock(lock_);
  CloseLocked();
  counters_ = {};
  active_ = false;
  if (!command_line.HasSwitch(kRecorderSocketSwitch) ||
      !command_line.HasSwitch(kBrokerTokenFileSwitch)) {
    LOG(ERROR) << "A complete recording requires --" << kRecorderSocketSwitch << " and --"
               << kBrokerTokenFileSwitch;
    return false;
  }
  socket_path_ = command_line.GetSwitchValueASCII(kRecorderSocketSwitch);
  token_path_ = command_line.GetSwitchValuePath(kBrokerTokenFileSwitch);
  session_id_ = session_id;
  no_attempt_before_ = base::TimeTicks();
  // FromUTF8Unsafe, not the FilePath constructor: the socket string is
  // UTF-8 on every platform, and on Windows a FilePath holds wide text.
  status_path_ =
      base::FilePath::FromUTF8Unsafe(socket_path_ + recording::kBrowserStatusFileSuffix);
  status_runner_ = base::ThreadPool::CreateSequencedTaskRunner(
      {base::MayBlock(), base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
  active_ = true;
  return true;
}

void NativeRecordingRelay::StopSession() {
  base::AutoLock lock(lock_);
  CloseLocked();
  active_ = false;
}

bool NativeRecordingRelay::active() const {
  base::AutoLock lock(lock_);
  return active_;
}

NativeRecordingRelay::Counters NativeRecordingRelay::counters() const {
  base::AutoLock lock(lock_);
  return counters_;
}

bool NativeRecordingRelay::AnnounceProcess(const std::uint64_t owner,
                                           const std::uint32_t process_id) {
  base::AutoLock lock(lock_);
  if (!active_ || base::TimeTicks::Now() < no_attempt_before_ || !EnsureConnectedLocked()) {
    ++counters_.announces_failed;
    PublishStatusLocked();
    return false;
  }
  recording::RecorderRequest request;
  request.kind = recording::RecorderRequestKind::kAnnounce;
  request.owner = owner;
  request.process_id = process_id;
  recording::RecorderReply reply;
  std::vector<base::File> rings;
  if (SendRequestLocked(request, /*wait=*/true) != SendResult::kSent ||
      !ReceiveReplyLocked(reply, rings, kReplyTimeoutMs) ||
      !recording::ReplyIsWhole(reply, rings.size()) || reply.ring_count != 0) {
    BreakConnectionLocked();
    ++counters_.announces_failed;
    PublishStatusLocked();
    return false;
  }
  if (reply.status != recording::RecorderStatus::kOk) {
    // The recorder answered and did not list the process (it is ending, or it
    // lists no more): it has its own reason for that, and this is the browser's.
    ++counters_.announces_failed;
    PublishStatusLocked();
    return false;
  }
  ++counters_.announces;
  return true;
}

NativeRecordingRelay::Grant NativeRecordingRelay::GrantRings(const std::uint64_t owner,
                                                             const std::uint32_t main_rings,
                                                             const std::uint32_t worker_rings) {
  Grant grant;
  grant.requested = main_rings + worker_rings;
  if (main_rings + worker_rings == 0 || main_rings + worker_rings > recording::kMaxRingsPerGrant) {
    grant.status = recording::RecorderStatus::kInvalid;
    return grant;
  }
  base::AutoLock lock(lock_);
  if (!active_ || base::TimeTicks::Now() < no_attempt_before_ || !EnsureConnectedLocked()) {
    ++counters_.grants_failed;
    PublishStatusLocked();
    return grant;
  }
  recording::RecorderRequest request;
  request.kind = recording::RecorderRequestKind::kGrant;
  request.owner = owner;
  request.main_rings = main_rings;
  request.worker_rings = worker_rings;
  recording::RecorderReply reply;
  std::vector<base::File> rings;
  if (SendRequestLocked(request, /*wait=*/true) != SendResult::kSent ||
      !ReceiveReplyLocked(reply, rings, kReplyTimeoutMs) ||
      !recording::ReplyIsWhole(reply, rings.size())) {
    // Whatever arrived, the stream is no longer in step: start again later. The
    // rings that came with a reply that is not whole are closed with it.
    BreakConnectionLocked();
    ++counters_.grants_failed;
    PublishStatusLocked();
    return grant;
  }
  grant.status = reply.status;
  grant.rings = std::move(rings);
  ++counters_.grants;
  counters_.rings_granted += grant.rings.size();
  if (grant.rings.size() < grant.requested) {
    ++counters_.grants_short;
    PublishStatusLocked();
  }
  return grant;
}

void NativeRecordingRelay::ReleaseRings(const std::uint64_t owner, const bool unused) {
  base::AutoLock lock(lock_);
  if (!active_ || descriptor_ < 0) {
    return;
  }
  recording::RecorderRequest request;
  request.kind = recording::RecorderRequestKind::kRelease;
  request.owner = owner;
  request.unused = unused ? 1 : 0;
  // The recorder sends no answer, so nothing is waited for. A connection too
  // full to take it now keeps its place for the requests that follow: the
  // recorder releases every owner of a connection that ends, and seals the rings
  // a thread claimed from the rings themselves.
  switch (SendRequestLocked(request, /*wait=*/false)) {
    case SendResult::kSent:
      break;
    case SendResult::kWouldBlock:
      ++counters_.releases_failed;
      break;
    case SendResult::kBroken:
      CloseLocked();
      ++counters_.releases_failed;
      break;
  }
}

void NativeRecordingRelay::BreakConnectionLocked() {
  CloseLocked();
  no_attempt_before_ = base::TimeTicks::Now() + kRetryAfterFailure;
}

void NativeRecordingRelay::PublishStatusLocked() {
  if (!status_runner_) {
    return;
  }
  status_runner_->PostTask(FROM_HERE,
                           base::BindOnce(&WriteStatusFile, status_path_,
                                          recording::BrowserStatusJson(counters_.announces_failed,
                                                                       counters_.grants_failed,
                                                                       counters_.grants_short)));
}

bool NativeRecordingRelay::EnsureConnectedLocked() {
  if (descriptor_ >= 0) {
    return true;
  }
  descriptor_ = ConnectNativeLocalIpc(socket_path_, token_path_, session_id_, false);
  if (descriptor_ < 0) {
    return false;
  }
#if BUILDFLAG(IS_POSIX)
  // Every wait on this connection is a poll with a bound, and a send that has no
  // room says so. macOS ignores MSG_DONTWAIT on a send to a stream socket that is
  // full and blocks the thread until the recorder reads, which a recorder that
  // is stalled never does; only the descriptor's own flag is honoured.
  const int flags = fcntl(descriptor_, F_GETFL);
  if (flags < 0 || fcntl(descriptor_, F_SETFL, flags | O_NONBLOCK) != 0) {
    CloseLocked();
    return false;
  }
#endif
  // On Windows there is no flag to set: the pipe descriptor's helpers bound
  // every transfer themselves, and the connect above already bounded its
  // busy-pipe retry and hello, so this thread never waits unbounded.
  return true;
}

void NativeRecordingRelay::CloseLocked() {
  if (descriptor_ >= 0) {
#if BUILDFLAG(IS_POSIX)
    close(descriptor_);
#else
    CloseNativeLocalIpc(descriptor_);
#endif
    descriptor_ = -1;
  }
}

NativeRecordingRelay::SendResult NativeRecordingRelay::SendRequestLocked(
    const recording::RecorderRequest& request,
    const bool wait) {
#if BUILDFLAG(IS_WIN)
  const std::span<const std::byte> bytes = std::as_bytes(std::span(&request, 1));
  if (wait) {
    // One 32-byte request against the same bound as the reply. The helper
    // writes it whole or fails, and a failure after part of it went out
    // leaves the stream out of step: broken, as on POSIX.
    return WriteNativeLocalIpcAll(descriptor_, bytes, kReplyTimeoutMs) ? SendResult::kSent
                                                                         : SendResult::kBroken;
  }
  // A release waits for nothing. A request far below the pipe buffer is
  // taken whole at once or not at all; with a zero bound the helper cancels
  // the pending write and waits for the cancellation before answering, so
  // a failure is a full pipe and no part of the request went out: the
  // connection keeps its place for the requests that follow.
  return WriteNativeLocalIpcAll(descriptor_, bytes, 0) ? SendResult::kSent
                                                        : SendResult::kWouldBlock;
#else
  int flags = 0;
#if defined(MSG_NOSIGNAL)
  flags |= MSG_NOSIGNAL;
#endif
  base::span<const uint8_t> bytes = base::byte_span_from_ref(request);
  const std::size_t whole = bytes.size();
  while (!bytes.empty()) {
    const ssize_t count = send(descriptor_, bytes.data(), bytes.size(), flags);
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (!wait) {
        // Nothing of the request went out: the connection is as it was.
        return bytes.size() == whole ? SendResult::kWouldBlock : SendResult::kBroken;
      }
      // The recorder reads requests on its own thread and waits for nothing of the
      // browser's, so room comes back unless it is stalled: wait as long as for a
      // reply, no longer.
      pollfd room{descriptor_, POLLOUT, 0};
      int ready = 0;
      do {
        ready = poll(&room, 1, kReplyTimeoutMs);
      } while (ready < 0 && errno == EINTR);
      if (ready <= 0) {
        return SendResult::kBroken;
      }
      continue;
    }
    if (count <= 0) {
      // Part of a request went out, or the other end is gone: either way the
      // stream cannot be used again.
      return SendResult::kBroken;
    }
    if (!wait && static_cast<std::size_t>(count) < bytes.size()) {
      return SendResult::kBroken;
    }
    bytes = bytes.subspan(static_cast<std::size_t>(count));
  }
  return SendResult::kSent;
#endif
}

bool NativeRecordingRelay::ReceiveReplyLocked(recording::RecorderReply& reply,
                                              std::vector<base::File>& rings,
                                              const int timeout_ms) {
  rings.clear();
#if BUILDFLAG(IS_WIN)
  // A named pipe has no ancillary data: the reply struct first, then one
  // uint64 HANDLE value per ring, duplicated into this process by the
  // recorder (src/recording/recorder_ipc.cpp ReceiveReply is the reference
  // client). One deadline bounds the whole reply, handles included.
  // The relay never waits unbounded, whatever it is asked: a negative
  // bound is no wait at all, not forever.
  const base::TimeTicks deadline =
      base::TimeTicks::Now() + base::Milliseconds(std::max(timeout_ms, 0));
  if (!ReadExactNativeLocalIpc(descriptor_, std::as_writable_bytes(std::span(&reply, 1)),
                               deadline)) {
    return false;
  }
  // The shape is judged before ring_count is trusted for the trailing
  // length. A reply that is not whole cannot be counted past, so its
  // trailing values are neither read nor closed: handles already duplicated
  // into this process leak until it exits, the accepted safe side the
  // recorder documents, and the caller breaks the connection and counts it.
  if (reply.magic != recording::kRecorderMagic ||
      reply.version != recording::kRecorderProtocolVersion ||
      reply.ring_count > recording::kMaxRingsPerGrant) {
    return false;
  }
  std::array<std::uint64_t, recording::kMaxRingsPerGrant> values{};
  const std::span<std::uint64_t> trailing = std::span(values).first(reply.ring_count);
  if (!trailing.empty() &&
      !ReadExactNativeLocalIpc(descriptor_, std::as_writable_bytes(trailing), deadline)) {
    // Part of the trailing values may have arrived and the rest not: which
    // handles this process now holds cannot be known whole, so none is
    // closed on a guess. They leak until exit, as above.
    return false;
  }
  if (!WrapGrantedHandles(trailing, rings) || !recording::ReplyIsWhole(reply, rings.size())) {
    rings.clear();
    return false;
  }
  return true;
#else
  pollfd wait{descriptor_, POLLIN, 0};
  int ready = 0;
  do {
    ready = poll(&wait, 1, timeout_ms);
  } while (ready < 0 && errno == EINTR);
  if (ready <= 0) {
    return false;
  }
  // The descriptors arrive with the first byte of the reply; the reply is far
  // below the socket buffer and the recorder sends it in one message.
  base::span<uint8_t> bytes = base::byte_span_from_ref(reply);
  std::vector<base::ScopedFD> descriptors;
  const ssize_t first = base::UnixDomainSocket::RecvMsg(descriptor_, bytes, &descriptors);
  if (first <= 0) {
    return false;
  }
  std::size_t received = static_cast<std::size_t>(first);
  while (received < bytes.size()) {
    pollfd more{descriptor_, POLLIN, 0};
    if (poll(&more, 1, timeout_ms) <= 0) {
      return false;
    }
    const base::span<uint8_t> rest = bytes.subspan(received);
    const ssize_t count = recv(descriptor_, rest.data(), rest.size(), 0);
    if (count <= 0) {
      return false;
    }
    received += static_cast<std::size_t>(count);
  }
  rings.reserve(descriptors.size());
  for (base::ScopedFD& descriptor : descriptors) {
    rings.emplace_back(std::move(descriptor));
  }
  return true;
#endif
}

}  // namespace reb

#else  // !BUILDFLAG(IS_POSIX) && !BUILDFLAG(IS_WIN)

namespace reb {

NativeRecordingRelay& NativeRecordingRelay::Get() {
  static NativeRecordingRelay* const relay = new NativeRecordingRelay();
  return *relay;
}

NativeRecordingRelay::NativeRecordingRelay() = default;
NativeRecordingRelay::~NativeRecordingRelay() = default;
bool NativeRecordingRelay::StartSession(std::uint64_t) {
  return false;
}
void NativeRecordingRelay::StopSession() {}
bool NativeRecordingRelay::active() const {
  return false;
}
NativeRecordingRelay::Counters NativeRecordingRelay::counters() const {
  return {};
}
bool NativeRecordingRelay::AnnounceProcess(std::uint64_t, std::uint32_t) {
  return false;
}
NativeRecordingRelay::Grant NativeRecordingRelay::GrantRings(std::uint64_t,
                                                             std::uint32_t,
                                                             std::uint32_t) {
  return {};
}
void NativeRecordingRelay::ReleaseRings(std::uint64_t, bool) {}

}  // namespace reb

#endif

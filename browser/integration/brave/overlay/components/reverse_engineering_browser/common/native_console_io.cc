// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "native_console_io.h"

#if defined(_WIN32)
#include "brave/components/reverse_engineering_browser/browser/native_local_ipc_client.h"
#else
#include <poll.h>
#include <sys/socket.h>
#endif

#include <algorithm>
#if !defined(_WIN32)
#include <cerrno>
#endif
#include <climits>

namespace reb {
namespace {

#if !defined(_WIN32)

bool Ready(int socket, short events, NativeConsoleDeadline deadline) noexcept {
  const bool forever = deadline == NativeConsoleDeadline::max();
  for (;;) {
    int timeout = -1;
    if (!forever) {
      const auto remaining = deadline - std::chrono::steady_clock::now();
      if (remaining <= decltype(remaining)::zero()) {
        return false;
      }
      const auto millis = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
      timeout = static_cast<int>(std::min<decltype(millis)>(millis, INT_MAX));
    }
    pollfd descriptor{socket, events, 0};
    const int result = poll(&descriptor, 1, timeout);
    if (result > 0) {
      // POLLHUP may accompany the last readable bytes. Let recv distinguish
      // those bytes from EOF instead of discarding a complete final response.
      return (descriptor.revents & events) != 0;
    }
    if (result == 0 || errno != EINTR) {
      return false;
    }
  }
}

// `deadline` is fixed when `stall` is zero, and otherwise moves to `stall`
// after every transfer that makes progress.
bool Read(int socket,
          std::span<std::byte> bytes,
          NativeConsoleDeadline deadline,
          std::chrono::milliseconds stall) noexcept {
  while (!bytes.empty()) {
    if (stall.count() > 0) {
      deadline = std::chrono::steady_clock::now() + stall;
    }
    if (!Ready(socket, POLLIN, deadline)) {
      return false;
    }
    const ssize_t count = recv(socket, bytes.data(), bytes.size(), MSG_DONTWAIT);
    if (count > 0) {
      bytes = bytes.subspan(static_cast<std::size_t>(count));
    } else if (count == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
      return false;
    }
  }
  return true;
}

bool Write(int socket,
           std::span<const std::byte> bytes,
           NativeConsoleDeadline deadline,
           std::chrono::milliseconds stall) noexcept {
  while (!bytes.empty()) {
    if (stall.count() > 0) {
      deadline = std::chrono::steady_clock::now() + stall;
    }
    if (!Ready(socket, POLLOUT, deadline)) {
      return false;
    }
    int flags = MSG_DONTWAIT;
#if defined(MSG_NOSIGNAL)
    flags |= MSG_NOSIGNAL;
#endif
    const ssize_t count = send(socket, bytes.data(), bytes.size(), flags);
    if (count > 0) {
      bytes = bytes.subspan(static_cast<std::size_t>(count));
    } else if (count == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
      return false;
    }
  }
  return true;
}

#else  // defined(_WIN32)

// The same contract over the slice A named-pipe descriptor: one overlapped
// transfer per chunk, bounded by the stall when there is one and by the time
// left to the fixed deadline otherwise. A chunk that moves resets the stall,
// so a record that keeps moving never times out however large it is; the
// deadline never moves, and deadline::max() is the unbounded wait an idle
// session lives in, ended by the owner closing the pipe.
bool TimeoutMilliseconds(NativeConsoleDeadline deadline,
                         std::chrono::milliseconds stall,
                         int& timeout_ms) noexcept {
  if (stall.count() > 0) {
    timeout_ms = static_cast<int>(std::min<std::chrono::milliseconds::rep>(stall.count(), INT_MAX));
    return true;
  }
  if (deadline == NativeConsoleDeadline::max()) {
    timeout_ms = -1;
    return true;
  }
  const auto remaining = deadline - std::chrono::steady_clock::now();
  if (remaining <= decltype(remaining)::zero()) {
    return false;
  }
  const auto millis = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
  timeout_ms = static_cast<int>(std::min<decltype(millis)>(millis, INT_MAX));
  return true;
}

bool Read(int socket,
          std::span<std::byte> bytes,
          NativeConsoleDeadline deadline,
          std::chrono::milliseconds stall) noexcept {
  while (!bytes.empty()) {
    int timeout_ms = 0;
    if (!TimeoutMilliseconds(deadline, stall, timeout_ms)) {
      return false;
    }
    // One overlapped read completes with the bytes the pipe already holds,
    // however large the span, so progress is visible chunk by chunk. Zero is
    // the owner closing the pipe; -1 is an error or the bound expiring.
    const std::ptrdiff_t count = ReadNativeLocalIpc(socket, bytes, timeout_ms);
    if (count <= 0) {
      return false;
    }
    bytes = bytes.subspan(static_cast<std::size_t>(count));
  }
  return true;
}

bool Write(int socket,
           std::span<const std::byte> bytes,
           NativeConsoleDeadline deadline,
           std::chrono::milliseconds stall) noexcept {
  // An overlapped pipe write completes only when its whole buffer has been
  // accepted, so one huge write would hide steady progress from the stall
  // rule until it finished. Bounded chunks make progress visible at the same
  // grain a socket send returns partial counts at, and each chunk that lands
  // earns the next one a fresh stall.
  constexpr std::size_t kChunkBytes = 64 * 1024;
  while (!bytes.empty()) {
    int timeout_ms = 0;
    if (!TimeoutMilliseconds(deadline, stall, timeout_ms)) {
      return false;
    }
    const std::span<const std::byte> chunk = bytes.first(std::min(bytes.size(), kChunkBytes));
    if (!WriteNativeLocalIpcAll(socket, chunk, timeout_ms)) {
      return false;
    }
    bytes = bytes.subspan(chunk.size());
  }
  return true;
}

#endif  // defined(_WIN32)

}  // namespace

bool NativeConsoleRead(int socket,
                       std::span<std::byte> bytes,
                       NativeConsoleDeadline deadline) noexcept {
  return Read(socket, bytes, deadline, std::chrono::milliseconds::zero());
}

bool NativeConsoleWrite(int socket,
                        std::span<const std::byte> bytes,
                        NativeConsoleDeadline deadline) noexcept {
  return Write(socket, bytes, deadline, std::chrono::milliseconds::zero());
}

bool NativeConsoleRead(int socket,
                       std::span<std::byte> bytes,
                       std::chrono::milliseconds stall) noexcept {
  return Read(socket, bytes, {}, stall);
}

bool NativeConsoleWrite(int socket,
                        std::span<const std::byte> bytes,
                        std::chrono::milliseconds stall) noexcept {
  return Write(socket, bytes, {}, stall);
}

void NativeConsoleWidenBuffers(int socket) noexcept {
#if defined(_WIN32)
  // No-op: a named pipe's buffer sizes are fixed by the listener at
  // CreateNamedPipe (reb-console asks for 1 MiB each way, the same widening
  // this asks a socket for) and a connected client cannot resize them.
  static_cast<void>(socket);
#else
  constexpr int kBytes = 1024 * 1024;
  static_cast<void>(setsockopt(socket, SOL_SOCKET, SO_SNDBUF, &kBytes, sizeof(kBytes)));
  static_cast<void>(setsockopt(socket, SOL_SOCKET, SO_RCVBUF, &kBytes, sizeof(kBytes)));
#endif
}

bool NativeConsoleReadPayload(int socket,
                              std::size_t bytes,
                              std::chrono::milliseconds stall,
                              std::string& out) {
  // Doubling keeps the copies linear in the payload.
  constexpr std::size_t kFirstStep = 1 << 20;
  out.clear();
  while (out.size() < bytes) {
    const std::size_t offset = out.size();
    const std::size_t next = std::min(bytes, std::max(kFirstStep, offset * 2));
    out.resize(next);
    if (!Read(socket, std::as_writable_bytes(std::span(out).subspan(offset)), {}, stall)) {
      out.clear();
      return false;
    }
  }
  return true;
}

}  // namespace reb

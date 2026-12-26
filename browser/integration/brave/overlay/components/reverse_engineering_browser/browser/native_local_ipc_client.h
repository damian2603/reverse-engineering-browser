// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_BROWSER_NATIVE_LOCAL_IPC_CLIENT_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_BROWSER_NATIVE_LOCAL_IPC_CLIENT_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "base/files/file_path.h"

namespace reb {

// Descriptor decision (slice A, for all four overlay clients): the
// descriptor stays an `int` on every platform. On Windows it is a CRT
// descriptor from _open_osfhandle over the pipe HANDLE, registered in a
// process-wide map (the same shape as src/transport/local_ipc.cpp) that
// owns the overlapped-I/O events; callers must therefore close it with
// CloseNativeLocalIpc and move bytes with the helpers below, never with
// send/recv/poll/close directly. That keeps every call site's shape
// unchanged while slices B-D replace their POSIX primitives.

// Connects to a user-owned local receiver and authenticates the session before
// returning the descriptor (sending the hello is not a receiver acknowledgment).
// Connect and hello are bounded and fail closed on pending/backpressure:
// POSIX is non-blocking; Windows retries a busy pipe for a bounded budget
// (zero when `non_blocking`, the caller retries) and bounds the hello write.
// The token file must be a user-owned regular file with mode 0600 on POSIX
// and a protected user-only DACL on Windows. Returns -1 without leaving a
// connected descriptor on error.
[[nodiscard]] int ConnectNativeLocalIpc(const std::string& socket_path,
                                        const base::FilePath& token_path,
                                        std::uint64_t session_id,
                                        bool non_blocking);

// Closes a descriptor from ConnectNativeLocalIpc. False on error; the
// descriptor is gone either way.
bool CloseNativeLocalIpc(int descriptor) noexcept;

// One bounded read: bytes read, 0 at end of stream, -1 on error/timeout.
// `timeout_ms` < 0 waits without a bound (idle console session only).
[[nodiscard]] std::ptrdiff_t ReadNativeLocalIpc(int descriptor,
                                                std::span<std::byte> output,
                                                int timeout_ms) noexcept;

// Tri-state write outcome. `written` is exact in every state: callers that
// count whole records (the probe client) can charge only the records the
// connection did not take whole, even when a batch write fails midway.
enum class NativeLocalIpcWriteStatus {
  kComplete,  // Every byte was taken; written == input size.
  kPartial,   // Some bytes were taken, then error/timeout; stream is out of
              // step and must be closed, but `written` is still exact.
  kFailed,    // No byte was taken (error/timeout before the first transfer).
};

struct NativeLocalIpcWriteResult {
  NativeLocalIpcWriteStatus status = NativeLocalIpcWriteStatus::kFailed;
  std::size_t written = 0;
};

// Writes as much as the connection takes, looping over partial transfers.
// `timeout_ms` bounds each transfer wait (< 0 waits without a bound), as in
// ReadNativeLocalIpc; it is not an overall deadline.
[[nodiscard]] NativeLocalIpcWriteResult WriteNativeLocalIpc(
    int descriptor,
    std::span<const std::byte> input,
    int timeout_ms) noexcept;

// Writes all bytes within the bound; false on error/timeout/partial write
// that cannot complete (the stream is then out of step: close it).
[[nodiscard]] bool WriteNativeLocalIpcAll(int descriptor,
                                          std::span<const std::byte> input,
                                          int timeout_ms) noexcept;

// Whether bytes (or end of stream) are ready to read without waiting.
[[nodiscard]] bool NativeLocalIpcReadableNow(int descriptor) noexcept;

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_BROWSER_NATIVE_LOCAL_IPC_CLIENT_H_

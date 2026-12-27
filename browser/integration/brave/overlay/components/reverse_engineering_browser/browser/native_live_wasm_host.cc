// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/components/reverse_engineering_browser/browser/native_live_wasm_host.h"

#include <atomic>
#include <chrono>
#include <optional>
#include <span>
#include <string>
#include <utility>

#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/functional/callback.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner_thread_mode.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/threading/platform_thread.h"
#include "brave/components/reverse_engineering_browser/common/native_console_io.h"
#include "brave/components/reverse_engineering_browser/common/native_live_wasm.h"
#include "brave/components/reverse_engineering_browser/common/native_live_wasm_registry.h"
#include "brave/components/reverse_engineering_browser/common/native_local_ipc_server.h"
#include "build/build_config.h"
#include "content/public/browser/browser_thread.h"

namespace reb {
namespace {

using Deadline = std::chrono::steady_clock::time_point;

std::string SocketPath() {
#if BUILDFLAG(IS_WIN)
  // The path is hashed into the pipe name, so it must arrive whole: the
  // ASCII reading would mangle a non-ASCII session directory into a name
  // the backend never derives, and the endpoint would fail closed.
  return base::WideToUTF8(base::CommandLine::ForCurrentProcess()
                              ->GetSwitchValuePath(kNativeLiveWasmSwitch)
                              .value());
#else
  return base::CommandLine::ForCurrentProcess()->GetSwitchValueASCII(kNativeLiveWasmSwitch);
#endif
}

// One request, from the moment its connection was accepted to its reply. The
// deadline is stamped at that moment, whenever its turn comes: a command
// that waited would otherwise have a full two seconds from its turn, while
// the client gave up long before.
struct Request {
  explicit Request(NativeLocalIpcServerConnection accepted)
      : connection(std::move(accepted)) {}

  NativeLocalIpcServerConnection connection;
  Deadline deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(kNativeLiveWasmReplyMs);
  NativeLiveWasmRequest header;
  std::string payload;
};

// False for one that asks for nothing, which has its answer already. The
// peer was proved to run as the current user when the connection was
// accepted, before this first command byte is read; no token or hello
// precedes it on either platform.
bool ReadRequest(Request& request) {
  NativeLiveWasmRequest& header = request.header;
  if (!request.connection.ReadExact(NativeConsoleBytes(header), request.deadline) ||
      !IsValidNativeLiveWasmRequest(header)) {
    // A framing reject: malformed, no body, and the id the frame carried
    // where it carried one, so the refusal is never read as a result.
    NativeLiveWasmAnswer refused;
    const NativeLiveWasmReply reply =
        NativeLiveWasmReplyFor(header.request_id != 0 ? header.request_id : 1, refused);
    static_cast<void>(
        request.connection.WriteExact(NativeConsoleBytes(reply), request.deadline));
    return false;
  }
  request.payload.resize(header.payload_size);
  return header.payload_size == 0 ||
         request.connection.ReadExact(
             std::as_writable_bytes(std::span(request.payload)), request.deadline);
}

void ServeRequest(Request request) {
  if (std::chrono::steady_clock::now() > request.deadline) {
    // Nobody is waiting for this any more, so it does not run at all: a
    // command whose outcome the backend reported unknown must not take
    // effect afterwards.
    return;
  }
  // Judged against the attachment registry before any Mojo hop: no
  // registered instance is the fail-closed unsupported/unavailable pair,
  // a wrong document is stale_document, a wrong instance in the right
  // document is instance_mismatch. The entered answer comes from the
  // renderer agent that owns the instance; it is never synthesized here.
  static NativeLiveWasmRegistry registry;
  const NativeLiveWasmAnswer answer = NativeLiveWasmAnswerJudged(
      registry, request.header, std::as_bytes(std::span(request.payload)),
      std::nullopt);
  const NativeLiveWasmReply reply =
      NativeLiveWasmReplyFor(request.header.request_id, answer);
  if (request.connection.WriteExact(NativeConsoleBytes(reply), request.deadline)) {
    static_cast<void>(request.connection.WriteExact(
        std::as_bytes(std::span(answer.payload)), request.deadline));
  }
}

// How many requests wait for an answer at most, each for the reply deadline. A
// connection past that is closed with nothing of it read.
constexpr int kMostRequests = 32;

void Listen(NativeLocalIpcServer listener) {
  base::PlatformThread::SetName("reb-live-wasm");
  static constexpr base::TaskTraits kWaits = {base::MayBlock(), base::WithBaseSyncPrimitives(),
                                              base::TaskShutdownBehavior::CONTINUE_ON_SHUTDOWN};
  // Commands run one after the other, in the order they came: they name the
  // one attached instance, and a write or call must not pass the read or
  // list that admitted it.
  const auto commands = base::ThreadPool::CreateSequencedTaskRunner(kWaits);
  static std::atomic<int> waiting{0};
  while (true) {
    // AcceptVerified proves the peer runs as the current user before the
    // connection is handed over: on Windows by client-process token SID
    // over the first-instance user-only pipe, on POSIX by peer credential
    // over the 0600 socket. A refused peer was dropped having received
    // nothing, and nothing of its command was read.
    NativeLocalIpcAcceptResult accepted = listener.AcceptVerified();
    if (accepted.status == NativeLocalIpcAcceptStatus::kListenerFailed) {
      return;
    }
    if (accepted.status == NativeLocalIpcAcceptStatus::kRefusedPeer) {
      continue;
    }
    Request request(std::move(accepted.connection));
    if (waiting.load() >= kMostRequests || !ReadRequest(request)) {
      continue;
    }
    ++waiting;
    commands->PostTask(FROM_HERE, base::BindOnce(
                                      [](Request served) {
                                        ServeRequest(std::move(served));
                                        --waiting;
                                      },
                                      std::move(request)));
  }
}

}  // namespace

bool IsNativeLiveWasmEnabled() {
  return NativeLocalIpcServerPathIsUsable(SocketPath());
}

void StartNativeLiveWasmHost() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  static bool started = false;
  if (started || !IsNativeLiveWasmEnabled()) {
    return;
  }
  started = true;
  // The endpoint itself: on Windows the first-instance user-only pipe
  // named by PipeNameForPath(path), which a squatter holding the name
  // makes refuse to start; on POSIX the 0600 socket at the path. Either
  // way nothing listens when it cannot be taken, and the backend reports
  // the peer unavailable rather than meeting a stranger.
  std::optional<NativeLocalIpcServer> listener = NativeLocalIpcServer::Listen(SocketPath());
  if (!listener.has_value()) {
    return;
  }
  // A dedicated thread: this one blocks in accept for the whole session, so
  // it must not be a shared pool thread.
  base::ThreadPool::CreateSingleThreadTaskRunner({base::MayBlock(), base::WithBaseSyncPrimitives(),
                                                  base::TaskShutdownBehavior::CONTINUE_ON_SHUTDOWN},
                                                 base::SingleThreadTaskRunnerThreadMode::DEDICATED)
      ->PostTask(FROM_HERE, base::BindOnce(&Listen, std::move(*listener)));
}

}  // namespace reb

// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/components/reverse_engineering_browser/browser/native_live_wasm_host.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/functional/callback.h"
#include "base/strings/utf_string_conversions.h"
#include "base/synchronization/waitable_event.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/single_thread_task_runner_thread_mode.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/threading/platform_thread.h"
#include "base/time/time.h"
#include "brave/components/reverse_engineering_browser/common/native_console_io.h"
#include "brave/components/reverse_engineering_browser/common/native_live_wasm.h"
#include "brave/components/reverse_engineering_browser/common/native_live_wasm.mojom.h"
#include "brave/components/reverse_engineering_browser/common/native_local_ipc_server.h"
#include "build/build_config.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/global_routing_id.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/render_process_host.h"
#include "mojo/public/cpp/bindings/associated_remote.h"
#include "mojo/public/cpp/bindings/callback_helpers.h"
#include "third_party/blink/public/common/associated_interfaces/associated_interface_provider.h"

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

// Which documents are still the one their frame shows. A page kept in the
// back-forward cache or on its way out stays in the frame tree for a
// while, and its instance is not the one a command may enter.
bool IsShown(const content::RenderFrameHost::LifecycleState state) {
  return state == content::RenderFrameHost::LifecycleState::kActive ||
         state == content::RenderFrameHost::LifecycleState::kPrerendering;
}

// One request's reply, filled on the UI thread and read by the socket
// thread. Shared, because the socket thread stops waiting at its deadline
// while a late UI callback may still hold this; the event is what orders
// the answer write before the socket thread's read.
struct Reply {
  NativeLiveWasmAnswer answer;
  base::WaitableEvent ready{base::WaitableEvent::ResetPolicy::MANUAL,
                            base::WaitableEvent::InitialState::NOT_SIGNALED};

  void Finish(NativeLiveWasmAnswer value) {
    answer = std::move(value);
    ready.Signal();
  }
};

// The Mojo hop of one command, on the UI thread. The instance lives in
// whichever shown frame's renderer registered it, and only that frame's
// agent can tell: every other agent judges the same identity against its
// own empty or different registry and refuses. So the frames are asked
// one after the other, never together -- two agents must not both be
// handed a command that enters -- and the first answer that could only
// come from the owner ends the walk: a ready list, a specific refusal or
// result (unknown name, signature, bounds, trap), or anything entered.
// Failing that, an identity refusal is kept -- instance_mismatch, which
// names the right document, over stale_document from a frame that never
// held it -- and failing that the walk ends in the fail-closed
// unsupported/unavailable pair, exactly as a browser with no agent at
// all answers. A frame with no agent, a dead pipe and an unavailable or
// malformed answer say nothing about ownership, so the walk moves on.
//
// The handlers hold the hop and the hop holds the pipe, a cycle the
// finish and the deadline both break by resetting the pipe on this
// thread; nothing here is destroyed on the socket thread.
class Hop final : public std::enable_shared_from_this<Hop> {
 public:
  Hop(NativeLiveWasmRequest header,
      std::string payload,
      Deadline deadline,
      std::shared_ptr<Reply> reply)
      : header_(header),
        payload_(std::move(payload)),
        deadline_(deadline),
        // The agent judges expiry on its own steady clock, the same
        // system monotonic basis this deadline was stamped on, so the
        // deadline crosses the process boundary as microseconds of it,
        // less a margin: a command must not enter after the backend
        // reported its outcome unknown, and its answer needs time to
        // reach the socket before the deadline.
        expires_at_monotonic_us_(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                (deadline - std::chrono::milliseconds(250))
                    .time_since_epoch())
                .count())),
        reply_(std::move(reply)) {}

  void Start() {
    DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
    if (std::chrono::steady_clock::now() >= deadline_) {
      // Nobody is waiting for this any more, so it does not run at all:
      // a command whose outcome the backend reported unknown must not
      // take effect afterwards.
      Abandon();
      return;
    }
    for (auto iterator = content::RenderProcessHost::AllHostsIterator();
         !iterator.IsAtEnd(); iterator.Advance()) {
      iterator.GetCurrentValue()->ForEachRenderFrameHost(
          [this](content::RenderFrameHost* frame) {
            if (IsShown(frame->GetLifecycleState())) {
              frames_.push_back(frame->GetGlobalId());
            }
          });
    }
    // The overall deadline, enforced here as well as by the socket
    // thread's wait: a frame that never answers holds the walk, and at
    // the deadline the pipe is dropped on this thread rather than left
    // for a callback nobody is waiting for. The socket closes with no
    // reply, so the backend reports the outcome unknown -- the command
    // may have entered, and an unavailable invented here would lie.
    const auto left = std::chrono::duration_cast<std::chrono::microseconds>(
        deadline_ - std::chrono::steady_clock::now());
    content::GetUIThreadTaskRunner({})->PostDelayedTask(
        FROM_HERE, base::BindOnce(&Hop::Abandon, shared_from_this()),
        base::Microseconds(left.count()));
    SendNext();
  }

 private:
  void SendNext() {
    DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
    // Whatever the previous frame still owes is stale from here: its
    // disconnect and dropped-callback handlers may run inside the pipe
    // reset below, and neither may advance the walk a second time.
    const std::size_t generation = ++generation_;
    while (next_ < frames_.size()) {
      if (std::chrono::steady_clock::now() >= deadline_) {
        Abandon();
        return;
      }
      content::RenderFrameHost* frame =
          content::RenderFrameHost::FromID(frames_[next_++]);
      if (!frame || !IsShown(frame->GetLifecycleState())) {
        continue;
      }
      agent_.reset();
      frame->GetRemoteAssociatedInterfaces()->GetInterface(&agent_);
      if (!agent_.is_bound()) {
        continue;
      }
      agent_.set_disconnect_handler(
          base::BindOnce(&Hop::OnGone, shared_from_this(), generation));
      const std::span<const std::byte> payload_bytes =
          std::as_bytes(std::span(payload_));
      const std::vector<std::uint8_t> payload(payload_bytes.begin(),
                                              payload_bytes.end());
      agent_->Command(
          static_cast<std::uint16_t>(header_.operation), header_.instance_id,
          header_.document_token_high, header_.document_token_low,
          header_.document_epoch, expires_at_monotonic_us_, payload,
          mojo::WrapCallbackWithDropHandler(
              mojom::NativeLiveWasmAgent::CommandCallback(base::BindOnce(
                  &Hop::OnAnswer, shared_from_this(), generation)),
              base::BindOnce(&Hop::OnGone, shared_from_this(), generation)));
      return;
    }
    Finish(identity_refusal_.has_value()
               ? std::move(*identity_refusal_)
               : NativeLiveWasmAnswerWithoutAttachment(
                     header_, std::as_bytes(std::span(payload_))));
  }

  void OnAnswer(const std::size_t generation,
                const std::uint16_t status,
                const bool entered,
                const std::uint8_t samples_consumed,
                const bool budget_gap,
                const std::string& result) {
    DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
    if (finished_ || generation != generation_) {
      return;
    }
    NativeLiveWasmAnswer answer;
    answer.status = static_cast<NativeLiveWasmStatus>(status);
    answer.entered = entered;
    answer.samples_consumed = samples_consumed;
    answer.budget_gap = budget_gap;
    answer.payload = result;
    if (Wins(answer)) {
      Finish(std::move(answer));
      return;
    }
    if (header_.operation != NativeLiveWasmOperation::kList &&
        !result.empty() &&
        (answer.status == NativeLiveWasmStatus::kStaleDocument ||
         answer.status == NativeLiveWasmStatus::kInstanceMismatch) &&
        (!identity_refusal_.has_value() ||
         (identity_refusal_->status ==
              NativeLiveWasmStatus::kStaleDocument &&
          answer.status == NativeLiveWasmStatus::kInstanceMismatch))) {
      identity_refusal_ = std::move(answer);
    }
    SendNext();
  }

  // The pipe ended, or its pending answer was dropped with it: this
  // frame has no agent, or no longer has its document. Either way it
  // entered nothing this walk can still claim, so the next frame is
  // asked; if none is left, the kept refusal or the fail-closed pair
  // answers.
  void OnGone(const std::size_t generation) {
    DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
    if (finished_ || generation != generation_) {
      return;
    }
    SendNext();
  }

  // An answer only the owning agent could give. Entered wins whatever
  // else it claims: a function ran, and asking the next frame could run
  // another. A ready list names the attachment; an unsupported list is
  // every other frame's answer too, so it never ends the walk. The
  // specific statuses are judged against the registered entry or the
  // instance itself, which no other frame holds.
  [[nodiscard]] bool Wins(const NativeLiveWasmAnswer& answer) const {
    if (answer.entered) {
      return true;
    }
    if (answer.payload.empty() ||
        answer.status > NativeLiveWasmStatus::kUnsupported) {
      return false;
    }
    if (header_.operation == NativeLiveWasmOperation::kList) {
      return answer.status == NativeLiveWasmStatus::kOk &&
             answer.payload.find("\"availability\":\"ready\"") !=
                 std::string::npos;
    }
    switch (answer.status) {
      case NativeLiveWasmStatus::kOk:
      case NativeLiveWasmStatus::kUnknownExport:
      case NativeLiveWasmStatus::kUnknownMemory:
      case NativeLiveWasmStatus::kUnknownFunction:
      case NativeLiveWasmStatus::kSignatureMismatch:
      case NativeLiveWasmStatus::kTrap:
      case NativeLiveWasmStatus::kDidNotReturn:
      case NativeLiveWasmStatus::kOutOfBounds:
      case NativeLiveWasmStatus::kUnsupported:
        return true;
      case NativeLiveWasmStatus::kMalformed:
      case NativeLiveWasmStatus::kStaleDocument:
      case NativeLiveWasmStatus::kInstanceMismatch:
      case NativeLiveWasmStatus::kUnavailable:
        return false;
    }
    return false;
  }

  void Finish(NativeLiveWasmAnswer answer) {
    if (finished_) {
      return;
    }
    finished_ = true;
    agent_.reset();
    reply_->Finish(std::move(answer));
  }

  // The deadline ran out with the walk unfinished. No reply is signaled:
  // the socket thread's wait ends at the same deadline and closes, and
  // the expiry the agent was given keeps a command it has not started
  // from starting now.
  void Abandon() {
    DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
    if (finished_) {
      return;
    }
    finished_ = true;
    agent_.reset();
  }

  NativeLiveWasmRequest header_;
  std::string payload_;
  Deadline deadline_;
  std::uint64_t expires_at_monotonic_us_;
  std::shared_ptr<Reply> reply_;
  std::vector<content::GlobalRenderFrameHostId> frames_;
  std::size_t next_ = 0;
  std::size_t generation_ = 0;
  bool finished_ = false;
  std::optional<NativeLiveWasmAnswer> identity_refusal_;
  mojo::AssociatedRemote<mojom::NativeLiveWasmAgent> agent_;
};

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

void WriteAnswer(Request& request, const NativeLiveWasmAnswer& answer) {
  const NativeLiveWasmReply reply =
      NativeLiveWasmReplyFor(request.header.request_id, answer);
  if (request.connection.WriteExact(NativeConsoleBytes(reply), request.deadline)) {
    static_cast<void>(request.connection.WriteExact(
        std::as_bytes(std::span(answer.payload)), request.deadline));
  }
}

// The largest reply body either side may frame. A ready state is bounded
// by the entry limits and a memory slice by the contract's 4096 bytes,
// so this is headroom; past it the socket closes with no reply and the
// backend reports the outcome unknown rather than a body it must refuse.
constexpr std::size_t kMostReplyPayload = 256 * 1024;

void ServeRequest(Request request) {
  if (std::chrono::steady_clock::now() > request.deadline) {
    // Nobody is waiting for this any more, so it does not run at all: a
    // command whose outcome the backend reported unknown must not take
    // effect afterwards.
    return;
  }
  // A malformed payload is judged here, before any Mojo hop: no frame is
  // asked to refuse a command that could never run, and nothing is read,
  // written or entered for one.
  NativeLiveWasmCommand command;
  if (!ParseNativeLiveWasmPayload(
          request.header.operation,
          std::as_bytes(std::span(request.payload)), command)) {
    WriteAnswer(request, NativeLiveWasmAnswer());
    return;
  }
  auto reply = std::make_shared<Reply>();
  auto hop = std::make_shared<Hop>(request.header, request.payload,
                                   request.deadline, reply);
  if (!content::GetUIThreadTaskRunner({})->PostTask(
          FROM_HERE, base::BindOnce(&Hop::Start, hop))) {
    // The UI thread is gone and nothing was handed to a renderer, so the
    // fail-closed pair is the truthful answer, not an unknown outcome.
    WriteAnswer(request, NativeLiveWasmAnswerWithoutAttachment(
                             request.header,
                             std::as_bytes(std::span(request.payload))));
    return;
  }
  // The hop's remaining references -- its start and deadline tasks and
  // the pipe's handlers -- all live on the UI thread, so the pipe is
  // reset and destroyed there, never on this socket thread.
  hop.reset();
  const auto left = std::chrono::duration_cast<std::chrono::microseconds>(
      request.deadline - std::chrono::steady_clock::now());
  if (left.count() <= 0 ||
      !reply->ready.TimedWait(base::Microseconds(left.count()))) {
    // The socket closes with no reply, so the backend reports the
    // outcome unknown rather than a status it did not receive. The hop
    // abandons itself at the same deadline on the UI thread.
    return;
  }
  if (reply->answer.payload.size() > kMostReplyPayload) {
    return;
  }
  WriteAnswer(request, reply->answer);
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

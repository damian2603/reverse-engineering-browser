// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/components/reverse_engineering_browser/renderer/native_live_wasm_agent.h"

#include <chrono>
#include <cstddef>
#include <span>
#include <map>
#include <mutex>
#include <utility>

#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/no_destructor.h"
#include "brave/components/reverse_engineering_browser/renderer/native_probe_sink.h"
#include "content/public/renderer/render_frame.h"
#include "third_party/blink/public/common/associated_interfaces/associated_interface_registry.h"

namespace reb {
namespace {

// Presence only, forwarded by the browser when --reb-live-wasm named a
// socket there. The value form is the browser's; the renderer never
// learns the path.
constexpr char kNativeLiveWasmPresenceSwitch[] = "reb-live-wasm";

std::map<content::RenderFrame*, NativeLiveWasmAgent*>& Agents() {
  static base::NoDestructor<std::map<content::RenderFrame*, NativeLiveWasmAgent*>> agents;
  return *agents;
}

std::mutex& AgentsMutex() {
  static std::mutex mutex;
  return mutex;
}

std::uint64_t MonotonicUs() {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

}  // namespace

void NativeLiveWasmAgent::CreateIfEnabled(content::RenderFrame* frame) {
  static const bool enabled =
      base::CommandLine::ForCurrentProcess()->HasSwitch(
          kNativeLiveWasmPresenceSwitch);
  if (enabled) {
    new NativeLiveWasmAgent(frame);
  }
}

NativeLiveWasmRegistry* NativeLiveWasmAgent::RegistryForFrame(
    content::RenderFrame* frame) {
  // The observer is the registry's owner; the capture hook reaches it
  // through the frame it already holds. Until that hook registers an
  // instance, the registry stays empty and commands fail closed.
  const std::lock_guard<std::mutex> lock(AgentsMutex());
  const auto found = Agents().find(frame);
  return found == Agents().end() ? nullptr : &found->second->registry_;
}

bool NativeLiveWasmAgent::RegisterDispatchInstance(
    const std::uint64_t frame_id,
    const std::uint64_t instance_id,
    const std::uint64_t document_token_high,
    const std::uint64_t document_token_low) {
  const std::lock_guard<std::mutex> lock(AgentsMutex());
  // The hook's frame id is the probe's, not a routing id; with more than
  // one agent the owning frame is ambiguous and registration refuses
  // rather than attaching the instance to the wrong document.
  (void)frame_id;
  if (Agents().size() != 1) {
    return false;
  }
  NativeLiveWasmAgent* agent = Agents().begin()->second;
  return agent->registry_.Register(NativeLiveWasmAttachment{
      instance_id, document_token_high, document_token_low,
      agent->document_epoch_});
}

bool NativeLiveWasmAgent::RegisterInstanceEntry(
    const std::uint64_t frame_id,
    const std::uint64_t instance_id,
    const std::uint64_t document_token_high,
    const std::uint64_t document_token_low,
    const NativeLiveWasmEntry& entry) {
  const std::lock_guard<std::mutex> lock(AgentsMutex());
  (void)frame_id;
  if (Agents().size() != 1) {
    return false;
  }
  NativeLiveWasmAgent* agent = Agents().begin()->second;
  NativeLiveWasmEntry named = entry;
  named.attachment = NativeLiveWasmAttachment{
      instance_id, document_token_high, document_token_low,
      agent->document_epoch_};
  return agent->registry_.RegisterEntry(named);
}

bool NativeLiveWasmAgent::RegisterInstanceExecutor(
    const std::uint64_t frame_id, const NativeLiveWasmExecutor& executor) {
  const std::lock_guard<std::mutex> lock(AgentsMutex());
  (void)frame_id;
  if (Agents().size() != 1 || !executor.complete()) {
    return false;
  }
  Agents().begin()->second->executor_ = executor;
  return true;
}

NativeLiveWasmAgent::NativeLiveWasmAgent(content::RenderFrame* frame)
    : content::RenderFrameObserver(frame) {
  // The sink reaches registration through these pointers instead of naming
  // this class, so tools linking the sink without an agent still link.
  NativeProbeSink::Get().SetLiveWasmRegistrar(&RegisterDispatchInstance,
                                              &RegisterInstanceEntry);
  const std::lock_guard<std::mutex> lock(AgentsMutex());
  Agents()[frame] = this;
  frame->GetAssociatedInterfaceRegistry()
      ->AddInterface<mojom::NativeLiveWasmAgent>(
          base::BindRepeating(&NativeLiveWasmAgent::Bind,
                              base::Unretained(this)));
}

NativeLiveWasmAgent::~NativeLiveWasmAgent() = default;

void NativeLiveWasmAgent::OnDestruct() {
  {
    const std::lock_guard<std::mutex> lock(AgentsMutex());
    Agents().erase(render_frame());
  }
  delete this;
}

void NativeLiveWasmAgent::DidCommitProvisionalLoad(
    ui::PageTransition /*transition*/) {
  // A new document detaches the old instance: epoch moves, entry clears,
  // commands naming the old document earn stale_document/unavailable.
  ++document_epoch_;
  executor_ = NativeLiveWasmExecutor();
  if (const auto attachment = registry_.attachment()) {
    registry_.Unregister(*attachment);
  }
}

void NativeLiveWasmAgent::Bind(
    mojo::PendingAssociatedReceiver<mojom::NativeLiveWasmAgent> receiver) {
  receiver_.reset();
  receiver_.Bind(std::move(receiver));
}

void NativeLiveWasmAgent::Command(std::uint16_t operation,
                                  std::uint64_t instance_id,
                                  std::uint64_t document_token_high,
                                  std::uint64_t document_token_low,
                                  std::uint64_t document_epoch,
                                  std::uint64_t expires_at_monotonic_us,
                                  const std::vector<std::uint8_t>& payload,
                                  CommandCallback callback) {
  NativeLiveWasmRequest request;
  request.operation = static_cast<NativeLiveWasmOperation>(operation);
  request.request_id = 1;
  request.instance_id = instance_id;
  request.document_token_high = document_token_high;
  request.document_token_low = document_token_low;
  request.document_epoch = document_epoch;
  request.payload_size = static_cast<std::uint32_t>(payload.size());
  // An expired command does not run: its outcome was already reported
  // unknown to the backend.
  const bool expired = expires_at_monotonic_us != 0 &&
                       MonotonicUs() > expires_at_monotonic_us;
  const NativeLiveWasmAnswer answer =
      expired ? NativeLiveWasmAnswer()
              : ExecuteNativeLiveWasm(
                    registry_, request, std::as_bytes(std::span(payload)),
                    executor_.complete() ? &executor_ : nullptr);
  std::move(callback).Run(static_cast<std::uint16_t>(answer.status),
                          answer.entered, answer.samples_consumed,
                          answer.budget_gap, answer.payload);
}

}  // namespace reb

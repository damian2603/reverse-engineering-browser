// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_RENDERER_NATIVE_LIVE_WASM_AGENT_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_RENDERER_NATIVE_LIVE_WASM_AGENT_H_

#include <cstdint>
#include <vector>

#include "brave/components/reverse_engineering_browser/common/native_live_wasm.mojom.h"
#include "brave/components/reverse_engineering_browser/common/native_live_wasm_executor.h"
#include "brave/components/reverse_engineering_browser/common/native_live_wasm_registry.h"
#include "content/public/renderer/render_frame_observer.h"
#include "mojo/public/cpp/bindings/associated_receiver.h"
#include "mojo/public/cpp/bindings/pending_associated_receiver.h"

namespace reb {

// The renderer side of the live Wasm commands. Created only when the
// browser forwarded the presence switch; the socket path never reaches
// the renderer. The instance capture hook registers the attachment it
// is attached to through RegisterInstance; until it does, every command
// is refused fail-closed and nothing is read, written or entered.
class NativeLiveWasmAgent final : public content::RenderFrameObserver,
                                  public mojom::NativeLiveWasmAgent {
 public:
  static void CreateIfEnabled(content::RenderFrame* frame);
  NativeLiveWasmAgent(const NativeLiveWasmAgent&) = delete;
  NativeLiveWasmAgent& operator=(const NativeLiveWasmAgent&) = delete;
  ~NativeLiveWasmAgent() override;

  // The registry of the frame's agent, for the capture hook that owns
  // the real instance. Null when the experiment is off for this frame.
  static NativeLiveWasmRegistry* RegistryForFrame(content::RenderFrame* frame);

  // The dispatch hook's registration: it knows the frame id, instance and
  // document token of the instance it is attached to; the agent supplies
  // its document epoch. False when no agent owns the frame (experiment
  // off) -- registration then simply does not happen.
  static bool RegisterDispatchInstance(std::uint64_t frame_id,
                                       std::uint64_t instance_id,
                                       std::uint64_t document_token_high,
                                       std::uint64_t document_token_low);
  // The memory/exports/functions entry for the attached instance. The
  // caller names the instance it parsed the entry from; the entry's own
  // attachment is ignored and the agent fills the identity and its
  // document epoch, so a parsed entry can never name another document.
  // False when no agent owns the frame, as above.
  static bool RegisterInstanceEntry(std::uint64_t frame_id,
                                    std::uint64_t instance_id,
                                    std::uint64_t document_token_high,
                                    std::uint64_t document_token_low,
                                    const NativeLiveWasmEntry& entry);
  // The executor of the hook that owns the live instance: the only code
  // that may read or write its memory or enter a function. Without one
  // every action stays unavailable, entered false. An incomplete
  // executor is refused whole, never partly entered through.
  static bool RegisterInstanceExecutor(
      std::uint64_t frame_id, const NativeLiveWasmExecutor& executor);

 private:
  explicit NativeLiveWasmAgent(content::RenderFrame* frame);
  void OnDestruct() override;
  void DidCommitProvisionalLoad(ui::PageTransition transition) override;
  void Bind(mojo::PendingAssociatedReceiver<mojom::NativeLiveWasmAgent> receiver);
  void Command(std::uint16_t operation,
               std::uint64_t instance_id,
               std::uint64_t document_token_high,
               std::uint64_t document_token_low,
               std::uint64_t document_epoch,
               std::uint64_t expires_at_monotonic_us,
               const std::vector<std::uint8_t>& payload,
               CommandCallback callback) override;

  NativeLiveWasmRegistry registry_;
  NativeLiveWasmExecutor executor_;
  std::uint64_t document_epoch_ = 1;
  mojo::AssociatedReceiver<mojom::NativeLiveWasmAgent> receiver_{this};
};

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_RENDERER_NATIVE_LIVE_WASM_AGENT_H_

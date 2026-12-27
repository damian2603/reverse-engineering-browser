// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_REGISTRY_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_REGISTRY_H_

#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>

#include "native_live_wasm.h"

// The one attached live Wasm instance, protocol/live-wasm-instance-v1.md.
// The renderer agent registers the instance the dispatch hooks are attached
// to; the browser host judges every command against that registration
// before any Mojo hop. Registration is identity only: it never invents
// memories, exports or results, and until a real instance registers the
// answer stays the fail-closed unsupported/unavailable pair.
namespace reb {

struct NativeLiveWasmAttachment final {
  std::uint64_t instance_id = 0;
  std::uint64_t document_token_high = 0;
  std::uint64_t document_token_low = 0;
  std::uint64_t document_epoch = 0;
};

class NativeLiveWasmRegistry final {
 public:
  // False for a zero identity, which no list could ever name back.
  bool Register(const NativeLiveWasmAttachment& attachment) {
    if (attachment.instance_id == 0 || attachment.document_epoch == 0) {
      return false;
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    attachment_ = attachment;
    return true;
  }

  // Only the registered identity can unregister itself: a stale frame
  // tearing down must not detach its replacement.
  bool Unregister(const NativeLiveWasmAttachment& attachment) {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!attachment_.has_value() ||
        attachment_->instance_id != attachment.instance_id ||
        attachment_->document_token_high != attachment.document_token_high ||
        attachment_->document_token_low != attachment.document_token_low ||
        attachment_->document_epoch != attachment.document_epoch) {
      return false;
    }
    attachment_.reset();
    return true;
  }

  [[nodiscard]] std::optional<NativeLiveWasmAttachment> attachment() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return attachment_;
  }

  // The refusal a command earns before it may enter anything, or nullopt
  // when it names the registered attachment exactly. The document check is
  // first, as the contract orders it: a different document is
  // stale_document even when the instance also differs.
  [[nodiscard]] std::optional<NativeLiveWasmStatus> Judge(
      const NativeLiveWasmRequest& request) const {
    const std::optional<NativeLiveWasmAttachment> current = attachment();
    if (!current.has_value()) {
      return NativeLiveWasmStatus::kUnavailable;
    }
    if (request.document_token_high != current->document_token_high ||
        request.document_token_low != current->document_token_low ||
        request.document_epoch != current->document_epoch) {
      return NativeLiveWasmStatus::kStaleDocument;
    }
    if (request.instance_id != current->instance_id) {
      return NativeLiveWasmStatus::kInstanceMismatch;
    }
    return std::nullopt;
  }

 private:
  mutable std::mutex mutex_;
  std::optional<NativeLiveWasmAttachment> attachment_;
};

// The answer judged against the registry: malformed first, then the
// unsupported list / unavailable action of no attachment, then the
// identity refusals. A command that names the attachment exactly still
// needs the renderer hop to enter it; `entered_answer` is that hop's
// result, supplied by the caller, never synthesized here.
[[nodiscard]] inline NativeLiveWasmAnswer NativeLiveWasmAnswerJudged(
    const NativeLiveWasmRegistry& registry,
    const NativeLiveWasmRequest& request,
    const std::span<const std::byte> payload,
    const std::optional<NativeLiveWasmAnswer>& entered_answer) {
  NativeLiveWasmCommand command;
  if (!IsValidNativeLiveWasmRequest(request) ||
      payload.size() != request.payload_size ||
      !ParseNativeLiveWasmPayload(request.operation, payload, command)) {
    return NativeLiveWasmAnswer();
  }
  if (!registry.attachment().has_value()) {
    return NativeLiveWasmAnswerWithoutAttachment(request, payload);
  }
  if (request.operation == NativeLiveWasmOperation::kList) {
    // A registered identity without its memories/exports/functions is not
    // a ready state the backend may act on; the renderer hop supplies
    // that body, and without it the list stays unsupported.
    if (entered_answer.has_value()) {
      return *entered_answer;
    }
    NativeLiveWasmAnswer answer;
    answer.status = NativeLiveWasmStatus::kOk;
    answer.payload = NativeLiveWasmUnsupportedStateJson();
    return answer;
  }
  if (const std::optional<NativeLiveWasmStatus> refusal =
          registry.Judge(request)) {
    NativeLiveWasmAnswer answer;
    answer.status = *refusal;
    answer.payload =
        NativeLiveWasmRefusalJson(request.operation, answer.status, request);
    return answer;
  }
  if (entered_answer.has_value()) {
    return *entered_answer;
  }
  NativeLiveWasmAnswer answer;
  answer.status = NativeLiveWasmStatus::kUnavailable;
  answer.payload =
      NativeLiveWasmRefusalJson(request.operation, answer.status, request);
  return answer;
}

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_REGISTRY_H_

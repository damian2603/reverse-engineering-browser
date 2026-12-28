// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_REGISTRY_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_REGISTRY_H_

#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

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

// The memory/exports/functions entry the capture hook registers for the
// attached instance. Descriptor only: no memory bytes, no callable, so
// registering it can never invent a read or a result. Bounds are the
// contract schema's (16 memories, 64 functions, 1 MiB per memory).
struct NativeLiveWasmMemoryEntry final {
  std::string name;
  std::uint64_t byte_length = 0;
  bool shared = false;
};
struct NativeLiveWasmExportEntry final {
  std::string name;
  bool is_memory = false;
  std::vector<std::uint8_t> params;
  std::vector<std::uint8_t> results;
};
struct NativeLiveWasmFunctionEntry final {
  std::uint32_t index = 0;
  std::vector<std::uint8_t> params;
  std::vector<std::uint8_t> results;
  std::optional<std::string> export_name;
};
struct NativeLiveWasmEntry final {
  NativeLiveWasmAttachment attachment;
  std::vector<NativeLiveWasmMemoryEntry> memories;
  std::vector<NativeLiveWasmExportEntry> exports;
  std::vector<NativeLiveWasmFunctionEntry> functions;
  std::uint64_t dispatch_samples_used = 0;
  std::uint64_t dispatch_gaps = 0;
};

[[nodiscard]] inline bool IsValidNativeLiveWasmEntry(
    const NativeLiveWasmEntry& entry) {
  if (entry.attachment.instance_id == 0 ||
      entry.attachment.document_epoch == 0 || entry.memories.size() > 16 ||
      entry.functions.size() > 64 || entry.exports.size() > 128) {
    return false;
  }
  const auto name_ok = [](const std::string& name) {
    return !name.empty() && name.size() <= kNativeLiveWasmNameLimit &&
           native_live_wasm_detail::IsUtf8(name);
  };
  const auto types_ok = [](const std::vector<std::uint8_t>& types) {
    if (types.size() > kNativeLiveWasmArgumentLimit) return false;
    for (const std::uint8_t type : types) {
      if (type < 1 || type > 4) return false;
    }
    return true;
  };
  for (std::size_t i = 0; i < entry.memories.size(); ++i) {
    const auto& memory = entry.memories[i];
    if (!name_ok(memory.name) || memory.byte_length > 1048576) return false;
    for (std::size_t j = 0; j < i; ++j) {
      if (entry.memories[j].name == memory.name) return false;
    }
  }
  for (std::size_t i = 0; i < entry.exports.size(); ++i) {
    const auto& exp = entry.exports[i];
    if (!name_ok(exp.name) || !types_ok(exp.params) ||
        !types_ok(exp.results) ||
        (exp.is_memory && (!exp.params.empty() || !exp.results.empty()))) {
      return false;
    }
    for (std::size_t j = 0; j < i; ++j) {
      if (entry.exports[j].name == exp.name) return false;
    }
  }
  for (std::size_t i = 0; i < entry.functions.size(); ++i) {
    const auto& function = entry.functions[i];
    if (function.index > 16777215 || !types_ok(function.params) ||
        !types_ok(function.results) ||
        (function.export_name.has_value() &&
         !name_ok(*function.export_name))) {
      return false;
    }
    for (std::size_t j = 0; j < i; ++j) {
      if (entry.functions[j].index == function.index) return false;
    }
  }
  return true;
}

namespace native_live_wasm_detail {
inline void AppendJsonString(std::string& out, const std::string& value) {
  out += '"';
  for (const unsigned char c : value) {
    if (c == '"' || c == '\\') { out += '\\'; out += static_cast<char>(c); }
    else if (c < 0x20) { out += "\\u00"; constexpr std::string_view kHex = "0123456789abcdef";
      out += kHex.at(c >> 4); out += kHex.at(c & 15); }
    else out += static_cast<char>(c);
  }
  out += '"';
}
inline void AppendTypes(std::string& out,
                        const std::vector<std::uint8_t>& types) {
  static constexpr std::array<const char*, 5> kNames = {"", "i32", "i64", "f32", "f64"};
  out += '[';
  for (std::size_t i = 0; i < types.size(); ++i) {
    if (i) out += ',';
    AppendJsonString(out, kNames.at(types.at(i)));
  }
  out += ']';
}
}  // namespace native_live_wasm_detail

// The ready state for a registered entry, in the contract peer's shape.
[[nodiscard]] inline std::string NativeLiveWasmReadyStateJson(
    const NativeLiveWasmEntry& entry) {
  using namespace native_live_wasm_detail;
  std::string out = "{\"protocol_version\":1,\"availability\":\"ready\","
                    "\"reason\":null,\"budget\":";
  out += std::to_string(kNativeLiveWasmDispatchBudget);
  out += ",\"dispatch_samples_used\":";
  out += std::to_string(entry.dispatch_samples_used);
  out += ",\"dispatch_gaps\":";
  out += std::to_string(entry.dispatch_gaps);
  out += ",\"observations_truncated\":false,\"observations\":[],"
         "\"attachments\":[{\"instance_id\":\"";
  out += std::to_string(entry.attachment.instance_id);
  out += "\",\"document_token_high\":\"";
  out += std::to_string(entry.attachment.document_token_high);
  out += "\",\"document_token_low\":\"";
  out += std::to_string(entry.attachment.document_token_low);
  out += "\",\"document_epoch\":\"";
  out += std::to_string(entry.attachment.document_epoch);
  out += "\",\"memories\":[";
  for (std::size_t i = 0; i < entry.memories.size(); ++i) {
    if (i) out += ',';
    out += "{\"name\":";
    AppendJsonString(out, entry.memories[i].name);
    out += ",\"byte_length\":";
    out += std::to_string(entry.memories[i].byte_length);
    out += ",\"shared\":";
    out += entry.memories[i].shared ? "true" : "false";
    out += '}';
  }
  out += "],\"exports\":[";
  for (std::size_t i = 0; i < entry.exports.size(); ++i) {
    if (i) out += ',';
    out += "{\"name\":";
    AppendJsonString(out, entry.exports[i].name);
    out += ",\"kind\":";
    AppendJsonString(out, entry.exports[i].is_memory ? "memory" : "function");
    out += ",\"params\":";
    AppendTypes(out, entry.exports[i].params);
    out += ",\"results\":";
    AppendTypes(out, entry.exports[i].results);
    out += '}';
  }
  out += "],\"functions\":[";
  for (std::size_t i = 0; i < entry.functions.size(); ++i) {
    if (i) out += ',';
    out += "{\"index\":";
    out += std::to_string(entry.functions[i].index);
    out += ",\"params\":";
    AppendTypes(out, entry.functions[i].params);
    out += ",\"results\":";
    AppendTypes(out, entry.functions[i].results);
    out += ",\"export\":";
    if (entry.functions[i].export_name.has_value()) {
      AppendJsonString(out, *entry.functions[i].export_name);
    } else {
      out += "null";
    }
    out += '}';
  }
  out += "]}]}";
  return out;
}

class NativeLiveWasmRegistry final {
 public:
  NativeLiveWasmRegistry();
  ~NativeLiveWasmRegistry();

  // False for a zero identity, which no list could ever name back.
  bool Register(const NativeLiveWasmAttachment& attachment) {
    if (attachment.instance_id == 0 || attachment.document_epoch == 0) {
      return false;
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    if (!attachment_.has_value() ||
        attachment_->instance_id != attachment.instance_id ||
        attachment_->document_token_high != attachment.document_token_high ||
        attachment_->document_token_low != attachment.document_token_low ||
        attachment_->document_epoch != attachment.document_epoch) {
      entry_.reset();
    }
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
    entry_.reset();
    return true;
  }

  // Registers the descriptor for the attached instance. An invalid entry
  // changes nothing: the previous state keeps answering fail-closed.
  bool RegisterEntry(const NativeLiveWasmEntry& entry) {
    if (!IsValidNativeLiveWasmEntry(entry)) {
      return false;
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    attachment_ = entry.attachment;
    entry_ = entry;
    return true;
  }

  [[nodiscard]] std::optional<NativeLiveWasmEntry> entry() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return entry_;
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
  std::optional<NativeLiveWasmEntry> entry_;
};

inline NativeLiveWasmRegistry::NativeLiveWasmRegistry() = default;
inline NativeLiveWasmRegistry::~NativeLiveWasmRegistry() = default;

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
    // a ready state the backend may act on; without the entry the list
    // stays unsupported, with it the entry is the ready state.
    if (entered_answer.has_value()) {
      return *entered_answer;
    }
    if (const std::optional<NativeLiveWasmEntry> entry = registry.entry()) {
      NativeLiveWasmAnswer answer;
      answer.status = NativeLiveWasmStatus::kOk;
      answer.payload = NativeLiveWasmReadyStateJson(*entry);
      return answer;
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
  // The entry judges what it can without entering: unknown names and
  // signature mismatches are refused exactly; anything it knows still
  // needs the real instance, so it stays unavailable, entered false.
  NativeLiveWasmAnswer answer;
  answer.status = NativeLiveWasmStatus::kUnavailable;
  if (const std::optional<NativeLiveWasmEntry> entry = registry.entry()) {
    const auto signature_ok = [&command](const std::vector<std::uint8_t>& params) {
      if (params.size() != command.arguments.size()) return false;
      for (std::size_t i = 0; i < params.size(); ++i) {
        if (params[i] != command.arguments[i].type) return false;
      }
      return true;
    };
    if (request.operation == NativeLiveWasmOperation::kReadMemory ||
        request.operation == NativeLiveWasmOperation::kWriteMemory) {
      bool found = false;
      for (const auto& memory : entry->memories) {
        if (memory.name == command.name) {
          found = true;
          if (memory.shared ||
              static_cast<std::uint64_t>(command.offset) + command.length >
                  memory.byte_length) {
            answer.status = NativeLiveWasmStatus::kOutOfBounds;
          }
        }
      }
      if (!found) answer.status = NativeLiveWasmStatus::kUnknownMemory;
    } else if (request.operation == NativeLiveWasmOperation::kCallExport) {
      bool found = false;
      for (const auto& exp : entry->exports) {
        if (exp.name == command.name && !exp.is_memory) {
          found = true;
          if (!signature_ok(exp.params)) {
            answer.status = NativeLiveWasmStatus::kSignatureMismatch;
          }
        }
      }
      if (!found) answer.status = NativeLiveWasmStatus::kUnknownExport;
    } else if (request.operation == NativeLiveWasmOperation::kCallFunction) {
      bool found = false;
      for (const auto& function : entry->functions) {
        if (function.index == command.function_index) {
          found = true;
          if (!signature_ok(function.params)) {
            answer.status = NativeLiveWasmStatus::kSignatureMismatch;
          }
        }
      }
      if (!found) answer.status = NativeLiveWasmStatus::kUnknownFunction;
    }
  }
  answer.payload =
      NativeLiveWasmRefusalJson(request.operation, answer.status, request);
  return answer;
}

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_REGISTRY_H_

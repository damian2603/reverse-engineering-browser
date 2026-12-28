// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_EXECUTOR_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_EXECUTOR_H_

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "native_live_wasm_access.h"
#include "native_live_wasm_registry.h"

// Actual entry into the attached instance, protocol/live-wasm-instance-v1.md.
// The capture hook that owns the live instance registers an executor: the
// only code that may read or write its memory or enter a function. This
// header judges everything again at entry time -- identity against the
// registry, the named target and signature against the entry, and the
// slice against the memory's live byte length, which may have grown or
// shrunk since the entry was parsed -- and only then calls the executor.
// No executor, a refused plan, or an executor that declines is the same
// fail-closed unavailable/unsupported answer as before: entered stays
// false and no byte or result is invented. A write is read back through
// the executor, so the answer names what the memory holds, not what was
// asked. A call reports entered only when the executor says the function
// was entered; a trap is entered with no result.
namespace reb {

struct NativeLiveWasmCallOutcome final {
  // False: the executor declined before entry (import, non-executable,
  // instance gone). The answer is unsupported, entered false.
  bool entered = false;
  bool trapped = false;
  bool did_not_return = false;
  std::vector<NativeLiveWasmCommand::Argument> results;
  std::uint8_t samples_consumed = 0;
  bool budget_gap = false;
};

struct NativeLiveWasmExecutor final {
  // The memory's live byte length, or nullopt when the instance or the
  // named memory is no longer there.
  std::function<std::optional<std::uint64_t>(const std::string& name)>
      live_byte_length;
  // Exactly `length` bytes at `offset`, or nullopt when they cannot be
  // read whole. Never a clipped slice.
  std::function<std::optional<std::vector<std::uint8_t>>(
      const std::string& name, std::uint64_t offset, std::uint32_t length)>
      read_memory;
  // True only when every byte was written.
  std::function<bool(const std::string& name, std::uint64_t offset,
                     const std::vector<std::uint8_t>& bytes)>
      write_memory;
  std::function<NativeLiveWasmCallOutcome(
      std::uint32_t function_index,
      const std::vector<NativeLiveWasmCommand::Argument>& arguments)>
      call_function;

  [[nodiscard]] bool complete() const {
    return live_byte_length && read_memory && write_memory && call_function;
  }
};

namespace native_live_wasm_executor_detail {
inline NativeLiveWasmAnswer Refuse(const NativeLiveWasmRequest& request,
                                   const NativeLiveWasmStatus status) {
  NativeLiveWasmAnswer answer;
  answer.status = status;
  answer.payload =
      NativeLiveWasmRefusalJson(request.operation, status, request);
  return answer;
}
inline std::string MemoryJson(const std::string& name,
                              const std::uint64_t offset,
                              const std::vector<std::uint8_t>& bytes,
                              const std::uint64_t byte_length) {
  std::string out = "{\"name\":";
  native_live_wasm_detail::AppendJsonString(out, name);
  out += ",\"offset\":" + std::to_string(offset);
  out += ",\"length\":" + std::to_string(bytes.size());
  out += ",\"byte_length\":" + std::to_string(byte_length);
  out += ",\"shared\":false,\"bytes\":[";
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    if (i) out += ',';
    out += std::to_string(bytes[i]);
  }
  out += "]}";
  return out;
}
inline std::string ResultJson(
    const NativeLiveWasmRequest& request,
    const NativeLiveWasmStatus status,
    const bool entered,
    const std::uint8_t samples_consumed,
    const bool budget_gap,
    const std::string& memory,
    const std::string& results,
    const std::optional<std::string>& export_name,
    const std::optional<std::uint32_t>& function_index) {
  std::string body = "{\"protocol_version\":1,\"action\":\"";
  body += NativeLiveWasmActionName(request.operation);
  body += "\",\"status\":\"";
  body += NativeLiveWasmStatusName(status);
  body += "\",\"entered\":";
  body += entered ? "true" : "false";
  body += ",\"instance_id\":\"" + std::to_string(request.instance_id);
  body += "\",\"document_token_high\":\"" +
          std::to_string(request.document_token_high);
  body += "\",\"document_token_low\":\"" +
          std::to_string(request.document_token_low);
  body += "\",\"document_epoch\":\"" + std::to_string(request.document_epoch);
  body += "\",\"samples_consumed\":" + std::to_string(samples_consumed);
  body += ",\"sample_indexes\":[],\"budget_gap\":";
  body += budget_gap ? "true" : "false";
  body += ",\"memory\":" + memory;
  body += ",\"results\":" + results;
  body += ",\"export\":";
  if (export_name.has_value()) {
    native_live_wasm_detail::AppendJsonString(body, *export_name);
  } else {
    body += "null";
  }
  body += ",\"function_index\":";
  body += function_index.has_value() ? std::to_string(*function_index)
                                     : "null";
  body += '}';
  return body;
}
}  // namespace native_live_wasm_executor_detail

// Execute one action against the registered entry through `executor`.
// A list is not executed here; the registry answers it. Every refusal
// keeps contract order: malformed, no attachment, identity, unknown
// target, shared memory unsupported, bounds against the live length,
// signature -- and only a judged-ok plan reaches the executor.
[[nodiscard]] inline NativeLiveWasmAnswer ExecuteNativeLiveWasm(
    const NativeLiveWasmRegistry& registry,
    const NativeLiveWasmRequest& request,
    const std::span<const std::byte> payload,
    const NativeLiveWasmExecutor* executor) {
  using namespace native_live_wasm_executor_detail;
  NativeLiveWasmCommand command;
  if (!IsValidNativeLiveWasmRequest(request) ||
      payload.size() != request.payload_size ||
      !ParseNativeLiveWasmPayload(request.operation, payload, command)) {
    return NativeLiveWasmAnswer();
  }
  if (request.operation == NativeLiveWasmOperation::kList ||
      !registry.attachment().has_value()) {
    return NativeLiveWasmAnswerJudged(registry, request, payload,
                                      std::nullopt);
  }
  if (const std::optional<NativeLiveWasmStatus> refusal =
          registry.Judge(request)) {
    return Refuse(request, *refusal);
  }
  const std::optional<NativeLiveWasmEntry> entry = registry.entry();
  if (!entry.has_value() || executor == nullptr || !executor->complete()) {
    return Refuse(request, NativeLiveWasmStatus::kUnavailable);
  }
  const NativeLiveWasmAccessPlan plan =
      PlanNativeLiveWasmAccess(*entry, request.operation, command);
  if (!plan.ok()) {
    return Refuse(request, plan.status);
  }

  NativeLiveWasmAnswer answer;
  if (request.operation == NativeLiveWasmOperation::kReadMemory ||
      request.operation == NativeLiveWasmOperation::kWriteMemory) {
    // Shared memories are not sliced, as the contract peer refuses them.
    if (plan.shared_memory) {
      return Refuse(request, NativeLiveWasmStatus::kUnsupported);
    }
    const std::optional<std::uint64_t> live =
        executor->live_byte_length(command.name);
    if (!live.has_value()) {
      return Refuse(request, NativeLiveWasmStatus::kUnavailable);
    }
    if (plan.offset > *live || plan.length > *live - plan.offset) {
      return Refuse(request, NativeLiveWasmStatus::kOutOfBounds);
    }
    if (request.operation == NativeLiveWasmOperation::kWriteMemory &&
        !executor->write_memory(command.name, plan.offset, command.bytes)) {
      return Refuse(request, NativeLiveWasmStatus::kUnavailable);
    }
    // A write's bytes are read back from the memory, never echoed.
    const std::optional<std::vector<std::uint8_t>> bytes =
        executor->read_memory(command.name, plan.offset, plan.length);
    if (!bytes.has_value() || bytes->size() != plan.length) {
      return Refuse(request, NativeLiveWasmStatus::kUnavailable);
    }
    answer.status = NativeLiveWasmStatus::kOk;
    answer.payload = ResultJson(
        request, answer.status, false, 0, false,
        MemoryJson(command.name, plan.offset, *bytes, *live), "null",
        std::nullopt, std::nullopt);
    return answer;
  }

  const NativeLiveWasmCallOutcome outcome =
      executor->call_function(plan.function_index, command.arguments);
  if (!outcome.entered) {
    return Refuse(request, NativeLiveWasmStatus::kUnsupported);
  }
  answer.entered = true;
  answer.samples_consumed = outcome.samples_consumed;
  answer.budget_gap = outcome.budget_gap;
  std::string results = "null";
  if (outcome.trapped) {
    answer.status = NativeLiveWasmStatus::kTrap;
  } else if (outcome.did_not_return) {
    answer.status = NativeLiveWasmStatus::kDidNotReturn;
  } else if (outcome.results.size() != plan.result_types.size()) {
    // Entered, but the outcome does not match the judged signature: say
    // so rather than report results the entry never promised.
    answer.status = NativeLiveWasmStatus::kUnavailable;
  } else {
    answer.status = NativeLiveWasmStatus::kOk;
    results = "[";
    static constexpr std::array<const char*, 5> kNames = {"", "i32", "i64", "f32", "f64"};
    for (std::size_t i = 0; i < outcome.results.size(); ++i) {
      if (i) results += ',';
      results += "{\"type\":\"";
      results += kNames.at(plan.result_types.at(i));
      results += "\",\"bits\":\"" +
                 std::to_string(outcome.results[i].bits) + "\"}";
    }
    results += ']';
  }
  answer.payload = ResultJson(
      request, answer.status, true, answer.samples_consumed,
      answer.budget_gap, "null", results,
      request.operation == NativeLiveWasmOperation::kCallExport
          ? std::optional<std::string>(command.name)
          : std::nullopt,
      plan.function_index);
  return answer;
}

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_EXECUTOR_H_

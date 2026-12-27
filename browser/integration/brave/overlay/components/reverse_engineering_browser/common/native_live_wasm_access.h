// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_ACCESS_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_ACCESS_H_

#include <cstdint>
#include <optional>

#include "native_live_wasm_registry.h"

// The judged plan for one read/write/call against a registered entry,
// protocol/live-wasm-instance-v1.md. Planning is pure: it names the exact
// memory range or function and argument types the agent may enter, or the
// refusal status, and it executes nothing. The agent must re-judge at
// entry time against the live instance (memory may have grown or the
// document moved) and stays fail-closed until that entry exists; a plan
// alone never authorizes inventing bytes or results.
namespace reb {

struct NativeLiveWasmAccessPlan final {
  NativeLiveWasmStatus status = NativeLiveWasmStatus::kUnavailable;
  // Memory range, for read/write plans that judged ok.
  std::uint64_t offset = 0;
  std::uint32_t length = 0;
  bool shared_memory = false;
  // Function index and result types, for call plans that judged ok.
  std::uint32_t function_index = 0;
  std::vector<std::uint8_t> result_types;
  [[nodiscard]] bool ok() const { return status == NativeLiveWasmStatus::kOk; }
};

namespace native_live_wasm_access_detail {
inline NativeLiveWasmAccessPlan Refuse(const NativeLiveWasmStatus status) {
  NativeLiveWasmAccessPlan plan;
  plan.status = status;
  return plan;
}
inline bool ArgumentsMatch(
    const std::vector<std::uint8_t>& params,
    const std::vector<NativeLiveWasmCommand::Argument>& arguments) {
  if (params.size() != arguments.size()) return false;
  for (std::size_t i = 0; i < params.size(); ++i) {
    if (arguments[i].type != params[i]) return false;
    // Narrow types carry no bits past their width; a wider pattern is a
    // signature mismatch, never truncated into the call.
    if ((params[i] == 1 || params[i] == 3) &&
        arguments[i].bits > 0xffffffffULL) {
      return false;
    }
  }
  return true;
}
}  // namespace native_live_wasm_access_detail

// Judge one command against the entry. Identity (stale document,
// instance mismatch) is the registry's earlier judgement; this judges
// only the named target, range and signature, in contract order:
// unknown target before bounds/signature.
[[nodiscard]] inline NativeLiveWasmAccessPlan PlanNativeLiveWasmAccess(
    const NativeLiveWasmEntry& entry,
    const NativeLiveWasmOperation operation,
    const NativeLiveWasmCommand& command) {
  using namespace native_live_wasm_access_detail;
  if (!IsValidNativeLiveWasmEntry(entry)) {
    return Refuse(NativeLiveWasmStatus::kUnavailable);
  }
  switch (operation) {
    case NativeLiveWasmOperation::kReadMemory:
    case NativeLiveWasmOperation::kWriteMemory: {
      const NativeLiveWasmMemoryEntry* memory = nullptr;
      for (const auto& candidate : entry.memories) {
        if (candidate.name == command.name) memory = &candidate;
      }
      if (memory == nullptr) {
        return Refuse(NativeLiveWasmStatus::kUnknownMemory);
      }
      const std::uint64_t length =
          operation == NativeLiveWasmOperation::kReadMemory
              ? command.length
              : command.bytes.size();
      if (length == 0 || length > kNativeLiveWasmMemorySliceLimit ||
          command.offset > memory->byte_length ||
          length > memory->byte_length - command.offset) {
        return Refuse(NativeLiveWasmStatus::kOutOfBounds);
      }
      NativeLiveWasmAccessPlan plan;
      plan.status = NativeLiveWasmStatus::kOk;
      plan.offset = command.offset;
      plan.length = static_cast<std::uint32_t>(length);
      plan.shared_memory = memory->shared;
      return plan;
    }
    case NativeLiveWasmOperation::kCallExport: {
      for (const auto& exp : entry.exports) {
        if (exp.name != command.name) continue;
        if (exp.is_memory ||
            !ArgumentsMatch(exp.params, command.arguments)) {
          return Refuse(NativeLiveWasmStatus::kSignatureMismatch);
        }
        NativeLiveWasmAccessPlan plan;
        plan.status = NativeLiveWasmStatus::kOk;
        plan.result_types = exp.results;
        // The export's function index, when the entry lists it.
        for (const auto& function : entry.functions) {
          if (function.export_name.has_value() &&
              *function.export_name == exp.name) {
            plan.function_index = function.index;
          }
        }
        return plan;
      }
      return Refuse(NativeLiveWasmStatus::kUnknownExport);
    }
    case NativeLiveWasmOperation::kCallFunction: {
      for (const auto& function : entry.functions) {
        if (function.index != command.function_index) continue;
        if (!ArgumentsMatch(function.params, command.arguments)) {
          return Refuse(NativeLiveWasmStatus::kSignatureMismatch);
        }
        NativeLiveWasmAccessPlan plan;
        plan.status = NativeLiveWasmStatus::kOk;
        plan.function_index = function.index;
        plan.result_types = function.results;
        return plan;
      }
      return Refuse(NativeLiveWasmStatus::kUnknownFunction);
    }
    default:
      return Refuse(NativeLiveWasmStatus::kUnavailable);
  }
}

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_ACCESS_H_

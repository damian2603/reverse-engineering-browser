// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

// Wire records of the live Wasm instance commands,
// protocol/live-wasm-instance-v1.md. Same-machine, little-endian, no pointers
// and no allocation from an unchecked peer length. The backend client
// (apps/origin-trace-backend/src/live_wasm/client.rs) writes these bytes and
// its peer (live_wasm/peer.rs) is the contract implementation the backend
// tests drive; this header is the browser side of the same framing, and
// tests/live_wasm_wire_test.cpp compiles it on the host and checks every rule
// below against the layouts those two write by hand.
namespace reb {

// The experiment. Its value is the command socket path the browser creates,
// the same path the backend is given with --live-wasm-socket. Without it no
// host, socket or renderer agent exists.
inline constexpr char kNativeLiveWasmSwitch[] = "reb-live-wasm";

inline constexpr std::uint32_t kNativeLiveWasmMagic = 0x31574c52;
inline constexpr std::uint16_t kNativeLiveWasmVersion = 1;
// The largest request payload either side accepts. A write carries at most a
// 4096-byte slice plus its name and bounds, so this is headroom, not a slice
// size; the slice bound below is the contract's.
inline constexpr std::uint32_t kNativeLiveWasmPayloadLimit = 8192;
inline constexpr std::uint32_t kNativeLiveWasmNameLimit = 64;
inline constexpr std::uint32_t kNativeLiveWasmArgumentLimit = 16;
inline constexpr std::uint32_t kNativeLiveWasmMemorySliceLimit = 4096;
// The backend gives up on a reply two seconds after connecting, so the host
// stamps that deadline when a connection is accepted and never answers a
// command whose client has already reported the outcome unknown.
inline constexpr int kNativeLiveWasmReplyMs = 2000;
// Full dispatch samples per one-second window and per function, the budget a
// ready attachment reports. They match kNativeWasmDispatchSampleBudget and
// the browser's default samples_per_function; page script and a live call
// share the one counter.
inline constexpr std::uint32_t kNativeLiveWasmDispatchBudget = 1024;
inline constexpr std::uint32_t kNativeLiveWasmSamplesPerFunction = 64;

enum class NativeLiveWasmOperation : std::uint16_t {
  kList = 1,
  kReadMemory = 2,
  kWriteMemory = 3,
  kCallExport = 4,
  kCallFunction = 5,
  // The last code the socket accepts. The backend never sends anything past
  // it, and the browser refuses a frame that does.
  kMaximum = kCallFunction,
};

// The status codes of the reply header, in the backend's numbering. The JSON
// body repeats the name, and the backend refuses a reply whose header and
// body disagree.
enum class NativeLiveWasmStatus : std::uint16_t {
  kOk = 0,
  kMalformed = 1,
  kStaleDocument = 2,
  kInstanceMismatch = 3,
  kUnknownExport = 4,
  kUnknownMemory = 5,
  kUnknownFunction = 6,
  kSignatureMismatch = 7,
  kTrap = 8,
  kDidNotReturn = 9,
  kOutOfBounds = 10,
  kUnavailable = 11,
  kUnsupported = 12,
};

[[nodiscard]] constexpr const char* NativeLiveWasmStatusName(
    const NativeLiveWasmStatus status) noexcept {
  switch (status) {
    case NativeLiveWasmStatus::kOk:
      return "ok";
    case NativeLiveWasmStatus::kMalformed:
      return "malformed";
    case NativeLiveWasmStatus::kStaleDocument:
      return "stale_document";
    case NativeLiveWasmStatus::kInstanceMismatch:
      return "instance_mismatch";
    case NativeLiveWasmStatus::kUnknownExport:
      return "unknown_export";
    case NativeLiveWasmStatus::kUnknownMemory:
      return "unknown_memory";
    case NativeLiveWasmStatus::kUnknownFunction:
      return "unknown_function";
    case NativeLiveWasmStatus::kSignatureMismatch:
      return "signature_mismatch";
    case NativeLiveWasmStatus::kTrap:
      return "trap";
    case NativeLiveWasmStatus::kDidNotReturn:
      return "did_not_return";
    case NativeLiveWasmStatus::kOutOfBounds:
      return "out_of_bounds";
    case NativeLiveWasmStatus::kUnavailable:
      return "unavailable";
    case NativeLiveWasmStatus::kUnsupported:
      return "unsupported";
  }
  return "malformed";
}

// The action name this contract gives an operation code. A list has none: its
// reply is the state, not a result. Every action reply names its action,
// including a refusal, so the backend never has to report an outcome it was
// not told.
[[nodiscard]] constexpr const char* NativeLiveWasmActionName(
    const NativeLiveWasmOperation operation) noexcept {
  switch (operation) {
    case NativeLiveWasmOperation::kReadMemory:
      return "read_memory";
    case NativeLiveWasmOperation::kWriteMemory:
      return "write_memory";
    case NativeLiveWasmOperation::kCallExport:
      return "call_export";
    case NativeLiveWasmOperation::kCallFunction:
      return "call_function";
    default:
      return "";
  }
}

struct NativeLiveWasmRequest final {
  std::uint32_t magic = kNativeLiveWasmMagic;
  std::uint16_t version = kNativeLiveWasmVersion;
  NativeLiveWasmOperation operation = NativeLiveWasmOperation::kList;
  std::uint64_t request_id = 0;
  // The attachment a command names, copied from the state a list returned.
  // A list names none of it: all four are zero there.
  std::uint64_t instance_id = 0;
  std::uint64_t document_token_high = 0;
  std::uint64_t document_token_low = 0;
  std::uint64_t document_epoch = 0;
  std::uint32_t payload_size = 0;
  std::uint32_t reserved = 0;
};
static_assert(sizeof(NativeLiveWasmRequest) == 56);
static_assert(std::is_trivially_copyable_v<NativeLiveWasmRequest>);
static_assert(std::has_unique_object_representations_v<NativeLiveWasmRequest>);
static_assert(offsetof(NativeLiveWasmRequest, request_id) == 8);
static_assert(offsetof(NativeLiveWasmRequest, instance_id) == 16);
static_assert(offsetof(NativeLiveWasmRequest, document_token_high) == 24);
static_assert(offsetof(NativeLiveWasmRequest, document_token_low) == 32);
static_assert(offsetof(NativeLiveWasmRequest, document_epoch) == 40);
static_assert(offsetof(NativeLiveWasmRequest, payload_size) == 48);

// Bit 0 of the reply flags: this command met a spent dispatch budget, so a
// sample it would have recorded is a gap instead.
inline constexpr std::uint16_t kNativeLiveWasmBudgetGap = 1;

struct NativeLiveWasmReply final {
  std::uint32_t magic = kNativeLiveWasmMagic;
  std::uint16_t version = kNativeLiveWasmVersion;
  NativeLiveWasmStatus status = NativeLiveWasmStatus::kOk;
  std::uint64_t request_id = 0;
  // Whether a function was entered, and how many dispatch samples the command
  // consumed. A refusal and a memory slice enter nothing and consume none.
  std::uint8_t entered = 0;
  std::uint8_t samples_consumed = 0;
  std::uint16_t flags = 0;
  std::uint32_t payload_size = 0;
  std::uint32_t reserved0 = 0;
  std::uint32_t reserved1 = 0;
};
static_assert(sizeof(NativeLiveWasmReply) == 32);
static_assert(std::is_trivially_copyable_v<NativeLiveWasmReply>);
static_assert(std::has_unique_object_representations_v<NativeLiveWasmReply>);
static_assert(offsetof(NativeLiveWasmReply, request_id) == 8);
static_assert(offsetof(NativeLiveWasmReply, entered) == 16);
static_assert(offsetof(NativeLiveWasmReply, samples_consumed) == 17);
static_assert(offsetof(NativeLiveWasmReply, flags) == 18);
static_assert(offsetof(NativeLiveWasmReply, payload_size) == 20);

// The framing gate, judged before payload_size is trusted for a read. A list
// names no attachment and carries no payload. An action names one: instance
// and epoch are nonzero in every state a list can return, so a zero there is
// a frame no backend wrote, refused as malformed rather than echoed into a
// result the backend's own schema would reject.
[[nodiscard]] constexpr bool IsValidNativeLiveWasmRequest(
    const NativeLiveWasmRequest& request) noexcept {
  if (request.magic != kNativeLiveWasmMagic || request.version != kNativeLiveWasmVersion ||
      request.request_id == 0 || request.reserved != 0 ||
      static_cast<std::uint16_t>(request.operation) < 1 ||
      request.operation > NativeLiveWasmOperation::kMaximum ||
      request.payload_size > kNativeLiveWasmPayloadLimit) {
    return false;
  }
  if (request.operation == NativeLiveWasmOperation::kList) {
    return request.instance_id == 0 && request.document_token_high == 0 &&
           request.document_token_low == 0 && request.document_epoch == 0 &&
           request.payload_size == 0;
  }
  return request.instance_id != 0 && request.document_epoch != 0;
}

// One parsed command payload. Only the fields its operation carries are set.
struct NativeLiveWasmCommand final {
  // The memory or export name, UTF-8, 1 to kNativeLiveWasmNameLimit bytes.
  std::string name;
  std::uint32_t offset = 0;
  std::uint32_t length = 0;
  std::uint32_t function_index = 0;
  std::vector<std::uint8_t> bytes;
  struct Argument final {
    // 1 i32, 2 i64, 3 f32, 4 f64: the tags the backend writes.
    std::uint8_t type = 0;
    // The unsigned bit pattern, so i32 -1 is 4294967295.
    std::uint64_t bits = 0;
  };
  std::vector<Argument> arguments;
};

namespace native_live_wasm_detail {

[[nodiscard]] inline bool TakeU16(std::span<const std::byte>& payload,
                                  std::uint16_t& value) noexcept {
  if (payload.size() < 2) {
    return false;
  }
  value = static_cast<std::uint16_t>(std::to_integer<unsigned>(payload[0]) |
                                     (std::to_integer<unsigned>(payload[1]) << 8));
  payload = payload.subspan(2);
  return true;
}

[[nodiscard]] inline bool TakeU32(std::span<const std::byte>& payload,
                                  std::uint32_t& value) noexcept {
  if (payload.size() < 4) {
    return false;
  }
  value = 0;
  for (int index = 3; index >= 0; --index) {
    value = (value << 8) | std::to_integer<std::uint32_t>(payload[static_cast<std::size_t>(index)]);
  }
  payload = payload.subspan(4);
  return true;
}

// Strict UTF-8, the way the backend peer's from_utf8 judges a name: no
// overlong forms, no surrogates, nothing past U+10FFFF. A name that is not
// text names no export or memory this contract can report back.
[[nodiscard]] inline bool IsUtf8(const std::string_view text) noexcept {
  std::size_t index = 0;
  while (index < text.size()) {
    const auto lead = static_cast<unsigned char>(text[index]);
    if (lead < 0x80) {
      ++index;
      continue;
    }
    std::size_t extra = 0;
    std::uint32_t code = 0;
    std::uint32_t floor = 0;
    if (lead >= 0xc2 && lead <= 0xdf) {
      extra = 1;
      code = lead & 0x1f;
      floor = 0x80;
    } else if (lead >= 0xe0 && lead <= 0xef) {
      extra = 2;
      code = lead & 0x0f;
      floor = 0x800;
    } else if (lead >= 0xf0 && lead <= 0xf4) {
      extra = 3;
      code = lead & 0x07;
      floor = 0x10000;
    } else {
      return false;
    }
    if (index + extra >= text.size()) {
      return false;
    }
    for (std::size_t step = 1; step <= extra; ++step) {
      const auto next = static_cast<unsigned char>(text[index + step]);
      if ((next & 0xc0) != 0x80) {
        return false;
      }
      code = (code << 6) | (next & 0x3f);
    }
    if (code < floor || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
      return false;
    }
    index += extra + 1;
  }
  return true;
}

[[nodiscard]] inline bool TakeName(std::span<const std::byte>& payload, std::string& name) {
  std::uint16_t length = 0;
  if (!TakeU16(payload, length) || length == 0 || length > kNativeLiveWasmNameLimit ||
      payload.size() < length) {
    return false;
  }
  name.assign(reinterpret_cast<const char*>(payload.data()), length);
  payload = payload.subspan(length);
  return IsUtf8(name);
}

[[nodiscard]] inline bool TakeArguments(std::span<const std::byte>& payload,
                                        std::vector<NativeLiveWasmCommand::Argument>& arguments) {
  std::uint16_t count = 0;
  std::uint16_t reserved = 0;
  if (!TakeU16(payload, count) || !TakeU16(payload, reserved) || reserved != 0 ||
      count > kNativeLiveWasmArgumentLimit) {
    return false;
  }
  arguments.clear();
  arguments.reserve(count);
  for (std::uint16_t index = 0; index < count; ++index) {
    if (payload.size() < 9) {
      return false;
    }
    NativeLiveWasmCommand::Argument argument;
    argument.type = std::to_integer<std::uint8_t>(payload[0]);
    argument.bits = 0;
    for (int byte = 8; byte >= 1; --byte) {
      argument.bits = (argument.bits << 8) |
                      std::to_integer<std::uint64_t>(payload[static_cast<std::size_t>(byte)]);
    }
    payload = payload.subspan(9);
    // An i32 or f32 value that does not fit in 32 bits is refused before a
    // function is entered, never truncated into one that fits.
    if (argument.type < 1 || argument.type > 4 ||
        ((argument.type == 1 || argument.type == 3) && argument.bits > 0xffffffffULL)) {
      return false;
    }
    arguments.push_back(argument);
  }
  return true;
}

}  // namespace native_live_wasm_detail

// The payload rules of the contract peer, field for field: every byte must be
// consumed by the operation that carried it, a slice is 1 to 4096 bytes and
// is never clipped, and a write's bytes are exactly its declared length.
// False is a malformed command: nothing was read, written or entered.
[[nodiscard]] inline bool ParseNativeLiveWasmPayload(
    const NativeLiveWasmOperation operation,
    std::span<const std::byte> payload,
    NativeLiveWasmCommand& command) {
  using namespace native_live_wasm_detail;
  command = NativeLiveWasmCommand();
  switch (operation) {
    case NativeLiveWasmOperation::kList:
      return payload.empty();
    case NativeLiveWasmOperation::kReadMemory:
      return TakeName(payload, command.name) && TakeU32(payload, command.offset) &&
             TakeU32(payload, command.length) && command.length >= 1 &&
             command.length <= kNativeLiveWasmMemorySliceLimit && payload.empty();
    case NativeLiveWasmOperation::kWriteMemory: {
      if (!TakeName(payload, command.name) || !TakeU32(payload, command.offset) ||
          !TakeU32(payload, command.length) || command.length < 1 ||
          command.length > kNativeLiveWasmMemorySliceLimit ||
          payload.size() != command.length) {
        return false;
      }
      command.bytes.reserve(payload.size());
      for (const std::byte byte : payload) {
        command.bytes.push_back(std::to_integer<std::uint8_t>(byte));
      }
      return true;
    }
    case NativeLiveWasmOperation::kCallExport:
      return TakeName(payload, command.name) &&
             TakeArguments(payload, command.arguments) && payload.empty();
    case NativeLiveWasmOperation::kCallFunction:
      return TakeU32(payload, command.function_index) &&
             TakeArguments(payload, command.arguments) && payload.empty();
    default:
      return false;
  }
}

// The state of a browser with no instance attached, in the exact shape the
// backend reports when no socket is configured at all: unsupported, no
// budget, no counters, no attachments. A host that cannot name a real
// instance says this rather than inventing one.
[[nodiscard]] inline const char* NativeLiveWasmUnsupportedStateJson() noexcept {
  return "{\"protocol_version\":1,\"availability\":\"unsupported\","
         "\"reason\":\"browser_command_unsupported\",\"budget\":null,"
         "\"dispatch_samples_used\":null,\"dispatch_gaps\":null,"
         "\"observations_truncated\":false,\"observations\":[],"
         "\"attachments\":[]}";
}

// A refused action's result body: the identity that was requested, echoed,
// with nothing entered, no sample spent and no memory or result invented.
// The header of the same reply carries the same status, entered and counts.
[[nodiscard]] inline std::string NativeLiveWasmRefusalJson(
    const NativeLiveWasmOperation operation,
    const NativeLiveWasmStatus status,
    const NativeLiveWasmRequest& request) {
  std::string body = "{\"protocol_version\":1,\"action\":\"";
  body += NativeLiveWasmActionName(operation);
  body += "\",\"status\":\"";
  body += NativeLiveWasmStatusName(status);
  body += "\",\"entered\":false,\"instance_id\":\"";
  body += std::to_string(request.instance_id);
  body += "\",\"document_token_high\":\"";
  body += std::to_string(request.document_token_high);
  body += "\",\"document_token_low\":\"";
  body += std::to_string(request.document_token_low);
  body += "\",\"document_epoch\":\"";
  body += std::to_string(request.document_epoch);
  body += "\",\"samples_consumed\":0,\"sample_indexes\":[],"
          "\"budget_gap\":false,\"memory\":null,\"results\":null,"
          "\"export\":null,\"function_index\":null}";
  return body;
}

// One command's answer, before it is framed: the header fields and the JSON
// body, empty for a framing reject.
struct NativeLiveWasmAnswer final {
  NativeLiveWasmStatus status = NativeLiveWasmStatus::kMalformed;
  bool entered = false;
  std::uint8_t samples_consumed = 0;
  bool budget_gap = false;
  std::string payload;
};

// The answer of a host with no instance attached, which is every host until
// the renderer adapter lands: a list reports the unsupported state, and a
// well-formed action is `unavailable`, the same refusal the contract peer
// gives for a detached attachment, judged before any document or instance
// comparison because there is nothing to compare against. The payload is
// still parsed first, so a malformed command is malformed here exactly as
// it is against an attached instance, and no memory is read or written and
// no function is entered either way.
[[nodiscard]] inline NativeLiveWasmAnswer NativeLiveWasmAnswerWithoutAttachment(
    const NativeLiveWasmRequest& request,
    const std::span<const std::byte> payload) {
  NativeLiveWasmAnswer answer;
  NativeLiveWasmCommand command;
  if (!IsValidNativeLiveWasmRequest(request) ||
      payload.size() != request.payload_size ||
      !ParseNativeLiveWasmPayload(request.operation, payload, command)) {
    return answer;
  }
  if (request.operation == NativeLiveWasmOperation::kList) {
    answer.status = NativeLiveWasmStatus::kOk;
    answer.payload = NativeLiveWasmUnsupportedStateJson();
    return answer;
  }
  answer.status = NativeLiveWasmStatus::kUnavailable;
  answer.payload =
      NativeLiveWasmRefusalJson(request.operation, answer.status, request);
  return answer;
}

// The reply header for one answer. The request id is the one the command
// carried, so a reply can never be read as another command's outcome.
[[nodiscard]] inline NativeLiveWasmReply NativeLiveWasmReplyFor(
    const std::uint64_t request_id,
    const NativeLiveWasmAnswer& answer) noexcept {
  NativeLiveWasmReply reply;
  reply.status = answer.status;
  reply.request_id = request_id;
  reply.entered = answer.entered ? 1 : 0;
  reply.samples_consumed = answer.samples_consumed;
  reply.flags = answer.budget_gap ? kNativeLiveWasmBudgetGap : 0;
  reply.payload_size = static_cast<std::uint32_t>(answer.payload.size());
  return reply;
}

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_H_

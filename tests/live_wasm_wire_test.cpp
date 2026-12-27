// The overlay's live Wasm wire header compiled on the host, so the one part
// of the browser side that needs nothing from Chromium is checked rather
// than read. It holds the framing the backend client writes
// (apps/origin-trace-backend/src/live_wasm/client.rs), the payload rules its
// contract peer parses by (live_wasm/peer.rs), and the fail-closed answers
// the browser host gives until a renderer adapter attaches an instance.
// See protocol/live-wasm-instance-v1.md.
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "components/reverse_engineering_browser/common/native_live_wasm.h"
#include "components/reverse_engineering_browser/common/native_live_wasm_registry.h"

namespace {

int failures = 0;

void Expect(const bool condition, const std::string_view name) {
  if (!condition) {
    std::cerr << "FAIL " << name << '\n';
    ++failures;
  }
}

using reb::NativeLiveWasmAnswer;
using reb::NativeLiveWasmCommand;
using reb::NativeLiveWasmOperation;
using reb::NativeLiveWasmReply;
using reb::NativeLiveWasmRequest;
using reb::NativeLiveWasmStatus;

// The bytes the backend client writes for one action, built the way
// client.rs builds them: little-endian fields by hand, in order.
std::vector<std::byte> ClientRequest(const std::uint16_t operation,
                                     const std::uint64_t id,
                                     const std::uint64_t instance,
                                     const std::uint64_t high,
                                     const std::uint64_t low,
                                     const std::uint64_t epoch,
                                     const std::vector<std::byte>& payload) {
  std::vector<std::byte> out;
  const auto push = [&out](const std::uint64_t value, const int bytes) {
    for (int index = 0; index < bytes; ++index) {
      out.push_back(static_cast<std::byte>((value >> (8 * index)) & 0xff));
    }
  };
  push(0x31574c52, 4);  // MAGIC
  push(1, 2);           // VERSION
  push(operation, 2);
  push(id, 8);
  push(instance, 8);
  push(high, 8);
  push(low, 8);
  push(epoch, 8);
  push(payload.size(), 4);
  push(0, 4);  // reserved
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

// A payload the way client.rs encodes it: name, then the operation's fields.
std::vector<std::byte> NamePayload(const std::string_view name) {
  std::vector<std::byte> out;
  out.push_back(static_cast<std::byte>(name.size() & 0xff));
  out.push_back(static_cast<std::byte>((name.size() >> 8) & 0xff));
  for (const char character : name) {
    out.push_back(static_cast<std::byte>(character));
  }
  return out;
}

void PushU32(std::vector<std::byte>& out, const std::uint32_t value) {
  for (int index = 0; index < 4; ++index) {
    out.push_back(static_cast<std::byte>((value >> (8 * index)) & 0xff));
  }
}

void PushArgument(std::vector<std::byte>& out,
                  const std::uint8_t type,
                  const std::uint64_t bits) {
  out.push_back(static_cast<std::byte>(type));
  for (int index = 0; index < 8; ++index) {
    out.push_back(static_cast<std::byte>((bits >> (8 * index)) & 0xff));
  }
}

NativeLiveWasmRequest HeaderOf(const std::vector<std::byte>& wire) {
  NativeLiveWasmRequest header;
  std::memcpy(&header, wire.data(), sizeof(header));
  return header;
}

std::span<const std::byte> PayloadOf(const std::vector<std::byte>& wire) {
  return std::span<const std::byte>(wire).subspan(sizeof(NativeLiveWasmRequest));
}

NativeLiveWasmAnswer Answer(const std::vector<std::byte>& wire) {
  return reb::NativeLiveWasmAnswerWithoutAttachment(HeaderOf(wire), PayloadOf(wire));
}

// The fixture identity the backend contract tests attach.
constexpr std::uint64_t kInstance = 7;
constexpr std::uint64_t kHigh = 11;
constexpr std::uint64_t kLow = 13;
constexpr std::uint64_t kEpoch = 1;

void Framing() {
  const auto list = ClientRequest(1, 42, 0, 0, 0, 0, {});
  Expect(list.size() == 56, "a list request is the 56-byte header alone");
  const NativeLiveWasmRequest header = HeaderOf(list);
  Expect(header.magic == reb::kNativeLiveWasmMagic && header.version == 1 &&
             header.operation == NativeLiveWasmOperation::kList && header.request_id == 42 &&
             header.payload_size == 0,
         "the client's list bytes land in the header fields");
  Expect(reb::IsValidNativeLiveWasmRequest(header), "a well formed list");

  auto broken = header;
  broken.magic = 0x41424344;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "another protocol's magic");
  broken = header;
  broken.version = 2;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "a version this peer cannot speak");
  broken = header;
  broken.request_id = 0;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "a zero request id");
  broken = header;
  broken.reserved = 1;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "a nonzero reserved word");
  broken = header;
  broken.operation = static_cast<NativeLiveWasmOperation>(6);
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "an operation past the last code");
  broken = header;
  broken.operation = static_cast<NativeLiveWasmOperation>(0);
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "operation zero");
  broken = header;
  broken.payload_size = reb::kNativeLiveWasmPayloadLimit + 1;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "a payload past the bound");
  broken = header;
  broken.instance_id = kInstance;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "a list naming an instance");
  broken = header;
  broken.payload_size = 1;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "a list carrying a payload");

  NativeLiveWasmRequest action;
  action.operation = NativeLiveWasmOperation::kReadMemory;
  action.request_id = 9;
  action.instance_id = kInstance;
  action.document_token_high = kHigh;
  action.document_token_low = kLow;
  action.document_epoch = kEpoch;
  Expect(reb::IsValidNativeLiveWasmRequest(action), "a well formed action");
  broken = action;
  broken.instance_id = 0;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "an action naming no instance");
  broken = action;
  broken.document_epoch = 0;
  Expect(!reb::IsValidNativeLiveWasmRequest(broken), "an action naming no epoch");
}

void Payloads() {
  NativeLiveWasmCommand command;

  auto read = NamePayload("memory");
  PushU32(read, 16);
  PushU32(read, 4096);
  Expect(reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kReadMemory, read, command) &&
             command.name == "memory" && command.offset == 16 && command.length == 4096,
         "a read at the slice bound parses");
  auto short_read = NamePayload("memory");
  PushU32(short_read, 0);
  PushU32(short_read, 0);
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kReadMemory, short_read,
                                          command),
         "a zero-length read is malformed, never clipped");
  auto long_read = NamePayload("memory");
  PushU32(long_read, 0);
  PushU32(long_read, 4097);
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kReadMemory, long_read,
                                          command),
         "a read past the slice bound is malformed");
  auto trailing = read;
  trailing.push_back(std::byte{0});
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kReadMemory, trailing,
                                          command),
         "a trailing byte is malformed");

  auto write = NamePayload("memory");
  PushU32(write, 4);
  PushU32(write, 3);
  write.push_back(std::byte{1});
  write.push_back(std::byte{2});
  write.push_back(std::byte{3});
  Expect(reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kWriteMemory, write, command) &&
             command.bytes == std::vector<std::uint8_t>({1, 2, 3}),
         "a write carries exactly its declared bytes");
  auto short_write = write;
  short_write.pop_back();
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kWriteMemory, short_write,
                                          command),
         "a write short of its declared length is malformed");

  // call_export "add" with i32 -1 and i64 5, the client's argument framing:
  // count, reserved, then tag and unsigned bits per argument.
  auto call = NamePayload("add");
  call.push_back(std::byte{2});
  call.push_back(std::byte{0});
  call.push_back(std::byte{0});
  call.push_back(std::byte{0});
  PushArgument(call, 1, 4294967295ULL);
  PushArgument(call, 2, 5);
  Expect(reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kCallExport, call, command) &&
             command.arguments.size() == 2 && command.arguments[0].type == 1 &&
             command.arguments[0].bits == 4294967295ULL && command.arguments[1].bits == 5,
         "a call parses its arguments as bit patterns");
  auto wide = NamePayload("add");
  wide.insert(wide.end(), {std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}});
  PushArgument(wide, 1, 4294967296ULL);
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kCallExport, wide, command),
         "i32 bits past 32 are refused, never truncated");
  auto bad_tag = NamePayload("add");
  bad_tag.insert(bad_tag.end(), {std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}});
  PushArgument(bad_tag, 5, 0);
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kCallExport, bad_tag, command),
         "an argument tag past f64 is malformed");
  auto reserved = NamePayload("add");
  reserved.insert(reserved.end(), {std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0}});
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kCallExport, reserved,
                                          command),
         "a nonzero argument reserved word is malformed");
  auto many = NamePayload("add");
  many.insert(many.end(), {std::byte{17}, std::byte{0}, std::byte{0}, std::byte{0}});
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kCallExport, many, command),
         "more than 16 arguments is malformed");

  std::vector<std::byte> function;
  PushU32(function, 3);
  function.insert(function.end(), {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}});
  Expect(reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kCallFunction, function,
                                         command) &&
             command.function_index == 3 && command.arguments.empty(),
         "a call by index parses");

  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kReadMemory,
                                          NamePayload(""), command),
         "an empty name is malformed");
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kReadMemory,
                                          NamePayload(std::string(65, 'a')), command),
         "a name past 64 bytes is malformed");
  // A name that is not UTF-8 names nothing the contract can report back.
  std::vector<std::byte> not_text = {std::byte{2}, std::byte{0}, std::byte{0xc0}, std::byte{0x80}};
  PushU32(not_text, 0);
  PushU32(not_text, 1);
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kReadMemory, not_text,
                                          command),
         "an overlong UTF-8 name is malformed");
  std::vector<std::byte> surrogate = {std::byte{3}, std::byte{0}, std::byte{0xed},
                                      std::byte{0xa0}, std::byte{0x80}};
  PushU32(surrogate, 0);
  PushU32(surrogate, 1);
  Expect(!reb::ParseNativeLiveWasmPayload(NativeLiveWasmOperation::kReadMemory, surrogate,
                                          command),
         "a surrogate UTF-8 name is malformed");
}

void Answers() {
  // A list with nothing attached: the unsupported state, byte for byte the
  // shape the backend reports when no socket is configured.
  const NativeLiveWasmAnswer list = Answer(ClientRequest(1, 42, 0, 0, 0, 0, {}));
  Expect(list.status == NativeLiveWasmStatus::kOk && !list.entered &&
             list.samples_consumed == 0 && !list.budget_gap,
         "a list answers ok and enters nothing");
  Expect(list.payload ==
             "{\"protocol_version\":1,\"availability\":\"unsupported\","
             "\"reason\":\"browser_command_unsupported\",\"budget\":null,"
             "\"dispatch_samples_used\":null,\"dispatch_gaps\":null,"
             "\"observations_truncated\":false,\"observations\":[],"
             "\"attachments\":[]}",
         "the unsupported state invents no attachment");

  // Every action is unavailable, echoing the identity it named, with no
  // memory, result or sample invented.
  auto read = NamePayload("memory");
  PushU32(read, 0);
  PushU32(read, 4);
  const NativeLiveWasmAnswer refused =
      Answer(ClientRequest(2, 43, kInstance, kHigh, kLow, kEpoch, read));
  Expect(refused.status == NativeLiveWasmStatus::kUnavailable && !refused.entered &&
             refused.samples_consumed == 0 && !refused.budget_gap,
         "an action with nothing attached is unavailable");
  Expect(refused.payload ==
             "{\"protocol_version\":1,\"action\":\"read_memory\","
             "\"status\":\"unavailable\",\"entered\":false,\"instance_id\":\"7\","
             "\"document_token_high\":\"11\",\"document_token_low\":\"13\","
             "\"document_epoch\":\"1\",\"samples_consumed\":0,"
             "\"sample_indexes\":[],\"budget_gap\":false,\"memory\":null,"
             "\"results\":null,\"export\":null,\"function_index\":null}",
         "the refusal echoes the requested identity");

  for (const auto& [operation, action] :
       {std::pair<std::uint16_t, const char*>{std::uint16_t{3}, "write_memory"},
        {std::uint16_t{4}, "call_export"}, {std::uint16_t{5}, "call_function"}}) {
    std::vector<std::byte> payload;
    if (operation == 3) {
      payload = NamePayload("memory");
      PushU32(payload, 0);
      PushU32(payload, 1);
      payload.push_back(std::byte{9});
    } else if (operation == 4) {
      payload = NamePayload("add");
      payload.insert(payload.end(),
                     {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}});
    } else {
      PushU32(payload, 0);
      payload.insert(payload.end(),
                     {std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}});
    }
    const NativeLiveWasmAnswer answer =
        Answer(ClientRequest(operation, 44, kInstance, kHigh, kLow, kEpoch, payload));
    Expect(answer.status == NativeLiveWasmStatus::kUnavailable &&
               answer.payload.find(std::string("\"action\":\"") + action + "\"") !=
                   std::string::npos,
           "each action is refused under its own name");
  }

  // A malformed payload is malformed here exactly as against an attached
  // instance, and its reply carries no body.
  const NativeLiveWasmAnswer malformed =
      Answer(ClientRequest(2, 45, kInstance, kHigh, kLow, kEpoch, NamePayload("memory")));
  Expect(malformed.status == NativeLiveWasmStatus::kMalformed && malformed.payload.empty() &&
             !malformed.entered,
         "a truncated payload is a framing reject with no body");
}

void ReplyBytes() {
  // The 32 reply bytes the backend client decodes, field for field.
  NativeLiveWasmAnswer answer;
  answer.status = NativeLiveWasmStatus::kUnavailable;
  answer.payload = "{}";
  const NativeLiveWasmReply reply = reb::NativeLiveWasmReplyFor(43, answer);
  std::array<std::byte, sizeof(reply)> bytes{};
  std::memcpy(bytes.data(), &reply, sizeof(reply));
  const auto word = [&bytes](const std::size_t offset, const int width) {
    std::uint64_t value = 0;
    for (int index = width - 1; index >= 0; --index) {
      value = (value << 8) |
              std::to_integer<std::uint64_t>(bytes[offset + static_cast<std::size_t>(index)]);
    }
    return value;
  };
  Expect(word(0, 4) == 0x31574c52 && word(4, 2) == 1 && word(6, 2) == 11 && word(8, 8) == 43 &&
             word(16, 1) == 0 && word(17, 1) == 0 && word(18, 2) == 0 && word(20, 4) == 2 &&
             word(24, 4) == 0 && word(28, 4) == 0,
         "the reply header is the layout the client decodes");

  Expect(std::string_view(reb::NativeLiveWasmStatusName(NativeLiveWasmStatus::kOk)) == "ok" &&
             std::string_view(reb::NativeLiveWasmStatusName(
                 NativeLiveWasmStatus::kStaleDocument)) == "stale_document" &&
             std::string_view(reb::NativeLiveWasmStatusName(
                 NativeLiveWasmStatus::kUnsupported)) == "unsupported",
         "status names match the contract");
  Expect(reb::kNativeLiveWasmDispatchBudget == 1024 &&
             reb::kNativeLiveWasmSamplesPerFunction == 64,
         "the dispatch budget matches the capture budget");
}

void Registry() {
  reb::NativeLiveWasmRegistry registry;
  NativeLiveWasmRequest request;
  request.operation = NativeLiveWasmOperation::kReadMemory;
  request.request_id = 7;
  request.instance_id = 11;
  request.document_token_high = 3;
  request.document_token_low = 4;
  request.document_epoch = 5;
  // memory name "m", offset 0, length 1
  const std::vector<std::byte> payload = {
      std::byte{1}, std::byte{0}, std::byte{'m'}, std::byte{0}, std::byte{0},
      std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0}, std::byte{0},
      std::byte{0}};
  request.payload_size = static_cast<std::uint32_t>(payload.size());
  Expect(reb::NativeLiveWasmAnswerJudged(registry, request, payload,
                                         std::nullopt)
                 .status == NativeLiveWasmStatus::kUnavailable,
         "no attachment is unavailable");
  Expect(!registry.Register(reb::NativeLiveWasmAttachment{}),
         "zero identity refused");
  const reb::NativeLiveWasmAttachment attachment{11, 3, 4, 5};
  Expect(registry.Register(attachment), "attachment registers");
  NativeLiveWasmRequest stale = request;
  stale.document_epoch = 6;
  stale.instance_id = 99;
  Expect(reb::NativeLiveWasmAnswerJudged(registry, stale, payload,
                                         std::nullopt)
                 .status == NativeLiveWasmStatus::kStaleDocument,
         "document check first");
  NativeLiveWasmRequest mismatch = request;
  mismatch.instance_id = 99;
  Expect(reb::NativeLiveWasmAnswerJudged(registry, mismatch, payload,
                                         std::nullopt)
                 .status == NativeLiveWasmStatus::kInstanceMismatch,
         "wrong instance in right document");
  Expect(reb::NativeLiveWasmAnswerJudged(registry, request, payload,
                                         std::nullopt)
                 .status == NativeLiveWasmStatus::kUnavailable,
         "exact identity without renderer answer stays unavailable");
  Expect(!registry.Unregister(reb::NativeLiveWasmAttachment{99, 3, 4, 5}),
         "stale identity cannot unregister");
  Expect(registry.Unregister(attachment), "own identity unregisters");

  // Memory/exports entry: invalid refused, valid list is ready, known
  // names still unavailable (nothing entered), unknown/signature exact.
  reb::NativeLiveWasmEntry entry;
  entry.attachment = attachment;
  entry.memories = {{"m", 64, false}};
  entry.exports = {{"f", false, {1}, {1}}, {"m", true, {}, {}}};
  entry.functions = {{0, {1}, {1}, "f"}};
  Expect(registry.RegisterEntry(entry), "entry registers");
  NativeLiveWasmRequest list;
  list.operation = NativeLiveWasmOperation::kList;
  list.request_id = 8;
  const auto ready = reb::NativeLiveWasmAnswerJudged(registry, list, {}, std::nullopt);
  Expect(ready.status == NativeLiveWasmStatus::kOk &&
             ready.payload.find("\"availability\":\"ready\"") != std::string::npos &&
             ready.payload.find("\"byte_length\":64") != std::string::npos,
         "list with entry is ready");
  Expect(reb::NativeLiveWasmAnswerJudged(registry, request, payload, std::nullopt)
                 .status == NativeLiveWasmStatus::kUnavailable,
         "known memory read stays unavailable, not invented");
  NativeLiveWasmRequest oob = request;
  const std::vector<std::byte> oob_payload = {
      std::byte{1}, std::byte{0}, std::byte{'m'}, std::byte{64}, std::byte{0},
      std::byte{0}, std::byte{0}, std::byte{1}, std::byte{0}, std::byte{0},
      std::byte{0}};
  oob.payload_size = static_cast<std::uint32_t>(oob_payload.size());
  Expect(reb::NativeLiveWasmAnswerJudged(registry, oob, oob_payload, std::nullopt)
                 .status == NativeLiveWasmStatus::kOutOfBounds,
         "slice past entry memory is out_of_bounds");
  reb::NativeLiveWasmEntry bad = entry;
  bad.memories = {{"m", 2097152, false}};
  Expect(!registry.RegisterEntry(bad), "oversize memory entry refused");
  Expect(registry.entry().has_value() &&
             registry.entry()->memories[0].byte_length == 64,
         "refused entry changes nothing");
}

}  // namespace

int main() {
  Framing();
  Payloads();
  Answers();
  ReplyBytes();
  Registry();
  if (failures != 0) {
    std::cerr << failures << " live wasm wire checks failed\n";
    return 1;
  }
  std::cout << "live wasm wire checks passed\n";
  return 0;
}

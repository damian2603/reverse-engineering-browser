// The overlay's live Wasm wire header compiled on the host, so the one part
// of the browser side that needs nothing from Chromium is checked rather
// than read. It holds the framing the backend client writes
// (apps/origin-trace-backend/src/live_wasm/client.rs), the payload rules its
// contract peer parses by (live_wasm/peer.rs), and the fail-closed answers
// the browser host gives until a renderer adapter attaches an instance.
// See protocol/live-wasm-instance-v1.md.
#include <array>
#include <cstdint>
#include <algorithm>
#include <cstring>
#include <optional>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "components/reverse_engineering_browser/common/native_live_wasm.h"
#include "components/reverse_engineering_browser/common/native_live_wasm_access.h"
#include "components/reverse_engineering_browser/common/native_live_wasm_entry.h"
#include "components/reverse_engineering_browser/common/native_live_wasm_executor.h"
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

// The entry read from a real module's bytes, hand-built section by
// section the way a compiler writes them.
void ModuleEntry() {
  using Bytes = std::vector<std::uint8_t>;
  const auto leb = [](Bytes& out, const std::uint64_t value) {
    std::uint64_t rest = value;
    do {
      std::uint8_t byte = static_cast<std::uint8_t>(rest & 0x7f);
      rest >>= 7;
      if (rest != 0) {
        byte = static_cast<std::uint8_t>(byte | 0x80);
      }
      out.push_back(byte);
    } while (rest != 0);
  };
  const auto name = [&leb](Bytes& out, const std::string_view text) {
    leb(out, text.size());
    for (const char character : text) {
      out.push_back(static_cast<std::uint8_t>(character));
    }
  };
  const auto section = [&leb](const std::uint8_t id, const Bytes& payload) {
    Bytes out{id};
    leb(out, payload.size());
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
  };
  const auto module_of = [](const std::vector<Bytes>& sections) {
    Bytes out{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
    for (const Bytes& part : sections) {
      out.insert(out.end(), part.begin(), part.end());
    }
    return out;
  };
  const auto refused = [](const Bytes& module, const std::string_view why) {
    Expect(!reb::ParseNativeLiveWasmModuleEntry(module).has_value(), why);
  };
  // One type, () -> (), for the modules that need a function and no more.
  const Bytes type_void = section(1, Bytes{1, 0x60, 0, 0});

  // A module with an imported function, memory, table and global, a
  // defined function and a shared defined memory, and exports of every
  // kind. Only the function and memory exports are listed.
  Bytes types{2, 0x60, 2, 0x7f, 0x7e, 1, 0x7d, 0x60, 0, 0};
  Bytes imports{4};
  name(imports, "env");
  name(imports, "imp");
  imports.insert(imports.end(), {0, 1});  // function, type 1
  name(imports, "env");
  name(imports, "imem");
  imports.insert(imports.end(), {2, 1, 1, 2});  // memory, 1..2 pages
  name(imports, "env");
  name(imports, "t");
  imports.insert(imports.end(), {1, 0x70, 0, 1});  // table, funcref, min 1
  name(imports, "env");
  name(imports, "g");
  imports.insert(imports.end(), {3, 0x7f, 0});  // global, i32 constant
  Bytes exports{7};
  const auto add_export = [&name](Bytes& out, const std::string_view text,
                                  const std::uint8_t kind,
                                  const std::uint8_t target) {
    name(out, text);
    out.push_back(kind);
    out.push_back(target);
  };
  add_export(exports, "run", 0, 1);
  add_export(exports, "imp", 0, 0);
  add_export(exports, "memory", 2, 1);
  add_export(exports, "imem", 2, 0);
  add_export(exports, "run2", 0, 1);
  add_export(exports, "t", 1, 0);
  add_export(exports, "g", 3, 0);
  Bytes custom;
  name(custom, "name");
  custom.insert(custom.end(), {1, 2, 3});
  const Bytes valid = module_of({section(0, custom), section(1, types),
                                 section(2, imports), section(3, Bytes{1, 0}),
                                 section(5, Bytes{1, 3, 2, 2}),
                                 section(7, exports), section(0, custom)});
  const auto entry = reb::ParseNativeLiveWasmModuleEntry(valid);
  Expect(entry.has_value(), "a real module's bytes parse into an entry");
  if (entry.has_value()) {
    Expect(entry->attachment.instance_id == 0 &&
               entry->attachment.document_epoch == 0,
           "parsing names no instance or epoch");
    Expect(entry->functions.size() == 2 && entry->functions[0].index == 0 &&
               entry->functions[0].params.empty() &&
               entry->functions[0].export_name == "imp" &&
               entry->functions[1].index == 1 &&
               entry->functions[1].params ==
                   std::vector<std::uint8_t>({1, 2}) &&
               entry->functions[1].results == std::vector<std::uint8_t>({3}) &&
               entry->functions[1].export_name == "run",
           "imported and defined functions with signatures and first export");
    Expect(entry->exports.size() == 5 && entry->exports[0].name == "run" &&
               !entry->exports[0].is_memory &&
               entry->exports[0].params == std::vector<std::uint8_t>({1, 2}) &&
               entry->exports[0].results == std::vector<std::uint8_t>({3}) &&
               entry->exports[2].name == "memory" &&
               entry->exports[2].is_memory &&
               entry->exports[4].name == "run2",
           "function and memory exports listed, table and global not");
    Expect(entry->memories.size() == 2 &&
               entry->memories[0].name == "memory" &&
               entry->memories[0].byte_length == 131072 &&
               entry->memories[0].shared &&
               entry->memories[1].name == "imem" &&
               entry->memories[1].byte_length == 65536 &&
               !entry->memories[1].shared,
           "exported memories at initial pages times 65536, shared flagged");
    reb::NativeLiveWasmEntry named = *entry;
    named.attachment = {kInstance, kHigh, kLow, kEpoch};
    Expect(reb::IsValidNativeLiveWasmEntry(named),
           "the parsed entry is one the registry accepts once named");
  }

  // The empty module is an instance with nothing to list, and a memory
  // exported under two names is listed under both.
  const auto empty = reb::ParseNativeLiveWasmModuleEntry(module_of({}));
  Expect(empty.has_value() && empty->functions.empty() &&
             empty->memories.empty() && empty->exports.empty(),
         "a header alone is an empty entry");
  Bytes alias_exports{2};
  add_export(alias_exports, "a", 2, 0);
  add_export(alias_exports, "b", 2, 0);
  const auto alias = reb::ParseNativeLiveWasmModuleEntry(module_of(
      {section(5, Bytes{1, 5, 1, 1}), section(7, alias_exports)}));
  Expect(alias.has_value() && alias->memories.size() == 2 &&
             alias->memories[0].byte_length == 65536 &&
             alias->memories[1].name == "b",
         "a 64-bit memory exported under two names lists both");
  // A non-numeric signature no listed function uses refuses nothing.
  const auto unused = reb::ParseNativeLiveWasmModuleEntry(module_of(
      {section(1, Bytes{2, 0x60, 1, 0x7b, 0, 0x60, 0, 0}),
       section(3, Bytes{1, 1})}));
  Expect(unused.has_value() && unused->functions.size() == 1,
         "an unreferenced v128 signature is not a listed function");

  // Malformed modules refuse whole.
  Bytes broken = module_of({type_void});
  broken[1] = 0x62;
  refused(broken, "another format's magic");
  broken = module_of({type_void});
  broken[4] = 2;
  refused(broken, "another module version");
  broken = module_of({type_void});
  broken.pop_back();
  refused(broken, "a section cut short");
  refused(module_of({Bytes{1, 100, 0}}), "a section past the module's end");
  refused(module_of({Bytes{1, 0xff, 0xff, 0xff, 0xff, 0x7f}}),
          "a section size that does not fit in 32 bits");
  refused(module_of({Bytes{1, 0x80}}), "a LEB128 that never ends");
  refused(module_of({section(14, Bytes{})}), "a section id past the last");
  refused(module_of({type_void, section(5, Bytes{1, 0, 1}),
                     section(3, Bytes{1, 0})}),
          "sections out of order");
  refused(module_of({type_void, type_void}), "a section twice");
  refused(module_of({section(1, Bytes{1, 0x5f, 0})}),
          "a struct type where a function type belongs");
  refused(module_of({section(1, Bytes{1, 0x60, 0, 0, 0})}),
          "a trailing byte inside the type section");
  refused(module_of({type_void, section(3, Bytes{1, 1})}),
          "a defined function of a type that does not exist");
  Bytes bad_import{1};
  name(bad_import, "env");
  name(bad_import, "f");
  bad_import.insert(bad_import.end(), {0, 3});
  refused(module_of({type_void, section(2, bad_import)}),
          "an imported function of a type that does not exist");
  bad_import.back() = 0;
  bad_import[bad_import.size() - 2] = 9;
  refused(module_of({type_void, section(2, bad_import)}),
          "an import kind past the last");
  refused(module_of({section(5, Bytes{1, 2, 1})}),
          "a shared memory with no maximum");
  refused(module_of({section(5, Bytes{1, 1, 2, 1})}),
          "a memory whose maximum is under its minimum");
  refused(module_of({section(5, Bytes{1, 1, 1, 0x81, 0x80, 0x04})}),
          "a 32-bit memory declaring past 65536 pages");
  refused(module_of({section(0, Bytes{5, 'a'})}),
          "a custom section whose name runs past its end");
  Bytes bad_table{1};
  name(bad_table, "env");
  name(bad_table, "t");
  bad_table.insert(bad_table.end(), {1, 0x7b, 0, 1});
  refused(module_of({section(2, bad_table)}),
          "a table of v128 is no table");
  // A tag import is not listed: a long parameter list is its own
  // business, a result is malformed.
  Bytes tag_types{2, 0x60, 17};
  tag_types.insert(tag_types.end(), 17, 0x7f);
  tag_types.insert(tag_types.end(), {0, 0x60, 0, 0});
  Bytes tag_import{1};
  name(tag_import, "env");
  name(tag_import, "e");
  tag_import.insert(tag_import.end(), {4, 0, 0});
  Expect(reb::ParseNativeLiveWasmModuleEntry(module_of(
             {section(1, tag_types), section(2, tag_import),
              section(3, Bytes{1, 1})}))
             .has_value(),
         "a tag with 17 parameters lists no function and refuses none");
  Bytes tag_result_types{1, 0x60, 0, 1, 0x7f};
  refused(module_of({section(1, tag_result_types), section(2, tag_import)}),
          "a tag whose signature returns a value");
  const auto export_module = [&section, &module_of, &type_void](
                                 const Bytes& payload) {
    return module_of({type_void, section(3, Bytes{1, 0}),
                      section(5, Bytes{1, 0, 1}), section(7, payload)});
  };
  Bytes payload{1};
  add_export(payload, "f", 0, 1);
  refused(export_module(payload), "an export of a function that does not exist");
  payload = Bytes{1};
  add_export(payload, "m", 2, 1);
  refused(export_module(payload), "an export of a memory that does not exist");
  payload = Bytes{1};
  add_export(payload, "t", 1, 0);
  refused(export_module(payload), "an export of a table that does not exist");
  payload = Bytes{2};
  add_export(payload, "x", 0, 0);
  add_export(payload, "x", 2, 0);
  refused(export_module(payload), "two exports under one name");
  payload = Bytes{1, 1, 0xff, 0, 0};
  refused(export_module(payload), "an export name that is not UTF-8");
  payload = Bytes{1};
  add_export(payload, "", 0, 0);
  refused(export_module(payload), "an empty export name");
  payload = Bytes{1};
  add_export(payload, std::string(65, 'a'), 0, 0);
  refused(export_module(payload), "an export name past the name limit");
  refused(export_module(Bytes{1, 10, 'a'}),
          "an export name past the section's end");
  // A listed signature the contract cannot name, however it is spelled.
  refused(module_of({section(1, Bytes{1, 0x60, 1, 0x7b, 0}),
                     section(3, Bytes{1, 0})}),
          "a v128 parameter on a listed function");
  refused(module_of({section(1, Bytes{1, 0x60, 0, 1, 0x70}),
                     section(3, Bytes{1, 0})}),
          "a funcref result on a listed function");
  refused(module_of({section(1, Bytes{1, 0x60, 1, 0x64, 0x70, 0}),
                     section(3, Bytes{1, 0})}),
          "a ref parameter on a listed function");
  Bytes long_signature{1, 0x60, 17};
  long_signature.insert(long_signature.end(), 17, 0x7f);
  long_signature.push_back(0);
  refused(module_of({section(1, long_signature), section(3, Bytes{1, 0})}),
          "a signature past the argument limit, never clipped");

  // The contract bounds refuse past them and hold at them.
  const auto functions_module = [&leb, &section, &module_of,
                                 &type_void](const std::uint64_t count) {
    Bytes body;
    leb(body, count);
    body.insert(body.end(), static_cast<std::size_t>(count), 0);
    return module_of({type_void, section(3, body)});
  };
  const auto at_functions = reb::ParseNativeLiveWasmModuleEntry(
      functions_module(64));
  Expect(at_functions.has_value() && at_functions->functions.size() == 64,
         "64 functions list whole");
  refused(functions_module(65), "65 functions refuse, never truncated to 64");
  const auto memories_module = [&leb, &section,
                                &module_of](const std::uint64_t count) {
    Bytes body;
    leb(body, count);
    for (std::uint64_t index = 0; index < count; ++index) {
      body.insert(body.end(), {0, 0});
    }
    return module_of({section(5, body)});
  };
  Expect(reb::ParseNativeLiveWasmModuleEntry(memories_module(16)).has_value(),
         "16 memories parse");
  refused(memories_module(17), "17 memories refuse, never truncated to 16");
  Bytes memory_export{1};
  add_export(memory_export, "memory", 2, 0);
  const auto at_memory = reb::ParseNativeLiveWasmModuleEntry(
      module_of({section(5, Bytes{1, 0, 16}), section(7, memory_export)}));
  Expect(at_memory.has_value() && at_memory->memories.size() == 1 &&
             at_memory->memories[0].byte_length == 1048576,
         "a 16-page memory is the 1 MiB bound itself");
  refused(module_of({section(5, Bytes{1, 0, 17}), section(7, memory_export)}),
          "a 17-page memory is past 1 MiB");
  Bytes big_import{1};
  name(big_import, "env");
  name(big_import, "m");
  big_import.insert(big_import.end(), {2, 0, 17});
  refused(module_of({section(2, big_import)}),
          "an imported 17-page memory is past 1 MiB too");
  const auto exports_module = [&leb, &name, &section, &module_of, &type_void](
                                  const std::uint64_t count) {
    Bytes body;
    leb(body, count);
    for (std::uint64_t index = 0; index < count; ++index) {
      name(body, "f" + std::to_string(index));
      body.insert(body.end(), {0, 0});
    }
    return module_of(
        {type_void, section(3, Bytes{1, 0}), section(7, body)});
  };
  const auto at_exports =
      reb::ParseNativeLiveWasmModuleEntry(exports_module(128));
  Expect(at_exports.has_value() && at_exports->exports.size() == 128,
         "128 exports list whole");
  refused(exports_module(129), "129 exports refuse, never truncated to 128");
}

void AccessPlans() {
  reb::NativeLiveWasmEntry entry;
  entry.attachment = {7, 1, 2, 1};
  entry.memories = {{"memory", 65536, false}};
  entry.exports = {{"memory", true, {}, {}}, {"add", false, {1, 1}, {1}}};
  entry.functions = {{0, {1, 1}, {1}, std::string("add")}};
  reb::NativeLiveWasmCommand read;
  read.name = "memory"; read.offset = 65532; read.length = 4;
  Expect(reb::PlanNativeLiveWasmAccess(entry, reb::NativeLiveWasmOperation::kReadMemory, read).ok(),
         "read at the exact end plans ok");
  read.length = 5;
  Expect(reb::PlanNativeLiveWasmAccess(entry, reb::NativeLiveWasmOperation::kReadMemory, read).status ==
             reb::NativeLiveWasmStatus::kOutOfBounds,
         "read past the end refuses out_of_bounds");
  read.name = "nope"; read.length = 1;
  Expect(reb::PlanNativeLiveWasmAccess(entry, reb::NativeLiveWasmOperation::kReadMemory, read).status ==
             reb::NativeLiveWasmStatus::kUnknownMemory,
         "unknown memory judged before bounds");
  reb::NativeLiveWasmCommand call;
  call.name = "add"; call.arguments = {{1, 2}, {1, 3}};
  const auto plan = reb::PlanNativeLiveWasmAccess(
      entry, reb::NativeLiveWasmOperation::kCallExport, call);
  Expect(plan.ok() && plan.function_index == 0 && plan.result_types.size() == 1,
         "call export plans with index and results");
  call.arguments = {{1, 0x100000000ULL}, {1, 3}};
  Expect(reb::PlanNativeLiveWasmAccess(entry, reb::NativeLiveWasmOperation::kCallExport, call).status ==
             reb::NativeLiveWasmStatus::kSignatureMismatch,
         "i32 argument past its width refuses, never truncated");
  call.name = "memory"; call.arguments = {};
  Expect(reb::PlanNativeLiveWasmAccess(entry, reb::NativeLiveWasmOperation::kCallExport, call).status ==
             reb::NativeLiveWasmStatus::kSignatureMismatch,
         "calling a memory export refuses");
}

void Executor() {
  reb::NativeLiveWasmRegistry registry;
  reb::NativeLiveWasmEntry entry;
  entry.attachment = {kInstance, kHigh, kLow, kEpoch};
  entry.memories = {{"memory", 8, false}};
  entry.exports = {{"memory", true, {}, {}}, {"add", false, {1, 1}, {1}}};
  entry.functions = {{0, {1, 1}, {1}, std::string("add")}};
  Expect(registry.RegisterEntry(entry), "executor fixture entry registers");
  std::vector<std::uint8_t> memory = {1, 2, 3, 4, 5, 6, 7, 8};
  reb::NativeLiveWasmExecutor executor;
  executor.live_byte_length = [&memory](const std::string& name)
      -> std::optional<std::uint64_t> {
    return name == "memory" ? std::optional<std::uint64_t>(memory.size())
                            : std::nullopt;
  };
  executor.read_memory = [&memory](const std::string&, std::uint64_t offset,
                                   std::uint32_t length)
      -> std::optional<std::vector<std::uint8_t>> {
    if (offset + length > memory.size()) return std::nullopt;
    return std::vector<std::uint8_t>(memory.begin() + offset,
                                     memory.begin() + offset + length);
  };
  executor.write_memory = [&memory](const std::string&, std::uint64_t offset,
                                    const std::vector<std::uint8_t>& bytes) {
    if (offset + bytes.size() > memory.size()) return false;
    std::copy(bytes.begin(), bytes.end(), memory.begin() + offset);
    return true;
  };
  executor.call_function = [](std::uint32_t index,
                              const std::vector<NativeLiveWasmCommand::Argument>& args) {
    reb::NativeLiveWasmCallOutcome outcome;
    if (index != 0) return outcome;
    outcome.entered = true;
    outcome.results = {{1, args[0].bits + args[1].bits}};
    return outcome;
  };
  const auto run = [&registry](const std::vector<std::byte>& wire,
                               const reb::NativeLiveWasmExecutor* exec) {
    return reb::ExecuteNativeLiveWasm(registry, HeaderOf(wire), PayloadOf(wire),
                                      exec);
  };
  auto read_payload = NamePayload("memory");
  PushU32(read_payload, 2); PushU32(read_payload, 3);
  const auto read = ClientRequest(2, 1, kInstance, kHigh, kLow, kEpoch, read_payload);
  const auto read_answer = run(read, &executor);
  Expect(read_answer.status == NativeLiveWasmStatus::kOk && !read_answer.entered &&
             read_answer.payload.find("\"bytes\":[3,4,5]") != std::string::npos,
         "executor reads the live slice");
  Expect(run(read, nullptr).status == NativeLiveWasmStatus::kUnavailable,
         "no executor stays unavailable");
  auto write_payload = NamePayload("memory");
  PushU32(write_payload, 0); PushU32(write_payload, 2);
  write_payload.push_back(std::byte{9}); write_payload.push_back(std::byte{10});
  const auto write = ClientRequest(3, 2, kInstance, kHigh, kLow, kEpoch, write_payload);
  const auto write_answer = run(write, &executor);
  Expect(write_answer.status == NativeLiveWasmStatus::kOk &&
             memory[0] == 9 && memory[1] == 10 &&
             write_answer.payload.find("\"bytes\":[9,10]") != std::string::npos,
         "executor writes and reads back");
  // The live memory shrank since the entry: bounds re-judged at entry.
  memory.resize(4);
  Expect(run(read, &executor).status == NativeLiveWasmStatus::kOutOfBounds,
         "shrunk live memory refuses out_of_bounds");
  memory.resize(8);
  auto call_payload = NamePayload("add");
  call_payload.push_back(std::byte{2}); call_payload.push_back(std::byte{0});
  call_payload.push_back(std::byte{0}); call_payload.push_back(std::byte{0});
  PushArgument(call_payload, 1, 2); PushArgument(call_payload, 1, 3);
  const auto call = ClientRequest(4, 3, kInstance, kHigh, kLow, kEpoch, call_payload);
  const auto call_answer = run(call, &executor);
  Expect(call_answer.status == NativeLiveWasmStatus::kOk && call_answer.entered &&
             call_answer.payload.find("\"bits\":\"5\"") != std::string::npos,
         "executor enters and reports results");
  const auto stale = ClientRequest(4, 4, kInstance, kHigh, kLow, kEpoch + 1, call_payload);
  Expect(run(stale, &executor).status == NativeLiveWasmStatus::kStaleDocument,
         "stale document never reaches the executor");
}

}  // namespace

int main() {
  Framing();
  Payloads();
  Answers();
  ReplyBytes();
  Registry();
  ModuleEntry();
  AccessPlans();
  Executor();
  if (failures != 0) {
    std::cerr << failures << " live wasm wire checks failed\n";
    return 1;
  }
  std::cout << "live wasm wire checks passed\n";
  return 0;
}

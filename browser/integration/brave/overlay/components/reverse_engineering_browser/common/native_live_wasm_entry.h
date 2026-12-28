// Copyright 2026 The Reverse Engineering Browser Authors
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_ENTRY_H_
#define BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_ENTRY_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "native_live_wasm_registry.h"

#if __has_include("base/compiler_specific.h")
#include "base/compiler_specific.h"  // UNSAFE_BUFFERS in Chromium builds.
#endif
#ifndef UNSAFE_BUFFERS
#define UNSAFE_BUFFERS(...) __VA_ARGS__
#endif

// The memory/exports/functions entry of a real instance, read from the
// module bytes the dispatch hook already carries: the type, import,
// function, memory and export sections, with every LEB128 and length
// bounds-checked against the section that carries it. Sections the entry
// does not describe are skipped by their declared size (table, global and
// tag sections contribute only their count, so an export naming one is
// still index-checked). The attachment is left zero: the caller names the
// instance and the agent supplies the document epoch, so parsing alone
// can never attach the entry to a document.
//
// Nothing is truncated to fit the contract bounds. A module that is
// malformed, has more than 64 functions or 16 memories, declares a memory
// whose initial size passes 1 MiB, gives a listed function or export a
// non-numeric or over-long signature, or repeats an export name is
// refused whole (nullopt) and the registry keeps answering fail-closed.
namespace reb {
namespace native_live_wasm_entry_detail {

// The contract bounds of IsValidNativeLiveWasmEntry, named once here so
// the parser refuses past them instead of building an entry the registry
// would reject.
inline constexpr std::size_t kFunctionLimit = 64;
inline constexpr std::size_t kMemoryLimit = 16;
inline constexpr std::size_t kExportLimit = 128;
// 1 MiB in 64 KiB pages: a memory declaring more initial pages than this
// is refused, exported or not.
inline constexpr std::uint64_t kMemoryPageLimit = 16;
inline constexpr std::uint64_t kPageBytes = 65536;

// A bounds-checked cursor over one span: the whole module, or one
// section's declared payload. Every read that would pass the end fails
// instead of reading on.
class Reader final {
 public:
  explicit Reader(const std::span<const std::uint8_t> bytes) : bytes_(bytes) {}

  [[nodiscard]] std::size_t remaining() const { return bytes_.size() - pos_; }
  [[nodiscard]] bool empty() const { return remaining() == 0; }

  [[nodiscard]] bool Byte(std::uint8_t& value) {
    if (empty()) {
      return false;
    }
    value = UNSAFE_BUFFERS(bytes_[pos_++]);
    return true;
  }

  // Unsigned LEB128 of at most `max_bytes`, with no bits past `bits` set
  // in the last byte. Padded encodings within the byte limit are the
  // format's own; a longer one, or a value that does not fit, is
  // malformed rather than wrapped.
  [[nodiscard]] bool Leb(const int max_bytes, const int bits, std::uint64_t& value) {
    value = 0;
    for (int index = 0; index < max_bytes; ++index) {
      std::uint8_t byte = 0;
      if (!Byte(byte)) {
        return false;
      }
      const std::uint64_t payload = byte & 0x7f;
      const int shift = 7 * index;
      if (shift + 7 > bits && payload >= (std::uint64_t{1} << (bits - shift))) {
        return false;
      }
      value |= payload << shift;
      if ((byte & 0x80) == 0) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] bool U32(std::uint32_t& value) {
    std::uint64_t wide = 0;
    if (!Leb(5, 32, wide)) {
      return false;
    }
    value = static_cast<std::uint32_t>(wide);
    return true;
  }

  [[nodiscard]] bool U64(std::uint64_t& value) { return Leb(10, 64, value); }

  // A signed 33-bit LEB128, the heap type encoding: a type index, or a
  // negative abstract heap type. Five bytes at most, and in a five-byte
  // encoding the bits past bit 32 must repeat the sign bit.
  [[nodiscard]] bool S33(std::int64_t& value) {
    std::uint64_t bits = 0;
    for (int index = 0; index < 5; ++index) {
      std::uint8_t byte = 0;
      if (!Byte(byte)) {
        return false;
      }
      const std::uint64_t payload = byte & 0x7f;
      if (index == 4 && payload > 0x0f && payload < 0x70) {
        return false;
      }
      bits |= payload << (7 * index);
      if ((byte & 0x80) == 0) {
        const int width = 7 * (index + 1);
        value = static_cast<std::int64_t>(bits);
        if ((byte & 0x40) != 0) {
          value -= std::int64_t{1} << width;
        }
        return true;
      }
    }
    return false;
  }

  // A name: a length, then that many bytes, valid UTF-8 as the format
  // requires of every name it carries.
  [[nodiscard]] bool Name(std::string_view& name) {
    std::uint32_t length = 0;
    if (!U32(length) || length > remaining()) {
      return false;
    }
    name = std::string_view(UNSAFE_BUFFERS(reinterpret_cast<const char*>(bytes_.data() + pos_)),
                            length);
    pos_ += length;
    return native_live_wasm_detail::IsUtf8(name);
  }

  // The next `size` bytes as their own reader, or false when the section
  // declares more than the module holds.
  [[nodiscard]] bool Take(const std::size_t size, Reader& section) {
    if (size > remaining()) {
      return false;
    }
    section = Reader(bytes_.subspan(pos_, size));
    pos_ += size;
    return true;
  }

 private:
  std::span<const std::uint8_t> bytes_;
  std::size_t pos_ = 0;
};

// One function type from the type section. Codes are the contract's
// (1 i32, 2 i64, 3 f32, 4 f64); a signature holding anything else is
// marked non-numeric, and one longer than the argument limit over-long,
// so a function or export listing it is refused rather than clipped.
// Only a signature within the limit is stored.
struct Signature final {
  std::vector<std::uint8_t> params;
  std::vector<std::uint8_t> results;
  bool numeric = true;
  bool params_over_long = false;
  bool results_over_long = false;

  [[nodiscard]] bool over_long() const {
    return params_over_long || results_over_long;
  }
};

// One value type, as its contract code, or 0 for a valid type the
// contract cannot name (v128, a reference type), with `reference`
// telling those two apart for a table's element type. False is a byte
// that is no value type at all.
[[nodiscard]] inline bool ValueType(Reader& reader,
                                    std::uint8_t& code,
                                    bool& reference) {
  reference = false;
  std::uint8_t byte = 0;
  if (!reader.Byte(byte)) {
    return false;
  }
  switch (byte) {
    case 0x7f:
      code = 1;  // i32
      return true;
    case 0x7e:
      code = 2;  // i64
      return true;
    case 0x7d:
      code = 3;  // f32
      return true;
    case 0x7c:
      code = 4;  // f64
      return true;
    case 0x7b:  // v128
      code = 0;
      return true;
    case 0x64:  // ref, then a heap type
    case 0x63: {  // ref null, then a heap type
      std::int64_t heap = 0;
      code = 0;
      reference = true;
      return reader.S33(heap);
    }
    default:
      // The abstract reference shorthands (func, extern, any, eq, i31,
      // struct, array and their bottom types) are one byte each.
      if (byte >= 0x67 && byte <= 0x70) {
        code = 0;
        reference = true;
        return true;
      }
      return false;
  }
}

[[nodiscard]] inline bool ValueTypes(Reader& reader,
                                     std::vector<std::uint8_t>& codes,
                                     Signature& signature,
                                     bool& over_long) {
  std::uint32_t count = 0;
  // Each value type takes at least one byte, so a count past the bytes
  // left is malformed before anything is allocated for it.
  if (!reader.U32(count) || count > reader.remaining()) {
    return false;
  }
  const bool store = count <= kNativeLiveWasmArgumentLimit;
  if (!store) {
    over_long = true;
  }
  for (std::uint32_t index = 0; index < count; ++index) {
    std::uint8_t code = 0;
    bool reference = false;
    if (!ValueType(reader, code, reference)) {
      return false;
    }
    if (code == 0) {
      signature.numeric = false;
    }
    if (store) {
      codes.push_back(code);
    }
  }
  return true;
}

// Limits with their flags already read: bit 0 a maximum follows, bit 2
// the bounds are 64-bit. The caller judges the other flag bits.
[[nodiscard]] inline bool Limits(Reader& reader,
                                 const std::uint32_t flags,
                                 std::uint64_t& minimum,
                                 std::uint64_t& maximum) {
  maximum = 0;
  if ((flags & 0x04) != 0) {
    if (!reader.U64(minimum) || ((flags & 0x01) != 0 && !reader.U64(maximum))) {
      return false;
    }
  } else {
    std::uint32_t narrow_minimum = 0;
    std::uint32_t narrow_maximum = 0;
    if (!reader.U32(narrow_minimum) ||
        ((flags & 0x01) != 0 && !reader.U32(narrow_maximum))) {
      return false;
    }
    minimum = narrow_minimum;
    maximum = narrow_maximum;
  }
  return (flags & 0x01) == 0 || maximum >= minimum;
}

struct MemoryType final {
  std::uint64_t initial_pages = 0;
  bool shared = false;
};

[[nodiscard]] inline bool Memory(Reader& reader, MemoryType& memory) {
  std::uint32_t flags = 0;
  if (!reader.U32(flags) || (flags & ~std::uint32_t{0x07}) != 0) {
    return false;
  }
  // A shared memory must declare its maximum; that is the threads
  // proposal's own rule, and a module breaking it is not one an instance
  // was built from.
  memory.shared = (flags & 0x02) != 0;
  if (memory.shared && (flags & 0x01) == 0) {
    return false;
  }
  std::uint64_t minimum = 0;
  std::uint64_t maximum = 0;
  if (!Limits(reader, flags, minimum, maximum)) {
    return false;
  }
  // A 32-bit memory holds at most 65536 pages however it is declared.
  if ((flags & 0x04) == 0 && (minimum > 65536 || maximum > 65536)) {
    return false;
  }
  memory.initial_pages = minimum;
  return true;
}

[[nodiscard]] inline bool Table(Reader& reader) {
  std::uint8_t code = 0;
  bool reference = false;
  // The element type is a reference type; a numeric or vector one is no
  // table.
  if (!ValueType(reader, code, reference) || !reference) {
    return false;
  }
  std::uint32_t flags = 0;
  std::uint64_t minimum = 0;
  std::uint64_t maximum = 0;
  return reader.U32(flags) && (flags & ~std::uint32_t{0x05}) == 0 &&
         Limits(reader, flags, minimum, maximum);
}

[[nodiscard]] inline bool Global(Reader& reader) {
  std::uint8_t code = 0;
  bool reference = false;
  std::uint8_t mutability = 0;
  // 0 constant, 1 variable, and the shared forms of each.
  return ValueType(reader, code, reference) && reader.Byte(mutability) &&
         mutability <= 3;
}

[[nodiscard]] inline bool Tag(Reader& reader,
                              const std::vector<Signature>& types) {
  std::uint8_t attribute = 0;
  std::uint32_t type_index = 0;
  // A tag's signature takes parameters and returns nothing. It is not
  // listed, so a parameter list past the argument limit is the module's
  // own business; a result is malformed however long it is.
  return reader.Byte(attribute) && attribute == 0 && reader.U32(type_index) &&
         type_index < types.size() && types.at(type_index).results.empty() &&
         !types.at(type_index).results_over_long;
}

// The order non-custom sections must appear in. The data count section
// sits between element and code and the tag section between memory and
// global, so the rank is not the section id.
[[nodiscard]] inline int SectionRank(const std::uint8_t id) {
  switch (id) {
    case 1:
      return 0;  // type
    case 2:
      return 1;  // import
    case 3:
      return 2;  // function
    case 4:
      return 3;  // table
    case 5:
      return 4;  // memory
    case 13:
      return 5;  // tag
    case 6:
      return 6;  // global
    case 7:
      return 7;  // export
    case 8:
      return 8;  // start
    case 9:
      return 9;  // element
    case 12:
      return 10;  // data count
    case 10:
      return 11;  // code
    case 11:
      return 12;  // data
    default:
      return -1;
  }
}

}  // namespace native_live_wasm_entry_detail

// The entry a module's bytes describe, or nullopt when the module is
// malformed or past a bound above. Memories are the exported ones, in
// export order, at their declared initial size; exports are the function
// and memory ones, in export order; functions are every imported and
// defined function in index order, each with its signature and the first
// name it is exported under, if any. The attachment is zero.
[[nodiscard]] inline std::optional<NativeLiveWasmEntry>
ParseNativeLiveWasmModuleEntry(const std::span<const std::uint8_t> module) {
  using namespace native_live_wasm_entry_detail;
  static constexpr std::array<std::uint8_t, 8> kHeader = {0x00, 0x61, 0x73, 0x6d,
                                             0x01, 0x00, 0x00, 0x00};
  if (module.size() < kHeader.size()) {
    return std::nullopt;
  }
  for (std::size_t index = 0; index < kHeader.size(); ++index) {
    if (UNSAFE_BUFFERS(module[index]) != kHeader.at(index)) {
      return std::nullopt;
    }
  }
  Reader reader(module.subspan(kHeader.size()));
  std::vector<Signature> types;
  // The type index of every function, imported first, in index order.
  std::vector<std::uint32_t> functions;
  std::vector<MemoryType> memories;
  // Index spaces the entry does not list, counted so an export naming
  // one is still judged against what the module declares.
  std::uint64_t tables = 0;
  std::uint64_t globals = 0;
  std::uint64_t tags = 0;
  NativeLiveWasmEntry entry;
  std::vector<std::optional<std::string>> export_names;
  int last_rank = -1;
  while (!reader.empty()) {
    std::uint8_t id = 0;
    std::uint32_t size = 0;
    Reader section{std::span<const std::uint8_t>()};
    if (!reader.Byte(id) || !reader.U32(size) || !reader.Take(size, section)) {
      return std::nullopt;
    }
    if (id == 0) {
      // A custom section, anywhere, says nothing to the entry past the
      // name it must still carry.
      std::string_view custom_name;
      if (!section.Name(custom_name)) {
        return std::nullopt;
      }
      continue;
    }
    const int rank = SectionRank(id);
    if (rank < 0 || rank <= last_rank) {
      return std::nullopt;
    }
    last_rank = rank;
    std::uint32_t count = 0;
    switch (id) {
      case 1: {  // type
        if (!section.U32(count) || count > section.remaining()) {
          return std::nullopt;
        }
        types.reserve(count);
        for (std::uint32_t index = 0; index < count; ++index) {
          std::uint8_t form = 0;
          Signature signature;
          // Only a function type can sign a listed function; a struct,
          // array or recursion group is refused whole rather than
          // skipped past, so no type index can drift.
          if (!section.Byte(form) || form != 0x60 ||
              !ValueTypes(section, signature.params, signature,
                          signature.params_over_long) ||
              !ValueTypes(section, signature.results, signature,
                          signature.results_over_long)) {
            return std::nullopt;
          }
          types.push_back(std::move(signature));
        }
        break;
      }
      case 2: {  // import
        if (!section.U32(count) || count > section.remaining()) {
          return std::nullopt;
        }
        for (std::uint32_t index = 0; index < count; ++index) {
          std::string_view module_name;
          std::string_view name;
          std::uint8_t kind = 0;
          if (!section.Name(module_name) || !section.Name(name) ||
              !section.Byte(kind)) {
            return std::nullopt;
          }
          switch (kind) {
            case 0: {  // function
              std::uint32_t type_index = 0;
              if (!section.U32(type_index) || type_index >= types.size() ||
                  functions.size() >= kFunctionLimit) {
                return std::nullopt;
              }
              functions.push_back(type_index);
              break;
            }
            case 1:  // table
              if (!Table(section)) {
                return std::nullopt;
              }
              ++tables;
              break;
            case 2: {  // memory
              MemoryType memory;
              if (!Memory(section, memory) ||
                  memory.initial_pages > kMemoryPageLimit ||
                  memories.size() >= kMemoryLimit) {
                return std::nullopt;
              }
              memories.push_back(memory);
              break;
            }
            case 3:  // global
              if (!Global(section)) {
                return std::nullopt;
              }
              ++globals;
              break;
            case 4:  // tag
              if (!Tag(section, types)) {
                return std::nullopt;
              }
              ++tags;
              break;
            default:
              return std::nullopt;
          }
        }
        break;
      }
      case 3: {  // function
        if (!section.U32(count) || count > section.remaining() ||
            count > kFunctionLimit - functions.size()) {
          return std::nullopt;
        }
        for (std::uint32_t index = 0; index < count; ++index) {
          std::uint32_t type_index = 0;
          if (!section.U32(type_index) || type_index >= types.size()) {
            return std::nullopt;
          }
          functions.push_back(type_index);
        }
        break;
      }
      case 5: {  // memory
        if (!section.U32(count) || count > section.remaining() ||
            count > kMemoryLimit - memories.size()) {
          return std::nullopt;
        }
        for (std::uint32_t index = 0; index < count; ++index) {
          MemoryType memory;
          if (!Memory(section, memory) ||
              memory.initial_pages > kMemoryPageLimit) {
            return std::nullopt;
          }
          memories.push_back(memory);
        }
        break;
      }
      case 7: {  // export
        if (!section.U32(count) || count > section.remaining()) {
          return std::nullopt;
        }
        export_names.assign(functions.size(), std::nullopt);
        std::unordered_set<std::string> seen;
        seen.reserve(count);
        for (std::uint32_t index = 0; index < count; ++index) {
          std::string_view name;
          std::uint8_t kind = 0;
          std::uint32_t target = 0;
          if (!section.Name(name) || !section.Byte(kind) ||
              !section.U32(target) || !seen.emplace(name).second) {
            return std::nullopt;
          }
          if (kind != 0 && kind != 2) {
            // A table, global or tag export is not listed, but its
            // index and name are still judged: a duplicate name above,
            // an index past its space here.
            const std::uint64_t space =
                kind == 1 ? tables : kind == 3 ? globals : kind == 4 ? tags : 0;
            if (kind != 1 && kind != 3 && kind != 4) {
              return std::nullopt;
            }
            if (target >= space) {
              return std::nullopt;
            }
            continue;
          }
          // A listed name the contract cannot carry back refuses the
          // module; it is never shortened to fit.
          if (name.empty() || name.size() > kNativeLiveWasmNameLimit ||
              entry.exports.size() >= kExportLimit) {
            return std::nullopt;
          }
          if (kind == 0) {
            if (target >= functions.size()) {
              return std::nullopt;
            }
            const Signature& signature = types.at(functions.at(target));
            if (!signature.numeric || signature.over_long()) {
              return std::nullopt;
            }
            entry.exports.push_back(NativeLiveWasmExportEntry{
                std::string(name), false, signature.params, signature.results});
            if (!export_names.at(target).has_value()) {
              export_names.at(target) = std::string(name);
            }
          } else {
            if (target >= memories.size()) {
              return std::nullopt;
            }
            const MemoryType& memory = memories.at(target);
            entry.exports.push_back(
                NativeLiveWasmExportEntry{std::string(name), true, {}, {}});
            entry.memories.push_back(NativeLiveWasmMemoryEntry{
                std::string(name), memory.initial_pages * kPageBytes,
                memory.shared});
          }
        }
        break;
      }
      case 8: {  // start
        std::uint32_t target = 0;
        if (!section.U32(target) || target >= functions.size()) {
          return std::nullopt;
        }
        break;
      }
      case 4:   // table
      case 6:   // global
      case 13: {  // tag
        // Counted for export index checks, skipped past by size: their
        // entries carry initializer expressions the entry never reads.
        if (!section.U32(count) || count > section.remaining()) {
          return std::nullopt;
        }
        std::uint64_t& space = id == 4 ? tables : id == 6 ? globals : tags;
        space += count;
        continue;
      }
      default:
        // Element, data count, code and data sections describe nothing
        // the entry lists; their declared size was already checked.
        continue;
    }
    if (!section.empty()) {
      return std::nullopt;
    }
  }
  entry.functions.reserve(functions.size());
  for (std::size_t index = 0; index < functions.size(); ++index) {
    const Signature& signature = types.at(functions.at(index));
    if (!signature.numeric || signature.over_long()) {
      return std::nullopt;
    }
    NativeLiveWasmFunctionEntry function;
    function.index = static_cast<std::uint32_t>(index);
    function.params = signature.params;
    function.results = signature.results;
    if (index < export_names.size()) {
      function.export_name = export_names.at(index);
    }
    entry.functions.push_back(std::move(function));
  }
  return entry;
}

}  // namespace reb

#endif  // BRAVE_COMPONENTS_REVERSE_ENGINEERING_BROWSER_COMMON_NATIVE_LIVE_WASM_ENTRY_H_

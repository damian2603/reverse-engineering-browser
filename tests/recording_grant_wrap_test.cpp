// The Windows grant-receive path of the browser relay, without Chromium:
// a RecorderReply trailed by ring_count uint64 HANDLE values the recorder
// duplicated into this process, wrapped as the owned file handle each ring
// travels as from there (base::File in the overlay, an owned HANDLE here),
// then mapped read/write and claimed as the renderer does. This pins the
// two things the Brave build cannot check early: that a DUPLICATE_SAME_ACCESS
// handle wrapped directly, with no CRT descriptor in between, still maps
// PAGE_READWRITE, and that a reply whose trailing values are not whole
// closes every handle it carried exactly once.
//
// WrapGrantedHandles below mirrors the one in
// browser/native_recording_relay.cc; keep the two in step. The pipe itself
// and cross-process duplication are covered by recording_ipc_test.cpp.
//
// Wiring: add recording_grant_wrap_test to the recording test list in
// CMakeLists.txt (the foreach linking reb_recording, for the overlay
// include path and synchronization.lib on Windows).
#include <cstdint>
#include <iostream>
#include <string>

#include "components/reverse_engineering_browser/common/native_recording_protocol.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <span>
#include <utility>
#include <vector>

#include "components/reverse_engineering_browser/common/native_recording_ring.h"
#endif

namespace {

int failures = 0;

void Expect(const bool condition, const std::string& what) {
  if (!condition) {
    std::cerr << "FAIL " << what << '\n';
    ++failures;
  }
}

#if defined(_WIN32)
using namespace reb::recording;

// The base::File of the overlay, reduced to the ownership this test checks:
// the HANDLE is owned as it stands and closed with the wrapper.
struct OwnedHandle final {
  HANDLE handle = INVALID_HANDLE_VALUE;
  OwnedHandle() = default;
  explicit OwnedHandle(const HANDLE value) : handle(value) {}
  OwnedHandle(const OwnedHandle&) = delete;
  OwnedHandle& operator=(const OwnedHandle&) = delete;
  OwnedHandle(OwnedHandle&& other) noexcept
      : handle(std::exchange(other.handle, INVALID_HANDLE_VALUE)) {}
  OwnedHandle& operator=(OwnedHandle&& other) noexcept {
    if (this != &other) {
      Reset();
      handle = std::exchange(other.handle, INVALID_HANDLE_VALUE);
    }
    return *this;
  }
  ~OwnedHandle() { Reset(); }
  void Reset() {
    if (handle != nullptr && handle != INVALID_HANDLE_VALUE) {
      CloseHandle(handle);
    }
    handle = INVALID_HANDLE_VALUE;
  }
};

// Mirror of WrapGrantedHandles in native_recording_relay.cc.
bool WrapGrantedHandles(const std::span<const std::uint64_t> values,
                        std::vector<OwnedHandle>& rings) {
  std::array<HANDLE, kMaxRingsPerGrant> handles{};
  std::size_t taken = 0;
  bool whole = true;
  for (const std::uint64_t value : values) {
    const HANDLE handle = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(value));
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        value != static_cast<std::uint64_t>(static_cast<std::uintptr_t>(value))) {
      whole = false;
      continue;
    }
    if (std::find(handles.begin(), handles.begin() + taken, handle) != handles.begin() + taken) {
      whole = false;
      continue;
    }
    handles[taken++] = handle;
  }
  if (!whole) {
    for (std::size_t index = 0; index < taken; ++index) {
      CloseHandle(handles[index]);
    }
    return false;
  }
  rings.reserve(values.size());
  for (std::size_t index = 0; index < taken; ++index) {
    rings.emplace_back(handles[index]);
  }
  return true;
}

// Mirror of the relay's ReceiveReplyLocked shape checks over one wire
// buffer: exact reply, shape judged before ring_count is trusted for the
// trailing length, exact trailing values, wrap, ReplyIsWhole.
bool ReceiveGrant(const std::span<const std::byte> wire,
                  RecorderReply& reply,
                  std::vector<OwnedHandle>& rings) {
  rings.clear();
  if (wire.size() < sizeof(reply)) {
    return false;
  }
  std::memcpy(&reply, wire.data(), sizeof(reply));
  if (reply.magic != kRecorderMagic || reply.version != kRecorderProtocolVersion ||
      reply.ring_count > kMaxRingsPerGrant) {
    return false;
  }
  const std::size_t trailing_bytes =
      static_cast<std::size_t>(reply.ring_count) * sizeof(std::uint64_t);
  if (wire.size() < sizeof(reply) + trailing_bytes) {
    return false;
  }
  std::array<std::uint64_t, kMaxRingsPerGrant> values{};
  std::memcpy(values.data(), wire.data() + sizeof(reply), trailing_bytes);
  const std::span<const std::uint64_t> trailing = std::span(values).first(reply.ring_count);
  if (!WrapGrantedHandles(trailing, rings) || !ReplyIsWhole(reply, rings.size())) {
    rings.clear();
    return false;
  }
  return true;
}

bool HandleIsClosed(const HANDLE handle) {
  DWORD flags = 0;
  return GetHandleInformation(handle, &flags) == FALSE &&
         GetLastError() == ERROR_INVALID_HANDLE;
}

// A ring file as the recorder grants it: header initialized, then a handle
// duplicated with DUPLICATE_SAME_ACCESS, non-inheritable, as SendReply does
// into the browser process. Duplicating within this process gives the same
// access and inheritance the cross-process value carries.
struct GrantedRingFile final {
  std::filesystem::path path;
  OwnedHandle file;
  std::uint64_t duplicated_value = 0;

  ~GrantedRingFile() {
    file.Reset();
    std::error_code ignored;
    std::filesystem::remove(path, ignored);
  }
};

bool MakeRingFile(const std::filesystem::path& path,
                  const std::uint64_t stream,
                  GrantedRingFile& out) {
  out.path = path;
  const HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }
  out.file = OwnedHandle(handle);
  constexpr std::uint64_t kCapacity = 512;
  LARGE_INTEGER size{};
  size.QuadPart = static_cast<LONGLONG>(RingView::FileBytes(kCapacity));
  if (SetFilePointerEx(handle, size, nullptr, FILE_BEGIN) == FALSE ||
      SetEndOfFile(handle) == FALSE) {
    return false;
  }
  const HANDLE mapping = CreateFileMappingW(handle, nullptr, PAGE_READWRITE, 0, 0, nullptr);
  if (mapping == nullptr) {
    return false;
  }
  void* const view = MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
  if (view == nullptr) {
    CloseHandle(mapping);
    return false;
  }
  RingView::Initialize(view, kCapacity, stream, 1, 1);
  UnmapViewOfFile(view);
  CloseHandle(mapping);

  HANDLE duplicated = nullptr;
  if (DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &duplicated, 0, FALSE,
                      DUPLICATE_SAME_ACCESS) == FALSE) {
    return false;
  }
  out.duplicated_value =
      static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(duplicated));
  return true;
}

std::vector<std::byte> WireFor(const RecorderReply& reply,
                               const std::span<const std::uint64_t> values) {
  std::vector<std::byte> wire(sizeof(reply) + values.size() * sizeof(std::uint64_t));
  std::memcpy(wire.data(), &reply, sizeof(reply));
  if (!values.empty()) {
    std::memcpy(wire.data() + sizeof(reply), values.data(),
                values.size() * sizeof(std::uint64_t));
  }
  return wire;
}
#endif  // defined(_WIN32)

}  // namespace

int main() {
  using namespace reb::recording;

  // The shape gate both platforms share, before any trailing length is
  // trusted: a whole reply names exactly the rings it carries.
  RecorderReply shape;
  shape.ring_count = 2;
  Expect(ReplyIsWhole(shape, 2), "a reply with its rings is whole");
  Expect(!ReplyIsWhole(shape, 1), "a reply short a ring is not whole");
  shape.ring_count = kMaxRingsPerGrant + 1;
  Expect(!ReplyIsWhole(shape, kMaxRingsPerGrant + 1), "an over-full grant is not whole");

#if defined(_WIN32)
  const std::filesystem::path directory =
      std::filesystem::temp_directory_path() /
      ("reb-grant-wrap-test-" + std::to_string(GetCurrentProcessId()));
  std::error_code ignored;
  std::filesystem::create_directories(directory, ignored);

  GrantedRingFile main_ring;
  GrantedRingFile worker_ring;
  Expect(MakeRingFile(directory / "main.ring", 1, main_ring), "the main ring file is made");
  Expect(MakeRingFile(directory / "worker.ring", 2, worker_ring), "the worker ring file is made");
  if (failures != 0) {
    return 1;
  }

  // A whole grant: reply plus trailing duplicated handles, wrapped, then
  // each ring mapped read/write through the wrapped handle alone and
  // claimed, as the renderer does with the base::File Mojo duplicated on.
  RecorderReply reply;
  reply.status = RecorderStatus::kOk;
  reply.ring_count = 2;
  reply.rings[0] = {1, 512, RingRole::kMain, 0};
  reply.rings[1] = {2, 512, RingRole::kWorker, 0};
  const std::array<std::uint64_t, 2> values = {main_ring.duplicated_value,
                                               worker_ring.duplicated_value};
  RecorderReply received;
  std::vector<OwnedHandle> rings;
  Expect(ReceiveGrant(WireFor(reply, values), received, rings) && rings.size() == 2,
         "a whole grant is received and wrapped");
  for (std::size_t index = 0; index < rings.size(); ++index) {
    const HANDLE mapping =
        CreateFileMappingW(rings[index].handle, nullptr, PAGE_READWRITE, 0, 0, nullptr);
    Expect(mapping != nullptr, "a wrapped ring handle maps read/write");
    if (mapping == nullptr) {
      continue;
    }
    void* const view = MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
    Expect(view != nullptr, "a wrapped ring view is mapped");
    if (view != nullptr) {
      RingView ring;
      Expect(ring.Attach(view, static_cast<std::size_t>(RingView::FileBytes(512))),
             "the mapped ring attaches");
      Expect(RingProducer::TryClaim(ring, GetCurrentProcessId(), 1, kThreadMain),
             "the mapped ring is claimed");
      ring.Slot(0)->store(0x52454231, std::memory_order_release);
      Expect(ring.Slot(0)->load(std::memory_order_acquire) == 0x52454231,
             "a word stored through the wrapped handle reads back");
      UnmapViewOfFile(view);
    }
    CloseHandle(mapping);
  }
  rings.clear();

  // A trailing value that is no handle refuses the grant and closes the
  // valid handles it arrived with, exactly once each.
  for (const std::uint64_t bad :
       {std::uint64_t{0},
        static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(INVALID_HANDLE_VALUE))}) {
    GrantedRingFile spare;
    Expect(MakeRingFile(directory / "spare.ring", 3, spare), "a spare ring file is made");
    const HANDLE carried =
        reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(spare.duplicated_value));
    const std::array<std::uint64_t, 2> mixed = {spare.duplicated_value, bad};
    RecorderReply refused_reply;
    std::vector<OwnedHandle> refused;
    Expect(!ReceiveGrant(WireFor(reply, mixed), refused_reply, refused) && refused.empty(),
           "a grant trailing a non-handle is refused whole");
    Expect(HandleIsClosed(carried), "the valid handle beside it was closed");
  }

  // The same handle twice is not two rings: wrapping both would close it
  // twice, so the grant is refused and the handle closed once.
  {
    GrantedRingFile spare;
    Expect(MakeRingFile(directory / "spare.ring", 4, spare), "a spare ring file is made");
    const HANDLE carried =
        reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(spare.duplicated_value));
    const std::array<std::uint64_t, 2> doubled = {spare.duplicated_value,
                                                  spare.duplicated_value};
    RecorderReply refused_reply;
    std::vector<OwnedHandle> refused;
    Expect(!ReceiveGrant(WireFor(reply, doubled), refused_reply, refused) && refused.empty(),
           "a grant trailing one handle twice is refused whole");
    Expect(HandleIsClosed(carried), "the doubled handle was closed");
  }

  // A reply whose shape is not whole is refused before its trailing values
  // are read as handles at all.
  {
    RecorderReply broken = reply;
    broken.magic = 0;
    RecorderReply refused_reply;
    std::vector<OwnedHandle> refused;
    Expect(!ReceiveGrant(WireFor(broken, values), refused_reply, refused) && refused.empty(),
           "a reply with the wrong magic is refused");
  }
#else
  std::cout << "recording grant wrap checks are Windows-only; shape checks ran\n";
#endif

  if (failures != 0) {
    std::cerr << failures << " recording grant wrap checks failed\n";
    return 1;
  }
  std::cout << "recording grant wrap checks passed\n";
  return 0;
}

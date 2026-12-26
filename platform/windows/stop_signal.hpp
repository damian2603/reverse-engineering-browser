#ifndef REB_PLATFORM_WINDOWS_STOP_SIGNAL_HPP_
#define REB_PLATFORM_WINDOWS_STOP_SIGNAL_HPP_

#ifndef _WIN32
#error "The REB Windows stop signal is Windows-only."
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <thread>

namespace reb::windows {

enum class StopReason : LONG { kNone = 0, kCaptureStop = 1, kSessionEnd = 2 };

// One local aggregate stop event wakes every blocking operation in this
// process. Two same-user named events carry the reason across processes:
//   Local\\REB.Stop.v1.<session-id>.capture
//   Local\\REB.Stop.v1.<session-id>.session
// CaptureStop leaves the browser alive; SessionEnd closes the session.
// Console control events always mean SessionEnd.
class StopSignal final {
 public:
  enum class WaitResult {
    kIoReady,
    kStopRequested,
    kTimedOut,
    kFailed,
  };

  StopSignal() noexcept = default;
  ~StopSignal();

  StopSignal(const StopSignal&) = delete;
  StopSignal& operator=(const StopSignal&) = delete;
  StopSignal(StopSignal&&) = delete;
  StopSignal& operator=(StopSignal&&) = delete;

  [[nodiscard]] static std::wstring CaptureStopEventName(std::uint64_t session_id);
  [[nodiscard]] static std::wstring SessionEndEventName(std::uint64_t session_id);

  // session_id zero installs only the process-local event (used by standalone
  // helpers). A live broker/receiver passes its nonzero session ID so the Rust
  // backend can signal it through the two named events.
  [[nodiscard]] bool Install(std::uint64_t session_id, std::string& error);
  [[nodiscard]] bool Install(std::string& error) { return Install(0, error); }
  [[nodiscard]] bool RequestStop(StopReason reason, std::string& error);
  [[nodiscard]] bool RequestStop(std::string& error) {
    return RequestStop(StopReason::kSessionEnd, error);
  }
  [[nodiscard]] bool Requested() const noexcept;
  [[nodiscard]] StopReason reason() const noexcept;

  // Waits for either a completed overlapped I/O event or this aggregate stop
  // event. The monitor thread translates the named cross-process events into
  // this process-local event before returning.
  [[nodiscard]] WaitResult WaitForIoOrStop(HANDLE io_event,
                                           DWORD timeout_ms,
                                           std::string& error) const;
  [[nodiscard]] WaitResult WaitForStop(DWORD timeout_ms, std::string& error) const;

  [[nodiscard]] HANDLE native_handle() const noexcept { return event_; }
  [[nodiscard]] bool valid() const noexcept { return event_ != nullptr; }

  void Close() noexcept;

 private:
  void MonitorNamedEvents() noexcept;
  void SetReasonAndSignal(StopReason reason) noexcept;

  HANDLE event_ = nullptr;
  HANDLE capture_stop_event_ = nullptr;
  HANDLE session_end_event_ = nullptr;
  HANDLE monitor_shutdown_event_ = nullptr;
  std::thread monitor_thread_;
  bool console_handler_registered_ = false;
};

}  // namespace reb::windows

#endif  // REB_PLATFORM_WINDOWS_STOP_SIGNAL_HPP_

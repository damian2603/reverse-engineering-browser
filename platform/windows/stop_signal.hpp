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

#include <string>

namespace reb::windows {

// A process-local, manual-reset stop event. Console control events are mapped
// to the same event; SCM/service-control integrations can call RequestStop()
// from their control callback. The event HANDLE is borrowed and remains valid
// until this object is destroyed.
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

  [[nodiscard]] bool Install(std::string& error);
  [[nodiscard]] bool RequestStop(std::string& error);
  [[nodiscard]] bool Requested() const noexcept;

  // Waits for either a completed overlapped I/O event or this stop event.
  // Stop wins only when its handle is the signaled object; callers must still
  // CancelIoEx and reap their OVERLAPPED operation before releasing storage.
  [[nodiscard]] WaitResult WaitForIoOrStop(HANDLE io_event,
                                           DWORD timeout_ms,
                                           std::string& error) const;
  [[nodiscard]] WaitResult WaitForStop(DWORD timeout_ms,
                                       std::string& error) const noexcept;

  [[nodiscard]] HANDLE native_handle() const noexcept { return event_; }
  [[nodiscard]] bool valid() const noexcept { return event_ != nullptr; }

  void Close() noexcept;

 private:
  HANDLE event_ = nullptr;
  bool console_handler_registered_ = false;
};

}  // namespace reb::windows

#endif  // REB_PLATFORM_WINDOWS_STOP_SIGNAL_HPP_

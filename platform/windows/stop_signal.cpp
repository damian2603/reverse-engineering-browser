#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "stop_signal.hpp"

#include <utility>

namespace reb::windows {
namespace {

SRWLOCK g_handler_lock = SRWLOCK_INIT;
HANDLE g_stop_event = nullptr;

bool IsStopControlEvent(const DWORD control) noexcept {
  switch (control) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
      return true;
    default:
      return false;
  }
}

BOOL WINAPI ConsoleControlHandler(const DWORD control) noexcept {
  if (!IsStopControlEvent(control)) {
    return FALSE;
  }

  AcquireSRWLockShared(&g_handler_lock);
  const HANDLE event = g_stop_event;
  const BOOL handled = event != nullptr && SetEvent(event);
  ReleaseSRWLockShared(&g_handler_lock);
  return handled;
}

std::string ErrorText(const char* operation, const DWORD code) {
  return std::string(operation) + " failed with Win32 error " + std::to_string(code);
}

}  // namespace

StopSignal::~StopSignal() {
  Close();
}

bool StopSignal::Install(std::string& error) {
  if (event_ != nullptr) {
    error = "StopSignal is already installed";
    return false;
  }

  HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (event == nullptr) {
    error = ErrorText("CreateEventW(stop signal)", GetLastError());
    return false;
  }

  AcquireSRWLockExclusive(&g_handler_lock);
  if (g_stop_event != nullptr) {
    ReleaseSRWLockExclusive(&g_handler_lock);
    CloseHandle(event);
    error = "Only one process-wide Windows StopSignal may be installed";
    return false;
  }
  g_stop_event = event;
  ReleaseSRWLockExclusive(&g_handler_lock);

  if (!SetConsoleCtrlHandler(ConsoleControlHandler, TRUE)) {
    const DWORD code = GetLastError();
    AcquireSRWLockExclusive(&g_handler_lock);
    if (g_stop_event == event) {
      g_stop_event = nullptr;
    }
    ReleaseSRWLockExclusive(&g_handler_lock);
    CloseHandle(event);
    error = ErrorText("SetConsoleCtrlHandler(register)", code);
    return false;
  }

  event_ = event;
  console_handler_registered_ = true;
  error.clear();
  return true;
}

bool StopSignal::RequestStop(std::string& error) {
  if (event_ == nullptr) {
    error = "StopSignal is not installed";
    return false;
  }
  if (!SetEvent(event_)) {
    error = ErrorText("SetEvent(stop signal)", GetLastError());
    return false;
  }
  error.clear();
  return true;
}

bool StopSignal::Requested() const noexcept {
  return event_ != nullptr && WaitForSingleObject(event_, 0) == WAIT_OBJECT_0;
}

StopSignal::WaitResult StopSignal::WaitForIoOrStop(const HANDLE io_event,
                                                   const DWORD timeout_ms,
                                                   std::string& error) const {
  if (event_ == nullptr || io_event == nullptr || io_event == INVALID_HANDLE_VALUE ||
      io_event == event_) {
    error = "WaitForIoOrStop requires distinct valid I/O and stop events";
    return WaitResult::kFailed;
  }

  const HANDLE events[] = {event_, io_event};
  const DWORD result = WaitForMultipleObjects(2, events, FALSE, timeout_ms);
  switch (result) {
    case WAIT_OBJECT_0:
      error.clear();
      return WaitResult::kStopRequested;
    case WAIT_OBJECT_0 + 1:
      error.clear();
      return WaitResult::kIoReady;
    case WAIT_TIMEOUT:
      error.clear();
      return WaitResult::kTimedOut;
    case WAIT_FAILED:
      error = ErrorText("WaitForMultipleObjects(stop/I/O)", GetLastError());
      return WaitResult::kFailed;
    default:
      error = ErrorText("WaitForMultipleObjects(unexpected result)", result);
      return WaitResult::kFailed;
  }
}

StopSignal::WaitResult StopSignal::WaitForStop(const DWORD timeout_ms, std::string& error) const {
  if (event_ == nullptr) {
    error = "StopSignal is not installed";
    return WaitResult::kFailed;
  }
  const DWORD result = WaitForSingleObject(event_, timeout_ms);
  if (result == WAIT_OBJECT_0) {
    error.clear();
    return WaitResult::kStopRequested;
  }
  if (result == WAIT_TIMEOUT) {
    error.clear();
    return WaitResult::kTimedOut;
  }
  error = ErrorText("WaitForSingleObject(stop signal)",
                    result == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE);
  return WaitResult::kFailed;
}

void StopSignal::Close() noexcept {
  if (event_ == nullptr) {
    return;
  }

  if (console_handler_registered_) {
    (void)SetConsoleCtrlHandler(ConsoleControlHandler, FALSE);
  }

  AcquireSRWLockExclusive(&g_handler_lock);
  if (g_stop_event == event_) {
    g_stop_event = nullptr;
  }
  ReleaseSRWLockExclusive(&g_handler_lock);

  (void)CloseHandle(event_);
  event_ = nullptr;
  console_handler_registered_ = false;
}

}  // namespace reb::windows

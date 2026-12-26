#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "stop_signal.hpp"

#include "local_ipc.hpp"

#include <sddl.h>

#include <exception>
#include <utility>

namespace reb::windows {
namespace {

SRWLOCK g_handler_lock = SRWLOCK_INIT;
HANDLE g_stop_event = nullptr;
volatile LONG g_stop_reason = static_cast<LONG>(StopReason::kNone);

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
  if (event != nullptr) {
    // A real session end supersedes an earlier capture-only stop.
    static_cast<void>(
        InterlockedExchange(&g_stop_reason, static_cast<LONG>(StopReason::kSessionEnd)));
  }
  const BOOL handled = event != nullptr && SetEvent(event);
  ReleaseSRWLockShared(&g_handler_lock);
  return handled;
}

std::string ErrorText(const char* operation, const DWORD code) {
  return std::string(operation) + " failed with Win32 error " + std::to_string(code);
}

bool CreatePrivateNamedEvent(const std::wstring& name, HANDLE& output, std::string& error) {
  std::wstring sid;
  if (!CurrentUserSid(sid, error)) {
    return false;
  }
  const std::wstring sddl = L"O:" + sid + L"D:P(A;;GA;;;" + sid + L")";
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                            &descriptor, nullptr)) {
    error = ErrorText("ConvertStringSecurityDescriptorToSecurityDescriptorW(stop event)",
                      GetLastError());
    return false;
  }

  SECURITY_ATTRIBUTES security{};
  security.nLength = static_cast<DWORD>(sizeof(security));
  security.lpSecurityDescriptor = descriptor;
  security.bInheritHandle = FALSE;
  HANDLE event = CreateEventW(&security, TRUE, FALSE, name.c_str());
  const DWORD create_error = event == nullptr ? GetLastError() : ERROR_SUCCESS;
  static_cast<void>(LocalFree(descriptor));
  if (event == nullptr) {
    error = ErrorText("CreateEventW(named stop event)", create_error);
    SetLastError(create_error);
    return false;
  }
  output = event;
  error.clear();
  return true;
}

}  // namespace

std::wstring StopSignal::CaptureStopEventName(const std::uint64_t session_id) {
  return L"Local\\REB.Stop.v1." + std::to_wstring(session_id) + L".capture";
}

std::wstring StopSignal::SessionEndEventName(const std::uint64_t session_id) {
  return L"Local\\REB.Stop.v1." + std::to_wstring(session_id) + L".session";
}

StopSignal::~StopSignal() {
  Close();
}

bool StopSignal::Install(const std::uint64_t session_id, std::string& error) {
  if (event_ != nullptr) {
    error = "StopSignal is already installed";
    return false;
  }

  event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (event_ == nullptr) {
    error = ErrorText("CreateEventW(local stop signal)", GetLastError());
    return false;
  }

  if (session_id != 0) {
    if (!CreatePrivateNamedEvent(CaptureStopEventName(session_id), capture_stop_event_, error) ||
        !CreatePrivateNamedEvent(SessionEndEventName(session_id), session_end_event_, error)) {
      Close();
      return false;
    }
    monitor_shutdown_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (monitor_shutdown_event_ == nullptr) {
      error = ErrorText("CreateEventW(stop monitor shutdown)", GetLastError());
      Close();
      return false;
    }
  }

  AcquireSRWLockExclusive(&g_handler_lock);
  if (g_stop_event != nullptr) {
    ReleaseSRWLockExclusive(&g_handler_lock);
    error = "Only one process-wide Windows StopSignal may be installed";
    Close();
    return false;
  }
  static_cast<void>(InterlockedExchange(&g_stop_reason, static_cast<LONG>(StopReason::kNone)));
  g_stop_event = event_;
  ReleaseSRWLockExclusive(&g_handler_lock);

  if (!SetConsoleCtrlHandler(ConsoleControlHandler, TRUE)) {
    const DWORD code = GetLastError();
    error = ErrorText("SetConsoleCtrlHandler(register)", code);
    Close();
    return false;
  }
  console_handler_registered_ = true;

  if (monitor_shutdown_event_ != nullptr) {
    try {
      monitor_thread_ = std::thread(&StopSignal::MonitorNamedEvents, this);
    } catch (const std::exception& exception) {
      error = std::string("Starting named stop-event monitor failed: ") + exception.what();
      Close();
      return false;
    }
  }

  error.clear();
  return true;
}

bool StopSignal::RequestStop(const StopReason reason, std::string& error) {
  if (event_ == nullptr) {
    error = "StopSignal is not installed";
    return false;
  }
  if (reason == StopReason::kNone) {
    error = "RequestStop requires a nonzero stop reason";
    return false;
  }
  SetReasonAndSignal(reason);
  if (WaitForSingleObject(event_, 0) != WAIT_OBJECT_0) {
    error = ErrorText("SetEvent(stop signal)", GetLastError());
    return false;
  }
  error.clear();
  return true;
}

bool StopSignal::Requested() const noexcept {
  return event_ != nullptr && WaitForSingleObject(event_, 0) == WAIT_OBJECT_0;
}

StopReason StopSignal::reason() const noexcept {
  const LONG value = InterlockedCompareExchange(const_cast<volatile LONG*>(&g_stop_reason),
                                                static_cast<LONG>(StopReason::kNone),
                                                static_cast<LONG>(StopReason::kNone));
  if (value == static_cast<LONG>(StopReason::kCaptureStop)) {
    return StopReason::kCaptureStop;
  }
  if (value == static_cast<LONG>(StopReason::kSessionEnd)) {
    return StopReason::kSessionEnd;
  }
  return StopReason::kNone;
}

void StopSignal::SetReasonAndSignal(const StopReason reason) noexcept {
  if (reason == StopReason::kSessionEnd) {
    // Session end is stronger than capture stop, and may arrive later.
    static_cast<void>(
        InterlockedExchange(&g_stop_reason, static_cast<LONG>(StopReason::kSessionEnd)));
  } else if (reason == StopReason::kCaptureStop) {
    static_cast<void>(InterlockedCompareExchange(&g_stop_reason,
                                                 static_cast<LONG>(StopReason::kCaptureStop),
                                                 static_cast<LONG>(StopReason::kNone)));
  }
  if (event_ != nullptr) {
    static_cast<void>(SetEvent(event_));
  }
}

void StopSignal::MonitorNamedEvents() noexcept {
  const HANDLE events[] = {session_end_event_, capture_stop_event_, monitor_shutdown_event_};
  for (;;) {
    const DWORD result = WaitForMultipleObjects(3, events, FALSE, INFINITE);
    if (result == WAIT_OBJECT_0) {
      SetReasonAndSignal(StopReason::kSessionEnd);
      return;
    }
    if (result == WAIT_OBJECT_0 + 1) {
      SetReasonAndSignal(StopReason::kCaptureStop);
      // The named events are manual-reset so a sender cannot be lost while
      // the monitor is waking. Reset only the capture event; then keep
      // listening for a stronger session-end request.
      static_cast<void>(ResetEvent(capture_stop_event_));
      continue;
    }
    if (result == WAIT_OBJECT_0 + 2) {
      return;
    }
    if (result == WAIT_FAILED) {
      SetReasonAndSignal(StopReason::kSessionEnd);
      return;
    }
  }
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
  if (monitor_shutdown_event_ != nullptr) {
    static_cast<void>(SetEvent(monitor_shutdown_event_));
  }
  if (monitor_thread_.joinable()) {
    monitor_thread_.join();
  }

  if (console_handler_registered_) {
    (void)SetConsoleCtrlHandler(ConsoleControlHandler, FALSE);
  }

  AcquireSRWLockExclusive(&g_handler_lock);
  if (g_stop_event == event_) {
    g_stop_event = nullptr;
  }
  ReleaseSRWLockExclusive(&g_handler_lock);

  if (monitor_shutdown_event_ != nullptr) {
    (void)CloseHandle(monitor_shutdown_event_);
  }
  if (session_end_event_ != nullptr) {
    (void)CloseHandle(session_end_event_);
  }
  if (capture_stop_event_ != nullptr) {
    (void)CloseHandle(capture_stop_event_);
  }
  if (event_ != nullptr) {
    (void)CloseHandle(event_);
  }
  static_cast<void>(InterlockedExchange(&g_stop_reason, static_cast<LONG>(StopReason::kNone)));
  monitor_shutdown_event_ = nullptr;
  session_end_event_ = nullptr;
  capture_stop_event_ = nullptr;
  event_ = nullptr;
  console_handler_registered_ = false;
}

}  // namespace reb::windows

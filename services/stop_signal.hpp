#ifndef REB_SERVICES_STOP_SIGNAL_HPP_
#define REB_SERVICES_STOP_SIGNAL_HPP_

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#endif

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <initializer_list>
#include <string>

#if defined(_WIN32)
#include "reb/evidence_guard.hpp"
#endif
#include "reb/local_ipc.hpp"

namespace reb::services {

// A stop request that every blocking wait observes.
//
// A handler that only sets a flag loses a signal that arrives after a wait
// checked the flag and before it blocked, or while the service was busy and
// not blocked at all: the service then waits for its peer's next byte,
// connection or session deadline, which an idle browser never sends. The
// handler therefore also writes to a pipe that every wait polls beside its
// descriptor. Nothing drains the pipe, so once written it wakes every later
// wait too.
//
// Windows has no signal pipe and no poll on a named pipe, so the stop is a
// manual-reset event the console handler sets, and a wait checks the pipe
// (LocalIpcReadableNow) beside that event every few milliseconds. The check
// interval bounds stop latency, never correctness: the event stays set, so
// every later wait sees the stop too, exactly as the undrained pipe does.
// Console Ctrl+C and Ctrl+Break arrive as SIGINT/SIGBREAK through the CRT;
// there is no SIGUSR1, so a capture-stop distinct from session end is the
// named event InstallCaptureStopEvent creates and the backend signals.
class StopSignal final {
 public:
  // The Signal() value a capture-stop reports: SIGUSR1 where it exists, a
  // value no console signal uses on Windows. Session-end stops are the
  // console/termination signals; anything else is a capture-stop.
#if defined(SIGUSR1)
  static constexpr int kCaptureStopSignal = SIGUSR1;
#else
  static constexpr int kCaptureStopSignal = -1001;
#endif

  enum class Wait { kReady, kStopped, kTimedOut, kInterrupted, kFailed };

  // Routes each signal to the stop request. False, with errno set, when the
  // pipe or a handler cannot be installed. Call once, before any wait.
  static bool Install(const std::initializer_list<int> signals) noexcept {
#if defined(_WIN32)
    if (stop_event_.load(std::memory_order_relaxed) != nullptr) {
      return true;
    }
    const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) {
      errno = EIO;
      return false;
    }
    stop_event_.store(event, std::memory_order_relaxed);
    for (const int number : signals) {
      if (std::signal(number, Request) == SIG_ERR) {
        errno = EINVAL;
        return false;
      }
    }
    return true;
#else
    int descriptors[2] = {-1, -1};
    if (pipe(descriptors) != 0) {
      return false;
    }
    for (const int descriptor : descriptors) {
      const int flags = fcntl(descriptor, F_GETFL);
      if (flags < 0 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) != 0 ||
          fcntl(descriptor, F_SETFD, FD_CLOEXEC) != 0) {
        const int error = errno;
        close(descriptors[0]);
        close(descriptors[1]);
        errno = error;
        return false;
      }
    }
    read_end_.store(descriptors[0], std::memory_order_relaxed);
    write_end_.store(descriptors[1], std::memory_order_relaxed);
    struct sigaction action {};
    action.sa_handler = Request;
    // Waits learn of a stop from the pipe, never from EINTR, so every other
    // interrupted call can restart.
    action.sa_flags = SA_RESTART;
    sigemptyset(&action.sa_mask);
    for (const int number : signals) {
      if (sigaction(number, &action, nullptr) != 0) {
        return false;
      }
    }
    return true;
#endif
  }

  // Creates the Windows capture-stop named event for a broker --socket path
  // (Local\reb-capture-stop-<hash>, reb::CaptureStopEventNameForSocketPath):
  // manual-reset, a protected DACL granting the current user alone, created
  // before the listening line so whoever can read that line can signal it.
  // Refuses when the name already exists, as the pipe's first instance
  // refuses a held endpoint: an event another process created first is not
  // this session's to wait on. A no-op on POSIX, where SIGUSR1 is the
  // channel. Call once, after Install.
  [[nodiscard]] static bool InstallCaptureStopEvent(const std::string& socket_path,
                                                    std::string& error) {
#if defined(_WIN32)
    if (capture_event_.load(std::memory_order_relaxed) != nullptr) {
      error = "the capture-stop event is already installed";
      return false;
    }
    evidence_detail::UserOnlySecurity security;
    if (!security.valid()) {
      error = "unable to build the capture-stop event security descriptor";
      return false;
    }
    const std::string name = CaptureStopEventNameForSocketPath(socket_path);
    const std::wstring wide_name(name.begin(), name.end());
    const HANDLE event = CreateEventW(security.attributes(), TRUE, FALSE, wide_name.c_str());
    const DWORD failure = GetLastError();
    if (event == nullptr) {
      error = "unable to create the capture-stop event " + name + " (Windows error " +
              std::to_string(failure) + ")";
      return false;
    }
    if (failure == ERROR_ALREADY_EXISTS) {
      CloseHandle(event);
      error = "the capture-stop event " + name + " already exists";
      return false;
    }
    capture_event_.store(event, std::memory_order_relaxed);
    return true;
#else
    static_cast<void>(socket_path);
    error.clear();
    return true;
#endif
  }

  // Closes the capture-stop event; the name vanishes with the last handle,
  // so a later session over the same socket path creates its own.
  static void CloseCaptureStopEvent() noexcept {
#if defined(_WIN32)
    const HANDLE event = capture_event_.exchange(nullptr, std::memory_order_relaxed);
    if (event != nullptr) {
      CloseHandle(event);
    }
#endif
  }

  [[nodiscard]] static bool Requested() noexcept {
    if (requested_ == 0) {
      PollCaptureStopEvent();
    }
    return requested_ != 0;
  }

  // The signal that made the first stop request, 0 before any. A service that
  // is stopped for two reasons reads which one it was: the same stop can mean
  // "the session is ending and the peer is going away" or "stop recording
  // while the peer carries on".
  [[nodiscard]] static int Signal() noexcept { return static_cast<int>(signal_); }

  // Waits until `descriptor` is readable or has hung up, `timeout_ms` passes
  // (-1 waits without a deadline) or a stop is requested. A stop wins when
  // both are ready. kInterrupted lets the caller recompute its deadline.
  [[nodiscard]] static Wait Readable(const int descriptor, const int timeout_ms) noexcept {
    if (Requested()) {
      return Wait::kStopped;
    }
#if defined(_WIN32)
    return WaitWindows(descriptor, timeout_ms, true);
#else
    pollfd waits[2] = {{descriptor, static_cast<short>(POLLIN), 0},
                       {read_end_.load(std::memory_order_relaxed), static_cast<short>(POLLIN), 0}};
    const int ready = poll(waits, 2, timeout_ms);
    if (ready > 0) {
      return Requested() || waits[1].revents != 0 ? Wait::kStopped : Wait::kReady;
    }
    if (ready == 0) {
      return Wait::kTimedOut;
    }
    return errno == EINTR ? Wait::kInterrupted : Wait::kFailed;
#endif
  }

  // The same wait with the stop request ignored, for the drain after a stop:
  // what the peer already sent is still read, bounded by the caller's
  // deadline alone.
  [[nodiscard]] static Wait ReadableIgnoringStop(const int descriptor,
                                                 const int timeout_ms) noexcept {
#if defined(_WIN32)
    return WaitWindows(descriptor, timeout_ms, false);
#else
    pollfd wait{descriptor, static_cast<short>(POLLIN), 0};
    const int ready = poll(&wait, 1, timeout_ms);
    if (ready > 0) {
      return Wait::kReady;
    }
    if (ready == 0) {
      return Wait::kTimedOut;
    }
    return errno == EINTR ? Wait::kInterrupted : Wait::kFailed;
#endif
  }

 private:
  // A signaled capture-stop event is a stop request like any other, first
  // one wins: polling it here, where every wait already looks, bounds its
  // latency by the wait slice and needs no watcher thread.
  static void PollCaptureStopEvent() noexcept {
#if defined(_WIN32)
    const HANDLE event = capture_event_.load(std::memory_order_relaxed);
    if (event != nullptr && WaitForSingleObject(event, 0) == WAIT_OBJECT_0) {
      Request(kCaptureStopSignal);
    }
#endif
  }

#if defined(_WIN32)
  [[nodiscard]] static Wait WaitWindows(const int descriptor,
                                        const int timeout_ms,
                                        const bool honor_stop) noexcept {
    const auto deadline =
        timeout_ms < 0 ? std::chrono::steady_clock::time_point::max()
                       : std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
      if (honor_stop && Requested()) {
        return Wait::kStopped;
      }
      bool failed = false;
      if (LocalIpcReadableNow(descriptor, failed)) {
        return honor_stop && Requested() ? Wait::kStopped : Wait::kReady;
      }
      if (failed) {
        errno = EIO;
        return Wait::kFailed;
      }
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) {
        return Wait::kTimedOut;
      }
      const auto remaining =
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
      const DWORD slice = static_cast<DWORD>(remaining < 2 ? remaining : 2);
      if (honor_stop) {
        const HANDLE event = stop_event_.load(std::memory_order_relaxed);
        if (event != nullptr && WaitForSingleObject(event, slice) == WAIT_OBJECT_0) {
          return Wait::kStopped;
        }
      } else {
        Sleep(slice);
      }
    }
  }
#endif

  static void Request(const int number) noexcept {
    const int saved = errno;
    if (requested_ == 0) {
      signal_ = number;
    }
    requested_ = 1;
#if defined(_WIN32)
    const HANDLE event = stop_event_.load(std::memory_order_relaxed);
    if (event != nullptr) {
      SetEvent(event);
    }
#else
    // The write end is nonblocking: a full pipe already wakes every wait, so
    // the result needs no check. GCC warns on a void cast of glibc's write.
    [[maybe_unused]] const ssize_t written =
        write(write_end_.load(std::memory_order_relaxed), "", 1);
#endif
    errno = saved;
  }

  // Lock-free atomics are the objects besides sig_atomic_t that a signal
  // handler may read. Install stores both before it installs the handler.
  static_assert(std::atomic<int>::is_always_lock_free);
  static inline volatile std::sig_atomic_t requested_ = 0;
  static inline volatile std::sig_atomic_t signal_ = 0;
#if defined(_WIN32)
  static inline std::atomic<HANDLE> stop_event_{nullptr};
  static inline std::atomic<HANDLE> capture_event_{nullptr};
#else
  static inline std::atomic<int> read_end_{-1};
  static inline std::atomic<int> write_end_{-1};
#endif
};

}  // namespace reb::services

#endif  // REB_SERVICES_STOP_SIGNAL_HPP_

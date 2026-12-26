#ifndef REB_SERVICES_STOP_SIGNAL_HPP_
#define REB_SERVICES_STOP_SIGNAL_HPP_

#include "reb/local_ipc.hpp"

namespace reb::services {
enum class StopReason { kNone, kCaptureStop, kSessionEnd };
}  // namespace reb::services

#if defined(_WIN32)
#include "../platform/windows/stop_signal.hpp"

#include <cerrno>
#include <csignal>
#include <initializer_list>
#include <string>

namespace reb::services {

class StopSignal final {
 public:
  enum class Wait { kReady, kStopped, kTimedOut, kInterrupted, kFailed };

  // A local aggregate event wakes this process. For live sessions, two
  // current-user-only named events carry capture-stop vs session-end from the
  // launcher; console control events always mean session-end.
  [[nodiscard]] static bool Install(const std::initializer_list<int> signals,
                                    const std::uint64_t session_id = 0) noexcept {
    static_cast<void>(signals);
    std::string error;
    if (!Instance().Install(session_id, error)) {
      LastErrorStorage() = error;
      errno = EIO;
      return false;
    }
    LastErrorStorage().clear();
    return true;
  }

  [[nodiscard]] static bool RequestStop(
      const StopReason reason = StopReason::kSessionEnd) noexcept {
    const auto native_reason = reason == StopReason::kCaptureStop
                                   ? reb::windows::StopReason::kCaptureStop
                                   : reb::windows::StopReason::kSessionEnd;
    std::string error;
    if (!Instance().RequestStop(native_reason, error)) {
      LastErrorStorage() = error;
      errno = EIO;
      return false;
    }
    LastErrorStorage().clear();
    return true;
  }

  [[nodiscard]] static bool Requested() noexcept { return Instance().Requested(); }
  [[nodiscard]] static StopReason Reason() noexcept {
    switch (Instance().reason()) {
      case reb::windows::StopReason::kCaptureStop:
        return StopReason::kCaptureStop;
      case reb::windows::StopReason::kSessionEnd:
        return StopReason::kSessionEnd;
      case reb::windows::StopReason::kNone:
        return StopReason::kNone;
    }
    return StopReason::kNone;
  }
  [[nodiscard]] static int ReadDescriptor() noexcept { return -1; }

  [[nodiscard]] static reb::LocalIpcCancelEvent CancelEvent() noexcept {
    return {.native_handle = Instance().native_handle(), .descriptor = -1};
  }

  [[nodiscard]] static std::string ErrorMessage() { return LastErrorStorage(); }

 private:
  static reb::windows::StopSignal& Instance() noexcept {
    static reb::windows::StopSignal instance;
    return instance;
  }

  static std::string& LastErrorStorage() {
    static std::string error;
    return error;
  }
};

}  // namespace reb::services
#else

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <initializer_list>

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
class StopSignal final {
 public:
  enum class Wait { kReady, kStopped, kTimedOut, kInterrupted, kFailed };

  // Routes each signal to the stop request. False, with errno set, when the
  // pipe or a handler cannot be installed. Call once, before any wait.
  static bool Install(const std::initializer_list<int> signals,
                      const std::uint64_t session_id = 0) noexcept {
    static_cast<void>(session_id);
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
  }

  [[nodiscard]] static bool Requested() noexcept { return requested_ != 0; }

  // Borrowed read end for transports that wait on a socket and stop together.
  // StopSignal owns both pipe ends; callers must never read or close this fd.
  [[nodiscard]] static int ReadDescriptor() noexcept {
    return read_end_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] static reb::LocalIpcCancelEvent CancelEvent() noexcept {
    return {.native_handle = nullptr, .descriptor = ReadDescriptor()};
  }

  [[nodiscard]] static std::string ErrorMessage() { return std::strerror(errno); }

  // The signal that made the first stop request, 0 before any. A service that
  // is stopped for two reasons reads which one it was: the same stop can mean
  // "the session is ending and the peer is going away" or "stop recording
  // while the peer carries on".
  [[nodiscard]] static int Signal() noexcept { return static_cast<int>(signal_); }
  [[nodiscard]] static StopReason Reason() noexcept {
    if (!Requested()) {
      return StopReason::kNone;
    }
#if defined(SIGUSR1)
    if (Signal() == SIGUSR1) {
      return StopReason::kCaptureStop;
    }
#endif
    return StopReason::kSessionEnd;
  }

  // Waits until `descriptor` is readable or has hung up, `timeout_ms` passes
  // (-1 waits without a deadline) or a stop is requested. A stop wins when
  // both are ready. kInterrupted lets the caller recompute its deadline.
  [[nodiscard]] static Wait Readable(const int descriptor, const int timeout_ms) noexcept {
    if (Requested()) {
      return Wait::kStopped;
    }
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
  }

 private:
  static void Request(const int number) noexcept {
    const int saved = errno;
#if defined(SIGUSR1)
    // A later SIGTERM/SIGINT upgrades capture-stop to session-end; never
    // downgrade a session-end request if another signal arrives afterwards.
    if (requested_ == 0 || (signal_ == SIGUSR1 && number != SIGUSR1)) {
      signal_ = number;
    }
#else
    if (requested_ == 0) {
      signal_ = number;
    }
#endif
    requested_ = 1;
    // The write end is nonblocking: a full pipe already wakes every wait, so
    // the result needs no check. GCC warns on a void cast of glibc's write.
    [[maybe_unused]] const ssize_t written =
        write(write_end_.load(std::memory_order_relaxed), "", 1);
    errno = saved;
  }

  // Lock-free atomics are the objects besides sig_atomic_t that a signal
  // handler may read. Install stores both before it installs the handler.
  static_assert(std::atomic<int>::is_always_lock_free);
  static inline volatile std::sig_atomic_t requested_ = 0;
  static inline volatile std::sig_atomic_t signal_ = 0;
  static inline std::atomic<int> read_end_{-1};
  static inline std::atomic<int> write_end_{-1};
};

}  // namespace reb::services

#endif  // defined(_WIN32)

#endif  // REB_SERVICES_STOP_SIGNAL_HPP_

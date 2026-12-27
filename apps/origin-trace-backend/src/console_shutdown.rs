//! The Windows console events that ask the backend to stop, beside Ctrl+C.
//!
//! `tokio::signal::ctrl_c` only reports `CTRL_C_EVENT`. The launcher stops
//! a capture by sending `CTRL_BREAK_EVENT` to the backend's process group,
//! and a closed console, a logoff and a shutdown each arrive as their own
//! event; unhandled, every one of them falls to the default handler, which
//! ends the process where it stands instead of letting the server drain —
//! so a stop that should have been graceful is a kill after the grace
//! period. This module registers a console control handler for those
//! events and latches the request, so the graceful-shutdown future in
//! `main` can wait on it next to Ctrl+C, including a request that lands
//! before that future is armed.
//!
//! `CTRL_BREAK_EVENT` only needs the latch: returning handled keeps the
//! process alive while it drains. The close, logoff and shutdown events
//! are different — Windows ends the process once their handlers return,
//! after roughly five seconds for a close and twenty for a logoff or
//! shutdown — so for those the handler thread waits, within that budget,
//! until the server has finished draining before it returns.

use std::{
    sync::{
        Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;

// The `dwCtrlType` values of the console control events, as Win32 defines
// them. They are spelled out here so the classification below and its
// tests read the same on every platform; a Windows test holds them
// against the `windows-sys` constants.
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;
const CTRL_LOGOFF_EVENT: u32 = 5;
const CTRL_SHUTDOWN_EVENT: u32 = 6;

/// A console event this backend stops for. Ctrl+C is not one of them:
/// `tokio::signal::ctrl_c` already reports it, and the handler returning
/// unhandled for it leaves that path — and the default handler behind it —
/// exactly as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConsoleEvent {
    Break,
    Close,
    Logoff,
    Shutdown,
}

impl ConsoleEvent {
    fn classify(ctrl_type: u32) -> Option<Self> {
        match ctrl_type {
            CTRL_BREAK_EVENT => Some(Self::Break),
            CTRL_CLOSE_EVENT => Some(Self::Close),
            CTRL_LOGOFF_EVENT => Some(Self::Logoff),
            CTRL_SHUTDOWN_EVENT => Some(Self::Shutdown),
            _ => None,
        }
    }

    /// How long the handler thread holds Windows off while the server
    /// drains, staying inside the time the system allows before it ends
    /// the process anyway. A break needs no hold: handled, it leaves the
    /// process running, and the launcher's own grace period is the bound.
    fn drain_budget(self) -> Option<Duration> {
        match self {
            Self::Break => None,
            Self::Close => Some(Duration::from_millis(4_500)),
            Self::Logoff | Self::Shutdown => Some(Duration::from_secs(19)),
        }
    }
}

/// The latched stop request and the word that the drain it asked for is
/// done. One static instance serves the process; the tests use their own,
/// so no test latches the real request.
struct ConsoleShutdown {
    requested: AtomicBool,
    requested_notify: Notify,
    drained: Mutex<bool>,
    drained_notify: Condvar,
}

impl ConsoleShutdown {
    fn new() -> Self {
        Self {
            requested: AtomicBool::new(false),
            requested_notify: Notify::new(),
            drained: Mutex::new(false),
            drained_notify: Condvar::new(),
        }
    }

    /// Latches the request. Idempotent: a second event while the first
    /// drain is under way asks for the same stop.
    fn request(&self) {
        self.requested.store(true, Ordering::Release);
        self.requested_notify.notify_waiters();
    }

    /// Resolves once a stop has been requested, including one requested
    /// before this future was first polled.
    async fn wait(&self) {
        loop {
            if self.requested.load(Ordering::Acquire) {
                return;
            }
            let notified = self.requested_notify.notified();
            tokio::pin!(notified);
            // Register before re-checking the latch, so a request landing
            // between the check and the wait still wakes this future.
            notified.as_mut().enable();
            if self.requested.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    /// Says the server has finished draining, releasing any handler
    /// thread holding Windows off for a close, logoff or shutdown.
    fn mark_drained(&self) {
        // A poisoned lock still guards a plain flag; the handler thread
        // must not panic across the Win32 callback boundary over it.
        let mut drained = self.drained.lock().unwrap_or_else(|e| e.into_inner());
        *drained = true;
        self.drained_notify.notify_all();
    }

    /// Waits up to `budget` for [`Self::mark_drained`]. Says whether the
    /// drain finished inside the budget.
    fn wait_drained(&self, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        let mut drained = self.drained.lock().unwrap_or_else(|e| e.into_inner());
        while !*drained {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (guard, _) = self
                .drained_notify
                .wait_timeout(drained, remaining)
                .unwrap_or_else(|e| e.into_inner());
            drained = guard;
        }
        true
    }

    /// The handler's whole decision, apart from the Win32 signature:
    /// whether the event is handled here, latching the stop and, for the
    /// events Windows does not let the process outlive, holding the
    /// handler open until the drain is done or its budget runs out.
    fn handle_event(&self, ctrl_type: u32) -> bool {
        let Some(event) = ConsoleEvent::classify(ctrl_type) else {
            return false;
        };
        self.request();
        if let Some(budget) = event.drain_budget() {
            self.wait_drained(budget);
        }
        true
    }
}

static CONSOLE_SHUTDOWN: OnceLock<ConsoleShutdown> = OnceLock::new();

fn console_shutdown() -> &'static ConsoleShutdown {
    CONSOLE_SHUTDOWN.get_or_init(ConsoleShutdown::new)
}

/// Registers the console control handler. A no-op off Windows, where
/// SIGTERM and Ctrl+C already cover the stop. Call it before the endpoint
/// is published: from then on the launcher may send its break at any
/// moment, and the latch holds the request until the shutdown future is
/// armed to see it.
#[cfg(windows)]
pub fn install_console_shutdown_handler() -> std::io::Result<()> {
    use windows_sys::Win32::{Foundation::TRUE, System::Console::SetConsoleCtrlHandler};
    // Build the latch now, so the handler thread never has to.
    let _ = console_shutdown();
    // SAFETY: the handler is a plain function with a static lifetime, and
    // it only touches the static latch above, so Windows calling it on a
    // thread of its own at any point in the process's life is sound.
    let registered = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), TRUE) };
    if registered == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Registers the console control handler. A no-op off Windows, where
/// SIGTERM and Ctrl+C already cover the stop.
#[cfg(not(windows))]
pub fn install_console_shutdown_handler() -> std::io::Result<()> {
    Ok(())
}

#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    i32::from(console_shutdown().handle_event(ctrl_type))
}

/// Resolves when a handled console event asks the backend to stop. Never
/// resolves off Windows, where no handler is registered.
pub async fn console_shutdown_requested() {
    console_shutdown().wait().await;
}

/// Says the server has finished draining. Releases a close, logoff or
/// shutdown handler thread that is holding Windows off; harmless when the
/// stop came from Ctrl+C, SIGTERM or not at all.
pub fn console_shutdown_drained() {
    console_shutdown().mark_drained();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn break_close_logoff_and_shutdown_are_handled() {
        assert_eq!(
            ConsoleEvent::classify(CTRL_BREAK_EVENT),
            Some(ConsoleEvent::Break)
        );
        assert_eq!(
            ConsoleEvent::classify(CTRL_CLOSE_EVENT),
            Some(ConsoleEvent::Close)
        );
        assert_eq!(
            ConsoleEvent::classify(CTRL_LOGOFF_EVENT),
            Some(ConsoleEvent::Logoff)
        );
        assert_eq!(
            ConsoleEvent::classify(CTRL_SHUTDOWN_EVENT),
            Some(ConsoleEvent::Shutdown)
        );
    }

    #[test]
    fn ctrl_c_and_unknown_events_are_left_to_the_next_handler() {
        // 0 is CTRL_C_EVENT, which tokio::signal::ctrl_c reports; 3 and 4
        // are reserved, and nothing past shutdown is defined.
        for ctrl_type in [0, 3, 4, 7, u32::MAX] {
            assert_eq!(ConsoleEvent::classify(ctrl_type), None, "{ctrl_type}");
            assert!(!ConsoleShutdown::new().handle_event(ctrl_type));
        }
    }

    #[test]
    fn only_the_events_windows_ends_the_process_after_hold_the_handler() {
        assert_eq!(ConsoleEvent::Break.drain_budget(), None);
        let close = ConsoleEvent::Close.drain_budget().expect("close budget");
        assert!(close < Duration::from_secs(5), "{close:?}");
        for event in [ConsoleEvent::Logoff, ConsoleEvent::Shutdown] {
            let budget = event.drain_budget().expect("logoff/shutdown budget");
            assert!(budget > close, "{event:?} {budget:?}");
            assert!(budget < Duration::from_secs(20), "{event:?} {budget:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn event_values_match_windows_sys() {
        use windows_sys::Win32::System::Console;
        assert_eq!(CTRL_BREAK_EVENT, Console::CTRL_BREAK_EVENT);
        assert_eq!(CTRL_CLOSE_EVENT, Console::CTRL_CLOSE_EVENT);
        assert_eq!(CTRL_LOGOFF_EVENT, Console::CTRL_LOGOFF_EVENT);
        assert_eq!(CTRL_SHUTDOWN_EVENT, Console::CTRL_SHUTDOWN_EVENT);
    }

    #[tokio::test]
    async fn a_break_latches_the_stop_for_a_waiter_armed_later() {
        let shutdown = ConsoleShutdown::new();
        // The launcher's break can land before the graceful-shutdown
        // future exists; the latch, not the wakeup, carries it.
        assert!(shutdown.handle_event(CTRL_BREAK_EVENT));
        tokio::time::timeout(Duration::from_secs(1), shutdown.wait())
            .await
            .expect("a latched break resolves the wait at once");
    }

    #[tokio::test]
    async fn an_unhandled_event_does_not_ask_for_a_stop() {
        let shutdown = ConsoleShutdown::new();
        assert!(!shutdown.handle_event(0));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), shutdown.wait())
                .await
                .is_err(),
            "Ctrl+C belongs to tokio, so this wait stays pending"
        );
        // A request after the wait is armed still resolves it.
        shutdown.request();
        tokio::time::timeout(Duration::from_secs(1), shutdown.wait())
            .await
            .expect("the request resolves the armed wait");
    }

    #[test]
    fn a_close_holds_the_handler_until_the_drain_is_done() {
        let shutdown = std::sync::Arc::new(ConsoleShutdown::new());
        let drain = std::sync::Arc::clone(&shutdown);
        let marker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drain.mark_drained();
        });
        let started = Instant::now();
        assert!(shutdown.handle_event(CTRL_CLOSE_EVENT));
        assert!(
            started.elapsed() >= Duration::from_millis(50),
            "the handler returned before the drain it was holding for"
        );
        assert!(
            started.elapsed() < ConsoleEvent::Close.drain_budget().unwrap(),
            "the handler outstayed its budget after the drain"
        );
        marker.join().expect("marker thread");
    }

    #[test]
    fn waiting_for_a_drain_that_never_finishes_gives_up_on_budget() {
        let shutdown = ConsoleShutdown::new();
        assert!(!shutdown.wait_drained(Duration::from_millis(20)));
        shutdown.mark_drained();
        assert!(shutdown.wait_drained(Duration::from_millis(20)));
    }
}

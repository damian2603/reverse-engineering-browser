//! The live capture lifecycle of one backend. The launcher starts the native
//! event broker, waits for its socket, then starts this backend; a backend
//! never gets a second broker.
//!
//! Liveness comes from the kernel, not from a path. The broker holds an
//! exclusive lock on its event store guard from startup until it exits, and
//! the kernel releases that lock even when the broker is killed. On Unix its
//! socket path says how it exited; on Windows the fixed-size broker stop record
//! says whether the broker completed its final write.
use crate::config::{CaptureMode, Options};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// An idle or demo backend: no broker belongs to it.
    NotLive,
    Running,
    /// Stop was delivered to the broker, which has not exited yet.
    StopRequested,
    /// The broker exited after this backend asked it to stop.
    Stopped,
    /// The broker exited through its own shutdown path without a stop
    /// request: the session expired, the browser disconnected, or the broker
    /// failed and said why in its log.
    Ended,
    /// The broker is gone and left its socket behind: it was killed or crashed.
    Lost,
}
impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotLive => "not_live",
            Self::Running => "running",
            Self::StopRequested => "stop_requested",
            Self::Stopped => "stopped",
            Self::Ended => "ended",
            Self::Lost => "lost",
        }
    }
    /// The broker process is running and holds its event store.
    pub fn broker_running(self) -> bool {
        matches!(self, Self::Running | Self::StopRequested)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// The broker holds its event store guard.
    Alive,
    /// No process holds the guard; `unclean` means it left no final record.
    Exited {
        unclean: bool,
    },
    StopDelivered,
}

/// The only transition table. Exits are terminal: a broker never restarts
/// under the same backend, so a later lock holder is not this session's.
fn next(state: State, event: Event) -> State {
    use State::*;
    match (state, event) {
        (NotLive | Stopped | Ended | Lost, _) => state,
        (Running | StopRequested, Event::StopDelivered) => StopRequested,
        (Running | StopRequested, Event::Alive) => state,
        (Running | StopRequested, Event::Exited { unclean: true }) => Lost,
        (Running, Event::Exited { unclean: false }) => Ended,
        (StopRequested, Event::Exited { unclean: false }) => Stopped,
    }
}

/// Why a stop was not dispatched.
pub enum StopRefusal {
    NotRunning(State),
    /// The configured PID is gone or is no longer the process the launcher
    /// named at startup. Signaling it could stop an unrelated process.
    UnconfirmedBroker,
    Signal(std::io::Error),
}

pub struct Capture {
    socket: Option<PathBuf>,
    /// The broker's lifetime lock beside the event store.
    guard: PathBuf,
    #[cfg(windows)]
    session_id: Option<u64>,
    #[cfg(windows)]
    stop_record: PathBuf,
    broker: Option<Broker>,
    state: Mutex<State>,
}
impl Capture {
    pub fn new(options: &Options) -> Self {
        let mut guard = options.store.clone().into_os_string();
        guard.push(".reb-lock-v1");
        #[cfg(windows)]
        let mut stop_record = options.store.clone().into_os_string();
        #[cfg(windows)]
        stop_record.push(".broker-stop-v1.json");
        Self {
            socket: options.socket.clone(),
            guard: guard.into(),
            #[cfg(windows)]
            session_id: options.capture_session_id,
            #[cfg(windows)]
            stop_record: stop_record.into(),
            broker: options.broker_pid.filter(|pid| *pid > 0).map(Broker::new),
            state: Mutex::new(if options.capture_mode() == CaptureMode::Live {
                State::Running
            } else {
                State::NotLive
            }),
        }
    }
    /// Stop and clear need a broker PID to signal.
    pub fn controls_available(&self) -> bool {
        #[cfg(windows)]
        {
            self.broker.is_some() && self.socket.is_some() && self.session_id.is_some()
        }
        #[cfg(not(windows))]
        {
            self.broker.is_some() && self.socket.is_some()
        }
    }
    /// Observes the broker and returns the current state.
    pub fn state(&self) -> State {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.observe(&mut state)
    }
    /// Signals the broker to stop when it is running and the PID is still the
    /// process the launcher named. A repeat after a timed-out stop signals
    /// again. Observation and signal hold one lock, so an exit cannot be
    /// recorded as ended between them.
    pub fn request_stop(&self) -> Result<State, StopRefusal> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.observe(&mut state);
        if !current.broker_running() {
            return Err(StopRefusal::NotRunning(current));
        }
        let broker = self
            .broker
            .as_ref()
            .filter(|broker| broker.confirmed())
            .ok_or(StopRefusal::UnconfirmedBroker)?;
        #[cfg(unix)]
        if unsafe { libc::kill(broker.pid, libc::SIGUSR1) } != 0 {
            return Err(StopRefusal::Signal(std::io::Error::last_os_error()));
        }
        #[cfg(windows)]
        {
            let _ = broker;
            let session_id = self.session_id.ok_or(StopRefusal::UnconfirmedBroker)?;
            if let Err(error) = windows::signal_capture_stop(session_id) {
                return Err(StopRefusal::Signal(error));
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = broker;
            return Err(StopRefusal::UnconfirmedBroker);
        }
        *state = next(*state, Event::StopDelivered);
        Ok(*state)
    }
    fn observe(&self, state: &mut State) -> State {
        // Terminal and non-live states never probe, so a clear never races
        // this backend's own momentary shared lock on the guard.
        if state.broker_running() {
            let event = if writer_holds(&self.guard) {
                Event::Alive
            } else {
                Event::Exited {
                    unclean: self.broker_exited_uncleanly(),
                }
            };
            *state = next(*state, event);
        }
        *state
    }
}

impl Capture {
    fn broker_exited_uncleanly(&self) -> bool {
        #[cfg(unix)]
        {
            self.socket.as_deref().is_some_and(is_socket)
        }
        #[cfg(windows)]
        {
            windows::broker_exited_uncleanly(
                &self.stop_record,
                self.session_id.unwrap_or_default(),
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            true
        }
    }
}

/// True while another process holds the guard exclusively. The probe never
/// creates the guard, and a shared lock it obtains is released on return.
fn writer_holds(guard: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(guard)
        else {
            return false;
        };
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            // A helper spawned while this file is open can hold its lock briefly
            // after close, which would refuse a clear that follows, so unlock first.
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
            return false;
        }
        std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
    }
    #[cfg(windows)]
    {
        windows::writer_holds(guard)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = guard;
        false
    }
}

#[cfg(unix)]
fn is_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

/// The broker PID and its process start time, read when this backend starts.
/// The launcher starts the broker first, so a later start time at the same
/// PID is a different process.
struct Broker {
    pid: i32,
    started: Option<(u64, u64)>,
}
impl Broker {
    fn new(pid: i32) -> Self {
        Self {
            pid,
            started: start_time(pid),
        }
    }
    fn confirmed(&self) -> bool {
        self.started.is_some() && start_time(self.pid) == self.started
    }
}

#[cfg(target_vendor = "apple")]
fn start_time(pid: i32) -> Option<(u64, u64)> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if read != size {
        return None;
    }
    let info = unsafe { info.assume_init() };
    (info.pbi_pid == pid as u32).then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
}

#[cfg(target_os = "linux")]
fn start_time(pid: i32) -> Option<(u64, u64)> {
    // Field 22 of /proc/PID/stat, counted after the parenthesized command,
    // which may itself contain spaces and parentheses.
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields = &stat[stat.rfind(')')? + 1..];
    let ticks = fields.split_whitespace().nth(19)?.parse().ok()?;
    Some((ticks, 0))
}

#[cfg(target_os = "windows")]
fn start_time(pid: i32) -> Option<(u64, u64)> {
    windows::process_start_time(pid)
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "windows")))]
fn start_time(_: i32) -> Option<(u64, u64)> {
    None
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::c_void,
        fs::OpenOptions,
        io,
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
        path::Path,
    };

    const EVENT_MODIFY_STATE: u32 = 0x0002;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const ERROR_LOCK_VIOLATION: u32 = 33;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut c_void,
    }

    impl Default for Overlapped {
        fn default() -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event: std::ptr::null_mut(),
            }
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> *mut c_void;
        fn SetEvent(event: *mut c_void) -> i32;
        fn OpenProcess(access: u32, inherit: i32, process_id: u32) -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
        fn GetFileInformationByHandle(
            file: *mut c_void,
            information: *mut ByHandleFileInformation,
        ) -> i32;
        fn LockFileEx(
            file: *mut c_void,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            file: *mut c_void,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetLastError() -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    pub(super) fn signal_capture_stop(session_id: u64) -> io::Result<()> {
        // This name is the wire contract shared with
        // reb::windows::StopSignal::CaptureStopEventName in C++.
        let name = format!("Local\\REB.Stop.v1.{session_id}.capture");
        let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide_name.as_ptr()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }

        let signaled = unsafe { SetEvent(event) } != 0;
        let error = if signaled {
            None
        } else {
            Some(io::Error::last_os_error())
        };
        unsafe {
            let _ = CloseHandle(event);
        }
        match error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub(super) fn process_start_time(pid: i32) -> Option<(u64, u64)> {
        if pid <= 0 {
            return None;
        }
        let process = unsafe {
            OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid as u32,
            )
        };
        if process.is_null() {
            return None;
        }

        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let times_read = unsafe {
            GetProcessTimes(
                process,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } != 0;
        let mut exit_code = 0;
        let status_read = unsafe { GetExitCodeProcess(process, &mut exit_code) } != 0;
        unsafe {
            let _ = CloseHandle(process);
        }

        if !times_read || !status_read || exit_code != STILL_ACTIVE {
            return None;
        }
        let created = (u64::from(creation.high) << 32) | u64::from(creation.low);
        Some((created, 0))
    }

    pub(super) fn writer_holds(guard: &Path) -> bool {
        let Ok(metadata) = std::fs::symlink_metadata(guard) else {
            return false;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return false;
        }

        // EvidenceGuard opens its immutable lock file with FILE_SHARE_READ.
        // Our read-only probe shares existing read/write access and requests
        // only read access, so it can coexist with that handle.
        let Ok(file) = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(guard)
        else {
            return false;
        };
        let handle = file.as_raw_handle() as *mut c_void;
        let mut information = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(handle, &mut information) } == 0
            || information.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || information.number_of_links != 1
        {
            return false;
        }

        let mut overlapped = Overlapped::default();
        if unsafe {
            LockFileEx(
                handle,
                LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        } != 0
        {
            // We acquired a shared lock: no broker owns the exclusive range.
            let _ = unsafe { UnlockFileEx(handle, 0, 1, 0, &mut overlapped) };
            return false;
        }

        // The broker's exclusive LockFileEx is the expected reason for this
        // byte-range conflict. Other errors fail closed as "not alive"; the
        // unreconciled running stop record then marks the exit as unclean.
        unsafe { GetLastError() == ERROR_LOCK_VIOLATION }
    }

    pub(super) fn broker_exited_uncleanly(path: &Path, session_id: u64) -> bool {
        let Ok(bytes) = std::fs::read(path) else {
            return true;
        };
        let Ok(record) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return true;
        };
        let expected_session = session_id.to_string();
        let same_record = record.get("schema").and_then(serde_json::Value::as_str)
            == Some("reb-broker-stop-v2")
            && record.get("session_id").and_then(serde_json::Value::as_str)
                == Some(expected_session.as_str());
        if !same_record {
            return true;
        }
        !matches!(
            record.get("state").and_then(serde_json::Value::as_str),
            Some("stopped" | "failed")
        )
    }

    #[cfg(test)]
    pub(super) fn create_event_for_test(name: &str) -> io::Result<*mut c_void> {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateEventW(
                security: *mut c_void,
                manual_reset: i32,
                initial_state: i32,
                name: *const u16,
            ) -> *mut c_void;
        }
        let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, wide_name.as_ptr()) };
        if event.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(event)
        }
    }

    #[cfg(test)]
    pub(super) fn event_is_signaled(event: *mut c_void) -> bool {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        }
        unsafe { WaitForSingleObject(event, 0) == 0 }
    }

    #[cfg(test)]
    pub(super) fn close_test_event(event: *mut c_void) {
        unsafe {
            let _ = CloseHandle(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Event, State, next};

    #[test]
    fn exits_are_terminal_and_say_who_ended_the_capture() {
        use State::*;
        let clean = Event::Exited { unclean: false };
        let crashed = Event::Exited { unclean: true };
        assert_eq!(next(Running, Event::Alive), Running);
        assert_eq!(next(Running, clean), Ended);
        assert_eq!(next(Running, crashed), Lost);
        assert_eq!(next(Running, Event::StopDelivered), StopRequested);
        assert_eq!(next(StopRequested, Event::Alive), StopRequested);
        assert_eq!(next(StopRequested, Event::StopDelivered), StopRequested);
        assert_eq!(next(StopRequested, clean), Stopped);
        assert_eq!(next(StopRequested, crashed), Lost);
        for terminal in [NotLive, Stopped, Ended, Lost] {
            for event in [Event::Alive, clean, crashed, Event::StopDelivered] {
                assert_eq!(next(terminal, event), terminal);
            }
        }
    }

    #[test]
    fn a_running_process_keeps_its_start_time() {
        let own = std::process::id() as i32;
        assert!(super::start_time(own).is_some());
        assert_eq!(super::start_time(own), super::start_time(own));
        assert!(super::start_time(i32::MAX).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn named_capture_stop_sender_signals_the_session_event() {
        let session_id = (u64::from(std::process::id()) << 32) | 0xC4A7_2026;
        let name = format!("Local\\REB.Stop.v1.{session_id}.capture");
        let event = super::windows::create_event_for_test(&name).unwrap();
        super::windows::signal_capture_stop(session_id).unwrap();
        assert!(super::windows::event_is_signaled(event));
        super::windows::close_test_event(event);
    }
}

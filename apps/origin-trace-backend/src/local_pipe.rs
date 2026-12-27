//! The Windows named-pipe transport shared by `live_wasm` and
//! `native_debugger_pause` (GEMINI-NEXT slice 3, GEMINI-ANSWERS Q3/Q4).
//!
//! One transport, the same one the C++ side speaks
//! (`src/transport/local_ipc.cpp`): the pipe name derives from the
//! `--socket` argument with `PipeNameForPath`, the server instance is
//! created first-instance with a protected user-only DACL and
//! `PIPE_REJECT_REMOTE_CLIENTS`, and each side proves the peer runs as
//! the current user before any command byte moves.
//!
//! Token decision (slice 3, do not improvise): these two protocols carry
//! no hello and no token, and none is added here. A token sent to an
//! unverified peer leaks to a squatter that took the pipe name, so the
//! client writes nothing at all until the peer is verified: the pipe's
//! owner must be the current user or a trusted system principal, its
//! DACL must grant no content access
//! outside `{current user, SYSTEM, Administrators}`, and the server
//! process's token user SID must equal the current user's SID. The
//! connection also asks for identification-level SQOS, so even a
//! squatter that wins the name cannot impersonate this process; the
//! server side proves the client the same way, by client-process token
//! SID, which needs no client write first (impersonation would).
//! Same-user parity is the bound, exactly like the Unix `0600` socket in
//! a `0700` directory: a process already running as this user is inside
//! the trust boundary on both platforms.
//!
//! There is deliberately no probe-connect readiness check: connecting
//! consumes the peer's single accepted connection and would hand a
//! squatter a live channel. Readiness is the launcher's ordering (or a
//! ready file/event); this client connects only to issue a real command,
//! and a missing peer is the existing fail-closed `503`.

use std::path::Path;

/// FNV-1a 64 over UTF-16 code units, ASCII lower-cased and `/` normalized
/// to `\`: the canonical hash `HashCanonicalPath` in
/// `src/transport/local_ipc.cpp`, shared with the capture-stop event.
#[cfg(any(windows, test))]
pub(crate) fn canonical_hash(units: &[u16]) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for &unit in units {
        let mut ch = unit;
        if (b'A' as u16..=b'Z' as u16).contains(&ch) {
            ch += (b'a' - b'A') as u16;
        }
        if ch == b'/' as u16 {
            ch = b'\\' as u16;
        }
        hash ^= u64::from(ch);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

/// Whether `units` is a literal `\\.\pipe\NAME` path. The prefix match is
/// ASCII case-insensitive and needs a non-empty name, as C++
/// `IsPipePath`; `//./pipe/NAME` is not a pipe path and is absolutized.
#[cfg(any(windows, test))]
fn is_pipe_path(units: &[u16]) -> bool {
    const PREFIX: &[u8] = br"\\.\pipe\";
    units.len() > PREFIX.len()
        && units[..PREFIX.len()]
            .iter()
            .zip(PREFIX)
            .all(|(&unit, &byte)| {
                let lowered = if (b'A' as u16..=b'Z' as u16).contains(&unit) {
                    unit + (b'a' - b'A') as u16
                } else {
                    unit
                };
                lowered == u16::from(byte)
            })
}

/// `PipeNameForPath` on already-derived units: a literal pipe path is
/// used as given (never hashed, never absolutized); any other path names
/// the pipe `\\.\pipe\reb-<sanitized base>-<canonical hash of absolute>`,
/// the base capped at 32 units with anything outside `[A-Za-z0-9._-]`
/// replaced by `-`, or `endpoint` when the base is empty.
#[cfg(any(windows, test))]
pub(crate) fn pipe_name_from_units(raw: &[u16], absolute: &[u16]) -> Vec<u16> {
    if is_pipe_path(raw) {
        return raw.to_vec();
    }
    let base_start = absolute
        .iter()
        .rposition(|&unit| unit == b'\\' as u16 || unit == b'/' as u16)
        .map_or(0, |index| index + 1);
    let mut sanitized: Vec<u16> = Vec::new();
    for &unit in &absolute[base_start..] {
        let keep = (b'a' as u16..=b'z' as u16).contains(&unit)
            || (b'A' as u16..=b'Z' as u16).contains(&unit)
            || (b'0' as u16..=b'9' as u16).contains(&unit)
            || unit == b'.' as u16
            || unit == b'-' as u16
            || unit == b'_' as u16;
        sanitized.push(if keep { unit } else { b'-' as u16 });
        if sanitized.len() >= 32 {
            break;
        }
    }
    if sanitized.is_empty() {
        sanitized = "endpoint".encode_utf16().collect();
    }
    let mut name: Vec<u16> = r"\\.\pipe\reb-".encode_utf16().collect();
    name.extend_from_slice(&sanitized);
    name.push(b'-' as u16);
    name.extend(format!("{:016x}", canonical_hash(absolute)).encode_utf16());
    name
}

/// The pipe name for a `--socket` argument on Windows. Non-pipe paths are
/// absolutized with `std::path::absolute`; the contract (Q4) is that both
/// sides receive the identical absolute string, so aliases that resolve
/// differently fail closed with a missing pipe instead of meeting a
/// stranger.
#[cfg(windows)]
pub(crate) fn pipe_name_units(socket: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let raw: Vec<u16> = socket.as_os_str().encode_wide().collect();
    if is_pipe_path(&raw) {
        return raw;
    }
    let absolute: Vec<u16> = std::path::absolute(socket)
        .unwrap_or_else(|_| socket.to_path_buf())
        .as_os_str()
        .encode_wide()
        .collect();
    pipe_name_from_units(&raw, &absolute)
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn _unused(_: &Path) {}

#[cfg(windows)]
mod windows {
    use super::pipe_name_units;
    use crate::windows_platform::{UserOnlySecurity, current_user_sid};
    use std::{
        fs::File,
        io::{self, Read, Write},
        os::windows::io::{AsRawHandle, FromRawHandle},
        path::Path,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, FALSE, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
            LocalFree, TRUE,
        },
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT},
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
            GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY,
            TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, WriteFile,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
                GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, WaitNamedPipeW,
            },
            Threading::{
                CreateEventW, GetCurrentProcessId, OpenProcess, OpenProcessToken,
                PROCESS_QUERY_LIMITED_INFORMATION, ResetEvent, WaitForSingleObject,
            },
        },
    };

    // Win32 constants whose windows-sys module placement has moved between
    // releases; values are the documented SDK values.
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    const SECURITY_EFFECTIVE_ONLY: u32 = 0x0008_0000;
    const ERROR_BROKEN_PIPE: i32 = 109;
    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_IO_PENDING: i32 = 997;
    const ERROR_PIPE_CONNECTED: i32 = 535;
    const WAIT_OBJECT_0: u32 = 0;

    fn permission_denied(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }

    /// Whether the token user SID of process `pid` is the current user.
    /// This is the peer-SID proof both directions use: it needs no bytes
    /// from the peer and grants the peer nothing.
    pub(crate) fn process_is_current_user(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        if pid == unsafe { GetCurrentProcessId() } {
            return current_user_sid().is_some();
        }
        // SAFETY: query-only access to the peer process; null on failure.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if process.is_null() {
            return false;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `process` is a live handle and `token` is an out pointer.
        let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
        let current = opened != FALSE && token_user_is_current(token);
        if !token.is_null() {
            // SAFETY: `token` was opened by `OpenProcessToken`.
            unsafe { CloseHandle(token) };
        }
        // SAFETY: `process` was opened by `OpenProcess`.
        unsafe { CloseHandle(process) };
        current
    }

    fn token_user_is_current(token: HANDLE) -> bool {
        let Some(user) = current_user_sid() else {
            return false;
        };
        let mut needed = 0u32;
        // SAFETY: size query; `needed` is an out pointer.
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return false;
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buffer` is 8-byte aligned and at least `needed` bytes.
        if unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == FALSE
        {
            return false;
        }
        // SAFETY: `GetTokenInformation(TokenUser)` initialized a `TOKEN_USER`.
        let peer = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
        // SAFETY: both pointers refer to valid SIDs while `buffer` is live.
        unsafe {
            GetLengthSid(peer.User.Sid) != 0
                && EqualSid(peer.User.Sid, user.as_ptr().cast_mut().cast()) != FALSE
        }
    }

    fn sid_is_trusted(sid: PSID) -> bool {
        if sid.is_null() {
            return false;
        }
        if let Some(user) = current_user_sid() {
            // SAFETY: both pointers refer to valid SIDs.
            if unsafe { EqualSid(sid, user.as_ptr().cast_mut().cast()) } != FALSE {
                return true;
            }
        }
        // SAFETY: `sid` is a valid SID from a kernel security descriptor.
        unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != FALSE
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE
        }
    }

    /// Owner + DACL proof for a connected pipe, with the refusal named.
    /// Stricter than the file guard: an allow ACE granting anything at
    /// all to an untrusted SID refuses, because a pipe has no legitimate
    /// wider grant. Owner may be a trusted system principal (an elevated
    /// token's default owner is Administrators).
    fn pipe_security_refusal(handle: HANDLE) -> Option<String> {
        for object_type in [SE_FILE_OBJECT, SE_KERNEL_OBJECT] {
            let mut owner: PSID = std::ptr::null_mut();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: queries owner + DACL into `sd`, freed below.
            let status = unsafe {
                GetSecurityInfo(
                    handle,
                    object_type,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    std::ptr::null_mut(),
                    &mut dacl,
                    std::ptr::null_mut(),
                    &mut sd,
                )
            };
            if status != 0 {
                if !sd.is_null() {
                    // SAFETY: `sd` was allocated by `GetSecurityInfo`.
                    unsafe { LocalFree(sd) };
                }
                continue;
            }
            let refusal = pipe_security_check(owner, dacl);
            if !sd.is_null() {
                // SAFETY: `sd` was allocated by `GetSecurityInfo`.
                unsafe { LocalFree(sd) };
            }
            return refusal;
        }
        Some("named pipe security descriptor could not be read; nothing was sent".to_string())
    }

    fn pipe_security_check(owner: PSID, dacl: *mut ACL) -> Option<String> {
        if !sid_is_trusted(owner) {
            return Some("named pipe owner is not trusted; nothing was sent".to_string());
        }
        if dacl.is_null() {
            return Some("named pipe has no DACL; nothing was sent".to_string());
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `dacl` is non-null inside the security descriptor.
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == FALSE
        {
            return Some("named pipe DACL could not be read; nothing was sent".to_string());
        }
        for index in 0..info.AceCount {
            let mut raw_ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: `index < info.AceCount`.
            if unsafe { GetAce(dacl, index, &mut raw_ace) } == FALSE || raw_ace.is_null() {
                return Some("named pipe DACL could not be read; nothing was sent".to_string());
            }
            // SAFETY: `GetAce` returned a valid ACE header inside `dacl`.
            let header = unsafe { &*(raw_ace.cast::<ACE_HEADER>()) };
            // ACCESS_ALLOWED_ACE_TYPE is 0; deny ACEs only narrow access.
            if header.AceType != 0 {
                continue;
            }
            // SAFETY: an allow ACE has the `ACCESS_ALLOWED_ACE` layout.
            let ace = unsafe { &*(raw_ace.cast::<ACCESS_ALLOWED_ACE>()) };
            let sid = (&ace.SidStart as *const u32)
                .cast_mut()
                .cast::<core::ffi::c_void>();
            if ace.Mask != 0 && !sid_is_trusted(sid) {
                return Some(format!(
                    "named pipe DACL grants mask {:#x} to an untrusted SID; nothing was sent",
                    ace.Mask
                ));
            }
        }
        None
    }

    /// A connected pipe with a per-operation timeout, mirroring the Unix
    /// client's `set_read_timeout`/`set_write_timeout` bound. Overlapped
    /// I/O is what makes the timeout real on a pipe handle.
    pub(crate) struct PipeStream {
        file: File,
        event: HANDLE,
        timeout: Duration,
    }

    // SAFETY: the event handle is owned by this stream and only used
    // through `&mut self`; moving the stream between threads is sound.
    unsafe impl Send for PipeStream {}

    impl std::fmt::Debug for PipeStream {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("PipeStream")
                .field("timeout", &self.timeout)
                .finish_non_exhaustive()
        }
    }

    impl PipeStream {
        fn new(handle: HANDLE, timeout: Duration) -> io::Result<Self> {
            // SAFETY: anonymous manual-reset event, initially unsignaled.
            let event = unsafe { CreateEventW(std::ptr::null(), TRUE, FALSE, std::ptr::null()) };
            if event.is_null() {
                let error = io::Error::last_os_error();
                // SAFETY: `handle` is owned by the caller on this path.
                unsafe { CloseHandle(handle) };
                return Err(error);
            }
            Ok(Self {
                // SAFETY: `handle` is a live pipe handle owned by the stream.
                file: unsafe { File::from_raw_handle(handle) },
                event,
                timeout,
            })
        }

        fn handle(&self) -> HANDLE {
            self.file.as_raw_handle()
        }

        fn overlapped(&mut self, write: bool, buffer: &mut [u8]) -> io::Result<usize> {
            if buffer.is_empty() {
                return Ok(0);
            }
            // SAFETY: `event` is this stream's manual-reset event.
            unsafe { ResetEvent(self.event) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.event,
                ..unsafe { std::mem::zeroed() }
            };
            let len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            // SAFETY: `buffer` is valid for `len` bytes and stays borrowed
            // until the operation completes or is cancelled and reaped
            // below; `overlapped` outlives the operation the same way.
            let started = unsafe {
                if write {
                    WriteFile(
                        self.handle(),
                        buffer.as_ptr(),
                        len,
                        std::ptr::null_mut(),
                        &mut overlapped,
                    )
                } else {
                    ReadFile(
                        self.handle(),
                        buffer.as_mut_ptr(),
                        len,
                        std::ptr::null_mut(),
                        &mut overlapped,
                    )
                }
            };
            if started == FALSE {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(ERROR_IO_PENDING) => {}
                    // A closed peer reads as end of stream, like a socket.
                    Some(ERROR_BROKEN_PIPE) if !write => return Ok(0),
                    _ => return Err(error),
                }
            }
            let wait_ms = u32::try_from(self.timeout.as_millis()).unwrap_or(u32::MAX);
            // SAFETY: `event` is signaled when the overlapped operation ends.
            let waited = unsafe { WaitForSingleObject(self.event, wait_ms) };
            if waited != WAIT_OBJECT_0 {
                // SAFETY: cancel only this operation, then reap it before
                // `buffer`/`overlapped` can be dropped.
                unsafe {
                    CancelIoEx(self.handle(), &overlapped);
                    let mut transferred = 0u32;
                    GetOverlappedResult(self.handle(), &overlapped, &mut transferred, TRUE);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "named pipe operation timed out",
                ));
            }
            let mut transferred = 0u32;
            // SAFETY: the operation completed; `transferred` is an out pointer.
            if unsafe { GetOverlappedResult(self.handle(), &overlapped, &mut transferred, FALSE) }
                == FALSE
            {
                let error = io::Error::last_os_error();
                if !write && error.raw_os_error() == Some(ERROR_BROKEN_PIPE) {
                    return Ok(0);
                }
                return Err(error);
            }
            Ok(transferred as usize)
        }
    }

    impl Read for PipeStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.overlapped(false, buffer)
        }
    }

    impl Write for PipeStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            // `overlapped` takes `&mut [u8]` for the read arm; the write
            // arm only reads through the pointer.
            let mut owned = buffer.to_vec();
            self.overlapped(true, &mut owned)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for PipeStream {
        fn drop(&mut self) {
            // SAFETY: `event` was created in `new` and is owned here; the
            // pipe handle itself closes with `file`.
            unsafe { CloseHandle(self.event) };
        }
    }

    /// Whether a pipe instance for `socket` exists, without connecting:
    /// `WaitNamedPipeW` only waits for an instance to become available,
    /// it never opens one, so readiness consumes no accepted connection
    /// and hands a squatter nothing. Busy also proves existence (every
    /// instance is taken); missing is false.
    pub(crate) fn pipe_ready(socket: &Path) -> bool {
        let mut name = pipe_name_units(socket);
        if name.contains(&0) {
            return false;
        }
        name.push(0);
        // SAFETY: `name` is NUL-terminated; 1 ms is a poll, not a wait.
        if unsafe { WaitNamedPipeW(name.as_ptr(), 1) } != FALSE {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(ERROR_PIPE_BUSY)
    }

    /// Connects to the pipe for `socket` and verifies the peer before
    /// returning a stream anything may be written to. Nothing is sent
    /// during verification — no hello, no token, no command — so a
    /// squatter learns nothing and receives nothing. A missing pipe is
    /// `NotFound` (the callers' fail-closed 503); an unverified peer is
    /// `PermissionDenied`, also before any write.
    pub(crate) fn connect_verified(socket: &Path, timeout: Duration) -> io::Result<PipeStream> {
        let mut name = pipe_name_units(socket);
        if name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket path contains an interior NUL unit",
            ));
        }
        name.push(0);
        let deadline = Instant::now() + timeout;
        let handle = loop {
            // SAFETY: `name` is NUL-terminated. Identification-level SQOS:
            // the server may learn who we are (its peer-SID proof) but
            // cannot impersonate this process, squatter or not.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED
                        | SECURITY_SQOS_PRESENT
                        | SECURITY_IDENTIFICATION
                        | SECURITY_EFFECTIVE_ONLY,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                break handle;
            }
            let error = io::Error::last_os_error();
            // Every instance busy is the listen backlog: wait bounded,
            // like the C++ client's `WaitNamedPipeW` loop.
            if error.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline {
                // SAFETY: `name` is NUL-terminated; 100 ms slices.
                unsafe { WaitNamedPipeW(name.as_ptr(), 100) };
                continue;
            }
            return Err(error);
        };
        // Verify before wrapping: owner + strict DACL on the pipe object,
        // then the server process's token user SID. Either failure closes
        // the handle with zero bytes written.
        let mut server_pid = 0u32;
        // SAFETY: `handle` is a connected pipe client handle.
        let pid_known = unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) } != FALSE;
        // Owner may be Administrators/SYSTEM (the default owner of an
        // elevated token, which the C++ server also produces); the strict
        // DACL and the server-process SID are the proof. An untrusted
        // owner, a wider DACL, or another user's server all refuse.
        let refusal = if !pid_known {
            Some("named pipe peer process is unknown; nothing was sent".to_string())
        } else if let Some(message) = pipe_security_refusal(handle) {
            Some(message)
        } else if !process_is_current_user(server_pid) {
            Some(
                "named pipe peer is not a verified current-user process; nothing was sent"
                    .to_string(),
            )
        } else {
            None
        };
        if let Some(message) = refusal {
            // SAFETY: `handle` is owned here and not yet wrapped.
            unsafe { CloseHandle(handle) };
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
        }
        PipeStream::new(handle, timeout)
    }

    /// The server half, as the contract peer (and any future Rust-hosted
    /// endpoint) creates it: first-instance on request, protected
    /// user-only DACL, remote clients rejected, byte mode. A second
    /// first-instance creation for a taken name fails, so a squatter
    /// holding the name makes the real server refuse to start instead of
    /// silently sharing the endpoint.
    #[allow(dead_code)]
    pub(crate) struct PipeListener {
        handle: HANDLE,
        event: HANDLE,
        name: Vec<u16>,
    }

    // SAFETY: handles are owned by the listener and used through `&mut`.
    unsafe impl Send for PipeListener {}

    #[allow(dead_code)]
    impl PipeListener {
        pub(crate) fn bind(socket: &Path, first_instance: bool) -> io::Result<Self> {
            Self::bind_named(pipe_name_units(socket), first_instance, None)
        }

        fn bind_named(
            mut name: Vec<u16>,
            first_instance: bool,
            security: Option<&UserOnlySecurity>,
        ) -> io::Result<Self> {
            if name.contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket path contains an interior NUL unit",
                ));
            }
            name.push(0);
            let owned;
            let security = match security {
                Some(security) => security,
                None => {
                    owned = UserOnlySecurity::new()?;
                    &owned
                }
            };
            let open_mode = PIPE_ACCESS_DUPLEX
                | FILE_FLAG_OVERLAPPED
                | if first_instance {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                };
            // SAFETY: `name` is NUL-terminated and `security` owns the
            // protected user-only DACL for the call.
            let handle = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    open_mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    1024 * 1024,
                    1024 * 1024,
                    0,
                    security.as_ptr(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: anonymous manual-reset event, initially unsignaled.
            let event = unsafe { CreateEventW(std::ptr::null(), TRUE, FALSE, std::ptr::null()) };
            if event.is_null() {
                let error = io::Error::last_os_error();
                // SAFETY: `handle` is owned here on this path.
                unsafe { CloseHandle(handle) };
                return Err(error);
            }
            Ok(Self {
                handle,
                event,
                name,
            })
        }

        /// Accepts one client and proves its process token user SID is
        /// the current user before returning a stream. The client need
        /// not write first, and an unverified client is disconnected
        /// having received nothing.
        pub(crate) fn accept(&mut self, timeout: Duration) -> io::Result<PipeStream> {
            // SAFETY: `event` is this listener's manual-reset event.
            unsafe { ResetEvent(self.event) };
            let mut overlapped = OVERLAPPED {
                hEvent: self.event,
                ..unsafe { std::mem::zeroed() }
            };
            // SAFETY: `handle` is a pipe server instance; `overlapped`
            // outlives the pending connect (reaped on timeout below).
            let started = unsafe { ConnectNamedPipe(self.handle, &mut overlapped) };
            if started == FALSE {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(ERROR_IO_PENDING) => {
                        let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
                        // SAFETY: `event` signals on connect completion.
                        if unsafe { WaitForSingleObject(self.event, wait_ms) } != WAIT_OBJECT_0 {
                            // SAFETY: cancel and reap before returning.
                            unsafe {
                                CancelIoEx(self.handle, &overlapped);
                                let mut transferred = 0u32;
                                GetOverlappedResult(
                                    self.handle,
                                    &overlapped,
                                    &mut transferred,
                                    TRUE,
                                );
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "named pipe accept timed out",
                            ));
                        }
                    }
                    // A client connected before the call: ready, not an error.
                    Some(ERROR_PIPE_CONNECTED) => {}
                    _ => return Err(error),
                }
            }
            let mut client_pid = 0u32;
            // SAFETY: `handle` is a connected pipe server instance.
            let pid_known =
                unsafe { GetNamedPipeClientProcessId(self.handle, &mut client_pid) } != FALSE;
            if !pid_known || !process_is_current_user(client_pid) {
                // SAFETY: disconnect the unverified client; the instance
                // stays owned by the listener.
                unsafe { DisconnectNamedPipe(self.handle) };
                return Err(permission_denied(
                    "named pipe client is not a verified current-user process",
                ));
            }
            // Hand the connected instance to the stream; the listener
            // keeps no handle to it. A further instance is a new bind
            // with `first_instance: false`.
            let handle = std::mem::replace(&mut self.handle, INVALID_HANDLE_VALUE);
            let _ = &self.name;
            PipeStream::new(handle, timeout)
        }
    }

    impl Drop for PipeListener {
        fn drop(&mut self) {
            // SAFETY: both handles are owned here; `handle` is
            // `INVALID_HANDLE_VALUE` after a successful accept.
            unsafe {
                if self.handle != INVALID_HANDLE_VALUE {
                    CloseHandle(self.handle);
                }
                CloseHandle(self.event);
            }
        }
    }
}

#[cfg(all(test, windows))]
pub(crate) use windows::{PipeListener, process_is_current_user};
#[cfg(windows)]
pub(crate) use windows::{PipeStream, connect_verified, pipe_ready};

#[cfg(test)]
mod tests {
    use super::{canonical_hash, pipe_name_from_units};

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn text(units: &[u16]) -> String {
        String::from_utf16(units).expect("pipe name is valid UTF-16")
    }

    #[test]
    fn canonical_hash_matches_cpp_vectors() {
        // GEMINI-ANSWERS Q4 vectors, pinned to the C++ broker tests: the
        // same hash names the capture-stop event and the pipe.
        assert_eq!(
            format!(
                "{:016x}",
                canonical_hash(&units(r"C:\Sessions\Run1\broker.sock"))
            ),
            "93a6570f7eef5766"
        );
        assert_eq!(
            format!("{:016x}", canonical_hash(&units(r"\\.\pipe\Reb-Test"))),
            "4cb000c6f1edef59"
        );
        // ASCII case and separator spelling do not change the hash.
        assert_eq!(
            canonical_hash(&units(r"C:\Sessions\Run1\broker.sock")),
            canonical_hash(&units("c:/sessions/run1/broker.sock"))
        );
    }

    #[test]
    fn pipe_name_matches_pipe_name_for_path() {
        let absolute = units(r"C:\Sessions\Run1\broker.sock");
        assert_eq!(
            text(&pipe_name_from_units(&absolute, &absolute)),
            r"\\.\pipe\reb-broker.sock-93a6570f7eef5766"
        );
        // A literal pipe path is used as given: not hashed, case kept.
        let literal = units(r"\\.\pipe\Reb-Test");
        assert_eq!(
            text(&pipe_name_from_units(
                &literal,
                &units(r"C:\elsewhere\x.sock")
            )),
            r"\\.\pipe\Reb-Test"
        );
        // The prefix match is case-insensitive, as C++ `IsPipePath`.
        let upper = units(r"\\.\PIPE\Reb-Test");
        assert_eq!(pipe_name_from_units(&upper, &absolute), upper);
        // Forward slashes are not a pipe path (Q4): absolutized + hashed.
        let slashes = units("//./pipe/Reb-Test");
        let name = text(&pipe_name_from_units(&slashes, &slashes));
        assert!(name.starts_with(r"\\.\pipe\reb-Reb-Test-"), "{name}");
        // Base sanitization and the empty-base fallback.
        let odd = units(r"C:\Sessions\my sock!.sock");
        assert!(
            text(&pipe_name_from_units(&odd, &odd)).starts_with(r"\\.\pipe\reb-my-sock-.sock-")
        );
        let root = units(r"C:\");
        assert!(text(&pipe_name_from_units(&root, &root)).starts_with(r"\\.\pipe\reb-endpoint-"));
    }

    #[cfg(windows)]
    mod windows_tests {
        use super::super::{PipeListener, connect_verified, pipe_ready};
        use std::{
            io::{Read, Write},
            path::PathBuf,
            time::Duration,
        };

        fn unique_socket(tag: &str) -> PathBuf {
            // A literal pipe path keeps the test off the filesystem; the
            // pid + tag keep parallel test processes apart.
            PathBuf::from(format!(
                r"\\.\pipe\reb-local-pipe-test-{}-{tag}",
                std::process::id()
            ))
        }

        #[test]
        fn verified_peer_exchange_and_peer_sid() {
            let socket = unique_socket("echo");
            let mut listener = PipeListener::bind(&socket, true).expect("first instance binds");
            let server = std::thread::spawn(move || {
                let mut stream = listener
                    .accept(Duration::from_secs(5))
                    .expect("same-user client is verified by peer SID");
                let mut request = [0u8; 4];
                stream.read_exact(&mut request).expect("request arrives");
                stream.write_all(&request).expect("reply is written");
            });
            let mut client = connect_verified(&socket, Duration::from_secs(5))
                .expect("same-user server is verified before any write");
            client.write_all(b"ping").expect("command is written");
            let mut reply = [0u8; 4];
            client.read_exact(&mut reply).expect("reply arrives");
            assert_eq!(&reply, b"ping");
            drop(client);
            server.join().expect("server thread finishes");
        }

        #[test]
        fn pipe_ready_polls_without_consuming_the_instance() {
            let socket = unique_socket("ready");
            assert!(!pipe_ready(&socket), "no pipe yet");
            let mut listener = PipeListener::bind(&socket, true).expect("binds");
            assert!(pipe_ready(&socket), "listening pipe is ready");
            // Readiness connected to nothing: the one instance still
            // accepts the real client afterwards.
            let server = std::thread::spawn(move || {
                let mut stream = listener
                    .accept(Duration::from_secs(5))
                    .expect("instance unconsumed");
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).expect("byte arrives");
                byte
            });
            let mut client = connect_verified(&socket, Duration::from_secs(5))
                .expect("real client connects");
            client.write_all(b"x").expect("write");
            assert_eq!(server.join().expect("server finishes"), *b"x");
        }

        #[test]
        fn squatter_first_instance_refuses_second_server() {
            let socket = unique_socket("squatter");
            let _squatter =
                PipeListener::bind(&socket, true).expect("squatter takes the name first");
            // The real server must refuse to start on a taken name rather
            // than share the endpoint (FILE_FLAG_FIRST_PIPE_INSTANCE).
            assert!(PipeListener::bind(&socket, true).is_err());
        }

        #[test]
        fn peer_sid_proof_accepts_only_the_current_user() {
            assert!(super::super::process_is_current_user(std::process::id()));
            assert!(!super::super::process_is_current_user(0));
            // PID 4 is SYSTEM: never the current user, whether or not its
            // token can be opened from here.
            assert!(!super::super::process_is_current_user(4));
        }

        #[test]
        fn missing_pipe_is_not_found_and_nothing_is_probed() {
            let socket = unique_socket("missing");
            let error = connect_verified(&socket, Duration::from_millis(200))
                .expect_err("no peer, no connection");
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        }

        #[test]
        fn wide_dacl_squatter_receives_zero_bytes() {
            use crate::windows_platform::current_user_sid;
            use windows_sys::Win32::{
                Foundation::{FALSE, GENERIC_ALL, TRUE},
                Security::{
                    ACL, ACL_REVISION, AddAccessAllowedAce, CreateWellKnownSid, InitializeAcl,
                    InitializeSecurityDescriptor, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
                    SetSecurityDescriptorDacl, WinWorldSid,
                },
                Storage::FileSystem::FILE_FLAG_OVERLAPPED,
                System::Pipes::CreateNamedPipeW,
            };

            // A squatter pipe whose DACL also grants Everyone: the client
            // must refuse it at verification, before writing a single
            // byte (no token, no command) to the unverified peer.
            let socket = unique_socket("wide-dacl");
            let mut name: Vec<u16> = socket
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let user = current_user_sid().expect("current user SID");
            let mut everyone = vec![0u8; 68];
            let mut everyone_len = everyone.len() as u32;
            // SAFETY: `everyone` is SECURITY_MAX_SID_SIZE bytes.
            assert_ne!(
                unsafe {
                    CreateWellKnownSid(
                        WinWorldSid,
                        std::ptr::null_mut(),
                        everyone.as_mut_ptr().cast(),
                        &mut everyone_len,
                    )
                },
                FALSE
            );
            let mut acl = vec![0u64; 256];
            let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
            // SAFETY: `acl` is aligned storage for the ACL and both ACEs.
            unsafe {
                assert_ne!(
                    InitializeAcl(acl_ptr, (acl.len() * 8) as u32, ACL_REVISION),
                    FALSE
                );
                assert_ne!(
                    AddAccessAllowedAce(
                        acl_ptr,
                        ACL_REVISION,
                        GENERIC_ALL,
                        user.as_ptr().cast_mut().cast(),
                    ),
                    FALSE
                );
                assert_ne!(
                    AddAccessAllowedAce(
                        acl_ptr,
                        ACL_REVISION,
                        GENERIC_ALL,
                        everyone.as_mut_ptr().cast(),
                    ),
                    FALSE
                );
            }
            let mut descriptor = Box::new(unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() });
            let sd_ptr = (&mut *descriptor as *mut SECURITY_DESCRIPTOR).cast();
            // SAFETY: `descriptor` is boxed; `acl_ptr` outlives the call.
            unsafe {
                assert_ne!(
                    InitializeSecurityDescriptor(
                        sd_ptr,
                        windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION,
                    ),
                    FALSE
                );
                assert_ne!(
                    SetSecurityDescriptorDacl(sd_ptr, TRUE, acl_ptr, FALSE),
                    FALSE
                );
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd_ptr,
                bInheritHandle: FALSE,
            };
            // PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FIRST_INSTANCE,
            // byte mode with remote clients rejected: only the DACL is
            // wider than the real server's.
            // SAFETY: `name` is NUL-terminated, `attributes` is live.
            let handle = unsafe {
                CreateNamedPipeW(
                    name.as_mut_ptr(),
                    0x0000_0003 | FILE_FLAG_OVERLAPPED | 0x0008_0000,
                    0x0000_0008,
                    255,
                    4096,
                    4096,
                    0,
                    &attributes,
                )
            };
            assert_ne!(handle, windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE);

            let error = connect_verified(&socket, Duration::from_secs(2))
                .expect_err("a wide-DACL peer is never verified");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

            // The squatter side: accept the (already closed) connection
            // and prove zero bytes were ever written to it.
            // SAFETY: `handle` is the squatter's server instance.
            let connected = unsafe {
                windows_sys::Win32::System::Pipes::ConnectNamedPipe(handle, std::ptr::null_mut())
            };
            let _ = connected;
            let mut buffer = [0u8; 64];
            let mut read = 0u32;
            // SAFETY: `buffer`/`read` are valid out storage.
            let ok = unsafe {
                windows_sys::Win32::Storage::FileSystem::ReadFile(
                    handle,
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            assert!(
                ok == FALSE || read == 0,
                "unverified peer received {read} bytes"
            );
            // SAFETY: `handle` is owned by this test.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        }
    }
}

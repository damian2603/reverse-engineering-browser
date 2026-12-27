//! Shared Win32 helpers for the native Windows backend port.
//!
//! Security semantics intentionally mirror the C++ Windows evidence guard in
//! `include/reb/evidence_guard.hpp` and named-pipe naming in
//! `src/transport/local_ipc.cpp`: protected user-only DACLs, owner and ACE
//! validation (allowing `SYSTEM` and `Administrators` where the C++ guard does),
//! reparse-point refusal, `LockFileEx` locking, `JobObject` descendant cleanup,
//! `BCryptGenRandom`, and canonical FNV-1a naming for local IPC / capture-stop
//! events.

use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    sync::OnceLock,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS,
        ERROR_LOCK_VIOLATION, FALSE, FILETIME, GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ,
        GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree,
        SetHandleInformation, TRUE,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
        AclSizeInformation, AddAccessAllowedAce, AddAce,
        Authorization::{
            ConvertSidToStringSidW, GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
            SetNamedSecurityInfoW,
        },
        Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
        DACL_SECURITY_INFORMATION, EqualSid, FreeSid, GetAce, GetAclInformation, GetLengthSid,
        GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, IsWellKnownSid,
        Isolation::{
            CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
            GetAppContainerFolderPath,
        },
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES,
        SECURITY_CAPABILITIES, SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl,
        TOKEN_APPCONTAINER_INFORMATION, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
        TokenAppContainerSid, TokenCapabilities, TokenIsAppContainer, TokenUser,
        WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE,
        FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DELETE_CHILD, FILE_EXECUTE,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, FileBasicInfo, FileRenameInfoEx, GetFileInformationByHandle,
        GetFileInformationByHandleEx, GetFileType, LOCKFILE_EXCLUSIVE_LOCK,
        LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        MoveFileExW, OPEN_EXISTING, SetFileInformationByHandle, UnlockFileEx, WRITE_DAC,
        WRITE_OWNER,
    },
    System::{
        Com::CoTaskMemFree,
        IO::OVERLAPPED,
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_BASIC_UI_RESTRICTIONS,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
            JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
        },
        Pipes::CreatePipe,
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION},
        Threading::{
            CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
            DeleteProcThreadAttributeList, EVENT_MODIFY_STATE, EXTENDED_STARTUPINFO_PRESENT,
            GetCurrentProcess, GetExitCodeProcess, GetProcessTimes,
            InitializeProcThreadAttributeList, OpenEventW, OpenProcess, OpenProcessToken,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_TERMINATE, ResumeThread,
            STARTF_USESTDHANDLES, STARTUPINFOEXW, SetEvent, TerminateProcess,
            UpdateProcThreadAttribute, WaitForSingleObject,
        },
        WindowsProgramming::PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
    },
};

const WRITE_ACCESS_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

const CONTENT_ACCESS_MASK: u32 = WRITE_ACCESS_MASK
    | FILE_READ_DATA
    | FILE_EXECUTE
    | FILE_READ_EA
    | FILE_READ_ATTRIBUTES
    | GENERIC_READ
    | GENERIC_EXECUTE;

const STILL_ACTIVE: u32 = 0x103;

/// `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` (attribute 7 with the input
/// flag); windows-sys 0.61 does not export it under the enabled features.
const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: u32 = 0x0002_0007;
// LPAC (the ALL APPLICATION PACKAGES opt-out attribute) was evaluated in
// slice 3 and rejected for now: on windows-latest it breaks WSAStartup
// inside the worker (WSASYSCALLFAILURE 10107, run 52125675657), and the
// contained probe's loopback-denial proof needs Winsock initialized to
// observe the denial. Regular AppContainer with zero capabilities stays.
/// Slice-3 mitigation policies, always on: no legacy extension points
/// (AppInit DLLs, Winsock LSPs, hooks), no images from remote devices,
/// no images carrying a low mandatory label. Bit positions are the
/// `PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON` values from `winnt.h`;
/// windows-sys does not export them under the enabled features.
/// `BLOCK_NON_MICROSOFT_BINARIES` and dynamic-code prohibition stay off by
/// default until proven against the real DLL set (packaged backend layout,
/// test harness); see the assessment opt-in below and
/// `docs/development/windows-js-worker-sandbox.md` section 11.
const MITIGATION_EXTENSION_POINT_DISABLE: u64 = 1u64 << 32;
const MITIGATION_IMAGE_LOAD_NO_REMOTE: u64 = 1u64 << 52;
const MITIGATION_IMAGE_LOAD_NO_LOW_LABEL: u64 = 1u64 << 56;
const JS_WORKER_MITIGATION_POLICY: u64 = MITIGATION_EXTENSION_POINT_DISABLE
    | MITIGATION_IMAGE_LOAD_NO_REMOTE
    | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL;

/// Assessment-only mitigation policies, never on by default:
/// `BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON` (only Microsoft-signed images
/// may load into the worker) and `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`
/// (Arbitrary Code Guard: no new or modified executable pages).
const MITIGATION_BLOCK_NON_MICROSOFT_BINARIES: u64 = 1u64 << 44;
const MITIGATION_PROHIBIT_DYNAMIC_CODE: u64 = 1u64 << 36;
const MITIGATION_ASSESSMENT_MASK: u64 =
    MITIGATION_BLOCK_NON_MICROSOFT_BINARIES | MITIGATION_PROHIBIT_DYNAMIC_CODE;

/// Parent-side opt-in for the assessment policies above. Read from the
/// backend/test process environment at spawn time; the worker environment
/// stays the pinned profile set, so a worker can neither see nor forge it.
/// Accepted values: `block-non-microsoft`, `prohibit-dynamic-code`, `both`,
/// or a comma-separated combination. Unset or empty keeps the default
/// policy exactly as before. An unrecognized value refuses the spawn
/// (fail-closed) instead of silently assessing nothing.
const MITIGATION_ASSESSMENT_ENV: &str = "REB_JS_WORKER_MITIGATION_ASSESSMENT";

fn parse_mitigation_assessment(value: Option<&str>) -> io::Result<u64> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(0);
    };
    let mut bits = 0u64;
    for token in value.split(',') {
        match token.trim().to_ascii_lowercase().as_str() {
            "block-non-microsoft" => bits |= MITIGATION_BLOCK_NON_MICROSOFT_BINARIES,
            "prohibit-dynamic-code" => bits |= MITIGATION_PROHIBIT_DYNAMIC_CODE,
            "both" => bits |= MITIGATION_ASSESSMENT_MASK,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unknown {MITIGATION_ASSESSMENT_ENV} value {other:?}: expected \
                         block-non-microsoft, prohibit-dynamic-code, or both"
                    ),
                ));
            }
        }
    }
    Ok(bits)
}

/// The assessment bits requested through [`MITIGATION_ASSESSMENT_ENV`].
/// These only ever add policies on top of [`JS_WORKER_MITIGATION_POLICY`];
/// there is no environment value that weakens the default, and no fallback
/// spawn without the requested bits if the worker then fails to start.
fn mitigation_assessment_bits() -> io::Result<u64> {
    let value = match std::env::var_os(MITIGATION_ASSESSMENT_ENV) {
        None => None,
        Some(value) => Some(value.into_string().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{MITIGATION_ASSESSMENT_ENV} is not valid Unicode"),
            )
        })?),
    };
    let bits = parse_mitigation_assessment(value.as_deref())?;
    if bits != 0 {
        // Once per process: an assessment run spawns many workers, and the
        // operator must be able to tell from the log that the stricter
        // policy, not the default, produced the result.
        static ANNOUNCED: OnceLock<()> = OnceLock::new();
        ANNOUNCED.get_or_init(|| {
            eprintln!(
                "reb: JS worker mitigation assessment active \
                 ({MITIGATION_ASSESSMENT_ENV}={:?}); this is not the default policy",
                value.as_deref().unwrap_or_default()
            );
        });
    }
    Ok(bits)
}

/// Job backstops for a contained worker: process memory at the allocator
/// ceiling plus a measured-overhead allowance (exe, stacks, pipe buffers)
/// so the allocator refusal (`REBJSOOM`, exit 75) always fires first, and
/// CPU time at eight times the wall-clock deadline (the worker may use
/// several threads; the parent deadline stays the real bound). `None`
/// deadline (format, graph layout) leaves CPU time to the caller's
/// cancellation, exactly as today.
pub(crate) fn js_worker_job_limits(
    deadline: Option<std::time::Duration>,
) -> (Option<u64>, Option<i64>) {
    let ceiling = crate::js_worker_alloc::machine_ceiling();
    let memory = (ceiling != u64::MAX).then(|| ceiling.saturating_add(4 << 30));
    let cpu = deadline.map(|deadline| {
        i64::try_from(
            // Milliseconds, not seconds: a sub-second test deadline must
            // not round the CPU backstop down to zero and kill the worker
            // at spawn.
            u64::try_from(deadline.as_millis())
                .unwrap_or(u64::MAX)
                .saturating_mul(8)
                .saturating_mul(10_000),
        )
        .unwrap_or(i64::MAX)
    });
    (memory, cpu)
}

/// Encodes an OS string as NUL-terminated UTF-16, rejecting embedded NULs.
pub(crate) fn wide_null(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = value.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains an interior NUL unit",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Fills `dest` using the Windows CSPRNG (`BCryptGenRandom`).
pub(crate) fn random_bytes(dest: &mut [u8]) -> io::Result<()> {
    let len = u32::try_from(dest.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "random request too large"))?;
    // SAFETY: `dest` is writable for `len` bytes and the system-preferred RNG needs no handle.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            dest.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(io::Error::other(format!(
            "BCryptGenRandom failed (NTSTATUS 0x{status:08x})"
        )));
    }
    Ok(())
}

/// Returns the raw SID bytes for the current process token user.
pub(crate) fn current_user_sid() -> Option<&'static [u8]> {
    static SID: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    SID.get_or_init(|| {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token` is an out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == FALSE {
            return None;
        }
        let result = (|| {
            let mut needed = 0u32;
            // SAFETY: queries required buffer size.
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            }
            if needed == 0 {
                return None;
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
                return None;
            }
            // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` at buffer start.
            let user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
            let sid_len = unsafe { GetLengthSid(user.User.Sid) };
            if sid_len == 0 {
                return None;
            }
            // SAFETY: `user.User.Sid` is valid for `sid_len` bytes while `buffer` is live.
            let slice =
                unsafe { std::slice::from_raw_parts(user.User.Sid.cast::<u8>(), sid_len as usize) };
            Some(slice.to_vec())
        })();
        // SAFETY: `token` was opened by `OpenProcessToken`.
        unsafe {
            CloseHandle(token);
        }
        result
    })
    .as_deref()
}

fn is_current_user_sid(sid: PSID) -> bool {
    let Some(user) = current_user_sid() else {
        return false;
    };
    // SAFETY: both pointers refer to valid SIDs; `EqualSid` only reads them.
    unsafe { EqualSid(sid, user.as_ptr().cast_mut().cast()) != FALSE }
}

fn is_trusted_sid(sid: PSID) -> bool {
    if is_current_user_sid(sid) {
        return true;
    }
    // OWNER RIGHTS is not a principal: an ACE for it applies to whoever
    // owns the entry, and ownership is validated separately (the exact
    // user for files, a trusted principal for directory roots). Temp
    // folders on Windows carry such an ACE by default, as the C++
    // evidence guard notes where it makes the same allowance.
    // SAFETY: `sid` is a valid SID from a kernel-returned security descriptor.
    unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid) != FALSE
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE
            || IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != FALSE
    }
}

/// A protected DACL granting full access to the current user only, matching
/// the C++ `evidence_detail::UserOnlySecurity` helper.
pub(crate) struct UserOnlySecurity {
    // Keep backing storage alive for `descriptor` pointers.
    _acl: Vec<u64>,
    descriptor: Box<SECURITY_DESCRIPTOR>,
    attributes: SECURITY_ATTRIBUTES,
}

impl UserOnlySecurity {
    pub(crate) fn new() -> io::Result<Self> {
        let user = current_user_sid()
            .ok_or_else(|| io::Error::other("unable to determine current Windows user SID"))?;
        let sid_ptr = user.as_ptr().cast_mut().cast::<core::ffi::c_void>();
        // SAFETY: `user` holds a valid SID queried from our process token.
        let sid_len = unsafe { GetLengthSid(sid_ptr) } as usize;
        let acl_bytes = std::mem::size_of::<ACL>() + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            - std::mem::size_of::<u32>()
            + sid_len;
        let mut acl = vec![0u64; acl_bytes.div_ceil(8)];
        let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
        let acl_len = (acl.len() * 8) as u32;
        // SAFETY: `acl_ptr` points to zeroed, aligned storage of `acl_len` bytes.
        if unsafe { InitializeAcl(acl_ptr, acl_len, ACL_REVISION) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `acl_ptr` is initialized and `sid_ptr` is a valid SID.
        if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_ALL, sid_ptr) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `SECURITY_DESCRIPTOR` is an all-zero-valid Win32 struct initialized below.
        let mut descriptor = Box::new(unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() });
        let sd_ptr = (&mut *descriptor as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: `descriptor` is boxed so its address remains pinned.
        if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, TRUE, acl_ptr, FALSE) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: FALSE,
        };
        Ok(Self {
            _acl: acl,
            descriptor,
            attributes,
        })
    }

    pub(crate) fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
        // Re-assert that `descriptor` stays alive while callers use this pointer.
        let _ = &*self.descriptor;
        &self.attributes
    }

    fn acl_ptr(&self) -> *const ACL {
        self._acl.as_ptr().cast::<ACL>()
    }
}

/// Validates that `handle` is owned by the current user (or SYSTEM/Admin when
/// `allow_trusted_owner` is set) and its DACL grants no write access (or, when
/// `strict`, no content access at all) to anyone outside `{current user,
/// SYSTEM, Administrators}`.
pub(crate) fn validate_handle_security(
    handle: HANDLE,
    strict: bool,
    allow_trusted_owner: bool,
) -> bool {
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: queries owner + DACL into `sd`, freed via `LocalFree` below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 {
        return false;
    }
    let mut valid = !owner.is_null()
        && is_trusted_sid(owner)
        && (allow_trusted_owner || is_current_user_sid(owner))
        && !dacl.is_null();
    if valid {
        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `dacl` is non-null inside `sd`.
        valid = unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } != FALSE;
        let denied_mask = if strict {
            CONTENT_ACCESS_MASK
        } else {
            WRITE_ACCESS_MASK
        };
        for index in 0..info.AceCount {
            if !valid {
                break;
            }
            let mut raw_ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: `index < info.AceCount`.
            if unsafe { GetAce(dacl, index, &mut raw_ace) } == FALSE || raw_ace.is_null() {
                valid = false;
                break;
            }
            // SAFETY: `GetAce` returned a valid ACE header inside `dacl`.
            let header = unsafe { &*(raw_ace.cast::<ACE_HEADER>()) };
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            // SAFETY: `ACCESS_ALLOWED_ACE_TYPE` guarantees an `ACCESS_ALLOWED_ACE` layout.
            let ace = unsafe { &*(raw_ace.cast::<ACCESS_ALLOWED_ACE>()) };
            let sid_ptr = (&ace.SidStart as *const u32)
                .cast_mut()
                .cast::<core::ffi::c_void>();
            if (ace.Mask & denied_mask) != 0 && !is_trusted_sid(sid_ptr) {
                valid = false;
            }
        }
    }
    if !sd.is_null() {
        // SAFETY: `sd` was allocated by `GetSecurityInfo`.
        unsafe {
            LocalFree(sd);
        }
    }
    valid
}

/// Applies a protected current-user-only DACL to an existing file or directory path.
pub(crate) fn set_private_security(path: &Path) -> io::Result<()> {
    let security = UserOnlySecurity::new()?;
    let wide = wide_null(path.as_os_str())?;
    // SAFETY: `wide` is NUL-terminated and `security` owns the ACL buffer.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            security.acl_ptr(),
            std::ptr::null(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Creates a directory (if missing) and all missing ancestors with a protected
/// user-only DACL on newly created directories.
pub(crate) fn create_dir_all_private(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_dir_all_private(parent)?;
    }
    let security = UserOnlySecurity::new()?;
    let wide = wide_null(path.as_os_str())?;
    // SAFETY: `wide` is NUL-terminated and `security` stays alive during the call.
    if unsafe { CreateDirectoryW(wide.as_ptr(), security.as_ptr()) } == FALSE {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32)
            && error.raw_os_error() != Some(ERROR_FILE_EXISTS as i32)
        {
            return Err(error);
        }
        if !path.is_dir() {
            return Err(error);
        }
    }
    Ok(())
}

/// Opens an existing directory without following a final reparse point.
pub(crate) fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    let wide = wide_null(path.as_os_str())?;
    // SAFETY: `wide` is NUL-terminated.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a fresh owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Opens an existing file without following a final reparse point.
pub(crate) fn open_file_nofollow(path: &Path, writable: bool) -> io::Result<File> {
    let wide = wide_null(path.as_os_str())?;
    let access = if writable {
        FILE_GENERIC_READ | FILE_GENERIC_WRITE
    } else {
        FILE_GENERIC_READ
    };
    // SAFETY: `wide` is NUL-terminated.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a fresh owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Opens an existing disk file without following a final reparse point.
///
/// Mirrors POSIX `O_NOFOLLOW` followed by a regular-file check: rejects
/// symlinks, junctions, directories, pipes, and devices on the opened handle.
pub(crate) fn open_regular_file(path: &Path) -> io::Result<File> {
    let wide = wide_null(path.as_os_str())?;
    // SAFETY: `wide` is NUL-terminated.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_DATA | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a fresh owned file handle.
    let file = unsafe { File::from_raw_handle(handle) };
    let info = handle_info(&file)?;
    // SAFETY: `file` owns a valid Win32 handle.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK || !info.is_regular() {
        return Err(io::Error::other(
            "refusing to open a reparse point or non-regular file",
        ));
    }
    Ok(file)
}

/// Verifies a private, non-reparse directory owned by the current user (or
/// SYSTEM/Administrators when running elevated) without untrusted content ACEs.
pub(crate) fn is_private_directory(path: &Path) -> bool {
    let Ok(dir) = open_dir_nofollow(path) else {
        return false;
    };
    let Ok(info) = handle_info(&dir) else {
        return false;
    };
    info.is_dir()
        && !info.is_reparse_point()
        && validate_handle_security(dir.as_raw_handle(), true, true)
}

/// Verifies a private, regular, single-link file from its already-open handle.
pub(crate) fn is_private_file(file: &File) -> bool {
    let Ok(info) = handle_info(file) else {
        return false;
    };
    info.is_regular()
        && info.links == 1
        && validate_handle_security(file.as_raw_handle(), true, true)
}

/// Compares an open handle with the current path entry, rejecting reparse points.
pub(crate) fn same_file(file: &File, path: &Path) -> io::Result<bool> {
    let wide = wide_null(path.as_os_str())?;
    // SAFETY: `wide` is NUL-terminated. Attributes-only open avoids blocking on
    // share-read restrictions while still refusing to follow a final reparse point.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a fresh owned file handle.
    let other = unsafe { File::from_raw_handle(handle) };
    let first = handle_info(file)?;
    let second = handle_info(&other)?;
    Ok(!second.is_reparse_point()
        && first.volume == second.volume
        && first.file_index == second.file_index)
}
/// follow or replace any existing entry.
pub(crate) fn create_new_private_file(path: &Path, readable: bool) -> io::Result<File> {
    let security = UserOnlySecurity::new()?;
    let wide = wide_null(path.as_os_str())?;
    let access = if readable {
        FILE_GENERIC_READ | FILE_GENERIC_WRITE
    } else {
        FILE_GENERIC_WRITE
    };
    // SAFETY: `wide` is NUL-terminated and `security` stays alive during the call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            security.as_ptr(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a fresh owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Adds `FILE_FLAG_OPEN_REPARSE_POINT` to `std::fs::OpenOptions` so opens never
/// follow a final symlink or junction.
pub(crate) fn no_reparse(options: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
}

/// File metadata queried directly from an open handle via `GetFileInformationByHandle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HandleInfo {
    pub(crate) attributes: u32,
    pub(crate) volume: u32,
    pub(crate) file_index: u64,
    pub(crate) links: u32,
    pub(crate) size: u64,
}

impl HandleInfo {
    pub(crate) fn is_reparse_point(self) -> bool {
        self.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    pub(crate) fn is_dir(self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }
    pub(crate) fn is_regular(self) -> bool {
        !self.is_dir() && !self.is_reparse_point()
    }
}

pub(crate) fn handle_info(file: &File) -> io::Result<HandleInfo> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` owns a valid Win32 handle.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    Ok(HandleInfo {
        attributes: info.dwFileAttributes,
        volume: info.dwVolumeSerialNumber,
        file_index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        links: info.nNumberOfLinks,
        size: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
    })
}

/// Returns the NTFS `ChangeTime` of an open handle (updated even when
/// `LastWriteTime` is restored), mirroring POSIX `ctime`.
pub(crate) fn file_change_time(file: &File) -> Option<std::time::SystemTime> {
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: `file` owns a valid handle and `basic` matches `FileBasicInfo`.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            (&mut basic as *mut FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == FALSE
    {
        return None;
    }
    const TICKS_PER_SEC: i64 = 10_000_000;
    const EPOCH_OFFSET_TICKS: i64 = 116_444_736_000_000_000;
    let ticks = basic.ChangeTime.checked_sub(EPOCH_OFFSET_TICKS)?;
    if ticks < 0 {
        return None;
    }
    let secs = (ticks / TICKS_PER_SEC) as u64;
    let nanos = ((ticks % TICKS_PER_SEC) * 100) as u32;
    std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(secs, nanos))
}

/// Acquires a non-blocking exclusive byte-range lock on byte 0 (matching the
/// C++ `evidence_guard.hpp` guard lock).
pub(crate) fn try_lock_exclusive(file: &File) -> io::Result<()> {
    try_lock_exclusive_at(file, 0)
}

/// Acquires a non-blocking exclusive 1-byte lock at `offset`. Using an offset
/// past EOF lets readers read file contents under Windows mandatory locking.
pub(crate) fn try_lock_exclusive_at(file: &File, offset: u64) -> io::Result<()> {
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = offset as u32;
    overlapped.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    // SAFETY: `file` owns a valid Win32 handle; lock covers 1 byte at `offset`.
    if unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    } == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Acquires a blocking exclusive byte-range lock on byte 0.
pub(crate) fn lock_exclusive(file: &File) -> io::Result<()> {
    let mut overlapped = OVERLAPPED::default();
    // SAFETY: `file` owns a valid Win32 handle.
    if unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK,
            0,
            1,
            0,
            &mut overlapped,
        )
    } == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Acquires a non-blocking shared byte-range lock on byte 0.
pub(crate) fn try_lock_shared(file: &File) -> io::Result<()> {
    try_lock_shared_at(file, 0)
}

/// Acquires a non-blocking shared 1-byte lock at `offset`.
pub(crate) fn try_lock_shared_at(file: &File, offset: u64) -> io::Result<()> {
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = offset as u32;
    overlapped.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    // SAFETY: `file` owns a valid Win32 handle.
    if unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    } == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Releases a byte-range lock on byte 0.
pub(crate) fn unlock(file: &File) -> io::Result<()> {
    unlock_at(file, 0)
}

/// Releases a 1-byte lock at `offset`.
pub(crate) fn unlock_at(file: &File, offset: u64) -> io::Result<()> {
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = offset as u32;
    overlapped.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    // SAFETY: `file` owns a valid Win32 handle.
    if unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut overlapped) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// True when `error` indicates lock contention (`ERROR_LOCK_VIOLATION`).
pub(crate) fn is_lock_contention(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32)
}

/// Creates a new file exclusively with a protected user-only DACL and `DELETE`
/// access so it can be atomically renamed with `replace_handle_posix`.
pub(crate) fn create_new_private_replaceable_file(path: &Path) -> io::Result<File> {
    let security = UserOnlySecurity::new()?;
    let wide = wide_null(path.as_os_str())?;
    // SAFETY: `wide` is NUL-terminated and `security` stays alive during the call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            security.as_ptr(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a fresh owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Atomically replaces `to` with the open handle `from` (must have `DELETE`
/// access) using NTFS POSIX rename semantics so existing open handles on `to`
/// stay valid on the unlinked file object.
pub(crate) fn replace_handle_posix(from: &File, to: &Path) -> io::Result<()> {
    const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
    const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x0000_0002;
    let target = std::path::absolute(to).unwrap_or_else(|_| to.to_path_buf());
    let name: Vec<u16> = target.as_os_str().encode_wide().collect();
    let name_bytes = name.len() * 2;
    // FILE_RENAME_INFO layout on 64-bit Windows:
    //   0: Flags (u32), 4: padding (u32), 8: RootDirectory (HANDLE),
    //   16: FileNameLength (u32), 20: FileName ([u16; ...]).
    // Always reserve a trailing UTF-16 NUL terminator (`+ 2`): Windows's
    // `SetFileInformationByHandle(FileRenameInfoEx)` reads past `FileName` into
    // adjacent heap memory when `20 + name_bytes` is an exact multiple of 8 with
    // no trailing zero bytes (observed on `canonical.endpoint` in CI run 52037412711).
    let total = 20 + name_bytes + 2;
    let words = total.div_ceil(8);
    let mut buffer = vec![0u64; words];
    let bytes = buffer.as_mut_ptr().cast::<u8>();
    // SAFETY: `buffer` is 8-byte aligned and zero-initialized with at least
    // `20 + name_bytes + 2` bytes, so `FileName` is always NUL-terminated.
    unsafe {
        bytes
            .cast::<u32>()
            .write(FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS);
        bytes.add(16).cast::<u32>().write(name_bytes as u32);
        std::ptr::copy_nonoverlapping(name.as_ptr(), bytes.add(20).cast::<u16>(), name.len());
        if SetFileInformationByHandle(
            from.as_raw_handle(),
            FileRenameInfoEx,
            buffer.as_ptr().cast(),
            total as u32,
        ) == FALSE
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Atomically replaces `to` with `from`, flushing metadata.
pub(crate) fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    let from_w = wide_null(from.as_os_str())?;
    let to_w = wide_null(to.as_os_str())?;
    // SAFETY: both buffers are NUL-terminated UTF-16 strings.
    if unsafe {
        MoveFileExW(
            from_w.as_ptr(),
            to_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns `(creation_time_low, creation_time_high)` for `pid`, or `None` if
/// the process does not exist or cannot be queried.
pub(crate) fn process_start_time(pid: i32) -> Option<(u64, u64)> {
    let pid = u32::try_from(pid).ok().filter(|p| *p > 0)?;
    // SAFETY: returns null on failure.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if handle.is_null() {
        return None;
    }
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` is valid and all four FILETIME out pointers are writable.
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    let mut exit_code = 0u32;
    let code_ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == FALSE || code_ok == FALSE || exit_code != STILL_ACTIVE {
        return None;
    }
    Some((
        u64::from(creation.dwLowDateTime),
        u64::from(creation.dwHighDateTime),
    ))
}

/// Returns `true` when `pid` is currently alive (`STILL_ACTIVE`).
pub(crate) fn process_alive(pid: i32) -> bool {
    process_start_time(pid).is_some()
}

/// Derives the Windows named capture-stop event for a broker `--socket` path.
///
/// Matches the FNV-1a 64-bit canonicalization of `PipeNameForPath` /
/// `CaptureStopEventNameForSocketPath` in `src/transport/local_ipc.cpp`:
/// literal `\\.\pipe\NAME` strings are hashed verbatim (ASCII lower-case, `/`
/// to `\`, no `absolute()` expansion); all other paths are absolutized first.
pub(crate) fn capture_stop_event_name(socket: &Path) -> String {
    const PIPE_PREFIX: [u16; 9] = [
        b'\\' as u16,
        b'\\' as u16,
        b'.' as u16,
        b'\\' as u16,
        b'p' as u16,
        b'i' as u16,
        b'p' as u16,
        b'e' as u16,
        b'\\' as u16,
    ];
    let raw: Vec<u16> = socket.as_os_str().encode_wide().collect();
    // Match C++ literally: only exact lowercase `\\.\pipe\` skips absolutization.
    let units = if raw.starts_with(&PIPE_PREFIX) {
        raw
    } else {
        std::path::absolute(socket)
            .unwrap_or_else(|_| socket.to_path_buf())
            .as_os_str()
            .encode_wide()
            .collect()
    };
    crate::capture::capture_stop_event_name_from_wide(units)
}

/// Opens and signals an existing capture-stop named event. Fails closed if the
/// event does not exist or cannot be opened/signaled.
pub(crate) fn signal_capture_stop(socket: &Path) -> io::Result<()> {
    let name = capture_stop_event_name(socket);
    let wide = wide_null(OsStr::new(&name))?;
    // SAFETY: `wide` is NUL-terminated. `OpenEventW` never creates an event.
    let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, FALSE, wide.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is an owned event handle with `EVENT_MODIFY_STATE`.
    let set = unsafe { SetEvent(handle) };
    let error = io::Error::last_os_error();
    unsafe {
        CloseHandle(handle);
    }
    if set == FALSE {
        return Err(error);
    }
    Ok(())
}

/// Owns a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// so all descendant processes terminate when the job is explicitly stopped or
/// dropped.
pub(crate) struct JobObject(HANDLE);

// SAFETY: a Win32 job handle may be moved and shared across threads for termination/close.
unsafe impl Send for JobObject {}
unsafe impl Sync for JobObject {}

impl JobObject {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: anonymous job object with default security (current process owner).
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `handle` is valid and `info` has the exact struct size expected.
        if unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == FALSE
        {
            let error = io::Error::last_os_error();
            unsafe {
                CloseHandle(handle);
            }
            return Err(error);
        }
        Ok(Self(handle))
    }

    /// Assigns `pid` to this job object. Returns an error if the process cannot
    /// be opened or assigned (e.g. already exited or nested-job restriction).
    pub(crate) fn assign_pid(&self, pid: u32) -> io::Result<()> {
        // SAFETY: requests only the rights required by `AssignProcessToJobObject`.
        let process = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, pid) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both `self.0` and `process` are valid handles.
        let ok = unsafe { AssignProcessToJobObject(self.0, process) };
        let error = io::Error::last_os_error();
        unsafe {
            CloseHandle(process);
        }
        if ok == FALSE {
            return Err(error);
        }
        Ok(())
    }

    /// Job for a contained JS worker: kill-on-close, at most one active
    /// process, all UI restrictions, and optional process-memory / job
    /// CPU-time backstops. The memory backstop must stay more generous
    /// than the worker allocator ceiling so `REBJSOOM` (exit 75) refuses
    /// first; callers pass `None` until that allowance is measured.
    pub(crate) fn new_contained(
        memory_limit: Option<u64>,
        cpu_time_limit_100ns: Option<i64>,
    ) -> io::Result<Self> {
        // SAFETY: anonymous job object with default security.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(handle);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
        if let Some(limit) = memory_limit {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = usize::try_from(limit).unwrap_or(usize::MAX);
        }
        if let Some(limit) = cpu_time_limit_100ns {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_TIME;
            info.BasicLimitInformation.PerJobUserTimeLimit = limit;
        }
        // SAFETY: `handle` is valid and `info` has the exact struct size.
        if unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == FALSE
        {
            return Err(io::Error::last_os_error());
        }
        // JOB_OBJECT_UILIMIT_ALL: every UI restriction bit (desktop,
        // clipboard, global atoms, display settings, ...). windows-sys
        // does not export the combined constant.
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: 0xff,
        };
        // SAFETY: `handle` is valid and `ui` has the exact struct size.
        if unsafe {
            SetInformationJobObject(
                handle,
                JobObjectBasicUIRestrictions,
                (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        } == FALSE
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    /// Assigns an already-open process handle to this job. Used for the
    /// suspended contained worker, before it is resumed.
    pub(crate) fn assign_handle(&self, process: HANDLE) -> io::Result<()> {
        // SAFETY: both handles are valid; the caller owns `process`.
        if unsafe { AssignProcessToJobObject(self.0, process) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Terminates every process currently inside the job object.
    pub(crate) fn terminate(&self, exit_code: u32) {
        // SAFETY: `self.0` is an owned job object handle.
        unsafe {
            TerminateJobObject(self.0, exit_code);
        }
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        self.terminate(1);
        // SAFETY: `self.0` is closed exactly once on drop.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// AppContainer profile for the isolated JavaScript worker (design:
/// `docs/development/windows-js-worker-sandbox.md`). Versioned: bump the
/// suffix on any capability or ACL change so a stale profile can never
/// silently widen what a worker may do.
pub(crate) const JS_WORKER_PROFILE: &str = "reb.js-worker.v1";

/// Owns a SID allocated by the AppContainer profile APIs (`FreeSid`).
struct AppContainerSid(PSID);

impl Drop for AppContainerSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from Create/DeriveAppContainer* and is
            // freed exactly once here.
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

/// Derives the profile SID without creating anything. Safe to call from
/// inside the container, where profile creation itself is not available.
fn derive_js_worker_profile_sid() -> io::Result<AppContainerSid> {
    let name = wide_null(OsStr::new(JS_WORKER_PROFILE))?;
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated; `sid` is an out pointer freed by
    // `AppContainerSid`.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
    if hr != 0 || sid.is_null() {
        return Err(hresult_error(
            "DeriveAppContainerSidFromAppContainerName",
            hr,
        ));
    }
    Ok(AppContainerSid(sid))
}

fn hresult_error(what: &str, hr: i32) -> io::Error {
    io::Error::other(format!("{what} failed (HRESULT 0x{:08x})", hr as u32))
}

/// Creates the worker profile for the current user, or derives its SID when
/// the profile already exists. The profile is created with zero
/// capabilities; without `internetClient` (or any other capability) Windows
/// denies the worker all network access, loopback included.
fn js_worker_profile_sid() -> io::Result<AppContainerSid> {
    // Creating the profile is a per-user, once-ever operation; doing it on
    // every spawn races other workers (and other backend processes)
    // creating or opening the same profile under parallel load. Ensure it
    // once per process, then derive the SID, which is a pure lookup.
    static PROFILE: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    let ensured = PROFILE.get_or_init(|| {
        let name = wide_null(OsStr::new(JS_WORKER_PROFILE)).map_err(|e| e.to_string())?;
        let display = wide_null(OsStr::new("REB JavaScript worker")).map_err(|e| e.to_string())?;
        let description = wide_null(OsStr::new(
            "Isolated JavaScript analysis worker with no capabilities",
        ))
        .map_err(|e| e.to_string())?;
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: all strings are NUL-terminated and live for the call; a
        // null capability array with count 0 requests no capabilities;
        // `sid` is an out pointer freed by `AppContainerSid`.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                description.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr == 0 && !sid.is_null() {
            drop(AppContainerSid(sid));
            return Ok(());
        }
        // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS): the per-user profile
        // is already there; deriving below yields the same SID.
        if hr as u32 == 0x8007_00b7 {
            return Ok(());
        }
        Err(hresult_error("CreateAppContainerProfile", hr).to_string())
    });
    match ensured {
        Ok(()) => derive_js_worker_profile_sid(),
        Err(message) => Err(io::Error::other(message.clone())),
    }
}

/// Grants the worker profile SID read+execute on the worker executable file
/// itself (design section 3, option 1, file-scoped) and verifies the grant
/// is present. Idempotent; any failure is an error so the caller refuses to
/// spawn rather than running a worker that cannot start contained — or,
/// worse, falling back to an uncontained spawn.
fn ensure_exe_acl_grant(exe: &Path, sid: PSID) -> io::Result<()> {
    // Serialize grant edits within this process so parallel spawns cannot
    // lose each other's DACL update.
    static GRANT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    // The grant is verified once per executable per process; re-reading
    // and re-writing the DACL on every spawn races other spawns and is
    // the slowest part of starting a worker.
    static GRANTED: std::sync::Mutex<Option<std::collections::HashSet<std::path::PathBuf>>> =
        std::sync::Mutex::new(None);
    let _guard = GRANT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if GRANTED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
        .is_some_and(|granted| granted.contains(exe))
    {
        return Ok(());
    }
    let wide = wide_null(exe.as_os_str())?;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated; `dacl` points inside `sd`, which is
    // freed with `LocalFree` on every path below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let result = (|| {
        if dacl.is_null() {
            // A null DACL grants everyone full access; never widen or
            // "fix" that silently — refuse.
            return Err(io::Error::other(
                "worker executable has a null DACL; refusing contained spawn",
            ));
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: `dacl` is non-null inside the live `sd` allocation.
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == FALSE
        {
            return Err(io::Error::last_os_error());
        }
        let wanted = GENERIC_READ | GENERIC_EXECUTE;
        let mut ace_sizes = Vec::new();
        for index in 0..info.AceCount {
            let mut raw_ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: `index < info.AceCount`.
            if unsafe { GetAce(dacl, index, &mut raw_ace) } == FALSE || raw_ace.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `GetAce` returned a valid ACE header inside `dacl`.
            let header = unsafe { &*(raw_ace.cast::<ACE_HEADER>()) };
            ace_sizes.push((raw_ace, u32::from(header.AceSize)));
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            // SAFETY: `ACCESS_ALLOWED_ACE_TYPE` guarantees this layout.
            let ace = unsafe { &*(raw_ace.cast::<ACCESS_ALLOWED_ACE>()) };
            let ace_sid = (&ace.SidStart as *const u32)
                .cast_mut()
                .cast::<core::ffi::c_void>();
            // SAFETY: both pointers refer to valid SIDs.
            if unsafe { EqualSid(ace_sid, sid) } != FALSE && (ace.Mask & wanted) == wanted {
                return Ok(()); // Grant already present and verified.
            }
        }
        // Build a replacement DACL: every existing ACE, plus RX for the
        // profile SID. Nothing is removed or widened for anyone else.
        // SAFETY: `sid` is a valid SID from the profile APIs.
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let acl_bytes = info.AclBytesInUse as usize + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            - std::mem::size_of::<u32>()
            + sid_len;
        let mut acl = vec![0u64; acl_bytes.div_ceil(8)];
        let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
        // SAFETY: `acl` is zeroed, aligned storage of at least `acl_bytes`.
        if unsafe { InitializeAcl(acl_ptr, (acl.len() * 8) as u32, ACL_REVISION) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        for (raw_ace, ace_size) in ace_sizes {
            // SAFETY: `raw_ace`/`ace_size` describe an ACE inside the live
            // `sd`; `u32::MAX` appends at the end of the new ACL.
            if unsafe { AddAce(acl_ptr, ACL_REVISION, u32::MAX, raw_ace, ace_size) } == FALSE {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: `acl_ptr` is initialized and `sid` is a valid SID.
        if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, wanted, sid) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `wide` is NUL-terminated and `acl` stays alive for the call.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl_ptr,
                std::ptr::null(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    })();
    if !sd.is_null() {
        // SAFETY: `sd` was allocated by `GetNamedSecurityInfoW`.
        unsafe {
            LocalFree(sd);
        }
    }
    if result.is_ok() {
        GRANTED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_or_insert_with(std::collections::HashSet::new)
            .insert(exe.to_path_buf());
    }
    result
}

/// Quotes one argument for a Windows command line (the `CommandLineToArgvW`
/// rules): quote only when needed, escape embedded quotes and backslash
/// runs before a quote or the closing quote.
fn quote_argument(argument: &OsStr, out: &mut Vec<u16>) {
    let units: Vec<u16> = argument.encode_wide().collect();
    let needs_quotes =
        units.is_empty() || units.iter().any(|unit| matches!(unit, 0x20 | 0x09 | 0x22));
    if !needs_quotes {
        out.extend_from_slice(&units);
        return;
    }
    out.push(0x22);
    let mut backslashes = 0usize;
    for unit in units {
        if unit == 0x5c {
            backslashes += 1;
            continue;
        }
        if unit == 0x22 {
            out.extend(std::iter::repeat_n(0x5c, backslashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat_n(0x5c, backslashes));
        }
        backslashes = 0;
        out.push(unit);
    }
    out.extend(std::iter::repeat_n(0x5c, backslashes * 2));
    out.push(0x22);
}

fn build_command_line(exe: &Path, args: &[std::ffi::OsString]) -> io::Result<Vec<u16>> {
    let mut line = Vec::new();
    quote_argument(exe.as_os_str(), &mut line);
    for argument in args {
        line.push(0x20);
        quote_argument(argument, &mut line);
    }
    if line.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "worker command line contains an interior NUL unit",
        ));
    }
    line.push(0);
    Ok(line)
}

/// A JS worker spawned inside the `reb.js-worker.v1` AppContainer with zero
/// capabilities, a three-pipe handle whitelist, a profile-folder-only environment, and a
/// fail-closed Job Object assigned before the worker was resumed. Dropping
/// it terminates the job, so a dropped future cannot leave a worker behind.
/// Constructed through `spawn_contained_worker` by the classify, format
/// and graph-layout paths in `crate::worker` and `graph_layout`.
pub(crate) struct ContainedChild {
    process: HANDLE,
    pid: u32,
    job: JobObject,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
}

// SAFETY: the process handle and pipe ends may move between threads; the
// job handle already carries the same guarantee. Shared use is limited to
// `try_wait`/`wait`/`kill`, which only call thread-safe Win32 process and
// job APIs on the handles; the pipe ends are taken through `&mut self`.
unsafe impl Send for ContainedChild {}
unsafe impl Sync for ContainedChild {}

impl ContainedChild {
    #[allow(dead_code)] // Diagnostics and the contained-spawn proof tests.
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn take_stdin(&mut self) -> Option<File> {
        self.stdin.take()
    }

    pub(crate) fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    pub(crate) fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    /// Exit code if the worker has finished, `None` while it still runs.
    pub(crate) fn try_wait(&self) -> io::Result<Option<u32>> {
        let mut code = 0u32;
        // SAFETY: `self.process` is a live process handle we own.
        if unsafe { GetExitCodeProcess(self.process, &mut code) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        Ok((code != STILL_ACTIVE).then_some(code))
    }

    /// Blocks until the worker exits and returns its exit code. The async
    /// callers poll `try_wait`; this is for blocking contexts and tests.
    #[allow(dead_code)]
    pub(crate) fn wait(&self) -> io::Result<u32> {
        // SAFETY: `self.process` is a live process handle; `u32::MAX` is
        // INFINITE. WAIT_OBJECT_0 (0) is the only success outcome.
        let waited = unsafe { WaitForSingleObject(self.process, u32::MAX) };
        if waited != 0 {
            return Err(io::Error::last_os_error());
        }
        self.try_wait()?
            .ok_or_else(|| io::Error::other("worker exited without an exit code"))
    }

    /// Terminates the worker (and, through the job, anything it managed to
    /// start despite the child-process restrictions).
    pub(crate) fn kill(&self) {
        self.job.terminate(1);
        // SAFETY: `self.process` is a live process handle we own.
        unsafe {
            TerminateProcess(self.process, 1);
        }
    }
}

impl Drop for ContainedChild {
    fn drop(&mut self) {
        // Kill-on-drop, matching `worker::run`'s contract. Terminating an
        // already-exited worker is a no-op.
        self.kill();
        // SAFETY: `self.process` is closed exactly once, here.
        unsafe {
            CloseHandle(self.process);
        }
    }
}

fn create_pipe_pair() -> io::Result<(HANDLE, HANDLE)> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: TRUE,
    };
    let mut read: HANDLE = std::ptr::null_mut();
    let mut write: HANDLE = std::ptr::null_mut();
    // SAFETY: both out pointers are writable; `attributes` requests
    // inheritable ends, narrowed to the child end by the caller.
    if unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    Ok((read, write))
}

fn close_handle(handle: HANDLE) {
    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        // SAFETY: caller guarantees `handle` is owned and not yet closed.
        unsafe {
            CloseHandle(handle);
        }
    }
}

/// The AppContainer profile folder (`...\Packages\reb.js-worker.v1\AC`),
/// used for the worker's `LOCALAPPDATA`/`TEMP`/`TMP`. An explicit
/// environment block without `LOCALAPPDATA` makes `CreateProcessW` fail
/// with `ERROR_ENVVAR_NOT_FOUND` (203), observed in CI with both an empty
/// block and a `SystemRoot`-only block.
fn js_worker_folder(sid: PSID) -> io::Result<std::ffi::OsString> {
    let mut sid_string: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` is valid; `sid_string` is an out pointer freed with
    // `LocalFree` below.
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_string) } == FALSE {
        return Err(io::Error::last_os_error());
    }
    let mut folder: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid_string` is a NUL-terminated SID string; `folder` is an
    // out pointer freed with `CoTaskMemFree` below.
    let hr = unsafe { GetAppContainerFolderPath(sid_string, &mut folder) };
    // SAFETY: allocated by `ConvertSidToStringSidW`.
    unsafe {
        LocalFree(sid_string.cast());
    }
    if hr != 0 || folder.is_null() {
        return Err(hresult_error("GetAppContainerFolderPath", hr));
    }
    // SAFETY: `folder` is a NUL-terminated wide string until freed below.
    let text = unsafe {
        let mut len = 0usize;
        while *folder.add(len) != 0 {
            len += 1;
        }
        std::ffi::OsString::from_wide(std::slice::from_raw_parts(folder, len))
    };
    // SAFETY: allocated by `GetAppContainerFolderPath`.
    unsafe {
        CoTaskMemFree(folder.cast());
    }
    Ok(text)
}

/// The worker environment block: exactly `LOCALAPPDATA`, `SystemRoot`,
/// `TEMP`, and `TMP` (sorted, double-NUL terminated). The profile-folder
/// values are the ones Windows itself sets for an AppContainer; nothing
/// from the parent environment is inherited.
fn js_worker_environment(sid: PSID) -> io::Result<Vec<u16>> {
    let folder = js_worker_folder(sid)?;
    let temp = {
        let mut value = folder.clone();
        value.push(r"\Temp");
        value
    };
    let system_root = std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
    let mut block = Vec::new();
    for (name, value) in [
        ("LOCALAPPDATA", &folder),
        ("SystemRoot", &system_root),
        ("TEMP", &temp),
        ("TMP", &temp),
    ] {
        if value.encode_wide().any(|unit| unit == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker environment contains an interior NUL unit",
            ));
        }
        block.extend(OsStr::new(name).encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Spawns `exe` as a contained JS worker: AppContainer profile
/// `reb.js-worker.v1` with zero capabilities, exactly its three pipes
/// inherited, profile-folder-only environment, child-process creation restricted, and a
/// Job Object (kill-on-close, one active process, UI restrictions, plus the
/// optional memory / CPU-time backstops) assigned while the worker is still
/// suspended. Every step is fail-closed: any error terminates the suspended
/// worker and returns `Err`; there is no uncontained fallback.
pub(crate) fn spawn_contained_worker(
    exe: &Path,
    args: &[std::ffi::OsString],
    memory_limit: Option<u64>,
    cpu_time_limit_100ns: Option<i64>,
) -> io::Result<ContainedChild> {
    // Assessment opt-in (section 11 of the sandbox doc): unset in normal
    // operation, so the default mitigation policy is unchanged. A bad
    // value refuses the spawn before any worker exists.
    let assessment_bits = mitigation_assessment_bits()?;
    spawn_contained_worker_with_assessment(
        exe,
        args,
        memory_limit,
        cpu_time_limit_100ns,
        assessment_bits,
    )
}

/// [`spawn_contained_worker`] with explicit assessment bits, so the probe
/// tests can assess without mutating the process environment (which would
/// race parallel contained spawns in the same test process).
fn spawn_contained_worker_with_assessment(
    exe: &Path,
    args: &[std::ffi::OsString],
    memory_limit: Option<u64>,
    cpu_time_limit_100ns: Option<i64>,
    assessment_bits: u64,
) -> io::Result<ContainedChild> {
    debug_assert_eq!(assessment_bits & !MITIGATION_ASSESSMENT_MASK, 0);
    // One retry: profile creation and the exe ACL grant are shared,
    // per-user state that parallel workers and backend processes touch at
    // the same time, and a lost race there is transient. A deterministic
    // failure still fails closed on the second attempt; there is no
    // uncontained fallback either way, and the retry keeps the same
    // assessment bits — never a quiet downgrade to the default policy.
    match spawn_contained_worker_once(
        exe,
        args,
        memory_limit,
        cpu_time_limit_100ns,
        assessment_bits,
    ) {
        Ok(child) => Ok(child),
        Err(_) => {
            std::thread::sleep(std::time::Duration::from_millis(100));
            spawn_contained_worker_once(
                exe,
                args,
                memory_limit,
                cpu_time_limit_100ns,
                assessment_bits,
            )
        }
    }
}

fn spawn_contained_worker_once(
    exe: &Path,
    args: &[std::ffi::OsString],
    memory_limit: Option<u64>,
    cpu_time_limit_100ns: Option<i64>,
    assessment_bits: u64,
) -> io::Result<ContainedChild> {
    let profile = js_worker_profile_sid()?;
    ensure_exe_acl_grant(exe, profile.0)?;
    let job = JobObject::new_contained(memory_limit, cpu_time_limit_100ns)?;

    // Three anonymous pipes. The child ends are the only inheritable
    // handles and the only entries in the handle-list attribute, which is
    // the Windows equivalent of the Unix fd sweep in `contain()`.
    let (stdin_read, stdin_write) = create_pipe_pair()?;
    let (stdout_read, stdout_write) = match create_pipe_pair() {
        Ok(pair) => pair,
        Err(error) => {
            close_handle(stdin_read);
            close_handle(stdin_write);
            return Err(error);
        }
    };
    let (stderr_read, stderr_write) = match create_pipe_pair() {
        Ok(pair) => pair,
        Err(error) => {
            close_handle(stdin_read);
            close_handle(stdin_write);
            close_handle(stdout_read);
            close_handle(stdout_write);
            return Err(error);
        }
    };
    let child_handles = [stdin_read, stdout_write, stderr_write];
    let parent_handles = [stdin_write, stdout_read, stderr_read];
    let cleanup_pipes = |handles: &[HANDLE]| {
        for handle in handles {
            close_handle(*handle);
        }
    };
    for parent in parent_handles {
        // SAFETY: `parent` is a pipe end we own; clearing its inherit flag
        // keeps it out of the worker even though inheritance is enabled
        // for the handle list.
        if unsafe { SetHandleInformation(parent, HANDLE_FLAG_INHERIT, 0) } == FALSE {
            let error = io::Error::last_os_error();
            cleanup_pipes(&child_handles);
            cleanup_pipes(&parent_handles);
            return Err(error);
        }
    }

    // Attribute list: security capabilities (zero), handle list (the three
    // child pipe ends), child-process policy (restricted), mitigation
    // policy (extension points off, no remote/low-label images, plus any
    // assessment opt-in bits).
    let mut capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: profile.0,
        Capabilities: std::ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut child_policy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    // Default policies plus any assessment opt-in; assessment bits can
    // only tighten, never clear a default bit.
    let mut mitigation_policy = JS_WORKER_MITIGATION_POLICY | assessment_bits;
    let mut attribute_bytes = 0usize;
    // SAFETY: a null list is the documented size query.
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 4, 0, &mut attribute_bytes);
    }
    if attribute_bytes == 0 {
        cleanup_pipes(&child_handles);
        cleanup_pipes(&parent_handles);
        return Err(io::Error::last_os_error());
    }
    let mut attribute_storage = vec![0u64; attribute_bytes.div_ceil(8)];
    let attribute_list = attribute_storage.as_mut_ptr().cast();
    let update = |attribute: u32, value: *const core::ffi::c_void, bytes: usize| {
        // SAFETY: `attribute_list` is initialized below before any update;
        // `value` points at storage that outlives `CreateProcessW`.
        let updated = unsafe {
            UpdateProcThreadAttribute(
                attribute_list,
                0,
                attribute as usize,
                value,
                bytes,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        updated != FALSE
    };
    // SAFETY: `attribute_storage` is aligned storage of `attribute_bytes`.
    let initialized = unsafe {
        InitializeProcThreadAttributeList(attribute_list, 4, 0, &mut attribute_bytes) != FALSE
    };
    let attributes_ok = initialized
        && update(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            (&mut capabilities as *mut SECURITY_CAPABILITIES).cast(),
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
        )
        && update(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            child_handles.as_ptr().cast(),
            std::mem::size_of_val(&child_handles),
        )
        && update(
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
            (&mut child_policy as *mut u32).cast(),
            std::mem::size_of::<u32>(),
        )
        && update(
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            (&mut mitigation_policy as *mut u64).cast(),
            std::mem::size_of::<u64>(),
        );
    if !attributes_ok {
        let error = io::Error::last_os_error();
        if initialized {
            // SAFETY: the list was successfully initialized above.
            unsafe {
                DeleteProcThreadAttributeList(attribute_list);
            }
        }
        cleanup_pipes(&child_handles);
        cleanup_pipes(&parent_handles);
        return Err(error);
    }

    let exe_wide = match wide_null(exe.as_os_str()) {
        Ok(wide) => wide,
        Err(error) => {
            // SAFETY: the list was successfully initialized above.
            unsafe {
                DeleteProcThreadAttributeList(attribute_list);
            }
            cleanup_pipes(&child_handles);
            cleanup_pipes(&parent_handles);
            return Err(error);
        }
    };
    let mut command_line = match build_command_line(exe, args) {
        Ok(line) => line,
        Err(error) => {
            // SAFETY: the list was successfully initialized above.
            unsafe {
                DeleteProcThreadAttributeList(attribute_list);
            }
            cleanup_pipes(&child_handles);
            cleanup_pipes(&parent_handles);
            return Err(error);
        }
    };
    let cwd_wide = exe
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .and_then(|parent| wide_null(parent.as_os_str()).ok());
    let environment = match js_worker_environment(profile.0) {
        Ok(block) => block,
        Err(error) => {
            // SAFETY: the list was successfully initialized above.
            unsafe {
                DeleteProcThreadAttributeList(attribute_list);
            }
            cleanup_pipes(&child_handles);
            cleanup_pipes(&parent_handles);
            return Err(error);
        }
    };
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = stdin_read;
    startup.StartupInfo.hStdOutput = stdout_write;
    startup.StartupInfo.hStdError = stderr_write;
    startup.lpAttributeList = attribute_list;
    let mut process_info = PROCESS_INFORMATION::default();
    // SAFETY: every pointer refers to storage that outlives the call; the
    // worker starts suspended so the job assignment below happens before
    // any worker code runs.
    let created = unsafe {
        CreateProcessW(
            exe_wide.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            TRUE,
            // DETACHED_PROCESS, not CREATE_NO_WINDOW: with child-process
            // creation restricted, the conhost child a new console needs
            // cannot start and the worker dies with STATUS_DLL_INIT_FAILED
            // (0xC0000142, observed in CI). The worker's stdio are pipes;
            // it needs no console at all.
            CREATE_SUSPENDED
                | EXTENDED_STARTUPINFO_PRESENT
                | DETACHED_PROCESS
                | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            cwd_wide
                .as_ref()
                .map_or(std::ptr::null(), |cwd| cwd.as_ptr()),
            (&startup as *const STARTUPINFOEXW).cast(),
            &mut process_info,
        ) != FALSE
    };
    let create_error = io::Error::last_os_error();
    // SAFETY: the list was successfully initialized above and
    // `CreateProcessW` has copied what it needs.
    unsafe {
        DeleteProcThreadAttributeList(attribute_list);
    }
    // The child pipe ends now belong to the worker (or to nobody, on
    // failure); the parent keeps only its own ends.
    cleanup_pipes(&child_handles);
    if !created {
        cleanup_pipes(&parent_handles);
        return Err(create_error);
    }
    // Fail-closed job assignment before resume: if the worker cannot be
    // put in the job, it never runs.
    if let Err(error) = job.assign_handle(process_info.hProcess) {
        // SAFETY: the suspended worker is ours to terminate and close.
        unsafe {
            TerminateProcess(process_info.hProcess, 1);
            CloseHandle(process_info.hThread);
            CloseHandle(process_info.hProcess);
        }
        cleanup_pipes(&parent_handles);
        return Err(error);
    }
    // SAFETY: `hThread` is the suspended worker's primary thread;
    // `u32::MAX` signals failure.
    let resumed = unsafe { ResumeThread(process_info.hThread) };
    if resumed == u32::MAX {
        let error = io::Error::last_os_error();
        job.terminate(1);
        // SAFETY: both handles are ours and closed exactly once here.
        unsafe {
            TerminateProcess(process_info.hProcess, 1);
            CloseHandle(process_info.hThread);
            CloseHandle(process_info.hProcess);
        }
        cleanup_pipes(&parent_handles);
        return Err(error);
    }
    close_handle(process_info.hThread);
    // SAFETY: each parent pipe end is transferred to exactly one `File`.
    let (stdin, stdout, stderr) = unsafe {
        (
            File::from_raw_handle(stdin_write),
            File::from_raw_handle(stdout_read),
            File::from_raw_handle(stderr_read),
        )
    };
    Ok(ContainedChild {
        process: process_info.hProcess,
        pid: process_info.dwProcessId,
        job,
        stdin: Some(stdin),
        stdout: Some(stdout),
        stderr: Some(stderr),
    })
}

fn token_information(
    token: HANDLE,
    class: windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: queries the required buffer size.
    unsafe {
        GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buffer` is 8-byte aligned and at least `needed` bytes.
    if unsafe {
        GetTokenInformation(
            token,
            class,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == FALSE
    {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

/// Worker-side containment verification, the Windows arm of
/// `js_worker_alloc::contain()`: the current process token must be the
/// `reb.js-worker.v1` AppContainer with zero capabilities. A worker spawned
/// any other way refuses to read artifacts, exactly as the previous
/// platform stub refused — containment is assigned by the parent at
/// `CreateProcessW` time and only verified here.
pub(crate) fn verify_js_worker_containment() -> io::Result<()> {
    let refuse = |why: &str| {
        io::Error::other(format!(
            "Worker sandbox unavailable: {why} (expected {JS_WORKER_PROFILE} AppContainer with zero capabilities)"
        ))
    };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token` is an
    // out pointer closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == FALSE {
        return Err(refuse("cannot open own process token"));
    }
    let result = (|| {
        let is_container = token_information(token, TokenIsAppContainer)
            .map_err(|_| refuse("cannot query TokenIsAppContainer"))?;
        // SAFETY: `TokenIsAppContainer` initializes a `u32` at buffer start.
        if unsafe { *(is_container.as_ptr().cast::<u32>()) } == 0 {
            return Err(refuse("process is not in an AppContainer"));
        }
        let capabilities = token_information(token, TokenCapabilities)
            .map_err(|_| refuse("cannot query TokenCapabilities"))?;
        // SAFETY: `TokenCapabilities` initializes a `TOKEN_GROUPS`.
        let groups = unsafe { &*(capabilities.as_ptr().cast::<TOKEN_GROUPS>()) };
        if groups.GroupCount != 0 {
            return Err(refuse("AppContainer token carries capabilities"));
        }
        let container = token_information(token, TokenAppContainerSid)
            .map_err(|_| refuse("cannot query TokenAppContainerSid"))?;
        // SAFETY: `TokenAppContainerSid` initializes this struct; its SID
        // pointer is valid while `container` is live.
        let info = unsafe { &*(container.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()) };
        if info.TokenAppContainer.is_null() {
            return Err(refuse("token has no AppContainer SID"));
        }
        let expected = derive_js_worker_profile_sid()
            .map_err(|_| refuse("cannot derive the worker profile SID"))?;
        // SAFETY: both pointers refer to valid SIDs.
        if unsafe { EqualSid(info.TokenAppContainer, expected.0) } == FALSE {
            return Err(refuse("AppContainer SID is not the worker profile"));
        }
        Ok(())
    })();
    // SAFETY: `token` was opened by `OpenProcessToken`.
    unsafe {
        CloseHandle(token);
    }
    result
}

/// Checks whether a single directory entry name is safe on Windows (matching
/// `WindowsSafeName` in `include/reb/evidence_guard.hpp`).
pub(crate) fn is_safe_entry_name(name: &str) -> bool {
    if name.is_empty() || name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    if name
        .bytes()
        .any(|b| b == b'\\' || b == b'/' || b == b':' || b < 0x20)
    {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// True if an error came from a permission/ACL denial.
#[allow(dead_code)]
pub(crate) fn is_access_denied(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_entry_name_rules_reject_reserved_and_separators() {
        assert!(is_safe_entry_name("store.json"));
        assert!(is_safe_entry_name("events.jsonl.reb-lock-v1"));
        for bad in [
            "",
            "store.",
            "store ",
            "a\\b",
            "a/b",
            "stream:data",
            "CON",
            "nul.txt",
            "COM1",
            "lpt9.json",
            "bad\0name",
        ] {
            assert!(!is_safe_entry_name(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn random_bytes_produces_non_zero_output() {
        let mut buf = [0u8; 32];
        random_bytes(&mut buf).unwrap();
        assert!(buf.iter().any(|b| *b != 0));
    }

    #[test]
    fn user_only_security_and_job_object_initialize() {
        assert!(current_user_sid().is_some());
        let security = UserOnlySecurity::new().unwrap();
        assert!(!security.as_ptr().is_null());
        let _job = JobObject::new().unwrap();
    }

    #[test]
    fn missing_capture_stop_event_fails_closed() {
        let socket = Path::new(r"C:\nonexistent-reb-test-session\broker.sock");
        assert!(signal_capture_stop(socket).is_err());
    }

    #[test]
    fn replace_handle_posix_nul_terminates_exact_8_byte_multiple_paths() {
        let dir = tempfile::tempdir().unwrap();
        // Pick a filename length so `(20 + utf16_bytes) % 8 == 0`, reproducing
        // the exact layout that previously over-read adjacent heap memory.
        let base_len = std::path::absolute(dir.path().join("a"))
            .unwrap()
            .as_os_str()
            .encode_wide()
            .count()
            - 1;
        let pad = (0..4)
            .find(|extra| (20 + (base_len + extra + 1) * 2).is_multiple_of(8))
            .unwrap();
        let name = "a".repeat(pad + 1);
        let src = dir.path().join("src.tmp");
        let dst = dir.path().join(&name);
        let file = create_new_private_replaceable_file(&src).unwrap();
        replace_handle_posix(&file, &dst).unwrap();
        assert!(dst.exists());
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(&name)]);
    }

    #[test]
    fn worker_command_line_quoting_follows_command_line_to_argv_rules() {
        let line = build_command_line(
            Path::new(r"C:\Program Files\reb\backend.exe"),
            &[
                std::ffi::OsString::from("--classify-javascript-worker"),
                std::ffi::OsString::from("two words"),
                std::ffi::OsString::from("quote\"inside"),
                std::ffi::OsString::from(r"trailing\"),
                std::ffi::OsString::from(""),
            ],
        )
        .unwrap();
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""C:\Program Files\reb\backend.exe" --classify-javascript-worker "two words" "quote\"inside" trailing\ """#
        );
    }

    #[test]
    fn js_worker_profile_sid_is_stable_and_exe_acl_grant_is_idempotent() {
        let first = js_worker_profile_sid().unwrap();
        let derived = derive_js_worker_profile_sid().unwrap();
        // SAFETY: both pointers refer to valid SIDs.
        assert_ne!(unsafe { EqualSid(first.0, derived.0) }, FALSE);
        let exe = std::env::current_exe().unwrap();
        ensure_exe_acl_grant(&exe, first.0).unwrap();
        ensure_exe_acl_grant(&exe, first.0).unwrap();
    }

    #[test]
    fn containment_verification_refuses_an_uncontained_process() {
        // The test process itself is not spawned contained, so verification
        // must fail closed here; the contained proof below is the only
        // path that may pass.
        let error = verify_js_worker_containment().unwrap_err();
        assert!(
            error.to_string().contains("unavailable"),
            "unexpected error: {error}"
        );
    }

    /// Runs only inside the contained worker spawned by
    /// `contained_worker_passes_verification_and_capabilities_proof`.
    /// Asserts the Windows equivalents of the POSIX `capabilities` fault:
    /// containment verification passes, the environment is exactly the profile set, loopback
    /// TCP is denied, a user-profile file cannot be opened, and no child
    /// process can be created.
    #[test]
    #[ignore = "runs only inside spawn_contained_worker"]
    fn contained_child_probe() {
        use std::io::Read as _;
        verify_js_worker_containment().unwrap();
        let mut names: Vec<_> = std::env::vars_os().map(|(name, _)| name).collect();
        names.sort();
        assert_eq!(
            names,
            ["LOCALAPPDATA", "SystemRoot", "TEMP", "TMP"],
            "contained worker environment must hold only the profile set"
        );
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        let private_file = input.trim();
        assert!(
            std::fs::File::open(private_file).is_err(),
            "contained worker opened a user-profile file"
        );
        let loopback: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert!(
            std::net::TcpStream::connect_timeout(&loopback, std::time::Duration::from_secs(5))
                .is_err(),
            "contained worker reached loopback TCP"
        );
        let exe = std::env::current_exe().unwrap();
        assert!(
            std::process::Command::new(exe)
                .arg("--list")
                .output()
                .is_err(),
            "contained worker created a child process"
        );
        println!("REB-CONTAINED-OK");
    }

    #[test]
    fn contained_job_limits_are_backstops_not_the_primary_bound() {
        let (memory, cpu) = js_worker_job_limits(Some(std::time::Duration::from_secs(300)));
        // Memory sits above the allocator ceiling so REBJSOOM refuses first.
        let ceiling = crate::js_worker_alloc::machine_ceiling();
        assert_eq!(memory, (ceiling != u64::MAX).then(|| ceiling + (4 << 30)));
        // CPU time is eight wall-clock deadlines in 100 ns units.
        assert_eq!(cpu, Some(300 * 8 * 10_000_000));
        let (_, cpu) = js_worker_job_limits(None);
        assert_eq!(cpu, None);
        // A job with both backstops configured initializes cleanly.
        let _job = JobObject::new_contained(memory, Some(10_000_000)).unwrap();
    }

    #[test]
    fn contained_worker_passes_verification_and_capabilities_proof() {
        use std::io::{Read as _, Write as _};
        let exe = std::env::current_exe().unwrap();
        let private = tempfile::NamedTempFile::new().unwrap();
        let mut child = spawn_contained_worker(
            &exe,
            &[
                std::ffi::OsString::from("--exact"),
                std::ffi::OsString::from("windows_platform::tests::contained_child_probe"),
                std::ffi::OsString::from("--ignored"),
                std::ffi::OsString::from("--nocapture"),
            ],
            None,
            None,
        )
        .unwrap();
        assert_ne!(child.pid(), 0);
        let mut stdin = child.take_stdin().unwrap();
        writeln!(stdin, "{}", private.path().display()).unwrap();
        drop(stdin);
        let mut stdout = String::new();
        child
            .take_stdout()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        let mut stderr = String::new();
        child
            .take_stderr()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let code = child.wait().unwrap();
        assert_eq!(
            code, 0,
            "contained probe failed; stdout: {stdout}; stderr: {stderr}"
        );
        assert!(
            stdout.contains("REB-CONTAINED-OK"),
            "contained probe marker missing; stdout: {stdout}; stderr: {stderr}"
        );
    }

    #[test]
    fn mitigation_assessment_parse_is_opt_in_and_fail_closed() {
        // Unset/empty keeps the default policy untouched.
        assert_eq!(parse_mitigation_assessment(None).unwrap(), 0);
        assert_eq!(parse_mitigation_assessment(Some("")).unwrap(), 0);
        assert_eq!(parse_mitigation_assessment(Some("  ")).unwrap(), 0);
        assert_eq!(
            parse_mitigation_assessment(Some("block-non-microsoft")).unwrap(),
            MITIGATION_BLOCK_NON_MICROSOFT_BINARIES
        );
        assert_eq!(
            parse_mitigation_assessment(Some("prohibit-dynamic-code")).unwrap(),
            MITIGATION_PROHIBIT_DYNAMIC_CODE
        );
        assert_eq!(
            parse_mitigation_assessment(Some("both")).unwrap(),
            MITIGATION_ASSESSMENT_MASK
        );
        assert_eq!(
            parse_mitigation_assessment(Some(" Block-Non-Microsoft , prohibit-dynamic-code "))
                .unwrap(),
            MITIGATION_ASSESSMENT_MASK
        );
        // A typo must refuse the spawn, not silently assess nothing and
        // report a false green.
        for bad in ["block", "dynamic-code", "off", "1", "both,block"] {
            let error = parse_mitigation_assessment(Some(bad)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{bad}");
            assert!(error.to_string().contains(MITIGATION_ASSESSMENT_ENV));
        }
    }

    #[test]
    fn mitigation_default_policy_is_unchanged_by_assessment_bits() {
        // The slice-3 default, bit for bit; flipping either assessment
        // policy into the default is a deliberate change to this test and
        // the sandbox doc, after the section-11 assessment passes.
        assert_eq!(
            JS_WORKER_MITIGATION_POLICY,
            (1u64 << 32) | (1u64 << 52) | (1u64 << 56)
        );
        assert_eq!(JS_WORKER_MITIGATION_POLICY & MITIGATION_ASSESSMENT_MASK, 0);
        assert_eq!(MITIGATION_BLOCK_NON_MICROSOFT_BINARIES, 1u64 << 44);
        assert_eq!(MITIGATION_PROHIBIT_DYNAMIC_CODE, 1u64 << 36);
    }

    /// Runs only inside the contained worker spawned by
    /// `run_mitigation_probe`. Reports, one per line: every loaded module
    /// (`REB-MODULE <path>` — the DLL set `BLOCK_NON_MICROSOFT_BINARIES`
    /// would judge), the effective signature/dynamic-code policy flags
    /// (`REB-POLICY ...`), and whether creating executable memory is
    /// allowed (`REB-DYNAMIC-CODE-ALLOC/PROTECT allowed|denied error=<n>`).
    /// It asserts nothing about the policies themselves, so the same probe
    /// serves the default-policy report and the strict assessment.
    #[test]
    #[ignore = "runs only inside spawn_contained_worker"]
    fn mitigation_assessment_probe_child() {
        use windows_sys::Win32::{
            Foundation::HMODULE,
            System::{
                Memory::{
                    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ,
                    PAGE_EXECUTE_READWRITE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
                    VirtualProtect,
                },
                ProcessStatus::{EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_ALL},
                SystemServices::{
                    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY,
                    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY,
                },
                Threading::{
                    GetProcessMitigationPolicy, ProcessDynamicCodePolicy, ProcessSignaturePolicy,
                },
            },
        };
        verify_js_worker_containment().unwrap();
        // SAFETY: pseudo-handle for the current process, never closed.
        let process = unsafe { GetCurrentProcess() };

        let mut needed = 0u32;
        // SAFETY: null module buffer is the documented size query.
        unsafe {
            EnumProcessModulesEx(
                process,
                std::ptr::null_mut(),
                0,
                &mut needed,
                LIST_MODULES_ALL,
            );
        }
        assert!(needed > 0, "module enumeration size query failed");
        let mut modules = vec![
            std::ptr::null_mut::<core::ffi::c_void>() as HMODULE;
            needed as usize / std::mem::size_of::<HMODULE>()
        ];
        // SAFETY: `modules` holds `needed` bytes; `needed` is rewritten
        // with the byte count actually required.
        let listed = unsafe {
            EnumProcessModulesEx(
                process,
                modules.as_mut_ptr(),
                needed,
                &mut needed,
                LIST_MODULES_ALL,
            )
        };
        assert_ne!(listed, FALSE, "EnumProcessModulesEx failed");
        modules.truncate(needed as usize / std::mem::size_of::<HMODULE>());
        for module in modules {
            let mut buffer = [0u16; 1024];
            // SAFETY: `module` came from the enumeration above; `buffer`
            // is writable for its full length.
            let len = unsafe {
                GetModuleFileNameExW(process, module, buffer.as_mut_ptr(), buffer.len() as u32)
            };
            if len > 0 {
                println!(
                    "REB-MODULE {}",
                    String::from_utf16_lossy(&buffer[..len as usize])
                );
            }
        }

        let mut signature = PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY::default();
        // SAFETY: `signature` is writable storage of the struct's size.
        let queried = unsafe {
            GetProcessMitigationPolicy(
                process,
                ProcessSignaturePolicy,
                (&mut signature as *mut PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY).cast(),
                std::mem::size_of::<PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY>(),
            )
        };
        assert_ne!(
            queried, FALSE,
            "GetProcessMitigationPolicy(signature) failed"
        );
        let mut dynamic = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY::default();
        // SAFETY: `dynamic` is writable storage of the struct's size.
        let queried = unsafe {
            GetProcessMitigationPolicy(
                process,
                ProcessDynamicCodePolicy,
                (&mut dynamic as *mut PROCESS_MITIGATION_DYNAMIC_CODE_POLICY).cast(),
                std::mem::size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
            )
        };
        assert_ne!(queried, FALSE, "GetProcessMitigationPolicy(dynamic) failed");
        // SAFETY: both unions were initialized by the queries above; bit 0
        // of `Flags` is MicrosoftSignedOnly / ProhibitDynamicCode.
        let (signature_flags, dynamic_flags) =
            unsafe { (signature.Anonymous.Flags, dynamic.Anonymous.Flags) };
        println!(
            "REB-POLICY microsoft-signed-only={} prohibit-dynamic-code={}",
            signature_flags & 1,
            dynamic_flags & 1
        );

        // Dynamic-code usage, both shapes a JIT would need: allocate RWX,
        // and flip an RW page to RX. Under the prohibition both must be
        // denied; the raw error code is part of the assessment record.
        // SAFETY: allocation request only; freed below when it succeeds.
        let page = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        if page.is_null() {
            println!(
                "REB-DYNAMIC-CODE-ALLOC denied error={}",
                io::Error::last_os_error().raw_os_error().unwrap_or(0)
            );
        } else {
            println!("REB-DYNAMIC-CODE-ALLOC allowed");
            // SAFETY: `page` is the allocation above, released whole.
            unsafe {
                VirtualFree(page, 0, MEM_RELEASE);
            }
        }
        // SAFETY: plain RW allocation, freed below.
        let page = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!page.is_null(), "RW allocation must succeed in the worker");
        let mut old_protect = 0u32;
        // SAFETY: `page` is one committed page; `old_protect` is an out
        // pointer.
        let protected = unsafe { VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &mut old_protect) };
        if protected == FALSE {
            println!(
                "REB-DYNAMIC-CODE-PROTECT denied error={}",
                io::Error::last_os_error().raw_os_error().unwrap_or(0)
            );
        } else {
            println!("REB-DYNAMIC-CODE-PROTECT allowed");
        }
        // SAFETY: `page` is the allocation above, released whole.
        unsafe {
            VirtualFree(page, 0, MEM_RELEASE);
        }
        println!("REB-MITIGATION-PROBE-OK");
    }

    /// Spawns the mitigation probe child with the given assessment bits
    /// and returns (exit code, stdout, stderr). A worker killed at DLL
    /// load by `BLOCK_NON_MICROSOFT_BINARIES` shows up here as a non-zero
    /// exit with no probe marker — that is the assessment signal, so this
    /// helper reports instead of asserting.
    fn run_mitigation_probe(assessment_bits: u64) -> (u32, String, String) {
        use std::io::Read as _;
        let exe = std::env::current_exe().unwrap();
        let mut child = spawn_contained_worker_with_assessment(
            &exe,
            &[
                std::ffi::OsString::from("--exact"),
                std::ffi::OsString::from(
                    "windows_platform::tests::mitigation_assessment_probe_child",
                ),
                std::ffi::OsString::from("--ignored"),
                std::ffi::OsString::from("--nocapture"),
            ],
            None,
            None,
            assessment_bits,
        )
        .unwrap();
        drop(child.take_stdin());
        let mut stdout = String::new();
        child
            .take_stdout()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        let mut stderr = String::new();
        child
            .take_stderr()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        (child.wait().unwrap(), stdout, stderr)
    }

    #[test]
    fn mitigation_assessment_probe_reports_modules_and_dynamic_code() {
        // Default policy: pins both assessment policies off and records
        // the DLL set / dynamic-code behavior the assessment will judge.
        // Run with --nocapture to see the candidate list.
        let (code, stdout, stderr) = run_mitigation_probe(0);
        assert_eq!(
            code, 0,
            "mitigation probe failed; stdout: {stdout}; stderr: {stderr}"
        );
        assert!(
            stdout.contains("REB-MITIGATION-PROBE-OK"),
            "mitigation probe marker missing; stdout: {stdout}; stderr: {stderr}"
        );
        assert!(
            stdout.contains("REB-POLICY microsoft-signed-only=0 prohibit-dynamic-code=0"),
            "default policy must keep both assessment policies off; stdout: {stdout}"
        );
        let modules: Vec<&str> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("REB-MODULE "))
            .collect();
        assert!(!modules.is_empty(), "probe reported no modules: {stdout}");
        let exe_name = std::env::current_exe()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_ascii_lowercase();
        assert!(
            modules
                .iter()
                .any(|module| module.to_ascii_lowercase().ends_with(&exe_name)),
            "probe modules do not include the worker exe {exe_name}: {modules:?}"
        );
        // Candidates for BLOCK_NON_MICROSOFT_BINARIES: anything outside
        // SystemRoot. Signature is not checked here — a non-system path
        // can still be Microsoft-signed and vice versa — so this is a
        // report for the assessment, not a verdict.
        let system_root = std::env::var("SystemRoot")
            .unwrap_or_else(|_| r"C:\Windows".to_owned())
            .to_ascii_lowercase();
        for module in &modules {
            if !module.to_ascii_lowercase().starts_with(&system_root) {
                eprintln!(
                    "mitigation assessment: non-system module (signature unchecked): {module}"
                );
            }
        }
        for line in stdout
            .lines()
            .filter(|line| line.starts_with("REB-DYNAMIC-CODE"))
        {
            eprintln!("mitigation assessment: {line}");
        }
    }

    /// Strict assessment: the worker must start, report the requested
    /// policies effective, and (for the dynamic-code bit) be denied
    /// executable memory. Ignored because a red result is the expected
    /// signal until the real DLL set is proven; run it explicitly per
    /// section 11 of `docs/development/windows-js-worker-sandbox.md`.
    /// With `REB_JS_WORKER_MITIGATION_ASSESSMENT` set it assesses exactly
    /// that value (one policy at a time); unset assesses both.
    #[test]
    #[ignore = "assessment only: run explicitly with --ignored --nocapture; see windows-js-worker-sandbox.md section 11"]
    fn mitigation_assessment_strict() {
        let bits = match std::env::var(MITIGATION_ASSESSMENT_ENV) {
            Ok(value) => parse_mitigation_assessment(Some(&value)).unwrap(),
            Err(_) => MITIGATION_ASSESSMENT_MASK,
        };
        assert_ne!(
            bits, 0,
            "{MITIGATION_ASSESSMENT_ENV} is set but selects no policy; unset it to assess both"
        );
        let (code, stdout, stderr) = run_mitigation_probe(bits);
        eprintln!("mitigation assessment report (bits {bits:#x}):\n{stdout}");
        assert_eq!(
            code, 0,
            "worker did not survive assessment bits {bits:#x} \
             (a DLL load blocked by BLOCK_NON_MICROSOFT_BINARIES looks like this); \
             stdout: {stdout}; stderr: {stderr}"
        );
        assert!(
            stdout.contains("REB-MITIGATION-PROBE-OK"),
            "mitigation probe marker missing; stdout: {stdout}; stderr: {stderr}"
        );
        let expected_policy = format!(
            "REB-POLICY microsoft-signed-only={} prohibit-dynamic-code={}",
            u8::from(bits & MITIGATION_BLOCK_NON_MICROSOFT_BINARIES != 0),
            u8::from(bits & MITIGATION_PROHIBIT_DYNAMIC_CODE != 0),
        );
        assert!(
            stdout.contains(&expected_policy),
            "assessment policies not effective in the worker; expected {expected_policy:?}; stdout: {stdout}"
        );
        if bits & MITIGATION_PROHIBIT_DYNAMIC_CODE != 0 {
            assert!(
                stdout.contains("REB-DYNAMIC-CODE-ALLOC denied"),
                "RWX allocation not denied under dynamic-code prohibition; stdout: {stdout}"
            );
            assert!(
                stdout.contains("REB-DYNAMIC-CODE-PROTECT denied"),
                "RW->RX protect not denied under dynamic-code prohibition; stdout: {stdout}"
            );
        }
    }
}

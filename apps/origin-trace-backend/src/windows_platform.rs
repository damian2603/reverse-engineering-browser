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
        ffi::OsStrExt,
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
        GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree, TRUE,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
        AclSizeInformation, AddAccessAllowedAce,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetNamedSecurityInfoW},
        Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
        GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, IsWellKnownSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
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
        IO::OVERLAPPED,
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION},
        Threading::{
            EVENT_MODIFY_STATE, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenEventW,
            OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
            PROCESS_TERMINATE, SetEvent,
        },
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
    // SAFETY: `sid` is a valid SID from a kernel-returned security descriptor.
    unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid) != FALSE
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE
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
}

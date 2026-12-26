#![cfg(windows)]
//! Handle-based Windows verification for private session and workspace files.

use std::{
    ffi::{OsStr, c_void},
    fs::{self, File},
    io,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
};

const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const FILE_SHARE_DELETE: u32 = 4;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_READ_DATA: u32 = 0x0000_0001;
const FILE_READ_ATTRIBUTES: u32 = 0x0080_0000;
const FILE_TYPE_DISK: u32 = 1;
const DELETE: u32 = 0x0001_0000;
const FILE_DISPOSITION_INFO_CLASS: u32 = 4;
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const TOKEN_QUERY: u32 = 8;
const TOKEN_USER: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 4;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const SE_FILE_OBJECT: u32 = 1;
const SE_DACL_PROTECTED: u16 = 0x1000;
const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[repr(C)]
struct AclSizeInformation {
    ace_count: u32,
    acl_bytes_in_use: u32,
    acl_bytes_free: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        size: u32,
        needed: *mut u32,
    ) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn GetFileInformationByHandle(file: *mut c_void, info: *mut ByHandleFileInformation) -> i32;
    fn GetFileType(file: *mut c_void) -> u32;
    fn SetFileInformationByHandle(
        file: *mut c_void,
        information_class: u32,
        information: *mut c_void,
        buffer_size: u32,
    ) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorOwner(
        descriptor: *mut c_void,
        owner: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        descriptor: *mut c_void,
        present: *mut i32,
        dacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn GetSecurityDescriptorControl(
        descriptor: *mut c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
    fn SetSecurityInfo(
        handle: *mut c_void,
        object_type: u32,
        info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
    fn GetSecurityInfo(
        handle: *mut c_void,
        object_type: u32,
        info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetAclInformation(acl: *mut c_void, info: *mut c_void, size: u32, class: u32) -> i32;
    fn GetAce(acl: *mut c_void, index: u32, ace: *mut *mut c_void) -> i32;
    fn EqualSid(first: *mut c_void, second: *mut c_void) -> i32;
}

struct Handle(*mut c_void);
impl Handle {
    fn new(raw: *mut c_void) -> io::Result<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
    fn get(&self) -> *mut c_void {
        self.0
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

struct CurrentSid {
    descriptor: Local,
    sid: *mut c_void,
}

fn wide(path: &OsStr) -> Vec<u16> {
    path.encode_wide().chain(std::iter::once(0)).collect()
}

fn current_sid() -> io::Result<CurrentSid> {
    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }
    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    let mut raw_token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Handle::new(raw_token)?;
    let mut needed = 0u32;
    unsafe {
        let _ = GetTokenInformation(
            token.get(),
            TOKEN_USER,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.get(),
            TOKEN_USER,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TokenUser>() };
    let mut sid_text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.user.sid, &mut sid_text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid_text = Local(sid_text.cast());
    let mut end = sid_text.0.cast::<u16>();
    while unsafe { *end } != 0 {
        end = unsafe { end.add(1) };
    }
    let sid_len = unsafe { end.offset_from(sid_text.0.cast()) as usize };
    let sid = String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(sid_text.0.cast::<u16>(), sid_len)
    });
    let sddl = format!("O:{sid}D:P(A;OICI;FA;;;{sid})");
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = Local(descriptor);
    let mut owner = std::ptr::null_mut();
    let mut defaulted = 0;
    if unsafe { GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) } == 0
        || owner.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    Ok(CurrentSid {
        descriptor,
        sid: owner,
    })
}

fn directory_handle(path: &Path, write_security: bool) -> io::Result<Handle> {
    let access = FILE_READ_ATTRIBUTES
        | READ_CONTROL
        | if write_security {
            WRITE_DAC | WRITE_OWNER
        } else {
            0
        };
    Handle::new(unsafe {
        CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    })
}

/// Opens an existing disk file without following a final reparse point.
///
/// This is the Windows counterpart of opening with O_NOFOLLOW and then
/// verifying that the opened object is a regular file. The returned handle
/// refers to the object inspected here; callers must not reopen the path.
pub(crate) fn open_regular_file(path: &Path) -> io::Result<File> {
    use std::os::windows::io::{FromRawHandle, RawHandle};

    let handle = Handle::new(unsafe {
        CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            FILE_READ_DATA | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    })?;
    let info = file_info(handle.get())?;
    if unsafe { GetFileType(handle.get()) } != FILE_TYPE_DISK
        || info.attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(io::Error::other(
            "refusing to open a reparse point or non-regular file",
        ));
    }
    let raw = handle.get() as RawHandle;
    std::mem::forget(handle);
    Ok(unsafe { File::from_raw_handle(raw) })
}

fn file_info(handle: *mut c_void) -> io::Result<ByHandleFileInformation> {
    let mut value = ByHandleFileInformation::default();
    if unsafe { GetFileInformationByHandle(handle, &mut value) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

fn set_private_dacl(handle: *mut c_void, current: &CurrentSid) -> io::Result<()> {
    let mut present = 0;
    let mut dacl = std::ptr::null_mut();
    let mut defaulted = 0;
    if unsafe {
        GetSecurityDescriptorDacl(
            current.descriptor.0,
            &mut present,
            &mut dacl,
            &mut defaulted,
        )
    } == 0
        || present == 0
        || dacl.is_null()
    {
        return Err(io::Error::last_os_error());
    }
    let status = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            current.sid,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn has_private_acl(
    handle: *mut c_void,
    sid: *mut c_void,
    require_protected_dacl: bool,
) -> io::Result<bool> {
    let mut owner = std::ptr::null_mut();
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = Local(descriptor);
    if owner.is_null() || dacl.is_null() || unsafe { EqualSid(owner, sid) } == 0 {
        return Ok(false);
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
        || (require_protected_dacl && control & SE_DACL_PROTECTED == 0)
    {
        return Ok(false);
    }

    let mut size = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            &mut size as *mut _ as *mut c_void,
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        )
    } == 0
        || size.ace_count != 1
    {
        return Ok(false);
    }

    let mut ace = std::ptr::null_mut();
    if unsafe { GetAce(dacl, 0, &mut ace) } == 0 || ace.is_null() {
        return Ok(false);
    }
    #[repr(C)]
    struct AceHeader {
        kind: u8,
        flags: u8,
        size: u16,
    }
    let header = unsafe { &*ace.cast::<AceHeader>() };
    if header.kind != ACCESS_ALLOWED_ACE_TYPE {
        return Ok(false);
    }
    let mask = unsafe { *ace.add(4).cast::<u32>() };
    let ace_sid = unsafe { ace.add(8) };
    Ok(mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS && unsafe { EqualSid(ace_sid, sid) } != 0)
}

/// Applies and verifies a protected current-user-only DACL to a directory.
pub(crate) fn secure_directory(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(io::Error::other("private path is not a directory"));
    }
    let handle = directory_handle(path, true)?;
    let info = file_info(handle.get())?;
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::other("private directory is a reparse point"));
    }
    let current = current_sid()?;
    set_private_dacl(handle.get(), &current)?;
    if !has_private_acl(handle.get(), current.sid, true)? {
        return Err(io::Error::other(
            "private directory ACL verification failed",
        ));
    }
    Ok(())
}

/// Verifies a current-user-only directory without following reparse points.
pub(crate) fn is_private_directory(path: &Path) -> bool {
    let Ok(handle) = directory_handle(path, false) else {
        return false;
    };
    let Ok(info) = file_info(handle.get()) else {
        return false;
    };
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return false;
    }
    let Ok(current) = current_sid() else {
        return false;
    };
    has_private_acl(handle.get(), current.sid, true).unwrap_or(false)
}

/// Verifies a private, regular, single-link file from its already-open handle.
pub(crate) fn is_private_file(file: &File) -> bool {
    let raw = file.as_raw_handle() as *mut c_void;
    let Ok(info) = file_info(raw) else {
        return false;
    };
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || info.number_of_links != 1
    {
        return false;
    }
    let Ok(current) = current_sid() else {
        return false;
    };
    has_private_acl(raw, current.sid, false).unwrap_or(false)
}

#[repr(C)]
struct FileDispositionInfo {
    delete_file: i32,
}

fn mark_for_deletion(handle: *mut c_void) -> io::Result<()> {
    let mut disposition = FileDispositionInfo { delete_file: 1 };
    if unsafe {
        SetFileInformationByHandle(
            handle,
            FILE_DISPOSITION_INFO_CLASS,
            &mut disposition as *mut _ as *mut c_void,
            std::mem::size_of::<FileDispositionInfo>() as u32,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Deletes the exact opened regular-file object after verifying its ACL,
/// reparse-point state and link count; no second path lookup is used to delete.
pub(crate) fn remove_private_file(path: &Path) -> io::Result<()> {
    let handle = Handle::new(unsafe {
        CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    })?;
    let info = file_info(handle.get())?;
    if info.attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
        || info.number_of_links != 1
    {
        return Err(io::Error::other(
            "refusing to delete a reparse point, directory or linked file",
        ));
    }
    let current = current_sid()?;
    if !has_private_acl(handle.get(), current.sid, false)? {
        return Err(io::Error::other(
            "refusing to delete a file outside the private user ACL",
        ));
    }
    mark_for_deletion(handle.get())
}

/// Deletes the exact opened private directory object after verifying it is not
/// a reparse point and retains its protected one-user DACL.
pub(crate) fn remove_private_directory(path: &Path) -> io::Result<()> {
    let handle = Handle::new(unsafe {
        CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    })?;
    let info = file_info(handle.get())?;
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::other(
            "refusing to delete a reparse point or non-directory",
        ));
    }
    let current = current_sid()?;
    if !has_private_acl(handle.get(), current.sid, true)? {
        return Err(io::Error::other(
            "refusing to delete a directory outside the private user ACL",
        ));
    }
    mark_for_deletion(handle.get())
}

/// Compares an open handle with the current path entry, rejecting reparse points.
pub(crate) fn same_file(file: &File, path: &Path) -> io::Result<bool> {
    let other = Handle::new(unsafe {
        CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    })?;
    let first = file_info(file.as_raw_handle() as *mut c_void)?;
    let second = file_info(other.get())?;
    Ok(second.attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && first.volume_serial_number == second.volume_serial_number
        && first.file_index_high == second.file_index_high
        && first.file_index_low == second.file_index_low)
}

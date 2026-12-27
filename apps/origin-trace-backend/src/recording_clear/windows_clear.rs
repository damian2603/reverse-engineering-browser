//! Windows `recording_clear::clear`: the Unix discipline on the
//! `windows_platform` primitives.
//!
//! The folder and everything in it must be this user's, private (strict
//! DACL: no content access for anyone else), single-link and free of reparse
//! points before the first file goes. A running recorder or replay holds an
//! exclusive `LockFileEx` range lock on `recorder.lock`; finding it held —
//! or any file open without delete sharing, which the survey's delete-access
//! opens surface — refuses and removes nothing. Deletion itself goes through
//! the pinned survey handles with POSIX disposition semantics, so a name
//! swapped after the survey is never the file that goes, an entry leaves its
//! directory at once instead of lingering delete-pending behind another
//! handle, and the lock file goes last: an interrupted clear leaves a folder
//! the next clear can survey and finish.

use super::{LOCK_NAME, Removed, refuse, unreadable};
use crate::{
    error::{Error, Result},
    windows_platform,
};
use std::{
    fs::File,
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::{FALSE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileDispositionInfoEx, OPEN_EXISTING, SetFileInformationByHandle,
    },
};

/// Opens an existing file or directory without following a final reparse
/// point, with the `DELETE` access its later disposition needs. A holder
/// that did not share delete makes this fail, which is how the survey
/// refuses over an open file before anything is removed.
fn open_for_delete(path: &Path, directory: bool) -> std::io::Result<File> {
    let wide = windows_platform::wide_null(path.as_os_str())?;
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
    // SAFETY: `wide` is NUL-terminated.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            DELETE | FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `handle` is a fresh owned file handle.
    Ok(unsafe { std::os::windows::io::FromRawHandle::from_raw_handle(handle) })
}

/// Removes the pinned entry with POSIX semantics: the directory entry goes
/// when this handle closes, even if another handle keeps the file itself
/// alive a while longer (the Unix `unlink` reading, no `DELETE_PENDING`
/// entry blocking its folder).
fn delete_pinned(file: &File) -> std::io::Result<()> {
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: `file` owns a handle opened with `DELETE` access and `info`
    // matches `FileDispositionInfoEx`.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&info as *const FILE_DISPOSITION_INFO_EX).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } == FALSE
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// One surveyed entry, pinned by the handle that will delete it.
struct Entry {
    path: PathBuf,
    file: File,
}

fn private(file: &File, directory: bool) -> bool {
    let Ok(info) = windows_platform::handle_info(file) else {
        return false;
    };
    // A read-only file cannot be dispositioned; refusing it in the survey
    // keeps the failure ahead of the first deletion instead of mid-tree.
    info.is_dir() == directory
        && !info.is_reparse_point()
        && (directory || info.links == 1)
        && info.attributes & FILE_ATTRIBUTE_READONLY == 0
        && windows_platform::validate_handle_security(file.as_raw_handle(), true, true)
}

/// Surveys the whole tree before anything is removed, collecting pinned
/// handles in deletion order (children before their folder). The lock file
/// is left out: it is held separately and deleted last.
fn survey(
    directory: &Path,
    entries: &mut Vec<Entry>,
    removed: &mut Removed,
    depth: usize,
) -> Result<()> {
    // A recording is a folder of streams of chunk files: a few levels.
    if depth > 8 {
        return Err(refuse(format!(
            "The recording folder {} nests deeper than a recording does, so it was not removed. Nothing was cleared.",
            directory.display()
        )));
    }
    let read = std::fs::read_dir(directory).map_err(unreadable)?;
    for entry in read {
        let entry = entry.map_err(unreadable)?;
        let path = entry.path();
        if depth == 0 && entry.file_name() == LOCK_NAME {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path).map_err(unreadable)?;
        let kind = metadata.file_type();
        if kind.is_symlink() || !(kind.is_dir() || kind.is_file()) {
            return Err(refuse(format!(
                "{} in the recording folder is a link, another user's or not private, so the recording was not removed. Nothing was cleared.",
                path.display()
            )));
        }
        let file = open_for_delete(&path, kind.is_dir()).map_err(|error| {
            refuse(format!(
                "{} in the recording folder cannot be checked or is still open ({error}), so the recording was not removed. Nothing was cleared.",
                path.display()
            ))
        })?;
        if !private(&file, kind.is_dir())
            || !windows_platform::same_file(&file, &path).unwrap_or(false)
        {
            return Err(refuse(format!(
                "{} in the recording folder is a link, another user's or not private, so the recording was not removed. Nothing was cleared.",
                path.display()
            )));
        }
        if kind.is_dir() {
            survey(&path, entries, removed, depth + 1)?;
        } else {
            let info = windows_platform::handle_info(&file).map_err(unreadable)?;
            removed.files += 1;
            removed.bytes += info.size;
        }
        entries.push(Entry { path, file });
    }
    Ok(())
}

/// Removes the recording folder `directory`. `Ok(None)` when there is none.
/// Nothing is removed unless the whole folder passes the checks.
pub(super) fn clear(directory: &Path) -> Result<Option<Removed>> {
    let root = match open_for_delete(directory, true) {
        Ok(root) => root,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unreadable(error)),
    };
    if !private(&root, true) || !windows_platform::same_file(&root, directory).unwrap_or(false) {
        return Err(refuse(format!(
            "The recording folder {} is not a private folder of this user, so it was not removed. Nothing was cleared.",
            directory.display()
        )));
    }
    // A running recorder holds the lock; this keeps a new one out until the
    // folder is gone. The lock handle is also the one that deletes the lock
    // file, last, so an interrupted clear still reads as a recording.
    let lock_path = directory.join(LOCK_NAME);
    let lock = match open_for_delete(&lock_path, false) {
        Ok(file) => Some(file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(refuse(format!(
                "The recorder lock {} cannot be checked ({error}), so the recording was not removed. Nothing was cleared.",
                lock_path.display()
            )));
        }
    };
    let mut removed = Removed::default();
    if let Some(file) = &lock {
        if !private(file, false) || !windows_platform::same_file(file, &lock_path).unwrap_or(false)
        {
            return Err(refuse(format!(
                "{} in the recording folder is a link, another user's or not private, so the recording was not removed. Nothing was cleared.",
                lock_path.display()
            )));
        }
        windows_platform::try_lock_exclusive(file).map_err(|error| {
            if windows_platform::is_lock_contention(&error) {
                refuse(
                    "A recorder is still storing this session's recording, or a replay is still reading it, so the recording was not removed. Nothing was cleared."
                        .into(),
                )
            } else {
                refuse(format!(
                    "The recorder lock {} cannot be checked ({error}), so the recording was not removed. Nothing was cleared.",
                    lock_path.display()
                ))
            }
        })?;
        let info = windows_platform::handle_info(file).map_err(unreadable)?;
        removed.files += 1;
        removed.bytes += info.size;
    }
    let mut entries = Vec::new();
    survey(directory, &mut entries, &mut removed, 0)?;
    // Everything passed. Delete through the pinned handles, children first;
    // a failure here leaves a smaller recording the next clear finishes, and
    // says so instead of claiming the folder went.
    let delete = |entry: &Entry| {
        delete_pinned(&entry.file).map_err(|error| {
            Error::storage(format!(
                "The recording folder could not be removed ({}: {error}). Clear again to finish; nothing else was cleared.",
                entry.path.display()
            ))
        })
    };
    // Closing a survey handle is what takes its entry out of the folder,
    // so each entry is dropped right after its disposition: children leave
    // before their folder is dispositioned, and all of them before the
    // lock file and the folder itself.
    for entry in entries {
        delete(&entry)?;
        drop(entry);
    }
    if let Some(file) = &lock {
        delete_pinned(file).map_err(|error| {
            Error::storage(format!(
                "The recording folder could not be removed ({}: {error}). Clear again to finish; nothing else was cleared.",
                lock_path.display()
            ))
        })?;
        let _ = windows_platform::unlock(file);
    }
    drop(lock);
    delete_pinned(&root).map_err(|error| {
        Error::storage(format!(
            "The recording folder could not be removed ({error}). Clear again to finish; nothing else was cleared."
        ))
    })?;
    drop(root);
    Ok(Some(removed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn private_dir(path: &Path) {
        fs::create_dir(path).unwrap();
        windows_platform::set_private_security(path).unwrap();
    }

    fn private_file(path: &Path, size: usize) {
        let file = windows_platform::create_new_private_file(path, true).unwrap();
        file.set_len(size as u64).unwrap();
    }

    /// A folder as the recorder leaves one: streams, chunk files, a manifest.
    fn recording(root: &Path) -> PathBuf {
        let directory = root.join("recording");
        private_dir(&directory);
        for name in ["streams", "streams/1", "rings"] {
            private_dir(&directory.join(name));
        }
        for (name, size) in [
            ("manifest.json", 100),
            (LOCK_NAME, 0),
            ("streams/1/0.rebr", 5000),
            ("streams/1/1.rebr", 3000),
        ] {
            private_file(&directory.join(name), size);
        }
        directory
    }

    #[test]
    fn a_recording_is_removed_and_counted_once_no_recorder_holds_it() {
        let root = tempfile::tempdir().unwrap();
        let directory = recording(root.path());
        let removed = clear(&directory).unwrap().unwrap();
        assert_eq!(
            removed,
            Removed {
                files: 4,
                bytes: 100 + 5000 + 3000
            }
        );
        assert!(!directory.exists());
        // Clearing again finds nothing, which is not an error.
        assert_eq!(clear(&directory).unwrap(), None);
    }

    #[test]
    fn a_recorder_that_holds_the_lock_keeps_the_recording() {
        let root = tempfile::tempdir().unwrap();
        let directory = recording(root.path());
        let holder =
            windows_platform::open_file_nofollow(&directory.join(LOCK_NAME), true).unwrap();
        windows_platform::try_lock_exclusive(&holder).unwrap();
        let error = clear(&directory).unwrap_err();
        assert_eq!(error.status, 409);
        assert!(error.message.contains("recorder is still storing"));
        assert!(
            directory.join("streams/1/0.rebr").exists(),
            "nothing was removed"
        );
        // The kernel frees the lock when its holder goes, however it went.
        windows_platform::unlock(&holder).unwrap();
        drop(holder);
        assert!(clear(&directory).unwrap().is_some());
    }

    #[test]
    fn a_reparse_point_or_a_hard_link_stops_the_clear_before_it_removes_anything() {
        let root = tempfile::tempdir().unwrap();
        let directory = recording(root.path());
        let outside = root.path().join("outside");
        private_dir(&outside);
        private_file(&outside.join("keep.txt"), 7);
        // A junction needs no privilege and is the reparse point a recording
        // folder could plausibly acquire.
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(directory.join("streams/1/linked"))
            .arg(&outside)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J");
        let error = clear(&directory).unwrap_err();
        assert_eq!(error.status, 409);
        assert!(directory.join("manifest.json").exists());
        assert!(outside.join("keep.txt").exists());
        fs::remove_dir(directory.join("streams/1/linked")).unwrap();
        fs::hard_link(
            directory.join("manifest.json"),
            directory.join("manifest-link.json"),
        )
        .unwrap();
        assert_eq!(clear(&directory).unwrap_err().status, 409);
        assert!(directory.join("streams/1/0.rebr").exists());
        fs::remove_file(directory.join("manifest-link.json")).unwrap();
        assert!(clear(&directory).unwrap().is_some());
        assert!(outside.join("keep.txt").exists());
    }

    #[test]
    fn a_wider_dacl_or_an_open_chunk_stops_the_clear_before_it_removes_anything() {
        let root = tempfile::tempdir().unwrap();
        let directory = recording(root.path());
        // Everyone, by SID so the test does not depend on the runner locale.
        let status = std::process::Command::new("icacls")
            .arg(directory.join("manifest.json"))
            .args(["/grant", "*S-1-1-0:R"])
            .status()
            .unwrap();
        assert!(status.success(), "icacls grant");
        assert_eq!(clear(&directory).unwrap_err().status, 409);
        assert!(directory.join("streams/1/0.rebr").exists());
        windows_platform::set_private_security(&directory.join("manifest.json")).unwrap();
        // A chunk another process holds without delete sharing refuses in
        // the survey, not halfway through the deletion.
        use std::os::windows::fs::OpenOptionsExt;
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(directory.join("streams/1/0.rebr"))
            .unwrap();
        let error = clear(&directory).unwrap_err();
        assert_eq!(error.status, 409);
        assert!(directory.join("manifest.json").exists());
        assert!(directory.join("streams/1/1.rebr").exists());
        drop(held);
        assert!(clear(&directory).unwrap().is_some());
    }

    #[test]
    fn the_folder_itself_must_be_a_private_folder_not_a_link() {
        let root = tempfile::tempdir().unwrap();
        let target = recording(root.path());
        let link = root.path().join("linked");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J");
        assert_eq!(clear(&link).unwrap_err().status, 409);
        assert!(target.join("manifest.json").exists());
        // A folder anyone may read is not a private recording folder.
        let status = std::process::Command::new("icacls")
            .arg(&target)
            .args(["/grant", "*S-1-1-0:R"])
            .status()
            .unwrap();
        assert!(status.success(), "icacls grant");
        assert_eq!(clear(&target).unwrap_err().status, 409);
        assert!(target.join("manifest.json").exists());
    }
}

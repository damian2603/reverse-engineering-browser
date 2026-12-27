//! Windows `evidence::clear_stores`: the `frozen.rs` semantics on the
//! `windows_platform` primitives, aligned with `include/reb/evidence_guard.hpp`.
//!
//! The configured root may resolve a symlink or junction once (as the Unix
//! root canonicalizes); every entry below it is opened without following a
//! reparse point and pinned by handle. The guard file must be a private,
//! single-link regular file owned by this user with a strict DACL and the
//! guard marker, and its exclusive `LockFileEx` range lock is held from
//! before the first truncation until after the last one: a live broker (or
//! any other guard holder) is a conflict, never a wait and never a clear
//! under it. Every store is acquired and verified before any truncation, so
//! a refusal leaves all stores untouched; sidecars truncate before the event
//! store, so an interrupted clear can simply be run again.

use crate::{
    error::{Code, Error, Result},
    windows_platform,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    time::SystemTime,
};

const GUARD_MARKER: &[u8] = b"REB_EVIDENCE_GUARD_V1\n";

fn unavailable() -> Error {
    Error::new(
        503,
        "The requested store lacks a supported safe evidence guard or source",
    )
    .with_code(Code::DependencyUnavailable)
}

fn changed() -> Error {
    Error::conflict("The evidence source changed during clear")
}

/// The object a pinned handle names, plus the size and change time a
/// non-cooperating writer would move (the Windows reading of `frozen::Stamp`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    volume: u32,
    file_index: u64,
    size: u64,
    change_time: Option<SystemTime>,
}

impl Stamp {
    fn of(file: &File) -> Result<Self> {
        let info = windows_platform::handle_info(file).map_err(|_| unavailable())?;
        Ok(Self {
            volume: info.volume,
            file_index: info.file_index,
            size: info.size,
            change_time: windows_platform::file_change_time(file),
        })
    }

    fn same_object(&self, other: &Self) -> bool {
        (self.volume, self.file_index) == (other.volume, other.file_index)
    }
}

/// A pinned store file: truncation goes through this handle, never the path.
struct PinnedFile {
    file: File,
    stamp: Stamp,
    path: PathBuf,
}

impl PinnedFile {
    /// Opens `path` for writing without following a reparse point and holds
    /// it to the C++ `ValidateRegularFileHandle(handle, false)` reading:
    /// regular, one link, owned by this user, no write ACE for anyone else.
    fn open(path: PathBuf) -> Result<Self> {
        let file = windows_platform::open_file_nofollow(&path, true).map_err(|_| unavailable())?;
        let info = windows_platform::handle_info(&file).map_err(|_| unavailable())?;
        if !info.is_regular()
            || info.links != 1
            || !windows_platform::validate_handle_security(file.as_raw_handle(), false, false)
        {
            return Err(unavailable());
        }
        let stamp = Stamp::of(&file)?;
        let pinned = Self { file, stamp, path };
        pinned.verify_entry()?;
        Ok(pinned)
    }

    fn verify_entry(&self) -> Result<()> {
        if !windows_platform::same_file(&self.file, &self.path).unwrap_or(false) {
            return Err(changed());
        }
        Ok(())
    }

    fn verify(&self) -> Result<()> {
        let info = windows_platform::handle_info(&self.file).map_err(|_| changed())?;
        if !info.is_regular()
            || info.links != 1
            || !windows_platform::validate_handle_security(self.file.as_raw_handle(), false, false)
            || Stamp::of(&self.file).map_err(|_| changed())? != self.stamp
        {
            return Err(changed());
        }
        self.verify_entry()
    }

    fn truncate(&self) -> Result<()> {
        self.verify()?;
        self.file.set_len(0).map_err(|_| unavailable())?;
        self.file.sync_all().map_err(|_| unavailable())?;
        Ok(())
    }
}

/// One store under its guard lock. Dropping releases the lock.
struct Store {
    root: File,
    root_path: PathBuf,
    configured_root: PathBuf,
    guard: File,
    guard_stamp: Stamp,
    guard_path: PathBuf,
    file: PinnedFile,
}

impl Drop for Store {
    fn drop(&mut self) {
        // Closing the handle releases the range lock too; unlock explicitly
        // so a duplicated handle elsewhere cannot extend the lease.
        let _ = windows_platform::unlock(&self.guard);
    }
}

impl Store {
    fn acquire(path: &Path) -> Result<Self> {
        let basename = path
            .file_name()
            .ok_or_else(unavailable)?
            .to_str()
            .ok_or_else(unavailable)?;
        if !windows_platform::is_safe_entry_name(basename) {
            return Err(unavailable());
        }
        let guard_name = format!("{basename}.reb-lock-v1");
        if !windows_platform::is_safe_entry_name(&guard_name) {
            return Err(unavailable());
        }
        let configured_root = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_owned();
        // The configured root may be a symlink or junction; resolve it once,
        // then pin the directory it names and join entries below that.
        let root_path = configured_root.canonicalize().map_err(|_| unavailable())?;
        let root = windows_platform::open_dir_nofollow(&root_path).map_err(|_| unavailable())?;
        let root_info = windows_platform::handle_info(&root).map_err(|_| unavailable())?;
        // The C++ directory reading: a trusted owner may stand in for this
        // user (an elevated creator), but no one else may write.
        if !root_info.is_dir()
            || root_info.is_reparse_point()
            || !windows_platform::validate_handle_security(root.as_raw_handle(), false, true)
            || !windows_platform::same_file(&root, &root_path).unwrap_or(false)
        {
            return Err(unavailable());
        }

        let guard_path = root_path.join(&guard_name);
        let mut guard =
            windows_platform::open_file_nofollow(&guard_path, true).map_err(|_| unavailable())?;
        let guard_info = windows_platform::handle_info(&guard).map_err(|_| unavailable())?;
        // The guard is strict, as on Unix (mode 0600): owned by this user,
        // one link, no content access for anyone else, exactly the marker.
        if !guard_info.is_regular()
            || guard_info.links != 1
            || guard_info.size != GUARD_MARKER.len() as u64
            || !windows_platform::validate_handle_security(guard.as_raw_handle(), true, false)
        {
            return Err(unavailable());
        }
        let guard_stamp = Stamp::of(&guard)?;
        // The broker locks the whole guard file; byte 0 overlaps it. A held
        // lock is a live writer: refuse, do not wait.
        windows_platform::try_lock_exclusive(&guard).map_err(|error| {
            if windows_platform::is_lock_contention(&error) {
                Error::conflict(
                    "Stop the relevant evidence writer before exporting or clearing evidence",
                )
            } else {
                unavailable()
            }
        })?;
        let mut marker = [0u8; GUARD_MARKER.len()];
        let checked = guard
            .seek(SeekFrom::Start(0))
            .and_then(|_| guard.read_exact(&mut marker))
            .map_err(|_| unavailable())
            .and_then(|_| {
                if marker != GUARD_MARKER
                    || !windows_platform::same_file(&guard, &guard_path).unwrap_or(false)
                {
                    Err(unavailable())
                } else {
                    PinnedFile::open(root_path.join(basename))
                }
            });
        let file = match checked {
            Ok(file) => file,
            Err(error) => {
                let _ = windows_platform::unlock(&guard);
                return Err(error);
            }
        };
        let store = Self {
            root,
            root_path,
            configured_root,
            guard,
            guard_stamp,
            guard_path,
            file,
        };
        store.verify()?;
        Ok(store)
    }

    fn verify(&self) -> Result<()> {
        let guard_info = windows_platform::handle_info(&self.guard).map_err(|_| changed())?;
        if !guard_info.is_regular()
            || guard_info.links != 1
            || !windows_platform::validate_handle_security(self.guard.as_raw_handle(), true, false)
            || !Stamp::of(&self.guard)
                .map_err(|_| changed())?
                .same_object(&self.guard_stamp)
            || !windows_platform::same_file(&self.guard, &self.guard_path).unwrap_or(false)
        {
            return Err(changed());
        }
        let root_info = windows_platform::handle_info(&self.root).map_err(|_| changed())?;
        if !root_info.is_dir()
            || root_info.is_reparse_point()
            || !windows_platform::validate_handle_security(self.root.as_raw_handle(), false, true)
            || !windows_platform::same_file(&self.root, &self.root_path).unwrap_or(false)
            // A retargeted configured symlink or junction is a different root.
            || self.configured_root.canonicalize().ok().as_deref() != Some(self.root_path.as_path())
        {
            return Err(changed());
        }
        Ok(())
    }
}

pub(super) fn clear_stores(paths: &[PathBuf]) -> Result<()> {
    let first = paths.first().ok_or_else(unavailable)?;
    let mut stores = Vec::new();
    for path in paths {
        if path == first || path.exists() {
            stores.push(Store::acquire(path)?);
        }
    }
    // Every guard lock is held and every store verified before the first
    // truncation, so a refusal above emptied nothing.
    for store in &stores {
        store.verify()?;
        store.file.verify()?;
    }
    // Derived sidecars go first. An interrupted clear then leaves events
    // with fewer derived records, never sidecars naming cleared events,
    // and clearing again finishes it.
    let sidecars = stores.len() - 1;
    for (cleared, store) in stores.iter().rev().enumerate() {
        store.file.truncate().map_err(|mut error| {
            if cleared > 0 {
                error.message = format!(
                    "Clear stopped after emptying {cleared} of {sidecars} derived trace and signal stores: {}. Events were kept; clear again to finish.",
                    error.message.trim_end_matches('.')
                );
            }
            error
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn private_file(path: &Path, bytes: &[u8]) {
        let mut file = windows_platform::create_new_private_file(path, true).unwrap();
        std::io::Write::write_all(&mut file, bytes).unwrap();
    }

    /// A session folder as the broker leaves one: stores plus strict guards.
    fn session() -> (tempfile::TempDir, Vec<PathBuf>) {
        let root = tempfile::tempdir().unwrap();
        windows_platform::set_private_security(root.path()).unwrap();
        let mut paths = Vec::new();
        for name in ["events.jsonl", "trace.jsonl", "signals.jsonl"] {
            let path = root.path().join(name);
            private_file(&path, b"one\ntwo\n");
            private_file(
                &root.path().join(format!("{name}.reb-lock-v1")),
                GUARD_MARKER,
            );
            paths.push(path);
        }
        (root, paths)
    }

    fn grant(path: &Path, rights: &str) {
        // Everyone, by SID so the test does not depend on the runner locale.
        let status = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg(format!("*S-1-1-0:{rights}"))
            .status()
            .unwrap();
        assert!(status.success(), "icacls grant {rights} on {path:?}");
    }

    #[test]
    fn a_clear_empties_every_store_under_its_guard() {
        let (_root, paths) = session();
        clear_stores(&paths).unwrap();
        for path in &paths {
            assert!(fs::read(path).unwrap().is_empty(), "{path:?}");
        }
        // Clearing again over the emptied stores finishes the same way.
        clear_stores(&paths).unwrap();
    }

    #[test]
    fn a_missing_sidecar_is_skipped_and_a_missing_event_store_refuses() {
        let (root, paths) = session();
        fs::remove_file(&paths[2]).unwrap();
        fs::remove_file(root.path().join("signals.jsonl.reb-lock-v1")).unwrap();
        clear_stores(&paths).unwrap();
        assert!(fs::read(&paths[0]).unwrap().is_empty());
        let (_root, paths) = session();
        fs::remove_file(&paths[0]).unwrap();
        assert_eq!(clear_stores(&paths).unwrap_err().status, 503);
        assert_eq!(fs::read(&paths[1]).unwrap(), b"one\ntwo\n");
    }

    #[test]
    fn a_held_guard_lock_refuses_and_empties_nothing() {
        let (root, paths) = session();
        // A live broker holds the sidecar guard; every store stays whole,
        // including the ones acquired before it.
        let guard = windows_platform::open_file_nofollow(
            &root.path().join("trace.jsonl.reb-lock-v1"),
            true,
        )
        .unwrap();
        windows_platform::try_lock_exclusive(&guard).unwrap();
        assert_eq!(clear_stores(&paths).unwrap_err().status, 409);
        for path in &paths {
            assert_eq!(fs::read(path).unwrap(), b"one\ntwo\n", "{path:?}");
        }
        windows_platform::unlock(&guard).unwrap();
        drop(guard);
        clear_stores(&paths).unwrap();
        assert!(fs::read(&paths[0]).unwrap().is_empty());
    }

    #[test]
    fn reparse_points_and_hard_links_refuse() {
        let (root, paths) = session();
        let outside = root.path().join("outside.jsonl");
        private_file(&outside, b"outside\n");
        fs::remove_file(&paths[1]).unwrap();
        std::os::windows::fs::symlink_file(&outside, &paths[1]).unwrap();
        assert_eq!(clear_stores(&paths).unwrap_err().status, 503);
        assert_eq!(fs::read(&outside).unwrap(), b"outside\n");
        assert_eq!(fs::read(&paths[0]).unwrap(), b"one\ntwo\n");
        fs::remove_file(&paths[1]).unwrap();
        private_file(&paths[1], b"one\ntwo\n");
        // A second link to the event store, and then to its guard.
        fs::hard_link(&paths[0], root.path().join("events-link")).unwrap();
        assert_eq!(clear_stores(&paths).unwrap_err().status, 503);
        fs::remove_file(root.path().join("events-link")).unwrap();
        fs::hard_link(
            root.path().join("events.jsonl.reb-lock-v1"),
            root.path().join("guard-link"),
        )
        .unwrap();
        assert_eq!(clear_stores(&paths).unwrap_err().status, 503);
        assert_eq!(fs::read(&paths[0]).unwrap(), b"one\ntwo\n");
    }

    #[test]
    fn a_wider_dacl_refuses() {
        let (root, paths) = session();
        // The guard is strict: even read access for Everyone refuses.
        grant(&root.path().join("events.jsonl.reb-lock-v1"), "R");
        assert_eq!(clear_stores(&paths).unwrap_err().status, 503);
        assert_eq!(fs::read(&paths[0]).unwrap(), b"one\ntwo\n");
        let (_root, paths) = session();
        // A store file may be readable by others (the Unix 0644 reading)
        // but never writable by them.
        grant(&paths[0], "R");
        grant(&paths[1], "W");
        assert_eq!(clear_stores(&paths).unwrap_err().status, 503);
        assert_eq!(fs::read(&paths[0]).unwrap(), b"one\ntwo\n");
        assert_eq!(fs::read(&paths[1]).unwrap(), b"one\ntwo\n");
    }

    #[test]
    fn a_guard_without_the_marker_refuses() {
        let (root, paths) = session();
        let guard = root.path().join("events.jsonl.reb-lock-v1");
        fs::remove_file(&guard).unwrap();
        private_file(&guard, b"REB_EVIDENCE_GUARD_V2\n");
        assert_eq!(clear_stores(&paths).unwrap_err().status, 503);
        assert_eq!(fs::read(&paths[0]).unwrap(), b"one\ntwo\n");
    }
}

//! Windows `evidence::frozen`: the Unix `frozen.rs` semantics on the
//! `windows_platform` primitives, aligned with
//! `include/reb/evidence_guard.hpp`.
//!
//! Strict, cooperative stopped-store reads used only by metadata package
//! export. The configured root may resolve a symlink or junction once (as
//! the Unix root canonicalizes); every entry below it is opened without
//! following a reparse point and pinned by handle, so a swapped name cannot
//! pass for the object that was read. The guard file must be a private,
//! single-link regular file owned by this user with a strict DACL (the
//! Windows reading of mode 0600) and the guard marker. Its non-blocking
//! `LockFileEx` range lock is the lease: shared for an export, so exports
//! coexist, and exclusive for a clear, so a live broker (which locks the
//! whole guard file) or a running export is a 409 conflict, never a wait
//! and never a read under a writer. A non-cooperating change is caught by
//! the pinned stamp (volume, file index, size and NTFS change time), the
//! entry-identity recheck and, for line reads, a second hashing pass over
//! exactly the bytes that were consumed.

use crate::{
    error::{Code, Error, Result},
    windows_platform,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::SystemTime,
};

pub const GUARD_MARKER: &[u8] = b"REB_EVIDENCE_GUARD_V1\n";

pub fn unavailable() -> Error {
    Error::new(
        503,
        "The requested store lacks a supported safe evidence guard or source",
    )
    .with_code(Code::DependencyUnavailable)
}

pub fn changed() -> Error {
    Error::conflict("The evidence source changed during export")
}

pub fn limit() -> Error {
    Error::new(413, "The evidence export exceeds a resource limit").with_code(Code::ResourceLimit)
}

/// An export has no deadline; it stops only when its request goes away.
pub fn check(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        Err(Error::cancelled("The evidence export"))
    } else {
        Ok(())
    }
}

/// The object a pinned handle names, plus the size and change time a
/// non-cooperating writer would move (the Windows reading of the Unix
/// `frozen::Stamp`: volume and file index for dev and inode, NTFS
/// `ChangeTime` for ctime).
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

    /// The object rather than its contents. A directory's size and times
    /// move whenever an entry is added or removed, as the backend's own
    /// derived indexes are beside the stores; every file an export reads
    /// is pinned and verified on its own.
    fn same_object(&self, other: &Self) -> bool {
        (self.volume, self.file_index) == (other.volume, other.file_index)
    }
}

pub struct Directory {
    file: File,
    stamp: Stamp,
    path: PathBuf,
    configured: Option<PathBuf>,
}

impl Directory {
    fn root(path: &Path) -> Result<Self> {
        let resolved = path.canonicalize().map_err(|_| unavailable())?;
        // A drive root has no parent entry to anchor to, as a Unix root
        // directory has no name below its parent; refuse it rather than
        // export from a folder no guard can own.
        if resolved.parent().is_none() {
            return Err(unavailable());
        }
        Self::open(resolved, Some(path.to_owned()))
    }

    fn open(path: PathBuf, configured: Option<PathBuf>) -> Result<Self> {
        let file = windows_platform::open_dir_nofollow(&path).map_err(|_| unavailable())?;
        let directory = Self {
            stamp: Stamp::of(&file)?,
            file,
            path,
            configured,
        };
        if !directory.safe() || !directory.entry_matches() {
            return Err(unavailable());
        }
        Ok(directory)
    }

    /// The C++ `ValidateDirectoryHandle` reading: a directory, not a
    /// reparse point, owned by this user or a trusted principal (an
    /// elevated creator), with no write access for anyone else. Read
    /// access for others is allowed, as a Unix 0755 directory is.
    fn safe(&self) -> bool {
        windows_platform::handle_info(&self.file).is_ok_and(|info| {
            info.is_dir()
                && !info.is_reparse_point()
                && windows_platform::validate_handle_security(
                    self.file.as_raw_handle(),
                    false,
                    true,
                )
        })
    }

    fn entry_matches(&self) -> bool {
        windows_platform::same_file(&self.file, &self.path).unwrap_or(false)
    }

    pub fn child(&self, basename: &str) -> Result<Self> {
        if !windows_platform::is_safe_entry_name(basename) {
            return Err(unavailable());
        }
        Self::open(self.path.join(basename), None)
    }

    pub fn file(&self, basename: &str, writable: bool) -> Result<PinnedFile> {
        self.file_with_security(basename, writable, false)
    }

    fn file_with_security(
        &self,
        basename: &str,
        writable: bool,
        strict: bool,
    ) -> Result<PinnedFile> {
        if !windows_platform::is_safe_entry_name(basename) {
            return Err(unavailable());
        }
        PinnedFile::open(self.path.join(basename), writable, strict)
    }

    pub fn verify(&self) -> Result<()> {
        let stamp = Stamp::of(&self.file).map_err(|_| changed())?;
        if !self.safe() || !stamp.same_object(&self.stamp) || !self.entry_matches() {
            return Err(changed());
        }
        // Detect replacement of the configured root or retargeting of a
        // configured symlink or junction as well as its anchored entry.
        // No evidence is read through it.
        if let Some(path) = &self.configured
            && path.canonicalize().ok().as_deref() != Some(self.path.as_path())
        {
            return Err(changed());
        }
        Ok(())
    }
}

pub struct PinnedFile {
    file: File,
    stamp: Stamp,
    path: PathBuf,
    strict: bool,
}

impl PinnedFile {
    /// Opens `path` without following a reparse point and holds it to the
    /// C++ `ValidateRegularFileHandle` reading: regular, one link, owned
    /// by this user, no write access for anyone else, and for the guard
    /// (`strict`) no content access for anyone else either.
    fn open(path: PathBuf, writable: bool, strict: bool) -> Result<Self> {
        let file =
            windows_platform::open_file_nofollow(&path, writable).map_err(|_| unavailable())?;
        let pinned = Self {
            stamp: Stamp::of(&file)?,
            file,
            path,
            strict,
        };
        if !pinned.safe() {
            return Err(unavailable());
        }
        if !pinned.entry_matches() {
            return Err(changed());
        }
        Ok(pinned)
    }

    fn safe(&self) -> bool {
        windows_platform::handle_info(&self.file).is_ok_and(|info| {
            info.is_regular()
                && info.links == 1
                && windows_platform::validate_handle_security(
                    self.file.as_raw_handle(),
                    self.strict,
                    false,
                )
        })
    }

    fn entry_matches(&self) -> bool {
        windows_platform::same_file(&self.file, &self.path).unwrap_or(false)
    }

    pub fn verify(&self) -> Result<()> {
        let stamp = Stamp::of(&self.file).map_err(|_| changed())?;
        if !self.safe() || stamp != self.stamp || !self.entry_matches() {
            return Err(changed());
        }
        Ok(())
    }

    pub fn lines(
        &mut self,
        maximum: u64,
        max_line: usize,
        max_records: usize,
        cancelled: &AtomicBool,
        mut accept: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        check(cancelled)?;
        if self.stamp.size > maximum {
            return Err(limit());
        }
        let mut observed = Sha256::new();
        let (mut total, mut records) = (0u64, 0usize);
        {
            // Drop the buffer before the confirmation read so it cannot hide
            // a rewrite that landed while the first line was being accepted.
            let mut reader = BufReader::with_capacity(64 * 1024, &mut self.file);
            let mut line = Vec::with_capacity(max_line.min(8192));
            loop {
                check(cancelled)?;
                line.clear();
                let count = reader
                    .by_ref()
                    .take(max_line as u64 + 1)
                    .read_until(b'\n', &mut line)
                    .map_err(|_| unavailable())?;
                if count == 0 {
                    break;
                }
                observed.update(&line[..count]);
                total = total.checked_add(count as u64).ok_or_else(limit)?;
                if count > max_line || total > maximum {
                    return Err(limit());
                }
                if total > self.stamp.size {
                    return Err(changed());
                }
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                records = records.checked_add(1).ok_or_else(limit)?;
                if records > max_records {
                    return Err(limit());
                }
                check(cancelled)?;
                accept(&line)?;
            }
        }
        if total != self.stamp.size {
            return Err(changed());
        }
        check(cancelled)?;
        // The change time does not move for every same-size rewrite. A
        // second read catches bytes that no longer match what was consumed.
        self.file.seek(SeekFrom::Start(0)).map_err(|_| changed())?;
        let mut confirm = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut seen = 0u64;
        loop {
            check(cancelled)?;
            let count = self.file.read(&mut buffer).map_err(|_| unavailable())?;
            if count == 0 {
                break;
            }
            seen = seen.checked_add(count as u64).ok_or_else(limit)?;
            if seen > self.stamp.size {
                return Err(changed());
            }
            confirm.update(&buffer[..count]);
        }
        if seen != total || confirm.finalize() != observed.finalize() {
            return Err(changed());
        }
        check(cancelled)?;
        self.verify()
    }

    /// Hashes a blob of any size in 64 KiB blocks, stopping between
    /// blocks once `cancelled` is set.
    pub fn hash(
        &mut self,
        expected: u64,
        expected_hash: &str,
        cancelled: &AtomicBool,
    ) -> Result<()> {
        check(cancelled)?;
        if self.stamp.size != expected {
            return Err(Error::protocol(
                "The selected artifact byte count or hash is inconsistent",
            ));
        }
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            check(cancelled)?;
            let count = self.file.read(&mut buffer).map_err(|_| unavailable())?;
            if count == 0 {
                break;
            }
            total = total.checked_add(count as u64).ok_or_else(limit)?;
            if total > expected {
                return Err(changed());
            }
            hash.update(&buffer[..count]);
        }
        self.verify()?;
        check(cancelled)?;
        if total != expected || hex::encode(hash.finalize()) != expected_hash {
            return Err(Error::protocol(
                "The selected artifact byte count or hash is inconsistent",
            ));
        }
        Ok(())
    }
}

/// The held range lock coordinates updated REB writers only. Kernel
/// filesystem reads can still block; cancellation is cooperative, not a
/// hard kill.
pub struct Store {
    pub root: Directory,
    guard: PinnedFile,
}

impl Drop for Store {
    fn drop(&mut self) {
        // Closing the handle releases the range lock too; unlock explicitly
        // so a duplicated handle elsewhere cannot extend the lease.
        let _ = windows_platform::unlock(&self.guard.file);
    }
}

impl Store {
    pub fn event(path: &Path, exclusive: bool) -> Result<(Self, String)> {
        let basename = path
            .file_name()
            .ok_or_else(unavailable)?
            .to_str()
            .ok_or_else(unavailable)?
            .to_owned();
        if !windows_platform::is_safe_entry_name(&basename) {
            return Err(unavailable());
        }
        let root = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Ok((
            Self::acquire(root, &format!("{basename}.reb-lock-v1"), exclusive)?,
            basename,
        ))
    }

    pub fn artifacts(path: &Path) -> Result<Self> {
        Self::acquire(path, "evidence.reb-lock-v1", false)
    }

    fn acquire(path: &Path, guard_name: &str, exclusive: bool) -> Result<Self> {
        let root = Directory::root(path)?;
        // An exclusive holder opens the guard writable, as the C++ broker
        // and the Windows clear do, so the marker can be read back under
        // the mandatory lock; a shared export lease needs no write access.
        let mut guard = root.file_with_security(guard_name, exclusive, true)?;
        if guard.stamp.size != GUARD_MARKER.len() as u64 {
            return Err(unavailable());
        }
        // The broker locks the whole guard file; byte 0 overlaps it. A
        // held lock is a live writer or a running export: refuse, do not
        // wait.
        let locked = if exclusive {
            windows_platform::try_lock_exclusive(&guard.file)
        } else {
            windows_platform::try_lock_shared(&guard.file)
        };
        locked.map_err(|error| {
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
            .file
            .seek(SeekFrom::Start(0))
            .and_then(|_| guard.file.read_exact(&mut marker))
            .map_err(|_| unavailable())
            .and_then(|_| {
                if marker == GUARD_MARKER {
                    Ok(())
                } else {
                    Err(unavailable())
                }
            });
        if let Err(error) = checked {
            let _ = windows_platform::unlock(&guard.file);
            return Err(error);
        }
        let store = Self { root, guard };
        store.verify()?;
        Ok(store)
    }

    pub fn verify(&self) -> Result<()> {
        self.guard.verify()?;
        self.root.verify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write};

    fn private_file(path: &Path, bytes: &[u8]) {
        let mut file = windows_platform::create_new_private_file(path, true).unwrap();
        file.write_all(bytes).unwrap();
    }

    /// A session folder as the broker leaves one: a private root, the
    /// event store and its strict guard.
    fn store() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        windows_platform::set_private_security(root.path()).unwrap();
        private_file(&root.path().join("events.jsonl"), b"one\ntwo\n");
        private_file(&root.path().join("events.jsonl.reb-lock-v1"), GUARD_MARKER);
        root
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

    fn junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J {link:?} {target:?}");
    }

    #[test]
    fn frozen_read_leases_are_shared_and_clear_is_exclusive() {
        let root = store();
        let path = root.path().join("events.jsonl");
        let (first, _) = Store::event(&path, false).unwrap();
        let (second, _) = Store::event(&path, false).unwrap();
        assert_eq!(Store::event(&path, true).err().unwrap().status, 409);
        assert_eq!(
            super::super::clear_stores(std::slice::from_ref(&path))
                .unwrap_err()
                .status,
            409
        );
        assert_eq!(fs::read(&path).unwrap(), b"one\ntwo\n");
        drop(first);
        drop(second);
        let (exclusive, _) = Store::event(&path, true).unwrap();
        assert_eq!(Store::event(&path, false).err().unwrap().status, 409);
        drop(exclusive);
        super::super::clear_stores(std::slice::from_ref(&path)).unwrap();
        assert!(fs::read(path).unwrap().is_empty());
    }

    #[test]
    fn frozen_guards_and_descendants_fail_closed() {
        let root = store();
        let path = root.path().join("events.jsonl");
        let guard = root.path().join("events.jsonl.reb-lock-v1");
        // The guard is strict: even read access for Everyone refuses.
        grant(&guard, "R");
        assert_eq!(Store::event(&path, false).err().unwrap().status, 503);
        let root = store();
        let path = root.path().join("events.jsonl");
        let guard = root.path().join("events.jsonl.reb-lock-v1");
        fs::hard_link(&guard, root.path().join("guard-link")).unwrap();
        assert_eq!(Store::event(&path, false).err().unwrap().status, 503);
        fs::remove_file(root.path().join("guard-link")).unwrap();
        fs::remove_file(&guard).unwrap();
        std::os::windows::fs::symlink_file(&path, &guard).unwrap();
        assert_eq!(Store::event(&path, false).err().unwrap().status, 503);
        fs::remove_file(&guard).unwrap();
        assert_eq!(Store::event(&path, false).err().unwrap().status, 503);
        private_file(&guard, b"REB_EVIDENCE_GUARD_V2\n");
        assert_eq!(Store::event(&path, false).err().unwrap().status, 503);
        fs::remove_file(&guard).unwrap();
        private_file(&guard, GUARD_MARKER);
        let (store, basename) = Store::event(&path, false).unwrap();
        fs::remove_file(&path).unwrap();
        std::os::windows::fs::symlink_file(root.path().join("events.jsonl.reb-lock-v1"), &path)
            .unwrap();
        assert_eq!(store.root.file(&basename, false).err().unwrap().status, 503);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(store.root.file(&basename, false).err().unwrap().status, 503);
        fs::remove_dir(&path).unwrap();
        private_file(&path, b"regular");
        fs::hard_link(&path, root.path().join("hard")).unwrap();
        assert_eq!(store.root.file(&basename, false).err().unwrap().status, 503);
        fs::remove_file(root.path().join("hard")).unwrap();
        // A store file may be readable by others (the Unix 0644 reading)
        // but never writable by them; the root directory likewise.
        grant(&path, "R");
        grant(root.path(), "R");
        assert!(store.root.file(&basename, false).is_ok());
        grant(&path, "W");
        assert_eq!(store.root.file(&basename, false).err().unwrap().status, 503);
        drop(store);
        grant(root.path(), "W");
        assert_eq!(Store::event(&path, false).err().unwrap().status, 503);
    }

    #[test]
    fn frozen_artifacts_child_directory_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        windows_platform::set_private_security(root.path()).unwrap();
        let artifacts = root.path().join("artifacts");
        fs::create_dir(&artifacts).unwrap();
        windows_platform::set_private_security(&artifacts).unwrap();
        private_file(&artifacts.join("evidence.reb-lock-v1"), GUARD_MARKER);
        private_file(&artifacts.join("manifest.jsonl"), b"{}\n");
        let blobs = artifacts.join("blobs");
        fs::create_dir(&blobs).unwrap();
        windows_platform::set_private_security(&blobs).unwrap();
        private_file(&blobs.join("abc.bin"), b"blob");
        let store = Store::artifacts(&artifacts).unwrap();
        let child = store.root.child("blobs").unwrap();
        let mut blob = child.file("abc.bin", false).unwrap();
        blob.hash(
            4,
            &hex::encode(Sha256::digest(b"blob")),
            &AtomicBool::new(false),
        )
        .unwrap();
        child.verify().unwrap();
        store.verify().unwrap();
        // A junction in place of the blobs directory is a reparse point
        // below the configured root: refused, never followed.
        drop(blob);
        drop(child);
        fs::remove_dir_all(&blobs).unwrap();
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        windows_platform::set_private_security(&outside).unwrap();
        private_file(&outside.join("abc.bin"), b"blob");
        junction(&blobs, &outside);
        assert_eq!(store.root.child("blobs").err().unwrap().status, 503);
        fs::remove_dir(&blobs).unwrap();
        // The configured root itself may be a junction, resolved once.
        let linked = root.path().join("linked-artifacts");
        junction(&linked, &artifacts);
        let linked_store = Store::artifacts(&linked).unwrap();
        linked_store.verify().unwrap();
    }

    #[test]
    fn frozen_barriers_detect_noncooperating_changes() {
        for mutation in [
            "append",
            "truncate",
            "same_size",
            "replace",
            "replace_guard",
        ] {
            let root = store();
            let path = root.path().join("events.jsonl");
            let (store, basename) = Store::event(&path, false).unwrap();
            let mut file = store.root.file(&basename, false).unwrap();
            let mut first = true;
            let read = file.lines(1024, 128, 20, &AtomicBool::new(false), |_| {
                if first {
                    first = false;
                    match mutation {
                        "append" => {
                            fs::OpenOptions::new()
                                .append(true)
                                .open(&path)
                                .unwrap()
                                .write_all(b"three\n")
                                .unwrap();
                        }
                        "truncate" => {
                            fs::File::create(&path).unwrap();
                        }
                        "same_size" => {
                            let old = fs::metadata(&path).unwrap().modified().unwrap();
                            fs::write(&path, b"red\nblu\n").unwrap();
                            fs::OpenOptions::new()
                                .write(true)
                                .open(&path)
                                .unwrap()
                                .set_times(fs::FileTimes::new().set_modified(old))
                                .unwrap();
                        }
                        "replace" => {
                            // The pinned handle shares delete access, so the
                            // name can be taken by a new file mid-read; the
                            // entry check must refuse the old object.
                            fs::remove_file(&path).unwrap();
                            private_file(&path, b"one\ntwo\n");
                        }
                        "replace_guard" => {
                            let guard = root.path().join("events.jsonl.reb-lock-v1");
                            fs::remove_file(&guard).unwrap();
                            private_file(&guard, GUARD_MARKER);
                        }
                        _ => unreachable!(),
                    }
                }
                Ok(())
            });
            let result = read.and_then(|_| store.verify());
            assert_eq!(result.unwrap_err().status, 409, "{mutation}");
        }
    }

    #[test]
    fn frozen_reads_survive_a_derived_index_appearing_beside_the_store() {
        let root = store();
        let path = root.path().join("events.jsonl");
        let (store, basename) = Store::event(&path, false).unwrap();
        let mut file = store.root.file(&basename, false).unwrap();
        let mut lines = 0;
        file.lines(1024, 128, 20, &AtomicBool::new(false), |_| {
            // As the backend's index timers do, mid-read.
            if lines == 0 {
                fs::write(root.path().join("events.jsonl.events-v1"), b"index").unwrap();
                fs::write(root.path().join("events.jsonl.events-v1-wal"), b"").unwrap();
                fs::remove_file(root.path().join("events.jsonl.events-v1-wal")).unwrap();
            }
            lines += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(lines, 2);
        store.verify().unwrap();
        file.verify().unwrap();
    }

    #[test]
    fn frozen_rows_hashes_and_cancellation_are_bounded() {
        let root = store();
        let path = root.path().join("events.jsonl");
        let (store, basename) = Store::event(&path, false).unwrap();
        for (max, line, records, status) in [
            (7, 10, 10, 413),
            (8, 3, 10, 413),
            (8, 4, 1, 413),
            (8, 4, 2, 200),
        ] {
            let mut file = store.root.file(&basename, false).unwrap();
            let result = file.lines(max, line, records, &AtomicBool::new(false), |_| Ok(()));
            assert_eq!(result.map(|_| 200).unwrap_or_else(|e| e.status), status);
        }
        let mut file = store.root.file(&basename, false).unwrap();
        assert_eq!(
            file.lines(8, 4, 2, &AtomicBool::new(true), |_| Ok(()))
                .unwrap_err()
                .status,
            499
        );
        let hash = hex::encode(Sha256::digest(b"one\ntwo\n"));
        let mut file = store.root.file(&basename, false).unwrap();
        file.hash(8, &hash, &AtomicBool::new(false)).unwrap();
        let mut file = store.root.file(&basename, false).unwrap();
        assert_eq!(
            file.hash(7, &hash, &AtomicBool::new(false))
                .unwrap_err()
                .status,
            422
        );
        let mut file = store.root.file(&basename, false).unwrap();
        assert_eq!(
            file.hash(8, &"0".repeat(64), &AtomicBool::new(false))
                .unwrap_err()
                .status,
            422
        );
        // A blob past the 16 MiB that used to be refused hashes whole.
        let large = vec![7u8; (16 << 20) + 1];
        private_file(&root.path().join("large.bin"), &large);
        let mut file = store.root.file("large.bin", false).unwrap();
        file.hash(
            large.len() as u64,
            &hex::encode(Sha256::digest(&large)),
            &AtomicBool::new(false),
        )
        .unwrap();
    }
}

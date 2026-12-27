//! An endpoint file names one running backend's loopback root. The file
//! format stays one URL line; ownership lives in the kernel instead. The
//! publisher holds an exclusive lock on the exact file it wrote for its whole
//! life, and the kernel drops that lock when the process dies, so a reader
//! can tell a live publication from one a killed backend left behind.
//! Publishers serialize on a lock of the containing directory, so retiring
//! removes only the file this process wrote, never a successor's.
use std::{
    fs::File,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};
pub struct PublishedEndpoint {
    published: Option<Published>,
    url: String,
}
struct Published {
    path: PathBuf,
    /// The published file. Its lock marks the publication live.
    file: File,
}
impl PublishedEndpoint {
    pub fn new(path: Option<&Path>, address: SocketAddr) -> io::Result<Self> {
        let url = format!("http://{address}");
        let published = path
            .map(|path| publish(path, format!("{url}\n").as_bytes()))
            .transpose()?;
        Ok(Self { published, url })
    }
    pub fn url(&self) -> &str {
        &self.url
    }
}
impl Drop for PublishedEndpoint {
    fn drop(&mut self) {
        if let Some(published) = &self.published {
            retire(published);
        }
    }
}

/// On Windows, byte-range locks are mandatory, so the publisher liveness byte
/// sits far past EOF and never blocks readers from reading the endpoint URL.
#[cfg(windows)]
const LIVENESS_LOCK_OFFSET: u64 = 1u64 << 62;

/// True unless `file`, an open endpoint file, is known to have no live
/// publisher. A lock this probe obtains is released when `file` closes.
pub fn has_live_publisher(file: &File) -> bool {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // Only an obtained lock proves there is no publisher; a filesystem
        // without locks decides nothing.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) != 0 }
    }
    #[cfg(windows)]
    {
        if crate::windows_platform::try_lock_shared_at(file, LIVENESS_LOCK_OFFSET).is_ok() {
            let _ = crate::windows_platform::unlock_at(file, LIVENESS_LOCK_OFFSET);
            false
        } else {
            true
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        true
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Holds an exclusive lock on a directory while it publishes or retires.
struct Serialized(#[cfg_attr(not(unix), allow(dead_code))] File);
impl Serialized {
    fn acquire(directory: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        let directory = {
            use std::os::fd::AsRawFd;
            let directory = File::open(directory)?;
            if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(io::Error::last_os_error());
            }
            directory
        };
        #[cfg(windows)]
        let directory = {
            // LockFileEx cannot lock a directory handle on Windows; serialize
            // publish/retire through a private sidecar lock file instead.
            let lock_path = directory.join(".reb-endpoint.lock");
            let lock = match crate::windows_platform::create_new_private_file(&lock_path, true) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    crate::windows_platform::open_file_nofollow(&lock_path, true)?
                }
                Err(error) => return Err(error),
            };
            crate::windows_platform::lock_exclusive(&lock)?;
            lock
        };
        #[cfg(not(any(unix, windows)))]
        let directory = File::open(directory)?;
        Ok(Self(directory))
    }
}

fn publish(path: &Path, bytes: &[u8]) -> io::Result<Published> {
    let debug = std::env::var_os("REB_DEBUG_ENDPOINT").is_some();
    if debug {
        eprintln!("[endpoint] start {}", path.display());
    }
    let directory = parent(path);
    std::fs::create_dir_all(directory)?;
    if debug {
        eprintln!("[endpoint] dir ok {}", directory.display());
    }
    let serialized = Serialized::acquire(directory)?;
    if debug {
        eprintln!("[endpoint] lock ok {}", directory.display());
    }
    #[cfg(windows)]
    let file = {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let temp_path = directory.join(format!(
            ".reb-endpoint-{}-{}.tmp",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let temp = crate::windows_platform::create_new_private_replaceable_file(&temp_path)?;
        if debug {
            eprintln!("[endpoint] temp ok {}", temp_path.display());
        }
        let result = (|| {
            // Keep `temp` open for its unique (volume, file_index). Take the
            // publisher liveness lock past EOF so Windows mandatory locking
            // never blocks readers, then use NTFS POSIX rename semantics so
            // replacing a live endpoint keeps the old handle on its unlinked
            // previous file object.
            crate::windows_platform::try_lock_exclusive_at(&temp, LIVENESS_LOCK_OFFSET)?;
            if debug {
                eprintln!("[endpoint] liveness lock ok");
            }
            let mut writer = &temp;
            writer.write_all(bytes)?;
            temp.sync_all()?;
            if debug {
                eprintln!("[endpoint] sync ok; renaming to {}", path.display());
            }
            let renamed = crate::windows_platform::replace_handle_posix(&temp, path);
            if debug {
                eprintln!("[endpoint] rename result: {renamed:?}");
            }
            renamed
        })();
        if let Err(error) = result {
            drop(temp);
            let _ = std::fs::remove_file(&temp_path);
            return Err(error);
        }
        let _ = &serialized;
        temp
    };
    #[cfg(not(windows))]
    let file = {
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        #[cfg(unix)]
        {
            use std::os::{fd::AsRawFd, unix::fs::PermissionsExt};
            temporary
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
            // Lock before the rename, so the file is never visible unowned.
            if unsafe {
                libc::flock(
                    temporary.as_file().as_raw_fd(),
                    libc::LOCK_EX | libc::LOCK_NB,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        temporary.write_all(bytes)?;
        temporary.as_file().sync_all()?;
        let file = temporary.persist(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        serialized.0.sync_all()?;
        file
    };
    Ok(Published {
        path: path.to_owned(),
        file,
    })
}

fn retire(published: &Published) {
    let Ok(_serialized) = Serialized::acquire(parent(&published.path)) else {
        return;
    };
    if is_same_file(&published.path, &published.file) {
        let _ = std::fs::remove_file(&published.path);
    }
}

fn is_same_file(path: &Path, file: &File) -> bool {
    let (Ok(entry), Ok(own)) = (std::fs::symlink_metadata(path), file.metadata()) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        entry.dev() == own.dev() && entry.ino() == own.ino()
    }
    #[cfg(windows)]
    {
        let _ = (entry, own);
        let Ok(candidate) = crate::windows_platform::open_file_nofollow(path, false) else {
            return false;
        };
        let (Ok(a), Ok(b)) = (
            crate::windows_platform::handle_info(&candidate),
            crate::windows_platform::handle_info(file),
        ) else {
            return false;
        };
        a.volume == b.volume && a.file_index == b.file_index
    }
    #[cfg(not(any(unix, windows)))]
    {
        entry.len() == own.len() && entry.modified().ok() == own.modified().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::PublishedEndpoint;
    #[cfg(unix)]
    use super::has_live_publisher;

    #[test]
    fn retiring_old_session_does_not_remove_replacement_endpoint() {
        let root = tempfile::tempdir().unwrap();
        let canonical = root.path().join("config/origin-trace/reb-api.endpoint");
        let old =
            PublishedEndpoint::new(Some(&canonical), "127.0.0.1:9100".parse().unwrap()).unwrap();
        let current =
            PublishedEndpoint::new(Some(&canonical), "127.0.0.1:9200".parse().unwrap()).unwrap();
        drop(old);
        assert_eq!(
            std::fs::read_to_string(&canonical).unwrap(),
            "http://127.0.0.1:9200\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&canonical).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(current);
        assert!(!canonical.exists());
    }

    /// The same port, and so identical bytes, is still a different publication.
    #[test]
    fn a_successor_at_the_same_port_keeps_its_endpoint() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("reb-api.endpoint");
        let address = "127.0.0.1:7319".parse().unwrap();
        let old = PublishedEndpoint::new(Some(&path), address).unwrap();
        let successor = PublishedEndpoint::new(Some(&path), address).unwrap();
        drop(old);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "http://127.0.0.1:7319\n"
        );
        drop(successor);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn readers_tell_a_live_publication_from_a_left_behind_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("reb-api.endpoint");
        let published =
            PublishedEndpoint::new(Some(&path), "127.0.0.1:9100".parse().unwrap()).unwrap();
        assert!(has_live_publisher(&std::fs::File::open(&path).unwrap()));
        // What a killed publisher leaves: the same bytes, and the kernel has
        // released its lock.
        let left = root.path().join("left.endpoint");
        std::fs::write(&left, "http://127.0.0.1:9100\n").unwrap();
        assert!(!has_live_publisher(&std::fs::File::open(&left).unwrap()));
        drop(published);
    }
}

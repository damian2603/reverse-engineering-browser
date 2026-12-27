//! The analysis of a session that is being captured, for the live session
//! launcher: one process that analyzes the session again each time its artifacts
//! changed. It keeps what the last analysis left (`Kept`), as the backend's
//! service does, so a content is read and analyzed once and the event store is
//! read on from where it was, however often the manifest grows.
use super::{Documents, Kept, Progress, analyze_again, capture_mode};
use crate::{
    error::{Error, Result},
    file_stamp::Stamp,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
#[cfg(windows)]
use tokio::signal::windows::ctrl_break;

/// How often the manifest is looked at.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// Analyzes the stores now and after each change of the artifacts, until it is
/// told to stop (SIGTERM, CTRL_BREAK on Windows) or `owner`, the process that
/// started this one, has ended. Then it looks a last time, also at events
/// stored since. What fails is
/// said on standard error and tried again with the next change.
pub fn follow(root: &Path, event_store: &Path, owner: i32) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    #[cfg(unix)]
    let mut stop = runtime.block_on(async { signal(SignalKind::terminate()) })?;
    // The Windows launcher stops its children with CTRL_BREAK_EVENT, the
    // SIGBREAK the services install a handler for; that is the stop here.
    #[cfg(windows)]
    let mut stop = runtime.block_on(async { ctrl_break() })?;
    #[cfg(windows)]
    let owner_alive = WindowsOwner::open(owner);
    let report = |outcome| {
        if let Some(Err(error)) = outcome {
            eprintln!("VM analysis failed: {error}");
        }
    };
    let mut follower = Follower::new(root, event_store);
    #[cfg(unix)]
    while unsafe { libc::getppid() } == owner {
        report(follower.look());
        let told = async { tokio::time::timeout(LOOK_EVERY, stop.recv()).await };
        if runtime.block_on(told).is_ok() {
            break;
        }
    }
    #[cfg(windows)]
    while owner_alive.alive() {
        report(follower.look());
        let told = async { tokio::time::timeout(LOOK_EVERY, stop.recv()).await };
        if runtime.block_on(told).is_ok() {
            break;
        }
    }
    report(follower.last_look());
    Ok(())
}

/// The launcher process, held by handle so a reused pid cannot keep the
/// analyzer following a session whose owner is gone. A pid that cannot be
/// opened is already gone (or was never ours): follow ends after the last
/// look instead of running forever.
#[cfg(windows)]
struct WindowsOwner {
    handle: Option<windows_sys::Win32::Foundation::HANDLE>,
}

#[cfg(windows)]
impl WindowsOwner {
    fn open(owner: i32) -> Self {
        use windows_sys::Win32::Foundation::FALSE;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
        let handle = if let Ok(owner) = u32::try_from(owner) {
            // SAFETY: a plain pid lookup; the handle is closed in Drop.
            let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, FALSE, owner) };
            if handle.is_null() { None } else { Some(handle) }
        } else {
            None
        };
        Self { handle }
    }

    fn alive(&self) -> bool {
        use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        match self.handle {
            // SAFETY: the handle is ours and stays open for the wait.
            Some(handle) => (unsafe { WaitForSingleObject(handle, 0) }) == WAIT_TIMEOUT,
            None => false,
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsOwner {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            // SAFETY: opened by OpenProcess above, closed exactly once.
            let _ = unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        }
    }
}

struct Follower {
    root: PathBuf,
    store: PathBuf,
    kept: Kept,
    /// The manifest and the capture provenance as of the last analysis.
    analyzed: Option<[Option<Stamp>; 2]>,
    /// The event store as of then.
    events: Option<Stamp>,
}

fn stamp(path: &Path) -> Option<Stamp> {
    std::fs::metadata(path)
        .ok()
        .map(|metadata| Stamp::of(&metadata))
}

impl Follower {
    fn new(root: &Path, store: &Path) -> Self {
        Self {
            root: root.to_owned(),
            store: store.to_owned(),
            kept: Kept::default(),
            analyzed: None,
            events: None,
        }
    }

    /// Analyzes the stores and publishes the documents, or does nothing when
    /// the artifacts are as they were.
    fn look(&mut self) -> Option<Result<()>> {
        // Before the analysis: what is stored while it runs is another change.
        let now =
            ["manifest.jsonl", capture_mode::FILE_NAME].map(|name| stamp(&self.root.join(name)));
        if self.analyzed.replace(now) == Some(now) {
            return None;
        }
        self.events = stamp(&self.store);
        let progress = Progress::default();
        let documents = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            analyze_again(&mut self.kept, &self.root, &self.store, &progress)
        }))
        .unwrap_or_else(|_| {
            // What an analysis that broke left behind is not gone on from.
            self.kept = Kept::default();
            Err(Error::new(500, "the analysis panicked"))
        });
        Some(documents.and_then(Documents::published).map(drop))
    }

    /// `look` for a session that has ended. While one runs, events alone start
    /// no analysis, because they never stop coming.
    fn last_look(&mut self) -> Option<Result<()>> {
        if self.events != stamp(&self.store) {
            self.analyzed = None;
        }
        self.look()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{fs, io::Write};

    /// Stores one more script and returns its record.
    fn script(root: &Path, id: u64) -> Value {
        let text = format!(
            "function run(code){{let pc={id};while(pc<code.length)switch(code[pc++]){{case 0:break;case 1:return pc}}}}"
        );
        let hash = hex::encode(Sha256::digest(&text));
        fs::write(root.join(format!("blobs/{hash}.bin")), &text).unwrap();
        let record = json!({"protocol_version":1,"artifact_id":id.to_string(),"session_id":"1","navigation_id":"1",
            "frame_id":"1","parent_artifact_id":"0","creator_event_id":"0","execution_context_id":"1",
            "kind":"javascript","capture_origin":"dynamic_javascript","url":"fixture://follow/source",
            "mime_type":"text/javascript","byte_size":text.len(),"sha256":hash,"sensitive":false,
            "content_path":format!("blobs/{hash}.bin")});
        let mut manifest = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("manifest.jsonl"))
            .unwrap();
        writeln!(manifest, "{record}").unwrap();
        record
    }

    #[test]
    fn a_growing_session_has_each_content_analyzed_once() {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        fs::create_dir(root.join("blobs")).unwrap();
        let mut follower = Follower::new(root, &root.join("events.jsonl"));
        let analyzed = || {
            let document = fs::read(root.join("analysis/vm-analysis-v1.json")).unwrap();
            let document: Value = serde_json::from_slice(&document).unwrap();
            document["summary"]["analyzed_artifacts"].as_u64().unwrap()
        };
        follower.look().unwrap().unwrap();
        assert_eq!(analyzed(), 0);
        for stored in 1..=6 {
            script(root, stored);
            follower.look().unwrap().unwrap();
            assert_eq!(analyzed(), stored);
            assert_eq!(follower.kept.contents_read(), stored);
            assert!(follower.look().is_none(), "nothing changed");
        }
        assert!(follower.last_look().is_none(), "nothing changed");
        fs::write(root.join("events.jsonl"), "\n").unwrap();
        assert!(follower.look().is_none(), "only events came");
        follower.last_look().unwrap().unwrap();
        assert_eq!(follower.kept.contents_read(), 6);
    }
}

//! The server's side of a layout: the contained worker it starts for a
//! request's graphs, the replies it reads and checks, and why a worker
//! stopped.
use super::{
    Graph, INVALID, MEMORY_EXIT, MEMORY_LIMIT, Outcome, REPLY, WORKER_FLAG, WORKER_TEST_NAME,
    WORKERS,
};
#[cfg(not(windows))]
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

/// One graph as the worker reads it, with the counts its result must match.
pub(super) struct Job {
    nodes: usize,
    edges: usize,
    json: Vec<u8>,
}

/// The pending graphs encoded for the worker, off the async runtime: a request
/// can hold tens of MiB of numbers.
pub(super) async fn encode(graphs: Vec<Graph>, pending: Vec<usize>) -> Option<Vec<Job>> {
    tokio::task::spawn_blocking(move || {
        pending
            .iter()
            .map(|&index| {
                let graph = &graphs[index];
                Some(Job {
                    nodes: graph.nodes.len(),
                    edges: graph.edges.len(),
                    json: serde_json::to_vec(graph).ok()?,
                })
            })
            .collect()
    })
    .await
    .ok()
    .flatten()
}

/// Why one worker stopped before every graph it was given had a result.
enum Stop {
    Complete,
    /// The graph in progress crashed the worker or produced an invalid result.
    Graph(String),
    /// The worker failed before or apart from any one graph.
    Abandon(String),
}

/// Lays out `jobs` in order, one worker at a time. Triskel can crash on some
/// graphs (see `vendor/README.md`), so a graph that crashes the worker or
/// exhausts its memory gets `failed`, and a new worker continues with the
/// graphs after it.
pub(super) async fn in_worker(jobs: &[Job]) -> Vec<Outcome> {
    let mut outcomes = Vec::with_capacity(jobs.len());
    let _slot = WORKERS.acquire().await;
    while outcomes.len() < jobs.len() {
        let rest = &jobs[outcomes.len()..];
        let missing = match exchange(rest, &mut outcomes).await {
            Stop::Complete => continue,
            Stop::Graph(reason) => {
                outcomes.push(Outcome::Failed { reason });
                continue;
            }
            Stop::Abandon(reason) => Outcome::Failed { reason },
        };
        outcomes.resize(jobs.len(), missing);
    }
    outcomes
}

/// A started layout worker: its two pipes, and the guard that kills it
/// (process group, job object, or the contained child's job) on every
/// return path, including a dropped exchange future.
struct StartedWorker {
    stdin: Box<dyn AsyncWrite + Unpin + Send>,
    stdout: Box<dyn AsyncRead + Unpin + Send>,
    finish: Finish,
}

// The Tokio arm is constructed only off Windows, where the worker
// contains itself; on Windows every layout worker is contained-spawned.
#[allow(dead_code)]
enum Finish {
    Tokio(
        Box<tokio::process::Child>,
        Option<crate::worker::ProcessGroup>,
    ),
    #[cfg(windows)]
    Contained(
        std::sync::Arc<crate::windows_platform::ContainedChild>,
        crate::worker::ContainedGuard,
    ),
}

impl Finish {
    /// Waits for the worker and reports `(exit code, signal)`.
    async fn wait(&mut self) -> std::io::Result<(Option<i32>, Option<i32>)> {
        match self {
            Finish::Tokio(child, _group) => {
                let status = child.wait().await?;
                #[cfg(unix)]
                let signal = std::os::unix::process::ExitStatusExt::signal(&status);
                #[cfg(not(unix))]
                let signal = None;
                Ok((status.code(), signal))
            }
            #[cfg(windows)]
            Finish::Contained(child, _guard) => loop {
                if let Some(code) = child.try_wait()? {
                    return Ok((Some(code as i32), None));
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            },
        }
    }
}

/// Starts the contained layout worker. On Windows it is spawned inside
/// the `reb.js-worker.v1` AppContainer by
/// `windows_platform::spawn_contained_worker` — no uncontained fallback;
/// elsewhere the worker contains itself before reading input, in its own
/// process group.
fn start_worker() -> Option<StartedWorker> {
    #[cfg_attr(not(test), allow(unused_mut))]
    let mut launch =
        crate::vm::dispatch_shape::javascript::worker_command_for(WORKER_FLAG, WORKER_TEST_NAME)
            .ok()?;
    #[cfg(test)]
    if let Some(fault) = super::tests::FAULT.get() {
        // The fault travels in argv: a contained Windows worker inherits
        // no environment to carry it.
        launch.contained.args.push(std::ffi::OsString::from(format!(
            "--reb-graph-test-fault={fault}"
        )));
        launch
            .command
            .arg(format!("--reb-graph-test-fault={fault}"));
    }
    #[cfg(windows)]
    {
        let _ = &launch.command;
        // Job memory backstop above the 2 GiB resident watchdog, which
        // stays the refusal that names the graph (exit 75).
        let (memory_limit, _) = crate::windows_platform::js_worker_job_limits(None);
        let mut child = crate::windows_platform::spawn_contained_worker(
            &launch.contained.exe,
            &launch.contained.args,
            memory_limit,
            None,
        )
        .ok()?;
        let stdin = child.take_stdin()?;
        let stdout = child.take_stdout()?;
        // The worker redirects stray engine output to stderr; drain it to
        // a sink so a full pipe can never stall a layout. The task ends
        // when the worker dies and the pipe reaches EOF.
        if let Some(stderr) = child.take_stderr() {
            tokio::spawn(async move {
                let mut stderr = tokio::fs::File::from_std(stderr);
                let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
            });
        }
        #[cfg(test)]
        super::tests::WORKER.set(Some(child.pid()));
        let child = std::sync::Arc::new(child);
        let guard = crate::worker::ContainedGuard(child.clone());
        Some(StartedWorker {
            stdin: Box::new(tokio::fs::File::from_std(stdin)),
            stdout: Box::new(tokio::fs::File::from_std(stdout)),
            finish: Finish::Contained(child, guard),
        })
    }
    #[cfg(not(windows))]
    {
        let mut launch = launch;
        #[cfg(all(test, unix))]
        if let Some(fault) = super::tests::FAULT.get() {
            launch.command.env(super::tests::FAULT_VARIABLE, fault);
        }
        launch
            .command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        launch.command.process_group(0);
        let mut child = launch.command.spawn().ok()?;
        #[cfg(all(test, unix))]
        super::tests::WORKER.set(child.id());
        let group = crate::worker::ProcessGroup::from_child(&child);
        let stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        Some(StartedWorker {
            stdin: Box::new(stdin),
            stdout: Box::new(stdout),
            finish: Finish::Tokio(Box::new(child), group),
        })
    }
}

/// One worker for `jobs`; each result that arrives is pushed to `outcomes`.
async fn exchange(jobs: &[Job], outcomes: &mut Vec<Outcome>) -> Stop {
    let not_started = || Stop::Abandon("The layout worker could not start".to_owned());
    // The guard inside `worker` kills the worker on every return path.
    let Some(worker) = start_worker() else {
        return not_started();
    };
    let StartedWorker {
        mut stdin,
        stdout,
        mut finish,
    } = worker;
    // The worker reads its whole request, one JSON array of the graphs,
    // before it replies. One that exits early breaks the pipe, and its exit
    // status says why.
    // A write error is the worker exiting early; its replies and exit
    // status below say why.
    let _ = async move {
        for (index, job) in jobs.iter().enumerate() {
            stdin
                .write_all(if index == 0 { b"[" } else { b"," })
                .await?;
            stdin.write_all(&job.json).await?;
        }
        stdin.write_all(b"]").await?;
        stdin.shutdown().await
    }
    .await;
    let mut reader = BufReader::new(stdout);
    for job in jobs {
        let line = match next_reply(&mut reader).await {
            Ok(Some(line)) => line,
            Ok(None) => return stopped(finish.wait().await),
            Err(reason) => return Stop::Graph(reason.to_owned()),
        };
        match parse_reply(line, job).await {
            Ok(outcome) => outcomes.push(outcome),
            Err(reason) => return Stop::Graph(reason.to_owned()),
        }
    }
    Stop::Complete
}

/// The next reply line, prefix and newline included, or `None` at the end of
/// the worker's output.
async fn next_reply(
    reader: &mut BufReader<Box<dyn AsyncRead + Unpin + Send>>,
) -> std::result::Result<Option<Vec<u8>>, &'static str> {
    let mut line = Vec::new();
    loop {
        line.clear();
        reader
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| INVALID)?;
        if line.last() != Some(&b'\n') {
            // End of output, possibly mid-line: the exit status says why.
            return Ok(None);
        }
        if line.starts_with(REPLY) {
            return Ok(Some(line));
        }
        // libtest prints this banner before a re-executed test worker runs.
        let text = &line[..line.len() - 1];
        if !(cfg!(test) && (text.is_empty() || text == b"running 1 test")) {
            return Err(INVALID);
        }
    }
}

/// Parses and checks one reply line off the async runtime: a reply runs to
/// tens of MiB of coordinates.
async fn parse_reply(line: Vec<u8>, job: &Job) -> std::result::Result<Outcome, &'static str> {
    let (nodes, edges) = (job.nodes, job.edges);
    tokio::task::spawn_blocking(move || {
        let json = &line[REPLY.len()..line.len() - 1];
        let outcome = serde_json::from_slice(json).map_err(|_| INVALID)?;
        checked(outcome, nodes, edges)
    })
    .await
    .map_err(|_| INVALID)?
}

/// The server trusts the worker's code but not what Triskel computed.
fn checked(
    outcome: Outcome,
    node_count: usize,
    edge_count: usize,
) -> std::result::Result<Outcome, &'static str> {
    match &outcome {
        Outcome::LaidOut {
            nodes,
            edges,
            width,
            height,
            ..
        } => {
            let valid = nodes.len() == node_count
                && edges.len() == edge_count
                && edges.iter().all(|edge| edge.len() % 2 == 0)
                && nodes
                    .iter()
                    .flatten()
                    .chain(edges.iter().flatten())
                    .chain([width, height])
                    .all(|value| value.0.is_finite() && value.0 >= 0.0);
            if valid { Ok(outcome) } else { Err(INVALID) }
        }
        Outcome::Failed { .. } => Ok(outcome),
    }
}

/// A signal or the memory limit belongs to the graph in progress; any other
/// exit is the worker's own failure.
fn stopped(status: std::io::Result<(Option<i32>, Option<i32>)>) -> Stop {
    let Ok((code, signal)) = status else {
        return Stop::Abandon("The layout worker could not be observed".to_owned());
    };
    if let Some(signal) = signal {
        return Stop::Graph(format!(
            "The layout worker stopped on signal {signal} while laying out this graph"
        ));
    }
    #[cfg(windows)]
    if code.is_some_and(|code| (0xC000_0000..=0xCFFF_FFFF).contains(&(code as u32))) {
        return Stop::Graph(format!(
            "The layout worker terminated with Windows exception status {:#010x} while laying out this graph",
            code.unwrap_or_default() as u32
        ));
    }
    match code {
        Some(MEMORY_EXIT) => Stop::Graph(format!(
            "The layout worker exceeded its {} GiB memory limit on this graph",
            MEMORY_LIMIT >> 30
        )),
        Some(0) => Stop::Abandon("The layout worker ended without a result".to_owned()),
        Some(code) => Stop::Abandon(format!("The layout worker exited with status {code}")),
        None => Stop::Abandon("The layout worker stopped".to_owned()),
    }
}

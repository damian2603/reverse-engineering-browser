# Windows Port — Session Summary / Continuation Handoff

**Updated:** 2026-12-26 14:31 Europe/Warsaw  
**Repository:** https://github.com/damian2603/reverse-engineering-browser  
**Branch:** `windows-port`  
**Upstream:** https://github.com/sunghoojung/reverse-engineering-browser  
**Target:** Native Windows 10/11 x64 (not WSL-only).

> This is a GitHub-verified snapshot. Isolated Windows components passing CI do not mean the complete product has Windows parity.

## 1. Verified Git state

- Current branch HEAD: `d7b61bb2f0ac766384f89d067813fd7322ba27eb`.
- Branch point / current `main`: `3928d9947b1ed11752d992c77c86f64e537eb5ea`.
- `windows-port` is **47 commits ahead and 0 behind** `main`.
- Keep `main` unchanged. No rebase, force-push or history rewrite.
- Latest commit: `ci: format event broker integration with pinned clang-format`.
- No open PR was returned by the repository query.
- Latest Windows IPC workflow on HEAD: **PASS**, [run 51891067128](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51891067128).
- Latest general CI on HEAD: **FAIL**, [run 51891067088](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51891067088). Job inspection: Linux checks, macOS check, sanitizer, lint, SDL and Python client export all succeeded; `macos-package` and `macos-rendered-ui` were cancelled; required aggregate `test (macos-latest)` then failed at “Require every macOS gate”. This run does **not** show a failing compiler/test step in the completed jobs, but it is still a failed required CI result and must be rerun/understood before marking green.
- Older `PROGRESS.md` and `AGENT_HANDOFF.md` are stale: they refer to earlier HEADs and predate recent evidence/storage changes. Reconcile them against current code and CI.

## 2. Implemented / evidence-backed

### Port scaffolding and decisions
- Added/maintained `PORTING_PLAN.md`, `PROGRESS.md`, `WINDOWS_PARITY.md`, `WINDOWS_ARCHITECTURE.md`, `DECISIONS.md`, `TESTING_WINDOWS.md`, `BLOCKERS.md`, `CHANGELOG_WINDOWS.md`, `AGENT_HANDOFF.md`.
- Windows local IPC direction is local Named Pipes, preserving existing 64-byte hello and event/artifact protocol formats.
- Never cast a Win32 `HANDLE` to an `int`; transport ownership must be typed.
- Documented browser pins: Brave `v1.99.57`, Chromium `157.0.8103.79`, V8 `307108153d1e35e6e74528ee55f97b0cd59bf182`. Recheck tracked pin files before browser build.

### Native Windows IPC foundation
Relevant files:
- `platform/windows/local_ipc.hpp/.cpp` and `local_ipc_test.cpp`
- `src/transport/local_ipc.cpp` and `src/transport/local_ipc_windows.inc`
- `include/reb/local_ipc.hpp`
- `.github/workflows/windows-ipc.yml`

Implemented in the isolated Windows transport:
- Named Pipe byte-stream transport with RAII handle ownership.
- Current-user protected DACL, remote-client rejection, peer SID/PID checks and session/token hello authentication.
- Bounded overlapped reads/writes, partial reads, exact reads/writes, timeout and cancellation support.
- Multi-instance listener support.
- Cancellation calls `CancelIoEx`, waits for completion and reaps the overlapped result before releasing operation storage.
- CSPRNG token creation via `BCryptGenRandom`; token loader validates format, owner/DACL and rejects reparse-point/hard-link files. Private parent session directory is still a caller precondition.
- Windows tests cover authenticated exchanges, invalid hello variants, fragmented stream reads, sequential clients, timeout, accept cancellation and blocked-read cancellation.
- Dedicated MSVC/CMake/CTest workflow has repeatedly passed on Windows Server 2022. Latest HEAD run is green, but this is not service or product integration.

### Stop and cancellation primitives
- `platform/windows/stop_signal.hpp/.cpp`: manual-reset stop event, console-control handler and programmatic stop request.
- Overlapped pipe operations can observe stop and cancel safely.
- Production broker/receiver/recorder loops are not yet integrated with this stop event; SCM callbacks and service drain/final-record accounting remain open.

### Evidence and storage work
Current branch contains Windows evidence/storage work in:
- `platform/windows/evidence_guard.cpp`
- `include/reb/evidence_guard_windows.hpp` and `include/reb/evidence_guard.hpp`
- `services/stop_record.hpp`
- Rust backend storage files including `durable.rs`, `evidence.rs`, and `workspace_lease.rs`.

Recent commits address evidence ACL validation, mapped full-access ACL handling, security inspection and hard-link fixture cleanup. Do not infer correctness or complete test coverage merely from code being present. Current general CI failure must be diagnosed.

## 3. Not yet ported / not verified

**Full product Windows parity: 0% verified.**

### WIN-010 — exhaustive platform audit
- Earlier docs describe representative source inspection, not a fully exhaustive audit of every tracked source.
- Finish the inventory across C++, Rust, Brave overlays, scripts, tests and CI.
- Search Unix assumptions: Unix headers/APIs, process groups/signals, `/dev/urandom`, `poll`, `openat`, `flock`, `renameat2`/`renamex_np`, uid/mode APIs, shell scripts and macOS-only host code.

### WIN-110 — service transport integration (critical next milestone)
Source inspection at current HEAD confirms the service layer is still POSIX-dependent:
- `services/event-broker/main.cpp` still includes and uses `sys/socket.h`, `sys/un.h`, `unistd.h`, `poll.h` and POSIX descriptor/socket/signal logic.
- `services/artifact-receiver/main.cpp` still uses Unix sockets, `poll`, `read` and POSIX peer credential APIs.
- `services/local_resources.hpp` still owns POSIX descriptors and socket paths via `close`/`unlink`.
- `services/stop_signal.hpp` remains pipe + `poll` + `sigaction` based.
- Integrate a typed connection/listener interface into the broker and receiver; preserve existing POSIX behavior while using Windows HANDLEs safely.
- Preserve byte framing, authentication, ACKs, backpressure, bounded queues, stream-end records, final counters, quiet-drain semantics and bounded shutdown. Do not simplify the drain path.

### WIN-120 — Brave clients and native browser
- Port browser-process, probe and artifact clients to the Windows Named Pipe transport.
- Remove non-POSIX failure stubs and unguarded POSIX includes.
- Build the pinned instrumented Brave overlay on a native Windows runner.
- No native Windows Brave build or real capture is verified.

### WIN-130 — stop/wake/drain service behavior
- Wire native stop event to broker, receiver and recorder loops.
- Test idle wait, active read/write, disconnect/crash, final ACK and stream-end processing.
- Cancel/reap all outstanding overlapped operations and preserve final accounting/loss reporting.
- Integrate service-control/supervisor stop callbacks.

### WIN-140 — Rust native process lifecycle
- `apps/origin-trace-backend/src/native_console/process.rs` inspected earlier contains Unix process groups, `libc::kill`, `/dev/urandom`, Unix permission APIs and Unix socket assumptions.
- Implement Windows process-tree ownership, cancellation/reaping and CSPRNG/token/session setup.
- Run Rust Windows target builds and tests; not verified in the older handoff.

### WIN-150 — storage / workspace lease parity
- Complete Windows durable private file operations, safe evidence access/clear, atomic publication and workspace writer leases.
- Audit latest code and resolve current general CI failure.
- Test NTFS ACL, reparse-point, hard-link, race/collision and failure behavior on Windows.
- Confirm parent session-directory ACL handling.

### WIN-160 / WIN-170 — orchestration and real E2E
- Port launcher/session startup and shutdown, partial-start rollback, deadlines, child cleanup and diagnostics.
- Prove native Windows instrumented Brave produces genuine network/JS/Wasm/artifact evidence flowing through clients → broker/receiver → evidence store → Rust backend → UI.
- No mock/fixture may substitute for this end-to-end acceptance test.

### WIN-200 / WIN-210 — native host and packaging
- Current host is Swift/AppKit/WKWebView/macOS-oriented.
- Implement a supported Windows host and application workflows, then installer/release packaging.
- No Windows release artifact or installer verified.

## 4. Correctness and Git discipline

- Keep `main` unchanged; no force-push, rebase or history rewrite.
- Use small focused commits and update progress/handoff docs after each milestone.
- Never mark TESTED without running the exact native Windows tests; never mark VERIFIED before the relevant runtime boundary works.
- Never cast HANDLE to int.
- Preserve protocol framing, queue limits, event ordering, artifact hashes, safety filters and session/evidence semantics.
- Never commit `browser/worktree/`, generated Brave/Chromium sources, build output, recordings, token files or credentials.
- Remote GitHub cannot reveal unpushed local files. Inspect the local working tree before changing it.
- Do not run `git clean`, destructive reset/checkout, or broad formatting over user changes.

## 5. Immediate next actions

1. Re-run/inspect general CI run `51891067088`: Linux and the macOS check pass; two macOS jobs were cancelled and the aggregate macOS gate failed because it requires every macOS job. Determine why those jobs were cancelled (workflow concurrency/cancel-in-progress or external cancellation), then obtain a complete non-cancelled run.
2. Fetch latest commit diff for `d7b61bb`; inspect Windows evidence/storage code and its tests. Reconcile stale `PROGRESS.md`, `AGENT_HANDOFF.md`, `BLOCKERS.md`, `WINDOWS_PARITY.md` and `CHANGELOG_WINDOWS.md`.
3. Finish the service/native source audit and design typed connection/listener ownership.
4. Implement WIN-110: integrate transport into event broker and artifact receiver; preserve drains/accounting and existing POSIX implementation.
5. Integrate stop-event cancellation into service loops and add race/drain tests.
6. Continue browser clients, Rust backend, launcher, real E2E, host and packaging in dependency order.

## 6. Local checkout safety — Windows CMD

Run from the local clone before editing or syncing:

```bat
cd /d C:\path\to\reverse-engineering-browser
git status --short --branch
git branch --show-current
git rev-parse HEAD
git log -8 --oneline --decorate
git diff --stat
git diff --check
```

If local HEAD differs from GitHub, fetch and inspect first. Never overwrite local changes.

## 7. Snapshot table

| Area | State at 2026-12-26 14:31 |
|---|---|
| Branch | `windows-port`, 47 ahead / 0 behind main |
| Dedicated Windows IPC workflow at HEAD | PASS |
| General CI at HEAD | FAIL — two macOS jobs cancelled; required aggregate failed (run 51891067088) |
| Isolated Named Pipe/token/stop primitives | Implemented; selected native Windows tests pass |
| Windows evidence/storage | Code present; current coverage and failures need audit |
| Broker / artifact-receiver integration | NOT COMPLETE; still POSIX-dependent |
| Brave Windows build and clients | NOT VERIFIED |
| Rust Windows lifecycle | NOT VERIFIED |
| Native Windows capture E2E | NOT RUN |
| Windows host / installer | NOT DONE |
| Full product parity | 0% verified |

**Next highest-priority task: diagnose general CI failure, then finish WIN-110.**

---
This snapshot does not erase historical milestone notes. Keep the changelog append-only and update old handoff documents to reference this file.

## Latest continuation update — 2026-12-26 (supersedes earlier next-step snapshot)

**Branch HEAD before this documentation commit:** `80b78d3f3ef49c0c20c19a0597c61923e9c75b82`; compare with `main`: **66 ahead / 0 behind**.

### New completed implementation

- Ported production Event Broker transport to typed `LocalIpcListener` and `LocalIpcConnection`; removed POSIX socket/poll/read from its active transport path.
- Ported production Artifact Receiver to the same transport, including authenticated hello, ACK writes, reconnect handling and stop-aware bounded drain.
- Ported artifact manifest, blob, stream and temporary-file handling to the portable `EvidenceGuard` / `EvidenceFile` abstraction.
- Added matching POSIX/Windows EvidenceGuard operations: safe inspect, remove, enumerate, exclusive create, no-replace publish and volume-free-space query.
- Corrected Win32 `ReadAt` to preserve the file pointer, matching `pread`.
- Added runtime tests for guarded file operations and production ArtifactReceiver storage/reopen/duplicate handling.
- Added native MSVC compile targets for the production broker, artifact core and production receiver.

### Latest Windows verification

[Windows native IPC workflow #51959025225](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025225) passed CMake configure, MSVC Release build of all three production layers and CTest on Windows Server 2022. The workflow run began at pre-format SHA `bb9c4bb`; its pinned formatter committed the formatted source as `80b78d3` before the build and test steps.

The general CI run [#51959025136](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025136) was started against the pre-format commit and reported a `lint` failure. The Windows workflow's formatter scope has since been expanded to cover all affected source files. A new general CI run on the formatted branch is still required; do not describe the old result as fixed or the whole CI as green.

### Still open

- No actual service process/client E2E test over Named Pipes yet. Current ArtifactReceiver test executes real receiver storage logic and separately the IPC layer has authenticated pipe tests; a combined client → authenticated connection → artifact frame → receiver → ACK test is next.
- Windows StopSignal currently reports native stop as `SIGTERM`; preserving capture-stop vs session-end semantics remains open.
- Rust process-tree management, workspace leases, instrumented Brave Windows clients/build, launcher/session orchestration, real capture-to-evidence E2E, native Windows UI host and packaging remain unverified/not done.
- Full product Windows parity remains **0% verified**.

**Next highest-priority actions:** fresh general CI on formatted HEAD, combined Named Pipe artifact/ACK integration test, then reason-aware stop handling and Rust lifecycle.

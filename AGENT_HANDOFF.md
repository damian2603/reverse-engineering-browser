# Agent Handoff — Windows Port

**Handoff date:** 2026-12-26  
**Repository:** https://github.com/damian2603/reverse-engineering-browser  
**Upstream:** https://github.com/sunghoojung/reverse-engineering-browser

## Exact state

- Branch: `windows-port`
- Current HEAD: `bf8cd1a5f04eac9011e26a44b106b1aae98af688`
- Branch point: `3928d9947b1ed11752d992c77c86f64e537eb5ea`
- Upstream and fork baseline: identical; compare result was 0 ahead / 0 behind.
- Brave pin: `v1.99.57`
- Chromium pin: `157.0.8103.79`
- V8 pin: `307108153d1e35e6e74528ee55f97b0cd59bf182`
- Current verified native Windows product parity: 0% (the isolated IPC foundation is tested but no full product feature is integrated or end-to-end verified).
- No browser checkout, build output or captured evidence has been committed.

## Last completed work

1. Inspected GitHub repository metadata, branch refs, compare result and full recursive tree.
2. Read the core repository/agent/safety/contributor documentation and the existing Windows/WSL build guide.
3. Inspected representative native IPC, event broker, artifact receiver, Brave IPC clients, Rust Native Console process supervision and workspace-lease code.
4. Confirmed the real critical path: native authenticated IPC → broker/receiver → Brave clients → Rust/session lifecycle → real capture E2E.
5. Created `windows-port` from the exact main baseline.
6. Implemented the isolated Win32 Named Pipe foundation with protected user DACL, remote-client rejection, byte-stream exact I/O, timeout/cancellation and handshake authentication.
7. Added Windows MSVC CMake/CTest workflow. Run #1 first compiled successfully but test exposed error 1368; reordered peer impersonation after the fixed hello read. Run #2 on commit `9ef7378` passed configure, build and CTest 1/1.

## Changed files

The initial migration docs are in the repository root:

- `PORTING_PLAN.md`
- `PROGRESS.md`
- `WINDOWS_PARITY.md`
- `WINDOWS_ARCHITECTURE.md`
- `DECISIONS.md`
- `TESTING_WINDOWS.md`
- `BLOCKERS.md`
- `CHANGELOG_WINDOWS.md`
- `AGENT_HANDOFF.md`
- `platform/windows/local_ipc.hpp`
- `platform/windows/local_ipc.cpp`
- `platform/windows/local_ipc_test.cpp`
- `platform/windows/CMakeLists.txt`
- `.github/workflows/windows-ipc.yml`

## Build/test status

- Baseline ref and tree comparison: PASS.
- Source-level findings: confirmed for the files inspected.
- Native Windows IPC + token-store component: PASS — Windows Server 2022 / Visual Studio 2022 / MSVC 19.44.35230.0 / Windows SDK 10.0.26100.0; CMake Release build and CTest 1/1 passed in [run #7](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51863539932).
- Rust Windows target build/tests: NOT RUN.
- Instrumented Brave build: NOT RUN.
- Capture-to-evidence E2E: NOT RUN.

This work was performed against the remote GitHub repository through repository operations. That does not reveal the user's unpushed local filesystem state. The next agent with the local checkout must begin with `git status --short --branch` and inspect the diff; do not assume the local working tree is clean.

## Failed experiments

- Initial Windows IPC CTest run #1 built cleanly but failed with Win32 error 1368 (`ERROR_CANNOT_IMPERSONATE`): the server attempted `ImpersonateNamedPipeClient` before reading any client data. Reordered the handshake path to read the fixed-size hello first, then impersonate and validate SID; run #2 passed. See [run #1](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51862450220) and [run #2](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51862541246).

## Exact next actions

1. Continue WIN-010. Search all tracked source files for Windows blockers, not just Unix imports:
   - `std::os::unix`, `libc::`, `/dev/urandom`, `geteuid`, `openat`, `flock`, `kill`, `process_group`, `poll`, `sigaction`, `unistd.h`, `sys/un.h`, `fcntl.h`, `uid_t`, `mode_t`, `renameat2`, `renamex_np`, `HOME`, `/tmp`, `xcrun`, `codesign`, `open`.
2. Read all transport/service READMEs and versioned IPC/artifact contracts. Trace the full broker and receiver read/write loops, acknowledgements, drains and queue invariants.
3. Introduce a typed cross-platform connection/listener interface preserving existing POSIX behavior and wrapping Windows `HANDLE` safely.
4. Port broker and artifact receiver accept/read/write loops, bounded queues and shutdown drain to the new interface; add Windows service integration tests.
5. Port Brave local IPC, probe and artifact clients to the same Windows Named Pipe transport; remove required non-POSIX failure stubs.
6. Port Rust Console/process lifecycle and Windows ACL-safe persistence, then prove a real instrumented-browser capture.

## Local CMD inspection commands

```bat
cd /d C:\path\to\reverse-engineering-browser
git status --short --branch
git log -5 --oneline --decorate
git diff --stat
git diff --check
git branch --show-current
git rev-parse HEAD
```

Do not run `git clean`, reset, checkout-overwrite or broad formatting over user changes.

## Git discipline

- Keep `main` unchanged.
- Never force-push or rewrite history.
- Use small, coherent commits.
- Do not commit `browser/worktree/`, generated Brave/Chromium sources, build output, recordings, token files or credentials.
- Before a task is called TESTED, run its exact native Windows tests. Before VERIFIED, prove the complete relevant runtime boundary.


## Latest milestone — token storage

- Added `LoadLocalIpcToken` / `LoadOrCreateLocalIpcToken` with CSPRNG, user-owned protected DACL, no reparse-point/hardlink token files, strict token-format validation and fail-closed handling.
- Latest branch commit at handoff: `bf8cd1a5f04eac9011e26a44b106b1aae98af688`.
- Latest successful CI: [run #7](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51863539932), CMake configure PASS, MSVC Release build PASS, CTest 1/1 PASS.
- Parent session directory validation is not yet implemented; current token helper requires its caller to provide a private session directory.
- Earlier failed CI attempts and fixes are described above; do not report the intermediate commits as passing.


## Latest milestone — listener support

- Added `NamedPipeListener` and `ReadSome`; listener provisions a next instance before returning a client connection.
- Set `nMaxInstances=PIPE_UNLIMITED_INSTANCES`; the caller/service must still impose practical active-connection limits.
- Latest Windows run https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864045307 passed configure, Release build and CTest 1/1. It covers three sequential clients, per-client hello authentication, round-trip data and fragmented stream reads.
- Latest branch HEAD: `f7cb75a29292dd8c7702f18fa79cee9ffe3536ff`; next step is WIN-110: add a typed POSIX/Windows connection/listener API and port service accept/read/write/stop/drain loops. Do not cast Win32 `HANDLE` to an `int`.


## Latest milestone — native Windows stop event

- Added `platform/windows/stop_signal.hpp/.cpp` with console control handler, manual-reset event, `RequestStop`, and combined I/O/stop wait.
- Latest Windows CI run https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864595827 passed CMake configure, MSVC Release build and CTest 1/1.
- The stop event is not yet connected to `NamedPipe` operations or production services; the next work must add cancellation-aware overlapped I/O and then port broker/receiver/recorder stop/drain loops.
- Current branch HEAD: `2391ac1d999a927ac65e7240e7bb45791b789b94`.


## Latest milestone — stop-aware pipe cancellation

- Current HEAD: 21b89736fa597066a648fef6befabd695719c1b8.
- Pipe APIs accept an optional cancellation event for connect, accept, handshake read, partial/exact reads and writes; CompleteOverlapped uses CancelIoEx, waits for event completion and reaps the result before returning.
- ConnectClient checks stop between bounded WaitNamedPipeW calls.
- New Windows CI [run #18](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51865299727) passed configure, MSVC Release and CTest 1/1. Tests cover stop-cancelled accept and active authenticated read.
- Production services still use POSIX transport/control APIs. The next required task is WIN-110: add a typed POSIX/Windows connection/listener abstraction and port broker, artifact receiver and recorder, including stop/drain behavior. Do not cast Win32 HANDLE to int.
- Remaining local IPC hardening: add active-write cancellation and stress/race tests; add explicit remote/foreign-user denial tests; validate/create the private parent session directory for token files; integrate the stop event into real service control callbacks.


## Continuation handoff — 2026-12-26

This section supersedes the earlier next-action list where it still says the Windows transport is not integrated into broker/receiver.

- Branch at start of this update: `windows-port`, HEAD `80b78d3f3ef49c0c20c19a0597c61923e9c75b82`, 66 ahead / 0 behind `main`.
- Windows CI [run #51959025225](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025225) passed the production broker, artifact storage core, production receiver and CTest with MSVC on Windows Server 2022.
- Event Broker and Artifact Receiver now use typed `LocalIpcListener` / `LocalIpcConnection`; their production Windows compile targets are in `platform/windows/CMakeLists.txt`.
- Artifact storage source files now use `EvidenceGuard` and `EvidenceFile` cross-platform operations; raw POSIX file operations were removed from the migrated artifact backend.
- Windows test harness exercises EvidenceGuard file operations and a real `ArtifactReceiver` storage round-trip including reopening and duplicate rejection.
- General CI run #51959025136 is stale relative to formatted HEAD: it started against `bb9c4bb` before the workflow committed formatted files as `80b78d3`; its lint failure must be rechecked by a fresh run on current formatted HEAD.

### Next exact work

1. Check branch head and run a fresh full CI after this documentation commit.
2. Add combined Named Pipe artifact transfer test: client connects with session token, sends one whole ArtifactHeader + URL + MIME + content frame, receiver writes blob+manifest, then client reads `ArtifactAck`. Reopen store and verify durable state.
3. Fix the stop-reason mismatch: Windows wrapper currently reports every native stop as `SIGTERM`. Preserve the existing capture-stop vs session-end meaning before claiming stop parity.
4. Continue the Windows Rust process lifecycle and workspace lease port, then Brave clients/build, launcher, real E2E, host and packaging.

Keep all prior safety rules: inspect local `git status` before touching a local clone, no destructive Git commands, no handle-to-int casts, no commits of browser worktree/builds/tokens/recordings, and no TESTED/VERIFIED claim without the exact corresponding evidence.


---

## Current continuation handoff — 2026-12-26 17:4x CET

This section supersedes every earlier HEAD, phase, and next-task statement above.

- Current branch: `windows-port`.
- Audited code HEAD: `f097dab426cfb89e9f1358135982e518ccc6fd6e`.
- Branch compare at audit: 111 commits ahead / 0 behind `main`.
- Progress ledger refreshed in commit `fc572ade81e79c21c207079fa807a9febdef2ad5`; read `PROGRESS.md` before proceeding.
- Production Event Broker and Artifact Receiver have typed IPC integration and Windows MSVC compile targets.
- EvidenceGuard/EvidenceFile and artifact storage have Windows implementations; prior native Windows workflow #51959025225 passed C++ build and CTest component coverage.
- Native Console C++ helper now has a Windows Named Pipe/Win32 stdio path in `apps/native-console/main.cpp`.
- Latest Windows run [#51975452771](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51975452771) on `f097dab`: configure PASS, MSVC Release build PASS, CTest PASS, Rust backend cargo check FAIL. Do not call the branch green.
- The latest Rust check failure is in `Check the Origin Trace backend with MSVC`; GitHub metadata exposed the failed step but not compiler stderr. Retrieve the actual Actions job log before editing. Do not infer the diagnostic.
- `apps/origin-trace-backend/src/native_console/process.rs` remains explicitly Unix-only: `std::os::unix::fs::OpenOptionsExt`, `/dev/urandom`, `Command::process_group`, `libc::kill` and filesystem socket paths. `native_console.rs` also imports Unix `PermissionsExt` and uses `/tmp`. This is a known Windows compile/port boundary, but verify the first actual diagnostic before deciding whether it is the current first failure.
- Native Console Rust process/session ownership is not ported. Required design: Windows Job Object process-tree ownership, secure per-session NTFS directory/token, Named Pipe endpoint naming, cancellation-safe child cleanup and parity with POSIX lifecycle.
- Do not solve Rust compile failures by cfg-disabling Native Console or returning unavailable stubs; it is a product feature and must be ported.
- Keep the capture-stop vs session-end distinction. Current Windows service stop wrapper's SIGTERM mapping remains a semantic blocker.
- Next sequence: (1) retrieve and fix actual Rust compiler diagnostic; (2) port Native Console Rust process/session boundary; (3) Windows workspace lease and safe persistence; (4) service-level pipe/ACK/stop-drain integration; (5) Brave local IPC/probe/artifact clients; (6) pinned Brave build and capture-to-evidence E2E; (7) native host and packaging.
- `PROGRESS.md` is the authoritative task/status ledger. Update it after every milestone and record exact run URLs, commit SHA, toolchain and pass/fail evidence.
- Never mark product parity complete from C++ compile or isolated CTest. Real instrumented Brave capture through the backend/evidence store remains the acceptance gate.


## Follow-up diagnostic — 2026-12-26 17:42 CET

The earlier statement above that the failed compiler stderr was unavailable is superseded. The decoded job log for job `160699698658` was retrieved with the GitHub Actions job-log endpoint. It confirms 77 Rust compiler errors, not a single isolated Native Console error. See the detailed error-group inventory and migration acceptance order in `BLOCKERS.md` under `Native Windows Rust backend compile audit` / WIN-B-018.

Confirmed areas: `live_wasm` UnixStream/uid checks; `native_console` Unix socket/path/permissions/process-group code; `native_debugger_pause` Unix socket and uid/mode checks; `recording_stream` POSIX open flags and positional reads; `vm_replay` Unix path/process-group/signal/waitid code. Also fix process lifecycle with Job Objects, not `kill_on_drop` alone, and preserve the current security guarantees.

Documentation commits after the last code audit: `fc572ade81e79c21c207079fa807a9febdef2ad5` (PROGRESS), `48a74acd441abd46837c8ebbdad9276dd3b3ec56` (handoff), `6f82fa9c9dae722e8ac455721e863336a63b980b` (BLOCKERS), `4a7e24ba02544203a7509a79727d6a2908a928ce` (PROGRESS diagnostic update), `62ce693ec72212d886b5489b8cba024598ed8b4d` (WINDOWS_PARITY).

**Current branch HEAD after these documentation commits:** `62ce693ec72212d886b5489b8cba024598ed8b4d`. Latest *code* HEAD tested by Windows CI remains `f097dab426cfb89e9f1358135982e518ccc6fd6e`; documentation-only commits do not change the tested source tree. No source fix has yet been claimed for the 77 Rust errors.


## Latest code continuation — 2026-12-26

Current code HEAD before this handoff refresh: `09fb2d955952e63d9826adb08c3d3c11b79d0a5c`. Read `PROGRESS.md` and `BLOCKERS.md` first. The original 77-error CI log predates the following landed changes: Windows positional reads for recording stream chunks; a Win32 reparse-safe regular-file opener; Windows file-open paths for replay values, replay metadata and VM replay reports/states; tests for positional read cursor preservation and short EOF. These are not verified yet. Latest run for that code is #51978528355; retrieve its completed result and job log before further code edits.

Remaining high-priority platform layers are Live Wasm IPC, Native Debugger Pause IPC, Native Console Rust bridge/process lifecycle, and VM replay launcher supervision. Do not disable these modules. Preserve security guarantees and Unix behavior. Native process trees require Windows Job Objects; local IPC requires authenticated current-user Named Pipes; secure files require handle-based reparse/ACL validation. After the new cargo-check result, work from its actual first errors, not from stale 77-error output.

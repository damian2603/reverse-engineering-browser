# Windows Port Progress

**Last updated:** 2026-12-26  
**Branch:** `windows-port`  
**Baseline / branch point:** `3928d9947b1ed11752d992c77c86f64e537eb5ea`  
**Upstream:** `sunghoojung/reverse-engineering-browser`

## Current status

- **Current phase:** Phase 2 — Windows IPC and capture infrastructure (the isolated Named Pipe foundation is tested; service integration is next).
- **Current task:** WIN-010 — continue the full platform audit; WIN-110 — introduce typed transport handles and integrate the tested Windows transport with broker and artifact receiver.
- **Overall verified Windows parity:** 0% (no Windows runtime feature has been ported and verified yet).
- **Last completed milestone:** Windows Named Pipe plus secure session-token primitives build under MSVC and pass CTest on Windows Server 2022; they remain isolated from the broker, artifact receiver and Brave.
- **Current blockers:** POSIX-only service transport, browser client stubs/unguarded POSIX sources, Unix-only backend process and storage code, macOS-only application host, no Windows CI or packaging.

## Completed

- Confirmed fork and upstream `main` both resolve to `3928d9947b1ed11752d992c77c86f64e537eb5ea`.
- GitHub compare reports `status=identical`, `ahead_by=0`, `behind_by=0`, `total_commits=0`.
- Enumerated the complete non-truncated Git tree: 3,354 entries, 3,048 files.
- Read `AGENTS.md`, `README.md`, `SAFETY.md`, `CONTRIBUTING.md`, `Makefile`, `docs/README.md`, `docs/development/windows-linux-build.md`, `browser/README.md`, backend Cargo metadata, selected architecture/protocol material and platform-dependent source files.
- Recorded Brave/Chromium/V8 pins: `v1.99.57`, `157.0.8103.79`, `307108153d1e35e6e74528ee55f97b0cd59bf182`.
- Created branch `windows-port` based on `main`; no commits have been rewritten and `main` has not been changed.
- Added `platform/windows/local_ipc.hpp/.cpp`: RAII `HANDLE` ownership, byte-mode Named Pipes, current-user protected DACL, `PIPE_REJECT_REMOTE_CLIENTS`, client SID/PID validation, unchanged hello authentication, bounded overlapped exact I/O, timeout and cancellation.
- Added MSVC CMake/CTest target and `.github/workflows/windows-ipc.yml`.
- Windows CI run [#2](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51862541246) passed on Windows Server 2022: CMake configure, MSVC Release build, CTest 1/1. The test exercises valid authenticated byte-stream exchange, fragmented writes, wrong token/session/version/reserved bytes, pre-auth I/O rejection, invalid endpoint name and bounded accept timeout.
- Investigated and fixed first-run Win32 error 1368 (`ERROR_CANNOT_IMPERSONATE`): server now reads the fixed 64-byte client hello before impersonating the last pipe writer, then validates SID and token.

## In progress

- Complete the platform-specific source inventory across Rust, C++, Brave overlays, scripts, tests and CI.
- Refactor the shared transport boundary so Windows `HANDLE`-based Named Pipes and existing POSIX descriptors are represented by a typed connection abstraction; never cast `HANDLE` to `int`.
- Port broker and artifact receiver accept/read/write/drain paths to that abstraction while preserving protocol framing, backpressure and stop accounting.

## Next tasks

1. Finish WIN-010 with a tracked-source inventory and per-component audit matrix; current findings are source-inspected, not yet exhaustive.
2. Introduce a typed cross-platform connection/listener interface preserving existing POSIX behavior and wrapping Windows `HANDLE` safely.
3. Port the event broker and artifact receiver to Windows Named Pipes; preserve authentication, byte-stream framing, bounded queues, acknowledgements and bounded drains.
4. Port Brave local IPC, probe and artifact clients to the same Windows Named Pipe transport; remove required non-POSIX failure stubs.
5. Port Rust process ownership, token generation, safe storage and workspace leases.
6. Build and run the pinned instrumented Brave overlay on a native Windows runner.
7. Prove real capture-to-evidence flow before native host and packaging parity.

## Build and test results

| Command / check | Environment | Result | Notes |
|---|---|---|---|
| GitHub fork/upstream commit comparison | GitHub API | PASS | Exact same commit and tree |
| Recursive tree enumeration | GitHub API | PASS | 3,354 entries, not truncated |
| CMake configure | GitHub Actions / Windows Server 2022 | PASS | run #2, commit `9ef73786196a4b2f48bc5f84f226a1b4ae36652f` |
| MSVC Release build | GitHub Actions / VS 2022, MSVC 19.44.35230.0, Windows SDK 10.0.26100.0 | PASS | `reb_windows_local_ipc.lib` and test EXE built with `/W4 /WX /permissive- /sdl` |
| CTest | GitHub Actions / Windows Server 2022 | PASS | 1/1 test passed; [run #2](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51862541246) |
| First CTest attempt | GitHub Actions / Windows Server 2022 | FAIL — fixed | run #1 returned Win32 1368 because impersonation preceded the first pipe read; fixed in commit `9ef7378` |
| Rust Windows target check/test | Not run | NOT RUN | No local Windows toolchain/runtime |
| C++ Windows service build | Not run | NOT RUN | Existing service code is POSIX-only |
| Full Brave build | Not run | NOT RUN | Requires pinned upstream checkout, Windows toolchain and large disk |
| Live capture E2E | Not run | NOT RUN | No Windows instrumented browser exists yet |

No test is reported as passing unless it was actually run. No Windows feature is marked verified.

## Completion by area

| Area | Verified completion |
|---|---:|
| Core backend | 0% |
| IPC and services | 0% |
| Browser instrumentation | 0% |
| Analysis | 0% (shared code not yet Windows-validated) |
| UI/application | 0% |
| Packaging | 0% |
| Overall Windows parity | 0% |

These are verified Windows-port percentages, not estimates of reusable upstream code.

## Known issues

- Existing `docs/development/windows-linux-build.md` is a source-inspected guide, not proof of Windows builds.
- A WSL development UI is not a native Windows capture product.
- The native IPC API still exposes POSIX integer file descriptors; the Windows transport must be integrated through an explicit typed connection/listener abstraction rather than truncating Win32 `HANDLE` values into `int`.
- The tested Windows Named Pipe foundation is not yet integrated with services or Brave. CI covers the initial local same-user authentication/data path and selected rejection/timeout cases; remote-client rejection, hostile ACL/reparse cases, overlapped I/O timeout/cancellation races and service-level multi-peer/drain behavior still need additional tests.
- The current service signal/wakeup pipe and `poll` behavior must be replaced with Windows waitable events/overlapped I/O while preserving stop/drain semantics.
- The remote GitHub API view cannot reveal an unpushed local working tree. The local `git status` and local dirty-diff state still need to be recorded by the next agent running in the user's checkout.

## Next agent handoff

Read `AGENTS.md`, this file, `WINDOWS_PARITY.md`, `BLOCKERS.md`, `WINDOWS_ARCHITECTURE.md` and `AGENT_HANDOFF.md` first. The exact starting point and commands are in `AGENT_HANDOFF.md`. Do not repeat the baseline SHA/tree comparison unless the branch moved.


## Additional milestone — secure token storage (2026-12-26)

- Added `LoadLocalIpcToken` / `LoadOrCreateLocalIpcToken` in the Windows IPC module.
- Token generation uses `BCryptGenRandom` with the system-preferred RNG. Files are created with a protected DACL for the current SID; loaders verify owner SID, the exact one-ACE non-inheriting DACL, regular-file attributes, reparse-point exclusion and a single hard link. Existing token content must be exactly 64 hexadecimal characters with an optional newline. Malformed files fail closed and are not overwritten.
- The containing session directory remains a caller precondition; this helper does not yet create/validate its ACL.
- Windows CI run [#7](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51863539932), commit `bf8cd1a5f04eac9011e26a44b106b1aae98af688`, passed CMake configure, MSVC Release build and CTest 1/1 on Windows Server 2022.
- CTest covers token creation, reload, stable reuse and rejection of a corrupted existing token, in addition to the Named Pipe protocol tests.


## Current validation caveats

- The isolated IPC/token component is tested, but it is not wired into the production broker, artifact receiver, recorder or instrumented Brave.
- The Windows peer SID and hello checks are tested for same-user success and malformed hello; a distinct remote-client/foreign-user denial test is still required.
- The parent token directory ACL, cancellation races, multi-instance Named Pipe listener, service drain/stop behavior and process supervision are not yet tested on Windows.


## Latest milestone — multi-instance listener (2026-12-26)

- Added `NamedPipeListener` for a persistent pipe name with a pending server instance. After each successful accept it provisions the next instance, so sequential clients can connect while previously returned connection objects remain independently owned.
- Added `NamedPipe::ReadSome` to expose available chunks without assuming a `ReadFile` call aligns with protocol frames. The byte-stream contract remains unchanged.
- Configured `PIPE_UNLIMITED_INSTANCES` consistently for the instances of a pipe name; actual accepted concurrency remains a caller/service policy.
- Windows CI run https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864045307, commit `f7cb75a29292dd8c7702f18fa79cee9ffe3536ff`, passed CMake configure, MSVC Release build and CTest 1/1 on Windows Server 2022. Tests include three sequential authenticated clients through one listener and chunked stream reads.
- This remains an isolated foundation; no production service calls `NamedPipeListener` yet.

**Current next task:** WIN-110 — introduce a typed cross-platform transport/listener API and integrate it with the event broker and artifact receiver. Product parity remains 0%; the isolated primitives are tested but do not constitute an integrated feature.


## Additional milestone — native Windows stop event (2026-12-26)

- Added `platform/windows/stop_signal.hpp/.cpp` with a manual-reset stop event, process-wide console handler registration for Ctrl+C/Ctrl+Break/console close/logoff/shutdown, explicit `RequestStop()` for SCM or supervisor callbacks, and combined waiting for an I/O event or stop event.
- When both handles are signaled, the combined wait prioritizes stop. Callers must still cancel and reap any overlapped I/O before releasing its buffers.
- Added CTest coverage for no-stop timeout, I/O-ready, cross-thread stop request and persistent signaled state.
- Windows CI run https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864595827, commit `2391ac1d999a927ac65e7240e7bb45791b789b94`, passed CMake configure, MSVC Release build and CTest 1/1 on Windows Server 2022.
- The primitive is not yet wired into broker/receiver/recorder loops, `CancelIoEx`, or Windows service-control callbacks. P0 service stop/drain integration remains open.


## Latest milestone — stop-aware overlapped I/O (2026-12-26)

- Added optional cancellation-event parameters to ConnectClient, AcceptClient, AuthenticateClient, ReadSome, ReadExact, WriteExact, NamedPipeListener::Accept and ConnectAuthenticatedLocalIpc.
- CompleteOverlapped waits for stop and completion together, gives stop priority, invokes CancelIoEx on cancellation/timeout, waits until the I/O event is signaled and calls GetOverlappedResult before returning. ConnectClient uses short WaitNamedPipeW slices and checks the stop event between waits.
- Added tests for cancelling a pending ConnectNamedPipe listener accept and cancelling a blocked ReadFile on an already authenticated connection.
- Initial CI attempts caught a private factory declaration mismatch and then a missing ConnectAuthenticatedLocalIpc header parameter; both were fixed.
- Windows CI run [#18](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51865299727), commit 21b89736fa597066a648fef6befabd695719c1b8, passed CMake configure, MSVC Release build and CTest 1/1 on Windows Server 2022.
- This remains a transport primitive. Broker/receiver/recorder still do not use StopSignal or pass its event to pipe operations. Active-write cancellation, cancellation races under load, and service drain/final-record accounting are still not verified.

**Status correction:** Windows CI now exists for the isolated IPC/stop foundation. The earlier baseline note saying that no Windows CI existed is superseded. There is still no full-product Windows CI or Windows release packaging.

**Next task:** WIN-110 — define typed cross-platform connection/listener ownership and integrate the transport into event broker and artifact receiver.


## Continuation update — broker, artifact receiver and storage (2026-12-26)

**Snapshot HEAD before this documentation commit:** `80b78d3f3ef49c0c20c19a0597c61923e9c75b82` (`windows-port`, 66 commits ahead / 0 behind `main`).

### Implemented since the earlier handoff

- **Event Broker:** production `services/event-broker/main.cpp` uses `LocalIpcListener` / `LocalIpcConnection` for accept, authentication, event reads and drain. It no longer calls Unix socket `accept/poll/read` for the network path. Windows MSVC target `reb_windows_event_broker` compiles the production source.
- **Artifact Receiver:** production `services/artifact-receiver/main.cpp` uses the same typed transport for listener, peer/session authentication, stream reads and ACK writes. The POSIX socket path cleanup remains behind `#if !defined(_WIN32)`. Windows MSVC target `reb_windows_artifact_receiver` compiles the production source.
- **Storage API:** `EvidenceGuard` now exposes portable safe inspect/remove/enumerate/no-replace-publish/free-space operations and read/write/exclusive-create modes, with separate POSIX and Win32 backends.
- **Artifact persistence:** `artifact.cpp`, `artifact_store.cpp`, `artifact_stream.cpp` and `artifact_manifest.cpp` use the guarded API and `EvidenceFile` rather than direct POSIX file-descriptor calls.
- **ReadAt parity:** Windows `ReadAt` restores the current file pointer after positional reads, matching POSIX `pread` behavior.
- **Windows test harness:** tests guarded file operations, exclusive create, metadata, enumeration, available space, no-replace publication, safe removal and ReadAt cursor preservation. Added a production `ArtifactReceiver` storage smoke test: receive a complete artifact frame, flush the manifest/blob, reopen the store, recover counts, and reject a duplicate ID without a second manifest append.

### Verification

- Windows workflow [run #51959025225](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025225): **PASS** on Windows Server 2022. It configured CMake, built the IPC foundation, production event broker, artifact storage core and production artifact receiver with MSVC `/W4 /WX /permissive- /sdl`, then passed CTest.
- Workflow run was triggered at `bb9c4bbf9786b1af117643554dc14d4c5d7f6bf5`; the workflow's pinned clang-format step created `80b78d3f3ef49c0c20c19a0597c61923e9c75b82` before configure/build/test. The runner built the formatted working tree, matching the new branch HEAD source content.
- General CI [run #51959025136](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025136) was triggered on the pre-format SHA `bb9c4bb`; its `lint` job failed on formatting violations in files which have since been added to the Windows workflow's formatting set. Do not treat this as a fresh general-CI result for `80b78d3`; a new run is required after this handoff commit.
- Full product parity remains **0% verified**. There is still no live Windows Brave → broker/receiver → evidence → backend → UI E2E run.

### Next tasks

1. Obtain a fresh full CI result on the formatted branch HEAD; diagnose any remaining lint or test failures rather than downgrading compiler checks.
2. Add a named-pipe transport + artifact ACK integration test which exercises client hello, complete artifact frame, server-side `ArtifactReceiver`, ACK response and durable store in one test path. The current storage smoke test is real storage runtime coverage, but not yet service-process E2E.
3. Preserve the stop distinction: current Windows service wrapper maps the native stop event to `SIGTERM`; it does not yet model the POSIX distinction between `SIGUSR1` (stop capture while browser remains) and `SIGTERM` (end session).
4. Continue Rust process-tree/session lifecycle and NTFS workspace/evidence operations, then Windows Brave clients, pinned Brave build, launcher, real E2E, native host and packaging.

**Status rule:** broker and receiver are now Windows-compiled production executables; neither is yet marked runtime-verified as a service.

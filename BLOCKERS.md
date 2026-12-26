# Windows Port Blockers

Every blocker remains open until its acceptance criteria have evidence. Severity: P0 blocks real capture or essential security/lifecycle; P1 blocks essential product parity; P2 blocks distribution or developer workflow; P3 optimization.

## Open blockers

| ID | Severity | Description / root cause | Affected components | Investigation performed | Proposed solution | Status / unblock condition |
|---|---|---|---|---|---|---|
| WIN-B-001 | P0 | No integrated native Windows authenticated IPC path. The POSIX API still exposes integer descriptors, and services/Brave have not yet been moved onto the Windows Named Pipe implementation. | `include/reb/local_ipc.hpp`, `src/transport/local_ipc.cpp`, broker, receiver, Brave clients | Added and passed an isolated Win32 Named Pipe foundation; current-user protected DACL, `PIPE_REJECT_REMOTE_CLIENTS`, SID/PID and hello validation, byte-stream exact I/O. Existing service/client paths remain POSIX-only. | Introduce typed cross-platform connection/listener handles; connect broker, receiver and Brave clients to Windows implementation without changing wire contracts | OPEN — shared abstraction + broker/receiver/Brave integration and native end-to-end tests |
| WIN-B-002 | P0 | Brave's required transport clients only have POSIX implementations; other-platform branches fail closed. | `native_local_ipc_client.cc`, probe and artifact socket clients | Inspected preprocessor guards and fallback branches | Implement Win32 pipe client and integrate the exact producer paths; no stubs | OPEN — MSVC build and live capture |
| WIN-B-003 | P0 | Browser overlay includes unguarded POSIX APIs in runtime paths. | `native_console_session.cc`, `native_console_io.cc`, related overlays | Inspected source includes; full overlay audit pending | Abstract platform-specific file/process/wait APIs; compile every required overlay target | OPEN — full instrumented Brave target build |
| WIN-B-004 | P0 | Broker/receiver stop and drain loops depend on `poll`, Unix signal handlers and wakeup pipes. | `services/stop_signal.hpp`, broker, receiver, recorder | Inspected stop helper and service includes | Windows waitable events + overlapped I/O; preserve deadlines and final accounting | OPEN — stop/drain failure tests |
| WIN-B-005 | P0 | Rust Console process supervision is Unix-specific. | `native_console/process.rs` | Confirmed `std::os::unix`, process groups, `libc::kill`, `/dev/urandom` | cfg-specific Windows Job Object process tree, CSPRNG, protected token file and cancellation | OPEN — process-tree and security tests |
| WIN-B-006 | P0 | No native Windows end-to-end session launcher connects the instrumented browser, services and backend. | `scripts/run-live-session.sh`, live-session scripts, backend | Existing launcher is shell/macOS-centric; detailed control-flow audit pending | Native Windows supervisor with explicit ownership and bounded startup/shutdown state machine | OPEN — E2E capture, crash and stop tests |
| WIN-B-007 | P0 | Windows evidence/workspace persistence security is not implemented. | `workspace_lease.rs`, `durable.rs`, `evidence.rs` | Confirmed Unix implementation and non-Unix fail-closed branches in the lease; safe-clear limitation is documented | NTFS ACL/reparse/hard-link aware writes, lock and atomic replacement | OPEN — adversarial filesystem tests |
| WIN-B-008 | P0 | No native Windows build/CI gate for services, Rust backend, instrumented browser or capture. | Makefiles, scripts, `.github/workflows` | Inspected Make configuration and CI workflow; Windows runner absent | Add layered Windows CI; separate lightweight tests from full Brave checkout build | OPEN — required jobs green, explicit full-build gate |
| WIN-B-009 | P1 | Native Origin Trace host is Swift/AppKit/WKWebView and its build script exits on non-Darwin. | `apps/research-ui/macos/`, `scripts/build-research-app.sh` | Read build guard and app source ownership | Select WebView2/Tauri/C++ host after bridge audit; reuse shared UI and Rust API | OPEN — native workflow parity |
| WIN-B-010 | P2 | Brave bootstrap, GN/toolchain checks, release and distribution scripts assume macOS/Xcode/Apple Silicon. | `browser/config`, `scripts/*brave*`, workflows | Inspected browser guide and build guard; full script inventory pending | Add pinned Windows depot_tools/GN/Ninja/MSVC path, overlay sync and build provenance | OPEN — reproducible instrumented build |
| WIN-B-011 | P1 | Exact Windows toolchain/API floor is not pinned or tested against the current Brave/Chromium revisions. | toolchain, browser build, native APIs | Current repository pins recorded; Windows guide says requirements need confirmation | Reconcile Microsoft/Chromium requirements with pinned source and set supported Windows floor | OPEN — verified source + CI matrix |
| WIN-B-012 | P1 | Rust filesystem/path and process modules outside Native Console may contain additional Unix assumptions. | backend Rust crate | Cargo manifest and known Unix modules inspected; exhaustive `rg`/cfg audit pending | Repository-wide scan for `std::os::unix`, `libc`, signals, HOME and path assumptions | OPEN — audit matrix complete |

## Blocker investigation protocol

For every update, record:
1. Exact file/function and current behavior.
2. Exact Windows limitation (not a generic “POSIX issue”).
3. Replacement API and threat-model implications.
4. Tests for success, failure, limits and cleanup.
5. Native Windows result with compiler/SDK/OS and command.
6. Why the change preserves protocol, evidence and safety semantics.

A blocker is not closed because a platform guard compiles, an executable starts, or a WSL workflow passes.


## Follow-up security gaps discovered during isolated IPC validation

- **WIN-B-013 — P0:** secure token helper assumes its parent session directory is already private. The helper validates the token file itself but does not validate every parent path component/reparse point or create the session directory. Unblock by implementing a secure per-session directory creator/validator and passing a validated directory handle/path into token creation.
- **WIN-B-014 — P0:** no negative test currently proves a foreign-user or remote Named Pipe client is rejected by Windows policy. `PIPE_REJECT_REMOTE_CLIENTS` and SID checks are present in code; add a Windows integration test and record native evidence.
- **WIN-B-015 — P0:** token helpers accept wide paths, while production service options and shared POSIX APIs currently use narrow `std::string` paths. Add an explicit Unicode Windows path boundary before service integration.


## Listener integration follow-up

- **WIN-B-016 — P0:** multi-instance listener is tested but not integrated. Current broker, artifact receiver and recorder still own POSIX descriptors and direct `poll/read/write/accept` loops. Unblock with a typed connection/listener abstraction and service-specific stop/drain integration. Preserve the broker's single-session semantics and receiver/recorder sequential/multi-connection behavior rather than making every service accept unbounded work.
- **WIN-B-017 — P0:** no combined stop-event + overlapped pipe wait API. Implement wait/cancel that can be interrupted by service shutdown while preserving current deadlines and final stream accounting; add cancellation race tests.


## Stop-event implementation status correction

- **WIN-B-017 remains P0 / OPEN:** `reb::windows::StopSignal` now exists and is tested, including `WaitForIoOrStop`, but the named-pipe operations and services do not yet use it. Integrate the stop handle into overlapped connect/read/write cancellation, cancel and reap operations safely, and preserve each service's drain semantics. Add cancellation races and stop-during-active-I/O tests.


## Stop-event / overlapped cancellation status (supersedes earlier WIN-B-017 wording)

- **WIN-B-017 — P0 — PARTIAL, OPEN:** Added optional stop handles to pipe connect/accept/handshake/read/write operations. CancelIoEx plus completion wait/reap is tested for a pending listener accept and blocked authenticated read. Production broker/receiver/recorder still do not pass a stop handle; active-write cancellation, repeated race testing and stream drain/final-record accounting remain unverified. Close only after service integration and stop-during-active-read/write/drain/crash tests pass.


## Status correction — 2026-12-26

The following earlier blockers are no longer accurate as “not implemented”:

- The production Event Broker now uses the typed cross-platform local IPC API and has a native Windows MSVC compile target.
- The production Artifact Receiver now uses the same typed local IPC API and has a native Windows MSVC compile target.
- Artifact manifest/blob/stream storage now uses portable EvidenceGuard/EvidenceFile operations, and a Windows runtime smoke test covers receive, durable flush, reopen and duplicate rejection.
- EvidenceGuard has Windows implementations for safe file inspect/remove/enumerate, no-replace publication and available-volume-space query.

These items are **component-tested / compile-tested**, not end-to-end verified. Keep these blockers open:

1. Combined Named Pipe client → Artifact Receiver → artifact ACK flow has not been run as an integration test.
2. Windows StopSignal's wrapper maps native stop to `SIGTERM` and does not preserve the old `SIGUSR1` capture-stop vs `SIGTERM` session-end distinction.
3. Production service stop/drain behavior has not been verified under concurrent peers, active writes, disconnects, cancellation races or service-control callbacks.
4. Rust Windows process-tree/session management, workspace leases and complete NTFS safe persistence remain incomplete.
5. Native Windows Brave clients/build and actual capture-to-evidence E2E remain unverified.
6. Windows application host, installer and release packaging remain incomplete.

The general CI result that failed lint at SHA `bb9c4bb` predates the formatter commit `80b78d3`; require a fresh full CI result on the formatted HEAD.


## Native Windows Rust backend compile audit — 2026-12-26

The current Windows workflow run [#51975452771](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51975452771) completed CMake configure, MSVC Release build and CTest successfully, then failed the backend command `cargo check --locked --manifest-path apps/origin-trace-backend/Cargo.toml --lib` with **77 compiler errors**. The decoded job log was inspected; this is a broad platform-port gap, not one missing import. Do not paper over it by disabling modules.

### Confirmed error groups from the job log

| Area | Files / symbols observed | Required native Windows replacement |
|---|---|---|
| Live Wasm IPC | `live_wasm/client.rs`, `live_wasm/peer.rs`, `live_wasm.rs`; `std::os::unix`, `UnixStream`, `geteuid`, `uid_t`, socket ownership | Win32 named-pipe transport and current-user peer identity/ACL checks, preserving wire protocol |
| Native Console | `native_console/live.rs`, `native_console/process.rs`, `native_console.rs`; Unix file extensions, `lstat`, `geteuid`, socket type checks, `/dev/urandom`, process groups, mode bits | Named Pipe live transport, secure per-user session directory/token, Job Object process-tree lifecycle |
| Native debugger pause | `native_debugger_pause.rs`, `peer.rs`, `wire.rs`; Unix sockets, uid/mode checks, `getuid`, `uid_t` | Windows named-pipe peer authentication and ACL/reparse-safe temporary session state |
| Recording stream replay | `recording_stream/replay_values.rs`, `replays.rs`, `source.rs`; `OpenOptionsExt`, `O_NOFOLLOW`, `O_NONBLOCK`, `O_CLOEXEC`, `read_exact_at` | Windows file-open/reparse policy and positional-read abstraction with cursor-safe semantics |
| VM replay | `vm_replay.rs`, `vm_replay/launch.rs`; Unix `OsStrExt`, `CommandExt`, process groups, `waitid`, signals, `pid_t`, `OsStr::from_bytes`, POSIX open flags | Platform-neutral path decoding where possible; Windows Job Objects/process handles and Win32 file semantics |
| Native Console process ownership | `process.rs`; `process_group`, `libc::kill`, `/dev/urandom`, `.mode(0o600)` | Job Object with kill-on-close and descendants; CSPRNG; explicit user-only ACL token creation |

### Acceptance order

1. Split the Windows compile blockers into explicit modules and preserve all POSIX behavior behind `cfg(unix)`.
2. Implement Windows equivalents rather than no-op stubs: Named Pipes for IPC, ACL-backed private directories/files, Job Objects for process trees, and positional file reads with stable semantics.
3. Add native Windows tests for authentication, hostile paths/reparse points, process descendants, cancellation and cleanup.
4. Re-run the exact workflow until `cargo check --locked --lib` is green; then run backend tests on Windows. A green check is still not full product parity.

**Status:** WIN-B-018 — P0 — OPEN. The backend crate does not compile for native Windows; 77 errors are confirmed across the modules above. Current source/CI evidence is recorded in PROGRESS.md and AGENT_HANDOFF.md.


## Partial mitigation — 2026-12-26

The following source fixes have landed after the original 77-error Windows check:
- `recording_stream/source.rs`: platform-specific positional reads, using Windows `seek_read` with exact-read semantics.
- `windows_fs.rs`: new handle-based regular-file opener that rejects reparse points and non-disk objects.
- `recording_stream/replay_values.rs`, `recording_stream/replays.rs`, `vm_replay.rs`: Windows code paths now use that opener; POSIX paths retain their existing no-follow/nonblocking flags.
- Positional read regression tests cover cursor preservation and short-file EOF.

**Verification state:** pending. The current workflow for code HEAD `09fb2d9` is [#51978528355](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51978528355). The prior 77-error count belongs to the pre-patch HEAD and must not be repeated as the current count. Fetch the new job log after completion and update the remaining inventory from actual diagnostics.

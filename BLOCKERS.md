# Windows Port Blockers

Every blocker remains open until its acceptance criteria have evidence. Severity: P0 blocks real capture or essential security/lifecycle; P1 blocks essential product parity; P2 blocks distribution or developer workflow; P3 optimization.

## Open blockers

| ID | Severity | Description / root cause | Affected components | Investigation performed | Proposed solution | Status / unblock condition |
|---|---|---|---|---|---|---|
| WIN-B-001 | P0 | No native Windows authenticated IPC. Current API and implementations use POSIX file descriptors and Unix-domain sockets. | `include/reb/local_ipc.hpp`, `src/transport/local_ipc.cpp`, broker, receiver, Brave clients | Read API and transport implementation; confirmed POSIX includes and Unix socket paths | Typed connection/listener abstraction; Windows Named Pipes, current-user DACL, remote rejection, peer SID + session/token auth | OPEN — implementation and native Windows tests |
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

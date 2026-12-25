# Native Windows Port — Master Plan

**Target:** Windows 10/11 x64, native MSVC/Win32 runtime.  
**Upstream specification:** https://github.com/sunghoojung/reverse-engineering-browser  
**Fork:** https://github.com/damian2603/reverse-engineering-browser  
**Working branch:** `windows-port`  
**Baseline:** `3928d9947b1ed11752d992c77c86f64e537eb5ea` (fork and upstream `main`, identical at audit time, 2026-12-26).

## Objective

Port the complete instrumented Brave + Origin Trace product to native Windows while preserving the existing event, artifact, analysis, evidence and safety contracts. A Windows port is not complete when the Rust crate or web UI merely starts: the instrumented Windows Brave process must produce genuine events and artifacts that reach the broker, evidence store, backend and research UI.

## Baseline findings

The fork's `main` and upstream `main` both resolve to the baseline SHA above; GitHub's compare endpoint reports identical histories and trees (0 commits ahead/behind). The fork had only `main` before this port branch was created. The recursive tree contains 3,354 entries / 3,048 files (not truncated).

Existing repository documentation already describes the Windows blockers in `docs/development/windows-linux-build.md`. This port plan expands that guide into executable work items. Source inspection confirms, among other items:

- `src/transport/local_ipc.cpp`, `services/event-broker/main.cpp`, `services/artifact-receiver/main.cpp`, `services/local_resources.hpp`, and `services/stop_signal.hpp` use POSIX descriptors, Unix-domain sockets, `poll`, `/dev/urandom`, Unix permissions and signals.
- `browser/.../native_local_ipc_client.cc`, `native_probe_socket_client.cc`, and `native_artifact_socket_client.cc` implement their active transport only under `BUILDFLAG(IS_POSIX)`; their other-platform branch fails closed or returns failure. Other overlay sources such as `native_console_session.cc` have unguarded POSIX includes.
- `apps/origin-trace-backend/src/native_console/process.rs` unconditionally imports Unix filesystem APIs, uses process groups and POSIX signals, and reads `/dev/urandom`.
- `workspace_lease.rs` has a Unix-only implementation and a fail-closed non-Unix path. Safe evidence clearing also has non-Unix limitations.
- `scripts/build-research-app.sh` explicitly exits on non-Darwin; the native host is Swift/AppKit/WKWebView.
- Existing Make build wiring is POSIX-oriented. Existing CI has Linux/macOS jobs, not native Windows acceptance.
- The project pins Brave `v1.99.57`, Chromium `157.0.8103.79`, V8 `307108153d1e35e6e74528ee55f97b0cd59bf182`. Treat the three tracked pin files as authority.

This is a source-level audit baseline, not a completed line-by-line audit of all 3,048 files and not a Windows build result. See `PROGRESS.md` and `BLOCKERS.md`.

## Architecture and dependency order

```mermaid
flowchart TD
  A[Windows platform primitives] --> B[Authenticated Named Pipe transport]
  B --> C[Event broker and artifact receiver]
  C --> D[Brave browser-process and renderer clients]
  D --> E[Real capture-to-evidence integration]
  A --> F[Rust process, storage and ACL port]
  F --> G[Session supervisor and launcher]
  E --> H[Origin Trace Windows host]
  G --> H
  H --> I[Installer, release pairing and diagnostics]
  I --> J[Final parity and security audit]
```

The dependency order is intentionally capture-first. The native application shell and installer must not mask a broken transport.

## Tasks

Each item has an immutable ID, priority, dependencies, implementation area, tests and acceptance criteria. Status values are `NOT_STARTED`, `IN_PROGRESS`, `BLOCKED`, `IMPLEMENTED`, `TESTED`, `VERIFIED`, `DEFERRED`.

| ID | Priority | Description | Dependencies | Implementation area | Tests / acceptance criteria | Status |
|---|---|---|---|---|---|---|
| WIN-000 | P0 | Preserve baseline and create the dedicated port branch | — | Git refs | `windows-port` points to the exact fork `main` SHA; `main` unchanged | TESTED |
| WIN-010 | P0 | Complete source/platform audit and establish pin/toolchain baseline | WIN-000 | Whole repository, docs, build wiring | Every platform boundary has source references, owner, replacement and test; pins are recorded | IN_PROGRESS |
| WIN-100 | P0 | Implement native authenticated Windows Named Pipe transport primitives | WIN-010 | `platform/windows/` | Protected current-user DACL, remote-client rejection, peer SID + session/token validation, bounded byte-stream I/O and timeout/cancel behavior; native MSVC CI smoke suite passed (additional adversarial ACL/cancellation coverage remains) | TESTED |
| WIN-110 | P0 | Port broker, artifact receiver and recorder service endpoints to the transport abstraction | WIN-100 | `services/`, `src/transport/`, `include/reb/` | Broker and receiver accept only authorized same-user/session peers; protocol framing and bounded queues remain unchanged | NOT_STARTED |
| WIN-120 | P0 | Port Brave browser-process IPC clients and artifact/probe delivery | WIN-100, WIN-110 | Brave overlay browser/common/renderer | MSVC/Chromium build compiles real Windows path; no failure stubs; live event and artifact flow verified | NOT_STARTED |
| WIN-130 | P0 | Port Windows service stop/wake, deadlines and drain behavior | WIN-100, WIN-110 | `services/` | Stop during idle wait, active write, disconnect, peer crash and end-of-stream preserves accounting | NOT_STARTED |
| WIN-140 | P0 | Port Rust session process ownership, cancellation and random/token creation | WIN-010 | backend `native_console/`, platform modules | Child trees are contained and reaped; no Unix imports on Windows; tokens use CSPRNG and user-only ACLs | NOT_STARTED |
| WIN-150 | P0 | Port evidence/workspace leases and safe persistence | WIN-010 | backend `workspace_lease.rs`, `durable.rs`, `evidence.rs` | Atomic saves, ACL validation, safe clear, collision/race/failure tests on NTFS | NOT_STARTED |
| WIN-160 | P0 | Port live session startup/shutdown orchestration | WIN-110, WIN-120, WIN-130, WIN-140 | scripts, backend, launcher | Starts exact paired browser and services; handles partial startup, timeout, cancellation and cleanup | NOT_STARTED |
| WIN-170 | P0 | Demonstrate a real native Windows capture end-to-end | WIN-120, WIN-140, WIN-150, WIN-160 | integration tests | Controlled authorized page produces genuine traffic, JS/Wasm and artifact evidence visible in Origin Trace; no fixtures/mocks | NOT_STARTED |
| WIN-200 | P1 | Replace the Swift/AppKit shell with a supported Windows native host | WIN-140, WIN-150, shared UI audit | `apps/research-ui/`, new Windows host | Full shared UI workflows, native dialogs, settings, close guards, session management and profile isolation work | NOT_STARTED |
| WIN-210 | P1 | Audit and port remaining Windows-only runtime edges | WIN-010 | scripts, tools, services, tests | No platform guard silently disables a required capability; Windows-specific tests cover all retained branches | NOT_STARTED |
| WIN-220 | P1 | Add native Windows CI for helper, service, backend and UI build gates | WIN-100 onward | `.github/workflows/` | Windows runners build/test all feasible surfaces; unavailable full Brave build is explicit, never marked passing | NOT_STARTED |
| WIN-300 | P2 | Port pinned Brave/depot_tools bootstrap, GN/Ninja/MSVC build and overlay sync | WIN-010, upstream pin verification | `browser/`, `scripts/` | Exact pins reproduce; overlay/patch application and instrumented targets compile under the supported VS/SDK | NOT_STARTED |
| WIN-310 | P2 | Add paired Windows packaging, install, upgrade, uninstall and diagnostics | WIN-170, WIN-200, WIN-300 | release scripts/workflows | Clean Windows install launches the matched browser; checksums/provenance and privacy-safe logs exist | NOT_STARTED |
| WIN-400 | P0 | Final feature, security, compatibility and clean-install audit | All required tasks | all | Every parity claim has source, build, test and runtime evidence; final report is complete | NOT_STARTED |

## Feature parity policy

The current Windows parity baseline is **MISSING** for the integrated product. Reusable shared code is not Windows runtime parity. See `WINDOWS_PARITY.md` for feature-level statuses and proof requirements.

- `IMPLEMENTED`: Windows-specific implementation exists, but is not yet validated.
- `TESTED`: relevant automated tests pass on a native Windows runner.
- `VERIFIED`: an end-to-end Windows runtime path proves the behavior, including the safety and failure cases relevant to that feature.
- No feature is verified merely because the Rust crate compiles or the UI loads.

## Security invariants

The port must retain the current `SAFETY.md` policy and repository architecture:

- No LAN listener. Use local-only named pipes and reject remote pipe clients.
- Pipe and file ACLs grant access only to the intended current user (and explicitly justified service principals); do not broaden to `Everyone` or `Authenticated Users`.
- Authenticate the existing versioned hello (magic, version, size, session ID, 32-byte token, zeroed reserved bytes), validate peer identity and session ownership, and compare token material in constant time.
- Bound frames, queues, memory, I/O timeouts, retries and drain periods. Account for drops/gaps; never lose events silently.
- Keep secrets out of command lines and logs. Secure token files and temporary directories with Windows ACLs.
- Use failure-closed behavior on malformed messages, unauthorized peers, ACL errors and partial startup.

## Risks and open questions

1. **Chromium compatibility:** the pinned Brave/Chromium/V8 revisions and the Windows toolchain requirements must be checked together. Do not build today's moving Brave tip.
2. **IPC semantics:** named pipes are byte streams for the existing protocol. Preserve framing and backpressure; do not silently switch to message mode or rely on message boundaries.
3. **Process ownership:** job objects, nested Chromium processes, breakaway behavior and shutdown ordering need real Windows tests.
4. **Filesystem security:** Windows ACL inheritance, reparse points, hard links and atomic replacement differ from POSIX. Reimplement the security contract, not the syscall sequence.
5. **Application host:** evaluate WebView2/Tauri/native C++ against actual shared UI/native bridge needs before choosing.
6. **Build scale:** the existing Brave guide reports at least 150 GiB free and recommends 200–250 GiB; confirm current requirements for the pinned revision before provisioning.

## Acceptance criteria

The project is done only when `WINDOWS_PARITY.md` contains verified evidence for all required features, a clean native installation works on the stated Windows floor, real instrumented Brave capture reaches Origin Trace, security checks pass, and `WINDOWS_PORT_REPORT.md` documents the final state and limitations.


## WIN-100 validation update — 2026-12-26

The isolated Windows IPC foundation is now tested through MSVC CMake/CTest for: authenticated Named Pipe stream transport, partial reads, a multi-instance listener with three sequential clients, current-user protected token-file creation/loading, BCrypt RNG, fail-closed malformed token handling. Native Windows CI passed on commit `f7cb75a29292dd8c7702f18fa79cee9ffe3536ff` (https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864045307). WIN-100 remains `TESTED`, not `VERIFIED`: it is not integrated into services or the instrumented Brave. Parent directory ACL verification, adversarial foreign/remote client tests, stop/cancel races, and service integration remain open.


## WIN-100 stop-event validation update — 2026-12-26

Added `reb::windows::StopSignal`, a manual-reset Win32 event that maps console control notifications to stop, and provides `WaitForIoOrStop` / `WaitForStop`. MSVC Release build and CTest 1/1 passed on Windows Server 2022 in run https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864595827 (commit `2391ac1d999a927ac65e7240e7bb45791b789b94`). This is a tested primitive only: no service consumes it yet, and Named Pipe overlapped operations do not yet accept its handle as a cancellation source.


## WIN-100 cancellation validation update — 2026-12-26 (supersedes earlier stop-I/O note)

The Windows pipe API now accepts an optional stop-event handle in client connect, server accept, handshake read, partial/exact reads, writes and the authenticated client helper. Overlapped operations wait on both stop and completion handles (stop has priority); cancellation calls CancelIoEx, waits for completion and reaps the OVERLAPPED result before local storage is released. WaitNamedPipeW is polled in bounded slices so client connect can observe stop.

MSVC Release build and CTest 1/1 passed in [run #18](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51865299727), commit 21b89736fa597066a648fef6befabd695719c1b8. Tests exercise stopping a pending server accept and cancelling an active authenticated pipe read. This is still a primitive: services do not yet wire their stop source into these APIs, and active-write cancellation and shutdown/drain accounting need further tests.

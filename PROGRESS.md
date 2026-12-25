# Windows Port Progress

**Last updated:** 2026-12-26  
**Branch:** `windows-port`  
**Baseline / branch point:** `3928d9947b1ed11752d992c77c86f64e537eb5ea`  
**Upstream:** `sunghoojung/reverse-engineering-browser`

## Current status

- **Current phase:** Phase 0 — baseline and source audit; initial design/port foundations next.
- **Current task:** WIN-010 — finish the platform audit; WIN-100 is the first implementation target.
- **Overall verified Windows parity:** 0% (no Windows runtime feature has been ported and verified yet).
- **Last completed milestone:** created `windows-port` from the exact `main` baseline after confirming the fork and upstream were identical.
- **Current blockers:** POSIX-only service transport, browser client stubs/unguarded POSIX sources, Unix-only backend process and storage code, macOS-only application host, no Windows CI or packaging.

## Completed

- Confirmed fork and upstream `main` both resolve to `3928d9947b1ed11752d992c77c86f64e537eb5ea`.
- GitHub compare reports `status=identical`, `ahead_by=0`, `behind_by=0`, `total_commits=0`.
- Enumerated the complete non-truncated Git tree: 3,354 entries, 3,048 files.
- Read `AGENTS.md`, `README.md`, `SAFETY.md`, `CONTRIBUTING.md`, `Makefile`, `docs/README.md`, `docs/development/windows-linux-build.md`, `browser/README.md`, backend Cargo metadata, selected architecture/protocol material and platform-dependent source files.
- Recorded Brave/Chromium/V8 pins: `v1.99.57`, `157.0.8103.79`, `307108153d1e35e6e74528ee55f97b0cd59bf182`.
- Created branch `windows-port` based on `main`; no commits have been rewritten and `main` has not been changed.

## In progress

- Complete the platform-specific source inventory across Rust, C++, Brave overlays, scripts, tests and CI.
- Define and implement the first Windows IPC primitive: same-user named-pipe endpoint, authenticated hello, bounded exact I/O and failure/timeout behavior.
- Keep the implementation behind Windows-specific files until the shared transport boundary is ready; preserve the POSIX implementation.

## Next tasks

1. Finish the P0 audit matrix and trace every producer/server/client in the event and artifact paths.
2. Implement WIN-100 as a standalone MSVC/CTest-verifiable Windows transport component with explicit user SID ACL and remote-client rejection.
3. Add a Windows CI job for that isolated component; do not mark the existing full product as Windows-buildable.
4. Integrate the transport with the event broker and artifact receiver.
5. Port the Brave browser-process clients and remove the current non-POSIX failure/no-op branches from required capture paths.
6. Port Rust process supervision, safe storage and workspace leases.
7. Prove an end-to-end session before beginning native host/package parity.

## Build and test results

| Command / check | Environment | Result | Notes |
|---|---|---|---|
| GitHub fork/upstream commit comparison | GitHub API | PASS | Exact same commit and tree |
| Recursive tree enumeration | GitHub API | PASS | 3,354 entries, not truncated |
| Windows MSVC build | Not run | NOT RUN | No native Windows runner was executed in this session |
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
- The native IPC API currently exposes POSIX integer file descriptors; the Windows transport needs an explicit handle/connection abstraction rather than truncating Win32 `HANDLE` values into `int`.
- The current service signal/wakeup pipe and `poll` behavior must be replaced with Windows waitable events/overlapped I/O while preserving stop/drain semantics.
- The remote GitHub API view cannot reveal an unpushed local working tree. The local `git status` and local dirty-diff state still need to be recorded by the next agent running in the user's checkout.

## Next agent handoff

Read `AGENTS.md`, this file, `WINDOWS_PARITY.md`, `BLOCKERS.md`, `WINDOWS_ARCHITECTURE.md` and `AGENT_HANDOFF.md` first. The exact starting point and commands are in `AGENT_HANDOFF.md`. Do not repeat the baseline SHA/tree comparison unless the branch moved.

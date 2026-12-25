# Windows Port Changelog

## 2026-12-26 — Baseline audit and migration branch

- Confirmed fork `main` and upstream `main` are identical at `3928d9947b1ed11752d992c77c86f64e537eb5ea`; no fork-only commits were present at the audit baseline.
- Created dedicated `windows-port` branch from `main`; original `main` was not modified.
- Enumerated the non-truncated repository tree (3,354 entries, 3,048 files).
- Read the repository operating contract, safety policy, contributor/build guides, project documentation index, Windows/WSL guide, Brave integration guide, Cargo manifest, pins, Make configuration, CI workflow and representative IPC, broker, receiver, browser-client and Rust platform sources.
- Recorded initial P0 blockers and proposed a Named Pipe transport design that preserves the existing 64-byte hello and versioned event/artifact contracts.
- No Windows runtime feature has been implemented, built or verified yet. This entry is an audit/documentation milestone, not a product feature milestone.

## 2026-12-26 — First native Windows IPC component

- Added `platform/windows/local_ipc.hpp/.cpp`: protected current-user DACL, local-only Named Pipe, byte-stream mode, overlapped bounded exact I/O, timeout/cancellation, peer SID/PID checks and existing 64-byte session/token hello.
- Added CMake/CTest with MSVC warnings-as-errors and Windows Server 2022 Actions workflow.
- First run built successfully but exposed Win32 1368; corrected the sequencing (read hello before impersonation). The subsequent Windows CI run passed configuration, Release build and CTest 1/1.
- This is an isolated tested transport foundation. Broker, artifact receiver, Brave clients, Rust lifecycle, native app, full-browser build and end-to-end capture remain unported/unverified.

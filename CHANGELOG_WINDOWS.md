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


## 2026-12-26 — Secure session token files

- Added Windows equivalents for `LoadLocalIpcToken` / `LoadOrCreateLocalIpcToken` using `BCryptGenRandom` and strict hex decoding.
- Token files are created with a protected owner-only DACL and checked for expected owner SID, a single non-inheriting allow ACE, regular-file attributes, no reparse point and exactly one hard link. Existing malformed files fail closed and are never silently overwritten. Caller must supply a private parent session directory.
- Windows CI run [#7](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51863539932) passed MSVC Release build and CTest 1/1, including token create/load/reuse and corrupt-file tests.


## 2026-12-26 — Multi-instance listener and partial reads

- Added `NamedPipeListener`, which retains the pipe name and provisions a new server instance after each accept.
- Added `ReadSome` for byte-stream consumers that need partial reads.
- Added a test covering three authenticated client connections through one listener and fragmented data reads.
- Corrected the pipe instance limit to `PIPE_UNLIMITED_INSTANCES`; Windows CI run https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864045307 passed MSVC Release build and CTest 1/1.
- Production services still use POSIX transport APIs; this is not yet service-level parity.


## 2026-12-26 — Native Windows stop event

- Added `reb::windows::StopSignal`: manual-reset event, console-control handler, explicit programmatic stop request and combined wait for I/O or stop.
- Stop has priority when both stop and I/O events are signaled. Added unit coverage for timeout, I/O-ready and cross-thread stop request.
- Windows CI run https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864595827 passed MSVC Release build and CTest 1/1.
- Stop-event integration with services and overlapped Named Pipe cancellation remains open.


## 2026-12-26 — Stop-aware overlapped pipe I/O

- Added optional stop-event parameters to pipe client connect, server accept, handshake authentication, partial/exact read, exact write, listener accept and authenticated connect helper.
- Overlapped I/O now calls CancelIoEx on stop/timeout, waits for completion and reaps the operation result before releasing storage; client pipe discovery checks stop between bounded waits.
- Added Windows tests for stopping a pending server accept and cancelling an active read on an authenticated pipe.
- Windows CI [run #18](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51865299727) passed MSVC Release build and CTest 1/1.
- Production services still do not consume the stop event; service drain and final event/artifact accounting remain open.


## 2026-12-26 — Event broker and artifact receiver use typed local IPC

- Ported the production Event Broker accept/auth/read/drain path to `LocalIpcListener` and `LocalIpcConnection`; retained bounded drain and explicit authentication-rejection accounting.
- Added a native MSVC compile target for the production broker.
- Ported the production Artifact Receiver listener, authenticated hello, stream reads, ACK writes and stop-aware reconnect/drain path to the same transport.
- Added a native MSVC compile target for the production receiver.
- Both production service executables compile with `/W4 /WX /permissive- /sdl` on Windows Server 2022 in [workflow #51959025225](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025225).

## 2026-12-26 — Portable artifact storage and Windows receiver smoke test

- Added POSIX and Win32 EvidenceGuard operations for inspect, remove, enumerate, exclusive create, no-replace publication and available-volume-space queries.
- Migrated artifact temp files, blob publication, manifest recovery/append, streams and cleanup to EvidenceGuard/EvidenceFile abstractions.
- Made Win32 positional reads preserve the file pointer, matching POSIX `pread`.
- Expanded Windows CTest coverage for private file operations, no-overwrite publication, safe removal and cursor preservation.
- Added a production ArtifactReceiver storage smoke test for complete frame receipt, blob/manifest persistence, full sync, store reopen and duplicate-ID rejection.
- [Windows workflow #51959025225](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025225) passed MSVC build and CTest on Windows Server 2022.

**Still open:** running the actual receiver as a service and proving Named Pipe client → receiver → ACK; reason-aware stop semantics; Rust lifecycle; Brave clients/build; complete Windows capture E2E; host and packaging.

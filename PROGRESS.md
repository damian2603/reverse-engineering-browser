# Windows Port Progress

**Last updated:** 2026-12-26 17:42 CET  
**Branch:** `windows-port`  
**Last code HEAD audited:** `09fb2d955952e63d9826adb08c3d3c11b79d0a5c`  
**Latest documentation commits:** `fc572ade81e79c21c207079fa807a9febdef2ad5` (progress), `48a74acd441abd46837c8ebbdad9276dd3b3ec56` (handoff), `6f82fa9c9dae722e8ac455721e863336a63b980b` (blocker inventory)  
**Baseline / branch point:** `3928d9947b1ed11752d992c77c86f64e537eb5ea`  
**Branch distance:** 111 commits ahead / 0 behind `main` (GitHub compare).  
**Upstream:** https://github.com/sunghoojung/reverse-engineering-browser

## Current status

- **Current phase:** Phase 3 — cross-platform service/storage integration and backend Windows bring-up.
- **Current task:** WIN-RUST-010 — make the backend crate compile for native Windows without hiding or disabling Native Console functionality; then port process/session lifecycle to Win32.
- **Overall verified product parity:** 0% end-to-end verified. This is intentionally distinct from the substantial component work below.
- **Latest Windows workflow for current code:** [#51978528355](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51978528355) on code HEAD `09fb2d9`: IN PROGRESS at last check (Rust toolchain setup). Previous completed baseline run #51975452771 passed CMake configure, MSVC Release build and CTest, then failed Rust backend check.
- **Latest CI issue:** Native Console C++ transport has been added and is being compiled, but the workflow's Rust backend check now exposes remaining Unix-only backend modules. The decoded job log was retrieved. `cargo check` fails with 77 errors spanning live_wasm, native_console, native_debugger_pause, recording_stream replay and vm_replay. The exact error groups and Windows replacement requirements are recorded in `BLOCKERS.md` (WIN-B-018).
- **Important stale-doc correction:** the previous handoff and earlier sections in this file are historical snapshots, not current HEAD. In particular, they predate service/storage integration and the later backend/Native Console work.

## Completed and evidenced

### Windows transport, security and service/storage integration

- Win32 Named Pipe transport with RAII `HANDLE` ownership, byte-stream semantics, user-protected DACL, remote-client rejection, SID/PID and hello validation, overlapped I/O, bounded timeout and cancellation.
- Secure local IPC token generation/loading using Windows CSPRNG and protected token-file ACL checks.
- Multi-instance Named Pipe listener and chunked stream reads.
- Native Windows stop event and stop-aware overlapped connect/accept/read cancellation.
- Typed `LocalIpcListener` / `LocalIpcConnection` used by production Event Broker and Artifact Receiver sources.
- Windows MSVC compile targets for production Event Broker and Artifact Receiver.
- EvidenceGuard/EvidenceFile Windows storage backend and portable artifact storage changes.
- Windows tests cover guarded file operations, exclusive create, metadata, enumeration, free-space query, no-replace publication, safe removal and ReadAt cursor preservation.
- ArtifactReceiver storage smoke test covers receive, durable flush, reopen, count recovery and duplicate rejection.
- Previous Windows workflow [#51959025225](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025225) passed its MSVC build and CTest suite for broker, artifact storage core and receiver. This is compile/component evidence, not service E2E.

### Rust backend work already present in branch

Recent commits include:
- secure JS index/replay directories;
- graph-layout worker containment and stdio;
- worker memory telemetry/refusal path;
- live browser control connected to session events;
- additional capture, VM replay/state, session-completeness and filesystem changes.

These changes are present in source but are not yet a passing native Windows backend build. Do not label them Windows-tested until the Windows Rust check and relevant tests pass.

### Native Console C++ helper

- Windows branch in `apps/native-console/main.cpp` uses standard input/output Win32 handles and the Named Pipe listener/client API instead of Unix sockets for the Windows path.
- Current HEAD includes fixes for transport namespace/overload exposure and platform guards.
- The latest Windows job builds the C++ targets and passes CTest, but Rust still fails later in the same job. Native Console helper behavior is not yet verified end-to-end with a Rust-owned Windows session.

## Current blockers / exact next sequence

1. **WIN-RUST-010 — port the backend platform layer in vertical slices.** The current log confirms 77 errors across five areas. Start with a shared secure Windows filesystem/IPC/process abstraction, then migrate live_wasm, debugger pause, Native Console, recording replay and VM replay in dependency order. Do not try to silence all errors with broad cfg gates.
2. **WIN-CONSOLE-020 — port Native Console Rust process/session boundary.** Replace Unix process groups with Windows Job Objects (kill-on-close, descendants contained); replace `/dev/urandom` with `getrandom`/Windows CSPRNG; replace `PermissionsExt`/mode bits with an explicit user-only NTFS ACL strategy; use Named Pipe endpoint names rather than filesystem socket paths; create and validate a private session directory; preserve cancellation, child ownership and cleanup semantics.
3. **WIN-LEASE-030 — workspace lease and evidence filesystem.** Finish Windows ACL/reparse/hardlink-aware lease creation, exclusive ownership, atomic replace and safe cleanup; add adversarial native Windows tests.
4. **WIN-IPC-040 — integrated service runtime.** Add a real Named Pipe client → Artifact Receiver → ACK test, plus Event Broker service runtime tests and stop/drain/final-record accounting. Preserve capture-stop vs session-end reason semantics (do not map every stop to SIGTERM).
5. **WIN-BRAVE-050 — port Brave local IPC, probe and artifact clients.** Remove POSIX-only failure stubs and build all required overlay targets with the pinned Chromium/Brave toolchain.
6. **WIN-E2E-060 — instrumented Brave capture.** Build pinned Brave on Windows and prove browser event → broker/receiver → evidence → backend/UI.
7. **WIN-HOST-070 — native host and packaging.** Select and implement the Windows host, launcher, installer, upgrade/uninstall and provenance flow.

## Latest test matrix

| Check | Latest evidence | Status |
|---|---|---|
| Named Pipe / token / stop primitives | Earlier native Windows CI runs | PASS (component) |
| EvidenceGuard and artifact storage | Native Windows CTest/storage smoke test | PASS (component) |
| Production Event Broker / Artifact Receiver C++ | MSVC targets in Windows workflow | PASS (compile) |
| Current C++ build + CTest | [#51975452771](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51975452771) | PASS |
| Current Rust backend `cargo check --locked --lib` | [#51975452771](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51975452771) | FAIL |
| Native Console Rust process/session | Unix-only implementation remains | NOT PORTED |
| Full Brave overlay build | Not run | NOT RUN |
| Native Windows capture E2E | Not run | NOT RUN |
| Native Windows host/installer | Not implemented | NOT RUN |

## Rules for progress accounting

- **IMPLEMENTED** means source exists; it does not mean it compiles.
- **COMPILED** means the exact native Windows target compiled.
- **TESTED** means the relevant native Windows test ran and passed.
- **VERIFIED** means the real supported runtime path works, including failure/security behavior.
- Do not use changed-file count, commit count or LOC as project completion percentage.
- Overall product parity stays 0% verified until real instrumented Windows Brave capture reaches the evidence store and backend.
- Before any local checkout edits, run `git status --short --branch`; never reset/clean or overwrite user changes.

## Session continuity

Read these files first:
1. `AGENTS.md`
2. `PROGRESS.md` (this file)
3. `PORTING_PLAN.md`
4. `WINDOWS_PARITY.md`
5. `WINDOWS_ARCHITECTURE.md`
6. `BLOCKERS.md`
7. `DECISIONS.md`
8. `TESTING_WINDOWS.md`
9. `AGENT_HANDOFF.md`

The latest authoritative source state is the branch HEAD above, not old SHAs quoted in historical handoff sections.


## Incremental Rust portability patch — 2026-12-26

Code commits after the original 77-error audit:
- `4f2ba7a`: added Windows `FileExt::seek_read` positional-read loop for recording chunks; preserves the shared file cursor and handles short reads / Interrupted.
- `6ee414e`, `b7548e9`: added tests for cursor preservation and UnexpectedEof.
- `d09d90f`: added `windows_fs::open_regular_file`, using `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)`, disk-file type and attribute validation.
- `7a2f8dd`, `eca8f59`, `91312f7`: replay values and replay metadata now use the Windows reparse-safe open helper; Unix retains O_NOFOLLOW/O_NONBLOCK/O_CLOEXEC.
- `09fb2d9`: VM replay report/state file reads now use the same Windows helper; Unix behavior retained.

These are source-level changes only until the current Windows workflow completes. Do not claim a reduced compiler-error count until the new cargo-check log is available. Remaining major port work: live_wasm Named Pipe transport, native debugger pause IPC, Native Console Rust process/session (Job Objects, ACL/token, Named Pipes), and VM replay launcher/process supervision.

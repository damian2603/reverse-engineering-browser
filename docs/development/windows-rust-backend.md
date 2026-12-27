# Windows native port: Origin Trace Rust backend

This document tracks the native Windows (`x86_64-pc-windows-msvc`) port of
`apps/origin-trace-backend`, developed on branch `windows-port-gemini`
(branched from `windows-port-jaga` commit `e88a92c7`) and merged into
`windows-port-jaga` via PR #2 on 2026-12-27. Windows Rust backend CI was
green before the merge: run 52038349041, head `e99e211c`, 1713 passed,
0 failed. It complements
[windows-linux-build.md](windows-linux-build.md), which owns the C++ core,
named-pipe IPC, evidence guard, and overall Windows port status.

> **Validation honesty:** No local compilation, tests, or tool installation were
> run on the authoring workstation (per user instruction, all validation runs
> through GitHub Actions, and Visual Studio 2022 on that host lacked the C++
> Desktop workload / Windows SDK `.lib` files). See [Validation status](#validation-status).

## Dependencies and build changes

### `Cargo.toml` / `Cargo.lock`

- Moved `libc = "0.2"` from unconditional `[dependencies]` into
  `[target.'cfg(unix)'.dependencies]`.
- Added `windows-sys = "0.61"` (already resolved at `0.61.2` in `Cargo.lock`,
  only depending on `windows-link`) under `[target.'cfg(windows)'.dependencies]`
  with the minimal required Win32 feature set:
  - `Win32_Foundation`: `CloseHandle`, `LocalFree`, `FILETIME`, `HANDLE`,
    `ERROR_*`, `GENERIC_*`.
  - `Win32_Security`: SID/ACL/DACL inspection and creation
    (`GetTokenInformation`, `InitializeAcl`, `AddAccessAllowedAce`, `GetAce`,
    `IsWellKnownSid`, `EqualSid`).
  - `Win32_Security_Authorization`: `GetSecurityInfo`, `SetNamedSecurityInfoW`.
  - `Win32_Security_Cryptography`: `BCryptGenRandom`.
  - `Win32_Storage_FileSystem`: `CreateFileW` (`FILE_FLAG_OPEN_REPARSE_POINT`,
    `FILE_FLAG_BACKUP_SEMANTICS`), `CreateDirectoryW`, `LockFileEx`,
    `UnlockFileEx`, `GetFileInformationByHandle`, `MoveFileExW`, `WriteFile`.
  - `Win32_System_Console`: `GetStdHandle` / `STD_OUTPUT_HANDLE` for
    allocation-free OOM refusal reporting in `js_worker_alloc.rs`.
  - `Win32_System_IO`: `OVERLAPPED` for byte-range locks.
  - `Win32_System_JobObjects`: `CreateJobObjectW`, `SetInformationJobObject`,
    `AssignProcessToJobObject`, `TerminateJobObject` for descendant-tree cleanup.
  - `Win32_System_Memory`: `CreateFileMappingW`, `MapViewOfFile`,
    `UnmapViewOfFile` for `vm_state/column.rs`.
  - `Win32_System_SystemInformation`: `GlobalMemoryStatusEx` for worker memory
    ceiling calculation.
  - `Win32_System_SystemServices`: `ACCESS_ALLOWED_ACE_TYPE`,
    `SECURITY_DESCRIPTOR_REVISION`.
    - `Win32_System_Threading`: `OpenProcess`, `OpenProcessToken`,
    `GetProcessTimes`, `GetExitCodeProcess`, `OpenEventW`, `SetEvent`,
    `TerminateProcess`.

`windows-sys` was chosen over the higher-level `windows` crate because it is
already present in `Cargo.lock` with zero extra transitive dependencies and
keeps Win32 FFI explicit inside `src/windows_platform.rs`.

### `build.rs` (Triskel C++23 bridge on MSVC)

- `cc::Build::std("c++23")` emits `-std:c++23` on MSVC, which VS 2022 `cl.exe`
  rejects before MSVC 19.50. On MSVC targets (`is_like_msvc()`), `build.rs`
  selects `c++latest` and adds `/EHsc` and `/utf-8`. GCC/Clang remain on strict
  `c++23`.
- Replaced GCC/Clang-only `-isystem` flags with `/external:W0 /external:I` on
  MSVC.

## What works natively on Windows

All Win32 security primitives live in the shared `#[cfg(windows)]` module
`src/windows_platform.rs`, intentionally aligned with
`include/reb/evidence_guard.hpp` and `src/transport/local_ipc.cpp`:

| Area | File(s) | Windows implementation |
| --- | --- | --- |
| User SID, protected DACL & ACE validation | `src/windows_platform.rs` | Protected DACL granting `GENERIC_ALL` only to current user (`UserOnlySecurity`, `set_private_security`, `create_dir_all_private`, `create_new_private_file`). Existing handles are validated for owner and no untrusted write (or content when strict) ACEs, allowing `SYSTEM` and `Administrators` as trusted principals matching `evidence_guard.hpp`. |
| Reparse-point refusal & safe names | `src/windows_platform.rs`, `src/recording_stream/replay_values.rs`, `src/recording_stream/replays.rs`, `src/vm_replay.rs` | `open_regular_file` (`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileType == FILE_TYPE_DISK` + non-dir/non-reparse), `is_private_directory`, `is_private_file`, `same_file`, `handle_info`, and `is_safe_entry_name` mirroring `WindowsSafeName`. Adapted from `windows-port` (`d09d90fa`, `7a2f8dd`, `eca8f59`, `91312f7`, `09fb2d9`) directly into `src/windows_platform.rs` instead of adding a parallel `src/windows_fs.rs`. |
| CSPRNG | `src/windows_platform.rs`, `src/native_console.rs`, `src/native_console/process.rs`, `src/owned_vm_debugger.rs`, `src/wasm_run/store.rs` | `BCryptGenRandom(..., BCRYPT_USE_SYSTEM_PREFERRED_RNG)` replaces `/dev/urandom`. |
| Cooperative workspace saves | `src/workspace_lease.rs` | Full `windows::Lease`: validates entry name and reserved suffix/prefix (case-folded `.reb-workspace-lock-v1`, `.reb-workspace-`), checks parent directory (non-reparse, owner, DACL), creates/opens sidecar without following reparse points, enforces 1 link + 0 bytes + strict DACL, takes exclusive non-blocking `LockFileEx` (409 conflict on `ERROR_LOCK_VIOLATION`), re-verifies file identity after locking, reads bounded content, writes via unique `.reb-workspace-<pid>-<seq>.tmp` with `CREATE_NEW` + user-only DACL + `sync_all`, and atomically replaces via `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)`. |
| Child process tree cleanup | `src/native_console/process.rs`, `src/worker.rs` | Windows **Job Objects** with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. `stop()` and `Drop` call `TerminateJobObject`, close the job handle, and `stop()` also calls `child.start_kill()` + `child.wait().await`. |
| Capture lifecycle probes | `src/capture.rs`, `src/session_completeness/files.rs` | `start_time(pid)` via `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetProcessTimes` + `GetExitCodeProcess == STILL_ACTIVE`. `read_regular` and `writer_holds` / `writer_active` use `open_regular_file` + `is_private_file` + `same_file` + non-blocking shared `LockFileEx`, returning contention on `ERROR_LOCK_VIOLATION` (adapted from `windows-port` `1b102288`). `is_socket` returns `false` because named pipes leave no socket file in the session folder. |
| Capture-stop signaling | `src/capture.rs`, `src/windows_platform.rs` | Opens and signals the named event `Local\reb-capture-stop-<fnv1a64(canonical_socket)>` (see contract below). Fails closed if the event does not exist or cannot be opened/set. |
| Metadata package export | `src/evidence/windows_frozen.rs`, `src/evidence_package/export.rs` | `evidence::frozen` on Windows mirrors the Unix stopped-store reads: the configured root resolves a symlink or junction once, entries below it open without following reparse points and stay pinned by handle, the guard must be single-link, this user's, strict-DACL and carry the marker, and its non-blocking shared `LockFileEx` lease is held from before the first source read until the finished package bytes are verified, so a live broker or a running clear is a 409 conflict, never a wait, while concurrent exports coexist. Files and directories refuse untrusted write access (read access for others stays allowed, as on Unix); a non-cooperating change is caught by the pinned stamp (volume, file index, size, NTFS change time), the entry-identity recheck and a second hashing pass over the consumed lines. The export itself is the shared `stored_export`, so the canonical package bytes match Unix; a wider guard DACL, a missing guard and a missing blob refuse the whole export (503) with nothing of the source in the answer. `validate_handle_security` also treats OWNER RIGHTS as the C++ guard does (it applies to the validated owner; temp folders carry such an ACE by default). |
| Evidence & recording clear | `src/evidence/windows_clear.rs`, `src/recording_clear/windows_clear.rs` | `evidence::clear_stores` mirrors `frozen.rs` / `evidence_guard.hpp`: the configured root resolves a symlink or junction once, entries below it open without following reparse points and stay pinned by handle, the guard must be single-link, this user's, strict-DACL and carry the marker, and its exclusive `LockFileEx` lock is held across all truncations (a live broker is a 409 conflict, never a wait). Every store is acquired and verified before the first truncation; sidecars truncate before the event store. `recording_clear::clear` surveys the whole folder first (strict DACL, single link, no reparse points, no read-only files, delete-access opens so a file held without delete sharing refuses before anything goes), holds the `recorder.lock` range lock, then deletes through the pinned handles with POSIX disposition semantics, lock file last, so an interrupted clear can be run again to finish. Negative Windows tests cover held guard/recorder locks, reparse points (symlink and junction), hard links, wider DACLs, a wrong guard marker and an open chunk file. |
| Private durable writes & endpoint locks | `src/durable.rs`, `src/endpoint.rs`, `src/live_browser.rs`, `src/index_db/temporary.rs`, `src/js_invocation_sites/store.rs`, `src/recording_stream/index/store.rs` | `FILE_FLAG_OPEN_REPARSE_POINT`, protected user-only DACLs, `LockFileEx`/`UnlockFileEx`, `GetFileInformationByHandle` identity checks, `is_private_directory`/`is_private_file`/`same_file` verification on temp index ownership and `in_use` probing (adapted from `windows-port` `39259dad`), and skipping directory `sync_all()` on Windows (NTFS metadata journaling + file `FlushFileBuffers` covers durability, and Windows rejects `FlushFileBuffers` on directory handles). Note: `js_invocation_sites/store.rs` and `recording_stream/index/store.rs` already use `create_dir_all_private` (stronger than post-creation `secure_directory` in `18a72745`). |
| Positioned reads | `src/recording_stream/source.rs` | `read_exact_at` loops over `std::os::windows::fs::FileExt::seek_read` with `checked_add` offset-overflow guard and `positional_read_tests` (adapted from `windows-port` `4f2ba7a5`, `6ee414e6`, `b7548e9`). |
| Memory-mapped state columns | `src/vm_state/column.rs` | `CreateFileMappingW` + `MapViewOfFile` + `UnmapViewOfFile` + `CloseHandle`. |
| Replay folder reads & locking | `src/vm_replay.rs`, `src/vm_replay/machines.rs`, `src/vm_replay/session.rs` | `open_regular_file`, verifying `is_private_directory` on existing replay folders (`create_dir_all_private` only when missing) and `is_private_file` on lock files instead of overwriting pre-existing DACLs (adapted from `windows-port` `09fb2d9`, `18a72745`). |
| Worker memory ceiling & OOM exit | `src/js_worker_alloc.rs` | `GlobalMemoryStatusEx` for physical RAM; `WriteFile(STD_OUTPUT_HANDLE)` + `TerminateProcess(GetCurrentProcess(), 75)` for allocation-free OOM refusal reporting without running `DllMain`/`atexit` handlers (updated per `windows-port` `aeb9a38c`). |

## What fails closed on Windows

No Windows path silently bypasses a security check. The following return
explicit errors or `unsupported` states until their platform equivalents are
implemented and aligned with the C++ services:

| Surface | Behavior on Windows | Reason |
| --- | --- | --- |
| `js_worker_alloc::contain` (`src/js_worker_alloc.rs`) | Verifies the worker token is the `reb.js-worker.v1` AppContainer with zero capabilities; refuses otherwise | Sandbox slice 1 (design: `windows-js-worker-sandbox.md`): `windows_platform::spawn_contained_worker` creates/derives the profile, grants the profile SID RX on the exe file (verified, idempotent), spawns via `CreateProcessW` + `STARTUPINFOEX` (zero capabilities, 3-pipe handle list, child-process policy restricted, profile-folder environment (`LOCALAPPDATA`/`TEMP`/`TMP`/`SystemRoot` only), suspended) and assigns a fail-closed Job Object (kill-on-close, 1 active process, UI restrictions, optional memory/CPU backstops) before resume. `contain()` on Windows is token verification (`TokenIsAppContainer`, 0 capabilities, profile SID), so an uncontained worker still refuses (70/74 → HTTP 503). **Not yet wired into `worker::run`**, so production classify/format/graph workers still refuse on Windows and the 94 `#[cfg(unix)]` sandbox tests stay gated until the wiring + un-gating slices. Covered by `windows_platform::tests::contained_worker_passes_verification_and_capabilities_proof` (env exactly the profile set, loopback TCP denied, user-profile file denied, child process denied) and `js_worker_alloc::tests::contain_fails_closed_outside_the_appcontainer_on_windows`. |
| `graph_layout::worker_main` (`src/graph_layout.rs`, `src/graph_layout/worker.rs`, `src/graph_layout/exchange.rs`) | Still exits with code `70` via `js_worker_alloc::contain()` | Windows `SetErrorMode`, CRT stdout duplication (`_dup`/`_dup2`/`_get_osfhandle`/`DuplicateHandle`), `GetProcessMemoryInfo` memory watchdog (`TerminateProcess`), and NT exception exit code mapping (`0xC000_0000..=0xCFFF_FFFF`) are adapted from `windows-port` `f9f4723a` and compiled on Windows. Execution remains fail-closed at exit `70` until `worker::run` spawns through `spawn_contained_worker` (sandbox slice 1 landed the contained spawn + token verification; wiring is the next slice). |
| `live_wasm` (`src/live_wasm.rs`) | Named-pipe transport implemented (`src/local_pipe.rs`); with no verified peer `state()` returns `availability: "unsupported"`, `reason: "peer_unavailable"` and `action()` returns HTTP 503 `DependencyUnavailable` | See "Live Wasm / debugger named-pipe transport" below. The browser host serves it (patch 0034), the renderer agent registers the dispatch instance and accepts a validated memory/exports entry; known actions still stay unavailable until the agent enters the real instance. |
| `native_debugger_pause` (`src/native_debugger_pause.rs`) | Same named-pipe transport as `live_wasm`; same fail-closed 503/`peer_unavailable` with no verified peer | Same as above. |
| `native_console` live bridge (`src/native_console/live.rs`) | Publishes `binding` on Windows once the bridge pipe exists | Named pipes create no socket file, so readiness polls `local_pipe::pipe_ready` (`WaitNamedPipeW`, never a probe connect that would consume the bridge's one instance); absent/late still publishes `binding.absent`. |
| `origin-trace-vm --lock-descriptor` (`src/bin/origin-trace-vm.rs`) | Prints error to stderr and exits `1` | Helper exists only for macOS 13 (missing `lockf(1)`). |
| `origin-trace-vm --follow` (`src/vm.rs`) | Not enabled on Windows | Uses `SIGTERM` and `libc::getppid()`. |
| `session_launch` (`src/lib.rs`) | Module gated `#[cfg(unix)]` | Launcher shell scripts and macOS bundle lifecycle are macOS/Unix only. |
| `vm_replay` launcher (`src/vm_replay/launch.rs`) | `Running::over/interrupt/end` use `Child::try_wait`/`kill`/`wait` instead of `waitid`/`killpg` | Safe replay isolation (`tools/replay-recording.py`) does not yet have a Windows sandbox. |

## Live Wasm / debugger named-pipe transport (slice 3)

`src/local_pipe.rs` is the one Windows transport for `live_wasm` and
`native_debugger_pause`, mirroring `src/transport/local_ipc.cpp`
(GEMINI-ANSWERS Q3/Q4):

- **Name:** `PipeNameForPath(--socket)`. A literal `\\.\pipe\NAME`
  argument (prefix matched ASCII case-insensitively) is used as given,
  never hashed or absolutized; `//./pipe/NAME` is not a pipe path. Any
  other path is absolutized and named
  `\\.\pipe\reb-<sanitized base>-<fnv1a64(canonical absolute)>`, the
  same canonical hash as the capture-stop event. Vectors pinned in
  `local_pipe::tests`: `C:\Sessions\Run1\broker.sock` hashes to
  `93a6570f7eef5766`, `\\.\pipe\Reb-Test` to `4cb000c6f1edef59`.
  Contract: both sides receive the identical absolute `--socket` string;
  aliases that absolutize differently fail closed (missing pipe).
- **Server instance:** `FILE_FLAG_FIRST_PIPE_INSTANCE`, protected
  user-only DACL, `PIPE_REJECT_REMOTE_CLIENTS`, byte mode. A squatter
  holding the name makes the real server refuse to start.
- **No token, no hello, nothing before verification.** These protocols
  carry no token and none was added: a token sent to an unverified peer
  leaks to a squatter. The client writes zero bytes until the peer is
  verified — pipe owner is the current user or a trusted system
  principal (an elevated token's default owner is Administrators), the
  DACL grants no content access outside
  `{current user, SYSTEM, Administrators}`, and the
  server process's token user SID equals the current user's SID
  (`GetNamedPipeServerProcessId` + `OpenProcessToken`). The server
  proves the client symmetrically by client-process token SID, which
  needs no client write first (impersonation would, and would also hand
  a squatter an impersonation token; the client therefore connects with
  identification-level SQOS). Same-user parity is the bound, like the
  Unix `0600` socket in a `0700` directory. Adding a token later is a
  coordinated protocol change with overlay/launcher, not a unilateral
  one.
- **No probe-connect.** Readiness is launcher ordering (or a ready
  file/event); the client connects only to issue a real command, with
  the same 2 s per-operation bound as Unix (overlapped I/O), and a
  missing/unverified peer is the existing fail-closed 503 with nothing
  sent.
- **Tests:** hash/pipe-name vectors (all platforms); on Windows,
  verified echo exchange, peer-SID proof (own PID accepted, SYSTEM
  rejected), squatter first-instance refusal, missing pipe, and a
  wide-DACL (Everyone) squatter that is refused at verification and
  receives zero bytes.
- **Brave server half:** the overlay serves the same contract from
  `common/native_local_ipc_server.h` (header-only, no `base/`): the same
  `PipeNameForPath` name, first-instance pipe with a protected user-only
  DACL and `PIPE_REJECT_REMOTE_CLIENTS`, the next instance armed before a
  verified connection is served, and the client proved by
  client-process token SID before any command byte is read or reply byte
  written — no token, no hello, an unverified peer dropped having
  received nothing. The pausing-debugger host
  (`browser/native_debugger_pause_host.cc`) serves on it on every
  platform (POSIX keeps the 0600 socket and peer-credential proof).
  `tests/native_local_ipc_server_test.cpp` pins it standalone in CMake:
  backend-shaped client (identification SQOS), owner/DACL proof from the
  client side, squatter and second-server first-instance refusal,
  derived-name meeting, sequential connections. It has not yet compiled
  inside a Brave checkout.
- **Still open:** there is no live-Wasm host in the browser on any
  platform yet (the named `live_wasm_browser_adapter` omission), so
  `live_wasm` still meets no peer and answers the fail-closed 503; when
  that host lands it serves on the same overlay server. The Windows
  launcher passes the pausing-debugger switches behind
  `--native-debugger` (off by default, refused without
  `--brave-binary`): Brave receives `--reb-native-debugger=<socket>`
  and the backend `--native-debugger-socket` with the identical
  absolute string (`<session dir>\native-debugger.sock`), so both
  derive the same pipe name; the contract `Peer` fixtures remain
  Unix-only. The `native_console` live bridge publishes its binding
  on this transport: readiness is `pipe_ready` polling, no probe
  connect.

## Capture-stop contract (Windows named event)

On POSIX, `Capture::request_stop` sends `SIGUSR1` to the confirmed broker PID.
Windows has no `SIGUSR1`. This port implements the **backend side** using a
manual-reset Windows **named event**:

- **Name derivation:** `Local\reb-capture-stop-<hash>`, where `<hash>` is the
  lowercase 16-digit hex **FNV-1a 64-bit** digest (offset basis
  `14695981039346656037`, prime `1099511628211`) over the UTF-16 code units of
  the absolute `--socket` path with ASCII `A-Z` lower-cased and `/` normalized
  to `\`. This matches `PipeNameForPath` in `src/transport/local_ipc.cpp` so
  both sides derive the exact same identifier without sharing a second CLI flag
  or leaving a file on disk.
  - Pure implementation: `capture::capture_stop_event_name_from_wide` (covered
    by cross-platform unit tests on Linux/macOS/Windows).
  - Windows wrapper: `windows_platform::capture_stop_event_name`.
- **Namespace:** `Local\` (current logon session only, never `Global\`).
- **Creator (C++ broker — Jaga's scope):**
  - Create the event during broker startup **before** printing the listening
    line / accepting connections, with `CreateEventW(security.attributes(), TRUE,
    FALSE, event_name.c_str())` using the existing
    `evidence_detail::UserOnlySecurity` protected DACL (current user only).
  - Wait on it inside `services/stop_signal.hpp` (`WaitWindows`) alongside the
    existing console stop event (using `WaitForMultipleObjects` or checking both
    handles). Keep it distinguishable from Ctrl+C / Ctrl+Break so the broker
    runs the existing capture-stop drain (`kCaptureStopBoundNs` /
    `kCaptureStopQuietNs`) and leaves the browser running.
  - Close the handle on broker exit.
- **Signaler (Rust backend — implemented here):**
  - First observes the guard lock and confirms `broker.pid` still matches the
    process creation time recorded at startup (`GetProcessTimes`).
  - Calls `OpenEventW(EVENT_MODIFY_STATE, FALSE, name)` — **never creates** the
    event.
  - Calls `SetEvent(handle)` and closes the handle immediately.
- **ACL & threat model:** Protected DACL grants access to the current user
  only. Another user in the session cannot open or signal the event.
  `OpenEventW` failing with `ERROR_FILE_NOT_FOUND` or `ERROR_ACCESS_DENIED`
  maps to `StopRefusal::Signal(io_error)` and leaves state as `Running`.
- **Timeout / idempotency:** The event is manual-reset and remains signaled
  after `SetEvent`. If stop drain times out, backend state stays
  `stop_requested` and repeating stop is safe/idempotent.
- **Missing event behavior:** Fails closed (`StopRefusal::Signal` with Win32
  error `ERROR_FILE_NOT_FOUND`), never kills or signals an arbitrary PID.
- **Startup collision (accepted by Jaga):** The broker refuses startup if
  `CreateEventW` returns `ERROR_ALREADY_EXISTS` (analogous to
  `FILE_FLAG_FIRST_PIPE_INSTANCE` on the named pipe).

## Unit and integration test gating

Tests that rely directly on POSIX-only primitives (`PermissionsExt` octal modes,
symlinks, `mkfifo`, `flock`, `SIG*`, `kill`, `getrusage`, `pthread_*`,
`UnixListener`/`UnixStream`, `FileExt::write_all_at`, `/bin/sh`) are explicitly
annotated with `#[cfg(unix)]` / `#[cfg(all(test, unix))]` and a brief comment
explaining why. No tests were deleted.

New cross-platform and Windows contract tests added:

- `capture::tests::capture_stop_event_name_normalizes_case_and_separators` (runs
  on Linux, macOS, and Windows).
- `windows_platform::tests::windows_entry_name_rules_reject_reserved_and_separators`
- `windows_platform::tests::random_bytes_produces_non_zero_output`
- `windows_platform::tests::user_only_security_and_job_object_initialize`
- `windows_platform::tests::missing_capture_stop_event_fails_closed`
- `js_worker_alloc::tests::contain_fails_closed_outside_the_appcontainer_on_windows` (verifies `contain()` refuses outside the AppContainer and `graph_layout::worker_main()` exits `70`), plus `windows_platform::tests::contained_worker_passes_verification_and_capabilities_proof` (a worker spawned through `spawn_contained_worker` passes verification with a profile-folder-only env, no loopback, no user-profile file access, no child processes).
- `capture::tests::capture_stop_event_name_normalizes_case_and_separators` pins Jaga's exact C++ broker vectors from `GEMINI-ANSWERS.md` Q4 (`C:\Sessions\Run1\broker.sock` → `Local\reb-capture-stop-93a6570f7eef5766`, `\\.\pipe\Reb-Test` → `Local\reb-capture-stop-4cb000c6f1edef59`), and `windows_platform::capture_stop_event_name` hashes exact `\\.\pipe\` strings literally without calling `std::path::absolute`.

## How to build and test on Windows (MSVC)

From the repository root in PowerShell, with Visual Studio 2022 ("Desktop
development with C++") and Rust stable (`x86_64-pc-windows-msvc`):

```powershell
cargo check --locked --manifest-path apps/origin-trace-backend/Cargo.toml --target x86_64-pc-windows-msvc --all-targets
cargo test --locked --manifest-path apps/origin-trace-backend/Cargo.toml
cargo clippy --locked --manifest-path apps/origin-trace-backend/Cargo.toml --all-targets
cargo fmt --check --manifest-path apps/origin-trace-backend/Cargo.toml
git diff --check
```

### Windows CI workflow

Added as a separate workflow
[`.github/workflows/windows-rust-backend.yml`](../../.github/workflows/windows-rust-backend.yml)
(fail-fast order: `cargo fmt --check` → Cargo cache → `cargo clippy --locked
--all-targets -- -D warnings` → `cargo test --locked` on `windows-latest` for
pushes to `main`, `windows-port-jaga` or `windows-port-gemini` touching
backend paths or the workflow file,
and `workflow_dispatch`; no duplicate `pull_request` trigger).

## Odpowiedzi Jagi (`GEMINI-ANSWERS.md`, 2026-12-26)

1. **Q1 (`ERROR_ALREADY_EXISTS`):** broker odmawia startu (zaimplementowane w
   `windows-port-jaga` commit `4fa7483b`).
2. **Q2 (`evidence::clear_stores`):** kolejny slice w Ruście bezpośrednio na
   `windows_platform.rs` (bez helpera), z pełną semantyką `evidence_guard.hpp`,
   fail-closed przy żywym brokerze i testami Windows dla reparse/hard-link/DACL.
3. **Q3 (wspólny transport lokalny):** jeden klient named-pipe zgodny z
   `src/transport/local_ipc.cpp` (`PipeNameForPath` + 64 B hello z 256-bitowym
   tokenem) dla `native_console`, `live_wasm` i `native_debugger_pause` (z
   wyjątkiem `DuplicateHandle` ringów dla recordera).
4. **Q4 (`\\.\pipe\NAME`):** literalne hashowanie prefiksu `\\.\pipe\` bez
   `std::path::absolute` (nie `//./pipe/`), wektory testowe przypięte w
   `capture::tests::capture_stop_event_name_normalizes_case_and_separators`.

## Validation status

| Command | Status | Reason |
| --- | --- | --- |
| `cargo test --locked --manifest-path apps/origin-trace-backend/Cargo.toml` | unavailable (local) | User directed all builds/tests to run exclusively in GitHub Actions; host VS 2022 lacks C++ Desktop workload / Windows SDK `.lib` files. |
| `cargo clippy --locked --manifest-path apps/origin-trace-backend/Cargo.toml --all-targets` | unavailable (local) | Same as above. |
| `cargo fmt --check --manifest-path apps/origin-trace-backend/Cargo.toml` | passed (baseline before edits) | Post-edit formatting check deferred to GitHub Actions per user instruction. |
| `cargo check --locked --manifest-path apps/origin-trace-backend/Cargo.toml --target x86_64-pc-windows-msvc` | unavailable (local) | Same as above (`linker link.exe not found`). |
| `git diff --check` | passed | Exit code 0 before commit. |

## Remaining work

- Verify compilation and test execution on `windows-latest` once Jaga adds the
  proposed Windows CI step (`.github/workflows/windows.yml` currently filters
  only C++ paths).
- Fix any MSVC-specific compiler warnings/errors or Triskel C++23 bridge issues
  reported by `windows-latest`.
- Implement the broker side of the capture-stop named event in C++.
- Implement named-pipe transports for
  `native_console`, `live_wasm`, and `native_debugger_pause`.
- Replace `#[cfg(unix)]`-only unit test coverage for `workspace_lease` and
  `evidence` with native Windows equivalents exercising reparse points, hard
  links, DACLs, and cross-process crash release.

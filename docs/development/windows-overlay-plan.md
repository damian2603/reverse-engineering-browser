# Windows Brave overlay integration plan

Base: `windows-port-jaga` @ `824b90ac` (2026-12-26). Status of the pieces
this plan builds on, per `docs/development/windows-linux-build.md`: the C++
core/services, recorder, verifier and `reb-console` helper build and run
natively on Windows (named pipes, capture-stop named event); the overlay
transport and the Rust backend (PR #2, merged 2026-12-27, Windows Rust CI
green run 52038349041) now exist; the launcher draft landed, the host does
not. Overlay slices A-D have landed but await verification in a real
Windows Brave build.
Every path below was verified to exist in the tree at the base commit.

## 1. Recorder client in the overlay

### What exists

- Wire contract: `browser/integration/brave/overlay/components/reverse_engineering_browser/common/native_recording_protocol.h`
  already documents both transports: POSIX grant replies carry one fd per
  ring in `SCM_RIGHTS`; Windows replies trail `ring_count` `uint64` handle
  values duplicated into the browser process, in ring order. Request/reply
  structs are identical (`RecorderRequest` 32 B, `RecorderReply`
  16 + 24*16 + 40 B, `kMaxRingsPerGrant` 16, `ReplyIsWhole`).
- Recorder side is done: `src/recording/recorder_ipc.cpp` `SendReply`
  duplicates each ring handle into the client with `DuplicateHandle`
  (`DUPLICATE_SAME_ACCESS`, non-inheritable), writes reply then handles;
  cleanup of duplicated handles only before the first reply byte, after
  that a failed write leaks handles in the client until exit (safe side).
  `ReceiveReply` in the same file is the reference client: read reply,
  validate magic/version/`ring_count`, read trailing `uint64`s, wrap each
  with `_open_osfhandle(..., _O_BINARY)`, close unwrapped handles on error.
  `tests/recording_ipc_test.cpp` exercises grant main+worker, status,
  finish and verify over this path.
- Browser side: `.../browser/native_recording_relay.cc` is POSIX-only
  (`#if BUILDFLAG(IS_POSIX)`, non-POSIX stubs return false/empty).
  POSIX assumptions inside: `base::UnixDomainSocket::RecvMsg` for
  `SCM_RIGHTS`, `poll`/`send`/`recv`, `fcntl(O_NONBLOCK)`, `close`,
  `descriptor_` as `int`, `std::vector<base::ScopedFD>` from
  `ReceiveReplyLocked`, grant rings as `std::vector<base::File>`
  (`native_recording_relay.h` `Grant::rings`).
- Downstream is already platform-neutral: `NativeProbeHost::SendRecordingRings`
  (`.../browser/native_probe_host.cc`) sends `grant.rings` over Mojo
  `GrantRecordingRings(uint64, array<mojo_base.mojom.File>)`
  (`.../common/native_probe_transport.mojom`); the renderer
  `NativeRecording::AddRings(session_id, std::vector<base::File>)`
  (`.../renderer/native_recording_sink.cc`) maps each with
  `base::MemoryMappedFile::Initialize(file, READ_WRITE)`. Mojo `File`
  transfer duplicates the handle into the renderer on Windows the same way
  it passes the fd on POSIX, so host/mojom/sink should need no change.
- Ring header `.../common/native_recording_ring.h` already has `_WIN32`
  branches (`WaitOnAddress`/`WakeByAddressAll`, `steady_clock`); `BUILD.gn`
  already adds `synchronization.lib` under `is_win` for the sink target.

### Windows client must do

In `native_recording_relay.cc` add an `IS_WIN` implementation sharing the
session/counter/status-file logic with POSIX; only the transport primitives
differ:

1. Connect via the new Windows `ConnectNativeLocalIpc` (slice A below):
   named pipe derived by `PipeNameForPath(--reb-recorder-socket)`, token
   hello (64 B, magic `0x52454249`, session, 256-bit token from
   `--reb-broker-token-file`). Identical absolute `--socket` string on both
   sides is the contract; aliases fail closed.
2. Send `RecorderRequest` with bounded wait (5 s reply timeout today);
   release is fire-and-forget and must not block: a full pipe is
   `kWouldBlock`, never a partial request. Named-pipe writes of 32 B are
   effectively atomic below the pipe buffer, but code must still treat a
   partial write as `kBroken` (stream out of step), mirroring POSIX.
3. Receive reply: read exact `sizeof(RecorderReply)`, validate
   `ReplyIsWhole(reply, ring_count)` shape first (magic/version/count),
   then read exact `ring_count * 8` trailing bytes. A reply that is not
   whole closes the connection; handles already duplicated into the
   browser that were never read leak until browser exit — same accepted
   safe side as the recorder documents, counted via `grants_failed` and
   the `<socket>.browser-status` file.
4. Wrap each `uint64` as `base::File` from `HANDLE`
   (`reinterpret_cast<HANDLE>(static_cast<uintptr_t>(value))`), validate
   non-null/non-`INVALID_HANDLE_VALUE`, and hand to the existing
   `Grant::rings`. Do not `_open_osfhandle` in the overlay: `base::File`
   owns the `HANDLE` directly and Mojo duplicates it onward. Access is
   `DUPLICATE_SAME_ACCESS` from the recorder's ring file handle
   (read/write), which is what `MemoryMappedFile READ_WRITE` in the
   renderer needs; verify with a standalone test before Brave build.
5. Timeouts: overlapped pipe I/O with the same 5 s bound, or
   `SetNamedPipeHandleState` + bounded retry slices like `reb-console`
   bridge mode (50 ms peek). No unbounded wait on the renderer-configuring
   thread; failure increments counters and publishes status exactly as
   POSIX does today.

### Compile/test without Brave

- Standalone: `tests/recording_ipc_test.cpp` + `tests/windows_e2e.py`
  already prove recorder<->client grant on Windows CI. Add a small
  standalone client test that mimics the relay receive path (reply +
  trailing handles -> wrap -> map view -> claim ring) in `tests/`, wired
  into CMake/CTest, so the handle-wrapping logic is CI-proven before any
  Brave build. The relay `.cc` itself needs Chromium `base/` and only
  compiles in the Brave checkout; keep its Windows code thin over the
  tested primitives.
- Brave build: overlay sync + GN target compile
  (`.../BUILD.gn` browser target lists `native_recording_relay.cc`);
  no `BUILD.gn` change expected except possibly `is_win` libs.

## 2. Native console session in the overlay

### What exists

- Helper side done: `apps/native-console/main.cpp` (`reb-console.exe`)
  listens via `ListenOnLocalSocket` (named pipe on Windows), accepts,
  proves peer is current user (`LocalIpcPeerIsCurrentUser`, impersonation),
  reads the 64 B hello with 1 s timeout, checks magic/version/size/session/
  token constant-time/reserved zero. REPL and `--bridge` modes; bridge
  peeks stdin pipe for Stop in 50 ms slices. E2E drives it with a scripted
  peer (`tests/windows_e2e.py`).
- Browser side: `.../browser/native_console_session.cc` (1005 lines) has
  unguarded POSIX: `<poll.h>`, `lstat` parent dir 0700 + socket file 0600
  ownership checks before connecting, retry 40 x 50 ms,
  `base::ScopedFD`, `poll` for Stop in `Await`.
  `.../common/native_console_io.cc` is `poll`/`recv(MSG_DONTWAIT)`/`send`/
  `setsockopt` buffer widening, included by the browser target in
  `BUILD.gn` unconditionally; CMake already excludes it from `reb-console`
  on Windows (`if(NOT WIN32)` in root `CMakeLists.txt`) and the helper
  carries the same contract over `src/transport/local_ipc.cpp` instead.
- Switches: `--reb-native-console-socket`, `--reb-native-console-token-file`,
  `--reb-native-console-session-id`, live-binding and document-start
  variants; `IsNativeConsoleEnabled` also requires the disposable
  profile layout (`user-data-dir == <socket dir>/profile`) unless
  live-binding, and refuses remote-debugging switches otherwise.

### Windows session must do

1. Shared transport first (slice A): Windows `ConnectNativeLocalIpc`
   returning a pipe `HANDLE`-backed descriptor abstraction. Today the
   signature returns `int` fd; on Windows either keep an `int` registry
   like `src/transport/local_ipc.cpp` (`PipeConnection` map) or change the
   overlay API to a small RAII handle type. The registry approach keeps
   call sites (`native_probe_socket_client.cc`,
   `native_artifact_socket_client.cc`, relay, console session) unchanged
   in shape; the RAII type is cleaner but touches every caller. Decide in
   slice A, once, for all four clients.
2. Readiness without probe-connect (per GEMINI-ANSWERS Q3 decision: one
   transport, `PipeNameForPath` + token hello): the browser must not
   connect just to test presence — a probe would consume the helper's
   accept and fail hello. Options in order of preference:
   a. Helper/launcher creates a named ready event
      `Local\reb-console-ready-<hash>` (same FNV-1a canonicalization as
      capture-stop) after `ListenOnLocalSocket` succeeds, user-only DACL,
      manual-reset; browser waits on it with the existing 40 x 50 ms
      budget, then connects once for real.
   b. Launcher ordering: start `reb-console` before Brave and wait for its
      listening line, then pass switches; browser connect retry only on
      `ERROR_FILE_NOT_FOUND`/`ERROR_PIPE_BUSY` before any hello byte is
      sent (retrying `CreateFileW` is not a probe-connect: no connection
      exists until it succeeds, and then hello follows immediately).
   (b) needs no new contract and matches how services are already
   sequenced ("wait for the listening line, not for a path"); (a) is the
   fallback if Brave must start first. Token-leak-to-squatter risk is
   bounded by first-instance pipe + user-only DACL; optionally verify
   server pid via `GetNamedPipeServerProcessId` against the pid the
   launcher recorded, fail closed on mismatch.
3. Replace the `lstat` gate: on Windows there is no socket file. Gate on
   parent directory owner/DACL (current user only, no reparse point) —
   reuse the evidence-store checks' semantics — plus absolute socket path
   and token file user-only DACL (token loader already enforces this in
   `LoadLocalIpcToken`). Keep the profile-layout and
   remote-debugging-switch refusals unchanged.
4. `native_console_io.cc` Windows branch: overlapped `ReadFile`/`WriteFile`
   with deadline/stall semantics identical to POSIX (deadline max = wait
   forever for idle session; stall resets on progress; payload grows with
   arrived bytes). `NativeConsoleWidenBuffers` becomes no-op (pipe buffer
   sizes are set at `CreateNamedPipe` by the listener; note in comment).
   `Await`'s `poll(...,0)` Stop check becomes `PeekNamedPipe` available
   bytes > 0, then the same Stop validation.
5. Session logic above transport (targets, Mojo agent/control, document
   checks, watch scopes) is platform-neutral and should not change.

## 3. Origin Trace host/launcher scoping

### What macOS does today

- `scripts/run-live-session.sh` + `scripts/live-session/*.sh`
  (options/preflight/shields-lists/configuration/cleanup/helpers/browser/
  summary/session-end, ~2685 lines): resolves binaries
  (`reb-event-broker`, `reb-artifact-receiver`, `reb-recorder`,
  `origin-trace-backend`, `origin-trace-vm` from `scripts/live-session/options.sh`),
  preflight (including scanning the Brave binary for `--reb-recorder-socket`),
  creates session folder/token/profile, starts services, launches Brave
  with `--reb-broker-socket`, `--reb-artifact-socket`,
  `--reb-complete-recording --reb-recorder-socket=...`,
  `--reb-native-console*` switches (`scripts/live-session/browser.sh`),
  waits, summarizes, cleans up.
- Native host: `apps/research-ui/macos/` Swift/AppKit/WKWebView
  (`OriginTraceApp.swift`, `LiveSessionCoordinator.swift`,
  `NativeCloseGuard.swift`, workspace lease, save dialogs);
  `scripts/build-research-app.sh` exits on non-macOS. Shared UI is
  `apps/research-ui/*.js` + `index.html` served by the Rust backend on
  loopback; that part is portable now that PR #2 has landed.

### Windows equivalent

1. Launcher first, native host later (per windows-linux-build.md staged
   port step 4): a Windows session launcher (Rust in the backend crate or
   a small C++ `reb-launcher.exe` beside the services) that:
   - creates session dir with protected user-only DACL, token file via
     `LoadOrCreateLocalIpcToken` semantics, profile dir;
   - starts broker/receiver/recorder/backend as child processes in a Job
     Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), waits for listening
     lines (no socket files to poll), records pids + start times;
   - launches `brave.exe` with the same `--reb-*` switches, identical
     absolute `--socket` strings everywhere (pipe/event derivation
     contract), profile under the session dir;
   - capture-stop via the named event (backend side, PR #2), session end
     via Ctrl+Break/console control events to children, then drain order
     broker -> recorder -> receiver -> backend, summary + cleanup;
   - descendant cleanup is the Job Object, not process groups/signals;
     a launcher crash must not orphan services holding evidence locks.
2. Host UI: reuse shared web UI + backend loopback first (browser window,
   no native shell); native Windows host (WebView2) only for packaged
   parity: unsaved-work guard, save dialogs, workspace lease — each maps
   to an existing macOS Swift file above and is a separate slice.
3. Dependencies delivered by PR #2 (Gemini, merged): backend native Windows build/tests,
   Job Objects for its own children, workspace lease + safe saves,
   capture-stop event client, `evidence::clear_stores` in Rust
   (GEMINI-ANSWERS Q2), console/live-wasm/debugger-pause pipe clients
   (Q3). Launcher must not start a session the backend cannot supervise;
   gate launcher slices on green `Windows Rust backend` CI.
4. Brave build tooling is its own slice: pins in `browser/config/`
   (`brave-core.rev`, `chromium.rev`, `v8.rev`, `depot_tools.rev`),
   overlay sync (`scripts/sync-browser-integration.sh`), patches in
   `browser/integration/brave/patches/` preflight on Windows, GN/toolchain
   selection; `scripts/brave-toolchain.sh` is macOS-shaped today.

## Slice order (each independently landable, fail-closed)

A. Overlay local-IPC client on Windows (`native_local_ipc_client.cc/.h`):
   pipe connect + token load (DACL) + hello, descriptor abstraction
   decision, bounded connect retry. Standalone-testable logic mirrored in
   `tests/local_ipc_test.cpp` style; overlay compile in Brave checkout.
B. Probe/artifact socket clients on A (`native_probe_socket_client.cc`,
   `native_artifact_socket_client.cc`): replace poll/send/recv/shutdown/
   mmap-spill with pipe equivalents; capture path without recording.
C. Recorder relay on A (section 1) + standalone grant-wrap test.
D. Console I/O + session on A (section 2), readiness option (b), then (a)
   only if needed.
E. Launcher (section 3.1) — draft landed, PR #2 green and merged; acceptance
   capture-to-evidence on Windows CI + real machine.
F. Brave Windows build tooling + overlay sync/patch preflight; packaged
   pair verification. (Can start in parallel with A-D; longest pole.)
G. Native host WebView2 parity, installer/packaging.

## Risks

- Handle access/inheritance: ring handles must stay non-inheritable in
  browser and renderer except Mojo's explicit duplication; a leaked
  inheritable handle keeps rings alive past seal.
- `base::File` from `HANDLE` + Mojo `File` duplication access mask:
  verify `READ_WRITE` mapping works end-to-end in the standalone test
  before assuming sink needs no change.
- Pipe name derivation drift between overlay, services and Rust:
  one canonicalization, shared test vectors (capture-stop vectors in
  GEMINI-ANSWERS Q4), identical absolute `--socket` strings.
- Token hello to a squatter: first-instance + DACL + optional server-pid
  check; never send hello before the pipe identity is as proven as the
  platform allows.
- Renderer sandbox: ring file handles arrive via Mojo from browser, so
  no new sandbox policy should be needed; confirm in Brave build, do not
  weaken sandbox to make it pass.
- Timing: relay/console waits are bounded today; overlapped I/O must keep
  every bound, especially the 5 s grant wait on the configuring thread.

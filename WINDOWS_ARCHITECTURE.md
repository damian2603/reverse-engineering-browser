# Windows Architecture

**Status:** proposed architecture; the isolated Named Pipe primitive is implemented and passed MSVC/CTest on Windows Server 2022, but is not yet integrated into production services.  
**Baseline:** `3928d9947b1ed11752d992c77c86f64e537eb5ea`.

## Current implementation evidence

`platform/windows/local_ipc.hpp/.cpp` now provides a Windows-only RAII Named Pipe endpoint with byte mode, overlapped exact reads/writes, bounded 64 MiB per-call I/O, deadlines/cancellation, a protected DACL granting the current user SID, `PIPE_REJECT_REMOTE_CLIENTS`, peer SID/PID checks and the unchanged 64-byte `LocalIpcHello`. The component and CTest test binary compile under MSVC; CTest 1/1 passes on Windows Server 2022 in [workflow run #2](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51862541246).

This component is not a shared transport abstraction and is not yet called by the broker, artifact receiver or Brave. It therefore does not close the integrated IPC blocker or prove real capture.

## Goals

Preserve the current producer → transport → broker/receiver → evidence → backend → UI ownership model while replacing only platform-dependent boundaries. The event/artifact wire contracts, evidence formats, session identifiers, sequence semantics and capture categories remain shared.

## Proposed process topology

```mermaid
flowchart LR
  subgraph UserSession["Interactive Windows user session"]
    UI["Origin Trace host"]
    Supervisor["Session supervisor"]
    Brave["Instrumented Brave"]
    Renderer["Renderer / V8 probes"]
    Browser["Browser-process bridge"]
    Broker["Event broker"]
    Receiver["Artifact receiver"]
    Backend["Rust backend"]
    Store[("Per-session evidence store")]
    UI --> Supervisor
    Supervisor --> Brave
    Supervisor --> Broker
    Supervisor --> Receiver
    Supervisor --> Backend
    Renderer -->|Mojo/shared-memory bounded queue| Browser
    Browser -->|Authenticated Named Pipe| Broker
    Browser -->|Authenticated Named Pipe| Receiver
    Broker --> Store
    Receiver --> Store
    Backend --> Store
    UI --> Backend
  end
```

No service binds a TCP port or accepts LAN clients. Named Pipes are local IPC endpoints; create them with remote-client rejection and a restrictive DACL.

## Named Pipe endpoint model

Use separate session-scoped endpoints for the event broker and artifact receiver, preserving their independent failure/retry behavior. The exact name format must be deterministic within a session but unguessable outside the user/session boundary. A candidate is:

`\\.\pipe\REB\<user-sid-hash>\<session-id>\<channel>\<random-instance>`

The final form must be tested against Windows named-pipe naming rules and path length constraints. Do not expose a raw access token in a pipe name.

### Security descriptor and client identity

- Obtain the current logon token's `TokenUser` SID; do not use a username string or assume profile-directory permissions.
- Create an explicit protected DACL granting only the intended SID. Any SYSTEM/service account ACE must be justified by the actual service identity model and recorded in an ADR. Never grant `Everyone`, `Users` or `Authenticated Users`.
- Set `PIPE_REJECT_REMOTE_CLIENTS`. Do not create a TCP fallback.
- Verify the connected peer's SID (impersonation + thread token, or an equivalently strong documented method) and process ownership where required.
- Keep the per-session 32-byte token and 64-byte hello contract. Validate magic, protocol version, structure size, session ID, all reserved bytes and token in constant time.
- Store token material in a file/handle with a protected ACL, no reparse-point traversal and atomic creation. Keep it out of process command lines and diagnostics where the current launch design can be changed safely.
- Fail closed on ACL construction/verification errors, peer mismatch, malformed hello, duplicate session, timeout and unexpected disconnect.

## Stream and framing semantics

The existing local socket interfaces are byte streams. Named Pipes must use byte mode for the compatibility path, not assume a single read equals one record. All reads/writes must be exact, bounded by explicit maximums and deadlines. Preserve current protocol-level frame boundaries, acknowledgements, sequence counters, retry behavior, artifact checksums and stop/drain accounting. Keep event and artifact channels separate.

Use overlapped I/O for interruptible deadlines and cancellation. A server instance must support the required concurrency model without blocking renderer/probe hot paths. The browser continues to enqueue into bounded queues; only dedicated writer threads perform I/O. Disconnects must be observable and counted, never silently treated as success.

## Process supervision

Use Windows Job Objects for process-tree ownership and cleanup. The implementation must account for Chromium's process model, descendants, browser restarts, breakaway flags, nested jobs and already-exited processes. The launcher owns the job and must kill/reap only processes created for that session. Define graceful shutdown, bounded drain, then forced termination. Do not map POSIX process-group IDs to Windows process IDs.

## Filesystem and persistence

- Resolve home/profile paths using Windows known-folder APIs and Unicode paths.
- Create private per-session directories and token files with explicit user-only ACLs.
- Reject unexpected reparse points, non-regular files, unsafe hard-link state and unexpected ownership.
- Preserve atomic persistence by creating a same-volume temporary file, flushing contents, applying final ACLs, then using an appropriate atomic replacement primitive. Define crash recovery and cleanup.
- Implement cooperative workspace locking with a stable sidecar and a Windows-native locking primitive; test multiple handles/processes and stale locks.
- Preserve existing evidence and export formats byte-for-byte where compatible.

## Rust backend boundary

Create a platform module for process ownership, random generation, path discovery, ACL-checked file access, locking and atomic saves. Keep analysis and protocol code platform-independent. Gate Unix imports and implementations with `cfg(unix)`; provide concrete `cfg(windows)` implementations. No required path may silently fall through to a no-op or unsupported success.

## Native application host

Keep `apps/research-ui/` shared wherever possible. Select WebView2, Tauri or a native C++ host only after tracing every AppKit/WKWebView bridge and lifecycle behavior. The host must provide session startup, paired browser selection, dedicated profiles, settings, native dialogs, unsaved-work protection, log access and reliable shutdown. The host may not implement capture by injecting page JavaScript or by using an ordinary uninstrumented browser.

## Failure and shutdown sequence

1. Stop admitting new session operations and new capture work.
2. Send the protocol-defined stop request to browser and services.
3. Let renderer/browser writers flush bounded queues and final stream-end/accounting records.
4. Drain broker/artifact receiver within existing bounded deadlines.
5. Close pipe instances and backend connections; persist terminal session state.
6. Gracefully stop browser/helpers; after the deadline, terminate only the session-owned Job Object.
7. Verify no owned process or open session resource remains; report any failure.

## Required invariants

- Local-only IPC and authenticated peer/session identity.
- Same versioned event, artifact and recording contracts.
- Bounded queues, buffers, frame sizes, I/O and retries.
- Explicit gap/drop accounting.
- No credential values in logs or UI by default.
- Atomic persistence and user-only ACLs.
- Deterministic cleanup and failure-closed behavior.

## Open design questions

- Exact pipe instance/name strategy and whether one or multiple instances are required per service.
- Whether the browser and services share the same user token or need a narrowly scoped service SID.
- Whether the existing hello can remain byte-for-byte identical for all channels.
- The precise MSVC/Chromium API constraints for overlapped pipe I/O and shutdown.
- The application host choice after a complete inventory of Swift bridge usage.

Any resolution must be recorded in `DECISIONS.md` before broad integration.


## Session-token persistence

The isolated Windows implementation uses `BCryptGenRandom(..., BCRYPT_USE_SYSTEM_PREFERRED_RNG)` for the 32-byte token and preserves the existing 64-hex-character (+ optional newline) file representation. The new file is created exclusively with a protected DACL whose only allow ACE is the current user SID. On load, the code checks the file handle rather than trusting path metadata: owner SID, protected DACL and exact ACE count/type/flags/SID, disk-file type, no directory/reparse-point attributes and one hard link. A malformed existing token fails closed.

The parent session directory is intentionally not created by this helper. The session supervisor must create and validate that directory with a user-only ACL before calling the token API; this is still an open integration requirement. The token file API uses wide Windows paths, so the existing service `std::string` option parsing must be adapted without lossy ANSI conversions.


## Multi-instance Named Pipe listener

`NamedPipeListener` owns a persistent pipe name and a pending server instance. When it accepts a client, it provisions the next instance before returning the connected `NamedPipe` object. The returned connections have independent RAII ownership, use the same protected DACL and remote-client rejection setting, and retain the same 64-byte handshake. `ReadSome` returns the bytes currently available; callers must preserve their own framing and accumulate partial reads rather than infer record boundaries.

The current listener is a low-level primitive only. It does not yet combine pipe operations with a service stop event, nor does it implement the broker/receiver policy for maximum active connections, quiet drain, acknowledgement deadlines or dropped-record accounting. Those semantics must be ported at the shared transport boundary before production integration.


## Windows stop-event primitive

`reb::windows::StopSignal` owns a manual-reset event and registers one process-wide console-control handler. Ctrl+C, Ctrl+Break, close, logoff and shutdown notifications set the event; service/supervisor code can call `RequestStop()` from its control callback. `WaitForIoOrStop` waits for an overlapped I/O event and the stop event together, with stop taking precedence when both are already signaled.

This is not yet a complete port of `services/stop_signal.hpp`: the service handlers do not use this object yet, the event is not passed into `NamedPipe::ReadSome`/`ReadExact`/`WriteExact`/`AcceptClient`, and no `CancelIoEx` drain/reap integration is in place. The service port must preserve stop priority, quiet drain, final stream accounting and bounded shutdown deadlines.


## Cancellation-aware overlapped I/O

The pipe APIs accept an optional borrowed stop-event handle. CompleteOverlapped waits on the operation event and the supplied stop event, with stop ordered first. On stop or timeout it calls CancelIoEx(pipe, &overlapped), waits for the overlapped event, and calls GetOverlappedResult before the OVERLAPPED and event storage leave scope. The caller must keep both the pipe and stop-event handles alive until the operation returns. ConnectClient checks cancellation between short WaitNamedPipeW waits; accept, handshake, reads and writes pass the handle to overlapped completion.

CI has verified stop cancellation of a pending server accept and of a blocked read after the connection hello was authenticated. It has not yet verified write cancellation, repeated stop/cancel races, stop while an ACK or artifact record is being drained, or cancellation from actual SCM service-control callbacks.

This is not yet service integration. The existing broker, receiver and recorder still run their POSIX signal/wakeup and descriptor loops. Their Windows wrappers must connect the process stop event to these optional arguments while preserving bounded drain deadlines, final sequence/stream-end accounting and explicit lost-record reporting.

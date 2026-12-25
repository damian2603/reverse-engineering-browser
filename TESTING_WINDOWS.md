# Windows Build and Test Guide

**Status:** the isolated Named Pipe foundation has been built and tested on Windows Server 2022; the full REB backend, services, instrumented Brave and application have not been built or run natively on Windows.

## Intended baseline

- Windows 10/11 x64; minimum build number must be selected after API usage is validated.
- Visual Studio 2022 with Desktop development with C++ and MSVC.
- Windows SDK version selected to satisfy the pinned Chromium/Brave toolchain.
- CMake and Ninja where required by native components.
- Rust stable with Rust 2024 edition support and committed lockfiles.
- Node/tooling versions must follow repository pins and Brave bootstrap checks.
- Python 3 and Git.
- WebView2 Runtime only if the Windows host decision selects it.

Do not infer exact VS, SDK, GN, Ninja or depot_tools versions from an unpinned moving upstream page. Reconcile the current official Chromium Windows build requirements with the pinned Brave/Chromium revisions before freezing the matrix.

## Repository pins at baseline

| Component | Pin file | Value |
|---|---|---|
| Brave | `browser/config/brave-core.rev` | `v1.99.57` |
| Chromium | `browser/config/chromium.rev` | `157.0.8103.79` |
| V8 | `browser/config/v8.rev` | `307108153d1e35e6e74528ee55f97b0cd59bf182` |
| Rust edition | `apps/origin-trace-backend/Cargo.toml` | `2024` |

The repository guide currently notes Brave bootstrap's Node requirement as `>=24.16.0 <25`; verify the live pinned bootstrap script before installing. The existing Brave guide reports at least 150 GiB free and recommends 200–250 GiB for an initialized checkout/build. Confirm both against the pinned source before provisioning.

## Verified CI result — isolated Named Pipe foundation

Workflow: [Windows native IPC foundation](https://github.com/damian2603/reverse-engineering-browser/actions/workflows/windows-ipc.yml). Successful run: [#2, commit `9ef73786196a4b2f48bc5f84f226a1b4ae36652f`](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51862541246).

- Runner: Windows Server 2022 (`windows-2022`), OS build 10.0.20348.
- Compiler: Visual Studio 2022, MSVC 19.44.35230.0; Windows SDK 10.0.26100.0.
- Commands: `cmake -S platform/windows -B build/windows-ipc -A x64`; `cmake --build build/windows-ipc --config Release --parallel`; `ctest --test-dir build/windows-ipc -C Release --output-on-failure`.
- Result: configure PASS, Release build PASS, CTest 1/1 PASS.
- Test coverage: authenticated same-user handshake and round trip, fragmented byte-stream writes, wrong token/session/version/reserved bytes, pre-auth I/O rejection, invalid endpoint name and bounded accept timeout.
- An earlier attempt failed with Win32 1368 because the server tried to impersonate before receiving client data; the implementation now reads the 64-byte hello first, then impersonates and validates SID. The corrected commit passed.

This is evidence for the isolated transport component only. It is not a Windows build of the services, full Rust backend, instrumented Brave or native Origin Trace app.

## Native Windows command conventions

Use commands from `cmd.exe` where practical. The following is the intended CMake pattern once a Windows component has a CMake project:

```bat
cd /d C:\src\reverse-engineering-browser
cmake -S platform\windows -B build\windows -A x64
cmake --build build\windows --config Release
ctest --test-dir build\windows -C Release --output-on-failure
```

Do not run these commands under Git Bash or WSL and treat them as Windows verification. Do not substitute MinGW for MSVC.

## Layered test strategy

1. **Static checks:** formatting, code analysis, Windows API misuse checks, dependency and generated-file checks.
2. **Unit tests:** SID/ACL construction, token file handling, exact I/O, hello validation, limits, timeout/cancellation and malformed input.
3. **Component tests:** Named Pipe client/server, multiple clients/instances, reconnect, unauthorized user, disconnect and oversized/malformed frame.
4. **Service integration:** broker, artifact receiver and recorder under stop, deadline, active drain and peer crash.
5. **Backend integration:** Job Object process tree ownership, cancellation, safe save, lock contention, ACL/reparse/hard-link handling.
6. **Browser integration:** instrumented pinned Brave build, all required overlays and V8 probes compile and execute.
7. **End-to-end:** a controlled authorized test page generates genuine traffic, JS/Wasm and artifacts. Confirm evidence is persisted and displayed by Origin Trace.
8. **Release acceptance:** clean Windows install, upgrade/uninstall, version pairing, checksums and no leaked processes/session files.

## Required failure cases

- Invalid DACL/ACL inheritance and reparse points.
- Unauthorized peer SID and wrong session/token.
- Malformed hello, nonzero reserved bytes, wrong protocol version and oversized frame.
- Partial read/write, timeout and CancelIoEx races.
- Pipe disconnect/reconnect, multiple peers and server crash.
- Queue capacity, observable drops/gaps and sequence discontinuity.
- Stop while idle, active write, drain or browser shutdown.
- Browser/helper crash, forced cleanup, process-ID reuse and nested Job Object behavior.
- Concurrent workspace save, stale lock, hard link and atomic replacement interruption.
- Expired session and category-mask enforcement.

## Reporting template

For every command record the exact invocation, runner/OS, compiler and SDK versions, exit code, test totals, failures and explicit skips. A missing tool or test is `NOT RUN`, never `PASS`. A compile-only check does not verify capture or product parity.


## Extended validation — secure token file support

The latest successful run is [#7, commit `bf8cd1a5f04eac9011e26a44b106b1aae98af688`](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51863539932).

It passed the same Windows Server 2022 / Visual Studio 2022 / MSVC 19.44.35230.0 / Windows SDK 10.0.26100.0 configure, Release build and CTest 1/1 sequence.

Added test cases:
- Generate and persist a 32-byte token using `BCryptGenRandom`.
- Reload the token and compare its bytes.
- Call create-or-load again and confirm that the token is not replaced.
- Corrupt the existing token file and assert that both load and create-or-load reject it rather than silently replacing it.

The token file security contract checked in code requires the current SID as owner, a protected DACL with exactly one non-inheriting allow ACE for that SID, no directory/reparse-point attribute, and exactly one hard link. The parent session directory is not validated by this helper and remains an explicit precondition for its caller. The test does not yet cover a deliberately hostile parent directory or ACL tampering.


## Extended validation — multi-instance listener and partial reads

Latest run: https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864045307 for commit `f7cb75a29292dd8c7702f18fa79cee9ffe3536ff`.

The build succeeded under MSVC 19.44.35230.0 and Windows SDK 10.0.26100.0; CTest passed 1/1. The test binary additionally opens one `NamedPipeListener` and accepts three sequential clients using the same pipe name, authenticates each client with the existing 64-byte session/token hello, performs a byte-stream round trip, and exercises chunked `ReadSome` collection when the client emits fragmented writes.

The listener currently has one pending instance at a time; it is not yet a production service accept loop and has no stop-event integration. The broker/receiver must still enforce their own concurrency and queue bounds.


## Extended validation — Windows stop event

Latest run: https://github.com/damian2603/reverse-engineering-browser/actions/runs/51864595827 for commit `2391ac1d999a927ac65e7240e7bb45791b789b94`.

CMake configuration and MSVC Release build passed; CTest 1/1 passed. The test verifies an unsignaled stop event times out, an I/O event returns `kIoReady`, a stop request from a separate thread returns `kStopRequested` even while waiting for I/O, and the manual-reset stop state remains signaled. This does not yet test actual console keystrokes or service-manager callbacks.


## Extended validation — stop-aware pipe cancellation

Latest run: [#18](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51865299727), commit 21b89736fa597066a648fef6befabd695719c1b8.

CMake configure, MSVC Release build and CTest 1/1 passed on Windows Server 2022.

Added runtime checks:
- Start a listener accept with an infinite deadline and no client; request stop from the test thread; assert that ConnectNamedPipe is cancelled and accept returns the stop-cancellation error.
- Connect and authenticate a client, start a server ReadExact with an infinite deadline and no payload, request stop; assert that the pending ReadFile is cancelled and reaped, and that the client connection remains safe until released.
- Existing token, listener, handshake and stop-event tests continue to execute in the same CTest binary.

Not yet tested: active WriteFile cancellation, simultaneous completion/stop at high iteration counts, actual console Ctrl+C injection, SCM callbacks, and integration into service shutdown/drain paths.

# Windows Build and Test Guide

**Status:** planning baseline only. No native Windows build or runtime test has been executed as of 2026-12-26.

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

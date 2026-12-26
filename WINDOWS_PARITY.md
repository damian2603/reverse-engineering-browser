# Windows Feature Parity Matrix

**Baseline:** 2026-12-26, commit `3928d9947b1ed11752d992c77c86f64e537eb5ea`.  
**Parity vocabulary:** MISSING, PARTIAL, IMPLEMENTED, TESTED, VERIFIED.

## Definition of evidence

- **MISSING:** no native Windows implementation for this runtime feature.
- **PARTIAL:** shared contracts/logic exist, but required Windows transport, host, security or lifecycle behavior is absent.
- **IMPLEMENTED:** Windows-specific implementation exists in source; not yet proven on Windows.
- **TESTED:** relevant tests pass on a native Windows runner.
- **VERIFIED:** the feature works in a packaged or supported native Windows runtime, and its security/failure behavior is covered.

Shared Rust analysis algorithms, the web UI, JSON/evidence schemas and Chromium's upstream Windows support do not by themselves establish product-level Windows parity. The isolated Windows Named Pipe primitive now builds and passes a focused CI test, but it is not connected to the services or Brave and does not change any product-feature status below. All rows describe the *integrated native Windows product*, not whether a shared code file can theoretically compile.

| Feature | Upstream behavior | Windows implementation at baseline | Parity | Evidence required to advance |
|---|---|---|---|---|
| Traffic capture | Native Brave URL-loader observation, correlated network lifecycle | Browser socket client is POSIX-gated; no Windows broker transport | MISSING | Real request/response capture from instrumented Windows Brave |
| Headers and cookies | Native network records and retained header/cookie evidence | Same missing transport; secure values governed by `SAFETY.md` | MISSING | Fixture and live-session checks; verify content policy and redaction boundaries |
| Request/response bodies | Bounded native body capture and artifact path | Artifact channel has POSIX client/server only | MISSING | Large, partial, aborted and content-type cases reach storage with integrity |
| JavaScript capture | V8/renderer source and bytecode probes | Shared probes exist; Windows browser transport/build not established | MISSING | Instrumented Windows V8 emits a source artifact and trace |
| WebAssembly capture | Native Wasm modules and dispatch records | Shared schemas/analysis exist; capture transport not functional on Windows | MISSING | Module bytes, hashes and dispatch records visible in UI |
| Fingerprinting | Native Canvas/WebGL/Web Audio/device/layout/Permissions/Storage/WebRTC/runtime probes | Probe code exists but Windows delivery path absent | MISSING | Per-category Windows live capture and opt-in enforcement |
| Canvas | Native Canvas API probes; optional bounded readback data URL | No verified Windows probe transport | MISSING | Enabled/disabled and retention-limit tests on Windows |
| WebGL | Native WebGL probe category; data retention constrained by policy | No verified Windows delivery | MISSING | Per-operation records; ensure forbidden outputs are not collected |
| Web Audio | Native Web Audio operation probes | No verified Windows delivery | MISSING | Capture semantics and category mask parity |
| WebRTC | Native WebRTC observations | No verified Windows delivery | MISSING | Real controlled peer/session test with category and privacy assertions |
| Runtime instrumentation | Native renderer/V8 hooks, disabled/bounded in hot paths | Overlay includes platform-dependent source and transport guards | MISSING | MSVC/Chromium target compiles and runtime proves hooks execute |
| V8 dispatch | Native dispatch instrumentation | Pinned V8 integration not yet built for Windows | MISSING | Compare probe output with expected dispatch records on Windows |
| VM reconstruction | Shared analysis of recorded JS/Wasm dispatch evidence | Analysis is shared; live Windows evidence unavailable | PARTIAL | Cross-platform golden evidence plus native Windows-produced input |
| Deobfuscation | Shared backend/worker analysis | Mostly platform-neutral code, but Windows backend/worker build unverified | PARTIAL | Native Windows backend test suite and golden fixtures |
| Artifact storage | Content-addressed blobs, manifest and integrity checks | Evidence formats are portable; receiver/transport and safe filesystem semantics are not | PARTIAL | Windows artifact receiver integration, hashes, ACLs, atomic persistence |
| Timeline | Normalized event timeline and correlation | Shared UI/backend logic; no Windows native capture session | PARTIAL | Timeline populated by real Windows capture |
| Request lineage | Correlated parent/request/event relationships | Shared analysis; native event source unavailable | PARTIAL | Live cross-process lineage test with stable IDs |
| Evidence browser | Browse stored sources, events and artifact metadata | Shared UI; Windows host and live store unavailable | PARTIAL | Native Windows app displays a real recording with search/filter/navigation |
| Notebook | Structured analyst workspace | Shared feature implementation, Windows host not selected | PARTIAL | Save/reopen/unsaved-work behavior on Windows |
| Collection | Evidence collection workflows | Shared UI/backend, Windows product host missing | PARTIAL | Native Windows collection flow and persistence tests |
| Analyst | Analyst tools and bounded MCP/API access | Shared backend operations; Windows session host/process boundaries missing | PARTIAL | Windows permission matrix and content-withholding tests |
| Native Console | Browser-native Console bridge | Rust process/session code and Brave bridge have Unix dependencies | MISSING | Windows launch, command/answer framing, timeout, cancellation and cleanup tests |
| Live session lifecycle | Launch matched browser, manage profile, broker, receiver, stop/drain/cleanup | macOS launcher path only; process groups/signals/UDS block Windows | MISSING | Real Windows start/pause/stop/crash/retry/expiry lifecycle |
| Export | Export evidence packages/traffic copies | Shared format code exists; Windows safe-save behavior is not verified | PARTIAL | NTFS ACL, atomic replacement and export compatibility tests |
| Process cleanup | Own and stop complete browser/helper process trees | Unix process-group implementation | MISSING | Job Object containment, descendants, timeout and forced cleanup tests |
| UI | Shared HTML/CSS/JS research UI | Browser development UI exists; native shell is Swift/AppKit/WKWebView | PARTIAL | Native Windows host preserves every supported workflow and keyboard behavior |
| Packaging | Paired Brave + Origin Trace release, checksum/provenance | macOS bundle scripts/release; no Windows installer | MISSING | Clean install, upgrade, rollback, uninstall, pair validation and checksum checks |
| Security / privacy | Loopback/user-only transport, session authorization, bounded capture | Current POSIX controls cannot be assumed on Windows | MISSING | ACL, peer identity, remote rejection, session/token and content-boundary tests |

## Current verified totals

No feature is currently `VERIFIED` on native Windows. No Windows CI or live Windows session was run for this baseline. The status column must only move forward with the evidence defined above; a compile-only result can at most support `IMPLEMENTED` or `TESTED`, not `VERIFIED`.


## Updated evidence snapshot — 2026-12-26

| Area | Latest evidence | Status |
|---|---|---|
| Local IPC Named Pipes | Windows Server 2022 MSVC/CTest and authenticated pipe coverage | TESTED (component) |
| Token storage / stop primitives | Windows CSPRNG, user ACL and stop-event component tests | TESTED (component; service reason semantics still open) |
| EvidenceGuard storage helpers | Native tests for inspect, enumerate, free space, no-replace publish, remove and ReadAt pointer preservation | TESTED (component) |
| Artifact backend | Windows MSVC build plus receiver storage/reopen/duplicate smoke test | TESTED (storage path) |
| Event Broker production executable | MSVC compile target passes | IMPLEMENTED / COMPILED; runtime service not verified |
| Artifact Receiver production executable | MSVC compile target passes | IMPLEMENTED / COMPILED; runtime service not verified |
| Named Pipe → receiver → ACK combined service flow | Not yet run | NOT_STARTED |
| Rust process tree / session lifecycle | Not yet ported/verified | NOT_STARTED |
| Browser IPC clients / native Brave build | Not yet ported/verified | NOT_STARTED |
| Live Windows capture-to-evidence E2E | Not run | NOT_STARTED |
| Native Windows host / installer | Not done | NOT_STARTED |

The full product remains **0% VERIFIED**. A component test or executable compile does not prove a running service or end-to-end browser capture. The latest Windows build/test evidence is [workflow #51959025225](https://github.com/damian2603/reverse-engineering-browser/actions/runs/51959025225).


## Updated parity evidence — 2026-12-26 17:42 CET

The earlier statements in this file that describe the Windows IPC as isolated or say no Windows CI exists are historical and superseded by this update.

| Feature / layer | Current evidence | Status |
|---|---|---|
| Named Pipe transport, token storage, stop/cancellation primitives | Native Windows MSVC/CTest runs passed | TESTED (component) |
| Event Broker and Artifact Receiver | Production sources use typed IPC; native MSVC targets compile | IMPLEMENTED / COMPILED; service runtime not verified |
| EvidenceGuard and artifact persistence | Windows implementation and native component/storage smoke tests passed | TESTED (component) |
| Native Console C++ helper | Windows Named Pipe/Win32 stdio path present; C++ target builds in #51975452771 | COMPILED; not runtime-integrated with Rust session |
| Rust backend crate | `cargo check --locked --lib` fails with 77 errors on native Windows in #51975452771 | BLOCKED |
| Live Wasm IPC | Unix sockets and uid-based peer checks remain | MISSING on Windows |
| Native debugger pause IPC | Unix sockets and uid/mode checks remain | MISSING on Windows |
| Native Console Rust process/session | Unix process groups, filesystem socket and Unix permissions remain | MISSING on Windows |
| Recording replay filesystem | POSIX open flags and positional-read APIs remain | MISSING on Windows |
| VM replay process supervision | POSIX process groups/signals/waitid and Unix path APIs remain | MISSING on Windows |
| Brave IPC clients and pinned instrumented browser build | Not yet built/verified on Windows | NOT_STARTED |
| Full browser-to-evidence E2E | Not run | NOT_STARTED |
| Native host / installer | Not implemented | NOT_STARTED |

**Current product parity remains 0% VERIFIED.** Component-level work is real and tested, but the backend crate does not yet compile on Windows and there is no real instrumented Brave capture path. The current backend compile blocker is tracked as WIN-B-018 in `BLOCKERS.md`; use `PROGRESS.md` as the task ledger and `AGENT_HANDOFF.md` for continuation.

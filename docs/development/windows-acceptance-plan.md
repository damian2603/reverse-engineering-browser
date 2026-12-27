# Windows acceptance and installer plan

This plan defines what must be proved before the Windows port is called
accepted, and the packaging decisions that follow from that proof. It does not
claim any of it passes today. The macOS reference points are the
[complete-recording live check](complete-recording-live-check.md), the
[capture-completeness contract](capture-completeness.md), the
[paired release procedure](paired-release.md), and
[Brave distribution builds](brave-distribution.md). Authorization and capture
boundaries stay governed by [`SAFETY.md`](../../SAFETY.md): acceptance uses
owned or explicitly authorized pages, plus the local fixtures below.

Current verified base (2026-12-26): Windows C++ CI green at `88811693`
(build, CTest, broker/receiver/recorder/console e2e in
[`tests/windows_e2e.py`](../../tests/windows_e2e.py)); overlay slices A-D,
hardening, and the launcher draft
([`scripts/windows/`](../../scripts/windows/README.md)) landed at
`c9a426c9`. Not yet proved: a real Brave build on Windows, capture from that
Brave into evidence and any installer. The Rust backend is green on
Windows (run 52038349041, 1713 passed) and PR #2 is merged. Browser capture on Windows does not work yet.

## Acceptance gates, in order

Each gate is independently reportable as passed, failed, unavailable, or
skipped. A later gate never upgrades an earlier failure.

### Gate 0 — standalone services (already green, keep green)

- `windows.yml` on `windows-latest`: MSVC build, full CTest, and
  `tests/windows_e2e.py` (broker clean stop record, artifact receiver storing
  3 artifacts, capture-stop named event incl. refusal when the event name is
  already held, recorder manifest closed, console token-hello peer).
- Launcher smoke (`scripts/windows/test_launcher_smoke.py`) wired into the
  same workflow once Damian/Gemini add the step and the `scripts/windows/**`
  path filter (Jaga's GitHub app cannot push workflows). Until then it is a
  local/CI-manual check, reported as such.
- Rust backend: `Windows Rust backend` workflow green (fmt, clippy, test).
  The 94 JS-worker sandbox tests stay `#[cfg(unix)]` with the fail-closed
  `contain()` refusal covered by a Windows test until the
  AppContainer/WFP sandbox exists; green must never be read as "sandbox
  works".

### Gate 1 — Brave builds and starts on Windows

Prerequisite: the build-host decision in
[windows-brave-build-plan.md](windows-brave-build-plan.md) (hosted
`windows-latest` cannot hold the ~150 GiB checkout+build).

- Pinned Brave/Chromium/V8 revisions build from a clean checkout with
  `core.autocrlf=false`; overlay and patch stacks apply in order with
  receipts, as on macOS.
- Component build launches, opens a local fixture page, and exits cleanly.
  No capture claim yet.
- The launcher's browser-identity checks refuse an older or stock Brave
  (missing `reb-recorder-socket` / `reb_recording`), naming the file — the
  refusal is a pass, as in the macOS live check.

### Gate 2 — capture to evidence, ordinary session

The core end-to-end proof, on owned fixture pages only:

1. Launcher starts broker, artifact receiver, recorder (when recording),
   backend, and Brave with one session directory (user-only DACL), one
   broker-created token, identical absolute `--socket` strings for every
   child, readiness from listening lines only (never a probe connect).
2. Open the fixture pages from `tools/first-real-recording.py` (plain JS,
   JS VM, Wasm VM, DOM, `fetch`, worker, cross-site iframe) served on
   127.0.0.1. Each page's own fixed result matches its ordinary-session
   result.
3. Evidence lands: broker event records with clean stop record, artifacts
   stored by the receiver, backend session summary and completeness answer
   readable through the loopback API and in the UI.
4. Native fingerprint events and opt-in Canvas images appear, as the macOS
   release gate requires.
5. Capture-stop through the named event ends capture cleanly; session end
   is distinguishable from capture-stop and from Ctrl+C/Ctrl+Break.
6. Second tab, reload, worker, and iframe cases keep session/navigation/
   frame/context identifiers intact across the pipe boundary.
7. No silent loss: forced queue pressure increments visible drop counters
   or emits gap markers; a full disk stops the recorder before the reserve
   and the recording says so.

### Gate 3 — complete and light recording

Mirror [complete-recording-live-check.md](complete-recording-live-check.md)
on Windows, including its exact verdict language:

- `tools/first-real-recording.py` seven cases: recording COMPLETE,
  `N of N` streams whole, `recording-verification.json` agrees
  (`complete`/`closed`/`manifest_readable` true, no incomplete or unlisted
  streams, `discarded_words` 0, stream states `ended`/`producer_gone`).
  `Recording EMPTY (0 of 0)` is a failure, not a pass.
- `get_session_completeness` agrees (`recording.state` judged,
  `complete` true, no `recording_incomplete` cause).
- Light recording: `INPUTS ONLY, STEPS NOT RECORDED`, verifier exit 3,
  every stream `light: true` with empty `not_held`; `COMPLETE` here is a
  finding.
- Site shapes (`--site-shapes`) after the seven, complete and light, once
  the required V8 patches are in the Windows build; known-failing rows are
  recorded as findings, not silently dropped.
- Replay with a `reb-replay` built from the same browser sources, when the
  replay program exists for Windows; until then replay is reported
  unavailable, and `complete` is never claimed to prove decoding.

### Gate 4 — fail-closed and negative controls

- Squatted pipe name, held capture-stop event, stale token file, wider-DACL
  session directory, non-ASCII and >260-char session paths: each refuses
  startup or fails visibly, never silently downgrades.
- Killing broker/recorder/backend mid-session surfaces in the UI and logs;
  Job Object `KILL_ON_JOB_CLOSE` leaves no orphan children.
- Clearing a session (`clear_stores`, `recording_clear`) either works on
  Windows or stays explicit HTTP 503 — no partial clear.
- Disabled capture is allocation-free and observational in probes; a page
  that truncates its ring file seals that one stream as lost (SEH fault
  guard) and the rest of the recording continues.

### Gate 5 — packaged pair acceptance

As on macOS, acceptance runs on the extracted package, not the build tree:

- Build the distribution (static, non-component, updater/Sparkle
  equivalents off) from the intended tag in a clean, trusted checkout.
- Extract the archive/installer payload to a fresh directory, run
  `--version`, then repeat Gate 2 and the seven recording cases against the
  extracted browser paired with the extracted Origin Trace.
- Record provenance beside the artifact: tag commit, pinned
  Brave/Chromium/V8 revisions, GN args, checks run, SHA-256 of every
  shipped file (the Windows analogue of
  `tools/write-brave-provenance.py` output and `SHA256SUMS`).
- Fresh-profile and persistent-profile sessions both work; the profile is
  separate from the researcher's own browsers, with the mock-keychain
  equivalent decided explicitly for Windows (no silent use of the user's
  credential store).

## Installer options

The macOS shape today is two ZIPs (Brave app, Origin Trace app) plus
provenance and `SHA256SUMS`, ad-hoc signed, not notarized, published as a
paired prerelease. Windows should start from the same honesty level and
only add installer machinery when it buys something concrete.

| Option | Buys | Costs / risks | Verdict |
| --- | --- | --- | --- |
| ZIP (portable) | Parity with macOS today; no admin, no registry, trivially inspectable; extracted-copy acceptance is natural | No Start-menu entry, no uninstaller, SmartScreen warning on first run if unsigned; user manages updates | **First**: ship the paired ZIPs exactly like macOS |
| Inno Setup / NSIS per-user installer | Start-menu/desktop shortcuts, uninstaller, file associations, per-user install without admin; mature, scriptable in CI | Another toolchain to pin and audit; installer itself needs signing or SmartScreen still warns; silent-update story still manual | **Second**, once Gate 5 passes and people beyond Damian install it |
| MSIX | Clean install/uninstall, containerized identity, Store-ready | Packaging identity and capability declarations fight the harness shape: child processes, named pipes, Job Objects, writing session evidence outside the container, launching a second large browser; signing mandatory; sideloading friction | **Not now**; revisit only if Store distribution becomes a goal |
| MSI (WiX) | Enterprise deployment, Group Policy | Heaviest authoring/maintenance for a research tool; per-machine install needs admin | No, unless an institution asks |

Layout inside the ZIP/installer mirrors the macOS bundle contents
(`scripts/build-research-app.sh`): Origin Trace host (the WebView2 shell
on Windows), backend, VM analyzer,
API, decoder, broker, artifact receiver, recorder, recording verify,
native console, deobfuscator, research-ui assets, launcher, licenses
(Triskel MPL-2.0, {fmt} MIT, agent-runtime licenses), and the replay
program when paired. Helpers must be found relative to the host executable,
never the source tree. The Brave ZIP stays a separate paired artifact with
its own provenance; the installer must refuse or warn on a mismatched pair,
as the companion release does on macOS.

## Signing decision points

1. **Unsigned development preview** (starting point, like ad-hoc macOS):
   ZIPs with SHA-256 + provenance, release notes disclose unsigned status.
   Acceptable for Damian and named testers; SmartScreen "unknown publisher"
   is expected and documented, never worked around by instructing users to
   disable protections.
2. **Authenticode with an OV certificate**: removes "unknown publisher",
   SmartScreen reputation still builds over downloads/time. Needs a legal
   entity or individual identity verification, cert storage, and signing in
   CI with the key never in the repo.
3. **EV certificate / Azure Trusted Signing**: immediate SmartScreen
   reputation (EV) or managed signing identity (Trusted Signing, eligibility
   and region permitting). Cost and identity requirements are Damian's
   decision, not an engineering default.
4. **What gets signed**: installer/ZIP payload executables (host, backend,
   services, console, verifier) and the Brave binaries if distributed.
   Signing must happen before provenance hashes are recorded, and the
   extracted-package acceptance (Gate 5) runs on the signed bytes.
5. **Timestamping** (RFC 3161) on every signature so artifacts stay valid
   after cert expiry; verify with `signtool verify /pa` in the release
   gate and record the signer identity in provenance.

No signing choice may weaken the pair checks: an unsigned-but-pinned pair
is preferable to a signed-but-unpinned one.

## WebView2 host scope

The macOS host (`apps/research-ui/macos/`, Swift/AppKit/WKWebView) does far
more than show a page: `reb://` scheme routes to packaged assets and the
stored-evidence backend, live-session coordination, settings panes,
agent bridge, HAR save, close guard, workspace lease. A Windows host is a
parity project, not a window wrapper. Scope it in slices:

1. **Loopback-first (no native host)**: backend serves the UI on loopback,
   launcher opens it in the paired Brave or the default browser. This is
   enough for Gates 2-4 and must not block acceptance. The UI already runs
   over HTTP in live sessions on macOS.
2. **Minimal WebView2 shell** (landed): `apps/windows-host` —
   `reb-windows-host.exe`, a window whose WebView2 control is pinned to
   the backend's numeric-loopback origin (no virtual-host mapping yet;
   the backend serves the UI, as in slice 1), single-instance per
   profile, and clean shutdown through the launcher contract
   (`run_live_session.py --webview-host`: closing the window ends the
   session, stopping the launcher closes the window first). Runtime
   strategy: evergreen by default, fixed-version via `--runtime-dir`;
   whether the ZIP ships a fixed runtime remains Damian's packaging
   decision, and the shell names a missing/too-old runtime instead of
   opening blank. CI proves it with a hidden-window smoke test against
   a loopback fixture whose outward attempts must be blocked
   (`scripts/windows/test_webview2_host.py`); a real session in the
   shell on a Windows machine is still unproved, like Gate 2 itself.
3. **Native parity**: settings panes, session panel, close guard, HAR
   save dialogs, agent bridge, stored-evidence offline mode. Each piece
   lands only with its Windows acceptance check; anything absent is
   visibly absent, not silently degraded.
4. **Security boundary** (landed with slice 2): WebView2 content is the
   local UI only; captured page content is inserted as text, never
   executable HTML (same rule as macOS); no remote debugging port, no
   host objects or web messages, so no bridge lets page content reach
   the host. Navigation, frames, new windows, downloads, permissions,
   basic auth and subresources outside the pinned loopback origin are
   cancelled or denied in the shell (`apps/windows-host/README.md`).

"Origin Trace on Windows" means launcher + backend + the minimal
WebView2 shell (or the loopback UI in a browser); it is not the macOS
host, and release notes must say exactly that until slice 3 lands.

## Decisions needed from Damian

1. Brave build host (self-hosted runner vs manual builds) — blocks Gate 1.
2. Signing level for the first Windows preview (unsigned ZIP vs OV/EV/
   Trusted Signing) and whose identity signs.
3. Installer step timing: ZIP-only first (recommended) vs Inno Setup from
   the start.
4. WebView2 runtime in the ZIP: evergreen (current default) vs shipping
   a fixed-version runtime the shell loads via `--runtime-dir`.
5. Whether the Windows pair publishes on the same prerelease cadence as
   macOS paired releases, with the same provenance disclosure.

## Out of scope here

Brave build tooling details ([windows-brave-build-plan.md](windows-brave-build-plan.md)),
overlay client slices ([windows-overlay-plan.md](windows-overlay-plan.md)),
the JS-worker sandbox design, and store distribution. This plan is the
acceptance and packaging contract those slices feed into.

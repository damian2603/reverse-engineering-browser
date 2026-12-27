# Windows live-session launcher (draft)

`run_live_session.py` is the Windows counterpart of
`scripts/run-live-session.sh`, landed on `windows-port-jaga`.
Python over PowerShell: pure logic is unit-testable anywhere
(`test_run_live_session.py`), Win32 parts are small `ctypes` calls, and
argument quoting is `subprocess` list form instead of shell strings.

Implemented: user-only session directory (protected DACL, refuses an
existing directory), identical absolute `--socket` strings for every child,
broker-created token file validation (stale token refused), listening-line
readiness (never a probe connect), one Job Object with
`KILL_ON_JOB_CLOSE` for all children, capture-stop through the named event
opened `EVENT_MODIFY_STATE`-only, fail-closed startup, and the session summary and recorder drain/verify
below.

Brave starts last (after the backend endpoint), when `--brave-binary` is
given: profile defaults to a fresh user-only `brave-profile/` inside the
session directory (`--brave-profile` for a shared one), switches mirror
`scripts/live-session/browser.sh` including the identical `--reb-*-socket`
strings, recording mode adds `--reb-complete-recording` +
`--reb-recorder-socket` + `--v8-cache-options=none`, `--native-console`
reads the live Console binding back before Brave starts (the backend
publishes `native-console/binding` or `binding.absent`, as in
`helpers.sh`; Brave gets the console switches only from a binding that
validates whole, and an absent, late or malformed one grants nothing
while capture still starts, with the summary saying so; it refuses to
start without `--brave-binary`; document-start permission mirrors
macOS, on by default with `REB_CONSOLE_DOCUMENT_START=0` or
`--no-console-document-start` opting out, the backend labelled
`--session-document-start` and Brave given
`--reb-native-console-document-start` only inside a validated
binding), `--native-debugger` turns on the pausing
debugger experiment (Brave gets `--reb-native-debugger=<socket>`, the
backend `--native-debugger-socket` with the identical absolute string
inside the session directory, so both derive the same named pipe; it
refuses to start without `--brave-binary`, and off by default neither
side is told anything), and `--start-url` opens one page.
Shields filter lists mirror `scripts/live-session/shields-lists.sh`:
`--brave-components DIR` (or `REB_BRAVE_COMPONENTS`, unset after it is
read, as on macOS) names a prepared folder for this one session and
implies `--shields-lists`. The folder must hold exactly one version of
Brave's catalog (`gkboaolpopklhgplhaaiboijnklogmbc/<version>/list_catalog.json`
beside its `manifest.json`) and of the default list
(`iodkpdagapdfkphljnddpjlldadblomo/<version>/list.txt` beside its
manifest), the VM analyzer is asked `--check-filter-lists DIR
--filter-profile PROFILE` and a refusal ends the start with its cause,
the lists an earlier session installed (named in the profile's
`origin-trace-shields-lists` marker) and every `*/adblock_cache` are
removed — nothing through a symlink or junction — and the prepared
components are staged in the profile, named in the marker, then moved
in as their only version, all before the broker and Brave start.
Without a folder the session runs without lists, on a used profile
too: the clear still runs. The component updater is pointed at an
unused loopback port and startup waits up to 30s for both compiled
adblock engines, reporting `loaded` or explicitly `not_confirmed`;
the default list's version and SHA-256, the component count and the
profile's own custom/subscribed filter counts are stored as
`shields_lists` in `capture-configuration-v1.json` (written before
the broker starts, rewritten with Brave's answer) and named in the
start summary. `--shields-lists` alone keeps its earlier meaning:
load whatever lists the profile already holds, uninstalled and
unnamed. The profile claim mirrors macOS: the folder is validated,
then the profile is claimed (`.origin-trace-launch` naming the
launcher's PID and start time, taken under a kernel lock on
`.origin-trace-launch.lock`; a live holder is waited for up to 10s
and then refused by PID, a stale claim is taken over), then the
analyzer checks the lists against the claimed profile. The claim is
released when the session stops, and only while it still names this
launcher.

The start summary mirrors `scripts/live-session/summary.sh` for the
switches this launcher owns: session id, the four stores, Brave and its
log, category mask, duration, profile kind, Shields state, recording mode
and its warning, native Console, the pausing debugger state, and how to
turn the off switches on. It claims nothing about switches that do not
exist on Windows yet (canvas, request content).

Stopping mirrors `scripts/live-session/cleanup.sh`, in order: Brave first
(so its last records reach the broker while the broker still reads), then
broker/receiver/console/backend/VM analyzer together, and the recorder last. Every
helper runs in its own process group and is asked to end with
`CTRL_BREAK_EVENT` — the `SIGBREAK` the services install a stop handler
for — never `TerminateProcess` first, which drains nothing; kill is only
the fallback after a shared grace (middle group 5s). Brave itself is
asked to close gracefully first: `WM_CLOSE` to every visible main window
it owns (via `EnumWindows`/`GetWindowThreadProcessId`/`PostMessageW`),
a bounded 20s wait, and only then `CTRL_BREAK_EVENT`, termination and
kill, each with its own bounded wait. If no main window is found, a post
fails, or Brave does not exit in time, the launcher logs the fallback by
name instead of claiming a clean close; the broker and recorder behind
Brave are still running throughout, so its last records still land.
The backend only installs a Ctrl+C handler today, so it may not answer
`CTRL_BREAK_EVENT` and is killed after the middle group's grace; that is
the known rough edge of this slice, not a silent success.
The recorder gets 60s to drain, seal every stream and write the closed
manifest. A recorder that did not close cleanly (exit other than 0, or 3
for a full disk) is sealed by a `--recover-only` run, then
`reb-recording-verify.exe` checks the recording with
`--json-out recording-verification.json` and
`--browser-status <recorder socket>.browser-status` (15-minute bound, as
on macOS), writing `recording-verification.txt` beside the recording. The
end summary prints the one-line verdict in the macOS shape —
`Recording COMPLETE …; N of M streams are whole. Report: …`, `EMPTY` when
no page thread stored a stream, with the full-disk suffix when the
recorder stopped for the reserve — plus the browser's
`REB_TRANSPORT_LOSS`/`FLUSH` note when its log carries one. The verifier
binary is required only when recording is on.

`--webview-host` opens the Origin Trace UI in the minimal WebView2 shell
(`apps/windows-host`, `reb-windows-host.exe` from the build directory):
started after the backend endpoint is ready, pointed at the endpoint
file, pinned to that loopback origin. Closing its window ends the
session through the usual stop order; stopping the launcher closes the
window (`WM_CLOSE`) before the middle group. A shell that exits during
startup (missing WebView2 runtime, second instance) fails the session
visibly instead of leaving it windowless. Without the flag the loopback
UI is opened by hand, as before.

The VM analyzer (`origin-trace-vm.exe`, beside `--backend` by default,
`--vm-analyzer` to override) starts after the recorder and follows the
session like on macOS (`--follow <launcher pid>`); it stops with the
middle group so its last look reads the final events, and the launcher
refuses to start without it.

Not yet: recorder restart while Brave runs. The remaining Windows parity queue (Brave artifact and
acceptance, live Wasm instance entry, replay sandbox, signing and
WebView2 decisions) is
[`docs/development/windows-parity-audit.md`](../../docs/development/windows-parity-audit.md).

Validation so far: pure-logic unit tests on Linux, including the pinned
capture-stop hash vectors from `tests/local_ipc_test.cpp`, the summary and
verdict lines, `finish_recording` against fake recorder/verifier
processes (drain signal, recover-only after a bad exit, reports written),
the Brave `WM_CLOSE` close order against an injected fake Win32
layer (all main windows posted, no-window/timeout fallbacks logged,
bounded waits), and Shields list installation against synthetic
prepared folders (catalog/default validation, the analyzer check
through an injected runner, clearing prior lists and compiled caches,
marker-before-move, link refusals, read-only sources, the stored
configuration). The Win32 layer (DACL, Job Object, event,
`CTRL_BREAK_EVENT` drain, real `WM_CLOSE` against Brave, junction
handling in the profile) is unexercised until it runs on Windows CI
or a Windows machine; do not claim otherwise. In particular the smoke test's new assertions — recorder exits
0 on the drain signal and the empty recording verifies as `EMPTY` — are
written for Windows CI and have not run there yet.

## Launcher smoke test

`test_launcher_smoke.py` starts broker + artifact receiver + recorder
through the launcher logic above (no backend, no Brave), waits for each
listening line, signals capture-stop, and asserts the broker exits 0 and
every child stops with its listening line in the log. Its stop drains the
recorder last and verifies the recording, asserting the `EMPTY` verdict,
both `recording-verification` reports and a clean recorder exit. It skips
cleanly
off Windows:

```sh
python scripts/windows/test_launcher_smoke.py build-windows/Release
python scripts/windows/test_launcher_smoke.py build-windows/Release --check-plan
```

Wired into Windows CI by Gemini (launcher smoke step + `scripts/windows/**`
path filter in `.github/workflows/windows.yml`):

```yaml
      - name: Run the Windows launcher smoke test
        run: python scripts/windows/test_launcher_smoke.py build-windows/Release
```

## Release ZIP packaging

`package_zip.py` assembles the unsigned Windows preview package from a Brave
component build directory, the standalone services build directory, the
Origin Trace backend executable and the launcher:

```sh
python scripts/windows/package_zip.py \
  --brave-dir out/Component_x64 \
  --services-dir build-windows/Release \
  --backend target/release/origin-trace-backend.exe \
  --version 0.1.0 --commit "$(git rev-parse --short HEAD)"
python scripts/windows/package_zip.py --verify reb-windows-0.1.0.zip
```

Layout: `brave/` (component build, debug/link artifacts excluded), `bin/`
(broker, artifact receiver, recorder, console, decoder, WebView2 host,
backend), `launcher/run_live_session.py`, `licenses/zlib-LICENSE.txt`
(the decoder links the pinned fetched zlib statically, so no zlib DLL
ships; the CMake build writes the license beside `reb-decoder.exe`),
`licenses/webview2-LICENSE.txt` + `webview2-NOTICE.txt` (the host links
the WebView2 loader statically, so no `WebView2Loader.dll` ships; the
runtime is evergreen or `--runtime-dir`, not packaged), generated
`README-WINDOWS.md`, and `MANIFEST.json` with version, commit,
`signed: false` and per-file SHA-256. A missing `brave.exe`, service
(decoder and host included), zlib or WebView2 license, backend or
launcher refuses the package, as does a stray zlib DLL or
`WebView2Loader.dll` in the services directory, which would mean a
shared-library build this package does not carry.
`--verify` re-checks every file against the manifest and flags unlisted
files. Pure-logic tests: `test_package_zip.py`.

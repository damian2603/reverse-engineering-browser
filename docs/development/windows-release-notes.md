# Windows preview — release notes

Status: unsigned preview on branch `windows-port-jaga`. The standalone
services, Rust backend, launcher, WebView2 host and VM analyzer are
CI-verified on Windows; the instrumented Brave build and the full
capture-to-evidence acceptance run are the remaining gate before a
release ZIP is published. Nothing here claims a signed or notarized
Windows build.

## What is in the package

`scripts/windows/package_zip.py` assembles `reb-windows-<version>.zip`:

- `brave/` — instrumented Brave component build (overlay probes included)
- `bin/` — event broker, artifact receiver, recorder, native console,
  decoder, WebView2 host shell, Origin Trace backend and the VM
  analyzer (`origin-trace-vm.exe`)
- `launcher/run_live_session.py` — the Windows live-session launcher
- `licenses/` — zlib and WebView2 license/notice
- `README-WINDOWS.md`, `MANIFEST.json` — run instructions and per-file
  SHA-256 provenance (`signed: false` until a signing decision lands)

Verify before running:

```powershell
python scripts\windows\package_zip.py --verify reb-windows-<version>.zip
```

## Running a session

Requires Python 3.11+ on PATH and, for `--webview-host`, the Microsoft
Edge WebView2 Runtime. From the extracted directory:

```powershell
python launcher\run_live_session.py `
  --session-root C:\reb-sessions `
  --build-dir bin `
  --backend bin\origin-trace-backend.exe `
  --brave-binary brave\brave.exe `
  --webview-host
```

The VM analyzer starts with the session (`origin-trace-vm --follow`,
beside the backend by default, `--vm-analyzer` to override) and takes
its last look when the session stops, as on macOS. Session data is
created in a fresh user-only directory; the launcher refuses to reuse
an existing one, and non-ASCII session paths are supported end to end
(the services read their command line as UTF-8).

## Known limits of the preview

- Unsigned: SmartScreen warns on first run. Verify the manifest.
- Shields filter lists install from a prepared folder
  (`--brave-components DIR` or `REB_BRAVE_COMPONENTS`) before Brave
  starts, fail-closed, with the installed version and SHA-256 in the
  session's `capture-configuration-v1.json`; `--shields-lists` alone
  loads lists already in the profile. Either way the launcher reports
  `loaded` or `not_confirmed` explicitly. Installation against a real
  Brave artifact is part of the acceptance gate below.
- Brave is asked to close gracefully first (`WM_CLOSE` to its visible
  main window(s), bounded wait), with `CTRL_BREAK_EVENT`, termination
  and kill as logged fallbacks when no main window is found or Brave
  does not exit in time; a fallback is reported as one, never as a
  clean close. The close is unit-tested with a fake Win32 layer; it
  has not yet run against a real Brave artifact (see the acceptance
  gate below).
- The WebView2 runtime is not packaged (evergreen runtime, or a
  fixed-version one via the host's `--runtime-dir`).
- Capture acceptance on a real Brave artifact is still the open gate;
  see `windows-acceptance-runbook.md`. The full remaining-gap queue is
  [`windows-parity-audit.md`](windows-parity-audit.md).

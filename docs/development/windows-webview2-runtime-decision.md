# Windows WebView2 runtime decision

Status: **evergreen is the implemented default; decision needed from
Damian** on the two open points at the end. Nothing bundles a runtime
today: the ZIP and the Inno installer carry the shell
(`reb-windows-host.exe`, loader linked statically) and use the
Microsoft Edge WebView2 Runtime installed on the machine, refusing by
name below version 120. This document prices the alternatives so the
choice is one reply, not a research project. Companion:
[`windows-signing-decision.md`](windows-signing-decision.md) — the
installer is unsigned until that lands, which matters below.

## What the shell actually needs

The shell renders exactly one origin (the backend's loopback UI) with
no bridge from page content. It needs runtime ≥ 120 for the download
and basic-auth handlers its boundary is built on; that floor is
enforced in `RuntimeVersion` (so `--check` refuses by name, exit 4)
and passed to the loader as `TargetCompatibleBrowserVersion`. The
runtime version in use is reported by `--check`
(`runtime=… runtime_mode=evergreen|fixed`) and in the shell's Session
info, so a session record can always say which engine showed the UI.
Capture determinism lives in the pinned Brave build, not here: the
WebView2 engine only displays evidence, it never produces it.

## Options

Sizes are Microsoft's published figures (verify at packaging time):
the Evergreen Bootstrapper is ~2 MB, Fixed Version binaries are over
250 MB unpacked, and the Evergreen Standalone Installer is a large
full-runtime installer of the same order as Fixed.

| Option | Package cost | Updates / security | Offline | Failure mode |
|---|---|---|---|---|
| Evergreen as-is (today) | 0 | automatic with Edge/Windows; security fixes arrive without a REB release; a running shell keeps the old version until restarted | works if the runtime is already present (all Windows 11, eligible Windows 10); no remedy on a machine without it except a separate download | missing/too-old runtime → named refusal (exit 4) with the download page, never a blank window |
| Evergreen + bootstrapper in the installer | ~2 MB | same as above, once installed | no: the bootstrapper downloads the runtime at install time | install-time network fetch by an unsigned per-user installer; silent/enterprise installs need the download allowed |
| Evergreen + standalone installer bundled | hundreds of MB | same as above, once installed | yes | pays the Fixed-size cost for a runtime that then updates away from the bundled copy anyway |
| Fixed Version bundled (`webview2-runtime\` in ZIP/installer) | >250 MB in every ZIP and installer, before compression | **none automatic**: we own the patch cadence; every Chromium security fix waits for a REB release, and a stale engine renders captured-content-adjacent UI | yes, fully | version pinned and reproducible, but on Windows 10 an unpackaged fixed runtime ≥120 also needs `icacls` grants for AppContainer packages at install time, and it cannot run from a UNC/network path |

Sources: [Evergreen vs. fixed
version](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/evergreen-vs-fixed-version),
[Distribute your app and the WebView2
Runtime](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution?tabs=win32cpp),
[Download Microsoft Edge
WebView2](https://developer.microsoft.com/microsoft-edge/webview2/consumer/).

## Recommendation

1. **Evergreen stays the default and the only bundled shape.** It is
   Microsoft's recommended mode, it is preinstalled on the target
   machines, and the security-update story is the deciding argument:
   this shell displays a research UI next to captured evidence, so an
   engine that patches itself beats a pinned one we would have to
   re-ship on Chromium's cadence. The determinism Fixed buys is worth
   little here because the engine produces no evidence (above).
2. **Warn, don't fetch, in the installer.** Setup checks the
   documented registry keys (`pv` under the EdgeUpdate client GUID,
   per-machine and per-user) and warns below the floor, with the
   download page and the offline standalone named; it does not refuse
   (capture and the browser UI work without the runtime) and does not
   download code at install time while the installer is unsigned.
   Silent installs skip the warning; the shell still refuses by name.
3. **Fixed stays an operator escape hatch, not a package shape.**
   `--webview-runtime-dir <folder>` on the launcher (passing through
   to the shell's `--runtime-dir`) covers air-gapped or
   compatibility-locked machines with a runtime the operator supplies
   and patches. `package_zip.py` refuses a stray `msedgewebview2.exe`
   beside the services, the manifest declares
   `"webview2_runtime": {"mode": "evergreen", "bundled": false,
   "minimum_version": "120.0.0.0"}`, and `--verify` refuses an archive
   that carries a fixed runtime its manifest denies.
4. **Revisit triggers**: a target machine class without the runtime
   (LTSC/Server/clean Windows 10) becomes a real audience; an evergreen
   update breaks the shell boundary in the field (forward-compatibility
   is the accepted risk — CI's smoke test runs against the runner's
   current runtime, and the boundary handlers are feature-detected by
   `QueryInterface` at startup); or signing lands, which makes the
   bootstrapper-in-installer option respectable.

## Decision needed

- Accept evergreen-only packaging (recommendation 1), or is an
  offline-complete ZIP/installer a requirement despite >250 MB?
- If offline matters: bundle the standalone installer (evergreen
  after install) or a Fixed runtime (pinned, our patch cadence)?
- Bundle the ~2 MB bootstrapper in the Inno installer now, or only
  after signing?

Until answered, packages stay evergreen, declare it in the manifest,
and refuse by name where the runtime is missing.

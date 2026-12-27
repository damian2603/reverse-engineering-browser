# Windows acceptance runbook: from Brave ZIP to a proved session

Concrete steps for the day a Windows Brave component build exists (Azure VM
bootstrap, `scripts/windows/azure_bootstrap.ps1`). Gates and rationale live
in [windows-acceptance-plan.md](windows-acceptance-plan.md); this file is the
checklist to execute, in order, reporting each gate as passed, failed,
unavailable, or skipped. A later gate never upgrades an earlier failure.
Acceptance uses owned or explicitly authorized pages and the local fixtures
only, per [`SAFETY.md`](../../SAFETY.md).

## 0. Inputs and provenance

- [ ] `C:\reb-build\STATUS.txt` on the build VM says `state: DONE`.
- [ ] Download `brave-windows-component.zip` and its SHA-256 from
      `C:\reb-build\`; verify the hash locally before unpacking.
- [ ] Record: build commit (`windows-port-jaga` head), Brave/Chromium/V8
      pins, VS/SDK versions from the bootstrap log, ZIP size and SHA-256.
- [ ] Stop (deallocate) or delete the VM only after the ZIP and logs are
      safely off it; a guest shutdown alone still bills compute.

## 1. Package

- [ ] Build standalone services and backend from the same commit (Windows CI
      artifacts or a local MSVC/cargo build); note their commit.
- [ ] Assemble the release ZIP:
      `python scripts/windows/package_zip.py --brave-dir <component out> --services-dir <services> --backend <origin-trace-backend.exe> --version <version>`
- [ ] `python scripts/windows/package_zip.py --verify <zip>` passes
      (manifest hashes, no unlisted or missing files, `signed: false`).
- [ ] Unpack the ZIP to a fresh directory with a non-ASCII-free path first;
      repeat the smoke below from a path with spaces and non-ASCII
      characters and report both results separately.

## 2. Gate 1 — Brave starts

- [ ] `brave\brave.exe --version` (or first launch) opens with a fresh
      profile; no missing-DLL or side-by-side errors.
- [ ] A local fixture page (`python -m http.server` on 127.0.0.1) renders;
      DevTools opens; clean exit leaves no orphan processes (Task Manager /
      `tasklist`).
- [ ] Launcher identity check refuses a stock Brave (no REB switches),
      naming the file — the refusal is a pass.

## 3. Gate 2 — capture to evidence

- [ ] Start a session through the launcher
      (`launcher\run_live_session.py` with `--brave-binary`), one session
      directory, broker-created token, identical `--socket` strings.
- [ ] Readiness comes from listening lines only; no probe connects.
- [ ] Open the `tools/first-real-recording.py` fixtures (plain JS, JS VM,
      Wasm VM, DOM, `fetch`, worker, cross-site iframe) on 127.0.0.1; each
      page result matches its ordinary-session result.
- [ ] Evidence lands: broker records with a clean stop record, artifacts in
      the receiver store, backend session summary and completeness answer
      readable over loopback.
- [ ] Capture-stop (named event) ends capture cleanly and is
      distinguishable from session end and Ctrl+C/Ctrl+Break.
- [ ] Second tab, reload, worker, and iframe keep session/navigation/frame
      identifiers intact.
- [ ] No silent loss: drop counters or gap markers appear under forced
      queue pressure; nothing is dropped uncounted.

## 4. Gate 3 — recording verdicts

- [ ] Light and complete recording sessions each produce a manifest;
      `reb-recording-verify` reports complete for an intact recording.
- [ ] A bit-flipped chunk and a truncated chunk each verify as NOT
      COMPLETE with exit 1 (damage matrix, as in the C++ test).
- [ ] Recorder drain on stop finishes inside the launcher timeout; the
      session summary names the verdict explicitly.

## 4b. Gate 3b — replay acceptance prep

- [ ] `python scripts/windows/replay_acceptance.py <session> --write`
      reports `ready` only for a COMPLETE recording with capture
      provenance; a NOT COMPLETE or provenance-less session is refused
      by name (exit 1) and never replayed.
- [ ] Replay the Windows-made recording in the AppContainer sandbox;
      output stays outside the event store and recording folder.

## 5. Gate 4 — negative controls

- [ ] `scripts/windows/` negative-controls suite passes on the packaged
      binaries: capture-stop name already held, squatter pipe/token, wider
      DACL on the session directory, missing binaries, bad socket strings,
      recorder parent gone. Every refusal is visible and fail-closed.
- [ ] JS-worker sandbox proof in the packaged backend: classify/format and
      graph layout work; a worker cannot reach loopback, read the user
      profile, or spawn a child (AppContainer/LPAC, zero capabilities).

## 6. Gate 5 — packaged acceptance and report

- [ ] Repeat gates 1-4 from the unpacked ZIP on a machine without the
      build tree (no `target/`, no checkout on PATH).
- [ ] SmartScreen/unsigned-preview behaviour is observed and written down,
      not worked around silently.
- [ ] Report per gate: passed / failed / unavailable / skipped, with the
      ZIP SHA-256, commit, pins, and the exact failing step for any red
      gate. Browser capture on Windows is claimed only when gates 1-5 pass.

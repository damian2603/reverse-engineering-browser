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
opened `EVENT_MODIFY_STATE`-only, fail-closed startup with reverse-order
stop.

Brave starts last (after the backend endpoint), when `--brave-binary` is
given: profile defaults to a fresh user-only `brave-profile/` inside the
session directory (`--brave-profile` for a shared one), switches mirror
`scripts/live-session/browser.sh` including the identical `--reb-*-socket`
strings, recording mode adds `--reb-complete-recording` +
`--reb-recorder-socket` + `--v8-cache-options=none`, `--native-console`
adds the console switches, and `--start-url` opens one page.
`--shields-lists` loads lists already in the profile: the component
updater is pointed at an unused loopback port and startup waits up to 30s
for both compiled adblock engines, reporting `loaded` or explicitly
`not_confirmed`. Installing/updating Shields lists is not ported yet.

Not yet: Shields list installation, VM analyzer, native Console binding
read, session summary, recorder drain/verify on stop.

Validation so far: pure-logic unit tests on Linux, including the pinned
capture-stop hash vectors from `tests/local_ipc_test.cpp`. The Win32 layer
(DACL, Job Object, event) is unexercised until it runs on Windows CI or a
Windows machine; do not claim otherwise.

## Launcher smoke test

`test_launcher_smoke.py` starts broker + artifact receiver + recorder
through the launcher logic above (no backend, no Brave), waits for each
listening line, signals capture-stop, and asserts the broker exits 0 and
every child stops with its listening line in the log. It skips cleanly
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

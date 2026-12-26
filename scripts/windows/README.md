# Windows live-session launcher (draft)

`run_live_session.py` is the Windows counterpart of
`scripts/run-live-session.sh`, drafted in a prep clone and not yet landed.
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

Not yet: Brave launch/profile/flags, Shields lists, VM analyzer, native
Console binding read, session summary, recorder drain/verify on stop.
Those land with the overlay and launcher slices that own them; the backend
must also be green on Windows (PR #2) before this starts a real session.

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

To wire it into Windows CI, add this step to
`.github/workflows/windows.yml` after the existing end-to-end step
(workflow edits are Damian/Gemini's; Jaga's GitHub app gets 403 there).
Also add `scripts/windows/**` to the push `paths:` filters so launcher
changes trigger the workflow:

```yaml
      - name: Run the Windows launcher smoke test
        run: python scripts/windows/test_launcher_smoke.py build-windows/Release
```

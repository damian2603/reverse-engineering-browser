# Windows parity audit

Audited 2026-12-27 against branch `windows-port-jaga` head `f3e9647`
(Windows and Windows Rust backend workflows green at that head). This is
the queue of what still separates the Windows port from the macOS
product; each item names the evidence, what is missing, and the next
concrete step. Items move out only when their gate has run, not when
code for them exists. Authorization and capture rules stay in
[`SAFETY.md`](../../SAFETY.md).

## Landed since the last queue

- **Shields filter-list installation** (was: "not ported"). The Windows
  launcher mirrors `scripts/live-session/shields-lists.sh`:
  `--brave-components DIR` (or `REB_BRAVE_COMPONENTS`, read once and
  unset) names a prepared folder for one session and implies
  `--shields-lists`. The catalog
  (`gkboaolpopklhgplhaaiboijnklogmbc`) and default list
  (`iodkpdagapdfkphljnddpjlldadblomo`) must each be present in exactly
  one version beside a non-empty `manifest.json`; the VM analyzer's
  `--check-filter-lists` judges the folder against the profile
  (catalog damage, default list off, blocking off, missing enabled
  lists) and counts the profile's custom filters and subscribed lists
  without naming them. The profile is claimed before it is touched
  (one launch at a time), earlier sessions' lists and every
  `adblock_cache` are cleared even for a session without lists, links
  (junctions included) out of the profile are refused, the marker
  `origin-trace-shields-lists` is written before the first list moves
  into place, and installation happens before the broker and Brave
  start. Any failure refuses the session; nothing starts half-listed.
  Provenance: `capture-configuration-v1.json` in the session folder
  carries the `shields_lists` record (`state`, default-list version
  and SHA-256, list count, custom-filter and subscribed-list counts),
  written as `loading` before Brave starts and rewritten with
  `loaded`/`not_confirmed` after the compiled-engine wait; the start
  summary names the same state and version. The legacy
  `--shields-lists`-only mode (lists already in the profile) still
  works and says so. Unit tests cover synthetic prepared folders:
  validation refusals, the analyzer check through an injected runner,
  clearing, marker-before-move, link refusals, read-only sources and
  the stored record (`scripts/windows/test_run_live_session.py`,
  `ShieldsListsInstallTest`). Not yet proved: installation against a
  real Brave artifact (gate 1 below) — synthetic folders and CI are
  not a browser compiling the lists.
- **Graceful Brave close**: `WM_CLOSE` to Brave's visible main
  window(s) with bounded wait and logged `CTRL_BREAK_EVENT` /
  terminate / kill fallbacks; unit-tested against a fake Win32 layer,
  not yet against a real Brave artifact.

## Remaining gaps, in queue order

### 1. Brave artifact and capture acceptance (the gate)

No instrumented Windows `brave.exe` exists yet, so every
browser-facing claim above is CI- or unit-level only. The free
CircleCI route proved the build starts but cannot finish inside the
1-hour job limit, and the staged-cache variant measured NO-GO
(restore loses files; ~19 minutes of compile per job). Next step is a
decision, not code: price a paid build host, cut build scope, or wait
— then run [`windows-acceptance-runbook.md`](windows-acceptance-runbook.md)
gates 0–5 in order (package verify, Brave starts, capture to
evidence, Shields install/compile on a real profile, recording
drain/verify, WebView2 shell). Until gate 2 passes, do not describe
Windows capture as working.

### 2. Live Wasm: agent enters the real instance

The pipe host, renderer agent, dispatch-hook instance registration
and the memory/exports entry exist and fail closed
([`protocol/live-wasm-instance-v1.md`](../../protocol/live-wasm-instance-v1.md)):
identity, document epoch and signature are judged before entry, and
`entered` is reported only when an executor says the function was
entered. What is missing is the executor bound to the real instance
the dispatch hooks are attached to, so in a built Brave no memory is
read or written and no function is entered yet; commands answer
`unsupported`/`unavailable` with `entered: false`. Next step: register
the executor from the dispatch hook against the live instance
(memories, exports, functions from the real module), keeping the
fail-closed judgements, then prove read/write/call against the
acceptance fixtures once gate 1 exists. This is browser-overlay work;
it cannot be verified before the Brave artifact.

### 3. Recording replay sandbox on Windows

`tools/replay-recording.py` takes the network away with
`sandbox-exec` on macOS and `unshare` on Linux, and refuses to run
where it cannot — so on Windows replay refuses today, which is the
correct failure but not parity. Next step: a Windows isolation shape
with the same contract (no network; read only the program, V8 data,
the recording and its output folder; write only that folder; bounded
time and disk) — AppContainer with zero capabilities plus a Job
Object is the candidate already proven for the JS worker — and
`SAFETY.md` updated in the same change, since it describes what the
launcher guarantees per platform. Needs the `reb-replay` binary built
for Windows and a replay acceptance run; depends on gate 1 for a
recording made by the Windows browser.

### 4. Signing decision

Nothing is signed; `MANIFEST.json` says `"signed": false` and
SmartScreen warns on first run. Options are priced in
[`windows-signing-decision.md`](windows-signing-decision.md)
(unsigned preview now, Azure Trusted Signing first for a public
release, OV fallback, EV only for immediate reputation). Blocked on
Damian: signing identity (individual or organization), timing
(unsigned until acceptance, or sign the first installer), and annual
budget ceiling. No code until answered; the unsigned-hash path stays
either way.

### 5. WebView2 runtime decision

Evergreen is the implemented default: the shell refuses by name below
runtime 120, `--runtime-dir` accepts a fixed-version folder, and no
runtime is packaged. Open points are priced in
[`windows-webview2-runtime-decision.md`](windows-webview2-runtime-decision.md):
whether the installer carries the ~2 MB Evergreen bootstrapper (an
install-time network fetch by an unsigned installer) and whether a
fixed runtime is ever bundled (>250 MB, we own patch cadence,
AppContainer ACL grants on Windows 10). Blocked on Damian; the
evergreen default needs no decision to keep shipping.

### 6. Launcher leftovers

- Native Console binding read is ported in the launcher (bounded wait
  for `native-console/binding`/`binding.absent`, switches only from a
  validated binding), but the backend arm still publishes
  `binding.absent` on Windows: `wait_for_socket` in
  `native_console/live.rs` returns false off Unix, so no binding is
  ever published there yet and Brave starts without the switches.
- Recorder restart while Brave runs is not ported; a recorder that
  dies mid-session ends the recording, and the end summary says so
  through the recovery/verify path.
- The backend may not answer `CTRL_BREAK_EVENT` (Ctrl+C handler only)
  and is killed after the middle group's grace; known rough edge,
  logged by the stop order, not a silent success.

## Queue

1. Decide the Brave build route; produce the artifact; run acceptance
   gates 0–5. (Decision: Damian. Everything browser-facing waits.)
2. Live Wasm executor on the real instance, proved on fixtures after
   gate 1.
3. Windows replay isolation (AppContainer + Job Object) with the
   `SAFETY.md` update in the same change.
4. Signing identity/timing/budget (Damian), then sign in CI with
   timestamping and `signtool verify`.
5. WebView2 bootstrapper/fixed-runtime choice (Damian); evergreen
   ships meanwhile.
6. Backend Console binding publish on Windows, recorder restart,
   backend drain signal.

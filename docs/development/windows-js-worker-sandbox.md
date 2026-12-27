# Windows JS-worker sandbox design: AppContainer first, WFP optional

Base: `windows-port-gemini` @ `c236d4b0` (2026-12-27), read-only inspection.
Owner of the implementation: Gemini (`apps/origin-trace-backend/**`); this
document is a design draft for that slice, not code. Every path/line cited
below was verified in that tree.

## Status (2026-12-27)

Slices 1-2 of section 10 have landed on `windows-port-jaga`:
`windows_platform::spawn_contained_worker` (profile SID, exe ACL grant,
three-pipe handle whitelist, profile-folder-only environment, restricted
child-process policy, fail-closed job assigned while suspended),
`contain()` verifying the AppContainer token on Windows, and the
classify/format/graph paths wired through it (`worker::run_contained`,
graph exchange streaming over the contained pipes) with the same
deadline, cancel-by-drop and exit-code contract as Unix. The worker mode
travels in argv (flag, or the exact `__reb_javascript_worker_*` libtest
entry in a harness), never in the environment. Test un-gating (section
8.4) is done: every test gated only because `contain()` failed closed
now runs on Windows (lib 1453 -> 1553 passed, Windows Rust run
52074156309 green), including the graph layout tests. Slice 3 has
also landed (2026-12-27, Windows Rust run 52140174937 green: lib 1557
passed, 1843 total, 0 failed): the fault-injection tests are un-gated
with the fault travelling in argv (`reb-js-test-fault=...` /
`reb-graph-test-fault=...`, no leading dashes because libtest rejects
unknown options but accepts an extra filter pattern), mitigation
policies are on (extension points disabled, no remote-device or
low-label images; `BLOCK_NON_MICROSOFT_BINARIES` and dynamic-code
prohibition stay off by default, with an env-gated assessment opt-in and
probe tests ready for the real DLL set — section 11), and job
memory/CPU backstops are set (memory at the allocator ceiling plus
4 GiB so the `REBJSOOM` refusal fires first, CPU at eight times the
wall-clock deadline). LPAC was evaluated and rejected for now: the
ALL APPLICATION PACKAGES opt-out breaks `WSAStartup` inside the
worker (`WSASYSCALLFAILURE` 10107, run 52125675657), and the
contained probe needs Winsock initialized to observe the loopback
denial. The Unix-only `capabilities` fault test stays Unix; its
Windows analogue is the contained probe. Two operational notes from the un-gating:
fixture sources named by digest need `eol=lf` pinned in
`.gitattributes` or a Windows checkout rewrites them CRLF, and contained
spawns under parallel load race on profile creation / the exe ACL
grant, so both are ensured once per process and a failed spawn retries
once before failing closed.

## 1. The gap

`js_worker_alloc::contain()` (`apps/origin-trace-backend/src/js_worker_alloc.rs:18`)
is the worker-side containment entry. Its contract, from the doc comment:
"Drop inherited capabilities before reading any artifact. The worker needs
only its three anonymous pipes, memory, and the already loaded executable."

Platforms today:

- **macOS** (`contain_network`, `js_worker_alloc.rs:35`): `sandbox_init`
  with `(version 1)(allow default)(deny network*)(deny file-read*)(deny file-write*)`.
  Self-applied inside the worker, after spawn, before reading input.
- **Linux** (`js_worker_alloc.rs:66`): seccomp filter denying
  `socket`/`socketpair`/`connect` with `EPERM`, architecture pinned
  (x86_64/aarch64, x32 bit rejected, unknown ABI fails closed),
  `PR_SET_NO_NEW_PRIVS`. Also self-applied. Note Linux does **not** deny
  file access; it relies on the fd sweep in `contain()` (close every
  descriptor > 2) plus no inherited sockets.
- **Windows** (`js_worker_alloc.rs:124`): the `not(macos|linux)` arm returns
  `Err("Worker sandbox unavailable on this platform")` — fail-closed by
  design. A dedicated test pins this:
  `contain_fails_closed_on_windows_until_network_sandbox_exists`
  (`js_worker_alloc.rs:284`), including `graph_layout::worker_main() == 70`.

Callers that depend on `contain()`:

- `vm_dispatch_shape_js::worker_entry` (`vm_dispatch_shape_js/worker.rs:125`):
  classify (`--classify-javascript-worker`) and format
  (`source_format::worker_main`) workers; containment refusal exits 74,
  allocator refusal (`REBJSOOM`) exits 75.
- `graph_layout::worker_main` (`graph_layout.rs:221`): containment refusal
  exits 70, which the parent maps to HTTP 503 `DependencyUnavailable`.

Parent side today:

- `worker_command_for` (`vm_dispatch_shape_js/worker.rs:171`) re-executes
  `current_exe` (or the libtest harness with `--ignored --exact
  __reb_javascript_worker`), `env_clear()`, flag or `REB_JS_TEST_WORKER`.
- `worker::run`/`run_cancel` (`worker.rs:167`) pipes stdin/stdout/stderr,
  `kill_on_drop(true)`, Unix process group; on Windows it creates a
  `windows_platform::JobObject` (kill-on-close) but **best-effort**:
  `JobObject::new().ok()` and `let _ = job.assign_pid(pid)` — assignment
  failure is silently ignored, and assignment happens after spawn, so a
  fast worker can fork before it is in the job. For contained workers both
  must become fail-closed and pre-resume (section 5).
- The `capabilities` fault-injection test (`worker.rs`, `REB_JS_TEST_FAULT`)
  asserts the POSIX contract: environment contains only the two test vars,
  an inherited fd 198 is closed, and `TcpStream::connect("127.0.0.1:9")`
  fails with `PermissionDenied`. The Windows sandbox must satisfy the same
  three assertions in Windows terms (section 8).

Test impact: 94 tests are `#[cfg(unix)]`-gated with the comment "Requires
Windows AppContainer/WFP network sandbox; js_worker_alloc::contain()
intentionally fails closed on Windows" (73 comment sites across
`vm_opcode`, `vm`, `vm_bytecode`, `vm_effects`, `vm_dispatch_input`,
`vm_dispatch_shape_js`, `vm_document`, `source_format`, and friends).
Un-gating them is the acceptance test for this design (section 8).

## 2. The architectural constraint: containment moves to the parent

macOS and Linux let the worker contain **itself** after spawn. Windows has
no equivalent: a process cannot drop itself into an AppContainer, and
`CreateRestrictedToken` self-restriction does not block network access.
AppContainer identity is assigned by the **parent** at `CreateProcess` time
via `STARTUPINFOEX` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`.

Consequences:

1. `contain()` on Windows becomes **verification, not application**: check
   the process token really is the expected AppContainer with zero
   capabilities, and fail closed (existing exit codes 70/74) if it is not.
   This preserves the current call sites and the fail-closed property even
   if a future spawn path forgets containment — the worker refuses to read
   artifacts unsandboxed, exactly as today.
2. The parent spawn path (`worker_command_for` + `worker::run`) gains a
   Windows contained-spawn implementation. `tokio::process::Command` and
   `std::process::Command` do not expose security capabilities, handle
   lists, or mitigation policies, so this needs a `windows_platform`
   spawn helper using `CreateProcessW` directly (section 6).
3. The fd sweep (`close > 2`) has no Windows analogue inside the worker;
   its equivalent is parent-side handle-list whitelisting
   (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, section 5), so the worker never
   inherits anything but its three pipes in the first place.

## 3. AppContainer profile and capabilities

- Profile name: `reb.js-worker.v1` (versioned; bump on any capability or
  ACL change so stale profiles never silently widen). Create once per user
  with `CreateAppContainerProfile(name, display, description, NULL, 0, &sid)`;
  on `ERROR_ALREADY_EXISTS` derive the SID with
  `DeriveAppContainerSidFromAppContainerName`. Profile creation is
  unprivileged and per-user; it persists under
  `%LOCALAPPDATA%\Packages\reb.js-worker.v1\`, which the worker does not
  need to touch.
- **Capabilities: none.** `SECURITY_CAPABILITIES` with
  `AppContainerSid = <profile SID>`, `CapabilityCount = 0`,
  `Capabilities = NULL`. Without `internetClient` /
  `internetClientServer` / `privateNetworkClientServer`, Windows blocks
  outbound and inbound network for the process at the WFP ALE layer — this
  is the direct equivalent of macOS `(deny network*)` and the Linux
  seccomp socket denial, including loopback (the `capabilities` test's
  `127.0.0.1:9` connect must fail).
- File access: an AppContainer process can only open objects whose DACL
  grants its package SID (or `ALL APPLICATION PACKAGES` / `ALL RESTRICTED
  APPLICATION PACKAGES` as applicable), plus read/execute on system
  directories. User profile, session/evidence stores, and temp are denied
  by default — stronger than Linux, matching macOS
  `(deny file-read*)(deny file-write*)`. The worker needs no file access:
  source arrives on stdin, reply leaves on stdout.
- Registry: virtualized per-profile; the worker must not depend on real
  `HKCU` values. `env_clear()` already removes environment dependence;
  keep it.
- Less-privileged AppContainer (LPAC, `PROC_THREAD_ATTRIBUTE_...` +
  `SECURITY_CAPABILITIES` with LPAC flag via
  `CreateAppContainerProfile` + token flags) is a possible hardening step
  later; it also removes access to some `ALL APPLICATION PACKAGES`
  resources and can break DLL loading. Start with regular AppContainer,
  evaluate LPAC against the test suite before adopting.

### Executable access — the practical blocker

The worker is `current_exe` re-executed. AppContainer needs read+execute
on the exe and every DLL it loads. System DLLs are fine. The backend exe
in an install directory is fine **only if** the installer grants the
package SID (or `ALL APPLICATION PACKAGES`) RX on that directory. In
development and CI the exe sits in `target/debug/deps/` under the user
profile, which AppContainer cannot traverse.

Options, in order of preference:

1. Grant the profile SID RX on the exe's directory at spawn time
   (parent-side, before `CreateProcessW`, idempotent ACL edit on a
   directory the parent owns). Works in CI and dev; in production the
   installer pre-grants and the runtime grant is a no-op check. Risk:
   mutating ACLs on a shared directory widens access for every file in it
   — scope the grant to the exe file itself where possible, accepting
   that DLLs beside it then need their own grants.
2. Copy the worker exe into the profile folder and run it from there.
   Clean ACL story, but "already loaded executable" becomes a copy that
   must be kept in sync and hash-verified, and the libtest harness
   re-execution path breaks.
3. Grant `ALL APPLICATION PACKAGES` RX on the install directory at
   install time only, and accept that dev/CI runs need option 1 anyway.

Recommendation: option 1, file-scoped, with the grant verified (not
assumed) before spawn; failure to grant is fail-closed (503), never a
fallback to unsandboxed spawn.

## 4. WFP: defense in depth, not the mechanism

Windows Filtering Platform filters (`FwpmEngineOpen0`, sublayer,
`FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` + `ALE_AUTH_RECV_ACCEPT`, condition on
app id or package SID, action block) require **administrator** rights to
install. A per-user desktop backend cannot add WFP filters at runtime, and
must not prompt for elevation to run an analysis worker.

Therefore:

- **Primary mechanism: AppContainer with zero capabilities.** The network
  denial is already enforced by WFP underneath (capability checks at ALE),
  just configured by the OS instead of by us.
- WFP filters are optional installer-time hardening for managed
  deployments (block by exe path even if a future bug spawns the worker
  outside the AppContainer). If added, they belong to the installer/host
  slice, with the filter GUIDs versioned and removed on uninstall. They
  must never be a runtime precondition: absence of WFP filters must not
  change worker behavior, and presence must not be required for tests.
- Windows Firewall per-program rules have the same admin problem and add
  nothing over AppContainer; do not use them.

## 5. Job Object limits and process policy

Extend `windows_platform::JobObject` (today: kill-on-close only,
`windows_platform.rs:888`) for contained workers; assignment must happen
**before** the worker runs (`CREATE_SUSPENDED` → assign → resume), and any
failure is fail-closed. Limits via `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`
and `JOBOBJECT_BASIC_UI_RESTRICTIONS`:

- `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (existing).
- `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` = 1, plus
  `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`
  (`PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`) so the worker cannot spawn
  children at all. Parser/formatter/layout workers never fork.
- `JOB_OBJECT_LIMIT_PROCESS_MEMORY` = heap ceiling
  (`machine_ceiling()`) plus a measured overhead allowance for the exe,
  stacks, and pipe buffers. The in-process allocator ceiling remains the
  primary, telemetry-producing refusal (`REBJSOOM`, exit 75); the job
  limit is the backstop that also covers non-allocator memory (mmap,
  thread stacks). Set it generously enough that the allocator always
  refuses first — if the job kills first, the parent loses the counted
  omission semantics.
- `JOB_OBJECT_LIMIT_JOB_TIME` as a CPU-time backstop aligned with the
  existing wall-clock deadline (`worker_deadline`: 300 s + 60 s/MiB);
  wall-clock stays parent-enforced.
- UI restrictions: `JOB_OBJECT_UILIMIT_ALL` (no desktop, clipboard,
  global atoms, display settings). The worker has no UI.
- Mitigation policies via `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`:
  `PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON`,
  `..._IMAGE_LOAD_NO_REMOTE_ALWAYS_ON`,
  `..._IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON`. Evaluate
  `BLOCK_NON_MICROSOFT_BINARIES` and dynamic-code prohibition against the
  actual DLL set (Triskel bridge, test harness) before enabling; the
  parser does not JIT, so dynamic code should be deniable, but this must
  be proven by tests, not assumed. The assessment prep for both policies
  (opt-in, probe, procedure) is section 11.
- Handle whitelist: `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` containing exactly
  the three pipe handles (stdin read, stdout write, stderr write), all
  created non-inheritable except through the list. This replaces the Unix
  fd sweep and the `capabilities` test's fd-198 assertion.
- Working directory: a directory the AppContainer cannot write (or the
  profile folder). Never the session/evidence directory. `env_clear()`
  stays; if the runtime needs `SystemRoot` for DLL loading, pass exactly
  that one variable and pin it in the capabilities test.

## 6. Spawn implementation shape

New `windows_platform::spawn_contained_worker` (name illustrative) used by
`worker::run` when the command is a contained worker; non-contained
workers (decoder, analyst, debugger helpers) keep today's path.

Responsibilities:

1. Ensure profile SID (create or derive), ensure exe ACL grant (section 3).
2. Create three anonymous pipes with overlapped ends for the parent
   (tokio-compatible) and synchronous ends for the child. Anonymous pipes
   work inside AppContainer via inherited handles; **named pipes are not
   needed** and should not be introduced — if a future design needs one,
   its DACL must grant the package SID and its integrity level must be
   Low, or the worker cannot open it.
3. Build `STARTUPINFOEXW` with security capabilities (zero capabilities),
   handle list (3 pipes), mitigation policy, child-process policy.
4. `CreateProcessW(CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
   CREATE_NO_WINDOW, env cleared, cwd per section 5)`.
5. Create job, set limits, `AssignProcessToJobObject`, then
   `ResumeThread`. Any failure: terminate, close everything, return the
   existing 503 `DependencyUnavailable` mapping. No partial containment.
6. Return a child handle the parent can wait/kill with the same semantics
   `worker::run` has today (deadline, cancel, bounded stdout/stderr,
   exit code). Wrapping the raw process handle into `tokio::process::Child`
   is not public API; expect a small contained-child type with
   `wait`/`kill` and tokio pipe ends, or spawn on a blocking thread.
   This is the largest implementation risk in the slice; prototype it
   against `worker::run`'s exact contract first.

`contain()` Windows arm then verifies, before reading input:

- `GetTokenInformation(TokenIsAppContainer)` == true;
- token capabilities count == 0 (or exactly the expected empty set);
- optionally, AppContainer SID equals the derived `reb.js-worker.v1` SID.
- Any mismatch: `Err`, existing exit codes (70 graph, 74 classify/format).
  This keeps a mis-spawned worker fail-closed instead of silently
  unsandboxed — the property the current stub provides.

The graph-layout worker additionally dups stdout to a private reply handle
(`graph_layout.rs` Windows arm); that logic stays, inside the container.

## 7. What containment must not break

- Allocator ceiling and `REBJSOOM` telemetry (exit 75) — unchanged,
  in-process.
- Reply protocols (`REBJS001`, format `MAGIC`, graph reply lines) —
  unchanged; pipes are the same anonymous pipes.
- Deadlines/cancel/kill-on-drop — parent-side, unchanged semantics;
  job kill-on-close also covers parent death (stronger than today's
  best-effort assignment).
- Test harness re-execution (`__reb_javascript_worker`) — the harness exe
  is also `current_exe`; ACL grant (section 3) must cover it in CI.
- `worker_entry` fault injection — `capabilities` fault becomes the
  Windows sandbox proof (section 8); `timeout`/`crash`/`protocol` faults
  are `cfg(all(test, unix))` today and need Windows equivalents
  (suspend via job, terminate, protocol garbage) or stay Unix-only with
  the parent-side behavior covered by unit tests.

## 8. Test un-gating plan

Order matters: prove containment first, then un-gate in bulk.

1. **Invert the pin test**: replace
   `contain_fails_closed_on_windows_until_network_sandbox_exists` with
   (a) a test that `contain()` in a non-contained process still fails
   closed, and (b) a contained-spawn test proving a worker spawned through
   `spawn_contained_worker` passes `contain()` verification.
2. **Capabilities proof** (Windows analogue of the `capabilities` fault):
   inside the contained worker assert env is empty (or exactly the pinned
   set), an inherited sentinel handle is absent/invalid, TCP connect to
   `127.0.0.1:9` fails (expect `WSAEACCES`/permission class — pin the
   actual error kind from a real run, do not guess), opening a file in
   the user profile fails, and creating a child process fails.
3. **Graph layout**: `worker_main` no longer returns 70 on Windows;
   layout exchange tests un-gate.
4. **Bulk un-gate**: remove `#[cfg(unix)]` + the AppContainer comment from
   the 94 tests in module-sized batches (`vm_opcode`, `vm`, `vm_bytecode`,
   `vm_effects`, `vm_dispatch_input`, `vm_dispatch_shape_js`,
   `vm_document`, `source_format`), one CI run per batch. Each batch is
   ~17 min of Windows test time until the Cargo cache saves on first
   green; batch by module, not by file, to keep failures attributable.
5. **Negative tests**: spawn with a capability accidentally added must be
   caught by `contain()` verification; job assignment failure must 503,
   not run uncontained; exe ACL grant failure must 503.
6. Keep the Unix gates' comments accurate during transition: a test is
   either gated with the reason or un-gated with containment proven —
   never un-gated "because it passes on the runner" without the
   capabilities proof in the same run.

CI notes: AppContainer profile creation works unprivileged on
`windows-latest`; the exe ACL grant (section 3, option 1) must run in the
test setup path, not as a workflow step, so local dev behaves like CI.
Antivirus/EDR on runners can slow first profile creation; cache the SID
derivation per process, not across runs.

## 9. Risks and open questions

- **Tokio integration** (section 6.6): largest unknown. Mitigation:
  prototype contained spawn + bounded read/write + deadline/cancel before
  touching call sites.
- **Exe/DLL ACLs**: grant scope creep on shared directories; DLLs loaded
  from the exe directory need the same grant. Audit the real DLL list of
  the backend and the test harness.
- **Mitigation policy compatibility**: `BLOCK_NON_MICROSOFT_BINARIES` /
  dynamic-code denial vs Triskel C++ bridge and any delay-loaded DLLs.
  Enable one policy at a time behind tests.
- **Profile persistence**: `reb.js-worker.v1` profile and folder remain
  after uninstall unless the installer deletes them
  (`DeleteAppContainerProfile`). Decide installer ownership.
- **Error-kind pinning**: network denial error (`WSAEACCES` vs
  `WSAECONNREFUSED` on loopback) must be observed on a real runner and
  pinned; the parent must map containment refusal to 503 regardless.
- **Memory limit calibration**: job process-memory limit vs allocator
  ceiling ordering (section 5) needs a measured overhead number from the
  largest test source, not a guess.
- **LPAC**: stronger, but breaks `ALL APPLICATION PACKAGES` resource
  access; evaluate only after regular AppContainer is green.
- **WFP installer filters**: optional, admin-owned, versioned GUIDs;
  never a runtime precondition (section 4).

## 10. Slice order for implementation

1. `windows_platform`: profile SID ensure + exe ACL grant + contained
   spawn prototype with its own tests (capabilities proof).
2. `contain()` Windows verification arm + inverted pin test.
3. Wire `worker::run` contained path (classify/format/graph), job limits
   fail-closed pre-resume.
4. Un-gate test batches per module (section 8.4).
5. Hardening follow-ups: mitigation policies one at a time, LPAC
   evaluation, installer profile/WFP ownership.

## 11. `BLOCK_NON_MICROSOFT_BINARIES` / dynamic-code assessment

Status: prep landed, both policies still **off by default**. The default
mitigation policy is bit-for-bit the slice-3 set (extension points off,
no remote/low-label images), pinned by
`mitigation_default_policy_is_unchanged_by_assessment_bits`. What exists
now is a way to prove or refute the two remaining policies against the
real DLL set without flipping the default first.

### Opt-in

`spawn_contained_worker` reads `REB_JS_WORKER_MITIGATION_ASSESSMENT` from
the **parent** (backend/test) process environment at spawn time:

- `block-non-microsoft` — `BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON`
  (bit 44): only Microsoft-signed images may load into the worker.
- `prohibit-dynamic-code` — `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON` (bit 36,
  Arbitrary Code Guard): no new or modified executable pages.
- `both`, or a comma-separated combination.
- Unset/empty: default policy, unchanged. Unrecognized value: the spawn
  is refused before any worker exists — a typo must not produce a false
  green. Assessment bits only ever OR onto the default; no value weakens
  it, and the spawn retry keeps the same bits (no quiet downgrade if the
  worker fails to start under the stricter policy). The worker
  environment stays the pinned profile set, so the worker cannot see or
  forge the opt-in. The first assessed spawn logs one line to the parent
  stderr so a result can be told apart from a default-policy run.

Note the worker is `origin-trace-backend.exe` re-executed (Triskel is
statically linked), and the release ZIP ships it alone in `bin/` — no
DLLs beside it. The DLL set being judged is therefore the backend exe's
import/delay-load set in the packaged layout, not Brave's DLLs (a
separate process, not contained by this sandbox).

### Probe tests

In `windows_platform::tests`:

- `mitigation_assessment_probe_reports_modules_and_dynamic_code` runs in
  the normal Windows suite under the default policy. It pins both
  assessment policies off in the worker and reports (`--nocapture`):
  loaded modules outside `SystemRoot` as `BLOCK_NON_MICROSOFT_BINARIES`
  candidates (path heuristic only — signature is not checked; a
  non-system path can still be Microsoft-signed), and whether RWX
  allocation / RW→RX protect are allowed today.
- `mitigation_assessment_strict` is `#[ignore]`d: a red result is the
  expected signal until the DLL set is proven. It spawns the probe with
  the env-selected policy (unset = both) and asserts the worker starts,
  reports the policies effective via `GetProcessMitigationPolicy`, and —
  for the dynamic-code bit — is denied executable memory. The full
  module list is printed either way; a worker killed at DLL load shows
  as a non-zero exit with no `REB-MITIGATION-PROBE-OK` marker.

### Procedure when the Brave ZIP is ready

Run on Windows, against the packaged layout (backend from the ZIP's
`bin/`, not `target/debug`), one policy at a time, then both:

1. Baseline report: run the reporting probe with `--nocapture` and save
   the candidate module list. For each candidate, check the signature
   (`Get-AuthenticodeSignature`): Microsoft-signed is fine under
   `block-non-microsoft`; anything else (unsigned, or signed by us/a
   third party) will be blocked at load and must be removed, statically
   linked, or the policy stays off.
2. Strict probe per policy, then both:

   ```powershell
   $env:REB_JS_WORKER_MITIGATION_ASSESSMENT = "block-non-microsoft"
   cargo test --lib mitigation_assessment_strict -- --exact --ignored --nocapture
   $env:REB_JS_WORKER_MITIGATION_ASSESSMENT = "prohibit-dynamic-code"
   cargo test --lib mitigation_assessment_strict -- --exact --ignored --nocapture
   Remove-Item Env:REB_JS_WORKER_MITIGATION_ASSESSMENT
   cargo test --lib mitigation_assessment_strict -- --exact --ignored --nocapture
   ```

   (Exact filter matters: the env value is process-wide, so do not run
   the whole suite in the same invocation as a one-policy assessment
   unless that is the intent of step 3.)
3. Full-path assessment: with the env set on the backend process
   (`both`), exercise classify, format, and graph layout (the Triskel
   path) from the packaged ZIP, plus the Windows Rust suite with the
   env set for the test process. Delay-loaded DLLs and rarely-hit code
   paths are the risk; the probe child alone does not cover them.
4. Interpret failures: worker exit before the probe marker / classify
   74 / graph 70 with the env set but green without it means a blocked
   image load or a dynamic-code attempt — bisect by policy (step 2),
   then by module (step 1 list, `REB-DYNAMIC-CODE-* denied error=<n>`
   lines). Do not "fix" by adding a fallback spawn without the bits.

### Criteria to flip the default

All of: strict probe green for `both` on the packaged layout; step 3
green (full Windows Rust suite + classify/format/graph from the ZIP);
candidate list from step 1 empty or every entry verified
Microsoft-signed. Then move the bits into `JS_WORKER_MITIGATION_POLICY`,
update the pinning test and this section, and delete the opt-in (or keep
it as a no-op for one release). Until then, rollback of an assessment is
simply unsetting the env var; nothing about the default path changes.

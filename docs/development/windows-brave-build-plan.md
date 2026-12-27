# Windows Brave build plan

Status: research plan; the CircleCI route in
[circleci-brave-build.md](circleci-brave-build.md) is being exercised.
Nothing here is verified by a completed Windows Brave build yet. Pins at time of writing (`browser/config/*.rev`):
Brave core `v1.99.57`, Chromium `157.0.8103.79`, V8 and depot_tools pinned by
revision. The fork is Windows-focused; macOS parity does not gate this work.

## How the macOS build works today (verified in repo)

Entrypoint `scripts/build-integrated-brave.sh` (189 lines) drives, in order:
pin checks → `scripts/bootstrap-brave.sh --init` (331 lines; applies
`browser/integration/brave/patches/init`, then Brave's own init via pnpm,
which runs depot_tools/gclient to fetch Chromium+V8) →
`scripts/sync-browser-integration.sh` (273 lines; applies the ordered patch
stacks — 36 Brave patches, 72 Chromium, 57 V8 — and copies the overlay from
`browser/integration/brave/overlay/` into `src/brave`, with receipt/intent
files for safe resume) → `scripts/brave-toolchain.sh` (624 lines;
`buildtools/mac/gn gen out/Component_arm64`, foundation-check compiling the
~60 probe objects first, then `pnpm run build`) → companion build +
`codesign --verify` of Origin Trace.app. Requirements documented in
`docs/development/integrated-brave-build.md`: Apple silicon, full Xcode,
Node >=24.16 <25, pnpm >=11.11, >=150 GiB free (200–250 recommended),
hours for a full build. Dev args: component build, `symbol_level=0`
(`docs/development/fast-browser-builds.md`). Distribution
(`scripts/package-brave-distribution.sh`): static build
(`is_component_build=false`, `target_cpu="arm64"`, `skip_signing=true`),
ad-hoc codesign, zip. No notarization in the research path.

Key property to preserve on Windows: the wrapper refuses unexplained upstream
edits, records receipts (`build/integrated-brave-*.json`), and resumes only
from recorded intent. The Windows equivalent must keep that contract, not just
"run pnpm build".

## Windows requirements (external, to re-verify against pinned Brave)

- Visual Studio 2022 (MSVC v143) + Windows 10/11 SDK, Desktop C++ workload;
  Chromium's Windows guide is the base, Brave wiki layers on top
  (https://github.com/brave/brave-browser/wiki/Windows-Development-Environment).
- Git >=2.41 (not depot_tools' bundled git — incompatible with Brave
  patching), Node v24+, Python 3; depot_tools from the pinned revision
  (`browser/config/depot_tools.rev`), on PATH front.
- Clone at drive root (e.g. `C:\reb\...`): paths >256 chars and spaces break
  Chromium tooling; enable long paths anyway; Defender exclusions for the
  worktree.
- >=150 GiB free, pagefile headroom for init; component build default,
  `pnpm run init -- --target_os=win --target_arch=x64`, then `pnpm run build`
  / `gn gen out\Component_x64` + `autoninja`.
- Signing: research build can stay unsigned/ad-hoc equivalent
  (`skip_signing=true` analogue); SmartScreen/Defender will warn on other
  machines. Real distribution needs an Authenticode cert — out of scope for
  parity, decide separately.

## CI feasibility

Standard `windows-latest` hosted runners: 4 vCPU / 16 GB RAM / **14 GB SSD**
(public repo), 6 h job cap
(https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
A Brave checkout+build needs ~150 GiB — **hosted standard runners cannot do
it**, full stop. Options, ranked:

1. **Self-hosted Windows runner** (Damian's machine or a dedicated box) with
   persistent worktree + sccache: incremental builds only, foundation-check
   (probe objects) as the per-push gate, full build nightly/manual. Matches
   the macOS carry-forward model. Risk: runner on Damian's PC must not build
   locally without his say-so — same rule as Gemini's Actions-only validation
   needs an explicit exception for a self-hosted runner.
2. **Larger hosted runners** (org/Team/Enterprise only): 16-core = 600 GB
   SSD. Per-run cold checkout still hours; cache of the worktree is not
   feasible at 150 GiB. Only viable with remote execution/sccache hit rates
   proven first.
3. **Foundation-check only in hosted CI**: gn gen + probe objects needs the
   full checkout too — same disk wall. A reduced check (overlay compile via
   standalone CMake/clang-cl, as slice A already does) is the hosted-CI
   ceiling until a self-hosted runner exists.

## Scripts needing Windows equivalents

| macOS script | Windows equivalent | Notes |
|---|---|---|
| `scripts/bootstrap-brave.sh` | `bootstrap-brave.ps1` (or Python) | init patches via `git apply` (portable), lean-sync env, pin checks; bash-isms (process substitution, flock) need replacing |
| `scripts/sync-browser-integration.sh` | Python port preferred | patch stacks + overlay copy + receipts; logic is platform-neutral, bash is the only blocker — one Python implementation for both OSes beats two shells |
| `scripts/brave-toolchain.sh` | `brave-toolchain.ps1` | `buildtools\win\gn.exe`, probe objects `.obj` not `.o`, no Xcode/node discovery via mac paths |
| `scripts/build-integrated-brave.sh` | `build-integrated-brave.ps1` | same receipt/intent contract, `out\Component_x64`, drop codesign step |
| `scripts/package-brave-distribution.sh` | later | static x64, zip; signing decision first |
| `scripts/run-live-session.sh`, `scripts/live-session/*` | launcher slice (separate plan) | Job Objects, named pipes, listening lines |

Recommendation: port sync/bootstrap logic to Python once (shared), keep thin
`.sh`/`.ps1` wrappers. That halves the receipt-contract maintenance.

## Ranked steps

1. Decide build host: self-hosted runner vs Damian's PC manual builds.
   Everything else depends on this. (Blocker: Damian decision + Actions-only
   rule exception if self-hosted on his machine.)
2. Manual first build on that host following Brave Windows wiki with pinned
   revisions, no REB patches: prove toolchain, record time/disk.
3. Python port of sync + bootstrap init-patch application; verify patch
   stacks apply clean on Windows checkout (CRLF: `core.autocrlf=false`
   mandatory, patch files must not be line-ending-mangled).
4. `brave-toolchain.ps1` foundation-check (probe `.obj` list) — first
   automated gate; wire as self-hosted CI job.
5. Integrated wrapper with receipts; component build green; runtime smoke
   (launch, capture-stop, recorder grant) before any distribution work.
6. Distribution/signing decision; installer only after acceptance.

## Blockers / risks

- Disk/time: no hosted-CI path; self-hosted is a hard prerequisite.
- Patch stacks (165 patches) were authored/applied on macOS; CRLF and
  case-sensitivity (Windows FS) can break `git apply` and GN file lists.
- Overlay POSIX assumptions are slice B–D work (separate plan); build
  tooling alone does not make capture work.
- VS2022 vs runner's VS2026 images: pin the exact VS/SDK the pinned Chromium
  157 expects; do not float.
- sccache on Windows/MSVC for Chromium is unproven in this repo; measure
  before promising incremental times.

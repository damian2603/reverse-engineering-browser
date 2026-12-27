# Windows 11 and Linux: build guide and support status

**The full Origin Trace + instrumented Brave application is currently a macOS
product. Native Windows support for the whole product still requires a port,
not just a different build command.** The standalone C++ core and services now
have a native Windows build (CMake + MSVC, named-pipe local IPC, Windows CI),
including the recorder, its verifier and the native console helper. The Rust
backend also has a native Windows build: PR #2 was merged into
`windows-port-jaga` on 2026-12-27 after a green Windows Rust backend run
(52038349041, head `e99e211c`, 1713 passed, 0 failed). The Origin Trace host
and a verified instrumented Brave build on Windows do not exist yet. The C++ tools, Rust backend and browser-based development UI
already have Linux CI coverage. Windows users can also try that smaller
development workflow inside WSL 2; it does not produce a Windows executable
or the complete research browser.

This guide addresses [issue #53](https://github.com/sunghoojung/reverse-engineering-browser/issues/53).
The native Windows section describes the `windows-port-jaga` milestone. Its
Windows workflow (`.github/workflows/windows.yml`) runs the commands below
on `windows-latest`, where the MSVC build, the portable C++ tests and the
broker/receiver/recorder/console end-to-end run pass; treat a green run on the branch, not
this guide, as the proof for any given revision. WSL has **not** been build-tested for this
guide: the WSL instructions are an adaptation of the Linux targets, not a
verified Windows release. The implementation and CI links below identify the
supported boundaries.

## Choose a route

| Goal | Current route | Limit |
| --- | --- | --- |
| Use the complete packaged product | [macOS release and setup](../../README.md#install) | Apple silicon app pair |
| Develop native helpers, backend, or shared web UI on Linux | [Linux instructions below](#linux-and-wsl-2-development-workflow) | CI covers Linux tools/backend; rendered UI acceptance runs only in the macOS app |
| Explore the same development UI from Windows 11 | WSL 2, then the Linux instructions | Linux processes inside WSL; this specific setup is unverified |
| Build the standalone C++ core, broker, artifact receiver and recorder natively on Windows | [Native Windows workflow below](#native-windows-development-workflow-core-and-services) | No backend, Origin Trace host, or capture browser yet |
| Run native Windows Origin Trace or capture from a Windows custom Brave | [Porting work below](#what-a-native-windows-port-needs) | No supported full build or installer yet |
| Build the complete instrumented browser on Linux | [Browser porting notes](#building-the-instrumented-brave-browser) | Upstream Brave supports Linux; this project's full integrated path is not verified there |

A successful `make ui` shows deterministic demo evidence. It does not enable
native fingerprint probes in ordinary Chrome/Edge/Brave. Viewing the UI in a
Windows browser does not turn that browser into the capture target.

## Native Windows development workflow (core and services)

With Visual Studio 2022 or newer (Desktop development with C++) and CMake 3.24 or
newer, from the repository root in PowerShell:

```powershell
cmake -S . -B build-windows -A x64
cmake --build build-windows --config Release --parallel
ctest --test-dir build-windows -C Release --output-on-failure
python tests/windows_e2e.py build-windows/Release
```

That builds `reb-event-broker.exe`, `reb-artifact-receiver.exe`,
`reb-recorder.exe`, `reb-recording-verify.exe`, `reb-console.exe`,
`reb-event-producer.exe`
and `reb-artifact-producer.exe` with a static CRT, runs the portable C++
test suite (including the recording ring, verifier and recorder-IPC
tests), and drives the broker, receiver, recorder and console end to end over
named pipes. The same commands are what the Windows workflow
runs on `windows-latest`.

What the port preserves from the POSIX services:

- **Local IPC.** `--socket PATH` names a named pipe derived deterministically
  from the absolute path (`\\.\pipe\reb-<name>-<hash>`; a path already of
  the form `\\.\pipe\NAME` is used as given). The pipe DACL grants the
  current user alone, remote clients are rejected, the first instance
  refuses a name another process already holds, and the 256-bit token hello,
  session binding and bounded handshake timeouts are unchanged. The receiver
  additionally proves the peer is the current user by named-pipe
  impersonation, as it does with peer credentials on POSIX. No socket file
  appears in the session folder, so a launcher must wait for the service's
  listening line (or retry the connect), not for a path.
- **Evidence stores.** Guard, manifest, blob and stop-record files are
  created with a protected user-only DACL; existing entries must be owned by
  the current user, have one link, not be reparse points, and grant write
  access to nobody else (SYSTEM and Administrators excepted, as root is on
  POSIX). Store ownership is a `LockFileEx` lock on the guard file. Artifact
  blobs still commit by hard link, the disk reserve reads the volume's free
  space available to the user, and file durability is `FlushFileBuffers`;
  Windows has no directory flush, so directory-entry durability rests on
  NTFS metadata journaling plus those file flushes.
- **Recorder.** `reb-recorder.exe` serves the same recording contract on
  the named pipe: ring files are fully allocated file mappings with a
  protected user-only DACL, the producer waits on the ring wake word with
  `WaitOnAddress` (`synchronization.lib`, which any target compiling the
  ring header links) and reads the performance counter through
  `steady_clock`, and a grant duplicates each ring handle into the client
  process and sends the handle values as `uint64`s trailing the reply
  struct. The folder lock is `LockFileEx`, chunk and manifest durability
  is `FlushFileBuffers` with directory entries on NTFS journaling, the
  ring-touch fault guard is structured exception handling around the
  guarded copy (in-page error and access violation only), and the
  descriptor limit is the CRT table. A mapped ring file cannot be cut or
  deleted while a view exists, so a sealed ring's blocks return when the
  recorder ends (or a later recorder removes the leftover) instead of at
  seal time; the manifest reserve already excludes them. Ctrl+Break (and
  Ctrl+C, unless `SIGINT` was inherited ignored) stops it, and it ends
  the recording when the process that started it exits, refusing to serve
  when that parent cannot be named or opened. The browser side of the
  grant is ported in the overlay (slices A-D landed), but it has not yet
  been verified inside a real Windows Brave build. [The recorder README](../../services/recorder/README.md)
  has the full list.
- **Native console.** `reb-console.exe` listens on the named pipe derived
  from `--socket`, authenticates the browser peer (current user, token,
  session) exactly as the POSIX helper authenticates its Unix-socket peer,
  and speaks the same console protocol in REPL and `--bridge` modes. The
  overlay's poll()-based console I/O is replaced on Windows by the local
  IPC transport's bounded reads/writes; in bridge mode the owner's stdin
  pipe is peeked for a Stop between 50 ms read slices, and bridge mode
  refuses to start when stdin is not a pipe (a console or a redirected
  file could never deliver that Stop). The browser side
  (the overlay's console session) is ported in the overlay, but no verified
  Windows Brave build connects to it yet; the e2e drives it with a scripted
  peer.
- **Stopping.** Console Ctrl+C and Ctrl+Break stop the broker and receiver
  with the same drain and stop record as `SIGINT`/`SIGTERM`. The broker's
  capture-stop that leaves the browser running is a named event instead of
  `SIGUSR1`: before its listening line the broker creates the manual-reset
  event `Local\reb-capture-stop-<hash>` (FNV-1a 64 over the UTF-16 code
  units of the absolute `--socket` path, ASCII lower-cased, `/` normalized
  to `\`; a `\\.\pipe\NAME` path is hashed as given), with a protected
  DACL granting the current user alone, and refuses to start when that name
  already exists. The backend opens it with `EVENT_MODIFY_STATE` and sets
  it; the broker then runs the same capture-stop drain as on `SIGUSR1` and
  closes the event on exit. Both sides must be handed the identical
  absolute `--socket` string: the name is derived from it, not canonicalized
  beyond absolutizing, so aliases of one folder name different events and
  fail closed.
- **Decoder.** `reb-decoder` needs zlib, which a stock Windows toolchain
  does not ship, so the CMake build fetches a pinned zlib (version and
  SHA-256 in `CMakeLists.txt`) at configure time and links it statically:
  no zlib DLL to install or package beside the executable, and a changed
  download fails the configure. The build writes `zlib-LICENSE.txt`
  beside `reb-decoder.exe` for the release ZIP. For an offline or
  bring-your-own-zlib build, configure with `-DREB_FETCH_ZLIB=OFF` and
  point CMake at a zlib install with `CMAKE_PREFIX_PATH`; with neither,
  the configure fails instead of silently dropping the decoder the
  launcher requires. POSIX builds keep using the system zlib.

What does not run natively yet: the Rust Origin Trace backend, the
Origin Trace host and launcher, and the Brave overlay transport
(including its recorder client). A Windows
session therefore cannot capture from a browser today; the services are
exercised by the producer programs and the test suite.

## Linux and WSL 2 development workflow

### 1. Windows only: enter a Linux environment

Follow Microsoft's [WSL installation guide](https://learn.microsoft.com/en-us/windows/wsl/install).
For a machine without WSL, run this in an administrator PowerShell window:

```powershell
wsl --install -d Ubuntu
```

Restart if requested, launch Ubuntu, and finish creating your Linux user.
Check the distribution is using version 2 with `wsl --list --verbose` in
PowerShell. Existing WSL users can use their existing WSL 2 Linux distribution.

Run all remaining shell commands in **Linux/Ubuntu**, not PowerShell, Command
Prompt, Git Bash, or a Windows Python/Node installation. A native Linux machine
can start at step 2.

### 2. Install the small-workspace dependencies

For Ubuntu/Debian, the base packages are:

```sh
sudo apt-get update
sudo apt-get install --yes \
  build-essential git python3 python3-venv curl ca-certificates \
  pkg-config zlib1g-dev
```

Also install, **inside Linux/WSL**:

- A current stable Rust toolchain through the official
  [Rust installation instructions](https://rust-lang.org/tools/install/).
  Both crates use edition 2024, and locked Oxc dependencies can require a newer
  compiler than the distribution's packaged Rust. Keep the committed Cargo
  lockfiles; do not remove them to work around an old compiler.
- [Node.js](https://nodejs.org/en/download) 22 or newer for test tooling and the
  development workflows. Node 24 is a useful common choice. The separate Brave
  bootstrap is stricter: it currently requires Node `>=24.16.0` and `<25`.

If Rust is already managed with rustup, select an updated stable toolchain for
this terminal:

```sh
rustup toolchain install stable
export RUSTUP_TOOLCHAIN=stable
```

Check the tools resolve to Linux executables and are available:

```sh
command -v c++ make git python3 node cargo
c++ --version
node --version
rustc --version
cargo --version
```

The small workspace does not need Xcode, Visual Studio, pnpm, or the massive
Brave/Chromium checkout. Cargo downloads its locked dependencies on the first
build, so that build needs network access and space for Rust build outputs.

### 3. Clone onto the Linux filesystem

```sh
mkdir -p ~/src
cd ~/src
git clone https://github.com/sunghoojung/reverse-engineering-browser.git
cd reverse-engineering-browser
git rev-parse HEAD
```

In WSL, keep the checkout and session/workspace stores under your Linux home
(e.g. `~/src`), rather than `/mnt/c`. Microsoft's
[filesystem guidance](https://learn.microsoft.com/en-us/windows/wsl/filesystems)
recommends this for Linux performance; this project also relies on Unix file
ownership, permissions, locks and local sockets. Network shares and mounted
Windows filesystems are not validated evidence/workspace stores.

### 4. Build and run the development UI

**Use a development checkout.** `make e2e` and `make ui` overwrite
`build/sessions/demo.jsonl`, `build/sessions/origin-trace.jsonl` and
`build/sessions/request-signals.jsonl`, and delete/recreate
`build/sessions/artifacts`. Keep real evidence elsewhere before running them.

From the repository root:

```sh
make all
make origin-trace-backend deob-worker-build
make e2e
make ui
```

`make all` builds the standalone C++ tools. The next target builds the Rust
backend/analysis binaries and deobfuscation worker. `make e2e` generates and
checks synthetic event, trace, signal and artifact fixtures. `make ui` runs that
fixture setup again and starts the backend with demo evidence at:

```text
http://127.0.0.1:7319
```

Open that address in a browser; stop the foreground server with Ctrl+C.
Do not open `apps/research-ui/index.html` as a file; the interactive workspace
needs its backend.

For WSL, try the same address in your Windows browser. Microsoft's
[WSL networking documentation](https://learn.microsoft.com/en-us/windows/wsl/networking#accessing-linux-networking-apps-from-windows-localhost)
describes Windows-to-Linux localhost forwarding. If it does not connect, first
check `curl --fail http://127.0.0.1:7319/` inside WSL and the server's terminal
output. Then check your WSL localhost-forwarding configuration. Do not expose
the backend on `0.0.0.0` or forward it to a LAN: the backend intentionally accepts
only loopback hosts.

This route lets you inspect demo evidence and work on shared UI/backend code.
It does not provide the macOS menu bar, native save/close dialogs, automatic
packaged session launcher, or a working custom Windows browser. Features that
need a live custom browser, captured evidence or platform integration remain
unavailable until those dependencies are present and verified.

### 5. Validate development changes

The repository handoff gate is:

```sh
make lint
make check
make e2e
make sanitize
git diff --check
```

`make lint` additionally needs clang-format, Ruff, ShellCheck, actionlint and
Rust's rustfmt/Clippy components. Follow the pinned versions and install steps
in [CI](../../.github/workflows/ci.yml): clang-format `18.1.8`, Ruff `0.12.8`,
actionlint `1.7.7`, plus ShellCheck. Install the Python tools in a virtual
environment and put its `bin` directory on `PATH`. The existing
`make bootstrap-dev-tools` helper falls back to **Homebrew** when ShellCheck or
actionlint is missing; it is not a complete Ubuntu installer.

Rendered UI acceptance runs in the packaged macOS app (`make rendered-ui-check`);
Linux has no rendered UI gate. WSL browser/sandbox/display behavior has not been
verified here; do not disable browser security to make a failing test pass.

A missing tool, skipped test, or sanitizer restriction is not a passing check.
The [validation contract](../../AGENTS.md#validation) describes what to report.

## Why the full native Windows product does not work yet

The standalone core and services above are ported. These blockers remain:

- **Native application:** [build-research-app.sh](../../scripts/build-research-app.sh)
  exits on non-macOS hosts. The shell uses Swift/AppKit/WKWebView under
  [apps/research-ui/macos](../../apps/research-ui/macos/), `xcrun`, `.app`
  resources and `codesign`. It cannot be rebuilt unchanged as a Windows app.
- **Recorder client in the browser:** the recording service itself is
  ported, but the overlay's recorder client still receives ring
  descriptors the POSIX way and has no Windows implementation of the
  duplicated-handle grant, so a page process cannot be handed a ring.
- **Backend and safe saves:**
  [native_console.rs](../../apps/origin-trace-backend/src/native_console.rs)
  and its modules unconditionally import `std::os::unix`, and its
  [process.rs](../../apps/origin-trace-backend/src/native_console/process.rs)
  uses Unix process groups and sends POSIX signals. It is part of the
  backend, so building the Rust crate alone does not bypass the port. Other
  platform guards fail closed: for example,
  [workspace_lease.rs](../../apps/origin-trace-backend/src/workspace_lease.rs)
  rejects non-Unix cooperative saves, and safe evidence clearing is unsupported
  on non-Unix in [evidence.rs](../../apps/origin-trace-backend/src/evidence.rs).
- **Browser integration:** the probe/artifact socket clients and
  [native_local_ipc_client.cc](../../browser/integration/brave/overlay/components/reverse_engineering_browser/browser/native_local_ipc_client.cc)
  have `IS_POSIX` implementations and non-POSIX failure/no-op stubs. Even if
  those files compile on Windows, capture is not implemented there; the
  named-pipe endpoint the services now listen on is what a Windows client
  must connect to, with the same token hello. Newer
  [native_console_session.cc](../../browser/integration/brave/overlay/components/reverse_engineering_browser/browser/native_console_session.cc)
  and [native_console_io.cc](../../browser/integration/brave/overlay/components/reverse_engineering_browser/common/native_console_io.cc)
  have unguarded POSIX dependencies and are included by the browser target.
- **Launch and packaging:** `make live` depends on `app-build`;
  [run-live-session.sh](../../scripts/run-live-session.sh) defaults to macOS
  bundle paths and `open`. There is no Windows launcher, session lifecycle,
  installer, and no Windows acceptance suite for a
  captured session; the prepared Windows workflow covers the core, services and
  producers only.

Windows support in upstream Brave, Rust or C++ does not automatically port
these project-owned boundaries. Git Bash, MSYS2 or changing the compiler cannot
supply the missing application, ownership and lifecycle implementations.

## Building the instrumented Brave browser

Upstream [Brave supports Windows](https://github.com/brave/brave-browser/wiki/Windows-Development-Environment)
and [Linux](https://github.com/brave/brave-browser/wiki/Linux-Development-Environment).
Those guides build upstream Brave; they do not establish support for this
repository's overlays, services and companion app.

The project's current pins are:

- [Brave](../../browser/config/brave-core.rev): `v1.99.57`
- [Chromium](../../browser/config/chromium.rev): `157.0.8103.79`
- [V8](../../browser/config/v8.rev): `307108153d1e35e6e74528ee55f97b0cd59bf182`

Treat those files as authoritative if they change. Do not substitute today's
upstream main branch or mix a browser with an unrelated companion revision.

[brave-toolchain.sh](../../scripts/brave-toolchain.sh) currently calls its Xcode
check for every command, defaults to `out/Component_arm64`, and uses
`buildtools/mac/gn` in generation/probe checks. The integrated builder explicitly
requires Apple silicon macOS, and distribution scripts package macOS bundles.
Setting `REB_BRAVE_OUTPUT_DIRECTORY` alone does not make these scripts portable.
Bootstrap/source download success would not prove a Linux or Windows build.

There is therefore no validated full-browser command sequence for Linux or
Windows in this guide. Porting contributors should first establish an upstream
build using the requirements corresponding to the pinned source, then adapt the
project tooling and compile/test the overlays on that platform. Consult the
[upstream Chromium Windows prerequisites](https://chromium.googlesource.com/chromium/src/+/main/docs/windows_build_instructions.md)
for the Visual Studio/SDK requirements when planning a native Windows port;
current upstream requirements can drift from the pinned revision.

The project's Brave initialization guard requires at least 150 GiB free;
200–250 GiB is recommended in the [browser guide](../../browser/README.md).
Recheck upstream requirements before provisioning a porting machine. That large
checkout is unnecessary for the Linux demo workflow above.

WSL builds Linux programs, not a native Windows package. Using a Windows
`brave.exe` with Linux helpers would additionally cross filesystem, socket,
process-lifecycle and debugger boundaries that the current launcher does not
support. Cross-compiling from Linux would still require the Windows port and
Windows runtime tests; it is not a shortcut around these blockers.

## What a native Windows port still needs

The evidence formats, shared web UI, much of the analysis code, the
standalone services and the Chromium renderer/Mojo design can be reused.
The remaining staged port:

1. Port the browser's recorder client to the duplicated-handle grant
   (the recorder service, its ring, locking, drain and stop paths are
   ported; see above).
2. Port the Rust backend and Console boundaries: process supervision with
   descendant cleanup (job objects), cancellation, profile ownership,
   cooperative saves and safe evidence clearing with Windows ACL and
   reparse-point rules matching the C++ evidence guard. (The capture-stop
   named-event channel the broker's `SIGUSR1` path needs now exists on the
   broker side; the backend side is the Rust port's.)
3. Make the browser overlay transport functional on Windows (named-pipe
   clients with the token hello, debugger transport) rather than silently
   accepting its current no-op stubs, and port the native-console session
   and I/O files.
4. Start with the shared browser UI and backend. Then implement a Windows
   launcher/native host if packaged parity is needed, preserving the
   existing unsaved-work protections and explicit capture controls.
5. Make bootstrap, pin verification, overlay synchronization, GN/toolchain
   selection, executable discovery and packaging platform-aware. Keep the
   generated upstream checkout out of Git.
6. Extend Windows CI and real Windows acceptance to capture-to-evidence
   delivery, artifacts, Console, debugger, saves, failure/retry, cleanup
   and privacy controls. Verify the exact packaged browser/companion pair
   before claiming Windows support.

A Linux full-product port can reuse more of the existing POSIX transport, but
still needs portable browser-build tooling and a replacement for the macOS
launcher/native host, followed by real integrated-browser testing. Linux tool
CI is useful evidence for that work, not proof that the entire app is supported.

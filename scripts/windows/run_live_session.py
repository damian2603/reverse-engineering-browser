#!/usr/bin/env python3
"""Windows Origin Trace live-session launcher (draft, prep clone).

Python, not PowerShell: the pure logic (paths, token, command construction,
capture-stop event name) is unit-testable on any platform, and the Win32
parts (user-only DACL, Job Object, named event) are small ctypes calls.
PowerShell would make both harder to test and easier to get quoting wrong.

Contract, mirrored from scripts/run-live-session.sh + live-session/*.sh:
  * one session directory, user-only, holding stores/logs/token/endpoint;
  * identical absolute --socket strings for broker, receiver, recorder,
    console and backend (the named-pipe and capture-stop names derive
    deterministically from that string, so spelling must not drift);
  * the broker creates the token file (LoadOrCreateLocalIpcToken, 32 random
    bytes hex-encoded, user-only DACL, CREATE_NEW); the launcher refuses a
    pre-existing token file instead of reusing a stale secret;
  * readiness is the listening line in each helper's log, never a probe
    connect (a probe would consume the first pipe instance / hello);
  * every child joins one Job Object with KILL_ON_JOB_CLOSE, so closing the
    launcher (or it dying) cannot orphan helpers holding evidence stores;
  * capture-stop is signalled through the named event
    Local\\reb-capture-stop-<fnv1a64 of the canonical socket path>, opened
    with EVENT_MODIFY_STATE only, never created by the launcher;
  * any failure before Brave starts stops everything already started and
    exits non-zero: fail closed, no partial session.

Brave starts last, after the backend endpoint is ready, with the macOS
switch contract (scripts/live-session/browser.sh): user-data-dir profile,
background networking/sync/component-update off, and the --reb-* capture
switches carrying the identical socket strings. Shields filter lists
mirror scripts/live-session/shields-lists.sh: --brave-components DIR (or
REB_BRAVE_COMPONENTS) names a prepared folder for this one session, the
catalog and default list are validated, the VM analyzer checks that
Shields would block by them in this profile, the lists an earlier
session left (and every compiled adblock_cache) are removed, and the
prepared components are staged, named in the profile marker, and moved
in as their only version before Brave starts. Without a folder the
session runs without lists, on a used profile too. The component
updater is pointed at an unused loopback port and startup waits for
the compiled adblock engines, exactly as on macOS. --shields-lists
alone keeps its earlier Windows meaning: load whatever lists the
profile already holds, uninstalled and unnamed.

The start summary mirrors scripts/live-session/summary.sh for the switches
this launcher owns, and stopping mirrors cleanup.sh: Brave first, then the
broker/receiver/backend, and the recorder last -- signalled to drain and
seal (never TerminateProcess first), recovered with --recover-only when it
did not close cleanly, then checked by reb-recording-verify, whose verdict
is the end summary. Helpers run in their own process groups so the drain
signal is CTRL_BREAK_EVENT, the SIGBREAK the services install a handler
for; Popen.terminate() on Windows is TerminateProcess and drains nothing.
Brave, a GUI process with no such handler, is asked to close the way its
close button does: WM_CLOSE to every visible main window it owns, a
bounded wait, and only then CTRL_BREAK_EVENT, terminate and kill, each
with its own bound. A close that could not be posted, or that Brave did
not answer, is logged as the fallback it is, never as a graceful close.

With --webview-host the minimal WebView2 shell (apps/windows-host) is
one more child, started once the backend endpoint is ready and pointed
at the endpoint file. Closing its window ends the session through the
same stop order; stopping the launcher closes the window first
(WM_CLOSE), before the middle group, so the UI never outlives its
backend. Without the flag the loopback UI is opened by hand, as before.

The VM analyzer (origin-trace-vm --follow) runs for the whole session
like on macOS: started after the recorder, stopped with the middle
group so its last look reads what the broker and receiver stored last.

The capture configuration (capture-configuration-v1.json) is written
before the broker starts and rewritten once Brave answers about the
lists, as on macOS; captures this launcher cannot switch on are false
and their browser support unknown, never guessed.

Document-start permission mirrors options.sh: permitted by default
(REB_CONSOLE_DOCUMENT_START=0 opts out, --no-console-document-start
likewise), the backend is labelled --session-document-start, and
Brave receives --reb-native-console-document-start only inside a
validated live binding. The switch arms nothing by itself.

With --native-console the live Console binding is read back before
Brave starts, as on macOS (helpers.sh + browser.sh): the backend
publishes native-console/binding (session id, socket, token file)
or binding.absent, the launcher waits bounded for one marker, and
Brave receives the --reb-native-console* switches only from a
binding that validates whole. Absent, late or malformed is not
fatal and grants nothing: capture starts without the switches and
the summary says so, never with socket/token/session values the
launcher guessed itself. The backend is always told the Windows
Console helper by name (--native-console reb-console.exe): its own
default looks for OriginTraceNativeConsole beside the backend,
which is not the helper this package ships, so the binding would
never be armed.

With --runtime-capture the backend is labelled
--session-runtime-capture and automatically hooks WebCrypto and
header setting in observed origins; no manual hook is needed. It
implies the live Console binding and document-start permission
(native_console and console_document_start are forced on), and it
needs Brave, like --native-console. The hook is active from
injection/reload, so a first request made before injection may be
missed. Without --runtime-capture, a --native-console session can
still arm a targeted hook ("Hookuj to") from the UI. Sensitive
runtime values follow --allow-sensitive-artifacts alone: the
backend is labelled --session-runtime-sensitive whenever sensitive
artifacts are allowed, with or without automatic runtime capture,
so a targeted arm in a sensitive native-Console session is not
refused for a label the launcher withheld.

A recorder that dies while Brave runs is started again with the
identical arguments, as on macOS (session-end.sh
restart_dead_recorder): it maps the rings its producers still hold
and goes on, which is why the arguments never change. At most
three restarts, never after a clean end (status 0) or a full disk
(status 3), and a restart that cannot be recorded in the session's
recorder-restarts provenance or cannot become ready inside the
producers' wait ends the session instead of leaving Brave running
unrecorded: fail closed. The end summary names how many times the
recorder had to be started again.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import ntpath
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

OPEN_ENDED_DURATION_SECONDS = 3_155_760_000  # options.sh open_ended_duration_seconds
# options.sh REB_CAPTURE_CATEGORY_MASK default; the broker refuses a
# socket session whose mask is 0 (ParseOptions requires every socket
# option non-zero), so a 0 default could never start a session.
ALL_EVENT_CATEGORIES = 4095
TOKEN_BYTES = 32  # kLocalIpcTokenSize


class LauncherError(RuntimeError):
    """A fail-closed launcher refusal; message is operator-facing."""


# --------------------------------------------------------------------------
# Pure logic (unit-tested on Linux)
# --------------------------------------------------------------------------

def canonical_hash(text: str) -> int:
    """FNV-1a 64 over UTF-16 code units, ASCII-lowercased, '/' -> '\\\\'.

    Mirror of HashCanonicalPath in src/transport/local_ipc.cpp.
    """
    units = text.encode("utf-16-le")
    value = 14695981039346656037
    for index in range(0, len(units), 2):
        unit = units[index] | (units[index + 1] << 8)
        if 0x41 <= unit <= 0x5A:
            unit += 0x20
        if unit == 0x2F:  # '/'
            unit = 0x5C  # '\\'
        value ^= unit
        value = (value * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return value


def is_pipe_path(text: str) -> bool:
    return text.replace("/", "\\").lower().startswith("\\\\.\\pipe\\")


def capture_stop_event_name(socket_path: str) -> str:
    """Local\\reb-capture-stop-<hash>; pipe paths hash as given, never absolutized."""
    # ntpath, not os.path: socket strings are Windows paths even when the
    # pure logic is unit-tested on Linux.
    if not is_pipe_path(socket_path) and not ntpath.isabs(socket_path):
        raise LauncherError(
            f"--socket must be an absolute path or a pipe path, got: {socket_path!r}"
        )
    return f"Local\\reb-capture-stop-{canonical_hash(socket_path):016x}"


def new_session_id() -> int:
    value = secrets.randbits(64)
    return value or 1


def generate_token_hex() -> str:
    """Shape only: the broker creates the real token file. Used by tests to
    pin the format (64 lowercase hex chars) the launcher validates."""
    return secrets.token_hex(TOKEN_BYTES)


def validate_token_text(text: str) -> bool:
    stripped = text.strip()
    return len(stripped) == TOKEN_BYTES * 2 and all(
        char in "0123456789abcdef" for char in stripped
    )


@dataclass(frozen=True)
class SessionPaths:
    session_dir: Path
    session_id: int

    @property
    def store(self) -> Path:
        return self.session_dir / "events.jsonl"

    @property
    def trace_store(self) -> Path:
        return self.session_dir / "origin-trace.jsonl"

    @property
    def signal_store(self) -> Path:
        return self.session_dir / "request-signals.jsonl"

    @property
    def artifact_store(self) -> Path:
        return self.session_dir / "artifacts"

    @property
    def recording_dir(self) -> Path:
        return self.session_dir / "recording"

    @property
    def native_console_dir(self) -> Path:
        return self.session_dir / "native-console"

    @property
    def native_console_binding(self) -> Path:
        # The backend's published marker (helpers.sh): binding, or
        # binding.absent when no bridge could be armed.
        return self.native_console_dir / "binding"

    @property
    def native_console_binding_absent(self) -> Path:
        return self.native_console_dir / "binding.absent"

    @property
    def token_file(self) -> Path:
        return self.session_dir / "broker.token"

    @property
    def brave_profile(self) -> Path:
        return self.session_dir / "brave-profile"

    @property
    def endpoint_file(self) -> Path:
        return self.session_dir / "research-ui.endpoint"

    @property
    def capture_configuration(self) -> Path:
        # Beside the event store, as configuration.sh writes it; the
        # backend reads shields_lists from it (session_context.rs).
        return self.session_dir / "capture-configuration-v1.json"

    @property
    def recording_verification_text(self) -> Path:
        return self.session_dir / "recording-verification.txt"

    @property
    def recording_verification_json(self) -> Path:
        return self.session_dir / "recording-verification.json"

    @property
    def recording_browser_status(self) -> Path:
        # <recorder socket>.browser-status, as on macOS (preflight.sh): the
        # browser writes it beside the socket name it was given, which on
        # Windows is this absolute path string inside the session directory.
        return Path(self.recorder_socket + ".browser-status")

    @property
    def recorder_restarts_file(self) -> Path:
        # Provenance of every recorder restart attempt this session
        # made (see Session.restart_dead_recorder), beside the
        # recording it describes. Written before the replacement
        # recorder starts, so it never under-reports a restart.
        return self.session_dir / "recorder-restarts-v1.json"

    # Socket strings are identifiers, not files, on Windows: the pipe name
    # derives from the absolute path. One spelling, built once, shared by
    # every child. Backslashes only, so the hash input is stable.
    def _socket(self, name: str) -> str:
        return str(self.session_dir / name).replace("/", "\\")

    @property
    def broker_socket(self) -> str:
        return self._socket("broker.sock")

    @property
    def artifact_socket(self) -> str:
        return self._socket("artifacts.sock")

    @property
    def recorder_socket(self) -> str:
        return self._socket("recorder.sock")

    @property
    def console_socket(self) -> str:
        return self._socket("console.sock")

    @property
    def native_debugger_socket(self) -> str:
        # One string, two readers: Brave's overlay host
        # (--reb-native-debugger=<path>, kNativeDebuggerPauseSwitch) serves
        # the pausing-debugger pipe PipeNameForPath derives from it, and
        # the backend (--native-debugger-socket <path>) derives the same
        # name from the identical absolute string. Any respelling between
        # the two would hash to a different pipe and fail closed.
        return self._socket("native-debugger.sock")

    @property
    def live_wasm_socket(self) -> str:
        # One string, two readers, as native_debugger_socket: Brave's
        # overlay host (--reb-live-wasm=<path>, kNativeLiveWasmSwitch)
        # serves the pipe PipeNameForPath derives from it, and the
        # backend (--live-wasm-socket <path>) derives the same name.
        return self._socket("live-wasm.sock")

    def log(self, name: str) -> Path:
        return self.session_dir / f"{name}.log"


@dataclass(frozen=True)
class Binaries:
    broker: Path
    artifact_receiver: Path
    recorder: Path
    console: Path
    backend: Path
    decoder: Path
    recording_verify: Path
    # Optional so existing constructions keep working; from_build_dir
    # always sets it, and missing() requires it only with --webview-host.
    windows_host: Path | None = None
    # Sibling of the backend by default (both are Rust workspace
    # binaries); --vm-analyzer overrides. Required: a session without
    # analysis is not the session the UI promises, as in preflight.sh.
    vm_analyzer: Path | None = None

    @classmethod
    def from_build_dir(
        cls, build_dir: Path, backend: Path,
        vm_analyzer: Path | None = None,
    ) -> "Binaries":
        return cls(
            broker=build_dir / "reb-event-broker.exe",
            artifact_receiver=build_dir / "reb-artifact-receiver.exe",
            recorder=build_dir / "reb-recorder.exe",
            console=build_dir / "reb-console.exe",
            backend=backend,
            decoder=build_dir / "reb-decoder.exe",
            recording_verify=build_dir / "reb-recording-verify.exe",
            windows_host=build_dir / "reb-windows-host.exe",
            vm_analyzer=vm_analyzer or backend.parent / "origin-trace-vm.exe",
        )

    def missing(
        self, recording_mode: str = "off", webview_host: bool = False
    ) -> list[Path]:
        # The verifier is required only when a recording will be checked,
        # as in preflight.sh; a session without recording must not fail
        # closed over a binary it never runs.
        required = [
            self.broker,
            self.artifact_receiver,
            self.recorder,
            self.console,
            self.backend,
            self.decoder,
            self.vm_analyzer
            or Path("origin-trace-vm.exe (not configured)"),
        ]
        if recording_mode != "off":
            required.append(self.recording_verify)
        if webview_host:
            # The shell is required only when the session asks for its
            # window, like the verifier above.
            required.append(
                self.windows_host
                or Path("reb-windows-host.exe (not configured)")
            )
        return [path for path in required if not path.is_file()]


@dataclass(frozen=True)
class Options:
    category_mask: int = ALL_EVENT_CATEGORIES
    duration_seconds: int = OPEN_ENDED_DURATION_SECONDS
    recording_mode: str = "off"  # off | light | complete
    allow_sensitive_artifacts: bool = False
    disk_reserve_mib: int | None = None
    brave_binary: Path | None = None
    brave_profile: Path | None = None
    start_url: str | None = None
    shields_lists: bool = False
    # A prepared folder of Brave's Shields filter lists for this one
    # session (--brave-components, or REB_BRAVE_COMPONENTS as on macOS).
    # Naming one turns the lists on: shields_lists follows in
    # __post_init__, so no caller can install lists Brave then ignores.
    brave_components: Path | None = None
    native_console: bool = False
    # Permission only (options.sh REB_CONSOLE_DOCUMENT_START, default
    # on): Brave gets the switch only with a validated binding.
    console_document_start: bool = True
    # Automatic runtime capture (stage2-lite): the backend hooks
    # WebCrypto and header setting in observed origins itself, with
    # no manual hook. It rides the live Console binding at
    # document-start, so __post_init__ forces both on; naming it is
    # the operator's consent to that implication.
    runtime_capture: bool = False
    native_debugger: bool = False
    live_wasm: bool = False
    # Request initiator stacks (options.sh REB_NATIVE_REQUEST_STACKS):
    # None takes the packaged default, on when the mask holds Network
    # (256) and Artifact (1024) and dropped when this Brave predates
    # the V8 flag; True/False is the operator's explicit choice.
    request_stacks: bool | None = None
    request_stacks_explicit: bool = False
    webview_host: bool = False
    # Fixed-version WebView2 runtime folder for the shell; None is the
    # evergreen default (docs/development/windows-webview2-runtime-decision.md).
    webview_runtime_dir: Path | None = None

    def __post_init__(self) -> None:
        if self.brave_components is not None and not self.shields_lists:
            object.__setattr__(self, "shields_lists", True)
        if self.runtime_capture:
            # The automatic hook is armed through the live Console
            # binding at document-start; without either it could
            # never inject, and the summary would claim a capture
            # nothing performs. Force both, as brave_components
            # forces shields_lists above.
            object.__setattr__(self, "native_console", True)
            object.__setattr__(self, "console_document_start", True)
        if self.request_stacks is None:
            object.__setattr__(
                self, "request_stacks",
                self.category_mask & 1280 == 1280)
        else:
            object.__setattr__(self, "request_stacks_explicit", True)

    def validate(self) -> None:
        if self.recording_mode not in ("off", "light", "complete"):
            raise LauncherError(f"unknown recording mode: {self.recording_mode!r}")
        if not 1 <= self.category_mask <= ALL_EVENT_CATEGORIES:
            raise LauncherError(
                "category mask must be from 1 to "
                f"{ALL_EVENT_CATEGORIES} (the broker refuses 0)")
        if self.duration_seconds <= 0:
            raise LauncherError("duration out of range")
        if self.disk_reserve_mib is not None and self.disk_reserve_mib < 0:
            raise LauncherError("disk reserve out of range")
        if self.brave_profile is not None and not self.brave_profile.is_absolute():
            raise LauncherError("Brave profile must be an absolute path")
        if self.start_url is not None and not self.start_url.startswith(
            ("http://", "https://", "about:")
        ):
            raise LauncherError(f"start URL scheme refused: {self.start_url!r}")
        if self.webview_runtime_dir is not None:
            if not self.webview_host:
                raise LauncherError(
                    "--webview-runtime-dir needs --webview-host: without "
                    "the shell nothing would use that runtime")
            if not self.webview_runtime_dir.is_absolute():
                raise LauncherError(
                    "WebView2 runtime dir must be an absolute path")
        if self.runtime_capture and self.brave_binary is None:
            # Checked before --native-console, which runtime capture
            # implies: name the flag the operator actually passed.
            raise LauncherError(
                "--runtime-capture needs --brave-binary: the "
                "automatic WebCrypto/header hook is injected into "
                "Brave through the live Console binding")
        if self.native_console and self.brave_binary is None:
            # The binding is read back for the capture browser;
            # without Brave nothing would connect it, and the summary
            # would claim switches no browser received.
            raise LauncherError(
                "--native-console needs --brave-binary: the live "
                "Console binding is read back for Brave to connect")
        if self.native_debugger and self.brave_binary is None:
            # The backend would report the pausing debugger available for
            # a socket no Brave serves. Refuse instead of lying.
            raise LauncherError(
                "--native-debugger needs --brave-binary: Brave serves "
                "the pausing-debugger socket the backend is told about")
        if self.live_wasm and self.brave_binary is None:
            raise LauncherError(
                "--live-wasm needs --brave-binary: Brave serves "
                "the live Wasm socket the backend is told about")
        if self.request_stacks and self.request_stacks_explicit:
            if self.brave_binary is None:
                raise LauncherError(
                    "--request-stacks needs --brave-binary: Brave "
                    "records the stacks, and without it the backend "
                    "would claim a capture no browser makes")
            if self.category_mask & 1280 != 1280:
                raise LauncherError(
                    "--request-stacks requires Network and Artifact "
                    "capture categories (category mask bits 256 and "
                    "1024); add them to --category-mask or pass "
                    "--no-request-stacks")
            if request_stacks_state(self) == "browser_unsupported":
                raise LauncherError(
                    f"Brave at {self.brave_binary} does not define "
                    "--reb-request-stacks, so request stacks cannot "
                    "be recorded; use a Brave build with the flag "
                    "or pass --no-request-stacks")
        if self.brave_components is not None:
            if not self.brave_components.is_absolute():
                raise LauncherError(
                    "REB_BRAVE_COMPONENTS/--brave-components must name an "
                    "absolute folder of Brave's filter lists, and "
                    f"{self.brave_components} is not one. Prepare it first "
                    "(docs/development/brave-filter-lists.md), or leave "
                    "the lists off.")
            if self.brave_binary is None:
                # The lists are installed into the profile Brave opens;
                # without Brave nothing would load them, and a profile
                # would be rewritten for a session that never runs.
                raise LauncherError(
                    "--brave-components needs --brave-binary: the lists "
                    "are installed into the profile that Brave opens")


def broker_command(binaries: Binaries, paths: SessionPaths, options: Options) -> list[str]:
    return [
        str(binaries.broker),
        "--store", str(paths.store),
        "--trace-store", str(paths.trace_store),
        "--signal-store", str(paths.signal_store),
        "--socket", paths.broker_socket,
        "--token-file", str(paths.token_file),
        "--session-id", str(paths.session_id),
        "--category-mask", str(options.category_mask),
        "--duration-seconds", str(options.duration_seconds),
    ]


def artifact_receiver_command(
    binaries: Binaries, paths: SessionPaths, options: Options
) -> list[str]:
    command = [
        str(binaries.artifact_receiver),
        "--store", str(paths.artifact_store),
        "--socket", paths.artifact_socket,
        "--token-file", str(paths.token_file),
        "--session-id", str(paths.session_id),
        # Batch medium flushes: ack follows the OS-visible write so header
        # blocks stop queueing behind per-artifact FlushFileBuffers on
        # request-heavy pages; flush every 128 artifacts and at stop.
        "--sync-batch", "128",
    ]
    if options.allow_sensitive_artifacts:
        command.append("--allow-sensitive")
    if options.disk_reserve_mib is not None:
        command += ["--disk-reserve-bytes", str(options.disk_reserve_mib * 1048576)]
    return command


def recorder_command(binaries: Binaries, paths: SessionPaths, options: Options) -> list[str]:
    command = [
        str(binaries.recorder),
        "--socket", paths.recorder_socket,
        "--token-file", str(paths.token_file),
        "--session-id", str(paths.session_id),
        "--directory", str(paths.recording_dir),
    ]
    if options.disk_reserve_mib is not None:
        command += ["--disk-reserve-bytes", str(options.disk_reserve_mib * 1048576)]
    return command


def console_command(binaries: Binaries, paths: SessionPaths) -> list[str]:
    return [
        str(binaries.console),
        "--socket", paths.console_socket,
        "--token-file", str(paths.token_file),
        "--session", str(paths.session_id),
        "--bridge",
    ]


def windows_host_command(
    binaries: Binaries, paths: SessionPaths,
    runtime_dir: Path | None = None,
) -> list[str]:
    """The WebView2 shell against this session's backend endpoint.

    The endpoint file, not a URL the launcher assembles: the backend
    publishes the one loopback URL it actually bound, and the shell
    pins that origin and refuses everything else (apps/windows-host).
    """
    if binaries.windows_host is None:
        raise LauncherError(
            "--webview-host needs reb-windows-host.exe in the build "
            "directory; this launcher was not given one"
        )
    command = [
        str(binaries.windows_host),
        "--endpoint-file", str(paths.endpoint_file),
    ]
    if runtime_dir is not None:
        # The shell validates the folder (msedgewebview2.exe present,
        # version floor) and refuses by name; the launcher only passes
        # the operator's choice through, evergreen stays the default.
        command += ["--runtime-dir", str(runtime_dir)]
    return command


def vm_analyzer_command(
    binaries: Binaries, paths: SessionPaths, *, launcher_pid: int
) -> list[str]:
    """One analyzer for the whole session, as helpers.sh starts it.

    --follow takes the launcher pid: the analyzer re-analyzes when the
    artifacts change, looks a last time when stopped with the middle
    group (CTRL_BREAK), and ends on its own if the launcher dies first.
    """
    if binaries.vm_analyzer is None:
        raise LauncherError(
            "VM analyzer not configured: pass --vm-analyzer or place "
            "origin-trace-vm.exe beside the backend")
    return [
        str(binaries.vm_analyzer),
        "--artifacts", str(paths.artifact_store),
        "--events", str(paths.store),
        "--follow", str(launcher_pid),
    ]


_REQUEST_STACKS_PROBE: dict[tuple[str, int, int], bool | None] = {}


def _image_defines_request_stacks(image: Path) -> bool | None:
    """Whether a Brave image carries the V8 flag name, or None when
    the image cannot be read. V8 keeps each defined flag name, with
    underscores, as a string in its flag table (preflight.sh
    scan_brave_v8_image); a Brave that predates the flag stops
    parsing --js-flags at it and ignores every later entry."""
    try:
        stat = image.stat()
    except OSError:
        return None
    key = (str(image), stat.st_size, stat.st_mtime_ns)
    if key in _REQUEST_STACKS_PROBE:
        return _REQUEST_STACKS_PROBE[key]
    needle = b"reb_request_stacks"
    found: bool | None = False
    try:
        with open(image, "rb") as stream:
            tail = b""
            while chunk := stream.read(1024 * 1024):
                if needle in tail + chunk:
                    found = True
                    break
                tail = chunk[-len(needle):]
    except OSError:
        found = None
    _REQUEST_STACKS_PROBE[key] = found
    return found


def request_stacks_state(options: Options) -> str:
    """on | off | browser_unsupported, as request_stacks_state on
    macOS. The packaged default is dropped, not fatal, when this
    Brave predates the flag; an explicit request is refused in
    validate() instead. Without Brave nothing records stacks, so
    the default is off there rather than a claim."""
    if not options.request_stacks or options.brave_binary is None:
        return "off"
    if options.category_mask & 1280 != 1280:
        return "off"
    folder = options.brave_binary.parent
    images = [folder / name for name in
              ("chrome.dll", "v8.dll", options.brave_binary.name)]
    seen = [_image_defines_request_stacks(image) for image in images
            if image.is_file()]
    if any(found for found in seen):
        return "on"
    if seen and all(found is False for found in seen):
        return "browser_unsupported"
    # No readable image to judge by: the flag travels, as on macOS
    # when the V8 image cannot be located.
    return "on"


def backend_command(
    binaries: Binaries,
    paths: SessionPaths,
    options: Options,
    *,
    broker_pid: int,
    launcher_pid: int,
    artifact_receiver_pid: int | None = None,
) -> list[str]:
    command = [
        str(binaries.backend),
        "--host", "127.0.0.1",
        "--port", "0",
        "--endpoint-file", str(paths.endpoint_file),
        "--store", str(paths.store),
        "--trace-store", str(paths.trace_store),
        "--signal-store", str(paths.signal_store),
        "--artifacts", str(paths.artifact_store),
        "--decoder", str(binaries.decoder),
        "--socket", paths.broker_socket,
        "--artifact-socket", paths.artifact_socket,
        "--capture-session-id", str(paths.session_id),
        "--broker-pid", str(broker_pid),
        "--launcher-pid", str(launcher_pid),
    ]
    if artifact_receiver_pid is not None:
        # The backend pins this process's identity at startup to report
        # the receiver connected; the named-pipe endpoint leaves no file
        # for it to stat, so without the pid every live Windows session
        # read as "Artifacts offline".
        command += ["--artifact-receiver-pid", str(artifact_receiver_pid)]
    command += [
        "--native-console-live-directory", str(paths.native_console_dir),
        # Always name the Windows helper: left to itself the backend
        # looks for OriginTraceNativeConsole beside its own binary,
        # but the Windows package ships reb-console.exe, so the live
        # binding was never armed and Brave got no Console switches.
        "--native-console", str(binaries.console),
    ]
    # The backend serves the Origin Trace UI from research-ui assets.
    # In the release package they sit beside bin/ (../research-ui from
    # the backend); name them explicitly, because the backend's own
    # fallback is its compile-time source path, which does not exist
    # on the user's PC -- the 0.1.1 window showed its JSON 404
    # {"error": "Not found", "code": "unspecified"} instead of the UI.
    for ui_dir in (binaries.backend.parent.parent / "research-ui",
                   binaries.backend.parent / "research-ui",
                   binaries.backend.parent.parent / "Resources"
                   / "research-ui"):
        if (ui_dir / "index.html").is_file():
            command += ["--ui-directory", str(ui_dir)]
            break
    if options.brave_binary is not None:
        command += ["--brave-binary", str(options.brave_binary)]
    if options.brave_profile is not None:
        command += ["--brave-profile", str(options.brave_profile)]
    if options.recording_mode != "off":
        # A recording keeps request content, and the backend refuses to
        # name either recording kind without that label (config.rs:
        # session_complete_recording / session_light_recording both
        # require session_request_content).
        command.append("--session-request-content")
    if options.recording_mode == "complete":
        command += ["--session-complete-recording",
                    "--recording-directory", str(paths.recording_dir)]
    elif options.recording_mode == "light":
        command += ["--session-light-recording",
                    "--recording-directory", str(paths.recording_dir)]
    if options.console_document_start:
        # Label only, as helpers.sh: permits a confirmed rule later,
        # arms nothing now.
        command.append("--session-document-start")
    if options.runtime_capture:
        # Automatic hook in observed origins; runtime_capture has
        # already forced the binding + document-start it rides on.
        command.append("--session-runtime-capture")
    if options.allow_sensitive_artifacts:
        # Sensitive runtime values follow the sensitive-artifacts
        # consent alone, not automatic capture: a targeted
        # "Hookuj to" arm in a --native-console
        # --allow-sensitive-artifacts session (no --runtime-capture)
        # must carry the label too, or the backend refuses it.
        command.append("--session-runtime-sensitive")
    if options.native_debugger:
        # The identical string Brave gets as --reb-native-debugger=<path>
        # (helpers.sh); unset, every pausing action is refused unsent.
        command += ["--native-debugger-socket", paths.native_debugger_socket]
    if options.live_wasm:
        command += ["--live-wasm-socket", paths.live_wasm_socket]
    if request_stacks_state(options) == "on":
        # The label the UI reads (helpers.sh): without it the
        # Stacks view says no stacks were recorded however many
        # stack artifacts Brave retained.
        command.append("--session-request-stacks")
    return command


def brave_profile_dir(paths: SessionPaths, options: Options) -> Path:
    """Explicit shared profile, else a fresh one inside the session dir."""
    return options.brave_profile or paths.brave_profile


# --------------------------------------------------------------------------
# Native Console live binding (helpers.sh + browser.sh)
#
# The backend arms the bridge in a short private transport directory
# and publishes exactly one marker in native_console_dir: "binding"
# (three lines: bridge session id, socket string, token file) or
# "binding.absent". The socket and token are the bridge's own, never
# this session's console.sock and broker.token: guessing those would
# point Brave at a pipe nobody serves, with a token nobody issued
# for it.
# --------------------------------------------------------------------------

NATIVE_CONSOLE_BINDING_WAIT_SECONDS = 20.0  # helpers.sh: 400 x 0.05s
_BINDING_SESSION_ID = re.compile(r"^[1-9][0-9]{0,19}$")  # browser.sh


@dataclass(frozen=True)
class NativeConsoleBinding:
    session_id: str
    socket: str
    token_file: str


def parse_native_console_binding(
    text: str,
) -> NativeConsoleBinding | None:
    """One published binding, whole or nothing.

    Shape mirrors spawn_bridge (native_console/process.rs): a u64 id
    of at least 1, and console.sock beside token in one transport
    directory. Anything else -- extra lines, a relative path, the
    two files in different directories, a quote that would break
    switch quoting -- is not a binding this launcher hands to Brave.
    """
    lines = text.splitlines()
    if len(lines) != 3:
        return None
    session_id, socket, token_file = lines
    if not _BINDING_SESSION_ID.match(session_id):
        return None
    if int(session_id) > 2**64 - 1:
        return None
    for value, name in ((socket, "console.sock"),
                        (token_file, "token")):
        if not ntpath.isabs(value) or ntpath.basename(value) != name:
            return None
        if any(ord(char) < 0x20 or char == '"' for char in value):
            return None
    if ntpath.dirname(socket) != ntpath.dirname(token_file):
        return None
    return NativeConsoleBinding(
        session_id=session_id, socket=socket, token_file=token_file)


def read_native_console_binding(
    paths: SessionPaths,
    *,
    timeout_seconds: float = NATIVE_CONSOLE_BINDING_WAIT_SECONDS,
    backend_alive=None,
) -> NativeConsoleBinding | None:
    """Wait bounded for the backend's marker; None grants nothing.

    Absence is not fatal, as on macOS: binding.absent, a marker that
    never comes, both markers at once, or a binding whose token
    file is missing or malformed all return None, and Brave then
    starts without the Console switches. A backend that dies while
    waiting is fatal instead: the session it served is already gone.
    """
    deadline = time.monotonic() + timeout_seconds
    while True:
        binding_file = paths.native_console_binding.is_file()
        absent_file = paths.native_console_binding_absent.is_file()
        if absent_file:
            # Also both markers at once: exactly one marker describes
            # an arm, so an absent beside a binding is ambiguous and
            # grants nothing.
            return None
        if binding_file:
            break
        if backend_alive is not None and not backend_alive():
            raise LauncherError(
                "backend stopped while waiting for the native "
                "Console binding")
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.05)
    try:
        binding = parse_native_console_binding(
            paths.native_console_binding.read_text(
                encoding="utf-8", errors="strict"))
        if binding is None:
            return None
        token_text = Path(binding.token_file).read_text(
            encoding="utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return None
    if not validate_token_text(token_text):
        return None
    return binding


def brave_command(
    binaries: Binaries, paths: SessionPaths, options: Options,
    *, native_console_binding: NativeConsoleBinding | None = None,
) -> list[str]:
    """Brave argv, mirroring scripts/live-session/browser.sh.

    Socket switches carry the identical strings the helpers listen on;
    spelling drift would derive a different pipe name and fail closed.
    """
    if options.brave_binary is None:
        raise LauncherError("Brave launch requested without --brave-binary")
    command = [
        str(options.brave_binary),
        f"--user-data-dir={brave_profile_dir(paths, options)}",
        "--disable-background-networking",
        "--disable-sync",
        "--no-default-browser-check",
        "--no-first-run",
        "--hide-crash-restore-bubble",
        f"--reb-broker-socket={paths.broker_socket}",
        f"--reb-artifact-socket={paths.artifact_socket}",
        f"--reb-broker-token-file={paths.token_file}",
        f"--reb-session-id={paths.session_id}",
        f"--reb-category-mask={options.category_mask}",
        f"--reb-duration-seconds={options.duration_seconds}",
    ]
    # --disable-component-update also stops Brave reading lists the profile
    # already holds; with lists, point the updater at an unused loopback
    # port instead (browser.sh does the same).
    if options.shields_lists:
        command.append("--component-updater=url-source=http://127.0.0.1:9/")
    else:
        command.append("--disable-component-update")
    if options.recording_mode != "off":
        # Same switch for light and complete; V8 flags say which. No code
        # cache: a shared profile could hold bytecode numbered by an
        # earlier recording. A recording keeps request content
        # (options.sh refuses either kind without it), and the overlay
        # only starts the recorder relay beside
        # --reb-capture-request-content (native_probe_session.cc), so
        # both switches travel together; without them Brave records
        # nothing and the verdict is NOT COMPLETE with zero streams.
        # The V8 flag is what makes every isolate write its stream
        # (preflight.sh add_native_js_flag): complete writes every
        # step, light the outside inputs alone.
        command += [
            "--reb-capture-request-content",
            "--reb-complete-recording",
            f"--reb-recorder-socket={paths.recorder_socket}",
            "--v8-cache-options=none",
        ]
    # One --js-flags for every V8 switch (preflight.sh
    # add_native_js_flag): V8 parses the value as one list, and a
    # second switch would replace the first instead of adding to it.
    js_flags = []
    if options.recording_mode == "complete":
        js_flags.append("--reb-recording")
    elif options.recording_mode == "light":
        js_flags.append("--reb-recording-inputs")
    if request_stacks_state(options) == "on":
        js_flags.append("--reb-request-stacks")
    if js_flags:
        command.append("--js-flags=" + " ".join(js_flags))
    if options.native_console and native_console_binding is not None:
        # Only the binding the backend published (browser.sh): its
        # socket string verbatim, so the pipe name Brave derives is
        # the one the bridge serves. No binding, no switches.
        command += [
            "--reb-native-console",
            "--reb-native-console-live-binding",
            f"--reb-native-console-socket={native_console_binding.socket}",
            "--reb-native-console-token-file="
            f"{native_console_binding.token_file}",
            "--reb-native-console-session-id="
            f"{native_console_binding.session_id}",
        ]
        if options.console_document_start:
            # Permission for this browser's lifetime only (browser.sh);
            # no binding above, no permission either.
            command.append("--reb-native-console-document-start")
    if options.native_debugger:
        # Value form only, as browser.sh: the overlay host reads the
        # socket path from the switch value, and the renderer receives
        # the switch without it, so only the browser process learns the
        # path. Absent, no agent, inspector session or socket exists.
        command.append(
            f"--reb-native-debugger={paths.native_debugger_socket}")
    if options.live_wasm:
        # Value form only, as --reb-native-debugger: the overlay host
        # reads the socket path from the switch value, and the renderer
        # receives the switch without it.
        command.append(f"--reb-live-wasm={paths.live_wasm_socket}")
    if options.start_url:
        command.append(options.start_url)
    return command


def shields_engines_compiled(profile: Path) -> bool:
    cache = profile / "Default" / "adblock_cache"
    return all(
        (cache / name).is_file() and (cache / name).stat().st_size > 0
        for name in ("engine0.dat", "engine1.dat")
    )



# --------------------------------------------------------------------------
# Profile claim (scripts/live-session/shields-lists.sh claim_profile)
#
# One launch at a time holds a profile. The claim is a file
# <profile>/.origin-trace-launch naming its launcher's PID and start
# time; a launch reads it and takes it as one step under a kernel lock
# on the file beside it, so no two launches ever find a profile free,
# or its launcher gone, at once. The lock file stays: removed, two
# launches could each lock one of the same name. A claim whose launcher
# is gone (or whose PID was reused by another process) is taken over;
# a live holder is waited for, bounded, then refused by name.
# --------------------------------------------------------------------------

PROFILE_CLAIM_NAME = ".origin-trace-launch"
PROFILE_CLAIM_WAIT_SECONDS = 10.0
_CLAIM_IDENTITY = re.compile(r"^([1-9][0-9]*)@(.+)$")


def process_start_identity(pid: int) -> str | None:
    """`pid@start` for a live process, or None when it is gone.

    A PID is reused once its process exits, so a launcher is its PID
    and start time together, as launcher_identity on macOS.
    """
    if sys.platform == "win32":
        return _windows_process_start_identity(pid)
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    # Field 22 (starttime); comm in parentheses may hold spaces.
    fields = stat_text.rsplit(")", 1)[-1].split()
    if len(fields) < 20:
        return None
    return f"{pid}@{fields[19]}"


def _declare_win32_handle_prototypes(kernel32, advapi32=None) -> None:
    """Declare pointer-sized HANDLE signatures for kernel32/advapi32.

    Without prototypes ctypes assumes C int returns and arguments.
    GetCurrentProcess returns the pseudo-handle (HANDLE)-1; truncated
    to a 32-bit int it reaches OpenProcessToken as 0x00000000FFFFFFFF
    and Windows answers ERROR_INVALID_HANDLE (6) -- the launcher died
    at startup on every Windows session once the elevation check
    landed, admin or not. test_negative_controls.py already declares
    these for its own copy; the launcher must too. Every other
    handle-returning or handle-taking call the launcher makes is
    declared here as well, so no handle crosses ctypes as an int.
    """
    import ctypes
    from ctypes import wintypes

    handle = ctypes.c_void_p
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = handle
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL,
                                     wintypes.DWORD]
    kernel32.OpenProcess.restype = handle
    kernel32.GetProcessTimes.argtypes = [
        handle, ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME)]
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [handle]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [handle]
    kernel32.LocalFree.restype = handle
    kernel32.CreateDirectoryW.argtypes = [ctypes.c_wchar_p, handle]
    kernel32.CreateDirectoryW.restype = wintypes.BOOL
    kernel32.CreateJobObjectW.argtypes = [handle, ctypes.c_wchar_p]
    kernel32.CreateJobObjectW.restype = handle
    kernel32.SetInformationJobObject.argtypes = [
        handle, ctypes.c_int, handle, wintypes.DWORD]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [handle, handle]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL,
                                    ctypes.c_wchar_p]
    kernel32.OpenEventW.restype = handle
    kernel32.SetEvent.argtypes = [handle]
    kernel32.SetEvent.restype = wintypes.BOOL
    if advapi32 is not None:
        advapi32.OpenProcessToken.argtypes = [
            handle, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE, ctypes.c_int, handle, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD)]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [
            handle, ctypes.POINTER(ctypes.c_wchar_p)]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW \
            .argtypes = [ctypes.c_wchar_p, wintypes.DWORD,
                         ctypes.POINTER(handle),
                         ctypes.POINTER(wintypes.DWORD)]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW \
            .restype = wintypes.BOOL


def _windows_process_start_identity(pid: int) -> str | None:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _declare_win32_handle_prototypes(kernel32)
    process = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED
    if not process:
        return None
    try:
        creation = wintypes.FILETIME()
        rest = (wintypes.FILETIME * 3)()
        if not kernel32.GetProcessTimes(
                process, ctypes.byref(creation),
                ctypes.byref(rest[0]), ctypes.byref(rest[1]),
                ctypes.byref(rest[2])):
            return None
        ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
        return f"{pid}@{ticks}"
    finally:
        kernel32.CloseHandle(process)


def _try_lock_file(handle) -> bool:
    """One non-blocking kernel lock on an open file; False when held."""
    try:
        if sys.platform == "win32":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock_file(handle) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


@dataclass
class ProfileClaim:
    """This launch's hold on one Brave profile, released at stop."""

    profile: Path
    identity: str = ""

    @property
    def claim_path(self) -> Path:
        return self.profile / PROFILE_CLAIM_NAME

    @property
    def lock_path(self) -> Path:
        return self.profile / (PROFILE_CLAIM_NAME + ".lock")

    def _refuse_foreign(self) -> None:
        for path in (self.claim_path, self.lock_path):
            if _is_link_or_reparse(path) or (
                    _lexists(path) and not path.is_file()):
                raise LauncherError(
                    f"{path} was not made by a live session, so this "
                    f"one could not reserve the browser profile. Move "
                    f"it away, or start with a fresh profile "
                    f"(--brave-profile elsewhere)")

    def claim(self, wait_seconds: float = PROFILE_CLAIM_WAIT_SECONDS,
              identity_of=process_start_identity,
              own_identity: str | None = None,
              sleep=time.sleep) -> "ProfileClaim":
        own = own_identity or identity_of(os.getpid())
        if own is None:
            raise LauncherError(
                "could not name this launcher process, so the browser "
                "profile could not be reserved")
        self.identity = own
        deadline = time.monotonic() + wait_seconds
        while True:
            self._refuse_foreign()
            try:
                handle = open(self.lock_path, "a+b")
            except OSError as error:
                raise LauncherError(
                    f"could not write to the browser profile "
                    f"{self.profile} ({error}). Check its permissions "
                    f"and free disk space") from error
            holder = ""
            try:
                if _try_lock_file(handle):
                    try:
                        holder = self.claim_path.read_text(
                            encoding="utf-8", errors="replace").strip()
                    except OSError:
                        holder = ""
                    match = _CLAIM_IDENTITY.match(holder)
                    alive = bool(match) and identity_of(
                        int(match.group(1))) == holder
                    if not alive or holder == own:
                        self.claim_path.write_text(
                            own + "\n", encoding="utf-8")
                        return self
                # Another launch is at this step, or holds the profile.
            finally:
                _unlock_file(handle)
                handle.close()
            if time.monotonic() >= deadline:
                match = _CLAIM_IDENTITY.match(holder)
                who = f" (PID {match.group(1)})" if match else ""
                raise LauncherError(
                    f"another live session{who} uses the browser "
                    f"profile {self.profile}, so this one could not "
                    f"open it. End that session, or start with a "
                    f"fresh profile (--brave-profile elsewhere)")
            sleep(0.1)

    def release(self) -> None:
        """Remove the claim only while it still names this launcher."""
        if not self.identity:
            return
        try:
            handle = open(self.lock_path, "a+b")
        except OSError:
            return
        try:
            if _try_lock_file(handle):
                try:
                    holder = self.claim_path.read_text(
                        encoding="utf-8", errors="replace").strip()
                except OSError:
                    holder = ""
                if holder == self.identity:
                    self.claim_path.unlink(missing_ok=True)
        finally:
            _unlock_file(handle)
            handle.close()
        self.identity = ""


# --------------------------------------------------------------------------
# Shields filter lists (scripts/live-session/shields-lists.sh)
#
# Brave's update server refuses a build without Brave's service key, so
# the research browser has no lists of its own. A prepared folder names
# them for one session; without it the session runs without lists, on a
# used profile too (docs/development/brave-filter-lists.md).
# --------------------------------------------------------------------------

# Brave's default ad and tracker list. Without it Shields blocks next
# to nothing.
SHIELDS_DEFAULT_LIST = "iodkpdagapdfkphljnddpjlldadblomo"
# The catalog that tells Brave which lists there are. Without it Brave
# compiles none of them.
SHIELDS_LIST_CATALOG = "gkboaolpopklhgplhaaiboijnklogmbc"
# The marker in the profile naming the components a session installed,
# one identifier per line, so the next session can forget exactly them.
SHIELDS_LISTS_MARKER = "origin-trace-shields-lists"
_COMPONENT_ID = re.compile(r"^[a-p]{32}$")
_COMPONENT_VERSION = re.compile(r"^[0-9]+(\.[0-9]+){0,3}$")
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


@dataclass(frozen=True)
class ShieldsLists:
    """What this session's Shields lists are, for summary and record.

    state is off, or loading until Brave compiled the lists: loaded, or
    not_confirmed. The version and digest name the one default list the
    profile holds; both stay empty for the legacy --shields-lists mode,
    whose lists nobody installed or named. custom_filters and
    subscribed_lists count the profile's own filters that apply beside
    the lists: only how many, because their text can name the sites a
    person visits.
    """

    state: str = "off"
    default_list_version: str = ""
    default_list_sha256: str = ""
    components: int = 0
    custom_filters: int = 0
    subscribed_lists: int = 0

    def record(self) -> dict:
        """The shields_lists object of capture-configuration-v1.json."""
        return {
            "state": self.state,
            "default_list_version": self.default_list_version or None,
            "default_list_sha256": self.default_list_sha256 or None,
            "components": self.components,
            "custom_filters": self.custom_filters,
            "subscribed_lists": self.subscribed_lists,
        }


def brave_components_from(
    flag_value: Path | None, environ: dict
) -> Path | None:
    """--brave-components, else REB_BRAVE_COMPONENTS as on macOS.

    An empty setting is no folder, as in options.sh. The caller unsets
    the variable after reading it, so children and later sessions do
    not inherit a choice made for this one.
    """
    if flag_value is not None:
        return flag_value
    setting = environ.get("REB_BRAVE_COMPONENTS", "")
    return Path(setting) if setting else None


def console_document_start_from(
    flag_value: bool | None, environ: dict
) -> bool:
    """--console-document-start/--no-..., else the env, else on.

    options.sh: REB_CONSOLE_DOCUMENT_START defaults to 1 and must be
    0 or 1; anything else refuses instead of guessing a permission.
    The caller unsets the variable after reading it.
    """
    if flag_value is not None:
        return flag_value
    setting = environ.get("REB_CONSOLE_DOCUMENT_START", "1")
    if setting not in ("0", "1"):
        raise LauncherError(
            "REB_CONSOLE_DOCUMENT_START must be 0 or 1.")
    return setting == "1"


def _is_link_or_reparse(path: Path) -> bool:
    """A symlink, or a Windows reparse point (junction and kin).

    Either one names a place outside the folder it sits in, and the
    launcher removes and copies nothing through one. A missing path is
    neither.
    """
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & _FILE_ATTRIBUTE_REPARSE_POINT)


def _lexists(path: Path) -> bool:
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True  # there, but unreadable: removal must say so
    return True


def _is_nonempty_regular_file(path: Path) -> bool:
    if _is_link_or_reparse(path):
        return False
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_size > 0


def prepared_component(
    root: Path, identifier: str, filename: str
) -> str | None:
    """The one prepared version of a component, or None.

    Exactly one version folder holding a non-empty filename beside a
    non-empty manifest.json, as prepared_component in shields-lists.sh:
    Brave reads the newest version it finds, which would not be the
    one this session names. A link in place of the component, its
    version or either file is not a prepared component.
    """
    folder = root / identifier
    if _is_link_or_reparse(folder) or not folder.is_dir():
        return None
    try:
        candidates = [
            child for child in folder.iterdir()
            if _lexists(child / filename)
        ]
    except OSError:
        return None
    if len(candidates) != 1:
        return None
    version_dir = candidates[0]
    if not _COMPONENT_VERSION.match(version_dir.name):
        return None
    if _is_link_or_reparse(version_dir) or not version_dir.is_dir():
        return None
    if not _is_nonempty_regular_file(version_dir / filename):
        return None
    if not _is_nonempty_regular_file(version_dir / "manifest.json"):
        return None
    return version_dir.name


def validate_brave_components(components: Path) -> str:
    """The default list's prepared version, or a refusal by name."""
    if not components.is_dir():
        raise LauncherError(
            "REB_BRAVE_COMPONENTS/--brave-components must name an "
            "absolute folder of Brave's filter lists, and "
            f"{components} is not one. Prepare it first "
            "(docs/development/brave-filter-lists.md), or leave the "
            "lists off.")
    if prepared_component(
            components, SHIELDS_LIST_CATALOG, "list_catalog.json") is None:
        raise LauncherError(
            f"REB_BRAVE_COMPONENTS/--brave-components {components} does "
            "not hold Brave's catalog of filter lists "
            f"({SHIELDS_LIST_CATALOG}/<version>/list_catalog.json beside "
            "its manifest.json, one version), so Brave would load none "
            "of them. Prepare the folder again, or leave the setting "
            "out.")
    version = prepared_component(
        components, SHIELDS_DEFAULT_LIST, "list.txt")
    if version is None:
        raise LauncherError(
            f"REB_BRAVE_COMPONENTS/--brave-components {components} does "
            "not hold Brave's default filter list "
            f"({SHIELDS_DEFAULT_LIST}/<version>/list.txt beside its "
            "manifest.json, one version), so Shields would block "
            "nothing with it. Prepare the folder again, or leave the "
            "setting out.")
    return version


def filter_lists_check_command(
    binaries: Binaries, components: Path, profile: Path
) -> list[str]:
    if binaries.vm_analyzer is None:
        raise LauncherError(
            "VM analyzer not configured: pass --vm-analyzer or place "
            "origin-trace-vm.exe beside the backend")
    return [
        str(binaries.vm_analyzer),
        "--check-filter-lists", str(components),
        "--filter-profile", str(profile),
    ]


def check_filter_lists(
    binaries: Binaries, components: Path, profile: Path,
    runner=subprocess.run,
) -> tuple[int, int]:
    """Ask the VM analyzer whether Shields would block by these lists.

    Brave says that it compiled lists, never which it left out, and
    with its default list off or its blocking off it would still
    report the others, so a refusal here ends the start with the
    analyzer's cause. The answer counts the profile's own custom
    filters and subscribed lists. Fail closed on any other answer.
    """
    command = filter_lists_check_command(binaries, components, profile)
    try:
        result = runner(
            command, capture_output=True, text=True, timeout=120,
            stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LauncherError(
            "could not check the filter lists with the VM analyzer "
            f"({command[0]} --check-filter-lists): {error}") from error
    if result.returncode != 0:
        answer = " ".join(
            f"{result.stdout} {result.stderr}".split())
        raise LauncherError(
            answer or "the VM analyzer refused the filter lists in "
            f"{components} for the profile {profile} "
            f"(exit {result.returncode})")
    parts = result.stdout.split()
    try:
        custom_filters, subscribed_lists = (int(part) for part in parts)
    except ValueError:
        custom_filters = subscribed_lists = -1
    if len(parts) != 2 or custom_filters < 0 or subscribed_lists < 0:
        raise LauncherError(
            "the VM analyzer answered the filter-list check with "
            f"{result.stdout.strip()!r}, not the counts of the "
            "profile's own filters, so whether Shields would block "
            "is not known")
    return custom_filters, subscribed_lists


def _remove_leaf(path: Path, *, directory: bool) -> None:
    """Unlink a file or link, or rmdir an empty folder or junction.

    A read-only file refuses unlink on Windows; make it writable and
    try once more, as remove_from_profile chmods and retries.
    """
    remove = os.rmdir if directory else os.unlink
    try:
        remove(path)
    except PermissionError:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        remove(path)


def _remove_from_profile(path: Path) -> None:
    """Remove a file or folder of the profile, read-only ones too.

    A link or junction is removed itself, never what it names: the
    walk lstats every entry and descends only into real folders, so
    nothing outside the profile is touched. Iterative, so a deep tree
    a profile somehow holds cannot exhaust the stack.
    """
    stack = [(path, False)]
    while stack:
        current, expanded = stack.pop()
        try:
            info = os.lstat(current)
        except (FileNotFoundError, NotADirectoryError):
            continue
        if _is_link_or_reparse(current):
            # The link itself only, never chmodded through to its
            # target. A junction unlinks on some Windows versions
            # and rmdirs on others; either removes the junction only.
            try:
                os.unlink(current)
            except OSError:
                os.rmdir(current)
            continue
        if not stat.S_ISDIR(info.st_mode):
            _remove_leaf(current, directory=False)
            continue
        if not expanded:
            stack.append((current, True))
            for child in current.iterdir():
                stack.append((child, False))
        else:
            _remove_leaf(current, directory=True)


def clear_shields_lists(profile: Path) -> None:
    """Forget every list an earlier session left in the profile.

    Brave keeps compiled lists in <profile>/*/adblock_cache and loads
    them at startup whatever its switches say, so a session without
    lists would block by the last session's. The marker names the
    components a session installed; only identifiers of a component's
    shape are removed, and a marker that is not the file a session
    wrote refuses the start, because then the lists in the profile
    are not known.
    """

    def fail(problem: str) -> None:
        raise LauncherError(
            "Could not remove the filter lists of an earlier session "
            "from the browser profile, so Shields could still block "
            f"by them: {problem}, or start with a fresh profile "
            "(leave out --brave-profile).")

    if not _lexists(profile):
        return
    if not profile.is_dir():
        fail(f"{profile} is not a folder")
    try:
        children = sorted(profile.iterdir(), key=lambda child: child.name)
    except OSError:
        fail(f"{profile} could not be read. Check its permissions")
    for child in children:
        cache = child / "adblock_cache"
        if not _lexists(cache):
            continue
        if _is_link_or_reparse(child):
            fail(f"{child} is a link, and the launcher removes nothing "
                 f"outside the profile. Remove {cache} yourself")
        try:
            _remove_from_profile(cache)
        except OSError:
            fail(f"{cache} could not be removed. Check its permissions")
    # What a stopped launch had copied so far. Brave never reads it,
    # and a copy that outlived its launcher may still be writing into
    # it, so a failure here stops nothing: the next launch removes
    # what is left.
    for child in children:
        if not child.name.startswith(".origin-trace-lists."):
            continue
        try:
            _remove_from_profile(child)
        except OSError:
            print(
                f"Live session: {child} could not be removed yet. "
                "Brave does not read it.",
                file=sys.stderr)
    marker = profile / SHIELDS_LISTS_MARKER
    if not _lexists(marker):
        return
    if _is_link_or_reparse(marker) or not marker.is_file():
        fail(f"{marker} is not the file a live session wrote, so the "
             "lists in the profile are not known. Move it away")
    try:
        identifiers = marker.read_text(
            encoding="utf-8", errors="replace").splitlines()
    except OSError:
        fail(f"{marker} could not be read. Check its permissions")
    for identifier in identifiers:
        identifier = identifier.strip()
        if not _COMPONENT_ID.match(identifier):
            continue
        try:
            _remove_from_profile(profile / identifier)
        except OSError:
            fail(f"{profile / identifier} could not be removed. "
                 "Check its permissions")
    try:
        marker.unlink()
    except OSError:
        fail(f"{marker} could not be removed. Check the permissions "
             "of the profile")


def _copy_component_tree(source: Path, destination: Path) -> None:
    """Copy one component whole, refusing links and special files.

    A link inside a prepared folder would have Brave compile lists
    from outside the profile, where no later session removes them.
    """
    destination.mkdir()
    for entry in sorted(source.iterdir(), key=lambda child: child.name):
        target = destination / entry.name
        if _is_link_or_reparse(entry):
            raise LauncherError(
                f"Could not copy the filter lists: {entry} is a link, "
                "and the launcher copies nothing from outside the "
                "prepared folder. Prepare the folder again, or start "
                "without --brave-components.")
        if entry.is_dir():
            _copy_component_tree(entry, target)
        elif entry.is_file():
            shutil.copy2(entry, target)
        else:
            raise LauncherError(
                f"Could not copy the filter lists: {entry} is not a "
                "file or folder a prepared component holds. Prepare "
                "the folder again, or start without "
                "--brave-components.")


def _make_writable(tree: Path) -> None:
    """A prepared folder may be read-only; its copy has to move and
    be removed (chmod -R u+rwX in shields-lists.sh)."""
    for folder, subfolders, files in os.walk(tree):
        os.chmod(folder, stat.S_IRWXU)
        for name in files:
            os.chmod(Path(folder) / name, stat.S_IRUSR | stat.S_IWUSR)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def install_shields_lists(components: Path, profile: Path) -> ShieldsLists:
    """Put the prepared lists in the profile, as its only version of
    each: Brave reads the newest it finds, which would not be the one
    this session names. They are copied whole into a staging folder
    before the first is moved into place, and the marker naming them
    is written before that move, so a stopped launch leaves nothing
    unnamed for the next session to forget.
    """

    def fail(cause: str = "") -> None:
        raise LauncherError(
            f"Could not copy the filter lists in {components} into "
            f"the browser profile {profile}. Check free disk space "
            "and that its Default folder is not a link, or start "
            f"without REB_BRAVE_COMPONENTS.{cause}")

    # Brave would compile the lists outside the profile, where no
    # later session removes them.
    if _is_link_or_reparse(profile / "Default"):
        fail(f" {profile / 'Default'} is a link.")
    identifiers = []
    try:
        entries = sorted(components.iterdir(), key=lambda e: e.name)
    except OSError as error:
        fail(f" ({error})")
    for entry in entries:
        if not _COMPONENT_ID.match(entry.name):
            continue
        if _is_link_or_reparse(entry):
            fail(f" {entry} is a link.")
        if not entry.is_dir():
            continue
        try:
            manifests = [
                version / "manifest.json"
                for version in entry.iterdir()
                if not _is_link_or_reparse(version) and version.is_dir()
            ]
        except OSError as error:
            fail(f" ({error})")
        if any(manifest.is_file() for manifest in manifests):
            identifiers.append(entry.name)
    if not identifiers:
        fail()
    # A new folder each time, whatever an earlier launch left.
    try:
        staged = Path(tempfile.mkdtemp(
            prefix=".origin-trace-lists.", dir=profile))
    except OSError as error:
        fail(f" ({error})")
    count = 0
    try:
        for identifier in identifiers:
            _copy_component_tree(components / identifier,
                                 staged / identifier)
        _make_writable(staged)
        # Written before the first move, whole or not at all.
        marker = profile / SHIELDS_LISTS_MARKER
        temporary = profile / f".{SHIELDS_LISTS_MARKER}.tmp.{os.getpid()}"
        try:
            with open(temporary, "w", encoding="utf-8",
                      newline="\n") as stream:
                for identifier in identifiers:
                    stream.write(f"{identifier}\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, marker)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise
        for identifier in identifiers:
            destination = profile / identifier
            if _lexists(destination):
                _remove_from_profile(destination)
            os.rename(staged / identifier, destination)
            count += 1
        staged.rmdir()
    except LauncherError:
        shutil.rmtree(staged, ignore_errors=True)
        raise
    except (OSError, RecursionError) as error:
        # The marker, if written, still names what moved; the staged
        # remainder is this launch's to drop, and a later launch
        # clears whatever a stopped one left.
        try:
            _remove_from_profile(staged)
        except OSError:
            pass
        fail(f" ({error})")
    version = prepared_component(profile, SHIELDS_DEFAULT_LIST, "list.txt")
    if version is None:
        fail()
    try:
        digest = _sha256_file(
            profile / SHIELDS_DEFAULT_LIST / version / "list.txt")
    except OSError as error:
        fail(f" ({error})")
    return ShieldsLists(
        state="loading", default_list_version=version,
        default_list_sha256=digest, components=count)


def shields_preflight(
    binaries: Binaries, options: Options, profile: Path,
    runner=subprocess.run,
) -> tuple[int, int]:
    """Validate the folder and ask the analyzer, before anything in
    the profile or the session folder is touched. Returns the counts
    of the profile's own filters, (0, 0) without a folder."""
    if options.brave_components is None:
        return 0, 0
    validate_brave_components(options.brave_components)
    return check_filter_lists(
        binaries, options.brave_components, profile, runner=runner)


def apply_shields_lists(
    options: Options, profile: Path,
    own_filters: tuple[int, int] = (0, 0),
) -> ShieldsLists:
    """Clear the earlier session's lists, then install this one's.

    Without a folder and without --shields-lists the clear still runs:
    a session without lists must not block by the last session's.
    --shields-lists alone is the legacy Windows mode and keeps the
    profile's lists as they are, unnamed.
    """
    if options.brave_components is not None:
        clear_shields_lists(profile)
        installed = install_shields_lists(options.brave_components, profile)
        return replace(
            installed, custom_filters=own_filters[0],
            subscribed_lists=own_filters[1])
    if options.shields_lists:
        return ShieldsLists(state="loading")
    clear_shields_lists(profile)
    return ShieldsLists(state="off")


def prepare_shields_lists(
    binaries: Binaries, options: Options, profile: Path,
    runner=subprocess.run,
) -> ShieldsLists:
    """Preflight and apply in shields-lists.sh order."""
    own_filters = shields_preflight(
        binaries, options, profile, runner=runner)
    return apply_shields_lists(options, profile, own_filters)


def capture_configuration_record(
    options: Options, shields: ShieldsLists
) -> dict:
    """capture-configuration-v1.json, as configuration.sh writes it.

    Booleans, numbers and the lists' provenance, never a path, a
    socket, a token or a secret. Captures this launcher cannot switch
    on are false; their browser support was not probed, so it is
    unknown rather than guessed, and the browser version is null
    until this launcher reads it from Brave itself.
    """
    duration_limited = (
        options.duration_seconds != OPEN_ENDED_DURATION_SECONDS)
    return {
        "schema": "reb-capture-configuration-v1",
        "browser_version": None,
        "complete_recording": options.recording_mode == "complete",
        "light_recording": options.recording_mode == "light",
        "artifact_receiver": bool(options.category_mask & (512 | 1024)),
        "category_mask": options.category_mask,
        "category_mask_complete": options.category_mask == 4095,
        "duration_limited": duration_limited,
        "duration_seconds": (
            options.duration_seconds if duration_limited else None),
        "shields_lists": shields.record(),
        "captures": {
            "request_content": options.recording_mode != "off",
            "canvas_images": False,
            "wasm_dispatch": False,
            "wasm_call_indirect": False,
            "wasm_every_record": False,
            "request_stacks": request_stacks_state(options) == "on",
            "promise_stacks": False,
            "js_invocation_sites": False,
            "browser_internal": False,
            "extension_traffic": False,
        },
        "support": {
            "request_content": "unknown",
            "canvas_images": "unknown",
            "wasm_dispatch": "off",
            "wasm_call_indirect": "off",
            "request_stacks": request_stacks_state(options),
            "promise_stacks": "unknown",
            "js_invocation": "unknown",
        },
        "limits": {
            "wasm_samples_per_function": None,
            "wasm_samples_per_indirect_site": None,
            "wasm_function_allow": None,
            "wasm_function_deny": None,
            "wasm_module_allowlist_sha256": None,
            "js_invocation_sites_sha256": None,
            "artifact_disk_reserve_mib": options.disk_reserve_mib,
        },
    }


def write_capture_configuration(
    paths: SessionPaths, options: Options, shields: ShieldsLists
) -> None:
    """The configuration whole or not at all: temporary file and
    rename, before the broker starts and once Brave has answered
    about the lists (record_shields_lists_state)."""
    temporary = paths.session_dir / (
        f".capture-configuration-v1.json.tmp.{os.getpid()}")
    try:
        with open(temporary, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(
                capture_configuration_record(options, shields), indent=2))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, paths.capture_configuration)
    except OSError as error:
        temporary.unlink(missing_ok=True)
        raise LauncherError(
            "could not write the capture configuration "
            f"{paths.capture_configuration}: {error}") from error


def session_summary_lines(
    paths: SessionPaths, options: Options,
    shields: ShieldsLists | str,
    native_console_binding: NativeConsoleBinding | None = None,
) -> list[str]:
    """Start summary, mirroring summary.sh for the switches owned here.

    Only claims this launcher can back: no canvas/request-content switch
    lines, because those options do not exist on Windows yet. The
    Shields line names the installed default list and the profile's
    own filters when a folder was given, and says lists already in
    the profile for the legacy --shields-lists mode, whose lists
    nobody named. A bare state string is that legacy mode.
    """
    if isinstance(shields, str):
        shields = ShieldsLists(state=shields)
    lines = [
        f"Origin Trace live session {paths.session_id}",
        f"Evidence store: {paths.store}",
        f"Origin trace store: {paths.trace_store}",
        f"Request signal profile store: {paths.signal_store}",
        f"Artifact store: {paths.artifact_store}",
    ]
    if options.brave_binary is not None:
        lines += [
            f"Brave executable: {options.brave_binary}",
            f"Brave log: {paths.log('brave')}",
        ]
    else:
        lines.append("Brave: not started by this launcher (no --brave-binary)")
    if options.webview_host:
        lines.append(
            "Origin Trace window: WebView2 shell on the loopback UI; "
            "closing it ends the session"
        )
    else:
        lines.append(
            "Origin Trace window: not started; open the endpoint file's "
            "URL, or pass --webview-host for the WebView2 shell"
        )
    lines.append(f"Category mask: {options.category_mask}")
    if options.duration_seconds != OPEN_ENDED_DURATION_SECONDS:
        lines.append(
            "Session duration: capture stops after "
            f"{options.duration_seconds} seconds"
        )
    else:
        lines.append("Session duration: runs until the session is ended")
    if options.brave_profile is not None:
        lines.append(
            f"Browser profile: {options.brave_profile} (--brave-profile); "
            "logins and site data carry over to the next session"
        )
    else:
        lines.append(
            "Browser profile: a fresh profile for this session only, "
            f"{paths.brave_profile}"
        )
    own_filters = ""
    if shields.custom_filters > 0 or shields.subscribed_lists > 0:
        own_filters = (
            " and the profile's own "
            f"(custom filters: {shields.custom_filters}, "
            f"subscribed lists: {shields.subscribed_lists})")
    if shields.state == "loaded" and shields.default_list_version:
        lines.append(
            "Shields filter lists: on, default list "
            f"{shields.default_list_version}{own_filters}; blocked "
            "scripts do not run, and Brave changes pages and runs "
            "scripts of its own in them "
            "(docs/development/brave-filter-lists.md)"
        )
    elif shields.state == "loaded":
        lines.append(
            "Shields filter lists: on, the lists already in the profile; "
            "blocked scripts do not run, and Brave changes pages and runs "
            "scripts of its own in them"
        )
    elif shields.state in ("not_confirmed", "loading") and (
            shields.default_list_version):
        lines.append(
            "Shields filter lists: not confirmed; Brave was given "
            f"default list {shields.default_list_version}{own_filters} "
            "and had not compiled every list when the start went on, "
            "so whether Shields blocks is not known"
        )
    elif shields.state in ("not_confirmed", "loading"):
        lines.append(
            "Shields filter lists: not confirmed; Brave had not compiled "
            "every list in the profile when the start went on, so whether "
            "Shields blocks is not known"
        )
    else:
        lines.append(
            "Shields filter lists: off; pass --brave-components DIR "
            "(or set REB_BRAVE_COMPONENTS) to install a prepared folder "
            "of them for this session, or --shields-lists to load the "
            "lists already in the profile"
        )
    if options.allow_sensitive_artifacts:
        lines.append(
            "Sensitive artifacts: allowed for this session; outputs may "
            "contain sensitive page content"
        )
    stacks = request_stacks_state(options)
    if stacks == "on":
        lines.append(
            "Request stacks: on for this session; the Stacks view "
            "shows the call stack that initiated each request")
    elif stacks == "browser_unsupported":
        lines.append(
            "Request stacks: unavailable; this Brave does not "
            "define --reb-request-stacks")
    else:
        lines.append(
            "Request stacks: off; pass --request-stacks with the "
            "Network and Artifact categories to record them")
    if options.recording_mode == "complete":
        lines.append(
            "Recording files: every page thread's execution is stored in "
            f"{paths.recording_dir} and checked when the session ends; "
            "the verdict follows in the end summary"
        )
        lines.append(
            "Complete recording: on for this session; the page runs much "
            "slower, a script can notice that, and a busy page can fill "
            "the disk. Only for a target you own or are authorized to test"
        )
    elif options.recording_mode == "light":
        lines.append(
            "Recording files: what comes in from outside each page "
            f"thread's code is stored in {paths.recording_dir} and "
            "checked when the session ends; the verdict follows in the "
            "end summary"
        )
        lines.append(
            "Light recording: on for this session; it stores the page's "
            "outside inputs and not its steps, which a replay adds later. "
            "A script can still time calls into the browser, and the page "
            "may wait for the recorder. Only for a target you own or are "
            "authorized to test"
        )
    if options.native_console and native_console_binding is not None:
        lines.append(
            "Native Console: on for this session; Brave received the "
            "live-binding switches"
        )
    elif options.native_console:
        lines.append(
            "Native Console: requested, but the live Console binding "
            "is unavailable, so Brave did not receive the "
            "live-binding switches; capture continues without it"
        )
    else:
        lines.append(
            "Native Console: off; pass --native-console to read the "
            "live Console binding back for Brave"
        )
    if options.console_document_start and options.native_console and \
            native_console_binding is not None:
        lines.append(
            "Console document-start scripts: permitted for this "
            "capture browser; nothing runs until a live Console "
            "connection arms a confirmed rule")
    elif options.console_document_start:
        lines.append(
            "Console document-start scripts: requested, but the live "
            "Console binding is unavailable, so Brave did not receive "
            "the permission")
    else:
        lines.append(
            "Console document-start scripts: not permitted; pass "
            "--console-document-start (or REB_CONSOLE_DOCUMENT_START=1) "
            "to permit them for one session")
    if options.runtime_capture:
        lines.append(
            "Runtime capture: on; the tool automatically hooks "
            "WebCrypto and header setting in observed origins "
            "(no manual hook). Hook active from injection/reload; "
            "first request before injection may be missed. "
            "Targeted 'Hookuj to' is also available")
    elif options.native_console:
        lines.append(
            "Runtime capture: automatic capture off; targeted "
            "'Hookuj to' is available in observed origins "
            "(native Console on, no manual hook). Hook active "
            "from injection/reload; first request before "
            "injection may be missed. Pass --runtime-capture "
            "to hook automatically instead")
    else:
        lines.append(
            "Runtime capture: off; pass --runtime-capture to "
            "automatically hook WebCrypto and header setting in "
            "observed origins, or --native-console for targeted "
            "'Hookuj to'")
    if options.runtime_capture or options.native_console:
        if options.allow_sensitive_artifacts:
            lines.append(
                "Sensitive runtime values: allowed for this "
                "session (--allow-sensitive-artifacts); captured "
                "values may contain secrets")
        else:
            lines.append(
                "Sensitive runtime values: off; pass "
                "--allow-sensitive-artifacts to allow them")
    if options.native_debugger:
        lines.append(
            "Pausing debugger: experiment on for this session; nothing "
            "is armed until a document is selected and confirmed, and a "
            "paused page can detect it"
        )
    else:
        lines.append(
            "Pausing debugger: off; pass --native-debugger to turn it "
            "on for one session"
        )
    if options.live_wasm:
        lines.append(
            "Live Wasm: experiment on for this session; commands answer "
            "only against the instance the renderer registers, and "
            "refuse fail-closed until one does"
        )
    else:
        lines.append(
            "Live Wasm: off; pass --live-wasm to turn it on for one "
            "session"
        )
    lines.append("Capture transport: native only")
    if options.brave_binary is not None:
        lines.append("Close Brave to stop this capture session.")
    return lines


def recorder_recover_command(
    binaries: Binaries, paths: SessionPaths
) -> list[str]:
    """Seal what a recorder that did not close cleanly left (cleanup.sh)."""
    return [
        str(binaries.recorder),
        "--directory", str(paths.recording_dir),
        "--session-id", str(paths.session_id),
        "--recover-only",
    ]


def recording_verify_command(
    binaries: Binaries, paths: SessionPaths
) -> list[str]:
    """cleanup.sh's verifier call: text report, JSON beside it, and the
    browser's own recorder status, so a browser that could not reach the
    recorder is not reported complete on the recorder's word alone."""
    return [
        str(binaries.recording_verify),
        "--json-out", str(paths.recording_verification_json),
        "--browser-status", str(paths.recording_browser_status),
        str(paths.recording_dir),
    ]


def recording_needs_recovery(recorder_exit_status: int | None) -> bool:
    """0 is a closed recording, 3 a closed one that stopped for a full
    disk; anything else left streams to seal from their rings."""
    return recorder_exit_status is not None and recorder_exit_status not in (0, 3)


# session-end.sh restart_dead_recorder: at most three restarts, which
# is a recorder that cannot stay up. Page threads wait for a recorder
# up to 10 seconds before giving up (services/recorder/README.md), so
# a replacement that is not listening inside that wait has already
# lost its producers and the session ends instead.
RECORDER_MAX_RESTARTS = 3
RECORDER_RESTART_READY_SECONDS = 10.0


def recorder_restart_allowed(
    recorder_exit_status: int | None, recorder_restarts: int
) -> bool:
    """Whether a dead recorder may be started again. Not when it
    ended by itself (status 0, a closed recording), not when the
    disk filled (status 3, restarting stores nothing more), and not
    past the restart bound."""
    return (
        recorder_exit_status is not None
        and recorder_exit_status not in (0, 3)
        and recorder_restarts < RECORDER_MAX_RESTARTS
    )


def recorder_restarts_provenance(
    session_id: int, events: list[dict]
) -> str:
    """The recorder-restarts-v1.json text: one event per restart
    attempt, in order, each naming the exit it answered."""
    return json.dumps(
        {
            "contract_version": 1,
            "session_id": str(session_id),
            "recorder_restarts": events,
        },
        sort_keys=True,
    ) + "\n"


def parse_recording_summary(
    report_text: str,
    *,
    recorder_exit_status: int | None,
    recorder_restarts: int = 0,
    report_path: Path,
) -> str:
    """The one-line verdict of cleanup.sh's finish_recording, verbatim in
    shape: verdict, whole-stream count, the EMPTY special case, the
    full-disk and restart suffixes, and where the full report is."""
    verdict = None
    whole = None
    for line in report_text.splitlines():
        match = re.match(r"^  result: (.+)$", line)
        if match:
            verdict = match.group(1)
        match = re.match(r"^  (.* streams are whole)$", line)
        if match:
            whole = match.group(1)
    if whole == "0 of 0 streams are whole":
        summary = (
            f"Recording EMPTY ({whole}): no page thread stored a stream, "
            "so nothing was recorded; the browser may not have reached "
            "the recorder"
        )
    else:
        summary = f"Recording {verdict or 'NOT COMPLETE'}"
        if whole:
            summary += f"; {whole}"
    if recorder_exit_status == 3:
        summary += (
            ": the recorder stopped because the disk filled, so the "
            "streams end where it did"
        )
    if recorder_restarts > 0:
        plural = "" if recorder_restarts == 1 else "s"
        summary += (
            f"; the recorder had to be started again "
            f"{recorder_restarts} time{plural}"
        )
    return f"{summary}. Report: {report_path}"


def transport_note(brave_log_text: str) -> str:
    """session-end.sh's transport_note: the browser's own last word on
    records it could not deliver, or delivered at a clean quit. Only a
    line that starts the log line counts; Chromium's prefixed copy of
    the same line must not double-report."""
    loss = flush = ""
    for line in brave_log_text.splitlines():
        if line.startswith("REB_TRANSPORT_LOSS "):
            loss = line[:400]
        elif line.startswith("REB_TRANSPORT_FLUSH "):
            flush = line[:400]
    if loss:
        return (
            " The browser reported records it could not deliver to the "
            f"broker: {loss.removeprefix('REB_TRANSPORT_LOSS ')}."
        )
    if flush:
        return (
            " The browser delivered its queue to the broker at quit: "
            f"{flush.removeprefix('REB_TRANSPORT_FLUSH ')}."
        )
    return ""


# Stop order of cleanup.sh: Brave first (its last records reach the broker
# only while the broker still reads), then broker/receiver/backend, and
# the recorder last of all, drained by finish_recording. Names not listed
# stop with the middle group, never before Brave or after the recorder.
_STOP_GROUPS = (("brave", "windows-host"),
                ("broker", "artifact-receiver", "console", "backend",
                 "vm-analyzer"),
                ("recorder",))


def shutdown_plan(child_names: list[str]) -> list[list[str]]:
    """Child names grouped in stop order; each group is signalled together
    and waited for before the next, so the recorder group is the drain."""
    known = {name for group in _STOP_GROUPS for name in group}
    plan = []
    for index, group in enumerate(_STOP_GROUPS):
        names = [name for name in child_names if name in group]
        if index == 1:
            names += [name for name in child_names if name not in known]
        if names:
            plan.append(names)
    return plan


# Listening lines, verbatim from the services (grep-verified):
LISTENING_LINES = {
    "broker": "Broker listening on ",
    "artifact-receiver": "Artifact receiver listening on ",
    "recorder": "Recorder listening on ",
}


# --------------------------------------------------------------------------
# Win32 layer (ctypes; exercised only on Windows)
# --------------------------------------------------------------------------

WM_CLOSE = 0x0010


def _is_windows() -> bool:
    return sys.platform == "win32"


class _CtypesWin32:
    """The user32 calls window closing needs, behind a fakeable seam.

    Tests inject an object with these four methods; production gets
    this ctypes adapter on Windows. Signatures are declared so HWND
    values are pointer-sized, never truncated to a C int.
    """

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._wintypes = wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        self._user32 = user32
        self._enum_callback_type = ctypes.WINFUNCTYPE(
            wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        user32.EnumWindows.argtypes = [self._enum_callback_type,
                                       wintypes.LPARAM]
        user32.EnumWindows.restype = wintypes.BOOL
        user32.GetWindowThreadProcessId.argtypes = [
            wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.PostMessageW.argtypes = [
            wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
            wintypes.LPARAM]
        user32.PostMessageW.restype = wintypes.BOOL

    def enum_windows(self, visit) -> bool:
        """visit(hwnd) -> bool (keep enumerating); False is a failure.

        The visit callback here always keeps enumerating, so a False
        from EnumWindows is an error, never an early stop.
        """
        ctypes = self._ctypes

        @self._enum_callback_type
        def callback(window: int, _extra: int) -> bool:
            return bool(visit(window))

        return bool(self._user32.EnumWindows(callback, 0))

    def get_window_thread_process_id(self, window: int) -> int:
        owner = self._wintypes.DWORD()
        self._user32.GetWindowThreadProcessId(
            window, self._ctypes.byref(owner))
        return int(owner.value)

    def is_window_visible(self, window: int) -> bool:
        return bool(self._user32.IsWindowVisible(window))

    def post_message(self, window: int, message: int,
                     wparam: int, lparam: int) -> bool:
        return bool(self._user32.PostMessageW(
            window, message, wparam, lparam))

    def last_error(self) -> int:
        return int(self._ctypes.get_last_error())


def _default_win32():
    """The real user32 adapter on Windows, None anywhere else (or when
    user32 cannot be loaded); the caller logs and falls back."""
    if not _is_windows():
        return None
    try:
        return _CtypesWin32()
    except OSError:
        return None


@dataclass(frozen=True)
class WindowCloseResult:
    """What a WM_CLOSE attempt actually did; never raises to cleanup.

    windows_found counts the visible main windows the process owns
    (or the first one, when only one was asked for); windows_posted
    counts the posts user32 accepted. Anything short of all of them,
    or an error, is not a graceful close and the caller says so.
    """

    windows_found: int
    windows_posted: int
    error: str = ""

    @property
    def ok(self) -> bool:
        return (self.windows_found > 0
                and self.windows_posted == self.windows_found
                and not self.error)


def post_wm_close(pid: int, win32, *, all_windows: bool) -> WindowCloseResult:
    """Post WM_CLOSE to pid's visible main window(s).

    all_windows for Brave: closing one browser window does not end a
    multi-window Brave, so every visible top-level window it owns is
    asked. Hidden windows are not main windows and are left alone.
    Enumeration or posting failures come back in the result, not as
    exceptions: cleanup must continue to its fallback, not abort
    with helpers still holding evidence stores.
    """
    if win32 is None:
        return WindowCloseResult(
            0, 0, "Win32 window access is unavailable")
    found: list[int] = []

    def visit(window: int) -> bool:
        if (win32.get_window_thread_process_id(window) == pid
                and win32.is_window_visible(window)):
            found.append(window)
        return True

    def last_error() -> str:
        getter = getattr(win32, "last_error", None)
        code = getter() if getter is not None else 0
        return f" (Windows error {code})" if code else ""

    try:
        enumerated = win32.enum_windows(visit)
    except Exception as error:  # a broken adapter must not abort cleanup
        return WindowCloseResult(
            0, 0, f"EnumWindows failed: {type(error).__name__}: {error}")
    if not enumerated:
        # A partial window list is not acted on: which windows were
        # missed is unknown, so the fallback owns the close instead.
        return WindowCloseResult(
            0, 0, f"EnumWindows failed{last_error()}")
    targets = found if all_windows else found[:1]
    posted = 0
    error = ""
    for window in targets:
        try:
            accepted = win32.post_message(window, WM_CLOSE, 0, 0)
        except Exception as post_error:
            accepted = False
            error = (f"PostMessageW failed: "
                     f"{type(post_error).__name__}: {post_error}")
        if accepted:
            posted += 1
        elif not error:
            error = f"PostMessageW failed{last_error()}"
    return WindowCloseResult(len(targets), posted, error)


def close_brave_windows(pid: int, win32=None) -> WindowCloseResult:
    """WM_CLOSE to every visible main window Brave owns."""
    return post_wm_close(
        pid, _default_win32() if win32 is None else win32,
        all_windows=True)


def close_windows_host_window(pid: int, win32=None) -> bool:
    """Post WM_CLOSE to the shell's window; False when none is found.

    The caller still waits and then escalates, so a window that never
    appears (startup failure) cannot hang shutdown. Off Windows this
    is a no-op: the shell only exists there.
    """
    result = post_wm_close(
        pid, _default_win32() if win32 is None else win32,
        all_windows=False)
    return result.windows_posted > 0


def _require_windows() -> None:
    if sys.platform != "win32":
        raise LauncherError("the Windows launcher runs on Windows only")


def user_only_sddl(user_sid: str) -> str:
    """Protected DACL granting full access to one user SID, inheritable.

    The SID must be the account's own, never the Owner Rights alias
    (OW): objects an elevated process creates are owned by the
    Administrators group, so an OW-only DACL grants the de-elevated
    Brave (Chromium relaunches itself without admin rights, with
    Administrators deny-only in its token) nothing, and Brave refuses
    its own profile with "cannot create data directory". OICI makes
    children inherit the grant instead of falling back to the
    creator's default DACL.
    """
    if not re.fullmatch(r"S-1-\d+(?:-\d+)+", user_sid):
        raise LauncherError(f"not a user SID: {user_sid!r}")
    return f"D:P(A;OICI;FA;;;{user_sid})"


# TOKEN_ELEVATION_TYPE: Default (unsplit token: standard user, SYSTEM,
# built-in administrator with UAC off), Full (the elevated half of a
# split token), Limited (the filtered half).
TOKEN_ELEVATION_FULL = 2


def elevation_refusal(elevation_type: int) -> str | None:
    """Why an elevated launcher cannot start a session, or None.

    Chromium de-elevates: started with the elevated half of a split
    token, Brave relaunches itself as a standard user and the process
    the launcher spawned exits 0, which reads as a startup failure
    while the relaunched Brave runs outside the job, against a
    profile owned by Administrators. Refuse up front, with the fix,
    instead of failing that way. An unsplit token (Default) does not
    de-elevate and is left alone.
    """
    if elevation_type != TOKEN_ELEVATION_FULL:
        return None
    return (
        "the launcher is running as administrator; Brave drops admin "
        "rights on start and then cannot use the session profile. "
        "Close this window, open PowerShell normally (without "
        "'Run as administrator') and run the same command again"
    )


def _process_token_information(info_class: int) -> tuple[bytes, int]:
    """GetTokenInformation on this process's token.

    Returns (raw bytes, address the buffer had while Windows filled
    it). The address matters for TokenUser: TOKEN_USER's first field
    is a SID pointer into the buffer itself, so once the ctypes
    buffer is gone that pointer dangles -- dereferencing it (the old
    current_user_sid passed it to ConvertSidToStringSidW after this
    function returned only the copied bytes) reads freed memory and
    Windows answers ERROR_INVALID_SID (1337). With the original
    address, callers can turn the pointer back into an offset into
    the copied bytes and parse the SID out of the copy instead.
    """
    _require_windows()
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _declare_win32_handle_prototypes(kernel32, advapi32)
    token = wintypes.HANDLE()
    # TOKEN_QUERY = 0x0008
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)
    ):
        raise LauncherError(
            f"OpenProcessToken failed: {ctypes.get_last_error()}")
    try:
        size = wintypes.DWORD()
        advapi32.GetTokenInformation(
            token, info_class, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(
            token, info_class, buffer, size, ctypes.byref(size)
        ):
            raise LauncherError(
                f"GetTokenInformation({info_class}) failed: "
                f"{ctypes.get_last_error()}")
        return buffer.raw, ctypes.addressof(buffer)
    finally:
        kernel32.CloseHandle(token)


def sid_string_from_token_user(
        raw: bytes, buffer_address: int, pointer_size: int) -> str:
    """The user SID string from a copied TokenUser buffer.

    TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is
    a pointer to the SID inside the same buffer. The copy's pointer
    value still names the original buffer, so the SID's offset in
    the copy is pointer minus buffer_address; the SID bytes at that
    offset are then formatted directly (revision, 48-bit authority
    big-endian, sub-authorities little-endian) instead of handing
    a dangling pointer to ConvertSidToStringSidW.
    """
    if pointer_size not in (4, 8) or len(raw) < pointer_size:
        raise LauncherError("TokenUser buffer too small for a SID pointer")
    sid_address = int.from_bytes(raw[:pointer_size], "little")
    offset = sid_address - buffer_address
    # SID header is 8 bytes: revision, sub-authority count, authority.
    if offset < 0 or offset + 8 > len(raw):
        raise LauncherError(
            f"TokenUser SID pointer outside its buffer (offset {offset})")
    revision = raw[offset]
    sub_count = raw[offset + 1]
    authority = int.from_bytes(raw[offset + 2:offset + 8], "big")
    end = offset + 8 + 4 * sub_count
    if revision != 1 or sub_count == 0 or end > len(raw):
        raise LauncherError(
            f"TokenUser holds a malformed SID (revision {revision}, "
            f"{sub_count} sub-authorities, {len(raw)}-byte buffer)")
    parts = [f"S-{revision}-{authority}"]
    for index in range(sub_count):
        start = offset + 8 + 4 * index
        parts.append(str(int.from_bytes(raw[start:start + 4], "little")))
    return "-".join(parts)


def current_user_sid() -> str:
    """The account SID from TokenUser, as an S-1-... string."""
    import ctypes

    raw, buffer_address = _process_token_information(1)  # TokenUser
    return sid_string_from_token_user(
        raw, buffer_address, ctypes.sizeof(ctypes.c_void_p))


def token_elevation_type() -> int:
    raw, _address = _process_token_information(18)  # TokenElevationType
    return int.from_bytes(raw[:4], "little")


def create_user_only_directory(path: Path) -> None:
    """CreateDirectoryW with a protected DACL granting the current user only.

    Refuses an existing directory: a session directory another process made
    first is not this session's (same rule as the evidence store).
    """
    _require_windows()
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _declare_win32_handle_prototypes(kernel32, advapi32)

    sddl = user_only_sddl(current_user_sid())
    descriptor = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), None
    ):
        raise LauncherError(f"security descriptor failed: {ctypes.get_last_error()}")

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    attributes = SecurityAttributes(
        ctypes.sizeof(SecurityAttributes), descriptor, False
    )
    try:
        if not kernel32.CreateDirectoryW(str(path), ctypes.byref(attributes)):
            error = ctypes.get_last_error()
            raise LauncherError(
                f"could not create user-only session directory {path} "
                f"(Windows error {error}); refusing to reuse an existing one"
            )
    finally:
        kernel32.LocalFree(descriptor)


class JobObject:
    """One job for every child; KILL_ON_JOB_CLOSE ends the tree with us."""

    def __init__(self) -> None:
        _require_windows()
        import ctypes

        self._ctypes = ctypes
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _declare_win32_handle_prototypes(self._kernel32)
        self.handle = self._kernel32.CreateJobObjectW(None, None)
        if not self.handle:
            raise LauncherError(f"CreateJobObjectW failed: {ctypes.get_last_error()}")

        class BasicLimit(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )]

        class ExtendedLimit(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimit),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = 0x00002000  # KILL_ON_JOB_CLOSE
        # JobObjectExtendedLimitInformation = 9
        if not self._kernel32.SetInformationJobObject(
            self.handle, 9, ctypes.byref(info), ctypes.sizeof(info)
        ):
            raise LauncherError(
                f"SetInformationJobObject failed: {ctypes.get_last_error()}"
            )

    def assign(self, process: subprocess.Popen) -> None:
        # Assign right after Popen; a child that already spawned its own
        # children before assignment would escape the job, so helpers must
        # not daemonize during startup (they do not).
        handle = int(process._handle)  # noqa: SLF001 - Windows Popen handle
        if not self._kernel32.AssignProcessToJobObject(self.handle, handle):
            raise LauncherError(
                f"AssignProcessToJobObject failed: {self._ctypes.get_last_error()}"
            )

    def close(self) -> None:
        if self.handle:
            self._kernel32.CloseHandle(self.handle)
            self.handle = None


def signal_capture_stop(socket_path: str) -> None:
    """Open the broker's event with EVENT_MODIFY_STATE and set it.

    Never creates the event: a missing event means no live broker for this
    socket string, and signalling must fail closed, not invent one.
    """
    _require_windows()
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _declare_win32_handle_prototypes(kernel32)
    name = capture_stop_event_name(socket_path)
    event = kernel32.OpenEventW(0x0002, False, name)  # EVENT_MODIFY_STATE
    if not event:
        raise LauncherError(
            f"capture-stop event {name} is not openable "
            f"(Windows error {ctypes.get_last_error()}); no live broker?"
        )
    try:
        if not kernel32.SetEvent(event):
            raise LauncherError(
                f"SetEvent failed: {ctypes.get_last_error()}"
            )
    finally:
        kernel32.CloseHandle(event)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

@dataclass
class Child:
    name: str
    process: subprocess.Popen
    log_path: Path


@dataclass
class Session:
    paths: SessionPaths
    job: JobObject | None = None
    # Injected user32 seam for WM_CLOSE (see _CtypesWin32); None means
    # the real adapter on Windows and no window access elsewhere.
    # Tests inject a fake so the close order runs on any platform.
    win32: object | None = None
    children: list[Child] = field(default_factory=list)
    # Installed before Brave starts (apply_shields_lists); its state
    # becomes loaded or not_confirmed in wait_brave_started.
    shields: ShieldsLists = field(default_factory=ShieldsLists)
    # Read back from the backend before Brave starts when
    # --native-console is on; None means Brave got no Console
    # switches, and the summary says so.
    native_console_binding: NativeConsoleBinding | None = None
    # Set by launch(); the smoke test sets them too so its stop drains and
    # verifies the (empty) recording. Without them finish_recording can
    # only drain, and says so instead of claiming a verdict.
    binaries: Binaries | None = None
    options: Options = field(default_factory=Options)
    profile_claim: ProfileClaim | None = None
    recorder_exit_status: int | None = None
    recorder_restarts: int = 0
    recorder_restart_events: list[dict] = field(default_factory=list)
    recording_finished: bool = False
    recording_summary: str = ""

    @property
    def shields_lists_state(self) -> str:
        return self.shields.state

    def start(self, name: str, command: list[str]) -> Child:
        log_path = self.paths.log(name)
        log = open(log_path, "ab", buffering=0)
        try:
            # Own process group on Windows, so a helper can be signalled
            # with CTRL_BREAK_EVENT (its SIGBREAK handler drains and
            # seals) instead of TerminateProcess, which drains nothing.
            # The Job Object still owns the tree if the launcher dies.
            creationflags = (
                subprocess.CREATE_NEW_PROCESS_GROUP
                if sys.platform == "win32" else 0
            )
            process = subprocess.Popen(
                command,
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                cwd=self.paths.session_dir,
                creationflags=creationflags,
            )
        finally:
            log.close()
        child = Child(name, process, log_path)
        self.children.append(child)
        if self.job is not None:
            self.job.assign(process)
        return child

    def wait_listening(
        self, child: Child, timeout_seconds: float = 30.0,
        *, log_offset: int = 0,
    ) -> None:
        # log_offset is where this child's own log output begins. A
        # restarted recorder appends to the dead one's log, whose old
        # listening line must not pass for the replacement's readiness.
        needle = LISTENING_LINES[child.name]
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if child.process.poll() is not None:
                raise LauncherError(
                    f"{child.name} stopped during startup "
                    f"(exit {child.process.returncode}). See: {child.log_path}"
                )
            try:
                if needle in child.log_path.read_bytes()[
                    log_offset:
                ].decode(encoding="utf-8", errors="replace"):
                    return
            except FileNotFoundError:
                pass
            time.sleep(0.05)
        raise LauncherError(
            f"{child.name} did not become ready in {timeout_seconds:.0f}s. "
            f"See: {child.log_path}"
        )

    def wait_brave_started(self, child: Child, options: Options) -> None:
        """Early-exit check plus Shields engine wait, as browser.sh.

        A page opened before both engines compile is not blocked by both
        lists, so readiness waits up to 30s; on timeout the session opens
        with the lists explicitly not confirmed, never silently assumed.
        """
        time.sleep(0.25)
        if child.process.poll() is not None:
            raise LauncherError(
                f"Brave stopped during startup (exit "
                f"{child.process.returncode}). See: {child.log_path}"
            )
        if not options.shields_lists:
            self.shields = replace(self.shields, state="off")
            return
        # The launcher removed the compiled lists of earlier sessions
        # before installing this session's, so the engines appear only
        # when Brave has compiled the ones it was given. The legacy
        # --shields-lists mode cleared nothing, so there they may
        # already be the profile's own.
        profile = brave_profile_dir(self.paths, options)
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if shields_engines_compiled(profile):
                self.shields = replace(self.shields, state="loaded")
                return
            if child.process.poll() is not None:
                raise LauncherError(
                    f"Brave stopped while compiling Shields lists. "
                    f"See: {child.log_path}"
                )
            time.sleep(0.1)
        self.shields = replace(self.shields, state="not_confirmed")

    def child(self, name: str) -> Child | None:
        return next((c for c in self.children if c.name == name), None)

    def _record_recorder_restart(self, exit_status: int) -> bool:
        """Count one restart attempt and persist its provenance
        before the replacement starts. False (and nothing counted)
        when the provenance cannot be written: a restart nobody
        recorded must not happen."""
        event = {
            "restart": self.recorder_restarts + 1,
            "previous_exit_status": exit_status,
            "attempted_at_unix": int(time.time()),
        }
        events = [*self.recorder_restart_events, event]
        target = self.paths.recorder_restarts_file
        temporary = target.with_name(target.name + ".tmp")
        try:
            temporary.write_text(
                recorder_restarts_provenance(
                    self.paths.session_id, events),
                encoding="utf-8",
            )
            os.replace(temporary, target)
        except OSError as error:
            temporary.unlink(missing_ok=True)
            print(
                "Live session: cannot record the recorder restart "
                f"in {target} ({error}); not starting it again.",
                file=sys.stderr,
            )
            return False
        self.recorder_restart_events = events
        self.recorder_restarts += 1
        return True

    def restart_dead_recorder(
        self, *, ready_seconds: float = RECORDER_RESTART_READY_SECONDS
    ) -> bool:
        """The recorder died while Brave runs (session-end.sh
        restart_dead_recorder). Started again with the identical
        arguments it maps the rings it left and goes on without
        losing a word, and the page threads wait for it up to 10
        seconds, so this answers at once, with no backoff. True
        when a recorder runs again; False when the session must
        end instead -- a clean end, a full disk, the restart
        bound, Brave or another child already gone, or a
        replacement that could not start or become ready -- with
        the dead recorder back in place for finish_recording to
        recover and verify, and its exit status kept."""
        recorder = self.child("recorder")
        if recorder is None or recorder.process.poll() is None:
            return recorder is not None
        exit_status = recorder.process.returncode
        self.recorder_exit_status = exit_status
        brave = self.child("brave")
        if (
            self.options.recording_mode == "off"
            or self.binaries is None
            or brave is None
            or brave.process.poll() is not None
            or any(
                child.process.poll() is not None
                for child in self.children
                if child is not recorder
            )
            or not recorder_restart_allowed(
                exit_status, self.recorder_restarts)
        ):
            return False
        if not self._record_recorder_restart(exit_status):
            return False
        print(
            f"Live session: the recorder exited with status "
            f"{exit_status}; starting it again (restart "
            f"{self.recorder_restarts} of {RECORDER_MAX_RESTARTS}).",
            file=sys.stderr,
        )
        try:
            log_offset = recorder.log_path.stat().st_size
        except OSError:
            log_offset = 0
        index = self.children.index(recorder)
        del self.children[index]
        replacement = None
        try:
            replacement = self.start(
                "recorder",
                recorder_command(self.binaries, self.paths, self.options),
            )
            self.wait_listening(
                replacement, timeout_seconds=ready_seconds,
                log_offset=log_offset,
            )
        except (OSError, LauncherError) as error:
            print(f"Live session: {error}", file=sys.stderr)
            # start() appends before the job assignment can fail, so
            # a replacement may be in the list without being returned.
            if replacement is None:
                replacement = self.child("recorder")
            if replacement is not None:
                if replacement in self.children:
                    self.children.remove(replacement)
                if replacement.process.poll() is None:
                    replacement.process.kill()
                    try:
                        replacement.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
            self.children.insert(index, recorder)
            return False
        # start() appended it; the recorder keeps its place, so the
        # stop order and child("recorder") see exactly one recorder.
        self.children.remove(replacement)
        self.children.insert(index, replacement)
        return True

    def wait_for_session_end(self, poll_seconds: float = 0.25) -> None:
        """Wait until Brave or a helper ends the session. A recorder
        that dies alone while Brave runs is restarted in place
        (restart_dead_recorder); anything else that stops, or a
        recorder that may not be started again, ends the wait and
        the caller's stop_all closes the session in order."""
        while True:
            dead = [
                child for child in self.children
                if child.process.poll() is not None
            ]
            if not dead:
                time.sleep(poll_seconds)
                continue
            if [child.name for child in dead] == ["recorder"] and \
                    self.restart_dead_recorder():
                continue
            return

    @staticmethod
    def _signal_graceful(child: Child) -> None:
        """Ask a process to drain and end: CTRL_BREAK_EVENT on Windows
        (SIGBREAK, which every service installs a stop handler for),
        SIGTERM elsewhere. For Brave this is only the fallback after
        WM_CLOSE went unanswered; it has no drain handler of its own."""
        if child.process.poll() is not None:
            return
        try:
            if _is_windows():
                child.process.send_signal(
                    getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
            else:
                child.process.send_signal(signal.SIGTERM)
        except (OSError, ValueError):
            pass  # already gone; the wait below reaps it either way

    @staticmethod
    def _wait_until(children: list[Child],
                    grace_seconds: float) -> list[Child]:
        """Wait out one shared deadline; return who is still running.

        One deadline for the group, not one per child: a blocked
        process must not postpone the others' shutdown by its own
        full grace on top of theirs.
        """
        deadline = time.monotonic() + grace_seconds
        survivors = []
        for child in children:
            if child.process.poll() is not None:
                continue
            remaining = max(0.0, deadline - time.monotonic())
            try:
                child.process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                survivors.append(child)
        return survivors

    @classmethod
    def _wait_group(cls, children: list[Child],
                    grace_seconds: float) -> None:
        """One shared deadline for the group, then kill the survivors."""
        cls._kill_survivors(cls._wait_until(children, grace_seconds))

    @staticmethod
    def _kill_survivors(children: list[Child]) -> None:
        for child in children:
            print(
                f"Live session cleanup: forcing {child.name} to stop.",
                file=sys.stderr,
            )
            try:
                child.process.kill()
                child.process.wait(timeout=5)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                # Logged, not raised: the recorder drain and the job
                # close after this group must still run.
                print(
                    f"Live session cleanup: {child.name} did not exit "
                    "even after kill; continuing cleanup.",
                    file=sys.stderr,
                )

    def _stop_window_group(self, children: list[Child],
                           grace_seconds: float) -> None:
        """Brave and the windows-host: WM_CLOSE first, then fall back.

        Stage order, each stage signalled to the whole group before
        its shared bounded wait: WM_CLOSE to Brave's main window(s)
        (the shell's one window) for up to grace_seconds, then
        CTRL_BREAK_EVENT for Brave, then terminate, then kill. The
        escalation waits are capped at a quarter of the grace (5s at
        the 20s default), so a Brave that ignores every stage is
        still bounded, and the broker and recorder behind this group
        are still running to take its last records throughout. A
        stage that could not be delivered, or went unanswered, is
        logged by name; nothing here claims a graceful close that
        did not happen. Children already gone are left alone: the
        operator closing Brave is the normal end of a session.
        """
        alive = [c for c in children if c.process.poll() is None]
        if not alive:
            return
        win32 = self.win32 if self.win32 is not None else _default_win32()
        posted: list[Child] = []
        for child in alive:
            label = "Brave" if child.name == "brave" else child.name
            result = post_wm_close(
                child.process.pid, win32,
                all_windows=child.name == "brave")
            if result.windows_posted:
                posted.append(child)
                plural = "s" if result.windows_posted != 1 else ""
                print(
                    f"Live session cleanup: asked {label} to close "
                    f"(WM_CLOSE to {result.windows_posted} "
                    f"window{plural}); waiting up to "
                    f"{grace_seconds:.0f}s.",
                    file=sys.stderr,
                )
                if not result.ok:
                    print(
                        f"Live session cleanup: WM_CLOSE reached only "
                        f"{result.windows_posted} of "
                        f"{result.windows_found} {label} windows"
                        f"{': ' + result.error if result.error else ''}; "
                        "falling back if it does not exit.",
                        file=sys.stderr,
                    )
            else:
                reason = result.error or "no visible main window found"
                fallback = ("CTRL_BREAK/terminate"
                            if child.name == "brave" else "terminate")
                print(
                    f"Live session cleanup: could not post WM_CLOSE "
                    f"to {label} ({reason}); falling back to "
                    f"{fallback}.",
                    file=sys.stderr,
                )
        escalation = min(5.0, grace_seconds / 4) if grace_seconds else 0.0
        # A child WM_CLOSE never reached escalates at once, while a
        # posted child is already closing in parallel; the posted
        # ones then get whatever of the grace is left.
        deadline = time.monotonic() + grace_seconds
        unposted = [c for c in alive
                    if all(c is not p for p in posted)]
        self._escalate(unposted, escalation)
        if posted:
            remaining = max(0.0, deadline - time.monotonic())
            survivors = self._wait_until(posted, remaining)
            for child in survivors:
                label = "Brave" if child.name == "brave" else child.name
                print(
                    f"Live session cleanup: {label} did not exit "
                    f"within {grace_seconds:.0f}s of WM_CLOSE; "
                    "falling back.",
                    file=sys.stderr,
                )
            self._escalate(survivors, escalation)

    def _escalate(self, survivors: list[Child],
                  escalation_seconds: float) -> None:
        """CTRL_BREAK (Brave only), terminate, kill; bounded waits.

        The windows-host is a GUI process with no console for
        CTRL_BREAK_EVENT, so it goes straight to terminate. Kill is
        the last stage, with _kill_survivors' own bound and logging.
        """
        brave = [c for c in survivors if c.name == "brave"]
        if brave:
            for child in brave:
                self._signal_graceful(child)
            survivors = self._wait_until(survivors, escalation_seconds)
        if survivors:
            for child in survivors:
                label = "Brave" if child.name == "brave" else child.name
                print(
                    f"Live session cleanup: terminating {label}.",
                    file=sys.stderr,
                )
                try:
                    child.process.terminate()
                except (OSError, ValueError):
                    pass  # already gone; the wait below reaps it
            survivors = self._wait_until(survivors, escalation_seconds)
        self._kill_survivors(survivors)

    def finish_recording(
        self,
        *,
        drain_seconds: float = 60.0,
        recover_seconds: float = 300.0,
        verify_seconds: float = 900.0,
    ) -> str:
        """End the recording and verify it (cleanup.sh finish_recording).

        Always after Brave has stopped, because a recorder stopped first
        would leave page threads waiting for it. The recorder is
        signalled, never terminated first: on the signal it drains every
        word its producers stored, seals every stream and writes the
        closed manifest. A recorder that did not close (killed, crashed,
        drain timed out) is sealed by a --recover-only run, then
        reb-recording-verify checks the files; the verdict lands in
        recording_summary and the reports beside the recording. Bounds
        mirror macOS: 60s drain, 15 minutes to verify. Idempotent.
        """
        if (
            self.options.recording_mode == "off"
            or self.recording_finished
            or self.child("recorder") is None
        ):
            return self.recording_summary
        self.recording_finished = True
        recorder = self.child("recorder")
        assert recorder is not None
        if recorder.process.poll() is None:
            self._signal_graceful(recorder)
            try:
                recorder.process.wait(timeout=drain_seconds)
            except subprocess.TimeoutExpired:
                print(
                    "Live session cleanup: forcing the recorder to stop.",
                    file=sys.stderr,
                )
                recorder.process.kill()
                recorder.process.wait(timeout=5)
        self.recorder_exit_status = recorder.process.returncode
        if self.binaries is None:
            self.recording_summary = (
                "Recording: drained, not verified (no verifier was "
                f"configured for this session). Recording: "
                f"{self.paths.recording_dir}"
            )
            return self.recording_summary
        if recording_needs_recovery(self.recorder_exit_status):
            print(
                "Live session cleanup: the recorder ended with status "
                f"{self.recorder_exit_status}; sealing the streams it left.",
                file=sys.stderr,
            )
            with open(recorder.log_path, "ab", buffering=0) as log:
                try:
                    subprocess.run(
                        recorder_recover_command(self.binaries, self.paths),
                        stdout=log, stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL,
                        cwd=self.paths.session_dir,
                        timeout=recover_seconds, check=False,
                    )
                except subprocess.TimeoutExpired:
                    print(
                        "Live session cleanup: sealing the recording "
                        f"took over {recover_seconds:.0f}s; verifying "
                        "what is there.",
                        file=sys.stderr,
                    )
        try:
            with open(
                self.paths.recording_verification_text, "wb", buffering=0
            ) as report:
                subprocess.run(
                    recording_verify_command(self.binaries, self.paths),
                    stdout=report, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL, cwd=self.paths.session_dir,
                    timeout=verify_seconds, check=False,
                )
        except subprocess.TimeoutExpired:
            self.recording_summary = (
                "Recording: not verified, because checking its files "
                f"took over {verify_seconds / 60:.0f} minutes. Run: "
                f"{self.binaries.recording_verify} "
                f"{self.paths.recording_dir}"
            )
            return self.recording_summary
        # Its content is in the report now (cleanup.sh removes it too).
        self.paths.recording_browser_status.unlink(missing_ok=True)
        try:
            report_text = self.paths.recording_verification_text.read_text(
                encoding="utf-8", errors="replace"
            )
        except FileNotFoundError:
            report_text = ""
        self.recording_summary = parse_recording_summary(
            report_text,
            recorder_exit_status=self.recorder_exit_status,
            recorder_restarts=self.recorder_restarts,
            report_path=self.paths.recording_verification_text,
        )
        return self.recording_summary

    def stop_all(self, grace_seconds: float = 20.0) -> None:
        """cleanup.sh order: Brave, broker/receiver/backend, recorder.

        The broker reads Brave's connection until Brave closes it, so
        signalling them together would lose Brave's last records; the
        recorder outlives Brave on purpose and is drained last by
        finish_recording. Brave and the windows-host are asked to
        close with WM_CLOSE first (see _stop_window_group); helpers
        get the drain signal, with kill only after the shared grace.
        """
        by_name = {child.name: child for child in self.children}
        for group in shutdown_plan([child.name for child in self.children]):
            children = [by_name[name] for name in group]
            if group == ["recorder"]:
                self.finish_recording()
                continue
            if set(group) <= {"brave", "windows-host"}:
                # Brave gets the longer teardown grace of cleanup.sh
                # (20s), capped by the caller's grace.
                self._stop_window_group(
                    children, min(grace_seconds, 20.0))
                continue
            for child in children:
                if child.process.poll() is not None:
                    continue
                self._signal_graceful(child)
            # The middle group shares 5s, capped by the caller's grace.
            self._wait_group(children, min(grace_seconds, 5.0))
        if self.job is not None:
            self.job.close()
        if self.profile_claim is not None:
            self.profile_claim.release()
            self.profile_claim = None


def launch(
    *,
    session_root: Path,
    binaries: Binaries,
    options: Options,
    session_id: int | None = None,
) -> Session:
    _require_windows()
    refusal = elevation_refusal(token_elevation_type())
    if refusal is not None:
        raise LauncherError(refusal)
    options.validate()
    if options.brave_binary is not None and not options.brave_binary.is_file():
        raise LauncherError(f"Brave binary not found: {options.brave_binary}")
    missing = binaries.missing(options.recording_mode, options.webview_host)
    if missing:
        raise LauncherError(
            "missing binaries: " + ", ".join(str(path) for path in missing)
        )
    if not session_root.is_absolute():
        raise LauncherError("session root must be an absolute path")

    # One id, used for both the directory and every --session-id.
    resolved_id = session_id or new_session_id()
    paths = SessionPaths(session_root / str(resolved_id), resolved_id)

    # shields-lists.sh order: validate the folder, claim the profile,
    # then check the lists against it -- all before the session folder
    # exists, so a refusal starts nothing and touches nothing but the
    # claim of a profile this launch then releases again.
    own_filters = (0, 0)
    profile_claim: ProfileClaim | None = None
    session_dir_created = False
    if options.brave_binary is not None:
        profile = brave_profile_dir(paths, options)
        if options.brave_components is not None:
            validate_brave_components(options.brave_components)
        if not _lexists(profile):
            # Session-local profile inherits the user-only DACL rule;
            # an explicit shared profile is the operator's, left as
            # is once it exists. The session-local profile's parent is
            # the session directory itself: create it user-only here
            # (a plain mkdir would make the later user-only creation
            # fail with ERROR_ALREADY_EXISTS, 183, on every launch).
            if profile.parent == paths.session_dir:
                session_root.mkdir(parents=True, exist_ok=True)
                create_user_only_directory(paths.session_dir)
                session_dir_created = True
            else:
                profile.parent.mkdir(parents=True, exist_ok=True)
            create_user_only_directory(profile)
        elif not profile.is_dir():
            raise LauncherError(
                f"Brave profile is not a directory: {profile}")
        profile_claim = ProfileClaim(profile).claim()
        try:
            if options.brave_components is not None:
                own_filters = check_filter_lists(
                    binaries, options.brave_components, profile)
        except BaseException:
            profile_claim.release()
            raise

    try:
        session_root.mkdir(parents=True, exist_ok=True)
        if not session_dir_created:
            create_user_only_directory(paths.session_dir)
        for sub in (paths.artifact_store, paths.native_console_dir):
            create_user_only_directory(sub)
        if paths.token_file.exists():
            raise LauncherError(
                f"token file already exists in a fresh session "
                f"directory: {paths.token_file}; refusing a stale secret"
            )
    except BaseException:
        if profile_claim is not None:
            profile_claim.release()
        raise

    session = Session(paths=paths, job=JobObject(),
                      binaries=binaries, options=options,
                      profile_claim=profile_claim)
    try:
        if options.brave_binary is not None:
            profile = brave_profile_dir(paths, options)
            # Before the broker and Brave, as on macOS: the earlier
            # session's lists go, this session's are installed, and
            # the configuration naming them is stored.
            session.shields = apply_shields_lists(
                options, profile, own_filters)
        write_capture_configuration(paths, options, session.shields)
        broker = session.start("broker", broker_command(binaries, paths, options))
        session.wait_listening(broker)
        if not paths.token_file.is_file() or not validate_token_text(
            paths.token_file.read_text(encoding="utf-8", errors="replace")
        ):
            raise LauncherError("broker did not create a valid token file")

        artifact_receiver_pid = None
        if options.category_mask & (512 | 1024):
            receiver = session.start(
                "artifact-receiver",
                artifact_receiver_command(binaries, paths, options),
            )
            session.wait_listening(receiver)
            artifact_receiver_pid = receiver.process.pid

        if options.recording_mode != "off":
            create_user_only_directory(paths.recording_dir)
            # A browser-status an earlier session left under the same
            # socket name must not judge this recording (helpers.sh).
            paths.recording_browser_status.unlink(missing_ok=True)
            recorder = session.start(
                "recorder", recorder_command(binaries, paths, options)
            )
            session.wait_listening(recorder)

        analyzer = session.start(
            "vm-analyzer",
            vm_analyzer_command(binaries, paths, launcher_pid=os.getpid()),
        )
        # No listening line to wait for; an analyzer that dies at once
        # (bad store path, missing runtime) fails the session closed
        # instead of leaving the UI without analysis all session.
        time.sleep(0.5)
        if analyzer.process.poll() is not None:
            raise LauncherError(
                f"VM analyzer stopped during startup "
                f"(exit {analyzer.process.returncode}). "
                f"See: {analyzer.log_path}"
            )

        backend = session.start(
            "backend",
            backend_command(
                binaries,
                paths,
                options,
                broker_pid=broker.process.pid,
                launcher_pid=os.getpid(),
                artifact_receiver_pid=artifact_receiver_pid,
            ),
        )
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if backend.process.poll() is not None:
                raise LauncherError(
                    f"backend stopped during startup. See: {backend.log_path}"
                )
            if paths.endpoint_file.is_file() and paths.endpoint_file.stat().st_size:
                break
            time.sleep(0.05)
        else:
            raise LauncherError(
                f"backend endpoint did not become ready. See: {backend.log_path}"
            )

        if options.native_console:
            # helpers.sh order: backend endpoint first, then the
            # binding marker, then Brave. Bounded and fail-closed;
            # see read_native_console_binding.
            session.native_console_binding = (
                read_native_console_binding(
                    paths,
                    backend_alive=lambda: (
                        backend.process.poll() is None),
                ))

        if options.webview_host:
            host = session.start(
                "windows-host",
                windows_host_command(
                    binaries, paths, options.webview_runtime_dir)
            )
            # The shell refuses a missing runtime, a non-loopback
            # endpoint and a second instance before its window opens,
            # so an early exit is a startup failure of the session,
            # never a silently windowless one. A shell that stays up
            # owns the session's end: closing it stops everything.
            time.sleep(1.0)
            if host.process.poll() is not None:
                raise LauncherError(
                    f"windows-host stopped during startup "
                    f"(exit {host.process.returncode}). See: {host.log_path}"
                )

        if options.brave_binary is not None:
            brave = session.start(
                "brave",
                brave_command(
                    binaries, paths, options,
                    native_console_binding=(
                        session.native_console_binding)),
            )
            session.wait_brave_started(brave, options)
            # Brave's answer about the lists replaces "loading" in the
            # stored configuration (record_shields_lists_state).
            write_capture_configuration(paths, options, session.shields)
            provenance = paths.artifact_store / "capture-provenance-v1.json"
            provenance.write_text(
                '{"contract_version":1,"sessions":[{"session_id":"%s",'
                '"capture_mode":"native-stealth"}]}\n' % paths.session_id,
                encoding="utf-8",
            )
    except BaseException:
        session.stop_all()
        raise
    return session


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--session-root", required=True, type=Path)
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--backend", required=True, type=Path)
    parser.add_argument(
        "--vm-analyzer", type=Path,
        help="origin-trace-vm.exe (default: beside --backend)")
    parser.add_argument(
        "--category-mask", type=int, default=ALL_EVENT_CATEGORIES,
        help="event category mask, 1 to 4095 "
             "(default: 4095, every category, as on macOS)")
    parser.add_argument("--duration-seconds", type=int,
                        default=OPEN_ENDED_DURATION_SECONDS)
    parser.add_argument("--recording-mode", choices=("off", "light", "complete"),
                        default="off")
    parser.add_argument("--allow-sensitive-artifacts", action="store_true")
    parser.add_argument("--disk-reserve-mib", type=int)
    parser.add_argument("--brave-binary", type=Path)
    parser.add_argument("--brave-profile", type=Path)
    parser.add_argument("--start-url")
    parser.add_argument("--shields-lists", action="store_true",
                        help="load Shields lists already in the profile")
    parser.add_argument(
        "--brave-components", type=Path,
        help="prepared folder of Brave's Shields filter lists to "
             "install into the profile for this session (default: "
             "REB_BRAVE_COMPONENTS); implies --shields-lists and "
             "needs --brave-binary")
    parser.add_argument("--native-console", action="store_true")
    parser.add_argument(
        "--console-document-start",
        action=argparse.BooleanOptionalAction, default=None,
        help="permit document-start Console scripts for this capture "
             "browser (default: REB_CONSOLE_DOCUMENT_START, itself "
             "defaulting on, as on macOS); Brave receives the "
             "permission only with a validated live Console binding, "
             "and it arms nothing by itself")
    parser.add_argument(
        "--runtime-capture",
        action=argparse.BooleanOptionalAction, default=False,
        help="automatically hook WebCrypto and header setting in "
             "observed origins (no manual hook); implies "
             "--native-console and --console-document-start and "
             "needs --brave-binary. The hook is active from "
             "injection/reload, so a first request before "
             "injection may be missed; --no-runtime-capture "
             "turns it off (targeted 'Hookuj to' stays "
             "available with --native-console)")
    parser.add_argument(
        "--webview-host", action="store_true",
        help="open the Origin Trace UI in the WebView2 shell "
             "(reb-windows-host.exe from --build-dir); closing its "
             "window ends the session")
    parser.add_argument(
        "--webview-runtime-dir", type=Path,
        help="fixed-version WebView2 runtime folder for the shell "
             "(default: the evergreen runtime installed with "
             "Windows/Edge); needs --webview-host")
    parser.add_argument(
        "--native-debugger", action="store_true",
        help="pausing debugger experiment: Brave serves "
             "--reb-native-debugger=<socket> and the backend is told "
             "the identical string via --native-debugger-socket; "
             "needs --brave-binary")
    parser.add_argument(
        "--live-wasm", action="store_true",
        help="live Wasm instance commands: Brave serves "
             "--reb-live-wasm=<socket> and the backend is told the "
             "identical string via --live-wasm-socket; "
             "needs --brave-binary")
    parser.add_argument(
        "--request-stacks",
        action=argparse.BooleanOptionalAction, default=None,
        help="record the call stack that initiated each request "
             "(default: on when the category mask holds Network "
             "and Artifact, as in the packaged app, and dropped "
             "when this Brave predates --reb-request-stacks); "
             "--no-request-stacks turns it off")
    parser.add_argument("--capture-stop-socket",
                        help="signal capture-stop for this socket string and exit")
    args = parser.parse_args(argv)
    brave_components = brave_components_from(
        args.brave_components, os.environ)
    # The setting ends with the session it was given for (options.sh):
    # children and later sessions must not inherit it.
    os.environ.pop("REB_BRAVE_COMPONENTS", None)

    try:
        console_document_start = console_document_start_from(
            args.console_document_start, os.environ)
        os.environ.pop("REB_CONSOLE_DOCUMENT_START", None)
        if args.capture_stop_socket:
            signal_capture_stop(args.capture_stop_socket)
            return 0
        session = launch(
            session_root=args.session_root,
            binaries=Binaries.from_build_dir(
                args.build_dir, args.backend, args.vm_analyzer),
            options=Options(
                category_mask=args.category_mask,
                duration_seconds=args.duration_seconds,
                recording_mode=args.recording_mode,
                allow_sensitive_artifacts=args.allow_sensitive_artifacts,
                disk_reserve_mib=args.disk_reserve_mib,
                brave_binary=args.brave_binary,
                brave_profile=args.brave_profile,
                start_url=args.start_url,
                shields_lists=args.shields_lists,
                brave_components=brave_components,
                native_console=args.native_console,
                console_document_start=console_document_start,
                # Options forces native_console and
                # console_document_start on with this (see
                # __post_init__), even beside --no-console-
                # document-start: the hook rides both.
                runtime_capture=args.runtime_capture,
                native_debugger=args.native_debugger,
                live_wasm=args.live_wasm,
                webview_host=args.webview_host,
                webview_runtime_dir=args.webview_runtime_dir,
                request_stacks=args.request_stacks,
            ),
        )
    except LauncherError as error:
        print(f"REB_LIVE_SESSION_FAILURE: {error}", file=sys.stderr)
        return 1

    for line in session_summary_lines(
        session.paths, session.options, session.shields,
        session.native_console_binding,
    ):
        print(line)
    print(f"Session folder: {session.paths.session_dir}")
    print(f"Endpoint file: {session.paths.endpoint_file}")
    try:
        session.wait_for_session_end()
    except KeyboardInterrupt:
        pass
    finally:
        session.stop_all()
    if session.recording_summary:
        print(session.recording_summary)
    brave = session.child("brave")
    if brave is not None:
        try:
            note = transport_note(
                brave.log_path.read_text(encoding="utf-8", errors="replace")
            )
        except FileNotFoundError:
            note = ""
        if note:
            print(f"Capture transport:{note}")
    print(
        f"Live session ended. Its evidence stays in "
        f"{session.paths.session_dir}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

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
switches carrying the identical socket strings. Shields lists already in
the profile stay loadable by pointing the component updater at an unused
loopback port and waiting for the compiled adblock engines, exactly as on
macOS; installing/updating the lists themselves is not ported yet.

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

Not yet: Shields list installation, console binding read,
recorder restart while Brave runs. Those stay with the slices that
own them.
"""

from __future__ import annotations

import argparse
import ntpath
import os
import re
import secrets
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

OPEN_ENDED_DURATION_SECONDS = 3_155_760_000  # options.sh open_ended_duration_seconds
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
    def token_file(self) -> Path:
        return self.session_dir / "broker.token"

    @property
    def brave_profile(self) -> Path:
        return self.session_dir / "brave-profile"

    @property
    def endpoint_file(self) -> Path:
        return self.session_dir / "research-ui.endpoint"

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
    category_mask: int = 0
    duration_seconds: int = OPEN_ENDED_DURATION_SECONDS
    recording_mode: str = "off"  # off | light | complete
    allow_sensitive_artifacts: bool = False
    disk_reserve_mib: int | None = None
    brave_binary: Path | None = None
    brave_profile: Path | None = None
    start_url: str | None = None
    shields_lists: bool = False
    native_console: bool = False
    native_debugger: bool = False
    live_wasm: bool = False
    webview_host: bool = False
    # Fixed-version WebView2 runtime folder for the shell; None is the
    # evergreen default (docs/development/windows-webview2-runtime-decision.md).
    webview_runtime_dir: Path | None = None

    def validate(self) -> None:
        if self.recording_mode not in ("off", "light", "complete"):
            raise LauncherError(f"unknown recording mode: {self.recording_mode!r}")
        if self.category_mask < 0 or self.duration_seconds <= 0:
            raise LauncherError("category mask / duration out of range")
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


def backend_command(
    binaries: Binaries,
    paths: SessionPaths,
    options: Options,
    *,
    broker_pid: int,
    launcher_pid: int,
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
        "--native-console-live-directory", str(paths.native_console_dir),
    ]
    if options.brave_binary is not None:
        command += ["--brave-binary", str(options.brave_binary)]
    if options.brave_profile is not None:
        command += ["--brave-profile", str(options.brave_profile)]
    if options.recording_mode == "complete":
        command += ["--session-complete-recording",
                    "--recording-directory", str(paths.recording_dir)]
    elif options.recording_mode == "light":
        command += ["--session-light-recording",
                    "--recording-directory", str(paths.recording_dir)]
    if options.native_debugger:
        # The identical string Brave gets as --reb-native-debugger=<path>
        # (helpers.sh); unset, every pausing action is refused unsent.
        command += ["--native-debugger-socket", paths.native_debugger_socket]
    if options.live_wasm:
        command += ["--live-wasm-socket", paths.live_wasm_socket]
    return command


def brave_profile_dir(paths: SessionPaths, options: Options) -> Path:
    """Explicit shared profile, else a fresh one inside the session dir."""
    return options.brave_profile or paths.brave_profile


def brave_command(
    binaries: Binaries, paths: SessionPaths, options: Options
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
        # earlier recording.
        command += [
            "--reb-complete-recording",
            f"--reb-recorder-socket={paths.recorder_socket}",
            "--v8-cache-options=none",
        ]
    if options.native_console:
        command += [
            "--reb-native-console",
            "--reb-native-console-live-binding",
            f"--reb-native-console-socket={paths.console_socket}",
            f"--reb-native-console-token-file={paths.token_file}",
            f"--reb-native-console-session-id={paths.session_id}",
        ]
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


def session_summary_lines(
    paths: SessionPaths, options: Options, shields_lists_state: str
) -> list[str]:
    """Start summary, mirroring summary.sh for the switches owned here.

    Only claims this launcher can back: no canvas/request-content switch
    lines, because those options do not exist on Windows yet, and
    the Shields line says lists already in the profile, never installed.
    """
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
    if shields_lists_state == "loaded":
        lines.append(
            "Shields filter lists: on, the lists already in the profile; "
            "blocked scripts do not run, and Brave changes pages and runs "
            "scripts of its own in them"
        )
    elif shields_lists_state == "not_confirmed":
        lines.append(
            "Shields filter lists: not confirmed; Brave had not compiled "
            "every list in the profile when the start went on, so whether "
            "Shields blocks is not known"
        )
    else:
        lines.append(
            "Shields filter lists: off; pass --shields-lists to load the "
            "lists already in the profile"
        )
    if options.allow_sensitive_artifacts:
        lines.append(
            "Sensitive artifacts: allowed for this session; outputs may "
            "contain sensitive page content"
        )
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
    if options.native_console:
        lines.append(
            "Native Console: on for this session; Brave received the "
            "live-binding switches"
        )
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

    # SDDL: protected DACL, full access for the owner (current user) only.
    sddl = "D:P(A;;FA;;;OW)"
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
    shields_lists_state: str = "off"  # off | loaded | not_confirmed
    # Set by launch(); the smoke test sets them too so its stop drains and
    # verifies the (empty) recording. Without them finish_recording can
    # only drain, and says so instead of claiming a verdict.
    binaries: Binaries | None = None
    options: Options = field(default_factory=Options)
    recorder_exit_status: int | None = None
    recorder_restarts: int = 0
    recording_finished: bool = False
    recording_summary: str = ""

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

    def wait_listening(self, child: Child, timeout_seconds: float = 30.0) -> None:
        needle = LISTENING_LINES[child.name]
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if child.process.poll() is not None:
                raise LauncherError(
                    f"{child.name} stopped during startup "
                    f"(exit {child.process.returncode}). See: {child.log_path}"
                )
            try:
                if needle in child.log_path.read_text(
                    encoding="utf-8", errors="replace"
                ):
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
            self.shields_lists_state = "off"
            return
        profile = brave_profile_dir(self.paths, options)
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if shields_engines_compiled(profile):
                self.shields_lists_state = "loaded"
                return
            if child.process.poll() is not None:
                raise LauncherError(
                    f"Brave stopped while compiling Shields lists. "
                    f"See: {child.log_path}"
                )
            time.sleep(0.1)
        self.shields_lists_state = "not_confirmed"

    def child(self, name: str) -> Child | None:
        return next((c for c in self.children if c.name == name), None)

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


def launch(
    *,
    session_root: Path,
    binaries: Binaries,
    options: Options,
    session_id: int | None = None,
) -> Session:
    _require_windows()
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

    session_root.mkdir(parents=True, exist_ok=True)
    create_user_only_directory(paths.session_dir)
    for sub in (paths.artifact_store, paths.native_console_dir):
        create_user_only_directory(sub)
    if paths.token_file.exists():
        raise LauncherError(
            f"token file already exists in a fresh session directory: "
            f"{paths.token_file}; refusing a stale secret"
        )

    session = Session(paths=paths, job=JobObject(),
                      binaries=binaries, options=options)
    try:
        broker = session.start("broker", broker_command(binaries, paths, options))
        session.wait_listening(broker)
        if not paths.token_file.is_file() or not validate_token_text(
            paths.token_file.read_text(encoding="utf-8", errors="replace")
        ):
            raise LauncherError("broker did not create a valid token file")

        if options.category_mask & (512 | 1024):
            receiver = session.start(
                "artifact-receiver",
                artifact_receiver_command(binaries, paths, options),
            )
            session.wait_listening(receiver)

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
            profile = brave_profile_dir(paths, options)
            if not profile.exists():
                # Session-local profile inherits the user-only DACL rule;
                # an explicit shared profile is the operator's, left as is.
                create_user_only_directory(profile)
            elif not profile.is_dir():
                raise LauncherError(f"Brave profile is not a directory: {profile}")
            brave = session.start(
                "brave", brave_command(binaries, paths, options)
            )
            session.wait_brave_started(brave, options)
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
    parser.add_argument("--category-mask", type=int, default=0)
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
    parser.add_argument("--native-console", action="store_true")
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
    parser.add_argument("--capture-stop-socket",
                        help="signal capture-stop for this socket string and exit")
    args = parser.parse_args(argv)

    try:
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
                native_console=args.native_console,
                native_debugger=args.native_debugger,
                live_wasm=args.live_wasm,
                webview_host=args.webview_host,
                webview_runtime_dir=args.webview_runtime_dir,
            ),
        )
    except LauncherError as error:
        print(f"REB_LIVE_SESSION_FAILURE: {error}", file=sys.stderr)
        return 1

    for line in session_summary_lines(
        session.paths, session.options, session.shields_lists_state
    ):
        print(line)
    print(f"Session folder: {session.paths.session_dir}")
    print(f"Endpoint file: {session.paths.endpoint_file}")
    try:
        while all(child.process.poll() is None for child in session.children):
            time.sleep(0.25)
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

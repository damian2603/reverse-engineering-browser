#!/usr/bin/env python3
"""Gate 4 negative controls: every squatter is refused, never downgraded.

Implements the fail-closed half of docs/development/windows-acceptance-plan.md
gate 4 that a script can prove without Brave:

  * a capture-stop event created before the broker refuses broker startup
    (and leaves no store behind: the event is created before any store);
  * a squatter holding the broker's derived named pipe refuses startup
    (FILE_FLAG_FIRST_PIPE_INSTANCE in src/transport/local_ipc.cpp);
  * a squatter/stale token file refuses startup, both when its DACL is
    wider than user-only and when its content is not 64 hex characters.
    A valid user-only token is *loaded* by the broker by design
    (LoadOrCreateLocalIpcToken), so the stale-token refusal for a session
    is the launcher's fresh user-only session directory, tested below;
  * a pre-existing session directory with a wider DACL refuses the
    launcher (it refuses any existing session directory), and a wider
    recording directory refuses the recorder by DACL, not by existence;
  * missing binaries refuse the launcher before it creates anything;
  * bad socket strings are refused: relative/empty/drive-relative by the
    launcher's capture-stop derivation, empty and over-long explicit pipe
    names by the broker itself;
  * the recorder does not outlive its parent: when the process that
    started it exits, it stops and closes its manifest. The pid-reuse
    half of that guard (creation-time comparison in WatchParent) cannot
    be staged deterministically from outside -- it needs a parent to die
    and its pid to be reused by a younger process inside the recorder's
    startup window -- so it is reported as not staged, not as passed.

Pure logic (pipe-name derivation, socket-string refusal, token shape,
missing-binary reporting, non-ASCII and >260-char session paths) is
unit-tested on any platform. The process controls need Windows and the
built helpers; off Windows they skip cleanly (exit 0) after the pure
tests pass, so the script is safe in a cross-platform test list. Each
Windows control is reported independently: a failure never upgrades or
hides another control, and the exit status is non-zero if any failed.

Usage (Windows, after a Release build):
    python scripts/windows/test_negative_controls.py build-windows/Release
Anywhere:
    python scripts/windows/test_negative_controls.py --check-plan
    python -m unittest test_negative_controls   (from scripts/windows/)
"""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import run_live_session as launcher  # noqa: E402

REQUIRED_BINARIES = {
    "broker": "reb-event-broker.exe",
    "recorder": "reb-recorder.exe",
}

# Protected DACL, full access for the owner (current user) only: the same
# SDDL the launcher creates session directories with. The wider variant
# adds Everyone (WD), the squatter a gate-4 control must refuse. Token
# files need the owner spelled out (user_only_sddl/everyone_sddl below):
# an elevated token's default owner is Administrators, and the token
# validation requires the file be owned by the current user exactly, so
# an OW-only file is refused for its owner before its content or DACL
# is ever read -- not the refusal those controls mean to stage.
USER_ONLY_SDDL = "D:P(A;;FA;;;OW)"
EVERYONE_SDDL = "D:P(A;;FA;;;WD)(A;;FA;;;OW)"

VALID_TOKEN_TEXT = "ab" * 32 + "\n"


class NegativeControlError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# Pure logic (unit-tested on Linux)
# --------------------------------------------------------------------------

def pipe_name_for_socket(socket_path: str) -> str:
    """The named pipe ListenOnLocalSocket derives from a --socket string.

    Mirror of PipeNameForPath in src/transport/local_ipc.cpp: an explicit
    \\\\.\\pipe\\ path is used as given; any other path is absolutized by
    the broker before hashing, so callers here pass the absolute spelling
    the launcher hands every child. The name carries only a sanitized
    basename (at most 32 chars) plus the canonical hash, so a long or
    non-ASCII session path never lengthens or leaks into the pipe name.
    """
    if launcher.is_pipe_path(socket_path):
        return socket_path
    base = re.split(r"[\\/]", socket_path)[-1]
    sanitized = "".join(
        char if char.isascii() and (char.isalnum() or char in ".-_") else "-"
        for char in base
    )[:32]
    return (
        f"\\\\.\\pipe\\reb-{sanitized or 'endpoint'}"
        f"-{launcher.canonical_hash(socket_path):016x}"
    )


def negative_control_plan() -> list[dict]:
    """Every control, in run order; pure so --check-plan works anywhere."""
    return [
        {"name": "pure-logic", "windows_only": False,
         "refuses": "bad socket strings, token shapes, missing binaries"},
        {"name": "capture-stop-event-held", "windows_only": True,
         "refuses": "broker startup when the event name is already held"},
        {"name": "squatter-pipe", "windows_only": True,
         "refuses": "broker startup when its pipe name is already held"},
        {"name": "squatter-token-wider-dacl", "windows_only": True,
         "refuses": "broker startup with an Everyone-readable token file"},
        {"name": "stale-token-bad-content", "windows_only": True,
         "refuses": "broker startup with a non-hex token file"},
        {"name": "wider-dacl-session-dir", "windows_only": True,
         "refuses": "launcher reuse of a pre-made wider-DACL session dir"},
        {"name": "wider-dacl-recording-dir", "windows_only": True,
         "refuses": "recorder use of a wider-DACL recording directory"},
        {"name": "missing-binaries", "windows_only": True,
         "refuses": "launcher startup, before creating the session dir"},
        {"name": "bad-socket-strings", "windows_only": True,
         "refuses": "broker startup on empty / over-long pipe strings"},
        {"name": "recorder-parent-gone", "windows_only": True,
         "refuses": "recorder outliving the process that started it"},
        {"name": "recorder-parent-pid-reuse", "windows_only": True,
         "refuses": "not staged: pid reuse is not deterministic externally"},
    ]


class PipeNameTest(unittest.TestCase):
    def test_derived_name_matches_pinned_hash_vector(self):
        # Hash pinned by tests/local_ipc_test.cpp via the launcher tests.
        self.assertEqual(
            pipe_name_for_socket(r"C:\Sessions\Run1\broker.sock"),
            r"\\.\pipe\reb-broker.sock-93a6570f7eef5766",
        )

    def test_explicit_pipe_path_used_as_given(self):
        self.assertEqual(
            pipe_name_for_socket(r"\\.\pipe\Reb-Test"), r"\\.\pipe\Reb-Test")

    def test_basename_sanitized_and_truncated(self):
        name = pipe_name_for_socket(r"C:\s\my socket!.sock")
        self.assertIn(r"reb-my-socket-.sock-", name)
        long_name = pipe_name_for_socket("C:\\s\\" + "a" * 64 + ".sock")
        self.assertLessEqual(len(long_name), 256)
        self.assertIn("a" * 32 + "-", long_name)

    def test_spelling_variants_name_the_same_endpoint(self):
        # Case and separator drift must not split a session in two: the
        # hash canonicalizes both, and Windows pipe names fold case.
        self.assertEqual(
            pipe_name_for_socket(r"C:\Sessions\Run1\broker.sock").lower(),
            pipe_name_for_socket("c:/sessions/run1/BROKER.SOCK").lower(),
        )
        self.assertEqual(
            launcher.capture_stop_event_name(r"C:\Sessions\Run1\broker.sock"),
            launcher.capture_stop_event_name("c:/sessions/run1/broker.sock"),
        )

    def test_different_sessions_name_different_endpoints(self):
        self.assertNotEqual(
            pipe_name_for_socket(r"C:\Sessions\Run1\broker.sock"),
            pipe_name_for_socket(r"C:\Sessions\Run2\broker.sock"),
        )


class BadSocketStringTest(unittest.TestCase):
    def test_launcher_refuses_non_absolute_sockets(self):
        for bad in ("", "broker.sock", r"C:broker.sock", r"..\broker.sock",
                    "sessions/broker.sock"):
            with self.assertRaises(launcher.LauncherError, msg=repr(bad)):
                launcher.capture_stop_event_name(bad)

    def test_overlong_explicit_pipe_is_the_brokers_refusal(self):
        # The launcher hashes a pipe path as given; the >256-char refusal
        # lives in ListenOnLocalSocket and is a Windows control below.
        overlong = r"\\.\pipe\reb-" + "x" * 300
        self.assertGreater(len(pipe_name_for_socket(overlong)), 256)


class TokenShapeTest(unittest.TestCase):
    def test_valid_and_refused_shapes(self):
        self.assertTrue(launcher.validate_token_text(VALID_TOKEN_TEXT))
        for bad in ("not-a-token\n", "ab" * 31 + "\n", "AB" * 32 + "\n",
                    "zz" * 32 + "\n", ""):
            self.assertFalse(launcher.validate_token_text(bad), repr(bad))


class MissingBinariesTest(unittest.TestCase):
    def test_all_missing_are_named(self):
        binaries = launcher.Binaries.from_build_dir(
            Path("/nonexistent-build-dir"), Path("/nonexistent/backend.exe"))
        self.assertEqual(
            [path.name for path in binaries.missing()],
            ["reb-event-broker.exe", "reb-artifact-receiver.exe",
             "reb-recorder.exe", "reb-console.exe", "backend.exe",
             "reb-decoder.exe", "origin-trace-vm.exe"],
        )

    def test_present_binaries_drop_out(self):
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary)
            (build / "reb-event-broker.exe").touch()
            binaries = launcher.Binaries.from_build_dir(
                build, build / "origin-trace-backend.exe")
            names = [path.name for path in binaries.missing()]
            self.assertNotIn("reb-event-broker.exe", names)
            self.assertIn("reb-recorder.exe", names)


class SessionPathShapeTest(unittest.TestCase):
    """Gate 4 path shapes at the pure layer: non-ASCII, >260 chars."""

    def test_non_ascii_and_long_paths_keep_one_spelling(self):
        session_dir = Path("C:\\sesje\\żźć") / ("a" * 240)
        paths = launcher.SessionPaths(session_dir, 42)
        binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))
        options = launcher.Options(
            recording_mode="complete", brave_binary=Path("/brave/brave.exe"))
        broker = launcher.broker_command(binaries, paths, options)
        backend = launcher.backend_command(
            binaries, paths, options, broker_pid=7, launcher_pid=8)
        brave = launcher.brave_command(binaries, paths, options)
        socket = broker[broker.index("--socket") + 1]
        self.assertGreater(len(socket), 260)
        self.assertEqual(socket, backend[backend.index("--socket") + 1])
        self.assertIn(f"--reb-broker-socket={socket}", brave)
        # The derived names stay short and ASCII whatever the path holds.
        self.assertRegex(
            launcher.capture_stop_event_name(socket),
            r"^Local\\reb-capture-stop-[0-9a-f]{16}$")
        pipe = pipe_name_for_socket(socket)
        self.assertLessEqual(len(pipe), 256)
        pipe.encode("ascii")  # raises if a path character leaked in

    def test_non_ascii_path_is_not_folded_to_ascii(self):
        self.assertNotEqual(
            launcher.capture_stop_event_name(r"C:\sesje\żźć\broker.sock"),
            launcher.capture_stop_event_name(r"C:\sesje\zzc\broker.sock"),
        )


class PlanTest(unittest.TestCase):
    def test_plan_covers_gate_four_controls(self):
        names = [entry["name"] for entry in negative_control_plan()]
        for expected in ("capture-stop-event-held", "squatter-pipe",
                         "squatter-token-wider-dacl", "wider-dacl-session-dir",
                         "missing-binaries", "bad-socket-strings",
                         "recorder-parent-gone"):
            self.assertIn(expected, names)
        self.assertIn("WD", EVERYONE_SDDL)
        self.assertNotIn("WD", USER_ONLY_SDDL)


def run_pure_tests() -> bool:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    print(stream.getvalue().strip())
    return result.wasSuccessful()


# --------------------------------------------------------------------------
# Windows controls (ctypes; exercised only on Windows)
# --------------------------------------------------------------------------

def _kernel32():
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateEventW.restype = ctypes.c_void_p
    kernel32.CreateNamedPipeW.restype = ctypes.c_void_p
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.OpenProcess.restype = ctypes.c_void_p
    return ctypes, kernel32


def _security_attributes(sddl: str):
    """(attributes, descriptor) for an SDDL string; caller LocalFrees."""
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    descriptor = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), None
    ):
        raise NegativeControlError(
            f"security descriptor {sddl!r} failed: {ctypes.get_last_error()}")

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    return SecurityAttributes(
        ctypes.sizeof(SecurityAttributes), descriptor, False), descriptor


def current_user_sid() -> str:
    """The process token's user SID as a string, for owner-explicit SDDL."""
    import ctypes
    from ctypes import wintypes

    _, kernel32 = _kernel32()
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    # Without these, ctypes truncates the (HANDLE)-1 pseudo-handle to a
    # 32-bit int and OpenProcessToken answers ERROR_INVALID_HANDLE.
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)]
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise NegativeControlError(
            f"OpenProcessToken failed: {ctypes.get_last_error()}")
    try:
        size = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(
                token, 1, buffer, size, ctypes.byref(size)):
            raise NegativeControlError(
                f"GetTokenInformation failed: {ctypes.get_last_error()}")
        # TOKEN_USER starts with the user SID pointer.
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        text = ctypes.c_wchar_p()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise NegativeControlError(
                f"ConvertSidToStringSidW failed: {ctypes.get_last_error()}")
        try:
            return text.value
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)


def user_only_sddl() -> str:
    sid = current_user_sid()
    return f"O:{sid}D:P(A;;FA;;;{sid})"


def everyone_sddl() -> str:
    sid = current_user_sid()
    return f"O:{sid}D:P(A;;FA;;;WD)(A;;FA;;;{sid})"


def create_directory_with_sddl(path: Path, sddl: str) -> None:
    ctypes, kernel32 = _kernel32()
    attributes, descriptor = _security_attributes(sddl)
    try:
        if not kernel32.CreateDirectoryW(str(path), ctypes.byref(attributes)):
            raise NegativeControlError(
                f"could not create {path}: Windows error "
                f"{ctypes.get_last_error()}")
    finally:
        kernel32.LocalFree(descriptor)


def create_file_with_sddl(path: Path, sddl: str, content: bytes) -> None:
    ctypes, kernel32 = _kernel32()
    attributes, descriptor = _security_attributes(sddl)
    try:
        handle = kernel32.CreateFileW(
            str(path), 0x40000000, 0, ctypes.byref(attributes), 1,  # CREATE_NEW
            0x80, None)  # FILE_ATTRIBUTE_NORMAL
        if handle in (None, 0xFFFFFFFFFFFFFFFF):
            raise NegativeControlError(
                f"could not create {path}: Windows error "
                f"{ctypes.get_last_error()}")
        try:
            written = ctypes.c_ulong(0)
            if not kernel32.WriteFile(
                ctypes.c_void_p(handle), content, len(content),
                ctypes.byref(written), None,
            ) or written.value != len(content):
                raise NegativeControlError(f"could not write {path}")
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    finally:
        kernel32.LocalFree(descriptor)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise NegativeControlError(message)
    print(f"ok: {message}")


def start(command: list[str], log_path: Path) -> subprocess.Popen:
    log = log_path.open("wb")
    try:
        return subprocess.Popen(
            command, stdout=log, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    finally:
        log.close()  # the child holds its own handle


def log_text(log_path: Path) -> str:
    try:
        return log_path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def expect_refusal(name: str, command: list[str], log_path: Path,
                   needles: list[str], forbidden: str,
                   timeout: float) -> None:
    """The process must exit non-zero, name the refusal, never listen."""
    process = start(command, log_path)
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)
        raise NegativeControlError(
            f"{name}: still running after {timeout:.0f}s instead of "
            f"refusing; log:\n{log_text(log_path)}") from None
    text = log_text(log_path)
    check(code != 0, f"{name}: exited non-zero ({code})")
    check(forbidden not in text,
          f"{name}: never reached {forbidden!r}")
    for needle in needles:
        check(needle in text,
              f"{name}: refusal names {needle!r} (log: {text.strip()!r})")


def broker_command(broker: Path, root: Path, socket: str,
                   token: Path) -> list[str]:
    return [
        str(broker), "--store", str(root / "events.jsonl"),
        "--socket", socket, "--token-file", str(token),
        "--session-id", "7", "--category-mask", "4095",
        "--duration-seconds", "60",
    ]


def control_capture_stop_held(broker: Path, root: Path, timeout: float) -> None:
    root.mkdir(parents=True)
    socket = str(root / "broker.sock")
    ctypes, kernel32 = _kernel32()
    name = launcher.capture_stop_event_name(socket)
    held = kernel32.CreateEventW(None, True, False, name)
    check(bool(held), f"test holds capture-stop event {name}")
    try:
        expect_refusal(
            "capture-stop-event-held",
            broker_command(broker, root, socket, root / "broker.token"),
            root / "broker.log", ["already exists"], "Broker listening",
            timeout)
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(held))
    # The event is created before any store, so a refused broker leaves
    # no evidence file behind to be mistaken for a session.
    check(not (root / "events.jsonl").exists(),
          "capture-stop-event-held: no store was created")


def control_squatter_pipe(broker: Path, root: Path, timeout: float) -> None:
    root.mkdir(parents=True)
    socket = str(root / "broker.sock")
    ctypes, kernel32 = _kernel32()
    pipe = pipe_name_for_socket(socket)
    # PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, byte mode,
    # rejecting remote clients: the squatter takes the name first.
    held = kernel32.CreateNamedPipeW(
        pipe, 0x00000003 | 0x00080000, 0x00000008, 1, 4096, 4096, 0, None)
    check(held not in (None, 0xFFFFFFFFFFFFFFFF),
          f"test squats pipe {pipe}")
    try:
        expect_refusal(
            "squatter-pipe",
            broker_command(broker, root, socket, root / "broker.token"),
            root / "broker.log", ["already exists or is inaccessible"],
            "Broker listening", timeout)
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(held))


def control_squatter_token(broker: Path, root: Path, timeout: float,
                           sddl: str, content: bytes, needle: str,
                           name: str) -> None:
    root.mkdir(parents=True)
    token = root / "broker.token"
    create_file_with_sddl(token, sddl, content)
    expect_refusal(
        name,
        broker_command(broker, root, str(root / "broker.sock"), token),
        root / "broker.log", [needle], "Broker listening", timeout)
    check(token.read_bytes() == content,
          f"{name}: squatter token left untouched, not adopted or replaced")


def dummy_binaries(root: Path) -> launcher.Binaries:
    """Empty files where the launcher only checks existence, then refuses
    before starting any of them."""
    root.mkdir(parents=True)
    for name in ("reb-event-broker.exe", "reb-artifact-receiver.exe",
                 "reb-recorder.exe", "reb-console.exe", "reb-decoder.exe",
                 "origin-trace-backend.exe", "origin-trace-vm.exe"):
        (root / name).touch()
    return launcher.Binaries.from_build_dir(
        root, root / "origin-trace-backend.exe")


def control_wider_session_dir(root: Path) -> None:
    binaries = dummy_binaries(root / "build")
    session_root = root / "sessions"
    session_root.mkdir(parents=True)
    session_dir = session_root / "4243"
    create_directory_with_sddl(session_dir, EVERYONE_SDDL)
    try:
        launcher.launch(session_root=session_root, binaries=binaries,
                        options=launcher.Options(), session_id=4243)
    except launcher.LauncherError as error:
        check("refusing to reuse an existing one" in str(error),
              f"wider-dacl-session-dir: launcher refused ({error})")
    else:
        raise NegativeControlError(
            "wider-dacl-session-dir: launcher reused a squatted session dir")
    check(not (session_dir / "broker.log").exists(),
          "wider-dacl-session-dir: no child was started in it")


def control_wider_recording_dir(recorder: Path, root: Path,
                                timeout: float) -> None:
    root.mkdir(parents=True)
    recording = root / "recording"
    create_directory_with_sddl(recording, EVERYONE_SDDL)
    token = root / "broker.token"
    create_file_with_sddl(token, user_only_sddl(),
                          VALID_TOKEN_TEXT.encode("ascii"))
    expect_refusal(
        "wider-dacl-recording-dir",
        [str(recorder), "--directory", str(recording), "--session-id", "7",
         "--socket", str(root / "recorder.sock"), "--token-file", str(token),
         "--disk-reserve-bytes", "1"],
        root / "recorder.log",
        ["not a folder only the current user can write"],
        "Recorder listening", timeout)
    check(not (recording / "manifest.json").exists(),
          "wider-dacl-recording-dir: no manifest written into it")


def control_missing_binaries(root: Path) -> None:
    session_root = root / "sessions"
    binaries = launcher.Binaries.from_build_dir(
        root / "empty-build", root / "empty-build" / "backend.exe")
    try:
        launcher.launch(session_root=session_root, binaries=binaries,
                        options=launcher.Options(), session_id=4242)
    except launcher.LauncherError as error:
        check("missing binaries" in str(error)
              and "reb-event-broker.exe" in str(error),
              f"missing-binaries: launcher refused ({error})")
    else:
        raise NegativeControlError(
            "missing-binaries: launcher started without its binaries")
    check(not session_root.exists(),
          "missing-binaries: nothing was created before the refusal")


def control_bad_socket_strings(broker: Path, root: Path,
                               timeout: float) -> None:
    for label, socket, needles in (
        ("empty", "", ["Usage"]),
        ("overlong-pipe", r"\\.\pipe\reb-" + "x" * 300,
         ["invalid or too long"]),
    ):
        case = root / label
        case.mkdir(parents=True)
        expect_refusal(
            f"bad-socket-strings/{label}",
            broker_command(broker, case, socket, case / "broker.token"),
            case / "broker.log", needles, "Broker listening", timeout)


# The intermediate parent: starts the recorder, waits for its listening
# line, reports its pid, and exits -- the launcher-killed shape. The
# recorder must then stop itself and close the manifest, not orphan.
_PARENT_HELPER = """
import subprocess, sys, time
from pathlib import Path
recorder, directory, socket, token, log_path = sys.argv[1:6]
log = open(log_path, "wb")
process = subprocess.Popen(
    [recorder, "--directory", directory, "--session-id", "7",
     "--socket", socket, "--token-file", token,
     "--main-ring-words", "4096", "--worker-ring-words", "4096",
     "--disk-reserve-bytes", "1", "--end-grace-ms", "2000"],
    stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
log.close()
deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    if "Recorder listening" in Path(log_path).read_text(errors="replace"):
        print(process.pid, flush=True)
        raise SystemExit(0)
    if process.poll() is not None:
        raise SystemExit(1)
    time.sleep(0.05)
raise SystemExit(1)
"""


def control_recorder_parent_gone(recorder: Path, root: Path,
                                 timeout: float) -> None:
    root.mkdir(parents=True)
    token = root / "broker.token"
    create_file_with_sddl(token, user_only_sddl(),
                          VALID_TOKEN_TEXT.encode("ascii"))
    recording = root / "recording"
    log_path = root / "recorder.log"
    helper = subprocess.run(
        [sys.executable, "-c", _PARENT_HELPER, str(recorder),
         str(recording), str(root / "recorder.sock"), str(token),
         str(log_path)],
        capture_output=True, text=True, timeout=timeout + 30)
    check(helper.returncode == 0 and helper.stdout.strip().isdigit(),
          f"recorder-parent-gone: recorder listened under its parent "
          f"({helper.stdout.strip()!r} {helper.stderr.strip()!r}); "
          f"recorder log: {log_text(log_path).strip()!r}")
    recorder_pid = int(helper.stdout.strip())

    ctypes, kernel32 = _kernel32()
    # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION. The recorder may
    # already have ended before this open (nobody holds a handle on it
    # once the helper exits); that is the outcome under test, and the
    # log line plus closed manifest below are its proof either way.
    handle = kernel32.OpenProcess(0x00100000 | 0x1000, False, recorder_pid)
    if handle:
        try:
            # WAIT_OBJECT_0: the recorder ended after its parent did.
            wait = kernel32.WaitForSingleObject(
                ctypes.c_void_p(handle), int(timeout * 1000))
            check(wait == 0,
                  "recorder-parent-gone: recorder stopped with its parent "
                  f"(wait {wait}); log:\n{log_text(log_path)}")
            code = ctypes.c_ulong(0)
            kernel32.GetExitCodeProcess(ctypes.c_void_p(handle),
                                        ctypes.byref(code))
            check(code.value == 0,
                  f"recorder-parent-gone: clean exit ({code.value})")
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    deadline = time.monotonic() + timeout
    while "the process that started it is gone" not in log_text(log_path):
        if time.monotonic() > deadline:
            break
        time.sleep(0.05)
    check("the process that started it is gone" in log_text(log_path),
          "recorder-parent-gone: the stop names the gone parent")
    manifest = json.loads((recording / "manifest.json").read_text())
    check(manifest["closed"] is True,
          "recorder-parent-gone: manifest closed, not orphaned open")


def run_windows_controls(build_dir: Path, root: Path,
                         timeout: float) -> list[tuple[str, str]]:
    """(name, passed|failed: reason) per control; never stops at one."""
    binaries = {name: build_dir / file
                for name, file in REQUIRED_BINARIES.items()}
    missing = [str(path) for path in binaries.values() if not path.is_file()]
    if missing:
        raise NegativeControlError(
            "missing binaries for the negative controls: "
            + ", ".join(missing))
    broker, recorder = binaries["broker"], binaries["recorder"]
    controls = [
        ("capture-stop-event-held",
         lambda: control_capture_stop_held(
             broker, root / "capture-stop", timeout)),
        ("squatter-pipe",
         lambda: control_squatter_pipe(broker, root / "pipe", timeout)),
        ("squatter-token-wider-dacl",
         lambda: control_squatter_token(
             broker, root / "token-dacl", timeout, everyone_sddl(),
             VALID_TOKEN_TEXT.encode("ascii"),
             "only the current user can access",
             "squatter-token-wider-dacl")),
        ("stale-token-bad-content",
         lambda: control_squatter_token(
             broker, root / "token-content", timeout, user_only_sddl(),
             b"not-a-token\n", "exactly 64 hexadecimal",
             "stale-token-bad-content")),
        ("wider-dacl-session-dir",
         lambda: control_wider_session_dir(root / "session-dir")),
        ("wider-dacl-recording-dir",
         lambda: control_wider_recording_dir(
             recorder, root / "recording-dir", timeout)),
        ("missing-binaries",
         lambda: control_missing_binaries(root / "missing")),
        ("bad-socket-strings",
         lambda: control_bad_socket_strings(
             broker, root / "sockets", timeout)),
        ("recorder-parent-gone",
         lambda: control_recorder_parent_gone(
             recorder, root / "parent-gone", timeout)),
    ]
    results: list[tuple[str, str]] = []
    for name, run in controls:
        print(f"-- {name}")
        try:
            run()
        except Exception as error:  # report, then keep proving the rest
            results.append((name, f"failed: {error}"))
            print(f"FAIL {name}: {error}", file=sys.stderr)
        else:
            results.append((name, "passed"))
    results.append((
        "recorder-parent-pid-reuse",
        "not staged: a reused parent pid cannot be staged deterministically "
        "from outside the recorder (see module docstring)"))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("build_dir", nargs="?", type=Path,
                        help="directory with the built .exe helpers")
    parser.add_argument("--session-root", type=Path,
                        help="parent for control dirs (default: temp)")
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    parser.add_argument("--check-plan", action="store_true",
                        help="print the control plan as JSON and exit")
    parser.add_argument("--pure-only", action="store_true",
                        help="run only the pure-logic tests")
    args = parser.parse_args(argv)

    if args.check_plan:
        print(json.dumps(negative_control_plan(), indent=2))
        return 0
    if not run_pure_tests():
        print("negative controls FAILED: pure-logic tests", file=sys.stderr)
        return 1
    print("ok: pure-logic negative controls")
    if args.pure_only:
        return 0
    if sys.platform != "win32":
        for entry in negative_control_plan():
            if entry["windows_only"]:
                print(f"SKIP {entry['name']}: Windows only "
                      f"(platform {sys.platform})")
        return 0
    if args.build_dir is None:
        print("negative controls FAILED: build_dir is required on Windows",
              file=sys.stderr)
        return 2
    root = args.session_root or Path(
        tempfile.mkdtemp(prefix="reb-negative-"))
    try:
        results = run_windows_controls(
            args.build_dir.resolve(), root.resolve(), args.timeout_seconds)
    except NegativeControlError as error:
        print(f"negative controls FAILED: {error}", file=sys.stderr)
        return 1
    for name, outcome in results:
        print(f"{name}: {outcome}")
    failed = [name for name, outcome in results
              if outcome.startswith("failed")]
    if failed:
        print(f"negative controls FAILED: {', '.join(failed)}; "
              f"dirs kept at {root}", file=sys.stderr)
        return 1
    print(f"negative controls passed; dirs at {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

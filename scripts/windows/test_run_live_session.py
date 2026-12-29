#!/usr/bin/env python3
"""Pure-logic tests for the Windows launcher draft. Run on any platform:
python3 -m unittest scripts.windows.test_run_live_session (from repo root)
or python3 scripts/windows/test_run_live_session.py
"""

import contextlib
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import run_live_session as launcher  # noqa: E402
import test_launcher_smoke as smoke  # noqa: E402


class CaptureStopNameTest(unittest.TestCase):
    def test_pipe_path_hashes_as_given(self):
        # Pinned vectors from tests/local_ipc_test.cpp.
        self.assertEqual(
            launcher.capture_stop_event_name(r"\\.\pipe\Reb-Test"),
            r"Local\reb-capture-stop-4cb000c6f1edef59",
        )

    def test_case_folds(self):
        self.assertEqual(
            launcher.capture_stop_event_name(r"\\.\PIPE\reb-test"),
            launcher.capture_stop_event_name(r"\\.\pipe\Reb-Test"),
        )

    def test_absolute_path_vector(self):
        self.assertEqual(
            launcher.capture_stop_event_name(r"C:\Sessions\Run1\broker.sock"),
            r"Local\reb-capture-stop-93a6570f7eef5766",
        )
        self.assertEqual(
            launcher.capture_stop_event_name("c:/sessions/run1/broker.sock"),
            r"Local\reb-capture-stop-93a6570f7eef5766",
        )

    def test_relative_socket_refused(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.capture_stop_event_name("broker.sock")


class PathsAndCommandsTest(unittest.TestCase):
    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe")
        )
        self.options = launcher.Options(
            category_mask=512 | 1024, recording_mode="complete",
            disk_reserve_mib=64,
        )

    def test_socket_strings_identical_across_children(self):
        broker = launcher.broker_command(self.binaries, self.paths, self.options)
        backend = launcher.backend_command(
            self.binaries, self.paths, self.options,
            broker_pid=7, launcher_pid=8,
        )
        socket = broker[broker.index("--socket") + 1]
        self.assertEqual(socket, backend[backend.index("--socket") + 1])
        self.assertEqual(socket, self.paths.broker_socket)
        self.assertNotIn("/", socket)

    def test_broker_command_shape(self):
        command = launcher.broker_command(self.binaries, self.paths, self.options)
        self.assertTrue(command[0].endswith("reb-event-broker.exe"))
        self.assertIn("--token-file", command)
        self.assertEqual(command[command.index("--session-id") + 1], "42")
        self.assertEqual(
            command[command.index("--duration-seconds") + 1],
            str(launcher.OPEN_ENDED_DURATION_SECONDS),
        )

    def test_recorder_and_console_commands(self):
        recorder = launcher.recorder_command(
            self.binaries, self.paths, self.options)
        self.assertIn("--directory", recorder)
        self.assertEqual(
            recorder[recorder.index("--disk-reserve-bytes") + 1],
            str(64 * 1048576),
        )
        console = launcher.console_command(self.binaries, self.paths)
        self.assertEqual(console[-1], "--bridge")
        self.assertEqual(console[console.index("--session") + 1], "42")

    def test_backend_recording_flags(self):
        backend = launcher.backend_command(
            self.binaries, self.paths, self.options,
            broker_pid=7, launcher_pid=8,
        )
        self.assertIn("--session-complete-recording", backend)
        # The backend refuses either recording kind without the
        # request-content label it requires (config.rs).
        self.assertIn("--session-request-content", backend)
        light = launcher.backend_command(
            self.binaries, self.paths,
            launcher.Options(recording_mode="light"),
            broker_pid=7, launcher_pid=8,
        )
        self.assertIn("--session-light-recording", light)
        self.assertIn("--session-request-content", light)
        off = launcher.backend_command(
            self.binaries, self.paths, launcher.Options(),
            broker_pid=7, launcher_pid=8,
        )
        self.assertNotIn("--session-request-content", off)
        self.assertEqual(backend[backend.index("--broker-pid") + 1], "7")
        self.assertEqual(backend[backend.index("--launcher-pid") + 1], "8")
        # No receiver named: the flag stays out, so the backend cannot
        # claim a receiver this session never started.
        self.assertNotIn("--artifact-receiver-pid", backend)
        with_receiver = launcher.backend_command(
            self.binaries, self.paths, self.options,
            broker_pid=7, launcher_pid=8, artifact_receiver_pid=9,
        )
        self.assertEqual(
            with_receiver[with_receiver.index("--artifact-receiver-pid") + 1],
            "9",
        )

    def test_options_validation(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(recording_mode="sometimes").validate()

    def test_default_category_mask_starts_the_broker(self):
        # Regression: the default was 0, which the broker's ParseOptions
        # refuses for a socket session, so a session started without
        # --category-mask died on the broker usage line (exit 2). The
        # macOS default (options.sh) is every category, 4095.
        options = launcher.Options()
        options.validate()
        self.assertEqual(options.category_mask, 4095)
        command = launcher.broker_command(self.binaries, self.paths, options)
        self.assertEqual(
            command[command.index("--category-mask") + 1], "4095")
        for bad in (0, -1, 4096):
            with self.assertRaises(launcher.LauncherError):
                launcher.Options(category_mask=bad).validate()


class UserOnlyDirectoryTest(unittest.TestCase):
    def test_sddl_grants_the_user_sid_inheritably(self):
        # Regression: the DACL was D:P(A;;FA;;;OW) -- Owner Rights
        # only, no inheritance. An elevated launcher's directories
        # are owned by Administrators, Brave de-elevates itself to a
        # standard-user token where Administrators is deny-only, and
        # Brave then refused its own profile ("cannot create data
        # directory", exit 0 from the first process). The grant must
        # name the account SID and inherit to children.
        sddl = launcher.user_only_sddl("S-1-5-21-1000-2000-3000-1001")
        self.assertEqual(
            sddl, "D:P(A;OICI;FA;;;S-1-5-21-1000-2000-3000-1001)")
        self.assertNotIn("OW", sddl)

    def test_sddl_refuses_non_sid(self):
        for bad in ("OW", "BA", "", "S-1-5-21;rm"):
            with self.assertRaises(launcher.LauncherError):
                launcher.user_only_sddl(bad)

    def test_elevated_launcher_refused_with_the_fix(self):
        refusal = launcher.elevation_refusal(
            launcher.TOKEN_ELEVATION_FULL)
        self.assertIsNotNone(refusal)
        self.assertIn("without", refusal)
        self.assertIn("administrator", refusal)
        # Default (unsplit) and Limited (filtered) tokens do not
        # de-elevate Brave; sessions from them must keep working.
        self.assertIsNone(launcher.elevation_refusal(1))
        self.assertIsNone(launcher.elevation_refusal(3))


class Win32HandlePrototypeTest(unittest.TestCase):
    def test_handle_prototypes_are_pointer_sized(self):
        # Regression: _process_token_information called
        # OpenProcessToken(GetCurrentProcess(), ...) with no ctypes
        # prototypes. GetCurrentProcess returns the pseudo-handle
        # (HANDLE)-1; ctypes' default C-int return truncated it, the
        # value reached OpenProcessToken as 0x00000000FFFFFFFF, and
        # every Windows session died at startup with
        # "OpenProcessToken failed: 6" (ERROR_INVALID_HANDLE), admin
        # or not. The prototypes must declare pointer-sized handles.
        import ctypes
        from ctypes import wintypes

        def fake_dll(names):
            return types.SimpleNamespace(**{
                name: types.SimpleNamespace(argtypes=None, restype=None)
                for name in names})

        kernel32 = fake_dll([
            "GetCurrentProcess", "OpenProcess", "GetProcessTimes",
            "CloseHandle", "LocalFree", "CreateDirectoryW",
            "CreateJobObjectW", "SetInformationJobObject",
            "AssignProcessToJobObject", "OpenEventW", "SetEvent"])
        advapi32 = fake_dll([
            "OpenProcessToken", "GetTokenInformation",
            "ConvertSidToStringSidW",
            "ConvertStringSecurityDescriptorToSecurityDescriptorW"])
        launcher._declare_win32_handle_prototypes(kernel32, advapi32)

        self.assertEqual(kernel32.GetCurrentProcess.argtypes, [])
        self.assertIs(kernel32.GetCurrentProcess.restype, ctypes.c_void_p)
        self.assertIs(advapi32.OpenProcessToken.argtypes[0],
                      ctypes.c_void_p)
        self.assertIs(advapi32.OpenProcessToken.argtypes[1],
                      wintypes.DWORD)
        self.assertIs(advapi32.OpenProcessToken.restype, wintypes.BOOL)
        for name in ("OpenProcess", "CreateJobObjectW", "OpenEventW",
                     "LocalFree"):
            self.assertIs(getattr(kernel32, name).restype,
                          ctypes.c_void_p, name)
        for dll in (kernel32, advapi32):
            for func in vars(dll).values():
                self.assertIsNotNone(func.argtypes)
                self.assertIsNotNone(func.restype)


class TokenUserSidTest(unittest.TestCase):
    """Regression: current_user_sid copied the TokenUser buffer to
    bytes, dropped the ctypes buffer, then handed the SID pointer
    stored in the copy -- an address inside the freed buffer -- to
    ConvertSidToStringSidW. Windows answered ERROR_INVALID_SID
    (1337) and every session died at startup once OpenProcessToken
    itself was fixed. The SID must be parsed out of the copy via
    the pointer's offset from the original buffer address."""

    @staticmethod
    def token_user(pointer_size, buffer_address, sid_offset=None):
        # SID S-1-5-21-100-200-300-1001: revision 1, 5 sub-authorities,
        # authority 5, then little-endian DWORDs.
        sid = bytes([1, 5]) + (5).to_bytes(6, "big") + b"".join(
            value.to_bytes(4, "little")
            for value in (21, 100, 200, 300, 1001))
        # SID_AND_ATTRIBUTES: SID pointer, then DWORD attributes,
        # padded to pointer alignment; the SID follows the struct.
        struct_size = pointer_size + 4
        struct_size += -struct_size % pointer_size
        if sid_offset is None:
            sid_offset = struct_size
        raw = bytearray(max(struct_size, sid_offset) + len(sid))
        raw[:pointer_size] = (buffer_address + sid_offset).to_bytes(
            pointer_size, "little")
        raw[sid_offset:sid_offset + len(sid)] = sid
        return bytes(raw)

    def test_sid_parsed_from_copied_buffer_64_bit(self):
        raw = self.token_user(8, 0x000001F2_34560000)
        self.assertEqual(
            launcher.sid_string_from_token_user(
                raw, 0x000001F2_34560000, 8),
            "S-1-5-21-100-200-300-1001")

    def test_sid_parsed_from_copied_buffer_32_bit(self):
        raw = self.token_user(4, 0x00AB0000)
        self.assertEqual(
            launcher.sid_string_from_token_user(raw, 0x00AB0000, 4),
            "S-1-5-21-100-200-300-1001")

    def test_sid_at_nonstandard_offset(self):
        # The offset comes from the stored pointer, not from an
        # assumed struct size, so padding differences cannot break it.
        raw = self.token_user(8, 0x100000000, sid_offset=40)
        self.assertEqual(
            launcher.sid_string_from_token_user(raw, 0x100000000, 8),
            "S-1-5-21-100-200-300-1001")

    def test_pointer_outside_buffer_refused(self):
        raw = self.token_user(8, 0x100000000)
        with self.assertRaises(launcher.LauncherError):
            launcher.sid_string_from_token_user(raw, 0x200000000, 8)

    def test_truncated_sid_refused(self):
        raw = self.token_user(8, 0x100000000)[:-4]
        with self.assertRaises(launcher.LauncherError):
            launcher.sid_string_from_token_user(raw, 0x100000000, 8)


class TokenTest(unittest.TestCase):
    def test_token_shape(self):
        token = launcher.generate_token_hex()
        self.assertTrue(launcher.validate_token_text(token))
        self.assertTrue(launcher.validate_token_text(token + "\n"))
        self.assertFalse(launcher.validate_token_text("xyz"))
        self.assertFalse(launcher.validate_token_text(token.upper()))


class LauncherSmokePlanTest(unittest.TestCase):
    def test_plan_children_and_event(self):
        plan = smoke.smoke_plan(Path("/build"), Path("/sessions/42"), 42)
        self.assertEqual(
            sorted(plan["children"]),
            ["artifact-receiver", "broker", "recorder"],
        )
        for name, command in plan["children"].items():
            self.assertTrue(command[0].endswith(".exe"), name)
            self.assertIn("--socket", command)
            self.assertIn("--token-file", command)
        self.assertEqual(
            plan["capture_stop_event"],
            launcher.capture_stop_event_name(plan["broker_socket"]),
        )
        self.assertEqual(
            plan["listening_lines"]["broker"], "Broker listening on ")

    def test_smoke_options_start_receiver_and_recorder(self):
        options = smoke.smoke_options()
        self.assertTrue(options.category_mask & (512 | 1024))
        self.assertEqual(options.recording_mode, "light")
        options.validate()

    def test_missing_binaries_reported(self):
        with self.assertRaises(smoke.SmokeError):
            smoke.resolve_binaries(Path("/nonexistent-build-dir"))


class BraveCommandTest(unittest.TestCase):
    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))

    def test_switches_carry_identical_socket_strings(self):
        options = launcher.Options(
            category_mask=512, recording_mode="light", native_console=True,
            brave_binary=Path("/brave/brave.exe"),
            start_url="https://example.test/")
        binding = launcher.NativeConsoleBinding(
            session_id="123456789",
            socket=r"C:\Temp\reb-console-live.abc\console.sock",
            token_file=r"C:\Temp\reb-console-live.abc\token")
        command = launcher.brave_command(
            self.binaries, self.paths, options,
            native_console_binding=binding)
        self.assertIn(f"--reb-broker-socket={self.paths.broker_socket}", command)
        self.assertIn(
            f"--reb-artifact-socket={self.paths.artifact_socket}", command)
        self.assertIn(
            f"--reb-recorder-socket={self.paths.recorder_socket}", command)
        # The Console switches carry the published binding verbatim,
        # never this session's own console socket/token/id.
        self.assertIn("--reb-native-console", command)
        self.assertIn("--reb-native-console-live-binding", command)
        self.assertIn(
            f"--reb-native-console-socket={binding.socket}", command)
        self.assertIn(
            f"--reb-native-console-token-file={binding.token_file}",
            command)
        self.assertIn(
            "--reb-native-console-session-id=123456789", command)
        self.assertNotIn(
            f"--reb-native-console-socket={self.paths.console_socket}", command)
        self.assertIn("--reb-complete-recording", command)
        # Recording keeps request content, and the overlay starts the
        # recorder relay only beside that switch; the V8 flag makes
        # isolates write their stream (light: inputs alone).
        self.assertIn("--reb-capture-request-content", command)
        self.assertIn("--js-flags=--reb-recording-inputs", command)
        self.assertIn("--v8-cache-options=none", command)
        self.assertIn("--disable-component-update", command)
        self.assertIn(
            f"--user-data-dir={self.paths.brave_profile}", command)
        self.assertEqual(command[-1], "https://example.test/")
        for switch in command:
            if "-socket=" in switch:
                self.assertNotIn("/", switch.split("=", 1)[1])

    def test_shields_lists_keep_component_updater_local(self):
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"), shields_lists=True,
            brave_profile=Path("/profiles/research"))
        command = launcher.brave_command(self.binaries, self.paths, options)
        self.assertIn(
            "--component-updater=url-source=http://127.0.0.1:9/", command)
        self.assertNotIn("--disable-component-update", command)
        self.assertIn(f"--user-data-dir={Path('/profiles/research')}", command)
        self.assertNotIn("--reb-complete-recording", command)
        self.assertNotIn("--reb-capture-request-content", command)
        # The packaged default records request stacks when the mask
        # holds Network and Artifact (options.sh implied_default).
        self.assertIn("--js-flags=--reb-request-stacks", command)

    def test_complete_recording_js_flag(self):
        options = launcher.Options(
            category_mask=4095, recording_mode="complete",
            brave_binary=Path("/brave/brave.exe"))
        command = launcher.brave_command(self.binaries, self.paths, options)
        # One --js-flags carries recording and request stacks alike.
        self.assertIn(
            "--js-flags=--reb-recording --reb-request-stacks", command)
        self.assertIn("--reb-capture-request-content", command)

    def test_brave_command_requires_binary(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.brave_command(
                self.binaries, self.paths, launcher.Options())

    def test_options_refuse_bad_url_and_relative_profile(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(start_url="file:///etc/passwd").validate()
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(brave_profile=Path("relative")).validate()


class RequestStacksTest(unittest.TestCase):
    """Request stacks: the packaged default, its opt-out, and the
    Brave-support probe (preflight.sh request_stacks_state)."""

    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))

    def brave(self, options):
        return launcher.brave_command(self.binaries, self.paths, options)

    def backend(self, options):
        return launcher.backend_command(
            self.binaries, self.paths, options,
            broker_pid=7, launcher_pid=8)

    def test_default_on_with_network_and_artifact(self):
        options = launcher.Options(
            category_mask=4095, brave_binary=Path("/brave/brave.exe"))
        self.assertEqual(launcher.request_stacks_state(options), "on")
        self.assertIn("--js-flags=--reb-request-stacks",
                      self.brave(options))
        self.assertIn("--session-request-stacks", self.backend(options))
        record = launcher.capture_configuration_record(
            options, launcher.ShieldsLists(state="off"))
        self.assertTrue(record["captures"]["request_stacks"])
        self.assertEqual(record["support"]["request_stacks"], "on")

    def test_default_off_without_the_categories(self):
        options = launcher.Options(
            category_mask=512, brave_binary=Path("/brave/brave.exe"))
        self.assertEqual(launcher.request_stacks_state(options), "off")
        self.assertFalse(any(c.startswith("--js-flags=")
                             for c in self.brave(options)))
        self.assertNotIn("--session-request-stacks",
                         self.backend(options))

    def test_no_request_stacks_opts_out(self):
        options = launcher.Options(
            category_mask=4095, brave_binary=Path("/brave/brave.exe"),
            request_stacks=False)
        self.assertEqual(launcher.request_stacks_state(options), "off")
        self.assertFalse(any(c.startswith("--js-flags=")
                             for c in self.brave(options)))
        self.assertNotIn("--session-request-stacks",
                         self.backend(options))

    def test_explicit_request_refuses_missing_categories(self):
        options = launcher.Options(
            category_mask=512, brave_binary=Path("/brave/brave.exe"),
            request_stacks=True)
        with self.assertRaises(launcher.LauncherError):
            options.validate()

    def test_unsupported_brave_drops_default_refuses_explicit(self):
        with tempfile.TemporaryDirectory() as folder:
            brave = Path(folder) / "brave.exe"
            brave.write_bytes(b"MZ")
            (Path(folder) / "chrome.dll").write_bytes(b"no flag here")
            default = launcher.Options(
                category_mask=4095, brave_binary=brave)
            self.assertEqual(
                launcher.request_stacks_state(default),
                "browser_unsupported")
            self.assertFalse(any(c.startswith("--js-flags=")
                                 for c in self.brave(default)))
            self.assertNotIn("--session-request-stacks",
                             self.backend(default))
            explicit = launcher.Options(
                category_mask=4095, brave_binary=brave,
                request_stacks=True)
            with self.assertRaises(launcher.LauncherError):
                explicit.validate()
            (Path(folder) / "chrome.dll").write_bytes(
                b"xx reb_request_stacks yy")
            launcher._REQUEST_STACKS_PROBE.clear()
            self.assertEqual(
                launcher.request_stacks_state(explicit), "on")
            explicit.validate()


class NativeDebuggerTest(unittest.TestCase):
    """--native-debugger: one socket string, Brave and backend alike.

    The overlay host reads --reb-native-debugger=<path>
    (kNativeDebuggerPauseSwitch) and the backend reads
    --native-debugger-socket <path>; both derive the named pipe from
    that string, so the two spellings must be byte-identical.
    """

    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))

    def _commands(self, options):
        brave = launcher.brave_command(self.binaries, self.paths, options)
        backend = launcher.backend_command(
            self.binaries, self.paths, options,
            broker_pid=7, launcher_pid=8)
        return brave, backend

    def test_off_by_default_neither_side_is_told(self):
        options = launcher.Options(brave_binary=Path("/brave/brave.exe"))
        brave, backend = self._commands(options)
        self.assertFalse(any(
            arg.startswith("--reb-native-debugger") for arg in brave))
        self.assertNotIn("--native-debugger-socket", backend)

    def test_on_passes_identical_socket_string_to_both(self):
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"), native_debugger=True)
        options.validate()
        brave, backend = self._commands(options)
        brave_switches = [arg for arg in brave
                          if arg.startswith("--reb-native-debugger")]
        self.assertEqual(len(brave_switches), 1)
        # Value form only: a bare switch would tell the host nothing.
        self.assertTrue(brave_switches[0].startswith("--reb-native-debugger="))
        brave_socket = brave_switches[0].split("=", 1)[1]
        backend_socket = backend[backend.index("--native-debugger-socket") + 1]
        self.assertEqual(brave_socket, backend_socket)
        self.assertEqual(brave_socket, self.paths.native_debugger_socket)
        self.assertTrue(brave_socket.endswith("native-debugger.sock"))
        self.assertNotIn("/", brave_socket)
        # Its own endpoint, never aliased onto another child's socket.
        self.assertNotIn(brave_socket, (
            self.paths.broker_socket, self.paths.artifact_socket,
            self.paths.recorder_socket, self.paths.console_socket))

    def test_refused_without_brave_binary(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(native_debugger=True).validate()

    def test_summary_states_on_and_off(self):
        on = "\n".join(launcher.session_summary_lines(
            self.paths,
            launcher.Options(brave_binary=Path("/brave/brave.exe"),
                             native_debugger=True),
            "off"))
        self.assertIn("Pausing debugger: experiment on", on)
        self.assertIn("nothing is armed until a document is selected", on)
        off = "\n".join(launcher.session_summary_lines(
            self.paths, launcher.Options(), "off"))
        self.assertIn(
            "Pausing debugger: off; pass --native-debugger", off)



class LiveWasmTest(unittest.TestCase):
    """--live-wasm: one socket string, Brave and backend alike."""

    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))

    def _commands(self, options):
        brave = launcher.brave_command(self.binaries, self.paths, options)
        backend = launcher.backend_command(
            self.binaries, self.paths, options,
            broker_pid=7, launcher_pid=8)
        return brave, backend

    def test_off_by_default_neither_side_is_told(self):
        options = launcher.Options(brave_binary=Path("/brave/brave.exe"))
        brave, backend = self._commands(options)
        self.assertFalse(any(
            arg.startswith("--reb-live-wasm") for arg in brave))
        self.assertNotIn("--live-wasm-socket", backend)

    def test_on_passes_identical_socket_string_to_both(self):
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"), live_wasm=True)
        options.validate()
        brave, backend = self._commands(options)
        switches = [arg for arg in brave
                    if arg.startswith("--reb-live-wasm")]
        self.assertEqual(len(switches), 1)
        self.assertTrue(switches[0].startswith("--reb-live-wasm="))
        brave_socket = switches[0].split("=", 1)[1]
        backend_socket = backend[backend.index("--live-wasm-socket") + 1]
        self.assertEqual(brave_socket, backend_socket)
        self.assertEqual(brave_socket, self.paths.live_wasm_socket)
        self.assertTrue(brave_socket.endswith("live-wasm.sock"))
        self.assertNotIn("/", brave_socket)
        self.assertNotIn(brave_socket, (
            self.paths.broker_socket, self.paths.artifact_socket,
            self.paths.recorder_socket, self.paths.console_socket,
            self.paths.native_debugger_socket))

    def test_refused_without_brave_binary(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(live_wasm=True).validate()

    def test_summary_states_on_and_off(self):
        on = "\n".join(launcher.session_summary_lines(
            self.paths,
            launcher.Options(brave_binary=Path("/brave/brave.exe"),
                             live_wasm=True),
            "off"))
        self.assertIn("Live Wasm: experiment on", on)
        off = "\n".join(launcher.session_summary_lines(
            self.paths, launcher.Options(), "off"))
        self.assertIn("Live Wasm: off; pass --live-wasm", off)


class RuntimeCaptureTest(unittest.TestCase):
    """--runtime-capture (stage2-lite) + the Console helper name.

    The backend's own default helper is OriginTraceNativeConsole
    beside the backend; the Windows package ships reb-console.exe,
    so backend_command always names it. Automatic capture is
    labelled only with --runtime-capture, while sensitive runtime
    values follow --allow-sensitive-artifacts alone, so a targeted
    "Hookuj to" arm in a native-Console sensitive session without
    automatic capture still carries its label.
    """

    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))

    def backend(self, options):
        return launcher.backend_command(
            self.binaries, self.paths, options,
            broker_pid=7, launcher_pid=8)

    def test_backend_always_names_the_windows_console_helper(self):
        for options in (
                launcher.Options(),
                launcher.Options(
                    brave_binary=Path("/brave/brave.exe"),
                    native_console=True),
                launcher.Options(
                    brave_binary=Path("/brave/brave.exe"),
                    runtime_capture=True)):
            backend = self.backend(options)
            self.assertEqual(
                backend[backend.index("--native-console") + 1],
                str(self.binaries.console))
            self.assertTrue(
                backend[backend.index("--native-console") + 1]
                .endswith("reb-console.exe"))

    def test_capture_flag_only_when_runtime_capture_on(self):
        off = self.backend(launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            native_console=True, allow_sensitive_artifacts=True))
        self.assertNotIn("--session-runtime-capture", off)
        on = self.backend(launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            runtime_capture=True))
        self.assertIn("--session-runtime-capture", on)
        self.assertIn("--session-document-start", on)

    def test_sensitive_flag_follows_sensitive_artifacts_alone(self):
        # Targeted arm: native Console + sensitive, no automatic
        # capture -- the sensitive label must still travel.
        targeted = self.backend(launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            native_console=True, allow_sensitive_artifacts=True))
        self.assertIn("--session-runtime-sensitive", targeted)
        self.assertNotIn("--session-runtime-capture", targeted)
        both = self.backend(launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            runtime_capture=True, allow_sensitive_artifacts=True))
        self.assertIn("--session-runtime-capture", both)
        self.assertIn("--session-runtime-sensitive", both)
        neither = self.backend(launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            runtime_capture=True))
        self.assertNotIn("--session-runtime-sensitive", neither)
        plain = self.backend(launcher.Options())
        self.assertNotIn("--session-runtime-sensitive", plain)
        self.assertNotIn("--session-runtime-capture", plain)

    def test_runtime_capture_forces_console_and_document_start(self):
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            runtime_capture=True, native_console=False,
            console_document_start=False)
        self.assertTrue(options.runtime_capture)
        self.assertTrue(options.native_console)
        self.assertTrue(options.console_document_start)
        options.validate()
        # Off by default, and forcing nothing then.
        plain = launcher.Options(console_document_start=False)
        self.assertFalse(plain.runtime_capture)
        self.assertFalse(plain.native_console)
        self.assertFalse(plain.console_document_start)

    def test_refused_without_brave_binary(self):
        with self.assertRaises(launcher.LauncherError) as caught:
            launcher.Options(runtime_capture=True).validate()
        self.assertIn("--runtime-capture needs --brave-binary",
                      str(caught.exception))

    def test_summary_on_off_targeted_and_sensitive(self):
        on = "\n".join(launcher.session_summary_lines(
            self.paths,
            launcher.Options(brave_binary=Path("/brave/brave.exe"),
                             runtime_capture=True),
            "off"))
        self.assertIn(
            "Runtime capture: on; the tool automatically hooks "
            "WebCrypto and header setting in observed origins "
            "(no manual hook)", on)
        self.assertIn(
            "Hook active from injection/reload; first request "
            "before injection may be missed", on)
        self.assertIn("Sensitive runtime values: off", on)
        sensitive = "\n".join(launcher.session_summary_lines(
            self.paths,
            launcher.Options(brave_binary=Path("/brave/brave.exe"),
                             runtime_capture=True,
                             allow_sensitive_artifacts=True),
            "off"))
        self.assertIn("Sensitive runtime values: allowed", sensitive)
        targeted = "\n".join(launcher.session_summary_lines(
            self.paths,
            launcher.Options(brave_binary=Path("/brave/brave.exe"),
                             native_console=True,
                             allow_sensitive_artifacts=True),
            "off"))
        self.assertIn("automatic capture off", targeted)
        self.assertIn("targeted 'Hookuj to' is available", targeted)
        self.assertIn("Sensitive runtime values: allowed", targeted)
        off = "\n".join(launcher.session_summary_lines(
            self.paths, launcher.Options(), "off"))
        self.assertIn(
            "Runtime capture: off; pass --runtime-capture", off)
        self.assertNotIn("Sensitive runtime values:", off)

    def test_cli_runtime_capture_forces_console_and_document_start(self):
        captured = {}

        def fake_launch(session_root, binaries, options):
            captured["options"] = options
            return types.SimpleNamespace(
                paths=self.paths, options=options, shields="off",
                native_console_binding=None,
                wait_for_session_end=lambda: None,
                stop_all=lambda: None, recording_summary="",
                child=lambda name: None)

        base = ["--session-root", "/sessions",
                "--build-dir", "/build",
                "--backend", "/build/origin-trace-backend.exe",
                "--brave-binary", "/brave/brave.exe"]
        with mock.patch.dict(os.environ):
            os.environ.pop("REB_BRAVE_COMPONENTS", None)
            os.environ.pop("REB_CONSOLE_DOCUMENT_START", None)
            with mock.patch.object(launcher, "launch", fake_launch):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    # No --native-console, explicit document-start
                    # opt-out: --runtime-capture forces both on.
                    result = launcher.main(
                        base + ["--runtime-capture",
                                "--no-console-document-start"])
                self.assertEqual(result, 0)
                options = captured["options"]
                self.assertTrue(options.runtime_capture)
                self.assertTrue(options.native_console)
                self.assertTrue(options.console_document_start)
                self.assertIn("Runtime capture: on", out.getvalue())
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    result = launcher.main(
                        base + ["--no-runtime-capture",
                                "--native-console",
                                "--allow-sensitive-artifacts"])
                self.assertEqual(result, 0)
                options = captured["options"]
                self.assertFalse(options.runtime_capture)
                self.assertTrue(options.native_console)
                self.assertIn("targeted 'Hookuj to' is available",
                              out.getvalue())


class NativeConsoleBindingTest(unittest.TestCase):
    """--native-console: the binding is read back, never guessed.

    helpers.sh waits bounded for native-console/binding or
    binding.absent and browser.sh hands Brave the switches only
    from a binding that validates whole; absent or malformed
    grants nothing and capture still starts.
    """

    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))
        self.binding = launcher.NativeConsoleBinding(
            session_id="123456789",
            socket=r"C:\Temp\reb-console-live.abc\console.sock",
            token_file=r"C:\Temp\reb-console-live.abc\token")

    def test_parse_accepts_the_published_shape(self):
        text = ("123456789\n"
                r"C:\Temp\reb-console-live.abc\console.sock" "\n"
                r"C:\Temp\reb-console-live.abc\token" "\n")
        self.assertEqual(
            launcher.parse_native_console_binding(text), self.binding)

    def test_parse_refuses_anything_else_whole(self):
        good_socket = r"C:\Temp\reb-console-live.abc\console.sock"
        good_token = r"C:\Temp\reb-console-live.abc\token"
        refused = [
            "",
            f"123\n{good_socket}\n",
            f"123\n{good_socket}\n{good_token}\nextra\n",
            f"0\n{good_socket}\n{good_token}\n",
            f"0123\n{good_socket}\n{good_token}\n",
            f"123456789012345678901\n{good_socket}\n{good_token}\n",
            # Twenty digits, but past the u64 the bridge mints.
            f"99999999999999999999\n{good_socket}\n{good_token}\n",
            f" 123\n{good_socket}\n{good_token}\n",
            f"123\nconsole.sock\n{good_token}\n",
            f"123\n{good_socket}\ntoken\n",
            "123\n" + r"C:\Temp\other\console.sock"
            + f"\n{good_token}\n",
            "123\n" + r"C:\Temp\reb-console-live.abc\other.sock"
            + f"\n{good_token}\n",
            f"123\n{good_socket}\n{good_token}.txt\n",
            '123\n"C:\\Temp\\console.sock"\n' + good_token + "\n",
        ]
        for text in refused:
            with self.subTest(text=text):
                self.assertIsNone(
                    launcher.parse_native_console_binding(text))

    def _session_paths(self, directory):
        paths = launcher.SessionPaths(Path(directory) / "42", 42)
        paths.native_console_dir.mkdir(parents=True)
        transport = Path(directory) / "reb-console-live.abc"
        transport.mkdir()
        return paths, transport

    def _publish(self, paths, transport, token_text="ab" * 32 + "\n"):
        (transport / "token").write_text(token_text)
        paths.native_console_binding.write_text(
            f"123456789\n{transport / 'console.sock'}\n"
            f"{transport / 'token'}\n")

    def test_read_published_binding_with_its_token(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, transport = self._session_paths(directory)
            self._publish(paths, transport)
            binding = launcher.read_native_console_binding(
                paths, timeout_seconds=0)
            self.assertEqual(binding.session_id, "123456789")
            self.assertEqual(
                binding.socket, str(transport / "console.sock"))
            self.assertEqual(
                binding.token_file, str(transport / "token"))

    def test_read_absent_late_and_ambiguous_grant_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, transport = self._session_paths(directory)
            # No marker yet and no time left: unavailable, not fatal.
            self.assertIsNone(launcher.read_native_console_binding(
                paths, timeout_seconds=0))
            paths.native_console_binding_absent.write_text("")
            self.assertIsNone(launcher.read_native_console_binding(
                paths, timeout_seconds=0))
            # Both markers at once is not an arm anyone published.
            self._publish(paths, transport)
            self.assertIsNone(launcher.read_native_console_binding(
                paths, timeout_seconds=0))

    def test_read_malformed_binding_or_token_grants_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, transport = self._session_paths(directory)
            paths.native_console_binding.write_text("not a binding\n")
            self.assertIsNone(launcher.read_native_console_binding(
                paths, timeout_seconds=0))
            # A well-shaped binding whose token file is gone.
            paths.native_console_binding.write_text(
                f"123\n{transport / 'console.sock'}\n"
                f"{transport / 'token'}\n")
            self.assertIsNone(launcher.read_native_console_binding(
                paths, timeout_seconds=0))
            # And one whose token is not the bridge's secret shape.
            self._publish(paths, transport, token_text="xyz\n")
            self.assertIsNone(launcher.read_native_console_binding(
                paths, timeout_seconds=0))

    def test_read_waits_for_a_late_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, transport = self._session_paths(directory)
            published = []

            def alive():
                if not published:
                    published.append(True)
                    self._publish(paths, transport)
                return True

            binding = launcher.read_native_console_binding(
                paths, timeout_seconds=5, backend_alive=alive)
            self.assertEqual(binding.session_id, "123456789")

    def test_read_backend_death_is_fatal(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, _transport = self._session_paths(directory)
            with self.assertRaises(launcher.LauncherError):
                launcher.read_native_console_binding(
                    paths, timeout_seconds=5,
                    backend_alive=lambda: False)

    def test_no_binding_no_switches_and_opt_in_gates_them(self):
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"), native_console=True)
        command = launcher.brave_command(
            self.binaries, self.paths, options)
        self.assertFalse(any(
            arg.startswith("--reb-native-console") for arg in command))
        # A binding alone does not turn the Console on either.
        command = launcher.brave_command(
            self.binaries, self.paths,
            launcher.Options(brave_binary=Path("/brave/brave.exe")),
            native_console_binding=self.binding)
        self.assertFalse(any(
            arg.startswith("--reb-native-console") for arg in command))

    def test_document_start_permission_parity(self):
        # options.sh defaults REB_CONSOLE_DOCUMENT_START on; the flag
        # wins, 0 opts out, anything else refuses whole.
        self.assertTrue(launcher.console_document_start_from(None, {}))
        self.assertFalse(launcher.console_document_start_from(
            None, {"REB_CONSOLE_DOCUMENT_START": "0"}))
        self.assertTrue(launcher.console_document_start_from(
            True, {"REB_CONSOLE_DOCUMENT_START": "0"}))
        self.assertFalse(launcher.console_document_start_from(
            False, {"REB_CONSOLE_DOCUMENT_START": "1"}))
        with self.assertRaises(launcher.LauncherError):
            launcher.console_document_start_from(
                None, {"REB_CONSOLE_DOCUMENT_START": "yes"})
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"), native_console=True)
        brave = launcher.brave_command(
            self.binaries, self.paths, options,
            native_console_binding=self.binding)
        self.assertIn("--reb-native-console-document-start", brave)
        # No binding, no permission; opted out, no permission either.
        brave = launcher.brave_command(
            self.binaries, self.paths, options)
        self.assertNotIn("--reb-native-console-document-start", brave)
        brave = launcher.brave_command(
            self.binaries, self.paths,
            launcher.Options(
                brave_binary=Path("/brave/brave.exe"),
                native_console=True, console_document_start=False),
            native_console_binding=self.binding)
        self.assertNotIn("--reb-native-console-document-start", brave)
        backend = launcher.backend_command(
            self.binaries, self.paths, options,
            broker_pid=1, launcher_pid=2)
        self.assertIn("--session-document-start", backend)
        backend = launcher.backend_command(
            self.binaries, self.paths,
            launcher.Options(console_document_start=False),
            broker_pid=1, launcher_pid=2)
        self.assertNotIn("--session-document-start", backend)
        bound = "\n".join(launcher.session_summary_lines(
            self.paths, options, "off", self.binding))
        self.assertIn(
            "Console document-start scripts: permitted", bound)
        unbound = "\n".join(launcher.session_summary_lines(
            self.paths, options, "off"))
        self.assertIn(
            "Console document-start scripts: requested, but", unbound)
        off = "\n".join(launcher.session_summary_lines(
            self.paths,
            launcher.Options(console_document_start=False), "off"))
        self.assertIn(
            "Console document-start scripts: not permitted", off)

    def test_refused_without_brave_binary(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(native_console=True).validate()
        launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            native_console=True).validate()

    def test_summary_states_bound_unavailable_and_off(self):
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"), native_console=True)
        bound = "\n".join(launcher.session_summary_lines(
            self.paths, options, "off", self.binding))
        self.assertIn("Native Console: on", bound)
        unavailable = "\n".join(launcher.session_summary_lines(
            self.paths, options, "off"))
        self.assertIn(
            "Native Console: requested, but the live Console "
            "binding is unavailable", unavailable)
        self.assertIn(
            "Brave did not receive the live-binding switches",
            unavailable)
        off = "\n".join(launcher.session_summary_lines(
            self.paths, launcher.Options(), "off"))
        self.assertIn(
            "Native Console: off; pass --native-console", off)


class SessionSummaryTest(unittest.TestCase):
    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)

    def test_summary_mirrors_macos_contract_lines(self):
        options = launcher.Options(
            category_mask=512, recording_mode="complete",
            brave_binary=Path("/brave/brave.exe"), shields_lists=True)
        lines = launcher.session_summary_lines(self.paths, options, "loaded")
        text = "\n".join(lines)
        self.assertIn("Origin Trace live session 42", lines)
        self.assertIn(f"Evidence store: {self.paths.store}", lines)
        self.assertIn(f"Artifact store: {self.paths.artifact_store}", lines)
        self.assertIn("Category mask: 512", lines)
        self.assertIn(
            "Session duration: runs until the session is ended", lines)
        self.assertIn("a fresh profile for this session only", text)
        self.assertIn("Shields filter lists: on", text)
        self.assertIn("checked when the session ends", text)
        self.assertIn("Complete recording: on", text)
        self.assertEqual(
            lines[-1], "Close Brave to stop this capture session.")

    def test_summary_off_states_say_how_to_turn_on(self):
        lines = launcher.session_summary_lines(
            self.paths, launcher.Options(duration_seconds=60), "off")
        text = "\n".join(lines)
        self.assertIn("capture stops after 60 seconds", text)
        self.assertIn(
            "Shields filter lists: off; pass --brave-components DIR", text)
        self.assertIn("Brave: not started by this launcher", text)
        self.assertNotIn("Recording files:", text)
        self.assertNotIn("Close Brave", text)

    def test_summary_not_confirmed_and_shared_profile(self):
        options = launcher.Options(
            recording_mode="light", brave_binary=Path("/brave/brave.exe"),
            brave_profile=Path("/profiles/research"), native_console=True,
            allow_sensitive_artifacts=True)
        binding = launcher.NativeConsoleBinding(
            session_id="123456789",
            socket=r"C:\Temp\reb-console-live.abc\console.sock",
            token_file=r"C:\Temp\reb-console-live.abc\token")
        text = "\n".join(launcher.session_summary_lines(
            self.paths, options, "not_confirmed", binding))
        self.assertIn("Shields filter lists: not confirmed", text)
        self.assertIn(f"{Path('/profiles/research')} (--brave-profile)", text)
        self.assertIn("Light recording: on", text)
        self.assertIn("Native Console: on", text)
        self.assertIn("Sensitive artifacts: allowed", text)


class RecorderDrainVerifyTest(unittest.TestCase):
    def setUp(self):
        self.paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))

    def test_verify_and_recover_commands(self):
        verify = launcher.recording_verify_command(
            self.binaries, self.paths)
        self.assertTrue(verify[0].endswith("reb-recording-verify.exe"))
        self.assertEqual(
            verify[verify.index("--json-out") + 1],
            str(self.paths.recording_verification_json))
        self.assertEqual(
            verify[verify.index("--browser-status") + 1],
            self.paths.recorder_socket + ".browser-status")
        self.assertEqual(verify[-1], str(self.paths.recording_dir))
        recover = launcher.recorder_recover_command(
            self.binaries, self.paths)
        self.assertEqual(recover[-1], "--recover-only")
        self.assertEqual(
            recover[recover.index("--session-id") + 1], "42")
        self.assertNotIn("--socket", recover)

    def test_recovery_only_when_not_closed(self):
        self.assertFalse(launcher.recording_needs_recovery(0))
        self.assertFalse(launcher.recording_needs_recovery(3))
        self.assertFalse(launcher.recording_needs_recovery(None))
        self.assertTrue(launcher.recording_needs_recovery(1))
        self.assertTrue(launcher.recording_needs_recovery(-9))

    def test_verdict_complete_and_empty_and_unreadable(self):
        report = Path("/sessions/42/recording-verification.txt")
        complete = (
            "  2 of 2 streams are whole\n"
            "  result: COMPLETE (conditions 1 to 4 hold; condition 5, "
            "the decoder, was not run)\n")
        self.assertEqual(
            launcher.parse_recording_summary(
                complete, recorder_exit_status=0, report_path=report),
            "Recording COMPLETE (conditions 1 to 4 hold; condition 5, "
            "the decoder, was not run); 2 of 2 streams are whole. "
            f"Report: {report}")
        empty = "  0 of 0 streams are whole\n  result: NOT COMPLETE\n"
        summary = launcher.parse_recording_summary(
            empty, recorder_exit_status=0, report_path=report)
        self.assertTrue(summary.startswith("Recording EMPTY"))
        self.assertIn("browser may not have reached the recorder", summary)
        # Manifest unreadable: a result line but no whole-stream line.
        summary = launcher.parse_recording_summary(
            "  result: NOT COMPLETE\n",
            recorder_exit_status=1, report_path=report)
        self.assertEqual(
            summary, f"Recording NOT COMPLETE. Report: {report}")
        self.assertEqual(
            launcher.parse_recording_summary(
                "", recorder_exit_status=None, report_path=report),
            f"Recording NOT COMPLETE. Report: {report}")

    def test_verdict_disk_full_and_restarts_suffixes(self):
        summary = launcher.parse_recording_summary(
            "  1 of 2 streams are whole\n  result: NOT COMPLETE\n",
            recorder_exit_status=3, recorder_restarts=2,
            report_path=Path("/r.txt"))
        self.assertIn("the recorder stopped because the disk filled", summary)
        self.assertIn("started again 2 times", summary)

    def test_windows_host_command_uses_endpoint_file(self):
        command = launcher.windows_host_command(self.binaries, self.paths)
        self.assertTrue(command[0].endswith("reb-windows-host.exe"))
        self.assertEqual(
            command[command.index("--endpoint-file") + 1],
            str(self.paths.endpoint_file),
        )

    def test_windows_host_fixed_runtime_dir_passed_through(self):
        runtime = Path.cwd() / "webview2-fixed"
        command = launcher.windows_host_command(
            self.binaries, self.paths, runtime)
        self.assertEqual(
            command[command.index("--runtime-dir") + 1], str(runtime))
        # Evergreen is the default: no flag without an explicit folder.
        self.assertNotIn(
            "--runtime-dir",
            launcher.windows_host_command(self.binaries, self.paths))

    def test_webview_runtime_dir_validation(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(
                webview_runtime_dir=Path.cwd() / "webview2-fixed").validate()
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(
                webview_host=True,
                webview_runtime_dir=Path("relative")).validate()
        launcher.Options(
            webview_host=True,
            webview_runtime_dir=Path.cwd() / "webview2-fixed").validate()

    def test_windows_host_required_only_when_requested(self):
        self.assertNotIn(self.binaries.windows_host, self.binaries.missing())
        self.assertIn(
            self.binaries.windows_host,
            self.binaries.missing(webview_host=True),
        )

    def test_shutdown_plan_host_closes_before_middle_group(self):
        plan = launcher.shutdown_plan(
            ["broker", "windows-host", "backend", "recorder"])
        self.assertEqual(plan[0], ["windows-host"])
        self.assertEqual(plan[-1], ["recorder"])

    def test_vm_analyzer_command_follows_launcher(self):
        command = launcher.vm_analyzer_command(
            self.binaries, self.paths, launcher_pid=4242)
        self.assertTrue(command[0].endswith("origin-trace-vm.exe"))
        self.assertEqual(
            command[command.index("--artifacts") + 1],
            str(self.paths.artifact_store))
        self.assertEqual(
            command[command.index("--events") + 1], str(self.paths.store))
        self.assertEqual(command[command.index("--follow") + 1], "4242")

    def test_vm_analyzer_required_and_beside_backend_by_default(self):
        self.assertEqual(
            self.binaries.vm_analyzer,
            Path("/build/origin-trace-vm.exe"))
        self.assertIn(self.binaries.vm_analyzer, self.binaries.missing())

    def test_shutdown_plan_analyzer_stops_with_middle_group(self):
        plan = launcher.shutdown_plan(
            ["broker", "vm-analyzer", "backend", "recorder", "brave"])
        self.assertEqual(plan[0], ["brave"])
        self.assertIn("vm-analyzer", plan[1])
        self.assertEqual(plan[-1], ["recorder"])

    def test_verifier_required_only_when_recording(self):
        off = self.binaries.missing("off")
        light = self.binaries.missing("light")
        self.assertNotIn(self.binaries.recording_verify, off)
        self.assertIn(self.binaries.recording_verify, light)

    def test_shutdown_plan_brave_first_recorder_last(self):
        plan = launcher.shutdown_plan(
            ["broker", "artifact-receiver", "recorder", "backend", "brave"])
        self.assertEqual(plan[0], ["brave"])
        self.assertEqual(plan[-1], ["recorder"])
        self.assertEqual(
            sorted(plan[1]), ["artifact-receiver", "backend", "broker"])
        self.assertEqual(launcher.shutdown_plan(["broker"]), [["broker"]])
        self.assertEqual(launcher.shutdown_plan([]), [])

    def test_transport_note_anchored_lines_only(self):
        log = (
            "[123:ERROR] REB_TRANSPORT_LOSS prefixed copy\n"
            "REB_TRANSPORT_FLUSH delivered=10\n")
        self.assertIn("delivered its queue", launcher.transport_note(log))
        log += "REB_TRANSPORT_LOSS lost=3 reason=quit\n"
        note = launcher.transport_note(log)
        self.assertIn("could not deliver", note)
        self.assertIn("lost=3", note)
        self.assertEqual(launcher.transport_note("nothing\n"), "")

class FakeWin32:
    """Injected user32 seam: windows are hwnd -> (pid, visible)."""

    def __init__(self, windows=None, events=None):
        self.windows = dict(windows or {})
        self.events = events if events is not None else []
        self.posted = []
        self.post_failures = set()
        self.enum_fails = False
        self.enum_raises = False
        self.error_code = 0
        self.on_post = None

    def enum_windows(self, visit):
        if self.enum_raises:
            raise OSError("user32 unavailable")
        if self.enum_fails:
            return False
        for window in list(self.windows):
            if visit(window) is False:
                break
        return True

    def get_window_thread_process_id(self, window):
        return self.windows[window][0]

    def is_window_visible(self, window):
        return self.windows[window][1]

    def post_message(self, window, message, wparam, lparam):
        self.posted.append((window, message, wparam, lparam))
        self.events.append(("post", window, message))
        if window in self.post_failures:
            return False
        if self.on_post is not None:
            self.on_post(window)
        return True

    def last_error(self):
        return self.error_code


class FakeProcess:
    """A child that exits only at the stage a test arms it for.

    wait() never sleeps: still running means the bounded wait is
    simulated as expired, so timeouts are recorded, not endured.
    """

    def __init__(self, pid, events, exit_on=()):
        self.pid = pid
        self.events = events
        self.exit_on = set(exit_on)
        self.returncode = None
        self.waits = []

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.waits.append(timeout)
        self.events.append(("wait", self.pid, timeout))
        if self.returncode is None:
            raise subprocess.TimeoutExpired("fake", timeout)
        return self.returncode

    def send_signal(self, sig):
        self.events.append(("signal", self.pid, sig))
        if "signal" in self.exit_on:
            self.returncode = 0

    def terminate(self):
        self.events.append(("terminate", self.pid))
        if "terminate" in self.exit_on:
            self.returncode = 0

    def kill(self):
        self.events.append(("kill", self.pid))
        if "kill" in self.exit_on:
            self.returncode = -9


class GracefulBraveCloseTest(unittest.TestCase):
    """WM_CLOSE before CTRL_BREAK/terminate, bounded and logged."""

    BRAVE_PID = 100
    CTRL_BREAK = 4242  # sentinel; signal.CTRL_BREAK_EVENT is Windows-only

    def _session(self, win32, children):
        session = launcher.Session(
            paths=launcher.SessionPaths(Path("/sessions/42"), 42),
            win32=win32)
        session.children = [
            launcher.Child(name, process, Path(f"/sessions/42/{name}.log"))
            for name, process in children
        ]
        return session

    def _stop(self, session, grace_seconds=20.0):
        stderr = io.StringIO()
        with mock.patch.object(launcher, "_is_windows", lambda: True), \
                mock.patch.object(launcher.signal, "CTRL_BREAK_EVENT",
                                  self.CTRL_BREAK, create=True), \
                contextlib.redirect_stderr(stderr):
            session.stop_all(grace_seconds=grace_seconds)
        return stderr.getvalue()

    def test_posts_to_all_visible_brave_main_windows_only(self):
        win32 = FakeWin32({
            11: (self.BRAVE_PID, True),
            12: (self.BRAVE_PID, True),
            13: (self.BRAVE_PID, False),   # hidden: not a main window
            14: (999, True),               # another process's window
        })
        result = launcher.close_brave_windows(self.BRAVE_PID, win32)
        self.assertTrue(result.ok)
        self.assertEqual((result.windows_found, result.windows_posted), (2, 2))
        self.assertEqual(
            win32.posted,
            [(11, launcher.WM_CLOSE, 0, 0), (12, launcher.WM_CLOSE, 0, 0)])
        self.assertEqual(launcher.WM_CLOSE, 0x0010)

    def test_host_close_posts_to_first_window_only(self):
        win32 = FakeWin32({21: (200, True), 22: (200, True)})
        self.assertTrue(launcher.close_windows_host_window(200, win32))
        self.assertEqual([post[0] for post in win32.posted], [21])
        self.assertFalse(launcher.close_windows_host_window(201, win32))

    def test_no_window_enum_failure_and_partial_post_are_not_ok(self):
        result = launcher.close_brave_windows(self.BRAVE_PID, FakeWin32())
        self.assertEqual((result.windows_found, result.windows_posted), (0, 0))
        self.assertFalse(result.ok)

        win32 = FakeWin32({11: (self.BRAVE_PID, True)})
        win32.enum_fails = True
        win32.error_code = 5
        result = launcher.close_brave_windows(self.BRAVE_PID, win32)
        self.assertEqual(result.windows_posted, 0)
        self.assertEqual(win32.posted, [])  # partial list never acted on
        self.assertIn("EnumWindows failed (Windows error 5)", result.error)
        self.assertFalse(result.ok)

        win32 = FakeWin32({11: (self.BRAVE_PID, True),
                           12: (self.BRAVE_PID, True)})
        win32.post_failures = {12}
        win32.error_code = 1400
        result = launcher.close_brave_windows(self.BRAVE_PID, win32)
        self.assertEqual((result.windows_found, result.windows_posted), (2, 1))
        self.assertIn("PostMessageW failed (Windows error 1400)", result.error)
        self.assertFalse(result.ok)

        result = launcher.post_wm_close(
            self.BRAVE_PID, None, all_windows=True)
        self.assertIn("unavailable", result.error)
        self.assertFalse(result.ok)

    def test_graceful_close_never_reaches_fallback(self):
        events = []
        brave = FakeProcess(self.BRAVE_PID, events)
        win32 = FakeWin32({11: (self.BRAVE_PID, True),
                           12: (self.BRAVE_PID, True)}, events)
        win32.on_post = lambda _window: setattr(brave, "returncode", 0)
        log = self._stop(self._session(win32, [("brave", brave)]))
        self.assertEqual(
            [event[0] for event in events], ["post", "post"])
        self.assertIn("asked Brave to close (WM_CLOSE to 2 windows)", log)
        self.assertNotIn("falling back", log)
        self.assertNotIn("terminating", log)

    def test_no_main_window_falls_back_to_ctrl_break_at_once(self):
        events = []
        brave = FakeProcess(self.BRAVE_PID, events, exit_on={"signal"})
        log = self._stop(self._session(FakeWin32(events=events),
                                       [("brave", brave)]))
        self.assertIn(
            "could not post WM_CLOSE to Brave "
            "(no visible main window found); falling back to "
            "CTRL_BREAK/terminate", log)
        # Exits on the signal, so no stage after it runs.
        self.assertEqual(
            events, [("signal", self.BRAVE_PID, self.CTRL_BREAK)])
        self.assertNotIn("terminating", log)

    def test_unanswered_wm_close_escalates_in_order_with_bounds(self):
        events = []
        brave = FakeProcess(self.BRAVE_PID, events, exit_on={"terminate"})
        win32 = FakeWin32({11: (self.BRAVE_PID, True)}, events)
        log = self._stop(self._session(win32, [("brave", brave)]))
        self.assertEqual(
            [event[0] for event in events],
            ["post", "wait", "signal", "wait", "terminate"])
        self.assertEqual(events[2], ("signal", self.BRAVE_PID,
                                     self.CTRL_BREAK))
        # Bounded: WM_CLOSE gets the 20s grace, each escalation 5s.
        self.assertLessEqual(brave.waits[0], 20.0)
        self.assertGreater(brave.waits[0], 19.0)
        self.assertAlmostEqual(brave.waits[1], 5.0, places=2)
        self.assertIn("did not exit within 20s of WM_CLOSE", log)
        self.assertIn("terminating Brave", log)
        self.assertNotIn("kill", [event[0] for event in events])

    def test_ignoring_every_stage_is_killed_and_logged(self):
        events = []
        brave = FakeProcess(self.BRAVE_PID, events, exit_on={"kill"})
        win32 = FakeWin32({11: (self.BRAVE_PID, True)}, events)
        log = self._stop(self._session(win32, [("brave", brave)]),
                         grace_seconds=4.0)
        self.assertEqual(
            [event[0] for event in events],
            ["post", "wait", "signal", "wait", "terminate", "wait",
             "kill", "wait"])
        # Escalation bounds scale with the caller's grace.
        for wait in brave.waits[1:3]:
            self.assertAlmostEqual(wait, 1.0, places=2)
        self.assertIn("forcing brave to stop", log)

    def test_partial_post_logs_and_still_waits_before_fallback(self):
        events = []
        brave = FakeProcess(self.BRAVE_PID, events, exit_on={"signal"})
        win32 = FakeWin32({11: (self.BRAVE_PID, True),
                           12: (self.BRAVE_PID, True)}, events)
        win32.post_failures = {12}
        log = self._stop(self._session(win32, [("brave", brave)]))
        self.assertIn("WM_CLOSE reached only 1 of 2 Brave windows", log)
        self.assertEqual(
            [event[0] for event in events],
            ["post", "post", "wait", "signal"])

    def test_broken_win32_falls_back_instead_of_aborting_cleanup(self):
        events = []
        brave = FakeProcess(self.BRAVE_PID, events, exit_on={"terminate"})
        win32 = FakeWin32({11: (self.BRAVE_PID, True)}, events)
        win32.enum_raises = True
        log = self._stop(self._session(win32, [("brave", brave)]))
        self.assertIn("EnumWindows failed: OSError", log)
        self.assertIn("falling back", log)
        self.assertEqual(
            [event[0] for event in events],
            ["signal", "wait", "terminate"])

    def test_brave_and_host_both_close_before_middle_group(self):
        events = []
        brave = FakeProcess(self.BRAVE_PID, events)
        host = FakeProcess(200, events)
        broker = FakeProcess(300, events, exit_on={"signal"})
        win32 = FakeWin32({11: (self.BRAVE_PID, True),
                           21: (200, True)}, events)

        def close(window):
            process = brave if window == 11 else host
            process.returncode = 0

        win32.on_post = close
        session = self._session(
            win32, [("broker", broker), ("windows-host", host),
                    ("brave", brave)])
        log = self._stop(session)
        # Both windows asked first; the broker's drain signal is last.
        self.assertEqual(
            [event[0] for event in events], ["post", "post", "signal"])
        self.assertEqual(events[-1][1], 300)
        self.assertIn("asked windows-host to close", log)

    def test_already_closed_brave_is_left_alone(self):
        events = []
        brave = FakeProcess(self.BRAVE_PID, events)
        brave.returncode = 0  # the operator closed it: normal end
        win32 = FakeWin32({11: (self.BRAVE_PID, True)}, events)
        log = self._stop(self._session(win32, [("brave", brave)]))
        self.assertEqual(events, [])
        self.assertEqual(log, "")


@unittest.skipIf(sys.platform == "win32", "fake helpers speak POSIX signals")
class FinishRecordingFakeHelpersTest(unittest.TestCase):
    """finish_recording against fake recorder/verifier processes: the
    drain signal, the recover-only seal after a bad exit, the reports
    and the verdict, without Windows or a real recording."""

    def _fake(self, directory, name, body):
        path = Path(directory) / name
        path.write_text("#!/usr/bin/env python3\n" + body)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
        return path

    def _session(self, directory, recorder_body):
        recorder = self._fake(directory, "reb-recorder", recorder_body)
        verifier = self._fake(directory, "reb-recording-verify", (
            "import sys\n"
            "args = sys.argv[1:]\n"
            "open(args[args.index('--json-out') + 1], 'w').write('{}\\n')\n"
            "print('  0 of 0 streams are whole')\n"
            "print('  result: NOT COMPLETE')\n"))
        session_dir = Path(directory) / "42"
        (session_dir / "recording").mkdir(parents=True)
        paths = launcher.SessionPaths(session_dir, 42)
        paths.recording_browser_status.write_text("{}")
        binaries = launcher.Binaries(
            broker=recorder, artifact_receiver=recorder, recorder=recorder,
            console=recorder, backend=recorder, decoder=recorder,
            recording_verify=verifier)
        session = launcher.Session(
            paths=paths, binaries=binaries,
            options=launcher.Options(recording_mode="light"))
        return session, paths

    def test_clean_drain_verifies_and_clears_browser_status(self):
        with tempfile.TemporaryDirectory() as directory:
            session, paths = self._session(directory, (
                "import signal, sys, time\n"
                "if '--recover-only' in sys.argv: sys.exit(9)\n"
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                "print('Recorder listening on x', flush=True)\n"
                "time.sleep(30)\n"))
            child = session.start(
                "recorder", [str(session.binaries.recorder)])
            # Handler is installed before the listening line prints.
            session.wait_listening(child, timeout_seconds=5)
            summary = session.finish_recording(drain_seconds=5)
            self.assertEqual(session.recorder_exit_status, 0)
            self.assertTrue(summary.startswith("Recording EMPTY"))
            self.assertTrue(paths.recording_verification_text.is_file())
            self.assertTrue(paths.recording_verification_json.is_file())
            self.assertFalse(paths.recording_browser_status.exists())
            # Idempotent: a second stop does not re-verify.
            self.assertEqual(session.finish_recording(), summary)

    def test_dead_recorder_is_recovered_before_verify(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "recovered"
            session, paths = self._session(directory, (
                "import pathlib, sys\n"
                "if '--recover-only' in sys.argv:\n"
                f"    pathlib.Path({str(marker)!r}).write_text('sealed')\n"
                "    sys.exit(0)\n"
                "sys.exit(7)\n"))
            child = session.start(
                "recorder", [str(session.binaries.recorder)])
            child.process.wait(timeout=5)
            summary = session.finish_recording(drain_seconds=5)
            self.assertEqual(session.recorder_exit_status, 7)
            self.assertTrue(marker.is_file())
            self.assertIn("Recording EMPTY", summary)



class RecorderRestartDecisionTest(unittest.TestCase):
    """restart_dead_recorder's bound, mirrored from session-end.sh:
    at most three restarts, never after a clean end or a full disk."""

    def test_allowed_only_for_a_crash_inside_the_bound(self):
        self.assertEqual(launcher.RECORDER_MAX_RESTARTS, 3)
        self.assertTrue(launcher.recorder_restart_allowed(7, 0))
        self.assertTrue(launcher.recorder_restart_allowed(-9, 2))
        self.assertFalse(launcher.recorder_restart_allowed(7, 3))
        self.assertFalse(launcher.recorder_restart_allowed(0, 0))
        self.assertFalse(launcher.recorder_restart_allowed(3, 0))
        self.assertFalse(launcher.recorder_restart_allowed(None, 0))

    def test_provenance_text_names_every_attempt(self):
        events = [{"restart": 1, "previous_exit_status": 7,
                   "attempted_at_unix": 1700000000}]
        record = json.loads(
            launcher.recorder_restarts_provenance(42, events))
        self.assertEqual(record, {
            "contract_version": 1,
            "session_id": "42",
            "recorder_restarts": events,
        })
        paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        self.assertEqual(
            paths.recorder_restarts_file.name,
            "recorder-restarts-v1.json")


@unittest.skipIf(sys.platform == "win32", "fake helpers speak POSIX signals")
class RecorderRestartFakeHelpersTest(unittest.TestCase):
    """restart_dead_recorder against a stand-in recorder, as
    tools/check-recorder-launch.mjs checks the macOS launcher:
    killed, ended on its own, never ready again."""

    _PREFIX = (
        "import json, pathlib, signal, sys, time\n"
        "here = pathlib.Path(__file__).parent\n"
        "if '--recover-only' in sys.argv: sys.exit(9)\n"
        "count_file = here / 'recorder-count'\n"
        "count = int(count_file.read_text()) + 1 "
        "if count_file.exists() else 1\n"
        "count_file.write_text(str(count))\n"
        "(here / f'recorder-argv-{count}.json').write_text("
        "json.dumps(sys.argv[1:]))\n")

    def _fake(self, directory, name, body):
        path = Path(directory) / name
        path.write_text("#!/usr/bin/env python3\n" + body)
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
        return path

    def _session(self, directory, recorder_body):
        recorder = self._fake(
            directory, "reb-recorder", self._PREFIX + recorder_body)
        verifier = self._fake(directory, "reb-recording-verify", (
            "import sys\n"
            "args = sys.argv[1:]\n"
            "open(args[args.index('--json-out') + 1], 'w').write('{}\\n')\n"
            "print('  1 of 1 streams are whole')\n"
            "print('  result: COMPLETE')\n"))
        session_dir = Path(directory) / "42"
        (session_dir / "recording").mkdir(parents=True)
        paths = launcher.SessionPaths(session_dir, 42)
        binaries = launcher.Binaries(
            broker=recorder, artifact_receiver=recorder,
            recorder=recorder, console=recorder, backend=recorder,
            decoder=recorder, recording_verify=verifier)
        session = launcher.Session(
            paths=paths, binaries=binaries,
            options=launcher.Options(recording_mode="light"))
        self.addCleanup(self._cleanup, session)
        return session, paths

    @staticmethod
    def _cleanup(session):
        for child in session.children:
            if child.process.poll() is None:
                child.process.kill()
        for child in session.children:
            try:
                child.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass

    def _start_brave(self, session, seconds=30):
        return session.start("brave", [
            sys.executable, "-c",
            f"import time; time.sleep({seconds})"])

    def _start_recorder(self, session):
        return session.start("recorder", launcher.recorder_command(
            session.binaries, session.paths, session.options))

    def _count(self, directory):
        return (Path(directory) / "recorder-count").read_text()

    def test_killed_recorder_restarts_with_identical_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            session, paths = self._session(directory, (
                "if count == 1:\n"
                "    print('Recorder listening on x', flush=True)\n"
                "    time.sleep(30)\n"
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                "print('Recorder listening on x', flush=True)\n"
                "time.sleep(30)\n"))
            brave = self._start_brave(session)
            recorder = self._start_recorder(session)
            session.wait_listening(recorder, timeout_seconds=5)
            recorder.process.kill()
            recorder.process.wait(timeout=5)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertTrue(
                    session.restart_dead_recorder(ready_seconds=5))
            self.assertIn("restart 1 of 3", stderr.getvalue())
            self.assertEqual(session.recorder_restarts, 1)
            replacement = session.child("recorder")
            self.assertIsNot(replacement, recorder)
            self.assertIsNone(replacement.process.poll())
            self.assertEqual(
                [child.name for child in session.children],
                ["brave", "recorder"])
            self.assertIsNone(brave.process.poll())
            # The arguments never change: the replacement maps the
            # rings the dead recorder left in the same folder.
            argv = [json.loads(
                (Path(directory) / f"recorder-argv-{n}.json").read_text())
                for n in (1, 2)]
            self.assertEqual(argv[0], argv[1])
            record = json.loads(
                paths.recorder_restarts_file.read_text())
            self.assertEqual(record["session_id"], "42")
            self.assertEqual(len(record["recorder_restarts"]), 1)
            event = record["recorder_restarts"][0]
            self.assertEqual(event["restart"], 1)
            self.assertEqual(event["previous_exit_status"], -9)
            self.assertIsInstance(event["attempted_at_unix"], int)
            # The end summary names the restart, and the replacement
            # drains cleanly, so no recovery runs.
            brave.process.kill()
            brave.process.wait(timeout=5)
            summary = session.finish_recording(drain_seconds=5)
            self.assertEqual(session.recorder_exit_status, 0)
            self.assertIn("started again 1 time", summary)

    def test_replacement_never_ready_ends_the_session(self):
        # The dead recorder's listening line is already in the log;
        # it must not pass for the replacement's readiness.
        with tempfile.TemporaryDirectory() as directory:
            session, paths = self._session(directory, (
                "if count == 1:\n"
                "    print('Recorder listening on x', flush=True)\n"
                "time.sleep(30)\n"))
            self._start_brave(session)
            recorder = self._start_recorder(session)
            session.wait_listening(recorder, timeout_seconds=5)
            recorder.process.kill()
            recorder.process.wait(timeout=5)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertFalse(
                    session.restart_dead_recorder(ready_seconds=0.5))
            # The attempt is counted and recorded, the unready
            # replacement is gone, and the dead recorder is back in
            # place for finish_recording to recover and verify.
            self.assertEqual(session.recorder_restarts, 1)
            self.assertTrue(paths.recorder_restarts_file.is_file())
            self.assertIs(session.child("recorder"), recorder)
            self.assertEqual(session.recorder_exit_status, -9)
            self.assertEqual(self._count(directory), "2")

    def test_clean_end_and_full_disk_are_not_restarted(self):
        for status in (0, 3):
            with self.subTest(status=status), \
                    tempfile.TemporaryDirectory() as directory:
                session, paths = self._session(
                    directory, f"sys.exit({status})\n")
                self._start_brave(session)
                recorder = self._start_recorder(session)
                recorder.process.wait(timeout=5)
                self.assertFalse(session.restart_dead_recorder())
                self.assertEqual(session.recorder_restarts, 0)
                self.assertEqual(session.recorder_exit_status, status)
                self.assertFalse(paths.recorder_restarts_file.exists())
                self.assertEqual(self._count(directory), "1")

    def test_restart_bound_and_dead_brave_are_not_restarted(self):
        with tempfile.TemporaryDirectory() as directory:
            session, paths = self._session(directory, "sys.exit(7)\n")
            self._start_brave(session)
            session.recorder_restarts = launcher.RECORDER_MAX_RESTARTS
            recorder = self._start_recorder(session)
            recorder.process.wait(timeout=5)
            self.assertFalse(session.restart_dead_recorder())
            self.assertFalse(paths.recorder_restarts_file.exists())
            self.assertEqual(self._count(directory), "1")
        with tempfile.TemporaryDirectory() as directory:
            session, paths = self._session(directory, "sys.exit(7)\n")
            brave = session.start(
                "brave", [sys.executable, "-c", "pass"])
            brave.process.wait(timeout=5)
            recorder = self._start_recorder(session)
            recorder.process.wait(timeout=5)
            self.assertFalse(session.restart_dead_recorder())
            self.assertEqual(session.recorder_restarts, 0)
            self.assertEqual(self._count(directory), "1")

    def test_unrecordable_restart_does_not_start(self):
        # Provenance first, fail closed: if the attempt cannot be
        # recorded, no replacement runs unrecorded.
        with tempfile.TemporaryDirectory() as directory:
            session, paths = self._session(directory, "sys.exit(7)\n")
            self._start_brave(session)
            paths.recorder_restarts_file.mkdir()
            recorder = self._start_recorder(session)
            recorder.process.wait(timeout=5)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertFalse(session.restart_dead_recorder())
            self.assertEqual(session.recorder_restarts, 0)
            self.assertEqual(session.recorder_restart_events, [])
            self.assertEqual(self._count(directory), "1")

    def test_wait_restarts_recorder_then_brave_ends_session(self):
        with tempfile.TemporaryDirectory() as directory:
            session, paths = self._session(directory, (
                "if count == 1:\n"
                "    print('Recorder listening on x', flush=True)\n"
                "    time.sleep(0.2)\n"
                "    sys.exit(7)\n"
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
                "print('Recorder listening on x', flush=True)\n"
                "time.sleep(30)\n"))
            recorder = self._start_recorder(session)
            session.wait_listening(recorder, timeout_seconds=5)
            brave = self._start_brave(session, seconds=1.5)
            with contextlib.redirect_stderr(io.StringIO()):
                session.wait_for_session_end(poll_seconds=0.05)
            self.assertEqual(session.recorder_restarts, 1)
            self.assertIsNotNone(brave.process.poll())
            self.assertIsNone(session.child("recorder").process.poll())
            self.assertTrue(paths.recorder_restarts_file.is_file())


class ShieldsListsInstallTest(unittest.TestCase):
    """--brave-components parity with shields-lists.sh: validate the
    catalog and default list, ask the VM analyzer, clear the earlier
    session's lists, stage, name in the marker, move in."""

    EXTRA = "abcdefghijklmnop" * 2
    PRIOR = "p" * 32

    def setUp(self):
        self.binaries = launcher.Binaries.from_build_dir(
            Path("/build"), Path("/build/origin-trace-backend.exe"))

    def _component(self, root, identifier, version, filename, text):
        folder = root / identifier / version
        folder.mkdir(parents=True)
        (folder / "manifest.json").write_text(
            '{"name": "list", "version": "%s"}\n' % version)
        (folder / filename).write_text(text)
        return folder

    def _prepared(self, root):
        components = root / "components"
        self._component(
            components, launcher.SHIELDS_LIST_CATALOG, "1.0.1",
            "list_catalog.json", "[]\n")
        self._component(
            components, launcher.SHIELDS_DEFAULT_LIST, "1.0.24557",
            "list.txt", "||ads.example^\n")
        self._component(
            components, self.EXTRA, "2.0", "list.txt", "||extra.example^\n")
        return components

    def _profile_with_prior(self, root):
        profile = root / "profile"
        for name in ("Default", "Profile 1"):
            cache = profile / name / "adblock_cache"
            cache.mkdir(parents=True)
            (cache / "engine0.dat").write_text("compiled")
        (profile / "Default" / "Preferences").write_text("{}")
        prior = profile / self.PRIOR / "9.9"
        prior.mkdir(parents=True)
        (prior / "list.txt").write_text("old")
        (profile / launcher.SHIELDS_LISTS_MARKER).write_text(
            f"{self.PRIOR}\nnot-an-id\n")
        (profile / "not-an-id").mkdir()
        staged = profile / ".origin-trace-lists.abc123"
        staged.mkdir()
        (staged / "partial").write_text("half copied")
        return profile

    def _runner(self, calls, stdout="3 1\n", returncode=0, stderr=""):
        def run(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(
                command, returncode, stdout=stdout, stderr=stderr)
        return run

    def _symlink(self, target, link):
        try:
            link.symlink_to(target, target_is_directory=target.is_dir())
        except OSError as error:
            self.skipTest(f"cannot make a symlink here: {error}")

    def test_components_imply_shields_lists_and_need_brave(self):
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            brave_components=Path("/lists"))
        self.assertTrue(options.shields_lists)
        paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        command = launcher.brave_command(self.binaries, paths, options)
        self.assertIn(
            "--component-updater=url-source=http://127.0.0.1:9/", command)
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(
                brave_components=Path("/lists")).validate()
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(
                brave_binary=Path("/brave/brave.exe"),
                brave_components=Path("relative")).validate()

    def test_components_from_flag_then_environment(self):
        env = {"REB_BRAVE_COMPONENTS": "/from/env"}
        self.assertEqual(
            launcher.brave_components_from(Path("/flag"), env),
            Path("/flag"))
        self.assertEqual(
            launcher.brave_components_from(None, env), Path("/from/env"))
        self.assertIsNone(launcher.brave_components_from(
            None, {"REB_BRAVE_COMPONENTS": ""}))
        self.assertIsNone(launcher.brave_components_from(None, {}))

    def test_prepared_component_needs_exactly_one_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components = self._prepared(root)
            self.assertEqual(
                launcher.prepared_component(
                    components, launcher.SHIELDS_DEFAULT_LIST, "list.txt"),
                "1.0.24557")
            self._component(
                components, launcher.SHIELDS_DEFAULT_LIST, "1.0.24558",
                "list.txt", "newer\n")
            self.assertIsNone(launcher.prepared_component(
                components, launcher.SHIELDS_DEFAULT_LIST, "list.txt"))
            with self.assertRaises(launcher.LauncherError) as raised:
                launcher.validate_brave_components(components)
            self.assertIn(launcher.SHIELDS_DEFAULT_LIST, str(raised.exception))

    def test_validate_refuses_missing_catalog_and_empty_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components = root / "components"
            self._component(
                components, launcher.SHIELDS_DEFAULT_LIST, "1.0",
                "list.txt", "||ads.example^\n")
            with self.assertRaises(launcher.LauncherError) as raised:
                launcher.validate_brave_components(components)
            self.assertIn(
                launcher.SHIELDS_LIST_CATALOG, str(raised.exception))
            catalog = self._component(
                components, launcher.SHIELDS_LIST_CATALOG, "1.0",
                "list_catalog.json", "")
            with self.assertRaises(launcher.LauncherError):
                launcher.validate_brave_components(components)
            (catalog / "list_catalog.json").write_text("[]\n")
            (catalog / "manifest.json").write_text("")
            with self.assertRaises(launcher.LauncherError):
                launcher.validate_brave_components(components)
            (catalog / "manifest.json").write_text("{}\n")
            self.assertEqual(
                launcher.validate_brave_components(components), "1.0")
            with self.assertRaises(launcher.LauncherError):
                launcher.validate_brave_components(root / "absent")

    def test_analyzer_check_counts_and_refusals(self):
        components, profile = Path("/lists"), Path("/profile")
        calls = []
        self.assertEqual(
            launcher.check_filter_lists(
                self.binaries, components, profile,
                runner=self._runner(calls)),
            (3, 1))
        self.assertEqual(calls, [[
            str(self.binaries.vm_analyzer),
            "--check-filter-lists", str(components),
            "--filter-profile", str(profile)]])
        with self.assertRaises(launcher.LauncherError) as raised:
            launcher.check_filter_lists(
                self.binaries, components, profile,
                runner=self._runner(
                    [], stdout="", returncode=1,
                    stderr="Shields blocking is off\n"))
        self.assertIn("Shields blocking is off", str(raised.exception))
        with self.assertRaises(launcher.LauncherError):
            launcher.check_filter_lists(
                self.binaries, components, profile,
                runner=self._runner([], stdout="many\n"))
        def broken(command, **kwargs):
            raise OSError("no such file")
        with self.assertRaises(launcher.LauncherError):
            launcher.check_filter_lists(
                self.binaries, components, profile, runner=broken)

    def test_clear_forgets_prior_lists_and_compiled_caches(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = self._profile_with_prior(Path(directory))
            launcher.clear_shields_lists(profile)
            self.assertFalse((profile / self.PRIOR).exists())
            self.assertFalse(
                (profile / "Default" / "adblock_cache").exists())
            self.assertFalse(
                (profile / "Profile 1" / "adblock_cache").exists())
            self.assertFalse(
                (profile / launcher.SHIELDS_LISTS_MARKER).exists())
            self.assertFalse(
                (profile / ".origin-trace-lists.abc123").exists())
            # Only what a session installed goes: the profile's own
            # files and a folder the marker did not name as an id stay.
            self.assertTrue((profile / "Default" / "Preferences").is_file())
            self.assertTrue((profile / "not-an-id").is_dir())

    def test_clear_refuses_a_marker_that_is_not_a_file(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "profile"
            (profile / launcher.SHIELDS_LISTS_MARKER).mkdir(parents=True)
            with self.assertRaises(launcher.LauncherError):
                launcher.clear_shields_lists(profile)

    def test_clear_refuses_compiled_lists_behind_a_link(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = root / "outside"
            cache = outside / "adblock_cache"
            cache.mkdir(parents=True)
            (cache / "engine0.dat").write_text("compiled")
            profile = root / "profile"
            profile.mkdir()
            self._symlink(outside, profile / "Default")
            with self.assertRaises(launcher.LauncherError):
                launcher.clear_shields_lists(profile)
            self.assertTrue((cache / "engine0.dat").is_file())

    def test_link_or_reparse_detection(self):
        junction = types.SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400)
        plain = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)
        with mock.patch.object(launcher.os, "lstat", return_value=junction):
            self.assertTrue(launcher._is_link_or_reparse(Path("/x")))
        with mock.patch.object(launcher.os, "lstat", return_value=plain):
            self.assertFalse(launcher._is_link_or_reparse(Path("/x")))

    def test_prepare_installs_as_the_only_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components = self._prepared(root)
            profile = self._profile_with_prior(root)
            # An older default list Brave already holds goes too.
            self._component(
                profile, launcher.SHIELDS_DEFAULT_LIST, "0.9",
                "list.txt", "older\n")
            calls = []
            options = launcher.Options(
                brave_binary=Path("/brave/brave.exe"),
                brave_components=components)
            shields = launcher.prepare_shields_lists(
                self.binaries, options, profile,
                runner=self._runner(calls))
            self.assertEqual(calls[0][1:], [
                "--check-filter-lists", str(components),
                "--filter-profile", str(profile)])
            self.assertEqual(shields.state, "loading")
            self.assertEqual(shields.default_list_version, "1.0.24557")
            self.assertEqual(
                shields.default_list_sha256,
                hashlib.sha256((profile / launcher.SHIELDS_DEFAULT_LIST /
                                "1.0.24557" / "list.txt").read_bytes()).hexdigest())
            self.assertEqual(shields.components, 3)
            self.assertEqual(
                (shields.custom_filters, shields.subscribed_lists), (3, 1))
            installed = sorted(
                path.name for path in
                (profile / launcher.SHIELDS_DEFAULT_LIST).iterdir())
            self.assertEqual(installed, ["1.0.24557"])
            self.assertFalse((profile / self.PRIOR).exists())
            self.assertFalse(
                (profile / "Default" / "adblock_cache").exists())
            self.assertTrue((profile / "Default" / "Preferences").is_file())
            marker = (profile / launcher.SHIELDS_LISTS_MARKER).read_text()
            self.assertEqual(marker.splitlines(), sorted([
                launcher.SHIELDS_LIST_CATALOG,
                launcher.SHIELDS_DEFAULT_LIST, self.EXTRA]))
            self.assertEqual(
                [p.name for p in profile.iterdir()
                 if p.name.startswith(".origin-trace-lists.")], [])

    def test_marker_is_written_before_the_first_move(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components = self._prepared(root)
            profile = root / "profile"
            profile.mkdir()
            with mock.patch.object(
                    launcher.os, "rename",
                    side_effect=OSError("stopped")):
                with self.assertRaises(launcher.LauncherError):
                    launcher.install_shields_lists(components, profile)
            marker = (profile / launcher.SHIELDS_LISTS_MARKER).read_text()
            self.assertEqual(marker.splitlines(), sorted([
                launcher.SHIELDS_LIST_CATALOG,
                launcher.SHIELDS_DEFAULT_LIST, self.EXTRA]))
            self.assertFalse(
                (profile / launcher.SHIELDS_DEFAULT_LIST).exists())

    def test_install_refuses_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components = self._prepared(root)
            profile = root / "profile"
            profile.mkdir()
            outside = root / "outside"
            outside.mkdir()
            self._symlink(outside, profile / "Default")
            with self.assertRaises(launcher.LauncherError):
                launcher.install_shields_lists(components, profile)
            (profile / "Default").unlink()
            # A link inside a prepared component is not copied either,
            # and nothing is moved or named.
            self._symlink(
                outside, components / self.EXTRA / "2.0" / "linked")
            with self.assertRaises(launcher.LauncherError):
                launcher.install_shields_lists(components, profile)
            self.assertFalse(
                (profile / launcher.SHIELDS_LISTS_MARKER).exists())
            self.assertFalse(
                (profile / launcher.SHIELDS_DEFAULT_LIST).exists())

    def test_read_only_prepared_files_install_writable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            components = self._prepared(root)
            source = (components / launcher.SHIELDS_DEFAULT_LIST
                      / "1.0.24557" / "list.txt")
            source.chmod(0o444)
            profile = root / "profile"
            profile.mkdir()
            try:
                launcher.install_shields_lists(components, profile)
                installed = (profile / launcher.SHIELDS_DEFAULT_LIST
                             / "1.0.24557" / "list.txt")
                self.assertTrue(
                    installed.stat().st_mode & stat.S_IWRITE)
                launcher.clear_shields_lists(profile)
                self.assertFalse(
                    (profile / launcher.SHIELDS_DEFAULT_LIST).exists())
            finally:
                source.chmod(0o644)

    def test_without_a_folder_the_session_clears_and_runs_without(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = self._profile_with_prior(Path(directory))
            def forbidden(command, **kwargs):
                raise AssertionError("analyzer must not run")
            shields = launcher.prepare_shields_lists(
                self.binaries,
                launcher.Options(brave_binary=Path("/brave/brave.exe")),
                profile, runner=forbidden)
            self.assertEqual(shields, launcher.ShieldsLists(state="off"))
            self.assertFalse((profile / self.PRIOR).exists())
            self.assertFalse(
                (profile / "Default" / "adblock_cache").exists())

    def test_legacy_shields_lists_keeps_the_profiles_lists(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = self._profile_with_prior(Path(directory))
            shields = launcher.apply_shields_lists(
                launcher.Options(
                    brave_binary=Path("/brave/brave.exe"),
                    shields_lists=True),
                profile)
            self.assertEqual(shields.state, "loading")
            self.assertEqual(shields.default_list_version, "")
            self.assertTrue((profile / self.PRIOR).is_dir())
            self.assertTrue(
                (profile / "Default" / "adblock_cache").is_dir())

    def test_summary_names_the_installed_list_and_own_filters(self):
        paths = launcher.SessionPaths(Path("/sessions/42"), 42)
        options = launcher.Options(
            brave_binary=Path("/brave/brave.exe"),
            brave_components=Path("/lists"))
        shields = launcher.ShieldsLists(
            state="loaded", default_list_version="1.0.24557",
            default_list_sha256="a" * 64, components=3,
            custom_filters=3, subscribed_lists=1)
        text = "\n".join(
            launcher.session_summary_lines(paths, options, shields))
        self.assertIn(
            "Shields filter lists: on, default list 1.0.24557 and the "
            "profile's own (custom filters: 3, subscribed lists: 1)",
            text)
        shields = launcher.ShieldsLists(
            state="not_confirmed", default_list_version="1.0.24557",
            default_list_sha256="a" * 64, components=3)
        text = "\n".join(
            launcher.session_summary_lines(paths, options, shields))
        self.assertIn(
            "Shields filter lists: not confirmed; Brave was given "
            "default list 1.0.24557", text)

    def test_capture_configuration_records_the_lists(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = launcher.SessionPaths(Path(directory), 42)
            options = launcher.Options(
                category_mask=512 | 1024, recording_mode="light",
                disk_reserve_mib=64,
                brave_binary=Path("/brave/brave.exe"),
                brave_components=Path("/lists"))
            shields = launcher.ShieldsLists(
                state="loading", default_list_version="1.0.24557",
                default_list_sha256="a" * 64, components=3,
                custom_filters=3, subscribed_lists=1)
            launcher.write_capture_configuration(paths, options, shields)
            record = json.loads(
                paths.capture_configuration.read_text())
            self.assertEqual(
                record["schema"], "reb-capture-configuration-v1")
            self.assertTrue(record["light_recording"])
            self.assertTrue(record["artifact_receiver"])
            self.assertEqual(record["limits"]["artifact_disk_reserve_mib"], 64)
            self.assertEqual(record["shields_lists"], {
                "state": "loading",
                "default_list_version": "1.0.24557",
                "default_list_sha256": "a" * 64,
                "components": 3,
                "custom_filters": 3,
                "subscribed_lists": 1,
            })
            # Brave's answer replaces loading, whole or not at all.
            launcher.write_capture_configuration(
                paths, options,
                launcher.ShieldsLists(
                    state="loaded", default_list_version="1.0.24557",
                    default_list_sha256="a" * 64, components=3,
                    custom_filters=3, subscribed_lists=1))
            record = json.loads(paths.capture_configuration.read_text())
            self.assertEqual(record["shields_lists"]["state"], "loaded")
            self.assertEqual(
                [p.name for p in Path(directory).iterdir()
                 if ".tmp." in p.name], [])


class ProfileClaimTest(unittest.TestCase):
    def claim(self, profile, **kwargs):
        return launcher.ProfileClaim(profile).claim(
            wait_seconds=kwargs.pop("wait_seconds", 0.3), **kwargs)

    def test_claim_release_and_stale_takeover(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory)
            first = self.claim(profile)
            self.assertTrue(first.claim_path.is_file())
            self.assertTrue(first.lock_path.is_file())
            # A live holder refuses a second launch by PID.
            with self.assertRaises(launcher.LauncherError) as refused:
                self.claim(profile, own_identity="424242@1")
            self.assertIn(str(os.getpid()), str(refused.exception))
            first.release()
            self.assertFalse(first.claim_path.exists())
            self.assertTrue(first.lock_path.is_file())
            # A claim whose launcher is gone is taken over.
            (profile / launcher.PROFILE_CLAIM_NAME).write_text(
                "999999@1\n", encoding="utf-8")
            second = self.claim(
                profile,
                identity_of=lambda pid: (
                    launcher.process_start_identity(pid)
                    if pid == os.getpid() else None))
            second.release()
            # Release removes only its own claim.
            third = self.claim(profile)
            third.claim_path.write_text("999999@1\n", encoding="utf-8")
            third.release()
            self.assertTrue(third.claim_path.is_file())

    def test_foreign_claim_path_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory)
            (profile / launcher.PROFILE_CLAIM_NAME).mkdir()
            with self.assertRaises(launcher.LauncherError):
                self.claim(profile)


if __name__ == "__main__":
    unittest.main()

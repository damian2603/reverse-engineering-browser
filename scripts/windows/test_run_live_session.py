#!/usr/bin/env python3
"""Pure-logic tests for the Windows launcher draft. Run on any platform:
python3 -m unittest scripts.windows.test_run_live_session (from repo root)
or python3 scripts/windows/test_run_live_session.py
"""

import sys
import unittest
from pathlib import Path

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
        self.assertEqual(backend[backend.index("--broker-pid") + 1], "7")
        self.assertEqual(backend[backend.index("--launcher-pid") + 1], "8")

    def test_options_validation(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(recording_mode="sometimes").validate()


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
        command = launcher.brave_command(self.binaries, self.paths, options)
        self.assertIn(f"--reb-broker-socket={self.paths.broker_socket}", command)
        self.assertIn(
            f"--reb-artifact-socket={self.paths.artifact_socket}", command)
        self.assertIn(
            f"--reb-recorder-socket={self.paths.recorder_socket}", command)
        self.assertIn(
            f"--reb-native-console-socket={self.paths.console_socket}", command)
        self.assertIn("--reb-complete-recording", command)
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
        self.assertIn("--user-data-dir=/profiles/research", command)
        self.assertNotIn("--reb-complete-recording", command)

    def test_brave_command_requires_binary(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.brave_command(
                self.binaries, self.paths, launcher.Options())

    def test_options_refuse_bad_url_and_relative_profile(self):
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(start_url="file:///etc/passwd").validate()
        with self.assertRaises(launcher.LauncherError):
            launcher.Options(brave_profile=Path("relative")).validate()


if __name__ == "__main__":
    unittest.main()

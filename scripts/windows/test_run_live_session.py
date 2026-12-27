#!/usr/bin/env python3
"""Pure-logic tests for the Windows launcher draft. Run on any platform:
python3 -m unittest scripts.windows.test_run_live_session (from repo root)
or python3 scripts/windows/test_run_live_session.py
"""

import stat
import sys
import tempfile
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
        self.assertIn(f"--user-data-dir={Path('/profiles/research')}", command)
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
        self.assertIn("Shields filter lists: off; pass --shields-lists", text)
        self.assertIn("Brave: not started by this launcher", text)
        self.assertNotIn("Recording files:", text)
        self.assertNotIn("Close Brave", text)

    def test_summary_not_confirmed_and_shared_profile(self):
        options = launcher.Options(
            recording_mode="light", brave_binary=Path("/brave/brave.exe"),
            brave_profile=Path("/profiles/research"), native_console=True,
            allow_sensitive_artifacts=True)
        text = "\n".join(launcher.session_summary_lines(
            self.paths, options, "not_confirmed"))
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


if __name__ == "__main__":
    unittest.main()

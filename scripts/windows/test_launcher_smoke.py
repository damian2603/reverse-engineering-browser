#!/usr/bin/env python3
"""Launcher smoke test: broker + artifact receiver + recorder on Windows.

Starts the three helpers through the launcher's own logic (Session,
Job Object, listening-line readiness, identical --socket strings),
signals capture-stop through the named event, and asserts the broker
exits cleanly and every log shows its listening line. Stopping drains
the recorder last and verifies the recording, so the smoke also asserts
the verdict line and both verification reports. The backend and
Brave are deliberately out of scope: this proves the launcher can bring
the helpers up and stop capture without a probe connect.

Usage (Windows, after a Release build):
    python scripts/windows/test_launcher_smoke.py build-windows/Release

On any other platform it skips cleanly (exit 0), so it is safe to wire
into a cross-platform test list. Pure helpers (binary resolution, plan
construction) are unit-tested on Linux in test_run_live_session.py.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import run_live_session as launcher  # noqa: E402

SMOKE_BINARIES = {
    "broker": "reb-event-broker.exe",
    "artifact-receiver": "reb-artifact-receiver.exe",
    "recorder": "reb-recorder.exe",
    # Not started as a child: stop_all runs it to verify the recording.
    "recording-verify": "reb-recording-verify.exe",
}


class SmokeError(RuntimeError):
    pass


def resolve_binaries(build_dir: Path) -> launcher.Binaries:
    """Binaries for the smoke children; backend/decoder/console unused.

    Their paths still point into the build dir so a missing-file report
    names real locations, but only the three smoke helpers are required.
    """
    binaries = launcher.Binaries.from_build_dir(
        build_dir, build_dir / "origin-trace-backend.exe"
    )
    missing = [
        build_dir / name
        for name in SMOKE_BINARIES.values()
        if not (build_dir / name).is_file()
    ]
    if missing:
        raise SmokeError(
            "missing smoke binaries: "
            + ", ".join(str(path) for path in missing)
        )
    return binaries


def smoke_options() -> launcher.Options:
    # Category bits 512|1024 make the launcher start the artifact
    # receiver; light recording starts the recorder.
    return launcher.Options(category_mask=512 | 1024, recording_mode="light")


def smoke_plan(build_dir: Path, session_dir: Path, session_id: int) -> dict:
    """Pure description of what the smoke run will start (no processes)."""
    binaries = launcher.Binaries.from_build_dir(
        build_dir, build_dir / "origin-trace-backend.exe"
    )
    paths = launcher.SessionPaths(session_dir, session_id)
    options = smoke_options()
    return {
        "children": {
            "broker": launcher.broker_command(binaries, paths, options),
            "artifact-receiver": launcher.artifact_receiver_command(
                binaries, paths, options
            ),
            "recorder": launcher.recorder_command(binaries, paths, options),
        },
        "listening_lines": {
            name: launcher.LISTENING_LINES[name]
            for name in ("broker", "artifact-receiver", "recorder")
        },
        "recording_verify_command": launcher.recording_verify_command(
            binaries, paths
        ),
        "recorder_recover_command": launcher.recorder_recover_command(
            binaries, paths
        ),
        "capture_stop_event": launcher.capture_stop_event_name(
            paths.broker_socket
        ),
        "broker_socket": paths.broker_socket,
    }


def check(condition: bool, message: str) -> None:
    if not condition:
        print(f"FAIL {message}", file=sys.stderr)
        raise SmokeError(message)
    print(f"ok: {message}")


def log_text(child: launcher.Child) -> str:
    try:
        return child.log_path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def wait_exit(child: launcher.Child, timeout_seconds: float) -> int | None:
    try:
        return child.process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        return None


def run_smoke(build_dir: Path, session_root: Path, timeout: float) -> None:
    binaries = resolve_binaries(build_dir)
    options = smoke_options()
    options.validate()
    session_id = launcher.new_session_id()
    paths = launcher.SessionPaths(session_root / str(session_id), session_id)
    session_root.mkdir(parents=True, exist_ok=True)
    launcher.create_user_only_directory(paths.session_dir)
    for sub in (paths.artifact_store, paths.native_console_dir,
                paths.recording_dir):
        launcher.create_user_only_directory(sub)
    check(not paths.token_file.exists(), "no stale token file")

    session = launcher.Session(paths=paths, job=launcher.JobObject(),
                               binaries=binaries, options=options)
    children: dict[str, launcher.Child] = {}
    try:
        commands = {
            "broker": launcher.broker_command(binaries, paths, options),
            "artifact-receiver": launcher.artifact_receiver_command(
                binaries, paths, options
            ),
            "recorder": launcher.recorder_command(binaries, paths, options),
        }
        for name in ("broker", "artifact-receiver", "recorder"):
            child = session.start(name, commands[name])
            children[name] = child
            session.wait_listening(child, timeout_seconds=timeout)
            check(
                launcher.LISTENING_LINES[name] in log_text(child),
                f"{name} log shows its listening line",
            )
            check(child.process.poll() is None, f"{name} still running")
            if name == "broker":
                check(
                    paths.token_file.is_file()
                    and launcher.validate_token_text(
                        paths.token_file.read_text(
                            encoding="utf-8", errors="replace"
                        )
                    ),
                    "broker created a valid token file",
                )

        launcher.signal_capture_stop(paths.broker_socket)
        print("ok: capture-stop signalled through the named event")
        broker_code = wait_exit(children["broker"], timeout)
        check(
            broker_code == 0,
            f"broker exited cleanly on capture-stop (exit {broker_code})",
        )
    finally:
        session.stop_all(grace_seconds=timeout)

    # No page thread ever stored a stream, so the honest verdict is
    # EMPTY, and both reports sit beside the recording.
    check(
        session.recording_summary.startswith("Recording EMPTY"),
        f"recorder drained and verified: {session.recording_summary}",
    )
    check(
        paths.recording_verification_text.is_file()
        and paths.recording_verification_json.is_file(),
        "recording-verification.txt/.json written",
    )
    check(
        session.recorder_exit_status == 0,
        f"recorder drained cleanly (exit {session.recorder_exit_status})",
    )
    for name, child in children.items():
        check(
            child.process.poll() is not None,
            f"{name} stopped (exit {child.process.returncode})",
        )
        check(
            launcher.LISTENING_LINES[name] in log_text(child),
            f"{name} log retained its listening line after stop",
        )
    print(f"launcher smoke passed; session dir: {paths.session_dir}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("build_dir", type=Path,
                        help="directory with the built .exe helpers")
    parser.add_argument("--session-root", type=Path,
                        help="parent for the session dir (default: temp)")
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    parser.add_argument("--check-plan", action="store_true",
                        help="print the pure start plan as JSON and exit")
    args = parser.parse_args(argv)

    if args.check_plan:
        root = args.session_root or Path(tempfile.gettempdir())
        print(json.dumps(
            smoke_plan(args.build_dir, root / "1", 1), indent=2, sort_keys=True
        ))
        return 0
    if sys.platform != "win32":
        print(f"SKIP launcher smoke: Windows only (platform {sys.platform})")
        return 0
    root = args.session_root or Path(tempfile.mkdtemp(prefix="reb-smoke-"))
    try:
        run_smoke(args.build_dir.resolve(), root.resolve(),
                  args.timeout_seconds)
    except (SmokeError, launcher.LauncherError) as error:
        print(f"launcher smoke FAILED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

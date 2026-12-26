#!/usr/bin/env python3
"""End-to-end check of the native Windows services.

Starts the event broker and the artifact receiver on their local IPC
endpoints (named pipes on Windows, Unix-domain sockets on POSIX, so the
same script also runs against a POSIX CMake build), drives them with the
producer programs, and checks the evidence they stored and the stop
records they wrote. The receiver is stopped the way a console user stops
it: Ctrl+Break on Windows, SIGTERM on POSIX.

Usage: windows_e2e.py BUILD_DIR
BUILD_DIR holds reb-event-broker[.exe] and friends (build-windows/Release
for a Visual Studio generator).
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SESSION = "7"


def executable(build_dir: Path, name: str) -> Path:
    for candidate in (build_dir / f"{name}.exe", build_dir / name):
        if candidate.exists():
            return candidate
    raise SystemExit(f"{name} not found in {build_dir}")


def start(command: list[str], log_path: Path) -> subprocess.Popen:
    log = log_path.open("wb")
    kwargs = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    return subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, **kwargs)


def wait_for_log(log_path: Path, needle: str, process: subprocess.Popen) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if log_path.exists() and needle in log_path.read_text(errors="replace"):
            return
        if process.poll() is not None:
            break
        time.sleep(0.1)
    raise SystemExit(
        f"timed out waiting for {needle!r}; log:\n{log_path.read_text(errors='replace')}"
    )


def run_checked(command: list[str]) -> None:
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise SystemExit(
            f"{command[0]} exited {result.returncode}\n{result.stdout}\n{result.stderr}"
        )


def stop(process: subprocess.Popen, log_path: Path) -> None:
    if sys.platform == "win32":
        process.send_signal(signal.CTRL_BREAK_EVENT)
    else:
        process.send_signal(signal.SIGTERM)
    try:
        code = process.wait(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        raise SystemExit(
            f"service did not stop; log:\n{log_path.read_text(errors='replace')}"
        ) from None
    if code != 0:
        raise SystemExit(
            f"service exited {code}; log:\n{log_path.read_text(errors='replace')}"
        )


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)
    print(f"ok: {message}")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    build_dir = Path(sys.argv[1]).resolve()
    broker = executable(build_dir, "reb-event-broker")
    event_producer = executable(build_dir, "reb-event-producer")
    receiver = executable(build_dir, "reb-artifact-receiver")
    artifact_producer = executable(build_dir, "reb-artifact-producer")

    with tempfile.TemporaryDirectory(prefix="reb-windows-e2e-") as temporary:
        root = Path(temporary)
        store = root / "store"
        store.mkdir()
        if sys.platform != "win32":
            # The evidence guard refuses a store another user could write.
            os.chmod(root, 0o700)
            os.chmod(store, 0o700)
        token = root / "token"
        events = store / "events.jsonl"

        if sys.platform == "win32":
            for target in (root, store):
                acl = subprocess.run(
                    ["icacls", str(target)], capture_output=True, text=True
                )
                for line in (acl.stdout + acl.stderr).splitlines():
                    if line.strip():
                        print(f"::error::acl {target.name}: {line.strip()}", flush=True)
        broker_log = root / "broker.log"
        broker_process = start(
            [
                str(broker),
                "--store",
                str(events),
                "--socket",
                str(root / "broker.sock"),
                "--token-file",
                str(token),
                "--session-id",
                SESSION,
                "--category-mask",
                "4095",
                "--duration-seconds",
                "60",
            ],
            broker_log,
        )
        try:
            wait_for_log(broker_log, "Broker listening", broker_process)
            run_checked(
                [
                    str(event_producer),
                    "--socket",
                    str(root / "broker.sock"),
                    "--token-file",
                    str(token),
                    "--session-id",
                    SESSION,
                ]
            )
            code = broker_process.wait(timeout=30)
        except BaseException:
            broker_process.kill()
            print(broker_log.read_text(errors="replace"), file=sys.stderr)
            raise
        check(code == 0, f"broker exited cleanly ({code})")
        lines = events.read_text().splitlines()
        check(len(lines) >= 1, f"broker stored {len(lines)} event records")
        record = json.loads((store / "events.jsonl.broker-stop-v1.json").read_text())
        check(record["clean"] is True, "broker stop record is clean")

        artifacts = root / "artifacts"
        receiver_log = root / "receiver.log"
        receiver_process = start(
            [
                str(receiver),
                "--store",
                str(artifacts),
                "--socket",
                str(root / "artifacts.sock"),
                "--token-file",
                str(token),
                "--session-id",
                SESSION,
                "--disk-reserve-bytes",
                "1",
            ],
            receiver_log,
        )
        try:
            wait_for_log(receiver_log, "Artifact receiver listening", receiver_process)
            run_checked(
                [
                    str(artifact_producer),
                    "--socket",
                    str(root / "artifacts.sock"),
                    "--token-file",
                    str(token),
                    "--session-id",
                    SESSION,
                ]
            )
        except BaseException:
            receiver_process.kill()
            print(receiver_log.read_text(errors="replace"), file=sys.stderr)
            raise
        stop(receiver_process, receiver_log)
        check(True, "artifact receiver stopped cleanly on the console stop signal")
        manifest = (artifacts / "manifest.jsonl").read_text().splitlines()
        check(len(manifest) == 3, f"receiver stored {len(manifest)} artifacts")
        for line in manifest:
            entry = json.loads(line)
            blob = artifacts / entry["content_path"]
            check(
                blob.exists() and blob.stat().st_size == entry["byte_size"],
                f"blob for artifact {entry['artifact_id']} is on disk",
            )
        record = json.loads((artifacts / "receiver-stop-v1.json").read_text())
        check(record["clean"] is True, "receiver stop record is clean")

    print("windows e2e checks passed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit as failure:
        if not failure.code:
            raise
        # Surface the reason as an annotation: the automation maintaining
        # this branch cannot read Actions job logs.
        for line in str(failure).splitlines()[-15:]:
            if line.strip():
                escaped = line.replace("%", "%25").replace("\r", "%0D")
                print(f"::error::e2e: {escaped[:900]}", flush=True)
        raise

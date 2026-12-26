#!/usr/bin/env python3
"""End-to-end check of the native Windows services.

Starts the event broker, the artifact receiver and the recorder on their
local IPC endpoints (named pipes on Windows, Unix-domain sockets on POSIX,
so the same script also runs against a POSIX CMake build), drives the
broker and receiver with the producer programs, and checks the evidence
they stored and the stop records they wrote. The receiver and the
recorder are stopped the way a console user stops them: Ctrl+Break on
Windows, SIGTERM on POSIX. The recorder scenario checks a listening
recorder stopped with no producer (a closed manifest that says nothing
was recorded, which the verifier refuses) and --recover-only over an
empty folder; a grant over the control connection is proven by
tests/recording_ipc_test.cpp, which ctest runs. On Windows the broker's
capture-stop named event is also exercised: a pre-created event refuses
startup, and signaling the event stops a listening broker cleanly. The
native console helper is driven by a scripted peer that authenticates and
answers its target listing.

Usage: windows_e2e.py BUILD_DIR
BUILD_DIR holds reb-event-broker[.exe] and friends (build-windows/Release
for a Visual Studio generator).
"""

import json
import os
import signal
import struct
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
    try:
        return subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, **kwargs)
    finally:
        # The child holds its own handle; keeping ours open blocks
        # TemporaryDirectory cleanup on Windows.
        log.close()


def kill_and_wait(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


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
        kill_and_wait(process)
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


def capture_stop_event_name(socket_path: Path) -> str:
    """The broker's Local\\reb-capture-stop-<hash> name for a socket path."""
    value = 14695981039346656037
    text = str(socket_path)
    units = memoryview(text.encode("utf-16-le")).cast("H")
    for unit in units:
        if 0x41 <= unit <= 0x5A:
            unit += 0x20
        if unit == 0x2F:
            unit = 0x5C
        value ^= unit
        value = (value * 1099511628211) % (1 << 64)
    return f"Local\\reb-capture-stop-{value:016x}"


def check_capture_stop(broker: Path, root: Path, token: Path) -> None:
    """Windows only: already-exists refusal, then a signaled clean stop."""
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateEventW.restype = ctypes.c_void_p
    kernel32.OpenEventW.restype = ctypes.c_void_p

    def broker_command(store: Path, socket_path: Path) -> list[str]:
        return [
            str(broker),
            "--store",
            str(store),
            "--socket",
            str(socket_path),
            "--token-file",
            str(token),
            "--session-id",
            SESSION,
            "--category-mask",
            "4095",
            "--duration-seconds",
            "60",
        ]

    # An event somebody else created first is not this session's to wait on.
    held_socket = root / "held.sock"
    held_name = capture_stop_event_name(held_socket)
    held = kernel32.CreateEventW(None, True, False, held_name)
    check(bool(held), "the test holds a capture-stop event name")
    try:
        held_store = root / "held-store"
        held_store.mkdir()
        held_log = root / "held-broker.log"
        process = start(
            broker_command(held_store / "events.jsonl", held_socket), held_log
        )
        code = process.wait(timeout=30)
        check(code != 0, f"broker refused a held capture-stop event ({code})")
        check(
            "already exists" in held_log.read_text(errors="replace"),
            "the refusal names the held capture-stop event",
        )
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(held))

    # Signaling the event stops a listening broker as a capture-stop: clean
    # exit, clean stop record, long before its 60 second deadline.
    socket_path = root / "capture-stop.sock"
    store = root / "capture-stop-store"
    store.mkdir()
    log = root / "capture-stop-broker.log"
    process = start(broker_command(store / "events.jsonl", socket_path), log)
    try:
        wait_for_log(log, "Broker listening", process)
        name = capture_stop_event_name(socket_path)
        event = kernel32.OpenEventW(0x0002, False, name)  # EVENT_MODIFY_STATE
        check(bool(event), f"the capture-stop event {name} can be opened")
        try:
            check(
                bool(kernel32.SetEvent(ctypes.c_void_p(event))), "the event is signaled"
            )
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(event))
        code = process.wait(timeout=30)
    except BaseException:
        kill_and_wait(process)
        print(log.read_text(errors="replace"), file=sys.stderr)
        raise
    check(code == 0, f"broker stopped cleanly on capture-stop ({code})")
    record = json.loads((store / "events.jsonl.broker-stop-v1.json").read_text())
    check(record["clean"] is True, "capture-stop stop record is clean")


def check_recorder(recorder: Path, verify: Path, root: Path, token: Path) -> None:
    """A listening recorder stopped cleanly, and --recover-only."""
    recording = root / "recording"
    log = root / "recorder.log"
    process = start(
        [
            str(recorder),
            "--directory",
            str(recording),
            "--session-id",
            SESSION,
            "--socket",
            str(root / "recorder.sock"),
            "--token-file",
            str(token),
            "--main-ring-words",
            "4096",
            "--worker-ring-words",
            "4096",
            "--disk-reserve-bytes",
            "1",
            "--end-grace-ms",
            "2000",
        ],
        log,
    )
    try:
        wait_for_log(log, "Recorder listening", process)
    except BaseException:
        kill_and_wait(process)
        print(log.read_text(errors="replace"), file=sys.stderr)
        raise
    stop(process, log)
    check(True, "recorder stopped cleanly on the console stop signal")
    manifest = json.loads((recording / "manifest.json").read_text())
    check(manifest["closed"] is True, "the recorder closed its manifest")
    check(manifest["streams"] == [], "no producer claimed a ring, so no stream")
    check(
        any(
            "no page thread claimed a ring" in reason
            for reason in manifest["incomplete"]
        ),
        "the manifest says nothing was recorded",
    )
    result = subprocess.run(
        [str(verify), str(recording)], capture_output=True, text=True, timeout=60
    )
    check(
        result.returncode == 1 and "NOT COMPLETE" in result.stdout,
        "the verifier refuses an empty recording",
    )

    recovered = root / "recovered-recording"
    result = subprocess.run(
        [
            str(recorder),
            "--directory",
            str(recovered),
            "--session-id",
            SESSION,
            "--recover-only",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    check(
        result.returncode == 0,
        f"--recover-only over an empty folder exits 0 ({result.returncode})\n"
        f"{result.stdout}\n{result.stderr}",
    )
    manifest = json.loads((recovered / "manifest.json").read_text())
    check(
        manifest["closed"] is True and manifest["streams"] == [],
        "--recover-only sealed an empty, closed manifest",
    )


def pipe_name(socket_path: Path) -> str:
    """The named pipe ListenOnLocalSocket derives from a socket path."""
    value = 14695981039346656037
    units = memoryview(str(socket_path).encode("utf-16-le")).cast("H")
    for unit in units:
        if 0x41 <= unit <= 0x5A:
            unit += 0x20
        if unit == 0x2F:
            unit = 0x5C
        value ^= unit
        value = (value * 1099511628211) % (1 << 64)
    base = socket_path.name
    sanitized = "".join(c if c.isalnum() and c.isascii() or c in ".-_" else "-" for c in base)[:32]
    return f"\\\\.\\pipe\\reb-{sanitized or 'endpoint'}-{value:016x}"


def check_console(console: Path, root: Path, token: Path) -> None:
    """The console helper authenticates a peer and lists its targets.

    A scripted peer plays the browser: it sends the local IPC hello, reads
    the targets request, and answers with an empty listing. The helper then
    reads :quit on stdin and exits 0.
    """
    socket_path = root / "console.sock"
    log = root / "console.log"
    log_file = log.open("wb")
    kwargs = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    process = subprocess.Popen(
        [str(console), "--socket", str(socket_path), "--token-file", str(token),
         "--session", SESSION],
        stdin=subprocess.PIPE, stdout=log_file, stderr=subprocess.STDOUT, **kwargs,
    )
    log_file.close()  # the child holds its own handle
    try:
        token_bytes = bytes.fromhex(token.read_text().strip())
        hello = struct.pack("<IHHQ", 0x52454249, 1, 64, int(SESSION)) + token_bytes + bytes(16)
        assert len(hello) == 64
        if sys.platform == "win32":
            import ctypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateFileW.restype = ctypes.c_void_p
            handle = None
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                handle = kernel32.CreateFileW(
                    pipe_name(socket_path), 0xC0000000, 0, None, 3, 0, None)
                if handle not in (None, -1, 0xFFFFFFFFFFFFFFFF):
                    break
                time.sleep(0.1)
            check(bool(handle) and handle != 0xFFFFFFFFFFFFFFFF,
                  "the console pipe can be opened")

            def send(data: bytes) -> None:
                written = ctypes.c_ulong(0)
                ok = kernel32.WriteFile(ctypes.c_void_p(handle), data, len(data),
                                        ctypes.byref(written), None)
                check(bool(ok) and written.value == len(data),
                      f"console peer write (GetLastError={ctypes.get_last_error()})")

            def receive(count: int) -> bytes:
                # Peek with a deadline instead of a bare blocking ReadFile:
                # a hung console must fail this check, not the whole job.
                data = b""
                deadline = time.monotonic() + 30
                while len(data) < count:
                    available = ctypes.c_ulong(0)
                    ok = kernel32.PeekNamedPipe(
                        ctypes.c_void_p(handle), None, 0, None,
                        ctypes.byref(available), None)
                    if not ok:
                        check(False, "console peer peek "
                              f"(GetLastError={ctypes.get_last_error()})")
                        break
                    if available.value == 0:
                        if time.monotonic() > deadline:
                            check(False, "console peer read timed out after 30s")
                            break
                        time.sleep(0.05)
                        continue
                    buffer = ctypes.create_string_buffer(
                        min(count - len(data), available.value))
                    read = ctypes.c_ulong(0)
                    ok = kernel32.ReadFile(ctypes.c_void_p(handle), buffer,
                                           len(buffer), ctypes.byref(read), None)
                    check(bool(ok) and read.value > 0, "console peer read "
                          f"(GetLastError={ctypes.get_last_error()})")
                    if not ok or read.value == 0:
                        break
                    data += buffer.raw[: read.value]
                return data

            def close_peer() -> None:
                kernel32.CloseHandle(ctypes.c_void_p(handle))
        else:
            import socket as socket_module

            peer = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
            peer.settimeout(30)
            deadline = time.monotonic() + 30
            while True:
                try:
                    peer.connect(str(socket_path))
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.1)
            send = peer.sendall

            def receive(count: int) -> bytes:
                data = b""
                while len(data) < count:
                    chunk = peer.recv(count - len(data))
                    check(bool(chunk), "console peer read")
                    data += chunk
                return data

            close_peer = peer.close
        try:
            send(hello)
            request = receive(32)
            magic, version, operation, request_id = struct.unpack("<IHHQ", request[:16])
            check(magic == 0x43424552 and version == 4 and operation == 1,
                  "the console asked for the target listing")
            # Empty listing: status ok, type targets (10), no items/payload.
            response = struct.pack("<IHHQHHIII", 0x43424552, 4, 0, request_id, 10, 0, 0, 0, 0)
            assert len(response) == 32
            send(response)
        finally:
            close_peer()
        process.stdin.write(b":quit\n")
        process.stdin.close()
        code = process.wait(timeout=30)
        check(code == 0, f"the console exited cleanly ({code})")
        check("targets[0]" in log.read_text(errors="replace"),
              "the console printed the empty target listing")
    except BaseException:
        kill_and_wait(process)
        print(log.read_text(errors="replace"), file=sys.stderr)
        raise
    finally:
        log_file.close()


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    build_dir = Path(sys.argv[1]).resolve()
    broker = executable(build_dir, "reb-event-broker")
    event_producer = executable(build_dir, "reb-event-producer")
    receiver = executable(build_dir, "reb-artifact-receiver")
    artifact_producer = executable(build_dir, "reb-artifact-producer")
    recorder = executable(build_dir, "reb-recorder")
    verify = executable(build_dir, "reb-recording-verify")
    console = executable(build_dir, "reb-console")

    with tempfile.TemporaryDirectory(prefix="reb-windows-e2e-", ignore_cleanup_errors=True) as temporary:
        root = Path(temporary)
        store = root / "store"
        store.mkdir()
        if sys.platform != "win32":
            # The evidence guard refuses a store another user could write.
            os.chmod(root, 0o700)
            os.chmod(store, 0o700)
        token = root / "token"
        events = store / "events.jsonl"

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
            kill_and_wait(broker_process)
            print(broker_log.read_text(errors="replace"), file=sys.stderr)
            raise
        check(code == 0, f"broker exited cleanly ({code})")
        lines = events.read_text().splitlines()
        check(len(lines) >= 1, f"broker stored {len(lines)} event records")
        record = json.loads((store / "events.jsonl.broker-stop-v1.json").read_text())
        check(record["clean"] is True, "broker stop record is clean")

        if sys.platform == "win32":
            check_capture_stop(broker, root, token)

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
            kill_and_wait(receiver_process)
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

        check_recorder(recorder, verify, root, token)
        check_console(console, root, token)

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
        for line in str(failure).splitlines()[-9:]:
            if line.strip():
                escaped = line.replace("%", "%25").replace("\r", "%0D")
                print(f"::error::e2e: {escaped[:900]}", flush=True)
        raise

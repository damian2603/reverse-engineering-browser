#!/usr/bin/env python3
"""WebView2 host smoke test: the shell really opens, pinned to loopback.

Serves one fixture page on 127.0.0.1, runs reb-windows-host.exe
--smoke-test against it, and asserts a successful navigation whose
outward attempts (an https iframe and image) the shell blocked. The
negative controls run first: a non-loopback start URL and a missing
fixed runtime are named refusals, and --check proves the evergreen
runtime is found without opening a window.

Windows only; skips cleanly elsewhere:

    python scripts/windows/test_webview2_host.py build-windows/Release
"""

from __future__ import annotations

import http.server
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

FIXTURE_PAGE = b"""<!doctype html>
<html><head><title>reb host smoke</title></head>
<body>
<p>loopback fixture</p>
<iframe src="https://example.invalid/frame"></iframe>
<img src="https://example.invalid/pixel.png" alt="">
<script>fetch("https://example.invalid/api").catch(() => {});</script>
</body></html>
"""


class FixtureHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(FIXTURE_PAGE)))
        self.end_headers()
        self.wfile.write(FIXTURE_PAGE)

    def log_message(self, *args: object) -> None:
        pass


def run_host(host: Path, *args: str, timeout: float = 60.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(host), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def main(argv: list[str]) -> int:
    if sys.platform != "win32":
        print("test_webview2_host: skipped (not Windows)")
        return 0
    if len(argv) != 2:
        print(__doc__)
        return 2
    host = Path(argv[1]) / "reb-windows-host.exe"
    if not host.is_file():
        print(f"FAIL host missing: {host}")
        return 1

    failures = []

    def check(condition: bool, message: str) -> None:
        print(("ok   " if condition else "FAIL ") + message)
        if not condition:
            failures.append(message)

    # Negative controls first: refusal must not need a window or runtime.
    refused = run_host(host, "--url", "https://example.com/", "--check")
    check(
        refused.returncode == 2
        and "refusing non-loopback" in (refused.stdout + refused.stderr),
        f"non-loopback start URL refused (exit {refused.returncode})",
    )
    refused = run_host(host, "--url", "http://localhost:8123", "--check")
    check(
        refused.returncode == 2,
        f"localhost hostname refused (exit {refused.returncode})",
    )
    with tempfile.TemporaryDirectory() as tmp:
        refused = run_host(
            host,
            "--url",
            "http://127.0.0.1:8123",
            "--runtime-dir",
            tmp,
            "--check",
        )
        check(
            refused.returncode == 4
            and "fixed WebView2 runtime not found"
            in (refused.stdout + refused.stderr),
            f"missing fixed runtime refused (exit {refused.returncode})",
        )

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{port}/"
        checked = run_host(host, "--url", url, "--check")
        check(
            checked.returncode == 0
            and "REB_WINDOWS_HOST_CHECK_OK" in checked.stdout
            and f"origin=http://127.0.0.1:{port}" in checked.stdout,
            f"--check finds the runtime (exit {checked.returncode}): "
            f"{checked.stdout.strip()} {checked.stderr.strip()}",
        )
        # ignore_cleanup_errors: the WebView2 browser process can hold
        # profile files (Favicons) briefly after the host exits; the
        # smoke verdict is the host's exit, not temp-dir deletion.
        with tempfile.TemporaryDirectory(
            ignore_cleanup_errors=True
        ) as profile:
            smoked = run_host(
                host,
                "--url",
                url,
                "--user-data-dir",
                str(Path(profile) / "webview2"),
                "--smoke-test",
                timeout=90.0,
            )
        output = smoked.stdout + smoked.stderr
        blocked = 0
        for token in output.split():
            if token.startswith("blocked="):
                blocked = int(token.removeprefix("blocked="))
        check(
            smoked.returncode == 0 and "REB_WINDOWS_HOST_SMOKE_OK" in output,
            f"smoke navigation succeeds (exit {smoked.returncode}): "
            f"{output.strip()}",
        )
        check(
            blocked >= 1,
            f"outward attempts blocked by the shell (blocked={blocked})",
        )
    finally:
        server.shutdown()
        server.server_close()

    if failures:
        print(f"test_webview2_host: {len(failures)} failure(s)")
        return 1
    print("test_webview2_host: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

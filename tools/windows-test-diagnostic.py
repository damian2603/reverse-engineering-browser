#!/usr/bin/env python3
"""Temporary diagnostic: run every portable test executable and surface
the output of the failing ones as GitHub Actions annotations.

The Muse GitHub app cannot read Actions job logs (403), so a failing
ctest step is otherwise blind. Always exits 0; removed once the
windows-latest run is green.
"""

import os
import subprocess
import sys

TESTS = [
    "artifact_test",
    "debugger_observation_test",
    "debugger_pause_wire_test",
    "event_broker_test",
    "event_test",
    "js_dispatch_test",
    "js_invocation_test",
    "local_ipc_test",
    "network_scope_test",
    "tab_link_test",
    "vm_dispatch_test",
    "websocket_test",
]


def annotate(line):
    escaped = line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error::{escaped[:900]}", flush=True)


def main():
    build_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    failures = []
    for name in TESTS:
        exe = os.path.join(build_dir, name + ".exe")
        try:
            result = subprocess.run(
                [exe], capture_output=True, text=True, errors="replace", timeout=120
            )
            output = (result.stdout or "") + (result.stderr or "")
            code = result.returncode
        except subprocess.TimeoutExpired as expired:
            output = (expired.stdout or b"").decode("utf-8", "replace")
            code = "timeout"
        if code != 0:
            failures.append(name)
            annotate(f"diagnostic: {name} exited {code}")
            for line in output.splitlines()[-15:]:
                if line.strip():
                    annotate(f"{name}: {line.strip()}")
    annotate(f"diagnostic: failing tests: {', '.join(failures) or 'none'}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"failing tests: {', '.join(failures) or 'none'}\n")
    # Fail with the suite so ctest --output-on-failure prints this output.
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

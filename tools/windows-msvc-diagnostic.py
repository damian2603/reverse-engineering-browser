#!/usr/bin/env python3
"""Manual diagnostic: compile every CMake translation unit with cl.exe
and surface the compiler output as GitHub Actions annotations.

For maintainers whose automation cannot read Actions job logs (the
Muse GitHub app gets 403 there): wire this into CMake configure
temporarily, or run it by hand on a Windows machine, to see which
translation units MSVC rejects. Always exits 0.
"""

import glob
import os
import subprocess
import sys
import tempfile

SOURCES = [
    "src/capture/event.cpp",
    "src/capture/vm_dispatch.cpp",
    "src/capture/vm_finding.cpp",
    "src/evidence/artifact.cpp",
    "src/evidence/artifact_manifest.cpp",
    "src/evidence/artifact_store.cpp",
    "src/evidence/artifact_stream.cpp",
    "src/evidence/event_broker.cpp",
    "src/evidence/origin_trace.cpp",
    "src/evidence/request_signal_profile.cpp",
    "src/transport/local_ipc.cpp",
    "apps/reb-event-producer/main.cpp",
    "apps/reb-artifact-producer/main.cpp",
    "services/event-broker/main.cpp",
    "services/artifact-receiver/main.cpp",
    "tests/artifact_test.cpp",
    "tests/debugger_observation_test.cpp",
    "tests/debugger_pause_wire_test.cpp",
    "tests/event_broker_test.cpp",
    "tests/event_test.cpp",
    "tests/js_dispatch_test.cpp",
    "tests/js_invocation_test.cpp",
    "tests/local_ipc_test.cpp",
    "tests/network_scope_test.cpp",
    "tests/tab_link_test.cpp",
    "tests/vm_dispatch_test.cpp",
    "tests/websocket_test.cpp",
]

FLAGS = [
    "/nologo",
    "/c",
    "/std:c++20",
    "/W4",
    "/WX",
    "/permissive-",
    "/utf-8",
    "/EHsc",
    "/MT",
    "/O2",
    "/DNDEBUG",
    "/DWIN32_LEAN_AND_MEAN",
    "/DNOMINMAX",
    "/D_WIN32_WINNT=0x0A00",
    "/D_CRT_SECURE_NO_WARNINGS",
    "/wd4324",
    "/Iinclude",
    "/Ibrowser/integration/brave/overlay",
]


def find_cl():
    roots = [
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ]
    candidates = []
    for root in roots:
        candidates += glob.glob(
            os.path.join(
                root,
                "Microsoft Visual Studio",
                "*",
                "*",
                "VC",
                "Tools",
                "MSVC",
                "*",
                "bin",
                "Hostx64",
                "x64",
                "cl.exe",
            )
        )
    return sorted(candidates)[-1] if candidates else None


def include_args(cl):
    # .../VC/Tools/MSVC/<version>/bin/Hostx64/x64/cl.exe
    msvc_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(cl))))
    args = ["/I" + os.path.join(msvc_dir, "include")]
    kits = os.path.join(
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        "Windows Kits",
        "10",
        "Include",
    )
    versions = sorted(glob.glob(os.path.join(kits, "10.*")))
    if versions:
        for part in ("ucrt", "um", "shared"):
            args.append("/I" + os.path.join(versions[-1], part))
    return args


def annotate(line):
    escaped = line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error::{escaped[:900]}", flush=True)


def main():
    cl = find_cl()
    if cl is None:
        annotate("diagnostic: cl.exe not found")
        return 0
    annotate(f"diagnostic: using {cl}")
    seen = set()
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        for source in SOURCES:
            obj = os.path.join(tmp, source.replace("/", "_") + ".obj")
            result = subprocess.run(
                [cl, *FLAGS, *include_args(cl), source, "/Fo" + obj],
                capture_output=True,
                text=True,
                errors="replace",
            )
            output = (result.stdout or "") + (result.stderr or "")
            if result.returncode != 0:
                failures += 1
            for line in output.splitlines():
                line = line.strip()
                if not line or line == os.path.basename(source):
                    continue
                if "error" in line or "warning" in line:
                    key = line.split(":", 3)[-1][:160]
                    if key not in seen and len(seen) < 40:
                        seen.add(key)
                        annotate(line)
    annotate(f"diagnostic: {failures} of {len(SOURCES)} translation units failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

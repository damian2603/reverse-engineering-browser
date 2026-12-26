#!/usr/bin/env python3
"""Temporary diagnostic: compile and link every CMake target with the real
cl.exe/link.exe and surface the output as GitHub Actions annotations.

The Muse GitHub app cannot read Actions job logs (403), so a failing
windows-latest build is otherwise blind. This runs at CMake configure
time, always exits 0, and is removed once the MSVC build is green again.
Unlike the stage-1 version it also links, because a missing .lib (which
a mingw cross-link masks) fails the build step just like a compile error.
"""

import glob
import os
import subprocess
import sys
import tempfile

CORE = [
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
]
RECORDING = [
    "src/recording/recorder.cpp",
    "src/recording/recorder_drain.cpp",
    "src/recording/recorder_files.cpp",
    "src/recording/recorder_ipc.cpp",
    "src/recording/recorder_platform.cpp",
    "src/recording/recording_format.cpp",
    "src/recording/recording_inputs.cpp",
    "src/recording/recording_verify.cpp",
]
APPS = [
    "apps/reb-event-producer/main.cpp",
    "apps/reb-artifact-producer/main.cpp",
    "services/event-broker/main.cpp",
    "services/artifact-receiver/main.cpp",
    "services/recorder/main.cpp",
    "apps/reb-recording-verify/main.cpp",
    "apps/native-console/main.cpp",
]
TESTS = [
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
RECORDING_TESTS = [
    "tests/recording_ring_test.cpp",
    "tests/recording_verify_test.cpp",
    "tests/recording_ipc_test.cpp",
]
SOURCES = CORE + RECORDING + APPS + TESTS + RECORDING_TESTS

# Executable -> (extra sources beyond the app/test TU, extra libs).
# Mirrors CMakeLists.txt link lines exactly, including which targets do
# NOT get synchronization.lib, so a missing-lib link error reproduces.
LINKS = {}
for app in APPS[:4]:
    LINKS[app] = (CORE, [])
LINKS["services/recorder/main.cpp"] = (RECORDING + CORE, ["synchronization.lib"])
LINKS["apps/reb-recording-verify/main.cpp"] = (
    RECORDING + CORE,
    ["synchronization.lib"],
)
LINKS["apps/native-console/main.cpp"] = (CORE, [])
for test in TESTS:
    LINKS[test] = (CORE, [])
for test in RECORDING_TESTS:
    LINKS[test] = (RECORDING + CORE, ["synchronization.lib"])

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


def msvc_dir(cl):
    # .../VC/Tools/MSVC/<version>/bin/Hostx64/x64/cl.exe
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(cl))))


def sdk_dirs():
    kits = os.path.join(
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        "Windows Kits",
        "10",
    )
    versions = sorted(glob.glob(os.path.join(kits, "Include", "10.*")))
    return kits, (versions[-1] if versions else None)


def include_args(cl):
    args = ["/I" + os.path.join(msvc_dir(cl), "include")]
    kits, version = sdk_dirs()
    if version:
        for part in ("ucrt", "um", "shared"):
            args.append("/I" + os.path.join(version, part))
    return args


def lib_args(cl):
    args = ["/LIBPATH:" + os.path.join(msvc_dir(cl), "lib", "x64")]
    kits, version = sdk_dirs()
    if version:
        ver = os.path.basename(version)
        for part in ("ucrt", "um"):
            args.append(
                "/LIBPATH:" + os.path.join(kits, "Lib", ver, part, "x64")
            )
    return args


def annotate(line):
    escaped = line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error::{escaped[:900]}", flush=True)


def surface(output, seen):
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        if "error" in line or "warning" in line or "LNK" in line:
            key = line.split(":", 3)[-1][:160]
            if key not in seen and len(seen) < 60:
                seen.add(key)
                annotate(line)


def main():
    cl = find_cl()
    if cl is None:
        annotate("diagnostic: cl.exe not found")
        return 0
    annotate(f"diagnostic: using {cl}")
    seen = set()
    failures = 0
    objs = {}
    with tempfile.TemporaryDirectory() as tmp:
        for source in SOURCES:
            obj = os.path.join(tmp, source.replace("/", "_") + ".obj")
            objs[source] = obj
            result = subprocess.run(
                [cl, *FLAGS, *include_args(cl), source, "/Fo" + obj],
                capture_output=True,
                text=True,
                errors="replace",
            )
            output = (result.stdout or "") + (result.stderr or "")
            if result.returncode != 0:
                failures += 1
                annotate(f"diagnostic: compile failed: {source}")
            surface(output, seen)
        annotate(
            f"diagnostic: {failures} of {len(SOURCES)} translation units failed"
        )
        link = os.path.join(os.path.dirname(cl), "link.exe")
        link_failures = 0
        for main_source, (extra, libs) in LINKS.items():
            exe = os.path.join(
                tmp, main_source.replace("/", "_") + ".exe"
            )
            cmd = [
                link,
                "/nologo",
                "/OUT:" + exe,
                objs[main_source],
                *[objs[s] for s in extra],
                "advapi32.lib",
                "bcrypt.lib",
                *libs,
                *lib_args(cl),
            ]
            result = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace"
            )
            output = (result.stdout or "") + (result.stderr or "")
            if result.returncode != 0:
                link_failures += 1
                annotate(f"diagnostic: link failed: {main_source}")
            surface(output, seen)
        annotate(
            f"diagnostic: {link_failures} of {len(LINKS)} links failed"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Temporary diagnostic: compile and link every CMake target with the real
cl.exe/link.exe and surface the output as GitHub Actions annotations.

The Muse GitHub app cannot read Actions job logs (403), so a failing
windows-latest build is otherwise blind. This runs at CMake configure
time, always exits 0, and is removed once the MSVC build is green again.

The translation-unit list is derived from CMakeLists.txt at run time and
every path is verified to exist, so a stale hand-maintained list cannot
invent failures. Each compiler/linker error line is emitted as its own
::error:: annotation (multiline annotations are truncated in the public
Actions view), capped per file so one broken header cannot flood the run.
"""

import glob
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Sources CMakeLists.txt names but the Windows build does not compile:
# the decoder needs zlib (REB_BUILD_DECODER is OFF on WIN32) and the
# console I/O implementation is POSIX-only (NOT WIN32 in CMakeLists.txt).
EXCLUDED_PREFIXES = ("src/analysis/decoder", "apps/reb-decoder/")
EXCLUDED = {
    "browser/integration/brave/overlay/components/"
    "reverse_engineering_browser/common/native_console_io.cc",
}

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

MAX_ANNOTATIONS_PER_FILE = 8
MAX_ANNOTATIONS_TOTAL = 80
ERROR_RE = re.compile(r"(error|warning) (C|LNK)\d+|fatal error")


def cmake_sources():
    """Every .cpp/.cc the Windows CMake build compiles, from CMakeLists.txt."""
    with open(os.path.join(ROOT, "CMakeLists.txt"), encoding="utf-8") as handle:
        text = handle.read()
    text = re.sub(r"#[^\n]*", "", text)
    sources = []
    for path in re.findall(r"[A-Za-z0-9_./-]+\.(?:cpp|cc)\b", text):
        # Skip template fragments like /main.cpp from apps/${app}/main.cpp;
        # the foreach expansions below add the real paths.
        if path.startswith("/") or "$" in path:
            continue
        if path not in sources:
            sources.append(path)
    for apps in re.findall(r"foreach\(app ([^)]*)\)", text):
        for app in apps.split():
            sources.append(f"apps/{app}/main.cpp")
    test_names = []
    match = re.search(r"set\(reb_tests([^)]*)\)", text)
    if match:
        test_names += match.group(1).split()
    for tests in re.findall(r"foreach\(test ([^)]*)\)", text):
        test_names += [name for name in tests.split() if name != "${reb_tests}"]
    for name in test_names:
        sources.append(f"tests/{name}.cpp")
    kept = []
    for path in sources:
        if path in EXCLUDED or path.startswith(EXCLUDED_PREFIXES):
            continue
        if path not in kept:
            kept.append(path)
    return kept


def link_plan(sources):
    """Executable main TU -> (extra TUs, extra libs), mirroring CMakeLists."""
    core = [
        s
        for s in sources
        if s.startswith(("src/capture/", "src/evidence/", "src/transport/"))
    ]
    recording = [s for s in sources if s.startswith("src/recording/")]
    plan = {}
    for source in sources:
        if not source.startswith(("apps/", "services/", "tests/")):
            continue
        if source in (
            "services/recorder/main.cpp",
            "apps/reb-recording-verify/main.cpp",
        ) or source.startswith("tests/recording_"):
            plan[source] = (recording + core, ["synchronization.lib"])
        else:
            plan[source] = (core, [])
    return plan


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
    _, version = sdk_dirs()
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
            args.append("/LIBPATH:" + os.path.join(kits, "Lib", ver, part, "x64"))
    return args


class Annotator:
    def __init__(self):
        self.total = 0

    def annotate(self, line):
        escaped = line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::error::{escaped[:900]}", flush=True)
        self.total += 1

    def surface(self, source, output):
        emitted = 0
        for line in output.splitlines():
            line = line.strip()
            if not line or not ERROR_RE.search(line):
                continue
            if emitted >= MAX_ANNOTATIONS_PER_FILE:
                break
            if self.total >= MAX_ANNOTATIONS_TOTAL:
                return
            self.annotate(f"diagnostic [{source}]: {line}")
            emitted += 1
        if emitted == 0 and output.strip():
            tail = [line.strip() for line in output.splitlines() if line.strip()]
            for line in tail[-3:]:
                if self.total < MAX_ANNOTATIONS_TOTAL:
                    self.annotate(f"diagnostic [{source}]: {line}")


def main():
    os.chdir(ROOT)
    out = Annotator()
    sources = cmake_sources()
    missing = [s for s in sources if not os.path.isfile(s)]
    for source in missing:
        out.annotate(f"diagnostic: CMakeLists.txt names a missing file: {source}")
    sources = [s for s in sources if s not in missing]
    cl = find_cl()
    if cl is None:
        out.annotate("diagnostic: cl.exe not found")
        return 0
    out.annotate(
        f"diagnostic: {len(sources)} translation units from CMakeLists.txt, "
        f"{len(missing)} missing, using {cl}"
    )
    failures = []
    objs = {}
    with tempfile.TemporaryDirectory() as tmp:
        for source in sources:
            obj = os.path.join(tmp, source.replace("/", "_") + ".obj")
            objs[source] = obj
            result = subprocess.run(
                [cl, *FLAGS, *include_args(cl), source, "/Fo" + obj],
                capture_output=True,
                text=True,
                errors="replace",
            )
            if result.returncode != 0:
                failures.append(source)
                out.annotate(f"diagnostic: compile failed: {source}")
                out.surface(source, (result.stdout or "") + (result.stderr or ""))
        out.annotate(
            f"diagnostic: {len(failures)} of {len(sources)} translation "
            "units failed to compile"
        )
        plan = link_plan(sources)
        link = os.path.join(os.path.dirname(cl), "link.exe")
        link_failures = 0
        skipped = 0
        for main_source, (extra, libs) in plan.items():
            needed = [main_source, *extra]
            if any(s in failures for s in needed):
                skipped += 1
                continue
            exe = os.path.join(tmp, main_source.replace("/", "_") + ".exe")
            cmd = [
                link,
                "/nologo",
                "/OUT:" + exe,
                *[objs[s] for s in needed],
                "advapi32.lib",
                "bcrypt.lib",
                *libs,
                *lib_args(cl),
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
            if result.returncode != 0:
                link_failures += 1
                out.annotate(f"diagnostic: link failed: {main_source}")
                out.surface(main_source, (result.stdout or "") + (result.stderr or ""))
        out.annotate(
            f"diagnostic: {link_failures} links failed, {skipped} skipped "
            f"(missing objects), {len(plan)} executables total"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

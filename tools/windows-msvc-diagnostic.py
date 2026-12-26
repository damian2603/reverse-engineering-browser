#!/usr/bin/env python3
"""Temporary diagnostic: compile and link every CMake target with the real
cl.exe/link.exe, then run a nested CMake/MSBuild build exactly like the
workflow build step, surfacing all output as GitHub Actions annotations.

The Muse GitHub app cannot read Actions job logs (403), so a failing
windows-latest build is otherwise blind. This runs at CMake configure
time, always exits 0, and is removed once the MSVC build step is green
again (not merely once the compile phase passes: the C4611/C4244 fix
passed compilation here and the real build still failed).

The translation-unit list is derived from CMakeLists.txt at run time and
every path is verified to exist, so a stale hand-maintained list cannot
invent failures. Each compiler/linker/MSBuild error line is emitted as
its own ::error:: annotation (multiline annotations are truncated in
the public Actions view), capped per file so one broken header cannot
flood the run. The nested configure passes REB_MSVC_DIAGNOSTIC=OFF so
it cannot recurse into this script.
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

# GitHub keeps only the first 10 annotations of each type per step, so
# summaries go out as ::notice:: and ::error:: is reserved for failures,
# budgeted below the cap so failure output is never crowded out by
# passed items or phase summaries (that hid the ctest failures in run
# 52007255956: 11 annotations, tests 5-15 invisible).
MAX_ANNOTATIONS_PER_FILE = 2
MAX_ERROR_ANNOTATIONS = 9
ERROR_RE = re.compile(
    r"(error|warning) (C|LNK|MSB)\d+|fatal error|CMake Error|error MSB"
)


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
        self.errors = 0

    def _emit(self, kind, line):
        escaped = line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::{kind}::{escaped[:900]}", flush=True)

    def annotate(self, line):
        """A failure line; budgeted under GitHub's per-step cap."""
        if self.errors >= MAX_ERROR_ANNOTATIONS:
            print(f"diagnostic (over annotation budget): {line}", flush=True)
            return
        self._emit("error", line)
        self.errors += 1

    def summary(self, line):
        """One per phase; ::notice:: has its own cap, separate from errors."""
        self._emit("notice", line)

    def surface(self, source, output, cap=MAX_ANNOTATIONS_PER_FILE):
        emitted = 0
        for line in output.splitlines():
            line = line.strip()
            if not line or not ERROR_RE.search(line):
                continue
            if emitted >= cap:
                break
            self.annotate(f"diagnostic [{source}]: {line}")
            emitted += 1
        if emitted == 0 and output.strip():
            tail = [line.strip() for line in output.splitlines() if line.strip()]
            for line in tail[-1:]:
                self.annotate(f"diagnostic [{source}]: {line}")


def nested_build(out, cmake):
    """Reproduce the workflow build step and annotate its error lines.

    The direct cl.exe/link.exe phase above can pass while the real
    CMake/MSBuild build still fails (different flags, project-level
    errors, link inputs the plan does not mirror), so run the exact
    configure/build commands the workflow runs, in a throwaway tree.
    """
    if not cmake:
        out.annotate("diagnostic: nested build skipped, no cmake path passed")
        return
    with tempfile.TemporaryDirectory() as tmp:
        build_dir = os.path.join(tmp, "build-diagnostic")
        configure = subprocess.run(
            [
                cmake,
                "-S",
                ROOT,
                "-B",
                build_dir,
                "-A",
                "x64",
                "-DREB_MSVC_DIAGNOSTIC=OFF",
            ],
            capture_output=True,
            text=True,
            errors="replace",
        )
        out.summary(f"diagnostic: nested configure exit {configure.returncode}")
        if configure.returncode != 0:
            out.surface(
                "nested-configure",
                (configure.stdout or "") + (configure.stderr or ""),
                cap=4,
            )
            return
        build = subprocess.run(
            [cmake, "--build", build_dir, "--config", "Release", "--parallel"],
            capture_output=True,
            text=True,
            errors="replace",
        )
        out.summary(f"diagnostic: nested build exit {build.returncode}")
        if build.returncode != 0:
            out.surface(
                "nested-build",
                (build.stdout or "") + (build.stderr or ""),
                cap=4,
            )
            return
        nested_tests(out, cmake, build_dir)


def nested_tests(out, cmake, build_dir):
    """Run ctest and the e2e smoke in the nested tree, annotating failures.

    The workflow ctest step prints --output-on-failure to the job log
    only, which this automation cannot read, so reproduce it here and
    surface per-test results plus the failing tests' own output lines.
    """
    ctest = os.path.join(os.path.dirname(cmake), "ctest.exe")
    if not os.path.isfile(ctest):
        ctest = "ctest"
    result = subprocess.run(
        [ctest, "--test-dir", build_dir, "-C", "Release",
         "--output-on-failure"],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=900,
    )
    output = (result.stdout or "") + (result.stderr or "")
    passed, failed = [], []
    for line in output.splitlines():
        match = re.search(r"Test\s+#\d+:\s+(\S+).*\b(Passed|Failed|Timeout)\b", line)
        if match:
            (passed if match.group(2) == "Passed" else failed).append(match.group(1))
    out.summary(
        f"diagnostic: nested ctest exit {result.returncode}, "
        f"{len(passed)} passed, {len(failed)} failed"
        + (f": {', '.join(failed)}" if failed else "")
    )
    if result.returncode != 0:
        interesting = re.compile(
            r"assert|fail|error|expected|actual|terminate|abort|exception|"
            r"denied|refused|timeout|not held|mismatch",
            re.IGNORECASE,
        )
        emitted = 0
        for line in output.splitlines():
            line = line.strip()
            if not line or not interesting.search(line):
                continue
            if re.search(r"Test\s+#\d+:", line) or "tests passed" in line:
                continue
            if emitted >= 6:
                break
            out.annotate(f"diagnostic [ctest-output]: {line}")
            emitted += 1
        if emitted == 0:
            tail = [line.strip() for line in output.splitlines() if line.strip()]
            for line in tail[-4:]:
                out.annotate(f"diagnostic [ctest-output]: {line}")
    e2e = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tests", "windows_e2e.py"),
         os.path.join(build_dir, "Release")],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=600,
    )
    out.summary(f"diagnostic: nested e2e exit {e2e.returncode}")
    if e2e.returncode != 0:
        tail = [line.strip() for line in
                ((e2e.stdout or "") + (e2e.stderr or "")).splitlines()
                if line.strip()]
        for line in tail[-4:]:
            out.annotate(f"diagnostic [e2e-output]: {line}")


def main():
    os.chdir(ROOT)
    out = Annotator()
    sources = cmake_sources()
    missing = [s for s in sources if not os.path.isfile(s)]
    for source in missing:
        out.annotate(f"diagnostic: CMakeLists.txt names a missing file: {source}")
    sources = [s for s in sources if s not in missing]
    cmake = sys.argv[1] if len(sys.argv) > 1 else None
    cl = find_cl()
    if cl is None:
        out.annotate("diagnostic: cl.exe not found")
        nested_build(out, cmake)
        return 0
    out.summary(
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
        out.summary(
            f"diagnostic: {len(failures)} of {len(sources)} translation "
            "units failed to compile"
            + (f": {', '.join(failures)}" if failures else "")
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
        out.summary(
            f"diagnostic: {link_failures} links failed, {skipped} skipped "
            f"(missing objects), {len(plan)} executables total"
        )
    nested_build(out, cmake)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Assemble the Windows release ZIP: Brave component build + services + backend.

Layout inside the archive (single top-level directory):

    reb-windows-<version>/
      brave/                  Brave component build (brave.exe + DLLs + data)
      bin/                    reb-event-broker.exe, reb-artifact-receiver.exe,
                              reb-recorder.exe, reb-recording-verify.exe,
                              reb-console.exe,
                              reb-decoder.exe, reb-windows-host.exe,
                              origin-trace-backend.exe, origin-trace-vm.exe
      launcher/               run_live_session.py
      research-ui/            Origin Trace UI assets the backend serves
                              (index.html + .css/.js); without them the
                              WebView2 window shows the backend's JSON
                              404 "Not found" instead of the UI
      licenses/               zlib-LICENSE.txt (decoder links zlib statically),
                              webview2-LICENSE.txt + webview2-NOTICE.txt
                              (host links the WebView2 loader statically)
      README-WINDOWS.md       generated run instructions
      MANIFEST.json           provenance: version, commit, per-file SHA-256

Fail-closed: a missing brave.exe, service (the decoder included: the
launcher refuses to start without it), zlib or WebView2 license, backend,
launcher or research-ui/index.html refuses the package instead of
shipping a silently incomplete ZIP (0.1.1 shipped without the UI assets:
the backend fell back to its compile-time CARGO_MANIFEST_DIR path, which
does not exist on the user's PC, and the Origin Trace window showed
{"error": "Not found", "code": "unspecified"}). A zlib DLL or WebView2Loader.dll in the services directory also
refuses it: the decoder and the host link those statically, so a DLL
there means a build shape this package does not carry. The WebView2
runtime itself is not packaged: the host uses the evergreen runtime, or
a fixed-version one via --runtime-dir (apps/windows-host/README.md,
docs/development/windows-webview2-runtime-decision.md). The manifest
declares that (`webview2_runtime`: evergreen, not bundled, version
floor), a stray msedgewebview2.exe beside the services refuses the
package, and --verify refuses an archive that carries one while its
manifest says the runtime is not bundled. Debug/link artifacts
(*.pdb, *.lib, *.exp, *.obj, *.ilk) never enter the archive. The ZIP is
deterministic: sorted entries, fixed timestamps.

Verify an existing package against its manifest:

    python scripts/windows/package_zip.py --verify reb-windows-0.1.0.zip
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

SERVICES = (
    "reb-event-broker.exe",
    "reb-artifact-receiver.exe",
    "reb-recorder.exe",
    "reb-recording-verify.exe",
    "reb-console.exe",
    "reb-decoder.exe",
    "reb-windows-host.exe",
)
# Written beside reb-decoder.exe by the CMake build (fetched-zlib route);
# a bring-your-own-zlib build must copy its zlib license to this name.
ZLIB_LICENSE_NAME = "zlib-LICENSE.txt"
# Names a shared zlib would ship under. None may sit beside the decoder:
# it links zlib statically and the ZIP carries no zlib DLL.
ZLIB_DLL_NAMES = ("zlib.dll", "zlib1.dll", "z.dll", "libz.dll")
# Written beside reb-windows-host.exe by the CMake build (fetched-SDK
# route); both must ship, the BSD license and Microsoft's notice.
WEBVIEW2_LICENSE_NAMES = ("webview2-LICENSE.txt", "webview2-NOTICE.txt")
# The host links WebView2LoaderStatic.lib; a loader DLL beside it means
# a shared-loader build this package does not carry.
WEBVIEW2_DLL_NAME = "WebView2Loader.dll"
# The fixed-version runtime executable. It never ships in this package
# (evergreen default); beside the services it means someone staged a
# fixed runtime the manifest would not declare.
WEBVIEW2_RUNTIME_EXE = "msedgewebview2.exe"
# Oldest runtime the host shell accepts (apps/windows-host/main.cpp).
WEBVIEW2_MINIMUM_VERSION = "120.0.0.0"
BACKEND_NAME = "origin-trace-backend.exe"
VM_ANALYZER_NAME = "origin-trace-vm.exe"
EXCLUDED_SUFFIXES = {".pdb", ".lib", ".exp", ".obj", ".ilk", ".iobj", ".ipdb"}
FIXED_DATE = (2026, 1, 1, 0, 0, 0)
MANIFEST_NAME = "MANIFEST.json"
README_NAME = "README-WINDOWS.md"


class PackageError(RuntimeError):
    pass


@dataclass(frozen=True)
class Entry:
    arcname: str
    source: Path | None  # None for generated content
    content: bytes | None = None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Runtime payload of a Brave out dir. The out dir also holds the whole
# build tree (obj/, gen/, toolchain files: >100k files in the first
# Azure component package, 2026-12-28); only these top-level files and
# data directories ship. Same allowlist as azure_bootstrap Invoke-Package.
BRAVE_RUNTIME_SUFFIXES = {
    ".exe", ".dll", ".pak", ".dat", ".bin", ".json", ".manifest",
}
# brave.exe carries an SxS dependentAssembly named after the Brave
# version (e.g. 157.1.99.0); the build writes the matching private
# assembly manifest beside it as <version>.manifest
# (chrome/app/version_assembly). Without that one file Windows refuses
# to start brave.exe at all (WinError 14001, SideBySide event naming
# the version), which is exactly how the 0.1.1 ZIP shipped broken:
# the suffix allowlist above originally had no .manifest.
VERSION_ASSEMBLY_MANIFEST_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+\.manifest$")
BRAVE_RUNTIME_DIRS = (
    "locales", "swiftshader", "angledata", "MEIPreload",
    "PrivacySandboxAttestationsPreloaded", "segmentation_platform",
    "hyphen-data", "ZxcvbnData", "FirstPartySetsPreloaded",
    "WidevineCdm", "on_device_model",
)


def brave_entries(brave_dir: Path, root: str) -> list[Entry]:
    if not (brave_dir / "brave.exe").is_file():
        raise PackageError(f"brave.exe not found in {brave_dir}")
    if not (brave_dir / "chrome.dll").is_file():
        raise PackageError(f"chrome.dll not found in {brave_dir}")
    if not (brave_dir / "resources.pak").is_file():
        raise PackageError(f"resources.pak not found in {brave_dir}")
    manifests = [
        path for path in brave_dir.iterdir()
        if path.is_file() and VERSION_ASSEMBLY_MANIFEST_RE.match(path.name)
    ]
    if len(manifests) != 1:
        raise PackageError(
            "expected exactly one version assembly manifest "
            f"(<version>.manifest) beside brave.exe in {brave_dir}, "
            f"found {len(manifests)}: without it brave.exe fails to "
            "start with WinError 14001 (missing SxS dependentAssembly)"
        )
    entries = []
    for path in sorted(brave_dir.iterdir()):
        if path.is_file() and path.suffix.lower() in BRAVE_RUNTIME_SUFFIXES:
            entries.append(Entry(f"{root}/brave/{path.name}", path))
    for name in BRAVE_RUNTIME_DIRS:
        directory = brave_dir / name
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or path.suffix.lower() in EXCLUDED_SUFFIXES:
                continue
            relative = path.relative_to(brave_dir).as_posix()
            entries.append(Entry(f"{root}/brave/{relative}", path))
    return entries


# Top-level assets the backend serves from its ui_root (app.rs
# UI_ASSETS). The two agent_runtime_*.js bundles are build products
# (scripts/build-research-app.sh) loaded only when the agent dock is
# turned on; they ship when present beside the sources, and their
# absence does not refuse the package.
UI_ASSET_SUFFIXES = {".html", ".css", ".js"}


def research_ui_entries(ui_dir: Path, root: str) -> list[Entry]:
    if not (ui_dir / "index.html").is_file():
        raise PackageError(
            f"research-ui index.html missing: {ui_dir / 'index.html'} "
            "(the backend serves the Origin Trace UI from these assets; "
            "without them its window shows a JSON 404 Not found)"
        )
    return [
        Entry(f"{root}/research-ui/{path.name}", path)
        for path in sorted(ui_dir.iterdir())
        if path.is_file() and path.suffix.lower() in UI_ASSET_SUFFIXES
    ]


def plan_entries(
    brave_dir: Path,
    services_dir: Path,
    backend: Path,
    launcher: Path,
    version: str,
    vm_analyzer: Path | None = None,
    research_ui: Path | None = None,
) -> list[Entry]:
    root = f"reb-windows-{version}"
    entries = brave_entries(brave_dir, root)
    for name in SERVICES:
        source = services_dir / name
        if not source.is_file():
            raise PackageError(f"required service missing: {source}")
        entries.append(Entry(f"{root}/bin/{name}", source))
    for name in ZLIB_DLL_NAMES:
        if (services_dir / name).is_file():
            raise PackageError(
                f"unexpected zlib DLL beside the services: {services_dir / name} "
                "(reb-decoder links zlib statically; a shared-zlib build "
                "is not a packageable shape)"
            )
    license_source = services_dir / ZLIB_LICENSE_NAME
    if not license_source.is_file():
        raise PackageError(
            f"zlib license missing: {license_source} "
            "(the CMake fetched-zlib build writes it beside reb-decoder.exe)"
        )
    entries.append(Entry(f"{root}/licenses/{ZLIB_LICENSE_NAME}", license_source))
    if (services_dir / WEBVIEW2_DLL_NAME).is_file():
        raise PackageError(
            f"unexpected WebView2 loader DLL beside the services: "
            f"{services_dir / WEBVIEW2_DLL_NAME} "
            "(reb-windows-host links the loader statically; a shared "
            "loader is not a packageable shape)"
        )
    if (services_dir / WEBVIEW2_RUNTIME_EXE).is_file():
        raise PackageError(
            f"unexpected fixed WebView2 runtime beside the services: "
            f"{services_dir / WEBVIEW2_RUNTIME_EXE} "
            "(the package carries no runtime; the host uses the "
            "evergreen runtime or an operator-supplied --runtime-dir)"
        )
    for name in WEBVIEW2_LICENSE_NAMES:
        source = services_dir / name
        if not source.is_file():
            raise PackageError(
                f"WebView2 license missing: {source} "
                "(the CMake fetched-SDK build writes it beside "
                "reb-windows-host.exe)"
            )
        entries.append(Entry(f"{root}/licenses/{name}", source))
    if not backend.is_file():
        raise PackageError(f"backend missing: {backend}")
    entries.append(Entry(f"{root}/bin/{BACKEND_NAME}", backend))
    # The launcher requires the analyzer beside the backend; a package
    # without it would refuse to start, so refuse to build it instead.
    analyzer = vm_analyzer or backend.parent / VM_ANALYZER_NAME
    if not analyzer.is_file():
        raise PackageError(f"VM analyzer missing: {analyzer}")
    entries.append(Entry(f"{root}/bin/{VM_ANALYZER_NAME}", analyzer))
    if not launcher.is_file():
        raise PackageError(f"launcher missing: {launcher}")
    entries.append(Entry(f"{root}/launcher/run_live_session.py", launcher))
    ui_dir = research_ui or (
        Path(__file__).resolve().parents[2] / "apps" / "research-ui")
    entries += research_ui_entries(ui_dir, root)
    entries.append(
        Entry(f"{root}/{README_NAME}", None, readme_text(version).encode())
    )
    return sorted(entries, key=lambda entry: entry.arcname)


def readme_text(version: str) -> str:
    return f"""# Reverse Engineering Browser — Windows {version}

Unsigned preview build. Windows SmartScreen will warn on first run;
only run packages whose MANIFEST.json SHA-256 entries you have verified:

    python scripts\\windows\\package_zip.py --verify reb-windows-{version}.zip

## Run a capture session

Requires Python 3.11+ on PATH. From the extracted directory:

    python launcher\\run_live_session.py --help

Point the launcher at the packaged binaries: services and backend live in
`bin\\`, Brave in `brave\\brave.exe`. Pass `--webview-host` to open the
Origin Trace UI in its WebView2 window (closing the window ends the
session). That window needs the Microsoft Edge WebView2 Runtime,
version 120 or newer: it is installed with Windows 11 and eligible
Windows 10 devices and updates itself, and this package deliberately
carries no copy of it. If the shell refuses with "no usable WebView2
runtime", install it from
https://developer.microsoft.com/microsoft-edge/webview2/consumer/
(the Evergreen Standalone Installer there works offline), or point
the launcher at a fixed-version runtime folder you supply yourself:
`--webview-host --webview-runtime-dir <folder>`. Session data is
created in a fresh user-only directory; the
launcher refuses to reuse an existing one.

## Contents

- `brave/` — instrumented Brave component build (overlay probes included)
- `bin/` — event broker, artifact receiver, recorder, native console,
  decoder, WebView2 host shell, Origin Trace backend and
  VM analyzer
- `licenses/` — the zlib license (decoder links zlib statically) and the
  WebView2 license/notice (host links the loader statically)
- `launcher/` — live-session launcher
- `research-ui/` — Origin Trace UI assets served by the backend
- `MANIFEST.json` — provenance and per-file SHA-256
"""


def manifest_for(entries: list[Entry], version: str, commit: str) -> dict:
    files = {}
    for entry in entries:
        if entry.content is not None:
            files[entry.arcname] = {
                "sha256": sha256_bytes(entry.content),
                "size": len(entry.content),
            }
        else:
            assert entry.source is not None
            files[entry.arcname] = {
                "sha256": sha256_file(entry.source),
                "size": entry.source.stat().st_size,
            }
    return {
        "format": "reb-windows-package-v1",
        "version": version,
        "commit": commit,
        "signed": False,
        "webview2_runtime": {
            "mode": "evergreen",
            "bundled": False,
            "minimum_version": WEBVIEW2_MINIMUM_VERSION,
        },
        "files": files,
    }


def build_package(
    brave_dir: Path,
    services_dir: Path,
    backend: Path,
    launcher: Path,
    version: str,
    commit: str,
    output: Path,
    vm_analyzer: Path | None = None,
    research_ui: Path | None = None,
) -> dict:
    entries = plan_entries(
        brave_dir, services_dir, backend, launcher, version, vm_analyzer,
        research_ui)
    manifest = manifest_for(entries, version, commit)
    root = f"reb-windows-{version}"
    manifest_entry = Entry(
        f"{root}/{MANIFEST_NAME}",
        None,
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(),
    )
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for entry in [*entries, manifest_entry]:
            info = zipfile.ZipInfo(entry.arcname, date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            data = entry.content if entry.content is not None else None
            if data is None:
                assert entry.source is not None
                data = entry.source.read_bytes()
            archive.writestr(info, data)
    return manifest


def verify_package(package: Path) -> list[str]:
    """Return a list of problems; empty means the package matches its manifest."""
    problems: list[str] = []
    with zipfile.ZipFile(package) as archive:
        names = archive.namelist()
        manifests = [n for n in names if n.endswith("/" + MANIFEST_NAME)]
        if len(manifests) != 1:
            return [f"expected exactly one {MANIFEST_NAME}, found {len(manifests)}"]
        manifest = json.loads(archive.read(manifests[0]))
        listed = manifest.get("files", {})
        for arcname, record in listed.items():
            if arcname not in names:
                problems.append(f"missing: {arcname}")
                continue
            data = archive.read(arcname)
            if len(data) != record["size"]:
                problems.append(f"size mismatch: {arcname}")
            elif sha256_bytes(data) != record["sha256"]:
                problems.append(f"sha256 mismatch: {arcname}")
        for name in names:
            if name != manifests[0] and name not in listed:
                problems.append(f"unlisted file: {name}")
        if not any(name.endswith("/research-ui/index.html") for name in names):
            problems.append(
                "missing research-ui/index.html: the Origin Trace window "
                "would show the backend's JSON 404 Not found"
            )
        if not any(
            VERSION_ASSEMBLY_MANIFEST_RE.match(name.rsplit("/", 1)[-1])
            and "/brave/" in name
            for name in names
        ):
            problems.append(
                "missing version assembly manifest "
                "(brave/<version>.manifest): brave.exe would fail to "
                "start with WinError 14001"
            )
        runtime = manifest.get("webview2_runtime") or {}
        if runtime.get("bundled") is False:
            for name in names:
                if name.rsplit("/", 1)[-1].lower() == WEBVIEW2_RUNTIME_EXE:
                    problems.append(
                        f"fixed WebView2 runtime in package but manifest "
                        f"says not bundled: {name}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, help="verify a package ZIP")
    parser.add_argument("--brave-dir", type=Path)
    parser.add_argument("--services-dir", type=Path)
    parser.add_argument("--backend", type=Path)
    parser.add_argument(
        "--vm-analyzer", type=Path,
        help="origin-trace-vm.exe (default: beside --backend)")
    default_launcher = Path(__file__).with_name("run_live_session.py")
    parser.add_argument("--launcher", type=Path, default=default_launcher)
    parser.add_argument(
        "--research-ui", type=Path,
        help="research-ui assets directory "
             "(default: apps/research-ui in this repo)")
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--commit", default="unknown")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.verify is not None:
            problems = verify_package(args.verify)
            for problem in problems:
                print(problem, file=sys.stderr)
            status = "OK" if not problems else f"{len(problems)} problem(s)"
            print("verify: " + status)
            return 0 if not problems else 1
        missing = [
            flag
            for flag, value in (
                ("--brave-dir", args.brave_dir),
                ("--services-dir", args.services_dir),
                ("--backend", args.backend),
            )
            if value is None
        ]
        if missing:
            parser.error("required: " + ", ".join(missing))
        output = args.output or Path(f"reb-windows-{args.version}.zip")
        manifest = build_package(
            args.brave_dir,
            args.services_dir,
            args.backend,
            args.launcher,
            args.version,
            args.commit,
            output,
            args.vm_analyzer,
            args.research_ui,
        )
    except PackageError as error:
        print(f"package refused: {error}", file=sys.stderr)
        return 1
    print(
        f"{output}: {len(manifest['files'])} files, "
        f"sha256 {sha256_file(output)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

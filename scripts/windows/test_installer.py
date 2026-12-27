#!/usr/bin/env python3
"""Compile-check the Inno Setup installer against a dummy payload.

Windows only; skips cleanly elsewhere or when ISCC.exe is absent
(CI installs Inno Setup first). Proves reb.iss compiles and produces
a setup executable; it does not prove install/uninstall behaviour,
which needs the real package acceptance run.
"""
from __future__ import annotations
import shutil, subprocess, sys, tempfile
from pathlib import Path

def find_iscc() -> str | None:
    found = shutil.which("ISCC.exe") or shutil.which("iscc")
    if found:
        return found
    for base in (Path(r"C:\Program Files (x86)\Inno Setup 6"),
                 Path(r"C:\Program Files\Inno Setup 6")):
        candidate = base / "ISCC.exe"
        if candidate.is_file():
            return str(candidate)
    return None

def main() -> int:
    if sys.platform != "win32":
        print("test_installer: skipped (not Windows)"); return 0
    iscc = find_iscc()
    if not iscc:
        print("test_installer: skipped (ISCC.exe not found)"); return 0
    script = Path(__file__).parent / "installer" / "reb.iss"
    with tempfile.TemporaryDirectory() as tmp:
        payload = Path(tmp) / "payload"
        for sub in ("brave", "bin", "launcher"):
            (payload / sub).mkdir(parents=True)
        (payload / "MANIFEST.json").write_text('{"format":"reb-windows-package-v1"}')
        (payload / "README-WINDOWS.md").write_text("# dummy\n")
        (payload / "brave" / "brave.exe").write_bytes(b"MZ dummy")
        (payload / "bin" / "reb-windows-host.exe").write_bytes(b"MZ dummy")
        (payload / "launcher" / "run_live_session.py").write_text("# dummy\n")
        result = subprocess.run(
            [iscc, f"/DPayloadDir={payload}", "/DAppVersion=0.0.0-test",
             f"/O{tmp}", str(script)],
            capture_output=True, text=True, timeout=300, check=False)
        print(result.stdout[-2000:]); print(result.stderr[-2000:], file=sys.stderr)
        setup = Path(tmp) / "reb-windows-0.0.0-test-setup.exe"
        if result.returncode != 0 or not setup.is_file():
            print("FAIL installer compile"); return 1
        print(f"ok   installer compiled: {setup.name} {setup.stat().st_size} bytes")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

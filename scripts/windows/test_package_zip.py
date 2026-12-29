#!/usr/bin/env python3
"""Pure-logic tests for package_zip.py (run anywhere, no Windows needed)."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

import package_zip


def make_tree(base: Path) -> dict[str, Path]:
    brave = base / "brave"
    (brave / "locales").mkdir(parents=True)
    (brave / "brave.exe").write_bytes(b"brave")
    (brave / "chrome.dll").write_bytes(b"dll")
    (brave / "brave.exe.pdb").write_bytes(b"symbols")
    (brave / "resources.pak").write_bytes(b"resources")
    (brave / "157.1.99.0.manifest").write_text(
        "<assembly><assemblyIdentity name='157.1.99.0'/></assembly>\n"
    )
    (brave / "locales" / "en-US.pak").write_bytes(b"pak")
    # Build-tree leftovers in an out dir must never ship.
    (brave / "obj" / "chrome").mkdir(parents=True)
    (brave / "obj" / "chrome" / "browser.obj").write_bytes(b"obj")
    (brave / "obj" / "chrome" / "generated.cc").write_bytes(b"cc")
    (brave / "gen").mkdir()
    (brave / "gen" / "mojom.cc").write_bytes(b"cc")
    (brave / "build.ninja").write_text("ninja\n")
    services = base / "services"
    services.mkdir()
    for name in package_zip.SERVICES:
        (services / name).write_bytes(name.encode())
    (services / package_zip.ZLIB_LICENSE_NAME).write_text("zlib license\n")
    for name in package_zip.WEBVIEW2_LICENSE_NAMES:
        (services / name).write_text("webview2 license\n")
    backend = base / "origin-trace-backend.exe"
    backend.write_bytes(b"backend")
    (base / "origin-trace-vm.exe").write_bytes(b"vm analyzer")
    launcher = base / "run_live_session.py"
    launcher.write_text("# launcher\n")
    ui = base / "research-ui"
    ui.mkdir()
    (ui / "index.html").write_text("<html>Origin Trace</html>\n")
    (ui / "app.js").write_text("// ui\n")
    (ui / "notes.md").write_text("not an asset\n")
    return {
        "brave": brave,
        "services": services,
        "backend": backend,
        "launcher": launcher,
        "research_ui": ui,
    }


class PackageZipTest(unittest.TestCase):
    def build(self, base: Path) -> Path:
        tree = make_tree(base)
        output = base / "reb-windows-0.1.0.zip"
        package_zip.build_package(
            tree["brave"],
            tree["services"],
            tree["backend"],
            tree["launcher"],
            "0.1.0",
            "abc1234",
            output,
            research_ui=tree["research_ui"],
        )
        return output

    def test_layout_excludes_debug_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = self.build(Path(tmp))
            with zipfile.ZipFile(output) as archive:
                names = archive.namelist()
            self.assertIn("reb-windows-0.1.0/brave/brave.exe", names)
            # brave.exe's SxS dependentAssembly; without this file
            # Windows refuses to start it (WinError 14001).
            self.assertIn(
                "reb-windows-0.1.0/brave/157.1.99.0.manifest", names
            )
            self.assertIn("reb-windows-0.1.0/brave/locales/en-US.pak", names)
            self.assertNotIn("reb-windows-0.1.0/brave/brave.exe.pdb", names)
            self.assertFalse(
                [n for n in names if "/brave/obj/" in n or "/brave/gen/" in n],
                names,
            )
            self.assertNotIn("reb-windows-0.1.0/brave/build.ninja", names)
            self.assertIn("reb-windows-0.1.0/bin/reb-recorder.exe", names)
            self.assertIn(
                "reb-windows-0.1.0/bin/reb-recording-verify.exe", names
            )
            self.assertIn("reb-windows-0.1.0/bin/reb-decoder.exe", names)
            self.assertIn(
                "reb-windows-0.1.0/licenses/zlib-LICENSE.txt", names
            )
            self.assertIn("reb-windows-0.1.0/bin/reb-windows-host.exe", names)
            self.assertIn(
                "reb-windows-0.1.0/licenses/webview2-LICENSE.txt", names
            )
            self.assertIn(
                "reb-windows-0.1.0/licenses/webview2-NOTICE.txt", names
            )
            self.assertIn("reb-windows-0.1.0/bin/origin-trace-backend.exe", names)
            self.assertIn("reb-windows-0.1.0/bin/origin-trace-vm.exe", names)
            self.assertIn(
                "reb-windows-0.1.0/launcher/run_live_session.py", names
            )
            # The backend serves the UI from these; 0.1.1 shipped
            # without them and the window showed a JSON 404.
            self.assertIn(
                "reb-windows-0.1.0/research-ui/index.html", names)
            self.assertIn("reb-windows-0.1.0/research-ui/app.js", names)
            self.assertNotIn(
                "reb-windows-0.1.0/research-ui/notes.md", names)
            self.assertIn("reb-windows-0.1.0/README-WINDOWS.md", names)
            self.assertIn("reb-windows-0.1.0/MANIFEST.json", names)

    def test_manifest_provenance_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = self.build(Path(tmp))
            with zipfile.ZipFile(output) as archive:
                manifest = json.loads(
                    archive.read("reb-windows-0.1.0/MANIFEST.json")
                )
            self.assertEqual(manifest["commit"], "abc1234")
            self.assertFalse(manifest["signed"])
            self.assertEqual(
                manifest["webview2_runtime"],
                {"mode": "evergreen", "bundled": False,
                 "minimum_version": package_zip.WEBVIEW2_MINIMUM_VERSION})
            record = manifest["files"]["reb-windows-0.1.0/brave/brave.exe"]
            self.assertEqual(record["size"], 5)
            self.assertEqual(record["sha256"], package_zip.sha256_bytes(b"brave"))
            self.assertEqual(package_zip.verify_package(output), [])

    def test_verify_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            output = self.build(base)
            tampered = base / "tampered.zip"
            with zipfile.ZipFile(output) as source, zipfile.ZipFile(
                tampered, "w"
            ) as target:
                for name in source.namelist():
                    data = source.read(name)
                    if name.endswith("brave.exe"):
                        data = b"evil!"
                    target.writestr(name, data)
            problems = package_zip.verify_package(tampered)
            self.assertTrue(any("sha256 mismatch" in p for p in problems))

    def test_missing_service_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["services"] / "reb-recorder.exe").unlink()
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )

    def test_missing_decoder_refused(self) -> None:
        # The launcher refuses to start without the decoder, so a
        # package without it is incomplete, not a smaller variant.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["services"] / "reb-decoder.exe").unlink()
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )

    def test_missing_zlib_license_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["services"] / package_zip.ZLIB_LICENSE_NAME).unlink()
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )

    def test_stray_zlib_dll_refused(self) -> None:
        # A shared-zlib decoder would need its DLL in the ZIP; the
        # package carries none, so that build shape is refused rather
        # than shipped broken.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["services"] / "zlib1.dll").write_bytes(b"dll")
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )

    def test_missing_windows_host_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["services"] / "reb-windows-host.exe").unlink()
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )

    def test_missing_webview2_license_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["services"] / "webview2-NOTICE.txt").unlink()
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )

    def test_stray_webview2_loader_dll_refused(self) -> None:
        # The host links the loader statically; a loader DLL means a
        # build shape the package does not carry.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["services"] / "WebView2Loader.dll").write_bytes(b"dll")
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )

    def test_missing_brave_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["brave"] / "brave.exe").unlink()
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )

    def test_stray_fixed_webview2_runtime_refused(self) -> None:
        # Evergreen default: a fixed runtime staged beside the services
        # would ship undeclared, so the package refuses it by name.
        with tempfile.TemporaryDirectory() as tmp:
            tree = make_tree(Path(tmp))
            (tree["services"] / "msedgewebview2.exe").write_bytes(b"runtime")
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"], tree["services"], tree["backend"],
                    tree["launcher"], "0.1.0")

    def test_verify_refuses_bundled_runtime_manifest_denies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            output = self.build(base)
            smuggled = base / "smuggled.zip"
            with zipfile.ZipFile(output) as source, zipfile.ZipFile(
                smuggled, "w"
            ) as target:
                for name in source.namelist():
                    target.writestr(name, source.read(name))
                target.writestr(
                    "reb-windows-0.1.0/bin/msedgewebview2.exe", b"runtime")
            problems = package_zip.verify_package(smuggled)
            self.assertTrue(
                any("manifest says not bundled" in p for p in problems),
                problems)



class VersionAssemblyManifestTest(unittest.TestCase):
    def test_missing_version_assembly_manifest_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tree = make_tree(base)
            (tree["brave"] / "157.1.99.0.manifest").unlink()
            with self.assertRaises(package_zip.PackageError):
                package_zip.plan_entries(
                    tree["brave"],
                    tree["services"],
                    tree["backend"],
                    tree["launcher"],
                    "0.1.0",
                )


if __name__ == "__main__":
    unittest.main()

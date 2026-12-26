#!/usr/bin/env python3
"""Pure-logic tests for brave_sync.py; no Brave checkout is touched."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import brave_sync


class FakeResult:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class PinTests(unittest.TestCase):
    def test_parse_pin_strips_whitespace(self):
        self.assertEqual(brave_sync.parse_pin(" v1.99.57\n", "brave-core"), "v1.99.57")

    def test_empty_pin_refused(self):
        with self.assertRaises(brave_sync.SyncRefusal):
            brave_sync.parse_pin("  \n", "chromium")

    def test_v8_and_depot_tools_require_full_sha(self):
        with self.assertRaises(brave_sync.SyncRefusal):
            brave_sync.parse_pin("abc123", "v8")
        sha = "a" * 40
        self.assertEqual(brave_sync.parse_pin(sha, "depot_tools"), sha)

    def test_read_pins_from_repository_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, relative in brave_sync.PIN_FILES.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(("b" * 40 if name in ("v8", "depot_tools") else "v1") + "\n")
            pins = brave_sync.read_pins(root)
            self.assertEqual(pins["brave-core"], "v1")
            self.assertEqual(pins["v8"], "b" * 40)


class StackTests(unittest.TestCase):
    def test_stacks_sorted_and_missing_folder_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            integration = Path(directory)
            patches = integration / "patches"
            (patches / "chromium").mkdir(parents=True)
            for name in ("0002-b.patch", "0001-a.patch", "notes.txt"):
                (patches / name).write_text("")
            (patches / "chromium" / "0001-c.patch").write_text("")
            stacks = brave_sync.list_stacks(integration)
            self.assertEqual([p.name for p in stacks["brave-core"]],
                             ["0001-a.patch", "0002-b.patch"])
            self.assertEqual(len(stacks["chromium"]), 1)
            self.assertEqual(stacks["v8"], [])

    def test_remaining_patches_prefix(self):
        stack = [Path(f"{index}.patch") for index in range(3)]
        self.assertEqual(brave_sync.remaining_patches(stack, 1), stack[1:])
        self.assertEqual(brave_sync.remaining_patches(stack, 3), [])
        with self.assertRaises(brave_sync.SyncRefusal):
            brave_sync.remaining_patches(stack, 4)


class AutocrlfTests(unittest.TestCase):
    def test_false_values_pass(self):
        for value in (None, "false", "False", "off", "0"):
            self.assertIsNone(brave_sync.autocrlf_refusal(value))

    def test_true_and_input_refused(self):
        for value in ("true", "input"):
            self.assertIn("core.autocrlf", brave_sync.autocrlf_refusal(value))

    def test_check_autocrlf_explicit_on_windows(self):
        unset = lambda command: FakeResult(returncode=1)
        brave_sync.check_autocrlf(unset, Path("/x"))
        with self.assertRaises(brave_sync.SyncRefusal):
            brave_sync.check_autocrlf(unset, Path("/x"), require_explicit=True)
        explicit = lambda command: FakeResult(stdout="false\n")
        brave_sync.check_autocrlf(explicit, Path("/x"), require_explicit=True)


class EnvSettingTests(unittest.TestCase):
    def test_present_append_and_conflict(self):
        self.assertEqual(
            brave_sync.env_setting_action("lean_sync=true\n", "lean_sync", "true"), "present")
        self.assertEqual(brave_sync.env_setting_action("", "lean_sync", "true"), "append")
        with self.assertRaises(brave_sync.SyncRefusal):
            brave_sync.env_setting_action("lean_sync=false\n", "lean_sync", "true")


class ReceiptTests(unittest.TestCase):
    def test_round_trip_and_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            document = brave_sync.receipt_document({"brave-core": "v1"}, {"brave-core": 34})
            brave_sync.write_json_atomic(path, document)
            self.assertEqual(brave_sync.read_receipt(path), document)
            self.assertIsNone(brave_sync.read_receipt(Path(directory) / "missing.json"))

    def test_malformed_receipt_refused(self):
        for value in ({}, {"version": 2}, {"version": 1, "phase": "bogus"}):
            with self.assertRaises(brave_sync.SyncRefusal):
                brave_sync.validate_receipt(value)

    def test_symlinked_receipt_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.json"
            target.write_text("{}")
            link = Path(directory) / "link.json"
            link.symlink_to(target)
            with self.assertRaises(brave_sync.SyncRefusal):
                brave_sync.read_receipt(link)


class VerifyPinTests(unittest.TestCase):
    def test_matching_and_mismatching_head(self):
        answers = iter(["aaa\n", "aaa\n"])
        runner = lambda command: FakeResult(stdout=next(answers))
        self.assertEqual(brave_sync.verify_pin(runner, Path("/x"), "Brave", "v1"), "aaa")
        answers = iter(["aaa\n", "bbb\n"])
        runner = lambda command: FakeResult(stdout=next(answers))
        with self.assertRaises(brave_sync.SyncRefusal):
            brave_sync.verify_pin(runner, Path("/x"), "Brave", "v1")


class RealRepositoryTests(unittest.TestCase):
    def test_pins_and_stacks_of_this_repository(self):
        repository = Path(__file__).resolve().parent.parent
        pins = brave_sync.read_pins(repository)
        self.assertRegex(pins["brave-core"], r"^v\d+\.\d+\.\d+$")
        stacks = brave_sync.list_stacks(repository / "browser/integration/brave")
        self.assertGreater(len(stacks["brave-core"]), 0)
        self.assertGreater(len(stacks["chromium"]), 0)
        self.assertGreater(len(stacks["v8"]), 0)
        for stack in stacks.values():
            names = [patch.name for patch in stack]
            self.assertEqual(names, sorted(names))


if __name__ == "__main__":
    unittest.main()

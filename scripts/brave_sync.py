#!/usr/bin/env python3
"""Cross-platform Brave sync skeleton: pins, patch stacks, receipts, dry-run.

Draft port of the contracts in scripts/bootstrap-brave.sh and
scripts/sync-browser-integration.sh, so Windows gets the same guards instead
of a second, weaker implementation:

- pins come from browser/config/*.rev and are verified against each
  checkout's HEAD before anything changes;
- every checkout must hold an ordered prefix of its patch stack (the plan
  logic itself stays in tools/brave_patch_contract.py, reused here);
- core.autocrlf must be false in every checkout: patches were authored on
  macOS and CRLF conversion would make git apply see different bytes;
- a mutating sync names its intent in a pending file before the first
  change and records a receipt afterwards, mirroring
  tools/check-integrated-brave-state.py (which remains the owner of the
  guarded integrated-build receipt; this skeleton writes its own only when
  asked to with --receipt);
- dry-run is the default: without --apply nothing is written.

Not yet ported: bootstrap/init (fetch, depot_tools pinning into .env,
lean_sync, init patches, Node/disk checks, pnpm init), the source lock
(tools/brave_patch_contract.py lock is fcntl-based, POSIX-only), and the
guarded-sync state machine. Those stay with the shell scripts until the
Windows build host exists.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
PIN_FILES = {
    "brave-core": "browser/config/brave-core.rev",
    "chromium": "browser/config/chromium.rev",
    "v8": "browser/config/v8.rev",
    "depot_tools": "browser/config/depot_tools.rev",
}
STACK_FOLDERS = {"brave-core": "", "chromium": "chromium", "v8": "v8"}
RECEIPT_VERSION = 1
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")


class SyncRefusal(ValueError):
    """A guard refused the sync before anything changed."""


# --- Pure logic (unit-tested) ------------------------------------------------

def parse_pin(text, name):
    pin = "".join(text.split())
    if not pin:
        raise SyncRefusal(f"Pin file for {name} is empty")
    if name in ("v8", "depot_tools") and not FULL_SHA.match(pin):
        raise SyncRefusal(f"{name} pin must name a full commit, got {pin!r}")
    return pin


def read_pins(repository):
    return {name: parse_pin((repository / relative).read_text(), name)
            for name, relative in PIN_FILES.items()}


def list_patch_stack(patches_directory, owner):
    folder = patches_directory / STACK_FOLDERS[owner]
    if not folder.is_dir():
        return []
    return sorted(folder.glob("*.patch"))


def list_stacks(integration_directory):
    patches = integration_directory / "patches"
    return {owner: list_patch_stack(patches, owner) for owner in STACK_FOLDERS}


def autocrlf_refusal(value):
    """None when git will not rewrite line endings, else the refusal reason.

    Unset is the git default (false on Linux/macOS) but on Windows installers
    commonly set core.autocrlf=true globally, so an explicit false is
    required there; the caller decides by passing require_explicit.
    """
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized in ("false", "no", "off", "0"):
        return None
    return (f"core.autocrlf={value!r} would rewrite patch bytes; "
            "set it to false in this checkout first")


def remaining_patches(stack, applied):
    if not 0 <= applied <= len(stack):
        raise SyncRefusal(f"Applied prefix {applied} is outside a stack of {len(stack)}")
    return stack[applied:]


def env_setting_action(existing_text, key, value):
    """Mirror require_env_setting: 'present', 'append', or refusal."""
    for line in existing_text.splitlines():
        if line.startswith(f"{key}="):
            if line == f"{key}={value}":
                return "present"
            raise SyncRefusal(f".env sets a different {key}: {line!r}, expected {key}={value}")
    return "append"


def receipt_document(pins, stacks_applied, phase="sync"):
    return {
        "version": RECEIPT_VERSION,
        "phase": phase,
        "pins": dict(pins),
        "stacks_applied": {owner: int(count) for owner, count in stacks_applied.items()},
    }


def validate_receipt(value):
    if not isinstance(value, dict) or value.get("version") != RECEIPT_VERSION:
        raise SyncRefusal("Malformed brave sync receipt; preserve it and inspect")
    if value.get("phase") not in ("sync", "intent"):
        raise SyncRefusal(f"Unknown receipt phase {value.get('phase')!r}")
    if not isinstance(value.get("pins"), dict) or not isinstance(
            value.get("stacks_applied"), dict):
        raise SyncRefusal("Receipt lacks pins/stacks_applied; preserve it and inspect")
    return value


def write_json_atomic(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise SyncRefusal(f"Symlinked receipt {path}; preserve it and inspect")
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent,
                                     prefix=".brave-sync-", delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def read_receipt(path):
    if path.is_symlink():
        raise SyncRefusal(f"Symlinked receipt {path}; preserve it and inspect")
    if not path.exists():
        return None
    return validate_receipt(json.loads(path.read_text()))


# --- Git-facing guards (injectable runner for tests) --------------------------

def git_text(runner, checkout, *arguments):
    result = runner(["git", "-C", str(checkout), *arguments])
    if result.returncode != 0:
        raise SyncRefusal(
            f"git {' '.join(arguments)} failed in {checkout}: {result.stderr.strip()[:300]}")
    return result.stdout.strip()


def default_runner(command):
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, check=False)
    return completed


def check_autocrlf(runner, checkout, require_explicit=False):
    result = runner(["git", "-C", str(checkout), "config", "--get", "core.autocrlf"])
    value = result.stdout.strip() if result.returncode == 0 else None
    if value is None and require_explicit:
        raise SyncRefusal(
            f"core.autocrlf is unset in {checkout}; on Windows set it explicitly: "
            f"git -C {checkout} config core.autocrlf false")
    refusal = autocrlf_refusal(value)
    if refusal:
        raise SyncRefusal(f"{checkout}: {refusal}")


def verify_pin(runner, checkout, label, pin):
    expected = git_text(runner, checkout, "rev-parse", "--verify", f"{pin}^{{commit}}")
    current = git_text(runner, checkout, "rev-parse", "--verify", "HEAD^{commit}")
    if current != expected:
        raise SyncRefusal(
            f"{label} checkout revision does not match the pin.\n"
            f"Current: {current}\nPinned {pin}: {expected}\n"
            "Local checkout state was not changed.")
    return current


def owner_roots(brave_directory):
    return {"brave-core": brave_directory,
            "chromium": brave_directory.parent,
            "v8": brave_directory.parent / "v8"}


def plan_sync(repository, brave_directory, integration_directory, runner=default_runner):
    """Read-only plan: pins, autocrlf, ownership and stack prefixes.

    Reuses tools/brave_patch_contract.py for ownership/stack planning so the
    ordered-prefix semantics have exactly one implementation.
    """
    sys.path.insert(0, str(repository / "tools"))
    from brave_patch_contract import stack_plan, verify_ownership

    pins = read_pins(repository)
    stacks = list_stacks(integration_directory)
    roots = owner_roots(brave_directory)
    require_explicit = sys.platform == "win32"
    plan = {}
    for owner, stack in stacks.items():
        checkout = roots[owner]
        if not stack:
            plan[owner] = {"checkout": str(checkout), "total": 0, "applied": 0,
                           "remaining": []}
            continue
        if not checkout.is_dir():
            raise SyncRefusal(
                f"{owner} checkout is missing: {checkout}. "
                "Run bootstrap first; nothing was changed.")
        check_autocrlf(runner, checkout, require_explicit=require_explicit)
        verify_pin(runner, checkout, owner, pins[owner])
        verify_ownership(checkout, stack)
        applied = stack_plan(checkout, stack)[0]
        plan[owner] = {
            "checkout": str(checkout),
            "total": len(stack),
            "applied": applied,
            "remaining": [patch.name for patch in remaining_patches(stack, applied)],
        }
    return pins, plan


def apply_sync(repository, brave_directory, integration_directory, plan,
               runner=default_runner):
    """Apply overlay + remaining patches + Siso copy, in sync-script order."""
    sys.path.insert(0, str(repository / "tools"))
    from brave_patch_contract import sync_overlay

    roots = owner_roots(brave_directory)
    stacks = list_stacks(integration_directory)
    overlay = integration_directory / "overlay"
    if overlay.is_dir():
        written, total = sync_overlay(overlay, brave_directory)
        print(f"Overlay: wrote {written} of {total} files.")
    for owner, stack in stacks.items():
        remaining = remaining_patches(stack, plan[owner]["applied"])
        for offset, patch in enumerate(remaining):
            result = runner(["git", "-C", str(roots[owner]), "apply", str(patch)])
            if result.returncode != 0:
                index = plan[owner]["applied"] + offset
                raise SyncRefusal(
                    f"{owner} patch did not apply: {patch}\n"
                    f"The stack holds the first {index} of {len(stack)} patches. "
                    "Inspect the checkout; a rerun resumes from that prefix.")
        if remaining:
            print(f"Applied {owner} patches "
                  f"{plan[owner]['applied'] + 1} through {len(stack)} of {len(stack)}.")
        elif stack:
            print(f"Already applied: {owner} patch stack")
    sync_siso_config(brave_directory)


def sync_siso_config(brave_directory):
    source = brave_directory / "build/config/siso/brave_siso_config.star"
    destination = brave_directory.parent / "build/config/siso/brave_siso_config.star"
    if source.is_file() and destination.parent.is_dir():
        if not destination.exists() or destination.read_bytes() != source.read_bytes():
            destination.write_bytes(source.read_bytes())


# --- CLI ----------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=REPOSITORY_ROOT)
    parser.add_argument("--brave", type=Path,
                        default=Path(os.environ.get(
                            "REB_BRAVE_DIRECTORY",
                            REPOSITORY_ROOT / "browser/worktree/src/brave")))
    parser.add_argument("--integration", type=Path,
                        default=Path(os.environ.get(
                            "REB_BRAVE_INTEGRATION_DIRECTORY",
                            REPOSITORY_ROOT / "browser/integration/brave")))
    parser.add_argument("--receipt", type=Path,
                        help="write intent before and receipt after an --apply sync")
    parser.add_argument("--apply", action="store_true",
                        help="mutate checkouts (default is a read-only dry-run plan)")
    parser.add_argument("--pins", action="store_true", help="print pins and stack sizes only")
    args = parser.parse_args(argv)

    pins = read_pins(args.repository)
    stacks = list_stacks(args.integration)
    for owner in STACK_FOLDERS:
        print(f"{owner}: pin {pins[owner]}, {len(stacks[owner])} patch(es)")
    print(f"depot_tools: pin {pins['depot_tools']}")
    if args.pins:
        return 0

    pins, plan = plan_sync(args.repository, args.brave, args.integration)
    for owner, entry in plan.items():
        print(f"{owner}: {entry['applied']}/{entry['total']} applied"
              + (f", remaining: {', '.join(entry['remaining'])}" if entry["remaining"] else ""))
    if not args.apply:
        print("Dry run: nothing was changed. Pass --apply to synchronize.")
        return 0

    if args.receipt:
        write_json_atomic(args.receipt.with_name(args.receipt.name + ".pending"),
                          receipt_document(pins, {o: e["applied"] for o, e in plan.items()},
                                           phase="intent"))
    apply_sync(args.repository, args.brave, args.integration, plan)
    if args.receipt:
        totals = {owner: entry["total"] for owner, entry in plan.items()}
        write_json_atomic(args.receipt, receipt_document(pins, totals))
        args.receipt.with_name(args.receipt.name + ".pending").unlink(missing_ok=True)
    print("Synchronized Brave integration.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (SyncRefusal, OSError, ValueError) as error:
        print(f"Brave sync refused: {error}", file=sys.stderr)
        sys.exit(1)

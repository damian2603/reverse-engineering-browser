#!/usr/bin/env python3
"""Replay acceptance prep: judge a finished Windows session folder.

Fail-closed gate before replaying a Windows-made recording: the session
must carry a COMPLETE recording verdict and capture provenance, or the
replay acceptance is refused by name instead of replaying partial data.
Writes replay-acceptance.json beside the recording; never modifies it.
"""
import argparse, hashlib, json, sys
from pathlib import Path

def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def judge(session: Path) -> dict:
    checks = []
    def check(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        return ok
    if not check("session_dir", session.is_dir(), str(session)):
        return {"verdict": "refused", "checks": checks}
    verdict_files = sorted(session.rglob("recording-verification*.txt"))
    complete = False
    for vf in verdict_files:
        text = vf.read_text(errors="replace")
        if "COMPLETE" in text and "NOT COMPLETE" not in text:
            complete = True
    check("recording_complete", complete,
          f"{len(verdict_files)} verification report(s)")
    prov = session / "capture-provenance-v1.json"
    prov_ok = False
    if prov.is_file():
        try:
            prov_ok = isinstance(json.loads(prov.read_text()), dict)
        except ValueError:
            prov_ok = False
    check("capture_provenance", prov_ok, prov.name)
    rec_dirs = [p for p in session.rglob("*") if p.is_dir() and "recording" in p.name]
    check("recording_dir", bool(rec_dirs), ",".join(p.name for p in rec_dirs[:3]))
    ok = all(c["ok"] for c in checks)
    return {"verdict": "ready" if ok else "refused", "checks": checks,
            "session": str(session)}

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("session", type=Path)
    ap.add_argument("--write", action="store_true",
                    help="write replay-acceptance.json into the session folder")
    args = ap.parse_args(argv)
    result = judge(args.session)
    if args.write and args.session.is_dir():
        (args.session / "replay-acceptance.json").write_text(
            json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] == "ready" else 1

if __name__ == "__main__":
    sys.exit(main())

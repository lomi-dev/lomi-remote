#!/usr/bin/env python3
"""Verify the vendored snow against the pinned upstream hashes and the recorded local changes.

Every file must equal its upstream hash, or be listed in snow-local-sha256.json and UPSTREAM.md with its
current hash. `--update` rewrites snow-local-sha256.json after a reviewed change (also refresh the patch).
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "crates/lomi-remote-crypto/vendor"
SNOW = ROOT / "snow"
PATCH = ROOT / "snow-vs-upstream.patch"
OWN = {"UPSTREAM.md", "UPSTREAM-SHA256.json"}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scan(upstream):
    local = {p.relative_to(SNOW).as_posix(): sha(p) for p in SNOW.rglob("*") if p.is_file()}
    for name in OWN:
        local.pop(name, None)
    changed = {k: v for k, v in local.items() if k in upstream and upstream[k] != v}
    added = {k: v for k, v in local.items() if k not in upstream}
    removed = sorted(k for k in upstream if k not in local)
    return {"changed": dict(sorted(changed.items())), "added": dict(sorted(added.items())),
            "removed": removed, "patchSha256": sha(PATCH)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--update", action="store_true")
    args = ap.parse_args()
    upstream = json.loads((SNOW / "UPSTREAM-SHA256.json").read_text())
    found = scan(upstream)
    record = ROOT / "snow-local-sha256.json"
    if args.update:
        record.write_text(json.dumps(found, indent=2) + "\n")
        return 0
    if json.loads(record.read_text()) != found:
        sys.exit("snow vendor differs from snow-local-sha256.json (unreviewed change?)")
    notes = (SNOW / "UPSTREAM.md").read_text()
    for path in [*found["changed"], *found["added"], *found["removed"]]:
        if f"`{path}`" not in notes:
            sys.exit(f"UPSTREAM.md does not mention changed file {path}")
    print(f"snow vendor ok: {len(found['changed'])} changed, {len(found['removed'])} removed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Reassemble the mock exfil chunks and prove they match the archive hash."""

import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent


def main() -> int:
    manifest_path = BASE / "artifacts" / "exfil" / "manifest.json"
    if not manifest_path.exists():
        print(f"missing manifest: {manifest_path}", file=sys.stderr)
        return 1
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    chunks = manifest.get("chunks") or []
    if not chunks:
        print("manifest contains no chunks", file=sys.stderr)
        return 1
    if int(manifest.get("chunk_count", -1)) != len(chunks):
        print("chunk_count does not match chunk list", file=sys.stderr)
        return 1

    digest = hashlib.sha256()
    total = 0
    for expected_index, chunk in enumerate(chunks, start=1):
        if chunk.get("index") != expected_index:
            print(f"chunk order gap at {expected_index}", file=sys.stderr)
            return 1
        rel = chunk["remote_path"]
        path = Path(rel) if Path(rel).is_absolute() else BASE / rel
        data = path.read_bytes()
        if len(data) != chunk["size"]:
            print(f"size mismatch for {path}", file=sys.stderr)
            return 1
        if hashlib.sha256(data).hexdigest() != chunk["sha256"]:
            print(f"hash mismatch for {path}", file=sys.stderr)
            return 1
        digest.update(data)
        total += len(data)

    expected = manifest["archive"]["sha256"]
    actual = digest.hexdigest()
    print(f"archive sha256:  {expected}")
    print(f"reassembled:     {actual}")
    print(f"chunks:          {len(chunks)} x {manifest['chunk_size']} bytes, total {total}")
    if actual != expected:
        print("EXFIL VERIFY FAILED", file=sys.stderr)
        return 1
    if total != manifest["archive"]["size"]:
        print("EXFIL VERIFY FAILED: reassembled size mismatch", file=sys.stderr)
        return 1
    print("EXFIL VERIFY OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

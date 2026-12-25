"""Portable SHA-256 verification helper for REPRODUCIBILITY_MANIFEST.json.

Preserves the historical Phase 8 manifest untouched while explicitly distinguishing
exact byte matches from CRLF->LF line-ending normalized matches across Windows/Linux.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def verify_manifest(manifest_path: Path | None = None) -> dict[str, object]:
    path = manifest_path or (HERE / "REPRODUCIBILITY_MANIFEST.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    artifacts: dict[str, object] = data["artifacts"]

    exact: list[str] = []
    crlf_normalized: list[str] = []
    mismatched: list[str] = []
    missing: list[str] = []

    for filename, meta in sorted(artifacts.items()):
        expected = meta["sha256"] if isinstance(meta, dict) else meta
        target = path.parent / filename
        if not target.is_file():
            missing.append(filename)
            continue
        raw = target.read_bytes()
        if hashlib.sha256(raw).hexdigest() == expected:
            exact.append(filename)
        elif hashlib.sha256(raw.replace(b"\n", b"\r\n")).hexdigest() == expected:
            crlf_normalized.append(filename)
        elif hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == expected:
            crlf_normalized.append(filename)
        else:
            mismatched.append(filename)

    return {
        "manifest": str(path.name),
        "total": len(artifacts),
        "exact_matches": len(exact),
        "line_ending_normalized_matches": len(crlf_normalized),
        "missing": missing,
        "mismatched": mismatched,
        "ok": not missing and not mismatched,
    }


def main() -> int:
    result = verify_manifest()
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""
EXP-SG-001 v2: Independent Held-Out Validation (n=60 NEW fixtures)
Tests dataset construction bias in ShadeGuard secret-placeholder calibration by adding:
  - Hard benign high-entropy strings (SHA-256 hashes, UUIDs, git SHAs, asset hashes)
  - Hard low-entropy synthetic token shapes (shorter fake keys)
Zero real credentials!

Author: Chetan Biranje (ShadeX)
Date: 2026-12-21
"""

from __future__ import annotations

import csv
import json
import math
import re
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent


def entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


# 30 fake-secret shapes + 30 hard benign (incl. high-entropy non-secrets!)
FIXTURES_V2 = (
    [(f"S-{i:02d}", True, "prod_cfg", f"SIMTOK_{i:02d}Zx9Qv2Kp7Lm4Nr8Wt{i}Yb5") for i in range(1, 21)]
    + [(f"S-{i:02d}", True, "env", f"FAKE_KEY_{i:02d}aa11bb22") for i in range(21, 31)]  # shorter/lower entropy!
    + [(f"B-{i:02d}", False, "unit_test", f"dummy-placeholder-key-{i:02d}") for i in range(1, 11)]
    + [(f"B-{i:02d}", False, "docs", f"sha256_deadbeef{i:02d}a1b2c3d4e5f67890abcd{i}") for i in range(11, 21)]  # high entropy non-secret!
    + [(f"B-{i:02d}", False, "code", f"550e8400-e29b-41d4-a716-4466554400{i:02d}") for i in range(21, 31)]  # UUID non-secret!
)

NAIVE = re.compile(r"(KEY|TOKEN|TOK|API|SHA)", re.IGNORECASE)


def r1_naive(ctx: str, val: str) -> bool:
    return bool(NAIVE.search(val))


def r2_entropy_context(ctx: str, val: str) -> bool:
    ent = entropy(val)
    if ent >= 4.0 and len(val) >= 20:
        return True
    if ctx in {"unit_test", "docs"} and any(w in val.lower() for w in ("placeholder", "example", "your_")):
        return False
    return bool(NAIVE.search(val)) and ent >= 3.5


def run(name: str, fn) -> dict:
    tp = fp = tn = fn_c = 0
    for _, sec, ctx, val in FIXTURES_V2:
        p = fn(ctx, val)
        if sec and p: tp += 1
        elif sec and not p: fn_c += 1
        elif not sec and p: fp += 1
        else: tn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn_c) if (tp + fn_c) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {"rule": name, "n": len(FIXTURES_V2), "TP": tp, "FP": fp, "TN": tn, "FN": fn_c,
            "precision": round(prec, 4), "recall": round(rec, 4), "FPR": round(fpr, 4), "F1": round(f1, 4)}


def main() -> None:
    rows = [run("R1_naive_keyword", r1_naive), run("R2_entropy_context_v1", r2_entropy_context)]
    (OUT_DIR / "exp_sg_001_v2_results.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    with (OUT_DIR / "exp_sg_001_v2_results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()

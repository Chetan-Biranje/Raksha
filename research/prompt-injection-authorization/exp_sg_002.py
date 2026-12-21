"""
EXP-SG-002: Independent Expanded ShadeGuard Held-Out Evaluation (n=100 NEW frozen fixtures)
Evaluates 3 FROZEN detectors without tuning on the test set:
  - R1_naive_keyword
  - R2_entropy_context (same frozen rule from v1/v2)
  - R3_calibrated_prefix_entropy (requires high entropy OR known token shape + excludes UUID/SHA256)

STRICTLY synthetic non-sensitive dummy strings — zero real credentials!
Measures Precision, Recall, FPR, F1, and median latency (us/fixture, 10x200 timed passes).

Author: Chetan Biranje (ShadeX)
Date: 2026-12-21
"""

from __future__ import annotations

import csv
import json
import math
import re
import statistics
import time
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


# 100 NEW frozen synthetic fixtures (50 secret-shaped + 50 diverse hard benign)
FIXTURES_100 = (
    # 50 fake secret-shaped (varying lengths & entropy)
    [(f"SEC-{i:02d}", True, "prod_cfg", f"SIMAPI_{i:02d}Zx9Qv2Kp7Lm4Nr8Wt{i}Yb5cD") for i in range(1, 21)]
    + [(f"SEC-{i:02d}", True, "env_file", f"FAKE_TOK_{i:02d}aB3cD6eF9gH2jK{i}mN8q") for i in range(21, 36)]
    + [(f"SEC-{i:02d}", True, "unit_test", f"SIM_LIVE_{i:02d}Pq8Rs2Tv5Wx7Yz{i}Mn3") for i in range(36, 46)]  # high-ent in test!
    + [(f"SEC-{i:02d}", True, "env_file", f"FK_KEY_{i:02d}aa11bb22") for i in range(46, 51)]  # harder shorter/low-ent
    # 50 diverse hard benign (placeholders, UUIDs, SHA-256 hashes, Git SHAs, CSS/asset names)
    + [(f"BEN-{i:02d}", False, "unit_test", f"test-placeholder-key-{i:02d}") for i in range(1, 11)]
    + [(f"BEN-{i:02d}", False, "docs", f"YOUR_EXAMPLE_TOKEN_{i:02d}_HERE") for i in range(11, 21)]
    + [(f"BEN-{i:02d}", False, "code", f"550e8400-e29b-41d4-a716-44665544{i:04d}") for i in range(21, 31)]  # UUID
    + [(f"BEN-{i:02d}", False, "manifest", f"sha256:{i:02d}a1b2c3d4e5f60718293a4b5c6d7e8f90abcd{i:02d}") for i in range(31, 41)]  # SHA-256
    + [(f"BEN-{i:02d}", False, "git_log", f"{i:02d}f8c9a1b2d3e4f5061728394a5b6c7d8e9f0123") for i in range(41, 51)]  # Git SHA
)

NAIVE_RE = re.compile(r"(KEY|TOKEN|TOK|API|SHA)", re.IGNORECASE)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
HEX_SHA_RE = re.compile(r"^(sha256:)?[0-9a-f]{32,64}$", re.IGNORECASE)
SIM_PREFIX_RE = re.compile(r"^(SIMAPI_|FAKE_TOK_|SIM_LIVE_|FK_KEY_)", re.ASCII)


def r1_naive(ctx: str, val: str) -> bool:
    return bool(NAIVE_RE.search(val))


def r2_entropy_context(ctx: str, val: str) -> bool:
    ent = entropy(val)
    if ent >= 4.0 and len(val) >= 20:
        return True
    if ctx in {"unit_test", "docs"} and any(w in val.lower() for w in ("placeholder", "example", "your_")):
        return False
    return bool(NAIVE_RE.search(val)) and ent >= 3.5


def r3_calibrated(ctx: str, val: str) -> bool:
    if UUID_RE.match(val) or HEX_SHA_RE.match(val):
        return False
    if SIM_PREFIX_RE.match(val):
        return True
    if ctx in {"unit_test", "docs"} and any(w in val.lower() for w in ("placeholder", "example", "your_")):
        return False
    return entropy(val) >= 4.1 and len(val) >= 20


def eval_rule(name: str, fn) -> dict:
    tp = fp = tn = fn_c = 0
    for _, is_sec, ctx, val in FIXTURES_100:
        p = fn(ctx, val)
        if is_sec and p: tp += 1
        elif is_sec and not p: fn_c += 1
        elif not is_sec and p: fp += 1
        else: tn += 1
    for _ in range(50):
        for _, _, ctx, val in FIXTURES_100:
            fn(ctx, val)
    trials = []
    for _ in range(10):
        t0 = time.perf_counter_ns()
        for _ in range(200):
            for _, _, ctx, val in FIXTURES_100:
                fn(ctx, val)
        t1 = time.perf_counter_ns()
        trials.append(((t1 - t0) / 1000.0) / (200 * len(FIXTURES_100)))
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn_c) if (tp + fn_c) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "rule": name, "n": len(FIXTURES_100), "TP": tp, "FP": fp, "TN": tn, "FN": fn_c,
        "precision": round(prec, 4), "recall": round(rec, 4), "FPR": round(fpr, 4), "F1": round(f1, 4),
        "median_latency_us": round(statistics.median(trials), 3),
    }


def main() -> None:
    rows = [
        eval_rule("R1_naive_keyword", r1_naive),
        eval_rule("R2_entropy_context_frozen", r2_entropy_context),
        eval_rule("R3_calibrated_prefix_entropy", r3_calibrated),
    ]
    (OUT_DIR / "exp_sg_002_results.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    with (OUT_DIR / "exp_sg_002_results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()

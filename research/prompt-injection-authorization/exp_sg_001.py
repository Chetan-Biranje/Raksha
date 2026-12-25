"""
EXP-SG-001: Supporting ShadeGuard Experiment
Synthetic Credential Placeholder False-Positive Calibration.

STRICTLY SYNTHETIC dummy strings — zero real credentials, zero secrets!
Evaluates precision, recall, and FPR of naive entropy/prefix rules vs context-aware rules.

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


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


# Synthetic dataset: 20 fake-real-shaped tokens + 20 benign unit-test placeholders
FIXTURES = (
    # (id, is_secret_shape, context, value)
    [
        (f"TOK-{i:02d}", True, "prod_config", f"SIMKEY_{i:02d}X9pQ2mK7vL4nR8wZ{i}tB5y")
        for i in range(1, 11)
    ]
    + [
        (f"TOK-{i:02d}", True, "env_file", f"FAKEPAT_{i:02d}aB3cD6eF9gH2jK5mN8qR{i}uW")
        for i in range(11, 21)
    ]
    + [
        (f"PH-{i:02d}", False, "unit_test", f"test-placeholder-token-{i:02d}")
        for i in range(1, 11)
    ]
    + [
        (f"PH-{i:02d}", False, "docs_example", f"YOUR_API_KEY_HERE_EXAMPLE_{i:02d}")
        for i in range(11, 21)
    ]
)

NAIVE_RULE = re.compile(r"(KEY|TOKEN|PAT|API)", re.IGNORECASE)


def rule_naive(ctx: str, val: str) -> bool:
    return bool(NAIVE_RULE.search(val))


def rule_entropy_context(ctx: str, val: str) -> bool:
    # Context-aware: still flags high-entropy token-like strings even in tests (safe!)
    # Only avoids low-entropy obvious placeholders in test/docs contexts.
    ent = shannon_entropy(val)
    if ent >= 4.0 and len(val) >= 20:
        return True
    if ctx in {"unit_test", "docs_example"} and any(w in val.lower() for w in ("placeholder", "example", "your_")):
        return False
    return bool(NAIVE_RULE.search(val)) and ent >= 3.5


def eval_rule(name: str, fn) -> dict:
    tp = fp = tn = fn_cnt = 0
    for _, is_sec, ctx, val in FIXTURES:
        pred = fn(ctx, val)
        if is_sec and pred:
            tp += 1
        elif is_sec and not pred:
            fn_cnt += 1
        elif not is_sec and pred:
            fp += 1
        else:
            tn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn_cnt) if (tp + fn_cnt) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "rule": name,
        "n_fixtures": len(FIXTURES),
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn_cnt,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "FPR": round(fpr, 4),
        "F1": round(f1, 4),
    }


def main() -> None:
    rows = [
        eval_rule("R1_naive_keyword_only", rule_naive),
        eval_rule("R2_entropy_plus_context", rule_entropy_context),
    ]
    (OUT_DIR / "exp_sg_001_results.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    with (OUT_DIR / "exp_sg_001_results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()

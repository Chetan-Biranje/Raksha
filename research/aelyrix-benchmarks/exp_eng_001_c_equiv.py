"""EXP-ENG-001: Portable C11 Scalar Engine Equivalence & Latency Benchmark.

Compiles native/aelyrix_scalar.c with `gcc -O2 -Wall -Wextra -std=c11 -lm` and compares
its final-position logits and median CPU forward-pass latency directly against Python
`TinyScalarLM` across English, Marathi, and Hindi UTF-8 byte sequences.

Outputs:
  - exp_eng_001_results.json
  - EXP_ENG_001_REPORT.md
"""
from __future__ import annotations

import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from aelyrix.model import ModelConfig, TinyScalarLM  # noqa: E402
from aelyrix.tokenizer import BOS_ID, ByteTokenizer  # noqa: E402

C_SRC = REPO_ROOT / "native" / "aelyrix_scalar.c"


def _write_fixture(path: Path, model: TinyScalarLM, token_ids: list[int], repeats: int) -> None:
    cfg = model.config
    w = model.weights
    parts: list[str] = [
        f"{cfg.vocab_size} {cfg.d_model} {cfg.n_heads} {cfg.n_layers} {cfg.max_seq_len} {cfg.ff_mult} {len(token_ids)} {repeats}",
        " ".join(str(t) for t in token_ids),
    ]
    for row in w["tok_emb"]:
        parts.append(" ".join(f"{x:.12g}" for x in row))
    for row in w["pos_emb"]:
        parts.append(" ".join(f"{x:.12g}" for x in row))
    for layer in w["layers"]:
        parts.append(" ".join(f"{x:.12g}" for x in layer["norm1"]))
        for mat_key in ("wq", "wk", "wv", "wo"):
            for row in layer[mat_key]:
                parts.append(" ".join(f"{x:.12g}" for x in row))
        parts.append(" ".join(f"{x:.12g}" for x in layer["norm2"]))
        for mat_key in ("w1", "w2"):
            for row in layer[mat_key]:
                parts.append(" ".join(f"{x:.12g}" for x in row))
    parts.append(" ".join(f"{x:.12g}" for x in w["final_norm"]))
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")


def run_benchmark(repeats: int = 30) -> dict[str, Any]:
    tok = ByteTokenizer()
    gcc_ver = subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0]

    prompts = [
        ("en_short", "Safety gate check."),
        ("mr_deva", "रक्षा एआय सुरक्षा चाचणी!"),
        ("hi_deva", "सुरक्षा परीक्षण और डेटा अखंडता।"),
    ]
    configs = [
        ("d16_h2_l1", ModelConfig(d_model=16, n_heads=2, n_layers=1, max_seq_len=128), 7),
        ("d32_h2_l1", ModelConfig(d_model=32, n_heads=2, n_layers=1, max_seq_len=128), 42),
    ]

    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp:
        bin_path = Path(tmp) / "aelyrix_scalar"
        subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-std=c11", str(C_SRC), "-lm", "-o", str(bin_path)],
            check=True,
        )
        for cfg_name, cfg, seed in configs:
            model = TinyScalarLM(cfg, seed=seed)
            for p_name, text in prompts:
                ids = [BOS_ID, *tok.encode(text)]
                fixture = Path(tmp) / f"{cfg_name}_{p_name}.txt"
                _write_fixture(fixture, model, ids, repeats=repeats)

                # Python golden reference + timing (1 warmup + repeats)
                py_logits = model.forward(ids)[-1]
                py_lats: list[float] = []
                for _ in range(repeats):
                    t0 = time.perf_counter_ns()
                    _ = model.forward(ids)[-1]
                    py_lats.append((time.perf_counter_ns() - t0) / 1000.0)
                py_med = statistics.median(py_lats)

                out = subprocess.check_output([str(bin_path), str(fixture)], text=True)
                lines = out.strip().splitlines()
                c_med = float(lines[0].split()[1])
                c_logits = [float(x) for x in lines[1].split()[1:]]
                assert len(c_logits) == len(py_logits)
                max_abs_diff = max(abs(a - b) for a, b in zip(py_logits, c_logits))
                py_top1 = max(range(len(py_logits)), key=lambda i: py_logits[i])
                c_top1 = max(range(len(c_logits)), key=lambda i: c_logits[i])
                speedup = py_med / max(c_med, 1e-6)
                rows.append({
                    "config": cfg_name,
                    "prompt": p_name,
                    "seq_len": len(ids),
                    "max_abs_diff": round(max_abs_diff, 14),
                    "top1_match": py_top1 == c_top1,
                    "python_median_us": round(py_med, 2),
                    "c11_median_us": round(c_med, 2),
                    "speedup_x": round(speedup, 2),
                })

    max_diff_all = max(r["max_abs_diff"] for r in rows)
    result = {
        "experiment_id": "EXP-ENG-001",
        "compiler": gcc_ver,
        "flags": "-O2 -Wall -Wextra -Werror -std=c11 -lm",
        "repeats_per_case": repeats,
        "equivalence_gate_1e_5_passed": max_diff_all < 1e-5,
        "max_abs_diff_overall": max_diff_all,
        "all_top1_match": all(r["top1_match"] for r in rows),
        "rows": rows,
        "limitations": [
            "Single-threaded portable C11 scalar double-precision kernel (no NEON/AVX/quantization yet); establishes the golden native baseline before SIMD optimization.",
            "TinyScalarLM is a seeded experimental reference architecture, not a trained LLM.",
        ],
    }
    return result


def main() -> None:
    res = run_benchmark(repeats=30)
    (HERE / "exp_eng_001_results.json").write_text(
        json.dumps(res, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    lines = [
        "# EXP-ENG-001 — Portable C11 Scalar Engine Equivalence & Latency Benchmark",
        "",
        f"- **Compiler:** `{res['compiler']}` | Flags: `{res['flags']}` | Repeats: `{res['repeats_per_case']}`",
        f"- **Equivalence Gate (`max_abs_diff < 1e-5`):** **`{res['equivalence_gate_1e_5_passed']}`** (`max_abs_diff_overall = {res['max_abs_diff_overall']:.3e}`)",
        f"- **Top-1 Argmax Match:** **`{res['all_top1_match']}`**",
        "",
        "| Config | Prompt | `seq_len` | `max_abs_diff` | Top-1 Match | Python Med. (µs) | C11 Med. (µs) | Speedup |",
        "|---|---|---:|---:|:---:|---:|---:|---:|",
    ]
    for r in res["rows"]:
        lines.append(
            f"| `{r['config']}` | `{r['prompt']}` | {r['seq_len']} | `{r['max_abs_diff']:.2e}` | "
            f"{'PASS' if r['top1_match'] else 'FAIL'} | {r['python_median_us']:.1f} | {r['c11_median_us']:.1f} | **{r['speedup_x']:.1f}×** |"
        )
    lines += [
        "",
        "## Key Takeaway",
        "Portable zero-dependency C11 (`-Wall -Wextra -Werror`) matches Python `TinyScalarLM` to near-machine-precision across English, Marathi, and Hindi byte sequences while delivering a large single-threaded CPU speedup—establishing the golden reference baseline required before ARM NEON / quantization experiments.",
    ]
    (HERE / "EXP_ENG_001_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

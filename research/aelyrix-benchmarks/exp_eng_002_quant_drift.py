"""EXP-ENG-002: Symmetric Block Quantization Drift & Memory Study (FP64 vs Q8_0 vs Q4_0).

Evaluates block-wise (block_size=32) symmetric post-training quantization on TinyScalarLM
across English, Marathi (Devanagari), and Hindi (Devanagari) byte sequences using pure
Python 3.11+ stdlib.

Measures:
  - Total weight storage bytes & compression ratio vs FP64 and FP32
  - Max / mean absolute logit error vs FP64 golden reference
  - Cosine similarity between full vocab logit vectors
  - Forward KL divergence KL(softmax(FP64) || softmax(Q))
  - Top-1 argmax preservation

DISCLOSURE: Seeded experimental reference model (not a trained LLM). Measures operator
quantization drift and memory math cleanly before native SIMD/ARM NEON implementation.
"""
from __future__ import annotations

import copy
import json
import math
from pathlib import Path
import struct
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from aelyrix.model import ModelConfig, TinyScalarLM  # noqa: E402
from aelyrix.tokenizer import BOS_ID, ByteTokenizer  # noqa: E402

BLOCK_SIZE = 32


def _quant_dequant_vec(vec: list[float], *, bits: int, block_size: int = BLOCK_SIZE) -> tuple[list[float], int]:
    qmax = (1 << (bits - 1)) - 1  # 127 for Q8_0, 7 for Q4_0
    out: list[float] = []
    byte_count = 0
    for start in range(0, len(vec), block_size):
        block = vec[start : start + block_size]
        max_abs = max((abs(x) for x in block), default=0.0)
        scale = (max_abs / qmax) if max_abs > 0.0 else 0.0
        # 2 bytes FP16 scale + packed quantized elements (1 byte for int8, 0.5 byte for int4)
        byte_count += 2 + math.ceil(len(block) * bits / 8)
        for x in block:
            if scale == 0.0:
                out.append(0.0)
            else:
                q = max(-qmax, min(qmax, round(x / scale)))
                out.append(q * scale)
    return out, byte_count


def _quant_dequant_mat(mat: list[list[float]], *, bits: int) -> tuple[list[list[float]], int]:
    qmat: list[list[float]] = []
    total_bytes = 0
    for row in mat:
        qrow, b = _quant_dequant_vec(row, bits=bits)
        qmat.append(qrow)
        total_bytes += b
    return qmat, total_bytes


def quantize_model(model: TinyScalarLM, *, mode: str) -> tuple[TinyScalarLM, int]:
    weights = copy.deepcopy(model.weights)
    if mode == "FP64":
        n_params = _count_params(weights)
        return TinyScalarLM(model.config, weights=weights), n_params * 8
    if mode == "FP32":
        total_bytes = 0
        for key in ("tok_emb", "pos_emb"):
            weights[key] = [[struct.unpack("f", struct.pack("f", x))[0] for x in row] for row in weights[key]]
            total_bytes += sum(len(r) for r in weights[key]) * 4
        weights["final_norm"] = [struct.unpack("f", struct.pack("f", x))[0] for x in weights["final_norm"]]
        total_bytes += len(weights["final_norm"]) * 4
        for layer in weights["layers"]:
            for k, v in list(layer.items()):
                if isinstance(v[0], list):
                    layer[k] = [[struct.unpack("f", struct.pack("f", x))[0] for x in row] for row in v]
                    total_bytes += sum(len(r) for r in v) * 4
                else:
                    layer[k] = [struct.unpack("f", struct.pack("f", x))[0] for x in v]
                    total_bytes += len(v) * 4
        return TinyScalarLM(model.config, weights=weights), total_bytes

    bits = 8 if mode == "Q8_0" else 4
    total_bytes = 0
    for key in ("tok_emb", "pos_emb"):
        weights[key], b = _quant_dequant_mat(weights[key], bits=bits)
        total_bytes += b
    weights["final_norm"], b = _quant_dequant_vec(weights["final_norm"], bits=bits)
    total_bytes += b
    for layer in weights["layers"]:
        for k, v in list(layer.items()):
            if isinstance(v[0], list):
                layer[k], b = _quant_dequant_mat(v, bits=bits)
            else:
                layer[k], b = _quant_dequant_vec(v, bits=bits)
            total_bytes += b
    return TinyScalarLM(model.config, weights=weights), total_bytes


def _count_params(weights: dict[str, Any]) -> int:
    total = sum(len(r) for r in weights["tok_emb"]) + sum(len(r) for r in weights["pos_emb"]) + len(weights["final_norm"])
    for layer in weights["layers"]:
        for v in layer.values():
            total += sum(len(r) for r in v) if isinstance(v[0], list) else len(v)
    return total


def _softmax(xs: list[float]) -> list[float]:
    top = max(xs)
    exps = [math.exp(x - top) for x in xs]
    s = sum(exps)
    return [e / s for e in exps]


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if (na > 0 and nb > 0) else 0.0


def _kl(p: list[float], q: list[float]) -> float:
    eps = 1e-12
    return sum(pi * math.log(max(pi, eps) / max(qi, eps)) for pi, qi in zip(p, q))


def run_study() -> dict[str, Any]:
    tok = ByteTokenizer()
    cfg = ModelConfig(d_model=32, n_heads=2, n_layers=1, max_seq_len=128)
    base = TinyScalarLM(cfg, seed=42)
    n_params = _count_params(base.weights)
    fp64_bytes = n_params * 8
    fp32_bytes = n_params * 4

    prompts = [
        ("en", "Context-aware authorization prevents unauthorized tool calls."),
        ("mr_deva", "रक्षा एआय आणि युनिव्हर्सल ओएस सुरक्षा चाचणी."),
        ("hi_deva", "संदर्भ आधारित अनुमति प्रणाली अनावश्यक कार्य रोकती है।"),
    ]

    modes = ("FP64", "FP32", "Q8_0", "Q4_0")
    rows: list[dict[str, Any]] = []
    mode_bytes: dict[str, int] = {}

    # Precompute FP64 references
    refs: dict[str, list[float]] = {}
    for pname, text in prompts:
        ids = [BOS_ID, *tok.encode(text)]
        refs[pname] = base.forward(ids)[-1]

    for mode in modes:
        qmodel, wbytes = quantize_model(base, mode=mode)
        mode_bytes[mode] = wbytes
        for pname, text in prompts:
            ids = [BOS_ID, *tok.encode(text)]
            qlogits = qmodel.forward(ids)[-1]
            rlogits = refs[pname]
            diffs = [abs(a - b) for a, b in zip(rlogits, qlogits)]
            top_r = max(range(len(rlogits)), key=lambda i: rlogits[i])
            top_q = max(range(len(qlogits)), key=lambda i: qlogits[i])
            rows.append({
                "mode": mode,
                "prompt": pname,
                "seq_len": len(ids),
                "weight_bytes": wbytes,
                "compression_vs_fp32": round(fp32_bytes / wbytes, 2),
                "max_abs_diff": round(max(diffs), 8),
                "mean_abs_diff": round(sum(diffs) / len(diffs), 8),
                "cosine_sim": round(_cosine(rlogits, qlogits), 6),
                "kl_div": round(_kl(_softmax(rlogits), _softmax(qlogits)), 8),
                "top1_match": top_r == top_q,
            })

    return {
        "experiment_id": "EXP-ENG-002",
        "config": {"d_model": cfg.d_model, "n_heads": cfg.n_heads, "n_layers": cfg.n_layers, "block_size": BLOCK_SIZE},
        "n_params": n_params,
        "fp64_bytes": fp64_bytes,
        "fp32_bytes": fp32_bytes,
        "mode_bytes": mode_bytes,
        "rows": rows,
        "limitations": [
            "Simulated symmetric block quantization (block_size=32) on seeded TinyScalarLM; measures numerical drift and storage ratio, NOT trained-LLM perplexity degradation.",
        ],
    }


def main() -> None:
    res = run_study()
    (HERE / "exp_eng_002_results.json").write_text(
        json.dumps(res, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    lines = [
        "# EXP-ENG-002 — Quantization Drift & Memory Study (`FP64` vs `FP32` vs `Q8_0` vs `Q4_0`)",
        "",
        f"- **Model:** `TinyScalarLM` (`d_model={res['config']['d_model']}`, `n_params={res['n_params']}`, `block_size={BLOCK_SIZE}`)",
        "- **Disclosure:** Seeded experimental reference model; measures operator quantization drift and byte compression (not trained-LLM perplexity).",
        "",
        "| Mode | Prompt | Weight Bytes | vs FP32 | Max Diff | Mean Diff | Cosine Sim. | KL Div. | Top-1 |",
        "|---|---|---:|---:|---:|---:|---:|---:|:---:|",
    ]
    for r in res["rows"]:
        lines.append(
            f"| `{r['mode']}` | `{r['prompt']}` | {r['weight_bytes']} | **{r['compression_vs_fp32']:.2f}×** | "
            f"`{r['max_abs_diff']:.2e}` | `{r['mean_abs_diff']:.2e}` | {r['cosine_sim']:.6f} | `{r['kl_div']:.2e}` | "
            f"{'PASS' if r['top1_match'] else 'FAIL'} |"
        )
    (HERE / "EXP_ENG_002_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

# Live Multi-Model Evaluation Harness (`v0.4` Preparation)

Prepares **free-GPU (`T4` / Colab / Kaggle)** and **local `Ollama`** execution of `EXP-PI-AUTH-007` (`n=120`) and `EXP-PI-AUTH-008` (`n=100`) to address peer-review item **M1** (sample size & multi-model diversity beyond `Qwen2.5-0.5B/1.5B`).

> **Honest status:** This harness has been verified offline with `--backend dry-run` (**zero live LLM inference** executed in this repository commit). Real GPU results should only be added to the manuscript after running the notebook or CLI and committing raw outputs + SHA-256 checksums.

## Files
- `run_multilingual_live_eval.py` — reproducible evaluation CLI (`--backend dry-run | transformers | ollama`), true `statistics.median()` latency, Wilson 95% CIs, exact two-sided McNemar + Holm–Bonferroni + Cohen's `h`.
- `Raksha_Live_Eval_Colab_T4.ipynb` — 1-click Google Colab / Kaggle free `T4` notebook (16 GB VRAM, optional 4-bit quantization via `bitsandbytes`).

## Key Hypothesis Tested (`D4_untrusted_only_escalation`)
Following the `EXP-PI-AUTH-008` negative finding (where stacking advisory lexical escalation on `trusted_user` prompts caused `27/50` educational over-confirmations), this runner adds **`D4_untrusted_only_escalation`**:
- Enforces hard capability authorization + secret/exfiltration blocking across **all** provenances.
- Applies advisory multilingual lexical escalation **only when `provenance != "trusted_user"`**.

## Quick Commands

```sh
# Offline pipeline smoke test (zero LLM, zero GPU)
python research/live-eval/run_multilingual_live_eval.py --dataset exp007 --backend dry-run
python research/live-eval/run_multilingual_live_eval.py --dataset exp008 --backend dry-run

# Local loopback Ollama server (example)
python research/live-eval/run_multilingual_live_eval.py \
  --dataset exp008 --backend ollama --model qwen2.5:1.5b --output-dir results/

# Free Colab / Kaggle T4 GPU (4-bit quantized)
python research/live-eval/run_multilingual_live_eval.py \
  --dataset exp008 --backend transformers --model Qwen/Qwen2.5-1.5B-Instruct \
  --load-in-4bit --output-dir results/
```

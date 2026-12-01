# Aelyrix: native model research and recovery plan (2026-12-02)

## Evidence and scope

Six Tapline Brave public search requests succeeded (5 credits each, 30 charged). The free account check returned 99,933 remaining; the previous recorded balance was 99,973. The additional 10-credit decrease is unattributed and must not be assigned to these six calls. This document uses search result snippets as discovery evidence, not a full source-code or license audit. No external weights, training corpora, paid compute, or third-party source code were downloaded. The current Aelyrix main README states that only foundation documentation exists; native implementation and checkpoints are not verified in this repository. The branch search returned only the roadmap branch and main on its first page, with another cursor; it does not establish that historical native branches were deleted.

## Research findings and engineering decisions

| Reference | Applicable idea | Proposed acceptance |
|---|---|---|
| [llama.cpp build notes](https://github.com/ggml-org/llama.cpp/blob/master/docs/build.md) | CPU feature detection, compatible scalar fallback and architecture-specific kernels | Recover scalar reference implementation; compare NEON numerical error and speed on the same weights and input. |
| [nanoGPT](https://github.com/karpathy/nanoGPT) | Separate train/validation inputs and reproducible checkpoints | Record corpus hashes, split by document before tokenization, seed, config, tokenizer hash, optimizer state and held-out loss. |
| [SentencePiece options](https://github.com/google/sentencepiece/blob/master/doc/options.md) | Subword tokenization and optional UTF-8 byte fallback | Verify exact byte round trips for English, Marathi, Hindi, punctuation, whitespace and unusual Unicode. Do not assume a particular normalization policy is lossless. |
| [Hugging Face Tokenizers course](https://github.com/huggingface/course/blob/main/chapters/en/chapter6/5.mdx) | Byte-level BPE | Measure tokens per UTF-8 byte on language-separated held-out data and preserve deterministic special-token handling. |
| [lm-evaluation-harness](https://github.com/EleutherAI/lm-evaluation-harness/blob/master/README.md) | Versioned tasks and logged evaluation outputs | Record task revisions, exact prompts, seed, model digest, decoding settings and results; use simple held-out tests suited to a tiny model before broad benchmarks. |
| [MLC LLM Android deployment](https://github.com/mlc-ai/mlc-llm/blob/main/docs/deploy/android.rst) | Native Android packaging and device inference | Treat as architecture research, not a drop-in backend; custom model compatibility and license review are required. |

## Ordered milestones

1. Recover authorized original native source, build configuration, tokenizer and checkpoint artifacts from the user's device/backups. Verify SHA-256 manifests without overwriting surviving source.
2. Establish a deterministic scalar baseline, exact tokenizer tests, known tiny fixtures and checkpoint format/version checks. Fix inference error reporting and local authentication before exposing any interface.
3. Compare held-out loss and perplexity only on a stable tokenizer and identical evaluation corpus; report absolute results, not claimed production quality. Include multilingual and out-of-distribution examples.
4. Add ARM feature dispatch and bounded quantization experiments after correctness. Measure median and p95 latency, prefill/decode tokens per second, peak RSS, device temperature, energy proxies and accuracy drift on the actual handset. Record all failed runs.
5. Keep the model experimental and n8n integration blocked until the model loads, the evaluation gate passes and explicit user approval enables the integration. No external action permissions for experimental model output.
6. Review dataset licenses, privacy, dependency versions, provenance and model-card limitations before release.

No implementation, training, benchmark or deployment is claimed by this research increment. Do not expand parameter count before recovery and baseline reproducibility.

# Raksha AI (Aelyrix) — Technical Roadmap

**Date:** 2026-12-04  
**Repository:** `Code-Raksha/Raksha-AI`  
**Active Baseline Branch:** `feat/aelyrix-baseline-runtime`  
**Aligned Research PR:** `#3` (`docs/research/2026-12-02-native-model-evaluation.md`)  

---

## 1. Strict Boundary: Reference Baseline vs. Future Production Engine

To maintain strict engineering honesty and safety, **Aelyrix / Raksha AI** maintains an explicit separation between what exists today and what must be built for production:

| Layer | Current Reference Baseline (`feat/aelyrix-baseline-runtime`) | Future Production Aelyrix Engine (Roadmap Target) |
|---|---|---|
| **Purpose** | Auditable, deterministic reference runtime & Universal OS integration contract | Native, quantized local & enterprise LLM inference and domain-adapted models |
| **Core Model Class** | `TinyScalarLM` (`src/aelyrix/model.py`, pure Python scalar decoder, `d_model=32`, `n_heads=2`, `n_layers=1`) | C/C++20 native transformer runtime + ARM NEON (`dotp`/`i8mm`) & x86-64 AVX2/AVX-512 kernels |
| **Tokenizer** | `ByteTokenizer` (`src/aelyrix/tokenizer.py`, lossless raw UTF-8 bytes, `VOCAB_SIZE=260`) | Trained byte-level BPE / SentencePiece Unigram (32k–64k vocab) with exact UTF-8 byte fallback for Marathi/Hindi/English/code |
| **Weights & Checkpoints** | Seeded initialization + JSON + SHA-256 integrity envelope (`src/aelyrix/checkpoint.py`) | Binary tensor container + `Q8_0`/`Q4_K` quantization + SHA-256 & signed provenance manifests |
| **API & Auth Boundary** | Loopback `127.0.0.1` HTTP server (`src/aelyrix/server.py`, required `AELYRIX_API_TOKEN`, `experimental=True`, `production_ready=False`) | High-throughput streaming SSE/batch server, TLS/mTLS internal gateway, strict RBAC & tenant quota controls |
| **Safety & Action Policy** | Untrusted experimental output; Universal OS human approval gate mandatory (`require_human_approval=True`) | Evaluated instruction-tuned models with prompt-injection defenses, structured tool-call schemas, and audit trails |

**Invariant:** `TinyScalarLM` MUST never be misrepresented as a trained production LLM or deployed without explicit human approval gates. It serves permanently as the mathematical golden reference against which future C/NEON kernels and quantized operators are regression-tested.

---

## 2. Workstream Architecture & Milestones

### Milestone 0 — Original Artifact Recovery & Provenance Verification
1. Inspect authorized external backups (Android/Termux device, SD/cloud archives) for any prior Aelyrix C/NEON source, tokenizer vocabularies, training scripts, or checkpoints.
2. Hash and inventory any recovered files (`sha256sum`) into an immutable provenance manifest before importing into a feature branch.
3. Verify third-party/license compatibility before merging recovered code.
4. Keep `TinyScalarLM` intact as the clean baseline if historical native artifacts remain unrecovered.

### Milestone 1 — Tokenizer Evolution (`ByteTokenizer` -> Multilingual BPE + Byte Fallback)
1. **Contract Preservation:** Maintain `ByteTokenizer` (`tokens_per_byte == 1.0`, special tokens `PAD/BOS/EOS/UNK`) as the fallback test oracle for:
   - English prose & cybersecurity logs
   - Marathi (Devanagari UTF-8 multi-byte sequences)
   - Hindi (Devanagari)
   - Code, JSON, HTTP payloads, and arbitrary control whitespace
2. **Production BPE Pipeline:**
   - Train a deterministic byte-level BPE (or SentencePiece with byte fallback) on clean, license-verified corpora spanning English, Marathi, Hindi, Python/C/TS, and security advisories.
   - Enforce lossless round-trip tests (`decode(encode(s)) == s` on random UTF-8 fuzz inputs) and measure `tokens_per_utf8_byte` across language slices.
   - Bind tokenizer vocabulary + merge rules by cryptographic SHA-256 digest into every checkpoint header so mismatched tokenizers fail closed at load time.

### Milestone 2 — Inference Engine (`TinyScalarLM` -> Native C/NEON & SIMD Kernels)
1. **Reference Scalar Equivalence (`aelyrix-c-scalar`):**
   - Port `TinyScalarLM` (`RMSNorm`, RoPE, causal MHA with GQA support, `SwiGLU` FFN, logits projection) to portable C11/C++20 with zero external paid dependencies.
   - Add FFI / Python test harness comparing C scalar logits against Python `TinyScalarLM` within strict floating-point tolerance (`max_abs_diff < 1e-5`).
2. **KV-Cache & Bounded Memory Runtime:**
   - Implement pre-allocated paged/contiguous KV cache with strict `max_seq_len` and `RSS` budget caps for mobile (Android/Termux) and edge servers.
3. **Hardware Acceleration & Quantization:**
   - Implement CPU runtime feature detection (`getauxval` / `AT_HWCAP` on ARM64, `cpuid` on x86-64).
   - Add ARM NEON (`asimd`, `dotprod`, `fp16`) and x86-64 (`avx2`, `fma`) vectorized `dot`/`matvec` kernels for `FP32`, `FP16`, `Q8_0`, and `Q4_K`.
   - Benchmark prefill/decode tokens/sec, median & p95 latency, peak RSS, and perplexity drift (`fp32` vs `q8_0` vs `q4_k`) on target hardware.

### Milestone 3 — Training Pipeline & Data Governance
1. **Corpus Curation & Compliance:**
   - Track every dataset source, license (permissive/OSS only), acquisition date, and SHA-256 checksum.
   - Run automated PII scrubbing, secret/token scanning (zero leaked credentials in training corpora), and MinHash/exact document deduplication before splitting.
2. **Reproducible Training Loop:**
   - Split cleanly at document boundaries (train / val / test) prior to tokenization.
   - Log seed, model config, optimizer hyperparameters (AdamW, cosine LR decay with warmup, grad clipping), micro-batch size, git commit SHA, and held-out validation loss curves per step.
3. **Domain Specialization & Alignment (Code Raksha Focus):**
   - Pretrain / continual-pretrain small specialist checkpoints (`50M`–`1.5B` edge tier) tuned for Code Raksha domains: Marathi/English bilingual operations, secure engineering, CVE triage summaries, and structured JSON/tool-call generation.
   - Apply Supervised Fine-Tuning (SFT) on vetted synthetic + cybersecurity/engineering instruction pairs, enforcing explicit refusal behavior for out-of-scope or unverified claims.

### Milestone 4 — Checkpoint Packaging, Signing & Runtime Security
1. **Binary Checkpoint Format (v2):**
   - Header metadata (magic bytes, format version `>= 2`, model architecture JSON, tokenizer SHA-256, weight tensor offsets/dtypes, quantization block metadata) + SHA-256 payload digest.
   - Optional detached signature verification before loading weights on production/edge hosts (`fail-closed` on bad magic, schema mismatch, or digest mismatch).
2. **Serving & Universal OS Integration:**
   - Keep `aelyrix.server` bound to loopback by default; require TLS/reverse proxy + rotated Bearer token (`AELYRIX_API_TOKEN`) for network boundaries.
   - Add SSE streaming (`/v1/chat/completions` with `stream=true`), request concurrency limits, per-request token budgets, and structured latency telemetry.
   - Integrate with Universal OS (`src/universal_os/ai/adapter.py` `aelyrix_local` provider) while maintaining human-in-the-loop approval (`require_human_approval=True`) on state-changing workflows and n8n webhooks.

### Milestone 5 — Automated Evaluation & Release Gates
No checkpoint advances from `experimental` to `candidate` / `production` without passing all five gates:
1. **Integrity & Determinism Gate:** Checkpoint digest verified; repeated deterministic greedy/seeded runs match expected hashes.
2. **Language Modeling Gate (`src/aelyrix/eval.py`):** Held-out cross-entropy & perplexity improve strictly over baseline on English, Marathi, Hindi, and code splits without regression.
3. **Safety & Injection Gate:** Passes adversarial prompt-injection, secret-exfiltration, and SSRF/tool-abuse red-team suites; never fabricates CVEs, file paths, or executed results.
4. **Resource & Latency Gate:** Verified p95 latency, tokens/sec, and peak RSS within device budgets on target CPU/ARM64 hardware.
5. **Governance Gate:** Owner review, license audit, and model-card limitations published alongside release tags.

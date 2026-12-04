# Raksha AI / Aelyrix — Recovery & Baseline Runtime Status

**Updated:** 2026-12-04T23:27+05:30  
**Branch:** `feat/aelyrix-baseline-runtime`

## 1. Recovery Audit Results

Checked all authorized local and GitHub locations without fabrication:

- `Code-Raksha/Raksha-AI` (`main`, `docs/pending-roadmap-2026-12-01`, `research/tapline-model-evaluation-2026-12-02` PR `#3`): foundation documentation only (`README.md`, `PROJECT_FOUNDATION.md`, `PENDING_TASKS.md`, `SECURITY.md`, `CONTRIBUTING.md`).
- `Code-Raksha/RakshaAI` & `Chetan-Biranje/Raksha-AI`: empty (`0` KB).
- `Code-Raksha/ChatGPT-Data-Archive` & `Code-Raksha/Claude-Data-Archive`: foundation docs only.
- Local workstation (`Latitude 3480`, `/home/shadex`, `~/SHADEX-Backup`, `~/Downloads`, `~/.gemini/antigravity`): no original native C/C++/ARM-NEON engine source, training scripts, or `.gguf`/`.safetensors`/checkpoint files present.

## 2. Unrecovered Original Components (Reconstruction / Recovery Needed)

1. Original native C/C++ inference engine & ARM NEON SIMD backend (presumably on user's Android/Termux device or external storage).
2. Original trained model checkpoints and training dataset/scripts.
3. Original tokenizer vocabulary/merge artifacts (if custom BPE was trained).

## 3. Baseline Components Implemented in `feat/aelyrix-baseline-runtime`

- `src/aelyrix/tokenizer.py`: Lossless UTF-8 byte-level tokenizer (`ByteTokenizer`) verified across English, Marathi, Hindi, and symbols (`tokens_per_byte == 1.0`).
- `src/aelyrix/model.py`: Pure-Python deterministic `TinyScalarLM` reference decoder-only baseline (`experimental: true`, `production_ready: false`).
- `src/aelyrix/checkpoint.py`: Versioned JSON + SHA-256 integrity-verified checkpoint save/load (`fail-closed` on tampering or version mismatch).
- `src/aelyrix/eval.py`: Reproducible held-out corpus evaluation (mean cross-entropy loss, perplexity, corpus SHA-256).
- `src/aelyrix/server.py`: Local-only (`127.0.0.1`) OpenAI-compatible `/v1/chat/completions` and `/health` HTTP server compatible with Universal OS `aelyrix_local` adapter, with optional Bearer auth (`AELYRIX_API_TOKEN`) and bounded payload validation.
- `.github/workflows/ci.yml` + `tests/test_aelyrix.py`: Automated verification suite (`4 passed`).

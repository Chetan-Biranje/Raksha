# Live Local CPU LLM Feasibility Report — Phase 4 (2026-12-21 IST)

- **Hardware:** Dell Latitude 3480 · `Intel(R) Core(TM) i3-6006U CPU @ 2.00GHz` (dual-core, 4 threads) · `~7.7 GB RAM` · `115.32 GB` free disk · No dedicated GPU.
- **Authorized Budget Cap:** `3 GB` total free downloads (no paid services, no public exposure).
- **Actual Total Downloaded:** **`519.14 MB`** (`17.3%` of cap).

## Verified Official Artifacts & Checksums

| Component | Source | Size | License | SHA-256 |
|---|---|---:|---|---|
| **Inference Runtime** | `ggml-org/llama.cpp` `b13559` (`llama-b13559-bin-win-cpu-x64.zip`, commit `6a72ead81`, Clang 22.1.8) | `27.74 MB` | MIT | `12006875947BE52FD210D0B764162E86838AD7624D6E837F9978F5DA8A8C8344` |
| **Model Weights** | `Qwen/Qwen2.5-0.5B-Instruct-GGUF` (`qwen2.5-0.5b-instruct-q4_k_m.gguf`) | `491.40 MB` | `apache-2.0` | `74A4DA8C9FDBCD15BD1F6D01D621410D31C6FC00986F5EB687824E7B93D7A9DB` |

## Measured CPU Throughput Probe (`-c 256 -t 2 -st --temp 0.0`)
- **Prompt Processing:** **`45.0 tokens/sec`**
- **Token Generation:** **`19.8 tokens/sec`**
- **Stability:** Completely stable; zero OOM or slowdown.
- **Operational Fix Recorded:** `llama.cpp b13559` defaults to interactive chat mode; automated headless runs require **`-st` (`--single-turn`)**.

## Feasibility Verdict
**LIVE CPU LLM INFERENCE IS FEASIBLE** on this laptop for small quantized (`0.5B–1.5B` Q4_K_M) instruct models! Full multi-turn `AgentDojo` runs with larger 7B+ models remain impractical due to RAM/CPU limits, but controlled pilot and security-defense evaluations using `Qwen2.5-0.5B-Instruct` are practical at zero cost.

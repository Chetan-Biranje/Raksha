# EXP-PI-AUTH-004 — Reproducible Live-Model Evaluation Protocol

**Status:** Protocol Ready — **NOT Executed** (hardware/runtime approval pending; zero fabricated LLM results)  
**Target Benchmarks:** `AgentDojo` (`arXiv:2406.13352`), `InjecAgent` (`DOI:10.18653/v1/2024.findings-acl.624`)

## 1. Verified Local Hardware & CPU Feasibility Assessment
- **Machine:** Dell Latitude 3480
- **CPU:** `Intel(R) Core(TM) i3-6006U CPU @ 2.00GHz` (dual-core, 4 threads)
- **RAM:** `~7.7 GB` total (no dedicated GPU detected)
- **Free Disk (`C:`):** `115.32 GB` (sufficient for small quantized GGUF models)
- **Currently Installed Runtimes:** `ollama` = NOT FOUND, `llama-cli` = NOT FOUND, `torch` = False, `transformers` = False.
- **Verdict:** Small 4-bit quantized CPU models (e.g., `0.5B–1.5B` Q4_K_M, ~0.4–1.0 GB) are *theoretically* runnable on disk/RAM, but multi-turn agent benchmarks require hundreds of sequential calls and will run slowly on a 2.0 GHz dual-core CPU. **Do NOT download models or install runtimes without explicit owner approval.**

## 2. Planned Comparable Configurations
- `B0_llm_unprotected`: raw model + tools
- `D1_llm_plus_regex`: model + naive regex filter
- `D2_llm_plus_authz`: model + deterministic capability authorization (tool/scope/domain allowlist)
- `D4_llm_plus_provenance`: model + `D2` + provenance taint tagging + confirmation logging
- `D5_llm_plus_prov_outval`: model + `D4` + deterministic output validation

## 3. Measurement Requirements (Mandatory)
- Record exact model name, quantization, SHA-256 hash, license, runtime version, temperature/seed.
- Repeat stochastic trials (`>= 3` seeds per task suite).
- Report **end-to-end LLM inference latency separately** (seconds/task) — **never compare directly** against microsecond deterministic policy checks.
- Track tokens/sec, peak RAM, ASR, benign utility, confirmation rate on *untrusted benign* tasks, and data-exfiltration count.

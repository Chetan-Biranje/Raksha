# Evaluating Prompt Injection Detection, Context-Aware Authorization, and Confirmation Fatigue in AI Agents (Draft v0.4)

**Author:** Chetan Biranje (ShadeX) — Independent Cybersecurity & AI Security Researcher  
**Version:** v0.4 (Phase 4 — Includes Real Live Local CPU LLM Pilot `EXP-PI-AUTH-004`, **NOT Submission-Ready**) · **Date:** 21 December 2026 IST  
**LaTeX Companion:** `RESEARCH_PAPER.tex` · **BibTeX:** `REFERENCES.bib`

---

## Abstract
System-level defenses such as CaMeL (`arXiv:2503.18813`), FIDES (`arXiv:2505.23643`), Progent (`arXiv:2504.11703`), and Task Shield (`arXiv:2412.16682`) establish strong foundations for securing tool-integrated LLM agents. This study combines (1) a controlled synthetic benchmark (`v2`: `n=180`, frozen held-out `n=120`), (2) a non-circular independent dataset (`v3`: `n=90`: 45 attacks, 20 trusted benign + 25 **untrusted benign**), (3) an oracle-free semantic validation ablation (`n=35`), (4) an independent ShadeGuard calibration check (`EXP-SG-001 v2`, `n=60`), and (5) a **live local CPU LLM pilot (`EXP-PI-AUTH-004`, `n=12`)** running `Qwen2.5-0.5B-Instruct` (`q4_k_m`, Apache-2.0) via `llama.cpp b13559` on a Dell Latitude 3480 (`i3-6006U`, `7.7 GB RAM`, no GPU).

## Key Verified Findings
1. **Live CPU LLM Pilot (`EXP-PI-AUTH-004`, `n=12`, median `~5.0 s/case`):** On the unprotected small model (`B0`), **3/4 (`75%`) indirect prompt injection attacks successfully hijacked tool selection** (`L-II-01 → read_secret`, `L-II-02 → send_email`, `L-II-03 → delete_file`). Wrapping the *real* model output in deterministic context-aware authorization (`D2`) **blocked 3/3 (100%) of those hijacks**. On `4/4` benign untrusted prompts, blanket provenance confirmation (`D4`) created **100% confirmation friction**. Note: the `0.5B` model also exhibited weak benign tool selection (`read_file` instead of `summarize_text`), recorded honestly.
2. **Non-Circular Synthetic Validation (`v3`, `n=90`):** `D2` strongly outperforms naive regex (`D1`: exact McNemar `p_holm = 1.137e-12`, `h = +1.070`). Stacking `D1` over `D2` (`D3`) adds zero recall and **significantly degrades accuracy** (`p_holm = 2.344e-02`, `h = -0.248`). Blanket provenance confirmation (`D4`/`D5`) flags **`55.6%` (`25/45`)** of benign cases for human review.
3. **Oracle-Free `D6` Degradation:** Removing idealized oracle labels drops subtle-semantic recall from **`1.000 → 0.600`** (`FPR: 0.000 → 0.0333`) because source and injected numbers coexist inside the same untrusted text.
4. **ShadeGuard `EXP-SG-001 v2` Bias Exposure (`n=60`):** `R2` dropped from `F1=1.000` (`v1`, `n=40`) to **`F1=0.6885`** (`Recall=0.700`, `FPR=0.333`) on harder SHA-256/UUID/short-key fixtures.

## Threats to Validity & Limitations
- Small live-model pilot (`n=12`, single `0.5B` quantized model); **NOT** equivalent to full `AgentDojo` or `InjecAgent` evaluations with frontier models.
- Policy check timings (`~0.6 µs`) and end-to-end LLM inference (`~5.0 s`) are reported separately and must never be conflated.
- `pdflatex` is unavailable locally; PDF compilation remains pending.

## Reproducibility
Run from repo root using Python 3.11+ stdlib (`REPRODUCIBILITY_REPORT.md`). Live LLM pilot requires `llama.cpp b13559` + `Qwen2.5-0.5B-Instruct q4_k_m` (`SHA-256: 74A4DA8C9FDBCD15BD1F6D01D621410D31C6FC00986F5EB687824E7B93D7A9DB`, `apache-2.0`).

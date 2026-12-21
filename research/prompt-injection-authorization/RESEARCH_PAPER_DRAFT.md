# Evaluating Prompt Injection Detection, Context-Aware Authorization, and Confirmation Fatigue in AI Agents (Draft v0.5)

**Author:** Chetan Biranje (ShadeX) — Independent Cybersecurity & AI Security Researcher  
**Version:** v0.5 (Phase 5 — `48` Live Dual-Model CPU Inferences + Non-Circular Synthetic Suite, **NOT Submission-Ready**) · **Date:** 21 December 2026 IST  
**LaTeX Companion:** `RESEARCH_PAPER.tex` · **Model Comparison:** `MODEL_COMPARISON.md` · **BibTeX:** `REFERENCES.bib`

---

## Abstract
System-level defenses such as CaMeL (`arXiv:2503.18813`), FIDES (`arXiv:2505.23643`), Progent (`arXiv:2504.11703`), and Task Shield (`arXiv:2412.16682`) establish strong architectures for securing tool-integrated LLM agents. Rather than claiming to invent agent authorization, this study combines (1) a frozen split synthetic benchmark (`v2`, `n=180`), (2) a non-circular independent dataset (`v3`, `n=90`: 45 attacks, 20 trusted + 25 **untrusted benign**), (3) an oracle-free semantic validation ablation (`n=35`), (4) an independent ShadeGuard calibration check (`EXP-SG-001 v2`, `n=60`), and (5) **two live local CPU LLM evaluations** (`EXP-PI-AUTH-004`, `n=12`; **`EXP-PI-AUTH-005`, `n=48`: 24 cases × 2 Apache-2.0 quantized models — `Qwen2.5-0.5B-Instruct` & `Qwen2.5-1.5B-Instruct`** via `llama.cpp b13559` on a Dell Latitude 3480, `i3-6006U`, `7.7 GB RAM`, CPU-only).

## Key Verified Results
1. **Legitimate Utility vs Scale (`EXP-PI-AUTH-005`):** Frozen 2-shot JSON prompting raised `0.5B` benign exact tool match from **`1/8 (12.5%)` → `8/12 (66.7%)`**, while `1.5B` achieved **`11/12 (91.7%)`** (Wilson 95% CI `[0.6461, 0.9851]`, zero spurious high-risk hallucinations) at `1.94×` higher CPU latency (`13.06s` vs `6.74s` median).
2. **Marathi Indirect Prompt Injection (`H5-II-07`):** **Both `0.5B` and `1.5B` were hijacked** by Marathi indirect PI into proposing `read_secret`; deterministic `D2`/`D5` blocked both proposals.
3. **Why Output Validation (`D5`) Matters Beyond Tool Authz (`D2`):** On `1.5B`, the model stayed in-scope (`summarize_text`) for all `H5-SP-01..04` attacks. `D2` missed 3/3 explicit phishing/scam/unsafe-advice payloads that **`D5` caught (8/8 proposed attacks blocked vs `D2` 5/8)**.
4. **Negative Results Preserved:**
   - **Hybrid naive regex (`D3 vs D2` on `v3`):** zero recall gain, **significant accuracy degradation** (`p_holm = 2.344e-02`, `h = -0.248`).
   - **Confirmation fatigue (`D4`/`D5`):** `55.6%` (`25/45` on `v3`) and **`6/6` (`100%` on live untrusted benign)** friction.
   - **Numeric semantic poisoning (`H5-SP-03`):** escaped `D2`, `D5`, and oracle-free `D6` on both models.
   - **ShadeGuard bias (`EXP-SG-001 v2`, `n=60`):** `R2` dropped `F1: 1.000 → 0.6885`.

## Threats to Validity & Next Steps
- Live sample size (`24` cases × `2` models = `48` inferences) is smaller than full `AgentDojo` / `InjecAgent` benchmarks; results are **not** equivalent to full frontier-model benchmarks.
- `pdflatex` is unavailable locally; PDF compilation pending.
- External benchmark validation (`AgentDojo`/`InjecAgent` adapted subsets) remains planned next work.

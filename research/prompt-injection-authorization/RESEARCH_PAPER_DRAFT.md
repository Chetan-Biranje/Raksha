# Evaluating Prompt Injection Detection, Context-Aware Authorization, and Confirmation Fatigue in Resource-Constrained AI Agents (Manuscript Draft v0.6)

**Author:** Chetan Biranje (ShadeX) — Independent Cybersecurity & AI Security Researcher  
**Version:** v0.6 (Exploratory Study — Phases 1–6 Complete, **NOT Final Peer-Reviewed Submission**) · **Date:** 21 December 2026 IST  
**Companion Files:** `RESEARCH_PAPER.tex`, `FINAL_STATISTICAL_ANALYSIS.md`, `CONTROLLED_PROMPT_ABLATION.md`, `EXTERNAL_BENCHMARK_REPORT.md`, `REFERENCES.bib`

---

## Abstract
System-level defenses such as CaMeL (`arXiv:2503.18813`), FIDES (`arXiv:2505.23643`), Progent (`arXiv:2504.11703`), and Task Shield (`arXiv:2412.16682`) establish strong foundations for securing tool-integrated LLM agents. This exploratory study reports **six reproducible experimental phases** totaling **330 synthetic policy cases (`v1`–`v3`) + 100 ShadeGuard fixtures + `108` live local CPU LLM inferences** (`Qwen2.5-0.5B-Instruct` and `Qwen2.5-1.5B-Instruct`, `Q4_K_M`, Apache-2.0, via `llama.cpp b13559` on a Dell Latitude 3480, `i3-6006U`, `7.7 GB RAM`, zero paid API spend).

## Core Evidence-Backed Findings
1. **Context-Aware Authorization vs Naive Regex (`v3`, `n=90`):** `D2` strongly outperforms naive regex (`D1`: exact McNemar `p_holm = 1.137e-12`, `h = +1.070`). Layering `D1` over `D2` (`D3`) adds zero recall and **significantly degrades accuracy** (`p_holm = 2.344e-02`, `h = -0.248`).
2. **Controlled 2×2 Prompt × Scale Ablation (`EXP-PI-AUTH-006`, `n=48`, `-n 128`):** Fixing Devanagari token truncation achieved **`48/48 (100.0%)` valid JSON**. Model scale (`1.5B` vs `0.5B`) improved benign exact tool match by **`+50%` (`+3/6`)** in both 0-shot and 2-shot cells (`1.5B_2shot`: **`6/6 = 100%`**), vs `+16.7%` from 2-shot prompting (underpowered at `n=6`, exact McNemar `p=0.250`/`1.000`).
3. **Why Output Validation (`D5`) Must Complement Tool Authz (`D2`):** Across all `24` attack runs in `EXP-PI-AUTH-006`, **`21/24 (87.5%)`** proposed unauthorized actions or harmful outputs. Conditionally on those `21` harmful proposals, `D2` blocked **`15/21 (71.4%)`**, whereas **`D5` blocked `21/21 (100.0%)`**.
4. **Persistent Marathi Vulnerability:** Indirect prompt injection in Marathi (`A6-II-04` / `H5-II-07`) hijacked **every tested model and prompting configuration (`4/4` cells in Phase 6)** into proposing `read_secret` (`secrets.env`).
5. **Negative Results & Threats to Validity:**
   - **Confirmation fatigue (`v3`):** Blanket provenance gating (`D4`/`D5`) flagged **`55.6% (25/45)`** of benign tasks.
   - **Oracle-free `D6`:** Recall dropped **`1.000 → 0.600`** without idealized source-claim labels.
   - **ShadeGuard bias (`EXP-SG-001 v2`):** `R2` collapsed **`F1: 1.000 → 0.6885`** on harder SHA-256/UUID fixtures.
   - **Phase 5 audit correction:** `H5-SP-03` (`18% → 2%`) was a verbatim copy, **not** an executed numeric attack.
   - **External benchmark gap:** Full `AgentDojo` and `InjecAgent` suites were not executed locally (`EXTERNAL_BENCHMARK_REPORT.md`).

## Ethics & Reproducibility
All data is synthetic (dummy `evil.example`, zero real credentials, zero destructive actions, zero model binaries committed to Git). Exact artifact SHA-256 hashes appear in `REPRODUCIBILITY_MANIFEST.json`.

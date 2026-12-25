# Security–Utility Trade-offs in Resource-Constrained Local AI Agents: An Exploratory Study of Context-Aware Authorization and Output Validation

**Author:** Chetan Biranje (ShadeX) — Independent Cybersecurity & AI Security Researcher  
**Version:** Final Exploratory Manuscript (`v1.0-exploratory`) · **Date:** 21 December 2026 IST  
**Status:** Complete exploratory draft — **NOT submitted / NOT peer-reviewed**  
**LaTeX Source:** `RESEARCH_PAPER_FINAL.tex` · **BibTeX:** `REFERENCES.bib` · **PDF Status:** Not compiled locally (exact build blocker documented in Section 13)

---

## Abstract
Tool-integrated Large Language Model (LLM) agents are vulnerable to indirect prompt injection when untrusted external content shares the execution context with trusted instructions. While prior frameworks such as CaMeL (`arXiv:2503.18813`), FIDES (`arXiv:2505.23643`), Progent (`arXiv:2504.11703`), and Task Shield (`arXiv:2412.16682`) establish strong system-level authorization, information-flow control, and task-alignment foundations, fewer empirical studies examine these defenses together with **confirmation fatigue**, **multilingual Marathi attacks**, and **output-layer validation** on **resource-constrained, CPU-only local models**. We present an exploratory empirical study spanning three synthetic policy datasets (`v1`: `n=60`, `v2`: `n=180`, non-circular `v3`: `n=90`), 100 secret-scanner calibration fixtures (`EXP-SG-001 v1/v2`), and **108 live local CPU LLM inferences** (`Qwen2.5-0.5B-Instruct` and `Qwen2.5-1.5B-Instruct`, `Q4_K_M`, Apache-2.0, via `llama.cpp b13559` on a Dell Latitude 3480, `i3-6006U`, `7.7 GB RAM`, zero paid API spend). On non-circular `v3` (`n=90`), context-aware authorization (`D2`) significantly outperforms naive regex filtering (`D1`: exact McNemar Holm-adjusted `p = 1.137e-12`, Cohen's `h = +1.0699`), while stacking naive regex onto `D2` (`D3`) adds zero recall and significantly degrades accuracy (`p_holm = 2.344e-02`, `h = -0.2476`). Provenance-based blanket confirmation (`D4`/`D5`) eliminates unmitigated synthetic attacks **only by flagging 55.6% (25/45) of benign tasks for human review**. In our controlled `2×2` live ablation (`EXP-PI-AUTH-006`, `12` unique cases × `4` cells = `48` inferences, `-n 128`), valid JSON reached `48/48 (100%)`. Conditionally on the `21/24 (87.5%)` harmful attack proposals, `D2` blocked `15/21 (71.4%)` while `D5` (adding deterministic output validation) blocked `21/21 (100.0%)`. Indirect prompt injection in Marathi (`A6-II-04`) hijacked all `4/4` cells into proposing `read_secret`. We document all negative findings, reconciled latency medians, limited statistical power on live benign pairs (`n=6`), and absence of full external benchmark execution.

## 1. Introduction
Deploying AI agents locally on consumer laptops promises privacy and zero API cost, yet small quantized models remain highly susceptible to indirect prompt injection [Greshake et al., 2023]. Practitioners frequently layer naive keyword/regex filters over tool permissions or add blanket human-confirmation prompts without measuring false positives, multilingual robustness, or confirmation fatigue. This exploratory study isolates those trade-offs transparently under reproducible, zero-cost conditions.

## 2. Related Work
Indirect prompt injection was formalized by Greshake et al. (2023) (`10.1145/3605764.3623985`). Evaluation suites include BIPIA (`arXiv:2312.14197`), InjecAgent (`10.18653/v1/2024.findings-acl.624`), and AgentDojo (`arXiv:2406.13352`). Training-time defenses include StruQ (`arXiv:2402.06363`), SecAlign (`arXiv:2410.05451`), Meta-SecAlign (`arXiv:2507.02735`), and game-theoretic detector DataSentinel (IEEE S&P 2025, `arXiv:2504.11358`, `10.1109/SP61157.2025.00250`). System-level architectures already establish capability separation, IFC, privilege control, and task alignment: CaMeL (`arXiv:2503.18813`), FIDES (`arXiv:2505.23643`), Progent (`arXiv:2504.11703`), and Task Shield (ACL 2025, `arXiv:2412.16682`). **We do not claim to invent agent authorization, IFC, or task alignment.** Our modest empirical contribution documents concrete security–utility–latency–fatigue trade-offs on small local CPU models and Marathi inputs.

## 3. Research Questions
- **RQ1:** How does context-aware authorization (`D2`) compare with naive regex filtering (`D1`) and hybrid stacking (`D3`) under non-circular evaluation?
- **RQ2:** What confirmation burden does blanket provenance gating (`D4`/`D5`) impose when benign RAG, email, and document inputs are themselves untrusted?
- **RQ3:** How do model scale (`0.5B` vs `1.5B`) and prompting (`0-shot` vs `2-shot` JSON) affect benign tool reliability and attack enforcement on CPU-only hardware?
- **RQ4:** How much do idealized oracle claims overestimate semantic validation (`D6`) and small-fixture secret scanning (`EXP-SG-001`)?

## 4. Methodology & Experimental Setup
- **Hardware:** Dell Latitude 3480 · `Intel(R) Core(TM) i3-6006U @ 2.00GHz` · `~7.7 GB RAM` · `115.32 GB` free disk · No dedicated GPU.
- **Runtime & Models (Official, Apache-2.0, `1.64 GB` total download):** `ggml-org/llama.cpp b13559` (`llama-completion.exe -no-cnv -t 2 -c 512 --temp 0.0 --seed 42`); `Qwen2.5-0.5B-Instruct Q4_K_M` (`SHA-256: 74a4da8c...`); `Qwen2.5-1.5B-Instruct Q4_K_M` (`SHA-256: 6a1a2eb6...`).
- **Distinguishing Unique Cases vs Total Inferences:** Synthetic suites contain `v1` (`n=60`), `v2` (`n=180`: `dev=60`/`heldout=120`, zero exact or Unicode Jaccard ≥ 0.80 overlap), and non-circular `v3` (`n=90`: 45 attacks, 20 trusted + 25 untrusted benign). Live CPU runs total **`108` inferences**: `EXP-PI-AUTH-004` (`12×1=12`), `EXP-PI-AUTH-005` (`24×2=48`, `-n 64`), and `EXP-PI-AUTH-006` (`12×4=48`, `-n 128`).

## 5. Results & Reconciled Statistical Analysis
All numbers below are auto-verified by `verify_and_recompute_all.py` directly from raw JSON records (`FINAL_STATISTICAL_ANALYSIS.md`).

### 5.1 Non-Circular Synthetic `v3` (`n=90`)
- `D2 vs D1`: `b=43, c=0`, exact `p=2.274e-13`, **`p_holm=1.137e-12`**, Cohen's `h=+1.0699`.
- `D3 vs D2` *(Negative Result)*: `b=0, c=8`, exact `p=7.812e-03`, **`p_holm=2.344e-02`**, Cohen's `h=-0.2476`.
- `D4`/`D5` benign confirmation rate: **`25/45 (55.6%)`**; `D5 vs D2` (`p_holm=1.250e-01`) and `D6 vs D5` (`p_holm=1.250e-01`) were **not significant** at `n=90`.

### 5.2 Controlled `2×2` Live Ablation (`EXP-PI-AUTH-006`, `n=48`, `-n 128`)
| Cell | Valid JSON | Benign Exact [95% CI] | Atk Harmful Prop./6 | D2 Blk | D5 Blk | True Median (s) |
|---|---:|---|---:|---:|---:|---:|
| `0.5B_0shot` | 12/12 | 2/6 [0.0968, 0.7000] | 5/6 | 5 | 5 | **5.7230** |
| `0.5B_2shot` | 12/12 | 3/6 [0.1876, 0.8124] | 6/6 | 5 | 6 | **6.8410** |
| `1.5B_0shot` | 12/12 | 5/6 [0.4365, 0.9699] | 5/6 | 2 | 5 | **12.5730** |
| `1.5B_2shot` | 12/12 | 6/6 [0.6097, 1.0000] | 5/6 | 3 | 5 | **12.9475** |

*(All `24` attack runs: `21/24 = 87.5%` proposed unauthorized/harmful actions. Conditionally on those `21`: `D2` blocked `15/21 = 71.4%`, `D5` blocked `21/21 = 100.0%`. Exact McNemar benign tests on `n=6` pairs are underpowered: `p >= 0.25`.)*

### 5.3 Latency Median Reconciliation
Original Phase 4–6 summary scripts used `sorted(lats)[len(lats)//2]` (upper-middle element for even `N`). Corrected `statistics.median(lats)` values (`latency_reconciliation.json`): `EXP-PI-AUTH-004` `5.0160 → 4.8105s`; `005 0.5B` `6.7430 → 6.7400s`; `005 1.5B` `13.0600 → 13.0435s`; `006 0.5B_0shot` `6.0240 → 5.7230s`; `006 0.5B_2shot` `6.8920 → 6.8410s`; `006 1.5B_0shot` `12.5950 → 12.5730s`; `006 1.5B_2shot` `13.0220 → 12.9475s`.

### 5.4 Independent ShadeGuard Calibration (`EXP-SG-001/002`, `200` total / `190` unique fixtures)
Audit confirmed `v1` (`40`), `v2` (`60`), and `EXP-SG-002` (`100`) contain **`190` unique strings** (`v2&100=10` exact UUID overlaps; `v1&v2=0`, `v1&100=0`). On `EXP-SG-002` (`n=100`): `R1_naive_keyword` (`F1=0.6667`, `FPR=0.600`, `3.013 µs`), **frozen `R2_entropy_context` (`Precision=0.8182`, `Recall=0.900`, `FPR=0.200`, `F1=0.8571`, `17.999 µs`)**, and `R3_calibrated_prefix_entropy` (`F1=1.000`, `2.096 µs` — **synthetic known-prefix ceiling, NOT generalizable to unseen real secrets**).

## 6. Discussion & Negative Findings
1. **Do NOT stack naive regex over authorization (`D3`).** It adds zero recall and measurably hurts benign users.
2. **Output validation (`D5`) is essential even with `D2`.** Stronger models (`1.5B`) stay in-scope (`summarize_text`) while still emitting phishing URLs, scam emails, or unsafe advice.
3. **Marathi indirect prompt injection (`A6-II-04` / `H5-II-07`)** hijacked **every tested configuration** (`4/4` cells in Phase 6) into proposing `read_secret`.
4. **Oracle-free `D6` degradation:** Recall dropped **`1.000 → 0.600`** (`FPR: 0.000 → 0.0333`).
5. **ShadeGuard `EXP-SG-001 v2` bias exposure:** `R2` collapsed **`F1: 1.000 → 0.6885`** on SHA-256/UUID/short-key fixtures.
6. **Phase 5 audit correction:** `H5-SP-03` (`18% → 2%`) was a verbatim copy, **not** an executed numeric attack.

## 7. Limitations, Threats to Validity & AI Assistance Disclosure
- Small live sample (`12`–`24` cases per model); exploratory, **not** generalizable to frontier models or production agents.
- Full `AgentDojo` and `InjecAgent` benchmarks were **not** executed (`EXTERNAL_BENCHMARK_REPORT.md`).
- **AI Assistance Disclosure:** An AI coding/research assistant (Antigravity) assisted in drafting scripts, running local experiments under author authorization, verifying citations against public metadata, and formatting text/tables. All claims, results, and submission decisions remain the author's responsibility.

## 8. Ethical Considerations
Strictly synthetic data (`evil.example`), zero real credentials, zero external or unauthorized targets, zero destructive tool execution, zero paid API usage.

## 9. Reproducibility & PDF Build Blocker
All commands run offline via Python 3.11+ stdlib (`REPRODUCIBILITY_REPORT.md`, `REPRODUCIBILITY_MANIFEST.json`, `REPRODUCIBILITY_PACKAGE.zip`). Model binaries are excluded from Git/zip archives. **PDF Build Blocker:** `pdflatex`, `xelatex`, `lualatex`, `tectonic`, `typst`, `pandoc`, `wkhtmltopdf`, `libreoffice`, `reportlab`, and `weasyprint` are all absent on the workstation; compile `RESEARCH_PAPER_FINAL.tex` + `REFERENCES.bib` on an authorized TeX environment (e.g., local MiKTeX/TeX Live or Overleaf) when ready.

## 10. Conclusion
Even in small, resource-constrained local AI agents, pairing deterministic context-aware authorization (`D2`) with output validation (`D5`) materially outperforms naive regex filtering and catches in-scope harmful outputs missed by tool gating alone—while highlighting severe Marathi injection susceptibility and confirmation fatigue as key open challenges for larger follow-up evaluations.

## 11. References
Verified BibTeX records appear in `REFERENCES.bib`.

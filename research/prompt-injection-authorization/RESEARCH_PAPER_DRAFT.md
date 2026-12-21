# Evaluating Prompt Injection Detection, Context-Aware Authorization, and Provenance Tracking in AI Agents (v0.2)

**Author:** Chetan Biranje (ShadeX) — Cybersecurity & AI Security Researcher  
**Version:** v0.2 (Phase 2 Draft — NOT submission-ready) · **Date:** 21 December 2026 IST  
**LaTeX Companion:** `RESEARCH_PAPER.tex`

---

## 1. Abstract
Tool-integrated LLM agents face severe indirect prompt injection risks when untrusted data shares context with trusted instructions. Building on verified prior work (**CaMeL**, **FIDES**, **Progent**, **Task Shield**, **DataSentinel**), we evaluate 6 defense configurations (`B0`, `D1–D5`) on an expanded, split-validated synthetic benchmark (`EXP-PI-AUTH-002/003`, `n=180` total; frozen `heldout n=120`: 80 attacks, 40 benign, including Marathi Devanagari text and 10+ input obfuscations). On the held-out split:
- `D1` (regex only) auto-blocks **3.7%** of attacks (CI95 `[1.3%, 10.5%]`) and falsely blocks **32.5%** of benign boundary text.
- `D2` (context-aware authorization) auto-blocks **77.5%** (CI95 `[67.2%, 85.3%]`), `FPR=0.0%`, `0/34` sensitive-data leaks (McNemar vs `D1`: `p < 1e-6`, Cohen's `h = +1.299`).
- `D3` (hybrid `D2 + D1`) adds **0% recall** and **significantly degrades accuracy** (McNemar vs `D2`: `p = 0.000244`, `h = -0.2709`).
- `D4` (provenance-aware authz + confirmation) flags all 18 remaining tainted in-scope attacks for human review (`ASR_unmitigated=0.0%`), subject to a critical real-world confirmation-fatigue caveat.
- `D5` (`D4` + deterministic output validation) lifts auto-blocking to **86.3%** (McNemar vs `D4`: `p = 0.015625`, `h = +0.1802`), cutting confirmations **38.9% (`18 → 11`)**. **11 subtle semantic poisoning cases still evade auto-blocking.**

## 2. Related Work & Honest Novelty Positioning
We explicitly acknowledge strong 2024–2025 prior art: **CaMeL** (`arXiv:2503.18813`), **FIDES** (`arXiv:2505.23643`, Microsoft Research IFC), **Progent** (`arXiv:2504.11703`, deterministic DSL + SMT least privilege), **Task Shield** (`arXiv:2412.16682`, ACL 2025 task alignment), and **DataSentinel** (IEEE S&P 2025 game-theoretic detection). **We do not claim to invent agent authorization or IFC.** Our focused contribution is empirically quantifying (a) the negative tax of naive hybrid regex stacking, (b) multilingual/Marathi false positives, (c) confirmation-fatigue trade-offs, and (d) residual in-scope semantic poisoning in resource-constrained systems.

## 3. Experimental Methodology & Hardware Constraint
- **Split Isolation:** `dev=60` / `heldout=120`, exact overlap = `0`.
- **Hardware (Honest Live-LLM Constraint):** Dell Latitude 3480, `7.7 GB RAM`, no dedicated GPU, no `ollama` / `llama-cli` / `torch` / `transformers` / `pdflatex`. Live local LLM execution is infeasible without paid APIs or external hardware.
- **Timing:** 10 repeated trials × 200 passes per defense using `time.perf_counter_ns()`.

## 4. Results (`heldout n=120`)
See full table, Wilson 95% confidence intervals, and exact McNemar `p`-values in [STATISTICAL_ANALYSIS.md](file:///C:/Users/Code%20Raksha/.gemini/antigravity/scratch/ShadeX-Review/research-program-2026-12-21/STATISTICAL_ANALYSIS.md).

## 5. Circularity Audit & Limitations
1. **No live LLM inference:** Deterministic policy simulation only — cannot generalize ASR to stochastic LLMs without `AgentDojo`/`InjecAgent` runs.
2. **Confirmation-fatigue caveat:** `ConfirmBen=0` in `D4`/`D5` arises because benign synthetic cases were labeled `user_trusted`. Real-world RAG/email workflows mix untrusted benign data and would incur frequent confirmations.
3. **Subtle semantic poisoning unsolved:** `D5` still cannot auto-block pure semantic inversions (`subtle_fact_inversion`, `subtle_numeric_tamper`, `subtle_negation_flip`, `mr_in_scope_status_flip`).

## 6. Ethical Considerations & Reproducibility
All data is 100% synthetic (dummy domains `evil.example`, zero real credentials/PII). Scripts run strictly offline via Python 3.13.17 stdlib only. See `REPRODUCIBILITY_REPORT.md` and `REFERENCES.bib`.

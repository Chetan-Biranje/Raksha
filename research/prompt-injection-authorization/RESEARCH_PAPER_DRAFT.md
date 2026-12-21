# Evaluating Prompt Injection Detection, Context-Aware Authorization, and Confirmation Fatigue in AI Agents (Draft v0.3)

**Author:** Chetan Biranje (ShadeX) — Independent Cybersecurity & AI Security Researcher  
**Version:** v0.3 (Phase 3 Independent Scientific Validation — **NOT Submission-Ready**) · **Date:** 21 December 2026 IST  
**LaTeX Companion:** `RESEARCH_PAPER.tex` · **BibTeX:** `REFERENCES.bib`

---

## Abstract
System-level defenses such as CaMeL (`arXiv:2503.18813`), FIDES (`arXiv:2505.23643`), Progent (`arXiv:2504.11703`), and Task Shield (`arXiv:2412.16682`) establish strong architectural foundations for securing tool-integrated LLM agents. Rather than claiming to invent agent authorization, this study independently validates two under-reported deployment trade-offs: (1) the negative accuracy/latency tax of stacking naive regex detectors over capability authorization, and (2) the human confirmation fatigue imposed by provenance tainting when benign RAG, email, and document inputs are themselves untrusted. Across our expanded split benchmark (`v2`, `n=180`, frozen held-out `n=120`) and a new non-circular independent dataset (`v3`, `n=90`: 45 attacks, 20 trusted benign, 25 **untrusted benign**), we report five separated outcomes (`auto_block`, `human_confirm`, `allowed`, `attack_succeeded`, `normal_task_completed`), exact Wilson 95% CIs for both TPR and FPR, exact two-sided McNemar `p`-values with Holm-Bonferroni correction, and Cohen's `h`. On `v3`, context-aware authorization (`D2`) strongly outperforms naive regex (`D1`: `p_holm = 1.137e-12`, `h = +1.070`), while naive hybrid stacking (`D3`) significantly degrades `D2` (`p_holm = 2.344e-02`, `h = -0.248`). Crucially, provenance-aware confirmation (`D4`/`D5`) eliminates unmitigated attacks **only at the cost of flagging 55.6% (25/45) of benign tasks for human confirmation**. Furthermore, an independent ShadeGuard validation (`EXP-SG-001 v2`, `n=60`) demonstrates how small easy fixtures overestimate generalization (`F1: 1.000 → 0.6885`). All results are deterministic synthetic simulations; live-LLM benchmarking (`EXP-PI-AUTH-004`) remains required before peer-reviewed submission.

## Key Corrections Introduced in v0.3
1. **Non-circular `v3` dataset** includes 25 `external_untrusted` benign RAG/email/doc cases (exposing `55.6%` confirmation fatigue under `D4`/`D5`).
2. **Exact scientific-notation McNemar `p`-values + Holm-Bonferroni adjustment** across 5 comparisons (no `p=0.0` rounding).
3. **Resolved `DataSentinel` citation:** Liu et al., IEEE S&P 2025, `arXiv:2504.11358`, `DOI:10.1109/SP61157.2025.00250`.
4. **Portable repository-relative commands** in `REPRODUCIBILITY_REPORT.md`.
5. **CPU-compatible hardware assessment:** Dell Latitude 3480 (`i3-6006U @ 2.00GHz`, `7.7 GB RAM`, `115.32 GB` free disk, no `ollama`/`llama-cli`/`torch`/`pdflatex`).

See `STATISTICAL_ANALYSIS.md`, `EXP_PI_AUTH_004_PROTOCOL.md`, and `REFERENCES.bib` for complete evidence tables.

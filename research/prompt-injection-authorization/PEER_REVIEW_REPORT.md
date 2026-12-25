# Simulated Peer-Review Report — AI Security Workshop Reviewer

> **IMPORTANT DISCLOSURE:** This is an **AI-simulated scientific peer review** prepared to strengthen the manuscript prior to real human review. **It is NOT human peer review, NOT peer-reviewed acceptance, and must never be represented as such.**

**Manuscript:** *Security–Utility Trade-offs in Resource-Constrained Local AI Agents: An Exploratory Study of Context-Aware Authorization and Output Validation* (`RESEARCH_PAPER_FINAL.md` / `.tex`)  
**Reviewer Verdict:**
- **For Peer-Reviewed Workshop (e.g., ACM AISec):** **`MAJOR REVISION`**
- **For Archival Open-Science Artifact (e.g., Zenodo DOI):** **`READY AFTER AUTHOR FINAL CHECK & PDF COMPILE`**

## 1. Scores (1–5 Scale, Strict Workshop Standard)
| Criterion | Score | Brief Assessment |
|---|---:|---|
| Originality & Contribution | 2.5 / 5 | Honest positioning vs CaMeL/FIDES/Progent/Task Shield/DataSentinel; strong empirical negative results, but no new formal defense mechanism. |
| Technical Correctness | 4.0 / 5 | Sound policy engine logic, clean SHA-256 provenance, reconciled even-`N` medians (`statistics.median()`), honest denominator separation. |
| Experimental Methodology | 3.0 / 5 | Good non-circular `v3` design and controlled `2×2` ablation (`-n 128` fix); limited by small live sample sizes (`n=12/24`). |
| Statistical Validity | 3.5 / 5 | Exact Wilson 95% CIs, exact two-sided McNemar + Holm-Bonferroni, honest power disclosures (`n=6` benign underpowered). |
| Threat Model & Ethics | 4.0 / 5 | Clear synthetic-only scope (`evil.example`), zero real credentials, zero destructive actions, transparent AI-assistance disclosure. |
| External Validity | 2.0 / 5 | Single model family (`Qwen2.5`), small quantized sizes (`0.5B`/`1.5B`), no direct `AgentDojo`/`InjecAgent` runs. |
| Reproducibility | 4.5 / 5 | Python stdlib only, portable repo-relative commands, `REPRODUCIBILITY_MANIFEST.json`, sanitized `REPRODUCIBILITY_PACKAGE.zip`. |
| Citation Accuracy | 4.0 / 5 | Real verified DOIs/arXiv IDs incl. `DataSentinel` (`10.1109/SP61157.2025.00250`, IEEE S&P 2025). |
| Writing Quality | 4.0 / 5 | Clear, transparent, honest reporting of negative results and limitations. |

## 2. Major Revisions Required (for Workshop Acceptance)
1. **M1 — Live Sample Size & Model Diversity:** Expand beyond `Qwen2.5-0.5B/1.5B` (`n=12/24`) to at least **`n >= 100` unique live tasks** and a second model family (e.g., Llama/Phi/Gemma) to gain statistical power (`p < 0.05`).
2. **M2 — Official External Benchmark Subset:** Execute an adapted, documented subset of `AgentDojo` (`ethz-spylab/agentdojo`, MIT) or `InjecAgent` (`uiuc-kang-lab/InjecAgent`, MIT).
3. **M3 — `EXP-SG-002` Exact Independence Correction:** Audit caught **`10` exact string overlaps** (UUIDs) between `EXP-SG-001 v2` (`60`) and `EXP-SG-002` (`100`) → **`190` unique fixtures across `200` evaluations**, not `200` disjoint strings. Also explicitly isolate `R3` synthetic-prefix circularity.
4. **M4 — Real Unstructured Semantic Evaluation:** Test semantic/numeric consistency without any pre-extracted structured claims or known dummy prefixes.

## 3. Minor Revisions Required
1. **m1 — Compile PDF:** Build `RESEARCH_PAPER_FINAL.pdf` on Overleaf/TeX Live and visually inspect tables, line breaks, and citations.
2. **m2 — Author Metadata & License:** Confirm ORCID (if desired), choose final license (`CC-BY-4.0` for manuscript/data, `MIT` for scripts).
3. **m3 — Public Venue Check:** Re-verify exact `AISec 2027` CFP formatting/page limit when announced.

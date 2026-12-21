# Publication Readiness Assessment — Phase 4 (2026-12-21 IST)

- **Current Status:** **`0` papers ready for final peer-reviewed submission** (improved internal draft `v0.4` with live CPU-LLM pilot evidence underway).
- **Target Planning Milestone:** 25 December 2026 IST (not a guaranteed publication deadline).

## Checklist
- [x] Verified prior-work citations incl. **DataSentinel** (`arXiv:2504.11358`, `DOI:10.1109/SP61157.2025.00250`), **CaMeL**, **FIDES**, **Progent**, **Task Shield**.
- [x] Honest novelty scope (no premature claim of inventing agent authorization/IFC).
- [x] Non-circular independent dataset (`v3`, `n=90`: trusted + untrusted benign).
- [x] Exact Wilson 95% CIs (TPR & FPR), exact McNemar `p`-values + Holm-Bonferroni correction.
- [x] Oracle-free `D6` semantic validation & negative findings reported.
- [x] `EXP-SG-001 v2` held-out bias exposure reported.
- [x] Portable repository-relative reproducibility commands.
- [ ] Full-scale live-LLM `AgentDojo` / `InjecAgent` evaluation (only small local 0.5B CPU pilot executed in Phase 4).
- [ ] PDF compilation (`pdflatex` not installed locally).
- [ ] Final author review & explicit submission approval.

## Recommended First Venue
- **AI Security Workshops (e.g., `AISec@CCS`, NeurIPS AI Security workshops)** after scaling live-LLM evaluation beyond `n=12` pilot. Top-tier flagship venues (USENIX Security 2027 Cycle 2: `26 Jan 2027`; ACM CCS 2027 Cycle 2: ~`Apr 2027`) require multi-model full `AgentDojo` results.

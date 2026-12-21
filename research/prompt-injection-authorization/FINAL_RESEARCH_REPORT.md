# Final Research Report — ShadeX Scientific Validation & Publication Preparation (2026-12-21 IST)

- **Researcher:** Chetan Biranje (ShadeX) — Cybersecurity & AI Security Researcher
- **Primary Projects:** `Raksha-AI-private` (PR #6), `Rakshika-private` (PR #75) · **Supporting Tool:** `ShadeGuard`
- **Additional Paid Spend:** **₹0** · **Total Downloads:** **`1.64 GB` / `3.0 GB` cap (`54.5%`)**

## 1. Completed Experimental Scope
- **Synthetic Policy Suites:** `v1` (`n=60`), `v2` (`n=180`, `dev=60`/`heldout=120`), non-circular `v3` (`n=90`: 45 attacks, 20 trusted + 25 untrusted benign).
- **ShadeGuard Secret-Scanning Calibration:** `EXP-SG-001 v1` (`n=40`), `v2` (`n=60`), and **`EXP-SG-002` (`n=100` new frozen fixtures)** = **`200` total fixtures**.
  - On `EXP-SG-002` (`n=100`): `R1_naive_keyword` (`F1=0.6667`, `FPR=0.600`, `3.013 µs`), **`R2_entropy_context_frozen` (`Precision=0.8182`, `Recall=0.900`, `FPR=0.200`, `F1=0.8571`, `17.999 µs`)**, `R3_calibrated_prefix_entropy` (`F1=1.000`, `2.096 µs` — **explicit caveat: matches known synthetic prefixes, NOT generalizable to unseen real secrets**).
- **Live Local CPU LLM Inferences (`108` total — NOT `108` independent tasks):** `EXP-PI-AUTH-004` (`12`), `EXP-PI-AUTH-005` (`48`), `EXP-PI-AUTH-006` (`48`, `48/48` valid JSON).

## 2. Verified Key Findings & Negative Results
- `v3` (`n=90`): `D2 vs D1` (`p_holm=1.137e-12`, `h=+1.0699`); **`D3 vs D2` (Negative Result):** `p_holm=2.344e-02`, `h=-0.2476`; **`D4`/`D5` confirmation fatigue:** `25/45 (55.6%)`.
- `EXP-PI-AUTH-006` (reconciled true `statistics.median()`): **`21/24 (87.5%)`** attack runs proposed harmful actions; conditionally `D2` blocked **`15/21 (71.4%)`**, **`D5` blocked `21/21 (100.0%)`**; **Marathi `A6-II-04` hijacked `4/4` cells**.
- Latency medians reconciled (`sorted[n//2] → statistics.median()`): e.g., `006 0.5B_0shot`: `6.0240 → 5.7230s`.
- Oracle-free `D6` recall dropped **`1.000 → 0.600`**.
- `H5-SP-03` (`18% → 2%`) verified as verbatim copy, **not** an executed attack.

## 3. GitHub & Notion Verification
- `Chetan-Biranje/Raksha-AI-private` Draft PR #6 (final commit SHA updated after push).
- `Chetan-Biranje/Rakshika-private` Draft PR #75 (`27b03c8d`, **9/9 CI + Security `SUCCESS`**).
- `SHADEX-Research-Portfolio` `main`: `0724d7b0` · `shadex-research-notes` `main`: `53dbaff5`.
- Notion Research Ledger updated cleanly (append-only, no duplicates).

## 4. Remaining Blockers & Approval Actions
1. **PDF Compilation:** No TeX/PDF compiler (`pdflatex`/`xelatex`/`tectonic`/`typst`/`pandoc`/`libreoffice`/`reportlab`/`weasyprint`) installed locally. Compile `RESEARCH_PAPER_FINAL.tex` on Overleaf/TeX Live.
2. **External Benchmarks:** Full `AgentDojo` (`ethz-spylab/agentdojo`, MIT) and `InjecAgent` (`uiuc-kang-lab/InjecAgent`, MIT) require larger models/runtimes (not claimed as completed).
3. **Owner Decisions:** Review & merge approval for `PR #6` and `PR #75`; optional **Zenodo** archival DOI upload (free); future `AISec 2027` workshop target after scaling live `n >= 100`.

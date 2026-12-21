# Author Response to Simulated Peer Review — Phase 8

**Note:** Responds point-by-point to the **AI-simulated review** (`PEER_REVIEW_REPORT.md`).

| Comment | Status | Exact Action Taken / Justification |
|---|---|---|
| **M1 — Live sample size & model diversity** | Deferred (Future Work) | Honestly retained as an exploratory study (`108` live inferences across `Qwen2.5-0.5B/1.5B`). Scaling to `n >= 100` unique tasks and additional model families is planned future work (hardware/budget constrained at ₹0 on `i3-6006U` CPU). |
| **M2 — Official external benchmark subset** | Deferred (Future Work) | Verified official MIT repos (`ethz-spylab/agentdojo`, `uiuc-kang-lab/InjecAgent`) without claiming unexecuted benchmark runs. |
| **M3 — `EXP-SG-002` 10-UUID overlap & `R3` caveat** | **RESOLVED NOW** | Live audit confirmed `v1&v2=0`, `v1&100=0`, **`v2&100=10`** → **`190` unique fixtures across `200` total evaluations**. Updated `RESEARCH_PAPER_FINAL.md` and `.tex` with exact unique count and explicit `R3` synthetic-prefix ceiling caveat. |
| **M4 — Oracle-free semantic evaluation** | **Documented** | Phase 4 `exp_semantic_no_oracle.py` already demonstrated recall dropping `1.000 → 0.600` without oracle labels; preserved as core negative result. |
| **m1 — PDF compilation** | Blocker Documented | No local TeX/PDF toolchain installed; portable `RESEARCH_PAPER_FINAL.tex` + `REFERENCES.bib` packaged inside `REPRODUCIBILITY_PACKAGE.zip` for 1-click Overleaf/TeX Live compilation. |
| **m2 — License & ORCID** | Ready for Owner Decision | Suggested `CC-BY-4.0` (manuscript/datasets) + `MIT` (scripts) documented in `PUBLICATION_METADATA.md`. |
| **m3 — AISec 2027 CFP** | Tracked | `PUBLICATION_ROADMAP.md` notes AISec 2026 passed (`24 Jul 2026`) and AISec 2027 CFP is pending. |

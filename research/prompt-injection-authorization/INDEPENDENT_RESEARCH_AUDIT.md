# Independent Research Audit — Final Verification (2026-12-21 IST)

- **Auditor Role:** Self-audit / author-assisted reproducible verification (NOT third-party peer review).
- **Verified Official Benchmark Repositories:**
  - `ethz-spylab/agentdojo` — License: **`MIT`**, Stars: `1158`, Last pushed: `2026-06-02`
  - `uiuc-kang-lab/InjecAgent` — License: **`MIT`**, Stars: `199`, Last pushed: `2024-07-02`
- **Verified Active ShadeX Research Repositories:**
  - `Chetan-Biranje/SHADEX-Research-Portfolio` `main` HEAD: `0724d7b05d0402be0569782e3a51c5a293972023`
  - `Chetan-Biranje/shadex-research-notes` `main` HEAD: `53dbaff52baf279ab9bf1797bf1171990a9d8139`
  - `Chetan-Biranje/Raksha-AI-private` Draft PR #6: `5109f5f009cd30ce18cbf20a624c56284223d752` (`58` files)
  - `Chetan-Biranje/Rakshika-private` Draft PR #75: `27b03c8d7497755315d04bf9f4f84ba920dcaf6c` (`9/9` CI + Security `SUCCESS`)

## Checks Verified
1. **Unique Cases vs Total Inferences:** Correctly separated (`108` live inferences = `12×1` + `24×2` + `12×4`; **not** `108` independent tasks).
2. **Latency Medians Reconciled:** Old `sorted[n//2]` upper-middle bug corrected to `statistics.median()` across all 7 live series (`latency_reconciliation.json`).
3. **Dataset Leakage Check (`v2`):** `exact_text_overlap = 0`, Unicode Jaccard `>= 0.80` near-duplicates `= []` (fixed Latin-only tokenizer bug).
4. **Circularity Check (`v3`):** Added `25` `external_untrusted` benign cases — exposed **`55.6%`** confirmation fatigue under `D4`/`D5`.
5. **Oracle Assumption Check (`D6`):** Removed oracle claim labels — recall dropped **`1.000 → 0.600`**, FPR `0.000 → 0.0333`.
6. **Phase 5 Semantic Audit:** `H5-SP-03` (`18% → 2%`) verified as verbatim copy, **not** an executed numeric attack.
7. **Phase 5 Marathi Truncation:** `-n 64` cut `H5-BU-05` mid-JSON; fixed in Phase 6 (`-n 128` → **`48/48` valid JSON**).
8. **ShadeGuard Overfitting Exposure:** `EXP-SG-001 v2` (`n=60`) dropped `R2 F1: 1.000 → 0.6885`; independent `EXP-SG-002` (`n=100`) executed below.
9. **Resource Restrictions:** Total downloads **`1.64 GB` / `3.0 GB` cap (`54.5%`)**, **₹0** additional expenditure, zero model binaries committed to Git or ZIP.

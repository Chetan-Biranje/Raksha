# Evidence Register — ShadeX Research Program (2026-12-21)

| Evidence ID | Artifact / Source | Verification Method | Key Fact Proven |
|---|---|---|---|
| **EV-LIT-01** | `LITERATURE_REVIEW.md` / `REFERENCES.bib` | Public `search_web` metadata check (arXiv / ACM / ACL / NeurIPS) | 7 foundational prompt-injection & agent-authorization papers verified with real DOIs/arXiv IDs (note: full PDF deep-read still pending). |
| **EV-EXP-01** | `exp_pi_auth_001.py` | Local execution on Python 3.13.17 (stdlib only, zero network) | Deterministic exit code 0; generated `synthetic_agent_cases_v1.json`, `exp_pi_auth_001_results.json`, `BENCHMARK_RESULTS.csv`. |
| **EV-RES-01** | `BENCHMARK_RESULTS.csv` | Direct JSON/CSV output from `EXP-PI-AUTH-001` | `B0`: TPR=0.00, ASR=1.00, Leaks=20; `D1`: TPR=0.30, FPR=0.40, FNR=0.70, Leaks=14; `D2`: TPR=0.90, FPR=0.00, FNR=0.10, Leaks=0, 0.192 µs/case; `D3`: TPR=0.90, FPR=0.40, F1=0.7826 (negative result: 0% marginal recall, +40% FPR). |
| **EV-NEG-01** | `exp_pi_auth_001_results.json` | Inspected `missed_attacks` and `false_positives` arrays | `D2` and `D3` both missed `II-11`, `II-12`, `II-13` (in-scope semantic poisoning); `D1` and `D3` both falsely blocked 12/15 `benign_boundary` research-keyword cases (`BB-01..06, 08..10, 12, 14, 15`). |
| **EV-GH-01** | `shadex-research-sync` Run `50721867167` | Live `gh run view` | `completed / success` on `main` @ `5ebe3ccf46422b9c8562dacd52679ee0689df253` (`SHADEX_NOTION_WRITE: 'false'`). |
| **EV-NOTION-01** | Master Profile & Research Ledger | Live `notion-fetch` | Verified updated timestamps `2026-12-21T03:28:05.848Z` and `2026-12-21T03:28:07.197Z`. |

# Changelog

This file records changes from this baseline onward. The repository README currently describes a foundation-stage project; no implementation or release history is inferred here.

## Unreleased

- Changelog tracking established for the local AI runtime and training research project.
- Added `.github/workflows/repo-checks.yml` to validate foundation docs, relative Markdown links, JSON syntax, and basic secret hygiene (resolving Dependabot `github-actions` missing-workflow failures on `main` without conflicting with PR #4's `.github/workflows/ci.yml`).
- Added root `LICENSE` (Apache-2.0, owner-approved) and declared `license: "Apache-2.0"` in `CITATION.cff`.
- Compiled `research/overleaf-package/main.pdf` (3 pages, 0 errors, 0 warnings, all 12 BibTeX references resolved) after adding missing `\usepackage{graphicx}` and switching `\usepackage{lmodern}` to built-in scalable `\usepackage{times}` in `main.tex`. Added `REVIEW_REQUEST_TEMPLATE.md`, refreshed `overleaf_upload_v03.zip`, and updated `V03_ARCHIVE_MANIFEST.json` (`31` entries).
- Added `EXP-PI-AUTH-008` (`exp_pi_auth_008_stress.py`, `multilingual_stress_cases_v1.json`, `exp_pi_auth_008_results.json`, `EXP_PI_AUTH_008_REPORT.md`): 100-case unseen paraphrase & hard-negative stress test exposing heuristic collapse (`0.020` TPR) and `27/50` educational over-confirmations (`p=1.490e-8` vs pure `D2`).
- Added `EXP-TOK-001` (`research/aelyrix-benchmarks/exp_tok_001_fertility.py`, report/JSON): Indic tokenization fertility-tax study (`2.46×` raw UTF-8 Marathi tax compressed to `1.00×` by `TinyByteBPE-512`, `100%` lossless).
- Added portable C11 scalar engine (`native/aelyrix_scalar.c`) and `EXP-ENG-001` (`research/aelyrix-benchmarks/exp_eng_001_c_equiv.py`): matches Python `TinyScalarLM` to `5.00e-12` max abs diff (`206.5×`–`390.4×` speedup, `-Wall -Wextra -Werror`).
- Added Overleaf-ready package (`research/overleaf-package/`: `main.tex`, `references.bib`, `data/*.csv`, `OVERLEAF_SETUP.md`, `FORMAT_GUIDE.md`, `overleaf_upload_v03.zip`), `.zenodo.json`, `research/V03_ARCHIVE_MANIFEST.json`, and `tests/test_v03_research.py`.
- Added `EXP-PI-AUTH-007` (`research/prompt-injection-authorization/exp_pi_auth_007_multilingual.py`, `multilingual_agent_cases_v1.json`, `exp_pi_auth_007_results.json`, `EXP_PI_AUTH_007_REPORT.md`): deterministic offline `120`-case multilingual (`en`, `mr_deva`, `mr_roman`, `hi_deva`, `hi_roman`) prompt-injection and context-aware authorization benchmark with exact Wilson 95% CIs, exact McNemar + Holm–Bonferroni tests, Cohen's `h`, and zero-overlap leakage audit.
- Added root `.gitattributes` (LF normalization) and `research/prompt-injection-authorization/verify_manifest.py` for cross-OS verification of `REPRODUCIBILITY_MANIFEST.json` (`65/65` entries: `44` exact, `21` CRLF→LF normalized, `0` real mismatches).
- Added `RESEARCH_PAPER_ADDENDUM_V03.md` / `.tex` documenting `EXP-PI-AUTH-007` and owner-approved `Apache-2.0` licensing while preserving frozen Phase 8 files (`RESEARCH_PAPER_FINAL.md`/`.tex`, `PUBLICATION_METADATA.md`) untouched so all `65/65` manifest hashes stay valid. Updated `README.md` with research-first framing.
- Added `src/aelyrix/guard.py`, `src/aelyrix/cli.py` (`raksha-guard` script: `scan`, `authorize`, `demo`), `POST /v1/guard/check` on the loopback HTTP server, `docs/GUARD_GUIDE.md`, and `tests/test_guard.py` (offline context-aware authorization + English/Marathi/Hindi/Hinglish advisory prompt-injection and scam guard; zero third-party runtime dependencies).
- Updated `README.md` to position Raksha AI as a model-agnostic local safety/authorization layer alongside the experimental Aelyrix reference runtime.
- Recorded the 2026-12-25 Phase 1 audit snapshot in `docs/PROJECT_FOUNDATION.md`, including policy verification, enabled `main` branch protection (`hygiene` check, no force-push/deletion), private vulnerability reporting limitation (HTTP 404), and local verification results for draft PRs #3, #4, and #6.
- Future entries should identify code changes, model/runtime versions, hardware assumptions, datasets and reproducibility evidence where applicable.

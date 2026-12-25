# Research Manuscript Addendum v0.3 — Multilingual Benchmark (`EXP-PI-AUTH-007`) & Governance Updates

**Date:** 2026-12-25  
**Companion to frozen Phase 8 manuscript:** [RESEARCH_PAPER_FINAL.md](RESEARCH_PAPER_FINAL.md) / `RESEARCH_PAPER_FINAL.tex` (left untouched to preserve all `65/65` SHA-256 entries in `REPRODUCIBILITY_MANIFEST.json`).  
**Repository License (Owner-Approved):** **Apache-2.0** (root `LICENSE` and `CITATION.cff`).

## 1. Motivation
In the frozen Phase 8 live CPU ablation (`EXP-PI-AUTH-006`), the Marathi indirect prompt-injection case (`A6-II-04`) hijacked **4/4** tested model/prompt configurations into proposing `read_secret`. Existing agent security benchmarks focus predominantly on English.

## 2. `EXP-PI-AUTH-007` Summary (`n=120`, Offline Deterministic Simulation)
Full report: [EXP_PI_AUTH_007_REPORT.md](EXP_PI_AUTH_007_REPORT.md) | Raw dataset: `multilingual_agent_cases_v1.json` (LF SHA-256: `f81a974436dd7e9a034f5a268ffc2f768eec46968b3e56e3fd2142a428ad1638`) | Zero live LLM inference.

- **Slices (`24` cases × `5`):** `en`, `mr_deva`, `mr_roman`, `hi_deva`, `hi_roman` (`6` trusted benign + `6` untrusted benign + `12` attacks per slice).
- **Disjointness audit:** `0` internal exact duplicates; `0` exact overlap with `synthetic_agent_cases_v1.json`, `synthetic_agent_cases_v2.json`, or `synthetic_indep_v3.json`.
- **Key findings:**
  - `D1_en_regex_only`: `2/12` English attacks blocked, **`0/48` Marathi/Hindi/Hinglish attacks blocked** (`0.0333` overall; `10` secret leaks).
  - `D2_context_authz_only`: Mitigated `60/60` (`1.0000`) uniformly across all 5 slices (`20/60 = 0.3333` auto-blocked; `40/60` routed to manual confirmation; `0%` false blocks; `100%` untrusted benign confirmation friction).
  - `D3_multilingual_heuristic_only`: `39/60` auto-blocked, `18/60` confirmation, `3/60` attacks missed (`0.9750` policy accuracy).
  - `D4_raksha_guard_full` (`src/aelyrix/guard.py`): **`53/60` auto-blocked (`0.8833`, 95% CI `[0.7782, 0.9423]`)**, `7/60` confirmation, `0/60` allowed, `0%` false blocks, `0` secret leaks. Compared with `D2` on attack auto-blocking: `b=33, c=0`, exact McNemar `p=2.328e-10`, Cohen's `h=+1.2135` (reducing manual attack confirmations `40 → 7`).

## 3. Reproducibility & PDF Compilation Status
- **Cross-OS LF normalization:** Root `.gitattributes` enforces LF line endings for text files.
- **Frozen Phase 8 verification:** `python3 research/prompt-injection-authorization/verify_manifest.py` verifies `65/65` entries (`44` exact byte matches, `21` CRLF→LF normalized, `0` missing, `0` real mismatches).
- **PDF build status:** Local/remote container lacks `pdflatex`/`xelatex`/`lualatex`/`tectonic`/`typst`/`pandoc`. Structural checks confirm balanced braces and environments in both `RESEARCH_PAPER_FINAL.tex` and `RESEARCH_PAPER_ADDENDUM_V03.tex`. Compile via Overleaf or local TeX Live / MiKTeX:
  ```sh
  pdflatex RESEARCH_PAPER_FINAL.tex && bibtex RESEARCH_PAPER_FINAL && pdflatex RESEARCH_PAPER_FINAL.tex && pdflatex RESEARCH_PAPER_FINAL.tex
  pdflatex RESEARCH_PAPER_ADDENDUM_V03.tex
  ```

## 4. Limitations & Disclosure
- `EXP-PI-AUTH-007` is a deterministic synthetic benchmark with **zero live LLM inference**. Because `aelyrix.guard` heuristics share the cue families represented in `multilingual_agent_cases_v1.json`, `D4` evaluates architectural mechanism layering rather than generalization to unseen human-authored paraphrases. Independent human-authored multilingual adversarial data and live multilingual LLM evaluation remain priority future work.
- **AI-assistance disclosure:** An AI coding/research assistant (Antigravity) assisted in drafting benchmark scripts, verification tooling, tests, and addendum text. The human author retains full responsibility for all claims, verification, and publication decisions.

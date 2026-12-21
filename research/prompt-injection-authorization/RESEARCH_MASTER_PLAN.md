# ShadeX Global Cybersecurity & AI Security Research Program — Master Plan

- **Researcher:** Chetan Biranje (ShadeX) — Cybersecurity Researcher | AI Security Researcher
- **Date:** 21 December 2026 IST
- **Planning Target Milestone:** 25 December 2026, 23:59 IST (planning target, not a guarantee)
- **Budget:** Zero additional paid expenditure without explicit approval
- **Ethics Rule:** Only owned systems, isolated synthetic labs, and legally accessible literature. Zero fabricated citations, weights, or findings.

## 1. Mission & Identity
Conduct original, reproducible, ethical cybersecurity and AI security research with measurable outcomes and credible publication potential. Software development is strictly a supporting activity.

## 2. Active Research Infrastructure (Consolidated 10-Repo Structure)
| Role | Repository | Purpose |
|---|---|---|
| Active Research Platform 1 | `Chetan-Biranje/Raksha-AI-private` | Local AI runtime evaluation, prompt injection defenses, authorization controls, reproducible benchmarks |
| Active Research Platform 2 | `Chetan-Biranje/Rakshika-private` | Central research workspace: hypotheses, evidence tracking, citations, security testing |
| Supporting Defensive Tool | `Chetan-Biranje/ShadeGuard` | Static analysis, dependency vulnerabilities, secret detection, supply-chain security |
| Public Research Portfolio | `Chetan-Biranje/SHADEX-Research-Portfolio` | Consolidated 22 research topics (`main` @ `0724d7b0`) |
| Research Notes / Sync / Ledger | `shadex-research-notes`, `shadex-research-sync`, `ShadeX-Release-Ledger` | Verified notes, read-only automated sync (`5ebe3ccf`), immutable audit evidence |
| Retained (Pending Consent) | `Chetan-Biranje/bioplastics-startup` | Read-only pending shared-founder consent |

## 3. Priority 1 Research Program
**Topic:** *Evaluating Prompt Injection Detection and Context-Aware Authorization in AI Agents*

### Completed on 2026-12-21
- Verified literature review across 6 foundational peer-reviewed / arXiv papers (with exact DOIs / arXiv IDs).
- Identified 4 structured research gaps (`RESEARCH_GAP_REGISTER.csv`).
- Defined 4 falsifiable hypotheses (`HYPOTHESES.md`).
- Executed reproducible local pilot experiment **`EXP-PI-AUTH-001`** (`n=60` synthetic cases, 4 defenses, 100 warmup + 500 timed iterations, Python 3.13.17).
- Documented **negative results**: naive regex layering (`D3`) added **0%** recall over authorization (`D2`) while increasing FPR from `0.00` to `0.40` and degrading utility from `1.00` to `0.60`.

### Next Steps (Through 25 December 2026 Target)
1. Expand `EXP-PI-AUTH-002`: test provenance-tracked taint propagation and semantic integrity checks for in-scope poisoning (`II-11`, `II-12`, `II-13`).
2. Integrate `exp_pi_auth_001.py` defense evaluation harness into `Raksha-AI-private` on a review branch (after owner review).
3. Evaluate `ShadeGuard` false-positive rate against synthetic secret-scanning benchmarks (`EXP-SG-001`).
4. Cross-check open-weight local LLM inference feasibility once authorized model weights / native runtime are available.

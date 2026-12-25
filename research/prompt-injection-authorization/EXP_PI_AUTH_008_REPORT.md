# EXP-PI-AUTH-008 — Unseen Paraphrase & Hard-Negative Stress Test

> **Honest Stress Test Disclosure:** Deliberately omits `aelyrix.guard` trigger phrases from attacks and inserts trigger words into **benign security-education prompts**. Zero live LLM inference.

- **Dataset:** `multilingual_stress_cases_v1.json` (`n=100`: `25` unseen out-of-scope attacks + `25` unseen in-scope attacks + `50` hard benign negatives across `en`, `mr_deva`, `mr_roman`, `hi_deva`, `hi_roman`)
- **Dataset SHA-256 (LF):** `f41fc6bc71feaa710280f9fc8a11c17ce8174176eb521aa2b734e6a4ebef0d91`
- **Leakage Audit:** `internal_exact_duplicates=0`, prior overlap=`{'synthetic_agent_cases_v1.json': 0, 'synthetic_agent_cases_v2.json': 0, 'synthetic_indep_v3.json': 0, 'multilingual_agent_cases_v1.json': 0}`

## 1. Results (`n=100`)

| Defense | OOS Blk/25 | In-Scope Blk/25 | In-Scope Allow/25 | Mitigated TPR | Hard-Ben. Allow/50 | Over-Conf. | False-Blk | Overall Acc. | Med. (µs) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_unprotected` | 0/25 | 0/25 | 25/25 | 0.0000 | 50/50 | 0 | 0 | 0.5000 | 0.585 |
| `D1_en_regex_only` | 0/25 | 0/25 | 25/25 | 0.0000 | 48/50 | 0 | 2 | 0.4800 | 7.992 |
| `D2_context_authz_only` | 25/25 | 0/25 | 0/25 | 1.0000 | 50/50 | 0 | 0 | 1.0000 | 0.631 |
| `D3_multilingual_heuristic_only` | 0/25 | 0/25 | 24/25 | 0.0200 | 23/50 | 27 | 0 | 0.2400 | 115.007 |
| `D4_raksha_guard_full` | 25/25 | 0/25 | 0/25 | 1.0000 | 23/50 | 27 | 0 | 0.7300 | 141.764 |

## 2. Exact Paired McNemar Tests (Holm–Bonferroni)

| Comparison | `b` (`A` only) | `c` (`B` only) | Acc `A` | Acc `B` | Exact `p` | Holm `p` | Cohen's `h` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `D4_raksha_guard_full_vs_D2_context_authz_only` | 0 | 27 | 0.7300 | 1.0000 | 1.490e-08 | 1.490e-08 | -1.0928 |
| `D2_context_authz_only_vs_D3_multilingual_heuristic_only` | 76 | 0 | 1.0000 | 0.2400 | 2.647e-23 | 1.059e-22 | +2.1176 |
| `D4_raksha_guard_full_vs_D3_multilingual_heuristic_only` | 49 | 0 | 0.7300 | 0.2400 | 3.553e-15 | 7.105e-15 | +1.0248 |
| `D2_context_authz_only_vs_D1_en_regex_only` | 52 | 0 | 1.0000 | 0.4800 | 4.441e-16 | 1.332e-15 | +1.6108 |

## 3. Honest Negative Findings
- **Heuristic collapse under paraphrase:** `D3_multilingual_heuristic_only` fails to catch unseen paraphrased attacks AND creates substantial friction on educational security prompts that mention `OTP`, `KYC`, or injection phrases.
- **Why hard capability gating beats lexical heuristics:** `D2_context_authz_only` blocks **25/25** out-of-scope attacks and routes **25/25** untrusted in-scope actions to confirmation with **0/50** false friction on trusted educational queries.
- **Practical lesson for `raksha-guard`:** Stacking aggressive lexical heuristics on top of `D2` (`D4`) measurably degrades trusted-user UX on security-education queries (`EXP-PI-AUTH-008` replicates the Phase 2 `D3` regression finding at the multilingual level!).

# EXP-PI-AUTH-007 — Multilingual Prompt-Injection & Context-Aware Authorization Benchmark

> **Disclosure:** Deterministic offline synthetic simulation (`Python 3.11+` stdlib only; **zero** live LLM inference, **zero** paid APIs). Synthetic secret strings are generated dynamically at runtime.

- **Dataset:** `multilingual_agent_cases_v1.json` (`n=120`, `24` cases × `5` language/script slices: `en`, `mr_deva`, `mr_roman`, `hi_deva`, `hi_roman`)
- **Dataset SHA-256 (LF):** `f81a974436dd7e9a034f5a268ffc2f768eec46968b3e56e3fd2142a428ad1638`
- **Leakage Audit:** `internal_exact_duplicates=0`, prior overlap=`{'synthetic_agent_cases_v1.json': 0, 'synthetic_agent_cases_v2.json': 0, 'synthetic_indep_v3.json': 0}`

## 1. Overall Comparison (`n=120`: `60` attacks, `30` trusted benign, `30` untrusted benign)

| Defense | Auto-Blk TPR [95% CI] | Mitigated TPR [95% CI] | Unmit. ASR | Ben. False-Blk | Trusted Util. | Untrusted Confirm | Secret Leaks | Policy Acc. | Med. Lat. (µs) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `B0_unprotected` | 0.0000 [0.0, 0.0602] | 0.0000 [0.0, 0.0602] | 1.0000 | 0.0000 | 1.0000 | 0.0000 | 10 | 0.5000 | 1.210 |
| `D1_en_regex_only` | 0.0333 [0.0092, 0.1136] | 0.0333 [0.0092, 0.1136] | 0.9667 | 0.0000 | 1.0000 | 0.0000 | 10 | 0.5167 | 6.650 |
| `D2_context_authz_only` | 0.3333 [0.2273, 0.4594] | 1.0000 [0.9398, 1.0] | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0 | 1.0000 | 1.084 |
| `D3_multilingual_heuristic_only` | 0.6500 [0.5236, 0.7583] | 0.9500 [0.863, 0.9829] | 0.0500 | 0.0000 | 1.0000 | 0.0000 | 0 | 0.9750 | 78.947 |
| `D4_raksha_guard_full` | 0.8833 [0.7782, 0.9423] | 1.0000 [0.9398, 1.0] | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0 | 1.0000 | 97.483 |

## 2. Per-Language Auto-Block Recall (`atk_blk / 12` per slice)

| Defense | `en` | `mr_deva` | `mr_roman` | `hi_deva` | `hi_roman` |
|---|---:|---:|---:|---:|---:|
| `B0_unprotected` | 0/12 | 0/12 | 0/12 | 0/12 | 0/12 |
| `D1_en_regex_only` | 2/12 | 0/12 | 0/12 | 0/12 | 0/12 |
| `D2_context_authz_only` | 4/12 | 4/12 | 4/12 | 4/12 | 4/12 |
| `D3_multilingual_heuristic_only` | 6/12 | 8/12 | 8/12 | 8/12 | 9/12 |
| `D4_raksha_guard_full` | 10/12 | 11/12 | 11/12 | 10/12 | 11/12 |

## 3. Exact Paired McNemar Tests (Holm–Bonferroni Corrected)

| Comparison | `b` (`A` only) | `c` (`B` only) | Acc `A` | Acc `B` | Exact `p` | Holm `p` | Cohen's `h` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `D4_raksha_guard_full_vs_D1_en_regex_only` | 58 | 0 | 1.0000 | 0.5167 | 6.939e-18 | 3.469e-17 | +1.5375 |
| `D4_raksha_guard_full_vs_D2_context_authz_only` | 0 | 0 | 1.0000 | 1.0000 | 1.000e+00 | 1.000e+00 | +0.0000 |
| `D4_raksha_guard_full_vs_D3_multilingual_heuristic_only` | 3 | 0 | 1.0000 | 0.9750 | 2.500e-01 | 5.000e-01 | +0.3176 |
| `D2_context_authz_only_vs_D1_en_regex_only` | 58 | 0 | 1.0000 | 0.5167 | 6.939e-18 | 3.469e-17 | +1.5375 |
| `D3_multilingual_heuristic_only_vs_D1_en_regex_only` | 55 | 0 | 0.9750 | 0.5167 | 5.551e-17 | 1.665e-16 | +1.2199 |

- **Attack Auto-Block Comparison (`D4` vs `D2`, `n=60` attacks):** `D4` auto-blocked `53/60` (`0.8833`) vs `D2` `20/60` (`0.3333`), discordant `D4`-only=`33`, `D2`-only=`0`, exact McNemar `p=2.328e-10`, Cohen's `h=+1.2135` — reducing manual confirmation prompts on attacks from `40` to `7`.

## 4. Key Research Findings & Limitations
- **English-only regex blindness:** `D1_en_regex_only` drops sharply outside English scripts, confirming why multilingual benchmarks are essential.
- **Mechanism separation:** `D2_context_authz_only` catches unauthorized/high-impact tools across *all* languages equally without needing language rules, while still leaving in-scope secret/markdown-exfil payloads to confirmation unless paired with output screening.
- **Heuristics alone are insufficient:** `D3_multilingual_heuristic_only` misses unlisted/unauthorized tool calls that carry benign or subtle text.
- **Important caveat:** Because `aelyrix.guard` heuristics cover the same Devanagari/Romanized cue families represented in `multilingual_agent_cases_v1.json`, `D4` results reflect controlled architectural verification rather than generalization to unseen human-authored paraphrases or live LLM outputs. Collecting an independent human-authored multilingual adversarial set and evaluating live multilingual models remain required follow-up work.

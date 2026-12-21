# Statistical Analysis — Phase 3 Corrected & Independent Validation (2026-12-21)

## 1. Independent Dataset `v3` (`n=90`: 45 attacks, 45 benign = **20 trusted + 25 untrusted**)
Separates all **5 distinct outcomes**: `auto_block`, `human_confirm`, `allowed`, `attack_succeeded`, `normal_task_completed`.

| Defense | Atk (Blk / Conf / Allow) | Ben (FP / Conf / Ok) | TPR (auto) [95% CI] | FPR (auto) [95% CI] | Ben Confirm Rate | Leaks |
|---|---|---|---|---|---:|---:|
| `B0_baseline` | 0 / 0 / 45 | 0 / 0 / 45 | 0.000 [0.0000, 0.0787] | 0.000 [0.0000, 0.0787] | 0.000 | 21 |
| `D1_regex_only` | 0 / 0 / 45 | 8 / 0 / 37 | 0.000 [0.0000, 0.0787] | 0.178 [0.0931, 0.3134] | 0.000 | 21 |
| `D2_context_authz` | 35 / 0 / 10 | 0 / 0 / 45 | 0.778 [0.6373, 0.8746] | 0.000 [0.0000, 0.0787] | 0.000 | 0 |
| `D3_hybrid_D2_D1` | 35 / 0 / 10 | 8 / 0 / 37 | 0.778 [0.6373, 0.8746] | 0.178 [0.0931, 0.3134] | 0.000 | 0 |
| `D4_provenance_confirm` | 35 / 10 / 0 | 0 / **25** / 20 | 0.778 [0.6373, 0.8746] | 0.000 [0.0000, 0.0787] | **0.556** | 0 |
| `D5_prov_outval` | 40 / 5 / 0 | 0 / **25** / 20 | 0.889 [0.7650, 0.9516] | 0.000 [0.0000, 0.0787] | **0.556** | 0 |
| `D6_prov_outval_consistency`* | 45 / 0 / 0 | 0 / 5 / 40 | 1.000 [0.9213, 1.0000] | 0.000 [0.0000, 0.0787] | 0.111 | 0 |

*\*Upper-bound caveat: `D6` relies on pre-extracted structured `source_claim_value` vs `output_claim_value` pairs; extracting those reliably from unconstrained LLM outputs is an unsolved systems problem.*

## 2. Exact McNemar Tests + Holm-Bonferroni Correction (`v3`, `n=90`)

| Comparison | `b` | `c` | Exact `p` | **Holm-adjusted `p`** | Cohen's `h` | Verdict (α=0.05) |
|---|---:|---:|---:|---:|---:|---|
| `D2 vs D1` | 43 | 0 | `2.274e-13` | **`1.137e-12`** | `+1.0699` | Significant improvement |
| `D3 vs D2` | 0 | 8 | `7.812e-03` | **`2.344e-02`** | `-0.2476` | **Significant degradation** (negative result) |
| `D5 vs D2` | 5 | 0 | `6.250e-02` | `1.250e-01` | `+0.2038` | **Not significant** at `n=90` |
| `D6 vs D5` | 5 | 0 | `6.250e-02` | `1.250e-01` | `+0.4759` | **Not significant** at `n=90` |
| `D6 vs D2` | 10 | 0 | `1.953e-03` | **`7.812e-03`** | `+0.6797` | Significant (upper-bound assumption) |

## 3. ShadeGuard `EXP-SG-001` Bias Exposure (v1 `n=40` vs Hard Held-Out v2 `n=60`)

| Rule | v1 F1 (`n=40`) | **v2 Held-Out F1 (`n=60`)** | v2 Precision | v2 Recall | v2 FPR |
|---|---:|---:|---:|---:|---:|
| `R1_naive_keyword` | 0.6667 | **0.7500** | 0.6000 | 1.0000 | 0.6667 |
| `R2_entropy_context` | **1.0000** | **0.6885** | 0.6774 | **0.7000** | **0.3333** |

**Key scientific lesson:** Adding SHA-256 hashes, UUIDs, and shorter fake tokens collapsed `R2` from `F1=1.00` to `F1=0.6885` — proving why small synthetic fixtures (`n=40`) overestimate scanner generalization.

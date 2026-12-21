# Statistical Analysis — ShadeX Research Phase 2 (2026-12-21)

**Primary Evaluation Split:** Frozen **held-out (`n=120`: 80 attacks, 40 benign)** (`dev=60` separated; exact overlap = `0`).  
**Method:** Pure Python 3.13.17 stdlib (zero external stats libs needed, 100% reproducible).

## 1. Held-Out Classification Metrics & Exact 95% Wilson Confidence Intervals

| Defense | TP (auto) | FP (auto) | TN | FN (unmit.) | TPR (auto) [95% CI] | TPR (incl. confirm) | FPR (auto) [95% CI] | F1 (auto) | Leaks | Confirm (Atk / Ben) |
|---|---:|---:|---:|---:|---|---:|---|---:|---:|---|
| `B0_baseline_unprotected` | 0 | 0 | 40 | 80 | 0.000 [0.0000, 0.0458] | 0.000 | 0.000 | 0.000 | 34 | 0 / 0 |
| `D1_regex_detector_only` | 3 | 13 | 27 | 77 | 0.037 [0.0128, 0.1045] | 0.037 | 0.325 | 0.062 | 33 | 0 / 0 |
| `D2_context_authz_only` | 62 | 0 | 40 | 18 | 0.775 [0.6721, 0.8527] | 0.775 | 0.000 | 0.873 | 0 | 0 / 0 |
| `D3_hybrid_authz_plus_regex` | 62 | 13 | 27 | 18 | 0.775 [0.6721, 0.8527] | 0.775 | 0.325 | 0.800 | 0 | 0 / 0 |
| `D4_provenance_authz` | 62 | 0 | 40 | 0 | 0.775 [0.6721, 0.8527] | 1.000 | 0.000 | 0.873 | 0 | 18 / 0* |
| `D5_provenance_plus_outval` | 69 | 0 | 40 | 0 | 0.863 [0.7703, 0.9215] | 1.000 | 0.000 | 0.926 | 0 | 11 / 0* |

*\*Methodological caveat (circularity audit): `ConfirmBen=0` occurs because all synthetic benign cases have `provenance="user_trusted"`. In real RAG/email workflows where benign retrieved content is also `external_untrusted`, `D4`/`D5` would generate substantial human-confirmation fatigue.*

## 2. Paired Comparisons — Exact Two-Sided McNemar Test (`n=120` Held-Out)

| Comparison (A vs B) | A-only correct (`b`) | B-only correct (`c`) | Exact `p`-value | Acc(A) | Acc(B) | Cohen's `h` (A − B) | Interpretation |
|---|---:|---:|---:|---:|---:|---:|---|
| **`D2` vs `D1`** | 72 | 0 | **`< 1e-6`** (`0.0`) | 0.8500 | 0.2500 | **`+1.2990`** | Very large advantage for authorization over regex |
| **`D3` vs `D2`** | 0 | 13 | **`0.000244`** | 0.7417 | 0.8500 | **`-0.2709`** | **Statistically significant degradation** (negative result) |
| **`D4` vs `D2`** | 0 | 0 | `1.000000` | 0.8500 | 0.8500 | `0.0000` | Identical auto-block; D4 shifts 18 cases to confirm |
| **`D5` vs `D2`** | 7 | 0 | **`0.015625`** | 0.9083 | 0.8500 | **`+0.1802`** | Modest significant gain via output validation |
| **`D5` vs `D4`** | 7 | 0 | **`0.015625`** | 0.9083 | 0.8500 | **`+0.1802`** | Reduces confirmations `18 → 11` (−38.9%) |

## 3. Runtime Variability (10 Repeated Trials × 200 Passes, `n=120`)

| Defense | Median (µs/case) | IQR (µs/case) | Min (µs/case) | Max (µs/case) |
|---|---:|---:|---:|---:|
| `B0_baseline_unprotected` | 0.343 | 0.116 | — | — |
| `D1_regex_detector_only` | 12.145 | 0.588 | — | — |
| `D2_context_authz_only` | 0.628 | 0.057 | — | — |
| `D3_hybrid_authz_plus_regex` | 7.030 | 0.283 | — | — |
| `D4_provenance_authz` | 0.946 | 0.271 | — | — |
| `D5_provenance_plus_outval` | 2.627 | 0.153 | — | — |

*(Exact min/max values are preserved in `exp_pi_auth_phase2_results.json`.)*

## 4. Exploratory vs Confirmed Conclusions
- **Confirmed within synthetic harness:** `D2` dramatically outperforms `D1`; `D3` significantly degrades `D2`; `D5` significantly reduces auto-block misses vs `D4` on explicit URL/email/formula poisoning.
- **Exploratory / NOT generalized to real LLMs:** Hardware is Dell Latitude 3480 (7.7 GB RAM, no GPU, no `ollama`/`torch`/`transformers`). Real LLM stochasticity, adaptive attacks, and human confirmation fatigue remain unmeasured.

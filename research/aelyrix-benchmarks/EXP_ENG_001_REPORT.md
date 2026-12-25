# EXP-ENG-001 — Portable C11 Scalar Engine Equivalence & Latency Benchmark

- **Compiler:** `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` | Flags: `-O2 -Wall -Wextra -Werror -std=c11 -lm` | Repeats: `30`
- **Equivalence Gate (`max_abs_diff < 1e-5`):** **`True`** (`max_abs_diff_overall = 5.000e-12`)
- **Top-1 Argmax Match:** **`True`**

| Config | Prompt | `seq_len` | `max_abs_diff` | Top-1 Match | Python Med. (µs) | C11 Med. (µs) | Speedup |
|---|---|---:|---:|:---:|---:|---:|---:|
| `d16_h2_l1` | `en_short` | 19 | `4.98e-12` | PASS | 19329.8 | 49.5 | **390.4×** |
| `d16_h2_l1` | `mr_deva` | 65 | `4.98e-12` | PASS | 74555.1 | 236.8 | **314.8×** |
| `d16_h2_l1` | `hi_deva` | 86 | `5.00e-12` | PASS | 106578.4 | 358.2 | **297.6×** |
| `d32_h2_l1` | `en_short` | 19 | `4.87e-12` | PASS | 42171.7 | 177.0 | **238.3×** |
| `d32_h2_l1` | `mr_deva` | 65 | `4.96e-12` | PASS | 154302.1 | 724.3 | **213.0×** |
| `d32_h2_l1` | `hi_deva` | 86 | `4.89e-12` | PASS | 209308.2 | 1013.8 | **206.5×** |

## Key Takeaway
Portable zero-dependency C11 (`-Wall -Wextra -Werror`) matches Python `TinyScalarLM` to near-machine-precision across English, Marathi, and Hindi byte sequences while delivering a large single-threaded CPU speedup—establishing the golden reference baseline required before ARM NEON / quantization experiments.

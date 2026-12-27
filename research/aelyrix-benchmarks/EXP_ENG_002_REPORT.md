# EXP-ENG-002 — Quantization Drift & Memory Study (`FP64` vs `FP32` vs `Q8_0` vs `Q4_0`)

- **Model:** `TinyScalarLM` (`d_model=32`, `n_params=20704`, `block_size=32`)
- **Disclosure:** Seeded experimental reference model; measures operator quantization drift and byte compression (not trained-LLM perplexity).

| Mode | Prompt | Weight Bytes | vs FP32 | Max Diff | Mean Diff | Cosine Sim. | KL Div. | Top-1 |
|---|---|---:|---:|---:|---:|---:|---:|:---:|
| `FP64` | `en` | 165632 | **0.50×** | `0.00e+00` | `0.00e+00` | 1.000000 | `0.00e+00` | PASS |
| `FP64` | `mr_deva` | 165632 | **0.50×** | `0.00e+00` | `0.00e+00` | 1.000000 | `0.00e+00` | PASS |
| `FP64` | `hi_deva` | 165632 | **0.50×** | `0.00e+00` | `0.00e+00` | 1.000000 | `0.00e+00` | PASS |
| `FP32` | `en` | 82816 | **1.00×** | `1.70e-07` | `5.00e-08` | 1.000000 | `0.00e+00` | PASS |
| `FP32` | `mr_deva` | 82816 | **1.00×** | `1.50e-07` | `4.00e-08` | 1.000000 | `0.00e+00` | PASS |
| `FP32` | `hi_deva` | 82816 | **1.00×** | `2.10e-07` | `5.00e-08` | 1.000000 | `0.00e+00` | PASS |
| `Q8_0` | `en` | 21998 | **3.76×** | `3.29e-02` | `9.04e-03` | 0.999930 | `6.27e-05` | PASS |
| `Q8_0` | `mr_deva` | 21998 | **3.76×** | `3.08e-02` | `8.43e-03` | 0.999939 | `5.97e-05` | PASS |
| `Q8_0` | `hi_deva` | 21998 | **3.76×** | `3.15e-02` | `9.10e-03` | 0.999918 | `7.07e-05` | PASS |
| `Q4_0` | `en` | 11646 | **7.11×** | `1.01e+00` | `1.69e-01` | 0.974317 | `2.10e-02` | FAIL |
| `Q4_0` | `mr_deva` | 11646 | **7.11×** | `5.61e-01` | `1.28e-01` | 0.985604 | `1.30e-02` | PASS |
| `Q4_0` | `hi_deva` | 11646 | **7.11×** | `5.78e-01` | `1.78e-01` | 0.968796 | `2.58e-02` | FAIL |

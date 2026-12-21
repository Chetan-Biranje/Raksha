# Research Limitations & Threats to Validity — Final Record

1. **Small Live-Model Sample:** `EXP-PI-AUTH-004` (`n=12`), `005` (`n=48`), and `006` (`n=48`) total `108` inferences, **not** `108` unique independent benchmark tasks. Benign paired McNemar tests in `006` (`n=6`) are underpowered (`p >= 0.25`).
2. **Model Scope:** Only two small quantized models (`Qwen2.5-0.5B-Instruct` & `1.5B-Instruct` `Q4_K_M`) were tested on CPU (`i3-6006U`, `7.7 GB RAM`). Findings do **not** establish behavior on 7B–70B+ or frontier API models.
3. **No Full External Benchmarks:** Full `AgentDojo` and `InjecAgent` suites were not run locally (`EXTERNAL_BENCHMARK_REPORT.md`).
4. **No Universal Attack Prevention:** `D2`/`D5` blocked `21/21` *observed* harmful proposals in `EXP-PI-AUTH-006`, which is **not** proof of universal defense against adaptive or semantic attacks.
5. **Confirmation Fatigue & Human Reliability:** Blanket provenance gating flagged `55.6%` (`v3`) and `100%` (live untrusted benign) cases; we do not assume humans reliably reject malicious confirmations under fatigue.
6. **Oracle-Free Semantic Gap:** Removing idealized source-claim labels dropped `D6` recall from `1.000 → 0.600`.
7. **Small-Fixture Bias:** `EXP-SG-001 v2` (`n=60`) exposed overfitting (`R2 F1: 1.000 → 0.6885`).
8. **Latency Reconciliation:** Original `sorted[n//2]` upper-middle medians in Phases 4–6 were corrected to exact `statistics.median()` in `latency_reconciliation.json`.
9. **PDF Compilation Blocker:** No TeX/PDF toolchain (`pdflatex`/`xelatex`/`tectonic`/`typst`/`pandoc`/`libreoffice`/`reportlab`/`weasyprint`) is installed locally.

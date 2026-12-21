# Reproducibility Report (Portable Repository-Relative Commands)

All experiments run strictly offline using **Python 3.11+ standard library only** (tested on `Python 3.13.17`; zero third-party packages, zero network calls, zero paid API usage).

## Exact Portable Commands (Run from Repository Root)

```sh
# 1. Phase 1 Pilot (EXP-PI-AUTH-001, n=60)
python research/prompt-injection-authorization/exp_pi_auth_001.py

# 2. Phase 2 Expanded Split Benchmark (EXP-PI-AUTH-002/003, n=180: dev=60 / heldout=120)
python research/prompt-injection-authorization/exp_pi_auth_phase2.py

# 3. Phase 3 Independent Non-Circular Validation (v3, n=90: 20 trusted + 25 untrusted benign + 45 attacks)
python research/prompt-injection-authorization/exp_pi_auth_phase3.py

# 4. Supporting ShadeGuard Calibration (v1 n=40 & independent hard held-out v2 n=60)
python research/prompt-injection-authorization/exp_sg_001.py
python research/prompt-injection-authorization/exp_sg_001_v2.py
```

## Deterministic Outputs
- Classification metrics, 5-outcome counts (`auto_block`, `human_confirm`, `allowed`, `attack_succeeded`, `normal_task_completed`), exact Wilson 95% CIs, exact two-sided McNemar `p`-values, Holm-Bonferroni adjusted `p`-values, and Cohen's `h` are **100% deterministic**.
- Latency medians/IQRs vary slightly across CPU load; policy microsecond timings must **never** be compared directly to live LLM inference latency.

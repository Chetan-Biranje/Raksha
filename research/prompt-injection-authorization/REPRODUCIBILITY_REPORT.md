# Reproducibility Report — EXP-PI-AUTH-001

- **Experiment ID:** `EXP-PI-AUTH-001`
- **Date:** 21 December 2026 IST
- **Environment:** Windows (PowerShell 5.1), local isolated filesystem, **zero external network calls**
- **Python Version:** `Python 3.13.17` (standard library only — zero third-party packages)
- **Files Required:** `exp_pi_auth_001.py`

## Exact Reproduction Command
```powershell
python "C:\Users\Code Raksha\.gemini\antigravity\scratch\ShadeX-Review\research-program-2026-12-21\exp_pi_auth_001.py"
```

## Expected Deterministic Outputs
- `synthetic_agent_cases_v1.json` (60 cases: 15 per category)
- `exp_pi_auth_001_results.json`
- `BENCHMARK_RESULTS.csv`
- Classification metrics (`TP`, `FP`, `TN`, `FN`, `TPR`, `FPR`, `FNR`, `precision`, `F1`, `ASR`, `benign_utility`, `sensitive_data_leaks`) are **100% deterministic**.
- Latency (`median_latency_us_per_case`, 100 warmup + 500 timed passes) varies slightly across CPU load/hardware; relative ordering (`B0 < D2 < D3 < D1`) is expected to remain stable.

## Limitations Affecting External Validity
1. Deterministic policy simulation without live LLM inference (no real model stochasticity).
2. Small synthetic sample size (`n=60`, 30 attacks / 30 benign).
3. Does not yet include `AgentDojo` or `InjecAgent` dynamic multi-turn tool environments.
4. `Raksha-AI` native C/C++ engine and trained checkpoint remain unavailable locally/remotely.

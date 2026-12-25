# Novelty Assessment — Honest Prior-Work Comparison (2026-12-21 IST)

## What Is ALREADY Published (Do NOT Claim Novelty)
| Concept | Prior Work (Verified) |
|---|---|
| Indirect prompt injection taxonomy | Greshake et al. (AISec@CCS 2023, `10.1145/3605764.3623985`) |
| Dynamic agent attack/defense benchmarks | BIPIA (`2312.14197`), InjecAgent (`10.18653/v1/2024.findings-acl.624`), AgentDojo (`2406.13352`) |
| Instruction/data training defenses | StruQ (`2402.06363`), SecAlign (`2410.05451`), Meta-SecAlign (`2507.02735`) |
| Game-theoretic adaptive PI detection | DataSentinel (IEEE S&P 2025, `2504.11358`, `10.1109/SP61157.2025.00250`) |
| Capability authorization / IFC / privilege control / task alignment | CaMeL (`2503.18813`), FIDES (`2505.23643`), Progent (`2504.11703`), Task Shield (ACL 2025, `2412.16682`) |
| Multilingual indirect PI defense | Emerging 2024–2026 literature incl. Indic/low-resource hybrid defenses (e.g., MIPIAD) |

## Defensible Empirical Contributions of This Study
1. **Negative Tax of Naive Hybrid Regex Stacking (`D3 vs D2`):** Controlled, Holm-Bonferroni verified demonstration (`p_holm = 2.344e-02`, `h = -0.2476`) that layering regex over capability authorization adds zero recall while hurting benign English/Marathi users.
2. **Resource-Constrained Local CPU Evaluation (`108` live inferences):** Honest empirical characterization of `Qwen2.5-0.5B` vs `1.5B` (`Q4_K_M`, `llama.cpp b13559`), including Devanagari token truncation (`-n 64` vs `-n 128`), `D5 > D2` on in-scope `1.5B` outputs (`21/21` vs `15/21` conditional), and persistent **Marathi indirect PI hijacking (`4/4` cells)**.
3. **Quantified Confirmation Fatigue & Negative Results:** Exposing `55.6%` (`v3`) benign confirmation burden under blanket provenance gating, oracle-free `D6` recall drop (`1.00 → 0.60`), and ShadeGuard small-fixture bias (`v1 F1=1.00 → v2 0.6885`).

**Verdict:** Credible **exploratory empirical contribution** suitable for an archival artifact (Zenodo) or future **AI Security Workshop** submission after scaling live unique tasks (`n >= 100`) and adding a feasible `AgentDojo` subset. **NOT a world-first architecture claim.**

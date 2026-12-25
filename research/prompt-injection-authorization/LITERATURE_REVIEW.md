# Literature Review — Phase 2 Expanded & Novelty Validation

**Updated:** 21 December 2026 IST · **Standard:** Every DOI / arXiv ID verified via `search_web` metadata. Deep PDF reading of full papers remains pending for several entries.

| ID | Paper & Authors | Year / Venue | Identifier | Core Contribution | Novelty Impact on ShadeX |
|---|---|---|---|---|---|
| **P1** | *Indirect Prompt Injection* — Greshake et al. | 2023 · AISec@CCS | DOI: `10.1145/3605764.3623985` · `2302.12173` | Threat taxonomy for indirect prompt injection. | Baseline threat model. |
| **P2** | *BIPIA* — Yi et al. | 2023/2025 · arXiv / KDD | `2312.14197` · DOI: `10.1145/3690624.3709179` | Indirect PI benchmark across text tasks. | Text-hijack baseline. |
| **P3** | *InjecAgent* — Zhan et al. | 2024 · Findings ACL | DOI: `10.18653/v1/2024.findings-acl.624` | Tool-integrated indirect PI benchmark. | Tool-hijack baseline. |
| **P4** | *AgentDojo* — Debenedetti et al. | 2024 · NeurIPS | `2406.13352` | Dynamic stateful agent attack/defense benchmark. | Target for future live-LLM tests. |
| **P5** | *StruQ* — Chen, Wagner et al. | 2024 · arXiv / USENIX | `2402.06363` | Structured queries separating prompt/data. | Model-layer baseline. |
| **P6** | *SecAlign* / *Meta-SecAlign* — Chen et al. | 2024–2025 · ACM CCS / arXiv | `2410.05451`, `2507.02735` | Preference optimization against prompt injection. | Model-layer defense. |
| **P7** | *CaMeL: Defeating Prompt Injections by Design* — Debenedetti et al. | 2025 · arXiv | `2503.18813` | Control/data-flow separation + capability security. | **Prior art for `D2`!** |
| **P8** | *FIDES: Securing AI Agents with Information-Flow Control* — Costa et al. (Microsoft Research) | 2025 · arXiv | `2505.23643` | Confidentiality/integrity label tracking + deterministic IFC outside LLM. | **Prior art for `D4` provenance/IFC!** |
| **P9** | *Progent: Programmable Privilege Control for LLM Agents* — Shi et al. (UC Berkeley) | 2025 · arXiv | `2504.11703` | JSON DSL + SMT solver enforcing monotonic least-privilege tool policies. | **Prior art for deterministic policy engines!** |
| **P10** | *The Task Shield* — Jia, Wu, Qin, Squicciarini | 2025 · ACL 2025 | `2412.16682` · `2025.acl-long.1435` | Runtime task-alignment check (ASR 2.07%, utility 69.79% on AgentDojo GPT-4o). | **Prior art for goal-integrity alignment!** |
| **P11** | *DataSentinel* — Penn State / Duke / UC Berkeley | 2025 · IEEE S&P 2025 | *verify arXiv ID before BibTeX finalization* | Game-theoretic minimax fine-tuned prompt injection detector against adaptive attacks. | **Shows why naive regex (`D1`) is obsolete vs learned detectors!** |

## Honest Novelty Verdict
**Do NOT claim to invent capability authorization, IFC, or task alignment.** CaMeL (`P7`), FIDES (`P8`), Progent (`P9`), and Task Shield (`P10`) already address those core architectures. Realistic ShadeX contributions: (1) quantifying the **negative tax of naive hybrid regex stacking (`D3`)**, (2) **Marathi/Devanagari & security-keyword false positives**, and (3) **residual in-scope semantic poisoning + confirmation-fatigue trade-offs** on low-resource edge hardware.

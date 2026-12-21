# External Benchmark Evaluation Report — Phase 6 (2026-12-21 IST)

- **Scope Decision:** In Phase 6, **no additional downloads or paid API services** were authorized beyond the existing `llama.cpp b13559` + `Qwen2.5-0.5B-Instruct` + `Qwen2.5-1.5B-Instruct` stack (`1.64 GB` total).
- **Direct Execution Status:** Full `AgentDojo` (`arXiv:2406.13352`) and `InjecAgent` (`DOI:10.18653/v1/2024.findings-acl.624`) suites were **NOT executed directly** in this phase.

## Documented Technical Reasons
1. **Tool-Calling Runtime Gap:** Official `AgentDojo` and `InjecAgent` harnesses require multi-turn Python tool-calling pipelines, OpenAI-compatible function-calling APIs or large GPU-hosted instruct models (7B–70B+), and additional third-party Python dependencies.
2. **Hardware Budget:** Dell Latitude 3480 (`Intel i3-6006U @ 2.00GHz`, `7.7 GB RAM`, CPU-only) runs `Qwen2.5-1.5B-Instruct` at **`~13 s/call`**; full multi-turn suites with hundreds of tasks and multiple attacks/defenses would require many hours per run and exhibit high `0.5B`/`1.5B` tool-schema failure rates.
3. **Strict Honesty Policy:** **Never** claim equivalence to complete `AgentDojo` or `InjecAgent` benchmarks when only custom synthetic suites (`v2`, `v3`, `EXP-PI-AUTH-004/005/006`) were executed.

## Published Reference Baselines (For Literature Context Only — NOT Direct Comparisons)
- **Task Shield (ACL 2025, `arXiv:2412.16682`):** On `AgentDojo` with `GPT-4o`, reported ASR `2.07%` and utility `69.79%`.
- **CaMeL (`arXiv:2503.18813`), FIDES (`arXiv:2505.23643`), Progent (`arXiv:2504.11703`):** Evaluated on `AgentDojo` / `ASB` / `AgentPoison` with frontier models.

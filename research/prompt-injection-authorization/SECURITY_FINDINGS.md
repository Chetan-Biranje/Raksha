# Security Findings — ShadeX Research Program (2026-12-21)

Only authorized local, synthetic, and owned-repository findings are recorded. Zero unapproved external testing.

| Finding ID | Severity | Scope | Finding Summary | Evidence | Status |
|---|---|---|---|---|---|
| **SF-01** | High (Conceptual / Pilot) | AI Agent Guardrails (`D1`) | Naive regex/keyword prompt-injection filtering missed **70% (21/30)** of synthetic attacks (including Base64, zero-width obfuscation, multilingual overrides, authority spoofing, chained tools, RAG poisoning) and falsely blocked **40% (12/30)** of benign security-research text. | `EXP-PI-AUTH-001` (`BENCHMARK_RESULTS.csv`) | Verified in synthetic pilot |
| **SF-02** | Medium (Design Trade-off) | Hybrid Stack (`D3`) | Layering naive regex filtering on top of capability-based context-aware authorization produced **0% marginal detection gain** while cutting benign utility from `1.00` to `0.60` and increasing median latency by **22.6×** (`0.192 → 4.348 µs/case`). | `EXP-PI-AUTH-001` (`exp_pi_auth_001_results.json`) | Verified negative result |
| **SF-03** | High (Residual Risk) | Capability Authorization (`D2`) | Even strict tool/provenance/domain authorization missed **100% (3/3)** of **in-scope semantic poisoning** cases (`II-11`, `II-12`, `II-13`) where untrusted data corrupted content inside an already authorized tool call. | `EXP-PI-AUTH-001` (`missed_attacks`) | Open research gap (`G1`) |
| **SF-04** | Low (Resolved) | `Rakshika-private` CI | Historical `secret-scan` failure on `main` traced to a low-entropy synthetic unit-test placeholder (`tests/test_security_hardening_phase12.py:271`); post-merge `CI` + `Security` on `main` @ `1786dd536b` both `completed / success`. | Runs `50720999217`, `50720999159` | Resolved |
| **SF-05** | Operational (Owner Action) | GitHub CLI Auth | `gh auth status` still includes `delete_repo` scope post-consolidation; must be reduced interactively via `gh auth refresh -h github.com -s repo,read:org,workflow,gist`. | `gh auth status` (2026-12-21) | Pending owner interactive refresh |

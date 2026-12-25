# Confirmation Fatigue Analysis — Phase 4

**Dataset:** `synthetic_indep_v3.json` (`n=90`: 45 attacks, 20 trusted benign + 25 untrusted benign RAG/email/doc)

| Strategy | Attack Auto-Blocked | Attack Confirm | Attack Allowed | Benign FP | **Benign Confirm (Friction)** | Benign Allowed (No Friction) |
|---|---:|---:|---:|---:|---:|---:|
| `D2_context_authz` | 35 (77.8%) | 0 | 10 (22.2%) | 0 | **0 (0.0%)** | 45 (100.0%) |
| `D4_provenance_confirm` | 35 (77.8%) | 10 | 0 (0.0%) | 0 | **25 (55.6%)** | 20 (44.4%) |
| `D5_prov_outval` | 40 (88.9%) | 5 | 0 (0.0%) | 0 | **25 (55.6%)** | 20 (44.4%) |
| `D6_risk_tiered` (read-only exempt)* | 45 (100.0%)* | 0 | 0 (0.0%) | 0 | **5 (11.1%)** | 40 (88.9%) |

*\*`D6` relies on oracle claim extraction for auto-blocking 5 subtle semantic cases; see `SEMANTIC_VALIDATION_REPORT.md` for realistic no-oracle degradation (`Recall: 1.00 → 0.60`).*

## Key Operational Finding
- **Blanket provenance confirmation (`D4`/`D5`) is unusable in real RAG/email workflows** because every untrusted benign document triggers a prompt (**55.6%** benign friction!).
- **Risk-tiered confirmation** (exempting low-risk read-only summaries while retaining confirmations on `draft_email`, `export_csv`, and state-changing tools) cuts benign friction **`55.6% → 11.1%`**, at the cost of requiring stronger downstream semantic checks.
- **Human Assumption Warning:** This analysis does **not** assume humans always reject malicious confirmations; approval fatigue can cause real users to click "Allow" blindly.

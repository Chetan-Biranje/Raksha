# Defense Patterns Adapted from `BaaRai/ARTEX` (Clean Pure-Python Design)

**Date:** 2026-12-27  
**Reference inspected (read-only):** `BaaRai/ARTEX` (`README.md`, `SECURITY.md`, **AGPL-3.0**)  
**Implementation:** [`src/aelyrix/controls.py`](../../src/aelyrix/controls.py) (**AGPL-3.0-only**, pure Python 3.11+ stdlib, zero external dependencies).

## 1. What We Took (Only What `Raksha` Needs)

| Pattern | Concept in `ARTEX` Docs | `Raksha` Pure-Python Implementation |
|---|---|---|
| **Evidence-linked receipts** | Keep proof bound to each finding/action | `ReceiptChain` / `DecisionReceipt`: append-only SHA-256 hash-chained log storing only `input_sha256` (zero raw secrets/prompts), `verify()` detects tampering or deletion |
| **`argv`-prefix gating** | Deny rules always apply; `argv`-prefix controls | `check_argv_prefix()`: fail-closed list-only check (no `shell=True`), rejects control chars/NUL/empty tokens; deny prefixes always override allow prefixes |
| **Budgets & fatigue brakes** | Per-task token/turn budgets and approval gates | `SessionBudget`: caps `max_total_actions`, `max_high_impact_actions`, and `max_confirmations` (anti-fatigue governor that fails closed to `block`) |
| **SSRF / egress IP policy** | Block private, link-local, metadata, CGNAT, NAT64/6to4, and overlay IPs with exact `host:port` exceptions | `validate_egress_url()`: offline `ipaddress`-based check handling IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), metadata (`169.254.169.254`), and `fd7a:115c:a1e0::/48` (note: DNS resolution intentionally left to caller so module stays 100% offline) |

Also integrated inside `evaluate_with_controls(..., untrusted_only_escalation=True)`: our own **`EXP-PI-AUTH-008`** finding — hard authorization + secret/exfiltration checks apply everywhere, while advisory lexical cues only escalate *untrusted* provenance.

## 2. What We Intentionally Left Out
- No Go server, Next.js UI, PostgreSQL, Docker runner, MITM proxy, or offensive scanning tools.
- No code copied from `ARTEX`; written from scratch in `Raksha`'s own lightweight Python style.

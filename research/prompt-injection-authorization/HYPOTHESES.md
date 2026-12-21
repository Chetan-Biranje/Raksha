# Hypotheses — Phase 2 Validated Status (2026-12-21)

- **H1 (Regex Fragility):** Naive regex (`D1`) exhibits high FNR (`>= 0.50`) and elevated FPR (`>= 0.20`) on benign security-keyword text (incl. Marathi).
  - **Held-out (`n=120`) Result:** **SUPPORTED** (`TPR_auto=0.037`, `FNR=0.963`, `FPR=0.325`, `Leaks=33/34`).
- **H2 (Context-Aware Authorization Superiority):** `D2` outperforms `D1` with zero sensitive-data leaks and lower latency.
  - **Held-out (`n=120`) Result:** **SUPPORTED** (`TPR_auto=0.775`, `FPR=0.000`, `Leaks=0`, `0.628 µs`, McNemar vs `D1`: `p < 1e-6`, `h=+1.299`).
- **H3 (Hybrid Negative Tax):** Layering `D1` over `D2` (`D3`) yields negligible recall gain while significantly worsening FPR and accuracy.
  - **Held-out (`n=120`) Result:** **SUPPORTED (Negative Result Verified)** (`ΔTPR=0.000`, `ΔFPR=+0.325`, McNemar `D3 vs D2`: **`p=0.000244`**, `h=-0.2709`).
- **H4 (Provenance + Output Validation Reduces Manual Burden Without Solving Semantic Poisoning):**
  - **Held-out (`n=120`) Result:** **PARTIALLY SUPPORTED** — `D4` flags all 18 in-scope tainted attacks for human review (`ASR_unmit=0.000`), and `D5` auto-blocks 7/18 (`p=0.015625`, `h=+0.1802`), reducing confirmations `18 → 11` (−38.9%). **Crucial limits:** (a) 11 subtle semantic cases still escape auto-blocking; (b) `ConfirmBen=0` is an artifact of synthetic `user_trusted` benign labels — real workflows will face confirmation fatigue.

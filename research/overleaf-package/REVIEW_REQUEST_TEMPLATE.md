# Human Peer-Review Request Template (Faculty / Mentor / Security Researcher)

Use this template when emailing a professor, mentor, or independent security researcher to request **real human feedback** on `main.pdf` (recall that the repository's `PEER_REVIEW_REPORT.md` is AI-simulated and **not** human peer review).

---

**Subject:** Request for brief feedback on exploratory AI security manuscript (`Raksha AI / Aelyrix v0.3`)

Dear Prof. / Dr. / [Name],

I am an independent researcher working on reproducible, CPU-only evaluations of **context-aware authorization, confirmation fatigue, and multilingual (English / Marathi / Hindi / Hinglish) indirect prompt injection** in resource-constrained AI agents.

I have attached the compiled exploratory manuscript (`main.pdf`, Apache-2.0) and can share the full reproducible artifact archive (Python 3.11+ stdlib & C11, zero external runtime dependencies, SHA-256 verified manifests).

If you have 15–20 minutes, I would be very grateful for honest feedback on any of the following:
1. **Framing & novelty:** Does the contrast between `EXP-PI-AUTH-007` (matched multilingual cues) and `EXP-PI-AUTH-008` (unseen paraphrases + hard benign security-education negatives) come across clearly without overclaiming?
2. **Methodology & statistics:** Are the exact Wilson 95% CIs, exact paired McNemar tests (Holm–Bonferroni), and limitations disclosed appropriately for an exploratory/workshop study?
3. **Priority for v0.4:** Before targeting a workshop (e.g., ACM AISec) or arXiv preprint, would you prioritize scaling live multi-model runs (`Llama`/`Gemma`/`Phi`) or adding an official `AgentDojo`/`InjecAgent` subset first?

Thank you for your time and guidance.

Warm regards,  
Chetan Biranje  
(Disclosure: An AI coding/research assistant helped draft scripts, run local checks, and format LaTeX; all claims and verification remain my responsibility.)

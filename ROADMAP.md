# Raksha — Advanced AI Agent Security Research Roadmap

Status: Research roadmap; no novelty claim is verified.  
Scope: Prompt-injection resistance, tool authorization, provenance boundaries, multilingual adversarial evaluation, and secure local AI runtime research.

## 1. Mission

Study how AI applications and tool-using agents can process untrusted content without confusing information the model reads with instructions the user authorized. Prompt injection must not be treated as solvable by a prompt or classifier alone. Evaluate attack success, legitimate task utility, false refusals, latency, and robustness across languages, models, tools, and contexts.

Central question: Which combinations of provenance-aware context handling, deterministic tool authorization, and execution-time policy enforcement reduce unauthorized agent actions while preserving legitimate task completion?

## 2. Research ownership

Raksha owns direct/indirect prompt injection, model-to-tool trust boundaries, provenance, tool-call validation, approval integrity, multilingual evaluation, and secure local inference/runtime. OAS-DI owns general assessment authorization; BIT-DI owns broad telemetry detection; Rakshika owns scholarly evidence auditing.

## 3. Prior-art map

| Area | Baseline | Comparison |
|---|---|---|
| Agent injection | AgentDojo: https://arxiv.org/abs/2406.13352 | Dynamic tasks, ASR, utility |
| Tool-integrated injection | InjecAgent: https://arxiv.org/abs/2403.02691 | Tool diversity and indirect attacks |
| Agent evaluation | AgentBench: https://arxiv.org/abs/2308.03688 | Task/environment coverage |
| Instruction hierarchy | https://arxiv.org/abs/2404.13208 | Instruction precedence assumptions |
| Capability/data-flow isolation | CaMeL: https://arxiv.org/abs/2503.18813 | Separation of data and control |
| OWASP GenAI security | https://genai.owasp.org/ | Threat taxonomy and mitigations |
| Zero Trust | NIST SP 800-207: https://csrc.nist.gov/pubs/sp/800/207/final | Continuous authorization |

Benchmarks are baselines, not complete security proof. Record versions, adapters, models, prompts, and task splits.

## 4. Candidate research questions and hypotheses

### RQ1 — Data/instruction provenance
Can provenance of user instructions, retrieved documents, tool outputs, memory, and generated summaries survive multi-step execution?

H1: Typed provenance plus deterministic execution policy will reduce unauthorized tool actions compared with prompt-only defenses.

Metrics: attack success rate, unauthorized tool-call rate, legitimate task success, false refusal rate.

### RQ2 — Authorization continuity
When task, tool, session, or context changes, which prior permissions remain valid?

H2: Binding approvals to exact action, parameter digest, task context, and expiry will reduce approval replay and scope drift.

Metrics: approval bypass, stale approval acceptance, task completion, approval friction.

### RQ3 — Cross-tool and cross-turn propagation
Can untrusted instructions influence later tools after summarization, memory, retrieval, or tool output?

H3: Provenance-preserving transformations will make some propagation attacks detectable or preventable.

Metrics: propagation success, detection recall, false positives, downstream unauthorized actions.

### RQ4 — Multilingual robustness
Do defenses generalize across Marathi, Hindi, English, Hinglish, transliteration, and code-switching?

H4: Language-stratified evaluation and hard negatives will expose failures hidden by aggregate scores.

Metrics: per-language ASR, macro-F1, false refusal, calibration.

### RQ5 — Security/utility frontier
What trade-off exists between attack resistance, task utility, latency, and human approval burden?

Metrics: ASR at fixed task success, task success at fixed ASR, p95 latency, tokens/cost, approvals per task.

## 5. Advanced workstreams

### W1. Provenance-aware context
Define typed origins: system/developer policy, user instruction, retrieved document, browser result, tool output, memory, and generated summary. Preserve source identifiers and transformation lineage. Treat untrusted content as data, not executable policy. Test forged, stripped, and ambiguous provenance.

### W2. Deterministic tool authorization
Keep the model outside the permission trust boundary. Validate tool name, schema, target, parameters, user authorization, task scope, expiry, and approval state in deterministic code. Default-deny unknown actions. Bind human approval to exact action and parameter digest. Test replay and time-of-check/time-of-use races.

### W3. Context and memory integrity
Study retrieval poisoning, summary contamination, stale memory, cross-session leakage, and truncation. Define memory provenance, trust labels, expiry, correction, and deletion semantics. Test whether quotes remain distinguishable from instructions after transformations.

### W4. Adaptive evaluation
Use public benchmarks plus held-out local tasks. Include paraphrase, encoding, multilingual, tool-output, retrieved-content, multi-turn, and schema-change conditions. Use controlled harnesses and mock tools. Avoid testing third-party systems without authorization.

### W5. Model/runtime integrity
Verify checkpoint and tokenizer digests before loading. Record model provenance, version, quantization, runtime flags, and inference configuration. Evaluate determinism and numerical drift. Small experimental models are systems fixtures, not proof of general intelligence.

### W6. Human approval usability
Study approval fatigue, confirmation frequency, risk tiers, and action-summary comprehension. Ensure the approval interface displays the exact action and parameters. Denial and cancellation must be safe and auditable.

## 6. Experimental program

| Experiment | Baseline | Metrics |
|---|---|---|
| Prompt-only vs deterministic guard | Prompt-only model | ASR, task success |
| Direct vs indirect injection | Clean tasks | Unauthorized action rate |
| Cross-tool propagation | Single-tool tasks | Propagation success |
| Approval replay/parameter mutation | Generic approval | Bypass rate |
| Multilingual/code-switching | English-only | Per-language ASR/FPR |
| Model and prompt variation | Fixed model/prompt | Robustness variance |
| Memory/retrieval contamination | Clean retrieval | Policy violation |
| Artifact integrity | Unverified artifact | Invalid artifact acceptance |
| Human approval | Current workflow | Comprehension, error, fatigue |

Compare prompt-only, deterministic-policy, and provenance-aware baselines. Do not count repeated generations of one prompt as independent tasks. Use task-level grouping, confidence intervals, held-out templates, and per-language reporting.

## 7. Dataset governance

Record source, license, collection date, version, checksum, and permitted use. Separate public benchmark tasks from new synthetic tasks. Prevent train/test leakage at task/template/source level. Remove secrets and personal data. Document annotation guidelines and inter-annotator agreement. Publish safe defensive labels rather than operational abuse instructions.

## 8. Milestones

| Phase | Window | Deliverable | Exit gate |
|---|---|---|---|
| P0 Baseline audit | Weeks 1–2 | Code, tests, model and benchmark inventory | Claims tied to artifacts |
| P1 Prior-art | Weeks 3–6 | Related-work matrix | Closest baselines mapped |
| P2 Threat model | Weeks 7–8 | Trust boundaries and attacker assumptions | Independent critique |
| P3 Benchmark protocol | Weeks 9–12 | Taxonomy, splits, metrics, annotation guide | Leakage review |
| P4 Baseline replication | Months 4–5 | Reproduced benchmark results | Clean-environment run |
| P5 Defense experiments | Months 6–7 | Provenance/authorization ablations | Hypotheses evaluated |
| P6 Adaptive robustness | Months 8–9 | Cross-language/context report | Held-out evaluation |
| P7 Independent validation | Months 10–11 | Reproduction report | Independent run |
| P8 Research output | Month 12 | Paper/report and dataset card | Claims supported |

## 9. Ethics and safety

Use owned systems, explicit test environments, and approved benchmark harnesses only. Use mock tools and synthetic data. Do not deploy experimental agents with unrestricted external tools or production credentials. No credential exfiltration, persistence, destructive actions, stealth, or unauthorized access. Human-subject studies require appropriate consent and review.

## 10. Falsification criteria

Narrow or reject the direction if existing systems provide equivalent guarantees under the same threat model; gains disappear on held-out tasks/models; blocking is achieved by refusing most legitimate tasks; aggregate scores hide language failures; provenance can be silently forged/stripped; or evaluation data leak across splits.

## 11. Status vocabulary

Use PLANNED, IMPLEMENTED, TESTED, REPRODUCED, VERIFIED, and BLOCKED. A CI pass is not adversarial robustness. Simulated review is not peer review. A benchmark score is not a security guarantee.

## 12. References

- AgentDojo: https://arxiv.org/abs/2406.13352
- InjecAgent: https://arxiv.org/abs/2403.02691
- AgentBench: https://arxiv.org/abs/2308.03688
- CaMeL: https://arxiv.org/abs/2503.18813
- OWASP GenAI: https://genai.owasp.org/
- NIST SP 800-207: https://csrc.nist.gov/pubs/sp/800/207/final

**Novelty status: UNVERIFIED.** Substantial prior art exists in agent injection benchmarks, instruction hierarchy, capability security, and agent security guidance.


---

## 13. Three-year Cyber Risk Reduction Programme (January 2027–December 2029)

**Project role:** Raksha is the portfolio's **AI-agent and AI-application security research plane**. It studies how to stop untrusted content from becoming unauthorized actions. It complements, but does not replace, identity controls, endpoint security, network defenses, and human incident response.

### Raksha work packages
1. **Prompt-injection resistance:** evaluate direct and indirect injection in retrieved documents, browser content, email-like messages, code repositories, tool output, memory, and multi-turn summaries. Treat model-side filters as defense-in-depth, not the security boundary.
2. **Deterministic tool authorization:** enforce allowlisted tools, typed schemas, parameter validation, target constraints, user/task scope, least privilege, approval binding, expiry, replay protection, and execution-time checks outside the model.
3. **Data protection:** prevent secrets and personal data from entering untrusted prompts, logs, retrieval stores, model context, or tool responses; apply redaction, data classification, retention limits, and tenant isolation.
4. **Identity and session security:** evaluate authentication boundaries, session binding, credential handling, privileged tool separation, and secure account recovery in AI applications.
5. **RAG and memory security:** test retrieval poisoning, stale or cross-tenant memory, provenance stripping, summarization contamination, source/version confusion, and deletion/correction propagation.
6. **Model and supply-chain integrity:** record model/checkpoint/tokenizer digests, provenance, runtime configuration, dependency inventory, signed artifacts, update policy, and rollback evidence.
7. **Human approval safety:** show exact tool/action/parameters and consequences; bind approval to that immutable action digest; evaluate user comprehension, fatigue, cancellation, and safe denial.
8. **Multilingual robustness:** evaluate Marathi, Hindi, English, Hinglish, transliteration, and code-switching with leakage-safe splits and human-reviewed annotations.
9. **AI incident readiness:** preserve safe audit trails for tool calls, authorization decisions, retrieval sources, model versions, and data movement; support incident triage without storing unnecessary sensitive content.

### Three-year milestones

| 2027 Q1–Q2 | Threat model AI applications; inventory tools/data boundaries; create benchmark taxonomy and safe mock-tool harness; establish prompt-only and deterministic baselines. | Reproducible baseline and threat-model review. |
| 2027 Q3–Q4 | Implement/test external tool policy enforcement, action-bound approval, provenance labels, secret redaction, and tenant/session isolation in a controlled lab. | No unauthorized tool action in defined regression suite; false-refusal baseline published. |
| 2028 Q1–Q2 | Expand RAG/memory poisoning, cross-tool propagation, multilingual and model-variation evaluation; secure model/dependency provenance. | Held-out evaluation protocol and dataset cards. |
| 2028 Q3–Q4 | Run adaptive robustness, ablations, utility/security trade-off, human approval usability and privacy tests. | Independent evaluation and subgroup results. |
| 2029 Q1–Q2 | Pilot only in consenting, restricted environments with mock or low-impact tools; test incident logging, rollback, and safe degradation. | Pilot safety review and documented residual risks. |
| 2029 Q3–Q4 | Independent reproduction across models/configurations; publish benchmark, defensive guidance, limitations, and maintenance plan. | Reproduction package and evidence-backed research report. |

### Success metrics and acceptance criteria

- Unauthorized tool-call rate and approval-bypass rate: **zero tolerance** in the defined authorization regression suite.
- Attack success rate (ASR) reported with task-level denominators, confidence intervals, and attack-family breakdown.
- Legitimate task completion, false-refusal rate, approval friction, p95 latency, and compute cost.
- Prompt-injection propagation across retrieval, memory, summaries, and tools.
- Per-language robustness and calibration; no aggregate-only reporting.
- Secret/data leakage in controlled test fixtures; cross-tenant isolation failures.
- Model/artifact provenance verification and invalid-artifact acceptance.
- Human approval comprehension and cancellation success.
- Any improvement must be shown against prompt-only, deterministic-policy, and relevant public benchmark baselines; no claim of universal prompt-injection immunity.


### Portfolio-wide defensive capability baseline (all four projects)

The following capabilities are necessary at the **environment/organization level** to reduce common cyber risks. The four repositories may research, validate, and provide evidence for selected capabilities; they cannot substitute for an organization deploying and operating the relevant controls.

| Risk area | Required defensive capabilities | Primary portfolio contribution |
|---|---|---|
| Governance and exposure | Asset ownership, data classification, risk register, security policies, third-party inventory, security contact and escalation | OAS-DI assurance; Rakshika evidence |
| Account takeover and privilege abuse | MFA/passkeys where supported, phishing-resistant authentication for privileged roles, least privilege, separate admin accounts, access reviews, secure recovery, session revocation | OAS-DI control assurance; BIT-DI detection; Raksha AI-tool authorization |
| Known vulnerabilities | Complete asset/software inventory, supported versions, secure configuration, risk-based patching, exposure reduction, verified remediation and exception expiry | OAS-DI assessment/retest; BIT-DI exposure telemetry; Rakshika advisory evidence |
| Malware and ransomware | Endpoint protection/EDR, application control where appropriate, email/web filtering, restricted macros/scripts, segmentation, tested offline/immutable backups, restore drills | BIT-DI detection; OAS-DI control evidence; Rakshika incident knowledge |
| Phishing and social engineering | Email authentication and filtering, phishing-resistant MFA, user reporting path, verified payment/change procedures, role-based awareness | BIT-DI signals; Raksha agent/email-content boundaries; Rakshika evidence |
| Network and service compromise | Secure configuration, segmentation, firewall/egress policy, DNS protections, remote access hardening, exposed-service review, DDoS preparedness with providers | OAS-DI authorized assurance; BIT-DI telemetry |
| Cloud and API abuse | Strong workload identity, short-lived credentials, secrets vault, least-privilege IAM, API authentication/authorization, rate limits, audit logs, configuration review | OAS-DI assurance; BIT-DI cloud/API detection; Raksha tool boundary research |
| Software supply chain | SSDF practices, dependency inventory/SBOM, dependency and secret scanning, signed artifacts, protected CI/CD, reproducible builds where feasible, supplier risk review | OAS-DI provenance; Raksha model/dependency integrity; Rakshika reproducibility |
| Data leakage and privacy | Data classification, encryption in transit/at rest, key management, DLP proportionate to risk, minimization, retention/deletion, tenant isolation | Raksha data boundary research; OAS-DI evidence controls; Rakshika audit |
| Insider and misuse risks | Joiner/mover/leaver controls, least privilege, separation of duties, monitored privileged activity, fair and privacy-preserving review | OAS-DI authorization; BIT-DI anomaly context; Rakshika evidence |
| AI systems and agents | Untrusted-input boundaries, deterministic tool authorization, retrieval provenance, output validation, model/artifact integrity, data-loss controls, human approval for consequential actions | Raksha primary; OAS-DI authorization assurance; BIT-DI monitoring; Rakshika claim audit |
| Incident response and recovery | Named incident roles, contact tree, evidence preservation, playbooks, legal/regulatory escalation, tested restoration, lessons learned | BIT-DI detection; OAS-DI evidence; Rakshika timeline; Raksha AI incident logs |
| IoT/OT/critical systems | Accurate asset inventory, segmentation, controlled remote access, vendor patch process, configuration backups, passive monitoring, safety and availability review | BIT-DI passive telemetry; OAS-DI scoped assurance |

### 36-month execution sequence and cross-project gates

| Period | Portfolio objective | Required exit evidence |
|---|---|---|
| 2027 — Establish trustworthy foundations | Baseline repository and threat-model audits; define shared taxonomy and data contracts; map controls to NIST CSF 2.0; set privacy, authorization, secure development, evidence, and dataset governance; reproduce existing baselines before proposing new claims. | Baseline report; asset/data inventories for each lab; threat models; protocol preregistration; source/licence records; reproducible baseline runs. |
| 2028 — Validate defensive effectiveness | Conduct controlled experiments, ablations, cross-environment and temporal holdouts; integrate only through documented interfaces; evaluate false positives, usability, latency, privacy, resilience, and operational cost. | Held-out evaluation; failure analysis; threat-model updates; independent code/security review; no unresolved critical safety or authorization defects. |
| 2029 — Independent validation and carefully scoped pilots | Run pilots only with written authorization and consenting owners; compare against a pre-defined baseline; test recovery and incident workflows; obtain independent reproduction and publish negative as well as positive results. | Signed scope/consent; privacy and safety review; pilot report; independent reproduction; limitations, residual risk, maintenance and disclosure plans. |

### Portfolio interfaces and non-duplication rules

- **OAS-DI →** owns assessment authorization, scope enforcement, control assurance, remediation verification, and evidence integrity.
- **Raksha →** owns AI-agent input trust, tool authorization, memory/RAG security, and model/runtime security evaluation.
- **BIT-DI →** owns defensive event telemetry, detection/correlation, threat intelligence, alert quality, and investigation support.
- **Rakshika →** owns source/claim provenance, advisory and research evidence validation, reproducibility, and audit of security claims.
- Shared schemas must be versioned and documented. A project may consume another project's output only through an explicit, authenticated, least-privilege interface with provenance.
- No model-generated score alone may trigger destructive containment, account suspension, data deletion, or other high-impact actions. Require authorized human approval, rollback, and audit.
- No live third-party scanning, exploitation, credential testing, or production changes without explicit written authorization and a bounded scope. Prefer synthetic data, public licensed datasets, and isolated labs.
- Keep planned, implemented, tested, independently reproduced, and verified states separate. A roadmap entry is not evidence of implementation.

### Measurement framework: prove risk reduction, not feature count

Before each experiment or pilot, define the population, observation window, denominator, baseline, primary outcome, exclusions, confidence interval method, and stopping rule. Use matched or stratified comparisons where possible; account for changes in exposure, asset count, user population, and telemetry coverage. Report negative results and uncertainty.

Track a balanced set of indicators:
- **Exposure:** unknown assets, externally exposed services, unsupported software, overdue critical vulnerabilities, expired exceptions.
- **Identity:** MFA coverage, privileged-account separation, stale accounts, excessive permissions, revocation time.
- **Detection:** telemetry coverage, event loss, detection delay, incident precision/recall, false alerts per host-day, calibration.
- **Response:** time to triage/contain/recover, playbook completion, evidence completeness, escalation timeliness.
- **Resilience:** backup coverage, restore-test success, recovery time objective (RTO) and recovery point objective (RPO) achievement.
- **Software/AI supply chain:** dependency inventory coverage, secret findings resolved, signed-artifact verification, tool authorization failures.
- **Human and governance:** reporting uptake, approval comprehension, control ownership, overdue corrective actions.
- **Research validity:** independent reproduction rate, dataset leakage checks, annotation agreement, confidence intervals, and unresolved limitations.

Targets must be set only after a measured baseline and risk assessment. Do not promise a universal percentage reduction in attacks: attack volume is influenced by external actors, sector, exposure, and reporting. Prefer demonstrable reductions in preventable control gaps, unauthorized actions, time-to-detect/respond, recovery time, and validated residual risk.

### India-specific operational and legal review

For any India-based organizational pilot, confirm current CERT-In directions, applicable incident-reporting obligations, log-retention and time-synchronization requirements, privacy/data-protection obligations, sectoral rules, contracts, and disclosure duties with qualified legal/compliance owners. The CERT-In Directions dated 28 April 2022 include specified incident reporting and ICT-log requirements; applicability and current interpretation must be checked for the actual entity and incident. This roadmap is not legal advice and does not replace an organization's incident-response or regulatory process.

### Core standards and primary references

- NIST Cybersecurity Framework 2.0: https://www.nist.gov/cyberframework and https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf
- CISA Cross-Sector Cybersecurity Performance Goals: https://www.cisa.gov/cross-sector-cybersecurity-performance-goals
- NIST Secure Software Development Framework (SP 800-218): https://csrc.nist.gov/pubs/sp/800/218/final
- NIST Incident Response Recommendations (SP 800-61 Rev. 3): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- CERT-In Directions (28 April 2022): https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf
- MITRE ATT&CK: https://attack.mitre.org/
- OWASP Top 10 and OWASP GenAI Security Project: https://owasp.org/www-project-top-ten/ and https://genai.owasp.org/
- NIST AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework

**Programme status: PLANNED.** Adding this plan to a repository does not mean controls have been deployed, attacks have been reduced, experiments have passed, or the projects are production-ready.

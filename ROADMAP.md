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

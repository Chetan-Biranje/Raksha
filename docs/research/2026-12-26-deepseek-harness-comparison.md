# Research Comparison Note: `deepseek-ai/deepseek-harness` (`dsh`) vs. `Chetan-Biranje/Raksha`

**Date:** 2026-12-26  
**Scope:** Read-only comparison based strictly on `deepseek-ai/deepseek-harness` public `README.md` and `SAFETY.md` inspected on 2026-12-26. No `dsh` code was executed, cloned, or modified.

## 1. Role Distinction

| Dimension | `deepseek-ai/deepseek-harness` (`dsh`) | `Chetan-Biranje/Raksha` (Aelyrix + Guard) |
|---|---|---|
| **Primary role** | General-purpose **AI agent harness** (runs models, tools, Web UI, plugins) | **Security & authorization research** layer + experimental local scalar baseline |
| **Stack & license** | TypeScript, Node.js, `pnpm`, Cordis plugin framework (**MIT**) | Python 3.11+ stdlib + portable C11 (**Apache-2.0**, zero runtime deps) |
| **Model training?** | **No** (executes existing models; not a training framework) | Reference `TinyScalarLM` + Indic tokenization/C11 equivalence benchmarks |
| **Security audit status** | Explicitly unaudited developer preview (`SAFETY.md`) | Experimental research artifacts; deterministic test suite + SHA-256 manifests |
| **Execution surface** | Model-generated code/commands, third-party plugins, network, local files | Loopback-only `127.0.0.1` HTTP API (`tools_enabled: false`, mandatory approval gate) |

## 2. Relevant Statements from `dsh`'s `SAFETY.md`
- Describes itself as experimental developer-preview software that **has not undergone a security audit**.
- Notes it can execute model-generated code/commands, load third-party plugins, and access network, processes, credentials, and files.
- Explicitly warns that *"sandboxing, approval prompts, and permission controls can reduce risk, but they do not guarantee isolation or prevent damage."*

## 3. Pros & Cons as a `Raksha` `v0.4` Research Testbed

**Pros:**
- Tests `Raksha` against a widely adopted open-source agent harness rather than synthetic policy loops alone.
- Its *"everything is a plugin"* architecture allows modeling `Raksha` (`POST /v1/guard/check`) as an external authorization plugin without modifying `dsh` core.
- Complements `Raksha` rather than competing with it.

**Cons / Risks:**
- Unaudited execution surface requires running strictly inside a disposable container/VM with dummy data (`evil.example`) and zero real credentials.
- Rapid developer-preview churn may cause breaking plugin API changes.
- Requires Node.js/TypeScript/`pnpm` and higher RAM/compute than `Raksha`'s zero-dependency Python/C11 baseline.

## 4. Recommended Next Step (Deferred Until After Live Model Evals)
1. First complete multi-model evaluations (`research/live-eval/Raksha_Live_Eval_Colab_T4.ipynb`) to resolve peer-review item **M1**.
2. Only then perform an isolated container-based plugin integration test routing `dsh` tool calls through `POST http://127.0.0.1:18080/v1/guard/check` (`D2` vs. `D4_untrusted_only_escalation`).

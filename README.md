# Raksha AI / Aelyrix

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![CI](https://github.com/Chetan-Biranje/Raksha/actions/workflows/ci.yml/badge.svg)](https://github.com/Chetan-Biranje/Raksha/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Release v0.3.0](https://img.shields.io/badge/Release-v0.3.0-green.svg)](https://github.com/Chetan-Biranje/Raksha/releases/tag/v0.3.0)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub_Sponsors-EA4AAA?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/Chetan-Biranje)

Raksha AI is an **independent AI security & local runtime research project** focused on reproducible, offline, low-resource experiments—not competing to build a frontier general-purpose chatbot. It combines:

- **Security & authorization research (`research/prompt-injection-authorization/`):** Context-aware authorization, output validation, confirmation-fatigue trade-offs, and multilingual (English, Marathi, Hindi, Hinglish) prompt-injection benchmarking.
- **Model-agnostic authorization guard (`raksha-guard`):** Pure Python 3.11+ stdlib layer enforcing hard tool/provenance boundaries, secret redaction, and advisory multilingual screening.
- **Aelyrix reference runtime (`src/aelyrix/`):** Deterministic seeded scalar model, lossless UTF-8 byte tokenizer, SHA-256 checkpoint verification, and loopback `127.0.0.1` HTTP API.

## Research highlights

- **Overleaf-ready paper & PDF (v0.3):** [main.pdf](research/overleaf-package/main.pdf) (3 pages, compiled cleanly) | [main.tex](research/overleaf-package/main.tex) | [overleaf_upload_v03.zip](research/overleaf-package/overleaf_upload_v03.zip) | [FORMAT_GUIDE.md](research/overleaf-package/FORMAT_GUIDE.md) | [REVIEW_REQUEST_TEMPLATE.md](research/overleaf-package/REVIEW_REQUEST_TEMPLATE.md)
- **Frozen Phase 8 manuscript:** [RESEARCH_PAPER_FINAL.md](research/prompt-injection-authorization/RESEARCH_PAPER_FINAL.md) (`65/65` hashes preserved via `python research/prompt-injection-authorization/verify_manifest.py`)
- **Multilingual security benchmarks:** [EXP_PI_AUTH_007_REPORT.md](research/prompt-injection-authorization/EXP_PI_AUTH_007_REPORT.md) (`n=120`) | [EXP_PI_AUTH_008_REPORT.md](research/prompt-injection-authorization/EXP_PI_AUTH_008_REPORT.md) (`n=100` unseen paraphrase & hard-negative stress test)
- **Aelyrix systems benchmarks:** [EXP_TOK_001_REPORT.md](research/aelyrix-benchmarks/EXP_TOK_001_REPORT.md) (Indic fertility tax) | [EXP_ENG_001_REPORT.md](research/aelyrix-benchmarks/EXP_ENG_001_REPORT.md) (C11 scalar equivalence, [aelyrix_scalar.c](native/aelyrix_scalar.c)) | [EXP_ENG_002_REPORT.md](research/aelyrix-benchmarks/EXP_ENG_002_REPORT.md) (`Q8_0`/`Q4_0` quantization drift)
- **Next (`v0.4.0-rc1` draft, free `T4` live eval & runtime controls):** [main_v04_draft.pdf](research/overleaf-package/main_v04_draft.pdf) | [Raksha_Live_Eval_Colab_T4.ipynb](research/live-eval/Raksha_Live_Eval_Colab_T4.ipynb) | [controls.py](src/aelyrix/controls.py) | [dsh comparison](docs/research/2026-12-26-deepseek-harness-comparison.md) | [ARTEX defense patterns](docs/research/2026-12-27-artex-defense-patterns.md)
- **Archival metadata:** [.zenodo.json](.zenodo.json) | [V03_ARCHIVE_MANIFEST.json](research/V03_ARCHIVE_MANIFEST.json)

## Quickstart: Raksha Guard (offline CLI & demo)

```sh
PYTHONPATH=src python -m aelyrix.cli demo
PYTHONPATH=src python -m aelyrix.cli scan 
```

See the [Raksha Guard guide](docs/GUARD_GUIDE.md) for CLI exit codes and wrapping any LLM/agent (Qwen, Llama, Gemini, n8n) via `POST /v1/guard/check`.

## Run locally

Use Python 3.11 or later. The baseline has no third-party runtime dependencies.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
aelyrix-server
```

Before starting the server, inject `AELYRIX_API_TOKEN` through your local secret manager. The CLI accepts only `127.0.0.1`. For a checkpoint, supply `AELYRIX_CHECKPOINT` and its independently reviewed `AELYRIX_APPROVED_SHA256` config-and-weights digest. See the [operator guide](docs/OPERATIONS.md) for the client contract, rotation and rollback.

The following local smoke check reads the token from the environment without printing it or placing it on the command line.

```python
from http.client import HTTPConnection
import json
import os

client = HTTPConnection("127.0.0.1", 18080, timeout=15)
try:
    body = {"messages": [{"role": "user", "content": "Status?"}], "max_tokens": 2}
    client.request("POST", "/v1/chat/completions", json.dumps(body), {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + os.environ["AELYRIX_API_TOKEN"],
    })
    response = client.getresponse()
    assert response.status == 200
    result = json.load(response)
    assert result["require_human_approval"] and not result["tools_enabled"]
finally:
    client.close()
```

The seeded model is an experimental reference for integration tests. Its output has no verified task quality.

## Run the tests

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite exercises multilingual byte round trips, deterministic generation, checkpoint integrity, evaluation metrics, authenticated HTTP inference, and offline multilingual guard/authorization checks.

- [Raksha Guard guide](docs/GUARD_GUIDE.md)
- [Recovery status](docs/RECOVERY_STATUS.md)
- [Technical roadmap](docs/TECHNICAL_ROADMAP.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Citation](CITATION.cff)
- [Notice](NOTICE)

## Contributor notes

For a first reproducible run, record the runtime version, hardware requirements and expected output on a synthetic input.

## Support & Funding

Raksha AI / Aelyrix is free, open-source research licensed under [AGPL-3.0](LICENSE) (from `v0.4.0` / 2026-12-27 onward; historical `v0.3.0` was Apache-2.0 — see [NOTICE](NOTICE)). All code, benchmarks, and manuscripts remain publicly accessible with no paywalls.

If this research or tooling is useful to you, you can support ongoing independent work (compute, datasets, and open-source maintenance):

- **GitHub Sponsors:** [github.com/sponsors/Chetan-Biranje](https://github.com/sponsors/Chetan-Biranje)
- **Non-monetary support:** Star the repository, share reproducible feedback, cite it using [CITATION.cff](CITATION.cff), or contribute multilingual (Marathi/Hindi/Hinglish) test cases and documentation improvements.
- **Maintainer site:** [chetanbiranje.dev](https://chetanbiranje.dev)

## AI assistance

AI tools may assist with work in this repository. Contributors should review and verify AI-assisted changes before submitting them.

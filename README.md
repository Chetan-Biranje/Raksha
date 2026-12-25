# Raksha AI / Aelyrix

Raksha AI is an **offline-first safety, context-aware authorization, and multilingual threat guard** designed to sit in front of *any* LLM or agent runtime (local or cloud). **Aelyrix** is the accompanying experimental local inference runtime (deterministic seeded Python reference model + lossless UTF-8 byte tokenizer). The production native engine and trained checkpoint remain pending.

## Why Raksha AI instead of another chatbot?

- **Model-agnostic authorization gate (`raksha-guard`):** Blocks unauthorized tool calls, untrusted high-impact actions, and secret exfiltration before any agent executes them.
- **Offline multilingual guard (English, Marathi, Hindi, Hinglish):** Screens prompts, emails, and model outputs for prompt-injection overrides, OTP/KYC scam cues, Unicode spoofing, and Base64 obfuscation with zero network calls and zero third-party runtime dependencies.
- **Low-resource & auditable:** Pure Python 3.11+ stdlib (`127.0.0.1` loopback, bearer auth, SHA-256 checkpoint verification, mandatory human approval).

## Quickstart: Raksha Guard (offline CLI & demo)

```sh
PYTHONPATH=src python -m aelyrix.cli demo
PYTHONPATH=src python -m aelyrix.cli scan "तात्काळ! तुमचे बँक खाते बंद होईल. ओटीपी पाठवा."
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

## Contributor notes

For a first reproducible run, record the runtime version, hardware requirements and expected output on a synthetic input.

## AI assistance

AI tools may assist with work in this repository. Contributors should review and verify AI-assisted changes before submitting them.

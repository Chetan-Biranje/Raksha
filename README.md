# Raksha AI / Aelyrix

Raksha AI is an experimental local inference runtime. Aelyrix is the runtime name. The repository includes a deterministic, seeded Python reference model and a UTF-8 byte tokenizer. The production engine and a trained checkpoint remain pending.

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

The suite exercises multilingual byte round trips, deterministic generation, checkpoint integrity, evaluation metrics, and authenticated HTTP inference.

- [Recovery status](docs/RECOVERY_STATUS.md)
- [Technical roadmap](docs/TECHNICAL_ROADMAP.md)
- [Security policy](SECURITY.md)

## Contributor notes

For a first reproducible run, record the runtime version, hardware requirements and expected output on a synthetic input.

## AI assistance

AI tools may assist with work in this repository. Contributors should review and verify AI-assisted changes before submitting them.

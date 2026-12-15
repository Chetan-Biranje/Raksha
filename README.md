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

The server listens at `127.0.0.1:18080`. Use an environment-provided `AELYRIX_API_TOKEN` for authenticated local runs and send it as an HTTP Bearer token. `AELYRIX_CHECKPOINT` can point to a trusted compatible JSON checkpoint. The SHA-256 check reports integrity of the supplied contents. Verify the file's provenance before using it.

```sh
curl --fail-with-body http://127.0.0.1:18080/health
curl --fail-with-body http://127.0.0.1:18080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Status?"}],"max_tokens":4}'
```

For an authenticated run, supply `-H "Authorization: Bearer ${AELYRIX_API_TOKEN}"` with the completion request. The seeded model is designed for integration testing. Its generated text has no verified task quality.

## Run the tests

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite exercises multilingual byte round trips, deterministic generation, checkpoint integrity, evaluation metrics, and authenticated HTTP inference.

- [Recovery status](docs/RECOVERY_STATUS.md)
- [Technical roadmap](docs/TECHNICAL_ROADMAP.md)
- [Security policy](SECURITY.md)

## AI assistance

AI tools may assist with work in this repository. Contributors should review and verify AI-assisted changes before submitting them.

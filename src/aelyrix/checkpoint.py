"""Versioned, SHA-256 integrity-verified checkpoint persistence (fail-closed)."""
from dataclasses import asdict
from hashlib import sha256
import json
import math
from pathlib import Path

from aelyrix.model import ModelConfig, TinyScalarLM
from aelyrix.tokenizer import VOCAB_SIZE

CHECKPOINT_FORMAT_VERSION = 1


class CheckpointError(ValueError):
    """Raised when a checkpoint file is missing, malformed, incompatible, or tampered."""


def _canonical_weights_digest(config: dict, weights: dict) -> str:
    payload = json.dumps({"config": config, "weights": weights}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(payload).hexdigest()


def save_checkpoint(model: TinyScalarLM, path: str | Path) -> str:
    target = Path(path)
    cfg = asdict(model.config)
    digest = _canonical_weights_digest(cfg, model.weights)
    envelope = {
        "format_version": CHECKPOINT_FORMAT_VERSION,
        "architecture": "aelyrix-tiny-scalar-lm",
        "sha256": digest,
        "config": cfg,
        "weights": model.weights,
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(envelope, sort_keys=True), encoding="utf-8")
    return digest


def _validate_weights(value, template):
    if isinstance(template, dict):
        if not isinstance(value, dict) or value.keys() != template.keys():
            raise CheckpointError("Unexpected weight keys.")
        for key, child in template.items():
            _validate_weights(value[key], child)
    elif isinstance(template, list):
        if not isinstance(value, list) or len(value) != len(template):
            raise CheckpointError("Unexpected weight dimensions.")
        for item, child in zip(value, template):
            _validate_weights(item, child)
    elif type(value) not in (int, float) or abs(value) > 1e6 or not math.isfinite(value):
        raise CheckpointError("Invalid scalar weight.")


def load_checkpoint(path: str | Path, *, approved_digest: str | None = None) -> tuple[TinyScalarLM, str]:
    target = Path(path)
    if not target.is_file():
        raise CheckpointError("Checkpoint file not found.")
    try:
        limit = 8 * 1024 * 1024
        with target.open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise CheckpointError("Checkpoint too large.")
        envelope = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise CheckpointError("Unreadable checkpoint.") from exc

    if not isinstance(envelope, dict):
        raise CheckpointError("Checkpoint root must be a JSON object.")
    if envelope.get("format_version") != CHECKPOINT_FORMAT_VERSION:
        raise CheckpointError("Unsupported checkpoint format version.")
    if envelope.get("architecture") != "aelyrix-tiny-scalar-lm":
        raise CheckpointError("Unsupported checkpoint architecture.")

    cfg_raw = envelope.get("config")
    weights = envelope.get("weights")
    recorded_digest = envelope.get("sha256")
    if not isinstance(cfg_raw, dict) or not isinstance(weights, dict) or not isinstance(recorded_digest, str):
        raise CheckpointError("Malformed checkpoint payload.")

    try:
        actual_digest = _canonical_weights_digest(cfg_raw, weights)
    except (ValueError, RecursionError) as exc:
        raise CheckpointError("Invalid checkpoint structure.") from exc
    if approved_digest is not None and actual_digest != approved_digest:
        raise CheckpointError("Checkpoint not approved.")
    if actual_digest != recorded_digest:
        raise CheckpointError("Checkpoint integrity verification failed (SHA-256 mismatch).")

    try:
        config = ModelConfig(**cfg_raw)
        if any(type(v) is not int for v in asdict(config).values()):
            raise CheckpointError("Integer dimensions required.")
        config.validate()
        if (config.vocab_size != VOCAB_SIZE or config.max_seq_len > 512 or config.d_model > 64
                or config.n_layers > 4 or not 1 <= config.ff_mult <= 4):
            raise CheckpointError("Outside the reference runtime budget.")
    except (TypeError, ValueError) as exc:
        raise CheckpointError(f"Invalid checkpoint model config: {exc}") from exc

    _validate_weights(weights, TinyScalarLM(config).weights)
    return TinyScalarLM(config, weights=weights), actual_digest

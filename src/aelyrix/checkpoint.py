"""Versioned, SHA-256 integrity-verified checkpoint persistence (fail-closed)."""
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path

from aelyrix.model import ModelConfig, TinyScalarLM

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


def load_checkpoint(path: str | Path) -> tuple[TinyScalarLM, str]:
    target = Path(path)
    if not target.is_file():
        raise CheckpointError("Checkpoint file not found.")
    try:
        envelope = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CheckpointError(f"Unreadable checkpoint file: {exc}") from exc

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

    actual_digest = _canonical_weights_digest(cfg_raw, weights)
    if actual_digest != recorded_digest:
        raise CheckpointError("Checkpoint integrity verification failed (SHA-256 mismatch).")

    try:
        config = ModelConfig(**cfg_raw)
        config.validate()
    except (TypeError, ValueError) as exc:
        raise CheckpointError(f"Invalid checkpoint model config: {exc}") from exc

    return TinyScalarLM(config, weights=weights), actual_digest

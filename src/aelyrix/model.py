"""Deterministic pure-Python scalar decoder-only baseline model for Aelyrix."""
from dataclasses import asdict, dataclass
import math
import random

from aelyrix.tokenizer import EOS_ID, VOCAB_SIZE


@dataclass(frozen=True, slots=True)
class ModelConfig:
    vocab_size: int = VOCAB_SIZE
    d_model: int = 32
    n_heads: int = 2
    n_layers: int = 1
    max_seq_len: int = 128
    ff_mult: int = 2

    def validate(self) -> None:
        if self.vocab_size < 8 or self.d_model < 4 or self.n_heads < 1 or self.n_layers < 1:
            raise ValueError("Invalid model dimensions.")
        if self.d_model % self.n_heads != 0:
            raise ValueError("d_model must be divisible by n_heads.")
        if self.max_seq_len < 4:
            raise ValueError("max_seq_len must be at least 4.")


def _init_matrix(rng: random.Random, rows: int, cols: int, scale: float) -> list[list[float]]:
    return [[round(rng.gauss(0.0, scale), 6) for _ in range(cols)] for _ in range(rows)]


def _rmsnorm(vec: list[float], weight: list[float], eps: float = 1e-6) -> list[float]:
    mean_sq = sum(x * x for x in vec) / len(vec)
    inv = 1.0 / math.sqrt(mean_sq + eps)
    return [x * inv * w for x, w in zip(vec, weight)]


def _matvec(mat: list[list[float]], vec: list[float]) -> list[float]:
    return [sum(row[j] * vec[j] for j in range(len(vec))) for row in mat]


def _softmax(logits: list[float]) -> list[float]:
    top = max(logits)
    exps = [math.exp(x - top) for x in logits]
    denom = sum(exps)
    return [e / denom for e in exps]


def _silu(x: float) -> float:
    return x / (1.0 + math.exp(-max(-20.0, min(20.0, x))))


class TinyScalarLM:
    """CPU-portable scalar reference implementation (experimental, not production-trained)."""

    def __init__(self, config: ModelConfig, weights: dict | None = None, *, seed: int = 42) -> None:
        config.validate()
        self.config = config
        if weights is not None:
            self.weights = weights
            return
        rng = random.Random(seed)
        d = config.d_model
        ff = d * config.ff_mult
        scale = 1.0 / math.sqrt(d)
        layers = []
        for _ in range(config.n_layers):
            layers.append({
                "norm1": [1.0] * d,
                "wq": _init_matrix(rng, d, d, scale),
                "wk": _init_matrix(rng, d, d, scale),
                "wv": _init_matrix(rng, d, d, scale),
                "wo": _init_matrix(rng, d, d, scale),
                "norm2": [1.0] * d,
                "w1": _init_matrix(rng, ff, d, scale),
                "w2": _init_matrix(rng, d, ff, scale),
            })
        self.weights = {
            "tok_emb": _init_matrix(rng, config.vocab_size, d, scale),
            "pos_emb": _init_matrix(rng, config.max_seq_len, d, scale),
            "layers": layers,
            "final_norm": [1.0] * d,
        }

    def forward(self, token_ids: list[int]) -> list[list[float]]:
        if not token_ids:
            raise ValueError("token_ids must not be empty.")
        if len(token_ids) > self.config.max_seq_len:
            token_ids = token_ids[-self.config.max_seq_len :]
        for tid in token_ids:
            if not isinstance(tid, int) or tid < 0 or tid >= self.config.vocab_size:
                raise ValueError(f"Token id out of range: {tid}")

        seq_len = len(token_ids)
        d = self.config.d_model
        n_heads = self.config.n_heads
        head_dim = d // n_heads

        hidden = [
            [self.weights["tok_emb"][tid][j] + self.weights["pos_emb"][pos][j] for j in range(d)]
            for pos, tid in enumerate(token_ids)
        ]

        for layer in self.weights["layers"]:
            normed = [_rmsnorm(h, layer["norm1"]) for h in hidden]
            qs = [_matvec(layer["wq"], x) for x in normed]
            ks = [_matvec(layer["wk"], x) for x in normed]
            vs = [_matvec(layer["wv"], x) for x in normed]

            attn_out: list[list[float]] = [[0.0] * d for _ in range(seq_len)]
            scale = 1.0 / math.sqrt(head_dim)
            for t in range(seq_len):
                concat = []
                for h_idx in range(n_heads):
                    start = h_idx * head_dim
                    end = start + head_dim
                    q_slice = qs[t][start:end]
                    scores = [
                        sum(q_slice[k] * ks[s][start + k] for k in range(head_dim)) * scale
                        for s in range(t + 1)
                    ]
                    probs = _softmax(scores)
                    ctx = [
                        sum(probs[s] * vs[s][start + k] for s in range(t + 1))
                        for k in range(head_dim)
                    ]
                    concat.extend(ctx)
                attn_out[t] = _matvec(layer["wo"], concat)

            hidden = [[h[j] + a[j] for j in range(d)] for h, a in zip(hidden, attn_out)]

            for t in range(seq_len):
                n2 = _rmsnorm(hidden[t], layer["norm2"])
                ff_in = [_silu(v) for v in _matvec(layer["w1"], n2)]
                ff_out = _matvec(layer["w2"], ff_in)
                hidden[t] = [hidden[t][j] + ff_out[j] for j in range(d)]

        tok_emb = self.weights["tok_emb"]
        logits: list[list[float]] = []
        for h in hidden:
            nh = _rmsnorm(h, self.weights["final_norm"])
            logits.append([sum(nh[j] * tok_emb[v][j] for j in range(d)) for v in range(self.config.vocab_size)])
        return logits

    def cross_entropy_loss(self, token_ids: list[int]) -> float:
        if len(token_ids) < 2:
            raise ValueError("At least 2 tokens are required to compute next-token loss.")
        # Score the first causal window together. Beyond it, the positional
        # embeddings restart at each window, so only its final row is new.
        window = self.config.max_seq_len
        first = min(window, len(token_ids) - 1)
        logits = self.forward(token_ids[:first])
        total = 0.0
        for i in range(1, len(token_ids)):
            target = token_ids[i]
            if not isinstance(target, int) or not 0 <= target < self.config.vocab_size:
                raise ValueError(f"Token id out of range: {target}")
            row = logits[i - 1] if i <= first else self.forward(token_ids[i - window:i])[-1]
            total += -math.log(max(_softmax(row)[target], 1e-12))
        return total / (len(token_ids) - 1)

    def generate(
        self,
        prompt_ids: list[int],
        *,
        max_new_tokens: int = 16,
        temperature: float = 0.0,
        seed: int = 0,
    ) -> list[int]:
        if max_new_tokens < 1 or max_new_tokens > 256:
            raise ValueError("max_new_tokens must be between 1 and 256.")
        rng = random.Random(seed)
        seq = list(prompt_ids)
        generated: list[int] = []
        for _ in range(max_new_tokens):
            next_logits = self.forward(seq)[-1]
            if temperature <= 0.0:
                next_id = max(range(len(next_logits)), key=lambda idx: next_logits[idx])
            else:
                scaled = [x / temperature for x in next_logits]
                probs = _softmax(scaled)
                r = rng.random()
                acc = 0.0
                next_id = len(probs) - 1
                for idx, p in enumerate(probs):
                    acc += p
                    if r <= acc:
                        next_id = idx
                        break
            seq.append(next_id)
            generated.append(next_id)
            if next_id == EOS_ID:
                break
        return generated

    def metadata(self) -> dict:
        return {
            "architecture": "aelyrix-tiny-scalar-lm",
            "config": asdict(self.config),
            "experimental": True,
            "production_ready": False,
        }

"""Reproducible evaluation harness for Aelyrix held-out corpora."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import math

from aelyrix.model import TinyScalarLM
from aelyrix.tokenizer import ByteTokenizer


@dataclass(frozen=True, slots=True)
class EvalResult:
    language: str
    documents: int
    tokens: int
    utf8_bytes: int
    tokens_per_byte: float
    mean_loss: float
    perplexity: float
    corpus_sha256: str


def evaluate_corpus(
    model: TinyScalarLM,
    tokenizer: ByteTokenizer,
    documents: list[str],
    *,
    language: str = "mixed",
) -> dict:
    """Evaluate exact next-token cross-entropy loss and perplexity over held-out documents."""
    if not documents:
        raise ValueError("Evaluation corpus must not be empty.")
    canonical = "\n".join(documents).encode("utf-8")
    corpus_digest = sha256(canonical).hexdigest()

    total_loss = 0.0
    doc_count = 0
    total_tokens = 0
    total_bytes = 0
    for doc in documents:
        if not doc:
            continue
        stats = tokenizer.measure(doc)
        ids = tokenizer.encode(doc, add_bos=True, add_eos=True)
        if len(ids) < 2:
            continue
        loss = model.cross_entropy_loss(ids)
        steps = len(ids) - 1
        total_loss += loss * steps
        total_tokens += steps
        total_bytes += stats.utf8_bytes
        doc_count += 1

    if total_tokens == 0:
        raise ValueError("No valid evaluation tokens found.")
    mean_loss = total_loss / total_tokens
    perplexity = math.exp(min(mean_loss, 20.0))
    return asdict(
        EvalResult(
            language=language,
            documents=doc_count,
            tokens=total_tokens,
            utf8_bytes=total_bytes,
            tokens_per_byte=(total_tokens / total_bytes) if total_bytes else 0.0,
            mean_loss=round(mean_loss, 6),
            perplexity=round(perplexity, 6),
            corpus_sha256=corpus_digest,
        )
    )

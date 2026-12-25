"""Lossless UTF-8 byte-level tokenizer with deterministic special tokens."""
from dataclasses import dataclass

SPECIAL_TOKENS: tuple[str, ...] = ("<|pad|>", "<|bos|>", "<|eos|>", "<|unk|>")
PAD_ID = 0
BOS_ID = 1
EOS_ID = 2
UNK_ID = 3
BYTE_OFFSET = len(SPECIAL_TOKENS)
VOCAB_SIZE = BYTE_OFFSET + 256


@dataclass(frozen=True, slots=True)
class TokenizationStats:
    utf8_bytes: int
    token_count: int
    tokens_per_byte: float


class ByteTokenizer:
    """Exact UTF-8 byte-level tokenizer supporting English, Marathi, Hindi, and arbitrary Unicode."""

    def __init__(self) -> None:
        self.vocab_size = VOCAB_SIZE
        self.special_to_id = {tok: idx for idx, tok in enumerate(SPECIAL_TOKENS)}
        self.id_to_special = {idx: tok for idx, tok in enumerate(SPECIAL_TOKENS)}

    def encode(self, text: str, *, add_bos: bool = False, add_eos: bool = False) -> list[int]:
        if not isinstance(text, str):
            raise TypeError("text must be a str")
        raw = text.encode("utf-8", errors="strict")
        ids = [BYTE_OFFSET + byte for byte in raw]
        if add_bos:
            ids.insert(0, BOS_ID)
        if add_eos:
            ids.append(EOS_ID)
        return ids

    def decode(self, token_ids: list[int], *, skip_special_tokens: bool = True, errors: str = "strict") -> str:
        buf = bytearray()
        parts: list[str] = []
        for tid in token_ids:
            if not isinstance(tid, int) or tid < 0 or tid >= self.vocab_size:
                raise ValueError(f"Invalid token id: {tid}")
            if tid < BYTE_OFFSET:
                if buf:
                    parts.append(buf.decode("utf-8", errors=errors))
                    buf.clear()
                if not skip_special_tokens:
                    parts.append(self.id_to_special[tid])
            else:
                buf.append(tid - BYTE_OFFSET)
        if buf:
            parts.append(buf.decode("utf-8", errors=errors))
        return "".join(parts)

    def measure(self, text: str) -> TokenizationStats:
        utf8_len = len(text.encode("utf-8"))
        toks = self.encode(text)
        ratio = (len(toks) / utf8_len) if utf8_len else 0.0
        return TokenizationStats(utf8_bytes=utf8_len, token_count=len(toks), tokens_per_byte=ratio)

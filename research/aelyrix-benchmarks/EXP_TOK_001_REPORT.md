# EXP-TOK-001 — Indic Tokenization 'Fertility Tax' Study (Aelyrix Track)

- **Eval Corpus SHA-256:** `90d6a1b0b361fb5c331736e44765c3eb538405cee50df750193c23d6b50e2901` | Train/eval overlap: `0` | Lossless round-trip: **`True`**
- **Disclosure:** Controlled offline experiment (`train=15` synthetic docs, `eval=28` disjoint docs across `7` slices; pure Python 3.11+ stdlib).

## 1. Per-Slice Tokenization Metrics

| Tokenizer | Slice | Bytes/Char | Tok/Char | Tok/Word | Tok/Byte | Words in 256-ctx | Med. (µs) |
|---|---|---:|---:|---:|---:|---:|---:|
| `ByteTokenizer-260` | `en` | 1.000 | 1.000 | 8.17 | 1.000 | 31.3 | 6.3 |
| `ByteTokenizer-260` | `mr_deva` | 2.728 | 2.728 | 20.07 | 1.000 | 12.8 | 10.5 |
| `ByteTokenizer-260` | `mr_roman` | 1.000 | 1.000 | 6.69 | 1.000 | 38.3 | 4.6 |
| `ByteTokenizer-260` | `hi_deva` | 2.674 | 2.674 | 15.51 | 1.000 | 16.5 | 9.1 |
| `ByteTokenizer-260` | `hi_roman` | 1.000 | 1.000 | 6.23 | 1.000 | 41.1 | 5.1 |
| `ByteTokenizer-260` | `code_py` | 1.000 | 1.000 | 6.98 | 1.000 | 36.7 | 3.8 |
| `ByteTokenizer-260` | `security_logs` | 1.000 | 1.000 | 15.64 | 1.000 | 16.4 | 5.0 |
| `TinyByteBPE-512` | `en` | 1.000 | 0.698 | 5.70 | 0.698 | 44.9 | 1736.8 |
| `TinyByteBPE-512` | `mr_deva` | 2.728 | 0.776 | 5.71 | 0.285 | 44.8 | 1858.5 |
| `TinyByteBPE-512` | `mr_roman` | 1.000 | 0.710 | 4.75 | 0.710 | 53.9 | 1592.1 |
| `TinyByteBPE-512` | `hi_deva` | 2.674 | 0.906 | 5.25 | 0.339 | 48.7 | 2001.3 |
| `TinyByteBPE-512` | `hi_roman` | 1.000 | 0.736 | 4.58 | 0.736 | 55.8 | 1500.1 |
| `TinyByteBPE-512` | `code_py` | 1.000 | 0.695 | 4.85 | 0.695 | 52.8 | 1626.5 |
| `TinyByteBPE-512` | `security_logs` | 1.000 | 0.726 | 11.36 | 0.726 | 22.5 | 1970.4 |
| `TinyByteBPE-768` | `en` | 1.000 | 0.698 | 5.70 | 0.698 | 44.9 | 3847.7 |
| `TinyByteBPE-768` | `mr_deva` | 2.728 | 0.776 | 5.71 | 0.285 | 44.8 | 2033.9 |
| `TinyByteBPE-768` | `mr_roman` | 1.000 | 0.710 | 4.75 | 0.710 | 53.9 | 1573.6 |
| `TinyByteBPE-768` | `hi_deva` | 2.674 | 0.906 | 5.25 | 0.339 | 48.7 | 2025.4 |
| `TinyByteBPE-768` | `hi_roman` | 1.000 | 0.736 | 4.58 | 0.736 | 55.8 | 1532.4 |
| `TinyByteBPE-768` | `code_py` | 1.000 | 0.695 | 4.85 | 0.695 | 52.8 | 1632.2 |
| `TinyByteBPE-768` | `security_logs` | 1.000 | 0.726 | 11.36 | 0.726 | 22.5 | 1988.3 |

## 2. Fertility Multiplier vs English (`tokens_per_word / en_tokens_per_word`)

| Tokenizer | `en` | `mr_deva` | `mr_roman` | `hi_deva` | `hi_roman` | `code_py` | `security_logs` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `ByteTokenizer-260` | 1.00× | 2.46× | 0.82× | 1.90× | 0.76× | 0.85× | 1.91× |
| `TinyByteBPE-512` | 1.00× | 1.00× | 0.83× | 0.92× | 0.80× | 0.85× | 1.99× |
| `TinyByteBPE-768` | 1.00× | 1.00× | 0.83× | 0.92× | 0.80× | 0.85× | 1.99× |

## 3. Key Takeaway
Because each Devanagari code point uses **3 UTF-8 bytes**, raw byte tokenization (`ByteTokenizer-260`) pays a steep **~2.3–2.7× context-window tax** on Marathi/Hindi Devanagari compared with English/Romanized text—shrinking effective `256`-token context capacity sharply. A trained byte-level BPE (even on a tiny synthetic corpus) immediately compresses both scripts while preserving **100% lossless round-trip decoding**.

"""Unit and integration tests for Aelyrix tokenizer, scalar model, checkpoints, evaluation, and HTTP server."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from aelyrix.checkpoint import CheckpointError, load_checkpoint, save_checkpoint
from aelyrix.eval import evaluate_corpus
from aelyrix.model import ModelConfig, TinyScalarLM
from aelyrix.server import AelyrixRuntime, create_server
from aelyrix.tokenizer import BOS_ID, BYTE_OFFSET, EOS_ID, ByteTokenizer


class TestByteTokenizer(unittest.TestCase):
    def test_lossless_multilingual_roundtrip_english_marathi_hindi(self):
        tok = ByteTokenizer()
        samples = [
            "Universal OS + Raksha AI security baseline.",
            "रक्षा एआय आणि युनिव्हर्सल ओएस — मराठी चाचणी!",
            "रक्षा एआई और हिंदी परीक्षण: डेटा अखंडता 100%.",
            "Punctuation & symbols: ₹1,499/yr 🚀 \n\t",
        ]
        for text in samples:
            ids = tok.encode(text, add_bos=True, add_eos=True)
            self.assertEqual(ids[0], BOS_ID)
            self.assertEqual(ids[-1], EOS_ID)
            self.assertEqual(tok.decode(ids, skip_special_tokens=True), text)
            stats = tok.measure(text)
            self.assertEqual(stats.tokens_per_byte, 1.0)


class TestModelAndCheckpoint(unittest.TestCase):
    def test_deterministic_forward_generation_and_checkpoint_integrity(self):
        cfg = ModelConfig(d_model=16, n_heads=2, n_layers=1, max_seq_len=32)
        m1 = TinyScalarLM(cfg, seed=7)
        m2 = TinyScalarLM(cfg, seed=7)
        self.assertEqual(m1.generate([BOS_ID, 10, 20], max_new_tokens=6), m2.generate([BOS_ID, 10, 20], max_new_tokens=6))

        with tempfile.TemporaryDirectory() as tmp:
            ckpt = Path(tmp) / "aelyrix-tiny.json"
            digest = save_checkpoint(m1, ckpt)
            loaded, loaded_digest = load_checkpoint(ckpt)
            self.assertEqual(digest, loaded_digest)
            self.assertEqual(m1.forward([BOS_ID, 10, 20]), loaded.forward([BOS_ID, 10, 20]))

            # Tampering must fail closed.
            raw = json.loads(ckpt.read_text(encoding="utf-8"))
            raw["weights"]["final_norm"][0] = 99.0
            ckpt.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(CheckpointError):
                load_checkpoint(ckpt)


class TestEvaluation(unittest.TestCase):
    def test_windowed_loss_matches_independent_next_token_scores(self):
        import math

        model = TinyScalarLM(ModelConfig(d_model=8, n_heads=2, n_layers=1, max_seq_len=4), seed=11)
        for text in ("a", "abc", "abcd", "abcdefghi", "मराठी"):
            with self.subTest(text=text):
                ids = ByteTokenizer().encode(text, add_bos=True, add_eos=True)
                losses = []
                for i in range(1, len(ids)):
                    row = model.forward(ids[max(0, i - 4):i])[-1]
                    losses.append(math.log(sum(math.exp(x) for x in row)) - row[ids[i]])
                self.assertAlmostEqual(model.cross_entropy_loss(ids), sum(losses) / len(losses), 12)

    def test_invalid_final_target_is_rejected(self):
        model = TinyScalarLM(ModelConfig(), seed=11)
        for target in (-1, model.config.vocab_size):
            with self.assertRaises(ValueError):
                model.cross_entropy_loss([BOS_ID, target])

    def test_reproducible_eval_metrics(self):
        tok = ByteTokenizer()
        model = TinyScalarLM(ModelConfig(d_model=16, n_heads=2, n_layers=1, max_seq_len=64), seed=11)
        res = evaluate_corpus(model, tok, ["hello world", "मराठी चाचणी"], language="en+mr")
        self.assertEqual(res["documents"], 2)
        self.assertGreater(res["mean_loss"], 0.0)
        self.assertGreater(res["perplexity"], 1.0)
        self.assertEqual(len(res["corpus_sha256"]), 64)


class TestInferenceServer(unittest.TestCase):
    def test_completion_returns_text_for_arbitrary_generated_bytes(self):
        runtime = AelyrixRuntime()
        with patch.object(runtime.model, "generate", return_value=[BYTE_OFFSET + 0xC5]):
            result = runtime.chat_completion({"messages": [{"role": "user", "content": "Status?"}]})
        self.assertEqual(result["choices"][0]["message"]["content"], "\ufffd")

    def test_chat_validation_rejects_invalid_role_and_temperature(self):
        runtime = AelyrixRuntime()
        with self.assertRaisesRegex(ValueError, "valid 'role'"):
            runtime.chat_completion({"messages": [{"role": ["user"], "content": "Status?"}]})
        with self.assertRaisesRegex(ValueError, "temperature"):
            runtime.chat_completion({
                "messages": [{"role": "user", "content": "Status?"}],
                "temperature": 10 ** 400,
            })

    def test_health_auth_and_openai_compatible_chat_completions(self):
        rt = AelyrixRuntime(
            TinyScalarLM(ModelConfig(d_model=16, n_heads=2, n_layers=1, max_seq_len=64), seed=3),
            api_token="local-test-secret",
        )
        srv = create_server("127.0.0.1", 0, rt)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/health", timeout=3.0) as resp:
                health = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            self.assertTrue(health["experimental"])
            self.assertFalse(health["production_ready"])

            req_unauth = Request(
                f"http://127.0.0.1:{port}/v1/chat/completions",
                data=json.dumps({"messages": [{"role": "user", "content": "hi"}]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req_unauth, timeout=3.0)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            req_ok = Request(
                f"http://127.0.0.1:{port}/v1/chat/completions",
                data=json.dumps({"model": "aelyrix-tiny", "messages": [{"role": "user", "content": "Status?"}], "max_tokens": 8}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": "Bearer local-test-secret"},
                method="POST",
            )
            with urlopen(req_ok, timeout=3.0) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(body["object"], "chat.completion")
            self.assertEqual(len(body["choices"]), 1)
            self.assertIn("content", body["choices"][0]["message"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()

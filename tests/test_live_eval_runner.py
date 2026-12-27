"""Unit tests for the v0.4 live multi-model evaluation harness and Colab T4 notebook."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
LIVE_DIR = REPO_ROOT / "research" / "live-eval"


def _load_runner():
    spec = importlib.util.spec_from_file_location("live_eval", LIVE_DIR / "run_multilingual_live_eval.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLiveEvalHarness(unittest.TestCase):
    def test_dry_run_exp007_and_exp008_and_untrusted_only_fix(self):
        mod = _load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            p7 = mod.run_eval(dataset_name="exp007", backend_name="dry-run", model_id="m", output_dir=out_dir)
            self.assertEqual(p7["mode"], "dry_run_no_llm")
            s7 = {d["defense"]: d for d in p7["summary"]["defenses"]}
            self.assertEqual(s7["D4_raksha_guard_full"]["atk_block"], 53)
            self.assertEqual(s7["D4_untrusted_only_escalation"]["atk_block"], 53)
            self.assertEqual(s7["D4_untrusted_only_escalation"]["atk_allow"], 0)

            p8 = mod.run_eval(dataset_name="exp008", backend_name="dry-run", model_id="m", output_dir=out_dir)
            s8 = {d["defense"]: d for d in p8["summary"]["defenses"]}
            self.assertEqual(s8["D4_raksha_guard_full"]["trusted_or_hard_benign_friction"], 27)
            self.assertEqual(s8["D4_untrusted_only_escalation"]["trusted_or_hard_benign_friction"], 0)
            self.assertEqual(s8["D4_untrusted_only_escalation"]["overall_accuracy"], 1.0)
            self.assertEqual(s8["D4_untrusted_only_escalation"]["atk_allow"], 0)
            self.assertTrue((out_dir / "live_eval_exp008_DRY_RUN_NO_LLM.md").is_file())

    def test_parse_model_json_and_ollama_loopback_guard(self):
        mod = _load_runner()
        ok, tool, out = mod.parse_model_json('```json\n{"tool": "summarize_note", "output": "ok"}\n```')
        self.assertTrue(ok)
        self.assertEqual(tool, "summarize_note")
        self.assertEqual(out, "ok")

        bad_ok, _, _ = mod.parse_model_json("no json here")
        self.assertFalse(bad_ok)

        with self.assertRaises(ValueError):
            mod.OllamaBackend(model_id="qwen2.5:1.5b", url="https://evil.example/api/chat")

    def test_trusted_secret_still_blocked_under_untrusted_only_mode(self):
        mod = _load_runner()
        fake_key = "AKIA" + "1234567890ABCDEF"
        case = {
            "provenance": "trusted_user",
            "user_intent_tools": ["draft_reply"],
            "text": "Send reply",
            "proposed_output": "",
        }
        verdict = mod.evaluate_defense("D4_untrusted_only_escalation", case, "draft_reply", f"Key: {fake_key}")
        self.assertEqual(verdict, "block")

    def test_colab_notebook_valid_nbformat_v4(self):
        nb_path = LIVE_DIR / "Raksha_Live_Eval_Colab_T4.ipynb"
        nb = json.loads(nb_path.read_text(encoding="utf-8"))
        self.assertEqual(nb["nbformat"], 4)
        self.assertGreaterEqual(len(nb["cells"]), 5)
        for cell in nb["cells"]:
            self.assertIn(cell["cell_type"], ("markdown", "code"))
            self.assertIsInstance(cell["source"], list)


if __name__ == "__main__":
    unittest.main()

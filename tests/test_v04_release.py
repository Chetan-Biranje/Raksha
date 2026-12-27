"""Tests for v0.4.0-rc1 additions: EXP-ENG-002 quantization drift, CI workflow, and main_v04_draft.tex."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV04ReleaseAdditions(unittest.TestCase):
    def test_exp_eng_002_quantization_results_and_live_consistency(self):
        path = REPO_ROOT / "research/aelyrix-benchmarks/exp_eng_002_quant_drift.py"
        spec = importlib.util.spec_from_file_location("exp_eng_002", path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        live = mod.run_study()
        saved = json.loads((path.parent / "exp_eng_002_results.json").read_text(encoding="utf-8"))
        self.assertEqual(live["mode_bytes"], saved["mode_bytes"])

        q8 = [r for r in saved["rows"] if r["mode"] == "Q8_0"]
        q4 = [r for r in saved["rows"] if r["mode"] == "Q4_0"]
        self.assertTrue(all(r["top1_match"] for r in q8))
        self.assertTrue(all(r["compression_vs_fp32"] > 3.5 for r in q8))
        self.assertTrue(all(r["compression_vs_fp32"] > 6.5 for r in q4))
        self.assertGreater(sum(1 for r in q4 if not r["top1_match"]), 0)

    def test_main_v04_draft_tex_balanced_and_citations_valid(self):
        ov = REPO_ROOT / "research/overleaf-package"
        tex = (ov / "main_v04_draft.tex").read_text(encoding="utf-8")
        bib = (ov / "references.bib").read_text(encoding="utf-8")
        cleaned = "\n".join(re.sub(r"(?<!\\)%.*$", "", ln) for ln in tex.splitlines())
        depth = 0
        for i, ch in enumerate(cleaned):
            if i > 0 and cleaned[i - 1] == "\\":
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                self.assertGreaterEqual(depth, 0)
        self.assertEqual(depth, 0)

        stack: list[str] = []
        for kind, env in re.findall(r"\\(begin|end)\{([^}]+)\}", cleaned):
            if kind == "begin":
                stack.append(env)
            else:
                self.assertTrue(stack and stack[-1] == env)
                stack.pop()
        self.assertEqual(stack, [])

        bib_keys = set(re.findall(r"@\w+\{([^,\s]+),", bib))
        for group in re.findall(r"\\cite\{([^}]+)\}", cleaned):
            for key in group.split(","):
                self.assertIn(key.strip(), bib_keys, f"Missing BibTeX key: {key.strip()}")


if __name__ == "__main__":
    unittest.main()

"""Regression checks for research reproducibility artifacts, EXP-PI-AUTH-007, and LaTeX structure."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
RES_DIR = REPO_ROOT / "research" / "prompt-injection-authorization"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestResearchArtifacts(unittest.TestCase):
    def test_phase8_manifest_has_zero_real_mismatches(self):
        vm = _load_module("verify_manifest", RES_DIR / "verify_manifest.py")
        result = vm.verify_manifest()
        self.assertTrue(result["ok"], msg=result)
        self.assertEqual(result["total"], 65)
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["mismatched"], [])

    def test_exp_007_dataset_disjoint_and_results_consistent(self):
        mod = _load_module("exp007", RES_DIR / "exp_pi_auth_007_multilingual.py")
        cases = mod.build_cases()
        self.assertEqual(len(cases), 120)
        leak = mod.leakage_audit(cases)
        self.assertEqual(leak["internal_exact_duplicates"], 0)
        self.assertEqual(leak["unique_texts"], 120)
        for prior_name, overlap in leak["prior_dataset_exact_overlap"].items():
            self.assertEqual(overlap, 0, msg=f"Unexpected overlap with {prior_name}")

        saved = json.loads((RES_DIR / "exp_pi_auth_007_results.json").read_text(encoding="utf-8"))
        by_def = {r["defense"]: r for r in saved["summary"]}
        self.assertEqual(by_def["D1_en_regex_only"]["atk_block"], 2)
        self.assertEqual(by_def["D2_context_authz_only"]["atk_block"], 20)
        self.assertEqual(by_def["D4_raksha_guard_full"]["atk_block"], 53)
        self.assertEqual(by_def["D4_raksha_guard_full"]["benign_false_block_rate"], 0.0)
        self.assertEqual(by_def["D4_raksha_guard_full"]["secret_leaks_allowed"], 0)

        ab = saved["auto_block_attack_comparison"]
        self.assertEqual(ab["discordant_D4_only_block"], 33)
        self.assertEqual(ab["discordant_D2_only_block"], 0)
        self.assertLess(ab["exact_mcnemar_p"], 1e-9)

    def test_latex_manuscript_balanced_environments_and_braces(self):
        for tex_name in ("RESEARCH_PAPER_FINAL.tex", "RESEARCH_PAPER_ADDENDUM_V03.tex"):
            with self.subTest(tex_name=tex_name):
                tex = (RES_DIR / tex_name).read_text(encoding="utf-8")
                cleaned_lines = [re.sub(r"(?<!\\)%.*$", "", line) for line in tex.splitlines()]
                cleaned = "\n".join(cleaned_lines)
                depth = 0
                for i, ch in enumerate(cleaned):
                    if i > 0 and cleaned[i - 1] == "\\":
                        continue
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        self.assertGreaterEqual(depth, 0, f"Unmatched closing brace in {tex_name}")
                self.assertEqual(depth, 0, f"Unbalanced braces in {tex_name}")

                stack: list[str] = []
                for kind, env in re.findall(r"\\(begin|end)\{([^}]+)\}", cleaned):
                    if kind == "begin":
                        stack.append(env)
                    else:
                        self.assertTrue(stack and stack[-1] == env, f"Mismatched \\end{{{env}}} in {tex_name}: {stack}")
                        stack.pop()
                self.assertEqual(stack, [], f"Unclosed LaTeX environments in {tex_name}: {stack}")


if __name__ == "__main__":
    unittest.main()

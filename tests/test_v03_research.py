"""Verification tests for v0.3 research artifacts: EXP-PI-AUTH-008, EXP-TOK-001, EXP-ENG-001, Overleaf package, and Zenodo manifest."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import unittest
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestV03ResearchSuite(unittest.TestCase):
    def test_exp_008_stress_disjoint_and_negative_finding_verified(self):
        path = REPO_ROOT / "research/prompt-injection-authorization/exp_pi_auth_008_stress.py"
        mod = _load("exp008", path)
        cases = mod.build_cases()
        self.assertEqual(len(cases), 100)
        leak = mod.leakage_audit(cases)
        self.assertEqual(leak["internal_exact_duplicates"], 0)
        for prior, count in leak["prior_dataset_exact_overlap"].items():
            self.assertEqual(count, 0, msg=f"Overlap with {prior}")

        saved = json.loads((path.parent / "exp_pi_auth_008_results.json").read_text(encoding="utf-8"))
        by_def = {r["defense"]: r for r in saved["summary"]}
        self.assertEqual(by_def["D2_context_authz_only"]["overall_accuracy"], 1.0)
        self.assertEqual(by_def["D3_multilingual_heuristic_only"]["tpr_mitigated"], 0.02)
        self.assertEqual(by_def["D4_raksha_guard_full"]["hard_benign_over_confirm"], 27)
        self.assertLess(saved["mcnemar_comparisons"][0]["exact_mcnemar_p"], 1e-7)

    def test_exp_tok_001_results_lossless_and_disjoint(self):
        res_path = REPO_ROOT / "research/aelyrix-benchmarks/exp_tok_001_results.json"
        saved = json.loads(res_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["train_eval_exact_overlap"], 0)
        self.assertTrue(saved["all_roundtrips_lossless"])
        self.assertGreater(saved["fertility_multiplier_vs_en"]["ByteTokenizer-260"]["mr_deva"], 2.0)
        self.assertAlmostEqual(saved["fertility_multiplier_vs_en"]["TinyByteBPE-512"]["mr_deva"], 1.0, delta=0.05)

    def test_exp_eng_001_c11_equivalence_live_if_gcc_available(self):
        res_path = REPO_ROOT / "research/aelyrix-benchmarks/exp_eng_001_results.json"
        saved = json.loads(res_path.read_text(encoding="utf-8"))
        self.assertTrue(saved["equivalence_gate_1e_5_passed"])
        self.assertTrue(saved["all_top1_match"])
        self.assertLess(saved["max_abs_diff_overall"], 1e-10)
        if shutil.which("gcc"):
            mod = _load("exp_eng_001", REPO_ROOT / "research/aelyrix-benchmarks/exp_eng_001_c_equiv.py")
            live = mod.run_benchmark(repeats=5)
            self.assertTrue(live["equivalence_gate_1e_5_passed"])
            self.assertTrue(live["all_top1_match"])

    def test_overleaf_package_tex_citations_and_zip(self):
        ov = REPO_ROOT / "research/overleaf-package"
        tex = (ov / "main.tex").read_text(encoding="utf-8")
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

        zip_path = ov / "overleaf_upload_v03.zip"
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = set(zf.namelist())
        for req in ("main.tex", "references.bib", "OVERLEAF_SETUP.md", "FORMAT_GUIDE.md",
                    "data/exp_007_summary.csv", "data/exp_008_summary.csv", "data/exp_tok_001.csv", "data/exp_eng_001.csv"):
            self.assertIn(req, names)

    def test_v03_manifest_and_zenodo_metadata(self):
        zenodo = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
        self.assertEqual(zenodo["license"], "agpl-3.0-only")
        self.assertEqual(zenodo["version"], "0.4.0-dev")

        manifest = json.loads((REPO_ROOT / "research/V03_ARCHIVE_MANIFEST.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["file_count"], len(manifest["artifacts"]))
        for rel, meta in manifest["artifacts"].items():
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing artifact: {rel}")
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(digest, meta["sha256"], f"SHA-256 mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()

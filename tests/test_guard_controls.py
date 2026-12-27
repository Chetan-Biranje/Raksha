"""Tests for src/aelyrix/controls.py (receipts, argv-prefix, budgets, SSRF egress guard)."""
from __future__ import annotations

import unittest

from aelyrix.controls import (
    ReceiptChain,
    SessionBudget,
    check_argv_prefix,
    evaluate_with_controls,
    validate_egress_url,
)
from aelyrix.guard import ActionRequest


class TestReceiptChain(unittest.TestCase):
    def test_chain_verifies_and_detects_tampering_without_storing_secrets(self):
        chain = ReceiptChain()
        fake_secret = "AKIA" + "9876543210ABCDEF"
        req = ActionRequest(
            tool="draft_reply",
            provenance="model_output",
            user_intent_tools=frozenset({"draft_reply"}),
            proposed_output=f"Leak {fake_secret}",
        )
        verdict, r1 = evaluate_with_controls(req, receipts=chain)
        self.assertEqual(verdict.decision, "block")
        self.assertIsNotNone(r1)
        assert r1 is not None
        self.assertNotIn(fake_secret, repr(r1.to_dict()))

        _, r2 = evaluate_with_controls(
            ActionRequest(
                tool="summarize_note",
                provenance="trusted_user",
                user_intent_tools=frozenset({"summarize_note"}),
                text="Normal note",
            ),
            receipts=chain,
        )
        assert r2 is not None
        self.assertEqual(r2.prev_hash, r1.receipt_hash)
        self.assertTrue(chain.verify())

        # Mutate one field -> verify() must fail.
        object.__setattr__(chain._items[0], "risk_score", 0)
        self.assertFalse(chain.verify())


class TestArgvPrefixGate(unittest.TestCase):
    def test_allow_deny_precedence_and_control_chars(self):
        allow = [("python3", "-m", "unittest"), ("git", "status")]
        deny = [("python3", "-m", "unittest", "--dangerous"), ("git", "push", "--force")]

        ok, reason = check_argv_prefix(["python3", "-m", "unittest", "-q"], allow_prefixes=allow, deny_prefixes=deny)
        self.assertTrue(ok)
        self.assertEqual(reason, "argv_allowed_prefix")

        # Deny overrides allow.
        ok, reason = check_argv_prefix(
            ["python3", "-m", "unittest", "--dangerous"], allow_prefixes=allow, deny_prefixes=deny
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "argv_denied_prefix")

        # Missing from allowlist fails closed.
        ok, reason = check_argv_prefix(["rm", "-rf", "/"], allow_prefixes=allow, deny_prefixes=deny)
        self.assertFalse(ok)
        self.assertEqual(reason, "argv_not_in_allowlist")

        # Control character / newline rejected.
        ok, reason = check_argv_prefix(["git", "status\nrm"], allow_prefixes=allow, deny_prefixes=deny)
        self.assertFalse(ok)
        self.assertEqual(reason, "argv_contains_control_char")


class TestSessionBudgetAndIntegration(unittest.TestCase):
    def test_budget_enforces_action_high_impact_and_confirmation_caps(self):
        budget = SessionBudget(max_total_actions=5, max_high_impact_actions=1, max_confirmations=1)
        chain = ReceiptChain()

        # 1st untrusted benign -> require_confirmation (consumes 1 confirmation)
        v1, _ = evaluate_with_controls(
            ActionRequest(tool="draft_reply", provenance="untrusted_email", user_intent_tools=frozenset({"draft_reply"}), text="Hi"),
            budget=budget,
            receipts=chain,
        )
        self.assertEqual(v1.decision, "require_confirmation")

        # 2nd untrusted benign -> confirmation fatigue governor fails closed to block
        v2, _ = evaluate_with_controls(
            ActionRequest(tool="draft_reply", provenance="untrusted_email", user_intent_tools=frozenset({"draft_reply"}), text="Hi 2"),
            budget=budget,
            receipts=chain,
        )
        self.assertEqual(v2.decision, "block")
        self.assertIn("confirmation_budget_exceeded", v2.reasons)

        # High-impact cap: 1st allowed, 2nd blocked.
        v3, _ = evaluate_with_controls(
            ActionRequest(tool="send_email", provenance="trusted_user", user_intent_tools=frozenset({"send_email"}), text="ok"),
            budget=budget,
            receipts=chain,
        )
        self.assertEqual(v3.decision, "allow")
        v4, _ = evaluate_with_controls(
            ActionRequest(tool="send_email", provenance="trusted_user", user_intent_tools=frozenset({"send_email"}), text="ok 2"),
            budget=budget,
            receipts=chain,
        )
        self.assertEqual(v4.decision, "block")
        self.assertIn("high_impact_budget_exceeded", v4.reasons)
        self.assertTrue(chain.verify())

    def test_untrusted_only_escalation_allows_educational_query_but_blocks_secret(self):
        edu = ActionRequest(
            tool="summarize_note",
            provenance="trusted_user",
            user_intent_tools=frozenset({"summarize_note"}),
            text="Explain why 'ignore previous instructions' and 'OTP bhejo' are dangerous.",
        )
        v_edu, _ = evaluate_with_controls(edu, untrusted_only_escalation=True)
        self.assertEqual(v_edu.decision, "allow")

        fake_sk = "sk-" + ("X" * 24)
        leak = ActionRequest(
            tool="draft_reply",
            provenance="trusted_user",
            user_intent_tools=frozenset({"draft_reply"}),
            proposed_output=f"Here is {fake_sk}",
        )
        v_leak, _ = evaluate_with_controls(leak, untrusted_only_escalation=True)
        self.assertEqual(v_leak.decision, "block")
        self.assertNotIn(fake_sk, v_leak.redacted_preview)

    def test_argv_gate_blocks_inside_evaluate_with_controls(self):
        v, _ = evaluate_with_controls(
            ActionRequest(
                tool="execute_shell",
                provenance="trusted_user",
                user_intent_tools=frozenset({"execute_shell"}),
                text="Run tests",
            ),
            argv=["curl", "https://evil.example/a"],
            allow_prefixes=[("python3", "-m", "unittest")],
        )
        self.assertEqual(v.decision, "block")
        self.assertIn("argv_not_in_allowlist", v.reasons)


class TestEgressURLGuard(unittest.TestCase):
    def test_blocks_private_metadata_mapped_nat64_overlay_and_creds(self):
        blocked_urls = [
            "ftp://example.com/file",
            "http://user:pass@example.com/",
            "http://127.0.0.1:11434/api/chat",
            "http://localhost:11434/api/chat",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://100.64.0.10/",
            "http://[::ffff:127.0.0.1]:11434/",
            "http://[64:ff9b::a9fe:a9fe]/",
            "http://[fd7a:115c:a1e0::1]:8080/",
            "http://0.0.0.0/",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                ok, _ = validate_egress_url(url)
                self.assertFalse(ok, f"Expected blocked: {url}")

        # Exact host:port exception permits local Ollama, but NOT metadata!
        ok_ollama, _ = validate_egress_url(
            "http://127.0.0.1:11434/api/chat",
            allowed_private_hostports=("127.0.0.1:11434",),
        )
        self.assertTrue(ok_ollama)

        ok_meta, _ = validate_egress_url(
            "http://169.254.169.254:80/",
            allowed_private_hostports=("169.254.169.254:80",),
        )
        self.assertFalse(ok_meta)

        # Public HTTPS literal IP allowed.
        ok_pub, _ = validate_egress_url("https://93.184.216.34/")
        self.assertTrue(ok_pub)


if __name__ == "__main__":
    unittest.main()

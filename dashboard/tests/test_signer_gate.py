"""Unit tests for the dashboard's demo signer gate."""

import sys
import unittest
from pathlib import Path

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DASHBOARD_DIR))

from signer_gate import evaluate_signer_gate  # noqa: E402


class SignerGateTest(unittest.TestCase):
    def test_block_always_refuses(self):
        outcome = evaluate_signer_gate(
            {
                "decision": "block",
                "risk_score": 100,
                "blocked": True,
                "reasons": ["Simulation failed"],
            },
            reviewed_warning=True,
        )
        self.assertFalse(outcome.allowed)
        self.assertEqual(outcome.decision, "block")
        self.assertEqual(outcome.reason, "Simulation failed")

    def test_blocked_flag_refuses_even_without_block_decision(self):
        outcome = evaluate_signer_gate(
            {"decision": "warn", "blocked": True, "reasons": []}
        )
        self.assertFalse(outcome.allowed)
        self.assertEqual(outcome.decision, "block")

    def test_warn_requires_acknowledgement(self):
        body = {"decision": "warn", "blocked": False, "reasons": ["Review delegation"]}
        first = evaluate_signer_gate(body)
        self.assertFalse(first.allowed)
        self.assertEqual(first.decision, "warn")

        second = evaluate_signer_gate(body, reviewed_warning=True)
        self.assertTrue(second.allowed)
        self.assertEqual(second.decision, "warn")

    def test_allow_signs(self):
        outcome = evaluate_signer_gate(
            {"decision": "allow", "blocked": False, "reasons": []}
        )
        self.assertTrue(outcome.allowed)
        self.assertEqual(outcome.decision, "allow")

    def test_missing_or_unknown_decision_refuses(self):
        self.assertFalse(evaluate_signer_gate(None).allowed)
        self.assertFalse(evaluate_signer_gate({}).allowed)
        outcome = evaluate_signer_gate({"decision": "mystery"})
        self.assertFalse(outcome.allowed)
        self.assertEqual(outcome.decision, "unknown")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the dashboard's pure report payload builder."""

import sys
import unittest
from pathlib import Path

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DASHBOARD_DIR))

from report_payload import (  # noqa: E402
    DEFAULT_EVIDENCE_SOURCE,
    REPORTER_ID_PLACEHOLDER,
    build_report_payload,
    new_report_id,
    parse_supporting_data,
)


class ReportPayloadTest(unittest.TestCase):
    def test_builds_api_compatible_report(self):
        payload = build_report_payload(
            report_id=" rep-ui-123 ",
            subject=" FakeWallet111 ",
            threat_type=" wallet_drainer ",
            severity=90,
            confidence=0.95,
            evidence_type=" manual_observation ",
            description=" Saw a drainer link ",
            timestamp=1_700_000_000,
        )

        self.assertEqual(payload["id"], "rep-ui-123")
        self.assertEqual(payload["chain"], "solana")
        self.assertEqual(payload["subject"], "FakeWallet111")
        self.assertEqual(payload["threat_type"], "wallet_drainer")
        self.assertEqual(payload["severity"], 90)
        self.assertEqual(payload["confidence"], 0.95)
        self.assertIsNone(payload["signature"])
        self.assertEqual(payload["reporter_id"], REPORTER_ID_PLACEHOLDER)
        self.assertEqual(payload["timestamp"], 1_700_000_000)

        evidence = payload["evidence"]
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["evidence_type"], "manual_observation")
        self.assertEqual(evidence[0]["description"], "Saw a drainer link")
        self.assertEqual(evidence[0]["subject"], "FakeWallet111")
        self.assertEqual(evidence[0]["observed_at"], 1_700_000_000)
        self.assertEqual(evidence[0]["source"], DEFAULT_EVIDENCE_SOURCE)
        self.assertIsNone(evidence[0]["supporting_data"])

    def test_evidence_subject_and_source_defaults(self):
        payload = build_report_payload(
            report_id="rep-ui-1",
            subject="Subject111",
            threat_type="phishing",
            severity=50,
            confidence=0.5,
            evidence_type="reported_by_user",
            description="Matched a known phishing pattern.",
            evidence_subject="  ",
            evidence_source="  ",
            supporting_data={"url": "https://example.com"},
            timestamp=10,
        )

        evidence = payload["evidence"][0]
        self.assertEqual(evidence["subject"], "Subject111")
        self.assertEqual(evidence["source"], DEFAULT_EVIDENCE_SOURCE)
        self.assertEqual(evidence["supporting_data"], {"url": "https://example.com"})

    def test_new_report_id_is_deterministic(self):
        self.assertEqual(new_report_id(1_700_000_000), "rep-ui-1700000000")

    def test_parse_supporting_data(self):
        self.assertEqual(parse_supporting_data("")[0], None)
        self.assertEqual(parse_supporting_data("   ")[1], None)

        value, error = parse_supporting_data('{"score": 7}')
        self.assertIsNone(error)
        self.assertEqual(value, {"score": 7})

        value, error = parse_supporting_data("[1, 2, 3]")
        self.assertIsNone(error)
        self.assertEqual(value, [1, 2, 3])

        _, error = parse_supporting_data("42")
        self.assertIn("object or array", error)

        _, error = parse_supporting_data("{bad json}")
        self.assertIn("valid JSON", error)


if __name__ == "__main__":
    unittest.main()

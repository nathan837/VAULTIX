"""AppTest coverage for the dashboard's report submission form."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DASHBOARD_DIR))

import api_client  # noqa: E402

try:
    from streamlit.testing.v1 import AppTest
except ImportError:  # pragma: no cover - exercised only without Streamlit installed
    AppTest = None


@unittest.skipIf(AppTest is None, "Streamlit is not installed")
class SubmitReportFormTest(unittest.TestCase):
    def new_app(self):
        return AppTest.from_file(
            str(DASHBOARD_DIR / "app.py"), default_timeout=10
        ).run()

    def test_form_posts_structured_payload(self):
        captured = {}

        def fake_post_json(url, *, headers, payload, timeout=15.0):
            captured["url"] = url
            captured["headers"] = headers
            captured["payload"] = payload
            captured["timeout"] = timeout
            return api_client.ApiResult(
                ok=True,
                status_code=200,
                body={
                    "report_id": "rep-ui-test",
                    "outcome": "stored",
                    "peers_notified": 0,
                },
                text="",
            )

        with patch.object(api_client, "post_json", side_effect=fake_post_json):
            at = self.new_app()
            at.text_input(key="submit_subject").set_value("FakeWallet111111")
            at.text_area(key="submit_evidence_description").set_value(
                "Observed a drainer link in a test message."
            )
            at.slider(key="submit_severity").set_value(95)
            at.text_area(key="submit_supporting_data").set_value('{"host": "example.com"}')
            at.form_submit_button(key="submit_report_button").click().run()

        self.assertFalse(at.exception)
        self.assertEqual(
            captured["url"], "http://127.0.0.1:8080/api/v1/reports"
        )
        self.assertEqual(captured["headers"]["Content-Type"], "application/json")

        payload = captured["payload"]
        self.assertEqual(payload["subject"], "FakeWallet111111")
        self.assertEqual(payload["severity"], 95)
        self.assertEqual(payload["reporter_id"], "dashboard-local")
        self.assertIsNone(payload["signature"])

        evidence = payload["evidence"][0]
        self.assertEqual(evidence["subject"], "FakeWallet111111")
        self.assertEqual(evidence["source"], "vaultix-dashboard")
        self.assertEqual(evidence["supporting_data"], {"host": "example.com"})
        self.assertTrue(at.success)

    def test_blank_subject_does_not_call_api(self):
        with patch.object(api_client, "post_json") as mock_post:
            at = self.new_app()
            at.text_area(key="submit_evidence_description").set_value(
                "This would be evidence if the subject were filled in."
            )
            at.form_submit_button(key="submit_report_button").click().run()

        mock_post.assert_not_called()
        self.assertFalse(at.exception)
        self.assertTrue(at.error)


if __name__ == "__main__":
    unittest.main()

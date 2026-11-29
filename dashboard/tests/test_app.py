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


@unittest.skipIf(AppTest is None, "Streamlit is not installed")
class NodeSwitcherTest(unittest.TestCase):
    def new_app(self):
        return AppTest.from_file(
            str(DASHBOARD_DIR / "app.py"), default_timeout=10
        ).run()

    def test_add_profile_and_confirm_against_selected_node(self):
        ack = api_client.ApiResult(
            ok=True,
            status_code=200,
            body={
                "report_id": "rep-switch-test",
                "observer_node_id": "ed25519:test",
                "kind": "confirm",
                "status": "pending",
                "replaced_previous": False,
            },
            text="",
        )

        with patch.object(api_client, "post_json", return_value=ack) as mock_post:
            at = self.new_app()
            at.text_input(key="new_node_name").set_value("Node B")
            at.text_input(key="new_node_url").set_value("http://127.0.0.1:8081/")
            at.text_input(key="new_node_api_key").set_value("test-only-key")
            at.form_submit_button(key="add_node_button").click().run()

            self.assertIn("Node B", at.session_state["node_profiles"])
            self.assertEqual(
                at.session_state["node_profiles"]["Node B"]["api_url"],
                "http://127.0.0.1:8081",
            )

            at.selectbox(key="active_node_profile").select("Node B").run()
            self.assertEqual(at.session_state["active_node_profile"], "Node B")

            at.text_input(key="observe_report_id").set_value("rep-switch-test")
            at.text_area(key="observe_evidence_text").set_value("independent recheck")
            at.button(key="confirm_report_button").click().run()

        self.assertFalse(at.exception)
        self.assertTrue(at.success)
        self.assertEqual(
            mock_post.call_args.args[0],
            "http://127.0.0.1:8081/api/v1/reports/rep-switch-test/confirm",
        )
        self.assertEqual(
            mock_post.call_args.kwargs["payload"],
            {"evidence": ["independent recheck"]},
        )
        self.assertEqual(
            mock_post.call_args.kwargs["headers"]["x-api-key"],
            "test-only-key",
        )


@unittest.skipIf(AppTest is None, "Streamlit is not installed")
class SimulationDecisionTest(unittest.TestCase):
    def new_app(self):
        return AppTest.from_file(
            str(DASHBOARD_DIR / "app.py"), default_timeout=10
        ).run()

    def result(self, decision, risk_score, reasons):
        return api_client.ApiResult(
            ok=True,
            status_code=200,
            body={
                "simulation": {"err": None, "logs": [], "unitsConsumed": 300},
                "warnings": reasons,
                "decision": decision,
                "risk_score": risk_score,
                "blocked": decision == "block",
                "reasons": reasons,
            },
            text="",
        )

    def test_block_decision_warns_not_to_sign(self):
        with patch.object(
            api_client,
            "post_json",
            return_value=self.result("block", 100, ["Simulation failed"]),
        ) as mock_post:
            at = self.new_app()
            at.text_area(key="simulate_raw_tx").set_value("AQAAAAAAAA==")
            at.button(key="simulate_transaction_button").click().run()

        self.assertFalse(at.exception)
        self.assertEqual(
            mock_post.call_args.args[0],
            "http://127.0.0.1:8080/api/v1/assess/simulate",
        )
        self.assertEqual(
            mock_post.call_args.kwargs["payload"],
            {"encoded_transaction": "AQAAAAAAAA=="},
        )
        self.assertTrue(at.error)

    def test_allow_decision_reports_no_high_risk_signals(self):
        with patch.object(
            api_client, "post_json", return_value=self.result("allow", 0, [])
        ):
            at = self.new_app()
            at.text_area(key="simulate_raw_tx").set_value("AQAAAAAAAA==")
            at.button(key="simulate_transaction_button").click().run()

        self.assertFalse(at.exception)
        self.assertTrue(at.success)

    def test_demo_signer_gate_refuses_block(self):
        with patch.object(
            api_client,
            "post_json",
            return_value=self.result("block", 100, ["Simulation failed"]),
        ):
            at = self.new_app()
            at.text_area(key="simulate_raw_tx").set_value("AQAAAAAAAA==")
            at.button(key="simulate_transaction_button").click().run()
            self.assertEqual(at.session_state["simulation_result"]["decision"], "block")
            at.button(key="demo_sign_button").click().run()

        self.assertFalse(at.exception)
        self.assertIs(at.session_state["demo_signing_allowed"], False)
        self.assertIn("refused", at.session_state["demo_signing_message"])

    def test_demo_signer_gate_allows_clean_simulation(self):
        with patch.object(
            api_client, "post_json", return_value=self.result("allow", 0, [])
        ):
            at = self.new_app()
            at.text_area(key="simulate_raw_tx").set_value("AQAAAAAAAA==")
            at.button(key="simulate_transaction_button").click().run()
            at.button(key="demo_sign_button").click().run()

        self.assertFalse(at.exception)
        self.assertIs(at.session_state["demo_signing_allowed"], True)
        self.assertIn("approved", at.session_state["demo_signing_message"])


if __name__ == "__main__":
    unittest.main()

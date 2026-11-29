"""Unit tests for the Vaultix transaction gateway policy."""

import sys
import unittest
from pathlib import Path

GATEWAY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GATEWAY_DIR.parent))

from gateway.service import (  # noqa: E402
    GatewayConfig,
    HttpResult,
    _base_url,
    evaluate_vaultix_body,
    extract_transaction,
    handle_payload,
    is_authorized,
)


class GatewayPolicyTest(unittest.TestCase):
    def config(self, *, fail_open: bool = False) -> GatewayConfig:
        return GatewayConfig(
            vaultix_api_url="http://vaultix.test",
            solana_rpc_url="http://solana.test",
            timeout=5.0,
            fail_open=fail_open,
        )

    def decision(self, body, *, ok: bool = True):
        def client(transaction: str, config: GatewayConfig) -> HttpResult:
            self.assertTrue(transaction)
            self.assertTrue(config.vaultix_api_url)
            return HttpResult(ok=ok, body=body, text="")

        return client

    def failing_decision(self):
        def client(transaction: str, config: GatewayConfig) -> HttpResult:
            return HttpResult(ok=False, body=None, text="vaultix unavailable")

        return client

    def setUp(self):
        self.forwarded = []

    def rpc(self, payload, config):
        self.forwarded.append(payload)
        return {"jsonrpc": "2.0", "id": payload.get("id"), "result": "sig-test"}

    def payload(self):
        return {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "sendTransaction",
            "params": ["AQAAAAAAAA==", {"encoding": "base64"}],
        }

    def test_block_refuses_broadcast(self):
        outcome = handle_payload(
            self.payload(),
            self.config(),
            decision_client=self.decision(
                {"decision": "block", "blocked": True, "reasons": ["Simulation failed"]}
            ),
            rpc_client=self.rpc,
        )

        self.assertFalse(outcome.forwarded)
        self.assertEqual(outcome.decision, "block")
        self.assertEqual(outcome.response["error"]["code"], -32000)
        self.assertIn("Blocked by Vaultix", outcome.response["error"]["message"])
        self.assertEqual(self.forwarded, [])

    def test_allow_forwards_original_request(self):
        request = self.payload()
        outcome = handle_payload(
            request,
            self.config(),
            decision_client=self.decision(
                {"decision": "allow", "blocked": False, "reasons": []}
            ),
            rpc_client=self.rpc,
        )

        self.assertTrue(outcome.forwarded)
        self.assertEqual(outcome.decision, "allow")
        self.assertEqual(outcome.response["result"], "sig-test")
        self.assertEqual(self.forwarded, [request])

    def test_warn_is_forwarded(self):
        outcome = handle_payload(
            self.payload(),
            self.config(),
            decision_client=self.decision(
                {"decision": "warn", "blocked": False, "reasons": ["Review delegation"]}
            ),
            rpc_client=self.rpc,
        )

        self.assertTrue(outcome.forwarded)
        self.assertEqual(outcome.decision, "warn")
        self.assertEqual(len(self.forwarded), 1)

    def test_missing_decision_fails_closed_by_default(self):
        outcome = handle_payload(
            self.payload(),
            self.config(),
            decision_client=self.failing_decision(),
            rpc_client=self.rpc,
        )

        self.assertFalse(outcome.forwarded)
        self.assertEqual(outcome.response["error"]["code"], -32000)
        self.assertEqual(self.forwarded, [])

    def test_missing_decision_can_fail_open(self):
        outcome = handle_payload(
            self.payload(),
            self.config(fail_open=True),
            decision_client=self.failing_decision(),
            rpc_client=self.rpc,
        )

        self.assertTrue(outcome.forwarded)
        self.assertEqual(len(self.forwarded), 1)

    def test_unknown_decision_fails_closed(self):
        outcome = handle_payload(
            self.payload(),
            self.config(),
            decision_client=self.decision({"decision": "mystery", "blocked": False}),
            rpc_client=self.rpc,
        )

        self.assertFalse(outcome.forwarded)
        self.assertEqual(outcome.decision, "unknown")
        self.assertEqual(self.forwarded, [])

    def test_unsupported_method_is_refused(self):
        payload = self.payload()
        payload["method"] = "getTransaction"
        outcome = handle_payload(
            payload, self.config(), decision_client=self.decision({}), rpc_client=self.rpc
        )

        self.assertFalse(outcome.forwarded)
        self.assertEqual(outcome.response["error"]["code"], -32601)

    def test_base_url_accepts_render_private_hostport(self):
        self.assertEqual(_base_url("vaultix-api:10000"), "http://vaultix-api:10000")
        self.assertEqual(_base_url(" https://x/ "), "https://x")

    def test_inbound_api_key_is_optional_then_enforced(self):
        open_config = GatewayConfig(
            vaultix_api_url="http://vaultix.test", solana_rpc_url="http://solana.test"
        )
        self.assertTrue(is_authorized({}, open_config))

        secured = GatewayConfig(
            vaultix_api_url="http://vaultix.test",
            solana_rpc_url="http://solana.test",
            inbound_key="secret",
        )
        self.assertFalse(is_authorized({}, secured))
        self.assertFalse(is_authorized({"x-api-key": "wrong"}, secured))
        self.assertTrue(is_authorized({"X-API-Key": "secret"}, secured))

    def test_extract_transaction_and_evaluate_body(self):
        self.assertEqual(extract_transaction(["abc"]), "abc")
        self.assertIsNone(extract_transaction([]))
        self.assertIsNone(extract_transaction([123]))
        self.assertEqual(evaluate_vaultix_body({"decision": "allow"})[2], True)
        self.assertEqual(evaluate_vaultix_body({"decision": "block"})[2], False)
        self.assertEqual(evaluate_vaultix_body(None)[0], "unknown")


if __name__ == "__main__":
    unittest.main()

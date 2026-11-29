"""HTTP server exposing the Vaultix transaction gateway as a JSON-RPC proxy."""

from __future__ import annotations

import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateway.service import (
    GatewayConfig,
    config_from_env,
    handle_payload,
    is_authorized,
    json_rpc_error,
)

logging.basicConfig(
    level=os.getenv("RUST_LOG", "info").upper(),
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("vaultix-gateway")

CONFIG: GatewayConfig = config_from_env()


class GatewayHandler(BaseHTTPRequestHandler):
    """Handles health checks and sendTransaction JSON-RPC requests."""

    def _send_json(self, status: int, body: dict) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        if self.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "vaultix-gateway",
                    "decision_api": CONFIG.vaultix_api_url,
                    "fail_open": CONFIG.fail_open,
                },
            )
            return
        self._send_json(404, {"status": "not_found"})

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        if not is_authorized(dict(self.headers.items()), CONFIG):
            self._send_json(
                401, json_rpc_error(None, -32000, "Invalid gateway API key")
            )
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, json_rpc_error(None, -32600, "Invalid Content-Length"))
            return

        if length <= 0 or length > 1_048_576:
            self._send_json(400, json_rpc_error(None, -32600, "Invalid request size"))
            return

        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, json_rpc_error(None, -32700, "Parse error"))
            return

        try:
            outcome = handle_payload(payload, CONFIG)
        except Exception as exc:  # noqa: BLE001 - keep the proxy alive on handler bugs
            logger.exception("gateway handler failed: %s", exc)
            self._send_json(500, json_rpc_error(None, -32603, "Internal error"))
            return

        logger.info(
            "decision=%s forwarded=%s reason=%s",
            outcome.decision,
            outcome.forwarded,
            outcome.reason,
        )
        self._send_json(200, outcome.response)


def main() -> None:
    """Starts the gateway HTTP server."""
    host = os.getenv("VAULTIX_GATEWAY_HOST", "0.0.0.0")
    try:
        port = int(os.getenv("VAULTIX_GATEWAY_PORT", "8082"))
    except ValueError:
        port = 8082

    server = ThreadingHTTPServer((host, port), GatewayHandler)
    logger.info(
        "Vaultix gateway listening on %s:%s (decision API: %s, fail_open=%s)",
        host,
        port,
        CONFIG.vaultix_api_url,
        CONFIG.fail_open,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

"""Gateway policy logic for gating Solana transaction broadcast.

The gateway never holds private keys. A wallet signs a transaction, sends only
its `sendTransaction` JSON-RPC request through the gateway, and the gateway
forwards it to Solana only when Vaultix allows it.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable

import requests

JsonObject = dict[str, Any]
DecisionClient = Callable[[str, "GatewayConfig"], "HttpResult"]
RpcClient = Callable[[JsonObject, "GatewayConfig"], JsonObject]


@dataclass(frozen=True)
class GatewayConfig:
    """Runtime configuration for the transaction gateway."""

    vaultix_api_url: str
    solana_rpc_url: str
    vaultix_api_key: str = ""
    inbound_key: str = ""
    timeout: float = 15.0
    fail_open: bool = False


@dataclass(frozen=True)
class HttpResult:
    """Normalized result from an HTTP call used by policy tests."""

    ok: bool
    body: JsonObject | None
    text: str = ""


@dataclass(frozen=True)
class GatewayOutcome:
    """Result of one gateway decision."""

    forwarded: bool
    response: JsonObject
    decision: str
    reason: str


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name, str(default)).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _base_url(value: str) -> str:
    clean = value.strip().rstrip("/")
    if clean and not clean.startswith(("http://", "https://")):
        return f"http://{clean}"
    return clean


def config_from_env() -> GatewayConfig:
    """Builds gateway configuration from environment variables."""
    try:
        timeout = float(os.getenv("VAULTIX_GATEWAY_TIMEOUT", "15"))
    except ValueError:
        timeout = 15.0

    return GatewayConfig(
        vaultix_api_url=_base_url(
            os.getenv("VAULTIX_GATEWAY_API_URL", "http://127.0.0.1:8080")
        ),
        solana_rpc_url=_base_url(
            os.getenv("SOLANA_RPC_URL", "https://api.devnet.solana.com")
        ),
        vaultix_api_key=os.getenv("VAULTIX_GATEWAY_API_KEY", "").strip(),
        inbound_key=os.getenv("VAULTIX_GATEWAY_INBOUND_KEY", "").strip(),
        timeout=timeout,
        fail_open=_env_bool("VAULTIX_GATEWAY_FAIL_OPEN", False),
    )


def is_authorized(headers: Mapping[str, str], config: GatewayConfig) -> bool:
    """Checks the optional inbound API key on public gateway deployments."""
    if not config.inbound_key:
        return True
    supplied = ""
    for name, value in headers.items():
        if name.lower() == "x-api-key":
            supplied = str(value).strip()
            break
    return supplied == config.inbound_key


def json_rpc_error(request_id: Any, code: int, message: str) -> JsonObject:
    """Builds a JSON-RPC 2.0 error response."""
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def extract_transaction(params: Any) -> str | None:
    """Extracts the Base64 transaction from a `sendTransaction` params array."""
    if not isinstance(params, list) or not params:
        return None
    candidate = params[0]
    if isinstance(candidate, str) and candidate.strip():
        return candidate.strip()
    return None


def evaluate_vaultix_body(body: Mapping[str, Any] | None) -> tuple[str, str, bool]:
    """Returns ``(decision, reason, allowed)`` for a Vaultix simulation body."""
    if not isinstance(body, Mapping):
        return (
            "unknown",
            "Vaultix returned a non-object response.",
            False,
        )

    decision = str(body.get("decision", "")).strip().lower() or "unknown"
    blocked = bool(body.get("blocked", False))
    reasons = body.get("reasons") or []
    reason = str(reasons[0]) if reasons else "No reason was supplied by Vaultix."

    if decision == "block" or blocked:
        return "block", reason, False
    if decision == "warn":
        return "warn", reason, True
    if decision == "allow":
        return "allow", reason, True
    return "unknown", "Vaultix returned an unrecognized decision.", False


def default_decision_client(transaction: str, config: GatewayConfig) -> HttpResult:
    """Calls Vaultix `/assess/simulate` for the signed transaction bytes."""
    headers = {"Content-Type": "application/json"}
    if config.vaultix_api_key:
        headers["x-api-key"] = config.vaultix_api_key

    try:
        response = requests.post(
            f"{config.vaultix_api_url}/api/v1/assess/simulate",
            headers=headers,
            json={"encoded_transaction": transaction},
            timeout=config.timeout,
        )
    except requests.RequestException as exc:
        return HttpResult(ok=False, body=None, text=str(exc))

    try:
        parsed = response.json()
    except ValueError:
        parsed = None

    body = parsed if isinstance(parsed, dict) else None
    return HttpResult(ok=response.ok, body=body, text=response.text)


def default_rpc_client(payload: JsonObject, config: GatewayConfig) -> JsonObject:
    """Forwards an allowed JSON-RPC request to the configured Solana RPC."""
    request_id = payload.get("id")
    try:
        response = requests.post(
            config.solana_rpc_url,
            headers={"Content-Type": "application/json"},
            json=payload,
            timeout=config.timeout,
        )
    except requests.RequestException as exc:
        return json_rpc_error(
            request_id, -32000, f"Solana RPC unavailable: {exc}"
        )

    try:
        parsed = response.json()
    except ValueError:
        return json_rpc_error(
            request_id, -32000, "Solana RPC returned a non-JSON response"
        )

    return parsed if isinstance(parsed, dict) else json_rpc_error(
        request_id, -32000, "Solana RPC returned an invalid response"
    )


def handle_payload(
    payload: Any,
    config: GatewayConfig,
    *,
    decision_client: DecisionClient = default_decision_client,
    rpc_client: RpcClient = default_rpc_client,
) -> GatewayOutcome:
    """Applies the Vaultix decision to a JSON-RPC request."""
    request_id = payload.get("id") if isinstance(payload, Mapping) else None

    if not isinstance(payload, Mapping) or payload.get("jsonrpc") != "2.0":
        return GatewayOutcome(
            forwarded=False,
            response=json_rpc_error(request_id, -32600, "Invalid JSON-RPC request"),
            decision="unknown",
            reason="Request was not JSON-RPC 2.0.",
        )

    if payload.get("method") != "sendTransaction":
        return GatewayOutcome(
            forwarded=False,
            response=json_rpc_error(
                request_id, -32601, "Only sendTransaction is allowed through the gateway"
            ),
            decision="unknown",
            reason="Unsupported method.",
        )

    transaction = extract_transaction(payload.get("params"))
    if transaction is None:
        return GatewayOutcome(
            forwarded=False,
            response=json_rpc_error(
                request_id, -32602, "sendTransaction params must contain Base64 data"
            ),
            decision="unknown",
            reason="Missing transaction data.",
        )

    decision_result = decision_client(transaction, config)
    if not decision_result.ok or decision_result.body is None:
        if config.fail_open:
            return GatewayOutcome(
                forwarded=True,
                response=rpc_client(dict(payload), config),
                decision="unknown",
                reason="Vaultix unavailable; fail-open allowed broadcast.",
            )
        return GatewayOutcome(
            forwarded=False,
            response=json_rpc_error(
                request_id,
                -32000,
                "Vaultix decision unavailable; broadcast refused.",
            ),
            decision="unknown",
            reason="Vaultix unavailable; fail-closed refused broadcast.",
        )

    decision, reason, allowed = evaluate_vaultix_body(decision_result.body)
    if not allowed:
        return GatewayOutcome(
            forwarded=False,
            response=json_rpc_error(
                request_id, -32000, f"Blocked by Vaultix: {reason}"
            ),
            decision=decision,
            reason=reason,
        )

    return GatewayOutcome(
        forwarded=True,
        response=rpc_client(dict(payload), config),
        decision=decision,
        reason=reason,
    )

"""Pure builders for API-compatible Vaultix threat report payloads."""

from __future__ import annotations

import json
import time
from typing import Any, Optional, Tuple

REPORTER_ID_PLACEHOLDER = "dashboard-local"
DEFAULT_CHAIN = "solana"
DEFAULT_EVIDENCE_SOURCE = "vaultix-dashboard"

THREAT_TYPES: Tuple[str, ...] = (
    "wallet_drainer",
    "rug_pull",
    "phishing",
    "fake_token",
    "authority_change",
    "suspicious_transaction",
    "other",
)

EVIDENCE_TYPES: Tuple[str, ...] = (
    "manual_observation",
    "known_malicious_address",
    "suspicious_instruction",
    "authority_change",
    "reported_by_user",
)


def new_report_id(now: Optional[int] = None) -> str:
    """Returns a simple, readable report ID for manual dashboard submissions."""
    unix_secs = int(time.time()) if now is None else int(now)
    return f"rep-ui-{unix_secs}"


def parse_supporting_data(raw: str) -> Tuple[Optional[Any], Optional[str]]:
    """Parses optional JSON supporting data and returns ``(value, error)``.

    Objects and arrays are accepted because they match the structured
    ``serde_json::Value`` field used by the API. Blank input means "no data".
    """
    text = raw.strip()
    if not text:
        return None, None

    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"Supporting data must be valid JSON: {exc.msg}."

    if not isinstance(value, (dict, list)):
        return None, "Supporting data must be a JSON object or array."

    return value, None


def build_report_payload(
    *,
    report_id: str,
    subject: str,
    threat_type: str,
    severity: int,
    confidence: float,
    evidence_type: str,
    description: str,
    chain: str = DEFAULT_CHAIN,
    evidence_subject: str = "",
    evidence_source: str = DEFAULT_EVIDENCE_SOURCE,
    supporting_data: Optional[Any] = None,
    timestamp: Optional[int] = None,
) -> dict:
    """Builds the exact JSON shape accepted by ``POST /api/v1/reports``.

    The API overwrites ``reporter_id`` with the node's Ed25519 identity and
    fills in ``signature``, so the dashboard sends a placeholder reporter and a
    null signature.
    """
    created_at = int(time.time()) if timestamp is None else int(timestamp)
    clean_subject = subject.strip()

    return {
        "id": report_id.strip(),
        "chain": chain.strip(),
        "subject": clean_subject,
        "threat_type": threat_type.strip(),
        "severity": int(severity),
        "confidence": float(confidence),
        "evidence": [
            {
                "evidence_type": evidence_type.strip(),
                "description": description.strip(),
                "subject": evidence_subject.strip() or clean_subject,
                "supporting_data": supporting_data,
                "observed_at": created_at,
                "source": evidence_source.strip() or DEFAULT_EVIDENCE_SOURCE,
            }
        ],
        "reporter_id": REPORTER_ID_PLACEHOLDER,
        "timestamp": created_at,
        "signature": None,
    }

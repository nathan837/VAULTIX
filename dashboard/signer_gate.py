"""Pure decision gate used by the dashboard's demo signer.

This module intentionally holds no keys and does not sign anything. It models
what a wallet or signing client should do after receiving a Vaultix advisory.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class GateResult:
    """Outcome of a demo signing attempt."""

    allowed: bool
    decision: str
    message: str
    reason: str


def evaluate_signer_gate(
    body: Mapping[str, Any] | None,
    reviewed_warning: bool = False,
) -> GateResult:
    """Decides whether the demo signer may continue.

    A real wallet must make this same check before creating a signature. Here it
    only changes dashboard state; no transaction is broadcast.
    """
    if not isinstance(body, Mapping) or not body:
        return GateResult(
            allowed=False,
            decision="unknown",
            message="Run a simulation before attempting to sign.",
            reason="No simulation decision is available.",
        )

    decision = str(body.get("decision", "")).strip().lower()
    blocked_flag = bool(body.get("blocked", False))
    reasons = body.get("reasons") or []
    first_reason = str(reasons[0]) if reasons else ""

    if decision == "block" or blocked_flag:
        return GateResult(
            allowed=False,
            decision="block",
            message="Demo signing refused: Vaultix advised blocking this transaction.",
            reason=first_reason or "The node returned a block decision.",
        )

    if decision == "warn":
        if not reviewed_warning:
            return GateResult(
                allowed=False,
                decision="warn",
                message="Demo signing paused: acknowledge the warning first.",
                reason=first_reason or "The node advised reviewing this transaction.",
            )
        return GateResult(
            allowed=True,
            decision="warn",
            message="Demo signature approved after reviewing the warning.",
            reason="You acknowledged the warning.",
        )

    if decision == "allow":
        return GateResult(
            allowed=True,
            decision="allow",
            message="Demo signature approved.",
            reason="No high-risk signals were found in the simulation.",
        )

    return GateResult(
        allowed=False,
        decision="unknown",
        message="Demo signing refused: no usable decision was returned.",
        reason="Expected allow, warn, or block.",
    )

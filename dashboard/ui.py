"""Small presentation helpers for the Vaultix dashboard."""

from __future__ import annotations

from typing import Dict, Tuple

STATUS_STYLES: Dict[str, Tuple[str, str, str]] = {
    "pending": ("yellow", ":material/schedule:", "Awaiting observations"),
    "confirmed": ("green", ":material/verified:", "Corroborated"),
    "disputed": ("red", ":material/gpp_maybe:", "Contradicted"),
    "rejected": ("red", ":material/block:", "Rejected"),
}

DEFAULT_STATUS_STYLE = ("gray", ":material/help:", "Unknown status")

DECISION_STYLES: Dict[str, Tuple[str, str, str]] = {
    "allow": ("Allow", "green", ":material/check_circle:", "No high-risk signals found"),
    "warn": ("Warn", "orange", ":material/warning:", "Review before signing"),
    "block": ("Block", "red", ":material/block:", "Do not sign this transaction"),
}

DEFAULT_DECISION_STYLE = ("Unknown", "gray", ":material/help:", "No advisory decision returned")

HERO_HTML = """
<div style="
  background: linear-gradient(115deg, #0a0d18 0%, #171034 48%, #071b16 100%);
  border: 1px solid #2b3350;
  border-radius: 18px;
  padding: 22px 26px;
  margin-bottom: 14px;
">
  <div style="
    color: #14f195;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.2em;
    text-transform: uppercase;
  ">Solana threat intelligence</div>
  <div style="
    color: #f1f7ff;
    font-size: 2rem;
    font-weight: 750;
    line-height: 1.15;
    margin-top: 8px;
  ">Trust signals, verified by independent nodes.</div>
  <div style="
    color: #aebbd4;
    font-size: 0.95rem;
    margin-top: 8px;
    max-width: 780px;
  ">Submit a report, switch identities, and watch reputation-weighted observations change its status.</div>
</div>
"""


def status_style(status: str | None) -> Tuple[str, str, str]:
    """Returns ``(color, icon, description)`` for a report status."""
    if not status:
        return DEFAULT_STATUS_STYLE
    return STATUS_STYLES.get(status.strip().lower(), DEFAULT_STATUS_STYLE)


def decision_style(decision: str | None) -> Tuple[str, str, str, str]:
    """Returns ``(label, color, icon, description)`` for a simulation decision."""
    if not decision:
        return DEFAULT_DECISION_STYLE
    return DECISION_STYLES.get(decision.strip().lower(), DEFAULT_DECISION_STYLE)


def severity_style(severity: int) -> Tuple[str, str]:
    """Returns ``(label, color)`` for a 0-100 severity score."""
    if severity >= 80:
        return "Critical", "red"
    if severity >= 50:
        return "High", "orange"
    if severity >= 25:
        return "Medium", "yellow"
    return "Low", "green"


def short_node_id(node_id: str | None, prefix: int = 12, suffix: int = 6) -> str:
    """Shortens a cryptographic node ID for compact metric cards."""
    if not node_id:
        return "—"
    if len(node_id) <= prefix + suffix + 1:
        return node_id
    return f"{node_id[:prefix]}…{node_id[-suffix:]}"

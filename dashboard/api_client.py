"""Small HTTP wrapper used by the Streamlit dashboard."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

import requests


@dataclass(frozen=True)
class ApiResult:
    """Normalized result from a JSON API call."""

    ok: bool
    status_code: Optional[int]
    body: Optional[Any]
    text: str


def post_json(
    url: str,
    *,
    headers: Mapping[str, str],
    payload: Mapping[str, Any],
    timeout: float = 15.0,
) -> ApiResult:
    """Posts JSON and normalizes success, rejection, and connection failures."""
    try:
        response = requests.post(
            url,
            headers=dict(headers),
            json=dict(payload),
            timeout=timeout,
        )
    except requests.RequestException as exc:
        return ApiResult(ok=False, status_code=None, body=None, text=str(exc))

    try:
        body: Optional[Any] = response.json()
    except ValueError:
        body = None

    return ApiResult(
        ok=response.ok,
        status_code=response.status_code,
        body=body,
        text=response.text,
    )

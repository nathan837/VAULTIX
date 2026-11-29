"""Helpers for in-memory Streamlit node profiles."""

from __future__ import annotations

from typing import Dict, Optional, Tuple

DEFAULT_PROFILE_NAME = "local"


def normalize_url(value: str) -> str:
    """Normalizes a base URL, adding http:// for Render private-network hosts."""
    clean = value.strip().rstrip("/")
    if clean and not clean.startswith(("http://", "https://")):
        clean = f"http://{clean}"
    return clean


def default_profiles(api_url: str) -> Dict[str, Dict[str, str]]:
    """Returns the single default node profile."""
    return {
        DEFAULT_PROFILE_NAME: {
            "api_url": normalize_url(api_url),
            "api_key": "",
        }
    }


def add_profile(
    profiles: Dict[str, Dict[str, str]],
    name: str,
    api_url: str,
    api_key: str = "",
) -> Tuple[Dict[str, Dict[str, str]], Optional[str]]:
    """Adds a node profile and returns ``(profiles, error)``.

    Profiles live only in ``st.session_state``; nothing is written to disk.
    """
    clean_name = name.strip()
    clean_url = normalize_url(api_url)

    if not clean_name:
        return profiles, "Node name is required."
    if not clean_url:
        return profiles, "Node API URL is required."
    if clean_name in profiles:
        return profiles, f"A node named '{clean_name}' already exists."

    updated = {key: dict(value) for key, value in profiles.items()}
    updated[clean_name] = {
        "api_url": clean_url,
        "api_key": api_key,
    }
    return updated, None

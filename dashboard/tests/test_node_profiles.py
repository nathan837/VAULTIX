"""Unit tests for in-memory node profile helpers."""

import sys
import unittest
from pathlib import Path

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DASHBOARD_DIR))

from node_profiles import (  # noqa: E402
    DEFAULT_PROFILE_NAME,
    add_profile,
    default_profiles,
    normalize_url,
)


class NodeProfilesTest(unittest.TestCase):
    def test_default_profile_is_normalized(self):
        profiles = default_profiles(" http://127.0.0.1:8080/ ")
        self.assertEqual(
            profiles,
            {
                DEFAULT_PROFILE_NAME: {
                    "api_url": "http://127.0.0.1:8080",
                    "api_key": "",
                }
            },
        )

    def test_add_profile_normalizes_url_and_keeps_key_in_memory(self):
        profiles = default_profiles("http://127.0.0.1:8080")
        updated, error = add_profile(
            profiles,
            " Node B ",
            " http://127.0.0.1:8081/ ",
            "local-test-key",
        )

        self.assertIsNone(error)
        self.assertEqual(updated["Node B"]["api_url"], "http://127.0.0.1:8081")
        self.assertEqual(updated["Node B"]["api_key"], "local-test-key")
        self.assertEqual(updated["local"]["api_url"], "http://127.0.0.1:8080")

    def test_add_profile_rejects_invalid_input(self):
        profiles = default_profiles("http://127.0.0.1:8080")

        _, error = add_profile(profiles, "  ", "http://127.0.0.1:8081")
        self.assertIn("name is required", error)

        _, error = add_profile(profiles, "Node B", "  ")
        self.assertIn("URL is required", error)

        _, error = add_profile(profiles, "local", "http://127.0.0.1:8081")
        self.assertIn("already exists", error)

        self.assertEqual(len(profiles), 1)

    def test_normalize_url(self):
        self.assertEqual(normalize_url(" http://x/ "), "http://x")
        self.assertEqual(normalize_url("http://x///"), "http://x")
        self.assertEqual(normalize_url("vaultix-api:10000"), "http://vaultix-api:10000")


if __name__ == "__main__":
    unittest.main()

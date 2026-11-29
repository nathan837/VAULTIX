"""Unit tests for dashboard presentation helpers and theme config."""

import sys
import tomllib
import unittest
from pathlib import Path

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = DASHBOARD_DIR.parent
sys.path.insert(0, str(DASHBOARD_DIR))

from ui import decision_style, severity_style, short_node_id, status_style  # noqa: E402


class UiHelpersTest(unittest.TestCase):
    def test_status_style(self):
        self.assertEqual(status_style("pending")[0], "yellow")
        self.assertEqual(status_style("CONFIRMED")[0], "green")
        self.assertEqual(status_style("disputed")[2], "Contradicted")
        self.assertEqual(status_style(None)[0], "gray")
        self.assertEqual(status_style("mystery")[2], "Unknown status")

    def test_decision_style(self):
        self.assertEqual(decision_style("BLOCK")[0], "Block")
        self.assertEqual(decision_style("warn")[1], "orange")
        self.assertEqual(decision_style("allow")[2], ":material/check_circle:")
        self.assertEqual(decision_style(None)[0], "Unknown")
        self.assertEqual(decision_style("mystery")[0], "Unknown")

    def test_severity_style(self):
        self.assertEqual(severity_style(95), ("Critical", "red"))
        self.assertEqual(severity_style(60), ("High", "orange"))
        self.assertEqual(severity_style(30), ("Medium", "yellow"))
        self.assertEqual(severity_style(5), ("Low", "green"))

    def test_short_node_id(self):
        node_id = "ed25519:0123456789abcdef0123456789abcdef"
        shortened = short_node_id(node_id)
        self.assertTrue(shortened.startswith("ed25519:0123"))
        self.assertIn("…", shortened)
        self.assertEqual(short_node_id(None), "—")


class ThemeConfigTest(unittest.TestCase):
    def test_dark_theme_config_is_present(self):
        config_path = REPO_ROOT / ".streamlit" / "config.toml"
        self.assertTrue(config_path.exists())

        with config_path.open("rb") as handle:
            config = tomllib.load(handle)

        theme = config["theme"]
        self.assertEqual(theme["base"], "dark")
        self.assertEqual(theme["primaryColor"], "#14F195")
        self.assertEqual(theme["backgroundColor"], "#070A12")


if __name__ == "__main__":
    unittest.main()

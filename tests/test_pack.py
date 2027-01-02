"""Tests for pack loading, inheritance, rendering, and privacy/isolation boundaries."""
from __future__ import annotations

from pathlib import Path
import re
import tempfile
import unittest

from agent_pack.pack import LocalConfig, load_pack, render_pack, slugify

REPO_ROOT = Path(__file__).resolve().parents[1]


class PackLayeringTests(unittest.TestCase):
    def test_microsoft_pack_extends_personal_assistant_and_renders_local_overrides(self) -> None:
        pack = load_pack(REPO_ROOT / "packs" / "microsoft")
        self.assertEqual(pack.id, "microsoft-assistant")
        self.assertEqual(len(pack.instruction_files), 2)
        self.assertEqual([m["id"] for m in pack.monitors], ["workiq-inbox", "workiq-calendar", "workiq-teams"])

        with tempfile.TemporaryDirectory() as tmp:
            extra = Path(tmp) / "local-instructions.md"
            extra.write_text("Always keep morning summaries under 4 bullets for ${owner_name}.\n", encoding="utf-8")
            local = LocalConfig(
                slug="nova",
                instance_name="Nova",
                pack="packs/microsoft",
                repo_path=REPO_ROOT,
                agent_instance_home=Path(tmp) / "ai",
                vigil_home=Path(tmp) / "vigil",
                slack_home=None,
                owner_name="Alex Rivera",
                owner_email="alex@example.com",
                timezone="America/New_York",
                integrations={"workiq": True, "reach_browser": True, "ado": False},
                local_instructions_path=extra,
            )
            rendered = render_pack(pack, local)
            self.assertIn("You are Nova, Alex Rivera's personal executive", rendered.instructions)
            self.assertIn("America/New_York", rendered.instructions)
            self.assertIn("Microsoft 365 (WorkIQ)", rendered.instructions)
            self.assertIn("under 4 bullets for Alex Rivera", rendered.instructions)
            self.assertEqual(len(rendered.monitors), 3)
            self.assertTrue(all(m["timezone"] == "America/New_York" for m in rendered.monitors))
            self.assertEqual(set(rendered.sidecars.keys()), {"workiq", "reach_browser"})

    def test_personal_assistant_pack_is_microsoft_free(self) -> None:
        pa_dir = REPO_ROOT / "packs" / "personal-assistant"
        forbidden = ("microsoft", "workiq", "azure", "devops", "team pulse")
        for path in pa_dir.rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8").lower()
                for term in forbidden:
                    self.assertNotIn(term, text, f"Found {term!r} in Microsoft-free base pack: {path}")

    def test_repo_contains_no_personal_or_machine_identifiers(self) -> None:
        patterns = (
            ("hardcoded macOS user path", re.compile(r"/Users/[A-Za-z0-9._-]+")),
            ("hardcoded Windows user path", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")),
            ("hardcoded corporate email", re.compile(r"[A-Za-z0-9._%+-]+@microsoft\.com", re.IGNORECASE)),
            ("hardcoded GUID / tenant ID", re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)),
            ("hardcoded Slack workspace/user/channel ID", re.compile(r"\b(?!(?:UNAVAILABLE|UNVERIFIED)\b)[UDCG][A-Z0-9]{9,12}\b")),
            ("hardcoded deployment URL", re.compile(r"\.(?:azurecontainerapps\.io|sharepoint\.com)\b", re.IGNORECASE)),
        )
        for path in REPO_ROOT.rglob("*"):
            if any(part in {".git", "__pycache__", ".venv"} for part in path.parts) or not path.is_file():
                continue
            if path == Path(__file__).resolve():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for label, rx in patterns:
                match = rx.search(text)
                self.assertIsNone(match, f"{label} ({match.group(0) if match else ''}) leaked in {path}")

    def test_slugify(self) -> None:
        self.assertEqual(slugify("My Assistant!"), "my-assistant")
        with self.assertRaises(ValueError):
            slugify("!!!")


if __name__ == "__main__":
    unittest.main()

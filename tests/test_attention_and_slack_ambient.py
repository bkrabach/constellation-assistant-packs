"""Tests for [instance.attention], Slack ambient reconciliation, etiquette instructions, and verify checks."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent_pack.apply import ApplyResult, _compute_instance_config_update, _reconcile_slack_context
from agent_pack.pack import LocalConfig, load_local_config, load_pack, render_pack, validate_attention_config
from agent_pack.verify import _check_instance_attention, _check_slack_participation

REPO_ROOT = Path(__file__).resolve().parents[1]


class AttentionAndSlackAmbientTests(unittest.TestCase):
    def test_validate_attention_config_accepts_openai_decisions_and_loopback_system_one(self) -> None:
        oa = validate_attention_config({
            "endpoint": "https://api.openai.com/v1/decisions",
            "model": "gpt-6-luna",
            "protocol": "openai_decisions",
            "auth": "bearer",
            "credential_secret": "a" * 80,  # exact 80-char boundary
        })
        self.assertEqual(oa["decisions_per_hour"], 600)
        self.assertEqual(oa["turns_per_hour"], 60)
        self.assertNotIn("uncertain_turns_per_hour", oa)

        s1 = validate_attention_config({
            "endpoint": "http://127.0.0.1:18741/v1/systemone",
            "model": "h2oai/h2o-lightning-4b",
            "protocol": "system_one",
            "auth": "bearer",
            "credential_secret": "system-one-decisions",
            "decisions_per_hour": 800,
            "turns_per_hour": 80,
            "uncertain_turns_per_hour": 40,
        })
        self.assertEqual(s1["uncertain_turns_per_hour"], 40)
        self.assertEqual(validate_attention_config(None), {})
        self.assertEqual(validate_attention_config({}), {})

    def test_validate_attention_config_parity_boundaries_and_rejections(self) -> None:
        base = {
            "endpoint": "https://api.openai.com/v1/decisions",
            "model": "gpt-6-luna",
            "protocol": "openai_decisions",
            "auth": "bearer",
            "credential_secret": "openai-decisions-key",
        }
        bad_cases = [
            {**base, "endpoint": "http://example.com/v1/decisions"},
            {**base, "endpoint": "https://user:pass@api.openai.com/v1/decisions"},
            {**base, "endpoint": "https://api.openai.com/v1/decisions?"},
            {**base, "endpoint": "https://api.openai.com/v1/decisions#"},
            {**base, "endpoint": "https://api.openai.com:99999/v1/decisions"},
            {**base, "endpoint": "https://api.openai.com/v1/decisions bad"},
            {**base, "protocol": "unknown"},
            {**base, "auth": "basic"},
            {**base, "credential_secret": "../escape"},
            {**base, "credential_secret": "a" * 81},  # > 80 ASCII chars rejected by AgentInstance
            {**base, "model": 5},  # non-string rejected
            {**base, "model": "\u00e9" * 101},  # 202 UTF-8 bytes > 200 rejected by AgentInstance
            {**base, "decisions_per_hour": True},
            {**base, "turns_per_hour": 20, "uncertain_turns_per_hour": 30},
            {**base, "extra": 1},
        ]
        for case in bad_cases:
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    validate_attention_config(case)

    def test_load_local_config_parses_instance_attention(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            cfg = tmp_path / "local.toml"
            cfg.write_text(
                'pack = "packs/personal-assistant"\n'
                f'repo_path = {json.dumps(str(REPO_ROOT))}\n'
                '[instance]\nslug = "demo"\nname = "Demo"\n'
                f'agent_instance_home = {json.dumps(str(tmp_path / "ai"))}\n'
                f'vigil_home = {json.dumps(str(tmp_path / "vigil"))}\n'
                '[instance.attention]\n'
                'endpoint = "http://127.0.0.1:18741/v1/systemone"\n'
                'model = "h2oai/h2o-lightning-4b"\n'
                'protocol = "system_one"\n'
                'auth = "bearer"\n'
                'credential_secret = "system-one-decisions"\n'
                '[owner]\nname = "Alex"\ntimezone = "America/Los_Angeles"\n',
                encoding="utf-8",
            )
            local = load_local_config(cfg)
            self.assertEqual(local.attention["protocol"], "system_one")
            self.assertEqual(local.attention["credential_secret"], "system-one-decisions")

    def test_apply_writes_attention_when_secret_present_and_skips_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            ai_home = tmp_path / "ai"
            (ai_home / "secrets").mkdir(parents=True)
            vigil_home = tmp_path / "vigil"
            vigil_home.mkdir()
            local = LocalConfig(
                slug="demo",
                instance_name="Demo",
                pack="packs/personal-assistant",
                repo_path=REPO_ROOT,
                agent_instance_home=ai_home,
                vigil_home=vigil_home,
                slack_home=None,
                owner_name="Alex",
                owner_email="alex@example.com",
                timezone="America/Los_Angeles",
                attention=validate_attention_config({
                    "endpoint": "https://api.openai.com/v1/decisions",
                    "model": "gpt-6-luna",
                    "protocol": "openai_decisions",
                    "auth": "bearer",
                    "credential_secret": "openai-decisions-key",
                }),
            )
            rendered = render_pack(load_pack(REPO_ROOT / "packs/personal-assistant"), local)

            notes: list[str] = []
            doc = {"revision": 1, "config": {"instructions": rendered.instructions, "tool_connections": []}}
            cfg, changed = _compute_instance_config_update(doc, local, rendered, set(), ai_home / "config.json", notes=notes)
            self.assertNotIn("attention", cfg)
            self.assertFalse(changed)
            self.assertTrue(any("agent-pack apply --instance demo" in n for n in notes))

            secret_p = ai_home / "secrets" / "openai-decisions-key"
            secret_p.write_bytes(b"test-secret-value\r\n")
            notes2: list[str] = []
            doc2 = {"revision": 1, "config": {"instructions": rendered.instructions, "tool_connections": []}}
            cfg2, changed2 = _compute_instance_config_update(doc2, local, rendered, set(), ai_home / "config.json", notes=notes2)
            self.assertTrue(changed2)
            self.assertEqual(cfg2["attention"], local.attention)
            self.assertEqual(secret_p.read_bytes(), b"test-secret-value")
            self.assertEqual(notes2, [])

    def test_apply_preserves_existing_attention_when_local_attention_unset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            ai_home = tmp_path / "ai"
            (ai_home / "secrets").mkdir(parents=True)
            vigil_home = tmp_path / "vigil"
            vigil_home.mkdir()
            local = LocalConfig(
                slug="demo",
                instance_name="Demo",
                pack="packs/personal-assistant",
                repo_path=REPO_ROOT,
                agent_instance_home=ai_home,
                vigil_home=vigil_home,
                slack_home=None,
                owner_name="Alex",
                owner_email="alex@example.com",
                timezone="America/Los_Angeles",
                attention={},
            )
            rendered = render_pack(load_pack(REPO_ROOT / "packs/personal-assistant"), local)
            existing_att = {
                "endpoint": "http://127.0.0.1:18741/v1/systemone",
                "model": "h2oai/h2o-lightning-4b",
                "protocol": "system_one",
                "auth": "bearer",
                "credential_secret": "manual-secret",
            }
            doc = {"revision": 1, "config": {"instructions": rendered.instructions, "tool_connections": [], "attention": existing_att}}
            cfg, changed = _compute_instance_config_update(doc, local, rendered, set(), ai_home / "config.json")
            self.assertFalse(changed)
            self.assertEqual(cfg["attention"], existing_att)

    def _setup_slack_env(self, tmp_path: Path, *, base_url: str = "http://127.0.0.1:43521", participation: str = "mentions"):
        ai_home = tmp_path / "ai"
        vigil_home = tmp_path / "vigil"
        slack_home = tmp_path / "slack"
        (slack_home / "bin").mkdir(parents=True)
        (slack_home / "bin" / "acp-slack-adapter").write_text("#!/bin/sh\n", encoding="utf-8")
        (slack_home / "adapter.json").write_text(json.dumps({"id": "ad1", "participation": participation}), encoding="utf-8")
        (slack_home / "endpoints.json").write_text(json.dumps({"base_url": base_url}), encoding="utf-8")
        ai_home.mkdir()
        vigil_home.mkdir()
        return ai_home, vigil_home, slack_home

    def test_reconcile_slack_applies_ambient_when_attention_configured_and_respects_loopback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            ai_home, vigil_home, slack_home = self._setup_slack_env(tmp_path)
            att = validate_attention_config({
                "endpoint": "http://127.0.0.1:18741/v1/systemone",
                "model": "h2oai/h2o-lightning-4b",
                "protocol": "system_one",
                "auth": "bearer",
                "credential_secret": "s1",
            })
            local = LocalConfig(
                slug="demo",
                instance_name="Demo",
                pack="packs/personal-assistant",
                repo_path=REPO_ROOT,
                agent_instance_home=ai_home,
                vigil_home=vigil_home,
                slack_home=slack_home,
                owner_name="Alex",
                owner_email="",
                timezone="America/Los_Angeles",
                integrations={"slack_config": {"context_enabled": False}},
                attention=att,
            )
            rendered = render_pack(load_pack(REPO_ROOT / "packs/personal-assistant"), local)
            captured_put: list[dict] = []

            def fake_run(cmd, **kwargs):
                if "GET" in cmd:
                    return SimpleNamespace(returncode=0, stdout=json.dumps({"id": "ad1", "revision": 4, "participation": "mentions", "slack": {}}), stderr="")
                if "PUT" in cmd:
                    bf = Path(cmd[cmd.index("--body-file") + 1])
                    captured_put.append(json.loads(bf.read_text(encoding="utf-8")))
                    return SimpleNamespace(returncode=0, stdout="{}", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            res = ApplyResult(slug="demo", pack_id="personal-assistant", pack_version="0.1.0")
            with patch("agent_pack.apply.subprocess.run", side_effect=fake_run):
                _reconcile_slack_context(local, res, rendered=rendered, use_live_cli=True)

            self.assertEqual(len(captured_put), 1)
            self.assertEqual(captured_put[0]["expected_revision"], 4)
            self.assertEqual(captured_put[0]["config"]["participation"], "ambient")

        # Non-loopback endpoints.json must NOT invoke live Slack API
        with tempfile.TemporaryDirectory() as td:
            ai_home, vigil_home, slack_home = self._setup_slack_env(Path(td), base_url="https://remote.example.com")
            local_remote = LocalConfig(
                slug="demo", instance_name="Demo", pack="packs/personal-assistant",
                repo_path=REPO_ROOT, agent_instance_home=ai_home, vigil_home=vigil_home, slack_home=slack_home,
                owner_name="Alex", owner_email="", timezone="America/Los_Angeles",
                integrations={"slack_config": {"context_enabled": False, "participation": "ambient"}},
            )
            rendered = render_pack(load_pack(REPO_ROOT / "packs/personal-assistant"), local_remote)
            res = ApplyResult(slug="demo", pack_id="personal-assistant", pack_version="0.1.0")
            with patch("agent_pack.apply.subprocess.run") as mock_run:
                _reconcile_slack_context(local_remote, res, rendered=rendered, use_live_cli=True)
            mock_run.assert_not_called()

    def test_reconcile_slack_does_not_surprise_flip_install_without_attention_or_explicit_participation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ai_home, vigil_home, slack_home = self._setup_slack_env(Path(td))
            local = LocalConfig(
                slug="demo", instance_name="Demo", pack="packs/personal-assistant",
                repo_path=REPO_ROOT, agent_instance_home=ai_home, vigil_home=vigil_home, slack_home=slack_home,
                owner_name="Alex", owner_email="", timezone="America/Los_Angeles",
                integrations={"slack_config": {"context_enabled": False}},
                attention={},
            )
            rendered = render_pack(load_pack(REPO_ROOT / "packs/personal-assistant"), local)
            res = ApplyResult(slug="demo", pack_id="personal-assistant", pack_version="0.1.0")
            with patch("agent_pack.apply.subprocess.run") as mock_run:
                _reconcile_slack_context(local, res, rendered=rendered, use_live_cli=True)
            mock_run.assert_not_called()

    def test_reconcile_slack_local_mentions_override_beats_pack_ambient_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ai_home, vigil_home, slack_home = self._setup_slack_env(Path(td), participation="ambient")
            att = validate_attention_config({
                "endpoint": "http://127.0.0.1:18741/v1/systemone",
                "model": "h2oai/h2o-lightning-4b",
                "protocol": "system_one",
                "auth": "bearer",
                "credential_secret": "s1",
            })
            local = LocalConfig(
                slug="demo", instance_name="Demo", pack="packs/personal-assistant",
                repo_path=REPO_ROOT, agent_instance_home=ai_home, vigil_home=vigil_home, slack_home=slack_home,
                owner_name="Alex", owner_email="", timezone="America/Los_Angeles",
                integrations={"slack_config": {"context_enabled": False, "participation": "mentions"}},
                attention=att,
            )
            rendered = render_pack(load_pack(REPO_ROOT / "packs/personal-assistant"), local)
            captured_put: list[dict] = []

            def fake_run(cmd, **kwargs):
                if "GET" in cmd:
                    return SimpleNamespace(returncode=0, stdout=json.dumps({"id": "ad1", "revision": 5, "participation": "ambient", "slack": {}}), stderr="")
                if "PUT" in cmd:
                    bf = Path(cmd[cmd.index("--body-file") + 1])
                    captured_put.append(json.loads(bf.read_text(encoding="utf-8")))
                    return SimpleNamespace(returncode=0, stdout="{}", stderr="")
                raise AssertionError(f"Unexpected command: {cmd}")

            res = ApplyResult(slug="demo", pack_id="personal-assistant", pack_version="0.1.0")
            with patch("agent_pack.apply.subprocess.run", side_effect=fake_run):
                _reconcile_slack_context(local, res, rendered=rendered, use_live_cli=True)
            self.assertEqual(len(captured_put), 1)
            self.assertEqual(captured_put[0]["config"]["participation"], "mentions")

    def test_verify_reports_instance_attention_drift_and_slack_participation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            ai_home = tmp_path / "ai"
            (ai_home / "secrets").mkdir(parents=True)
            slack_home = tmp_path / "slack"
            slack_home.mkdir()
            (slack_home / "adapter.json").write_text(
                json.dumps({"participation": "mentions", "slack": {"main_channel_replies": ["C1"]}}),
                encoding="utf-8",
            )
            (ai_home / "config.json").write_text(json.dumps({"revision": 1, "config": {}}), encoding="utf-8")

            local = LocalConfig(
                slug="demo", instance_name="Demo", pack="packs/personal-assistant",
                repo_path=REPO_ROOT, agent_instance_home=ai_home, vigil_home=tmp_path / "vigil",
                slack_home=slack_home, owner_name="Alex", owner_email="", timezone="America/Los_Angeles",
            )
            c_att_none = _check_instance_attention(local)
            self.assertIsNotNone(c_att_none)
            assert c_att_none is not None
            self.assertTrue(c_att_none.ok)
            self.assertIn("not configured", c_att_none.detail)

            # Requested in local.toml but missing from config.json -> reports drift (ok=False)
            local.attention = {"protocol": "system_one", "model": "h2o", "credential_secret": "s1"}
            c_att_drift = _check_instance_attention(local)
            assert c_att_drift is not None
            self.assertFalse(c_att_drift.ok)
            self.assertIn("not applied", c_att_drift.detail)

            # Configured in config.json without secret -> ok=False
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 2, "config": {"attention": {"protocol": "system_one", "model": "h2o", "credential_secret": "s1"}}}),
                encoding="utf-8",
            )
            c_att_miss = _check_instance_attention(local)
            assert c_att_miss is not None
            self.assertFalse(c_att_miss.ok)

            # Secret present -> ok=True
            (ai_home / "secrets" / "s1").write_bytes(b"tok")
            c_att_ok = _check_instance_attention(local)
            assert c_att_ok is not None
            self.assertTrue(c_att_ok.ok)
            self.assertIn("enabled (system_one", c_att_ok.detail)

            # Slack participation drift detection
            local.integrations = {"slack_config": {"participation": "ambient"}}
            c_part_drift = _check_slack_participation(local)
            assert c_part_drift is not None
            self.assertFalse(c_part_drift.ok)

            (slack_home / "adapter.json").write_text(json.dumps({"participation": "ambient"}), encoding="utf-8")
            c_part_ok = _check_slack_participation(local)
            assert c_part_ok is not None
            self.assertTrue(c_part_ok.ok)

            # Installed attention value drift (model mismatch) -> ok=False
            local.attention = validate_attention_config({
                "endpoint": "http://127.0.0.1:18741/v1/systemone",
                "model": "new-model",
                "protocol": "system_one",
                "auth": "bearer",
                "credential_secret": "s1",
            })
            (ai_home / "config.json").write_text(
                json.dumps({"revision": 3, "config": {"attention": {**local.attention, "model": "old-model"}}}),
                encoding="utf-8",
            )
            c_att_val_drift = _check_instance_attention(local)
            assert c_att_val_drift is not None
            self.assertFalse(c_att_val_drift.ok)
            self.assertIn("differs from [instance.attention]", c_att_val_drift.detail)

            # Effective attention-gated pack default ("ambient") drift when adapter is still "mentions"
            rendered = render_pack(load_pack(REPO_ROOT / "packs/personal-assistant"), local)
            local.integrations = {}
            (slack_home / "adapter.json").write_text(json.dumps({"participation": "mentions"}), encoding="utf-8")
            c_part_pack_drift = _check_slack_participation(local, rendered=rendered)
            assert c_part_pack_drift is not None
            self.assertFalse(c_part_pack_drift.ok)
            self.assertIn("ambient", c_part_pack_drift.detail)

    def test_personal_assistant_pack_includes_shared_channel_etiquette(self) -> None:
        pack = load_pack(REPO_ROOT / "packs/personal-assistant")
        self.assertEqual(pack.slack_defaults.get("participation"), "ambient")
        local = LocalConfig(
            slug="demo", instance_name="Demo", pack="packs/personal-assistant",
            repo_path=REPO_ROOT, agent_instance_home=Path("/tmp/ai"), vigil_home=Path("/tmp/vigil"),
            slack_home=None, owner_name="Alex", owner_email="", timezone="America/Los_Angeles",
        )
        rendered = render_pack(pack, local)
        self.assertIn("Shared channels & multi-agent etiquette:", rendered.instructions)
        self.assertIn("verified speaker", rendered.instructions)
        self.assertIn("optional participation", rendered.instructions)


if __name__ == "__main__":
    unittest.main()

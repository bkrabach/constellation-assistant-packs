"""Tests for [instance.attention], Slack ambient pack default, etiquette instructions, and verify checks."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent_pack.apply import ApplyResult, _compute_instance_config_update, _reconcile_slack_context
from agent_pack.pack import LocalConfig, load_local_config, load_pack, render_pack, validate_attention_config
from agent_pack.verify import _check_instance_attention, _check_slack_participation


REPO_ROOT = Path(__file__).resolve().parents[1]


def test_validate_attention_config_accepts_openai_decisions_and_loopback_system_one() -> None:
    oa = validate_attention_config({
        "endpoint": "https://api.openai.com/v1/decisions",
        "model": "gpt-6-luna",
        "protocol": "openai_decisions",
        "auth": "bearer",
        "credential_secret": "openai-decisions-key",
    })
    assert oa == {
        "endpoint": "https://api.openai.com/v1/decisions",
        "model": "gpt-6-luna",
        "protocol": "openai_decisions",
        "auth": "bearer",
        "credential_secret": "openai-decisions-key",
        "decisions_per_hour": 600,
        "turns_per_hour": 60,
    }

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
    assert s1["uncertain_turns_per_hour"] == 40
    assert validate_attention_config(None) == {}
    assert validate_attention_config({}) == {}


def test_validate_attention_config_rejects_bad_endpoint_protocol_secret_and_booleans() -> None:
    base = {
        "endpoint": "https://api.openai.com/v1/decisions",
        "model": "gpt-6-luna",
        "protocol": "openai_decisions",
        "auth": "bearer",
        "credential_secret": "openai-decisions-key",
    }
    with pytest.raises(ValueError, match="HTTPS or loopback HTTP"):
        validate_attention_config({**base, "endpoint": "http://example.com/v1/decisions"})
    with pytest.raises(ValueError, match="HTTPS or loopback HTTP"):
        validate_attention_config({**base, "endpoint": "https://user:pass@api.openai.com/v1/decisions"})
    with pytest.raises(ValueError, match="protocol"):
        validate_attention_config({**base, "protocol": "unknown"})
    with pytest.raises(ValueError, match="credential_secret"):
        validate_attention_config({**base, "credential_secret": "../escape"})
    with pytest.raises(ValueError, match="decisions_per_hour"):
        validate_attention_config({**base, "decisions_per_hour": True})
    with pytest.raises(ValueError, match="uncertain_turns_per_hour"):
        validate_attention_config({**base, "turns_per_hour": 20, "uncertain_turns_per_hour": 30})
    with pytest.raises(ValueError, match="Unknown"):
        validate_attention_config({**base, "extra": 1})


def test_load_local_config_parses_instance_attention(tmp_path: Path) -> None:
    cfg = tmp_path / "local.toml"
    cfg.write_text(
        'pack = "packs/personal-assistant"\n'
        f'repo_path = "{REPO_ROOT}"\n'
        '[instance]\nslug = "demo"\nname = "Demo"\n'
        f'agent_instance_home = "{tmp_path / "ai"}"\n'
        f'vigil_home = "{tmp_path / "vigil"}"\n'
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
    assert local.attention["protocol"] == "system_one"
    assert local.attention["credential_secret"] == "system-one-decisions"


def test_apply_writes_attention_when_secret_present_and_skips_when_missing(tmp_path: Path) -> None:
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

    # 1. Missing secret -> skipped safely with note
    notes: list[str] = []
    doc = {"revision": 1, "config": {"instructions": rendered.instructions, "tool_connections": []}}
    cfg, changed = _compute_instance_config_update(doc, local, rendered, set(), ai_home / "config.json", notes=notes)
    assert "attention" not in cfg
    assert changed is False
    assert any("missing or empty credential secret" in n for n in notes)

    # 2. Secret present (with trailing CRLF) -> stripped & attention applied
    secret_p = ai_home / "secrets" / "openai-decisions-key"
    secret_p.write_bytes(b"test-secret-value\r\n")
    notes2: list[str] = []
    doc2 = {"revision": 1, "config": {"instructions": rendered.instructions, "tool_connections": []}}
    cfg2, changed2 = _compute_instance_config_update(doc2, local, rendered, set(), ai_home / "config.json", notes=notes2)
    assert changed2 is True
    assert cfg2["attention"] == local.attention
    assert secret_p.read_bytes() == b"test-secret-value"
    assert notes2 == []


def test_apply_preserves_existing_attention_when_local_attention_unset(tmp_path: Path) -> None:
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
    assert changed is False
    assert cfg["attention"] == existing_att


def test_reconcile_slack_applies_pack_ambient_default_even_when_context_disabled(tmp_path: Path) -> None:
    ai_home = tmp_path / "ai"
    vigil_home = tmp_path / "vigil"
    slack_home = tmp_path / "slack"
    (slack_home / "bin").mkdir(parents=True)
    (slack_home / "bin" / "acp-slack-adapter").write_text("#!/bin/sh\n", encoding="utf-8")
    (slack_home / "adapter.json").write_text(json.dumps({"id": "ad1", "participation": "mentions"}), encoding="utf-8")
    (slack_home / "endpoints.json").write_text(json.dumps({"base_url": "http://127.0.0.1:43521"}), encoding="utf-8")
    ai_home.mkdir()
    vigil_home.mkdir()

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
    )
    rendered = render_pack(load_pack(REPO_ROOT / "packs/personal-assistant"), local)
    assert rendered.pack.slack_defaults["participation"] == "ambient"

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

    assert len(captured_put) == 1
    assert captured_put[0]["expected_revision"] == 4
    assert captured_put[0]["config"]["participation"] == "ambient"
    assert "context" not in captured_put[0]["config"]


def test_verify_reports_instance_attention_and_slack_participation(tmp_path: Path) -> None:
    ai_home = tmp_path / "ai"
    (ai_home / "secrets").mkdir(parents=True)
    slack_home = tmp_path / "slack"
    slack_home.mkdir()
    (slack_home / "adapter.json").write_text(
        json.dumps({"participation": "ambient", "slack": {"main_channel_replies": ["C1"]}}),
        encoding="utf-8",
    )
    (ai_home / "config.json").write_text(json.dumps({"revision": 1, "config": {}}), encoding="utf-8")

    local = LocalConfig(
        slug="demo",
        instance_name="Demo",
        pack="packs/personal-assistant",
        repo_path=REPO_ROOT,
        agent_instance_home=ai_home,
        vigil_home=tmp_path / "vigil",
        slack_home=slack_home,
        owner_name="Alex",
        owner_email="",
        timezone="America/Los_Angeles",
    )
    c_att_none = _check_instance_attention(local)
    assert c_att_none is not None and c_att_none.ok is True and "not configured" in c_att_none.detail

    # Configured without secret -> ok=False (optional)
    (ai_home / "config.json").write_text(
        json.dumps({"revision": 2, "config": {"attention": {"protocol": "system_one", "model": "h2o", "credential_secret": "s1"}}}),
        encoding="utf-8",
    )
    c_att_miss = _check_instance_attention(local)
    assert c_att_miss is not None and c_att_miss.ok is False and c_att_miss.optional is True

    # Secret present -> ok=True
    (ai_home / "secrets" / "s1").write_text("tok", encoding="utf-8")
    c_att_ok = _check_instance_attention(local)
    assert c_att_ok is not None and c_att_ok.ok is True and "enabled (system_one" in c_att_ok.detail

    c_part = _check_slack_participation(local)
    assert c_part is not None and c_part.ok is True and "participation=ambient" in c_part.detail


def test_personal_assistant_pack_includes_shared_channel_etiquette() -> None:
    pack = load_pack(REPO_ROOT / "packs/personal-assistant")
    assert pack.slack_defaults.get("participation") == "ambient"
    local = LocalConfig(
        slug="demo",
        instance_name="Demo",
        pack="packs/personal-assistant",
        repo_path=REPO_ROOT,
        agent_instance_home=Path("/tmp/ai"),
        vigil_home=Path("/tmp/vigil"),
        slack_home=None,
        owner_name="Alex",
        owner_email="",
        timezone="America/Los_Angeles",
    )
    rendered = render_pack(pack, local)
    assert "Shared channels & multi-agent etiquette:" in rendered.instructions
    assert "awareness_input" in rendered.instructions
    assert '{"decision":"pass"}' in rendered.instructions


def test_reconcile_slack_local_mentions_override_beats_pack_ambient_default(tmp_path: Path) -> None:
    ai_home = tmp_path / "ai"
    vigil_home = tmp_path / "vigil"
    slack_home = tmp_path / "slack"
    (slack_home / "bin").mkdir(parents=True)
    (slack_home / "bin" / "acp-slack-adapter").write_text("#!/bin/sh\n", encoding="utf-8")
    (slack_home / "adapter.json").write_text(json.dumps({"id": "ad1", "participation": "ambient"}), encoding="utf-8")
    (slack_home / "endpoints.json").write_text(json.dumps({"base_url": "http://127.0.0.1:43521"}), encoding="utf-8")
    ai_home.mkdir()
    vigil_home.mkdir()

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
        integrations={"slack_config": {"context_enabled": False, "participation": "mentions"}},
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

    assert len(captured_put) == 1
    assert captured_put[0]["config"]["participation"] == "mentions"

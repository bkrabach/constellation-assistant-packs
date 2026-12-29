"""Tests for runtime/upgrade-gap verification checks (`runtime_checks.py`)."""
from __future__ import annotations

import json
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import patch

from agent_pack.pack import LocalConfig, load_local_config, load_pack, render_pack
from agent_pack.runtime_checks import (
    check_agent_pack_install,
    check_node_runtime,
    check_teams_workiq_adapter,
    check_workiq_service,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_local(root: Path, extra_toml: str = "") -> tuple[LocalConfig, Path]:
    cfg_dir = root / "cfg" / "nova"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    ai_home = root / "ai"
    vigil_home = root / "vigil"
    ai_home.mkdir(exist_ok=True)
    vigil_home.mkdir(exist_ok=True)
    toml_path = cfg_dir / "local.toml"
    toml_path.write_text(
        f'pack = "packs/microsoft"\nrepo_path = "{REPO_ROOT}"\n\n'
        f'[instance]\nslug = "nova"\nname = "Nova"\n'
        f'agent_instance_home = "{ai_home}"\nvigil_home = "{vigil_home}"\n\n'
        f'[owner]\nname = "Alex"\nemail = "alex@example.com"\ntimezone = "UTC"\n\n'
        + extra_toml,
        encoding="utf-8",
    )
    return load_local_config(toml_path), cfg_dir


class RuntimeChecksTests(unittest.TestCase):
    def test_workiq_service_flags_legacy_unmanaged_node_wrapper_and_passes_native(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            svc_dir = root / "LaunchAgents"
            svc_dir.mkdir()

            # 1. Legacy unmanaged plist -> flagged with migration remedy.
            (svc_dir / "io.constellation.workiq-mcp-bridge.plist").write_bytes(
                plistlib.dumps({"Label": "io.constellation.workiq-mcp-bridge", "ProgramArguments": ["workiq-mcp-bridge"]})
            )
            local_unmanaged, _ = _make_local(root, "[integrations]\nworkiq = true\n")
            res1 = check_workiq_service(local_unmanaged, service_dir=svc_dir, platform_override="macos")
            assert res1 is not None
            self.assertFalse(res1["ok"])
            self.assertIn("Legacy unmanaged", res1["detail"])
            self.assertIn("manage_service = true", res1["remedy"])

            # 2. Managed plist pointing at Node wrapper -> flagged.
            fake_node = root / "node"
            fake_node.write_text("#!/bin/sh\n", encoding="utf-8")
            managed_plist = svc_dir / "io.constellation.nova-workiq-mcp-bridge.plist"
            managed_plist.write_bytes(
                plistlib.dumps({
                    "Label": "io.constellation.nova-workiq-mcp-bridge",
                    "ProgramArguments": ["workiq-mcp-bridge", "serve", "--command", str(fake_node), "--arg", "/x/workiq.js"],
                })
            )
            local_managed, _ = _make_local(
                root,
                "[integrations]\nworkiq = true\n\n[integrations.workiq_config]\nmanage_service = true\n",
            )
            res2 = check_workiq_service(local_managed, service_dir=svc_dir, platform_override="macos")
            assert res2 is not None
            self.assertFalse(res2["ok"])
            self.assertIn("Node wrapper", res2["detail"])

            # 3. Managed plist pointing at missing executable -> non-optional failure.
            managed_plist.write_bytes(
                plistlib.dumps({
                    "Label": "io.constellation.nova-workiq-mcp-bridge",
                    "ProgramArguments": ["workiq-mcp-bridge", "serve", "--command", str(root / "missing-workiq")],
                })
            )
            res3 = check_workiq_service(local_managed, service_dir=svc_dir, platform_override="macos")
            assert res3 is not None
            self.assertFalse(res3["ok"])
            self.assertFalse(res3["optional"])

            # 4. Managed plist pointing at existing native binary -> passes.
            native_bin = root / "workiq"
            native_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            managed_plist.write_bytes(
                plistlib.dumps({
                    "Label": "io.constellation.nova-workiq-mcp-bridge",
                    "ProgramArguments": ["workiq-mcp-bridge", "serve", "--command", str(native_bin), "--arg", "mcp"],
                })
            )
            res4 = check_workiq_service(local_managed, service_dir=svc_dir, platform_override="macos")
            assert res4 is not None
            self.assertTrue(res4["ok"])
            self.assertIn("native binary", res4["detail"])

    def test_node_runtime_flags_missing_and_outdated_and_passes_compliant(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pack = load_pack(REPO_ROOT / "packs/microsoft")

            # 1. Missing configured node_bin -> flagged.
            local_missing, _ = _make_local(root, '[tools]\nnode_bin = "/nonexistent/node"\n\n[integrations]\nado = true\n')
            res_missing = check_node_runtime(local_missing, render_pack(pack, local_missing))
            assert res_missing is not None
            self.assertFalse(res_missing["ok"])
            self.assertIn("does not exist", res_missing["detail"])

            # 2. Outdated Node 22.22.0 -> flagged below floor.
            fake_node = root / "node"
            fake_node.write_text("#!/bin/sh\n", encoding="utf-8")
            local_node, _ = _make_local(root, f'[tools]\nnode_bin = "{fake_node}"\n\n[integrations]\nado = true\n')
            rendered = render_pack(pack, local_node)

            class _Proc:
                def __init__(self, out: str) -> None:
                    self.returncode = 0
                    self.stdout = out
                    self.stderr = ""

            with patch("agent_pack.runtime_checks.subprocess.run", return_value=_Proc("v22.22.0\n")):
                res_old = check_node_runtime(local_node, rendered)
            assert res_old is not None
            self.assertFalse(res_old["ok"])
            self.assertIn("22.23.4", res_old["detail"])

            # 3. Non-LTS Node 25.2.1 -> flagged.
            with patch("agent_pack.runtime_checks.subprocess.run", return_value=_Proc("v25.2.1\n")):
                res_odd = check_node_runtime(local_node, rendered)
            assert res_odd is not None
            self.assertFalse(res_odd["ok"])
            self.assertIn("non-LTS", res_odd["detail"])

            # 4. Compliant Node 26.15.1 -> passes (and verifies explicit UTF-8 replacement decoding).
            with patch("agent_pack.runtime_checks.subprocess.run", return_value=_Proc("v26.15.1\n")) as m_run:
                res_ok = check_node_runtime(local_node, rendered)
            assert res_ok is not None
            self.assertTrue(res_ok["ok"])
            self.assertIn("v26.15.1", res_ok["detail"])
            self.assertEqual(m_run.call_count, 1)
            _, run_kwargs = m_run.call_args
            self.assertEqual(run_kwargs.get("encoding"), "utf-8")
            self.assertEqual(run_kwargs.get("errors"), "replace")
            self.assertNotIn("text", run_kwargs)

            # 5. Unused dead [tools].node_bin when no managed Node sidecar needs it -> skipped (None).
            local_unused, _ = _make_local(root, '[tools]\nnode_bin = "/nonexistent/node"\n\n[integrations]\nworkiq = false\n')
            self.assertIsNone(check_node_runtime(local_unused, render_pack(pack, local_unused)))

    def test_agent_pack_install_flags_non_editable_outdated_and_editable_behind(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local, _ = _make_local(root, "[integrations]\nworkiq = false\n")

            def fake_fetch(url: str, _timeout: float) -> str:
                if "pyproject.toml" in url:
                    return 'version = "0.2.0"\n'
                return json.dumps({"sha": "9999999abcdef"})

            # Non-editable install on 0.1.0 behind 0.2.0 -> flagged with editable reinstall remedy.
            outside_mod = root / "site-packages" / "agent_pack" / "runtime_checks.py"
            outside_mod.parent.mkdir(parents=True)
            outside_mod.write_text("", encoding="utf-8")
            with patch("agent_pack.runtime_checks.importlib_metadata.version", return_value="0.1.0"):
                res_non_ed = check_agent_pack_install(local, fetcher=fake_fetch, module_file=outside_mod)
            self.assertFalse(res_non_ed["ok"])
            self.assertIn("non-editable", res_non_ed["detail"])
            self.assertIn("-e", res_non_ed["remedy"])

            # Editable install behind upstream SHA -> flagged with sync remedy.
            with patch("agent_pack.runtime_checks.importlib_metadata.version", return_value="0.2.0"), \
                 patch("agent_pack.runtime_checks._git_head_short", return_value="1111111"):
                res_ed_old = check_agent_pack_install(local, fetcher=fake_fetch)
            self.assertFalse(res_ed_old["ok"])
            self.assertIn("agent-pack sync", res_ed_old["remedy"])

            # Editable install at upstream SHA -> passes.
            with patch("agent_pack.runtime_checks.importlib_metadata.version", return_value="0.2.0"), \
                 patch("agent_pack.runtime_checks._git_head_short", return_value="9999999"):
                res_ed_ok = check_agent_pack_install(local, fetcher=fake_fetch)
            self.assertTrue(res_ed_ok["ok"])

    def test_teams_workiq_adapter_flags_auth_blocked_and_outdated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            svc_dir = root / "LaunchAgents"
            state_dir = root / "AmplifierTeamsWorkIQ"
            svc_dir.mkdir()
            (state_dir / "venv" / "bin").mkdir(parents=True)
            fake_py = state_dir / "venv" / "bin" / "python"
            fake_py.write_text("#!/bin/sh\n", encoding="utf-8")
            local, _ = _make_local(root, "[integrations]\nworkiq = true\n")

            def fake_fetch(url: str, _timeout: float) -> str:
                if "pyproject.toml" in url:
                    return 'version = "0.2.0"\n'
                return json.dumps({"sha": "07f099cabcdef"})

            # 1. Outdated 0.1.0 -> flagged with reinstall remedy.
            with patch("agent_pack.runtime_checks._dist_version_and_sha", return_value=("0.1.0", None)):
                res_old = check_teams_workiq_adapter(
                    local, fetcher=fake_fetch, service_dir=svc_dir, state_dir=state_dir, platform_override="macos"
                )
            assert res_old is not None
            self.assertFalse(res_old["ok"])
            self.assertIn("0.1.0 -> 0.2.0", res_old["detail"])

            # 2. Up to date 0.2.0 -> passes.
            with patch("agent_pack.runtime_checks._dist_version_and_sha", return_value=("0.2.0", "07f099c")):
                res_ok = check_teams_workiq_adapter(
                    local, fetcher=fake_fetch, service_dir=svc_dir, state_dir=state_dir, platform_override="macos"
                )
            assert res_ok is not None
            self.assertTrue(res_ok["ok"])

            # 3. Active workiq-auth-status.json -> flagged immediately with re-auth remedy.
            (state_dir / "workiq-auth-status.json").write_text(
                json.dumps({"auth_required": True, "error": "AADSTS530084", "remedy": "Run workiq auth login"}),
                encoding="utf-8",
            )
            res_auth = check_teams_workiq_adapter(
                local, fetcher=fake_fetch, service_dir=svc_dir, state_dir=state_dir, platform_override="macos"
            )
            assert res_auth is not None
            self.assertFalse(res_auth["ok"])
            self.assertIn("AADSTS530084", res_auth["detail"])


if __name__ == "__main__":
    unittest.main()

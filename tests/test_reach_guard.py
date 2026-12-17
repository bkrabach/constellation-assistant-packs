"""Unit tests for reach_guard.py policy enforcement and env-driven Team Pulse opt-in."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types
import unittest

GUARD_PATH = Path(__file__).resolve().parents[1] / "packs" / "microsoft" / "sidecars" / "reach_guard.py"


def _load_guard(module_name: str):
    # Provide minimal aiohttp stub if aiohttp isn't installed in the test interpreter.
    inserted_stub = False
    if "aiohttp" not in sys.modules:
        stub = types.ModuleType("aiohttp")
        stub.ClientSession = object
        stub.ClientTimeout = lambda **kw: kw
        web_stub = types.ModuleType("aiohttp.web")
        web_stub.Application = object
        web_stub.Request = object
        web_stub.Response = object
        stub.web = web_stub
        sys.modules["aiohttp"] = stub
        sys.modules["aiohttp.web"] = web_stub
        inserted_stub = True
    try:
        spec = importlib.util.spec_from_file_location(module_name, GUARD_PATH)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if inserted_stub:
            sys.modules.pop("aiohttp.web", None)
            sys.modules.pop("aiohttp", None)


class ReachGuardTests(unittest.TestCase):
    def test_denylist_blocks_financial_auth_and_unsafe_schemes(self) -> None:
        guard = _load_guard("reach_guard_test_1")
        self.assertIsNotNone(guard._host_denied("https://online.americanexpress.com/login"))
        self.assertIsNotNone(guard._host_denied("https://login.microsoftonline.com/common"))
        self.assertIsNotNone(guard._host_denied("https://my.1password.com/vaults"))
        self.assertIsNotNone(guard._host_denied("javascript:alert(1)"))
        self.assertIsNotNone(guard._host_denied("file:///etc/passwd"))
        self.assertIsNone(guard._host_denied("https://github.com/microsoft/amplifier-constellation"))
        self.assertIsNone(guard._host_denied("https://dev.azure.com/example"))

    def test_team_pulse_tools_disabled_unless_env_configured(self) -> None:
        guard = _load_guard("reach_guard_test_2")
        tool_names = [t["name"] for t in guard.active_tools()]
        self.assertEqual(tool_names, ["reach_browser_read", "reach_browser_act", "reach_interrupt"])


if __name__ == "__main__":
    unittest.main()

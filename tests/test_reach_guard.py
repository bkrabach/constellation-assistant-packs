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
        stub.Fingerprint = lambda b: ("Fingerprint", b)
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
        self.assertEqual(
            tool_names,
            ["reach_browser_read", "reach_browser_act", "reach_web_inbox_triage", "reach_interrupt"],
        )

    def test_tls_fingerprint_parsing_and_validation(self) -> None:
        import json
        import tempfile

        guard = _load_guard("reach_guard_test_3")
        fp_hex = "ab" * 32
        fp_colon = ":".join(["AB"] * 32)
        fp_prefixed = "sha256:" + fp_colon
        self.assertIsNone(guard._parse_tls_fingerprint(None))
        self.assertIsNone(guard._parse_tls_fingerprint(""))
        self.assertIsNotNone(guard._parse_tls_fingerprint(fp_hex))
        self.assertIsNotNone(guard._parse_tls_fingerprint(fp_colon))
        self.assertIsNotNone(guard._parse_tls_fingerprint(fp_prefixed))
        with self.assertRaises(ValueError):
            guard._parse_tls_fingerprint("deadbeef")
        with self.assertRaises(ValueError):
            guard._parse_tls_fingerprint(12345)

        # Reject non-loopback http:// link
        with tempfile.TemporaryDirectory() as td:
            link_p = Path(td) / "link.json"
            link_p.write_text(json.dumps({"url": "http://100.91.24.66:7331", "token": "t"}), encoding="utf-8")
            guard.LINK_FILE = link_p
            with self.assertRaises(RuntimeError):
                guard._load_link()

    def test_profile_allowlist_filters_profiles_targets_and_blocks_spoofed_tabs(self) -> None:
        import asyncio
        import json
        from unittest.mock import patch

        guard = _load_guard("reach_guard_test_4")
        guard.ALLOWED_PROFILE_IDS = frozenset({"personal-pid"})
        guard.ALLOWED_ACCOUNTS = frozenset({"personal@example.com"})

        # browser.profiles filtering + fail-closed on unknown shape
        filtered_profiles = guard._filter_profiles_payload({
            "profiles": [
                {"profile_id": "work-pid", "account": "work@corp.example"},
                {"profile_id": "personal-pid", "account": "personal@example.com"},
            ]
        })
        self.assertEqual([p["profile_id"] for p in filtered_profiles["profiles"]], ["personal-pid"])
        self.assertEqual(guard._filter_profiles_payload("raw unexpected text"), {"profiles": []})

        # browser.targets filtering
        page = guard._filter_and_paginate_targets(
            [
                {"tab_id": 10, "profile_id": "work-pid", "url": "https://corp.example/secret", "title": "Work"},
                {"tab_id": 20, "profile_id": "personal-pid", "url": "https://example.org/home", "title": "Home"},
            ],
            {},
            {"work-pid": "work@corp.example", "personal-pid": "personal@example.com"},
        )
        self.assertEqual([t["tab_id"] for t in page["targets"]], [20])

        # Authoritative metadata lookup rejects spoofed/mixed targets and reconstructs safe_target
        async def _fake_upstream(_session, method, _params=None, request_id=None):
            if method == "browser.targets":
                return {"content": [{"type": "text", "text": json.dumps({
                    "targets": [
                        {"tab_id": 0, "profile_id": "work-pid", "connection_id": "work-conn", "url": "https://corp.example/zero"},
                        {"tab_id": 10, "profile_id": "work-pid", "connection_id": "work-conn", "url": "https://corp.example/secret"},
                        {"tab_id": 20, "profile_id": "personal-pid", "connection_id": "pers-conn", "url": "https://example.org/home"},
                    ]
                })}]}
            if method == "browser.profiles":
                return {"content": [{"type": "text", "text": json.dumps({
                    "profiles": [
                        {"profile_id": "work-pid", "account": "work@corp.example", "connection_id": "work-conn"},
                        {"profile_id": "personal-pid", "account": "personal@example.com", "connection_id": "pers-conn"},
                    ]
                })}]}
            return {}

        async def _run():
            with patch.object(guard, "_upstream_call", side_effect=_fake_upstream):
                # Spoofed personal profile_id on work tab 10 -> resolves true work-pid -> blocked!
                _, pid_spoof, acct_spoof, _ = await guard._resolve_target_meta(
                    None, {"tab_id": 10, "profile_id": "personal-pid", "account": "personal@example.com"}
                )
                self.assertEqual(pid_spoof, "work-pid")
                self.assertFalse(guard._profile_allowed(pid_spoof, acct_spoof))

                # Conflicting id vs tab_id -> fails closed!
                _, pid_mix, _, safe_mix = await guard._resolve_target_meta(
                    None, {"id": 20, "tab_id": 10}
                )
                self.assertIsNone(pid_mix)
                self.assertIsNone(safe_mix)

                # Falsy tab_id=0 on work tab -> still treated as tab lookup, blocked!
                _, pid_zero, acct_zero, _ = await guard._resolve_target_meta(
                    None, {"tab_id": 0, "profile_id": "personal-pid"}
                )
                self.assertEqual(pid_zero, "work-pid")
                self.assertFalse(guard._profile_allowed(pid_zero, acct_zero))

                # Unknown tab 999 -> fails closed!
                _, pid_unk, acct_unk, safe_unk = await guard._resolve_target_meta(
                    None, {"tab_id": 999, "profile_id": "personal-pid"}
                )
                self.assertIsNone(safe_unk)
                self.assertFalse(guard._profile_allowed(pid_unk, acct_unk))

                # Legitimate personal tab 20 with spoofed work connection_id -> safe_target strips spoofed conn!
                _, pid_ok, acct_ok, safe_ok = await guard._resolve_target_meta(
                    None, {"tab_id": 20, "connection_id": "work-conn", "page_document": "doc1"}
                )
                self.assertTrue(guard._profile_allowed(pid_ok, acct_ok))
                self.assertEqual(safe_ok["connection_id"], "pers-conn")
                self.assertEqual(safe_ok["page_document"], "doc1")

                # Profile-level target (tab_open) rejects conflicting work connection_id
                _, pid_bad_conn, _, safe_bad_conn = await guard._resolve_target_meta(
                    None, {"profile_id": "personal-pid", "connection_id": "work-conn"}
                )
                self.assertIsNone(pid_bad_conn)
                self.assertIsNone(safe_bad_conn)

                # Legitimate profile-level target (tab_open) for personal -> allowed with authoritative target
                _, pid_p, acct_p, safe_p = await guard._resolve_target_meta(None, {"profile_id": "personal-pid"})
                self.assertTrue(guard._profile_allowed(pid_p, acct_p))
                self.assertEqual(safe_p["connection_id"], "pers-conn")

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()

"""Tests for read-only web inbox triage in reach_guard.py and opt-in Vigil monitors."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aiohttp.test_utils import AioHTTPTestCase

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from agent_pack.apply import _build_sidecar_defs  # noqa: E402
from agent_pack.pack import load_local_config, load_pack, render_pack  # noqa: E402


def _load_reach_guard():
    path = REPO_ROOT / "packs" / "microsoft" / "sidecars" / "reach_guard.py"
    spec = importlib.util.spec_from_file_location("reach_guard_triage_test", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


rg = _load_reach_guard()


GOOGLE_SAMPLE_T1 = """
Messages
Start chat
Conversations list
55501
BankAlert: Your card expires soon. Reply STOP to opt out.
8 min
Alice Example
Picture
Saturday
Sat
Alex Example, Sam Example
Alex: Flight confirmation #ABC123 departs 3:59 PM
Saturday
Sat
Jordan Example
You: Sounds good
Friday
Fri
"""

GOOGLE_SAMPLE_T2 = GOOGLE_SAMPLE_T1.replace("8 min", "23 min").replace("Saturday", "Yesterday")

LINKEDIN_SAMPLE = """
Messaging
Conversation List
Attention screen reader users, messaging items continuously update.
Pat Taylor
Dec 18
Dec 18
Pat: Hi Alex, checking in on the open-source roadmap!
. Active conversation
. Press return to go to conversation details
Open the options list in your conversation with Alex and Pat Taylor
Casey Morgan
Dec 14
Dec 14
Casey: Great to connect! Let me know if you want to chat next week.
1
1 new notification
. Press return to go to conversation details
Open the options list in your conversation with Alex and Casey Morgan
Taylor Kim
Dec 11
Dec 11
You: Thanks for sharing!
. Press return to go to conversation details
Open the options list in your conversation with Alex and Taylor Kim
"""

MESSENGER_SAMPLE = """
Number of unread notifications
20+
Messenger
Skip to main content
Chats
More
All
Has new content
Unread
Groups
Communities
Robin Example
Unread message:
Messages and calls are secured with end-to-end encryption.
·
2d
Jamie, Chris
Chris reacted
to your message
·
1w
Dana Example
You: See you Saturday!
·
3w
"""


class WebInboxParserTests(unittest.TestCase):
    def test_google_messages_parser_strips_volatile_timestamps(self) -> None:
        items_t1 = rg._parse_google_messages(GOOGLE_SAMPLE_T1, 10)
        items_t2 = rg._parse_google_messages(GOOGLE_SAMPLE_T2, 10)
        items_t3 = rg._parse_google_messages(
            GOOGLE_SAMPLE_T1.replace("8 min", "8 minutes ago").replace("Friday", "2 months ago"),
            10,
        )
        self.assertEqual(items_t1, items_t2)
        self.assertEqual(items_t1, items_t3)
        self.assertEqual(len(items_t1), 4)
        self.assertEqual(items_t1[0]["sender"], "55501")
        self.assertIn("BankAlert", items_t1[0]["preview"])
        self.assertFalse(items_t1[0]["from_me"])
        self.assertEqual(items_t1[1]["sender"], "Alice Example")
        self.assertEqual(items_t1[1]["preview"], "Picture")
        self.assertEqual(items_t1[3]["sender"], "Jordan Example")
        self.assertTrue(items_t1[3]["from_me"])
        # Missing "Conversations list" header (e.g., loading screen) must return []
        self.assertEqual(rg._parse_google_messages("Loading Messages...\nPlease wait", 10), [])

    def test_linkedin_parser_detects_unread_and_from_me(self) -> None:
        with_trailing_pane = LINKEDIN_SAMPLE + "\nConversation details\nActive now\nWrite a message...\n"
        items = rg._parse_linkedin_messaging(with_trailing_pane, 10)
        self.assertEqual(len(items), 3)
        self.assertEqual(items[0]["sender"], "Pat Taylor")
        self.assertFalse(items[0]["unread"])
        self.assertEqual(items[1]["sender"], "Casey Morgan")
        self.assertTrue(items[1]["unread"])
        self.assertEqual(items[2]["sender"], "Taylor Kim")
        self.assertTrue(items[2]["from_me"])
        self.assertEqual(rg._parse_linkedin_messaging("Loading LinkedIn\nPlease wait", 10), [])

    def test_messenger_parser_handles_unread_e2ee_and_multiline_previews(self) -> None:
        items = rg._parse_facebook_messenger(MESSENGER_SAMPLE, 10)
        self.assertEqual(len(items), 3)
        self.assertEqual(items[0]["sender"], "Robin Example")
        self.assertTrue(items[0]["unread"])
        self.assertIn("End-to-end encrypted", items[0]["preview"])
        self.assertEqual(items[1]["sender"], "Jamie, Chris")
        self.assertEqual(items[1]["preview"], "Chris reacted to your message")
        self.assertFalse(items[1]["unread"])
        self.assertTrue(items[2]["from_me"])
        self.assertEqual(rg._parse_facebook_messenger("Loading Messenger\nPlease wait", 10), [])

    def test_strict_url_matching_blocks_spoofed_hosts(self) -> None:
        self.assertTrue(rg._url_matches_service("google_messages", "https://messages.google.com/web/conversations/1"))
        self.assertFalse(rg._url_matches_service("google_messages", "https://accounts.google.com/?continue=https://messages.google.com/web/"))
        self.assertFalse(rg._url_matches_service("linkedin_messaging", "https://evil.example/p?x=linkedin.com/messaging"))
        self.assertFalse(rg._url_matches_service("facebook_messenger", "https://evilmessenger.com/"))
        self.assertFalse(rg._url_matches_service("facebook_messenger", "https://www.facebook.com/login/?next=https://www.facebook.com/messages/"))
        self.assertTrue(rg._url_matches_service("facebook_messenger", "https://www.facebook.com/messages/t/123"))
        self.assertTrue(rg._url_matches_service("facebook_messenger", "https://www.messenger.com/t/123"))

    def test_badge_and_auth_wall_detection(self) -> None:
        self.assertEqual(rg._parse_unread_badge("(1) Google Messages for web"), 1)
        self.assertEqual(rg._parse_unread_badge("(20+) Messenger | Facebook"), 20)
        self.assertIsNone(rg._parse_unread_badge("Messaging | LinkedIn"))
        self.assertTrue(rg._detect_auth_wall("google_messages", "https://accounts.google.com/v3/signin", ""))
        self.assertTrue(rg._detect_auth_wall("linkedin_messaging", "https://www.linkedin.com/login", ""))
        self.assertTrue(rg._detect_auth_wall("facebook_messenger", "https://www.messenger.com/login.php", ""))
        self.assertFalse(rg._url_matches_service("facebook_messenger", "https://www.messenger.com/login.php"))
        self.assertTrue(rg._detect_auth_wall("facebook_messenger", "https://www.facebook.com/messages/", "Log in to Facebook"))
        self.assertFalse(rg._detect_auth_wall("facebook_messenger", "https://www.facebook.com/messages/", MESSENGER_SAMPLE))


class WebInboxPackWiringTests(unittest.TestCase):
    def test_triage_monitors_are_opt_in_and_reach_source_is_readonly_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inst_home = root / "inst"
            vigil_home = root / "vigil"
            (inst_home / "secrets").mkdir(parents=True)
            vigil_home.mkdir(parents=True)
            cfg_path = root / "local.toml"

            base_toml = (
                'pack = "packs/google-workspace"\n'
                f'repo_path = "{REPO_ROOT}"\n\n'
                "[instance]\n"
                'slug = "nova"\nname = "Nova"\n'
                f'agent_instance_home = "{inst_home}"\n'
                f'vigil_home = "{vigil_home}"\n\n'
                "[owner]\n"
                'name = "Alex"\nemail = "alex@example.com"\ntimezone = "America/Los_Angeles"\n\n'
                "[integrations]\n"
                "google_workspace = true\n"
                "reach_browser = true\n\n"
                "[integrations.reach_browser_config]\n"
                "port = 7334\n"
                f'link_file = "{inst_home / "secrets" / "link.json"}"\n'
            )

            # Without triage_services -> 0 web inbox monitors AND no Vigil reach-browser-source written
            cfg_path.write_text(base_toml, encoding="utf-8")
            local = load_local_config(cfg_path)
            rendered = render_pack(load_pack(REPO_ROOT / "packs" / "google-workspace"), local)
            mids = {m["id"] for m in rendered.monitors}
            self.assertNotIn("web-google-messages", mids)
            self.assertNotIn("web-linkedin-messaging", mids)
            self.assertNotIn("web-facebook-messenger", mids)
            _build_sidecar_defs(local, rendered, "linux")
            self.assertFalse((vigil_home / "secrets" / "reach-browser-source").exists())

            # With triage_services but NO allowed_profile_ids / allowed_accounts -> ValueError
            cfg_path.write_text(base_toml + 'triage_services = ["google_messages"]\n', encoding="utf-8")
            local_no_prof = load_local_config(cfg_path)
            rendered_no_prof = render_pack(load_pack(REPO_ROOT / "packs" / "google-workspace"), local_no_prof)
            with self.assertRaises(ValueError):
                _build_sidecar_defs(local_no_prof, rendered_no_prof, "linux")

            # Whitespace-only allowlist raises BEFORE writing any triage secrets or Vigil source
            cfg_path.write_text(
                base_toml + 'allowed_accounts = [" "]\ntriage_services = ["google_messages"]\n',
                encoding="utf-8",
            )
            local_blank = load_local_config(cfg_path)
            rendered_blank = render_pack(load_pack(REPO_ROOT / "packs" / "google-workspace"), local_blank)
            with self.assertRaises(ValueError):
                _build_sidecar_defs(local_blank, rendered_blank, "linux")
            self.assertFalse((inst_home / "secrets" / "reach-triage-token").exists())
            self.assertFalse((vigil_home / "secrets" / "reach-browser-source").exists())

            # With all 3 triage_services + allowed_accounts -> enables all 3 monitors + dedicated triage token
            cfg_path.write_text(
                base_toml
                + 'allowed_accounts = ["alex@example.com"]\n'
                + 'triage_services = ["google_messages", "linkedin_messaging", "facebook_messenger"]\n',
                encoding="utf-8",
            )
            local2 = load_local_config(cfg_path)
            rendered2 = render_pack(load_pack(REPO_ROOT / "packs" / "google-workspace"), local2)
            mids2 = {m["id"] for m in rendered2.monitors}
            self.assertTrue({"web-google-messages", "web-linkedin-messaging", "web-facebook-messenger"}.issubset(mids2))
            for m in rendered2.monitors:
                if m["id"].startswith("web-"):
                    self.assertEqual(m["tool"], "reach_web_inbox_triage")
                    self.assertEqual(m["source_secret"], "reach-browser-source")
                    self.assertNotIn("requires_triage_service", m)

            defs = _build_sidecar_defs(local2, rendered2, "linux")
            self.assertIn("REACH_TRIAGE_TOKEN_FILE", defs["reach_browser"].env)
            src_doc = json.loads((vigil_home / "secrets" / "reach-browser-source").read_text(encoding="utf-8"))
            self.assertEqual(src_doc["read_only_tools"], ["reach_web_inbox_triage"])
            self.assertEqual(src_doc["bearer_secret"], "reach-triage-auth")
            self.assertNotIn("reach_browser_act", src_doc["read_only_tools"])
            self.assertTrue((vigil_home / "secrets" / "reach-triage-auth").is_file())
            self.assertFalse((vigil_home / "secrets" / "reach-browser-auth").exists())

            # Unknown triage service -> clear ValueError
            cfg_path.write_text(
                base_toml + 'allowed_accounts = ["alex@example.com"]\ntriage_services = ["bogus_app"]\n',
                encoding="utf-8",
            )
            local_bad = load_local_config(cfg_path)
            rendered_bad = render_pack(load_pack(REPO_ROOT / "packs" / "google-workspace"), local_bad)
            with self.assertRaises(ValueError):
                _build_sidecar_defs(local_bad, rendered_bad, "linux")


class WebInboxMCPHandlerTests(AioHTTPTestCase):
    async def get_application(self):
        from aiohttp import web

        app = web.Application()
        app.on_startup.append(rg.on_startup)
        app.on_cleanup.append(rg.on_cleanup)
        app.router.add_post("/mcp", rg.handle_mcp)
        return app

    async def _rpc(self, payload: dict) -> dict:
        resp = await self.client.post(
            "/mcp",
            json=payload,
            headers={"Authorization": "Bearer test-guard-token"},
        )
        self.assertEqual(resp.status, 200)
        return await resp.json()

    async def test_triage_fast_path_and_background_close(self) -> None:
        calls: list[tuple[str, dict]] = []

        async def fake_upstream(session, method, params, request_id=None):
            calls.append((method, params))
            if method == "browser.profiles":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {
                        "profile_id": "allowed-prof",
                        "connection_id": "conn-1",
                        "account": "alex@example.com",
                        "connected": True,
                        "target": {"kind": "browser", "route": "browser_extension", "profile_id": "allowed-prof", "connection_id": "conn-1"},
                    },
                    {
                        "profile_id": "work-prof",
                        "connection_id": "conn-2",
                        "account": "alex@corp.example",
                        "connected": True,
                        "target": {"kind": "browser", "route": "browser_extension", "profile_id": "work-prof", "connection_id": "conn-2"},
                    },
                ])}]}
            if method == "browser.targets":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {
                        "id": "extension_allowed-prof_10",
                        "tab_id": 10,
                        "profile_id": "allowed-prof",
                        "url": "https://messages.google.com/web/conversations/1",
                        "title": "(1) Google Messages for web",
                        "target": {"kind": "browser", "route": "browser_extension", "id": "extension_allowed-prof_10", "tab_id": 10, "profile_id": "allowed-prof", "connection_id": "conn-1"},
                    },
                    {
                        "id": "extension_allowed-prof_20",
                        "tab_id": 20,
                        "profile_id": "allowed-prof",
                        "url": "https://www.linkedin.com/messaging/",
                        "title": "(2) Messaging | LinkedIn",
                        "target": {"kind": "browser", "route": "browser_extension", "id": "extension_allowed-prof_20", "tab_id": 20, "profile_id": "allowed-prof", "connection_id": "conn-1"},
                    },
                ])}]}
            if method == "browser.observe":
                tid = (params.get("target") or {}).get("tab_id")
                if tid == 10:
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({
                        "url": "https://messages.google.com/web/conversations/1",
                        "title": "(1) Google Messages for web",
                        "text": GOOGLE_SAMPLE_T1,
                    })}]}
                if tid == 20:
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({
                        "error": {"code": "would_wake", "message": "discarded"},
                    })}]}
                if tid == 999:
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({
                        "url": "https://www.linkedin.com/messaging/",
                        "title": "(2) Messaging | LinkedIn",
                        "text": LINKEDIN_SAMPLE,
                        "work": {"incarnation": "inc1", "generations": {"device": 1}},
                    })}]}
            if method == "browser.action":
                act = params.get("action")
                if act == "tab_open":
                    if "work" not in params:
                        return {"isError": False, "content": [{"type": "text", "text": json.dumps({
                            "result": {"status": "not_started", "code": "reobserve_required", "effect": "none", "work": {"incarnation": "inc1", "generations": {"device": 1}}}
                        })}]}
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({
                        "result": {"status": "completed", "result": {"tab_id": 999, "active": False}}
                    })}]}
                if act == "tab_close":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed"}})}]}
            raise AssertionError(f"Unexpected call {method} {params}")

        async def fast_sleep(_delay):
            return None

        with (
            patch.object(rg, "_load_guard_token", return_value="test-guard-token"),
            patch.object(rg, "ALLOWED_PROFILE_IDS", frozenset({"allowed-prof"})),
            patch.object(rg, "ALLOWED_ACCOUNTS", frozenset({"alex@example.com"})),
            patch.object(rg, "_upstream_call", side_effect=fake_upstream),
            patch.object(asyncio, "sleep", side_effect=fast_sleep),
        ):
            # 1. tools/list advertises reach_web_inbox_triage as strictly read-only
            tl = await self._rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            tool = next(t for t in tl["result"]["tools"] if t["name"] == "reach_web_inbox_triage")
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["destructiveHint"])

            # 2. Google Messages uses fast path (0 browser.action calls)
            gm = await self._rpc({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "google_messages"}},
            })
            self.assertFalse(gm["result"]["isError"])
            gm_data = json.loads(gm["result"]["content"][0]["text"])
            self.assertEqual(gm_data["tab_mode"], "existing_tab")
            self.assertEqual(len(gm_data["items"]), 4)
            self.assertFalse(any(m == "browser.action" for m, _ in calls))

            # 3. Sleeping LinkedIn tab falls back to background tab_open(active=False) -> observe -> tab_close
            calls.clear()
            li = await self._rpc({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "linkedin_messaging"}},
            })
            self.assertFalse(li["result"]["isError"])
            li_data = json.loads(li["result"]["content"][0]["text"])
            self.assertEqual(li_data["tab_mode"], "background_tab")
            self.assertEqual(len(li_data["items"]), 3)
            actions = [p.get("action") for m, p in calls if m == "browser.action"]
            self.assertEqual(actions, ["tab_open", "tab_open", "tab_close"])
            open_calls = [p for m, p in calls if m == "browser.action" and p.get("action") == "tab_open"]
            self.assertTrue(all(p["params"]["active"] is False for p in open_calls))
            self.assertTrue(all(p["target"]["profile_id"] == "allowed-prof" for p in open_calls))

    async def test_triage_denylist_redirect_returns_auth_required_and_closes_tab(self) -> None:
        closed_tabs: list[int] = []

        async def fake_upstream(session, method, params, request_id=None):
            if method == "browser.profiles":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"profile_id": "p1", "connection_id": "c1", "account": "a@example.com", "connected": True,
                     "target": {"kind": "browser", "route": "browser_extension", "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.targets":
                return {"isError": False, "content": [{"type": "text", "text": "[]"}]}
            if method == "browser.action":
                if params.get("action") == "tab_open":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed", "result": {"tab_id": 777}}})}]}
                if params.get("action") == "tab_close":
                    closed_tabs.append((params.get("target") or {}).get("tab_id"))
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed"}})}]}
            if method == "browser.observe":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps({"error": {"code": "denied", "message": "Refused by denylist"}})}]}
            raise AssertionError(f"Unexpected {method}")

        async def fast_sleep(_delay):
            return None

        with (
            patch.object(rg, "_load_guard_token", return_value="test-guard-token"),
            patch.object(rg, "ALLOWED_PROFILE_IDS", frozenset({"p1"})),
            patch.object(rg, "ALLOWED_ACCOUNTS", frozenset()),
            patch.object(rg, "_upstream_call", side_effect=fake_upstream),
            patch.object(asyncio, "sleep", side_effect=fast_sleep),
        ):
            res = await self._rpc({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "google_messages"}},
            })
            self.assertFalse(res["result"]["isError"])
            data = json.loads(res["result"]["content"][0]["text"])
            self.assertEqual(data["status"], "auth_required")
            self.assertEqual(closed_tabs, [777])

            bad = await self._rpc({
                "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "invalid_svc"}},
            })
            self.assertTrue(bad["result"]["isError"])

    async def test_triage_token_scoping_and_failed_tab_close_reported(self) -> None:
        close_attempts = 0

        async def fake_upstream(session, method, params, request_id=None):
            nonlocal close_attempts
            if method == "browser.profiles":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"profile_id": "p1", "connection_id": "c1", "account": "a@example.com", "connected": True,
                     "target": {"kind": "browser", "route": "browser_extension", "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.targets":
                # Include spoofed URL that must be skipped by fast path
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"id": "extension_p1_55", "tab_id": 55, "profile_id": "p1",
                     "url": "https://evil.example/p?x=linkedin.com/messaging",
                     "target": {"kind": "browser", "route": "browser_extension", "id": "extension_p1_55", "tab_id": 55, "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.action":
                if params.get("action") == "tab_open":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed", "result": {"tab_id": 888}}})}]}
                if params.get("action") == "tab_close":
                    close_attempts += 1
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "failed"}})}]}
            if method == "browser.observe":
                self.assertEqual((params.get("target") or {}).get("tab_id"), 888)
                return {"isError": False, "content": [{"type": "text", "text": json.dumps({
                    "url": "https://www.linkedin.com/messaging/",
                    "title": "(2) Messaging | LinkedIn",
                    "text": LINKEDIN_SAMPLE,
                })}]}
            raise AssertionError(f"Unexpected {method}")

        async def fast_sleep(_delay):
            return None

        with (
            patch.object(rg, "_load_guard_token", return_value="main-token"),
            patch.object(rg, "_load_triage_token", return_value="triage-only-token"),
            patch.object(rg, "ALLOWED_PROFILE_IDS", frozenset({"p1"})),
            patch.object(rg, "ALLOWED_ACCOUNTS", frozenset()),
            patch.object(rg, "_upstream_call", side_effect=fake_upstream),
            patch.object(asyncio, "sleep", side_effect=fast_sleep),
        ):
            # Scoped triage token only sees reach_web_inbox_triage and cannot call reach_browser_act
            resp_list = await self.client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                headers={"Authorization": "Bearer triage-only-token"},
            )
            tools = (await resp_list.json())["result"]["tools"]
            self.assertEqual([t["name"] for t in tools], ["reach_web_inbox_triage"])

            resp_denied = await self.client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "reach_browser_act", "arguments": {"method": "browser.open", "params": {"url": "https://example.com"}}}},
                headers={"Authorization": "Bearer triage-only-token"},
            )
            self.assertTrue((await resp_denied.json())["result"]["isError"])

            # Triage call skips spoofed evil.example tab, retries tab_close twice, and reports tab_close_failed=True
            resp_ok = await self.client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                      "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "linkedin_messaging"}}},
                headers={"Authorization": "Bearer triage-only-token"},
            )
            body = await resp_ok.json()
            self.assertFalse(body["result"]["isError"])
            data = json.loads(body["result"]["content"][0]["text"])
            self.assertEqual(data["tab_mode"], "background_tab")
            self.assertTrue(data["tab_close_failed"])
            self.assertEqual(close_attempts, 2)

            # service="all" also propagates tab_close_failed inside per-service metadata
            resp_all = await self.client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                      "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "all"}}},
                headers={"Authorization": "Bearer triage-only-token"},
            )
            all_data = json.loads((await resp_all.json())["result"]["content"][0]["text"])
            self.assertTrue(all_data["services"]["linkedin_messaging"]["tab_close_failed"])

    async def test_triage_rejects_missing_url_unconfirmed_parse_and_preserves_close_failure_on_exc(self) -> None:
        # Case A: Observation omits URL on fast path AND background path only parses once then navigates away
        poll_n = 0

        async def fake_unconfirmed(session, method, params, request_id=None):
            nonlocal poll_n
            if method == "browser.profiles":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"profile_id": "p1", "connection_id": "c1", "account": "a@example.com", "connected": True,
                     "target": {"kind": "browser", "route": "browser_extension", "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.targets":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"id": "extension_p1_10", "tab_id": 10, "profile_id": "p1",
                     "url": "https://messages.google.com/web/conversations/1",
                     "target": {"kind": "browser", "route": "browser_extension", "id": "extension_p1_10", "tab_id": 10, "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.action":
                if params.get("action") == "tab_open":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed", "result": {"tab_id": 500}}})}]}
                if params.get("action") == "tab_close":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed"}})}]}
            if method == "browser.observe":
                tid = (params.get("target") or {}).get("tab_id")
                if tid == 10:
                    # Missing URL must NOT be accepted on fast path
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"text": GOOGLE_SAMPLE_T1})}]}
                poll_n += 1
                if poll_n == 1:
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"url": "https://messages.google.com/web/", "text": GOOGLE_SAMPLE_T1})}]}
                return {"isError": False, "content": [{"type": "text", "text": json.dumps({"url": "https://other.example/", "text": GOOGLE_SAMPLE_T1})}]}
            raise AssertionError(f"Unexpected {method}")

        # Case B: Background observe raises AND tab_close also fails -> error preserves both
        async def fake_boom(session, method, params, request_id=None):
            if method == "browser.profiles":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"profile_id": "p1", "connection_id": "c1", "account": "a@example.com", "connected": True,
                     "target": {"kind": "browser", "route": "browser_extension", "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.targets":
                return {"isError": False, "content": [{"type": "text", "text": "[]"}]}
            if method == "browser.action":
                if params.get("action") == "tab_open":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed", "result": {"tab_id": 501}}})}]}
                if params.get("action") == "tab_close":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "failed"}})}]}
            if method == "browser.observe":
                raise RuntimeError("upstream socket dropped")
            raise AssertionError(f"Unexpected {method}")

        async def fast_sleep(_delay):
            return None

        with (
            patch.object(rg, "_load_guard_token", return_value="test-guard-token"),
            patch.object(rg, "ALLOWED_PROFILE_IDS", frozenset({"p1"})),
            patch.object(rg, "ALLOWED_ACCOUNTS", frozenset()),
            patch.object(asyncio, "sleep", side_effect=fast_sleep),
        ):
            with patch.object(rg, "_upstream_call", side_effect=fake_unconfirmed):
                r1 = await self._rpc({
                    "jsonrpc": "2.0", "id": 20, "method": "tools/call",
                    "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "google_messages"}},
                })
                self.assertTrue(r1["result"]["isError"])
                self.assertIn("Timed out", r1["result"]["content"][0]["text"])

            with patch.object(rg, "_upstream_call", side_effect=fake_boom):
                r2 = await self._rpc({
                    "jsonrpc": "2.0", "id": 21, "method": "tools/call",
                    "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "google_messages"}},
                })
                self.assertTrue(r2["result"]["isError"])
                err_txt = r2["result"]["content"][0]["text"]
                self.assertIn("upstream socket dropped", err_txt)
                self.assertIn("tab_close_failed=True", err_txt)

    async def test_interleaved_polls_triage_empty_allowlist_and_all_long_error_close_flag(self) -> None:
        # 1. Triage-only token with empty allowlist must be refused before any upstream call
        upstream_called = False

        async def should_not_call(*_a, **_kw):
            nonlocal upstream_called
            upstream_called = True
            raise AssertionError("upstream must not be called")

        with (
            patch.object(rg, "_load_guard_token", return_value="main-tok"),
            patch.object(rg, "_load_triage_token", return_value="triage-tok"),
            patch.object(rg, "ALLOWED_PROFILE_IDS", frozenset()),
            patch.object(rg, "ALLOWED_ACCOUNTS", frozenset()),
            patch.object(rg, "_upstream_call", side_effect=should_not_call),
        ):
            r_no_allow = await self.client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 30, "method": "tools/call",
                      "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "google_messages"}}},
                headers={"Authorization": "Bearer triage-tok"},
            )
            self.assertTrue((await r_no_allow.json())["result"]["isError"])
            self.assertFalse(upstream_called)

        # 2. Interleaved polls (good, mismatch, good, empty, good, error) must reset prev_items and time out
        seq = [
            {"url": "https://messages.google.com/web/", "text": GOOGLE_SAMPLE_T1},
            {"url": "https://other.example/", "text": GOOGLE_SAMPLE_T1},
            {"url": "https://messages.google.com/web/", "text": GOOGLE_SAMPLE_T1},
            {"url": "https://messages.google.com/web/", "text": "Loading..."},
            {"url": "https://messages.google.com/web/", "text": GOOGLE_SAMPLE_T1},
            {"error": {"code": "transient", "message": "busy"}},
        ]
        idx = 0

        async def fake_interleaved(session, method, params, request_id=None):
            nonlocal idx
            if method == "browser.profiles":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"profile_id": "p1", "connection_id": "c1", "account": "a@example.com", "connected": True,
                     "target": {"kind": "browser", "route": "browser_extension", "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.targets":
                return {"isError": False, "content": [{"type": "text", "text": "[]"}]}
            if method == "browser.action":
                if params.get("action") == "tab_open":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed", "result": {"tab_id": 600}}})}]}
                return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed"}})}]}
            if method == "browser.observe":
                item = seq[idx]
                idx += 1
                return {"isError": False, "content": [{"type": "text", "text": json.dumps(item)}]}
            raise AssertionError(f"Unexpected {method}")

        # 3. service="all" preserves structured tab_close_failed=True even when exception message > 250 chars
        async def fake_all_long_err(session, method, params, request_id=None):
            if method == "browser.profiles":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"profile_id": "p1", "connection_id": "c1", "account": "a@example.com", "connected": True,
                     "target": {"kind": "browser", "route": "browser_extension", "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.targets":
                return {"isError": False, "content": [{"type": "text", "text": json.dumps([
                    {"id": "extension_p1_10", "tab_id": 10, "profile_id": "p1",
                     "url": "https://messages.google.com/web/conversations/1",
                     "target": {"kind": "browser", "route": "browser_extension", "id": "extension_p1_10", "tab_id": 10, "profile_id": "p1", "connection_id": "c1"}},
                ])}]}
            if method == "browser.action":
                if params.get("action") == "tab_open":
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "completed", "result": {"tab_id": 601}}})}]}
                return {"isError": False, "content": [{"type": "text", "text": json.dumps({"result": {"status": "failed"}})}]}
            if method == "browser.observe":
                if (params.get("target") or {}).get("tab_id") == 10:
                    return {"isError": False, "content": [{"type": "text", "text": json.dumps({"url": "https://messages.google.com/web/conversations/1", "text": GOOGLE_SAMPLE_T1})}]}
                raise RuntimeError("x" * 260)
            raise AssertionError(f"Unexpected {method}")

        async def fast_sleep(_delay):
            return None

        with (
            patch.object(rg, "_load_guard_token", return_value="test-guard-token"),
            patch.object(rg, "ALLOWED_PROFILE_IDS", frozenset({"p1"})),
            patch.object(rg, "ALLOWED_ACCOUNTS", frozenset()),
            patch.object(asyncio, "sleep", side_effect=fast_sleep),
        ):
            with patch.object(rg, "_upstream_call", side_effect=fake_interleaved):
                r_int = await self._rpc({
                    "jsonrpc": "2.0", "id": 31, "method": "tools/call",
                    "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "google_messages"}},
                })
                self.assertTrue(r_int["result"]["isError"])
                self.assertIn("Timed out", r_int["result"]["content"][0]["text"])

            with patch.object(rg, "_upstream_call", side_effect=fake_all_long_err):
                r_all = await self._rpc({
                    "jsonrpc": "2.0", "id": 32, "method": "tools/call",
                    "params": {"name": "reach_web_inbox_triage", "arguments": {"service": "all"}},
                })
                self.assertFalse(r_all["result"]["isError"])
                data = json.loads(r_all["result"]["content"][0]["text"])
                self.assertEqual(data["services"]["linkedin_messaging"]["status"], "error")
                self.assertTrue(data["services"]["linkedin_messaging"]["tab_close_failed"])


if __name__ == "__main__":
    unittest.main()

"""Tests for packs/google-workspace, generic monitor arguments, and google_workspace_mcp.py."""
from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import os
from pathlib import Path
import time
import tomllib
import unittest

from agent_pack.apply import apply_instance
from agent_pack.pack import load_local_config, load_pack, render_pack

REPO_ROOT = Path(__file__).resolve().parents[1]
SIDECAR_PATH = REPO_ROOT / "packs" / "google-workspace" / "sidecars" / "google_workspace_mcp.py"


def _load_sidecar():
    spec = importlib.util.spec_from_file_location("google_workspace_mcp", SIDECAR_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class GoogleWorkspacePackTests(unittest.TestCase):
    def test_pack_loads_extends_and_applies_cleanly(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_root = root / "config"
            inst_home = root / "agent-instance"
            vigil_home = root / "vigil"
            svc_dir = root / "systemd"
            (inst_home / "secrets").mkdir(parents=True)
            (vigil_home / "secrets").mkdir(parents=True)
            (vigil_home / "engine" / "home").mkdir(parents=True)
            (inst_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (vigil_home / "engine" / "home" / "runtime.json").write_text(
                json.dumps({"trusted_mcp_readonly_urls": []}),
                encoding="utf-8",
            )
            (vigil_home / "vigil.toml").write_text(
                'schema = 1\n\n[agent]\nname = "CLU"\n\n[owner]\nname = "Alex"\n',
                encoding="utf-8",
            )
            (cfg_root / "clu").mkdir(parents=True)
            (cfg_root / "clu" / "local.toml").write_text(
                f"""
pack = "packs/google-workspace"
repo_path = "{REPO_ROOT}"

[instance]
slug = "clu"
name = "CLU"
agent_instance_home = "{inst_home}"
vigil_home = "{vigil_home}"

[owner]
name = "Alex"
email = "alex@example.com"
timezone = "America/Los_Angeles"

[integrations]
google_workspace = true
github = true

[integrations.github_config]
repos = ["alex/*"]
""".strip() + "\n",
                encoding="utf-8",
            )

            local = load_local_config(cfg_root / "clu" / "local.toml")
            pack = load_pack(local.repo_path / local.pack)
            rendered = render_pack(pack, local)
            self.assertEqual(pack.id, "google-workspace-assistant")
            self.assertIn("You are CLU, Alex's personal executive", rendered.instructions)
            self.assertIn("Google Workspace & personal life operating practices:", rendered.instructions)
            self.assertEqual({m["id"] for m in rendered.monitors}, {"gmail-inbox", "gcal-upcoming"})
            self.assertIn("google_workspace", rendered.sidecars)

            res = apply_instance(
                "clu",
                config_root=cfg_root,
                service_dir=svc_dir,
                manage_services=False,
                use_live_cli=False,
                platform_override="linux",
            )
            self.assertFalse(res.incomplete)

            # Sidecar script installed
            self.assertTrue((inst_home / "tools" / "google_workspace_mcp.py").is_file())
            # Vigil secrets synced (bearer auth + source enrollment JSON)
            self.assertTrue((vigil_home / "secrets" / "google-workspace-auth").is_file())
            src_doc = json.loads((vigil_home / "secrets" / "google-workspace-source").read_text(encoding="utf-8"))
            self.assertEqual(src_doc["type"], "http")
            self.assertEqual(src_doc["url"], "http://127.0.0.1:47920/mcp")
            self.assertEqual(src_doc["bearer_secret"], "google-workspace-auth")
            self.assertEqual(src_doc["read_only_tools"], ["gmail_list_messages", "calendar_list_events"])

            # Vigil monitors valid TOML with generic arguments (including multi-account "all")
            vdoc = tomllib.loads((vigil_home / "vigil.toml").read_text(encoding="utf-8"))
            by_id = {m["id"]: m for m in vdoc["monitors"]}
            self.assertEqual(by_id["gmail-inbox"]["arguments"], {"account": "all", "query": "in:inbox", "max_results": 15})
            self.assertEqual(by_id["gcal-upcoming"]["arguments"], {"account": "all", "days_ahead": 7, "max_results": 20})
            self.assertEqual(by_id["gmail-inbox"]["compared_path"], "/items")

            # Runtime trust updated
            rt = json.loads((vigil_home / "engine" / "home" / "runtime.json").read_text(encoding="utf-8"))
            self.assertIn("http://127.0.0.1:47920/mcp", rt["trusted_mcp_readonly_urls"])

            # Systemd service generated
            unit = (svc_dir / "agent-pack-clu-google-workspace-mcp.service").read_text(encoding="utf-8")
            self.assertIn("GOOGLE_MCP_PORT=47920", unit)
            self.assertIn("GOOGLE_CLIENT_SECRET_FILE=", unit)
            self.assertIn("google_workspace_mcp.py", unit)

    def test_toml_value_key_quoting_and_missing_vigil_secrets_dir(self) -> None:
        import tempfile
        from agent_pack.apply import _resolve_pack_asset, _toml_value

        rendered = _toml_value({"a.b": 1, "space key": "x", "plain_key": True})
        parsed = tomllib.loads(f"args = {rendered}\n")["args"]
        self.assertEqual(parsed, {"a.b": 1, "space key": "x", "plain_key": True})
        with self.assertRaises(ValueError):
            _toml_value({"bad": float("nan")})
        with self.assertRaises(ValueError):
            _resolve_pack_asset(REPO_ROOT / "packs" / "google-workspace", "../../README.md", REPO_ROOT / "packs")

        # apply_instance creates vigil/secrets if vigil_home exists without secrets/
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_root = root / "config"
            inst_home = root / "agent-instance"
            vigil_home = root / "vigil"
            inst_home.mkdir(parents=True)
            vigil_home.mkdir(parents=True)  # note: no secrets/ subdir precreated
            (inst_home / "config.json").write_text(
                json.dumps({"revision": 1, "config": {"instructions": "", "tool_connections": []}}),
                encoding="utf-8",
            )
            (vigil_home / "vigil.toml").write_text('schema = 1\n[agent]\nname = "CLU"\n', encoding="utf-8")
            (cfg_root / "clu").mkdir(parents=True)
            (cfg_root / "clu" / "local.toml").write_text(
                f'pack = "packs/google-workspace"\nrepo_path = "{REPO_ROOT}"\n[instance]\nslug = "clu"\nname = "CLU"\nagent_instance_home = "{inst_home}"\nvigil_home = "{vigil_home}"\n[owner]\nname = "Alex"\n[integrations]\ngoogle_workspace = true\n',
                encoding="utf-8",
            )
            apply_instance(
                "clu",
                config_root=cfg_root,
                service_dir=root / "svc",
                manage_services=False,
                use_live_cli=False,
                platform_override="linux",
            )
            self.assertTrue((vigil_home / "secrets" / "google-workspace-source").is_file())
            self.assertTrue((vigil_home / "secrets" / "google-workspace-auth").is_file())


class GoogleWorkspaceSidecarTests(unittest.TestCase):
    def test_mcp_auth_annotations_and_mocked_tools(self) -> None:
        try:
            from aiohttp.test_utils import TestClient, TestServer
        except Exception:
            self.skipTest("aiohttp not installed in this python environment")

        mod = _load_sidecar()
        import tempfile

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                tok_file = root / "token"
                tok_file.write_text("secret-bearer-token\n", encoding="utf-8")
                oauth_file = root / "oauth.json"

                class FakeResp:
                    def __init__(self, status: int, body: object) -> None:
                        self.status = status
                        self._body = body

                    async def __aenter__(self):
                        return self

                    async def __aexit__(self, *a):
                        return False

                    async def json(self, content_type=None):
                        return self._body

                    async def text(self):
                        return json.dumps(self._body) if not isinstance(self._body, str) else self._body

                    async def read(self):
                        return self._body if isinstance(self._body, bytes) else str(self._body).encode("utf-8")

                sent_calls: list[tuple[str, str, dict | None]] = []

                class FakeSession:
                    def post(self, url, data=None, timeout=None):
                        sent_calls.append(("POST", url, data))
                        return FakeResp(200, {"access_token": "fresh-tok", "expires_in": 3600})

                    def request(self, method, url, headers=None, params=None, json=None, timeout=None):
                        assert headers["Authorization"] == "Bearer fresh-tok"
                        sent_calls.append((method, url, json))
                        if url.endswith("/messages"):
                            return FakeResp(200, {"messages": [{"id": "m1", "threadId": "t1"}]})
                        if url.endswith("/messages/m1"):
                            return FakeResp(
                                200,
                                {
                                    "id": "m1",
                                    "threadId": "t1",
                                    "labelIds": ["INBOX", "UNREAD"],
                                    "snippet": "Dinner tonight?",
                                    "payload": {
                                        "headers": [
                                            {"name": "Subject", "value": "Dinner"},
                                            {"name": "From", "value": "Sam <sam@example.com>"},
                                            {"name": "To", "value": "alex@example.com"},
                                            {"name": "Date", "value": "Fri, 18 Dec 2026 17:00:00 -0800"},
                                        ]
                                    },
                                },
                            )
                        if "/events" in url:
                            return FakeResp(
                                200,
                                {
                                    "items": [
                                        {
                                            "id": "ev1",
                                            "summary": "Dentist",
                                            "status": "confirmed",
                                            "start": {"dateTime": "2026-12-20T10:00:00-08:00"},
                                            "end": {"dateTime": "2026-12-20T11:00:00-08:00"},
                                            "organizer": {"email": "clinic@example.com"},
                                            "attendees": [{"email": "alex@example.com", "self": True, "responseStatus": "accepted"}],
                                        }
                                    ]
                                },
                            )
                        if url.endswith("/files/f1"):
                            return FakeResp(200, {"id": "f1", "name": "Trip Plan", "mimeType": "application/vnd.google-apps.document"})
                        if url.endswith("/files/f1/export"):
                            return FakeResp(200, b"Flight at 9am")
                        if url.endswith("/drafts"):
                            return FakeResp(200, {"id": "d1", "message": {"id": "md1", "threadId": "t1"}})
                        raise AssertionError(f"Unexpected URL: {method} {url}")

                    async def close(self):
                        return None

                app = mod.build_app(oauth_file, tok_file, http_session=FakeSession())
                async with TestClient(TestServer(app)) as client:
                    # 1. Missing, wrong, or non-ASCII bearer token -> 401; non-object JSON -> 400
                    r0 = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                    self.assertEqual(r0.status, 401)
                    r0b = await client.post("/mcp", headers={"Authorization": "Bearer wrong"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                    self.assertEqual(r0b.status, 401)
                    r0c = await client.post("/mcp", headers={"Authorization": "Bearer café"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                    self.assertEqual(r0c.status, 401)
                    hdrs = {"Authorization": "Bearer secret-bearer-token"}
                    r_arr = await client.post("/mcp", headers=hdrs, json=[1, 2, 3])
                    self.assertEqual(r_arr.status, 400)

                    # 1b. Missing required arg returns isError (not -32601 Unknown tool); unknown tool returns -32601
                    r_miss = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "gmail_get_message", "arguments": {}}},
                    )
                    j_miss = await r_miss.json()
                    self.assertIn("result", j_miss)
                    self.assertTrue(j_miss["result"]["isError"])
                    self.assertIn("Missing required argument", j_miss["result"]["content"][0]["text"])
                    r_unk = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}},
                    )
                    self.assertEqual((await r_unk.json())["error"]["code"], -32601)

                    # 2. tools/list has strict readOnlyHint separation
                    r1 = await client.post("/mcp", headers=hdrs, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                    self.assertEqual(r1.status, 200)
                    tools = (await r1.json())["result"]["tools"]
                    by_name = {t["name"]: t for t in tools}
                    self.assertEqual(len(tools), 21)
                    self.assertTrue(by_name["gmail_list_messages"]["annotations"]["readOnlyHint"])
                    self.assertTrue(by_name["calendar_list_events"]["annotations"]["readOnlyHint"])
                    self.assertTrue(by_name["drive_get_file"]["annotations"]["readOnlyHint"])
                    self.assertFalse(by_name["gmail_send_message"]["annotations"]["readOnlyHint"])
                    self.assertFalse(by_name["gmail_create_draft"]["annotations"]["readOnlyHint"])
                    self.assertFalse(by_name["calendar_respond_event"]["annotations"]["readOnlyHint"])

                    # 3. Unauthenticated account gives actionable error
                    r2 = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "gmail_list_messages", "arguments": {}}},
                    )
                    res2 = (await r2.json())["result"]
                    self.assertTrue(res2["isError"])
                    self.assertIn("No Google account is authorized yet", res2["content"][0]["text"])

                    # 4. Seed expired token -> verify refresh + Gmail/Calendar/Drive/Draft calls
                    oauth_file.write_text(
                        json.dumps({
                            "default_account": "personal",
                            "accounts": {
                                "personal": {
                                    "email": "alex@example.com",
                                    "client_id": "cid",
                                    "client_secret": "csec",
                                    "access_token": "expired",
                                    "refresh_token": "rtok",
                                    "expires_at": time.time() - 60,
                                    "scopes": mod.DEFAULT_SCOPES,
                                }
                            },
                        }),
                        encoding="utf-8",
                    )

                    # Call gmail_list_messages (triggers token refresh!)
                    r3 = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "gmail_list_messages", "arguments": {"query": "in:inbox", "max_results": 5}},
                        },
                    )
                    sc3 = (await r3.json())["result"]["structuredContent"]
                    self.assertEqual(sc3["account"], "personal")
                    self.assertEqual(sc3["items"][0]["subject"], "Dinner")
                    self.assertTrue(sc3["items"][0]["unread"])
                    # Persisted refreshed token
                    persisted = json.loads(oauth_file.read_text(encoding="utf-8"))
                    self.assertEqual(persisted["accounts"]["personal"]["access_token"], "fresh-tok")

                    # Call calendar_list_events
                    r4 = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "calendar_list_events", "arguments": {"days_ahead": 7}},
                        },
                    )
                    sc4 = (await r4.json())["result"]["structuredContent"]
                    self.assertEqual(sc4["items"][0]["summary"], "Dentist")
                    self.assertEqual(sc4["items"][0]["my_response_status"], "accepted")

                    # Call drive_get_file
                    r5 = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {"name": "drive_get_file", "arguments": {"file_id": "f1"}},
                        },
                    )
                    sc5 = (await r5.json())["result"]["structuredContent"]
                    self.assertEqual(sc5["content"], "Flight at 9am")

                    # Call gmail_create_draft
                    r6 = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 6,
                            "method": "tools/call",
                            "params": {
                                "name": "gmail_create_draft",
                                "arguments": {
                                    "to": "sam@example.com",
                                    "subject": "Re: Dinner",
                                    "body": "Sounds great!",
                                    "thread_id": "t1",
                                    "in_reply_to": "<orig@example.com>",
                                },
                            },
                        },
                    )
                    sc6 = (await r6.json())["result"]["structuredContent"]
                    self.assertEqual(sc6["draft_id"], "d1")
                    draft_payload = next(c[2] for c in sent_calls if c[1].endswith("/drafts"))
                    raw_msg = base64.urlsafe_b64decode(draft_payload["message"]["raw"] + "==").decode("utf-8")
                    self.assertIn("In-Reply-To: <orig@example.com>", raw_msg)

        asyncio.run(_run())

    def test_hardening_regressions(self) -> None:
        try:
            import aiohttp  # noqa: F401
        except Exception:
            self.skipTest("aiohttp not installed in this python environment")

        mod = _load_sidecar()
        import tempfile

        # 1. Linear-time HTML stripping on pathological repeated <script
        t0 = time.monotonic()
        stripped = mod._strip_html("<script" * 20_000 + "<p>Hello</p>")
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertIn("Hello", stripped)

        # 2. MIME header injection rejection across all header fields
        for bad_kw in (
            {"to": "a@b.com\r\nBcc: evil@x.com", "subject": "ok", "body": "hi"},
            {"to": "a@b.com", "subject": "ok\nInjected: 1", "body": "hi"},
            {"to": "a@b.com", "subject": "ok", "body": "hi", "cc": "c@d.com\rX: 1"},
            {"to": "a@b.com", "subject": "ok", "body": "hi", "bcc": "c@d.com\nX: 1"},
            {"to": "a@b.com", "subject": "ok", "body": "hi", "in_reply_to": "<id>\r\nX: 1"},
        ):
            with self.assertRaises(ValueError):
                mod._build_rfc2822(**bad_kw)

        # 3. Drive escaping handles both backslash and single quote
        self.assertEqual(mod._escape_drive_literal("a\\'b"), "a\\\\\\'b")

        # 4. Concurrent multi-account refresh preserves both tokens + empty 500 raises GoogleAPIError
        async def _async_checks() -> None:
            with tempfile.TemporaryDirectory() as td:
                oauth_file = Path(td) / "oauth.json"
                oauth_file.write_text(
                    json.dumps({
                        "default_account": "a",
                        "accounts": {
                            "a": {"email": "a@example.com", "client_id": "cid", "client_secret": "s", "access_token": "old-a", "refresh_token": "ra", "expires_at": 0},
                            "b": {"email": "b@example.com", "client_id": "cid", "client_secret": "s", "access_token": "old-b", "refresh_token": "rb", "expires_at": 0},
                        },
                    }),
                    encoding="utf-8",
                )
                store = mod.GoogleAuthStore(oauth_file)

                class SlowRefreshResp:
                    def __init__(self, tok: str, delay: float) -> None:
                        self.status = 200
                        self._tok = tok
                        self._delay = delay

                    async def __aenter__(self):
                        await asyncio.sleep(self._delay)
                        return self

                    async def __aexit__(self, *a):
                        return False

                    async def json(self, content_type=None):
                        return {"access_token": self._tok, "expires_in": 3600}

                class EmptyErrResp:
                    status = 502

                    async def __aenter__(self):
                        return self

                    async def __aexit__(self, *a):
                        return False

                    async def text(self):
                        return ""

                class MockSess:
                    def post(self, url, data=None, timeout=None):
                        if data["refresh_token"] == "ra":
                            return SlowRefreshResp("fresh-a", 0.05)
                        return SlowRefreshResp("fresh-b", 0.01)

                    def request(self, *a, **kw):
                        return EmptyErrResp()

                res_a, res_b = await asyncio.gather(
                    store.access_token(MockSess(), "a"),
                    store.access_token(MockSess(), "b"),
                )
                self.assertEqual(res_a[2], "fresh-a")
                self.assertEqual(res_b[2], "fresh-b")
                final = json.loads(oauth_file.read_text(encoding="utf-8"))
                self.assertEqual(final["accounts"]["a"]["access_token"], "fresh-a")
                self.assertEqual(final["accounts"]["b"]["access_token"], "fresh-b")

                with self.assertRaises(mod.GoogleAPIError) as err:
                    await mod._gapi_request(MockSess(), "GET", "https://example.com", "tok")
                self.assertEqual(err.exception.status, 502)

                # Calendar inverted interval raises ValueError
                mcp = mod.GoogleWorkspaceMCP(store, None)
                with self.assertRaises(ValueError):
                    await mcp.call_tool(
                        MockSess(),
                        "calendar_list_events",
                        {"time_min": "2026-12-25T00:00:00Z", "time_max": "2026-12-24T00:00:00Z"},
                    )

        asyncio.run(_async_checks())

    def test_multi_account_all_aliases_and_setup_web_ui(self) -> None:
        try:
            from aiohttp.test_utils import TestClient, TestServer
        except Exception:
            self.skipTest("aiohttp not installed in this python environment")

        mod = _load_sidecar()
        import re
        import tempfile
        from urllib.parse import parse_qs, urlparse

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                tok_file = root / "token"
                tok_file.write_text("setup-bearer\n", encoding="utf-8")
                oauth_file = root / "oauth.json"
                cs_file = root / "client_secret.json"

                class FakeResp:
                    def __init__(self, status: int, body: object) -> None:
                        self.status = status
                        self._body = body

                    async def __aenter__(self):
                        return self

                    async def __aexit__(self, *a):
                        return False

                    async def json(self, content_type=None):
                        return self._body

                    async def text(self):
                        return json.dumps(self._body)

                class FakeSess:
                    def post(self, url, data=None, timeout=None):
                        return FakeResp(
                            200,
                            {
                                "access_token": "tok-new",
                                "refresh_token": "rtok-new",
                                "expires_in": 3600,
                                "scope": " ".join(mod.DEFAULT_SCOPES),
                            },
                        )

                    def get(self, url, headers=None, timeout=None):
                        return FakeResp(200, {"email": "alex@example.net"})

                    def request(self, method, url, headers=None, params=None, json=None, timeout=None):
                        tok = headers["Authorization"].split(" ", 1)[1]
                        if url.endswith("/messages"):
                            return FakeResp(200, {"messages": [{"id": f"m-{tok}", "threadId": f"t-{tok}"}]})
                        if "/messages/m-" in url:
                            return FakeResp(
                                200,
                                {
                                    "id": f"m-{tok}",
                                    "threadId": f"t-{tok}",
                                    "labelIds": ["INBOX"],
                                    "snippet": f"from {tok}",
                                    "payload": {"headers": [{"name": "Subject", "value": f"Subj {tok}"}]},
                                },
                            )
                        raise AssertionError(f"Unexpected {method} {url}")

                app = mod.build_app(oauth_file, tok_file, client_secret_file=cs_file, http_session=FakeSess())
                async with TestClient(TestServer(app)) as client:
                    # 1. /setup without cookie -> 401; /setup/session without bearer -> 401
                    self.assertEqual((await client.get("/setup")).status, 401)
                    self.assertEqual((await client.post("/setup/session")).status, 401)

                    # 2. Mint setup ticket with bearer token (evil Host rejected!), redeem once, replay fails with 403
                    r_evil_host = await client.post(
                        "/setup/session",
                        headers={"Authorization": "Bearer setup-bearer", "Host": "evil.example"},
                    )
                    self.assertEqual(r_evil_host.status, 400)
                    r_sess = await client.post("/setup/session", headers={"Authorization": "Bearer setup-bearer"})
                    self.assertEqual(r_sess.status, 200)
                    setup_url = (await r_sess.json())["setup_url"]
                    self.assertTrue(setup_url.startswith("http://127.0.0.1:"))
                    ticket_path = urlparse(setup_url).path + "?" + urlparse(setup_url).query
                    r_login = await client.get(ticket_path, allow_redirects=False)
                    self.assertEqual(r_login.status, 302)
                    self.assertEqual((await client.get(ticket_path, allow_redirects=False)).status, 403)

                    # 3. GET /setup returns HTML with CSRF token and framing/referrer hardening headers
                    r_page = await client.get("/setup")
                    self.assertEqual(r_page.status, 200)
                    self.assertEqual(r_page.headers.get("X-Frame-Options"), "DENY")
                    self.assertIn("frame-ancestors 'none'", r_page.headers.get("Content-Security-Policy", ""))
                    page_html = await r_page.text()
                    m = re.search(r'name="csrf" value="([^"]+)"', page_html)
                    assert m
                    csrf = m.group(1)

                    # 4. Bad CSRF rejected, AND non-Google auth_uri/token_uri rejected
                    r_bad = await client.post("/setup/client-secret", data={"csrf": "wrong", "client_secret_json": "{}"})
                    self.assertEqual(r_bad.status, 403)
                    evil_cs = json.dumps({"installed": {"client_id": "cid-1", "auth_uri": "https://evil.example/auth"}})
                    await client.post("/setup/client-secret", data={"csrf": csrf, "client_secret_json": evil_cs}, allow_redirects=False)
                    self.assertFalse(cs_file.is_file())

                    # 5. Save valid client_secret.json via UI -> 0600 file written
                    client_json = json.dumps({"installed": {"client_id": "cid-1", "client_secret": "csec-1"}})
                    r_cs = await client.post(
                        "/setup/client-secret",
                        data={"csrf": csrf, "client_secret_json": client_json},
                        allow_redirects=False,
                    )
                    self.assertEqual(r_cs.status, 302)
                    self.assertTrue(cs_file.is_file())

                    # 6. Start OAuth -> redirects to Google with PKCE & state, callback saves account + alias (flash in session)
                    r_start = await client.post(
                        "/oauth/start",
                        data={"csrf": csrf, "account": "primary", "email_aliases": "alex@custom.com", "set_default": "1"},
                        allow_redirects=False,
                    )
                    self.assertEqual(r_start.status, 302)
                    loc = r_start.headers["Location"]
                    q = parse_qs(urlparse(loc).query)
                    self.assertEqual(q["code_challenge_method"], ["S256"])
                    state_val = q["state"][0]
                    r_cb = await client.get(f"/oauth/callback?code=authcode&state={state_val}", allow_redirects=False)
                    self.assertEqual(r_cb.status, 302)
                    self.assertEqual(r_cb.headers["Location"], "/setup")
                    r_after_cb = await client.get("/setup")
                    self.assertIn("Connected alex@example.net", await r_after_cb.text())

                    # 7. Reserved 'all' rejected, collision rejected, primary email outranks alias, multi-account sorts numerically
                    store = mod.GoogleAuthStore(oauth_file)
                    with self.assertRaises(ValueError):
                        await store.save_authorized_account(
                            alias="All",
                            email="x@example.com",
                            client={"client_id": "cid-1", "client_secret": "csec-1", "token_uri": mod.GOOGLE_TOKEN_URL},
                            access_token="t",
                            new_refresh="r",
                            expires_in=3600,
                            scopes=mod.DEFAULT_SCOPES,
                        )
                    with self.assertRaises(ValueError):
                        await store.save_authorized_account(
                            alias="other",
                            email="other@example.com",
                            client={"client_id": "cid-1", "client_secret": "csec-1", "token_uri": mod.GOOGLE_TOKEN_URL},
                            access_token="t",
                            new_refresh="r",
                            expires_in=3600,
                            scopes=mod.DEFAULT_SCOPES,
                            email_aliases=["alex@custom.com"],
                        )

                    # Add second account & verify email alias resolution + multi-account all + non-multi-account refusal
                    doc = json.loads(oauth_file.read_text(encoding="utf-8"))
                    doc["accounts"]["gmail"] = {
                        "email": "alex@gmail.com",
                        "email_aliases": [],
                        "client_id": "cid-1",
                        "client_secret": "csec-1",
                        "access_token": "tok-gmail",
                        "refresh_token": "rtok-g",
                        "expires_at": time.time() + 3600,
                        "scopes": mod.DEFAULT_SCOPES,
                    }
                    oauth_file.write_text(json.dumps(doc), encoding="utf-8")

                    hdrs = {"Authorization": "Bearer setup-bearer"}
                    r_alias = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "gmail_list_messages", "arguments": {"account": "alex@custom.com"}},
                        },
                    )
                    sc_alias = (await r_alias.json())["result"]["structuredContent"]
                    self.assertEqual(sc_alias["account"], "primary")

                    r_all = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "gmail_list_messages", "arguments": {"account": "all"}},
                        },
                    )
                    sc_all = (await r_all.json())["result"]["structuredContent"]
                    self.assertEqual(sc_all["account"], "all")
                    self.assertEqual({item["account"] for item in sc_all["items"]}, {"primary", "gmail"})
                    self.assertEqual({item["account_email"] for item in sc_all["items"]}, {"alex@example.net", "alex@gmail.com"})

                    # account='all' on mutating tool returns explicit unsupported error
                    r_mut_all = await client.post(
                        "/mcp",
                        headers=hdrs,
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "gmail_send_message", "arguments": {"to": "a@b.com", "subject": "hi", "body": "x", "account": "all"}},
                        },
                    )
                    res_mut_all = (await r_mut_all.json())["result"]
                    self.assertTrue(res_mut_all["isError"])
                    self.assertIn("only supported on read/list/search tools", res_mut_all["content"][0]["text"])

                    # Calendar timestamp sorting handles mixed UTC offsets accurately
                    self.assertLess(mod._parse_sort_ts("2026-12-20T18:00:00Z"), mod._parse_sort_ts("2026-12-20T12:00:00-08:00"))

                    # 8. Disconnect via /setup/remove works
                    r_rm = await client.post("/setup/remove", data={"csrf": csrf, "alias": "gmail"}, allow_redirects=False)
                    self.assertEqual(r_rm.status, 302)
                    after = json.loads(oauth_file.read_text(encoding="utf-8"))
                    self.assertNotIn("gmail", after["accounts"])

        asyncio.run(_run())

    def test_cli_init_google_workspace_and_google_setup(self) -> None:
        import tempfile
        from unittest.mock import patch
        try:
            from click.testing import CliRunner
            from agent_pack.cli import main as cli_main
        except ModuleNotFoundError:
            self.skipTest("click not installed in this python environment")

        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_root = root / "cfg"
            inst_home = root / "inst"
            vigil_home = root / "vigil"
            (inst_home / "secrets").mkdir(parents=True)
            (inst_home / "secrets" / "google-workspace-token").write_text("tok123\n", encoding="utf-8")

            r_init = runner.invoke(
                cli_main,
                [
                    "init",
                    "--repo", str(REPO_ROOT),
                    "--pack", "packs/google-workspace",
                    "--config-root", str(cfg_root),
                    "--name", "CLU",
                    "--owner-name", "Alex",
                    "--owner-email", "alex@example.com",
                    "--timezone", "America/Los_Angeles",
                    "--agent-instance-home", str(inst_home),
                    "--vigil-home", str(vigil_home),
                    "--slack-home", "",
                    "--yes",
                    "--no-apply",
                ],
            )
            self.assertEqual(r_init.exit_code, 0, r_init.output)
            local = load_local_config(cfg_root / "clu" / "local.toml")
            self.assertTrue(local.integration_enabled("google_workspace"))
            self.assertFalse(local.integration_enabled("workiq"))

            # Reject evil auth_uri and token_uri in --client-secret
            for bad_doc in (
                {"installed": {"client_id": "c", "auth_uri": "https://evil.example/a"}},
                {"installed": {"client_id": "c", "token_uri": "https://evil.example/t"}},
            ):
                bad_cs = root / "bad.json"
                bad_cs.write_text(json.dumps(bad_doc), encoding="utf-8")
                r_bad = runner.invoke(
                    cli_main,
                    ["google-setup", "--instance", "clu", "--config-root", str(cfg_root), "--client-secret", str(bad_cs), "--no-browser"],
                )
                self.assertNotEqual(r_bad.exit_code, 0)
                self.assertFalse((inst_home / "secrets" / "google-client-secret.json").is_file())

            # Missing instance produces a clean Click error, not FileNotFoundError
            r_missing = runner.invoke(cli_main, ["google-setup", "--instance", "nope", "--config-root", str(cfg_root)])
            self.assertNotEqual(r_missing.exit_code, 0)
            self.assertIn("No assistant pack config found", r_missing.output)

            # Valid --client-secret installs 0600, rejects bogus setup_url, and prints URL when webbrowser.open returns False
            good_cs = root / "good.json"
            good_cs.write_text(json.dumps({"installed": {"client_id": "cid-1", "client_secret": "csec-1"}}), encoding="utf-8")

            class FakeURLResp:
                def __init__(self, body: dict) -> None:
                    self._body = body

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def read(self):
                    return json.dumps(self._body).encode()

            class FakeOpener:
                def __init__(self, body: dict) -> None:
                    self._body = body

                def open(self, req, timeout=10):
                    return FakeURLResp(self._body)

            with patch("agent_pack.cli.urllib.request.build_opener", return_value=FakeOpener({"setup_url": "file:///etc/passwd"})):
                r_evil_url = runner.invoke(
                    cli_main,
                    ["google-setup", "--instance", "clu", "--config-root", str(cfg_root), "--json"],
                )
                self.assertNotEqual(r_evil_url.exit_code, 0)

            valid_payload = {"setup_url": "http://127.0.0.1:47920/setup/login?ticket=t1", "expires_in": 180}
            with patch("agent_pack.cli.urllib.request.build_opener", return_value=FakeOpener(valid_payload)):
                r_ok = runner.invoke(
                    cli_main,
                    ["google-setup", "--instance", "clu", "--config-root", str(cfg_root), "--client-secret", str(good_cs), "--json"],
                )
            self.assertEqual(r_ok.exit_code, 0, r_ok.output)
            out = json.loads(r_ok.output)
            self.assertEqual(out["port"], 47920)
            self.assertIn("/setup/login?ticket=t1", out["setup_url"])
            dst_cs = inst_home / "secrets" / "google-client-secret.json"
            self.assertTrue(dst_cs.is_file())
            if os.name == "posix":
                self.assertEqual(dst_cs.stat().st_mode & 0o777, 0o600)

            with (
                patch("agent_pack.cli.urllib.request.build_opener", return_value=FakeOpener(valid_payload)),
                patch("agent_pack.cli.webbrowser.open", return_value=False),
            ):
                r_headless = runner.invoke(
                    cli_main,
                    ["google-setup", "--instance", "clu", "--config-root", str(cfg_root)],
                )
                self.assertEqual(r_headless.exit_code, 0, r_headless.output)
                self.assertIn("http://127.0.0.1:47920/setup/login?ticket=t1", r_headless.output)


if __name__ == "__main__":
    unittest.main()

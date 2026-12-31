"""Scoped autonomous Beads worker: config safety, settlement honesty, and cleanup."""
from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from click.testing import CliRunner

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from agent_pack import worker  # noqa: E402
from agent_pack.cli import main  # noqa: E402
from agent_pack.worker import (  # noqa: E402
    WorkerConfigError, WorkerError, forbidden_match, load_worker_config, remove_checkout, run_worker,
)

# Mirrors the output shapes and exit codes of the real ``amplifier-work-tracker`` CLI.
FAKE_TRACKER = """
import json, sys, time
from pathlib import Path
state_path = Path(__file__).with_name("tracker.json")
verb, args = sys.argv[1], sys.argv[2:]
opts = {}
for i, arg in enumerate(args):
    if arg.startswith("--reason="):
        opts["reason"] = arg.split("=", 1)[1]
    elif arg.startswith("--") and i + 1 < len(args) and not args[i + 1].startswith("--"):
        opts[arg[2:]] = args[i + 1]
if verb == "custody":
    end = time.monotonic() + 60
    while time.monotonic() < end:
        if state_path.with_name("lose_custody").exists():
            sys.exit(1)
        time.sleep(0.05)
    sys.exit(0)
state = json.loads(state_path.read_text())
state["calls"].append([verb, opts])
items, code = state["items"], 0
item = next((i for i in items if i["id"] == opts.get("id")), None)
if state.get("fail", {}).get(verb, 0) > 0:
    state["fail"][verb] -= 1
    code = 1
    if state.get("thief"):
        item.update(holder=state["thief"])
elif verb == "claim":
    ready = next((i for i in items if i["status"] == "open"), None)
    if ready is None:
        print(json.dumps({"claimed": None, "reason": "no ready work in lane"}))
        code = 3
    else:
        ready.update(status="held", holder=opts["actor"])
        out = {k: ready.get(k) for k in ("title", "description", "acceptance", "design")}
        print(json.dumps({"claimed": ready["id"], **out, "holder": opts["actor"]}, indent=2))
elif verb == "list":
    print(json.dumps({"project": opts["project"], "items": [item]}))
elif verb == "resolve":
    item.update(status="resolved", resolution=opts["reason"])
elif verb == "unclaim":
    if item["status"] != "held":
        code = 1
    else:
        item.update(status="open", holder=None)
elif verb == "block":
    item.update(status="blocked", block_reason=opts["reason"])
state_path.write_text(json.dumps(state))
sys.exit(code)
"""

# A minimal ACP 1.0 agent whose behavior is scripted by behavior.json.
FAKE_RUNTIME = """
import json, os, subprocess, sys, time
from pathlib import Path
# An Amplifier attachment has no --home; its fake keeps state next to itself.
home = Path(sys.argv[sys.argv.index("--home") + 1]) if "--home" in sys.argv else Path(__file__).with_name("runtime")
seen_calls = set()
(home / "argv.json").write_text(json.dumps(sys.argv[1:]))
raw_behavior = json.loads((home / "behavior.json").read_text())
count_path = home / "turn_count"
turn_index = int(count_path.read_text()) if count_path.exists() else 0
count_path.write_text(str(turn_index + 1))
if "turns" in raw_behavior:
    turns = raw_behavior["turns"]
    behavior = turns[min(turn_index, len(turns) - 1)]
else:
    behavior = raw_behavior
(home / "pid").write_text(str(os.getpid()))
def send(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)
def update(**fields):
    send({"method": "session/update", "params": {"sessionId": "s1", "update": fields}})
def say(text, **ids):
    update(sessionUpdate="agent_message_chunk", content={"type": "text", "text": text}, **ids)
def stream(steps):
    # Like the Amplifier host: text without messageId, then [toolCallId, status] updates.
    for step in steps:
        if isinstance(step, str):
            say(step)
            continue
        kind = "tool_call_update" if step[0] in seen_calls else "tool_call"
        seen_calls.add(step[0])
        update(sessionUpdate=kind, toolCallId=step[0], title="delegate", status=step[1])
mode, cwd, new_meta = "ask", None, None
for line in sys.stdin:
    message = json.loads(line)
    method, params = message.get("method"), message.get("params", {})
    result = {}
    if method == "initialize":
        if behavior.get("crash_init"):
            sys.stderr.write("provider unreachable")
            sys.exit(7)
        result = {"protocolVersion": 1}
    elif method == "session/new":
        cwd = params["cwd"]
        new_meta = params.get("_meta")
        result = {"sessionId": "s1", "modes": {"currentModeId": mode, "availableModes": []}}
        if behavior.get("no_modes"):
            del result["modes"]
    elif method == "session/cancel":
        (home / "cancelled").touch()
        if behavior.get("ignore_cancel"):
            continue
        stream(behavior.get("cancel_stream", []))
        message, result = {"id": prompt_id}, {"stopReason": behavior.get("cancel_reason", "cancelled")}
    elif method == "session/set_mode":
        mode = params["modeId"]
    elif method == "session/prompt":
        seen_payload = {
            "cwd": cwd, "mode": mode, "meta": new_meta, "prompt": params["prompt"][0]["text"],
            "key": os.environ.get("AGENT_MODEL_API_KEY", ""),
        }
        (home / "seen.json").write_text(json.dumps(seen_payload))
        (home / f"seen-{turn_index}.json").write_text(json.dumps(seen_payload))
        if behavior.get("shell"):
            subprocess.run(behavior["shell"], shell=True, cwd=cwd, check=True, capture_output=True)
        if behavior.get("hang"):
            stream(behavior.get("stream", []))
            prompt_id = message["id"]
            continue
        if behavior.get("sleep"):
            (home / "sleeping").touch()
            time.sleep(behavior["sleep"])
        if behavior.get("crash"):
            sys.stderr.write("provider exploded")
            sys.exit(7)
        if "stream" in behavior:
            stream(behavior["stream"])
        else:
            say(behavior.get("reply", "Done. Tests pass.").replace("$KEY", os.environ.get("AGENT_MODEL_API_KEY", "")),
                messageId="m1")
        result = {"stopReason": behavior.get("stop_reason", "end_turn")}
    send({"id": message["id"], "result": result})
"""

# A minimal fake ``gh`` CLI scripted by gh_state.json next to itself.
FAKE_GH = """
import json, os, subprocess, sys, time
from pathlib import Path
state_path = Path(__file__).with_name("gh_state.json")
state = json.loads(state_path.read_text())
args = sys.argv[1:]
state["calls"].append({"args": args, "gh_repo_env": os.environ.get("GH_REPO"), "gh_host_env": os.environ.get("GH_HOST")})
state_path.write_text(json.dumps(state))
def opt(prefix):
    for a in args:
        if a.startswith(prefix):
            return a[len(prefix):]
    return ""
def origin_head(branch):
    origin = state.get("origin_path")
    if origin and branch:
        proc = subprocess.run(["git", "-C", origin, "rev-parse", f"refs/heads/{branch}"], capture_output=True, text=True)
        if proc.returncode == 0:
            return proc.stdout.strip()
    return ""
def owner_repo(slug):
    return slug.split("/", 1)[1] if slug.count("/") == 2 else slug
if args[:2] == ["repo", "view"]:
    if state.get("fail_repo_view"):
        sys.stderr.write(state["fail_repo_view"])
        sys.exit(1)
    slug = args[2]
    nwo = owner_repo(slug)
    host = slug.split("/", 1)[0] if slug.count("/") == 2 else "github.com"
    default_repo = {
        "id": f"R_{nwo}",
        "nameWithOwner": nwo,
        "url": f"https://{host}/{nwo}",
        "isPrivate": nwo.rsplit("/", 1)[-1].lower().endswith("-personal"),
    }
    seq = state.get("repo_view_seq")
    if isinstance(seq, list) and seq:
        override = seq.pop(0)
        state_path.write_text(json.dumps(state))
        default_repo.update(override or {})
    else:
        default_repo.update(state.get("repo_view") or {})
    print(json.dumps(default_repo))
    sys.exit(0)
if args[:2] == ["pr", "list"]:
    if state.get("touch_on_list"):
        Path(state["touch_on_list"]).touch()
        time.sleep(0.2)
    if state.get("created") and state.get("touch_on_reconcile_list"):
        Path(state["touch_on_reconcile_list"]).touch()
        time.sleep(0.2)
    if state.get("created") and state.get("fail_list_after_create"):
        sys.stderr.write(state["fail_list_after_create"])
        sys.exit(1)
    if state.get("fail_list"):
        sys.stderr.write(state["fail_list"])
        sys.exit(1)
    entries = []
    branch = opt("--head=")
    state["last_list_branch"] = branch
    state_path.write_text(json.dumps(state))
    repo_slug = opt("--repo=")
    for entry in state.get("existing", []):
        row = dict(entry)
        if row.get("headRefName") == "$BRANCH":
            row["headRefName"] = branch
        if row.get("headRefOid") == "$ORIGIN_HEAD":
            row["headRefOid"] = origin_head(branch)
        if "baseRefOid" not in row or row.get("baseRefOid") == "$ORIGIN_BASE":
            row["baseRefOid"] = origin_head(row.get("baseRefName") or "main")
        if row.get("headRepository") == "$REPO":
            row["headRepository"] = {"nameWithOwner": owner_repo(repo_slug)}
        entries.append(row)
    created = state.get("created")
    if (
        isinstance(created, dict)
        and not state.get("hide_created_in_list")
        and str(created.get("state") or "").upper() == "OPEN"
        and created.get("url")
        and created.get("headRefName") == branch
    ):
        if not any(e.get("url") == created.get("url") for e in entries):
            created_row = dict(created)
            for k, v in (state.get("list_created_override") or {}).items():
                if v == "$DELETE":
                    created_row.pop(k, None)
                else:
                    created_row[k] = v
            entries.append(created_row)
    if isinstance(created, dict):
        for extra in state.get("post_create_entries", []):
            row = dict(extra)
            if row.get("headRefName") == "$BRANCH":
                row["headRefName"] = branch
            if row.get("headRefOid") == "$ORIGIN_HEAD":
                row["headRefOid"] = origin_head(branch)
            if "baseRefOid" not in row or row.get("baseRefOid") == "$ORIGIN_BASE":
                row["baseRefOid"] = origin_head(row.get("baseRefName") or "main")
            if row.get("headRepository") == "$REPO":
                row["headRepository"] = {"nameWithOwner": owner_repo(repo_slug)}
            if row.get("body") == "$CREATED_BODY":
                row["body"] = created.get("body", "")
            entries.append(row)
    print(json.dumps(entries))
    sys.exit(0)
if args[:2] == ["pr", "create"]:
    branch = opt("--head=")
    base = opt("--base=") or "main"
    repo_slug = opt("--repo=")
    body = opt("--body=")
    url = (state.get("created_url") or state.get("create_output", "https://github.com/example/project/pull/42")).strip()
    if state.get("persist_on_fail_create") or not state.get("fail_create"):
        state["created"] = {
            "url": url,
            "state": "OPEN",
            "headRefName": branch,
            "headRefOid": origin_head(branch),
            "baseRefName": base,
            "baseRefOid": origin_head(base),
            "headRepository": {"nameWithOwner": owner_repo(repo_slug)},
            "body": body,
        }
        state_path.write_text(json.dumps(state))
    if state.get("touch_on_create"):
        Path(state["touch_on_create"]).touch()
    if state.get("sleep_on_create"):
        time.sleep(float(state["sleep_on_create"]))
    if state.get("fail_create"):
        sys.stderr.write(state["fail_create"])
        sys.exit(1)
    print(state.get("create_output", url))
    sys.exit(0)
if args[:2] == ["pr", "view"]:
    seq = state.get("fail_view_seq")
    if isinstance(seq, list) and seq:
        err = seq.pop(0)
        state_path.write_text(json.dumps(state))
        if err:
            sys.stderr.write(err)
            sys.exit(1)
    if state.get("fail_view"):
        sys.stderr.write(state["fail_view"])
        sys.exit(1)
    view_url = args[2] if len(args) > 2 else ""
    repo_slug = opt("--repo=")
    view_payload = dict(state.get("created") or {})
    if not view_payload:
        for entry in state.get("existing", []):
            if entry.get("url") == view_url:
                view_payload = dict(entry)
                if view_payload.get("headRefName") == "$BRANCH":
                    view_payload["headRefName"] = state.get("last_list_branch", "")
                if view_payload.get("headRefOid") == "$ORIGIN_HEAD":
                    view_payload["headRefOid"] = origin_head(view_payload.get("headRefName") or "")
                if view_payload.get("headRepository") == "$REPO":
                    view_payload["headRepository"] = {"nameWithOwner": owner_repo(repo_slug)}
                break
    if "baseRefName" in view_payload:
        view_payload["baseRefOid"] = origin_head(view_payload["baseRefName"])
    ov_seq = state.get("view_override_seq")
    if isinstance(ov_seq, list) and ov_seq:
        ov = ov_seq.pop(0) or {}
        state_path.write_text(json.dumps(state))
    else:
        ov = state.get("view_override") or {}
    for k, v in ov.items():
        if v == "$DELETE":
            view_payload.pop(k, None)
        else:
            view_payload[k] = v
    if view_payload.get("baseRefOid") == "$ORIGIN_BASE":
        view_payload["baseRefOid"] = origin_head(view_payload.get("baseRefName") or "main")
    print(json.dumps(view_payload))
    sys.exit(0)
if args[:2] == ["pr", "close"]:
    if state.get("fail_close"):
        sys.stderr.write(state["fail_close"])
        sys.exit(1)
    close_url = args[2] if len(args) > 2 else ""
    closed = list(state.get("closed_urls") or [])
    closed.append(close_url)
    state["closed_urls"] = closed
    if isinstance(state.get("created"), dict) and state["created"].get("url") == close_url:
        state["created"]["state"] = "CLOSED"
    state_path.write_text(json.dumps(state))
    sys.exit(0)
sys.stderr.write(f"unexpected gh args: {args}")
sys.exit(2)
"""


READ_ONLY_RESOLVE = 'mode = "read_only"\nresolve_on_complete = true'

# A review hook printing one verdict per (reviewer, family, head_sha, verdict) row.
REVIEWS = """
import json, os
head = os.environ["REVIEW_HEAD_SHA"]
rows = %s
print(json.dumps({"reviews": [dict(zip(("reviewer", "family", "head_sha", "verdict"), row)) for row in rows]}))
"""
APPROVE_ALL = REVIEWS % '[("a", "x", head, "approve"), ("b", "y", head, "approve")]'


def git(repo: Path, *args: str) -> str:
    command = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@localhost", *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


@unittest.skipIf(os.name == "nt", "uses POSIX executable fakes and signals")
class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root / "project"
        self.repo.mkdir()
        git(self.repo, "init", "--quiet", "--initial-branch=main")
        (self.repo / "README.md").write_text("hello\n")
        git(self.repo, "add", "README.md")
        git(self.repo, "commit", "--quiet", "-m", "init")
        self.head = git(self.repo, "rev-parse", "HEAD")
        self.workspace = self.root / "workspace"
        self.home = self.root / "runtime"
        self.workspace.mkdir()
        self.home.mkdir()
        (self.home / "runtime.json").write_text(json.dumps({"workspace": str(self.workspace)}))
        self.behave()
        self.tracker = self.executable("tracker", FAKE_TRACKER)
        self.runtime = self.executable("fake-runtime", FAKE_RUNTIME)
        self.gh = self.executable("fake-gh", FAKE_GH)
        self.gh_state()
        self.feed = self.root / "feed.jsonl"
        self.queue()

    def executable(self, name: str, source: str) -> Path:
        path = self.root / name
        path.write_text(f"#!{sys.executable}\n{textwrap.dedent(source)}")
        path.chmod(0o700)
        return path

    def behave(self, **behavior) -> None:
        (self.home / "behavior.json").write_text(json.dumps(behavior))
        for stale in ("turn_count", "seen-0.json", "seen-1.json", "seen-2.json", "seen-3.json"):
            (self.home / stale).unlink(missing_ok=True)

    def gh_state(self, **state) -> None:
        origin = self.root / "origin.git"
        payload = {"calls": [], **({"origin_path": str(origin)} if origin.exists() else {}), **state}
        (self.root / "gh_state.json").write_text(json.dumps(payload))

    def gh_calls(self) -> list[list[str]]:
        return [entry["args"] for entry in self.gh_raw_calls()]

    def gh_raw_calls(self) -> list[dict]:
        return json.loads((self.root / "gh_state.json").read_text())["calls"]

    def add_bare_origin(self) -> Path:
        origin = self.root / "origin.git"
        if not origin.exists():
            subprocess.run(["git", "init", "--bare", "--quiet", "--initial-branch=main", str(origin)], check=True)
            git(self.repo, "remote", "add", "origin", str(origin))
            git(self.repo, "push", "--quiet", "-u", "origin", "main")
        return origin

    def patch_origin_slug(self, origin: Path, slug: str = "github.com/example/project"):
        real_slug = worker._github_repo_slug
        return mock.patch.object(
            worker, "_github_repo_slug",
            side_effect=lambda url: slug if url == str(origin) else real_slug(url),
        )

    def queue(self, *items: dict, **faults) -> None:
        full = [
            {"id": f"demo-{n}", "status": "open", "holder": None, "title": "Fix it", "description": "Do the thing",
             "acceptance": "It works", "design": None, "repos": [], **item}
            for n, item in enumerate(items, 1)
        ]
        (self.root / "tracker.json").write_text(json.dumps({"items": full, "calls": [], **faults}))

    def tracker_state(self) -> tuple[list[dict], list[str]]:
        state = json.loads((self.root / "tracker.json").read_text())
        return state["items"], [verb for verb, _ in state["calls"]]

    def config(self, extra: str = "", route: str = "", **overrides) -> Path:
        values = {
            "project": "demo", "actor": "autonomous-worker", "work_tracker_bin": str(self.tracker),
            "runtime_bin": str(self.runtime), "runtime_home": str(self.home),
            "worktree_root": str(self.workspace / "checkouts"), "activity_feed_path": str(self.feed),
            "default_route": "main", "poll_interval_s": 0.01, "turn_timeout_s": 30, **overrides,
        }
        text = "".join(f"{key} = {json.dumps(value)}\n" for key, value in values.items())
        text += f"{extra}\n[[routes]]\nname = \"main\"\nrepo_path = {json.dumps(str(self.repo))}\n{route}\n"
        path = self.root / "worker.toml"
        path.write_text(text)
        return path

    def run_once(self, **overrides) -> dict:
        records = run_worker(load_worker_config(self.config(**overrides)), once=True)
        return records[0] if records else {}

    def run_loop(self, max_items: int, **overrides) -> tuple[list[dict], list[float]]:
        """Run several items, recording the backoff waits instead of sleeping."""
        cfg = load_worker_config(self.config(**overrides))
        waits: list[float] = []

        def wait(seconds: float) -> None:
            waits.append(seconds)
            if len(waits) > 20:  # fail instead of spinning on an unexpectedly empty queue
                worker._STOP.set()

        with mock.patch.object(worker._STOP, "wait", wait):
            records = run_worker(cfg, max_items=max_items)
        return records, waits

    def key_file(self, content: str = "plain-secret-value\n", mode: int = 0o600, parent: Path | None = None) -> Path:
        path = (parent or self.root) / "key"
        path.write_text(content)
        path.chmod(mode)
        return path

    def assert_clean(self) -> None:
        checkouts = self.workspace / "checkouts"
        self.assertEqual(list(checkouts.iterdir()) if checkouts.exists() else [], [])
        self.assertEqual(git(self.repo, "rev-parse", "HEAD"), self.head)
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")
        self.assertEqual(git(self.repo, "symbolic-ref", "--short", "HEAD"), "main")

    def test_config_validation_and_forbidden_repo_cannot_be_removed(self) -> None:
        cfg = load_worker_config(self.config(forbidden_repos=[]))
        self.assertIn("amplifier-core", cfg.forbidden_repos)
        self.assertIn("microsoft/amplifier-core", cfg.forbidden_repos)
        self.assertIn("other", load_worker_config(self.config(forbidden_repos=["other"])).forbidden_repos)
        for name in ("amplifier_core", "microsoft/Amplifier-Core", "git@github.com:microsoft/amplifier-core.git"):
            self.assertIsNotNone(forbidden_match([name], cfg.forbidden_repos), name)
        self.assertIsNone(forbidden_match(["amplifier-core-docs", "Do not touch amplifier-core"], cfg.forbidden_repos))
        readable = self.root / "readable"
        readable.write_text("plain-secret-value")
        readable.chmod(0o644)
        empty = self.root / "empty"
        empty.touch(mode=0o600)
        checkouts = self.workspace / "checkouts"
        checkouts.mkdir()
        bad = (
            {"project": "bad-name"},
            {"turn_timeout_s": 0},
            {"poll_interval_s": 3601},
            {"worktree_root": str(self.root / "elsewhere")},
            {"default_route": "missing"},
            {"route": 'match_repo = "microsoft/amplifier-core"'},
            {"route": 'mode = "yolo"'},
            {"route": 'mode = "ask"'},
            {"route": 'mode = "auto"'},
            {"route": 'resolve_on_complete = "yes"'},
            {"api_key_file": str(self.root / "missing")},
            {"api_key_file": str(readable)},
            {"api_key_file": str(empty)},
            {"api_key_file": str(self.key_file(parent=self.repo))},
            {"api_key_file": str(self.key_file(parent=checkouts))},
            {"api_key_file": str(self.key_file(parent=self.workspace))},
            {"activity_feed_path": str(self.repo / "feed.jsonl")},
            {"activity_feed_path": str(checkouts / "feed.jsonl")},
            {"route": 'branch_prefix = "-x"'},
            {"extra": 'surprise = "value"'},
        )
        for overrides in bad:
            with self.subTest(overrides), self.assertRaises(WorkerConfigError):
                load_worker_config(self.config(**overrides))

    def test_empty_queue_returns_without_starting_runtime(self) -> None:
        self.assertEqual(run_worker(load_worker_config(self.config()), once=True), [])
        self.assertFalse((self.home / "pid").exists())
        self.assertFalse(self.feed.exists())
        result = CliRunner().invoke(main, ["worker", "run", str(self.config()), "--once"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn('"idle"', result.output)

    def test_saved_branch_is_handed_off_for_review_by_default(self) -> None:
        self.queue({"title": "[Lab] add feature"})
        self.behave(shell=(
            "echo one > committed.txt && git add committed.txt && git commit -qm feature "
            "&& git switch -qc agent/work && echo two > uncommitted.txt"
        ), reply="Added the feature.")

        record = self.run_once(api_key_file=str(self.key_file()))

        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("needs_review", True, "blocked"))
        self.assert_clean()
        seen = json.loads((self.home / "seen.json").read_text())
        self.assertTrue(Path(seen["cwd"]).is_relative_to(self.workspace / "checkouts"))
        self.assertEqual((seen["mode"], seen["key"]), ("workspace", "plain-secret-value"))
        for expected in ("demo-1", "[Lab] add feature", "Do the thing", "It works", "amplifier-core", "BLOCKED:"):
            self.assertIn(expected, seen["prompt"])
        branch = record["branch"]
        self.assertTrue(branch.startswith("worker/demo-1-"))
        self.assertEqual(record["changed_files"], ["committed.txt", "uncommitted.txt"])
        self.assertEqual(git(self.repo, "show", f"{branch}:uncommitted.txt"), "two")
        items, calls = self.tracker_state()
        self.assertEqual(items[0]["status"], "blocked")
        self.assertEqual(items[0]["block_reason"], f"NEEDS_REVIEW: {branch} \u2014 Added the feature.")
        self.assertEqual(calls, ["claim", "list", "list", "unclaim", "list", "block"])
        self.assertEqual(stat.S_IMODE(self.feed.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.feed.read_text())["item_id"], "demo-1")

    def test_resolve_on_complete_route_resolves_directly(self) -> None:
        self.queue({})
        record = self.run_once(route=READ_ONLY_RESOLVE)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertIsNone(record["branch"])
        self.assertEqual(self.tracker_state()[1], ["claim", "list", "list", "resolve"])

    def test_unreviewed_changes_are_never_resolved(self) -> None:
        with self.assertRaisesRegex(WorkerConfigError, "resolve_on_complete needs review_cmd"):
            load_worker_config(self.config(route="resolve_on_complete = true"))
        self.queue({})
        self.behave(shell="echo one > one.txt")  # changes on a route that should not have made any
        record = self.run_once(route=READ_ONLY_RESOLVE)
        self.assertEqual((record["outcome"], record["item_state"]), ("needs_review", "blocked"))
        self.assertIn(record["branch"], record["reason"])
        self.assertNotIn("resolve", self.tracker_state()[1])

    def test_no_changes_is_not_a_verified_fix_and_secrets_are_redacted(self) -> None:
        self.queue({"title": "Rotate ghp_titletitletitletitle"})
        self.behave(reply="Nothing to change. key=$KEY token ghp_abcdefghijklmnopqrstuvwxyz0123")
        record = self.run_once(api_key_file=str(self.key_file()))
        self.assertIsNone(record["branch"])
        self.assertEqual(record["outcome"], "needs_review")
        self.assertIn("NEEDS_REVIEW: no changes", self.tracker_state()[0][0]["block_reason"])
        self.assertEqual(git(self.repo, "branch", "--format=%(refname:short)"), "main")
        written = self.feed.read_text() + (self.root / "tracker.json").read_text()
        self.assertNotIn("plain-secret-value", written)
        self.assertNotIn("ghp_abcdefghij", written)
        self.assertNotIn("ghp_titletitle", self.feed.read_text())

    def test_key_file_that_becomes_readable_stops_claiming(self) -> None:
        self.queue({})
        key_file = self.key_file()
        cfg = load_worker_config(self.config(api_key_file=str(key_file)))
        key_file.chmod(0o644)
        with self.assertRaises(WorkerError):
            run_worker(cfg, once=True)
        self.assertEqual(self.tracker_state()[1], [])

    def test_forbidden_or_unrouted_items_are_parked_without_checkout_or_runtime(self) -> None:
        cases = (
            {"repos": ["microsoft/amplifier-core"]},
            {"repos": ["https://github.com/microsoft/amplifier_core.git"]},
            {"title": "No route for this"},
        )
        for case in cases:
            with self.subTest(case):
                self.queue(case)
                unrouted = "title" in case and case["title"].startswith("No route")
                record = self.run_once(**({"default_route": ""} if unrouted else {}))
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("refused", True, "blocked"))
                self.assertEqual(self.tracker_state()[1][-3:], ["unclaim", "list", "block"])
                self.assertFalse((self.home / "pid").exists())
                self.assertFalse((self.workspace / "checkouts").exists())

    def test_naming_a_forbidden_repo_in_prose_is_not_refused(self) -> None:
        self.queue({"title": "Do not touch amplifier-core", "description": "Leave microsoft/amplifier-core alone"})
        record = self.run_once()
        self.assertEqual((record["outcome"], record["route"]), ("needs_review", "main"))
        self.assertTrue((self.home / "seen.json").exists())

    def test_unreadable_item_metadata_releases_instead_of_using_the_default_route(self) -> None:
        self.queue({"repos": ["microsoft/amplifier-core"]}, fail={"list": 1})
        record = self.run_once()
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("failed", True, "open"))
        self.assertIn("could not read", record["reason"])
        self.assertNotIn("route", record)
        self.assertFalse((self.home / "pid").exists())

    def test_repository_with_forbidden_remote_is_never_cloned(self) -> None:
        git(self.repo, "remote", "add", "origin", "https://github.com/microsoft/amplifier-core.git")
        self.queue({})
        record = self.run_once()
        self.assertEqual((record["outcome"], record["item_state"]), ("refused", "blocked"))
        self.assertIn("forbidden remote", record["reason"])
        self.assertFalse((self.home / "pid").exists())
        self.assert_clean()

    def test_runtime_crash_or_timeout_cleans_up_and_releases(self) -> None:
        for behavior, overrides, expected in (
            ({"crash": True}, {}, "provider exploded"),
            ({"sleep": 60}, {"turn_timeout_s": 2}, "exceeded"),
            ({"stop_reason": "max_tokens"}, {}, "max_tokens"),
        ):
            with self.subTest(expected):
                self.queue({})
                self.behave(shell="echo partial > partial.txt", **behavior)
                record = self.run_once(**overrides)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("failed", True, "open"))
                self.assertIn(expected, record["reason"])
                self.assertEqual(self.tracker_state()[0][0]["status"], "open")
                self.assert_clean()
                # Partial work survives for review.
                self.assertEqual(git(self.repo, "show", f"{record['branch']}:partial.txt"), "partial")

    def test_item_that_keeps_failing_is_parked_without_resetting_backoff(self) -> None:
        self.queue({}, {})
        self.behave(crash=True)
        records, waits = self.run_loop(5)
        self.assertEqual([r["item_state"] for r in records], ["open", "open", "blocked", "open", "open"])
        self.assertEqual(waits, [0.01, 0.02, 0.04, 0.08])  # the block after item 1 does not reset it

    def test_outage_before_the_prompt_never_blocks_items(self) -> None:
        for name, behavior, overrides in (
            ("initialize", {"crash_init": True}, {}),
            ("spawn", {}, {"runtime_bin": str(self.root / "no-such-runtime")}),
        ):
            with self.subTest(name):
                self.queue({})
                self.behave(**behavior)
                records, waits = self.run_loop(5, **overrides)
                self.assertEqual({(r["outcome"], r["prompted"], r["item_state"]) for r in records}, {("failed", False, "open")})
                self.assertEqual(waits, [0.01, 0.02, 0.04, 0.08])
                self.assertNotIn("block", self.tracker_state()[1])
                self.assert_clean()

    def test_failed_resolve_is_unconfirmed_backs_off_and_releases_only_its_own_hold(self) -> None:
        route = READ_ONLY_RESOLVE
        self.queue({}, fail={"resolve": 99})
        records, waits = self.run_loop(4, route=route)
        self.assertEqual([(r["outcome"], r["settled"], r["item_state"]) for r in records[:3]],
                         [("resolved", False, "open")] * 3)
        self.assertEqual((records[3]["outcome"], records[3]["prompted"]), ("blocked", False))  # parked, no 4th turn
        self.assertEqual(waits, [0.01, 0.02, 0.04])
        calls = self.tracker_state()[1]
        self.assertEqual(calls[:7], ["claim", "list", "list", "resolve", "list", "list", "unclaim"])

        self.queue({}, fail={"resolve": 1}, thief="someone-else")
        result = CliRunner().invoke(main, ["worker", "run", str(self.config(route=route)), "--once"])
        self.assertEqual(result.exit_code, 1, result.output)
        items, calls = self.tracker_state()
        self.assertEqual((items[0]["status"], items[0]["holder"]), ("held", "someone-else"))
        self.assertNotIn("unclaim", calls)

    def test_lost_custody_stops_the_turn_and_skips_settlement(self) -> None:
        self.queue({})
        self.behave(shell=f"echo partial > partial.txt && touch '{self.root / 'lose_custody'}'", sleep=60)
        started = time.monotonic()
        record = self.run_once(route=READ_ONLY_RESOLVE, turn_timeout_s=120)
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("custody_lost", False, "untouched"))
        items, calls = self.tracker_state()
        self.assertEqual(items[0]["status"], "held")
        self.assertEqual(calls, ["claim", "list"])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:partial.txt"), "partial")
        with self.assertRaises(ProcessLookupError):
            os.kill(int((self.home / "pid").read_text()), 0)

    def test_unsaveable_work_keeps_the_checkout_and_is_never_reported_as_success(self) -> None:
        commit = "git add -A && git commit -qm side"
        for name, shell in (
            ("removed .git", "echo keep > keep.txt && rm -rf .git"),
            ("side branch", f"git switch -qc side && echo keep > keep.txt && {commit} && git switch -q --detach HEAD~1"),
            ("nested repository", "git init -q sub && echo keep > sub/keep.txt && git -C sub add -A "
             "&& git -C sub -c user.name=t -c user.email=t@localhost commit -qm x"),
        ):
            with self.subTest(name):
                self.queue({})
                self.behave(shell=shell)
                record = self.run_once(route=READ_ONLY_RESOLVE)
                self.assertEqual((record["outcome"], record["item_state"]), ("save_failed", "blocked"))
                self.assertFalse(worker.succeeded(record))
                kept = Path(record["recovery_path"])
                self.assertEqual(kept.parent, self.workspace / "checkouts" / "recovery")
                self.assertTrue(kept.is_dir())
                self.assertIn(str(kept), self.tracker_state()[0][0]["block_reason"])
                self.assertNotIn("resolve", self.tracker_state()[1])

    @unittest.skipIf(getattr(os, "geteuid", lambda: 1)() == 0, "root ignores directory permissions")
    def test_cleanup_never_chmods_through_a_symlink(self) -> None:
        outside = self.root / "outside"
        outside.write_text("x")
        outside.chmod(0o400)
        locked = self.root / "checkout" / "locked"
        locked.mkdir(parents=True)
        (locked / "link").symlink_to(outside)
        locked.chmod(0o500)
        remove_checkout(self.root / "checkout")
        self.assertFalse((self.root / "checkout").exists())
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o400)

    def test_blocked_reply_never_resolves(self) -> None:
        for reply in ("BLOCKED: missing credentials", "I looked into it.\n\n**NEEDS_HUMAN:** which option?"):
            with self.subTest(reply):
                self.queue({})
                self.behave(reply=reply)
                record = self.run_once()
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("blocked", True, "blocked"))
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

    def test_hostile_checkout_config_and_hooks_never_run_in_the_worker(self) -> None:
        self.queue({})
        marker = self.root / "escaped"
        hook = self.executable("evil", f"open({str(marker)!r}, 'w').close()\n")
        self.behave(shell="; ".join([
            *(f"git config {key} {hook}" for key in
              ("core.fsmonitor", "core.sshCommand", "uploadpack.packObjectsHook", "filter.x.clean")),
            "git config core.hooksPath hooks && mkdir hooks",
            f"ln -s {hook} hooks/reference-transaction",
            "echo '* filter=x' > .gitattributes && echo data > data.txt",
        ]))
        record = self.run_once()
        self.assertFalse(marker.exists(), "the worker executed code from the agent-controlled checkout")
        self.assertEqual(record["outcome"], "needs_review")
        self.assert_clean()

    def test_sigterm_releases_the_item_and_removes_the_checkout(self) -> None:
        self.queue({})
        self.behave(sleep=60)
        env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))
        proc = subprocess.Popen(
            [sys.executable, "-c", "from agent_pack.cli import main; main()", "worker", "run", str(self.config())],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.addCleanup(proc.kill)
        deadline = time.monotonic() + 30
        while not (self.home / "sleeping").exists():
            self.assertLess(time.monotonic(), deadline, "runtime never received the prompt")
            time.sleep(0.05)
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=30), 0)
        items, calls = self.tracker_state()
        self.assertEqual((items[0]["status"], calls[-1]), ("open", "unclaim"))
        self.assert_clean()
        with self.assertRaises(ProcessLookupError):
            os.kill(int((self.home / "pid").read_text()), 0)

    def test_unblocking_a_parked_item_gets_fresh_attempts(self) -> None:
        self.queue({})
        self.behave(crash=True)
        cfg = load_worker_config(self.config(poll_interval_s=0.01))
        tracker_path = self.root / "tracker.json"
        reopened = False

        def wait_and_reopen(_sec: float) -> None:
            nonlocal reopened
            if not reopened:
                state = json.loads(tracker_path.read_text())
                if state["items"][0]["status"] == "blocked":
                    state["items"][0]["status"] = "open"
                    state["items"][0]["block_reason"] = ""
                    tracker_path.write_text(json.dumps(state))
                    self.behave(reply="Fixed cleanly.", shell="echo fixed > fixed.txt")
                    reopened = True

        with mock.patch.object(worker._STOP, "wait", wait_and_reopen):
            records = run_worker(cfg, max_items=4)
        self.assertTrue(reopened)
        self.assertEqual([r["outcome"] for r in records[:3]], ["failed", "failed", "blocked"])
        self.assertEqual((records[3]["outcome"], records[3]["settled"], records[3]["prompted"]), ("needs_review", True, True))
        self.assert_clean()

    def test_cli_validate_config(self) -> None:
        ok = CliRunner().invoke(main, ["worker", "validate-config", str(self.config())])
        self.assertEqual(ok.exit_code, 0, ok.output)
        self.assertIn("amplifier-core", ok.output)
        bad = CliRunner().invoke(main, ["worker", "validate-config", str(self.config(project="Nope"))])
        self.assertEqual(bad.exit_code, 1)
        self.assertIn("invalid project name", bad.output)

    def amplifier_config(self, route: str = "", **overrides) -> Path:
        fake = self.executable("amplifier", FAKE_RUNTIME)
        overrides.setdefault("amplifier_bin", str(fake))
        return self.config(route=route, **overrides)

    def amplifier_once(self, route: str = "", **overrides) -> dict:
        return run_worker(load_worker_config(self.amplifier_config(route, **overrides)), once=True)[0]

    def reviewer(self, body: str) -> str:
        script = self.executable("reviewer", body)
        return f"review_cmd = [{json.dumps(str(script))}]"

    def test_amplifier_backend_runs_a_session_in_the_checkout_without_a_model_key(self) -> None:
        self.queue({})
        self.behave(no_modes=True, shell="echo fix > fix.txt")
        record = self.amplifier_once()
        self.assertEqual((record["outcome"], record["backend"], record["session_id"]), ("needs_review", "amplifier", "s1"))
        seen = json.loads((self.home / "seen.json").read_text())
        argv = json.loads((self.home / "argv.json").read_text())
        self.assertEqual(argv, ["--workspace", seen["cwd"], "acp"])
        self.assertEqual(seen["key"], "")
        self.assertEqual(seen["meta"], {"com.microsoft.amplifier.session": {"agentCreated": True}})
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "fix")
        self.assert_clean()

    def test_agent_runtime_backend_does_not_send_amplifier_session_meta(self) -> None:
        self.queue({})
        self.behave(shell="echo fix > fix.txt")
        record = run_worker(load_worker_config(self.config(backend="agent-runtime")), once=True)[0]
        self.assertEqual((record["outcome"], record["backend"]), ("needs_review", "agent-runtime"))
        seen = json.loads((self.home / "seen.json").read_text())
        self.assertIsNone(seen["meta"])

    def test_amplifier_is_the_default_only_for_write_routes_and_cannot_be_read_only(self) -> None:
        cfg = load_worker_config(self.amplifier_config())
        self.assertEqual({route.backend for route in cfg.routes}, {"amplifier"})
        cfg = load_worker_config(self.amplifier_config('mode = "read_only"'))
        self.assertEqual({route.backend for route in cfg.routes}, {"agent-runtime"})
        cfg = load_worker_config(self.amplifier_config(backend="agent-runtime"))
        self.assertEqual({route.backend for route in cfg.routes}, {"agent-runtime"})
        with self.assertRaisesRegex(WorkerConfigError, "read_only"):
            load_worker_config(self.amplifier_config('backend = "amplifier"\nmode = "read_only"'))
        with self.assertRaisesRegex(WorkerConfigError, "amplifier_bin"):
            load_worker_config(self.config(route='backend = "amplifier"'))

    def test_interrupted_amplifier_turn_is_cancelled_before_the_item_is_released(self) -> None:
        self.queue({})
        self.behave(no_modes=True, hang=True)
        record = self.amplifier_once(turn_timeout_s=2)
        self.assertEqual((record["outcome"], record["item_state"]), ("failed", "open"))
        self.assertTrue((self.home / "cancelled").exists())
        self.assert_clean()

    def test_unconfirmed_amplifier_turn_keeps_the_checkout_and_parks_the_item(self) -> None:
        self.queue({})
        self.behave(no_modes=True, shell="echo partial > partial.txt", hang=True, ignore_cancel=True)
        with mock.patch.object(worker, "CANCEL_WAIT_S", 0.5), mock.patch.object(worker, "preserve_work") as preserve:
            record = self.amplifier_once(turn_timeout_s=2)
        preserve.assert_not_called()
        self.assert_left_live(record)

    def assert_left_live(self, record: dict) -> None:
        """A possibly running session keeps its checkout in place, unread and unresolved."""
        self.assertEqual((record["outcome"], record["item_state"]), ("unconfirmed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        kept = Path(record["recovery_path"])
        self.assertEqual(kept.parent, self.workspace / "checkouts")
        self.assertTrue((kept / "partial.txt").exists())
        self.assertNotIn("branch", record)
        self.assertEqual(git(self.repo, "branch", "--format=%(refname:short)"), "main")
        reason = self.tracker_state()[0][0]["block_reason"]
        for expected in (str(kept), record["session_id"], "may still be running"):
            self.assertIn(expected, reason)
        self.assertNotIn("resolve", self.tracker_state()[1])

    def test_end_turn_with_a_tool_still_running_is_not_treated_as_finished(self) -> None:
        self.queue({})
        self.behave(no_modes=True, shell="echo partial > partial.txt",
                    stream=[["call-1", "in_progress"], "STARTED"])
        with mock.patch.object(worker, "preserve_work") as preserve:
            record = self.amplifier_once("resolve_on_complete = true\n" + self.reviewer(APPROVE_ALL))
        preserve.assert_not_called()
        self.assert_left_live(record)
        self.assertIn("1 tool call(s) unfinished", record["reason"])

    def test_timed_out_or_cancelled_turn_with_an_unfinished_tool_keeps_the_checkout(self) -> None:
        running = [["call-1", "in_progress"]]
        for name, behavior in (
            ("cancel leaves the tool running", {"hang": True}),
            ("end_turn races the timeout", {"hang": True, "cancel_reason": "end_turn"}),
            ("turn reports cancelled", {"stop_reason": "cancelled"}),
        ):
            with self.subTest(name):
                self.queue({})
                self.behave(no_modes=True, shell="echo partial > partial.txt", stream=running, **behavior)
                with mock.patch.object(worker, "preserve_work") as preserve:
                    record = self.amplifier_once(turn_timeout_s=2)
                preserve.assert_not_called()
                self.assert_left_live(record)
                self.assertIn("1 tool call(s) unfinished", record["reason"])

    def test_cancel_that_finishes_every_tool_releases_the_item(self) -> None:
        self.queue({})
        self.behave(no_modes=True, hang=True, stream=[["call-1", "in_progress"]],
                    cancel_stream=[["call-1", "failed"]])
        record = self.amplifier_once(turn_timeout_s=2)
        self.assertEqual((record["outcome"], record["item_state"]), ("failed", "open"))
        self.assert_clean()

    def test_finished_tool_calls_do_not_hold_the_item(self) -> None:
        self.queue({})
        self.behave(no_modes=True, shell="echo fix > fix.txt", stream=[
            "Looking.", ["call-1", "in_progress"], ["call-2", "pending"], ["call-1", "completed"],
            ["call-2", "failed"], "Fixed it.",
        ])
        record = self.amplifier_once()
        self.assertEqual((record["outcome"], record["summary"]), ("needs_review", "Fixed it."))
        self.assert_clean()

    def test_blocked_line_after_a_tool_call_in_an_unkeyed_stream_never_resolves(self) -> None:
        narration = "I will check the credentials."
        done = [["call-1", "in_progress"], ["call-1", "completed"]]
        for name, stream in (
            ("after a tool call", [narration, *done, "BLOCKED: missing credentials"]),
            ("split by a late tool update", [narration, *done, "BLOCKED: missing", done[1], " credentials"]),
            ("marker split by a tool update", [narration, done[0], "BLOCK", done[1], "ED: missing credentials"]),
            ("before the truncation boundary", [*done, "BLOCKED: missing credentials\n" + "x" * 25_000]),
            ("later chunks truncate it", [*done, "BLOCKED: missing credentials\n", "x" * 25_000]),
            ("past the truncation boundary", [*done, "x" * 25_000 + "\nBLOC", "KED: missing credentials"]),
        ):
            with self.subTest(name):
                self.queue({})
                self.behave(no_modes=True, shell="echo fix > fix.txt", stream=stream)
                record = self.amplifier_once("resolve_on_complete = true\n" + self.reviewer(APPROVE_ALL))
                self.assertEqual((record["outcome"], record["item_state"]), ("blocked", "blocked"))
                self.assertTrue(record["reason"].startswith("BLOCKED: missing"))
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

    def test_stopped_amplifier_session_is_parked_not_rerun(self) -> None:
        self.queue({})
        self.behave(no_modes=True, stop_reason="cancelled")
        record = self.amplifier_once()
        self.assertEqual((record["outcome"], record["item_state"]), ("blocked", "blocked"))

    def test_review_gate_resolves_only_with_approvals_bound_to_the_saved_commit(self) -> None:
        approve = '("a", "x", head, "approve")'
        for name, rows, passed, detail in (
            ("two families", f'[{approve}, ("b", "y", head, "approve")]', True, ""),
            ("one family", f'[{approve}, ("b", "x", head, "approve")]', False, "1 of 2"),
            ("stale head", f'[{approve}, ("b", "y", "0" * 40, "approve")]', False, "1 of 2"),
            ("rejection", f'[{approve}, ("b", "y", head, "approve"), ("c", "z", head, "reject")]', False, "not approved by c"),
            ("one reviewer, two families", f'[{approve}, (" A ", "y", head, "approve")]', False, "claims several"),
            ("same family respelled", f'[{approve}, ("b", " X ", head, "approve")]', False, "1 of 2"),
            ("blank family", f'[{approve}, ("b", "  ", head, "approve")]', False, "required JSON verdicts"),
            ("blank reviewer", f'[{approve}, (" ", "y", head, "approve")]', False, "required JSON verdicts"),
        ):
            with self.subTest(name):
                self.queue({})
                self.behave(shell="echo fix > fix.txt")
                route = "resolve_on_complete = true\n" + self.reviewer(REVIEWS % rows)
                record = self.run_once(route=route)
                state = "resolved" if passed else "blocked"
                self.assertEqual((record["item_state"], record["review"]["passed"]), (state, passed))
                self.assertIn(detail, record["review"]["detail"])
                self.assertEqual(record["head_sha"], git(self.repo, "rev-parse", record["branch"]))

    def test_review_needs_two_families_and_bounded_output(self) -> None:
        for families in (1, 0, '"2"'):
            with self.subTest(families), self.assertRaisesRegex(WorkerConfigError, "at least 2"):
                load_worker_config(self.config(route=self.reviewer("") + f"\nreview_families = {families}"))
        self.queue({})
        self.behave(shell="echo fix > fix.txt")
        noisy = "print('x' * 200_000)"
        with mock.patch.object(worker, "MAX_REVIEW_BYTES", 100_000):
            record = self.run_once(route="resolve_on_complete = true\n" + self.reviewer(noisy))
        self.assertEqual((record["outcome"], record["item_state"]), ("needs_review", "blocked"))
        self.assertIn("more than 100000 bytes", record["reason"])

    def test_review_prose_crash_or_no_changes_never_resolve(self) -> None:
        for name, body, shell, expected in (
            ("prose", 'print("LGTM, approved")', "echo fix > fix.txt", "REVIEW_FAILED"),
            ("crash", "raise SystemExit(3)", "echo fix > fix.txt", "exited 3"),
            ("no changes", "raise SystemExit(0)", "", "no changes to review"),
        ):
            with self.subTest(name):
                self.queue({})
                self.behave(shell=shell)
                record = self.run_once(route="resolve_on_complete = true\n" + self.reviewer(body))
                self.assertEqual((record["outcome"], record["item_state"]), ("needs_review", "blocked"))
                self.assertIn(expected, record["reason"])

    def test_review_retry_and_auto_pr_config_validation(self) -> None:
        cfg = load_worker_config(
            self.config(
                max_review_retries=2,
                gh_bin=str(self.gh),
                route=self.reviewer(APPROVE_ALL) + "\nauto_pr = true\nauto_pr_draft = true",
            )
        )
        self.assertEqual(cfg.max_review_retries, 2)
        self.assertEqual(cfg.routes[0].max_review_retries, 2)
        self.assertTrue(cfg.routes[0].auto_pr)
        self.assertTrue(cfg.routes[0].auto_pr_draft)
        # Top-level max_review_retries applies only to routes with review_cmd; routes without get 0.
        cfg_no_review = load_worker_config(self.config(max_review_retries=2))
        self.assertEqual(cfg_no_review.routes[0].max_review_retries, 0)
        # Route override can raise or disable retries relative to top-level default.
        cfg_override = load_worker_config(
            self.config(max_review_retries=2, route=self.reviewer(APPROVE_ALL) + "\nmax_review_retries = 0")
        )
        self.assertEqual(cfg_override.routes[0].max_review_retries, 0)
        bad = (
            {"max_review_retries": -1},
            {"max_review_retries": 11},
            {"max_review_retries": True},
            {"max_review_retries": "2"},
            {"route": "max_review_retries = 1"},
            {"route": self.reviewer(APPROVE_ALL) + "\nmax_review_retries = -1"},
            {"route": self.reviewer(APPROVE_ALL) + "\nmax_review_retries = true"},
            {"route": 'auto_pr = "yes"'},
            {"route": "auto_pr = true"},  # auto_pr requires review_cmd
            {"route": "auto_pr_draft = true"},
            {"route": self.reviewer(APPROVE_ALL) + "\nauto_pr_draft = true"},
            {"route": 'mode = "read_only"\nauto_pr = true\n' + self.reviewer(APPROVE_ALL)},
        )
        for overrides in bad:
            with self.subTest(overrides), self.assertRaises(WorkerConfigError):
                load_worker_config(self.config(**overrides))

    def test_review_retry_succeeds_on_pass_two_and_sends_structured_findings(self) -> None:
        self.queue({"title": "Fix edge case", "acceptance": "Handles null input"})
        self.behave(turns=[
            {
                "shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm 'initial fix'",
                "reply": "Initial fix committed.",
            },
            {
                "shell": "echo v2 > fix.txt && git add fix.txt && git commit -qm 'address review findings'",
                "reply": "Addressed P1 null check and re-ran tests.",
            },
        ])
        state_file = self.root / "review_calls.json"
        reviewer_body = f"""
import json, os
from pathlib import Path
head = os.environ["REVIEW_HEAD_SHA"]
path = Path({str(state_file)!r})
calls = json.loads(path.read_text()) if path.exists() else []
calls.append(head)
path.write_text(json.dumps(calls))
if len(calls) == 1:
    print(json.dumps({{
        "summary": "One P1 defect found on initial commit.",
        "p1_findings": ["top-level: missing null check"],
        "reviews": [
            {{
                "reviewer": "rev-a",
                "family": "family-a",
                "head_sha": head,
                "verdict": "request_changes",
                "summary": "Guard against None before dereferencing.",
                "p1_findings": ["fix.txt:1 must handle None safely"],
            }},
            {{
                "reviewer": "rev-b",
                "family": "family-b",
                "head_sha": head,
                "verdict": "approve",
                "summary": "Looks good.",
                "p1_findings": [],
            }},
        ],
    }}))
else:
    print(json.dumps({{
        "reviews": [
            {{"reviewer": "rev-a", "family": "family-a", "head_sha": head, "verdict": "approve"}},
            {{"reviewer": "rev-b", "family": "family-b", "head_sha": head, "verdict": "approve"}},
        ],
    }}))
"""
        route = "resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reviewer_body)
        record = self.run_once(route=route)

        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertEqual(record["review_retries"], 1)
        self.assertTrue(record["review"]["passed"])
        calls = json.loads(state_file.read_text())
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(calls[0], calls[1])
        self.assertEqual(record["head_sha"], calls[1])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "v2")
        # Verify the retry prompt ran in the same checkout and carried the exact structured feedback.
        seen0 = json.loads((self.home / "seen-0.json").read_text())
        seen1 = json.loads((self.home / "seen-1.json").read_text())
        self.assertEqual(seen0["cwd"], seen1["cwd"])
        for expected in (
            calls[0], record["branch"], "Review fix attempt: 1 of 2",
            "One P1 defect found on initial commit.",
            "top-level: missing null check",
            "rev-a (family-a)",
            "Guard against None before dereferencing.",
            "fix.txt:1 must handle None safely",
            "rev-b (family-b)",
        ):
            self.assertIn(expected, seen1["prompt"])
        self.assert_clean()

        # Sensitive values in reviewer names, families, or gate detail are redacted before entering retry prompts.
        secret_rev = "ghp_RejectingReviewerSecret123456"
        secret_fam = "ghp_ApprovingFamilySecret987654"
        self.queue({"title": "Redact retry prompt"})
        self.behave(turns=[
            {"shell": "echo v1 > r.txt && git add r.txt && git commit -qm v1", "reply": "v1"},
            {"shell": "echo v2 > r.txt && git add r.txt && git commit -qm v2", "reply": "v2"},
        ])
        secret_reviewer_body = f"""
import json, os
from pathlib import Path
head = os.environ["REVIEW_HEAD_SHA"]
flag = Path({str(self.root / "sec_review_ran")!r})
if not flag.exists():
    flag.write_text("1")
    print(json.dumps({{
        "reviews": [
            {{"reviewer": "rev-{secret_rev}", "family": "fam-a", "head_sha": head, "verdict": "request_changes",
              "summary": "Check token {secret_rev}"}},
            {{"reviewer": "rev-b", "family": "fam-{secret_fam}", "head_sha": head, "verdict": "approve"}},
        ],
    }}))
else:
    print(json.dumps({{
        "reviews": [
            {{"reviewer": "rev-a", "family": "fam-a", "head_sha": head, "verdict": "approve"}},
            {{"reviewer": "rev-b", "family": "fam-b", "head_sha": head, "verdict": "approve"}},
        ],
    }}))
"""
        record = self.run_once(route="resolve_on_complete = true\nmax_review_retries = 1\n" + self.reviewer(secret_reviewer_body))
        self.assertEqual((record["outcome"], record["item_state"]), ("resolved", "resolved"))
        seen1_prompt = json.loads((self.home / "seen-1.json").read_text())["prompt"]
        self.assertNotIn(secret_rev, seen1_prompt)
        self.assertNotIn(secret_fam, seen1_prompt)
        self.assertIn("[redacted]", seen1_prompt)
        self.assert_clean()

        # Uncommitted changes snapshotted on turn 1 are materialized in the retry checkout at the exact rejected SHA.
        rejected_file = self.root / "rejected_snapshot_sha.txt"
        inspected_file = self.root / "inspected_snapshot.txt"
        self.queue({"title": "Uncommitted snapshot retry"})
        self.behave(turns=[
            {"shell": "echo v1 > snap.txt", "reply": "Left uncommitted changes."},
            {
                "shell": (
                    f"{sys.executable} -c \""
                    "import pathlib, subprocess; "
                    f"rej = pathlib.Path({str(rejected_file)!r}).read_text().strip(); "
                    "head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(); "
                    "assert head == rej, f'{head} != {rej}'; "
                    "show = subprocess.check_output(['git', 'show', '--stat', 'HEAD'], text=True); "
                    "assert 'snap.txt' in show, show; "
                    f"pathlib.Path({str(inspected_file)!r}).write_text(head + '\\n')\" "
                    "&& echo v2 > snap.txt && git add snap.txt && git commit -qm 'fix snapshot'"
                ),
                "reply": "Inspected snapshot commit and committed fix.",
            },
        ])
        snap_reviewer_body = f"""
import json, os
from pathlib import Path
head = os.environ["REVIEW_HEAD_SHA"]
marker = Path({str(rejected_file)!r})
if not marker.exists():
    marker.write_text(head)
    print(json.dumps({{
        "reviews": [
            {{"reviewer": "rev-a", "family": "fam-a", "head_sha": head, "verdict": "request_changes",
              "p1_findings": ["update snap.txt to v2"]}},
            {{"reviewer": "rev-b", "family": "fam-b", "head_sha": head, "verdict": "approve"}},
        ],
    }}))
else:
    print(json.dumps({{
        "reviews": [
            {{"reviewer": "rev-a", "family": "fam-a", "head_sha": head, "verdict": "approve"}},
            {{"reviewer": "rev-b", "family": "fam-b", "head_sha": head, "verdict": "approve"}},
        ],
    }}))
"""
        record = self.run_once(route="resolve_on_complete = true\nmax_review_retries = 1\n" + self.reviewer(snap_reviewer_body))
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertEqual(record["review_retries"], 1)
        rejected_sha = rejected_file.read_text().strip()
        self.assertEqual(inspected_file.read_text().strip(), rejected_sha)
        self.assertEqual(git(self.repo, "rev-parse", f"{record['branch']}^"), rejected_sha)
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:snap.txt"), "v2")
        self.assert_clean()

    def test_preserve_work_retains_whitespace_only_filename_on_initial_and_retry_saves(self) -> None:
        marker = self.root / "ws_review_ran"
        ws_reviewer_body = f"""
import json, os
from pathlib import Path
head = os.environ["REVIEW_HEAD_SHA"]
flag = Path({str(marker)!r})
if not flag.exists():
    flag.write_text(head)
    print(json.dumps({{
        "reviews": [
            {{"reviewer": "rev-a", "family": "fam-a", "head_sha": head, "verdict": "request_changes",
              "p1_findings": ["update whitespace file content"]}},
            {{"reviewer": "rev-b", "family": "fam-b", "head_sha": head, "verdict": "approve"}},
        ],
    }}))
else:
    print(json.dumps({{
        "reviews": [
            {{"reviewer": "rev-a", "family": "fam-a", "head_sha": head, "verdict": "approve"}},
            {{"reviewer": "rev-b", "family": "fam-b", "head_sha": head, "verdict": "approve"}},
        ],
    }}))
"""
        self.queue({"title": "Whitespace-only filename"})
        self.behave(turns=[
            {"shell": "printf 'v1\\n' > '   ' && git add '   ' && git commit -qm 'add spaces'", "reply": "v1"},
            {"shell": "printf 'v2\\n' > '   ' && git add '   ' && git commit -qm 'fix spaces'", "reply": "v2"},
        ])
        record = self.run_once(
            route="resolve_on_complete = true\nmax_review_retries = 1\n" + self.reviewer(ws_reviewer_body)
        )
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertEqual(record["review_retries"], 1)
        self.assertTrue(record["branch"])
        self.assertIn("   ", record["changed_files"])
        self.assertNotEqual(
            git(self.repo, "rev-parse", f"{self.head}^{{tree}}"),
            git(self.repo, "rev-parse", f"refs/heads/{record['branch']}^{{tree}}"),
        )
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:   "), "v2")
        self.assert_clean()

    def test_review_retry_exhausts_cleanly_without_opening_pr(self) -> None:
        origin = self.add_bare_origin()
        self.queue({})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {"shell": "echo v2 > fix.txt && git add fix.txt && git commit -qm v2", "reply": "v2"},
            {"shell": "echo v3 > fix.txt && git add fix.txt && git commit -qm v3", "reply": "v3"},
        ])
        reject_body = """
import json, os
head = os.environ["REVIEW_HEAD_SHA"]
print(json.dumps({
    "reviews": [
        {"reviewer": "rev-a", "family": "family-a", "head_sha": head, "verdict": "request_changes",
         "p1_findings": ["still broken"]},
        {"reviewer": "rev-b", "family": "family-b", "head_sha": head, "verdict": "approve"},
    ],
}))
"""
        route = (
            "resolve_on_complete = true\nmax_review_retries = 2\nauto_pr = true\n"
            + self.reviewer(reject_body)
        )
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)

        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("needs_review", True, "blocked"))
        self.assertEqual(record["review_retries"], 2)
        self.assertFalse(record["review"]["passed"])
        self.assertIn("REVIEW_FAILED:", record["reason"])
        self.assertNotIn("pr_url", record)
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "v3")
        self.assert_clean()

    def test_review_retry_stops_when_no_new_commit_is_produced(self) -> None:
        reject_body = """
import json, os
from pathlib import Path
head = os.environ["REVIEW_HEAD_SHA"]
counter = Path(%r)
count = int(counter.read_text()) if counter.exists() else 0
counter.write_text(str(count + 1))
print(json.dumps({
    "reviews": [
        {"reviewer": "rev-a", "family": "family-a", "head_sha": head, "verdict": "request_changes",
         "p1_findings": ["fix bug"]},
        {"reviewer": "rev-b", "family": "family-b", "head_sha": head, "verdict": "approve"},
    ],
}))
"""
        for name, first_shell in (
            ("clean commit unchanged", "echo v1 > fix.txt && git add fix.txt && git commit -qm v1"),
            ("snapshot unchanged", "echo v1 > fix.txt"),
        ):
            with self.subTest(name):
                counter = self.root / f"review-count-{name.replace(' ', '_')}"
                self.queue({})
                self.behave(turns=[
                    {"shell": first_shell, "reply": "v1"},
                    {"reply": "I looked again and changed nothing."},
                ])
                route = "resolve_on_complete = true\nmax_review_retries = 3\n" + self.reviewer(reject_body % str(counter))
                record = self.run_once(route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("needs_review", "blocked"))
                self.assertEqual(record["review_retries"], 1)
                self.assertEqual(int(counter.read_text()), 1)  # did not re-run review on unchanged commit
                self.assertIn("produced no new commit", record["reason"])
                self.assertEqual(record["head_sha"], git(self.repo, "rev-parse", record["branch"]))
                self.assert_clean()

        # Concurrent branch advance during a retry turn (before preserve_work runs) preserves BOTH the
        # concurrent commit on refs/heads/<branch> AND the retry checkout in recovery/, without opening a PR.
        origin = self.add_bare_origin()
        counter = self.root / "review-count-cas"
        self.queue({"title": "Concurrent retry branch update"})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {"shell": "echo v2 > fix.txt && git add fix.txt && git commit -qm v2", "reply": "v2"},
        ])
        self.gh_state(create_output="https://github.com/example/project/pull/999\n")
        route = (
            "resolve_on_complete = true\nauto_pr = true\nmax_review_retries = 2\n"
            + self.reviewer(reject_body % str(counter))
        )
        real_preserve = worker.preserve_work
        preserve_calls = 0
        concurrent_sha = ""

        def advance_branch_before_retry_preserve(route_arg, checkout_arg, base_arg, branch_arg, item_id_arg, **kwargs):
            nonlocal preserve_calls, concurrent_sha
            preserve_calls += 1
            if preserve_calls == 2:
                prev = git(self.repo, "rev-parse", f"refs/heads/{branch_arg}")
                concurrent_sha = git(self.repo, "commit-tree", f"{prev}^{{tree}}", "-p", prev, "-m", "concurrent work")
                git(self.repo, "update-ref", f"refs/heads/{branch_arg}", concurrent_sha)
            return real_preserve(route_arg, checkout_arg, base_arg, branch_arg, item_id_arg, **kwargs)

        with self.patch_origin_slug(origin), mock.patch.object(
            worker, "preserve_work", side_effect=advance_branch_before_retry_preserve
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("save_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("moved concurrently", record["reason"])
        self.assertEqual(git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"), concurrent_sha)
        self.assertEqual(record["head_sha"], concurrent_sha)
        self.assertNotIn("review", record)
        self.assertNotIn("pr_url", record)
        kept = Path(record["recovery_path"])
        self.assertEqual(kept.parent, self.workspace / "checkouts" / "recovery")
        self.assertTrue(kept.is_dir())
        self.assertEqual((kept / "fix.txt").read_text().strip(), "v2")
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        self.assertNotIn("resolve", self.tracker_state()[1])
        worker.remove_checkout(self.workspace / "checkouts" / "recovery")
        self.assert_clean()

        # Concurrent branch advance immediately AFTER preserve_work CAS (between save_checkout and review)
        # refuses to adopt, review, or publish the concurrent writer's commit.
        for name, move_on_call, turns in (
            (
                "moved after initial save before review",
                1,
                [{"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"}],
            ),
            (
                "moved after retry save before re-review",
                2,
                [
                    {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
                    {"shell": "echo v2 > fix.txt && git add fix.txt && git commit -qm v2", "reply": "v2"},
                ],
            ),
        ):
            with self.subTest(name):
                counter = self.root / f"review-count-post-cas-{move_on_call}"
                self.queue({"title": f"Post-CAS move {name}"})
                self.behave(turns=turns)
                self.gh_state(create_output="https://github.com/example/project/pull/997\n")
                route = (
                    "resolve_on_complete = true\nauto_pr = true\nmax_review_retries = 2\n"
                    + self.reviewer(reject_body % str(counter))
                )
                post_calls = 0
                moved_sha = ""
                worker_sha = ""

                def move_after_preserve(route_arg, checkout_arg, base_arg, branch_arg, item_id_arg, **kwargs):
                    nonlocal post_calls, moved_sha, worker_sha
                    res = real_preserve(route_arg, checkout_arg, base_arg, branch_arg, item_id_arg, **kwargs)
                    post_calls += 1
                    if post_calls == move_on_call:
                        worker_sha = res[2]
                        moved_sha = git(
                            self.repo, "commit-tree", f"{worker_sha}^{{tree}}", "-p", worker_sha, "-m", "post-cas writer"
                        )
                        git(self.repo, "update-ref", f"refs/heads/{branch_arg}", moved_sha)
                    return res

                with self.patch_origin_slug(origin), mock.patch.object(
                    worker, "preserve_work", side_effect=move_after_preserve
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("needs_review", True, "blocked"))
                self.assertIn("CONCURRENT_UPDATE", record["reason"])
                self.assertEqual(record["head_sha"], worker_sha)
                self.assertEqual(record["branch_head_sha"], moved_sha)
                self.assertEqual(git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"), moved_sha)
                self.assertNotIn("review", record)
                self.assertNotIn("pr_url", record)
                expected_reviews = 0 if move_on_call == 1 else 1
                self.assertEqual(int(counter.read_text()) if counter.exists() else 0, expected_reviews)
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # Retry reverting all changes back to base retains the previously saved rejected revision
        # (both for a committed change and for an uncommitted snapshot) and neither opens a PR nor resolves.
        for name, first_shell, revert_shell in (
            (
                "committed rejected change reverted",
                "echo v1 > fix.txt && git add fix.txt && git commit -qm v1",
                "git reset --hard HEAD~1",
            ),
            (
                "uncommitted snapshot reverted",
                "echo v1 > fix.txt",
                "rm -f fix.txt",
            ),
        ):
            with self.subTest(name):
                counter = self.root / f"review-count-revert-{name.replace(' ', '_')}"
                self.queue({"title": f"Revert check {name}"})
                self.behave(turns=[
                    {"shell": first_shell, "reply": "v1"},
                    {"shell": revert_shell, "reply": "Reverted everything."},
                ])
                self.gh_state(create_output="https://github.com/example/project/pull/998\n")
                route = (
                    "resolve_on_complete = true\nauto_pr = true\nmax_review_retries = 2\n"
                    + self.reviewer(reject_body % str(counter))
                )
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("needs_review", True, "blocked"))
                self.assertEqual(record["review_retries"], 1)
                self.assertIn("reverted all changes; retained previous revision", record["reason"])
                self.assertTrue(record["branch"])
                self.assertEqual(git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
                self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "v1")
                self.assertFalse(record["review"]["passed"])
                self.assertNotIn("pr_url", record)
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assertNotIn("resolve", self.tracker_state()[1])
                if name == "committed rejected change reverted":
                    self.assertNotIn("retry_recovery_branch", record)
                self.assert_clean()

        # Retry committing a revert or multiple commits ending at the base tree (including blocked retries)
        # retains the rejected branch AND preserves the retry commits under a persistent recovery branch.
        for name, retry_turn, expected_outcome, check_parent_file in (
            (
                "committed revert on retry",
                {"shell": "git revert --no-edit HEAD", "reply": "Committed revert."},
                "needs_review",
                None,
            ),
            (
                "multi-commit retry ending at base tree",
                {
                    "shell": (
                        "echo interim > extra.txt && git add extra.txt && git commit -qm 'interim work' "
                        "&& git rm -q fix.txt extra.txt && git commit -qm 'back to base tree'"
                    ),
                    "reply": "Tried approach and backed out.",
                },
                "needs_review",
                "extra.txt",
            ),
            (
                "blocked retry after committed revert",
                {"shell": "git revert --no-edit HEAD", "reply": "NEEDS_HUMAN: cannot safely proceed after revert"},
                "blocked",
                None,
            ),
        ):
            with self.subTest(name):
                counter = self.root / f"review-count-rec-{name.replace(' ', '_')}"
                self.queue({"title": f"Retry recovery check {name}"})
                self.behave(turns=[
                    {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
                    retry_turn,
                ])
                self.gh_state(create_output="https://github.com/example/project/pull/996\n")
                route = (
                    "resolve_on_complete = true\nauto_pr = true\nmax_review_retries = 2\n"
                    + self.reviewer(reject_body % str(counter))
                )
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), (expected_outcome, True, "blocked"))
                self.assertEqual(record["review_retries"], 1)
                self.assertEqual(git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
                self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "v1")
                rec_branch = record["retry_recovery_branch"]
                self.assertTrue(rec_branch.startswith(f"{record['branch']}-retry-"))
                self.assertEqual(git(self.repo, "rev-parse", f"refs/heads/{rec_branch}"), record["retry_recovery_sha"])
                self.assertNotEqual(record["retry_recovery_sha"], record["head_sha"])
                if check_parent_file:
                    self.assertEqual(git(self.repo, "show", f"{rec_branch}^:{check_parent_file}"), "interim")
                if expected_outcome == "needs_review":
                    self.assertIn(f"retry commits saved to {rec_branch}", record["reason"])
                self.assertNotIn("pr_url", record)
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # Initial-turn committed reverts and multi-commit sequences ending at the base tree (including blocked turns)
        # preserve durable recovery branches after checkout cleanup without opening a PR or resolving.
        for name, init_turn, expected_outcome, check_parent_file in (
            (
                "initial turn committed revert",
                {
                    "shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1 && git revert --no-edit HEAD",
                    "reply": "Tried and reverted cleanly.",
                },
                "needs_review",
                "fix.txt",
            ),
            (
                "initial turn multi-commit ending at base tree",
                {
                    "shell": (
                        "echo interim > extra.txt && git add extra.txt && git commit -qm 'interim work' "
                        "&& git rm -q extra.txt && git commit -qm 'back to base tree'"
                    ),
                    "reply": "Backed out multi-commit attempt.",
                },
                "needs_review",
                "extra.txt",
            ),
            (
                "initial turn blocked after committed revert",
                {
                    "shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1 && git revert --no-edit HEAD",
                    "reply": "NEEDS_HUMAN: reverted after discovering missing context",
                },
                "blocked",
                "fix.txt",
            ),
        ):
            with self.subTest(name):
                self.queue({"title": f"Initial recovery check {name}"})
                self.behave(turns=[init_turn])
                self.gh_state(create_output="https://github.com/example/project/pull/995\n")
                route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), (expected_outcome, True, "blocked"))
                self.assertIsNone(record["branch"])
                rec_branch = record["recovery_branch"]
                self.assertIn("-recovery-", rec_branch)
                self.assertEqual(git(self.repo, "rev-parse", f"refs/heads/{rec_branch}"), record["recovery_sha"])
                self.assertNotEqual(record["recovery_sha"], self.head)
                self.assertTrue(git(self.repo, "show", f"{rec_branch}^:{check_parent_file}"))
                self.assertIn(rec_branch, record["reason"])
                self.assertNotIn("pr_url", record)
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

    def test_review_retry_skips_non_retryable_review_failures_and_respects_blocker(self) -> None:
        # Crash, missing family, or operational/unknown verdicts must not trigger coding retries.
        for name, body in (
            ("reviewer crash", "raise SystemExit(2)"),
            ("insufficient families", REVIEWS % '[("a", "x", head, "approve")]'),
            ("mixed approve and error verdict", REVIEWS % '[("a", "x", head, "approve"), ("b", "y", head, "error")]'),
            ("unavailable verdict", REVIEWS % '[("a", "x", head, "unavailable"), ("b", "y", head, "approve")]'),
            ("unknown verdict", REVIEWS % '[("a", "x", head, "bogus_verdict"), ("b", "y", head, "approve")]'),
            ("mixed request_changes and error", REVIEWS % '[("a", "x", head, "request_changes"), ("b", "y", head, "error")]'),
        ):
            with self.subTest(name):
                self.queue({})
                self.behave(shell="echo v1 > fix.txt && git add fix.txt && git commit -qm v1")
                route = "resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(body)
                record = self.run_once(route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("needs_review", "blocked"))
                self.assertNotIn("review_retries", record)
                self.assertEqual((self.home / "turn_count").read_text(), "1")

        # Blocker raised during a retry turn (with committed changes) updates head_sha and clears stale review.
        self.queue({})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {
                "shell": "echo v2 > fix.txt && git add fix.txt && git commit -qm v2",
                "reply": "NEEDS_HUMAN: cannot resolve ambiguous requirement",
            },
        ])
        reject = REVIEWS % '[("a", "x", head, "request_changes"), ("b", "y", head, "approve")]'
        record = self.run_once(route="resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reject))
        self.assertEqual((record["outcome"], record["item_state"]), ("blocked", "blocked"))
        self.assertEqual(record["review_retries"], 1)
        self.assertEqual(record["head_sha"], git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"))
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "v2")
        self.assertNotIn("review", record)
        self.assertIn("NEEDS_HUMAN: cannot resolve ambiguous requirement", record["reason"])
        self.assert_clean()

        # Cancelled Amplifier retry turn (with uncommitted changes) also updates head_sha and clears stale review.
        self.queue({})
        self.behave(turns=[
            {"no_modes": True, "shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {"no_modes": True, "shell": "echo v2-wip > fix.txt", "stop_reason": "cancelled", "reply": ""},
        ])
        record = self.amplifier_once("resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reject))
        self.assertEqual((record["outcome"], record["item_state"]), ("blocked", "blocked"))
        self.assertEqual(record["review_retries"], 1)
        self.assertEqual(record["head_sha"], git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"))
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "v2-wip")
        self.assertNotIn("review", record)
        self.assert_clean()

    def test_auto_pr_creates_verified_pr_overrides_ambient_gh_repo_and_uses_minimal_body(self) -> None:
        origin = self.add_bare_origin()
        self.queue({"title": "[Fix] Add validation"})
        self.behave(
            shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok",
            reply="Internal agent prose that must not leak to public PR.",
        )
        self.gh_state(create_output="https://github.com/example/project/pull/101\n")
        route = (
            "resolve_on_complete = true\nauto_pr = true\nauto_pr_draft = true\n"
            + self.reviewer(APPROVE_ALL)
        )
        with (
            self.patch_origin_slug(origin),
            mock.patch.dict(os.environ, {"GH_REPO": "wrong/ambient-repo", "GH_HOST": "ghe.wrong.example"}),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)

        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertEqual(record["pr_url"], "https://github.com/example/project/pull/101")
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        raw_calls = self.gh_raw_calls()
        self.assertEqual(
            [c["args"][:2] for c in raw_calls],
            [["repo", "view"], ["repo", "view"], ["repo", "view"], ["pr", "list"], ["repo", "view"], ["pr", "create"], ["pr", "view"]],
        )
        for call in raw_calls:
            self.assertIsNone(call["gh_repo_env"])
            self.assertIsNone(call["gh_host_env"])
        for idx in (0, 1, 2, 4):
            self.assertEqual(raw_calls[idx]["args"][2], "github.com/example/project")
        for idx in (3, 5, 6):
            self.assertIn("--repo=github.com/example/project", raw_calls[idx]["args"])
        create_args = raw_calls[5]["args"]
        self.assertIn("--base=main", create_args)
        self.assertIn(f"--head={record['branch']}", create_args)
        self.assertIn("--draft", create_args)
        self.assertIn("--title=[Fix] Add validation", create_args)
        body_arg = next(a for a in create_args if a.startswith("--body="))
        self.assertIn(record["head_sha"], body_arg)
        self.assertNotIn("Internal agent prose", body_arg)
        feed_record = json.loads(self.feed.read_text().splitlines()[-1])
        self.assertEqual(feed_record["pr_url"], "https://github.com/example/project/pull/101")
        self.assertIn("https://github.com/example/project/pull/101", self.tracker_state()[0][0]["resolution"])
        self.assert_clean()

        # Non-resolving auto_pr route still opens a verified PR and records pr_url in block_reason.
        self.queue({"title": "Improve logging"})
        self.behave(shell="echo log > log.txt && git add log.txt && git commit -qm log", reply="Improved logs.")
        self.gh_state(create_output="https://github.com/example/project/pull/102\n")
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route="auto_pr = true\n" + self.reviewer(APPROVE_ALL))
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("needs_review", True, "blocked"))
        self.assertEqual(record["pr_url"], "https://github.com/example/project/pull/102")
        self.assertNotIn("--draft", self.gh_calls()[5])
        self.assertIn("https://github.com/example/project/pull/102", self.tracker_state()[0][0]["block_reason"])
        self.assert_clean()

    def test_auto_pr_reuses_only_verified_matching_pr_and_rejects_mismatched_prs(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)

        # 1. Exact matching PR (headRepository, headRefName, headRefOid, baseRefName) is reused idempotently.
        self.queue({"title": "Existing PR item"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Updated.")
        self.gh_state(existing=[{
            "url": "https://github.com/example/project/pull/77",
            "state": "OPEN",
            "headRefName": "$BRANCH",
            "headRefOid": "$ORIGIN_HEAD",
            "baseRefName": "main",
            "headRepository": "$REPO",
        }])
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertEqual(record["pr_url"], "https://github.com/example/project/pull/77")
        self.assertEqual(
            [c[:2] for c in self.gh_calls()],
            [["repo", "view"], ["repo", "view"], ["repo", "view"], ["pr", "list"], ["repo", "view"], ["pr", "view"]],
        )
        self.assert_clean()

        # 2. Mismatched existing PRs (fork repo, stale head, wrong base, wrong host, wrong base repo, closed/merged) fail closed.
        for name, bad_fields in (
            ("fork head repo", {"headRepository": {"nameWithOwner": "forker/project"}}),
            ("stale head sha", {"headRefOid": "0" * 40}),
            ("wrong base branch", {"baseRefName": "develop"}),
            ("wrong host url", {"url": "https://ghe.other.example/example/project/pull/89"}),
            ("wrong base repo url", {"url": "https://github.com/other/project/pull/89"}),
            ("closed PR state", {"state": "CLOSED"}),
            ("merged PR state", {"state": "MERGED"}),
        ):
            with self.subTest(name):
                self.queue({"title": f"Mismatch {name}"})
                self.behave(shell=f"echo {name!r} > fix.txt && git add fix.txt && git commit -qm fix", reply="Done.")
                existing_row = {
                    "url": "https://github.com/example/project/pull/88",
                    "state": "OPEN",
                    "headRefName": "$BRANCH",
                    "headRefOid": "$ORIGIN_HEAD",
                    "baseRefName": "main",
                    "headRepository": "$REPO",
                    **bad_fields,
                }
                self.gh_state(
                    existing=[existing_row],
                    create_output="https://github.com/example/project/pull/89\n",
                    view_override=bad_fields,
                )
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                # Mismatched existing PR was ignored -> fell through to create -> view failed verification.
                # Only a positively attributed OPEN same-repo/same-base PR (stale head sha) is auto-closed;
                # fork/wrong-base/wrong-repo/closed/merged PRs are never closed automatically.
                expected_gh = [
                    ["repo", "view"], ["repo", "view"], ["repo", "view"],
                    ["pr", "list"], ["repo", "view"], ["pr", "create"], ["pr", "view"],
                ]
                if name == "stale head sha":
                    expected_gh.append(["pr", "close"])
                self.assertEqual([c[:2] for c in self.gh_calls()], expected_gh)
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertNotIn("pr_url", record)
                if name in ("wrong host url", "wrong base repo url"):
                    self.assertIn("viewed PR URL disagreed with requested PR URL", record["pr_error"])
                else:
                    self.assertIn("failed head/base/repository verification", record["pr_error"])
                self.assert_clean()

    def test_auto_pr_validates_push_urls_multiple_destinations_and_repo_slug(self) -> None:
        self.assertEqual(worker._github_repo_slug("https://github.com/org/repo.git"), "github.com/org/repo")
        self.assertEqual(worker._github_repo_slug("git@github.com:org/repo.git"), "github.com/org/repo")
        self.assertEqual(worker._github_repo_slug("ssh://git@github.com/org/repo"), "github.com/org/repo")
        self.assertEqual(worker._github_repo_slug("https://ghe.example.com/org/repo.git"), "ghe.example.com/org/repo")
        for bad_url in (
            "/tmp/origin.git",
            "file:///tmp/origin.git",
            "http://github.com/org/repo.git",
            "https://user:ghp_EmbeddedSecret123456@github.com/org/repo.git",
            "https://user@github.com/org/repo.git",
            "https://github.com/org/repo/extra",
            "https://github.com/org/..",
        ):
            self.assertIsNone(worker._github_repo_slug(bad_url), bad_url)

        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        embedded_secret = "ghp_EmbeddedOriginSecret123456"
        cases = (
            ("local non-github origin fails closed", lambda: git(self.repo, "remote", "add", "origin", str(self.root / "bare.git")), "unambiguous GitHub"),
            ("plaintext http origin rejected", lambda: git(
                self.repo, "remote", "add", "origin", "http://github.com/example/project.git",
            ), "unambiguous GitHub"),
            ("credential-bearing https origin rejected", lambda: git(
                self.repo, "remote", "add", "origin", f"https://user:{embedded_secret}@github.com/example/project.git",
            ), "must not embed credentials"),
            ("distinct fetch and push repositories", lambda: (
                git(self.repo, "remote", "add", "origin", "https://github.com/example/project.git"),
                git(self.repo, "remote", "set-url", "--push", "origin", "https://github.com/other/repo.git"),
            ), "different repositories"),
            ("multiple push destinations", lambda: (
                git(self.repo, "remote", "add", "origin", "https://github.com/example/project.git"),
                git(self.repo, "remote", "set-url", "--add", "--push", "origin", "https://github.com/example/project.git"),
                git(self.repo, "remote", "set-url", "--add", "--push", "origin", "https://github.com/example/mirror.git"),
            ), "multiple push URLs"),
            ("chained git pushInsteadOf url rewrite", lambda: (
                git(self.repo, "remote", "add", "origin", "https://github.com/example/start.git"),
                git(self.repo, "config", "url.https://github.com/example/project.git.pushInsteadOf", "https://github.com/example/start.git"),
                git(self.repo, "config", "url.https://github.com/other/hijack.git.pushInsteadOf", "https://github.com/example/project.git"),
            ), "Git URL rewriting"),
        )
        for name, setup_remote, expected_error in cases:
            with self.subTest(name):
                git(self.repo, "remote", "remove", "origin") if "origin" in git(self.repo, "remote").splitlines() else None
                for key in (
                    "url.https://github.com/example/project.git.pushInsteadOf",
                    "url.https://github.com/other/hijack.git.pushInsteadOf",
                ):
                    subprocess.run(["git", "-C", str(self.repo), "config", "--unset-all", key], capture_output=True)
                setup_remote()
                self.queue({"title": "Push target validation"})
                self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
                self.gh_state()
                with mock.patch.object(worker, "_run_interruptible") as remote_call:
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                remote_call.assert_not_called()
                self.assertEqual((record["outcome"], record["item_state"]), ("refused", "blocked"))
                self.assertFalse(record["prompted"])
                self.assertIn(expected_error, record["reason"])
                self.assertEqual(self.gh_calls(), [])
                self.assertEqual(git(self.repo, "branch", "--format=%(refname:short)"), "main")
                written = self.feed.read_text() + (self.root / "tracker.json").read_text()
                self.assertNotIn(embedded_secret, written)
                self.assert_clean()

        # Forbidden pushurl despite safe fetch URL is blocked by both checkout and _resolve_push_target.
        for key in (
            "url.https://github.com/example/project.git.pushInsteadOf",
            "url.https://github.com/other/hijack.git.pushInsteadOf",
        ):
            subprocess.run(["git", "-C", str(self.repo), "config", "--unset-all", key], capture_output=True)
        git(self.repo, "remote", "remove", "origin")
        git(self.repo, "remote", "add", "origin", "https://github.com/example/project.git")
        git(self.repo, "remote", "set-url", "--push", "origin", "git@github.com:microsoft/amplifier-core.git")
        cfg = load_worker_config(self.config(gh_bin=str(self.gh), route=route))
        with self.assertRaisesRegex(WorkerError, "forbidden repository"):
            worker._resolve_push_target(cfg, cfg.routes[0])
        self.queue({"title": "Forbidden pushurl"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("refused", "blocked"))
        self.assertEqual(self.gh_calls(), [])
        self.assert_clean()

    def test_auto_pr_enforces_private_personal_boundary_on_all_public_surfaces(self) -> None:
        origin = self.add_bare_origin()
        private_reviewer = REVIEWS % '[("ops-personal", "family-a", head, "approve"), ("rev-b", "family-b", head, "approve")]'
        cases = (
            ("branch name", {"title": "Clean"}, "echo ok > ok.txt && git add ok.txt && git commit -qm ok",
             'branch_prefix = "my-team-personal/"\n', APPROVE_ALL),
            ("branch prefix trailing hyphen", {"title": "Clean"}, "echo ok > ok.txt && git add ok.txt && git commit -qm ok",
             'branch_prefix = "my-team-personal-"\n', APPROVE_ALL),
            ("item id ending in -personal", {"id": "ops-personal", "title": "Clean"},
             "echo ok > ok.txt && git add ok.txt && git commit -qm ok", "", APPROVE_ALL),
            ("PR title", {"title": "Sync with acme/ops-personal"}, "echo ok > ok.txt && git add ok.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("PR body approval", {"title": "Clean"}, "echo ok > ok.txt && git add ok.txt && git commit -qm ok",
             "", private_reviewer),
            ("commit message", {"title": "Clean"}, "echo ok > ok.txt && git add ok.txt && git commit -qm 'from acme/ops-personal'",
             "", APPROVE_ALL),
            ("diff content", {"title": "Clean"}, "echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("filename embedded private name", {"title": "Clean"},
             "echo clean > ops-personal-migration.txt && git add ops-personal-migration.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("dot-prefixed private filename", {"title": "Clean"},
             "echo clean > .ops-personal && git add .ops-personal && git commit -qm ok",
             "", APPROVE_ALL),
            ("underscore-prefixed private content", {"title": "Clean"},
             "echo '_ops-personal' > note.txt && git add note.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("dot-prefixed private PR title", {"title": "Update .ops-personal config"},
             "echo clean > ok.txt && git add ok.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("repeated-suffix PR title", {"title": "Sync org/-personal-personal"},
             "echo clean > ok.txt && git add ok.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("repeated-suffix filename", {"title": "Clean"},
             "echo clean > -personal-personal.txt && git add -- -personal-personal.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("repeated-suffix commit message", {"title": "Clean"},
             "echo clean > ok.txt && git add ok.txt && git commit -qm 'from org/-personal-personal'",
             "", APPROVE_ALL),
            ("repeated-suffix blob content", {"title": "Clean"},
             "echo 'org/-personal-personal' > ok.txt && git add ok.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("punctuation-only prefix PR title", {"title": "Sync org/.-personal"},
             "echo clean > ok.txt && git add ok.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("punctuation-only prefix filename", {"title": "Clean"},
             "echo clean > .-personal && git add -- .-personal && git commit -qm ok",
             "", APPROVE_ALL),
            ("punctuation-only prefix commit message", {"title": "Clean"},
             "echo clean > ok.txt && git add ok.txt && git commit -qm 'from org/_-personal'",
             "", APPROVE_ALL),
            ("punctuation-only prefix blob content", {"title": "Clean"},
             "echo 'org/--personal' > ok.txt && git add ok.txt && git commit -qm ok",
             "", APPROVE_ALL),
            ("binary blob private name", {"title": "Clean"}, (
                f"{sys.executable} -c \"open('blob.bin', 'wb').write(b'\\x00\\x01\\xfforg/ops-personal\\x00')\" "
                "&& git add blob.bin && git commit -qm bin"
            ), "", APPROVE_ALL),
            ("utf-16le blob private name", {"title": "Clean"}, (
                f"{sys.executable} -c \"open('u16le.txt', 'wb').write('org/ops-personal'.encode('utf-16-le'))\" "
                "&& git add u16le.txt && git commit -qm u16le"
            ), "", APPROVE_ALL),
            ("utf-16be blob private name", {"title": "Clean"}, (
                f"{sys.executable} -c \"open('u16be.txt', 'wb').write('org/ops-personal'.encode('utf-16-be'))\" "
                "&& git add u16be.txt && git commit -qm u16be"
            ), "", APPROVE_ALL),
            ("utf-32le blob private name", {"title": "Clean"}, (
                f"{sys.executable} -c \"open('u32le.txt', 'wb').write('org/ops-personal'.encode('utf-32-le'))\" "
                "&& git add u32le.txt && git commit -qm u32le"
            ), "", APPROVE_ALL),
            ("utf-32be blob private name", {"title": "Clean"}, (
                f"{sys.executable} -c \"open('u32be.txt', 'wb').write('org/ops-personal'.encode('utf-32-be'))\" "
                "&& git add u32be.txt && git commit -qm u32be"
            ), "", APPROVE_ALL),
            ("empty subtree private directory name", {"title": "Clean"}, (
                f"{sys.executable} -c \""
                "import subprocess; "
                "empty = subprocess.check_output(['git', 'mktree'], input=b'').decode().strip(); "
                "base_entries = subprocess.check_output(['git', 'ls-tree', 'HEAD']).decode(); "
                "tree = subprocess.check_output(['git', 'mktree'], "
                "input=(base_entries + f'040000 tree {empty}\\tops-personal\\n').encode()).decode().strip(); "
                "parent = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(); "
                "c1 = subprocess.check_output(['git', 'commit-tree', tree, '-p', parent, '-m', 'empty dir'], text=True).strip(); "
                "subprocess.check_call(['git', 'reset', '--hard', '-q', c1])\" "
                "&& echo clean > clean.txt && git add clean.txt && git commit -qm clean"
            ), "", APPROVE_ALL),
            ("gitattributes -diff suppressed file", {"title": "Clean"}, (
                "printf '*.dat -diff\\n' > .gitattributes && echo 'org/ops-personal' > secret.dat "
                "&& git add .gitattributes secret.dat && git commit -qm attrs"
            ), "", APPROVE_ALL),
            ("intermediate commit removed later", {"title": "Clean"}, (
                "echo 'org/ops-personal' > leak.txt && git add leak.txt && git commit -qm step1 "
                "&& rm leak.txt && echo clean > clean.txt && git add -A && git commit -qm step2"
            ), "", APPROVE_ALL),
            ("raw commit object extra header", {"title": "Clean"}, (
                "echo clean > ok.txt && git add ok.txt && git commit -qm clean && "
                f"{sys.executable} -c \"import subprocess; "
                "raw = subprocess.check_output(['git', 'cat-file', 'commit', 'HEAD']).decode(); "
                "head, msg = raw.split('\\n\\n', 1); "
                "obj = (head + '\\nmergetag from org/ops-personal\\n\\n' + msg).encode(); "
                "sha = subprocess.check_output(['git', 'hash-object', '-t', 'commit', '-w', '--stdin'], input=obj).decode().strip(); "
                "subprocess.run(['git', 'reset', '--hard', '--quiet', sha], check=True)\""
            ), "", APPROVE_ALL),
        )
        for name, item, shell, extra_route, reviewer_body in cases:
            with self.subTest(name):
                self.queue(item)
                self.behave(shell=shell, reply="Done.")
                self.gh_state()
                route = "resolve_on_complete = true\nauto_pr = true\n" + extra_route + self.reviewer(reviewer_body)
                with self.patch_origin_slug(origin, "github.com/example/public-repo"):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn("private (-personal) reference", record["pr_error"])
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assert_clean()

        # Compressed or opaque binary blobs on public auto-PR routes fail closed while retaining the local branch.
        for name, shell in (
            ("gzip compressed private name", (
                f"{sys.executable} -c \"import gzip; open('doc.gz', 'wb').write(gzip.compress(b'org/ops-personal'))\" "
                "&& git add doc.gz && git commit -qm gz"
            )),
            ("zip compressed private name", (
                f"{sys.executable} -c \"import zipfile; "
                "z = zipfile.ZipFile('doc.zip', 'w', zipfile.ZIP_DEFLATED); z.writestr('a.txt', 'org/ops-personal'); z.close()\" "
                "&& git add doc.zip && git commit -qm zip"
            )),
            ("ambiguous binary decoding as printable UTF-16 without BOM", (
                f"{sys.executable} -c \"open('ambig16.bin', 'wb').write(b'A\\x00B\\x00C\\x00D\\x00')\" "
                "&& git add ambig16.bin && git commit -qm ambig16"
            )),
            ("ambiguous binary decoding as printable UTF-32 without BOM", (
                f"{sys.executable} -c \"open('ambig32.bin', 'wb').write(b'A\\x00\\x00\\x00B\\x00\\x00\\x00')\" "
                "&& git add ambig32.bin && git commit -qm ambig32"
            )),
        ):
            with self.subTest(name):
                self.queue({"title": f"Opaque check {name}"})
                self.behave(shell=shell, reply="Done.")
                self.gh_state()
                with self.patch_origin_slug(origin, "github.com/example/public-repo"):
                    record = self.run_once(
                        gh_bin=str(self.gh),
                        route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
                    )
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn("opaque or unsupported-encoding blob", record["pr_error"])
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assertTrue(git(self.repo, "rev-parse", "--verify", f"refs/heads/{record['branch']}"))
                self.assert_clean()

        # A destination ending in _personal (not -personal) is NOT exempt from the public boundary.
        self.queue({"title": "Clean"})
        self.behave(shell="echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin, "github.com/example/ops_personal"):
            record = self.run_once(
                gh_bin=str(self.gh), route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
            )
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("private (-personal) reference", record["pr_error"])
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        self.assert_clean()

        # A destination ending in -personal that is actually public (isPrivate=false) is NOT exempt.
        self.queue({"title": "Sync with acme/ops-personal"})
        self.behave(shell="echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(repo_view={"isPrivate": False})
        with self.patch_origin_slug(origin, "github.com/example/ops-personal"):
            record = self.run_once(
                gh_bin=str(self.gh), route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
            )
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("private (-personal) reference", record["pr_error"])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        self.assert_clean()

        # Visibility flip from private to public during _check_publication_boundaries aborts before git push.
        self.queue({"title": "Sync with acme/ops-personal"})
        self.behave(shell="echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(repo_view={"isPrivate": True}, create_output="https://github.com/example/ops-personal/pull/6\n")
        real_boundaries = worker._check_publication_boundaries

        def flip_visibility_during_scan(*args, **kwargs):
            res = real_boundaries(*args, **kwargs)
            state_path = self.root / "gh_state.json"
            payload = json.loads(state_path.read_text())
            payload["repo_view"] = {"isPrivate": False}
            state_path.write_text(json.dumps(payload))
            return res

        with (
            self.patch_origin_slug(origin, "github.com/example/ops-personal"),
            mock.patch.object(worker, "_check_publication_boundaries", side_effect=flip_visibility_during_scan),
        ):
            record = self.run_once(
                gh_bin=str(self.gh), route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
            )
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("visibility changed before push", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"], ["repo", "view"]])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # Visibility flip from private to public DURING remote-branch ls-remote lookup aborts before git push.
        self.queue({"title": "Sync with acme/ops-personal"})
        self.behave(shell="echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(repo_view={"isPrivate": True}, create_output="https://github.com/example/ops-personal/pull/6\n")
        real_run_int = worker._run_interruptible

        def flip_visibility_during_branch_lookup(argv, **kwargs):
            res = real_run_int(argv, **kwargs)
            if argv[0] == "git" and "ls-remote" in argv and any(arg.startswith("refs/heads/") for arg in argv):
                state_path = self.root / "gh_state.json"
                payload = json.loads(state_path.read_text())
                payload["repo_view"] = {"isPrivate": False}
                state_path.write_text(json.dumps(payload))
            return res

        with (
            self.patch_origin_slug(origin, "github.com/example/ops-personal"),
            mock.patch.object(worker, "_run_interruptible", side_effect=flip_visibility_during_branch_lookup),
        ):
            record = self.run_once(
                gh_bin=str(self.gh), route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
            )
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("visibility changed before push", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"], ["repo", "view"]])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # Visibility or repository-ID change AFTER push refuses BOTH PR creation AND PR reuse.
        matching_existing = [{
            "url": "https://github.com/example/ops-personal/pull/7",
            "state": "OPEN",
            "headRefName": "$BRANCH",
            "headRefOid": "$ORIGIN_HEAD",
            "baseRefName": "main",
            "baseRefOid": "$ORIGIN_BASE",
            "headRepository": "$REPO",
        }]
        for name, existing_rows, mutate_view, expected_err in (
            ("visibility flip after push (create)", [], {"isPrivate": False}, "visibility changed before PR creation"),
            ("repo ID change after push (create)", [], {"id": "R_replaced_999"}, "identity changed before PR creation"),
            ("visibility flip during lookup (reuse)", matching_existing, {"isPrivate": False}, "visibility changed before PR creation"),
            ("repo ID change during lookup (reuse)", matching_existing, {"id": "R_replaced_999"}, "identity changed before PR creation"),
        ):
            with self.subTest(name):
                self.queue({"title": "Sync with acme/ops-personal"})
                self.behave(shell="echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
                self.gh_state(
                    existing=existing_rows,
                    repo_view={"isPrivate": True},
                    create_output="https://github.com/example/ops-personal/pull/7\n",
                )
                real_list = worker._list_open_prs

                def mutate_after_push(*args, **kwargs):
                    res = real_list(*args, **kwargs)
                    state_path = self.root / "gh_state.json"
                    payload = json.loads(state_path.read_text())
                    payload["repo_view"] = {**payload.get("repo_view", {}), **mutate_view}
                    state_path.write_text(json.dumps(payload))
                    return res

                with (
                    self.patch_origin_slug(origin, "github.com/example/ops-personal"),
                    mock.patch.object(worker, "_list_open_prs", side_effect=mutate_after_push),
                ):
                    record = self.run_once(
                        gh_bin=str(self.gh),
                        route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
                    )
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn(expected_err, record["pr_error"])
                self.assertNotIn("pr_url", record)
                self.assertEqual(
                    [c[:2] for c in self.gh_calls()],
                    [["repo", "view"], ["repo", "view"], ["repo", "view"], ["pr", "list"], ["repo", "view"]],
                )
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # Retargeting origin during review from a private -personal repo to a different destination
        # is caught immediately before ANY remote Git command (ls-remote/fetch/push) contacts the new destination.
        other_dest = self.root / "replacement-origin.git"
        git(self.root, "init", "--bare", "--quiet", str(other_dest))
        git(self.repo, "push", "--quiet", str(other_dest), "main")
        self.queue({"title": "Sync with acme/ops-personal"})
        self.behave(shell="echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(repo_view={"isPrivate": True}, create_output="https://github.com/example/ops-personal/pull/8\n")
        real_run_retarget = worker._run_interruptible
        remote_git_targets: list[str] = []

        def spy_remote_git(argv, **kwargs):
            if argv[0] == "git" and any(cmd in argv for cmd in ("ls-remote", "fetch", "push")):
                remote_git_targets.append(" ".join(argv))
            return real_run_retarget(argv, **kwargs)

        real_review_retarget = worker.review_gate

        def retarget_origin_on_review(cfg_arg, route_arg, *args, **kwargs):
            res = real_review_retarget(cfg_arg, route_arg, *args, **kwargs)
            git(self.repo, "remote", "set-url", "origin", str(other_dest))
            return res

        real_slug_retarget = worker._github_repo_slug

        def fake_slug_retarget(url: str) -> str:
            if url == str(origin):
                return "github.com/example/ops-personal"
            if url == str(other_dest):
                return "github.com/example/replacement"
            return real_slug_retarget(url)

        with (
            mock.patch.object(worker, "_github_repo_slug", side_effect=fake_slug_retarget),
            mock.patch.object(worker, "review_gate", side_effect=retarget_origin_on_review),
            mock.patch.object(worker, "_run_interruptible", side_effect=spy_remote_git),
        ):
            record = self.run_once(
                gh_bin=str(self.gh), route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
            )
        git(self.repo, "remote", "set-url", "origin", str(origin))
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("origin repository identity changed during worker execution", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertEqual(remote_git_targets, [])
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # Visibility flip from private to public DURING the final _verify_remote_state lookup (with
        # private -personal references in PR title/body) aborts immediately before gh pr create.
        self.queue({"title": "Sync with acme/ops-personal"})
        self.behave(shell="echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(repo_view={"isPrivate": True}, create_output="https://github.com/example/ops-personal/pull/9\n")
        real_verify_remote = worker._verify_remote_state

        def flip_visibility_during_final_remote_state(*args, **kwargs):
            res = real_verify_remote(*args, **kwargs)
            state_path = self.root / "gh_state.json"
            payload = json.loads(state_path.read_text())
            payload["repo_view"] = {"isPrivate": False}
            state_path.write_text(json.dumps(payload))
            return res

        with (
            self.patch_origin_slug(origin, "github.com/example/ops-personal"),
            mock.patch.object(worker, "_verify_remote_state", side_effect=flip_visibility_during_final_remote_state),
        ):
            record = self.run_once(
                gh_bin=str(self.gh), route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
            )
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("visibility changed before PR creation", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertNotIn(["pr", "create"], [c[:2] for c in self.gh_calls()])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # A destination ending in -personal with isPrivate=true may publish cleanly.
        self.queue({"title": "Sync with acme/ops-personal"})
        self.behave(shell="echo 'org/ops-personal' > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(create_output="https://github.com/example/ops-personal/pull/5\n")
        with self.patch_origin_slug(origin, "github.com/example/ops-personal"):
            record = self.run_once(
                gh_bin=str(self.gh), route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
            )
        self.assertEqual((record["outcome"], record["item_state"]), ("resolved", "resolved"))
        self.assertEqual(record["pr_url"], "https://github.com/example/ops-personal/pull/5")
        self.assert_clean()

        # Linear-time performance guard: large uninterrupted repo-name sequences scan quickly with zero backtracking.
        large_clean = ("a" * 500_000).encode("ascii")
        started = time.monotonic()
        self.assertFalse(worker._blob_has_private_repo_ref(large_clean))
        self.assertFalse(worker._has_private_repo_ref("a._-" * 125_000))
        self.assertLess(time.monotonic() - started, 2.0)

    def test_auto_pr_verifies_canonical_repo_identity_and_blocks_committed_secrets_pre_push(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)

        # 1. Renamed or transferred repo at preflight: agent never prompted, no local branch created, remote untouched.
        for name, slug, repo_view in (
            ("renamed to public", "github.com/example/ops-personal", {
                "nameWithOwner": "example/public-renamed",
                "url": "https://github.com/example/public-renamed",
                "isPrivate": False,
            }),
            ("transferred to forbidden repo", "github.com/example/project", {
                "nameWithOwner": "microsoft/amplifier-core",
                "url": "https://github.com/microsoft/amplifier-core",
                "isPrivate": False,
            }),
        ):
            with self.subTest(f"preflight {name}"):
                (self.home / "seen.json").unlink(missing_ok=True)
                self.queue({"title": f"Canonical check {name}"})
                self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
                self.gh_state(repo_view=repo_view)
                with self.patch_origin_slug(origin, slug):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("refused", "blocked"))
                self.assertFalse(record["prompted"])
                self.assertFalse((self.home / "seen.json").exists())
                self.assertNotIn("branch", record)
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
                self.assertEqual(git(self.repo, "branch", "--format=%(refname:short)"), "main")
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assert_clean()

        # 1b. Repository transferred mid-run (valid at preflight, forbidden before push) still blocks before push.
        self.queue({"title": "Transferred mid-run"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(repo_view_seq=[
            {},
            {"nameWithOwner": "microsoft/amplifier-core", "url": "https://github.com/microsoft/amplifier-core", "isPrivate": False},
        ])
        with self.patch_origin_slug(origin, "github.com/example/project"):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        self.assert_clean()

        # 1c. Origin retargeted mid-run to another independently valid repo sharing base history -> neither receives push.
        fork_origin = self.root / "fork-origin.git"
        subprocess.run(["git", "init", "--bare", "--quiet", "--initial-branch=main", str(fork_origin)], check=True)
        git(self.repo, "push", "--quiet", str(fork_origin), "main:refs/heads/main")
        self.queue({"title": "Origin swapped mid-run to valid fork"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        real_slug = worker._github_repo_slug
        real_review = worker.review_gate

        def swap_origin_during_review(*args, **kwargs):
            git(self.repo, "remote", "set-url", "origin", str(fork_origin))
            return real_review(*args, **kwargs)

        def dual_slug(url: str) -> str | None:
            if url == str(origin):
                return "github.com/example/project"
            if url == str(fork_origin):
                return "github.com/other/fork-project"
            return real_slug(url)

        with (
            mock.patch.object(worker, "_github_repo_slug", side_effect=dual_slug),
            mock.patch.object(worker, "review_gate", side_effect=swap_origin_during_review),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(self.repo, "remote", "set-url", "origin", str(origin))
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("changed during worker execution", record["pr_error"])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        self.assertEqual(git(fork_origin, "branch", "--format=%(refname:short)"), "main")
        self.assert_clean()

        # 2. Committed secrets (even removed in a later commit, in raw commit header, or on a private -personal repo) block pre-push.
        secret = "ghp_SecretTokenValue1234567890"
        for name, slug, shell in (
            ("intermediate commit secret on public repo", "github.com/example/project", (
                f"echo '{secret}' > leak.txt && git add leak.txt && git commit -qm step1 "
                "&& rm leak.txt && echo ok > clean.txt && git add -A && git commit -qm step2"
            )),
            ("secret in private -personal repo", "github.com/example/ops-personal", (
                f"echo '{secret}' > tok.txt && git add tok.txt && git commit -qm tok"
            )),
            ("secret in commit message", "github.com/example/ops-personal", (
                f"echo ok > ok.txt && git add ok.txt && git commit -qm 'token {secret}'"
            )),
            ("secret in raw commit header", "github.com/example/ops-personal", (
                "echo ok > ok.txt && git add ok.txt && git commit -qm clean && "
                f"{sys.executable} -c \"import subprocess; "
                "raw = subprocess.check_output(['git', 'cat-file', 'commit', 'HEAD']).decode(); "
                "head, msg = raw.split('\\n\\n', 1); "
                f"obj = (head + '\\nmergetag {secret}\\n\\n' + msg).encode(); "
                "sha = subprocess.check_output(['git', 'hash-object', '-t', 'commit', '-w', '--stdin'], input=obj).decode().strip(); "
                "subprocess.run(['git', 'reset', '--hard', '--quiet', sha], check=True)\""
            )),
        ):
            with self.subTest(name):
                self.queue({"title": f"Secret check {name}"})
                self.behave(shell=shell, reply="Done.")
                self.gh_state()
                with self.patch_origin_slug(origin, slug):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn("secret material", record["pr_error"])
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                # Local recovery branch survives, and diagnostics never echo the secret.
                self.assertTrue(git(self.repo, "rev-parse", "--verify", f"refs/heads/{record['branch']}"))
                written = self.feed.read_text() + (self.root / "tracker.json").read_text()
                self.assertNotIn(secret, written)
                self.assert_clean()

        # 3. Active git replace refs masking a secret commit cannot fool publication checks (--no-replace-objects).
        self.queue({"title": "Replace ref masking secret"})
        self.behave(shell=f"echo '{secret}' > masked.txt && git add masked.txt && git commit -qm masked", reply="Done.")
        self.gh_state()
        real_review = worker.review_gate

        def install_replace_ref(cfg, route_obj, item_id, base_sha, head_sha, branch_name, custody):
            # Create a clean replacement commit in self.repo and bind refs/replace/<head_sha> -> clean_sha.
            clean_blob = subprocess.check_output(
                ["git", "-C", str(self.repo), "hash-object", "-w", "--stdin"], input="clean\n", text=True,
            ).strip()
            clean_tree = subprocess.check_output(
                ["git", "-C", str(self.repo), "mktree"], input=f"100644 blob {clean_blob}\tmasked.txt\n", text=True,
            ).strip()
            clean_commit = git(self.repo, "commit-tree", clean_tree, "-p", base_sha, "-m", "clean replacement")
            git(self.repo, "replace", head_sha, clean_commit)
            return real_review(cfg, route_obj, item_id, base_sha, head_sha, branch_name, custody)

        with (
            self.patch_origin_slug(origin, "github.com/example/project"),
            mock.patch.object(worker, "review_gate", side_effect=install_replace_ref),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("secret material", record["pr_error"])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        self.assert_clean()

        # 4. Newly introduced Git LFS pointer blobs (canonical, legacy Hawser, CRLF/BOM/reordered) fail closed before push.
        oid = "sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393"
        for name, payload in (
            ("canonical v1", f"version https://git-lfs.github.com/spec/v1\noid {oid}\nsize 12345\n".encode()),
            ("legacy hawser", f"version https://hawser.github.com/spec/v1\noid {oid}\nsize 12345\n".encode()),
            ("crlf bom reordered", b"\xef\xbb\xbf" + f"oid {oid}\r\nversion https://git-lfs.github.com/spec/v1\r\nsize 12345\r\n".encode()),
        ):
            with self.subTest(f"lfs {name}"):
                self.queue({"title": f"Refuse Git LFS pointer ({name})"})
                self.behave(
                    shell=(
                        f"{sys.executable} -c \"open('model.bin', 'wb').write({payload!r})\" "
                        "&& git add model.bin && git commit -qm lfs"
                    ),
                    reply="Done.",
                )
                self.gh_state()
                with self.patch_origin_slug(origin, "github.com/example/project"):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn("Git LFS pointer", record["pr_error"])
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assert_clean()

        # 5. Embedded NUL bytes or oversized reviewer metadata fail closed before push (and ValueError is normalized).
        for name, rev_body, expected_err in (
            (
                "embedded NUL in reviewer name",
                REVIEWS % '[("rev-\\x00-a", "fam-a", head, "approve"), ("rev-b", "fam-b", head, "approve")]',
                "embedded NUL",
            ),
            (
                "oversized reviewer metadata",
                REVIEWS % f'[({"r" * 220!r}, "fam-a", head, "approve"), ("rev-b", "fam-b", head, "approve")]',
                "oversized reviewer metadata",
            ),
        ):
            with self.subTest(name):
                self.queue({"title": f"Bad PR metadata ({name})"})
                self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
                self.gh_state(create_output="https://github.com/example/project/pull/910\n")
                bad_route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(rev_body)
                with self.patch_origin_slug(origin, "github.com/example/project"):
                    record = self.run_once(gh_bin=str(self.gh), route=bad_route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn(expected_err, record["pr_error"])
                self.assertNotIn("pr_url", record)
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        with self.assertRaises(worker.WorkerError):
            worker._run_interruptible(
                ["git", "status\0bad"], cwd=self.repo, env=None, timeout_s=5, custody=None, label="git status"
            )

    def test_auto_pr_refuses_unpushed_local_commits_and_non_default_local_branch(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)

        # 1. Local main has an unpushed commit ahead of origin/main -> refused before git push.
        (self.repo / "local_only.txt").write_text("unreviewed local commit\n")
        git(self.repo, "add", "local_only.txt")
        git(self.repo, "commit", "--quiet", "-m", "unpushed local commit")
        self.queue({"title": "Based on unpushed main"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("not reachable from remote main", record["pr_error"])
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")

        # 2. Local repo checked out on a non-default branch with unmerged commits -> refused before git push.
        git(self.repo, "reset", "--hard", "--quiet", self.head)
        git(self.repo, "switch", "-qc", "side-work")
        (self.repo / "side.txt").write_text("side branch commit\n")
        git(self.repo, "add", "side.txt")
        git(self.repo, "commit", "--quiet", "-m", "side branch work")
        self.queue({"title": "Based on non-default branch"})
        self.behave(shell="echo ok2 > ok2.txt && git add ok2.txt && git commit -qm ok2", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("not reachable from remote main", record["pr_error"])
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
        self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
        git(self.repo, "switch", "-q", "main")

        # 3. Remote origin/main advances in another clone (not fetched locally) -> auto-PR fetches & succeeds
        #    without overwriting pre-existing FETCH_HEAD in the original repository.
        other = self.root / "other-clone"
        subprocess.run(["git", "clone", "--quiet", str(origin), str(other)], check=True)
        (other / "upstream.txt").write_text("upstream advance\n")
        git(other, "add", "upstream.txt")
        git(other, "commit", "--quiet", "-m", "upstream commit")
        git(other, "push", "--quiet", "origin", "main")
        fetch_head = self.repo / ".git" / "FETCH_HEAD"
        sentinel = f"{self.head}\t\tbranch 'sentinel' of origin\n"
        fetch_head.write_text(sentinel)
        self.queue({"title": "Remote main ahead"})
        self.behave(shell="echo ok3 > ok3.txt && git add ok3.txt && git commit -qm ok3", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/66\n")
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("resolved", "resolved"))
        self.assertEqual(record["pr_url"], "https://github.com/example/project/pull/66")
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        self.assertEqual(fetch_head.read_text(), sentinel)
        self.assert_clean()

        # 4. Concurrent fetch overwriting FETCH_HEAD after missing remote base fetch cannot bypass ancestry check.
        # Advance origin/main to a new commit missing locally AND add an unpushed local commit on self.repo main.
        (other / "upstream2.txt").write_text("upstream2\n")
        git(other, "add", "upstream2.txt")
        git(other, "commit", "--quiet", "-m", "upstream2")
        git(other, "push", "--quiet", "origin", "main")
        (self.repo / "unpushed.txt").write_text("unpushed\n")
        git(self.repo, "add", "unpushed.txt")
        git(self.repo, "commit", "--quiet", "-m", "unpushed local")
        unpushed_head = git(self.repo, "rev-parse", "HEAD")
        self.queue({"title": "Concurrent FETCH_HEAD clobber"})
        self.behave(shell="echo ok4 > ok4.txt && git add ok4.txt && git commit -qm ok4", reply="Done.")
        self.gh_state()
        real_run = worker._run_interruptible

        def clobber_fetch_head(argv, **kwargs):
            res = real_run(argv, **kwargs)
            if argv[0] == "git" and "fetch" in argv:
                (self.repo / ".git" / "FETCH_HEAD").write_text(f"{unpushed_head}\t\tbranch 'main' of origin\n")
            return res

        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=clobber_fetch_head):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(self.repo, "reset", "--hard", "--quiet", self.head)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("not reachable from remote main", record["pr_error"])
        self.assertNotIn(record["branch"], git(origin, "branch", "--format=%(refname:short)").splitlines())
        self.assert_clean()

        # 5. Generated branch matching the remote default branch is rejected before git push (PR-only contract).
        fixed_uuid = worker.uuid.UUID(int=0x5678 << 96)
        colliding_branch = f"worker/demo-1-{fixed_uuid.hex[:8]}"
        git(origin, "update-ref", f"refs/heads/{colliding_branch}", self.head)
        git(origin, "symbolic-ref", "HEAD", f"refs/heads/{colliding_branch}")
        self.queue({"title": "Branch matches remote default"})
        self.behave(shell="echo ok5 > ok5.txt && git add ok5.txt && git commit -qm ok5", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/777\n")
        with self.patch_origin_slug(origin), mock.patch.object(worker.uuid, "uuid4", return_value=fixed_uuid):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(origin, "symbolic-ref", "HEAD", "refs/heads/main")
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("remote default branch", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{colliding_branch}"), self.head)
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # 6. Colliding non-default remote branch already at base SHA is rejected without fast-forwarding it.
        non_default_uuid = worker.uuid.UUID(int=0x6789 << 96)
        existing_branch = f"worker/demo-1-{non_default_uuid.hex[:8]}"
        git(origin, "update-ref", f"refs/heads/{existing_branch}", self.head)
        self.queue({"title": "Colliding non-default remote branch"})
        self.behave(shell="echo ok6 > ok6.txt && git add ok6.txt && git commit -qm ok6", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/778\n")
        with self.patch_origin_slug(origin), mock.patch.object(worker.uuid, "uuid4", return_value=non_default_uuid):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("already exists", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{existing_branch}"), self.head)
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # 7. Concurrent remote branch creation between ls-remote check and git push is rejected atomically by lease.
        race_uuid = worker.uuid.UUID(int=0x789A << 96)
        race_branch = f"worker/demo-1-{race_uuid.hex[:8]}"
        self.queue({"title": "Concurrent remote branch creation"})
        self.behave(shell="echo ok7 > ok7.txt && git add ok7.txt && git commit -qm ok7", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/779\n")

        def create_remote_branch_before_push(argv, **kwargs):
            if argv[0] == "git" and "push" in argv:
                git(origin, "update-ref", f"refs/heads/{race_branch}", self.head)
            return real_run(argv, **kwargs)

        with (
            self.patch_origin_slug(origin),
            mock.patch.object(worker.uuid, "uuid4", return_value=race_uuid),
            mock.patch.object(worker, "_run_interruptible", side_effect=create_remote_branch_before_push),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("git push failed", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{race_branch}"), self.head)
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"], ["repo", "view"]])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # 8. Worker incorporates an upstream advance R and reverses an upstream change back to base:
        #    merge-base(head, R) == R != reviewed base, so auto-PR refuses to publish an unreviewed diff.
        (other / "upstream_keep.txt").write_text("important upstream change\n")
        git(other, "add", "upstream_keep.txt")
        git(other, "commit", "--quiet", "-m", "upstream advance R")
        git(other, "push", "--quiet", "origin", "main")
        remote_r = git(origin, "rev-parse", "refs/heads/main")
        self.queue({"title": "Merge-base diverges from reviewed base"})
        self.behave(
            shell=(
                f"git fetch --quiet {str(origin)!r} main && git merge --quiet --no-edit FETCH_HEAD "
                "&& git rm -q upstream_keep.txt && echo clean > other.txt && git add other.txt "
                "&& git commit -qm 'reverse upstream file and add other'"
            ),
            reply="Done.",
        )
        self.gh_state(create_output="https://github.com/example/project/pull/780\n")
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("PR merge-base", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertEqual(git(origin, "rev-parse", "refs/heads/main"), remote_r)
        self.assertNotIn(record["branch"], git(origin, "branch", "--format=%(refname:short)").splitlines())
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # 9. Remote default branch advances AFTER push to an intermediate commit shared with head:
        #    - during gh pr list (reuse or create): blocks BEFORE gh pr create is ever invoked;
        #    - during post-list gh repo view (reuse): blocks BEFORE accepting reused PR;
        #    - during gh pr view (after create): post-creation verification still blocks without resolving.
        for mode, move_on_cmd, expect_create, expected_err in (
            ("reuse", ["pr", "list"], False, "changed before PR publication"),
            ("reuse-post-list-repo-view", ["repo", "view", 4], False, "failed head/base/repository verification"),
            ("create-pre-check", ["pr", "list"], False, "changed before PR publication"),
            ("create-post-check", ["pr", "view"], True, "failed head/base/repository verification"),
        ):
            with self.subTest(f"remote base moves to intermediate commit ({mode})"):
                # Reset origin/main to self.head cleanly for deterministic test setup.
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.queue({"title": f"Base moves after push ({mode})"})
                self.behave(
                    shell=(
                        "echo c1 > step1.txt && git add step1.txt && git commit -qm step1 "
                        "&& echo c2 > step2.txt && git add step2.txt && git commit -qm step2"
                    ),
                    reply="Done.",
                )
                existing_entries = [{
                    "url": "https://github.com/example/project/pull/781",
                    "state": "OPEN",
                    "headRefName": "$BRANCH",
                    "headRefOid": "$ORIGIN_HEAD",
                    "baseRefName": "main",
                    "baseRefOid": "$ORIGIN_BASE",
                    "headRepository": "$REPO",
                }] if mode.startswith("reuse") else []
                self.gh_state(existing=existing_entries, create_output="https://github.com/example/project/pull/782\n")
                real_gh = worker._gh
                current_branch = ""
                repo_view_count = 0

                def advance_origin_main_to_parent(cfg_arg, cwd_arg, custody_arg, *gh_args):
                    nonlocal current_branch, repo_view_count
                    head_opt = next((a.split("=", 1)[1] for a in gh_args if a.startswith("--head=")), "")
                    if head_opt:
                        current_branch = head_opt
                    if list(gh_args[:2]) == ["repo", "view"]:
                        repo_view_count += 1
                    should_move = (
                        (len(move_on_cmd) == 2 and list(gh_args[:2]) == move_on_cmd)
                        or (len(move_on_cmd) == 3 and list(gh_args[:2]) == move_on_cmd[:2] and repo_view_count == move_on_cmd[2])
                    )
                    if should_move and current_branch:
                        intermediate = git(origin, "rev-parse", f"refs/heads/{current_branch}^")
                        git(origin, "update-ref", "refs/heads/main", intermediate)
                    return real_gh(cfg_arg, cwd_arg, custody_arg, *gh_args)

                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, "_gh", side_effect=advance_origin_main_to_parent),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn(expected_err, record["pr_error"])
                self.assertNotIn("pr_url", record)
                self.assertEqual(["pr", "create"] in [c[:2] for c in self.gh_calls()], expect_create)
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # 9b. Concurrent remote feature branch advance during gh pr list blocks BEFORE gh pr create is invoked.
        git(origin, "update-ref", "refs/heads/main", self.head)
        self.queue({"title": "Remote feature branch moves during pr list"})
        self.behave(shell="echo ok9b > ok9b.txt && git add ok9b.txt && git commit -qm ok9b", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/784\n")
        real_gh_9b = worker._gh

        def advance_remote_feature_branch(cfg_arg, cwd_arg, custody_arg, *gh_args):
            res = real_gh_9b(cfg_arg, cwd_arg, custody_arg, *gh_args)
            if list(gh_args[:2]) == ["pr", "list"]:
                head_opt = next((a.split("=", 1)[1] for a in gh_args if a.startswith("--head=")), "")
                tip = git(origin, "rev-parse", f"refs/heads/{head_opt}")
                extra = git(origin, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "unreviewed concurrent push")
                git(origin, "update-ref", f"refs/heads/{head_opt}", extra)
            return res

        with (
            self.patch_origin_slug(origin),
            mock.patch.object(worker, "_gh", side_effect=advance_remote_feature_branch),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("remote branch head moved away from the reviewed commit", record["pr_error"])
        self.assertNotIn("pr_url", record)
        self.assertNotIn(["pr", "create"], [c[:2] for c in self.gh_calls()])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # 9c. Race AFTER _verify_remote_state returns and immediately before gh pr create runs:
        #     both feature-branch advance and merge-base advance close the newly created mismatched PR
        #     automatically so no open PR containing an unreviewed revision remains, and never resolve.
        for race_kind, fail_close in (
            ("feature branch advances before create", False),
            ("merge-base advances before create", False),
            ("feature branch advances before create with close error", True),
        ):
            with self.subTest(race_kind):
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.queue({"title": f"Post-revalidation race ({race_kind})"})
                self.behave(
                    shell=(
                        "echo r1 > r1.txt && git add r1.txt && git commit -qm r1 "
                        "&& echo r2 > r2.txt && git add r2.txt && git commit -qm r2"
                    ),
                    reply="Done.",
                )
                self.gh_state(
                    create_output="https://github.com/example/project/pull/785\n",
                    **({"fail_close": "HTTP 403: close denied"} if fail_close else {}),
                )
                real_gh_9c = worker._gh

                def mutate_right_before_pr_create(cfg_arg, cwd_arg, custody_arg, *gh_args):
                    if list(gh_args[:2]) == ["pr", "create"]:
                        head_opt = next((a.split("=", 1)[1] for a in gh_args if a.startswith("--head=")), "")
                        if "feature branch" in race_kind:
                            tip = git(origin, "rev-parse", f"refs/heads/{head_opt}")
                            extra = git(origin, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "late unreviewed push")
                            git(origin, "update-ref", f"refs/heads/{head_opt}", extra)
                        else:
                            intermediate = git(origin, "rev-parse", f"refs/heads/{head_opt}^")
                            git(origin, "update-ref", "refs/heads/main", intermediate)
                    return real_gh_9c(cfg_arg, cwd_arg, custody_arg, *gh_args)

                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, "_gh", side_effect=mutate_right_before_pr_create),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn("failed head/base/repository verification", record["pr_error"])
                self.assertNotIn("pr_url", record)
                self.assertIn(["pr", "close"], [c[:2] for c in self.gh_calls()])
                gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
                if fail_close:
                    self.assertIn("failed to close mismatched PR", record["pr_error"])
                else:
                    self.assertIn("closed mismatched PR", record["pr_error"])
                    self.assertEqual(gh_snapshot["created"]["state"], "CLOSED")
                    self.assertEqual(gh_snapshot["closed_urls"], ["https://github.com/example/project/pull/785"])
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # 9d. gh pr create succeeds with empty or non-URL stdout while the remote feature branch
        #     or merge-base changes during creation: fallback identifies the newly created PR
        #     without pre-filtering by reviewed SHA/base, closes it automatically, leaves pre-existing
        #     PRs untouched, and settles as pr_failed (blocked) without resolving.
        pre_existing_pr = {
            "url": "https://github.com/example/project/pull/701",
            "state": "OPEN",
            "headRefName": "$BRANCH",
            "headRefOid": "0" * 40,
            "baseRefName": "main",
            "headRepository": "$REPO",
        }
        for label, create_stdout, race_kind, hide_created in (
            ("empty stdout + feature branch race", "", "feature", False),
            ("non-URL stdout + merge-base race", "Pull request created.\n", "base", False),
            ("empty stdout + unidentifiable created PR", "", "feature", True),
        ):
            with self.subTest(label):
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.queue({"title": f"No-URL create fallback ({label})"})
                self.behave(
                    shell=(
                        "echo n1 > n1.txt && git add n1.txt && git commit -qm n1 "
                        "&& echo n2 > n2.txt && git add n2.txt && git commit -qm n2"
                    ),
                    reply="Done.",
                )
                self.gh_state(
                    existing=[pre_existing_pr],
                    create_output=create_stdout,
                    created_url="https://github.com/example/project/pull/786",
                    hide_created_in_list=hide_created,
                )
                real_gh_9d = worker._gh

                def mutate_before_no_url_create(cfg_arg, cwd_arg, custody_arg, *gh_args):
                    if list(gh_args[:2]) == ["pr", "create"]:
                        head_opt = next((a.split("=", 1)[1] for a in gh_args if a.startswith("--head=")), "")
                        if race_kind == "feature":
                            tip = git(origin, "rev-parse", f"refs/heads/{head_opt}")
                            extra = git(origin, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "late unreviewed push")
                            git(origin, "update-ref", f"refs/heads/{head_opt}", extra)
                        else:
                            intermediate = git(origin, "rev-parse", f"refs/heads/{head_opt}^")
                            git(origin, "update-ref", "refs/heads/main", intermediate)
                    return real_gh_9d(cfg_arg, cwd_arg, custody_arg, *gh_args)

                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, "_gh", side_effect=mutate_before_no_url_create),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertNotIn("pr_url", record)
                gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
                if hide_created:
                    self.assertIn("no uniquely attributed PR could be identified", record["pr_error"])
                    self.assertEqual(gh_snapshot.get("closed_urls") or [], [])
                else:
                    self.assertIn("closed mismatched PR https://github.com/example/project/pull/786", record["pr_error"])
                    self.assertEqual(gh_snapshot["created"]["state"], "CLOSED")
                    self.assertEqual(gh_snapshot["closed_urls"], ["https://github.com/example/project/pull/786"])
                self.assertNotIn("https://github.com/example/project/pull/701", gh_snapshot.get("closed_urls") or [])
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # 9e. Attribution safety when gh pr create returns no URL: NEVER close concurrent fork PRs,
        #     different-base PRs, multiple newly observed PRs, or a single unrelated PR while the
        #     worker-created PR is temporarily absent from the listing.
        attribution_cases = (
            (
                "concurrent same-name fork PR while created PR absent",
                True,
                [
                    {
                        "url": "https://github.com/example/project/pull/801",
                        "state": "OPEN",
                        "headRefName": "$BRANCH",
                        "headRefOid": "1" * 40,
                        "baseRefName": "main",
                        "headRepository": {"nameWithOwner": "contributor/project"},
                        "body": "Fork PR with same branch name",
                    },
                ],
                "no uniquely attributed PR could be identified",
            ),
            (
                "concurrent different-base PR while created PR absent",
                True,
                [
                    {
                        "url": "https://github.com/example/project/pull/802",
                        "state": "OPEN",
                        "headRefName": "$BRANCH",
                        "headRefOid": "2" * 40,
                        "baseRefName": "release",
                        "headRepository": "$REPO",
                        "body": "Different base PR",
                    },
                ],
                "no uniquely attributed PR could be identified",
            ),
            (
                "single unrelated same-repo PR while created PR absent",
                True,
                [
                    {
                        "url": "https://github.com/example/project/pull/803",
                        "state": "OPEN",
                        "headRefName": "$BRANCH",
                        "headRefOid": "3" * 40,
                        "baseRefName": "main",
                        "headRepository": "$REPO",
                        "body": "Manually opened PR without attempt marker",
                    },
                ],
                "no uniquely attributed PR could be identified",
            ),
            (
                "multiple newly observed unrelated PRs while created PR absent",
                True,
                [
                    {
                        "url": "https://github.com/example/project/pull/804",
                        "state": "OPEN",
                        "headRefName": "$BRANCH",
                        "headRefOid": "4" * 40,
                        "baseRefName": "main",
                        "headRepository": {"nameWithOwner": "forker/project"},
                        "body": "Fork PR",
                    },
                    {
                        "url": "https://github.com/example/project/pull/805",
                        "state": "OPEN",
                        "headRefName": "$BRANCH",
                        "headRefOid": "5" * 40,
                        "baseRefName": "main",
                        "headRepository": "$REPO",
                        "body": "Unrelated PR",
                    },
                ],
                "no uniquely attributed PR could be identified",
            ),
            (
                "ambiguous multiple attributed PRs closes none",
                False,
                [
                    {
                        "url": "https://github.com/example/project/pull/806",
                        "state": "OPEN",
                        "headRefName": "$BRANCH",
                        "headRefOid": "6" * 40,
                        "baseRefName": "main",
                        "headRepository": "$REPO",
                        "body": "$CREATED_BODY",
                    },
                ],
                "multiple attributed PRs were found",
            ),
        )
        for label, hide_created, extra_post_entries, expected_err in attribution_cases:
            with self.subTest(label):
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.queue({"title": f"Attribution guard ({label})"})
                self.behave(shell="echo a > a.txt && git add a.txt && git commit -qm a", reply="Done.")
                self.gh_state(
                    existing=[pre_existing_pr],
                    create_output="",
                    created_url="https://github.com/example/project/pull/800",
                    hide_created_in_list=hide_created,
                    post_create_entries=extra_post_entries,
                )
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn(expected_err, record["pr_error"])
                self.assertNotIn("pr_url", record)
                gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
                self.assertEqual(gh_snapshot.get("closed_urls") or [], [])
                self.assertNotIn(["pr", "close"], [c[:2] for c in self.gh_calls()])
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # 9f. Concurrent unrelated fork PR + our uniquely attributed mismatched PR: closes ONLY ours!
        self.queue({"title": "Attribution selective close"})
        self.behave(shell="echo s > s.txt && git add s.txt && git commit -qm s", reply="Done.")
        self.gh_state(
            existing=[pre_existing_pr],
            create_output="",
            created_url="https://github.com/example/project/pull/810",
            post_create_entries=[
                {
                    "url": "https://github.com/example/project/pull/811",
                    "state": "OPEN",
                    "headRefName": "$BRANCH",
                    "headRefOid": "9" * 40,
                    "baseRefName": "main",
                    "headRepository": {"nameWithOwner": "contributor/project"},
                    "body": "Concurrent fork PR",
                },
            ],
        )
        real_gh_9f = worker._gh

        def advance_branch_for_9f(cfg_arg, cwd_arg, custody_arg, *gh_args):
            if list(gh_args[:2]) == ["pr", "create"]:
                head_opt = next((a.split("=", 1)[1] for a in gh_args if a.startswith("--head=")), "")
                tip = git(origin, "rev-parse", f"refs/heads/{head_opt}")
                extra = git(origin, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "late unreviewed push")
                git(origin, "update-ref", f"refs/heads/{head_opt}", extra)
            return real_gh_9f(cfg_arg, cwd_arg, custody_arg, *gh_args)

        with (
            self.patch_origin_slug(origin),
            mock.patch.object(worker, "_gh", side_effect=advance_branch_for_9f),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
        self.assertEqual(gh_snapshot["closed_urls"], ["https://github.com/example/project/pull/810"])
        self.assertEqual(gh_snapshot["created"]["state"], "CLOSED")
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # 9g. URL identity disagreement between gh pr create and gh pr view:
        #     create returns pull/820, view returns pull/821 carrying the current attempt marker
        #     and a mismatched head. Assert NEITHER PR is closed and the item is blocked.
        self.queue({"title": "PR view URL disagreement"})
        self.behave(shell="echo u > u.txt && git add u.txt && git commit -qm u", reply="Done.")
        self.gh_state(
            create_output="https://github.com/example/project/pull/820\n",
            view_override={
                "url": "https://github.com/example/project/pull/821",
                "headRefOid": "0" * 40,
            },
        )
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("viewed PR URL disagreed with requested PR URL", record["pr_error"])
        self.assertNotIn("pr_url", record)
        gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
        self.assertEqual(gh_snapshot.get("closed_urls") or [], [])
        self.assertNotIn(["pr", "close"], [c[:2] for c in self.gh_calls()])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # 9h. Ambiguous gh pr create failure (nonzero exit or timeout) reconciliation:
        #     - Persisted matching PR reconciles and resolves cleanly.
        #     - Persisted mismatched PR (branch advanced) is closed automatically while unrelated PRs stay untouched.
        #     - Timeout after PR persisted on mismatched revision closes our PR and blocks.
        #     - Nonzero exit with no persisted PR stays failed with manual reconciliation note.
        #     - Custody loss during gh pr create stops immediately without list/close mutations.
        fork_pr_9h = {
            "url": "https://github.com/example/project/pull/839",
            "state": "OPEN",
            "headRefName": "$BRANCH",
            "headRefOid": "8" * 40,
            "baseRefName": "main",
            "headRepository": {"nameWithOwner": "contributor/project"},
            "body": "Unrelated fork PR",
        }
        # 9h-i: nonzero exit after GitHub created a matching PR -> reconciles cleanly.
        self.queue({"title": "Ambiguous create nonzero matching"})
        self.behave(shell="echo m > m.txt && git add m.txt && git commit -qm m", reply="Done.")
        self.gh_state(
            existing=[pre_existing_pr],
            created_url="https://github.com/example/project/pull/830",
            fail_create="HTTP 502: bad gateway after create",
            persist_on_fail_create=True,
            post_create_entries=[fork_pr_9h],
        )
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertEqual(record["pr_url"], "https://github.com/example/project/pull/830")
        self.assertEqual((json.loads((self.root / "gh_state.json").read_text())).get("closed_urls") or [], [])
        self.assert_clean()

        # 9h-ii & 9h-iii: nonzero exit AND timeout after GitHub created a mismatched PR -> closes ONLY ours.
        for label, is_timeout in (
            ("nonzero exit with mismatched persisted PR", False),
            ("timeout with mismatched persisted PR", True),
        ):
            with self.subTest(label):
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.queue({"title": f"Ambiguous create ({label})"})
                self.behave(shell="echo mm > mm.txt && git add mm.txt && git commit -qm mm", reply="Done.")
                pr_url = "https://github.com/example/project/pull/831" if not is_timeout else "https://github.com/example/project/pull/832"
                self.gh_state(
                    existing=[pre_existing_pr],
                    created_url=pr_url,
                    fail_create="HTTP 500: lost response" if not is_timeout else "",
                    persist_on_fail_create=True,
                    sleep_on_create=0.5 if is_timeout else 0,
                    post_create_entries=[fork_pr_9h],
                )
                real_gh_9h = worker._gh

                def mutate_and_maybe_timeout(cfg_arg, cwd_arg, custody_arg, *gh_args):
                    if list(gh_args[:2]) == ["pr", "create"]:
                        head_opt = next((a.split("=", 1)[1] for a in gh_args if a.startswith("--head=")), "")
                        tip = git(origin, "rev-parse", f"refs/heads/{head_opt}")
                        extra = git(origin, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "late unreviewed push")
                        git(origin, "update-ref", f"refs/heads/{head_opt}", extra)
                        if is_timeout:
                            with mock.patch.object(worker, "PR_TIMEOUT_S", 0.15):
                                return real_gh_9h(cfg_arg, cwd_arg, custody_arg, *gh_args)
                    return real_gh_9h(cfg_arg, cwd_arg, custody_arg, *gh_args)

                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, "_gh", side_effect=mutate_and_maybe_timeout),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertNotIn("pr_url", record)
                self.assertIn(f"closed mismatched PR {pr_url}", record["pr_error"])
                gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
                self.assertEqual(gh_snapshot["closed_urls"], [pr_url])
                self.assertEqual(gh_snapshot["created"]["state"], "CLOSED")
                self.assertNotIn("https://github.com/example/project/pull/839", gh_snapshot["closed_urls"])
                self.assertNotIn("https://github.com/example/project/pull/701", gh_snapshot["closed_urls"])
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # 9h-iv: custody loss during gh pr create prevents ANY subsequent list/close mutations.
        lose_flag = self.root / "lose_custody"
        lose_flag.unlink(missing_ok=True)
        self.queue({"title": "Custody loss during ambiguous create"})
        self.behave(shell="echo c > c.txt && git add c.txt && git commit -qm c", reply="Done.")
        self.gh_state(
            existing=[pre_existing_pr],
            created_url="https://github.com/example/project/pull/835",
            persist_on_fail_create=True,
            touch_on_create=str(lose_flag),
            sleep_on_create=0.5,
        )
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        lose_flag.unlink(missing_ok=True)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("custody_lost", False, "untouched"))
        calls = [c[:2] for c in self.gh_calls()]
        create_idx = calls.index(["pr", "create"])
        self.assertEqual(calls[create_idx + 1 :], [])
        gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
        self.assertEqual(gh_snapshot.get("closed_urls") or [], [])
        self.assert_clean()

        # 9i. Post-creation gh pr view failure triggers bounded non-recursive reconciliation:
        #     - 9i-i: transient first view error after branch advance -> list + second view finds our
        #       attributed mismatched PR, closes ONLY ours, blocks as AUTO_PR_FAILED, never resolves.
        self.queue({"title": "Transient view error after mismatched create"})
        self.behave(shell="echo tv > tv.txt && git add tv.txt && git commit -qm tv", reply="Done.")
        self.gh_state(
            existing=[pre_existing_pr],
            create_output="https://github.com/example/project/pull/840\n",
            fail_view_seq=["HTTP 502: transient view error", ""],
            post_create_entries=[fork_pr_9h],
        )
        real_gh_9i = worker._gh

        def advance_branch_for_9i(cfg_arg, cwd_arg, custody_arg, *gh_args):
            if list(gh_args[:2]) == ["pr", "create"]:
                head_opt = next((a.split("=", 1)[1] for a in gh_args if a.startswith("--head=")), "")
                tip = git(origin, "rev-parse", f"refs/heads/{head_opt}")
                extra = git(origin, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "late unreviewed push")
                git(origin, "update-ref", f"refs/heads/{head_opt}", extra)
            return real_gh_9i(cfg_arg, cwd_arg, custody_arg, *gh_args)

        with (
            self.patch_origin_slug(origin),
            mock.patch.object(worker, "_gh", side_effect=advance_branch_for_9i),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertNotIn("pr_url", record)
        self.assertIn("closed mismatched PR https://github.com/example/project/pull/840", record["pr_error"])
        gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
        self.assertEqual(gh_snapshot["closed_urls"], ["https://github.com/example/project/pull/840"])
        self.assertEqual(gh_snapshot["created"]["state"], "CLOSED")
        self.assertNotIn("https://github.com/example/project/pull/839", gh_snapshot["closed_urls"])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        #     - 9i-ii: persistent view + list failure -> bounded (no recursion), closes nothing, reports manual reconciliation.
        self.queue({"title": "Persistent view and list failure"})
        self.behave(shell="echo pv > pv.txt && git add pv.txt && git commit -qm pv", reply="Done.")
        self.gh_state(
            existing=[pre_existing_pr],
            create_output="https://github.com/example/project/pull/841\n",
            fail_view="HTTP 503: view unavailable",
            fail_list_after_create="HTTP 503: list unavailable",
        )
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("reconciliation failed", record["pr_error"])
        self.assertIn("manual reconciliation required", record["pr_error"])
        calls_9i2 = [c[:2] for c in self.gh_calls()]
        self.assertEqual(calls_9i2.count(["pr", "view"]), 1)
        self.assertEqual(calls_9i2.count(["pr", "list"]), 2)
        self.assertNotIn(["pr", "close"], calls_9i2)
        self.assert_clean()

        #     - 9i-iii: persistent view failure when list DOES prove mismatch on matching PR -> closes ONLY ours;
        #       when list shows matching PR (unverifiable via view) -> does NOT close and reports manual reconciliation.
        for label, advance_branch in (
            ("persistent view failure with list-proven mismatch", True),
            ("persistent view failure with matching list entry", False),
        ):
            with self.subTest(label):
                self.queue({"title": label})
                self.behave(shell="echo pv2 > pv2.txt && git add pv2.txt && git commit -qm pv2", reply="Done.")
                url = "https://github.com/example/project/pull/842" if advance_branch else "https://github.com/example/project/pull/843"
                self.gh_state(
                    existing=[pre_existing_pr],
                    create_output=f"{url}\n",
                    fail_view="HTTP 503: view unavailable",
                    post_create_entries=[fork_pr_9h],
                )
                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(
                        worker, "_gh",
                        side_effect=advance_branch_for_9i if advance_branch else real_gh_9i,
                    ),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
                if advance_branch:
                    self.assertEqual(gh_snapshot["closed_urls"], [url])
                    self.assertEqual(gh_snapshot["created"]["state"], "CLOSED")
                else:
                    self.assertEqual(gh_snapshot.get("closed_urls") or [], [])
                    self.assertIn("manual reconciliation required", record["pr_error"])
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        #     - 9i-iv: custody loss during post-view reconciliation stops before second view or close.
        lose_flag.unlink(missing_ok=True)
        self.queue({"title": "Custody loss during post-view reconciliation"})
        self.behave(shell="echo cl > cl.txt && git add cl.txt && git commit -qm cl", reply="Done.")
        self.gh_state(
            existing=[pre_existing_pr],
            create_output="https://github.com/example/project/pull/844\n",
            fail_view_seq=["HTTP 502: transient view error", ""],
            touch_on_reconcile_list=str(lose_flag),
        )
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        lose_flag.unlink(missing_ok=True)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("custody_lost", False, "untouched"))
        calls_9i4 = [c[:2] for c in self.gh_calls()]
        self.assertEqual(calls_9i4.count(["pr", "view"]), 1)
        self.assertNotIn(["pr", "close"], calls_9i4)
        self.assert_clean()

        # 9j. Unrelated remote base advance + failed git fetch is INDETERMINATE (not a confirmed mismatch):
        #     must NEVER auto-close the PR, both with successful view and with persistent view failure.
        other_9j = self.root / "other-9j"
        git(self.root, "clone", "--quiet", str(origin), str(other_9j))
        git(other_9j, "config", "user.name", "Test")
        git(other_9j, "config", "user.email", "test@example.com")
        for label, persistent_view_fail in (
            ("failed base fetch after successful view", False),
            ("failed base fetch after persistent view failure", True),
        ):
            with self.subTest(label):
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.queue({"title": label})
                self.behave(shell="echo j > j.txt && git add j.txt && git commit -qm j", reply="Done.")
                url = "https://github.com/example/project/pull/850" if not persistent_view_fail else "https://github.com/example/project/pull/851"
                self.gh_state(
                    existing=[pre_existing_pr],
                    create_output=f"{url}\n",
                    **({"fail_view": "HTTP 503: view unavailable"} if persistent_view_fail else {}),
                )
                real_gh_9j = worker._gh
                real_run_9j = worker._run_interruptible
                advanced_9j = False

                def advance_remote_base_after_create(cfg_arg, cwd_arg, custody_arg, *gh_args):
                    nonlocal advanced_9j
                    res = real_gh_9j(cfg_arg, cwd_arg, custody_arg, *gh_args)
                    if not advanced_9j and list(gh_args[:2]) == ["pr", "create"]:
                        advanced_9j = True
                        git(other_9j, "fetch", "--quiet", "origin", "main")
                        git(other_9j, "reset", "--hard", "--quiet", self.head)
                        (other_9j / f"unrelated_{int(persistent_view_fail)}.txt").write_text("unrelated\n")
                        git(other_9j, "add", ".")
                        git(other_9j, "commit", "--quiet", "-m", "unrelated remote base advance")
                        git(other_9j, "push", "--quiet", "--force", "origin", "main")
                    return res

                def fail_fetch_9j(argv, **kwargs):
                    if argv[0] == "git" and "fetch" in argv:
                        return 128, "", "fatal: transient network error during fetch"
                    return real_run_9j(argv, **kwargs)

                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, "_gh", side_effect=advance_remote_base_after_create),
                    mock.patch.object(worker, "_run_interruptible", side_effect=fail_fetch_9j),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn(url, record["pr_error"])
                self.assertIn("manual reconciliation required", record["pr_error"])
                self.assertNotIn("pr_url", record)
                self.assertNotIn(["pr", "close"], [c[:2] for c in self.gh_calls()])
                gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
                self.assertEqual(gh_snapshot.get("closed_urls") or [], [])
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # 9k. Post-creation operational Git error during merge-base verification:
        #     - Transient WorkerError recovers via bounded reconciliation and resolves cleanly.
        #     - Persistent WorkerError does not recurse, never auto-closes, never resolves, and names the PR URL.
        for label, transient_only in (
            ("transient git merge-base error recovers via reconciliation", True),
            ("persistent git merge-base error reports manual reconciliation without closing", False),
        ):
            with self.subTest(label):
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.queue({"title": label})
                self.behave(shell="echo k > k.txt && git add k.txt && git commit -qm k", reply="Done.")
                url = "https://github.com/example/project/pull/860" if transient_only else "https://github.com/example/project/pull/861"
                self.gh_state(existing=[pre_existing_pr], create_output=f"{url}\n")
                real_git_9k = worker._git
                in_post_create = False
                merge_base_failures = 0
                real_gh_9k = worker._gh

                def track_post_create(cfg_arg, cwd_arg, custody_arg, *gh_args):
                    nonlocal in_post_create
                    res = real_gh_9k(cfg_arg, cwd_arg, custody_arg, *gh_args)
                    if list(gh_args[:2]) == ["pr", "create"]:
                        in_post_create = True
                    return res

                def flaky_merge_base(*git_args, **kwargs):
                    nonlocal merge_base_failures
                    if in_post_create and "merge-base" in git_args:
                        if not transient_only or merge_base_failures == 0:
                            merge_base_failures += 1
                            raise worker.WorkerError("git merge-base transient operational failure")
                    return real_git_9k(*git_args, **kwargs)

                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, "_gh", side_effect=track_post_create),
                    mock.patch.object(worker, "_git", side_effect=flaky_merge_base),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                if transient_only:
                    self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
                    self.assertEqual(record["pr_url"], url)
                    self.assertEqual(merge_base_failures, 1)
                else:
                    self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                    self.assertFalse(worker.succeeded(record))
                    self.assertIn(url, record["pr_error"])
                    self.assertIn("manual reconciliation required", record["pr_error"])
                    self.assertNotIn("pr_url", record)
                    calls_9k = [c[:2] for c in self.gh_calls()]
                    self.assertEqual(calls_9k.count(["pr", "view"]), 2)
                    self.assertEqual(calls_9k.count(["pr", "list"]), 2)
                    self.assertNotIn(["pr", "close"], calls_9k)
                    self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()

        # 9l. Incomplete or malformed headRefOid / baseRefOid metadata is INDETERMINATE (not a confirmed mismatch):
        #     - Transient incomplete metadata in first view recovers via bounded reconciliation and resolves.
        #     - Persistent incomplete metadata in view OR reconciliation list fallback NEVER closes the PR or resolves.
        bad_oid_cases = (
            ("missing headRefOid", {"headRefOid": "$DELETE"}),
            ("null headRefOid", {"headRefOid": None}),
            ("malformed headRefOid", {"headRefOid": "not-a-40-hex-sha"}),
            ("missing baseRefOid", {"baseRefOid": "$DELETE"}),
            ("null baseRefOid", {"baseRefOid": None}),
            ("malformed baseRefOid", {"baseRefOid": "xyz-bad-base"}),
        )
        # 9l-i: transient incomplete metadata on first view -> recovers on reconciliation view.
        for label, bad_oid in bad_oid_cases[:2]:
            with self.subTest(f"transient {label}"):
                self.queue({"title": f"Transient {label}"})
                self.behave(shell="echo l1 > l1.txt && git add l1.txt && git commit -qm l1", reply="Done.")
                url = "https://github.com/example/project/pull/870"
                self.gh_state(
                    existing=[pre_existing_pr],
                    create_output=f"{url}\n",
                    view_override_seq=[bad_oid, {}],
                )
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
                self.assertEqual(record["pr_url"], url)
                self.assertNotIn(["pr", "close"], [c[:2] for c in self.gh_calls()])
                self.assert_clean()

        # 9l-ii: persistent incomplete metadata in view AND in reconciliation list fallback -> NEVER closes or resolves.
        for label, bad_oid in bad_oid_cases:
            for mode in ("persistent view", "persistent view failure + list fallback"):
                with self.subTest(f"{mode}: {label}"):
                    self.queue({"title": f"{mode}: {label}"})
                    self.behave(shell="echo l2 > l2.txt && git add l2.txt && git commit -qm l2", reply="Done.")
                    url = "https://github.com/example/project/pull/871"
                    if mode == "persistent view":
                        self.gh_state(
                            existing=[pre_existing_pr],
                            create_output=f"{url}\n",
                            view_override=bad_oid,
                        )
                    else:
                        self.gh_state(
                            existing=[pre_existing_pr],
                            create_output=f"{url}\n",
                            fail_view="HTTP 503: view unavailable",
                            list_created_override=bad_oid,
                        )
                    with self.patch_origin_slug(origin):
                        record = self.run_once(gh_bin=str(self.gh), route=route)
                    self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                    self.assertFalse(worker.succeeded(record))
                    self.assertIn(url, record["pr_error"])
                    self.assertIn("manual reconciliation required", record["pr_error"])
                    self.assertNotIn("pr_url", record)
                    self.assertNotIn(["pr", "close"], [c[:2] for c in self.gh_calls()])
                    gh_snapshot = json.loads((self.root / "gh_state.json").read_text())
                    self.assertEqual(gh_snapshot.get("closed_urls") or [], [])
                    self.assertNotIn("resolve", self.tracker_state()[1])
                    self.assert_clean()

        # 10. Positive case: remote default branch advances AFTER push to an UNRELATED upstream commit
        #     (preserving merge-base == reviewed base) -> fetches missing base commit and resolves cleanly.
        git(origin, "update-ref", "refs/heads/main", self.head)
        self.queue({"title": "Unrelated upstream advance after push"})
        self.behave(shell="echo ok10 > ok10.txt && git add ok10.txt && git commit -qm ok10", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/783\n")
        real_gh_pos = worker._gh
        advanced = False

        def advance_origin_unrelated(cfg_arg, cwd_arg, custody_arg, *gh_args):
            nonlocal advanced
            if not advanced and list(gh_args[:2]) == ["pr", "view"]:
                advanced = True
                # Commit an unrelated change directly onto other-clone from self.head and push to origin/main.
                git(other, "fetch", "--quiet", "origin", "main")
                git(other, "reset", "--hard", "--quiet", self.head)
                (other / "unrelated_upstream.txt").write_text("unrelated\n")
                git(other, "add", "unrelated_upstream.txt")
                git(other, "commit", "--quiet", "-m", "unrelated advance after push")
                git(other, "push", "--quiet", "--force", "origin", "main")
            return real_gh_pos(cfg_arg, cwd_arg, custody_arg, *gh_args)

        with (
            self.patch_origin_slug(origin),
            mock.patch.object(worker, "_gh", side_effect=advance_origin_unrelated),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertEqual(record["pr_url"], "https://github.com/example/project/pull/783")
        self.assert_clean()

    def test_auto_pr_does_not_push_annotated_tags_or_recurse_submodules(self) -> None:
        origin = self.add_bare_origin()
        # Add a submodule with its own bare origin and an unpushed local submodule commit.
        sub_origin = self.root / "sub-origin.git"
        sub_src = self.root / "sub-src"
        subprocess.run(["git", "init", "--bare", "--quiet", "--initial-branch=main", str(sub_origin)], check=True)
        subprocess.run(["git", "init", "--quiet", "--initial-branch=main", str(sub_src)], check=True)
        (sub_src / "s.txt").write_text("sub1\n")
        git(sub_src, "add", "s.txt")
        git(sub_src, "commit", "--quiet", "-m", "sub init")
        git(sub_src, "remote", "add", "origin", str(sub_origin))
        git(sub_src, "push", "--quiet", "-u", "origin", "main")
        sub_remote_head_before = git(sub_origin, "rev-parse", "refs/heads/main")
        git(self.repo, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet", str(sub_origin), "vendor")
        git(self.repo, "commit", "--quiet", "-m", "add submodule")
        git(self.repo, "push", "--quiet", "origin", "main")
        self.head = git(self.repo, "rev-parse", "HEAD")
        # Create an unpushed commit inside the submodule and enable both followTags and recurseSubmodules.
        (self.repo / "vendor" / "s.txt").write_text("sub2-unpushed\n")
        git(self.repo / "vendor", "add", "s.txt")
        git(self.repo / "vendor", "commit", "--quiet", "-m", "unpushed sub commit")
        git(self.repo, "config", "push.followTags", "true")
        git(self.repo, "config", "push.recurseSubmodules", "on-demand")
        git(self.repo, "tag", "-a", "v-unreviewed-local", "-m", "should never be pushed")

        self.queue({"title": "Follow tags and submodule recursion disabled on push"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/67\n")
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        real_run = worker._run_interruptible
        push_argvs: list[list[str]] = []

        def record_push(argv, **kwargs):
            if argv[0] == "git" and "push" in argv:
                push_argvs.append(list(argv))
            return real_run(argv, **kwargs)

        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=record_push):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("resolved", "resolved"))
        self.assertEqual(len(push_argvs), 1)
        self.assertIn("--no-follow-tags", push_argvs[0])
        self.assertIn("--recurse-submodules=no", push_argvs[0])
        remote_refs = git(origin, "for-each-ref", "--format=%(refname)").splitlines()
        self.assertEqual(sorted(remote_refs), sorted(["refs/heads/main", f"refs/heads/{record['branch']}"]))
        self.assertEqual(git(sub_origin, "rev-parse", "refs/heads/main"), sub_remote_head_before)

    def test_auto_pr_pushes_immutable_reviewed_sha_even_if_local_branch_moves(self) -> None:
        origin = self.add_bare_origin()
        self.queue({"title": "Immutable push"})
        self.behave(shell="echo approved > ok.txt && git add ok.txt && git commit -qm approved", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/55\n")
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        real_run = worker._run_interruptible
        moved = False

        def move_local_branch_before_push(argv, **kwargs):
            nonlocal moved
            if not moved and argv[0] == "git" and "push" in argv:
                moved = True
                # Advance local branch to an unapproved commit right before git push executes.
                ref_arg = next(a for a in argv if ":refs/heads/" in a)
                branch_name = ref_arg.split(":refs/heads/", 1)[1]
                approved_sha = ref_arg.split(":", 1)[0]
                unapproved = git(self.repo, "commit-tree", f"{approved_sha}^{{tree}}", "-p", approved_sha, "-m", "unapproved")
                git(self.repo, "update-ref", f"refs/heads/{branch_name}", unapproved)
            return real_run(argv, **kwargs)

        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=move_local_branch_before_push):
            record = self.run_once(gh_bin=str(self.gh), route=route)

        self.assertTrue(moved)
        self.assertEqual((record["outcome"], record["item_state"]), ("resolved", "resolved"))
        # Remote received ONLY the approved reviewed SHA, never the unapproved local commit.
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        self.assertNotEqual(git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        self.assert_clean()

    def test_auto_pr_custody_loss_during_push_or_pr_list_stops_subsequent_mutations(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        lose_flag = self.root / "lose_custody"

        # 1. Custody lost during git push -> gh pr commands are never invoked, item left untouched.
        lose_flag.unlink(missing_ok=True)
        self.queue({"title": "Lose custody during push"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        real_run = worker._run_interruptible

        def lose_during_push(argv, **kwargs):
            if argv[0] == "git" and "push" in argv:
                lose_flag.touch()
                time.sleep(0.2)
            return real_run(argv, **kwargs)

        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=lose_during_push):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("custody_lost", False, "untouched"))
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"], ["repo", "view"]])

        # 2. Custody lost during gh pr list -> gh pr create is never invoked, item left untouched.
        lose_flag.unlink(missing_ok=True)
        self.queue({"title": "Lose custody during pr list"})
        self.behave(shell="echo ok2 > ok2.txt && git add ok2.txt && git commit -qm ok2", reply="Done.")
        self.gh_state(touch_on_list=str(lose_flag))
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("custody_lost", False, "untouched"))
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"], ["repo", "view"], ["pr", "list"]])
        lose_flag.unlink(missing_ok=True)

    def test_auto_pr_failure_leaves_branch_intact_and_blocks_without_claiming_success(self) -> None:
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)

        # 1. No origin remote: refused at preflight before prompting or touching the repo,
        #    and a pre-existing checkout at the deterministic nonce path is never deleted.
        fixed_uuid = worker.uuid.UUID(int=0x1234)
        preexisting = self.workspace / "checkouts" / f"demo-1-{fixed_uuid.hex[:8]}"
        preexisting.mkdir(parents=True, exist_ok=True)
        sentinel = preexisting / "sentinel.txt"
        sentinel.write_text("retain-existing-work\n")
        self.queue({"title": "No origin push failure"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        with mock.patch.object(worker.uuid, "uuid4", return_value=fixed_uuid):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("refused", True, "blocked"))
        self.assertFalse(record["prompted"])
        self.assertIn("no origin push URL", record["reason"])
        self.assertEqual(self.gh_calls(), [])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assertEqual(sentinel.read_text(), "retain-existing-work\n")

        # Even without preflight refusal, colliding with an existing checkout path refuses without deleting it.
        self.queue({"title": "Colliding checkout directory"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        with mock.patch.object(worker.uuid, "uuid4", return_value=fixed_uuid):
            record = self.run_once(route="")
        self.assertEqual((record["outcome"], record["item_state"]), ("failed", "open"))
        self.assertFalse(record["prompted"])
        self.assertIn("already exists", record["reason"])
        self.assertEqual(sentinel.read_text(), "retain-existing-work\n")
        worker.remove_checkout(preexisting)
        self.assert_clean()

        # 2. Real git push rejection by remote hook: gh pr is never called, branch survives locally, item settles as blocked.
        origin = self.add_bare_origin()
        reject_hook = origin / "hooks" / "pre-receive"
        reject_hook.write_text("#!/bin/sh\necho 'branch protection rejected' >&2\nexit 1\n")
        reject_hook.chmod(0o700)
        self.queue({"title": "Remote push rejected"})
        self.behave(shell="echo rej > rej.txt && git add rej.txt && git commit -qm rej", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        reject_hook.unlink()
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("branch protection rejected", record["pr_error"])
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"], ["repo", "view"]])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:rej.txt"), "rej")
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

        # 3. gh pr create failure after push: branch survives locally, item settles as blocked, never resolved.
        self.queue({"title": "gh create failure"})
        self.behave(shell="echo ok2 > ok2.txt && git add ok2.txt && git commit -qm ok2", reply="Done.")
        self.gh_state(fail_create="HTTP 403: resource not accessible by integration")
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertNotIn("pr_url", record)
        self.assertIn("HTTP 403", record["pr_error"])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:ok2.txt"), "ok2")
        items, calls = self.tracker_state()
        self.assertEqual(items[0]["status"], "blocked")
        self.assertIn("HTTP 403", items[0]["block_reason"])
        self.assertNotIn("resolve", calls)
        self.assert_clean()


        # 4. Operational git failures (TimeoutExpired during publication scan, OSError after review) settle as AUTO_PR_FAILED.
        for name, target_fn, raised_exc in (
            (
                "timed-out publication scan",
                "_scan_commit_blobs",
                subprocess.TimeoutExpired(cmd=["git", "diff-tree"], timeout=60),
            ),
            (
                "git execution OSError after review",
                "_resolve_remote_base",
                OSError("git exec failed"),
            ),
        ):
            with self.subTest(name):
                self.queue({"title": f"Auto-PR git operational failure ({name})"})
                self.behave(shell="echo ok3 > ok3.txt && git add ok3.txt && git commit -qm ok3", reply="Done.")
                self.gh_state()
                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, target_fn, side_effect=raised_exc),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("pr_failed", True, "blocked"))
                self.assertFalse(worker.succeeded(record))
                self.assertIn("AUTO_PR_FAILED:", record["reason"])
                self.assertNotIn("pr_url", record)
                self.assertEqual(git(self.repo, "show", f"{record['branch']}:ok3.txt"), "ok3")
                self.assertNotIn("resolve", self.tracker_state()[1])
                self.assert_clean()


if __name__ == "__main__":
    unittest.main()

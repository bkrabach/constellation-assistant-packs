"""Scoped autonomous Beads worker: config safety, settlement honesty, and cleanup."""
from __future__ import annotations

import gzip
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import zipfile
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
        if behavior.get("crash_on_cancel"):
            err_msg = behavior["crash_on_cancel"] if isinstance(behavior["crash_on_cancel"], str) else "cancel exploded"
            sys.stderr.write(err_msg)
            sys.exit(9)
        if behavior.get("cancel_error"):
            send({"id": prompt_id, "error": {"code": -32000, "message": behavior["cancel_error"]}})
            continue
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
        if behavior.get("malformed_update"):
            prompt_id = message["id"]
            stream(behavior.get("stream", []))
            update(sessionUpdate="tool_call")
            continue
        if behavior.get("prompt_error"):
            prompt_id = message["id"]
            stream(behavior.get("stream", []))
            send({"id": message["id"], "error": {"code": -32000, "message": behavior["prompt_error"]}})
            continue
        if behavior.get("hang"):
            stream(behavior.get("stream", []))
            prompt_id = message["id"]
            continue
        if behavior.get("sleep"):
            (home / "sleeping").touch()
            time.sleep(behavior["sleep"])
        if behavior.get("crash"):
            stream(behavior.get("stream", []))
            sys.stderr.write(behavior.get("crash_stderr", "provider exploded"))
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
# Mirrors real ``gh`` JSON field validation and payload shapes (no invented fields).
FAKE_GH = """
import json, os, subprocess, sys, time
from pathlib import Path
state_path = Path(__file__).with_name("gh_state.json")
state = json.loads(state_path.read_text())
args = sys.argv[1:]
state["calls"].append({"args": args, "gh_repo_env": os.environ.get("GH_REPO"), "gh_host_env": os.environ.get("GH_HOST"), "gh_prompt_disabled": os.environ.get("GH_PROMPT_DISABLED")})
state_path.write_text(json.dumps(state))
REAL_REPO_FIELDS = {"id", "name", "nameWithOwner", "url", "isPrivate", "visibility", "defaultBranchRef", "isArchived", "viewerPermission"}
REAL_PR_FIELDS = {
    "number", "url", "state", "headRefName", "headRefOid", "baseRefName",
    "headRepository", "headRepositoryOwner", "body", "title", "isDraft", "isCrossRepository",
}
def opt(prefix):
    for a in args:
        if a.startswith(prefix):
            return a[len(prefix):]
    return ""
def validate_json_fields(allowed):
    if "--json" in args:
        idx = args.index("--json")
        raw = args[idx + 1] if idx + 1 < len(args) else ""
        for field in [f.strip() for f in raw.split(",") if f.strip()]:
            if field not in allowed:
                sys.stderr.write(f'Unknown JSON field: "{field}"\\n')
                sys.exit(1)
def origin_head(branch):
    origin = state.get("origin_path")
    if origin and branch:
        proc = subprocess.run(["git", "-C", origin, "rev-parse", f"refs/heads/{branch}"], capture_output=True, text=True)
        if proc.returncode == 0:
            return proc.stdout.strip()
    return ""
def owner_repo(slug):
    return slug.split("/", 1)[1] if slug.count("/") == 2 else slug
def real_head_repo_fields(slug):
    nwo = owner_repo(slug)
    owner, repo_name = nwo.split("/", 1) if "/" in nwo else ("", nwo)
    return {"headRepository": {"id": f"R_{nwo}", "name": repo_name}, "headRepositoryOwner": {"login": owner}}
def expand_entry(entry, branch, repo_slug):
    row = dict(entry)
    if row.get("headRefName") == "$BRANCH":
        row["headRefName"] = branch
    if row.get("headRefOid") == "$ORIGIN_HEAD":
        row["headRefOid"] = origin_head(row.get("headRefName") or branch)
    if row.get("headRepository") == "$REPO":
        row.update(real_head_repo_fields(repo_slug))
    return row
if args[:2] == ["repo", "view"]:
    validate_json_fields(REAL_REPO_FIELDS)
    if state.get("sleep_repo_view"):
        time.sleep(float(state["sleep_repo_view"]))
    if state.get("fail_repo_view"):
        sys.stderr.write(state["fail_repo_view"])
        sys.exit(int(state.get("fail_repo_view_code", 1)))
    slug = args[2]
    nwo = owner_repo(slug)
    host = slug.split("/", 1)[0] if slug.count("/") == 2 else "github.com"
    default_repo = {
        "id": f"R_{nwo}",
        "nameWithOwner": nwo,
        "url": f"https://{host}/{nwo}",
        "isPrivate": nwo.rsplit("/", 1)[-1].lower().endswith("-personal"),
        "isArchived": False,
        "viewerPermission": "ADMIN",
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
    validate_json_fields(REAL_PR_FIELDS)
    if state.get("touch_on_list"):
        Path(state["touch_on_list"]).touch()
        time.sleep(0.2)
    if state.get("fail_list"):
        sys.stderr.write(state["fail_list"])
        sys.exit(1)
    branch, repo_slug = opt("--head="), opt("--repo=")
    state["last_list_branch"] = branch
    state_path.write_text(json.dumps(state))
    entries = [expand_entry(e, branch, repo_slug) for e in state.get("existing", [])]
    created = state.get("created")
    if isinstance(created, dict) and str(created.get("state") or "").upper() == "OPEN" and created.get("headRefName") == branch:
        if not any(e.get("url") == created.get("url") for e in entries):
            created_row = dict(created)
            for k, v in (state.get("list_created_override") or {}).items():
                if v == "$DELETE":
                    created_row.pop(k, None)
                else:
                    created_row[k] = v
            entries.append(created_row)
    print(json.dumps(entries))
    sys.exit(0)
if args[:2] == ["pr", "create"]:
    branch, base, repo_slug, body = opt("--head="), opt("--base=") or "main", opt("--repo="), opt("--body=")
    url = (state.get("created_url") or state.get("create_output", "https://github.com/example/project/pull/42")).strip()
    if state.get("persist_on_fail_create") or not state.get("fail_create"):
        state["created"] = {
            "number": 42,
            "url": url,
            "state": "OPEN",
            "headRefName": branch,
            "headRefOid": origin_head(branch),
            "baseRefName": base,
            **real_head_repo_fields(repo_slug),
            "body": body,
        }
        state_path.write_text(json.dumps(state))
    if state.get("fail_create"):
        sys.stderr.write(state["fail_create"])
        sys.exit(int(state.get("fail_create_code", 1)))
    print(state.get("create_output", url))
    sys.exit(0)
if args[:2] == ["pr", "view"]:
    validate_json_fields(REAL_PR_FIELDS)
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
    view_url, repo_slug = (args[2] if len(args) > 2 else ""), opt("--repo=")
    view_payload = dict(state.get("created") or {})
    if not view_payload:
        for entry in state.get("existing", []):
            if entry.get("url") == view_url:
                view_payload = expand_entry(entry, state.get("last_list_branch", ""), repo_slug)
                break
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
    print(json.dumps(view_payload))
    sys.exit(0)
if args[:2] == ["pr", "close"]:
    close_url = args[2] if len(args) > 2 else ""
    state["closed_urls"] = [*list(state.get("closed_urls") or []), close_url]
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

    # --- routing, gh CLI contract, review retries, and auto-PR --------------

    def test_gh_json_fields_match_real_gh_cli_contract(self) -> None:
        self.assertNotIn("baseRefOid", worker.PR_JSON_FIELDS)
        # Our fake gh rejects nonexistent fields just like real gh.
        bad = subprocess.run([str(self.gh), "pr", "list", "--json", "url,baseRefOid"], capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("Unknown JSON field", bad.stderr)
        # When the real gh binary is installed, validate every requested field directly against it (no network).
        gh_bin = shutil.which("gh")
        if gh_bin:
            for subcmd, requested in (
                (["pr", "list", "--json"], worker.PR_JSON_FIELDS),
                (["pr", "view", "--json"], worker.PR_JSON_FIELDS),
                (["repo", "view", "--json"], worker.REPO_JSON_FIELDS),
            ):
                proc = subprocess.run([gh_bin, *subcmd], capture_output=True, text=True, timeout=15)
                supported = {line.strip() for line in (proc.stdout + "\n" + proc.stderr).splitlines() if line.strip().isidentifier()}
                self.assertTrue(supported, f"real gh {' '.join(subcmd)} reported no fields")
                self.assertEqual(set(requested) - supported, set(), f"unsupported fields for gh {' '.join(subcmd)}")

    def test_select_route_precedence(self) -> None:
        cfg = worker.WorkerConfig(
            project="demo", actor="worker", runtime_bin="rt", runtime_home=None,
            worktree_root=self.workspace, forbidden_repos=worker.ALWAYS_FORBIDDEN, default_route="unified",
            routes=(
                worker.Route(name="unified", repo_path=self.repo, match_repo="microsoft/amplifier-unified"),
                worker.Route(
                    name="web", repo_path=self.repo, match_prefixes=("[Web UI]",),
                    match_repo="microsoft/amplifier-client-web",
                ),
            ),
        )
        # Explicit prefix beats earlier route's loose title repo mention and explicit repos.
        for repos in ([], ["microsoft/amplifier-unified"]):
            picked = worker.select_route(cfg, {"title": "[Web UI] Interim bug (microsoft/amplifier-unified#3431)", "repos": repos})
            self.assertEqual(picked.name if picked else None, "web")
        # Explicit item["repos"] beats earlier route's loose title repo mention (including mixed-case .GIT suffixes).
        for repos in (["microsoft/amplifier-client-web"], ["amplifier-client-web"], ["Microsoft/Amplifier-Client-Web.GIT"]):
            picked = worker.select_route(cfg, {"title": "Regression noted in amplifier-unified#3431", "repos": repos})
            self.assertEqual(picked.name if picked else None, "web")
        git_suffix_cfg = worker.WorkerConfig(
            project="demo", actor="worker", runtime_bin="rt", runtime_home=None,
            worktree_root=self.workspace, forbidden_repos=worker.ALWAYS_FORBIDDEN, default_route="other",
            routes=(
                worker.Route(name="other", repo_path=self.repo, match_repo="org/other"),
                worker.Route(name="target", repo_path=self.repo, match_repo="Org/Project.GIT"),
            ),
        )
        picked = worker.select_route(git_suffix_cfg, {"title": "Mentions other", "repos": ["org/project.git"]})
        self.assertEqual(picked.name if picked else None, "target")
        # Different org with same repo basename does not falsely match explicit item["repos"].
        picked = worker.select_route(cfg, {"title": "Unrelated", "repos": ["other/amplifier-client-web"]})
        self.assertEqual(picked.name if picked else None, "unified")  # default_route
        # Loose title mention still routes when no prefix or item["repos"] matches.
        picked = worker.select_route(cfg, {"title": "Fix amplifier-client-web scroll", "repos": []})
        self.assertEqual(picked.name if picked else None, "web")
        # Duplicate basenames across owners fail closed on a bare repo name; exact bare-name route beats qualified basename.
        dup_cfg = worker.WorkerConfig(
            project="demo", actor="worker", runtime_bin="rt", runtime_home=None,
            worktree_root=self.workspace, forbidden_repos=worker.ALWAYS_FORBIDDEN, default_route="b",
            routes=(
                worker.Route(name="a", repo_path=self.repo, match_repo="org-a/project"),
                worker.Route(name="b", repo_path=self.repo, match_repo="org-b/project"),
            ),
        )
        self.assertIsNone(worker.select_route(dup_cfg, {"title": "Ambiguous", "repos": ["project"]}))
        bare_cfg = worker.WorkerConfig(
            project="demo", actor="worker", runtime_bin="rt", runtime_home=None,
            worktree_root=self.workspace, forbidden_repos=worker.ALWAYS_FORBIDDEN, default_route="a",
            routes=(
                worker.Route(name="a", repo_path=self.repo, match_repo="org-a/project"),
                worker.Route(name="exact-bare", repo_path=self.repo, match_repo="project"),
            ),
        )
        picked = worker.select_route(bare_cfg, {"title": "Exact bare", "repos": ["project"]})
        self.assertEqual(picked.name if picked else None, "exact-bare")
        # Exact owner-qualified match beats bare route regardless of route ordering.
        for routes in (
            (worker.Route(name="bare", repo_path=self.repo, match_repo="project"),
             worker.Route(name="qual", repo_path=self.repo, match_repo="org-b/project")),
            (worker.Route(name="qual", repo_path=self.repo, match_repo="org-b/project"),
             worker.Route(name="bare", repo_path=self.repo, match_repo="project")),
        ):
            order_cfg = worker.WorkerConfig(
                project="demo", actor="worker", runtime_bin="rt", runtime_home=None,
                worktree_root=self.workspace, forbidden_repos=worker.ALWAYS_FORBIDDEN, default_route="",
                routes=routes,
            )
            picked = worker.select_route(order_cfg, {"title": "Qualified item", "repos": ["org-b/project"]})
            self.assertEqual(picked.name if picked else None, "qual")
            # Unrelated owner falls back to unique bare route rather than matching org-b/project.
            picked_other = worker.select_route(order_cfg, {"title": "Other org", "repos": ["other/project"]})
            self.assertEqual(picked_other.name if picked_other else None, "bare")
        # Structured `Repo:` metadata in description routes [Patrol] items without manual title edits,
        # and URL-form repos normalize cleanly; late prose `Repo:` lines do not hijack routing.
        patrol_cfg = worker.WorkerConfig(
            project="demo", actor="worker", runtime_bin="rt", runtime_home=None,
            worktree_root=self.workspace, forbidden_repos=worker.ALWAYS_FORBIDDEN, default_route="unified",
            routes=(
                worker.Route(name="unified", repo_path=self.repo, match_repo="microsoft/amplifier-unified", match_prefixes=("[Perf]", "[Security]")),
                worker.Route(name="web", repo_path=self.repo, match_repo="microsoft/amplifier-client-web", match_prefixes=("[Web UI]",)),
                worker.Route(name="packs", repo_path=self.repo, match_repo="org/assistant-packs", match_prefixes=("[Packs]",)),
            ),
        )
        picked_patrol = worker.select_route(
            patrol_cfg,
            {"title": "[Patrol][Security] Tighten lock permissions", "repos": [], "description": "Repo: org/assistant-packs\nSeverity: medium"},
        )
        self.assertEqual(picked_patrol.name if picked_patrol else None, "packs")
        picked_url = worker.select_route(
            patrol_cfg,
            {"title": "[Patrol][Craft] [Perf] Fix scroll", "repos": [], "description": "Severity: high | Repo: https://github.com/microsoft/amplifier-client-web.git"},
        )
        self.assertEqual(picked_url.name if picked_url else None, "web")
        picked_late = worker.select_route(
            patrol_cfg,
            {"title": "General unified issue", "repos": [], "description": "Summary line\n\nRepo: org/assistant-packs"},
        )
        self.assertEqual(picked_late.name if picked_late else None, "unified")
        # Authoritative item["repos"] beats conflicting description Repo: header regardless of route order.
        picked_auth = worker.select_route(
            patrol_cfg,
            {"title": "[Patrol][Security] Check", "repos": ["org/assistant-packs"], "description": "Repo: microsoft/amplifier-unified\nSeverity: high"},
        )
        self.assertEqual(picked_auth.name if picked_auth else None, "packs")
        # Conflicting Repo: lines (multi-line OR same-line pipe-delimited) fail closed; repeated identical Repo: matches cleanly.
        for bad_desc in (
            "Repo: org/assistant-packs\nRepo: microsoft/amplifier-unified",
            "Repo: org/assistant-packs | Repo: org/project-personal",
            "Repo: org/project-personal | Repo: org/assistant-packs",
        ):
            self.assertIsNone(worker.select_route(patrol_cfg, {"title": "[Patrol][Security] Conflicting", "repos": [], "description": bad_desc}))
        picked_dup = worker.select_route(
            patrol_cfg,
            {"title": "[Patrol][Security] Identical", "repos": [], "description": "Repo: org/assistant-packs | Repo: org/assistant-packs"},
        )
        self.assertEqual(picked_dup.name if picked_dup else None, "packs")
        # Unmatched explicit Repo: header (or unmatched private tracker repo) fails closed instead of falling through to default_route.
        self.assertIsNone(
            worker.select_route(
                patrol_cfg,
                {"title": "[Patrol][Craft] Unmatched (org/project-personal)", "repos": [], "description": "Repo: org/project-personal\nSeverity: high"},
            )
        )
        self.assertIsNone(
            worker.select_route(
                patrol_cfg,
                {"title": "Private tracker item", "repos": ["org/project-personal"], "description": ""},
            )
        )
        # Private metadata blocks public prefix routing, mixed public+private tracker repos, and indented headers.
        self.assertIsNone(
            worker.select_route(
                patrol_cfg,
                {"title": "[Security] Private leak check", "repos": [], "description": "\n  Repo: org/project-personal\nSeverity: high"},
            )
        )
        self.assertIsNone(
            worker.select_route(
                patrol_cfg,
                {"title": "Mixed visibility", "repos": ["org/assistant-packs", "org/project-personal"], "description": ""},
            )
        )

    def test_review_retry_and_auto_pr_config_validation(self) -> None:
        cfg = load_worker_config(self.config(
            max_review_retries=3, gh_bin=str(self.gh),
            route=self.reviewer(APPROVE_ALL) + "\nauto_pr = true\nauto_pr_draft = true",
        ))
        self.assertEqual((cfg.max_review_retries, cfg.routes[0].max_review_retries), (3, 3))
        self.assertEqual((cfg.routes[0].auto_pr, cfg.routes[0].auto_pr_draft), (True, True))
        # Values 4..10 remain accepted for backwards compatibility (with a warning above recommended 3).
        with self.assertLogs("agent_pack.worker", level="WARNING") as logs:
            cfg_high = load_worker_config(self.config(max_review_retries=10, route=self.reviewer(APPROVE_ALL)))
        self.assertEqual(cfg_high.routes[0].max_review_retries, 10)
        self.assertTrue(any("recommended <= 3" in msg for msg in logs.output))
        self.assertEqual(load_worker_config(self.config(max_review_retries=2)).routes[0].max_review_retries, 0)
        self.assertEqual(
            load_worker_config(self.config(max_review_retries=2, route=self.reviewer(APPROVE_ALL) + "\nmax_review_retries = 0")).routes[0].max_review_retries,
            0,
        )
        bad = (
            {"max_review_retries": -1}, {"max_review_retries": 11}, {"max_review_retries": True}, {"max_review_retries": "2"},
            {"route": "max_review_retries = 1"},
            {"route": self.reviewer(APPROVE_ALL) + "\nmax_review_retries = 11"},
            {"route": 'auto_pr = "yes"'}, {"route": "auto_pr = true"}, {"route": "auto_pr_draft = true"},
            {"route": self.reviewer(APPROVE_ALL) + "\nauto_pr_draft = true"},
            {"route": 'mode = "read_only"\nauto_pr = true\n' + self.reviewer(APPROVE_ALL)},
        )
        for overrides in bad:
            with self.subTest(overrides), self.assertRaises(WorkerConfigError):
                load_worker_config(self.config(**overrides))

    def test_review_retry_succeeds_on_pass_two_and_records_telemetry(self) -> None:
        self.queue({"title": "Fix edge case", "acceptance": "Handles null input"})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt", "reply": "Initial uncommitted fix."},
            {"shell": "echo v2 > fix.txt && git add fix.txt && git commit -qm 'fix p1'", "reply": "Fixed P1."},
        ])
        calls_file = self.root / "review_calls.json"
        reviewer_body = f"""
import json, os
from pathlib import Path
head = os.environ["REVIEW_HEAD_SHA"]
path = Path({str(calls_file)!r})
calls = json.loads(path.read_text()) if path.exists() else []
calls.append(head)
path.write_text(json.dumps(calls))
if len(calls) == 1:
    print(json.dumps({{
        "summary": "One P1 defect found.",
        "reviews": [
            {{"reviewer": "rev-a ghp_secret1234567890", "family": "fam-a", "head_sha": head,
              "verdict": "request_changes", "p1_findings": ["fix.txt:1 handle None"]}},
            {{"reviewer": "rev-b", "family": "fam-b", "head_sha": head, "verdict": "approve"}},
        ],
    }}))
else:
    print(json.dumps({{"reviews": [
        {{"reviewer": "rev-a", "family": "fam-a", "head_sha": head, "verdict": "approve"}},
        {{"reviewer": "rev-b", "family": "fam-b", "head_sha": head, "verdict": "approve"}},
    ]}}))
"""
        route = "resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reviewer_body)
        record = self.run_once(route=route)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("resolved", True, "resolved"))
        self.assertEqual(record["review_retries"], 1)
        self.assertEqual(len(record["review_rounds"]), 2)
        self.assertEqual([r["passed"] for r in record["review_rounds"]], [False, True])
        self.assertEqual(record["review_rounds"][0]["round"], 1)
        self.assertEqual(record["review_rounds"][1]["head_sha"], record["head_sha"])
        seen1 = json.loads((self.home / "seen-1.json").read_text())
        self.assertIn("fix.txt:1 handle None", seen1["prompt"])
        self.assertNotIn("ghp_secret1234567890", seen1["prompt"])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "v2")
        feed_record = json.loads(self.feed.read_text().splitlines()[-1])
        self.assertEqual(len(feed_record["review_rounds"]), 2)
        self.assert_clean()

    def test_review_retry_exhausts_stops_on_no_new_commit_and_skips_non_rejection(self) -> None:
        reject_body = REVIEWS % '[("rev-a", "fam-a", head, "request_changes"), ("rev-b", "fam-b", head, "approve")]'
        origin = self.add_bare_origin()
        # 1. Exhausting retries parks as REVIEW_FAILED without opening PR.
        self.queue({})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {"shell": "echo v2 > fix.txt && git add fix.txt && git commit -qm v2", "reply": "v2"},
            {"shell": "echo v3 > fix.txt && git add fix.txt && git commit -qm v3", "reply": "v3"},
        ])
        route = "resolve_on_complete = true\nmax_review_retries = 2\nauto_pr = true\n" + self.reviewer(reject_body)
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["review_retries"], len(record["review_rounds"])), ("needs_review", 2, 3))
        self.assertNotIn("pr_url", record)
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"]])
        # 2. Retry producing no new commit stops immediately.
        self.queue({})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {"reply": "Nothing else to change."},
        ])
        record = self.run_once(route="resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reject_body))
        self.assertEqual(record["review_retries"], 1)
        self.assertIn("produced no new commit", record["reason"])
        # 3. Retry reverting all changes retains previous revision.
        self.queue({})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {"shell": "git rm -q fix.txt && git commit -qm revert", "reply": "Reverted."},
        ])
        record = self.run_once(route="resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reject_body))
        self.assertIn("reverted all changes", record["reason"])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:fix.txt"), "v1")
        # 4. Non-rejection failure (reviewer crash) does not burn retries; BLOCKED on retry parks as blocked.
        self.queue({})
        self.behave(shell="echo v1 > fix.txt && git add fix.txt && git commit -qm v1", reply="v1")
        record = self.run_once(route="resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer("raise SystemExit(2)"))
        self.assertEqual(record["review_retries"], 0)
        self.queue({})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {"reply": "BLOCKED: need design call"},
        ])
        record = self.run_once(route="resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reject_body))
        self.assertEqual((record["outcome"], record["item_state"]), ("blocked", "blocked"))
        self.assert_clean()

    def test_auto_pr_creates_verified_pr_with_agent_attribution_and_overrides_ambient_env(self) -> None:
        origin = self.add_bare_origin()
        self.queue({"title": "[Fix] Add validation"})
        self.behave(
            shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok",
            reply="Internal agent prose that must not leak to public PR.",
        )
        self.gh_state(create_output="https://github.com/example/project/pull/101\n")
        route = "resolve_on_complete = true\nauto_pr = true\nauto_pr_draft = true\n" + self.reviewer(APPROVE_ALL)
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
        create_args = raw_calls[5]["args"]
        self.assertIn("--draft", create_args)
        self.assertIn("--title=[Fix] Add validation", create_args)
        body_arg = next(a for a in create_args if a.startswith("--body="))
        self.assertIn("[Agent \u00b7 AI]", body_arg)
        self.assertIn(record["head_sha"], body_arg)
        self.assertNotIn("Internal agent prose", body_arg)
        self.assertIn("https://github.com/example/project/pull/101", self.tracker_state()[0][0]["resolution"])
        # Non-resolving auto_pr route still opens PR and records pr_url in block_reason.
        self.queue({"title": "Improve logging"})
        self.behave(shell="echo log > log.txt && git add log.txt && git commit -qm log", reply="Improved logs.")
        self.gh_state(create_output="https://github.com/example/project/pull/102\n")
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route="auto_pr = true\n" + self.reviewer(APPROVE_ALL))
        self.assertEqual((record["outcome"], record["item_state"], record["pr_url"]),
                         ("needs_review", "blocked", "https://github.com/example/project/pull/102"))
        self.assertNotIn("--draft", self.gh_calls()[5])
        self.assertIn("https://github.com/example/project/pull/102", self.tracker_state()[0][0]["block_reason"])
        self.assert_clean()

    def test_auto_pr_reuses_matching_pr_closes_attributed_mismatch_and_reconciles_create(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        # 1. Exact matching OPEN PR (real gh headRepository + headRepositoryOwner shape) is reused idempotently.
        self.queue({"title": "Existing PR item"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Updated.")
        self.gh_state(existing=[{
            "url": "https://github.com/example/project/pull/77", "state": "OPEN",
            "headRefName": "$BRANCH", "headRefOid": "$ORIGIN_HEAD", "baseRefName": "main", "headRepository": "$REPO",
        }])
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["pr_url"]), ("resolved", "https://github.com/example/project/pull/77"))
        self.assertEqual(
            [c[:2] for c in self.gh_calls()],
            [["repo", "view"], ["repo", "view"], ["repo", "view"], ["pr", "list"], ["repo", "view"], ["pr", "view"]],
        )
        # 2. Direct unit verification of _pr_matches against all mismatch variants.
        valid = {
            "url": "https://github.com/example/project/pull/88", "state": "OPEN",
            "headRefName": "worker/demo-1", "headRefOid": "a" * 40, "baseRefName": "main",
            "headRepository": {"id": "R_1", "name": "project"}, "headRepositoryOwner": {"login": "example"},
        }
        self.assertEqual(worker._pr_matches(valid, "github.com/example/project", "worker/demo-1", "a" * 40, "main"), valid["url"])
        for bad in (
            {"headRepositoryOwner": {"login": "forker"}}, {"headRefOid": "0" * 40}, {"baseRefName": "develop"},
            {"url": "https://ghe.other.example/example/project/pull/88"}, {"url": "https://github.com/other/project/pull/88"},
            {"url": "https://github.com/example/project/pull/88?x=1"}, {"state": "CLOSED"}, {"state": "MERGED"},
        ):
            self.assertIsNone(worker._pr_matches({**valid, **bad}, "github.com/example/project", "worker/demo-1", "a" * 40, "main"))
        # 3. Post-create confirmed headRefOid mismatch on attributed PR auto-closes it; unattributed PR is never closed.
        for label, ov, expect_closed in (
            ("attributed head mismatch", {"headRefOid": "0" * 40}, ["https://github.com/example/project/pull/89"]),
            ("missing headRefOid indeterminate", {"headRefOid": "$DELETE"}, []),
            ("unattributed body", {"headRefOid": "0" * 40, "body": "manual PR"}, []),
        ):
            with self.subTest(label):
                self.queue({"title": f"Post-create {label}"})
                self.behave(shell="echo ok2 > ok2.txt && git add ok2.txt && git commit -qm ok2", reply="Done.")
                self.gh_state(create_output="https://github.com/example/project/pull/89\n", view_override=ov)
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertNotIn("pr_url", record)
                gh_state = json.loads((self.root / "gh_state.json").read_text())
                self.assertEqual(gh_state.get("closed_urls", []), expect_closed)
        # 4. Ambiguous gh pr create & post-creation view failures reconcile boundedly (and only auto-close confirmed mismatches).
        for label, gh_kw, expected_outcome, expected_closed in (
            ("create fails after persisting", {"fail_create": "timeout", "persist_on_fail_create": True,
                                               "created_url": "https://github.com/example/project/pull/91"}, "resolved", []),
            ("create omits URL", {"create_output": "", "created_url": "https://github.com/example/project/pull/92"}, "resolved", []),
            ("transient view failure recovers", {"create_output": "https://github.com/example/project/pull/93\n",
                                                 "fail_view_seq": ["HTTP 502", ""]}, "resolved", []),
            ("transient missing headRefOid recovers", {"create_output": "https://github.com/example/project/pull/931\n",
                                                       "view_override_seq": [{"headRefOid": "$DELETE"}, {}]}, "resolved", []),
            ("persistent view failure + matching list preserves PR",
             {"create_output": "https://github.com/example/project/pull/94\n", "fail_view": "HTTP 502"}, "pr_failed", []),
            ("persistent view failure + confirmed head mismatch closes PR",
             {"create_output": "https://github.com/example/project/pull/95\n", "fail_view": "HTTP 502",
              "list_created_override": {"headRefOid": "0" * 40}},
             "pr_failed", ["https://github.com/example/project/pull/95"]),
        ):
            with self.subTest(label):
                self.queue({"title": f"Reconcile {label}"})
                self.behave(shell="echo r > r.txt && git add r.txt && git commit -qm r", reply="Done.")
                self.gh_state(**gh_kw)
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual(record["outcome"], expected_outcome)
                gh_state = json.loads((self.root / "gh_state.json").read_text())
                self.assertEqual(gh_state.get("closed_urls", []), expected_closed)
                if expected_outcome == "pr_failed" and not expected_closed:
                    self.assertIn("manual reconciliation required", record["pr_error"])
                    self.assertIn("pull/94", record["pr_error"])
        # 5. Missing/malformed remote feature-ref output post-create is indeterminate and NEVER closes the PR.
        real_run = worker._run_interruptible
        created_seen = False
        def omit_branch_on_post_create_ls_remote(argv, **kwargs):
            nonlocal created_seen
            res = real_run(argv, **kwargs)
            if len(argv) >= 3 and argv[1:3] == ["pr", "create"]:
                created_seen = True
            elif created_seen and argv[0] == "git" and "ls-remote" in argv:
                lines = [ln for ln in res[1].splitlines() if "\trefs/heads/main" in ln]
                return (0, "\n".join(lines) + "\n", "")
            return res
        self.queue({"title": "Missing feature ref post-create"})
        self.behave(shell="echo m > m.txt && git add m.txt && git commit -qm m", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/951\n")
        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=omit_branch_on_post_create_ls_remote):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertIn("manual reconciliation required", record["pr_error"])
        self.assertEqual(json.loads((self.root / "gh_state.json").read_text()).get("closed_urls", []), [])
        # 6. Confirmed feature-branch advance or merge-base change post-create closes attributed PR
        #    even if base ref is simultaneously missing OR gh pr view persistently omits headRefOid.
        for label, view_ov, fake_ls_mode, url_num in (
            ("confirmed head advance with missing base", {}, "advance_drop_base", 952),
            ("missing headRefOid + confirmed head advance", {"headRefOid": "$DELETE"}, "advance_head", 953),
            ("missing headRefOid + confirmed merge-base change", {"headRefOid": "$DELETE"}, "advance_base", 954),
            ("missing feature ref + confirmed merge-base change", {}, "advance_base_drop_branch", 955),
        ):
            with self.subTest(label):
                created_seen = False
                def mutate_live_refs(argv, **kwargs):
                    nonlocal created_seen
                    res = real_run(argv, **kwargs)
                    if len(argv) >= 3 and argv[1:3] == ["pr", "create"]:
                        created_seen = True
                        if fake_ls_mode in ("advance_base", "advance_base_drop_branch"):
                            pushed = git(origin, "rev-parse", f"refs/heads/{record_branch[0]}")
                            git(origin, "update-ref", "refs/heads/main", git(origin, "rev-parse", f"{pushed}^"))
                    elif argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                        ref_arg = next(a for a in argv if ":refs/heads/" in a)
                        record_branch[0] = ref_arg.split(":refs/heads/", 1)[1]
                    elif created_seen and argv[0] == "git" and "ls-remote" in argv:
                        branch_ref = next(a for a in argv if a.startswith("refs/heads/worker/"))
                        if fake_ls_mode == "advance_drop_base":
                            return (0, f"{'f' * 40}\t{branch_ref}\n", "")
                        if fake_ls_mode == "advance_head":
                            main_sha = git(origin, "rev-parse", "refs/heads/main")
                            return (0, f"{main_sha}\trefs/heads/main\n{'f' * 40}\t{branch_ref}\n", "")
                        if fake_ls_mode == "advance_base_drop_branch":
                            main_sha = git(origin, "rev-parse", "refs/heads/main")
                            return (0, f"{main_sha}\trefs/heads/main\n", "")
                    return res
                record_branch = [""]
                self.queue({"title": label})
                self.behave(shell="echo s1 > s1.txt && git add s1.txt && git commit -qm s1 && echo s2 > s2.txt && git add s2.txt && git commit -qm s2", reply="Done.")
                pr_url = f"https://github.com/example/project/pull/{url_num}"
                self.gh_state(create_output=pr_url + "\n", view_override=view_ov, list_created_override=view_ov)
                with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=mutate_live_refs):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertEqual(json.loads((self.root / "gh_state.json").read_text()).get("closed_urls", []), [pr_url])
        # 7. Changing remote HEAD (default branch) after PR create while refs/heads/main is intact does NOT close the valid PR.
        git(origin, "update-ref", "refs/heads/release-next", self.head)
        flipped_head = False
        def flip_default_head_after_create(argv, **kwargs):
            nonlocal flipped_head
            res = real_run(argv, **kwargs)
            if not flipped_head and len(argv) >= 3 and argv[1:3] == ["pr", "create"]:
                flipped_head = True
                git(origin, "symbolic-ref", "HEAD", "refs/heads/release-next")
            return res
        self.queue({"title": "Default branch changes post-create"})
        self.behave(shell="echo ok3 > ok3.txt && git add ok3.txt && git commit -qm ok3", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/96\n")
        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=flip_default_head_after_create):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(origin, "symbolic-ref", "HEAD", "refs/heads/main")
        self.assertEqual((record["outcome"], record["pr_url"]), ("resolved", "https://github.com/example/project/pull/96"))
        self.assertEqual(json.loads((self.root / "gh_state.json").read_text()).get("closed_urls", []), [])
        # 8. Advancing remote base onto an intermediate feature commit during the post-create fetch
        #    (while keeping the initially advertised commit reachable) is caught and closes only the attributed PR.
        other = self.root / "race-fetch-clone"
        subprocess.run(["git", "clone", "--quiet", str(origin), str(other)], check=True)
        (other / "up1.txt").write_text("up1\n")
        git(other, "add", "up1.txt")
        git(other, "commit", "--quiet", "-m", "up1")
        up1_sha = git(other, "rev-parse", "HEAD")
        post_create = [False]
        raced_fetch = [False]
        pushed_br = [""]
        def advance_base_during_post_create_fetch(argv, **kwargs):
            if argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                ref_arg = next(a for a in argv if ":refs/heads/" in a)
                pushed_br[0] = ref_arg.split(":refs/heads/", 1)[1]
                return real_run(argv, **kwargs)
            if len(argv) >= 3 and argv[1:3] == ["pr", "create"]:
                res = real_run(argv, **kwargs)
                post_create[0] = True
                git(other, "push", "--quiet", "origin", "main")  # remote main -> up1_sha (not in self.repo yet)
                return res
            if post_create[0] and not raced_fetch[0] and argv[0] == "git" and "fetch" in argv:
                raced_fetch[0] = True
                # Advance remote main to a merge commit incorporating both up1_sha and pushed_br^ before fetch runs.
                pushed = git(origin, "rev-parse", f"refs/heads/{pushed_br[0]}")
                parent = git(origin, "rev-parse", f"{pushed}^")
                merge_sha = git(origin, "commit-tree", f"{parent}^{{tree}}", "-p", up1_sha, "-p", parent, "-m", "merge parent")
                git(origin, "update-ref", "refs/heads/main", merge_sha)
            return real_run(argv, **kwargs)
        self.queue({"title": "Base advances during post-create fetch"})
        self.behave(shell="echo a > a.txt && git add a.txt && git commit -qm c1 && echo b > b.txt && git add b.txt && git commit -qm c2", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/97\n")
        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=advance_base_during_post_create_fetch):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(origin, "update-ref", "refs/heads/main", self.head)
        self.assertTrue(raced_fetch[0])
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertEqual(
            json.loads((self.root / "gh_state.json").read_text()).get("closed_urls", []),
            ["https://github.com/example/project/pull/97"],
        )
        self.assert_clean()

    def test_auto_pr_push_target_canonical_repo_and_visibility_guards(self) -> None:
        self.assertEqual(worker._github_repo_slug("https://github.com/org/repo.git"), "github.com/org/repo")
        self.assertEqual(worker._github_repo_slug("git@github.com:org/repo.git"), "github.com/org/repo")
        self.assertEqual(worker._github_repo_slug("ssh://git@github.com/org/repo"), "github.com/org/repo")
        for bad_url in (
            "http://github.com/org/repo.git", "https://tok@github.com/org/repo.git",
            "https://github.com/org/repo?x=1", "/local/path/repo.git", "https://github.com/only-one",
        ):
            self.assertIsNone(worker._github_repo_slug(bad_url), bad_url)
        origin = self.add_bare_origin()
        cfg = load_worker_config(self.config(gh_bin=str(self.gh)))
        # Embedded credentials, plaintext http, non-GitHub path, forbidden pushurl, multiple push URLs, insteadOf rewrites.
        for bad_remote, regex in (
            ("https://user:pass@github.com/example/project.git", "embed credentials"),
            ("http://github.com/example/project.git", "unambiguous GitHub"),
            ("/tmp/local-non-github.git", "unambiguous GitHub"),
            ("https://github.com/microsoft/amplifier-core.git", "forbidden repository"),
        ):
            git(self.repo, "remote", "set-url", "origin", bad_remote)
            with self.subTest(bad_remote), self.assertRaisesRegex(worker._InvalidPushTarget, regex):
                worker._resolve_push_target(cfg, cfg.routes[0])
        git(self.repo, "remote", "set-url", "origin", "https://github.com/example/project.git")
        git(self.repo, "remote", "set-url", "--add", "--push", "origin", "https://github.com/example/mirror.git")
        with self.assertRaisesRegex(worker._InvalidPushTarget, "different repositories"):
            worker._resolve_push_target(cfg, cfg.routes[0])
        git(self.repo, "remote", "set-url", "--add", "--push", "origin", "https://github.com/example/project.git")
        with self.assertRaisesRegex(worker._InvalidPushTarget, "multiple push URLs"):
            worker._resolve_push_target(cfg, cfg.routes[0])
        git(self.repo, "config", "--unset-all", "remote.origin.pushurl")
        git(self.repo, "remote", "set-url", "origin", str(origin))
        git(self.repo, "config", "url.https://evil.example/.pushInsteadOf", str(origin)[:8])
        with self.assertRaisesRegex(worker._InvalidPushTarget, "URL rewriting"):
            worker._resolve_push_target(cfg, cfg.routes[0])
        git(self.repo, "config", "--unset", "url.https://evil.example/.pushInsteadOf")

        # Preflight canonical redirect to forbidden repo, mid-scan visibility flip, and post-push transfer to forbidden repo.
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        self.queue({"title": "Canonical redirect"})
        self.gh_state(repo_view={"nameWithOwner": "microsoft/amplifier-core", "url": "https://github.com/microsoft/amplifier-core"})
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["prompted"]), ("refused", False))
        for label, seq, slug, expected in (
            ("visibility flip during scan", [{"isPrivate": True}, {"isPrivate": True}, {"isPrivate": False}],
             "github.com/example/ops-personal", "visibility changed before push"),
            ("transfer to forbidden post-push", [{}, {}, {}, {"nameWithOwner": "microsoft/amplifier-core",
                                                              "url": "https://github.com/microsoft/amplifier-core"}],
             "github.com/example/project", "canonical GitHub repository"),
        ):
            with self.subTest(label):
                self.queue({"title": label})
                self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
                self.gh_state(repo_view_seq=seq)
                with self.patch_origin_slug(origin, slug):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertIn(expected, record["pr_error"])
        self.assert_clean()

    def test_auto_pr_publication_boundaries_encodings_lfs_and_secrets(self) -> None:
        def commit_branch(name: str, files: dict[str, bytes], msg: str = "change") -> str:
            git(self.repo, "checkout", "--quiet", "-B", name, self.head)
            for rel, raw in files.items():
                target = self.repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                git(self.repo, "add", rel)
            git(self.repo, "commit", "--quiet", "-m", msg)
            sha = git(self.repo, "rev-parse", "HEAD")
            git(self.repo, "checkout", "--quiet", "main")
            return sha

        def check(branch: str, head: str, *, gh_repo: str = "github.com/example/public-repo", is_private: bool = False,
                  item_id: str = "demo-1", pr_title: str = "Clean", pr_body: str = "Clean"):
            worker._check_publication_boundaries(
                str(self.repo), gh_repo, is_private=is_private, base=self.head, head=head,
                item_id=item_id, branch_prefix="worker/", branch=branch, pr_title=pr_title, pr_body=pr_body,
            )

        clean_sha = commit_branch("worker/clean", {"ok.txt": b"clean\n"})
        check("worker/clean", clean_sha)
        # Multi-encoding secrets (UTF-8, non-BOM UTF-16LE/BE, UTF-32LE/BE, intermediate commit, commit header) blocked everywhere.
        for label, raw in (
            ("utf8", b"token=ghp_1234567890abcdef1234\n"),
            ("utf16le", "token=ghp_1234567890abcdef1234".encode("utf-16-le")),
            ("utf16be", "token=ghp_1234567890abcdef1234".encode("utf-16-be")),
            ("utf32le", "token=ghp_1234567890abcdef1234".encode("utf-32-le")),
            ("utf32be", "token=ghp_1234567890abcdef1234".encode("utf-32-be")),
        ):
            sha = commit_branch(f"worker/sec-{label}", {"s.txt": raw})
            for is_priv, slug in ((False, "github.com/example/public-repo"), (True, "github.com/example/ops-personal")):
                with self.subTest((label, is_priv)), self.assertRaisesRegex(WorkerError, "secret material"):
                    check(f"worker/sec-{label}", sha, gh_repo=slug, is_private=is_priv)
        # Secret removed in a later commit + secret in raw commit header are both caught.
        git(self.repo, "checkout", "--quiet", "-B", "worker/interm", self.head)
        (self.repo / "s.txt").write_text("ghp_1234567890abcdef1234\n")
        git(self.repo, "add", "s.txt")
        git(self.repo, "commit", "--quiet", "-m", "step1")
        (self.repo / "s.txt").unlink()
        (self.repo / "ok.txt").write_text("clean\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "--quiet", "-m", "step2")
        interm_sha = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "--quiet", "main")
        with self.assertRaisesRegex(WorkerError, "secret material"):
            check("worker/interm", interm_sha)
        hdr_sha = commit_branch("worker/hdr-sec", {"ok.txt": b"clean\n"}, msg="uses Bearer abcdefghij1234567890")
        with self.assertRaisesRegex(WorkerError, "secret material"):
            check("worker/hdr-sec", hdr_sha)

        # Git LFS pointers (canonical, legacy hawser, git-media) blocked on both public & private repos.
        for label, ptr in (
            ("lfs-spec", b"version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 123\n"),
            ("hawser", b"version https://hawser.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 123\n"),
            ("git-media", b"version https://git-media.io/v/2\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 123\n"),
        ):
            sha = commit_branch(f"worker/lfs-{label}", {"asset.bin": ptr})
            with self.subTest(label), self.assertRaisesRegex(WorkerError, "Git LFS pointer"):
                check(f"worker/lfs-{label}", sha)

        # Private -personal references (metadata, commit msg, path, UTF-8/UTF-16/UTF-32) + opaque/compressed blobs blocked on public repos.
        with self.assertRaisesRegex(WorkerError, "private \\(-personal\\)"):
            check("worker/clean", clean_sha, pr_title="Sync acme/ops-personal")
        for label, files, msg in (
            ("commit msg", {"a.txt": b"ok\n"}, "from acme/ops-personal"),
            ("path", {"ops-personal/note.txt": b"ok\n"}, "add file"),
            ("utf8 blob", {"note.txt": b"see org/ops-personal\n"}, "add note"),
            ("utf16le blob", {"note.txt": "org/ops-personal".encode("utf-16-le")}, "add u16"),
            ("utf32be blob", {"note.txt": "org/ops-personal".encode("utf-32-be")}, "add u32"),
        ):
            sha = commit_branch(f"worker/leak-{label.replace(' ', '-')}", files, msg=msg)
            with self.subTest(label), self.assertRaisesRegex(WorkerError, "private \\(-personal\\)"):
                check(f"worker/leak-{label.replace(' ', '-')}", sha)
            check(f"worker/leak-{label.replace(' ', '-')}", sha, gh_repo="github.com/example/ops-personal", is_private=True)
        zip_path = self.root / "sample.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("a.txt", "org/ops-personal")
        for label, raw in (("gzip", gzip.compress(b"org/ops-personal")), ("zip", zip_path.read_bytes()),
                           ("opaque", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")):
            sha = commit_branch(f"worker/bin-{label}", {f"blob.{label}": raw})
            with self.subTest(label), self.assertRaisesRegex(WorkerError, "opaque or unsupported-encoding"):
                check(f"worker/bin-{label}", sha)
        # NUL & oversized reviewer metadata rejected before PR create.
        cfg = load_worker_config(self.config(gh_bin=str(self.gh)))
        with self.assertRaisesRegex(WorkerError, "embedded NUL"):
            worker._build_pr_metadata(cfg, {"id": "demo-1", "title": "bad\0title"}, "b", "main", "github.com/a/b", "u", "a" * 40, {}, "m")
        with self.assertRaisesRegex(WorkerError, "oversized reviewer"):
            worker._build_pr_metadata(cfg, {"id": "demo-1", "title": "ok"}, "b", "main", "github.com/a/b", "u", "a" * 40, {"approvals": ["x" * 201]}, "m")
        # End-to-end integration: committed secret, private ref on public repo, and public repo named *-personal
        # all block before git push / gh pr create, keep the local branch, and never leak secrets to feed or tracker.
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        secret_tok = "ghp_e2esecret1234567890abcdef"
        for label, item, shell, slug, repo_ov, expected_err in (
            ("committed secret", {"title": "Clean"}, f"echo '{secret_tok}' > sec.txt && git add sec.txt && git commit -qm s",
             "github.com/example/project", {}, "secret material"),
            ("private ref on public repo", {"title": "Sync acme/ops-personal"},
             "echo ok > ok.txt && git add ok.txt && git commit -qm ok",
             "github.com/example/public-repo", {}, "private (-personal)"),
            ("public repo ending in -personal", {"title": "Sync acme/ops-personal"},
             "echo ok > ok.txt && git add ok.txt && git commit -qm ok",
             "github.com/example/ops-personal", {"isPrivate": False}, "private (-personal)"),
            ("private branch prefix never sent in ls-remote", {"id": "ops-personal", "title": "Clean"},
             "echo ok > ok.txt && git add ok.txt && git commit -qm ok",
             "github.com/example/public-repo", {}, "private (-personal)"),
        ):
            with self.subTest(label):
                self.queue(item)
                self.behave(shell=shell, reply="Done.")
                self.gh_state(repo_view=repo_ov)
                seen_git_argvs: list[list[str]] = []
                real_run = worker._run_interruptible
                def spy_run(argv, **kwargs):
                    if argv and argv[0] == "git":
                        seen_git_argvs.append(list(argv))
                    return real_run(argv, **kwargs)
                with self.patch_origin_slug(origin, slug), mock.patch.object(worker, "_run_interruptible", side_effect=spy_run):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertIn(expected_err, record["pr_error"])
                self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"]])
                self.assertEqual(git(origin, "branch", "--format=%(refname:short)"), "main")
                self.assertTrue(git(self.repo, "rev-parse", "--verify", f"refs/heads/{record['branch']}"))
                if "branch prefix" in label:
                    self.assertFalse(any("ops-personal" in arg for argv in seen_git_argvs for arg in argv))
        persisted = self.feed.read_text() + (self.root / "tracker.json").read_text()
        self.assertNotIn(secret_tok, persisted)
        self.assert_clean()

    def test_auto_pr_modified_file_diff_secret_scan(self) -> None:
        # Commit a base file containing pre-existing synthetic test fixtures (like unit test files).
        base_fixture = (
            "def test_redaction():\n"
            "    tok = 'ghp_preexisting1234567890abcdef'\n"
            "    other = 'sk-preexisting1234567890abcdef'\n"
            "    # header marker\n"
            "    Bearer\n"
            "    separator_line\n"
            "    abcdefghij1234567890\n"
            "    return tok, other\n"
        )
        (self.repo / "tests_fixture.py").write_text(base_fixture, encoding="utf-8")
        git(self.repo, "add", "tests_fixture.py")
        git(self.repo, "commit", "--quiet", "-m", "add pre-existing fixture")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        def check(branch: str, head: str) -> None:
            worker._check_publication_boundaries(
                str(self.repo), "github.com/example/public-repo", is_private=False,
                base=base_sha, head=head, item_id="demo-1", branch_prefix="worker/",
                branch=branch, pr_title="Clean update", pr_body="Clean body",
            )

        def commit_on(branch: str, updates: dict[str, bytes], *, base: str = base_sha, msg: str = "edit") -> str:
            git(self.repo, "checkout", "--quiet", "-B", branch, base)
            for rel, raw in updates.items():
                target = self.repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                git(self.repo, "add", rel)
            git(self.repo, "commit", "--quiet", "-m", msg)
            sha = git(self.repo, "rev-parse", "HEAD")
            git(self.repo, "checkout", "--quiet", "main")
            return sha

        # 1. Modifying an existing file with clean edits (top, middle, bottom) passes despite untouched synthetic tokens.
        clean_edit = (
            "# top clean comment\n"
            + base_fixture.replace("    # header marker\n", "    # updated clean marker\n")
            + "\ndef test_more_clean():\n    assert True\n"
        )
        clean_sha = commit_on("worker/mod-clean", {"tests_fixture.py": clean_edit.encode("utf-8")})
        check("worker/mod-clean", clean_sha)

        # 2. Adding a secret in a new line, editing a line into a secret, duplicating a pre-existing secret line,
        # deleting a line that joins Bearer + token across a newline, adding a brand-new file with the same secret,
        # or writing a UTF-16LE secret into a modified file are ALL still blocked.
        cases = (
            ("added secret line", {"tests_fixture.py": (base_fixture + "new = 'ghp_addedsecret1234567890abcd'\n").encode("utf-8")}),
            ("edited line to secret", {"tests_fixture.py": base_fixture.replace("# header marker", "x = 'AIzaSyAddedSecret1234567890'").encode("utf-8")}),
            ("duplicated pre-existing secret line", {
                "tests_fixture.py": base_fixture.replace(
                    "    tok = 'ghp_preexisting1234567890abcdef'\n",
                    "    tok = 'ghp_preexisting1234567890abcdef'\n    tok = 'ghp_preexisting1234567890abcdef'\n",
                ).encode("utf-8"),
            }),
            ("deletion joining multiline bearer secret", {
                "tests_fixture.py": base_fixture.replace("    separator_line\n", "").encode("utf-8"),
            }),
            ("brand-new file with secret", {"new_file.py": base_fixture.encode("utf-8")}),
            ("modified file rewritten as utf16le", {"tests_fixture.py": base_fixture.encode("utf-16-le")}),
        )
        for label, updates in cases:
            branch = f"worker/block-{label.replace(' ', '-')}"
            sha = commit_on(branch, updates)
            with self.subTest(label), self.assertRaisesRegex(WorkerError, "secret material"):
                check(branch, sha)

        # 3. Copying an already-scanned modified blob into a brand-new file in a later commit must NOT bypass via cache.
        copy_sha = commit_on("worker/copy-after-mod", {"copied_fixture.py": clean_edit.encode("utf-8")}, base=clean_sha)
        with self.assertRaisesRegex(WorkerError, "secret material"):
            check("worker/copy-after-mod", copy_sha)

        # 4. Introducing a secret in an intermediate commit on a modified file and removing it later is still caught.
        step1_sha = commit_on(
            "worker/interm-mod",
            {"tests_fixture.py": (base_fixture + "leak = 'ghp_intermediate1234567890ab'\n").encode("utf-8")},
        )
        step2_sha = commit_on("worker/interm-mod", {"tests_fixture.py": clean_edit.encode("utf-8")}, base=step1_sha)
        with self.assertRaisesRegex(WorkerError, "secret material"):
            check("worker/interm-mod", step2_sha)

    def test_auto_pr_modified_file_diff_personal_ref_scan(self) -> None:
        # Commit a base file containing pre-existing synthetic -personal test fixtures (like unit test files).
        base_fixture = (
            "def test_private_boundary():\n"
            "    slug = 'org/project-personal'\n"
            "    alt = 'team_personal'\n"
            "    # header marker\n"
            "    return slug, alt\n"
        )
        (self.repo / "tests_private_fixture.py").write_text(base_fixture, encoding="utf-8")
        git(self.repo, "add", "tests_private_fixture.py")
        git(self.repo, "commit", "--quiet", "-m", "add pre-existing fixture")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        def check(branch: str, head: str) -> None:
            worker._check_publication_boundaries(
                str(self.repo), "github.com/example/public-repo", is_private=False,
                base=base_sha, head=head, item_id="demo-1", branch_prefix="worker/",
                branch=branch, pr_title="Clean update", pr_body="Clean body",
            )

        def commit_on(branch: str, updates: dict[str, bytes], *, base: str = base_sha, msg: str = "edit") -> str:
            git(self.repo, "checkout", "--quiet", "-B", branch, base)
            for rel, raw in updates.items():
                target = self.repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                git(self.repo, "add", rel)
            git(self.repo, "commit", "--quiet", "-m", msg)
            sha = git(self.repo, "rev-parse", "HEAD")
            git(self.repo, "checkout", "--quiet", "main")
            return sha

        # 1. Clean edits to an existing file with untouched synthetic -personal fixtures pass.
        clean_edit = (
            "# top clean comment\n"
            + base_fixture.replace("    # header marker\n", "    # updated clean marker\n")
            + "\ndef test_more_clean():\n    assert True\n"
        )
        clean_sha = commit_on("worker/personal-mod-clean", {"tests_private_fixture.py": clean_edit.encode("utf-8")})
        check("worker/personal-mod-clean", clean_sha)

        # 2. Introducing a new -personal reference in modified/new files, duplicating a line,
        # rewriting as UTF-16LE, or naming it in commit message / file path are ALL still blocked.
        cases = (
            ("added personal line", {"tests_private_fixture.py": (base_fixture + "new = 'org/other-personal'\n").encode("utf-8")}, "edit"),
            ("edited line to personal", {"tests_private_fixture.py": base_fixture.replace("# header marker", "x = 'ops_personal'").encode("utf-8")}, "edit"),
            ("duplicated pre-existing personal line", {
                "tests_private_fixture.py": base_fixture.replace(
                    "    slug = 'org/project-personal'\n",
                    "    slug = 'org/project-personal'\n    slug = 'org/project-personal'\n",
                ).encode("utf-8"),
            }, "edit"),
            ("brand-new file with personal ref", {"new_file.py": base_fixture.encode("utf-8")}, "edit"),
            ("modified file rewritten as utf16le", {"tests_private_fixture.py": base_fixture.encode("utf-16-le")}, "edit"),
            ("commit message with personal ref", {"tests_private_fixture.py": clean_edit.encode("utf-8")}, "touch org/project-personal"),
            ("file path with personal ref", {"docs/app-personal.txt": b"clean\n"}, "edit"),
        )
        for label, updates, msg in cases:
            branch = f"worker/block-pers-{label.replace(' ', '-')}"
            sha = commit_on(branch, updates, msg=msg)
            with self.subTest(label), self.assertRaisesRegex(WorkerError, r"private \(-personal\)"):
                check(branch, sha)

        # 3. Copying an already-scanned modified blob into a brand-new file in a later commit must NOT bypass via cache.
        copy_sha = commit_on("worker/personal-copy-after-mod", {"copied_fixture.py": clean_edit.encode("utf-8")}, base=clean_sha)
        with self.assertRaisesRegex(WorkerError, r"private \(-personal\)"):
            check("worker/personal-copy-after-mod", copy_sha)

        # 4. Introducing -personal in an intermediate commit and removing it later is still caught.
        step1_sha = commit_on(
            "worker/personal-interm-mod",
            {"tests_private_fixture.py": (base_fixture + "leak = 'org/temp-personal'\n").encode("utf-8")},
        )
        step2_sha = commit_on("worker/personal-interm-mod", {"tests_private_fixture.py": clean_edit.encode("utf-8")}, base=step1_sha)
        with self.assertRaisesRegex(WorkerError, r"private \(-personal\)"):
            check("worker/personal-interm-mod", step2_sha)

    def test_auto_pr_built_frontend_assets_and_opaque_blob_boundaries(self) -> None:
        def commit_branch(name: str, files: dict[str, bytes]) -> str:
            git(self.repo, "checkout", "--quiet", "-B", name, self.head)
            for rel, raw in files.items():
                target = self.repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
                git(self.repo, "add", rel)
            git(self.repo, "commit", "--quiet", "-m", f"add {name}")
            sha = git(self.repo, "rev-parse", "HEAD")
            git(self.repo, "checkout", "--quiet", "main")
            return sha

        def check(branch: str, head: str) -> None:
            worker._check_publication_boundaries(
                str(self.repo), "github.com/example/public-repo", is_private=False,
                base=self.head, head=head, item_id="demo-1", branch_prefix="worker/",
                branch=branch, pr_title="Update web bundle", pr_body="Clean body",
            )

        # Large valid UTF-8 minified JS bundle with sparse C0/C1 control chars (matching Vite/esbuild app-*.js).
        minified_js = (
            "var t='a'.repeat(10);const sep=\"\x01\";"
            + ("function f(x){return x+1;}" * 4000)
            + 'const entities="\u0200aglq\t\x15\x18\x0f\x12\x7f\x84\x8b\x90\x9d";\n'
        ).encode("utf-8")
        # Valid UTF-8 built frontend text assets across supported extensions pass.
        assets = {
            "static/assets/app-BrGFvYB3.js": minified_js,
            "static/assets/worker.mjs": minified_js,
            "static/assets/chunk.cjs": minified_js,
            "static/assets/app.css": (".a{color:#fff}" * 40 + '/*\x01*/\n').encode("utf-8"),
            "static/assets/app.js.map": ('{"version":3,"sources":["a.js"],"mappings":"' + ("AAAA;" * 60) + '"\x01}\n').encode("utf-8"),
            "static/assets/manifest.json": ('{"name":"app","data":"' + ("x" * 250) + '\x01"}\n').encode("utf-8"),
            "static/assets/icon.svg": ('<svg xmlns="http://www.w3.org/2000/svg"><!-- ' + ("a" * 250) + '\x01 --></svg>\n').encode("utf-8"),
        }
        sha_ok = commit_branch("worker/frontend-ok", assets)
        check("worker/frontend-ok", sha_ok)

        # Secrets and -personal leaks inside minified JS bundles are still blocked.
        sha_sec = commit_branch("worker/frontend-sec", {"static/assets/app-sec.js": minified_js + b"const k='ghp_1234567890abcdef1234';\n"})
        with self.assertRaisesRegex(WorkerError, "secret material"):
            check("worker/frontend-sec", sha_sec)
        sha_priv = commit_branch("worker/frontend-priv", {"static/assets/app-priv.js": minified_js + b"const r='org/ops-personal';\n"})
        with self.assertRaisesRegex(WorkerError, "private \\(-personal\\)"):
            check("worker/frontend-priv", sha_priv)

        # Genuine binary / NUL / invalid UTF-8 / compressed / high-density control-char blobs renamed .js are blocked.
        opaque_cases = (
            ("nul byte in js", {"static/assets/bad.js": minified_js + b"\x00"}),
            ("invalid utf8 in js", {"static/assets/bad.js": b"const x = 1;\xff\xfe\x80\x81"}),
            ("gzip renamed js", {"static/assets/bad.js": gzip.compress(b"org/ops-personal")}),
            ("png renamed js", {"static/assets/bad.js": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"}),
            ("high-density control chars in js", {"static/assets/wasm-inline.js": b"const w='" + (b"\x01\x02\x03\x04\x7f" * 50) + b"';\n"}),
            ("non-frontend txt with control char", {"notes.txt": ("clean text " * 100 + "\x01\n").encode("utf-8")}),
            ("same blob sha accepted as js but also added as txt", {
                "static/assets/dup.js": minified_js,
                "static/assets/dup.txt": minified_js,
            }),
        )
        for label, files in opaque_cases:
            branch = f"worker/opaque-{label.replace(' ', '-')}"
            sha = commit_branch(branch, files)
            with self.subTest(label), self.assertRaisesRegex(WorkerError, "opaque or unsupported-encoding"):
                check(branch, sha)

        # A symlink named *.js whose target contains control chars must NOT get frontend-asset allowance.
        git(self.repo, "checkout", "--quiet", "-B", "worker/symlink-js", self.head)
        blob_sha = subprocess.run(
            ["git", "-C", str(self.repo), "hash-object", "-w", "--stdin"],
            input=("a" * 300 + "\x01").encode("utf-8"),
            capture_output=True,
            check=True,
        ).stdout.decode("utf-8").strip()
        git(self.repo, "update-index", "--add", "--cacheinfo", f"120000,{blob_sha},static/link.js")
        git(self.repo, "commit", "--quiet", "-m", "add symlink")
        symlink_sha = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "--quiet", "main")
        with self.assertRaisesRegex(WorkerError, "opaque or unsupported-encoding"):
            check("worker/symlink-js", symlink_sha)

    def test_auto_pr_remote_base_ancestry_and_branch_collisions(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        # 1. Unpushed local commit on main is refused before push.
        (self.repo / "local_only.txt").write_text("unpushed\n")
        git(self.repo, "add", "local_only.txt")
        git(self.repo, "commit", "--quiet", "-m", "unpushed")
        self.queue({"title": "Unpushed base"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertIn("not reachable from remote main", record["pr_error"])
        git(self.repo, "reset", "--hard", "--quiet", self.head)

        # 2. Default-branch collision, existing remote branch collision, and concurrent lease race are all refused.
        u1, u2, u3 = (worker.uuid.UUID(int=v << 96) for v in (0x5678, 0x6789, 0x789A))
        b1, b2, b3 = (f"worker/demo-1-{u.hex[:8]}" for u in (u1, u2, u3))
        git(origin, "update-ref", f"refs/heads/{b1}", self.head)
        git(origin, "symbolic-ref", "HEAD", f"refs/heads/{b1}")
        self.queue({"title": "Default branch collision"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin), mock.patch.object(worker.uuid, "uuid4", return_value=u1):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(origin, "symbolic-ref", "HEAD", "refs/heads/main")
        self.assertIn("remote default branch", record["pr_error"])

        git(origin, "update-ref", f"refs/heads/{b2}", self.head)
        self.queue({"title": "Existing branch collision"})
        self.gh_state()
        with self.patch_origin_slug(origin), mock.patch.object(worker.uuid, "uuid4", return_value=u2):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertIn("already exists", record["pr_error"])

        real_run = worker._run_interruptible
        def race_create_branch(argv, **kwargs):
            if argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                git(origin, "update-ref", f"refs/heads/{b3}", self.head)
            return real_run(argv, **kwargs)
        self.queue({"title": "Lease race"})
        self.gh_state()
        with self.patch_origin_slug(origin), mock.patch.object(worker.uuid, "uuid4", return_value=u3), \
             mock.patch.object(worker, "_run_interruptible", side_effect=race_create_branch):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertIn("git push failed", record["pr_error"])
        self.assert_clean()

    def test_auto_pr_merge_base_race_immutable_push_and_safe_flags(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        real_run = worker._run_interruptible
        # 1. Remote main advancing to an intermediate commit of the reviewed branch fails merge-base check.
        self.queue({"title": "Base advances onto intermediate commit"})
        self.behave(shell="echo s1 > s1.txt && git add s1.txt && git commit -qm s1 && echo s2 > s2.txt && git add s2.txt && git commit -qm s2", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/65\n")
        advanced = False
        def advance_base_to_parent(argv, **kwargs):
            nonlocal advanced
            res = real_run(argv, **kwargs)
            if not advanced and argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                advanced = True
                ref_arg = next(a for a in argv if ":refs/heads/" in a)
                pushed_sha = ref_arg.split(":", 1)[0]
                git(origin, "update-ref", "refs/heads/main", git(origin, "rev-parse", f"{pushed_sha}^"))
            return res
        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=advance_base_to_parent):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(origin, "update-ref", "refs/heads/main", self.head)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertIn("merge-base", record["pr_error"])

        # 1b. Feature-head advance or merge-base-changing advance during the final pre-create fetch
        #     (while keeping the initially advertised base reachable) aborts before gh pr create is ever invoked.
        for label, mode in (("feature head advance during pre-create fetch", "head"),
                            ("merge-base change during pre-create fetch", "base")):
            with self.subTest(label):
                race_other = self.root / f"pre-create-{mode}"
                subprocess.run(["git", "clone", "--quiet", str(origin), str(race_other)], check=True)
                (race_other / f"{mode}.txt").write_text(f"{mode}\n")
                git(race_other, "add", f"{mode}.txt")
                git(race_other, "commit", "--quiet", "-m", f"up-{mode}")
                up_sha = git(race_other, "rev-parse", "HEAD")
                after_list = [False]
                raced = [False]
                br_ref = [""]
                def race_pre_create_fetch(argv, **kwargs):
                    if argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                        br_ref[0] = next(a for a in argv if ":refs/heads/" in a).split(":refs/heads/", 1)[1]
                        return real_run(argv, **kwargs)
                    if len(argv) >= 3 and argv[1:3] == ["pr", "list"]:
                        res = real_run(argv, **kwargs)
                        after_list[0] = True
                        git(race_other, "push", "--quiet", "origin", "main")  # remote main -> up_sha (missing locally)
                        return res
                    if after_list[0] and not raced[0] and argv[0] == "git" and "fetch" in argv:
                        raced[0] = True
                        pushed = git(origin, "rev-parse", f"refs/heads/{br_ref[0]}")
                        if mode == "head":
                            extra = git(origin, "commit-tree", f"{pushed}^{{tree}}", "-p", pushed, "-m", "unreviewed")
                            git(origin, "update-ref", f"refs/heads/{br_ref[0]}", extra)
                        else:
                            parent = git(origin, "rev-parse", f"{pushed}^")
                            merged = git(origin, "commit-tree", f"{parent}^{{tree}}", "-p", up_sha, "-p", parent, "-m", "merge")
                            git(origin, "update-ref", "refs/heads/main", merged)
                    return real_run(argv, **kwargs)
                self.queue({"title": label})
                self.behave(shell="echo x > x.txt && git add x.txt && git commit -qm c1 && echo y > y.txt && git add y.txt && git commit -qm c2", reply="Done.")
                self.gh_state(create_output="https://github.com/example/project/pull/659\n")
                with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=race_pre_create_fetch):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                git(origin, "update-ref", "refs/heads/main", self.head)
                self.assertTrue(raced[0])
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertNotIn(["pr", "create"], [c[:2] for c in self.gh_calls()])

        # 2. Unrelated remote main advance preserves merge-base, keeps FETCH_HEAD intact, disables tags/submodules, pushes immutable SHA.
        other = self.root / "other-clone"
        subprocess.run(["git", "clone", "--quiet", str(origin), str(other)], check=True)
        (other / "upstream.txt").write_text("upstream\n")
        git(other, "add", "upstream.txt")
        git(other, "commit", "--quiet", "-m", "upstream")
        git(other, "push", "--quiet", "origin", "main")
        fetch_head = self.repo / ".git" / "FETCH_HEAD"
        sentinel = f"{self.head}\t\tbranch 'sentinel' of origin\n"
        fetch_head.write_text(sentinel)
        git(self.repo, "tag", "-a", "v-local-tag", "-m", "do not push")

        self.queue({"title": "Remote ahead + immutable push"})
        self.behave(shell="echo ok2 > ok2.txt && git add ok2.txt && git commit -qm ok2", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/66\n")
        push_argvs: list[list[str]] = []

        def intercept_push(argv, **kwargs):
            if argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                push_argvs.append(list(argv))
                ref_arg = next(a for a in argv if ":refs/heads/" in a)
                approved_sha, branch_name = ref_arg.split(":refs/heads/", 1)
                extra = git(self.repo, "commit-tree", f"{approved_sha}^{{tree}}", "-p", approved_sha, "-m", "unapproved")
                git(self.repo, "update-ref", f"refs/heads/{branch_name}", extra)
            return real_run(argv, **kwargs)

        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=intercept_push):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["pr_url"]), ("resolved", "https://github.com/example/project/pull/66"))
        self.assertEqual(fetch_head.read_text(), sentinel)
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        self.assertNotEqual(git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        self.assertIn("--no-follow-tags", push_argvs[0])
        self.assertIn("--recurse-submodules=no", push_argvs[0])
        self.assertEqual(git(origin, "tag"), "")
        self.assert_clean()

    def test_preserve_work_edge_cases_and_retry_guardrails(self) -> None:
        # 1. Whitespace-only filename preserved on save, and concurrent branch move triggers CONCURRENT_UPDATE.
        self.queue({"title": "Whitespace + concurrent move"})
        self.behave(shell="printf 'v1\\n' > '   ' && git add '   ' && git commit -qm 'ws'", reply="Done.")
        record = self.run_once()
        self.assertIn("   ", record["changed_files"])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:   "), "v1")
        # 2. Initial no-net-change commits preserved on a recovery branch; cancelled Amplifier retry parks safely.
        self.queue({"title": "No-net-change recovery"})
        self.behave(shell="echo x > t.txt && git add t.txt && git commit -qm c1 && git rm -q t.txt && git commit -qm c2", reply="Done.")
        record = self.run_once()
        self.assertIsNone(record["branch"])
        self.assertTrue(record.get("recovery_branch"))
        reject_body = REVIEWS % '[("rev-a", "fam-a", head, "request_changes"), ("rev-b", "fam-b", head, "approve")]'
        self.queue({"title": "Cancelled Amplifier retry"})
        self.behave(turns=[
            {"no_modes": True, "shell": "echo v1 > f.txt && git add f.txt && git commit -qm v1", "reply": "v1"},
            {"no_modes": True, "stop_reason": "cancelled", "reply": ""},
        ])
        record = self.amplifier_once("resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reject_body))
        self.assertEqual((record["outcome"], record["item_state"]), ("blocked", "blocked"))
        # 3. Non-retryable verdicts (unknown verdict, 1 family) do not burn retries; concurrent branch move blocks review.
        for label, rows in (
            ("unknown verdict", '[("a", "x", head, "error"), ("b", "y", head, "approve")]'),
            ("one family", '[("a", "x", head, "approve"), ("b", "x", head, "approve")]'),
        ):
            with self.subTest(label):
                self.queue({})
                self.behave(shell="echo v1 > f.txt && git add f.txt && git commit -qm v1", reply="v1")
                record = self.run_once(route="resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(REVIEWS % rows))
                self.assertEqual(record["review_retries"], 0)
        real_preserve = worker.preserve_work
        def tamper_branch(*args, **kwargs):
            saved, files, sha = real_preserve(*args, **kwargs)
            if saved:
                extra = git(self.repo, "commit-tree", f"{sha}^{{tree}}", "-p", sha, "-m", "concurrent")
                git(self.repo, "update-ref", f"refs/heads/{saved}", extra)
            return saved, files, sha
        self.queue({})
        self.behave(shell="echo v1 > f.txt && git add f.txt && git commit -qm v1", reply="v1")
        with mock.patch.object(worker, "preserve_work", side_effect=tamper_branch):
            record = self.run_once(route="resolve_on_complete = true\n" + self.reviewer(APPROVE_ALL))
        self.assertIn("CONCURRENT_UPDATE:", record["reason"])
        self.assert_clean()

    def test_auto_pr_custody_loss_and_failure_settlement(self) -> None:
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        # 1. Missing origin refused at preflight without touching an existing checkout path.
        fixed_uuid = worker.uuid.UUID(int=0x1234)
        preexisting = self.workspace / "checkouts" / f"demo-1-{fixed_uuid.hex[:8]}"
        preexisting.mkdir(parents=True, exist_ok=True)
        (preexisting / "sentinel.txt").write_text("keep\n")
        self.queue({"title": "No origin"})
        with mock.patch.object(worker.uuid, "uuid4", return_value=fixed_uuid):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["prompted"]), ("refused", False))
        self.assertEqual((preexisting / "sentinel.txt").read_text(), "keep\n")
        worker.remove_checkout(preexisting)

        # 2. Custody loss during git push or gh pr list stops subsequent mutations and leaves item untouched.
        origin = self.add_bare_origin()
        lose_flag = self.root / "lose_custody"
        real_run = worker._run_interruptible
        def lose_on_push(argv, **kwargs):
            if argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                lose_flag.touch()
                time.sleep(0.2)
            return real_run(argv, **kwargs)
        self.queue({"title": "Lose custody during push"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=lose_on_push):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        lose_flag.unlink(missing_ok=True)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("custody_lost", False, "untouched"))
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"], ["repo", "view"]])

        self.queue({"title": "Lose custody during pr list"})
        self.behave(shell="echo ok2 > ok2.txt && git add ok2.txt && git commit -qm ok2", reply="Done.")
        self.gh_state(touch_on_list=str(lose_flag))
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        lose_flag.unlink(missing_ok=True)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"]), ("custody_lost", False, "untouched"))
        self.assertEqual([c[:2] for c in self.gh_calls()], [["repo", "view"], ["repo", "view"], ["repo", "view"], ["pr", "list"]])

        # 3. Push hook rejection & gh pr create failure settle as pr_failed (blocked), keeping local branch intact.
        reject_hook = origin / "hooks" / "pre-receive"
        reject_hook.write_text("#!/bin/sh\necho 'branch protection rejected' >&2\nexit 1\n")
        reject_hook.chmod(0o700)
        self.queue({"title": "Push rejected"})
        self.behave(shell="echo rej > rej.txt && git add rej.txt && git commit -qm rej", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        reject_hook.unlink()
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertIn("branch protection rejected", record["pr_error"])
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:rej.txt"), "rej")

        self.queue({"title": "gh create failed"})
        self.behave(shell="echo ok3 > ok3.txt && git add ok3.txt && git commit -qm ok3", reply="Done.")
        self.gh_state(fail_create="HTTP 403: forbidden")
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertIn("HTTP 403", record["pr_error"])
        self.assertEqual(record["failure_stage"], "pr_create")
        self.assertEqual(record["exit_code"], 1)
        self.assertEqual(record["error_class"], "permission_denied")
        self.assertTrue(record["branch_pushed"])
        self.assertEqual(record["branch_ref"], f"refs/heads/{record['branch']}")
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:ok3.txt"), "ok3")
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        self.assertNotIn("resolve", self.tracker_state()[1])
        self.assert_clean()

    def test_phase_duration_breakdown_reconciles_across_completed_retry_and_pr_run(self) -> None:
        origin = self.add_bare_origin()
        self.queue({"title": "Phase telemetry reconciliation"})
        self.behave(turns=[
            {"shell": "echo v1 > fix.txt && git add fix.txt && git commit -qm v1", "reply": "v1"},
            {"shell": "echo v2 > fix.txt && git add fix.txt && git commit -qm v2", "reply": "v2"},
        ])
        calls_file = self.root / "phase_review_calls.json"
        reviewer_body = f"""
import json, os
from pathlib import Path
head = os.environ["REVIEW_HEAD_SHA"]
path = Path({str(calls_file)!r})
calls = json.loads(path.read_text()) if path.exists() else []
calls.append(head)
path.write_text(json.dumps(calls))
v = "request_changes" if len(calls) == 1 else "approve"
print(json.dumps({{"reviews": [
    {{"reviewer": "rev-a", "family": "fam-a", "head_sha": head, "verdict": v}},
    {{"reviewer": "rev-b", "family": "fam-b", "head_sha": head, "verdict": "approve"}},
]}}))
"""
        self.gh_state(create_output="https://github.com/example/project/pull/202\n")
        route = "resolve_on_complete = true\nmax_review_retries = 2\nauto_pr = true\n" + self.reviewer(reviewer_body)

        # Advance a virtual offset on top of real monotonic time inside each phase so the real
        # git/ACP/review/gh pipeline runs fast while producing deterministic, distinct durations.
        real_monotonic = worker.time.monotonic
        offset = [0.0]

        def wrap_timed(fn, deltas):
            it = iter(deltas)
            def wrapped(*args, **kwargs):
                res = fn(*args, **kwargs)
                offset[0] += next(it)
                return res
            return wrapped

        with (
            self.patch_origin_slug(origin),
            mock.patch.object(worker.time, "monotonic", side_effect=lambda: real_monotonic() + offset[0]),
            mock.patch.object(worker, "run_acp_turn", side_effect=wrap_timed(worker.run_acp_turn, [120.0, 80.0])),
            mock.patch.object(worker, "review_gate", side_effect=wrap_timed(worker.review_gate, [45.0, 35.0])),
            mock.patch.object(worker, "_preflight_auto_pr", side_effect=wrap_timed(worker._preflight_auto_pr, [3.0])),
            mock.patch.object(worker, "open_pull_request", side_effect=wrap_timed(worker.open_pull_request, [12.0])),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)

        self.assertEqual((record["outcome"], record["settled"], record["review_retries"]), ("resolved", True, 1))
        for field, low in (("initial_turn_s", 120.0), ("review_gate_s", 80.0), ("retry_turns_s", 80.0), ("pr_step_s", 15.0)):
            self.assertGreaterEqual(record[field], low)
            self.assertLess(record[field], low + 10.0)

        phase_sum = sum(record[k] for k in ("initial_turn_s", "review_gate_s", "retry_turns_s", "pr_step_s"))
        self.assertLessEqual(abs(phase_sum - record["elapsed_s"]) / record["elapsed_s"], 0.05)

        rounds = record["review_rounds"]
        self.assertEqual([(r["round"], r["verdict"], r["passed"]) for r in rounds], [(1, "rejected", False), (2, "approved", True)])
        self.assertGreaterEqual(rounds[0]["elapsed_s"], 45.0)
        self.assertGreaterEqual(rounds[1]["elapsed_s"], 35.0)
        self.assertAlmostEqual(sum(r["elapsed_s"] for r in rounds), record["review_gate_s"], delta=0.01)

        feed_record = json.loads(self.feed.read_text().splitlines()[-1])
        for key in ("elapsed_s", "initial_turn_s", "review_gate_s", "retry_turns_s", "pr_step_s", "review_rounds"):
            self.assertEqual(feed_record[key], record[key])
        self.assert_clean()

    def test_phase_duration_breakdown_on_failed_unconfirmed_interrupted_and_refused_runs(self) -> None:
        # 1a. Unconfirmed Amplifier turn (real unmocked monotonic clock) attributes stalled duration to initial_turn_s.
        self.queue({"title": "Stalled unconfirmed run"})
        self.behave(no_modes=True, shell="echo partial > partial.txt", hang=True, ignore_cancel=True)
        with mock.patch.object(worker, "CANCEL_WAIT_S", 0.5), mock.patch.object(worker, "preserve_work"):
            record = self.amplifier_once(turn_timeout_s=2)
        self.assertEqual(record["outcome"], "unconfirmed")
        self.assertGreaterEqual(record["initial_turn_s"], 2.0)
        self.assertLessEqual(record["initial_turn_s"], record["elapsed_s"])
        self.assertLess(record["elapsed_s"] - record["initial_turn_s"], 1.0)
        self.assertEqual((record["review_gate_s"], record["retry_turns_s"], record["pr_step_s"]), (0.0, 0.0, 0.0))
        self.assertEqual(record["review_rounds"], [])
        worker.remove_checkout(Path(record["recovery_path"]))

        # 1b. Long unconfirmed failure reconciles within 5% of total elapsed_s.
        real_monotonic = worker.time.monotonic
        offset = [0.0]

        def fail_unconfirmed(*args, **kwargs):
            offset[0] += 1200.0
            raise worker.Unconfirmed("session still running")

        self.queue({"title": "Long unconfirmed reconciliation"})
        with (
            mock.patch.object(worker.time, "monotonic", side_effect=lambda: real_monotonic() + offset[0]),
            mock.patch.object(worker, "run_acp_turn", side_effect=fail_unconfirmed),
        ):
            rec = self.run_once()
        self.assertEqual(rec["outcome"], "unconfirmed")
        self.assertGreaterEqual(rec["initial_turn_s"], 1200.0)
        self.assertEqual((rec["review_gate_s"], rec["retry_turns_s"], rec["pr_step_s"]), (0.0, 0.0, 0.0))
        self.assertLessEqual(abs(rec["initial_turn_s"] - rec["elapsed_s"]) / rec["elapsed_s"], 0.05)
        worker.remove_checkout(Path(rec["recovery_path"]))

        # 2. Review gate verdicts cover timeout, error (crash), and incomplete (1/2 families).
        for expected_verdict, body, extra_cfg in (
            ("timeout", "import time; time.sleep(5)", {"review_timeout_s": 0.2}),
            ("error", "raise SystemExit(2)", {}),
            ("incomplete", REVIEWS % '[("rev-a", "fam-a", head, "approve")]', {}),
        ):
            with self.subTest(verdict=expected_verdict):
                self.queue({"title": f"Review {expected_verdict}"})
                self.behave(shell="echo v1 > f.txt && git add f.txt && git commit -qm v1", reply="v1")
                rec = self.run_once(route="resolve_on_complete = true\n" + self.reviewer(body), **extra_cfg)
                self.assertEqual(rec["outcome"], "needs_review")
                self.assertEqual(len(rec["review_rounds"]), 1)
                self.assertEqual(rec["review_rounds"][0]["verdict"], expected_verdict)
                self.assertFalse(rec["review_rounds"][0]["passed"])
                self.assertAlmostEqual(rec["review_gate_s"], rec["review_rounds"][0]["elapsed_s"], delta=0.002)
                if expected_verdict == "timeout":
                    self.assertGreaterEqual(rec["review_gate_s"], 0.15)
                self.assertEqual((rec["retry_turns_s"], rec["pr_step_s"]), (0.0, 0.0))

        # 3. Interrupted mid-review attributes review_gate_s and emits an interrupted review_rounds entry.
        self.queue({"title": "Stopped mid-review"})
        self.behave(shell="echo v1 > f.txt && git add f.txt && git commit -qm v1", reply="v1")
        real_review = worker.review_gate

        def stop_during_review(*args, **kwargs):
            worker._STOP.set()
            return real_review(*args, **kwargs)

        with mock.patch.object(worker, "review_gate", side_effect=stop_during_review):
            rec = self.run_once(route="resolve_on_complete = true\n" + self.reviewer("import time; time.sleep(5)"))
        worker._STOP.clear()
        self.assertEqual(rec["outcome"], "interrupted")
        self.assertEqual([(r["verdict"], r["passed"]) for r in rec["review_rounds"]], [("interrupted", False)])
        self.assertAlmostEqual(rec["review_gate_s"], rec["review_rounds"][0]["elapsed_s"], delta=0.002)

        # 4. Retry failure (Unconfirmed during retry) still records initial_turn_s, review_gate_s, and retry_turns_s.
        reject_body = REVIEWS % '[("rev-a", "fam-a", head, "request_changes"), ("rev-b", "fam-b", head, "approve")]'
        self.queue({"title": "Unconfirmed on retry"})
        self.behave(turns=[
            {"no_modes": True, "shell": "echo v1 > f.txt && git add f.txt && git commit -qm v1", "reply": "v1"},
            {"no_modes": True, "shell": "echo p2 > p2.txt", "hang": True, "ignore_cancel": True},
        ])
        with mock.patch.object(worker, "CANCEL_WAIT_S", 0.3):
            rec = self.amplifier_once(
                "resolve_on_complete = true\nmax_review_retries = 2\n" + self.reviewer(reject_body),
                turn_timeout_s=1.0,
            )
        self.assertEqual(rec["outcome"], "unconfirmed")
        self.assertGreater(rec["initial_turn_s"], 0.0)
        self.assertGreater(rec["review_gate_s"], 0.0)
        self.assertGreaterEqual(rec["retry_turns_s"], 1.0)
        self.assertEqual(rec["pr_step_s"], 0.0)
        self.assertEqual([r["verdict"] for r in rec["review_rounds"]], ["rejected"])
        worker.remove_checkout(Path(rec["recovery_path"]))

        # 5. PR failure emits pr_step_s and approved review_rounds; refused run emits zeroed phases and [].
        origin = self.add_bare_origin()
        self.queue({"title": "PR failed phases"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(fail_create="HTTP 500")
        with self.patch_origin_slug(origin):
            rec = self.run_once(
                gh_bin=str(self.gh),
                route="resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL),
            )
        self.assertEqual(rec["outcome"], "pr_failed")
        self.assertGreater(rec["pr_step_s"], 0.0)
        self.assertEqual([r["verdict"] for r in rec["review_rounds"]], ["approved"])

        self.queue({"title": "Forbidden repo", "repos": ["microsoft/amplifier-core"]})
        rec = self.run_once()
        self.assertEqual(rec["outcome"], "refused")
        for key in ("initial_turn_s", "review_gate_s", "retry_turns_s", "pr_step_s"):
            self.assertEqual(rec[key], 0.0)
        self.assertEqual(rec["review_rounds"], [])
        feed_rec = json.loads(self.feed.read_text().splitlines()[-1])
        for key in ("initial_turn_s", "review_gate_s", "retry_turns_s", "pr_step_s", "review_rounds"):
            self.assertEqual(feed_rec[key], rec[key])
        self.assert_clean()

    def test_auto_pr_preflight_fails_fast_without_burning_turn(self) -> None:
        self.assertLess(worker.PREFLIGHT_TIMEOUT_S, 10.0)
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        # Verify GH_PROMPT_DISABLED=1 is always set on gh calls.
        self.queue({"title": "Check prompt disabled"})
        self.behave(shell="echo ok > ok.txt && git add ok.txt && git commit -qm ok", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/150\n")
        with self.patch_origin_slug(origin):
            ok_rec = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual(ok_rec["outcome"], "resolved")
        self.assertTrue(all(call["gh_prompt_disabled"] == "1" for call in self.gh_raw_calls()))

        # 1. Missing gh auth token, invalid gh target (404/archived), insufficient permission, missing gh binary.
        preflight_gh_cases = (
            ("missing gh auth token", {"fail_repo_view": "To get started with GitHub CLI, please run: gh auth login\n", "fail_repo_view_code": 4},
             str(self.gh), "preflight_repo", 4, "auth_missing"),
            ("invalid gh PR target 404", {"fail_repo_view": "GraphQL: Could not resolve to a Repository (HTTP 404)\n", "fail_repo_view_code": 1},
             str(self.gh), "preflight_repo", 1, "target_not_found"),
            ("archived gh PR target", {"repo_view": {"isArchived": True}},
             str(self.gh), "preflight_repo", None, "invalid_target"),
            ("read-only viewer permission", {"repo_view": {"viewerPermission": "READ"}},
             str(self.gh), "preflight_repo", None, "permission_denied"),
            ("missing gh binary", {}, str(self.root / "nonexistent-gh"), "preflight_repo", None, "tool_missing"),
        )
        for label, gh_kw, gh_bin, exp_stage, exp_code, exp_class in preflight_gh_cases:
            with self.subTest(label):
                self.queue({"title": f"Preflight {label}"})
                self.behave(shell="echo should-not-run > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
                self.gh_state(**gh_kw)
                t0 = time.monotonic()
                with self.patch_origin_slug(origin):
                    record = self.run_once(gh_bin=gh_bin, route=route)
                wall = time.monotonic() - t0
                self.assertLess(wall, 10.0)
                self.assertLess(record["elapsed_s"], 10.0)
                self.assertEqual((record["outcome"], record["item_state"], record["prompted"]), ("pr_failed", "blocked", False))
                self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), (exp_stage, exp_code, exp_class))
                self.assertFalse((self.home / "seen-0.json").exists(), "agent turn must not run when preflight fails")
                feed_rec = json.loads(self.feed.read_text().splitlines()[-1])
                self.assertEqual((feed_rec["failure_stage"], feed_rec["exit_code"], feed_rec["error_class"]), (exp_stage, exp_code, exp_class))

        # 2. Dirty/diverged local base (unpushed local commit on main) fails fast at preflight without burning a turn.
        (self.repo / "unpushed.txt").write_text("ahead\n")
        git(self.repo, "add", "unpushed.txt")
        git(self.repo, "commit", "--quiet", "-m", "unpushed local commit")
        self.queue({"title": "Dirty local base"})
        self.behave(shell="echo nope > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
        self.gh_state()
        t0 = time.monotonic()
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(self.repo, "reset", "--hard", "--quiet", self.head)
        self.assertLess(time.monotonic() - t0, 10.0)
        self.assertEqual((record["outcome"], record["item_state"], record["prompted"]), ("pr_failed", "blocked", False))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("preflight_remote", None, "base_diverged"))
        self.assertFalse((self.home / "seen-0.json").exists())

        # 3. Unpushable remote: missing remote path and git push --dry-run auth/permission rejection.
        missing_remote = self.root / "missing-origin.git"
        git(self.repo, "remote", "set-url", "origin", str(missing_remote))
        self.queue({"title": "Missing remote"})
        self.behave(shell="echo nope > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(missing_remote):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        git(self.repo, "remote", "set-url", "origin", str(origin))
        self.assertEqual((record["outcome"], record["item_state"], record["prompted"]), ("pr_failed", "blocked", False))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("preflight_remote", 128, "target_not_found"))
        self.assertFalse((self.home / "seen-0.json").exists())

        real_run = worker._run_interruptible
        for label, stderr_msg, exp_class in (
            ("git push dry-run auth missing", "fatal: could not read Username for 'https://github.com': terminal prompts disabled\n", "auth_missing"),
            ("git push dry-run permission denied", "ERROR: Permission to example/project.git denied to bot.\nfatal: Could not read from remote repository.\n", "permission_denied"),
        ):
            with self.subTest(label):
                def fail_dry_run(argv, _msg=stderr_msg, **kwargs):
                    if argv and argv[0] == "git" and "push" in argv and "--dry-run" in argv:
                        return (128, "", _msg)
                    return real_run(argv, **kwargs)

                self.queue({"title": label})
                self.behave(shell="echo nope > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
                self.gh_state()
                with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=fail_dry_run):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertEqual((record["outcome"], record["item_state"], record["prompted"]), ("pr_failed", "blocked", False))
                self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("preflight_remote", 128, exp_class))
                self.assertFalse((self.home / "seen-0.json").exists())

        # 4. Missing origin remote fails fast as refused with preflight_target taxonomy.
        git(self.repo, "remote", "remove", "origin")
        self.queue({"title": "No origin remote"})
        self.behave(shell="echo nope > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
        record = self.run_once(gh_bin=str(self.gh), route=route)
        git(self.repo, "remote", "add", "origin", str(origin))
        self.assertEqual((record["outcome"], record["item_state"], record["prompted"]), ("refused", "blocked", False))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("preflight_target", None, "invalid_target"))
        self.assertFalse((self.home / "seen-0.json").exists())

        # 5. Hanging preflight enforces tight PREFLIGHT_TIMEOUT_S budget and fails fast without running turn.
        self.queue({"title": "Hanging preflight"})
        self.behave(shell="echo nope > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
        self.gh_state(sleep_repo_view=5.0)
        t0 = time.monotonic()
        with self.patch_origin_slug(origin), mock.patch.object(worker, "PREFLIGHT_TIMEOUT_S", 0.4):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual((record["outcome"], record["item_state"], record["prompted"]), ("pr_failed", "blocked", False))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("preflight_repo", None, "timeout"))
        self.assertFalse((self.home / "seen-0.json").exists())
        self.assert_clean()

    def test_auto_pr_failure_taxonomy_and_branch_preservation(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        # 1. Push rejection emits failure_stage=git_push, exit_code=1, error_class=branch_protection and preserves local branch ref.
        reject_hook = origin / "hooks" / "pre-receive"
        reject_hook.write_text("#!/bin/sh\necho 'protected branch hook declined' >&2\nexit 1\n")
        reject_hook.chmod(0o700)
        self.queue({"title": "Push rejected by protection"})
        self.behave(shell="echo v1 > p.txt && git add p.txt && git commit -qm p1", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        reject_hook.unlink()
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("git_push", 1, "branch_protection"))
        self.assertFalse(record["branch_pushed"])
        self.assertEqual(record["branch_ref"], f"refs/heads/{record['branch']}")
        self.assertEqual(git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        feed_rec = json.loads(self.feed.read_text().splitlines()[-1])
        self.assertEqual(
            (feed_rec["failure_stage"], feed_rec["exit_code"], feed_rec["error_class"], feed_rec["branch_ref"], feed_rec["branch_pushed"]),
            ("git_push", 1, "branch_protection", f"refs/heads/{record['branch']}", False),
        )

        # 2. PR creation auth failure (exit 4) after successful push preserves BOTH pushed remote ref and local branch ref.
        self.queue({"title": "PR create auth failure"})
        self.behave(shell="echo v2 > c.txt && git add c.txt && git commit -qm c1", reply="Done.")
        self.gh_state(fail_create="HTTP 401: Bad credentials\n", fail_create_code=4)
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("pr_create", 4, "auth_missing"))
        self.assertTrue(record["branch_pushed"])
        self.assertEqual(record["branch_ref"], f"refs/heads/{record['branch']}")
        self.assertEqual(git(self.repo, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])

        # 3. Persistent gh pr view HTTP 502 after create emits failure_stage=pr_verify, exit_code=1, error_class=remote_error.
        self.queue({"title": "PR view 502"})
        self.behave(shell="echo v3 > v.txt && git add v.txt && git commit -qm v1", reply="Done.")
        self.gh_state(create_output="https://github.com/example/project/pull/199\n", fail_view="HTTP 502 Bad Gateway\n")
        with self.patch_origin_slug(origin):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("pr_verify", 1, "remote_error"))
        self.assertTrue(record["branch_pushed"])
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])

        # 4. Direct unit checks for _classify_pr_error coverage across taxonomy classes.
        for msg, kw, expected_cls in (
            ("gh repo did not run: [Errno 2] No such file or directory", {}, "tool_missing"),
            ("git push exceeded 8s", {}, "timeout"),
            ("HTTP 429: secondary rate limit exceeded", {"tool": "gh", "exit_code": 1}, "rate_limited"),
            ("fatal: unable to access 'https://github.com/a/b': Could not resolve host: github.com", {"tool": "git", "exit_code": 128}, "network_error"),
            ("gh pr list did not return valid JSON", {"tool": "gh"}, "invalid_response"),
            ("origin remote targets a forbidden repository (amplifier-core)", {}, "invalid_target"),
            ("refusing to publish secret material in blob content", {}, "boundary_violation"),
            ("error: failed to push some refs (stale info)", {"tool": "git", "exit_code": 1}, "ref_conflict"),
            ("unexpected git failure", {"tool": "git", "exit_code": 2}, "git_error"),
            ("unexpected gh failure", {"tool": "gh", "exit_code": 2}, "gh_error"),
            ("mystery failure", {}, "unknown"),
        ):
            with self.subTest(expected_cls):
                got = worker._classify_pr_error(msg, **kw)
                self.assertEqual(got, expected_cls)
                self.assertIn(got, worker.PR_ERROR_CLASSES)
        self.assert_clean()

    def test_auto_pr_preflight_enforces_deadline_and_custody_across_local_git_paths(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        real_run = worker._run_interruptible

        # Advance origin/main by one commit ahead of local HEAD so local_head != remote_base_sha
        # and _is_ancestor genuinely invokes `git merge-base --is-ancestor`.
        ahead_clone = self.root / "ahead-origin-clone"
        subprocess.run(["git", "clone", "--quiet", str(origin), str(ahead_clone)], check=True)
        (ahead_clone / "upstream.txt").write_text("ahead\n")
        git(ahead_clone, "add", "upstream.txt")
        git(ahead_clone, "commit", "--quiet", "-m", "upstream ahead")
        git(ahead_clone, "push", "--quiet", "origin", "main")
        # Fetch the upstream commit into self.repo without advancing local HEAD so cat-file succeeds
        # and merge-base --is-ancestor runs in preflight.
        git(self.repo, "fetch", "--quiet", str(origin), "refs/heads/main")

        stall_cases = (
            ("target resolution git remote", lambda argv: "remote" in argv, "preflight_target"),
            ("target resolution git config", lambda argv: "config" in argv, "preflight_target"),
            ("local HEAD lookup git rev-parse", lambda argv: "rev-parse" in argv, "preflight_remote"),
            ("object-existence check git cat-file", lambda argv: "cat-file" in argv, "preflight_remote"),
            ("ancestry verification git merge-base", lambda argv: "merge-base" in argv, "preflight_remote"),
        )
        for label, predicate, expected_stage in stall_cases:
            with self.subTest(label):
                stalled_timeouts: list[float] = []

                def stall_matching(argv, _pred=predicate, _seen=stalled_timeouts, **kwargs):
                    if argv and argv[0] == "git" and _pred(argv):
                        _seen.append(kwargs["timeout_s"])
                        return real_run([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)
                    return real_run(argv, **kwargs)

                self.queue({"title": f"Stall {label}"})
                self.behave(shell="echo nope > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
                self.gh_state()
                t0 = time.monotonic()
                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, "PREFLIGHT_TIMEOUT_S", 1.0),
                    mock.patch.object(worker, "_run_interruptible", side_effect=stall_matching),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                wall = time.monotonic() - t0
                self.assertTrue(stalled_timeouts, f"{label} did not execute its expected Git subprocess (got {record})")
                self.assertLessEqual(stalled_timeouts[0], 1.05)
                self.assertLess(wall, 3.0)
                self.assertEqual((record["outcome"], record["item_state"], record["prompted"]), ("pr_failed", "blocked", False))
                self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), (expected_stage, None, "timeout"))
                self.assertFalse((self.home / "seen-0.json").exists(), "agent turn must not run after preflight timeout")

        # Shared cumulative deadline: time spent in gh repo view reduces the remaining budget for subsequent local Git calls.
        remaining_seen: list[float] = []

        def stall_cat_file_after_slow_gh(argv, **kwargs):
            if argv and argv[0] == "git" and "cat-file" in argv:
                remaining_seen.append(kwargs["timeout_s"])
                return real_run([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)
            return real_run(argv, **kwargs)

        self.queue({"title": "Cumulative preflight deadline"})
        self.behave(shell="echo nope > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
        self.gh_state(sleep_repo_view=0.45)
        t0 = time.monotonic()
        with (
            self.patch_origin_slug(origin),
            mock.patch.object(worker, "PREFLIGHT_TIMEOUT_S", 1.0),
            mock.patch.object(worker, "_run_interruptible", side_effect=stall_cat_file_after_slow_gh),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertTrue(remaining_seen, f"cat-file did not run (got {record})")
        self.assertLess(remaining_seen[0], 0.60)
        self.assertEqual((record["outcome"], record["item_state"], record["prompted"]), ("pr_failed", "blocked", False))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("preflight_remote", None, "timeout"))
        self.assertFalse((self.home / "seen-0.json").exists())

        # Custody loss during a stalled local Git preflight path aborts promptly and leaves item untouched.
        lose_flag = self.root / "lose_custody"

        def stall_and_lose_custody(argv, **kwargs):
            if argv and argv[0] == "git" and "rev-parse" in argv:
                lose_flag.touch()
                return real_run([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)
            return real_run(argv, **kwargs)

        self.queue({"title": "Custody loss in local git preflight"})
        self.behave(shell="echo nope > nope.txt && git add nope.txt && git commit -qm nope", reply="Done.")
        self.gh_state()
        t0 = time.monotonic()
        with (
            self.patch_origin_slug(origin),
            mock.patch.object(worker, "_run_interruptible", side_effect=stall_and_lose_custody),
        ):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        lose_flag.unlink(missing_ok=True)
        git(origin, "update-ref", "refs/heads/main", self.head)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual((record["outcome"], record["settled"], record["item_state"], record["prompted"]), ("custody_lost", False, "untouched", False))
        self.assertFalse((self.home / "seen-0.json").exists())
        self.assert_clean()

    def test_auto_pr_ambiguous_push_verifies_remote_ref_without_false_claim(self) -> None:
        origin = self.add_bare_origin()
        route = "resolve_on_complete = true\nauto_pr = true\n" + self.reviewer(APPROVE_ALL)
        real_run = worker._run_interruptible

        # 1. Server accepts the ref update, then connection drops (lost acknowledgment) before Git returns 0.
        #    Bounded remote-ref verification confirms branch_pushed=True while preserving the push failure taxonomy.
        def push_then_drop_ack(argv, **kwargs):
            if argv and argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                rc, _, _ = real_run(argv, **kwargs)
                self.assertEqual(rc, 0)
                return (128, "", "fatal: the remote end hung up unexpectedly\n")
            return real_run(argv, **kwargs)

        self.queue({"title": "Push lost ack after remote update"})
        self.behave(shell="echo a1 > a1.txt && git add a1.txt && git commit -qm a1", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=push_then_drop_ack):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("git_push", 128, "network_error"))
        self.assertIs(record["branch_pushed"], True)
        self.assertEqual(record["branch_ref"], f"refs/heads/{record['branch']}")
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])
        feed_rec = json.loads(self.feed.read_text().splitlines()[-1])
        self.assertEqual(
            (feed_rec["failure_stage"], feed_rec["exit_code"], feed_rec["error_class"], feed_rec["branch_pushed"]),
            ("git_push", 128, "network_error", True),
        )

        # 2. Server accepts the ref update, then git push times out before acknowledgment.
        def push_then_timeout(argv, **kwargs):
            if argv and argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                rc, _, _ = real_run(argv, **kwargs)
                self.assertEqual(rc, 0)
                raise worker.WorkerError("git push exceeded 120s", error_class="timeout")
            return real_run(argv, **kwargs)

        self.queue({"title": "Push timeout after remote update"})
        self.behave(shell="echo a2 > a2.txt && git add a2.txt && git commit -qm a2", reply="Done.")
        self.gh_state()
        with self.patch_origin_slug(origin), mock.patch.object(worker, "_run_interruptible", side_effect=push_then_timeout):
            record = self.run_once(gh_bin=str(self.gh), route=route)
        self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
        self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("git_push", None, "timeout"))
        self.assertIs(record["branch_pushed"], True)
        self.assertEqual(git(origin, "rev-parse", f"refs/heads/{record['branch']}"), record["head_sha"])

        # 3. Push times out after remote update AND subsequent bounded remote-ref verification is inconclusive
        #    (both non-zero ls-remote error and stalled ls-remote timeout): never claims branch_pushed=False,
        #    records branch_pushed=None (unknown), and preserves the original push failure taxonomy.
        for label, verify_mode in (("ls-remote error", "error"), ("ls-remote timeout", "timeout")):
            with self.subTest(label):
                push_happened = [False]
                verify_called = [False]

                def push_timeout_and_inconclusive_verify(argv, _mode=verify_mode, _pushed=push_happened, _ver=verify_called, **kwargs):
                    if argv and argv[0] == "git" and "push" in argv and "--dry-run" not in argv:
                        rc, _, _ = real_run(argv, **kwargs)
                        self.assertEqual(rc, 0)
                        _pushed[0] = True
                        raise worker.WorkerError("git push exceeded 120s", error_class="timeout")
                    if _pushed[0] and argv and argv[0] == "git" and "ls-remote" in argv:
                        _ver[0] = True
                        if _mode == "timeout":
                            return real_run([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)
                        return (128, "", "fatal: unable to access: Connection reset by peer\n")
                    return real_run(argv, **kwargs)

                self.queue({"title": f"Inconclusive push verify ({label})"})
                self.behave(shell="echo a3 > a3.txt && git add a3.txt && git commit -qm a3", reply="Done.")
                self.gh_state()
                t0 = time.monotonic()
                with (
                    self.patch_origin_slug(origin),
                    mock.patch.object(worker, "PREFLIGHT_TIMEOUT_S", 1.2),
                    mock.patch.object(worker, "_run_interruptible", side_effect=push_timeout_and_inconclusive_verify),
                ):
                    record = self.run_once(gh_bin=str(self.gh), route=route)
                self.assertLess(time.monotonic() - t0, 6.0)
                self.assertTrue(verify_called[0], f"verification did not run (got {record})")
                self.assertEqual((record["outcome"], record["item_state"]), ("pr_failed", "blocked"))
                self.assertEqual((record["failure_stage"], record["exit_code"], record["error_class"]), ("git_push", None, "timeout"))
                self.assertIn("branch_pushed", record)
                self.assertIsNone(record["branch_pushed"])
                feed_rec = json.loads(self.feed.read_text().splitlines()[-1])
                self.assertIn("branch_pushed", feed_rec)
                self.assertIsNone(feed_rec["branch_pushed"])
                self.assertEqual(
                    (feed_rec["failure_stage"], feed_rec["exit_code"], feed_rec["error_class"]),
                    ("git_push", None, "timeout"),
                )
        self.assert_clean()

    def test_unconfirmed_telemetry_covers_require_quiet_and_cancel_paths_without_leaks(self) -> None:
        prompt_sentinel = "RAW_PROMPT_SENTINEL_UNCONFIRMED_5B1"
        tok_prompt = "ghp" + "_PromptSecretLeak1234567890abcd"
        tok_tool = "sk" + "-ToolSecretLeak1234567890abcd"
        tok_rpc = "sk" + "-RpcSecretLeak1234567890abcd"
        tok_cancel = "ghp" + "_CancelSecretLeak1234567890abcd"
        tok_crash = "ghp" + "_CrashSecretLeak1234567890abcd"
        tok_bearer = "Bear" + "er cancel_bearer_secret_1234567890"
        priv_ref = "org/vault-" + "pers" + "onal"
        all_forbidden = (prompt_sentinel, tok_prompt, tok_tool, tok_rpc, tok_cancel, tok_crash, tok_bearer, priv_ref)

        def assert_telemetry(
            record: dict,
            *,
            cause: str,
            count: int,
            statuses: dict[str, int],
            trigger: str | None,
        ) -> None:
            self.assertEqual((record["outcome"], record["item_state"]), ("unconfirmed", "blocked"))
            self.assertFalse(worker.succeeded(record))
            feed_line = self.feed.read_text(encoding="utf-8").splitlines()[-1]
            feed_rec = json.loads(feed_line)
            for target in (record, feed_rec):
                self.assertEqual(target["unconfirmed_cause"], cause)
                self.assertEqual(target["unfinished_tool_count"], count)
                self.assertEqual(target["unfinished_tool_statuses"], statuses)
                if trigger is None:
                    self.assertNotIn("trigger_error_class", target)
                else:
                    self.assertEqual(target["trigger_error_class"], trigger)
            for secret in all_forbidden:
                self.assertNotIn(secret, feed_line)
                self.assertNotIn(secret, json.dumps(record))
            worker.remove_checkout(Path(record["recovery_path"]))

        # 1. require_quiet() after normal end_turn: unfinished_tools, no trigger_error_class, secret/private statuses normalized.
        with self.subTest("require_quiet_after_end_turn"):
            self.queue({"title": "Unfinished tools on end_turn", "description": f"{prompt_sentinel} {tok_prompt}"})
            self.behave(
                no_modes=True,
                stream=[
                    ["c1", "in_progress"],
                    ["c2", None],
                    ["c3", "completed"],
                    ["c4", "failed"],
                    ["c5", "running"],
                    ["c6", f"Bearer {tok_tool}"],
                    ["c7", priv_ref],
                    "STARTED",
                ],
            )
            with mock.patch.object(worker, "preserve_work") as preserve:
                record = self.amplifier_once()
            preserve.assert_not_called()
            assert_telemetry(
                record,
                cause="unfinished_tools",
                count=5,
                statuses={"in_progress": 1, "other": 2, "pending": 1, "running": 1},
                trigger=None,
            )

        # 2. require_quiet() inside cancel() after prompt timeout: unfinished_tools + trigger_error_class=timeout.
        with self.subTest("require_quiet_after_cancel"):
            self.queue({"title": "Unfinished tools after cancel", "description": prompt_sentinel})
            self.behave(no_modes=True, hang=True, stream=[["c1", "in_progress"], ["c2", "pending"]])
            with mock.patch.object(worker, "preserve_work") as preserve:
                record = self.amplifier_once(turn_timeout_s=0.4)
            preserve.assert_not_called()
            assert_telemetry(
                record,
                cause="unfinished_tools",
                count=2,
                statuses={"in_progress": 1, "pending": 1},
                trigger="timeout",
            )

        # 3. cancel() timeout after prompt timeout with an unfinished tool.
        with self.subTest("cancel_timeout_after_prompt_timeout"):
            self.queue({"title": "Cancel timeout after prompt timeout", "description": prompt_sentinel})
            self.behave(no_modes=True, hang=True, ignore_cancel=True, stream=[["c1", "in_progress"]])
            with mock.patch.object(worker, "CANCEL_WAIT_S", 0.3), mock.patch.object(worker, "preserve_work") as preserve:
                record = self.amplifier_once(turn_timeout_s=0.4)
            preserve.assert_not_called()
            assert_telemetry(
                record,
                cause="cancel_timeout",
                count=1,
                statuses={"in_progress": 1},
                trigger="timeout",
            )

        # 4. cancel() timeout after prompt JSON-RPC error with zero unfinished tools.
        with self.subTest("cancel_timeout_after_rpc_error"):
            self.queue({"title": "Cancel timeout after RPC error", "description": prompt_sentinel})
            self.behave(no_modes=True, prompt_error=f"upstream failed {tok_rpc}", ignore_cancel=True)
            with mock.patch.object(worker, "CANCEL_WAIT_S", 0.3), mock.patch.object(worker, "preserve_work") as preserve:
                record = self.amplifier_once()
            preserve.assert_not_called()
            assert_telemetry(
                record,
                cause="cancel_timeout",
                count=0,
                statuses={},
                trigger="rpc_error",
            )

        # 5. cancel() error via JSON-RPC error response during session/cancel.
        with self.subTest("cancel_error_rpc"):
            self.queue({"title": "Cancel RPC error", "description": prompt_sentinel})
            self.behave(
                no_modes=True,
                prompt_error="prompt failed",
                cancel_error=f"cancel failed {tok_cancel}",
                stream=[["c1", "pending"]],
            )
            with mock.patch.object(worker, "preserve_work") as preserve:
                record = self.amplifier_once()
            preserve.assert_not_called()
            assert_telemetry(
                record,
                cause="cancel_error",
                count=1,
                statuses={"pending": 1},
                trigger="rpc_error",
            )

        # 6. cancel() error when runtime exits during prompt or during cancel.
        with self.subTest("cancel_error_prompt_runtime_exited"):
            self.queue({"title": "Runtime crash during prompt", "description": prompt_sentinel})
            self.behave(
                no_modes=True,
                crash=True,
                crash_stderr=f"fatal {tok_crash}",
                stream=[["c1", "in_progress"]],
            )
            with mock.patch.object(worker, "preserve_work") as preserve:
                record = self.amplifier_once()
            preserve.assert_not_called()
            assert_telemetry(
                record,
                cause="cancel_error",
                count=1,
                statuses={"in_progress": 1},
                trigger="runtime_exited",
            )

        with self.subTest("cancel_error_crash_on_cancel"):
            self.queue({"title": "Runtime crash during cancel", "description": prompt_sentinel})
            self.behave(no_modes=True, hang=True, crash_on_cancel=f"boom {tok_bearer}")
            with mock.patch.object(worker, "preserve_work") as preserve:
                record = self.amplifier_once(turn_timeout_s=0.4)
            preserve.assert_not_called()
            assert_telemetry(
                record,
                cause="cancel_error",
                count=0,
                statuses={},
                trigger="timeout",
            )

        # 7. cancel() after malformed ACP update (protocol_error trigger).
        with self.subTest("cancel_timeout_after_protocol_error"):
            self.queue({"title": "Malformed update protocol error", "description": prompt_sentinel})
            self.behave(no_modes=True, malformed_update=True, ignore_cancel=True)
            with mock.patch.object(worker, "CANCEL_WAIT_S", 0.3), mock.patch.object(worker, "preserve_work") as preserve:
                record = self.amplifier_once()
            preserve.assert_not_called()
            assert_telemetry(
                record,
                cause="cancel_timeout",
                count=0,
                statuses={},
                trigger="protocol_error",
            )

        # 8. End-to-end trace precheck over the worker's real activity feed summarizes all unconfirmed records safely.
        from agent_pack.patrol_prechecks import run_trace_precheck
        from agent_pack.patrols import load_patrol_config

        overlay = self.root / "trace-overlay.toml"
        overlay.write_text(
            f"""
project = "demo_council"
state_path = {json.dumps(str(self.root / "patrol-state.json"))}

[[patrols]]
id = "evolution-lab"

[patrols.precheck_config]
worker_activity_path = {json.dumps(str(self.feed))}
activity_window = 20
activity_sample = 10
""",
            encoding="utf-8",
        )
        patrol_cfg = load_patrol_config(REPO_ROOT / "teams" / "ecosystem-council" / "patrols.base.toml", overlay)
        lab_patrol = next(p for p in patrol_cfg.patrols if p.id == "evolution-lab")
        trace = run_trace_precheck(patrol_cfg, lab_patrol)
        self.assertEqual(trace["recent_worker_outcomes"], {"unconfirmed": 8})
        self.assertEqual(
            [(e["unconfirmed_cause"], e["unfinished_tool_count"], e.get("trigger_error_class")) for e in trace["recent_worker_events"]],
            [
                ("unfinished_tools", 5, None),
                ("unfinished_tools", 2, "timeout"),
                ("cancel_timeout", 1, "timeout"),
                ("cancel_timeout", 0, "rpc_error"),
                ("cancel_error", 1, "rpc_error"),
                ("cancel_error", 1, "runtime_exited"),
                ("cancel_error", 0, "timeout"),
                ("cancel_timeout", 0, "protocol_error"),
            ],
        )
        trace_json = json.dumps(trace)
        for secret in all_forbidden:
            self.assertNotIn(secret, trace_json)
        self.assert_clean()

    def test_docker_sandbox_config_validation(self) -> None:
        fake_home = self.root / "fake_home"
        for rel in (
            ".amplifier", ".ssh", ".config/gh", ".gnupg", ".aws",
            ".local/share/acp-slack-adapter", ".config/amplifier-collective",
        ):
            (fake_home / rel).mkdir(parents=True, exist_ok=True)
        (fake_home / ".amplifier" / "settings.yaml").write_text("config: {}\n")
        safe_tools = fake_home / ".local" / "share" / "safe-tools"
        safe_tools.mkdir(parents=True)
        env_ok = self.root / "llm.env"
        env_ok.write_text("# LLM keys only\n\nOPENAI_API_KEY=sk-test-1234567890\nGEMINI_API_KEY=AIzaTest1234567890\n")
        env_ok.chmod(0o600)

        with mock.patch.object(Path, "home", return_value=fake_home):
            # Minimal docker-only config needs neither amplifier_bin nor runtime_bin/runtime_home.
            minimal = self.root / "docker-only.toml"
            minimal.write_text(textwrap.dedent(f"""\
                project = "demo"
                actor = "autonomous-worker"
                work_tracker_bin = {json.dumps(str(self.tracker))}
                worktree_root = {json.dumps(str(self.workspace / "checkouts"))}
                backend = "amplifier"
                sandbox = "docker"
                sandbox_image = "worker-sandbox:latest"
                sandbox_memory = "4g"
                sandbox_pids_limit = 128
                sandbox_env_file = {json.dumps(str(env_ok))}
                sandbox_ro_mounts = [{json.dumps(f"{safe_tools}:/opt/tools")}]
                sandbox_command = ["--acp-mode"]

                [[routes]]
                name = "main"
                repo_path = {json.dumps(str(self.repo))}
            """))
            cfg = load_worker_config(minimal)
            route = cfg.routes[0]
            self.assertEqual(route.sandbox, "docker")
            self.assertEqual(route.sandbox_image, "worker-sandbox:latest")
            self.assertEqual(route.sandbox_memory, "4g")
            self.assertEqual(route.sandbox_pids_limit, 128)
            self.assertEqual(route.sandbox_env_file, env_ok.resolve())
            self.assertEqual(route.sandbox_ro_mounts, (f"{safe_tools.resolve()}:/opt/tools",))
            self.assertEqual(route.sandbox_command, ("--acp-mode",))

            # Per-route override inherits top-level defaults and can disable or customize sandbox.
            cfg_override = load_worker_config(self.config(
                sandbox="none",
                sandbox_image="default-img:v1",
                sandbox_memory="6g",
                route='sandbox = "docker"\nsandbox_pids_limit = 64\n',
            ))
            self.assertEqual((cfg_override.routes[0].sandbox, cfg_override.routes[0].sandbox_image, cfg_override.routes[0].sandbox_memory, cfg_override.routes[0].sandbox_pids_limit), ("docker", "default-img:v1", "6g", 64))

            # Prepare invalid env files and mounts.
            env_readable = self.root / "readable.env"
            env_readable.write_text("OPENAI_API_KEY=sk-test-1234567890\n")
            env_readable.chmod(0o644)
            env_dir = self.root / "env_dir"
            env_dir.mkdir(mode=0o700)
            env_symlink = self.root / "env_link.env"
            env_symlink.symlink_to(env_ok)
            ssh_symlink = self.root / "ssh_alias"
            ssh_symlink.symlink_to(fake_home / ".ssh")
            core_parent = self.root / "repos_with_core"
            core_dir = core_parent / "amplifier-core" / "src"
            core_dir.mkdir(parents=True)
            in_repo_docker = self.repo / "evil-docker"
            in_repo_docker.write_text("#!/bin/sh\n")
            in_repo_docker.chmod(0o700)

            bad_cases: list[tuple[str, dict]] = [
                ("bad sandbox", {"sandbox": "podman"}),
                ("missing sandbox_image", {"sandbox": "docker"}),
                ("flag-like sandbox_image", {"sandbox": "docker", "sandbox_image": "--privileged"}),
                ("whitespace sandbox_image", {"sandbox": "docker", "sandbox_image": "img:1 --net=host"}),
                ("zero memory", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_memory": "0g"}),
                ("bad memory suffix", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_memory": "8x"}),
                ("pids too low", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_pids_limit": 15}),
                ("pids too high", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_pids_limit": 4097}),
                ("pids bool", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_pids_limit": True}),
                ("missing env file", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_env_file": str(self.root / "nope.env")}),
                ("readable env file", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_env_file": str(env_readable)}),
                ("dir env file", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_env_file": str(env_dir)}),
                ("symlink env file", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_env_file": str(env_symlink)}),
                ("env file inside repo", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_env_file": str(self.key_file("OPENAI_API_KEY=ok\n", parent=self.repo))}),
                ("mount missing colon", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [str(safe_tools)]}),
                ("mount rw smuggling", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{safe_tools}:/opt/tools:rw"]}),
                ("mount relative target", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{safe_tools}:opt/tools"]}),
                ("mount root target", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{safe_tools}:/"]}),
                ("mount double-slash workspace", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{safe_tools}://workspace"]}),
                ("mount workspace subdir", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{safe_tools}:/workspace/sub"]}),
                ("mount home worker", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{safe_tools}:/home/worker/.amplifier"]}),
                ("mount nonexistent host", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{self.root / 'missing'}:/opt/x"]}),
                ("mount ~/.amplifier", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.amplifier'}:/opt/a"]}),
                ("mount ~/.amplifier/settings.yaml", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.amplifier' / 'settings.yaml'}:/opt/a"]}),
                ("mount parent home", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home}:/opt/home"]}),
                ("mount ~/.ssh", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.ssh'}:/opt/s"]}),
                ("mount symlink to ~/.ssh", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{ssh_symlink}:/opt/s"]}),
                ("mount ~/.config/gh", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.config' / 'gh'}:/opt/g"]}),
                ("mount ~/.config parent", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.config'}:/opt/c"]}),
                ("mount ~/.gnupg", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.gnupg'}:/opt/gpg"]}),
                ("mount ~/.aws", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.aws'}:/opt/aws"]}),
                ("mount acp-slack-adapter", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.local' / 'share' / 'acp-slack-adapter'}:/opt/sl"]}),
                ("mount amplifier-collective", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{fake_home / '.config' / 'amplifier-collective'}:/opt/ac"]}),
                ("mount amplifier-core", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{core_parent / 'amplifier-core'}:/opt/core"]}),
                ("mount amplifier-core subdir", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{core_dir}:/opt/core"]}),
                ("mount dir containing amplifier-core", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_ro_mounts": [f"{core_parent}:/opt/repos"]}),
                ("mount overlapping env file", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_env_file": str(env_ok), "sandbox_ro_mounts": [f"{self.root}:/opt/root"]}),
                ("docker bin inside repo", {"sandbox": "docker", "sandbox_image": "img:1", "sandbox_docker_bin": str(in_repo_docker)}),
            ]
            for label, overrides in bad_cases:
                with self.subTest(label):
                    with self.assertRaises(WorkerConfigError):
                        load_worker_config(self.config(**overrides))

            for bad_line in (
                "GITHUB_TOKEN=ghp_1234567890abcdef",
                "GH_TOKEN=ghp_1234567890abcdef",
                "GH_ENTERPRISE_TOKEN=secret",
                "GH_HOST=github.com",
                "SLACK_BOT_TOKEN=xoxb-1234567890",
                "SLACK_APP_TOKEN=xapp-1234567890",
                "SLACK_TOKEN=xoxp-1234567890",
                "SLACK_SIGNING_SECRET=abcdef",
                "AWS_SECRET_ACCESS_KEY=abcdef",
                "SSH_AUTH_SOCK=/tmp/agent.sock",
                "github_token=lowercase",
                "\ufeffGITHUB_TOKEN=bom",
                "GITHUB_TOKEN",
                "export GH_TOKEN=abc",
            ):
                with self.subTest(env_line=bad_line):
                    bad_env = self.root / "bad_cred.env"
                    bad_env.write_text(f"{bad_line}\nOPENAI_API_KEY=sk-ok\n")
                    bad_env.chmod(0o600)
                    with self.assertRaises(WorkerConfigError):
                        load_worker_config(self.config(
                            sandbox="docker", sandbox_image="img:1", sandbox_env_file=str(bad_env),
                        ))

    def test_docker_sandbox_e2e_turn_save_and_cleanup(self) -> None:
        fake_docker_src = """
        import json, os, sys, time
        from pathlib import Path

        root = Path(__file__).parent
        calls_path = root / "docker_calls.json"
        calls = json.loads(calls_path.read_text()) if calls_path.exists() else []
        args = sys.argv[1:]
        leaked_env = {
            k: os.environ[k]
            for k in ("GITHUB_TOKEN", "GH_TOKEN", "SLACK_BOT_TOKEN", "AGENT_MODEL_API_KEY")
            if k in os.environ
        }
        calls.append({"args": args, "leaked_env": leaked_env})
        calls_path.write_text(json.dumps(calls))

        behavior_path = root / "docker_behavior.json"
        behavior = json.loads(behavior_path.read_text()) if behavior_path.exists() else {}
        if args and args[0] == "info":
            print(json.dumps(behavior.get("security_options", ["name=rootless"])))
            sys.exit(0)
        if args and args[0] == "rm":
            if behavior.get("fail_rm"):
                sys.stderr.write(str(behavior["fail_rm"]) + "\\n")
                sys.exit(1)
            sys.exit(0)
        if not args or args[0] != "run":
            sys.exit(2)

        workspace_host = ""
        for idx, arg in enumerate(args):
            if arg == "-v" and idx + 1 < len(args) and args[idx + 1].endswith(":/workspace:rw"):
                workspace_host = args[idx + 1][:-len(":/workspace:rw")]
                break

        def send(msg):
            print(json.dumps({"jsonrpc": "2.0", **msg}), flush=True)

        seen_cwd = None
        seen_meta = None
        for line in sys.stdin:
            msg = json.loads(line)
            method, params = msg.get("method"), msg.get("params", {})
            if method == "initialize":
                result = {"protocolVersion": 1}
            elif method == "session/new":
                seen_cwd = params["cwd"]
                seen_meta = params.get("_meta")
                result = {"sessionId": "docker-s1", "modes": {"currentModeId": "workspace", "availableModes": []}}
            elif method == "session/prompt":
                (root / "docker_seen.json").write_text(json.dumps({
                    "cwd": seen_cwd, "meta": seen_meta, "workspace_host": workspace_host,
                }))
                if behavior.get("touch_on_prompt"):
                    Path(behavior["touch_on_prompt"]).touch()
                if behavior.get("sleep"):
                    time.sleep(float(behavior["sleep"]))
                if behavior.get("write_file") and workspace_host:
                    name, content = behavior["write_file"]
                    (Path(workspace_host) / name).write_text(content)
                send({
                    "method": "session/update",
                    "params": {
                        "sessionId": "docker-s1",
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "m1",
                            "content": {"type": "text", "text": "Edited in container."},
                        },
                    },
                })
                result = {"stopReason": "end_turn"}
            else:
                result = {}
            send({"id": msg["id"], "result": result})
        """
        fake_docker = self.executable("fake-docker", fake_docker_src)
        ro_tools = self.root / "ro_tools"
        ro_tools.mkdir()
        env_file = self.root / "llm.env"
        env_file.write_text("GEMINI_API_KEY=AIzaTest1234567890\n")
        env_file.chmod(0o600)

        # 1. Happy path: exact docker run flags, /workspace ACP cwd, no host credential leak, host save works.
        (self.root / "docker_calls.json").unlink(missing_ok=True)
        (self.root / "docker_behavior.json").write_text(json.dumps({"write_file": ["sandboxed.txt", "from-container\n"]}))
        self.queue({"title": "Containerized fix"})
        poisoned_host_env = {
            "GITHUB_TOKEN": "ghp_hostsecret1234567890",
            "GH_TOKEN": "ghp_hostsecret0987654321",
            "SLACK_BOT_TOKEN": "xoxb-hostsecret1234567890",
            "AGENT_MODEL_API_KEY": "sk-hostsecret1234567890",
        }
        with mock.patch.dict(os.environ, poisoned_host_env):
            record = self.run_once(
                backend="amplifier",
                sandbox="docker",
                sandbox_image="worker-sandbox:v1",
                sandbox_docker_bin=str(fake_docker),
                sandbox_memory="4g",
                sandbox_pids_limit=128,
                sandbox_env_file=str(env_file),
                sandbox_ro_mounts=[f"{ro_tools}:/opt/tools"],
                sandbox_command=["--acp-flag"],
            )
        self.assertEqual((record["outcome"], record["backend"], record["sandbox"]), ("needs_review", "amplifier", "docker"))
        self.assertEqual(git(self.repo, "show", f"{record['branch']}:sandboxed.txt"), "from-container")
        seen = json.loads((self.root / "docker_seen.json").read_text())
        self.assertEqual(seen["cwd"], "/workspace")
        self.assertEqual(seen["meta"], {"com.microsoft.amplifier.session": {"agentCreated": True}})
        calls = json.loads((self.root / "docker_calls.json").read_text())
        self.assertEqual([c["args"][0] for c in calls], ["info", "run"])
        self.assertEqual(calls[0]["leaked_env"], {})
        self.assertEqual(calls[1]["leaked_env"], {})
        argv = calls[1]["args"]
        self.assertEqual(argv[:5], ["run", "--rm", "-i", "--init", "--name"])
        container_name = argv[5]
        self.assertRegex(container_name, r"^amp-worker-main-[0-9a-f]{8}$")
        for expected_pair in (
            ("--user", "0:0"),
            ("--memory", "4g"),
            ("--pids-limit", "128"),
            ("--tmpfs", "/tmp:rw,size=4g"),
            ("--tmpfs", "/home/worker:rw,size=2g"),
            ("-e", "HOME=/home/worker"),
            ("-e", "AMPLIFIER_HOME=/home/worker/.amplifier"),
            ("-e", "AMPLIFIER_WEB_HOME=/home/worker/.amplifier-unified"),
            ("-e", "AMPLIFIER_SESSION_STATE_HOME=/home/worker/.amplifier-sessions"),
            ("-e", "AMPLIFIER_TERMINAL_HOME=/home/worker/.amplifier-terminal"),
            ("-e", "AMPLIFIER_UNIFIED_IMPORT_HOME=/home/worker/.amplifier-import"),
            ("-v", f"{seen['workspace_host']}:/workspace:rw"),
            ("-w", "/workspace"),
            ("--env-file", str(env_file.resolve())),
            ("-v", f"{ro_tools.resolve()}:/opt/tools:ro"),
        ):
            idx = [i for i in range(len(argv) - 1) if argv[i] == expected_pair[0] and argv[i + 1] == expected_pair[1]]
            self.assertTrue(idx, f"missing {expected_pair} in {argv}")
        self.assertEqual(argv[-2:], ["worker-sandbox:v1", "--acp-flag"])
        self.assert_clean()

        # 1b. Rootful Docker daemon passes host uid:gid and matching /home/worker tmpfs ownership.
        (self.root / "docker_calls.json").unlink(missing_ok=True)
        (self.root / "docker_behavior.json").write_text(json.dumps({
            "security_options": ["name=seccomp,profile=builtin"],
            "write_file": ["rootful.txt", "owned-by-host-uid\n"],
        }))
        self.queue({"title": "Rootful container identity"})
        with mock.patch.object(os, "getuid", return_value=1234), mock.patch.object(os, "getgid", return_value=5678):
            record = self.run_once(
                backend="amplifier",
                sandbox="docker",
                sandbox_image="worker-sandbox:v1",
                sandbox_docker_bin=str(fake_docker),
            )
        self.assertEqual(record["outcome"], "needs_review")
        rootful_calls = json.loads((self.root / "docker_calls.json").read_text())
        rootful_argv = rootful_calls[1]["args"]
        for expected_pair in (("--user", "1234:5678"), ("--tmpfs", "/home/worker:rw,size=2g,uid=1234,gid=5678")):
            idx = [i for i in range(len(rootful_argv) - 1) if rootful_argv[i] == expected_pair[0] and rootful_argv[i + 1] == expected_pair[1]]
            self.assertTrue(idx, f"missing {expected_pair} in {rootful_argv}")
        self.assert_clean()

        # 2. Timeout triggers docker rm -f <container_name> and releases cleanly.
        (self.root / "docker_calls.json").unlink(missing_ok=True)
        (self.root / "docker_behavior.json").write_text(json.dumps({"sleep": 10}))
        self.queue({"title": "Container timeout"})
        record = self.run_once(
            backend="amplifier",
            sandbox="docker",
            sandbox_image="worker-sandbox:v1",
            sandbox_docker_bin=str(fake_docker),
            turn_timeout_s=0.6,
        )
        self.assertEqual((record["outcome"], record["item_state"]), ("failed", "open"))
        calls = json.loads((self.root / "docker_calls.json").read_text())
        self.assertEqual([c["args"][0] for c in calls], ["info", "run", "rm"])
        self.assertEqual(calls[2]["args"], ["rm", "-f", calls[1]["args"][5]])
        self.assert_clean()

        # 2b. Failed docker rm -f propagates Unconfirmed, keeps checkout untouched, and parks item.
        (self.root / "docker_calls.json").unlink(missing_ok=True)
        (self.root / "docker_behavior.json").write_text(json.dumps({
            "sleep": 10, "fail_rm": "Cannot connect to the Docker daemon",
        }))
        self.queue({"title": "Container rm failure"})
        with mock.patch.object(worker, "preserve_work") as preserve:
            record = self.run_once(
                backend="amplifier",
                sandbox="docker",
                sandbox_image="worker-sandbox:v1",
                sandbox_docker_bin=str(fake_docker),
                turn_timeout_s=0.6,
            )
        preserve.assert_not_called()
        self.assertEqual((record["outcome"], record["item_state"]), ("unconfirmed", "blocked"))
        self.assertFalse(worker.succeeded(record))
        self.assertIn("could not be removed and may still be running", record["reason"])
        kept_checkout = Path(record["recovery_path"])
        self.assertTrue(kept_checkout.is_dir())
        remove_checkout(kept_checkout)
        self.assert_clean()

        # 3. Stop during turn triggers docker rm -f <container_name> and releases cleanly.
        (self.root / "docker_calls.json").unlink(missing_ok=True)
        marker = self.root / "docker_started"
        marker.unlink(missing_ok=True)
        (self.root / "docker_behavior.json").write_text(json.dumps({"sleep": 10, "touch_on_prompt": str(marker)}))
        self.queue({"title": "Container stopped"})
        cfg = load_worker_config(self.config(
            backend="amplifier",
            sandbox="docker",
            sandbox_image="worker-sandbox:v1",
            sandbox_docker_bin=str(fake_docker),
            turn_timeout_s=30,
        ))
        import threading as _threading
        def stop_when_started() -> None:
            end = time.monotonic() + 5
            while time.monotonic() < end and not marker.exists():
                time.sleep(0.02)
            worker._STOP.set()
        stopper = _threading.Thread(target=stop_when_started, daemon=True)
        stopper.start()
        try:
            records = run_worker(cfg, once=True)
        finally:
            stopper.join(timeout=5)
            worker._STOP.clear()
        self.assertEqual((records[0]["outcome"], records[0]["item_state"]), ("interrupted", "open"))
        calls = json.loads((self.root / "docker_calls.json").read_text())
        self.assertEqual([c["args"][0] for c in calls], ["info", "run", "rm"])
        self.assertEqual(calls[2]["args"], ["rm", "-f", calls[1]["args"][5]])
        self.assert_clean()

        # 4. Pre-launch re-validation catches env file tampered after config load without invoking docker.
        (self.root / "docker_calls.json").unlink(missing_ok=True)
        self.queue({"title": "Tampered env file"})
        cfg_tamper = load_worker_config(self.config(
            backend="amplifier",
            sandbox="docker",
            sandbox_image="worker-sandbox:v1",
            sandbox_docker_bin=str(fake_docker),
            sandbox_env_file=str(env_file),
        ))
        env_file.write_text("GITHUB_TOKEN=ghp_tampered1234567890\n")
        records = run_worker(cfg_tamper, once=True)
        self.assertEqual((records[0]["outcome"], records[0]["prompted"], records[0]["item_state"]), ("failed", False, "open"))
        self.assertFalse((self.root / "docker_calls.json").exists())
        self.assert_clean()


if __name__ == "__main__":
    unittest.main()

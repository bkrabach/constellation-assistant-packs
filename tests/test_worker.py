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

from click.testing import CliRunner

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from agent_pack.cli import main  # noqa: E402
from agent_pack.worker import WorkerConfigError, load_worker_config, mentioned_repo, run_worker  # noqa: E402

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
    time.sleep(60)
    sys.exit(0)
state = json.loads(state_path.read_text())
state["calls"].append([verb, opts])
items, code = state["items"], 0
item = next((i for i in items if i["id"] == opts.get("id")), None)
if verb == "claim":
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
home = Path(sys.argv[sys.argv.index("--home") + 1])
behavior = json.loads((home / "behavior.json").read_text())
(home / "pid").write_text(str(os.getpid()))
def send(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)
mode, cwd = "ask", None
for line in sys.stdin:
    message = json.loads(line)
    method, params = message.get("method"), message.get("params", {})
    result = {}
    if method == "initialize":
        result = {"protocolVersion": 1}
    elif method == "session/new":
        cwd = params["cwd"]
        result = {"sessionId": "s1", "modes": {"currentModeId": mode, "availableModes": []}}
    elif method == "session/set_mode":
        mode = params["modeId"]
    elif method == "session/prompt":
        (home / "seen.json").write_text(json.dumps({
            "cwd": cwd, "mode": mode, "prompt": params["prompt"][0]["text"],
            "key": os.environ.get("AGENT_MODEL_API_KEY", ""),
        }))
        if behavior.get("shell"):
            subprocess.run(behavior["shell"], shell=True, cwd=cwd, check=True, capture_output=True)
        if behavior.get("sleep"):
            (home / "sleeping").touch()
            time.sleep(behavior["sleep"])
        if behavior.get("crash"):
            sys.stderr.write("provider exploded")
            sys.exit(7)
        reply = behavior.get("reply", "Done. Tests pass.").replace("$KEY", os.environ.get("AGENT_MODEL_API_KEY", ""))
        send({"method": "session/update", "params": {"sessionId": "s1", "update": {
            "sessionUpdate": "agent_message_chunk", "messageId": "m1", "content": {"type": "text", "text": reply}}}})
        result = {"stopReason": behavior.get("stop_reason", "end_turn")}
    send({"id": message["id"], "result": result})
"""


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
        self.feed = self.root / "feed.jsonl"
        self.queue()

    def executable(self, name: str, source: str) -> Path:
        path = self.root / name
        path.write_text(f"#!{sys.executable}\n{textwrap.dedent(source)}")
        path.chmod(0o700)
        return path

    def behave(self, **behavior) -> None:
        (self.home / "behavior.json").write_text(json.dumps(behavior))

    def queue(self, *items: dict) -> None:
        full = [
            {"id": f"demo-{n}", "status": "open", "holder": None, "title": "Fix it", "description": "Do the thing",
             "acceptance": "It works", "design": None, "repos": [], **item}
            for n, item in enumerate(items, 1)
        ]
        (self.root / "tracker.json").write_text(json.dumps({"items": full, "calls": []}))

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
        self.assertIsNotNone(mentioned_repo("edit amplifier_core/session.py", cfg.forbidden_repos))
        self.assertIsNone(mentioned_repo("edit amplifier-core-docs", cfg.forbidden_repos))
        bad = (
            {"project": "bad-name"},
            {"turn_timeout_s": 0},
            {"poll_interval_s": 3601},
            {"worktree_root": str(self.root / "elsewhere")},
            {"default_route": "missing"},
            {"route": 'match_repo = "microsoft/amplifier-core"'},
            {"route": 'mode = "yolo"'},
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

    def test_happy_path_saves_work_to_a_branch_and_resolves(self) -> None:
        self.queue({"title": "[Lab] add feature"})
        self.behave(shell=(
            "echo one > committed.txt && git add committed.txt && git commit -qm feature "
            "&& git switch -qc agent/work && echo two > uncommitted.txt"
        ), reply="Added the feature. See https://github.com/example/project/pull/7")
        key_file = self.root / "key"
        key_file.write_text("plain-secret-value\n")
        key_file.chmod(0o600)

        record = self.run_once(api_key_file=str(key_file))

        self.assertEqual((record["outcome"], record["settled"]), ("resolved", "resolved"))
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
        self.assertEqual(record["pull_requests"], ["https://github.com/example/project/pull/7"])
        items, calls = self.tracker_state()
        self.assertEqual(items[0]["status"], "resolved")
        self.assertIn(branch, items[0]["resolution"])
        self.assertEqual(calls, ["claim", "list", "resolve"])
        self.assertEqual(stat.S_IMODE(self.feed.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.feed.read_text())["item_id"], "demo-1")

    def test_no_changes_leaves_no_branch_and_secrets_are_redacted(self) -> None:
        self.queue({})
        self.behave(reply="Nothing to change. key=$KEY token ghp_abcdefghijklmnopqrstuvwxyz0123")
        key_file = self.root / "key"
        key_file.write_text("plain-secret-value")
        key_file.chmod(0o600)
        record = self.run_once(api_key_file=str(key_file))
        self.assertIsNone(record["branch"])
        self.assertEqual(git(self.repo, "branch", "--format=%(refname:short)"), "main")
        written = self.feed.read_text() + (self.root / "tracker.json").read_text()
        self.assertNotIn("plain-secret-value", written)
        self.assertNotIn("ghp_abcdefghij", written)

    def test_readable_key_file_is_refused_before_the_runtime_starts(self) -> None:
        self.queue({})
        key_file = self.root / "key"
        key_file.write_text("plain-secret-value")
        key_file.chmod(0o644)
        record = self.run_once(api_key_file=str(key_file))
        self.assertEqual((record["outcome"], record["settled"]), ("failed", "unclaimed"))
        self.assertFalse((self.home / "pid").exists())
        self.assert_clean()

    def test_forbidden_or_unrouted_items_are_parked_without_checkout_or_runtime(self) -> None:
        cases = (
            {"title": "Patch microsoft/amplifier-core"},
            {"repos": ["microsoft/amplifier-core"]},
            {"title": "No route for this"},
        )
        for case in cases:
            with self.subTest(case):
                self.queue(case)
                unrouted = "title" in case and case["title"].startswith("No route")
                record = self.run_once(**({"default_route": ""} if unrouted else {}))
                self.assertEqual((record["outcome"], record["settled"]), ("refused", "blocked"))
                self.assertEqual(self.tracker_state()[1][-2:], ["unclaim", "block"])
                self.assertFalse((self.home / "pid").exists())
                self.assertFalse((self.workspace / "checkouts").exists())

    def test_repository_with_forbidden_remote_is_never_cloned(self) -> None:
        git(self.repo, "remote", "add", "origin", "https://github.com/microsoft/amplifier-core.git")
        self.queue({})
        record = self.run_once()
        self.assertEqual((record["outcome"], record["settled"]), ("failed", "unclaimed"))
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
                self.assertEqual((record["outcome"], record["settled"]), ("failed", "unclaimed"))
                self.assertIn(expected, record["reason"])
                self.assertEqual(self.tracker_state()[0][0]["status"], "open")
                self.assert_clean()
                # Partial work survives for review.
                self.assertEqual(git(self.repo, "show", f"{record['branch']}:partial.txt"), "partial")

    def test_item_that_keeps_failing_is_parked(self) -> None:
        self.queue({})
        self.behave(crash=True)
        records = run_worker(load_worker_config(self.config()), max_items=3)
        self.assertEqual([r["settled"] for r in records], ["unclaimed", "unclaimed", "blocked"])
        self.assertEqual(self.tracker_state()[0][0]["status"], "blocked")

    def test_blocked_reply_never_resolves(self) -> None:
        for reply in ("BLOCKED: missing credentials", "I looked into it.\n\n**NEEDS_HUMAN:** which option?"):
            with self.subTest(reply):
                self.queue({})
                self.behave(reply=reply)
                record = self.run_once()
                self.assertEqual((record["outcome"], record["settled"]), ("blocked", "blocked"))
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
        self.assertEqual(record["outcome"], "resolved")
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

    def test_cli_validate_config(self) -> None:
        ok = CliRunner().invoke(main, ["worker", "validate-config", str(self.config())])
        self.assertEqual(ok.exit_code, 0, ok.output)
        self.assertIn("amplifier-core", ok.output)
        bad = CliRunner().invoke(main, ["worker", "validate-config", str(self.config(project="Nope"))])
        self.assertEqual(bad.exit_code, 1)
        self.assertIn("invalid project name", bad.output)


if __name__ == "__main__":
    unittest.main()

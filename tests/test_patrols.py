"""Focused unit and CLI tests for adaptive-backoff council patrols and Public-Base + Private-Overlay layering."""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from click.testing import CliRunner

from agent_pack.cli import main as cli_main
from agent_pack.patrols import (
    PatrolConfigError,
    collect_repo_heads,
    load_patrol_config,
    next_interval_hours,
    patrol_status,
    reset_patrols,
    run_patrols,
    should_run_patrol,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE_PATROLS_TOML = REPO_ROOT / "teams" / "ecosystem-council" / "patrols.base.toml"


def _write_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


def _init_git_repo(path: Path) -> str:
    path.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", "-q"], cwd=path, check=True, env=env)
    (path / "file.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "file.txt"], cwd=path, check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=path, check=True, env=env)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=path, text=True).strip()


def _commit_change(path: Path, text: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    (path / "file.txt").write_text(text, encoding="utf-8")
    subprocess.run(["git", "add", "file.txt"], cwd=path, check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", f"update {text.strip()}"], cwd=path, check=True, env=env)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=path, text=True).strip()


def _make_fake_tracker(root: Path, db_path: Path) -> Path:
    return _write_script(
        root / "fake-tracker.py",
        f"""
import json, sys
from pathlib import Path

db = Path({str(db_path)!r})
args = sys.argv[1:]
verb = args[0] if args else ""
data = json.loads(db.read_text(encoding="utf-8")) if db.is_file() else {{"items": []}}
if verb == "list":
    print(json.dumps({{"project": "demo_council", "items": data["items"]}}))
elif verb == "add":
    # Title is the final positional argument
    title = args[-1]
    desc = args[args.index("--description") + 1] if "--description" in args else ""
    acc = args[args.index("--acceptance") + 1] if "--acceptance" in args else ""
    idx = len(data["items"]) + 1
    item = {{"id": f"demo_council-{{idx:03d}}", "title": title, "status": "open", "description": desc, "acceptance": acc}}
    data["items"].append(item)
    db.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(json.dumps(item))
else:
    sys.exit(2)
""",
    )


class PatrolConfigAndBackoffTests(unittest.TestCase):
    def test_public_base_patrols_toml_loads_cleanly_with_existing_references(self) -> None:
        cfg = load_patrol_config(BASE_PATROLS_TOML)
        self.assertEqual(cfg.project, "ecosystem_council")
        self.assertEqual([p.id for p in cfg.patrols], ["simplifier-craft", "user-sentinel", "intent-steward", "evolution-lab"])
        self.assertEqual(
            {p.id: p.precheck for p in cfg.patrols},
            {"simplifier-craft": "craft", "user-sentinel": "sentinel", "intent-steward": "drift", "evolution-lab": "trace"},
        )
        self.assertIn("amplifier-core", cfg.forbidden_repos)
        self.assertIn("microsoft/amplifier-core", cfg.forbidden_repos)
        for p in cfg.patrols:
            self.assertEqual(p.repos, ())
            self.assertEqual(p.base_interval_hours, 4.0)
            self.assertEqual(p.backoff_step_hours, 2.0)
            self.assertEqual(p.max_interval_hours, 24.0)
            self.assertEqual(p.max_items_per_run, 2)
            self.assertEqual(p.busy_queue_threshold, 4)
            self.assertTrue(p.reference_files)
            for ref in p.reference_files:
                self.assertTrue(ref.is_file(), f"missing reference file {ref}")

    def test_public_base_private_overlay_merge_preserves_base_and_mandatory_forbidden(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ov_dir = root / "overlay"
            ov_dir.mkdir()
            base_before = BASE_PATROLS_TOML.read_bytes()
            overlay = ov_dir / "patrols.overlay.toml"
            overlay.write_text(
                """
project = "local_council"
state_path = "./state.json"
busy_queue_threshold = 6
forbidden_repos = ["org/secret-core"]

[[patrols]]
id = "simplifier-craft"
repos = ["./local-repo", "example/app"]
prompt_overlay = "Prioritize SQLite WAL profiling on the local host."
base_interval_hours = 3.0
precheck_cmd = ["./precheck.sh"]
notify_cmd = ["./notify.sh"]

[[patrols]]
id = "custom-audit"
role = "custom-audit"
prompt = "Inspect local tooling."
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            self.assertEqual(BASE_PATROLS_TOML.read_bytes(), base_before)
            self.assertEqual(cfg.project, "local_council")
            self.assertEqual(cfg.state_path, (ov_dir / "state.json").resolve())
            self.assertIn("amplifier-core", cfg.forbidden_repos)
            self.assertIn("org/secret-core", cfg.forbidden_repos)
            self.assertEqual(len(cfg.patrols), 5)

            craft = next(p for p in cfg.patrols if p.id == "simplifier-craft")
            self.assertEqual(craft.base_interval_hours, 3.0)
            self.assertEqual(craft.busy_queue_threshold, 6)
            self.assertEqual(craft.repos, (str((ov_dir / "local-repo").resolve()), "example/app"))
            self.assertIn("SQLite WAL", craft.prompt_overlay)
            self.assertIn("performance-engineering.md", str(craft.reference_files[0]))
            self.assertEqual(craft.precheck_cmd, (str((ov_dir / "precheck.sh").resolve()),))
            self.assertEqual(craft.notify_cmd, (str((ov_dir / "notify.sh").resolve()),))

            sentinel = next(p for p in cfg.patrols if p.id == "user-sentinel")
            self.assertEqual(sentinel.busy_queue_threshold, 6)
            self.assertEqual(sentinel.base_interval_hours, 4.0)

    def test_config_validation_rejects_bad_bounds_and_unknown_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.toml"
            bad.write_text('schema = 1\nunknown_flag = true\n[[patrols]]\nid = "a1"\nprompt = "hi"\n', encoding="utf-8")
            with self.assertRaises(PatrolConfigError):
                load_patrol_config(bad)

            bad.write_text(
                'schema = 1\nbase_interval_hours = 10.0\nmax_interval_hours = 4.0\n[[patrols]]\nid = "a1"\nprompt = "hi"\n',
                encoding="utf-8",
            )
            with self.assertRaises(PatrolConfigError):
                load_patrol_config(bad)

    def test_adaptive_backoff_curve_and_resets(self) -> None:
        # 4 -> 6 -> 8 -> ... -> 24 on quiet runs
        cur = 4.0
        seen = [cur]
        for _ in range(12):
            cur = next_interval_hours(
                cur, base_interval_hours=4.0, backoff_step_hours=2.0, max_interval_hours=24.0,
                filed_count=0, repo_changed=False,
            )
            seen.append(cur)
        self.assertEqual(seen[:5], [4.0, 6.0, 8.0, 10.0, 12.0])
        self.assertEqual(seen[-1], 24.0)
        self.assertEqual(seen[-2], 24.0)

        # Reset on finding
        self.assertEqual(
            next_interval_hours(24.0, base_interval_hours=4.0, backoff_step_hours=2.0, max_interval_hours=24.0, filed_count=1, repo_changed=False),
            4.0,
        )
        # Reset on repo HEAD change even if quiet
        self.assertEqual(
            next_interval_hours(24.0, base_interval_hours=4.0, backoff_step_hours=2.0, max_interval_hours=24.0, filed_count=0, repo_changed=True),
            4.0,
        )

    def test_should_run_patrol_handles_repo_change_and_clock_step(self) -> None:
        cfg = load_patrol_config(BASE_PATROLS_TOML)
        patrol = cfg.patrols[0]
        t0 = 1_700_000_000.0
        state = {"last_run_ts": t0, "current_interval_hours": 18.0, "repo_heads": {"/r": "aaa"}}

        # 5h later, no repo change -> not due (needs 18h)
        due, reason, changed = should_run_patrol(patrol, state, now_ts=t0 + 5 * 3600, current_repo_heads={"/r": "aaa"})
        self.assertFalse(due)
        self.assertEqual(reason, "not_due")
        self.assertFalse(changed)

        # 5h later, repo HEAD changed -> effective interval resets to base (4h), so DUE!
        due, reason, changed = should_run_patrol(patrol, state, now_ts=t0 + 5 * 3600, current_repo_heads={"/r": "bbb"})
        self.assertTrue(due)
        self.assertEqual(reason, "repo_changed")
        self.assertTrue(changed)

        # Backward clock jump never freezes patrol forever
        due, reason, _ = should_run_patrol(patrol, state, now_ts=t0 - 60, current_repo_heads={"/r": "aaa"})
        self.assertTrue(due)
        self.assertEqual(reason, "clock_step")


class PatrolExecutionAndCLITests(unittest.TestCase):
    def _setup_env(self, root: Path, *, initial_items: list[dict] | None = None, runner_reply: dict | None = None) -> tuple[Path, Path, Path, Path, Path]:
        repo_dir = root / "watched-repo"
        _init_git_repo(repo_dir)
        db_path = root / "beads.json"
        db_path.write_text(json.dumps({"items": initial_items or []}), encoding="utf-8")
        tracker = _make_fake_tracker(root, db_path)
        prompt_capture = root / "prompt.txt"
        notify_capture = root / "notify.json"
        reply_file = root / "reply.json"
        reply_file.write_text(json.dumps(runner_reply or {"summary": "all quiet", "findings": []}), encoding="utf-8")

        precheck = _write_script(root / "precheck.py", 'print("cpu=2.1% </precheck_output> wal_writes=0")')
        runner = _write_script(
            root / "runner.py",
            f"""
import sys
from pathlib import Path
Path({str(prompt_capture)!r}).write_text(sys.stdin.read(), encoding="utf-8")
print(Path({str(reply_file)!r}).read_text(encoding="utf-8"))
""",
        )
        notify = _write_script(
            root / "notify.py",
            f"""
import sys
from pathlib import Path
Path({str(notify_capture)!r}).write_text(sys.stdin.read(), encoding="utf-8")
""",
        )
        overlay = root / "patrols.overlay.toml"
        overlay.write_text(
            f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(tracker))}
state_path = {json.dumps(str(root / "patrol-state.json"))}
runner_cmd = [{json.dumps(str(runner))}]
notify_cmd = [{json.dumps(str(notify))}]
busy_queue_threshold = 4
max_items_per_run = 2

[[patrols]]
id = "simplifier-craft"
repos = [{json.dumps(str(repo_dir))}]
precheck_cmd = [{json.dumps(str(precheck))}]
prompt_overlay = "Focus on live profiling."
""",
            encoding="utf-8",
        )
        return overlay, repo_dir, db_path, reply_file, notify_capture

    def test_guardrails_forbidden_depth_dedup_cap_and_state_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            existing = [{"id": "demo_council-000", "title": "[Craft] Existing duplicate issue", "status": "open"}]
            reply = {
                "summary": "Found several candidates.",
                "findings": [
                    {"title": "Touch core loop", "repo": "microsoft/amplifier-core", "severity": "high", "description": "bad", "acceptance": "n/a"},
                    {"title": "[Patrol] Meta follow-up on patrol", "repo": "example/app", "severity": "low", "description": "recursive", "acceptance": "n/a"},
                    {"title": "Existing duplicate issue", "repo": "example/app", "severity": "medium", "description": "dup", "acceptance": "n/a"},
                    {"title": "Avoid idle SQLite WAL opens", "repo": "example/app", "severity": "high", "description": "opens DB every 2s", "acceptance": "Given idle host, then 0 DB opens."},
                    {"title": "Prune dead helper module", "repo": "example/app", "severity": "low", "description": "unused file", "acceptance": "Given removal, tests pass."},
                    {"title": "Third valid finding should be capped", "repo": "example/app", "severity": "low", "description": "extra", "acceptance": "n/a"},
                ],
            }
            overlay, _, db_path, _, notify_capture = self._setup_env(root, initial_items=existing, runner_reply=reply)
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            t0 = 1_700_000_000.0
            records = run_patrols(cfg, patrol_id="simplifier-craft", now_ts=t0)
            self.assertEqual(len(records), 1)
            rec = records[0]
            self.assertEqual(rec["outcome"], "completed")
            self.assertEqual(rec["filed_count"], 2)
            self.assertEqual(rec["next_interval_hours"], 4.0)

            reasons = {r["reason"] for r in rec["rejected"]}
            self.assertEqual(reasons, {"forbidden_repo", "depth_limit", "duplicate", "capped"})

            # Precheck output was fenced and escaped
            prompt_text = (root / "prompt.txt").read_text(encoding="utf-8")
            self.assertIn("<precheck_output>", prompt_text)
            self.assertIn("</precheck_output_escaped>", prompt_text)
            self.assertIn("Focus on live profiling.", prompt_text)

            # Notify fired and state file is 0600 on POSIX
            self.assertTrue(notify_capture.is_file())
            self.assertEqual(json.loads(notify_capture.read_text(encoding="utf-8"))["filed_count"], 2)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(cfg.state_path.stat().st_mode), 0o600)

            # Second run: mark the 2 patrol-filed items resolved (keep existing open) to verify
            # persisted state fingerprints still prevent duplicate re-filing, while the previously capped 3rd gets filed.
            db_data = json.loads(db_path.read_text(encoding="utf-8"))
            for item in db_data["items"]:
                if item["id"] != "demo_council-000":
                    item["status"] = "resolved"
            db_path.write_text(json.dumps(db_data), encoding="utf-8")
            notify_capture.unlink()

            rec2 = run_patrols(cfg, patrol_id="simplifier-craft", now_ts=t0 + 4 * 3600)[0]
            self.assertEqual(rec2["filed_count"], 1)
            self.assertIn("Third valid finding", rec2["filed"][0]["title"])
            dup_titles = {r["title"] for r in rec2["rejected"] if r["reason"] == "duplicate"}
            self.assertIn("Avoid idle SQLite WAL opens", dup_titles)
            self.assertIn("Prune dead helper module", dup_titles)

    def test_busy_skip_guard_leaves_backoff_unchanged_and_skips_runner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            busy_items = [
                {"id": f"demo_council-{i}", "title": f"Active work {i}", "status": "open" if i < 2 else "held"}
                for i in range(4)
            ]
            overlay, _, _, _, notify_capture = self._setup_env(root, initial_items=busy_items)
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            t0 = 1_700_000_000.0
            rec = run_patrols(cfg, patrol_id="simplifier-craft", now_ts=t0)[0]
            self.assertEqual(rec["outcome"], "skipped_busy")
            self.assertEqual(rec["current_interval_hours"], 4.0)
            self.assertFalse((root / "prompt.txt").exists())
            self.assertFalse(notify_capture.exists())
            self.assertFalse(cfg.state_path.exists())

    def test_repo_head_change_resets_backed_off_patrol_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            overlay, repo_dir, _, _, _ = self._setup_env(root)
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            t0 = 1_700_000_000.0

            # Run 1 quiet -> backs off 4 -> 6
            r1 = run_patrols(cfg, patrol_id="simplifier-craft", now_ts=t0)[0]
            self.assertEqual(r1["next_interval_hours"], 6.0)
            # Run 2 at +6h quiet -> backs off 6 -> 8
            r2 = run_patrols(cfg, patrol_id="simplifier-craft", now_ts=t0 + 6 * 3600)[0]
            self.assertEqual(r2["next_interval_hours"], 8.0)

            # New commit lands on watched repo; at +4h (before 8h), patrol wakes and resets interval to 4.0!
            new_sha = _commit_change(repo_dir, "v2\n")
            self.assertEqual(collect_repo_heads((str(repo_dir),))[str(repo_dir)], new_sha)
            r3 = run_patrols(cfg, patrol_id="simplifier-craft", now_ts=t0 + 10 * 3600)[0]
            self.assertEqual(r3["outcome"], "completed")
            self.assertTrue(r3["repo_changed"])
            self.assertEqual(r3["reason"], "repo_changed")
            self.assertEqual(r3["next_interval_hours"], 4.0)

    def test_headless_acp_runner_passes_agent_created_and_denies_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "beads.json"
            db_path.write_text(json.dumps({"items": []}), encoding="utf-8")
            tracker = _make_fake_tracker(root, db_path)
            acp_trace = root / "acp-trace.json"
            fake_amp = _write_script(
                root / "fake-amplifier.py",
                f"""
import json, sys
from pathlib import Path
trace = {{"argv": sys.argv[1:], "messages": []}}
for line in sys.stdin:
    msg = json.loads(line)
    trace["messages"].append(msg)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{
            "sessionId": "s1",
            "modes": {{"currentModeId": "workspace", "availableModes": [{{"id": "workspace"}}, {{"id": "read_only"}}]}},
        }}}}), flush=True)
    elif m == "session/set_mode":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{}}}}), flush=True)
    elif m == "session/prompt":
        # Ask for write permission and verify patrol rejects it
        print(json.dumps({{"jsonrpc": "2.0", "id": 99, "method": "session/request_permission", "params": {{
            "options": [{{"optionId": "allow_once", "kind": "allow_once"}}, {{"optionId": "reject_once", "kind": "reject_once"}}]
        }}}}), flush=True)
        resp = json.loads(sys.stdin.readline())
        trace["permission_response"] = resp
        reply = json.dumps({{"summary": "acp ok", "findings": []}})
        Path({str(acp_trace)!r}).write_text(json.dumps(trace, indent=2), encoding="utf-8")
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"update": {{
            "sessionUpdate": "agent_message_chunk", "content": {{"text": reply}}
        }}}}}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"stopReason": "end_turn"}}}}), flush=True)
        break
""",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(tracker))}
amplifier_bin = {json.dumps(str(fake_amp))}
state_path = {json.dumps(str(root / "state.json"))}
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]
            self.assertEqual(rec["outcome"], "completed")
            self.assertEqual(rec["summary"], "acp ok")

            trace = json.loads(acp_trace.read_text(encoding="utf-8"))
            self.assertIn("--agent-created", trace["argv"])
            new_msg = next(m for m in trace["messages"] if m.get("method") == "session/new")
            self.assertTrue(new_msg["params"]["_meta"]["com.microsoft.amplifier.session"]["agentCreated"])
            set_mode = next(m for m in trace["messages"] if m.get("method") == "session/set_mode")
            self.assertEqual(set_mode["params"]["modeId"], "read_only")
            self.assertEqual(trace["permission_response"]["result"]["outcome"]["optionId"], "reject_once")

    def test_cli_status_dry_run_and_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reply = {"summary": "found one", "findings": [{"title": "Clean up stale cache", "repo": "example/app", "severity": "medium", "description": "stale", "acceptance": "clean"}]}
            overlay, _, db_path, _, notify_capture = self._setup_env(root, runner_reply=reply)
            runner = CliRunner()

            # status
            res = runner.invoke(cli_main, ["patrol", "status", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--json"])
            self.assertEqual(res.exit_code, 0, res.output)
            rows = json.loads(res.output)
            self.assertEqual(len(rows), 4)
            self.assertTrue(rows[0]["due"])

            # run --dry-run does not file, notify, or persist state
            res = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--dry-run", "--json"],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            recs = json.loads(res.output)
            self.assertEqual(recs[0]["outcome"], "dry_run")
            self.assertEqual(recs[0]["filed_count"], 1)
            self.assertEqual(json.loads(db_path.read_text(encoding="utf-8"))["items"], [])
            self.assertFalse(notify_capture.exists())
            self.assertFalse((root / "patrol-state.json").exists())

            # Real run followed by reset
            res = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--json"],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertEqual(len(json.loads(db_path.read_text(encoding="utf-8"))["items"]), 1)

            # Force state interval up to 16h, then CLI reset brings it back to 4h
            state_path = root / "patrol-state.json"
            st = json.loads(state_path.read_text(encoding="utf-8"))
            st["patrols"]["simplifier-craft"]["current_interval_hours"] = 16.0
            state_path.write_text(json.dumps(st), encoding="utf-8")

            res = runner.invoke(
                cli_main,
                ["patrol", "reset", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--json"],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertEqual(json.loads(res.output)[0]["current_interval_hours"], 4.0)
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            st_row = next(r for r in patrol_status(cfg) if r["id"] == "simplifier-craft")
            self.assertEqual(st_row["current_interval_hours"], 4.0)
            self.assertEqual(reset_patrols(cfg, patrol_id="simplifier-craft")[0]["current_interval_hours"], 4.0)

    def test_acp_fails_closed_when_read_only_mode_unavailable_or_refused(self) -> None:
        cases = [
            ("missing_modes", '{"sessionId": "s1"}', False),
            ("writable_only", '{"sessionId": "s1", "modes": {"currentModeId": "workspace", "availableModes": [{"id": "workspace"}]}}', False),
            ("set_mode_error", '{"sessionId": "s1", "modes": {"currentModeId": "workspace", "availableModes": [{"id": "workspace"}, {"id": "read_only"}]}}', True),
        ]
        for case_name, new_res_json, fail_set_mode in cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                db_path = root / "beads.json"
                db_path.write_text(json.dumps({"items": []}), encoding="utf-8")
                tracker = _make_fake_tracker(root, db_path)
                prompt_marker = root / "prompted.flag"
                fake_amp = _write_script(
                    root / "fake-acp.py",
                    f"""
import json, sys
from pathlib import Path
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {new_res_json}}}), flush=True)
    elif m == "session/set_mode":
        if {fail_set_mode!r}:
            print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "error": {{"code": -32000, "message": "mode denied"}}}}), flush=True)
        else:
            print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"currentModeId": "workspace"}}}}), flush=True)
    elif m == "session/prompt":
        Path({str(prompt_marker)!r}).write_text("prompt_sent", encoding="utf-8")
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"stopReason": "end_turn"}}}}), flush=True)
""",
                )
                overlay = root / "overlay.toml"
                overlay.write_text(
                    f'project = "demo_council"\nwork_tracker_bin = {json.dumps(str(tracker))}\n'
                    f'amplifier_bin = {json.dumps(str(fake_amp))}\nstate_path = {json.dumps(str(root / "state.json"))}\n',
                    encoding="utf-8",
                )
                cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
                rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]
                self.assertEqual(rec["outcome"], "error")
                self.assertFalse(prompt_marker.exists(), f"session/prompt was dispatched in {case_name}")

    def test_public_private_destination_boundary_and_mixed_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            priv_repo = "org/tools" + "-" + "personal"
            reply = {
                "summary": f"Checked {priv_repo} and SecretCodename at /home/alice/work.",
                "findings": [
                    {"title": f"Leak {priv_repo} ref", "repo": "example/public-app", "severity": "high", "description": "bad", "acceptance": "ok"},
                    {"title": "Path leak in desc", "repo": "example/public-app", "severity": "medium", "description": "Found in /home/alice/repo/a.py", "acceptance": "ok"},
                    {"title": "Marker leak in acceptance", "repo": "example/public-app", "severity": "low", "description": "clean", "acceptance": "Matches SecretCodename"},
                    {"title": f"Tune SecretCodename sync in {priv_repo}", "repo": priv_repo, "severity": "medium", "description": "Legitimate private work", "acceptance": "Tests pass"},
                    {"title": "Reduce WAL churn on idle loop", "repo": "example/public-app", "severity": "high", "description": "Clean public finding", "acceptance": "Zero idle DB opens"},
                ],
            }
            overlay, _, db_path, _, notify_capture = self._setup_env(root, runner_reply=reply)
            # Append mixed private_repos + private_markers + public notify_visibility
            overlay.write_text(
                overlay.read_text(encoding="utf-8")
                + f'\nprivate_repos = [{json.dumps(priv_repo)}]\nprivate_markers = ["SecretCodename"]\nnotify_visibility = "public"\n',
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]
            self.assertEqual(rec["outcome"], "completed")
            self.assertEqual(rec["filed_count"], 2)
            leak_rejects = [r for r in rec["rejected"] if r["reason"] == "private_leak"]
            self.assertEqual(len(leak_rejects), 3)

            # Verify public notification, CLI record, and persisted state scrub private markers/paths
            notify_text = notify_capture.read_text(encoding="utf-8")
            state_text = cfg.state_path.read_text(encoding="utf-8")
            for blob in (notify_text, json.dumps(rec), state_text):
                self.assertNotIn("SecretCodename", blob)
                self.assertNotIn("/home/alice/", blob)
                self.assertNotIn(priv_repo.split("/")[-1], blob)

            # Legitimate private finding + clean public finding both landed in Beads
            filed_titles = [it["title"] for it in json.loads(db_path.read_text(encoding="utf-8"))["items"]]
            self.assertEqual(len(filed_titles), 2)
            self.assertTrue(any("Reduce WAL churn" in t for t in filed_titles))
            self.assertTrue(any("SecretCodename" in t for t in filed_titles))

    def test_credential_redaction_across_precheck_prompt_tracker_state_notify_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tok_gh = "ghp_abcdefghijklmnopqrstuvwxyz123456"
            tok_sk = "sk-secret1234567890abcdef"
            tok_bearer = "Bearer tok_1234567890abcdef"
            reply = {
                "summary": f"Observed {tok_sk} and {tok_bearer}",
                "findings": [{
                    "title": f"Fix token handling for {tok_gh}",
                    "repo": "example/app",
                    "severity": "high",
                    "description": f"Saw {tok_sk}",
                    "acceptance": f"Never log {tok_bearer}",
                }],
            }
            overlay, _, db_path, _, notify_capture = self._setup_env(root, runner_reply=reply)
            # Overwrite precheck to emit a synthetic secret
            _write_script(root / "precheck.py", f'print("precheck leak {tok_gh} {tok_bearer}")')

            runner = CliRunner()
            res = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--json"],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            for dest_name, blob in (
                ("prompt", (root / "prompt.txt").read_text(encoding="utf-8")),
                ("beads", db_path.read_text(encoding="utf-8")),
                ("state", (root / "patrol-state.json").read_text(encoding="utf-8")),
                ("notify", notify_capture.read_text(encoding="utf-8")),
                ("cli", res.output),
            ):
                for tok in (tok_gh, tok_sk, tok_bearer):
                    self.assertNotIn(tok, blob, f"synthetic secret leaked to {dest_name}")
                self.assertIn("[redacted]", blob, f"expected redaction marker in {dest_name}")

    def test_concurrent_patrol_invocations_only_execute_and_file_once(self) -> None:
        import concurrent.futures

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            started_flag = root / "started.flag"
            release_flag = root / "release.flag"
            reply = {"summary": "one finding", "findings": [{"title": "Unique concurrency bug", "repo": "example/app", "severity": "high", "description": "race", "acceptance": "fixed"}]}
            overlay, _, db_path, reply_file, _ = self._setup_env(root, runner_reply=reply)
            # Slow runner that signals start and waits until released (bounded 5s)
            _write_script(
                root / "runner.py",
                f"""
import sys, time
from pathlib import Path
sys.stdin.read()
Path({str(started_flag)!r}).write_text("1", encoding="utf-8")
deadline = time.monotonic() + 5.0
while not Path({str(release_flag)!r}).exists() and time.monotonic() < deadline:
    time.sleep(0.02)
print(Path({str(reply_file)!r}).read_text(encoding="utf-8"))
""",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            t0 = 1_700_000_000.0
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                fut1 = pool.submit(run_patrols, cfg, patrol_id="simplifier-craft", now_ts=t0)
                deadline = __import__("time").monotonic() + 5.0
                while not started_flag.exists() and __import__("time").monotonic() < deadline:
                    __import__("time").sleep(0.02)
                self.assertTrue(started_flag.exists())
                # Second concurrent invocation on SAME patrol must skip immediately without double-filing
                rec2 = run_patrols(cfg, patrol_id="simplifier-craft", now_ts=t0)[0]
                release_flag.write_text("go", encoding="utf-8")
                rec1 = fut1.result(timeout=10)[0]

            self.assertEqual(rec1["outcome"], "completed")
            self.assertEqual(rec1["filed_count"], 1)
            self.assertEqual(rec2["outcome"], "skipped_running")
            self.assertEqual(len(json.loads(db_path.read_text(encoding="utf-8"))["items"]), 1)

    def test_tracker_add_complete_and_partial_failures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reply = {
                "summary": "two items",
                "findings": [
                    {"title": "First actionable fix", "repo": "example/app", "severity": "high", "description": "d1", "acceptance": "a1"},
                    {"title": "Second actionable fix", "repo": "example/app", "severity": "medium", "description": "d2", "acceptance": "a2"},
                ],
            }
            overlay, _, db_path, _, notify_capture = self._setup_env(root, runner_reply=reply)
            # Tracker that fails on EVERY add
            fail_mode_file = root / "fail_mode.txt"
            fail_mode_file.write_text("all", encoding="utf-8")
            _write_script(
                root / "fake-tracker.py",
                f"""
import json, sys
from pathlib import Path
db = Path({str(db_path)!r})
mode = Path({str(fail_mode_file)!r}).read_text(encoding="utf-8").strip()
args = sys.argv[1:]
data = json.loads(db.read_text(encoding="utf-8")) if db.is_file() else {{"items": []}}
if args[0] == "list":
    print(json.dumps({{"project": "demo_council", "items": data["items"]}}))
elif args[0] == "add":
    if mode == "all" or (mode == "second" and len(data["items"]) >= 1):
        sys.stderr.write("tracker unavailable\\n")
        sys.exit(1)
    item = {{"id": f"demo_council-{{len(data['items']) + 1:03d}}", "title": args[-1], "status": "open"}}
    data["items"].append(item)
    db.write_text(json.dumps(data), encoding="utf-8")
    print(json.dumps(item))
""",
            )
            runner = CliRunner()
            # 1) Complete failure -> nonzero CLI exit, outcome=error, backoff NOT advanced (stays 4.0), notify fired
            res = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--json"],
            )
            self.assertEqual(res.exit_code, 1, res.output)
            rec_all = json.loads(res.output)[0]
            self.assertEqual(rec_all["outcome"], "error")
            self.assertEqual(rec_all["next_interval_hours"], 4.0)
            self.assertTrue(notify_capture.is_file())
            st = json.loads((root / "patrol-state.json").read_text(encoding="utf-8"))["patrols"]["simplifier-craft"]
            self.assertEqual(st["current_interval_hours"], 4.0)
            self.assertNotIn("repo_heads", st)

            # 2) Partial failure (1st succeeds, 2nd fails) -> nonzero CLI exit, outcome=partial_failure, 1st fingerprint saved
            fail_mode_file.write_text("second", encoding="utf-8")
            notify_capture.unlink()
            res2 = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--force", "--json"],
            )
            self.assertEqual(res2.exit_code, 1, res2.output)
            rec_part = json.loads(res2.output)[0]
            self.assertEqual(rec_part["outcome"], "partial_failure")
            self.assertEqual(rec_part["filed_count"], 1)
            self.assertTrue(notify_capture.is_file())
            st2 = json.loads((root / "patrol-state.json").read_text(encoding="utf-8"))["patrols"]["simplifier-craft"]
            self.assertEqual(len(st2["filed_fingerprints"]), 1)
            # Re-running with working tracker deduplicates the 1st item via persisted fingerprint and files only the 2nd
            fail_mode_file.write_text("none", encoding="utf-8")
            res3 = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--force", "--json"],
            )
            self.assertEqual(res3.exit_code, 0, res3.output)
            rec3 = json.loads(res3.output)[0]
            self.assertEqual(rec3["filed_count"], 1)
            self.assertIn("Second actionable fix", rec3["filed"][0]["title"])

    def test_watched_local_repo_under_home_dir_relativizes_cleanly_without_false_private_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            watched_home_repo = "/home/alice/repos/demo-app"
            reply = {
                "summary": "Checked demo-app.",
                "findings": [
                    {
                        "title": "Eliminate idle poll in demo-app",
                        "repo": watched_home_repo,
                        "severity": "high",
                        "description": f"Timer runs every 2s in {watched_home_repo}/src/loop.py",
                        "acceptance": f"Zero DB opens in {watched_home_repo}/tests/test_loop.py",
                    },
                    {
                        "title": "Unrelated home path leak",
                        "repo": watched_home_repo,
                        "severity": "low",
                        "description": "Saw /home/alice/other-secret/notes.txt",
                        "acceptance": "ok",
                    },
                ],
            }
            overlay, _, db_path, _, notify_capture = self._setup_env(root, runner_reply=reply)
            overlay.write_text(
                overlay.read_text(encoding="utf-8").replace(
                    f"repos = [{json.dumps(str(root / 'watched-repo'))}]",
                    f"repos = [{json.dumps(watched_home_repo)}]",
                ),
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]
            self.assertEqual(rec["outcome"], "completed")
            self.assertEqual(rec["filed_count"], 1)
            self.assertEqual(rec["filed"][0]["repo"], "demo-app")
            self.assertEqual([r["reason"] for r in rec["rejected"]], ["private_leak"])

            beads_text = db_path.read_text(encoding="utf-8")
            self.assertIn("demo-app/src/loop.py", beads_text)
            self.assertNotIn("/home/alice/", beads_text)
            self.assertNotIn("/home/alice/", notify_capture.read_text(encoding="utf-8"))

    def test_overlay_metadata_validated_against_private_and_forbidden_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reply = {
                "summary": "Found one issue.",
                "findings": [
                    {"title": "Tighten query plan", "repo": "example/public-app", "severity": "medium", "description": "clean", "acceptance": "ok"},
                ],
            }
            overlay, _, db_path, _, _ = self._setup_env(root, runner_reply=reply)
            # 1) Private persona/marker smuggled via overlay title_prefix
            ov_priv = root / "ov-priv.toml"
            ov_priv.write_text(
                overlay.read_text(encoding="utf-8")
                + '\nprivate_markers = ["SecretPersona"]\n\n[[patrols]]\nid = "custom-p"\nrole = "SecretPersona"\ntitle_prefix = "[SecretPersona]"\nprompt = "Audit."\n',
                encoding="utf-8",
            )
            cfg_priv = load_patrol_config(BASE_PATROLS_TOML, ov_priv)
            rec_priv = run_patrols(cfg_priv, patrol_id="custom-p", force=True)[0]
            self.assertEqual(rec_priv["filed_count"], 0)
            self.assertEqual(rec_priv["rejected"][0]["reason"], "private_leak")
            self.assertEqual(json.loads(db_path.read_text(encoding="utf-8"))["items"], [])

            # 2) Forbidden repo smuggled via overlay title_prefix
            ov_forb = root / "ov-forb.toml"
            ov_forb.write_text(
                overlay.read_text(encoding="utf-8")
                + '\n[[patrols]]\nid = "custom-f"\nrole = "craft"\ntitle_prefix = "[amplifier-core]"\nprompt = "Audit."\n',
                encoding="utf-8",
            )
            cfg_forb = load_patrol_config(BASE_PATROLS_TOML, ov_forb)
            rec_forb = run_patrols(cfg_forb, patrol_id="custom-f", force=True)[0]
            self.assertEqual(rec_forb["filed_count"], 0)
            self.assertEqual(rec_forb["rejected"][0]["reason"], "forbidden_repo")

    def test_two_patrol_shared_privacy_boundary_prevents_cross_patrol_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            priv_repo = "org/lab" + "_" + "personal"
            reply_priv = {
                "summary": "Filed private work.",
                "findings": [
                    {"title": "Refactor ProjectNebula runner", "repo": priv_repo, "severity": "medium", "description": "private work", "acceptance": "ok"},
                ],
            }
            overlay, _, _, reply_file, _ = self._setup_env(root, runner_reply=reply_priv)
            overlay.write_text(
                overlay.read_text(encoding="utf-8")
                + f"""
[[patrols]]
id = "evolution-lab"
repos = [{json.dumps(priv_repo)}]
private_repos = [{json.dumps(priv_repo)}]
private_markers = ["ProjectNebula"]

[[patrols]]
id = "user-sentinel"
repos = ["example/public-app"]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            # Patrol 1 files legitimate private finding
            rec_a = run_patrols(cfg, patrol_id="evolution-lab", force=True)[0]
            self.assertEqual(rec_a["filed_count"], 1)

            # Patrol 2 (public) runs next and tries to echo ProjectNebula into a public repo
            reply_file.write_text(
                json.dumps({
                    "summary": "Saw ProjectNebula",
                    "findings": [
                        {"title": "Expose ProjectNebula detail", "repo": "example/public-app", "severity": "low", "description": "echo", "acceptance": "ok"},
                    ],
                }),
                encoding="utf-8",
            )
            rec_b = run_patrols(cfg, patrol_id="user-sentinel", force=True)[0]
            self.assertEqual(rec_b["filed_count"], 0)
            self.assertEqual(rec_b["rejected"][0]["reason"], "private_leak")
            # Shared active titles passed into Patrol 2's prompt were also sanitized
            prompt_b = (root / "prompt.txt").read_text(encoding="utf-8")
            self.assertNotIn("ProjectNebula", prompt_b)
            self.assertNotIn("ProjectNebula", json.dumps(rec_b))

    def test_error_paths_forbidden_match_and_unchecked_tracker_id_are_sanitized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tok = "ghp_abcdefghijklmnopqrstuvwxyz123456"
            reply = {
                "summary": "ok",
                "findings": [
                    {"title": "Block overlay forbidden repo", "repo": "org/secret-core", "severity": "high", "description": "no", "acceptance": "no"},
                    {"title": "Valid public finding", "repo": "example/public-app", "severity": "medium", "description": "ok", "acceptance": "ok"},
                ],
            }
            overlay, _, db_path, _, notify_capture = self._setup_env(root, runner_reply=reply)
            overlay.write_text(
                'forbidden_repos = ["org/secret-core"]\nprivate_markers = ["SecretCodename"]\nnotify_visibility = "public"\n'
                + overlay.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            # 1) Tracker returns noisy stdout with secret + path on add -> item ID strictly validated as "filed"
            _write_script(
                root / "fake-tracker.py",
                f"""
import json, sys
args = sys.argv[1:]
if args[0] == "list":
    print(json.dumps({{"items": []}}))
elif args[0] == "add":
    print("noisy_out {tok} /home/alice/SecretCodename")
""",
            )
            runner = CliRunner()
            res = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--json"],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            rec = json.loads(res.output)[0]
            self.assertEqual(rec["filed"][0]["id"], "filed")
            for blob in (res.output, notify_capture.read_text(encoding="utf-8"), (root / "patrol-state.json").read_text(encoding="utf-8")):
                self.assertNotIn("secret-core", blob)
                self.assertNotIn("SecretCodename", blob)
                self.assertNotIn("/home/alice/", blob)
                self.assertNotIn(tok, blob)

            # 2) Runner fails with stderr containing secret, home path, and private marker -> sanitized everywhere
            notify_capture.unlink()
            _write_script(
                root / "runner.py",
                f'import sys; sys.stderr.write("Traceback /home/alice/SecretCodename {tok}\\n"); sys.exit(2)\n',
            )
            res_err = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--force", "--json"],
            )
            self.assertEqual(res_err.exit_code, 1, res_err.output)
            for blob in (res_err.output, notify_capture.read_text(encoding="utf-8"), (root / "patrol-state.json").read_text(encoding="utf-8")):
                self.assertNotIn("SecretCodename", blob)
                self.assertNotIn("/home/alice/", blob)
                self.assertNotIn(tok, blob)

            # 3) Tracker list fails with private stderr -> sanitized everywhere
            notify_capture.unlink()
            _write_script(
                root / "fake-tracker.py",
                f'import sys; sys.stderr.write("db err /home/alice/SecretCodename {tok}\\n"); sys.exit(1)\n',
            )
            res_list = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "simplifier-craft", "--force", "--json"],
            )
            self.assertEqual(res_list.exit_code, 1, res_list.output)
            for blob in (res_list.output, notify_capture.read_text(encoding="utf-8")):
                self.assertNotIn("SecretCodename", blob)
                self.assertNotIn("/home/alice/", blob)
                self.assertNotIn(tok, blob)

    def test_state_path_and_symlink_inside_forbidden_repo_rejected_for_run_dry_run_and_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            core_repo = root / "amplifier-core"
            _init_git_repo(core_repo)
            before_files = sorted(p.relative_to(core_repo) for p in core_repo.rglob("*"))

            # Direct state_path inside amplifier-core AND symlink pointing into amplifier-core
            symlink_dir = root / "link-to-core"
            symlink_dir.symlink_to(core_repo)

            runner = CliRunner()
            for state_target in (core_repo / "patrol-state.json", symlink_dir / "patrol-state.json"):
                ov = root / f"ov-{state_target.parent.name}.toml"
                ov.write_text(f'state_path = {json.dumps(str(state_target))}\n', encoding="utf-8")
                with self.assertRaises(PatrolConfigError):
                    load_patrol_config(BASE_PATROLS_TOML, ov)
                for args in (
                    ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(ov), "--patrol", "simplifier-craft"],
                    ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(ov), "--patrol", "simplifier-craft", "--dry-run"],
                    ["patrol", "reset", str(BASE_PATROLS_TOML), "--overlay", str(ov), "--patrol", "simplifier-craft"],
                ):
                    res = runner.invoke(cli_main, args)
                    self.assertNotEqual(res.exit_code, 0)

            after_files = sorted(p.relative_to(core_repo) for p in core_repo.rglob("*"))
            self.assertEqual(after_files, before_files)

    def test_patrol_filed_title_includes_repo_and_routes_without_manual_edits(self) -> None:
        from agent_pack import patrols, worker as worker_mod

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            added_records: list[dict[str, str]] = []
            tracker = root / "fake-tracker.py"
            tracker_log = root / "added.jsonl"
            tracker.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                f"log = pathlib.Path({json.dumps(str(tracker_log))})\n"
                "if sys.argv[1] == 'list':\n"
                "    print(json.dumps({'items': []}))\n"
                "elif sys.argv[1] == 'add':\n"
                "    desc = sys.argv[sys.argv.index('--description') + 1]\n"
                "    title = sys.argv[-1]\n"
                "    with log.open('a', encoding='utf-8') as fh:\n"
                "        fh.write(json.dumps({'title': title, 'description': desc}) + '\\n')\n"
                "    print(json.dumps({'id': 'demo-1'}))\n",
                encoding="utf-8",
            )
            tracker.chmod(0o755)
            runner_script = root / "runner.py"
            runner_script.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                "print(json.dumps({'summary': 'ok', 'findings': ["
                "{'title': 'Tighten lock file mode', 'repo': 'org/packs-repo', 'severity': 'medium', 'description': 'Mode 0664', 'acceptance': 'Mode 0600'},"
                "{'title': 'Already mentions org/web-client', 'repo': 'org/web-client', 'severity': 'low', 'description': 'Trim CSS', 'acceptance': 'Clean'}"
                "]}))\n",
                encoding="utf-8",
            )
            runner_script.chmod(0o755)
            ov = root / "overlay.toml"
            ov.write_text(
                f'project = "demo"\n'
                f'work_tracker_bin = {json.dumps(str(tracker))}\n'
                f'state_path = {json.dumps(str(root / "state.json"))}\n'
                f'workdir = {json.dumps(str(root))}\n'
                f'runner_cmd = [{json.dumps(sys.executable)}, {json.dumps(str(runner_script))}]\n'
                '[[patrols]]\nid = "user-sentinel"\nrepos = ["org/packs-repo", "org/web-client"]\n',
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, ov)
            rec = patrols.run_patrol(cfg, next(p for p in cfg.patrols if p.id == "user-sentinel"), force=True)
            self.assertEqual(rec["filed_count"], 2)
            added_records = [json.loads(ln) for ln in tracker_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertTrue(added_records[0]["title"].endswith("(org/packs-repo)"))
            # Should not duplicate repo suffix when already present in the title
            self.assertFalse(added_records[1]["title"].endswith("(org/web-client)"))

            wcfg = worker_mod.WorkerConfig(
                project="demo", actor="worker", runtime_bin="rt", runtime_home=None,
                worktree_root=root, forbidden_repos=worker_mod.ALWAYS_FORBIDDEN, default_route="unified",
                routes=(
                    worker_mod.Route(name="unified", repo_path=root, match_repo="org/unified", match_prefixes=("[Perf]", "[Security]")),
                    worker_mod.Route(name="packs", repo_path=root, match_repo="org/packs-repo", match_prefixes=("[Packs]",)),
                    worker_mod.Route(name="web", repo_path=root, match_repo="org/web-client", match_prefixes=("[Web UI]",)),
                ),
            )
            r0 = worker_mod.select_route(wcfg, {"title": added_records[0]["title"], "description": added_records[0]["description"], "repos": []})
            r1 = worker_mod.select_route(wcfg, {"title": added_records[1]["title"], "description": added_records[1]["description"], "repos": []})
            self.assertEqual(r0.name if r0 else None, "packs")
            self.assertEqual(r1.name if r1 else None, "web")

    @unittest.skipUnless(os.name == "posix", "POSIX file mode semantics")
    def test_file_lock_enforces_0600_for_new_and_preexisting_permissive_lock_files(self) -> None:
        from agent_pack import patrols

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old_umask = os.umask(0o002)
            try:
                # 1) Direct _file_lock: newly created lock file gets 0600 despite permissive umask
                new_lock = root / "direct-new.lock"
                with patrols._file_lock(new_lock, nonblocking=True) as acquired:
                    self.assertTrue(acquired)
                    self.assertEqual(stat.S_IMODE(new_lock.stat().st_mode), 0o600)
                    # Contention check still works while held
                    with patrols._file_lock(new_lock, nonblocking=True) as second:
                        self.assertFalse(second)
                self.assertEqual(stat.S_IMODE(new_lock.stat().st_mode), 0o600)

                # 2) Direct _file_lock: pre-existing 0664 lock file is tightened via fchmod to 0600
                permissive_lock = root / "direct-existing.lock"
                permissive_lock.write_bytes(b"")
                os.chmod(permissive_lock, 0o664)
                self.assertEqual(stat.S_IMODE(permissive_lock.stat().st_mode), 0o664)
                with patrols._file_lock(permissive_lock, nonblocking=False) as acquired:
                    self.assertTrue(acquired)
                    self.assertEqual(stat.S_IMODE(permissive_lock.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(permissive_lock.stat().st_mode), 0o600)

                # 3) End-to-end run_patrol & _update_patrol_state: newly created run & state locks are 0600
                overlay, _, _, _, _ = self._setup_env(root)
                cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
                patrol = next(p for p in cfg.patrols if p.id == "simplifier-craft")
                state_lock = cfg.state_path.with_suffix(cfg.state_path.suffix + ".lock")
                run_lock = cfg.state_path.parent / f".{cfg.state_path.name}.{patrol.id}.run.lock"

                rec = patrols.run_patrol(cfg, patrol, force=True)
                self.assertEqual(rec["outcome"], "completed")
                self.assertEqual(stat.S_IMODE(run_lock.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(state_lock.stat().st_mode), 0o600)

                # 4) Pre-existing 0664 run & state lock files are tightened to 0600 by run_patrol
                os.chmod(run_lock, 0o664)
                os.chmod(state_lock, 0o664)
                self.assertEqual(stat.S_IMODE(run_lock.stat().st_mode), 0o664)
                self.assertEqual(stat.S_IMODE(state_lock.stat().st_mode), 0o664)

                rec2 = patrols.run_patrol(cfg, patrol, force=True)
                self.assertEqual(rec2["outcome"], "completed")
                self.assertEqual(stat.S_IMODE(run_lock.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(state_lock.stat().st_mode), 0o600)

                # 5) Pre-existing 0664 state lock file is tightened to 0600 by _update_patrol_state directly
                os.chmod(state_lock, 0o664)
                self.assertEqual(stat.S_IMODE(state_lock.stat().st_mode), 0o664)
                patrols._update_patrol_state(cfg, patrol.id, lambda cur: cur)
                self.assertEqual(stat.S_IMODE(state_lock.stat().st_mode), 0o600)
            finally:
                os.umask(old_umask)

    def test_open_investigation_mode_and_docker_ro_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-app"
            priv_repo = root / ("vault" + "-personal")
            core_repo = root / "amplifier-core"
            _init_git_repo(pub_repo)
            _init_git_repo(priv_repo)
            _init_git_repo(core_repo)
            db_path = root / "beads.json"
            db_path.write_text(json.dumps({"items": []}), encoding="utf-8")
            tracker = _make_fake_tracker(root, db_path)
            env_file = root / "llm.env"
            env_file.write_text("OPENAI_API_KEY=sk-test-1234567890\n", encoding="utf-8")
            env_file.chmod(0o600)

            # 1) Invalid investigation_mode, docker without sandbox_image, or mounting amplifier-core fail fast.
            for label, extra in (
                ("bad mode", 'investigation_mode = "yolo"\n'),
                ("docker missing image", 'sandbox = "docker"\n'),
                ("docker forbidden repo", f'sandbox = "docker"\nsandbox_image = "img:1"\nrepos = [{json.dumps(str(core_repo))}]\n'),
            ):
                ov = root / f"bad-{label.replace(' ', '_')}.toml"
                ov.write_text(f'state_path = {json.dumps(str(root / "st.json"))}\n{extra}', encoding="utf-8")
                with self.subTest(label), self.assertRaises(PatrolConfigError):
                    load_patrol_config(BASE_PATROLS_TOML, ov)

            # 2) Open-ended Docker patrol mounts only public watched repos strictly :ro, uses ephemeral /workspace tmpfs,
            #    skips canned precheck when precheck = "", preserves guardrails (forbidden/depth/cap), and reports mode in status.
            docker_calls = root / "docker_calls.json"
            captured_prompt = root / "docker_prompt.txt"
            reply_obj = {
                "summary": "Open investigation complete.",
                "findings": [
                    {"title": "Skip core", "repo": "microsoft/amplifier-core", "severity": "high", "description": "no", "acceptance": "no"},
                    {"title": "[Patrol] Recursive", "repo": "public-app", "severity": "low", "description": "no", "acceptance": "no"},
                    {"title": "Drop unused retry loop", "repo": "public-app", "severity": "medium", "description": "Dead branch in worker", "acceptance": "Tests pass"},
                    {"title": "Second capped finding", "repo": "public-app", "severity": "low", "description": "extra", "acceptance": "ok"},
                ],
            }
            reply_lit = json.dumps(json.dumps(reply_obj))
            fake_docker = _write_script(
                root / "fake-docker.py",
                f"""
import json, sys
from pathlib import Path
calls_p = Path({str(docker_calls)!r})
calls = json.loads(calls_p.read_text()) if calls_p.exists() else []
args = sys.argv[1:]
calls.append(args)
calls_p.write_text(json.dumps(calls))
if args and args[0] == "info":
    print(json.dumps(["name=rootless"]))
    sys.exit(0)
if args and args[0] == "rm":
    sys.exit(0)
reply_text = {reply_lit}
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"sessionId": "d1", "modes": {{"currentModeId": "workspace", "availableModes": [{{"id": "workspace"}}]}}}}}}), flush=True)
    elif m == "session/prompt":
        Path({str(captured_prompt)!r}).write_text(msg["params"]["prompt"][0]["text"], encoding="utf-8")
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"update": {{"sessionUpdate": "agent_message_chunk", "content": {{"text": reply_text}}}}}}}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"stopReason": "end_turn"}}}}), flush=True)
        break
""",
            )
            ov = root / "open-docker.toml"
            ov.write_text(
                f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(tracker))}
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
max_items_per_run = 1

[[patrols]]
id = "simplifier-craft"
investigation_mode = "open"
precheck = ""
sandbox = "docker"
sandbox_image = "patrol-sandbox:v1"
sandbox_docker_bin = {json.dumps(str(fake_docker))}
sandbox_env_file = {json.dumps(str(env_file))}
repos = [{json.dumps(str(pub_repo))}, {json.dumps(str(priv_repo))}]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, ov)
            st_row = next(r for r in patrol_status(cfg) if r["id"] == "simplifier-craft")
            self.assertEqual((st_row["investigation_mode"], st_row["sandbox"]), ("open", "docker"))

            rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]
            self.assertEqual((rec["outcome"], rec["investigation_mode"], rec["filed_count"]), ("completed", "open", 1))
            self.assertEqual({r["reason"] for r in rec["rejected"]}, {"forbidden_repo", "depth_limit", "capped"})
            calls = json.loads(docker_calls.read_text(encoding="utf-8"))
            self.assertEqual([c[0] for c in calls], ["info", "run"])
            run_argv = calls[1]
            self.assertIn("--tmpfs", run_argv)
            self.assertIn("/workspace:rw,size=256m", run_argv)
            self.assertIn(f"{pub_repo.resolve()}:/repos/0-public-app:ro", run_argv)
            self.assertFalse(any("vault" in a for a in run_argv), "private repo must not be mounted in public mode")
            prompt_text = captured_prompt.read_text(encoding="utf-8")
            self.assertIn("Open-ended read-only investigation mode", prompt_text)
            self.assertIn("/repos/0-public-app", prompt_text)
            self.assertNotIn("<precheck_output>", prompt_text)

    def _assert_valid_phase_timings(self, rec: dict) -> None:
        for key in ("elapsed_s", "precheck_s", "runner_s"):
            val = rec[key]
            self.assertIsInstance(val, float)
            self.assertNotIsInstance(val, bool)
            self.assertTrue(math.isfinite(val), f"{key} must be finite: {val!r}")
            self.assertGreaterEqual(val, 0.0)
        self.assertGreaterEqual(rec["elapsed_s"], round(rec["precheck_s"] + rec["runner_s"], 3))

    def test_phase_latency_telemetry_completed_dry_run_and_public_sanitization(self) -> None:
        from agent_pack import patrols

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reply = {
                "summary": "Found one optimization.",
                "findings": [
                    {"title": "Reduce WAL churn", "repo": "example/app", "severity": "medium", "description": "desc", "acceptance": "acc"},
                ],
            }
            overlay, _, _, _, notify_capture = self._setup_env(root, runner_reply=reply)
            # Aggressive private_markers matching duration key substrings must NOT corrupt schema keys in public mode.
            overlay.write_text(
                'notify_visibility = "public"\nprivate_markers = ["precheck", "runner", "elapsed"]\n'
                + overlay.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)

            # Before first run, patrol_status surfaces None for persisted phase durations.
            before_row = next(r for r in patrol_status(cfg) if r["id"] == "simplifier-craft")
            self.assertEqual((before_row["last_elapsed_s"], before_row["last_precheck_s"], before_row["last_runner_s"]), (None, None, None))

            real_monotonic = patrols.time.monotonic
            offset = [0.0]

            def wrap_timed(fn, delta_s: float):
                def _wrapped(*args, **kwargs):
                    offset[0] += delta_s
                    return fn(*args, **kwargs)
                return _wrapped

            # 1) dry_run records phase durations in sanitized record without creating patrol-state.json.
            with (
                mock.patch.object(patrols.time, "monotonic", side_effect=lambda: real_monotonic() + offset[0]),
                mock.patch.object(patrols, "_run_precheck", side_effect=wrap_timed(patrols._run_precheck, 1.25)),
                mock.patch.object(patrols, "_invoke_runner", side_effect=wrap_timed(patrols._invoke_runner, 4.5)),
            ):
                dry_rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True, dry_run=True)[0]
            self.assertEqual(dry_rec["outcome"], "dry_run")
            self._assert_valid_phase_timings(dry_rec)
            self.assertGreaterEqual(dry_rec["precheck_s"], 1.25)
            self.assertGreaterEqual(dry_rec["runner_s"], 4.5)
            self.assertGreaterEqual(dry_rec["elapsed_s"], 5.75)
            self.assertFalse(cfg.state_path.exists())

            # 2) Completed run persists last_* phase durations in patrol-state.json and surfaces them in patrol_status & CLI JSON.
            with (
                mock.patch.object(patrols.time, "monotonic", side_effect=lambda: real_monotonic() + offset[0]),
                mock.patch.object(patrols, "_run_precheck", side_effect=wrap_timed(patrols._run_precheck, 1.5)),
                mock.patch.object(patrols, "_invoke_runner", side_effect=wrap_timed(patrols._invoke_runner, 3.25)),
            ):
                rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]
            self.assertEqual(rec["outcome"], "completed")
            self._assert_valid_phase_timings(rec)
            self.assertGreaterEqual(rec["precheck_s"], 1.5)
            self.assertLess(rec["precheck_s"], 3.0)
            self.assertGreaterEqual(rec["runner_s"], 3.25)
            self.assertLess(rec["runner_s"], 5.0)
            self.assertGreaterEqual(rec["elapsed_s"], 4.75)

            state = json.loads(cfg.state_path.read_text(encoding="utf-8"))["patrols"]["simplifier-craft"]
            self.assertEqual((state["last_elapsed_s"], state["last_precheck_s"], state["last_runner_s"]), (rec["elapsed_s"], rec["precheck_s"], rec["runner_s"]))

            status_row = next(r for r in patrol_status(cfg) if r["id"] == "simplifier-craft")
            self.assertEqual((status_row["last_elapsed_s"], status_row["last_precheck_s"], status_row["last_runner_s"]), (rec["elapsed_s"], rec["precheck_s"], rec["runner_s"]))

            cli_res = CliRunner().invoke(cli_main, ["patrol", "status", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--json"])
            self.assertEqual(cli_res.exit_code, 0, cli_res.output)
            cli_row = next(r for r in json.loads(cli_res.output) if r["id"] == "simplifier-craft")
            self.assertEqual((cli_row["last_elapsed_s"], cli_row["last_precheck_s"], cli_row["last_runner_s"]), (rec["elapsed_s"], rec["precheck_s"], rec["runner_s"]))

            notify_payload = json.loads(notify_capture.read_text(encoding="utf-8"))
            self.assertEqual((notify_payload["elapsed_s"], notify_payload["precheck_s"], notify_payload["runner_s"]), (rec["elapsed_s"], rec["precheck_s"], rec["runner_s"]))

    def test_phase_latency_telemetry_open_mode_partial_failure_and_corrupt_state(self) -> None:
        from agent_pack import patrols

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            overlay, _, _, reply_file, _ = self._setup_env(root)
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)

            # 1) Open-mode patrol without precheck records precheck_s == 0.0 and runner_s > 0.
            open_ov = root / "open-mode.toml"
            open_ov.write_text(
                f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(root / "fake-tracker.py"))}
state_path = {json.dumps(str(root / "open-state.json"))}
runner_cmd = [{json.dumps(str(root / "runner.py"))}]

[[patrols]]
id = "evolution-lab"
investigation_mode = "open"
precheck = ""
""",
                encoding="utf-8",
            )
            open_cfg = load_patrol_config(BASE_PATROLS_TOML, open_ov)
            real_monotonic = patrols.time.monotonic
            real_runner = patrols._invoke_runner
            offset = [0.0]

            def timed_runner(*args, **kwargs):
                offset[0] += 2.5
                return real_runner(*args, **kwargs)

            with (
                mock.patch.object(patrols.time, "monotonic", side_effect=lambda: real_monotonic() + offset[0]),
                mock.patch.object(patrols, "_invoke_runner", side_effect=timed_runner),
            ):
                open_rec = run_patrols(open_cfg, patrol_id="evolution-lab", force=True)[0]
            self.assertEqual(open_rec["outcome"], "completed")
            self._assert_valid_phase_timings(open_rec)
            self.assertEqual(open_rec["precheck_s"], 0.0)
            self.assertGreaterEqual(open_rec["runner_s"], 2.5)
            open_st = next(r for r in patrol_status(open_cfg) if r["id"] == "evolution-lab")
            self.assertEqual((open_st["last_elapsed_s"], open_st["last_precheck_s"], open_st["last_runner_s"]), (open_rec["elapsed_s"], 0.0, open_rec["runner_s"]))

            # 2) partial_failure records and persists phase durations.
            reply_file.write_text(
                json.dumps({
                    "summary": "Two findings",
                    "findings": [
                        {"title": "Partial first fix", "repo": "example/app", "severity": "medium", "description": "d1", "acceptance": "a1"},
                        {"title": "Partial second fix", "repo": "example/app", "severity": "medium", "description": "d2", "acceptance": "a2"},
                    ],
                }),
                encoding="utf-8",
            )
            add_count = root / "add-count.txt"
            _write_script(
                root / "fake-tracker.py",
                f"""
import json, sys
from pathlib import Path
args = sys.argv[1:]
if args[0] == "list":
    print(json.dumps({{"items": []}}))
elif args[0] == "add":
    c_path = Path({str(add_count)!r})
    n = int(c_path.read_text()) if c_path.exists() else 0
    n += 1
    c_path.write_text(str(n))
    if n == 2:
        sys.stderr.write("db busy\\n")
        sys.exit(1)
    print(json.dumps({{"id": f"demo_council-{{n:03d}}"}}))
""",
            )
            part_rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]
            self.assertEqual(part_rec["outcome"], "partial_failure")
            self._assert_valid_phase_timings(part_rec)
            part_state = json.loads(cfg.state_path.read_text(encoding="utf-8"))["patrols"]["simplifier-craft"]
            self.assertEqual(
                (part_state["last_elapsed_s"], part_state["last_precheck_s"], part_state["last_runner_s"]),
                (part_rec["elapsed_s"], part_rec["precheck_s"], part_rec["runner_s"]),
            )

            # 3) Corrupt persisted durations in patrol-state.json are safely ignored by patrol_status.
            raw_state = json.loads(cfg.state_path.read_text(encoding="utf-8"))
            raw_state["patrols"]["simplifier-craft"]["last_elapsed_s"] = -1.0
            raw_state["patrols"]["simplifier-craft"]["last_precheck_s"] = "bad"
            raw_state["patrols"]["simplifier-craft"]["last_runner_s"] = True
            cfg.state_path.write_text(json.dumps(raw_state), encoding="utf-8")
            bad_row = next(r for r in patrol_status(cfg) if r["id"] == "simplifier-craft")
            self.assertEqual((bad_row["last_elapsed_s"], bad_row["last_precheck_s"], bad_row["last_runner_s"]), (None, None, None))

    def test_phase_latency_telemetry_on_runner_error_timeout_and_tracker_error(self) -> None:
        from agent_pack import patrols

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            overlay, _, _, _, notify_capture = self._setup_env(root)
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)

            # 1) Runner exits non-zero: both precheck_s and runner_s are measured and persisted on error.
            _write_script(root / "runner.py", 'import sys; sys.stderr.write("runner crash\\n"); sys.exit(2)\n')
            real_monotonic = patrols.time.monotonic
            real_precheck = patrols._run_precheck
            real_runner = patrols._invoke_runner
            offset = [0.0]

            def timed_precheck(*args, **kwargs):
                offset[0] += 0.75
                return real_precheck(*args, **kwargs)

            def timed_runner(*args, **kwargs):
                offset[0] += 3.25
                return real_runner(*args, **kwargs)

            # dry_run runner error still emits timings without mutating patrol-state.json.
            with (
                mock.patch.object(patrols.time, "monotonic", side_effect=lambda: real_monotonic() + offset[0]),
                mock.patch.object(patrols, "_run_precheck", side_effect=timed_precheck),
                mock.patch.object(patrols, "_invoke_runner", side_effect=timed_runner),
            ):
                dry_err = run_patrols(cfg, patrol_id="simplifier-craft", force=True, dry_run=True)[0]
            self.assertEqual(dry_err["outcome"], "error")
            self._assert_valid_phase_timings(dry_err)
            self.assertGreaterEqual(dry_err["precheck_s"], 0.75)
            self.assertGreaterEqual(dry_err["runner_s"], 3.25)
            self.assertFalse(cfg.state_path.exists())

            with (
                mock.patch.object(patrols.time, "monotonic", side_effect=lambda: real_monotonic() + offset[0]),
                mock.patch.object(patrols, "_run_precheck", side_effect=timed_precheck),
                mock.patch.object(patrols, "_invoke_runner", side_effect=timed_runner),
            ):
                err_rec = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]

            self.assertEqual(err_rec["outcome"], "error")
            self._assert_valid_phase_timings(err_rec)
            self.assertGreaterEqual(err_rec["precheck_s"], 0.75)
            self.assertGreaterEqual(err_rec["runner_s"], 3.25)

            err_state = json.loads(cfg.state_path.read_text(encoding="utf-8"))["patrols"]["simplifier-craft"]
            self.assertEqual(err_state["last_outcome"], "error")
            self.assertEqual((err_state["last_elapsed_s"], err_state["last_precheck_s"], err_state["last_runner_s"]), (err_rec["elapsed_s"], err_rec["precheck_s"], err_rec["runner_s"]))

            status_row = next(r for r in patrol_status(cfg) if r["id"] == "simplifier-craft")
            self.assertEqual(status_row["last_outcome"], "error")
            self.assertEqual((status_row["last_elapsed_s"], status_row["last_precheck_s"], status_row["last_runner_s"]), (err_rec["elapsed_s"], err_rec["precheck_s"], err_rec["runner_s"]))

            # 2) Real runner timeout (unmocked monotonic clock) attributes timeout wait to runner_s and persists state.
            _write_script(root / "runner.py", "import time; time.sleep(5)\n")
            timeout_ov = root / "timeout.overlay.toml"
            timeout_ov.write_text(overlay.read_text(encoding="utf-8") + "\ntimeout_s = 0.25\n", encoding="utf-8")
            timeout_cfg = load_patrol_config(BASE_PATROLS_TOML, timeout_ov)
            to_rec = run_patrols(timeout_cfg, patrol_id="simplifier-craft", force=True)[0]
            self.assertEqual(to_rec["outcome"], "error")
            self.assertIn("timed out", to_rec["error"])
            self._assert_valid_phase_timings(to_rec)
            self.assertGreaterEqual(to_rec["runner_s"], 0.2)
            to_row = next(r for r in patrol_status(timeout_cfg) if r["id"] == "simplifier-craft")
            self.assertEqual(
                (to_row["last_elapsed_s"], to_row["last_precheck_s"], to_row["last_runner_s"]),
                (to_rec["elapsed_s"], to_rec["precheck_s"], to_rec["runner_s"]),
            )
            self.assertTrue(notify_capture.is_file())

            # 3) Tracker list failure returns error record with finite non-negative timings and zeroed precheck_s/runner_s.
            _write_script(root / "fake-tracker.py", 'import sys; sys.stderr.write("tracker down\\n"); sys.exit(1)\n')
            list_err = run_patrols(cfg, patrol_id="simplifier-craft", force=True)[0]
            self.assertEqual(list_err["outcome"], "error")
            self._assert_valid_phase_timings(list_err)
            self.assertEqual((list_err["precheck_s"], list_err["runner_s"]), (0.0, 0.0))


if __name__ == "__main__":
    unittest.main()

"""Focused tests for built-in council patrol prechecks (drift, craft, trace, sentinel) and Vigil ACP runner."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from click.testing import CliRunner

from agent_pack.cli import main as cli_main
import agent_pack.patrol_prechecks as patrol_prechecks_mod
from agent_pack.patrol_prechecks import (
    run_craft_precheck,
    run_drift_precheck,
    run_sentinel_precheck,
    run_trace_precheck,
)
from agent_pack.patrols import (
    PatrolConfigError,
    PatrolError,
    load_patrol_config,
    resolve_vigil_bin,
    run_patrol_precheck,
    run_patrols,
    run_vigil_prompt,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE_PATROLS_TOML = REPO_ROOT / "teams" / "ecosystem-council" / "patrols.base.toml"
GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
}


def _write_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


def _git_env() -> dict[str, str]:
    return {**os.environ, **GIT_ENV}


def _init_repo(path: Path, *, origin: str | None = None) -> str:
    path.mkdir(parents=True, exist_ok=True)
    env = _git_env()
    subprocess.run(["git", "init", "-q"], cwd=path, check=True, env=env)
    (path / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=path, check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "initial commit"], cwd=path, check=True, env=env)
    if origin:
        subprocess.run(["git", "remote", "add", "origin", origin], cwd=path, check=True, env=env)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=path, text=True).strip()


def _commit_file(path: Path, rel: str, content: str, message: str) -> str:
    env = _git_env()
    target = path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", rel], cwd=path, check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=path, check=True, env=env)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=path, text=True).strip()


def _make_fake_tracker(path: Path, db_path: Path) -> Path:
    return _write_script(
        path,
        f"""
import json, sys
from pathlib import Path
db = Path({str(db_path)!r})
args = sys.argv[1:]
data = json.loads(db.read_text(encoding="utf-8")) if db.is_file() else {{"items": []}}
if args[0] == "list":
    print(json.dumps({{"project": "demo_council", "items": data["items"]}}))
elif args[0] == "add":
    item = {{"id": f"demo_council-{{len(data['items']) + 1:03d}}", "title": args[-1], "status": "open"}}
    data["items"].append(item)
    db.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(json.dumps(item))
else:
    sys.exit(2)
""",
    )


def _make_fake_gh(path: Path, responses_by_repo: dict[str, list[dict]]) -> Path:
    return _write_script(
        path,
        f"""
import json, sys
data = {json.dumps(responses_by_repo)}
args = sys.argv[1:]
repo = args[args.index("--repo") + 1] if "--repo" in args else ""
print(json.dumps(data.get(repo, [])))
""",
    )


class PatrolPrechecksAndVigilRunnerTests(unittest.TestCase):
    def test_public_base_patrol_files_contain_zero_private_paths_or_hardcodes(self) -> None:
        public_files = (
            BASE_PATROLS_TOML,
            REPO_ROOT / "src" / "agent_pack" / "patrols.py",
            REPO_ROOT / "src" / "agent_pack" / "patrol_prechecks.py",
        )
        forbidden_re = re.compile(
            r"/home/[a-z0-9._-]+/|/Users/[a-z0-9._-]+/|C0[A-Z0-9]{8,}",
            re.IGNORECASE,
        )
        for fp in public_files:
            text = fp.read_text(encoding="utf-8")
            # Strip regex pattern literals that intentionally detect user home directories
            scrubbed = "\n".join(ln for ln in text.splitlines() if "HOME_PATH_RE" not in ln)
            self.assertIsNone(forbidden_re.search(scrubbed), f"unexpected private path/channel match in {fp}")

    def test_drift_precheck_pin_drift_commits_inventory_and_prs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            backend = root / "backend"
            web = root / "web"
            _init_repo(backend, origin="https://github.com/example/backend.git")
            rev1 = _init_repo(web, origin="https://github.com/example/web.git")
            _commit_file(web, "app.js", "v2\n", "feat: add panel")
            rev3 = _commit_file(web, "app.js", "v3\n", "fix: debounce search")

            # Pin backend to rev1 of web
            _commit_file(
                backend,
                "components/web.source.json",
                json.dumps({"source": {"revision": rev1}}),
                "chore: pin web client",
            )
            # Outside file to verify path traversal in pin_file is rejected
            (root / "escape.json").write_text(json.dumps({"source": {"revision": rev1}}), encoding="utf-8")

            tools_dir = root / "overlay-tools"
            tools_dir.mkdir()
            (tools_dir / "helper_a.py").write_text("# py\n", encoding="utf-8")
            (tools_dir / "probe.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (tools_dir / "notes.txt").write_text("ignored\n", encoding="utf-8")

            pub_dir = root / "public-mods"
            pub_dir.mkdir()
            (pub_dir / "patrols.py").write_text("# mod\n", encoding="utf-8")
            (pub_dir / "patrol_prechecks.py").write_text("# mod\n", encoding="utf-8")

            fake_gh = _make_fake_gh(
                root / "fake-gh.py",
                {
                    "example/backend": [{"number": 12, "title": "Update pin", "createdAt": "2027-01-01T00:00:00Z", "headRefName": "chore/pin"}],
                    "example/web": [],
                },
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}

[[patrols]]
id = "intent-steward"
repos = [{json.dumps(str(backend))}, {json.dumps(str(web))}]

[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
overlay_tools_dir = "./overlay-tools"
public_modules_dir = "./public-mods"
pin_checks = [
  {{ source_repo = "example/backend", pin_file = "components/web.source.json", target_repo = "example/web", name = "web-pin" }},
  {{ source_repo = "example/backend", pin_file = "../escape.json", target_repo = "example/web", name = "blocked-traversal" }},
]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "intent-steward")
            res = run_drift_precheck(cfg, patrol)

            self.assertEqual(res["precheck"], "drift")
            self.assertEqual(len(res["pin_drift"]), 2)
            pin_ok = res["pin_drift"][0]
            self.assertEqual(pin_ok["name"], "web-pin")
            self.assertEqual(pin_ok["source_repo"], "example/backend")
            self.assertEqual(pin_ok["target_repo"], "example/web")
            self.assertEqual(pin_ok["pinned_revision"], rev1[:12])
            self.assertEqual(pin_ok["target_head"], rev3[:12])
            self.assertEqual(pin_ok["status"], "lagging")
            self.assertEqual(pin_ok["unpinned_commit_count"], 2)
            self.assertTrue(any("debounce search" in c for c in pin_ok["unpinned_commits"]))

            # Path traversal pin_file must not read ../escape.json
            pin_blocked = res["pin_drift"][1]
            self.assertEqual(pin_blocked["pinned_revision"], "")
            self.assertEqual(pin_blocked["status"], "pin_missing")
            self.assertEqual(pin_blocked["unpinned_commit_count"], 0)

            self.assertEqual(res["overlay_tools_candidates_for_public_promotion"], ["helper_a.py", "probe.sh"])
            self.assertEqual(res["public_modules"], ["patrol_prechecks.py", "patrols.py"])
            self.assertIn("example/backend", res["recent_commits"])
            self.assertEqual(res["open_prs"]["example/backend"][0]["number"], 12)

            # Verify CLI `agent-pack patrol precheck` returns the same payload
            cli = CliRunner().invoke(
                cli_main,
                ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "intent-steward"],
            )
            self.assertEqual(cli.exit_code, 0, cli.output)
            cli_payload = json.loads(cli.output)
            self.assertEqual(cli_payload["pin_drift"][0]["status"], "lagging")
            self.assertEqual(cli_payload["pin_drift"][0]["unpinned_commit_count"], 2)

    def test_drift_precheck_pin_status_covers_sync_lagging_stale_unknown_missing_and_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            backend = root / "backend"
            _init_repo(backend, origin="https://github.com/example/backend.git")

            # Target repo at commit B (ahead of A)
            target_ahead = root / "target-ahead"
            ahead_a = _init_repo(target_ahead, origin="https://github.com/example/target-ahead.git")
            ahead_b = _commit_file(target_ahead, "app.js", "v2\n", "feat: next commit")

            # Target repo checked out at older commit A while newer commit B exists in its object DB
            target_behind = root / "target-behind"
            behind_a = _init_repo(target_behind, origin="https://github.com/example/target-behind.git")
            behind_b = _commit_file(target_behind, "app.js", "v2\n", "feat: pinned newer commit")
            subprocess.run(["git", "checkout", "-q", behind_a], cwd=target_behind, check=True, env=_git_env())

            # Target repo at commit A without commit B in its object DB (un-fetched stale checkout)
            target_stale = root / "target-stale"
            stale_a = _init_repo(target_stale, origin="https://github.com/example/target-stale.git")
            remote_only = root / "remote-only"
            _init_repo(remote_only)
            unknown_b = _commit_file(remote_only, "app.js", "v2\n", "feat: only on remote")

            _commit_file(backend, "pins/in-sync-full.json", json.dumps({"source": {"revision": ahead_b}}), "pin full sync")
            _commit_file(backend, "pins/in-sync-short.json", json.dumps({"source": {"revision": ahead_b[:12]}}), "pin short sync")
            _commit_file(backend, "pins/lagging.json", json.dumps({"source": {"revision": ahead_a}}), "pin lagging")
            _commit_file(backend, "pins/behind-full.json", json.dumps({"source": {"revision": behind_b}}), "pin behind full")
            _commit_file(backend, "pins/behind-short.json", json.dumps({"source": {"revision": behind_b[:12]}}), "pin behind short")
            _commit_file(backend, "pins/unknown.json", json.dumps({"source": {"revision": unknown_b}}), "pin unknown rev")
            _commit_file(backend, "pins/empty-field.json", json.dumps({"source": {}}), "pin missing field")

            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}

[[patrols]]
id = "intent-steward"
repos = [
  {json.dumps(str(backend))},
  {json.dumps(str(target_ahead))},
  {json.dumps(str(target_behind))},
  {json.dumps(str(target_stale))},
]

[patrols.precheck_config]
include_github_prs = false
pin_checks = [
  {{ source_repo = "example/backend", pin_file = "pins/in-sync-full.json", target_repo = "example/target-ahead", name = "in-sync-full" }},
  {{ source_repo = "example/backend", pin_file = "pins/in-sync-short.json", target_repo = "example/target-ahead", name = "in-sync-short" }},
  {{ source_repo = "example/backend", pin_file = "pins/lagging.json", target_repo = "example/target-ahead", name = "lagging" }},
  {{ source_repo = "example/backend", pin_file = "pins/behind-full.json", target_repo = "example/target-behind", name = "behind-full" }},
  {{ source_repo = "example/backend", pin_file = "pins/behind-short.json", target_repo = "example/target-behind", name = "behind-short" }},
  {{ source_repo = "example/backend", pin_file = "pins/unknown.json", target_repo = "example/target-stale", name = "unknown-rev" }},
  {{ source_repo = "example/backend", pin_file = "pins/empty-field.json", target_repo = "example/target-ahead", name = "missing-field" }},
  {{ source_repo = "example/backend", pin_file = "pins/in-sync-full.json", target_repo = "example/not-checked-out", name = "missing-target-checkout" }},
  {{ source_repo = "example/not-checked-out", pin_file = "pins/in-sync-full.json", target_repo = "example/target-ahead", name = "missing-source-checkout" }},
]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "intent-steward")
            res = run_drift_precheck(cfg, patrol)
            by_name = {item["name"]: item for item in res["pin_drift"]}

            self.assertEqual(by_name["in-sync-full"]["status"], "in_sync")
            self.assertEqual(by_name["in-sync-full"]["unpinned_commit_count"], 0)
            self.assertEqual(by_name["in-sync-short"]["status"], "in_sync")
            self.assertEqual(by_name["in-sync-short"]["unpinned_commit_count"], 0)

            self.assertEqual(by_name["lagging"]["status"], "lagging")
            self.assertEqual(by_name["lagging"]["unpinned_commit_count"], 1)
            self.assertTrue(any("next commit" in c for c in by_name["lagging"]["unpinned_commits"]))

            self.assertEqual(by_name["behind-full"]["status"], "target_behind_pin")
            self.assertEqual(by_name["behind-full"]["target_head"], behind_a[:12])
            self.assertEqual(by_name["behind-full"]["pinned_revision"], behind_b[:12])
            self.assertEqual(by_name["behind-full"]["unpinned_commit_count"], 0)
            self.assertEqual(by_name["behind-short"]["status"], "target_behind_pin")
            self.assertEqual(by_name["behind-short"]["unpinned_commit_count"], 0)

            self.assertEqual(by_name["unknown-rev"]["status"], "pinned_revision_unknown")
            self.assertEqual(by_name["unknown-rev"]["target_head"], stale_a[:12])
            self.assertEqual(by_name["unknown-rev"]["pinned_revision"], unknown_b[:12])
            self.assertEqual(by_name["unknown-rev"]["unpinned_commit_count"], 0)

            self.assertEqual(by_name["missing-field"]["status"], "pin_missing")
            self.assertEqual(by_name["missing-field"]["pinned_revision"], "")
            self.assertEqual(by_name["missing-target-checkout"]["status"], "checkout_unavailable")
            self.assertEqual(by_name["missing-source-checkout"]["status"], "checkout_unavailable")

    def test_drift_precheck_pin_status_surfaces_git_error_on_unborn_head_and_git_failures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            backend = root / "backend"
            _init_repo(backend, origin="https://github.com/example/backend.git")

            target_behind = root / "target-behind"
            behind_a = _init_repo(target_behind, origin="https://github.com/example/target-behind.git")
            behind_b = _commit_file(target_behind, "app.js", "v2\n", "feat: newer commit")
            subprocess.run(["git", "checkout", "-q", behind_a], cwd=target_behind, check=True, env=_git_env())

            target_unborn = root / "target-unborn"
            target_unborn.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=target_unborn, check=True, env=_git_env())
            subprocess.run(
                ["git", "remote", "add", "origin", "https://github.com/example/target-unborn.git"],
                cwd=target_unborn,
                check=True,
                env=_git_env(),
            )

            _commit_file(backend, "pins/pin.json", json.dumps({"source": {"revision": behind_b}}), "pin newer commit")
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}

[[patrols]]
id = "intent-steward"
repos = [{json.dumps(str(backend))}, {json.dumps(str(target_behind))}, {json.dumps(str(target_unborn))}]

[patrols.precheck_config]
include_github_prs = false
pin_checks = [
  {{ source_repo = "example/backend", pin_file = "pins/pin.json", target_repo = "example/target-behind", name = "behind" }},
  {{ source_repo = "example/backend", pin_file = "pins/pin.json", target_repo = "example/target-unborn", name = "unborn" }},
]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "intent-steward")

            baseline = {item["name"]: item for item in run_drift_precheck(cfg, patrol)["pin_drift"]}
            self.assertEqual(baseline["behind"]["status"], "target_behind_pin")
            self.assertEqual(baseline["unborn"]["status"], "git_error")

            real_safe_git = patrol_prechecks_mod._safe_git

            for failing_subcmd, fail_rc in (("cat-file", -1), ("log", 128), ("merge-base", 128)):
                def _fail(
                    repo_dir: Path,
                    args: list[str],
                    *,
                    timeout_s: float = 25.0,
                    _sub: str = failing_subcmd,
                    _rc: int = fail_rc,
                ) -> tuple[int, str]:
                    if args and args[0] == _sub and (_sub != "log" or ".." in args[-1]):
                        return _rc, ""
                    return real_safe_git(repo_dir, args, timeout_s=timeout_s)

                with mock.patch.object(patrol_prechecks_mod, "_safe_git", side_effect=_fail):
                    by_name = {item["name"]: item for item in run_drift_precheck(cfg, patrol)["pin_drift"]}
                self.assertEqual(by_name["behind"]["status"], "git_error", f"expected git_error on {failing_subcmd} rc={fail_rc}")

    def test_craft_precheck_profile_cmd_symbol_checks_and_dependabot_prs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            app = root / "app"
            _init_repo(app, origin="https://github.com/example/app.git")
            _commit_file(app, "src/store.py", "def legacy_helper():\n    return 1\n", "add helper")
            _commit_file(app, "docs/notes.md", "legacy_helper mention\n", "add doc")

            secret_tok = "ghp_abcdefghijklmnopqrstuvwxyz123456"
            profiler = _write_script(
                root / "prof.py",
                f'import json; print(json.dumps({{"idle_cpu_pct": 0.4, "note": "leak {secret_tok}"}}))',
            )
            fake_gh = _make_fake_gh(
                root / "fake-gh.py",
                {
                    "example/app": [
                        {"number": 7, "title": "Bump click", "author": {"login": "app/dependabot"}, "createdAt": "2027-01-01"},
                        {"number": 8, "title": "Feature PR", "author": {"login": "alice"}, "createdAt": "2027-01-01"},
                    ]
                },
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}

[[patrols]]
id = "simplifier-craft"
repos = [{json.dumps(str(app))}]

[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
profile_cmd = ["./prof.py"]
symbol_checks = [
  {{ repo = "example/app", pattern = "legacy_helper", paths = ["src/"], name = "legacy-helper-src" }},
]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "simplifier-craft")
            res = run_craft_precheck(cfg, patrol)

            self.assertEqual(res["precheck"], "craft")
            self.assertEqual(res["live_host_profile"]["idle_cpu_pct"], 0.4)
            self.assertNotIn(secret_tok, json.dumps(res))
            self.assertEqual(len(res["symbol_refs"]), 1)
            self.assertEqual(res["symbol_refs"][0]["name"], "legacy-helper-src")
            self.assertEqual(len(res["symbol_refs"][0]["matches"]), 1)
            self.assertIn("src/store.py:1:", res["symbol_refs"][0]["matches"][0])
            self.assertEqual([p["number"] for p in res["open_dependabot_prs"]["example/app"]], [7])

    def test_trace_precheck_worker_activity_and_review_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            activity = root / "worker-activity.jsonl"
            activity.write_text(
                "\n".join([
                    json.dumps({"item_id": "c-1", "route": "r1", "outcome": "completed", "elapsed_s": 42, "review_retries": 0, "ts": "t1"}),
                    "{not-valid-json",
                    json.dumps({
                        "item_id": "c-2",
                        "route": "r1",
                        "outcome": "needs_review",
                        "elapsed_s": 120.5,
                        "initial_turn_s": 40.0,
                        "review_gate_s": 50.5,
                        "retry_turns_s": 30.0,
                        "pr_step_s": 0.0,
                        "review_retries": 1,
                        "review_rounds": [
                            {"round": 1, "head_sha": "aaa", "passed": False, "verdict": "rejected", "elapsed_s": 25.0, "diff_chars": 18400, "files_changed": 4},
                            {"round": 2, "head_sha": "bbb", "passed": False, "verdict": "timeout", "elapsed_s": 25.5, "diff_chars": 12200, "files_changed": 3, "fix_turn_s": 30.0},
                        ],
                        "ts": "t2",
                    }),
                    json.dumps({
                        "item_id": "c-3",
                        "route": "r2",
                        "outcome": "pr_failed",
                        "elapsed_s": 3.1,
                        "review_retries": 0,
                        "pr_url": None,
                        "failure_stage": "pr_create",
                        "exit_code": 1,
                        "error_class": "permission_denied",
                        "branch": "worker/c-3-deadbeef",
                        "branch_ref": "refs/heads/worker/c-3-deadbeef",
                        "branch_pushed": True,
                        "ts": "t3",
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            ledger = root / "review-ledger.jsonl"
            ledger.write_text(
                json.dumps({
                    "trial_id": "trial-1",
                    "artifact": "pr-3",
                    "full_diff_chars": 1200,
                    "truncated": False,
                    "role_reviewers": {"craft": {"verdict": "approve"}, "sentinel": {"verdict": "revise"}},
                }) + "\n",
                encoding="utf-8",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}

[[patrols]]
id = "evolution-lab"

[patrols.precheck_config]
worker_activity_path = "./worker-activity.jsonl"
review_ledger_path = "./review-ledger.jsonl"
activity_sample = 2
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "evolution-lab")
            res = run_trace_precheck(cfg, patrol)

            self.assertEqual(res["precheck"], "trace")
            self.assertEqual(res["recent_worker_outcomes"], {"completed": 1, "needs_review": 1, "pr_failed": 1})
            self.assertEqual([e["item_id"] for e in res["recent_worker_events"]], ["c-2", "c-3"])
            ev_c2, ev_c3 = res["recent_worker_events"]
            self.assertEqual(
                (ev_c2["initial_turn_s"], ev_c2["review_gate_s"], ev_c2["retry_turns_s"], ev_c2["pr_step_s"]),
                (40.0, 50.5, 30.0, 0.0),
            )
            self.assertEqual(
                ev_c2["review_rounds"],
                [
                    {"round": 1, "verdict": "rejected", "passed": False, "elapsed_s": 25.0, "diff_chars": 18400, "files_changed": 4},
                    {"round": 2, "verdict": "timeout", "passed": False, "elapsed_s": 25.5, "diff_chars": 12200, "files_changed": 3, "fix_turn_s": 30.0},
                ],
            )
            self.assertNotIn("failure_stage", ev_c2)
            self.assertEqual(
                (ev_c3["failure_stage"], ev_c3["exit_code"], ev_c3["error_class"], ev_c3["branch"], ev_c3["branch_ref"], ev_c3["branch_pushed"]),
                ("pr_create", 1, "permission_denied", "worker/c-3-deadbeef", "refs/heads/worker/c-3-deadbeef", True),
            )
            self.assertNotIn("initial_turn_s", ev_c3)
            self.assertNotIn("review_rounds", ev_c3)
            self.assertEqual(len(res["recent_role_review_trials"]), 1)
            self.assertEqual(res["recent_role_review_trials"][0]["role_verdicts"], {"craft": "approve", "sentinel": "revise"})

            # Base config with no log paths configured returns clean empty trace
            base_cfg = load_patrol_config(BASE_PATROLS_TOML)
            base_trace = run_trace_precheck(base_cfg, next(p for p in base_cfg.patrols if p.id == "evolution-lab"))
            self.assertEqual(base_trace["recent_worker_outcomes"], {})
            self.assertEqual(base_trace["recent_worker_events"], [])
            self.assertEqual(base_trace["recent_role_review_trials"], [])

    def test_sentinel_precheck_leaks_forbidden_touches_permissions_and_agent_prs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-app"
            priv_repo = root / "team-private"
            _init_repo(pub_repo, origin="https://github.com/example/public-app.git")
            _init_repo(priv_repo)

            _commit_file(pub_repo, "src/cfg.py", 'CODENAME = "ProjectZephyr"\nHOST = "internal_host_42"\n', "leak in src")
            _commit_file(pub_repo, "tests/test_guard.py", 'assert "ProjectZephyr"\n', "guard test")
            _commit_file(pub_repo, "docs/amplifier-core-notes.md", "notes\n", "mention core path")
            _commit_file(priv_repo, "src/local.py", 'CODENAME = "ProjectZephyr"\n', "allowed in private")

            sec_dir = root / "secrets-cfg"
            sec_dir.mkdir()
            ok_file = sec_dir / "good.toml"
            ok_file.write_text("ok\n", encoding="utf-8")
            ok_file.chmod(0o600)
            bad_file = sec_dir / "loose.toml"
            bad_file.write_text("loose\n", encoding="utf-8")
            bad_file.chmod(0o644)

            fake_gh = _make_fake_gh(
                root / "fake-gh.py",
                {
                    "example/public-app": [
                        {"number": 1, "state": "OPEN", "headRefName": "worker/item-1", "title": "Fix", "body": "[Agent \u00b7 AI] automated"},
                        {"number": 2, "state": "OPEN", "headRefName": "team/item-2", "title": "No tag", "body": "plain body"},
                        {"number": 3, "state": "OPEN", "headRefName": "feat/human", "title": "Human", "body": "human pr"},
                    ]
                },
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
private_markers = ["ProjectZephyr"]

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(pub_repo))}, {json.dumps(str(priv_repo))}]
private_repos = [{json.dumps(str(priv_repo))}]

[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
leak_patterns = ["internal_host_[0-9]+"]
permission_check_paths = ["./secrets-cfg"]
agent_branch_prefixes = ["worker/", "team/"]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "user-sentinel")
            res = run_sentinel_precheck(cfg, patrol)

            self.assertEqual(res["precheck"], "sentinel")
            # Private repo is excluded from public hygiene scans
            self.assertIn("example/public-app", res["public_repo_private_leaks"])
            self.assertNotIn("team-private", res["public_repo_private_leaks"])
            scan = res["public_repo_private_leaks"]["example/public-app"]
            self.assertTrue(scan["complete"])
            self.assertEqual(scan["diagnostics"], [])
            leaks = scan["leaks"]
            self.assertEqual(len(leaks), 2)
            self.assertTrue(all(ln.startswith("src/cfg.py:") for ln in leaks))
            # tests/ is excluded from optional markers/patterns and leaked marker values are redacted from output
            self.assertNotIn("tests/test_guard.py", json.dumps(leaks))
            self.assertNotIn("ProjectZephyr", json.dumps(res))
            self.assertNotIn("internal_host_42", json.dumps(res))

            self.assertEqual(res["recent_forbidden_repo_touches"]["example/public-app"], ["docs/amplifier-core-notes.md"])
            if os.name == "posix":
                self.assertEqual(res["non_0600_config_or_state_files"], ["644 secrets-cfg/loose.toml"])
            self.assertEqual(
                res["recent_agent_prs"]["example/public-app"],
                [
                    {"number": 1, "state": "OPEN", "branch": "worker/item-1", "has_ai_attribution": True},
                    {"number": 2, "state": "OPEN", "branch": "team/item-2", "has_ai_attribution": False},
                ],
            )

    def test_vigil_runner_config_template_fallback_acp_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            watched = root / "watched"
            _init_repo(watched, origin="https://github.com/example/watched.git")
            db_path = root / "tracker.json"
            tracker = _make_fake_tracker(root / "tracker.py", db_path)
            log_file = root / "vigil-log.json"

            # Fake Vigil ACP server advertising workspace + read_only modes that also sends a permission request
            fake_vigil = _write_script(
                root / "fake-vigil.py",
                f"""
import json, sys
from pathlib import Path
log = {{"argv": sys.argv[1:], "events": []}}
for raw in sys.stdin:
    msg = json.loads(raw)
    log["events"].append(msg)
    method = msg.get("method")
    if method == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": 1}}}}), flush=True)
    elif method == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"sessionId": "v-sess-1", "modes": {{"currentModeId": "workspace", "availableModes": [{{"id": "workspace"}}, {{"id": "read_only"}}]}}}}}}), flush=True)
    elif method == "session/set_mode":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"currentModeId": msg["params"]["modeId"]}}}}), flush=True)
    elif method == "session/prompt":
        print(json.dumps({{"jsonrpc": "2.0", "id": 99, "method": "session/request_permission", "params": {{"options": [{{"optionId": "deny_once", "kind": "reject_once"}}]}}}}), flush=True)
        perm = json.loads(sys.stdin.readline())
        log["perm_response"] = perm
        reply = json.dumps({{"summary": "Audited via Vigil.", "findings": [{{"title": "Trim duplicate precheck", "repo": "example/watched", "severity": "low", "description": "Found via built-in drift precheck.", "acceptance": "Given drift precheck, when run, then clean."}}]}})
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": reply}}}}}}}}), flush=True)
        Path({str(log_file)!r}).write_text(json.dumps(log, indent=2), encoding="utf-8")
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"stopReason": "end_turn"}}}}), flush=True)
""",
            )

            # Create per-role venv vigil binary for intent-steward; leave simplifier-craft to use fallback_vigil_bin
            drift_home = root / "vigil" / "council-intent-steward"
            venv_bin = drift_home / "venv" / ("Scripts/vigil.exe" if os.name == "nt" else "bin/vigil")
            venv_bin.parent.mkdir(parents=True, exist_ok=True)
            venv_bin.write_text(fake_vigil.read_text(encoding="utf-8"), encoding="utf-8")
            venv_bin.chmod(0o755)
            craft_home = root / "vigil" / "council-simplifier-craft"
            craft_home.mkdir(parents=True, exist_ok=True)

            self.assertEqual(resolve_vigil_bin(drift_home, fallback_vigil_bin=str(fake_vigil)), str(venv_bin))
            self.assertEqual(resolve_vigil_bin(craft_home, fallback_vigil_bin=str(fake_vigil)), str(fake_vigil))
            self.assertEqual(resolve_vigil_bin(drift_home, vigil_bin="/custom/vigil"), "/custom/vigil")

            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(tracker))}
state_path = {json.dumps(str(root / "state.json"))}
repos = [{json.dumps(str(watched))}]
runner = "vigil"
vigil_home = "./vigil/council-{{role}}"
vigil_workdir = "./instances/{{role}}/workspace"
vigil_fallback_bin = {json.dumps(str(fake_vigil))}

[[patrols]]
id = "intent-steward"
[patrols.precheck_config]
include_github_prs = false
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            drift_patrol = next(p for p in cfg.patrols if p.id == "intent-steward")
            self.assertEqual(drift_patrol.runner, "vigil")
            self.assertEqual(drift_patrol.vigil_home, drift_home.resolve())
            self.assertEqual(drift_patrol.vigil_workdir, (root / "instances" / "intent-steward" / "workspace").resolve())
            self.assertEqual(drift_patrol.repos, (str(watched.resolve()),))

            rec = run_patrols(cfg, patrol_id="intent-steward", force=True)[0]
            self.assertEqual(rec["outcome"], "completed")
            self.assertEqual(rec["filed_count"], 1)

            log = json.loads(log_file.read_text(encoding="utf-8"))
            self.assertEqual(log["argv"], ["acp", "--home", str(drift_home.resolve())])
            new_ev = next(e for e in log["events"] if e.get("method") == "session/new")
            self.assertEqual(new_ev["params"]["cwd"], str((root / "instances" / "intent-steward" / "workspace").resolve()))
            set_mode_ev = next(e for e in log["events"] if e.get("method") == "session/set_mode")
            self.assertEqual(set_mode_ev["params"]["modeId"], "read_only")
            self.assertEqual(log["perm_response"]["result"]["outcome"]["optionId"], "deny_once")
            prompt_ev = next(e for e in log["events"] if e.get("method") == "session/prompt")
            prompt_text = prompt_ev["params"]["prompt"][0]["text"]
            self.assertIn("<precheck_output>", prompt_text)
            self.assertIn('"precheck": "drift"', prompt_text)

            # CLI `agent-pack patrol vigil-run`: empty stdin returns clean JSON without spawning Vigil
            empty_cli = CliRunner().invoke(
                cli_main,
                ["patrol", "vigil-run", "--vigil-home", str(craft_home), "--vigil-bin", "/nonexistent/vigil"],
                input="   \n",
            )
            self.assertEqual(empty_cli.exit_code, 0, empty_cli.output)
            self.assertEqual(json.loads(empty_cli.output), {"summary": "empty prompt", "findings": []})

            # CLI `agent-pack patrol vigil-run` with prompt runs Vigil ACP cleanly
            run_cli = CliRunner().invoke(
                cli_main,
                [
                    "patrol", "vigil-run",
                    "--vigil-home", str(craft_home),
                    "--workdir", str(root),
                    "--fallback-vigil-bin", str(fake_vigil),
                ],
                input="Check watched repo.",
            )
            self.assertEqual(run_cli.exit_code, 0, run_cli.output)
            self.assertEqual(json.loads(run_cli.output)["summary"], "Audited via Vigil.")

    def test_vigil_runner_switches_to_read_only_when_advertised_and_validates_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vigil_home = root / "vigil-home"
            vigil_home.mkdir()
            refused_vigil = _write_script(
                root / "refused-vigil.py",
                """
import json, sys
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": 1}}), flush=True)
    elif m == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"sessionId": "s1", "modes": {"currentModeId": "write", "availableModes": [{"id": "write"}, {"id": "read_only"}]}}}), flush=True)
    elif m == "session/set_mode":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"currentModeId": "write"}}), flush=True)
""",
            )
            with self.assertRaises(PatrolError):
                run_vigil_prompt("Audit", vigil_home=vigil_home, workdir=root, vigil_bin=str(refused_vigil))

            # Validation: runner = "vigil" requires vigil_home
            ov = root / "ov.toml"
            ov.write_text('runner = "vigil"\n', encoding="utf-8")
            with self.assertRaises(PatrolConfigError):
                load_patrol_config(BASE_PATROLS_TOML, ov)

            # Validation: vigil_home inside forbidden amplifier-core is rejected
            core_dir = root / "amplifier-core"
            _init_repo(core_dir)
            ov.write_text(f'runner = "vigil"\nvigil_home = {json.dumps(str(core_dir / "vigil"))}\n', encoding="utf-8")
            with self.assertRaises(PatrolConfigError):
                load_patrol_config(BASE_PATROLS_TOML, ov)
            with self.assertRaises(PatrolConfigError):
                run_vigil_prompt("Audit", vigil_home=core_dir / "vigil", workdir=root)

            # Validation: invalid precheck kind and invalid leak_patterns regex
            ov.write_text('[[patrols]]\nid = "intent-steward"\nprecheck = "unknown"\n', encoding="utf-8")
            with self.assertRaises(PatrolConfigError):
                load_patrol_config(BASE_PATROLS_TOML, ov)
            ov.write_text('[[patrols]]\nid = "user-sentinel"\n[patrols.precheck_config]\nleak_patterns = ["[unclosed"]\n', encoding="utf-8")
            with self.assertRaises(PatrolConfigError):
                load_patrol_config(BASE_PATROLS_TOML, ov)

    def test_vigil_runner_fails_closed_for_write_only_and_modeless_servers(self) -> None:
        cases = [
            ("modeless", '{"sessionId": "s1"}', None),
            (
                "write_only",
                '{"sessionId": "s1", "modes": {"currentModeId": "write", "availableModes": [{"id": "write"}]}}',
                None,
            ),
            (
                "refused_set_mode",
                '{"sessionId": "s1", "modes": {"currentModeId": "write", "availableModes": [{"id": "write"}, {"id": "read_only"}]}}',
                '{"currentModeId": "write"}',
            ),
            (
                "error_set_mode",
                '{"sessionId": "s1", "modes": {"currentModeId": "write", "availableModes": [{"id": "write"}, {"id": "read_only"}]}}',
                "ERROR",
            ),
        ]
        for case_name, new_res_json, set_mode_reply in cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                vigil_home = root / "vigil-home"
                vigil_home.mkdir()
                prompt_marker = root / "prompted.flag"
                db_path = root / "tracker.json"
                tracker = _make_fake_tracker(root / "tracker.py", db_path)
                fake_vigil = _write_script(
                    root / "fake-vigil.py",
                    f"""
import json, sys
from pathlib import Path
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {new_res_json}}}), flush=True)
    elif m == "session/set_mode":
        if {set_mode_reply!r} == "ERROR":
            print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "error": {{"code": -32000, "message": "denied"}}}}), flush=True)
        elif {set_mode_reply!r} is not None:
            print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": json.loads({set_mode_reply!r})}}), flush=True)
    elif m == "session/prompt":
        Path({str(prompt_marker)!r}).write_text("dispatched", encoding="utf-8")
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"stopReason": "end_turn"}}}}), flush=True)
""",
                )
                with self.assertRaises(PatrolError):
                    run_vigil_prompt("Audit", vigil_home=vigil_home, workdir=root, vigil_bin=str(fake_vigil))
                self.assertFalse(prompt_marker.exists(), f"session/prompt was dispatched for {case_name}")

                cli = CliRunner().invoke(
                    cli_main,
                    ["patrol", "vigil-run", "--vigil-home", str(vigil_home), "--workdir", str(root), "--vigil-bin", str(fake_vigil)],
                    input="Audit",
                )
                self.assertNotEqual(cli.exit_code, 0)
                self.assertFalse(prompt_marker.exists(), f"CLI dispatched session/prompt for {case_name}")

                overlay = root / "overlay.toml"
                overlay.write_text(
                    f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(tracker))}
state_path = {json.dumps(str(root / "state.json"))}
runner = "vigil"
vigil_home = {json.dumps(str(vigil_home))}
vigil_bin = {json.dumps(str(fake_vigil))}
""",
                    encoding="utf-8",
                )
                cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
                rec = run_patrols(cfg, patrol_id="intent-steward", force=True)[0]
                self.assertEqual(rec["outcome"], "error")
                self.assertFalse(prompt_marker.exists(), f"run_patrols dispatched session/prompt for {case_name}")

        # Positive check: server already starting in read_only mode succeeds without session/set_mode
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vigil_home = root / "vigil-home"
            vigil_home.mkdir()
            readonly_vigil = _write_script(
                root / "ro-vigil.py",
                """
import json, sys
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": 1}}), flush=True)
    elif m == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"sessionId": "s1", "modes": {"currentModeId": "read_only", "availableModes": [{"id": "read_only"}]}}}), flush=True)
    elif m == "session/prompt":
        reply = json.dumps({"summary": "Already read-only.", "findings": []})
        print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply}}}}), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"stopReason": "end_turn"}}), flush=True)
""",
            )
            out = run_vigil_prompt("Audit", vigil_home=vigil_home, workdir=root, vigil_bin=str(readonly_vigil))
            self.assertEqual(json.loads(out)["summary"], "Already read-only.")

    def test_sentinel_excludes_neutral_local_checkout_with_personal_origin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-app"
            # Neutral local directory names whose Git origins are private
            neutral_personal = root / "project"
            neutral_listed = root / "workspace-ops"
            priv_origin_slug = "example/project" + "-personal"
            _init_repo(pub_repo, origin="https://github.com/example/public-app.git")
            _init_repo(neutral_personal, origin=f"https://github.com/{priv_origin_slug}.git")
            _init_repo(neutral_listed, origin="https://github.com/example/internal-ops.git")

            _commit_file(neutral_personal, "src/notes.py", 'SECRET = "PrivateTokenXYZ"\n', "private commit")
            _commit_file(neutral_personal, "docs/amplifier-core.md", "private touch\n", "private core note")
            _commit_file(neutral_listed, "src/ops.py", 'SECRET = "PrivateTokenXYZ"\n', "listed private commit")

            gh_queries = root / "gh-queries.log"
            fake_gh = _write_script(
                root / "fake-gh.py",
                f"""
import json, sys
from pathlib import Path
args = sys.argv[1:]
repo = args[args.index("--repo") + 1] if "--repo" in args else ""
with Path({str(gh_queries)!r}).open("a", encoding="utf-8") as fh:
    fh.write(repo + "\\n")
data = {{
    "example/public-app": [{{"number": 5, "state": "OPEN", "headRefName": "worker/item-5", "title": "Public", "body": "[Agent \\u00b7 AI]"}}],
    {json.dumps(priv_origin_slug)}: [{{"number": 99, "state": "OPEN", "headRefName": "worker/priv", "title": "Private", "body": "secret"}}],
    "example/internal-ops": [{{"number": 100, "state": "OPEN", "headRefName": "worker/ops", "title": "Ops", "body": "secret"}}],
}}
print(json.dumps(data.get(repo, [])))
""",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
private_markers = ["PrivateTokenXYZ"]

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(pub_repo))}, {json.dumps(str(neutral_personal))}, {json.dumps(str(neutral_listed))}]
private_repos = ["example/internal-ops"]

[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "user-sentinel")
            res = run_sentinel_precheck(cfg, patrol)

            for section in ("recent_commits", "public_repo_private_leaks", "recent_forbidden_repo_touches", "recent_agent_prs"):
                self.assertEqual(list(res[section].keys()), ["example/public-app"], f"unexpected keys in {section}: {res[section]}")
            self.assertNotIn(priv_origin_slug, json.dumps(res))
            self.assertNotIn("example/internal-ops", json.dumps(res))
            self.assertNotIn("PrivateTokenXYZ", json.dumps(res))

            queried = [ln.strip() for ln in gh_queries.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(queried, ["example/public-app"])

    def test_sentinel_cli_anchored_leak_pattern_never_discloses_matched_value(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-app"
            _init_repo(pub_repo, origin="https://github.com/example/public-app.git")
            secret_url = "https://corp.internal/private/alpha_secret_99"
            secret_num = "847291"
            _commit_file(
                pub_repo,
                "src/config.py",
                f"SECRET_ENDPOINT={secret_url}\nTOKEN_ID={secret_num}\nCLEAN_LINE=ok\n",
                "add config",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(pub_repo))}]

[patrols.precheck_config]
include_github_prs = false
leak_patterns = [
  "^SECRET_ENDPOINT=https://[a-z0-9.-]+/private/[a-z0-9_]+$",
  "^TOKEN_ID=\\\\d{{6}}$",
]
""",
                encoding="utf-8",
            )
            cli = CliRunner().invoke(
                cli_main,
                ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "user-sentinel"],
            )
            self.assertEqual(cli.exit_code, 0, cli.output)
            payload = json.loads(cli.output)
            scan = payload["public_repo_private_leaks"]["example/public-app"]
            self.assertTrue(scan["complete"])
            self.assertEqual(scan["diagnostics"], [])
            leaks = scan["leaks"]
            self.assertEqual(len(leaks), 2)
            self.assertTrue(leaks[0].startswith("src/config.py:1:"))
            self.assertTrue(leaks[1].startswith("src/config.py:2:"))
            self.assertNotIn("alpha_secret_99", cli.output)
            self.assertNotIn("corp.internal", cli.output)
            self.assertNotIn(secret_num, cli.output)

    def test_sentinel_detects_mandatory_personal_suffix_without_overlay_markers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-app"
            _init_repo(pub_repo, origin="https://github.com/example/public-app.git")
            private_ref_dash = "alpha-vault" + "-personal"
            private_ref_under = "beta_notes" + "_personal"
            _commit_file(
                pub_repo,
                "src/links.py",
                f'UPSTREAM = "https://github.com/example/{private_ref_dash}"\n'
                'LABEL = "personalized greeting"\n'
                f'MIRROR = "{private_ref_under}/docs"\n',
                "add repo links",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(pub_repo))}]

[patrols.precheck_config]
include_github_prs = false
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "user-sentinel")
            self.assertEqual(patrol.private_markers, ())
            self.assertNotIn("leak_patterns", patrol.precheck_config)

            res = run_sentinel_precheck(cfg, patrol)
            scan = res["public_repo_private_leaks"]["example/public-app"]
            self.assertTrue(scan["complete"])
            self.assertEqual(scan["diagnostics"], [])
            leaks = scan["leaks"]
            self.assertEqual(len(leaks), 2)
            self.assertTrue(leaks[0].startswith("src/links.py:1:"))
            self.assertTrue(leaks[1].startswith("src/links.py:3:"))
            self.assertNotIn(private_ref_dash, json.dumps(res))
            self.assertNotIn(private_ref_under, json.dumps(res))

            cli = CliRunner().invoke(
                cli_main,
                ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "user-sentinel"],
            )
            self.assertEqual(cli.exit_code, 0, cli.output)
            cli_scan = json.loads(cli.output)["public_repo_private_leaks"]["example/public-app"]
            self.assertTrue(cli_scan["complete"])
            self.assertEqual(len(cli_scan["leaks"]), 2)
            self.assertNotIn(private_ref_dash, cli.output)
            self.assertNotIn(private_ref_under, cli.output)

    def test_sentinel_scan_reports_incompleteness_and_covers_tests_for_mandatory_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-app"
            _init_repo(pub_repo, origin="https://github.com/example/public-app.git")
            mandatory_ref = "secret-vault" + "-personal"
            # Mandatory -personal under tests/ must be caught even though default leak_exclude_paths excludes tests/
            _commit_file(
                pub_repo,
                "tests/test_refs.py",
                f'REF = "{mandatory_ref}"\nOPT = "OptionalMarkerOnly"\n',
                "add test refs",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
private_markers = ["OptionalMarkerOnly"]

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(pub_repo))}]

[patrols.precheck_config]
include_github_prs = false
leak_patterns = ["internal_host_[0-9]+"]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "user-sentinel")

            # 1. Mandatory -personal under tests/ is detected while optional marker under tests/ stays excluded
            res = run_sentinel_precheck(cfg, patrol)
            scan = res["public_repo_private_leaks"]["example/public-app"]
            self.assertTrue(scan["complete"])
            self.assertEqual(scan["diagnostics"], [])
            self.assertEqual(len(scan["leaks"]), 1)
            self.assertTrue(scan["leaks"][0].startswith("tests/test_refs.py:1:"))
            self.assertIn("private_repo_suffix", scan["leaks"][0])
            self.assertNotIn("private_marker", scan["leaks"][0])
            self.assertNotIn(mandatory_ref, json.dumps(res))

            # 2. Private reference beyond _MAX_LEAK_SCAN_BYTES must report incomplete scan + sanitized truncation diagnostic
            # Use a separate repo with no other leaks so leaks == [] would otherwise look identical to a clean scan
            clean_repo = root / "clean-app"
            _init_repo(clean_repo, origin="https://github.com/example/clean-app.git")
            trunc_repo = root / "trunc-app"
            _init_repo(trunc_repo, origin="https://github.com/example/trunc-app.git")
            oversized_name = "src/internal_host_99_big.txt"
            oversized_body = ("a" * (patrol_prechecks_mod._MAX_LEAK_SCAN_BYTES + 64)) + f"\n{mandatory_ref}\n"
            _commit_file(trunc_repo, oversized_name, oversized_body, "add oversized fixture")
            trunc_overlay = root / "trunc-overlay.toml"
            trunc_overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state-trunc.json"))}

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(clean_repo))}, {json.dumps(str(trunc_repo))}]

[patrols.precheck_config]
include_github_prs = false
leak_patterns = ["internal_host_[0-9]+"]
""",
                encoding="utf-8",
            )
            trunc_cfg = load_patrol_config(BASE_PATROLS_TOML, trunc_overlay)
            trunc_patrol = next(p for p in trunc_cfg.patrols if p.id == "user-sentinel")
            res_trunc = run_sentinel_precheck(trunc_cfg, trunc_patrol)
            scan_clean = res_trunc["public_repo_private_leaks"]["example/clean-app"]
            scan_trunc = res_trunc["public_repo_private_leaks"]["example/trunc-app"]
            self.assertTrue(scan_clean["complete"])
            self.assertEqual(scan_clean["leaks"], [])
            self.assertEqual(scan_clean["diagnostics"], [])
            self.assertFalse(scan_trunc["complete"])
            self.assertNotEqual(scan_trunc, scan_clean)
            self.assertTrue(any(d.startswith("file_truncated:") for d in scan_trunc["diagnostics"]))
            self.assertNotIn("internal_host_99", json.dumps(res_trunc))
            self.assertNotIn(mandatory_ref, json.dumps(res_trunc))

            # 3. git ls-files failure or timeout must never return a clean complete scan
            real_git_detailed = patrol_prechecks_mod._safe_git_detailed
            for err_kind in ("timeout", "exit_128"):
                def _fail_ls_files(repo_dir, args, *, timeout_s=25.0, _err=err_kind):
                    if args and args[0] == "ls-files":
                        return -1, "", _err
                    return real_git_detailed(repo_dir, args, timeout_s=timeout_s)

                with mock.patch.object(patrol_prechecks_mod, "_safe_git_detailed", side_effect=_fail_ls_files):
                    res_git_fail = run_sentinel_precheck(cfg, patrol)
                scan_fail = res_git_fail["public_repo_private_leaks"]["example/public-app"]
                self.assertFalse(scan_fail["complete"])
                self.assertEqual(scan_fail["leaks"], [])
                self.assertNotEqual(scan_fail, scan_clean)
                self.assertTrue(any(f"git_ls_files_failed:{err_kind}" in d for d in scan_fail["diagnostics"]))

            # 4. Scan deadline expiration mid-loop must report incomplete scan + deadline diagnostic
            real_lstat = patrol_prechecks_mod.os.lstat
            now_val = [100.0]

            def _advance_clock_after_readme(path):
                res_st = real_lstat(path)
                if Path(path).name == "README.md":
                    now_val[0] = 200.0
                return res_st

            with (
                mock.patch.object(patrol_prechecks_mod.time, "monotonic", side_effect=lambda: now_val[0]),
                mock.patch.object(patrol_prechecks_mod.os, "lstat", side_effect=_advance_clock_after_readme),
            ):
                res_deadline = run_sentinel_precheck(cfg, patrol)
            scan_dl = res_deadline["public_repo_private_leaks"]["example/public-app"]
            self.assertFalse(scan_dl["complete"])
            self.assertEqual(scan_dl["scanned_files"], 1)
            self.assertTrue(any(d.startswith("scan_deadline_exceeded (scanned 1/") for d in scan_dl["diagnostics"]))

    def test_sentinel_cli_sanitizes_leak_patterns_across_all_metadata_and_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Local repo without GitHub origin whose slug itself carries a leak-pattern match
            local_slug_repo = root / "app-internal_host_42"
            _init_repo(local_slug_repo)
            _commit_file(
                local_slug_repo,
                "docs/amplifier-core-internal_host_42.md",
                "clean body\n",
                "fix internal_host_42 routing",
            )
            _commit_file(
                local_slug_repo,
                "docs/amplifier-core-anchored.md",
                "clean body\n",
                "SECRET_TAG=847291",
            )

            gh_repo = root / "public-web"
            _init_repo(gh_repo, origin="https://github.com/example/public-web.git")
            _commit_file(gh_repo, "README.md", "clean\n", "update internal_host_77 docs")

            sec_dir = root / "secrets-cfg"
            sec_dir.mkdir()
            loose_a = sec_dir / "internal_host_42.toml"
            loose_a.write_text("loose\n", encoding="utf-8")
            loose_a.chmod(0o644)
            loose_b = sec_dir / "SECRET_TAG=847291"
            loose_b.write_text("loose\n", encoding="utf-8")
            loose_b.chmod(0o644)

            fake_gh = _make_fake_gh(
                root / "fake-gh.py",
                {
                    "example/public-web": [
                        {
                            "number": 11,
                            "state": "OPEN",
                            "headRefName": "worker/fix-internal_host_42",
                            "title": "Fix",
                            "body": "[Agent \u00b7 AI]",
                        },
                        {
                            "number": 12,
                            "state": "OPEN",
                            "headRefName": "worker/SECRET_TAG=847291",
                            "title": "Anchored",
                            "body": "plain",
                        },
                    ]
                },
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(local_slug_repo))}, {json.dumps(str(gh_repo))}]

[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
leak_patterns = ["internal_host_[0-9]+", "^SECRET_TAG=\\\\d{{6}}$"]
permission_check_paths = ["./secrets-cfg"]
""",
                encoding="utf-8",
            )
            cli = CliRunner().invoke(
                cli_main,
                ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "user-sentinel"],
            )
            self.assertEqual(cli.exit_code, 0, cli.output)
            payload = json.loads(cli.output)

            # Non-vacuous checks: all sections populated and sanitized
            self.assertIn("app-[redacted-private]", payload["recent_commits"])
            self.assertIn("app-[redacted-private]", payload["public_repo_private_leaks"])
            self.assertIn("app-[redacted-private]", payload["recent_forbidden_repo_touches"])
            self.assertTrue(any("[redacted-private]" in c for c in payload["recent_commits"]["app-[redacted-private]"]))
            self.assertTrue(any("[redacted-private]" in t for t in payload["recent_forbidden_repo_touches"]["app-[redacted-private]"]))
            self.assertEqual(len(payload["recent_agent_prs"]["example/public-web"]), 2)
            self.assertTrue(all("[redacted-private]" in pr["branch"] for pr in payload["recent_agent_prs"]["example/public-web"]))
            if os.name == "posix":
                self.assertEqual(len(payload["non_0600_config_or_state_files"]), 2)
                self.assertTrue(all("[redacted-private]" in item for item in payload["non_0600_config_or_state_files"]))

            # None of the synthetic configured private identifiers may appear anywhere in serialized CLI JSON
            for leaked in ("internal_host_42", "internal_host_77", "SECRET_TAG=847291", "847291"):
                self.assertNotIn(leaked, cli.output)

    def test_vigil_acp_bounds_stalled_stdin_and_rejects_invalid_timeouts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vigil_home = root / "vigil-home"
            vigil_home.mkdir()
            pid_file = root / "server.pid"

            # Reject NaN, infinity, zero, and negative timeout values at both API and CLI boundaries
            for bad_timeout in (float("nan"), float("inf"), float("-inf"), 0, 0.0, -1, -0.5):
                with self.subTest(api_timeout=bad_timeout):
                    with self.assertRaises(PatrolConfigError):
                        run_vigil_prompt("Audit", vigil_home=vigil_home, workdir=root, timeout_s=bad_timeout)
                    with self.assertRaises(PatrolConfigError):
                        run_vigil_prompt("   ", vigil_home=vigil_home, workdir=root, timeout_s=bad_timeout)

            for bad_str in ("nan", "inf", "-inf", "0", "-5"):
                with self.subTest(cli_timeout=bad_str):
                    cli = CliRunner().invoke(
                        cli_main,
                        [
                            "patrol", "vigil-run",
                            "--vigil-home", str(vigil_home),
                            "--vigil-bin", "/nonexistent/vigil",
                            "--timeout", bad_str,
                        ],
                        input="Audit",
                    )
                    self.assertNotEqual(cli.exit_code, 0)

            # Fake ACP server completes initialize + session/new (read_only), then stops reading stdin completely
            stalled_vigil = _write_script(
                root / "stalled-vigil.py",
                f"""
import json, os, sys, time
from pathlib import Path
Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding="utf-8")
def read_line():
    buf = bytearray()
    while True:
        ch = os.read(0, 1)
        if not ch:
            return ""
        buf.extend(ch)
        if ch == b"\\n":
            return buf.decode("utf-8", errors="replace")
init_msg = json.loads(read_line())
print(json.dumps({{"jsonrpc": "2.0", "id": init_msg["id"], "result": {{"protocolVersion": 1}}}}), flush=True)
new_msg = json.loads(read_line())
print(json.dumps({{"jsonrpc": "2.0", "id": new_msg["id"], "result": {{"sessionId": "s-stall", "modes": {{"currentModeId": "read_only", "availableModes": [{{"id": "read_only"}}]}}}}}}), flush=True)
# Stop consuming stdin completely before the large session/prompt arrives
time.sleep(60)
""",
            )
            large_prompt = "P" * (2 * 1024 * 1024)
            started = time.monotonic()
            with self.assertRaises(PatrolError) as ctx:
                run_vigil_prompt(
                    large_prompt,
                    vigil_home=vigil_home,
                    workdir=root,
                    vigil_bin=str(stalled_vigil),
                    timeout_s=0.5,
                )
            elapsed = time.monotonic() - started
            self.assertIn("exceeded", str(ctx.exception))
            self.assertLess(elapsed, 5.0, f"stalled stdin write did not terminate within bounded deadline ({elapsed:.2f}s)")

            # Child process must have been terminated and reaped
            self.assertTrue(pid_file.is_file())
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if os.name == "posix":
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)

            # CLI vigil-run also enforces the bounded deadline on a stalled stdin write
            pid_file.unlink()
            started_cli = time.monotonic()
            cli_stall = CliRunner().invoke(
                cli_main,
                [
                    "patrol", "vigil-run",
                    "--vigil-home", str(vigil_home),
                    "--workdir", str(root),
                    "--vigil-bin", str(stalled_vigil),
                    "--timeout", "0.5",
                ],
                input=large_prompt,
            )
            elapsed_cli = time.monotonic() - started_cli
            self.assertNotEqual(cli_stall.exit_code, 0)
            self.assertIn("exceeded", cli_stall.output)
            self.assertLess(elapsed_cli, 5.0)
            if os.name == "posix" and pid_file.is_file():
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(pid_file.read_text(encoding="utf-8").strip()), 0)

    def test_precheck_precedence_and_overlay_override_or_disable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            custom = _write_script(root / "custom.py", 'print(\'{"custom": true}\')')
            ov = root / "ov.toml"
            ov.write_text(
                f"""
state_path = {json.dumps(str(root / "state.json"))}

[[patrols]]
id = "intent-steward"
precheck_cmd = [{json.dumps(str(custom))}]

[[patrols]]
id = "evolution-lab"
precheck = ""
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, ov)
            res_all = run_patrol_precheck(cfg)
            self.assertEqual(res_all["intent-steward"], {"custom": True})
            self.assertEqual(res_all["evolution-lab"], {})
            self.assertEqual(res_all["simplifier-craft"]["precheck"], "craft")
            self.assertEqual(res_all["user-sentinel"]["precheck"], "sentinel")

    def test_public_cli_sanitizes_control_key_names_in_custom_precheck_and_profiler_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tok_gh = "ghp_abcdefghijklmnopqrstuvwxyz123456"
            tok_sk = "sk-secret1234567890abcdef"
            tok_bearer = "Bearer tok_1234567890abcdef"
            priv_ref = "org/vault" + "-personal"
            marker = "OpaqueSecretMarker99"

            custom_payload = {
                "id": f"id-{marker}-{tok_gh}",
                "role": f"role-{priv_ref}-{tok_sk}",
                "outcome": f"outcome-{marker}-{tok_bearer}",
                "reason": f"/home/alice/{marker}/reason",
                "status": f"status-{priv_ref}",
                "patrol_id": f"pid-{marker}-{tok_gh}",
                "nested": {
                    "id": f"nested-{marker}",
                    "role": f"nested-{tok_sk}",
                    "outcome": f"nested-{priv_ref}",
                    "reason": f"nested-{tok_bearer}",
                    "status": f"nested-{marker}",
                    "patrol_id": f"/home/bob/{marker}",
                },
            }
            custom_cmd = _write_script(
                root / "custom-precheck.py",
                f"import json; print(json.dumps({json.dumps(custom_payload)}))",
            )
            profiler_cmd = _write_script(
                root / "profiler.py",
                f"import json; print(json.dumps({json.dumps({'idle_cpu_pct': 0.2, 'sample': custom_payload})}))",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
private_markers = [{json.dumps(marker)}]

[[patrols]]
id = "intent-steward"
precheck_cmd = [{json.dumps(str(custom_cmd))}]

[[patrols]]
id = "simplifier-craft"
[patrols.precheck_config]
profile_cmd = [{json.dumps(str(profiler_cmd))}]
include_github_prs = false
""",
                encoding="utf-8",
            )
            runner = CliRunner()
            for patrol_id in ("intent-steward", "simplifier-craft"):
                cli = runner.invoke(
                    cli_main,
                    ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", patrol_id],
                )
                self.assertEqual(cli.exit_code, 0, cli.output)
                parsed = json.loads(cli.output)
                self.assertTrue(parsed)
                for forbidden in (marker, priv_ref, "vault" + "-personal", tok_gh, tok_sk, tok_bearer, "/home/alice/", "/home/bob/"):
                    self.assertNotIn(forbidden, cli.output, f"{forbidden!r} leaked in {patrol_id} public CLI output")
                self.assertIn("[redacted-private]", cli.output)
                self.assertIn("[redacted]", cli.output)

    def test_drift_and_craft_exclude_private_origin_repos_in_public_cli_and_runner_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-service"
            neutral_priv = root / "workspace-notes"
            priv_slug = "example/secret-vault" + "-personal"
            pub_rev = _init_repo(pub_repo, origin="https://github.com/example/public-service.git")
            _commit_file(pub_repo, "src/public_mod.py", "PUBLIC_SYM = 1\n", "feat: public_visible_commit_ok")
            priv_rev1 = _init_repo(neutral_priv, origin=f"https://github.com/{priv_slug}.git")
            _commit_file(
                neutral_priv,
                "src/internal.py",
                "TARGET_SYMBOL = 'unique_private_symbol_gamma77'\n",
                "feat: unique_private_commit_alpha99",
            )
            _commit_file(
                pub_repo,
                "components/priv.source.json",
                json.dumps({"source": {"revision": priv_rev1}}),
                "chore: pin ref",
            )
            _commit_file(
                pub_repo,
                "components/pub.source.json",
                json.dumps({"source": {"revision": pub_rev}}),
                "chore: pin pub",
            )

            fake_gh = _make_fake_gh(
                root / "fake-gh.py",
                {
                    "example/public-service": [
                        {
                            "number": 5,
                            "title": "Public maintenance PR",
                            "author": {"login": "app/dependabot"},
                            "createdAt": "2027-01-01T00:00:00Z",
                            "headRefName": "dependabot/pip/click",
                        }
                    ],
                    priv_slug: [
                        {
                            "number": 99,
                            "title": "PR unique_private_pr_beta88",
                            "author": {"login": "app/dependabot"},
                            "createdAt": "2027-01-01T00:00:00Z",
                            "headRefName": "feat/unique_private_branch_delta66",
                        }
                    ],
                },
            )
            db_path = root / "beads.json"
            fake_tracker = _make_fake_tracker(root / "fake-tracker.py", db_path)
            prompt_dir = root / "prompts"
            prompt_dir.mkdir()
            capturing_runner = _write_script(
                root / "capture-runner.py",
                f"""
import json, os, sys
from pathlib import Path
pid = os.environ.get("PATROL_ID", "unknown")
Path({str(prompt_dir)!r}).joinpath(f"{{pid}}.txt").write_text(sys.stdin.read(), encoding="utf-8")
print(json.dumps({{"summary": "clean", "findings": []}}))
""",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(fake_tracker))}
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
runner_cmd = [{json.dumps(str(capturing_runner))}]

[[patrols]]
id = "intent-steward"
repos = [{json.dumps(str(pub_repo))}, {json.dumps(str(neutral_priv))}]
[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
pin_checks = [
  {{ source_repo = "example/public-service", pin_file = "components/pub.source.json", target_repo = "example/public-service", name = "public-pin" }},
  {{ source_repo = "example/public-service", pin_file = "components/priv.source.json", target_repo = "workspace-notes", name = "private-pin" }},
]

[[patrols]]
id = "simplifier-craft"
repos = [{json.dumps(str(pub_repo))}, {json.dumps(str(neutral_priv))}]
[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
symbol_checks = [
  {{ repo = "example/public-service", pattern = "PUBLIC_SYM", name = "public-sym" }},
  {{ repo = "workspace-notes", pattern = "TARGET_SYMBOL", name = "private-sym" }},
]
""",
                encoding="utf-8",
            )

            private_secrets = (
                "unique_private_commit_alpha99",
                "unique_private_pr_beta88",
                "unique_private_symbol_gamma77",
                "unique_private_branch_delta66",
                "secret-vault" + "-personal",
                "workspace-notes",
                "private-pin",
                "private-sym",
            )

            runner = CliRunner()
            for pid in ("intent-steward", "simplifier-craft"):
                cli_pre = runner.invoke(
                    cli_main,
                    ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", pid],
                )
                self.assertEqual(cli_pre.exit_code, 0, cli_pre.output)
                data = json.loads(cli_pre.output)
                # Non-vacuous: public repo data IS collected
                self.assertIn("example/public-service", data["recent_commits"])
                self.assertTrue(any("public_visible_commit_ok" in c for c in data["recent_commits"]["example/public-service"]))
                if pid == "intent-steward":
                    self.assertEqual([p["name"] for p in data["pin_drift"]], ["public-pin"])
                    self.assertIn("example/public-service", data["open_prs"])
                else:
                    self.assertEqual([s["name"] for s in data["symbol_refs"]], ["public-sym"])
                    self.assertIn("example/public-service", data["open_dependabot_prs"])
                for secret in private_secrets:
                    self.assertNotIn(secret, cli_pre.output, f"{secret!r} leaked in {pid} CLI precheck output")

                cli_run = runner.invoke(
                    cli_main,
                    ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", pid, "--force", "--json"],
                )
                self.assertEqual(cli_run.exit_code, 0, cli_run.output)
                captured_prompt = (prompt_dir / f"{pid}.txt").read_text(encoding="utf-8")
                self.assertIn("public_visible_commit_ok", captured_prompt)
                for secret in private_secrets:
                    self.assertNotIn(secret, captured_prompt, f"{secret!r} leaked in {pid} public runner prompt")

            # Explicit private boundary (notify_visibility = "private") allows private collection
            priv_overlay = root / "overlay-private.toml"
            priv_overlay.write_text(
                overlay.read_text(encoding="utf-8").replace('notify_visibility = "public"', 'notify_visibility = "private"'),
                encoding="utf-8",
            )
            cfg_priv = load_patrol_config(BASE_PATROLS_TOML, priv_overlay)
            drift_priv = run_drift_precheck(cfg_priv, next(p for p in cfg_priv.patrols if p.id == "intent-steward"))
            craft_priv = run_craft_precheck(cfg_priv, next(p for p in cfg_priv.patrols if p.id == "simplifier-craft"))
            self.assertIn(priv_slug, drift_priv["recent_commits"])
            self.assertIn(priv_slug, craft_priv["recent_commits"])
            self.assertEqual(len(drift_priv["pin_drift"]), 2)
            self.assertEqual(len(craft_priv["symbol_refs"]), 2)

    def test_sentinel_reports_incomplete_diagnostics_for_unavailable_local_checkouts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            valid_repo = root / "valid-app"
            _init_repo(valid_repo, origin="https://github.com/example/valid-app.git")
            missing_repo = root / "missing-app-internal_host_42"
            no_git_dir = root / "plain-directory"
            no_git_dir.mkdir()
            ephemeral_repo = root / "ephemeral-checkout"
            _init_repo(ephemeral_repo, origin="https://github.com/example/ephemeral-checkout.git")

            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"

[[patrols]]
id = "user-sentinel"
repos = [
  {json.dumps(str(valid_repo))},
  {json.dumps(str(missing_repo))},
  {json.dumps(str(no_git_dir))},
  {json.dumps(str(ephemeral_repo))},
  "example/remote-only-slug",
]

[patrols.precheck_config]
include_github_prs = false
leak_patterns = ["internal_host_[0-9]+"]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "user-sentinel")

            # Remove ephemeral checkout AFTER config loading
            shutil.rmtree(ephemeral_repo)

            res = run_sentinel_precheck(cfg, patrol)
            scans = res["public_repo_private_leaks"]

            # Valid checkout scanned cleanly
            self.assertTrue(scans["example/valid-app"]["complete"])
            self.assertEqual(scans["example/valid-app"]["leaks"], [])

            # Missing configured checkout reported as incomplete & sanitized (no leak pattern in key or diag)
            self.assertIn("missing-app-[redacted-private]", scans)
            miss_scan = scans["missing-app-[redacted-private]"]
            self.assertFalse(miss_scan["complete"])
            self.assertEqual(miss_scan["scanned_files"], 0)
            self.assertTrue(any(d.startswith("checkout_missing:") for d in miss_scan["diagnostics"]))
            self.assertNotIn("internal_host_42", json.dumps(res))

            # Directory without .git reported as incomplete
            self.assertIn("plain-directory", scans)
            nogit_scan = scans["plain-directory"]
            self.assertFalse(nogit_scan["complete"])
            self.assertEqual(nogit_scan["scanned_files"], 0)
            self.assertTrue(any(d.startswith("git_metadata_missing:") for d in nogit_scan["diagnostics"]))

            # Checkout removed after config loading reported as incomplete
            self.assertIn("ephemeral-checkout", scans)
            eph_scan = scans["ephemeral-checkout"]
            self.assertFalse(eph_scan["complete"])
            self.assertEqual(eph_scan["scanned_files"], 0)
            self.assertTrue(any(d.startswith("checkout_missing:") for d in eph_scan["diagnostics"]))

            # Remote-only slug does NOT emit a bogus local-checkout failure
            self.assertNotIn("example/remote-only-slug", scans)

    def test_sentinel_scans_tracked_symlink_targets_and_flags_unscannable_entries(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside_dir = root / ("vault" + "-personal")
            outside_dir.mkdir()
            outside_file = outside_dir / "credentials.txt"
            outside_file.write_text("OUTSIDE_BODY_NEVER_READ_98765\n", encoding="utf-8")

            pub_repo = root / "public-app"
            _init_repo(pub_repo, origin="https://github.com/example/public-app.git")
            env = _git_env()

            # Innocuously named tracked symlink pointing to a synthetic private path outside the repo
            docs_dir = pub_repo / "docs"
            docs_dir.mkdir()
            priv_link = docs_dir / "guide_ref"
            priv_dir_name = "vault" + "-personal"
            other_priv_dir_name = "other" + "-personal"
            os.symlink(f"../../{priv_dir_name}/credentials.txt", priv_link)

            # Innocuously named tracked symlink pointing to an optional configured private marker
            marker_link = docs_dir / "notes_ref"
            os.symlink("../config/MarkerTargetAlpha.toml", marker_link)

            # Tracked symlink under tests/ pointing to a private path (must still trigger mandatory rule)
            tests_dir = pub_repo / "tests"
            tests_dir.mkdir()
            test_priv_link = tests_dir / "fixture_ref"
            os.symlink(f"../../{other_priv_dir_name}/fixture.json", test_priv_link)

            # Benign tracked symlink inside the repo
            clean_link = docs_dir / "readme_ref"
            os.symlink("../README.md", clean_link)

            subprocess.run(
                ["git", "add", "docs/guide_ref", "docs/notes_ref", "tests/fixture_ref", "docs/readme_ref"],
                cwd=pub_repo,
                check=True,
                env=env,
            )
            subprocess.run(["git", "commit", "-q", "-m", "add tracked symlinks"], cwd=pub_repo, check=True, env=env)

            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
private_markers = ["MarkerTargetAlpha"]

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(pub_repo))}]

[patrols.precheck_config]
include_github_prs = false
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "user-sentinel")

            res = run_sentinel_precheck(cfg, patrol)
            scan = res["public_repo_private_leaks"]["example/public-app"]
            self.assertTrue(scan["complete"])
            self.assertEqual(scan["diagnostics"], [])
            # Mandatory -personal caught on both docs/guide_ref and tests/fixture_ref; optional marker caught on docs/notes_ref
            self.assertTrue(any("docs/guide_ref:0:" in lk and "private_repo_suffix" in lk and "symlink" in lk for lk in scan["leaks"]))
            self.assertTrue(any("tests/fixture_ref:0:" in lk and "private_repo_suffix" in lk and "symlink" in lk for lk in scan["leaks"]))
            self.assertTrue(any("docs/notes_ref:0:" in lk and "private_marker" in lk and "symlink" in lk for lk in scan["leaks"]))
            self.assertFalse(any("docs/readme_ref" in lk for lk in scan["leaks"]))

            # Neither the symlink target path nor the outside file body may be disclosed
            serialized = json.dumps(res)
            for forbidden in (priv_dir_name, other_priv_dir_name, "credentials.txt", "MarkerTargetAlpha", "OUTSIDE_BODY_NEVER_READ_98765"):
                self.assertNotIn(forbidden, serialized)

            # Non-regular, non-symlink tracked entry (e.g., gitlink/submodule dir) must mark scan incomplete
            sub_dir = pub_repo / "submod"
            _init_repo(sub_dir)
            subprocess.run(["git", "-c", "protocol.file.allow=always", "add", "submod"], cwd=pub_repo, check=True, env=env)
            subprocess.run(["git", "commit", "-q", "-m", "add gitlink"], cwd=pub_repo, check=True, env=env)

            res_sub = run_sentinel_precheck(cfg, patrol)
            scan_sub = res_sub["public_repo_private_leaks"]["example/public-app"]
            self.assertFalse(scan_sub["complete"])
            self.assertTrue(any("unscannable_entry:submod" in d for d in scan_sub["diagnostics"]))

    def test_drift_and_craft_sanitize_anchored_leak_patterns_in_public_cli_and_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            backend = root / "backend"
            web = root / "web"
            _init_repo(backend, origin="https://github.com/example/backend.git")
            rev1 = _init_repo(web, origin="https://github.com/example/web.git")
            _commit_file(web, "src/app.py", "SECRET_TAG=847291\n", "SECRET_TAG=847291")
            _commit_file(
                backend,
                "components/web.source.json",
                json.dumps({"source": {"revision": rev1}}),
                "chore: pin web",
            )
            fake_gh = _make_fake_gh(
                root / "fake-gh.py",
                {
                    "example/web": [
                        {
                            "number": 31,
                            "title": "SECRET_TAG=847291",
                            "author": {"login": "app/dependabot"},
                            "createdAt": "2027-01-01T00:00:00Z",
                            "headRefName": "worker/SECRET_TAG=847291",
                        }
                    ],
                },
            )
            db_path = root / "beads.json"
            fake_tracker = _make_fake_tracker(root / "fake-tracker.py", db_path)
            prompt_dir = root / "prompts"
            prompt_dir.mkdir()
            capturing_runner = _write_script(
                root / "capture-runner.py",
                f"""
import json, os, sys
from pathlib import Path
pid = os.environ.get("PATROL_ID", "unknown")
Path({str(prompt_dir)!r}).joinpath(f"{{pid}}.txt").write_text(sys.stdin.read(), encoding="utf-8")
print(json.dumps({{"summary": "clean", "findings": []}}))
""",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(fake_tracker))}
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
runner_cmd = [{json.dumps(str(capturing_runner))}]

[[patrols]]
id = "intent-steward"
repos = [{json.dumps(str(backend))}, {json.dumps(str(web))}]
[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
leak_patterns = ["^SECRET_TAG=\\\\d{{6}}$"]
pin_checks = [
  {{ source_repo = "example/backend", pin_file = "components/web.source.json", target_repo = "example/web", name = "web-pin" }},
]

[[patrols]]
id = "simplifier-craft"
repos = [{json.dumps(str(web))}]
[patrols.precheck_config]
gh_bin = {json.dumps(str(fake_gh))}
leak_patterns = ["^SECRET_TAG=\\\\d{{6}}$"]
symbol_checks = [
  {{ repo = "example/web", pattern = "SECRET_TAG", name = "tag-check" }},
]
""",
                encoding="utf-8",
            )
            runner = CliRunner()
            for pid in ("intent-steward", "simplifier-craft"):
                cli_pre = runner.invoke(
                    cli_main,
                    ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", pid],
                )
                self.assertEqual(cli_pre.exit_code, 0, cli_pre.output)
                self.assertIn("[redacted-private]", cli_pre.output)
                self.assertNotIn("SECRET_TAG=847291", cli_pre.output)
                self.assertNotIn("847291", cli_pre.output)

                cli_run = runner.invoke(
                    cli_main,
                    ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", pid, "--force", "--json"],
                )
                self.assertEqual(cli_run.exit_code, 0, cli_run.output)
                prompt_text = (prompt_dir / f"{pid}.txt").read_text(encoding="utf-8")
                self.assertIn("[redacted-private]", prompt_text)
                self.assertNotIn("SECRET_TAG=847291", prompt_text)
                self.assertNotIn("847291", prompt_text)

    def test_public_finding_matching_only_leak_patterns_is_rejected_before_tracker_add(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-app"
            _init_repo(pub_repo, origin="https://github.com/example/public-app.git")
            db_path = root / "beads.json"
            fake_tracker = _make_fake_tracker(root / "fake-tracker.py", db_path)
            notify_capture = root / "notify.json"
            fake_notify = _write_script(
                root / "fake-notify.py",
                f"import sys; from pathlib import Path; Path({str(notify_capture)!r}).write_text(sys.stdin.read(), encoding='utf-8')",
            )
            fake_runner = _write_script(
                root / "runner.py",
                """
import json
print(json.dumps({
    "summary": "Found issue referencing SECRET_TAG=847291",
    "findings": [
        {
            "title": "Fix routing for internal_host_42",
            "repo": "example/public-app",
            "severity": "high",
            "description": "Seen on internal_host_42.",
            "acceptance": "Fixed.",
        },
        {
            "title": "Audit tag handling",
            "repo": "example/public-app",
            "severity": "medium",
            "description": "Observed token SECRET_TAG=847291 in log.",
            "acceptance": "Removed.",
        },
        {
            "title": "Clean public craft fix",
            "repo": "example/public-app",
            "severity": "low",
            "description": "Remove dead helper.",
            "acceptance": "Tests pass.",
        },
    ],
}))
""",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(fake_tracker))}
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
notify_cmd = [{json.dumps(str(fake_notify))}]
runner_cmd = [{json.dumps(str(fake_runner))}]

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(pub_repo))}]
max_items_per_run = 5
[patrols.precheck_config]
include_github_prs = false
leak_patterns = ["internal_host_[0-9]+", "^SECRET_TAG=\\\\d{{6}}$"]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            rec = run_patrols(cfg, patrol_id="user-sentinel", force=True)[0]
            self.assertEqual(rec["outcome"], "completed")
            self.assertEqual(rec["filed_count"], 1)
            leak_rejects = [r for r in rec["rejected"] if r.get("reason") == "private_leak"]
            self.assertEqual(len(leak_rejects), 2)
            self.assertTrue(all(r.get("kind") == "leak_pattern" for r in leak_rejects))
            # Neither regex-private finding nor summary token may appear in tracker, record, state, or notify payload
            stored_text = db_path.read_text(encoding="utf-8")
            self.assertIn("Clean public craft fix", stored_text)
            notify_text = notify_capture.read_text(encoding="utf-8")
            state_text = (root / "state.json").read_text(encoding="utf-8")
            record_text = json.dumps(rec)
            self.assertIn("[redacted-private]", rec["summary"])
            for dest_name, blob in (
                ("tracker", stored_text),
                ("record", record_text),
                ("notify", notify_text),
                ("state", state_text),
            ):
                for leaked in ("internal_host_42", "SECRET_TAG=847291", "847291"):
                    self.assertNotIn(leaked, blob, f"{leaked!r} leaked to {dest_name}")

    def test_sentinel_reports_incomplete_and_detects_leaks_for_nul_and_oversized_binary_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pub_repo = root / "public-app"
            _init_repo(pub_repo, origin="https://github.com/example/public-app.git")
            env = _git_env()

            priv_ref = "org/hidden-vault" + "-personal"
            late_priv_ref = "org/late-vault" + "-personal"
            # 1) NUL-containing tracked file carrying a mandatory private suffix
            bin_leak = pub_repo / "assets" / "blob.bin"
            bin_leak.parent.mkdir(parents=True, exist_ok=True)
            bin_leak.write_bytes(b"\x00\x01\x02" + priv_ref.encode("utf-8") + b"\x00tail")
            # 2) Oversized NUL-containing tracked binary file (> 2 MiB)
            big_bin = pub_repo / "assets" / "large.bin"
            big_bin.write_bytes(b"\x00\x01" + (b"A" * (patrol_prechecks_mod._MAX_LEAK_SCAN_BYTES + 128)))
            # 3) Long clean text prefix (> 8192 bytes) followed by NUL byte + embedded private suffix
            late_bin = pub_repo / "assets" / "late_nul.dat"
            late_bin.write_bytes((b"clean line\n" * 900) + b"\x00\x01" + late_priv_ref.encode("utf-8") + b"\x00")

            subprocess.run(
                ["git", "add", "assets/blob.bin", "assets/large.bin", "assets/late_nul.dat"],
                cwd=pub_repo,
                check=True,
                env=env,
            )
            subprocess.run(["git", "commit", "-q", "-m", "add binary files"], cwd=pub_repo, check=True, env=env)

            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"

[[patrols]]
id = "user-sentinel"
repos = [{json.dumps(str(pub_repo))}]
[patrols.precheck_config]
include_github_prs = false
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "user-sentinel")

            res = run_sentinel_precheck(cfg, patrol)
            scan = res["public_repo_private_leaks"]["example/public-app"]
            self.assertFalse(scan["complete"])
            # Only README.md was cleanly scanned; none of the three NUL-containing files are counted as scanned
            self.assertEqual(scan["scanned_files"], 1)
            self.assertTrue(any(d == "binary_file_unscanned:assets/blob.bin" for d in scan["diagnostics"]))
            self.assertTrue(any(d == "binary_file_unscanned:assets/late_nul.dat" for d in scan["diagnostics"]))
            self.assertTrue(
                any(d.startswith("binary_file_unscanned:assets/large.bin (exceeded ") for d in scan["diagnostics"])
            )
            self.assertTrue(any("assets/blob.bin:0:" in lk and "private_repo_suffix" in lk and "binary" in lk for lk in scan["leaks"]))
            self.assertTrue(any("assets/late_nul.dat:0:" in lk and "private_repo_suffix" in lk and "binary" in lk for lk in scan["leaks"]))
            serialized = json.dumps(res)
            self.assertNotIn("hidden-vault", serialized)
            self.assertNotIn("late-vault", serialized)

    def test_drift_replaces_non_hex_private_pin_revision_before_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            backend = root / "backend"
            web = root / "web"
            _init_repo(backend, origin="https://github.com/example/backend.git")
            _init_repo(web, origin="https://github.com/example/web.git")
            # Private identifier whose suffix falls beyond character 12
            non_hex_private_rev = "acme-project-alpha" + "-personal"
            _commit_file(
                backend,
                "components/web.source.json",
                json.dumps({"source": {"revision": non_hex_private_rev}}),
                "chore: bad non-hex pin",
            )
            db_path = root / "beads.json"
            fake_tracker = _make_fake_tracker(root / "fake-tracker.py", db_path)
            prompt_capture = root / "prompt.txt"
            capturing_runner = _write_script(
                root / "capture-runner.py",
                f"""
import json, sys
from pathlib import Path
Path({str(prompt_capture)!r}).write_text(sys.stdin.read(), encoding="utf-8")
print(json.dumps({{"summary": "ok", "findings": []}}))
""",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
work_tracker_bin = {json.dumps(str(fake_tracker))}
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
runner_cmd = [{json.dumps(str(capturing_runner))}]

[[patrols]]
id = "intent-steward"
repos = [{json.dumps(str(backend))}, {json.dumps(str(web))}]
[patrols.precheck_config]
include_github_prs = false
pin_checks = [
  {{ source_repo = "example/backend", pin_file = "components/web.source.json", target_repo = "example/web", name = "web-pin" }},
]
""",
                encoding="utf-8",
            )
            runner = CliRunner()
            cli_pre = runner.invoke(
                cli_main,
                ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "intent-steward"],
            )
            self.assertEqual(cli_pre.exit_code, 0, cli_pre.output)
            parsed = json.loads(cli_pre.output)
            self.assertEqual(parsed["pin_drift"][0]["pinned_revision"], "[invalid-revision]")
            self.assertEqual(parsed["pin_drift"][0]["status"], "pinned_revision_unknown")
            self.assertNotIn("acme-project", cli_pre.output)

            cli_run = runner.invoke(
                cli_main,
                ["patrol", "run", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "intent-steward", "--force", "--json"],
            )
            self.assertEqual(cli_run.exit_code, 0, cli_run.output)
            prompt_text = prompt_capture.read_text(encoding="utf-8")
            self.assertIn("[invalid-revision]", prompt_text)
            self.assertNotIn("acme-project", prompt_text)

    def test_vigil_run_cli_redacts_credentials_while_preserving_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vigil_home = root / "vigil-home"
            vigil_home.mkdir()
            tok_gh = "ghp_abcdefghijklmnopqrstuvwxyz123456"
            tok_sk = "sk-secret1234567890abcdef"
            tok_bearer = "Bearer tok_1234567890abcdef"
            reply_obj = {
                "summary": f"Observed {tok_gh} and {tok_bearer}",
                "findings": [
                    {
                        "title": f"Rotate {tok_sk}",
                        "repo": "example/app",
                        "severity": "high",
                        "description": f"Found {tok_gh}",
                        "acceptance": "Rotated.",
                    }
                ],
            }
            fake_vigil = _write_script(
                root / "fake-vigil.py",
                f"""
import json, sys
reply_text = {json.dumps(json.dumps(reply_obj))}
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"protocolVersion": 1}}}}), flush=True)
    elif m == "session/new":
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"sessionId": "s-cred", "modes": {{"currentModeId": "read_only", "availableModes": [{{"id": "read_only"}}]}}}}}}), flush=True)
    elif m == "session/prompt":
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "s-cred", "update": {{"sessionUpdate": "agent_message_chunk", "messageId": "m1", "content": {{"type": "text", "text": reply_text}}}}}}}}), flush=True)
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"stopReason": "end_turn"}}}}), flush=True)
        break
""",
            )
            cli = CliRunner().invoke(
                cli_main,
                [
                    "patrol", "vigil-run",
                    "--vigil-home", str(vigil_home),
                    "--workdir", str(root),
                    "--vigil-bin", str(fake_vigil),
                ],
                input="Audit repository",
            )
            self.assertEqual(cli.exit_code, 0, cli.output)
            parsed = json.loads(cli.output)
            self.assertEqual(len(parsed["findings"]), 1)
            for tok in (tok_gh, tok_sk, tok_bearer):
                self.assertNotIn(tok, cli.output)
            self.assertIn("[redacted]", cli.output)

    def test_trace_precheck_and_public_cli_preserve_unconfirmed_telemetry_without_leaks(self) -> None:
        from agent_pack.patrols import _PRESERVED_SCHEMA_KEYS

        expected_keys = {
            "unconfirmed_cause",
            "unfinished_tool_count",
            "unfinished_tool_statuses",
            "trigger_error_class",
        }
        self.assertTrue(expected_keys.issubset(_PRESERVED_SCHEMA_KEYS))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            prompt_sentinel = "RAW_PROMPT_SENTINEL_TRACE_5B1"
            tok_gh = "ghp" + "_TraceSecretLeak1234567890abcd"
            tok_sk = "sk" + "-TraceSecretLeak1234567890abcd"
            priv_ref = "org/vault-" + "pers" + "onal"
            marker = "SecretCodename99"

            activity = root / "worker-activity.jsonl"
            activity.write_text(
                "\n".join([
                    json.dumps({
                        "item_id": "u-1",
                        "route": "packs",
                        "outcome": "unconfirmed",
                        "elapsed_s": 49.5,
                        "initial_turn_s": 48.2,
                        "review_gate_s": 0.0,
                        "retry_turns_s": 0.0,
                        "pr_step_s": 1.3,
                        "review_retries": 0,
                        "unconfirmed_cause": "unfinished_tools",
                        "unfinished_tool_count": 2,
                        "unfinished_tool_statuses": {"in_progress": 1, "pending": 1},
                        "reason": f"NEEDS_HUMAN: {prompt_sentinel} {tok_gh} {marker}",
                        "summary": f"{prompt_sentinel} {tok_sk}",
                        "title": f"Fix {priv_ref} {marker}",
                        "ts": "t1",
                    }),
                    json.dumps({
                        "item_id": "u-2",
                        "route": "packs",
                        "outcome": "unconfirmed",
                        "elapsed_s": 51.1,
                        "initial_turn_s": 49.6,
                        "review_gate_s": 0.0,
                        "retry_turns_s": 0.0,
                        "pr_step_s": 1.5,
                        "review_retries": 0,
                        "unconfirmed_cause": "cancel_timeout",
                        "unfinished_tool_count": 1,
                        "unfinished_tool_statuses": {"in_progress": 1},
                        "trigger_error_class": "rpc_error",
                        "reason": f"NEEDS_HUMAN: {tok_sk}",
                        "ts": "t2",
                    }),
                    json.dumps({
                        "item_id": "u-3",
                        "route": "packs",
                        "outcome": "unconfirmed",
                        "elapsed_s": 50.4,
                        "review_retries": 0,
                        "unconfirmed_cause": "cancel_error",
                        "unfinished_tool_count": 4,
                        "unfinished_tool_statuses": {
                            "in_progress": 1,
                            f"Bearer {tok_gh}": 2,
                            priv_ref: 1,
                            "bad_bool": True,
                        },
                        "trigger_error_class": "runtime_exited",
                        "ts": "t3",
                    }),
                    json.dumps({
                        "item_id": "u-4",
                        "route": "packs",
                        "outcome": "unconfirmed",
                        "elapsed_s": 12.0,
                        "review_retries": 0,
                        "unconfirmed_cause": f"invalid {tok_gh} {prompt_sentinel}",
                        "unfinished_tool_count": True,
                        "unfinished_tool_statuses": ["not-a-dict"],
                        "trigger_error_class": f"bad {tok_sk}",
                        "ts": "t4",
                    }),
                    json.dumps({
                        "item_id": "ok-1",
                        "route": "packs",
                        "outcome": "needs_review",
                        "elapsed_s": 15.0,
                        "review_retries": 0,
                        "ts": "t5",
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
private_markers = [{json.dumps(marker)}]

[[patrols]]
id = "evolution-lab"

[patrols.precheck_config]
worker_activity_path = "./worker-activity.jsonl"
activity_sample = 5
leak_patterns = ["internal_host_[0-9]+"]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "evolution-lab")
            res = run_trace_precheck(cfg, patrol)

            self.assertEqual(res["recent_worker_outcomes"], {"unconfirmed": 4, "needs_review": 1})
            events = {e["item_id"]: e for e in res["recent_worker_events"]}

            self.assertEqual(events["u-1"]["unconfirmed_cause"], "unfinished_tools")
            self.assertEqual(events["u-1"]["unfinished_tool_count"], 2)
            self.assertEqual(events["u-1"]["unfinished_tool_statuses"], {"in_progress": 1, "pending": 1})
            self.assertNotIn("trigger_error_class", events["u-1"])

            self.assertEqual(events["u-2"]["unconfirmed_cause"], "cancel_timeout")
            self.assertEqual(events["u-2"]["unfinished_tool_count"], 1)
            self.assertEqual(events["u-2"]["unfinished_tool_statuses"], {"in_progress": 1})
            self.assertEqual(events["u-2"]["trigger_error_class"], "rpc_error")

            self.assertEqual(events["u-3"]["unconfirmed_cause"], "cancel_error")
            self.assertEqual(events["u-3"]["unfinished_tool_count"], 4)
            self.assertEqual(events["u-3"]["unfinished_tool_statuses"], {"in_progress": 1, "other": 3})
            self.assertEqual(events["u-3"]["trigger_error_class"], "runtime_exited")

            for key in expected_keys:
                self.assertNotIn(key, events["u-4"])
                self.assertNotIn(key, events["ok-1"])

            raw_res = json.dumps(res)
            for forbidden in (prompt_sentinel, tok_gh, tok_sk, priv_ref, marker):
                self.assertNotIn(forbidden, raw_res)

            # Public CLI precheck preserves all 4 schema keys and their public-safe values without leaks.
            cli = CliRunner().invoke(
                cli_main,
                ["patrol", "precheck", str(BASE_PATROLS_TOML), "--overlay", str(overlay), "--patrol", "evolution-lab"],
            )
            self.assertEqual(cli.exit_code, 0, cli.output)
            for forbidden in (prompt_sentinel, tok_gh, tok_sk, priv_ref, marker):
                self.assertNotIn(forbidden, cli.output)
            cli_events = {e["item_id"]: e for e in json.loads(cli.output)["recent_worker_events"]}
            self.assertEqual(cli_events["u-1"]["unconfirmed_cause"], "unfinished_tools")
            self.assertEqual(cli_events["u-1"]["unfinished_tool_count"], 2)
            self.assertEqual(cli_events["u-1"]["unfinished_tool_statuses"], {"in_progress": 1, "pending": 1})
            self.assertNotIn("trigger_error_class", cli_events["u-1"])
            self.assertEqual(cli_events["u-2"]["unconfirmed_cause"], "cancel_timeout")
            self.assertEqual(cli_events["u-2"]["trigger_error_class"], "rpc_error")
            self.assertEqual(cli_events["u-3"]["unconfirmed_cause"], "cancel_error")
            self.assertEqual(cli_events["u-3"]["unfinished_tool_statuses"], {"in_progress": 1, "other": 3})
            self.assertEqual(cli_events["u-3"]["trigger_error_class"], "runtime_exited")

            # Even if leak_patterns match substrings of those schema key names, _PRESERVED_SCHEMA_KEYS keeps the keys intact.
            strict_overlay = root / "strict-overlay.toml"
            strict_overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}
notify_visibility = "public"
private_markers = [{json.dumps(marker)}]

[[patrols]]
id = "evolution-lab"

[patrols.precheck_config]
worker_activity_path = "./worker-activity.jsonl"
activity_sample = 5
leak_patterns = ["error", "tool", "cause"]
""",
                encoding="utf-8",
            )
            strict_res = run_patrol_precheck(load_patrol_config(BASE_PATROLS_TOML, strict_overlay), patrol_id="evolution-lab")
            strict_events = {e["item_id"]: e for e in strict_res["evolution-lab"]["recent_worker_events"]}
            for item_id in ("u-1", "u-2", "u-3"):
                for key in ("unconfirmed_cause", "unfinished_tool_count", "unfinished_tool_statuses"):
                    self.assertIn(key, strict_events[item_id])
            self.assertIn("trigger_error_class", strict_events["u-2"])
            self.assertIn("trigger_error_class", strict_events["u-3"])
            self.assertNotIn("trigger_error_class", strict_events["u-1"])


if __name__ == "__main__":
    unittest.main()

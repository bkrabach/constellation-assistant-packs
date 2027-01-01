"""Focused tests for built-in council patrol prechecks (drift, craft, trace, sentinel) and Vigil ACP runner."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from click.testing import CliRunner

from agent_pack.cli import main as cli_main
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
            self.assertEqual(pin_ok["unpinned_commit_count"], 2)
            self.assertTrue(any("debounce search" in c for c in pin_ok["unpinned_commits"]))

            # Path traversal pin_file must not read ../escape.json
            pin_blocked = res["pin_drift"][1]
            self.assertEqual(pin_blocked["pinned_revision"], "")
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
            self.assertEqual(cli_payload["pin_drift"][0]["unpinned_commit_count"], 2)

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
                    json.dumps({"item_id": "c-2", "route": "r1", "outcome": "error", "elapsed_s": 12, "review_retries": 1, "ts": "t2"}),
                    json.dumps({"item_id": "c-3", "route": "r2", "outcome": "completed", "elapsed_s": 31, "review_retries": 0, "pr_url": "https://example/pr/3", "ts": "t3"}),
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
            self.assertEqual(res["recent_worker_outcomes"], {"completed": 2, "error": 1})
            self.assertEqual([e["item_id"] for e in res["recent_worker_events"]], ["c-2", "c-3"])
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
            leaks = res["public_repo_private_leaks"]["example/public-app"]
            self.assertEqual(len(leaks), 2)
            self.assertTrue(all(ln.startswith("src/cfg.py:") for ln in leaks))
            # tests/ is excluded and leaked marker values are redacted from output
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

            # Fake Vigil ACP server without `modes` (matches minimal Vigil ACP) that also sends a permission request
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
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"sessionId": "v-sess-1"}}}}), flush=True)
    elif method == "session/prompt":
        print(json.dumps({{"jsonrpc": "2.0", "id": 99, "method": "session/request_permission", "params": {{"options": [{{"optionId": "deny_once", "kind": "reject_once"}}]}}}}) , flush=True)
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


if __name__ == "__main__":
    unittest.main()

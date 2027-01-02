"""Focused unit tests for public dual/role review and autonomous Bridges 1-3."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from click.testing import CliRunner

from agent_pack.bridges import (
    check_diff_boundaries,
    classify_checks,
    evaluate_pr,
    find_dual_approval_receipt,
    infer_route,
    is_design_or_rfc_issue,
    load_autonomy_config,
    mentions_forbidden,
    post_slack,
    run_intake_bridge,
    run_release_bridge,
)
from agent_pack.cli import main as cli_main
from agent_pack.review import (
    build_prioritized_diff,
    extract_role_verdict,
    is_test_path,
    run_dual_review,
    run_role_review,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_AUTONOMY_TOML = REPO_ROOT / "teams" / "ecosystem-council" / "autonomy.base.toml"


def _init_git_repo(root: Path) -> tuple[str, str]:
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=root, check=True)
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("assert True\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    (root / "src" / "app.py").write_text("x = 2\n# source change\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("assert 2 == 2\n" + ("# pad\n" * 60), encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "change"], cwd=root, check=True)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    return base, head


class TestReviewAndBridges(unittest.TestCase):
    def test_public_base_and_overlay_merge_preserves_mandatory_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            overlay = Path(td) / "overlay.toml"
            overlay.write_text(
                'project = "demo_council"\n'
                'branch_prefix = "demo/"\n'
                'forbidden_patterns = ["org/secret-core"]\n'
                'trusted_github_authors = ["alice"]\n'
                '[channels]\nintake = "C12345"\nreleases = "C67890"\n'
                '[[repos]]\nname = "org/web"\npath = "~/web"\nprefix = "[Web]"\npublic = true\n'
                'route_hints = ["src/ui/"]\n',
                encoding="utf-8",
            )
            cfg = load_autonomy_config(BASE_AUTONOMY_TOML, overlay)
            self.assertEqual(cfg["project"], "demo_council")
            self.assertEqual(cfg["branch_prefix"], "demo/")
            self.assertIn("amplifier-core", cfg["forbidden_patterns"])
            self.assertIn("microsoft/amplifier-core", cfg["forbidden_patterns"])
            self.assertIn("org/secret-core", cfg["forbidden_patterns"])
            self.assertEqual(cfg["channels"]["intake"], "C12345")
            self.assertEqual(cfg["roles"]["intake"], "chief-of-staff")
            self.assertEqual(infer_route(cfg, "org/other", "Fix src/ui/nav.jsx", ""), ("org/web", "[Web]"))

    def test_is_design_or_rfc_issue(self) -> None:
        self.assertTrue(is_design_or_rfc_issue("[RFC] Container mode", []))
        self.assertTrue(is_design_or_rfc_issue("  [Design] New flow", []))
        self.assertTrue(is_design_or_rfc_issue("Regular title", [{"name": "triage:design-first"}]))
        self.assertTrue(is_design_or_rfc_issue("Regular title", ["enhancement"]))
        self.assertFalse(is_design_or_rfc_issue("Crash on startup", [{"name": "bug"}]))

    def test_mentions_forbidden_negation_aware(self) -> None:
        cfg = {"forbidden_patterns": ["amplifier-core", "microsoft/amplifier-core"]}
        self.assertFalse(mentions_forbidden(cfg, "Zero amplifier-core changes required; fix inside app."))
        self.assertFalse(mentions_forbidden(cfg, "Do not modify `microsoft/amplifier-core` for this bug."))
        self.assertFalse(mentions_forbidden(cfg, "Keep work strictly outside amplifier-core."))
        self.assertTrue(mentions_forbidden(cfg, "We need to modify amplifier-core to expose a new hook."))
        self.assertTrue(mentions_forbidden(cfg, "Zero amplifier-core edits in phase 1, then patch amplifier-core in phase 2."))

    def test_check_diff_boundaries(self) -> None:
        clean = check_diff_boundaries("+hello = 1\n", ["src/app.py"], public_repo=True, forbidden_patterns=[])
        self.assertEqual(clean, [])
        forb = check_diff_boundaries("+ok\n", ["amplifier-core/lib.py"], public_repo=True, forbidden_patterns=[])
        self.assertEqual(forb, ["forbidden_path:amplifier-core/lib.py"])
        sec = check_diff_boundaries("+token = 'ghp_12345678901234567890123456'\n", ["src/a.py"], public_repo=False, forbidden_patterns=[])
        self.assertIn("secret_pattern_in_added_lines", sec)
        priv_ref = "+repo = 'org/demo" + "-pers" + "onal'\n"
        self.assertIn("private_personal_ref_in_public_repo", check_diff_boundaries(priv_ref, ["src/a.py"], public_repo=True, forbidden_patterns=[]))
        self.assertEqual(check_diff_boundaries(priv_ref, ["src/a.py"], public_repo=False, forbidden_patterns=[]), [])

    def test_already_in_beads_issue_number_boundary(self) -> None:
        from agent_pack.bridges import already_in_beads

        items = [{"id": "demo-10", "title": "[App] Fix login (issue #10)", "resolution": ""}]
        self.assertIsNone(already_in_beads(items, "#1", "Other bug"))
        self.assertEqual(already_in_beads(items, "#10", "Other bug"), "demo-10")

    def test_find_dual_approval_receipt_strict_matching(self) -> None:
        head = "a" * 40
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td)
            # Wrong SHA / P1 present should fail
            (rdir / f"bad-{head[:9]}.json").write_text(json.dumps({
                "head_sha": head,
                "reviews": [
                    {"family": "openai", "head_sha": head, "verdict": "approve", "p1_findings": ["real bug"]},
                    {"family": "anthropic", "head_sha": head, "verdict": "approve", "p1_findings": []},
                ],
            }), encoding="utf-8")
            ok, _, reason = find_dual_approval_receipt(rdir, head)
            self.assertFalse(ok)
            self.assertEqual(reason, "missing_exact_head_dual_approval")

            # Clean 2-family exact-head approval passes
            good_path = rdir / f"good-{head[:9]}.json"
            good_path.write_text(json.dumps({
                "head_sha": head,
                "reviews": [
                    {"family": "openai", "head_sha": head, "verdict": "approve", "p1_findings": []},
                    {"family": "anthropic", "head_sha": head, "verdict": "approve", "p1_findings": []},
                ],
            }), encoding="utf-8")
            ok, found, reason = find_dual_approval_receipt(rdir, head)
            self.assertTrue(ok)
            self.assertEqual(found, good_path)
            self.assertEqual(reason, "dual_approved")

    def test_classify_checks(self) -> None:
        self.assertEqual(classify_checks([]), ("none", ["no_status_checks"]))
        self.assertEqual(classify_checks([{"name": "ci", "status": "IN_PROGRESS", "conclusion": ""}]), ("pending", ["ci"]))
        self.assertEqual(classify_checks([{"name": "lint", "status": "COMPLETED", "conclusion": "FAILURE"}]), ("failed", ["lint:FAILURE"]))
        self.assertEqual(classify_checks([{"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}]), ("green", []))

    def test_prioritized_diff_source_first_and_truncation_disclosure(self) -> None:
        self.assertTrue(is_test_path("tests/test_app.py"))
        self.assertTrue(is_test_path("web/foo.test.tsx"))
        self.assertFalse(is_test_path("src/app.py"))
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            base, head = _init_git_repo(repo)
            full_diff, full_len, truncated = build_prioritized_diff(repo, f"{base}..{head}", max_chars=50_000)
            self.assertFalse(truncated)
            self.assertEqual(full_len, len(full_diff))
            self.assertLess(full_diff.index("src/app.py"), full_diff.index("tests/test_app.py"))

            short_diff, short_full, is_trunc = build_prioritized_diff(repo, f"{base}..{head}", max_chars=260)
            self.assertTrue(is_trunc)
            self.assertEqual(short_full, full_len)
            self.assertIn("src/app.py", short_diff)
            self.assertIn("[DIFF TRUNCATED:", short_diff)

    def test_run_dual_review_writes_exact_head_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            base, head = _init_git_repo(repo)
            rdir = Path(td) / "reviews"

            def fake_post(url: str, body: dict, headers: dict, timeout_s: float) -> dict:
                if "openai.com" in url:
                    return {"output_text": json.dumps({"verdict": "approve", "summary": "clean", "p1_findings": []})}
                return {"content": [{"type": "text", "text": json.dumps({"verdict": "approve", "summary": "clean", "p1_findings": []})}]}

            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test", "ANTHROPIC_API_KEY": "sk-ant-test"}), \
                 mock.patch("agent_pack.review._post_json", side_effect=fake_post):
                out = run_dual_review(repo, base, head, branch="worker/item-1", item_id="item-1", reviews_dir=rdir)
            self.assertEqual(len(out["reviews"]), 2)
            ok, path, _ = find_dual_approval_receipt(rdir, head)
            self.assertTrue(ok)
            self.assertEqual(str(path), out["receipt_path"])

    def test_run_role_review_logs_ledger_and_report(self) -> None:
        self.assertEqual(extract_role_verdict("Looks good.\nVerdict: `trim`"), "trim")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            base, head = _init_git_repo(repo)
            ledger, report = Path(td) / "ledger.jsonl", Path(td) / "report.md"
            roles = [{"name": "simplifier-craft", "backend": "vigil", "vigil_home": str(Path(td) / "v1")},
                     {"name": "user-sentinel", "backend": "vigil", "vigil_home": str(Path(td) / "v2")}]
            with mock.patch("agent_pack.review._ask_role_reviewer", side_effect=[
                ("simplifier-craft", "vigil", "Verdict: trim\n- Minor cleanup"),
                ("user-sentinel", "vigil", "Verdict: approve\n- Boundaries clean"),
            ]):
                out = run_role_review(repo, base, head, "org/repo#9", roles, ledger_path=ledger, report_path=report)
            self.assertEqual(out["trial_id"], "T-0001")
            self.assertEqual(out["verdicts"], {"simplifier-craft": "trim", "user-sentinel": "approve"})
            self.assertTrue(ledger.is_file())
            self.assertIn("Trial #1", report.read_text(encoding="utf-8"))

    def test_merge_gate_veto_blocks_while_non_veto_trim_passes(self) -> None:
        head = "b" * 40
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td) / "reviews"
            rdir.mkdir()
            (rdir / f"item-{head[:9]}.json").write_text(json.dumps({
                "head_sha": head,
                "reviews": [
                    {"family": "openai", "head_sha": head, "verdict": "approve", "p1_findings": []},
                    {"family": "anthropic", "head_sha": head, "verdict": "approve", "p1_findings": []},
                ],
            }), encoding="utf-8")
            cfg = {
                "project": "demo", "reviews_dir": str(rdir), "forbidden_patterns": ["amplifier-core"],
                "veto_roles": ["user-sentinel"], "veto_verdicts": ["request_changes", "burn_it_down"],
                "channels": {}, "roles": {},
            }
            repo_cfg = {"name": "org/app", "path": td, "public": True}
            pr = {
                "number": 12, "headRefOid": head, "headRefName": "worker/demo-1-fix", "isDraft": False,
                "url": "https://github.com/org/app/pull/12", "files": [{"path": "src/a.py"}],
                "statusCheckRollup": [{"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}],
            }
            fake_diff = subprocess.CompletedProcess(["gh"], 0, stdout="+x = 1\n", stderr="")

            # Veto role request_changes blocks auto-merge
            state_veto = {"role_reviews": {f"org/app#12@{head[:9]}": {"trial_id": "T-1", "verdicts": {"user-sentinel": "request_changes", "simplifier-craft": "approve"}}}}
            with mock.patch("agent_pack.bridges.run_cmd", return_value=fake_diff):
                res_veto = evaluate_pr(cfg, repo_cfg, pr, state_veto, dry_run=True)
            self.assertEqual(res_veto["status"], "vetoed_by_role")
            self.assertEqual(res_veto["vetoes"], ["user-sentinel:request_changes"])

            # Non-veto role returning trim does NOT block merge
            state_trim = {"role_reviews": {f"org/app#12@{head[:9]}": {"trial_id": "T-2", "verdicts": {"user-sentinel": "approve", "simplifier-craft": "trim"}}}}
            with mock.patch("agent_pack.bridges.run_cmd", return_value=fake_diff):
                res_trim = evaluate_pr(cfg, repo_cfg, pr, state_trim, dry_run=True)
            self.assertEqual(res_trim["status"], "would_auto_merge")
            self.assertEqual(res_trim["role_approvals"], "1/2")

    def test_post_slack_omits_redundant_role_prefix_and_release_ops_miner_depth_cap(self) -> None:
        cfg = {"channels": {"intake": "C999"}, "roles": {"intake": "chief-of-staff"}}
        res = post_slack(cfg, "chief-of-staff", "intake", "Queued item demo-1", dry_run=True)
        self.assertEqual(res["text"], "Queued item demo-1")
        self.assertNotIn("· AI]", res["text"])

        with tempfile.TemporaryDirectory() as td:
            feed = Path(td) / "activity.jsonl"
            feed.write_text(
                json.dumps({"item_id": "demo-1", "title": "[Ops] self heal", "outcome": "pr_failed", "pr_error": "Unknown JSON field", "ts": "t1"}) + "\n"
                + json.dumps({"item_id": "demo-2", "title": "[App] normal bug", "outcome": "pr_failed", "pr_error": "Unknown JSON field", "ts": "t2"}) + "\n",
                encoding="utf-8",
            )
            rcfg = {
                "project": "demo", "work_tracker_bin": "amplifier-work-tracker",
                "state_path": str(Path(td) / "state.json"), "activity_feed_path": str(feed),
                "ops_followup_repo": "org/packs", "max_followup_depth": 1, "channels": {}, "roles": {}, "repos": [],
            }
            out = run_release_bridge(rcfg, dry_run=True)
            self.assertEqual([a["kind"] for a in out["ops"]], ["ops_alerted", "ops_filed_beads"])

    def test_cli_help_and_dry_run(self) -> None:
        runner = CliRunner()
        for argv in (["review", "--help"], ["review", "dual", "--help"], ["review", "roles", "--help"],
                     ["bridge", "--help"], ["bridge", "intake", "--help"], ["bridge", "merge-gate", "--help"], ["bridge", "release", "--help"]):
            res = runner.invoke(cli_main, argv)
            self.assertEqual(res.exit_code, 0, msg=f"{argv}: {res.output}")

        with tempfile.TemporaryDirectory() as td:
            overlay = Path(td) / "overlay.toml"
            overlay.write_text(f'state_path = "{Path(td) / "state.json"}"\nactivity_feed_path = "{Path(td) / "missing.jsonl"}"\n', encoding="utf-8")
            with mock.patch("agent_pack.bridges.run_cmd", return_value=subprocess.CompletedProcess(["x"], 0, stdout='{"items":[]}', stderr="")):
                r1 = runner.invoke(cli_main, ["bridge", "intake", str(BASE_AUTONOMY_TOML), "--overlay", str(overlay), "--dry-run"])
                r2 = runner.invoke(cli_main, ["bridge", "merge-gate", str(BASE_AUTONOMY_TOML), "--overlay", str(overlay), "--dry-run"])
                r3 = runner.invoke(cli_main, ["bridge", "release", str(BASE_AUTONOMY_TOML), "--overlay", str(overlay), "--dry-run"])
            for res in (r1, r2, r3):
                self.assertEqual(res.exit_code, 0, msg=res.output)
                self.assertTrue(json.loads(res.output)["dry_run"])

            # Intake dry-run via library skips RFC issues cleanly
            cfg = load_autonomy_config(BASE_AUTONOMY_TOML, overlay)
            cfg["repos"] = [{"name": "org/app", "path": td, "prefix": "[App]", "watch_issues": True}]
            cfg["trusted_github_authors"] = ["alice"]
            with mock.patch("agent_pack.bridges.run_cmd", return_value=subprocess.CompletedProcess(["x"], 0, stdout='{"items":[]}', stderr="")), \
                 mock.patch("agent_pack.bridges.gh_json", return_value=[{"number": 7, "title": "[RFC] Big idea", "body": "", "author": {"login": "alice"}, "url": "https://example/7", "labels": []}]):
                intake_out = run_intake_bridge(cfg, dry_run=True)
            self.assertEqual(intake_out["github"], [{"kind": "skipped_rfc_design", "key": "org/app#7"}])


if __name__ == "__main__":
    unittest.main()

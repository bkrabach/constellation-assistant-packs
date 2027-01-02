"""Focused unit tests for public dual/role review and autonomous Bridges 1-3."""
from __future__ import annotations

import concurrent.futures
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from click.testing import CliRunner

from agent_pack.bridges import (
    _merge_and_record,
    _verify_and_closeout,
    already_in_beads,
    check_diff_boundaries,
    classify_checks,
    evaluate_pr,
    find_dual_approval_receipt,
    infer_route,
    is_design_or_rfc_issue,
    load_autonomy_config,
    load_state,
    mentions_forbidden,
    post_slack,
    run_intake_bridge,
    run_release_bridge,
    save_state,
)
from agent_pack.cli import main as cli_main
from agent_pack.review import (
    MAX_ROLE_ERROR_CHARS,
    ReviewError,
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

    def test_already_in_beads_issue_number_boundary_and_multi_repo_scope(self) -> None:
        long_title = "Identical long title across two different repositories for dedup"
        items = [{"id": "demo-10", "title": f"[App] {long_title} (org/a#10)", "description": "Source: https://github.com/org/a/issues/10", "resolution": ""}]
        self.assertIsNone(already_in_beads(items, "org/a#1", long_title, url="https://github.com/org/a/issues/1"))
        self.assertIsNone(already_in_beads(items, "org/b#10", long_title, url="https://github.com/org/b/issues/10"))
        self.assertEqual(already_in_beads(items, "org/a#10", "Different title", url="https://github.com/org/a/issues/10"), "demo-10")
        self.assertEqual(already_in_beads(items, "", long_title), "demo-10")

        with tempfile.TemporaryDirectory() as td:
            priv_repo = "org/priv" + "-pers" + "onal"
            cfg = {
                "project": "demo", "work_tracker_bin": "amplifier-work-tracker",
                "state_path": str(Path(td) / "state.json"), "trusted_github_authors": ["alice"],
                "forbidden_patterns": ["amplifier-core"], "channels": {}, "roles": {},
                "repos": [
                    {"name": "org/a", "path": td, "prefix": "[A]", "public": True, "watch_issues": True, "route_hints": ["src/ui/"]},
                    {"name": "org/b", "path": td, "prefix": "[B]", "public": True, "watch_issues": True},
                    {"name": priv_repo, "path": td, "prefix": "[P]", "public": False, "watch_issues": True},
                ],
            }
            fake_items = json.dumps({"items": [{"id": "demo-1", "title": f"[A] {long_title} (org/a#12)", "resolution": ""}]})

            def fake_gh(args: list[str], **kw: object) -> list[dict]:
                repo = args[args.index("--repo") + 1]
                body = "touches src/ui/nav.jsx" if repo == priv_repo else "details"
                return [{"number": 12, "title": long_title, "body": body, "author": {"login": "alice"}, "url": f"https://github.com/{repo}/issues/12", "labels": []}]

            with mock.patch("agent_pack.bridges.run_cmd", return_value=subprocess.CompletedProcess(["x"], 0, stdout=fake_items, stderr="")), \
                 mock.patch("agent_pack.bridges.gh_json", side_effect=fake_gh):
                out = run_intake_bridge(cfg, dry_run=True)
            self.assertEqual([(a["kind"], a["key"]) for a in out["github"]], [("filed_github", "org/b#12"), ("escalated_private_to_public", f"{priv_repo}#12")])

    def test_find_dual_approval_receipt_strict_matching(self) -> None:
        head = "a" * 40
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td)
            # P1 present or missing p1_findings field must fail
            (rdir / f"bad1-{head[:9]}.json").write_text(json.dumps({
                "head_sha": head,
                "reviews": [
                    {"family": "openai", "head_sha": head, "verdict": "approve", "p1_findings": ["real bug"]},
                    {"family": "anthropic", "head_sha": head, "verdict": "approve", "p1_findings": []},
                ],
            }), encoding="utf-8")
            (rdir / f"bad2-{head[:9]}.json").write_text(json.dumps({
                "head_sha": head,
                "reviews": [
                    {"family": "openai", "head_sha": head, "verdict": "approve"},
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
        self.assertEqual(classify_checks([{"name": "skip", "status": "COMPLETED", "conclusion": "SKIPPED"}]), ("failed", ["skip:SKIPPED"]))
        self.assertEqual(classify_checks([{"name": "neut", "status": "COMPLETED", "conclusion": "NEUTRAL"}]), ("failed", ["neut:NEUTRAL"]))
        self.assertEqual(classify_checks([{"name": "stale", "status": "COMPLETED", "conclusion": "STALE"}]), ("failed", ["stale:STALE"]))
        self.assertEqual(classify_checks([{"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}]), ("green", []))
        self.assertEqual(classify_checks([{"context": "legacy", "state": "SUCCESS"}]), ("green", []))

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

            # Malformed p1_findings (string instead of list) must raise ReviewError
            def bad_post(url: str, body: dict, headers: dict, timeout_s: float) -> dict:
                if "openai.com" in url:
                    return {"output_text": json.dumps({"verdict": "approve", "summary": "oops", "p1_findings": "real bug"})}
                return {"content": [{"type": "text", "text": json.dumps({"verdict": "approve", "summary": "clean", "p1_findings": []})}]}

            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test", "ANTHROPIC_API_KEY": "sk-ant-test"}), \
                 mock.patch("agent_pack.review._post_json", side_effect=bad_post):
                with self.assertRaises(ReviewError):
                    run_dual_review(repo, base, head, branch="worker/item-1", item_id="item-1", reviews_dir=rdir)

    def test_run_role_review_logs_ledger_and_report(self) -> None:
        self.assertEqual(extract_role_verdict("Looks good.\nVerdict: `trim`"), "trim")
        self.assertEqual(extract_role_verdict("Verdict: approve | request_changes | trim | burn_it_down"), "comment")
        self.assertEqual(extract_role_verdict("Verdict: approve | request_changes\nFinal Verdict: Request Changes"), "request_changes")
        self.assertEqual(extract_role_verdict("Verdict: request-changes"), "request_changes")
        self.assertEqual(extract_role_verdict("Verdict: changes requested"), "request_changes")
        self.assertEqual(extract_role_verdict("Verdict: burn it down"), "burn_it_down")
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
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(ledger.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)
            rec = json.loads(ledger.read_text(encoding="utf-8").strip())
            for rname in ("simplifier-craft", "user-sentinel"):
                self.assertIsInstance(rec["role_reviewers"][rname]["elapsed_s"], float)
                self.assertGreaterEqual(rec["role_reviewers"][rname]["elapsed_s"], 0.0)
            self.assertIn("Trial #1", report.read_text(encoding="utf-8"))

    def test_run_role_review_isolates_failures_timeouts_redacts_errors_and_records_elapsed_s(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            base, head = _init_git_repo(repo)
            ledger, report = Path(td) / "ledger.jsonl", Path(td) / "report.md"
            keys_file = Path(td) / "keys.env"
            # Dynamically assemble synthetic secrets so tests stay secret-scanner safe.
            syn_aiza = "AIza" + "SySyntheticKey1234567890"
            syn_sk = "sk-" + "syntheticSecret1234567890"
            syn_bearer = "tok_synthetic_bearer_987654321"
            syn_query = "query_secret_987654"
            syn_hdr = "hdr_secret_654321"
            syn_basic = "dXNlcjpzdXBlcnNlY3JldA=="
            syn_custom = "custom_keys_env_secret_555"
            keys_file.write_text(f"CUSTOM_REVIEW_KEY={syn_custom}\n", encoding="utf-8")

            roles = [
                {"name": "role-ok-1", "backend": "vigil", "vigil_home": str(Path(td) / "v1")},
                {"name": "role-ok-2", "backend": "vigil", "vigil_home": str(Path(td) / "v2")},
                {"name": "role-ok-3", "backend": "gemini", "model": "gemini-test"},
                {"name": "role-exc", "backend": "gemini", "model": "gemini-fail"},
                {"name": "role-hang", "backend": "vigil", "vigil_home": str(Path(td) / "v5")},
            ]
            release_hang = threading.Event()

            def fake_ask(spec: dict, prompt: str, keys: dict, timeout_s: float) -> tuple[str, str, str]:
                name = spec["name"]
                if name == "role-ok-1":
                    return name, "vigil", "Verdict: approve\n- Looks solid"
                if name == "role-ok-2":
                    time.sleep(0.04)
                    return name, "vigil", "Verdict: trim\n- Minor cleanup"
                if name == "role-ok-3":
                    return name, "gemini-test", "Verdict: request_changes\n- Fix edge case"
                if name == "role-exc":
                    raise RuntimeError(
                        f"upstream 500 for {syn_aiza} {syn_sk} Bearer {syn_bearer} "
                        f"https://example.test/v1?key={syn_query} x-goog-api-key: {syn_hdr} "
                        f"Authorization: Basic {syn_basic} raw={syn_custom} " + ("pad " * 200)
                    )
                if name == "role-hang":
                    release_hang.wait(5.0)
                    return name, "vigil", "Verdict: approve"
                raise AssertionError(f"unexpected role {name}")

            t0 = time.monotonic()
            try:
                with mock.patch("agent_pack.review._ask_role_reviewer", side_effect=fake_ask):
                    out = run_role_review(
                        repo, base, head, "org/repo#42", roles,
                        ledger_path=ledger, report_path=report, keys_file=keys_file, timeout_s=0.06,
                    )
            finally:
                release_hang.set()
            wall_s = time.monotonic() - t0
            self.assertLess(wall_s, 2.0, "hung reviewer must not block run_role_review exit")

            self.assertEqual(out["trial_id"], "T-0001")
            self.assertEqual(
                out["verdicts"],
                {
                    "role-ok-1": "approve",
                    "role-ok-2": "trim",
                    "role-ok-3": "request_changes",
                    "role-exc": "error",
                    "role-hang": "error",
                },
            )
            self.assertEqual(set(out["errors"]), {"role-exc", "role-hang"})

            ledger_text = ledger.read_text(encoding="utf-8")
            report_text = report.read_text(encoding="utf-8")
            for forbidden in (syn_aiza, syn_sk, syn_bearer, syn_query, syn_hdr, syn_basic, syn_custom):
                self.assertNotIn(forbidden, ledger_text)
                self.assertNotIn(forbidden, report_text)

            rec = json.loads(ledger_text.strip())
            rr = rec["role_reviewers"]
            self.assertEqual(rr["role-ok-1"]["verdict"], "approve")
            self.assertEqual(rr["role-ok-2"]["verdict"], "trim")
            self.assertEqual(rr["role-ok-3"]["verdict"], "request_changes")
            self.assertEqual(rr["role-exc"]["verdict"], "error")
            self.assertEqual(rr["role-exc"]["model"], "gemini-fail")
            self.assertEqual(rr["role-exc"]["text"], "")
            self.assertIn("[redacted]", rr["role-exc"]["error"])
            self.assertLessEqual(len(rr["role-exc"]["error"]), MAX_ROLE_ERROR_CHARS)
            self.assertEqual(rr["role-hang"]["verdict"], "error")
            self.assertIn("TimeoutError", rr["role-hang"]["error"])
            self.assertLessEqual(len(rr["role-hang"]["error"]), MAX_ROLE_ERROR_CHARS)

            for spec in roles:
                entry = rr[spec["name"]]
                self.assertIsInstance(entry["elapsed_s"], float)
                self.assertGreaterEqual(entry["elapsed_s"], 0.0)
                self.assertEqual(out["elapsed_s"][spec["name"]], entry["elapsed_s"])
            self.assertGreaterEqual(rr["role-ok-2"]["elapsed_s"], 0.03)
            self.assertGreaterEqual(rr["role-hang"]["elapsed_s"], 0.06)

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(ledger.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)

    def test_run_role_review_ledger_lock_0600_tail_read_and_concurrency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            base, head = _init_git_repo(repo)
            roles = [{"name": "simplifier-craft", "backend": "vigil", "vigil_home": str(Path(td) / "v1")}]

            # 1) Large pre-existing ledger (~1 MB, permissive 0644) is NOT loaded into memory and is tightened to 0600.
            big_ledger = Path(td) / "big-ledger.jsonl"
            pad = "x" * 380
            with big_ledger.open("w", encoding="utf-8") as fh:
                for i in range(1, 2501):
                    fh.write(json.dumps({"trial_id": f"T-{i:04d}", "pad": pad}) + "\n")
            if os.name == "posix":
                os.chmod(big_ledger, 0o644)
            big_size = big_ledger.stat().st_size
            self.assertGreater(big_size, 900_000)

            real_read = os.read
            real_read_text = Path.read_text
            bytes_read = 0

            def spy_read(fd: int, n: int) -> bytes:
                nonlocal bytes_read
                data = real_read(fd, n)
                bytes_read += len(data)
                return data

            def guard_read_text(path_self: Path, *args: object, **kwargs: object) -> str:
                if path_self.resolve() == big_ledger.resolve():
                    raise AssertionError("full-file read_text must not be called on ledger")
                return real_read_text(path_self, *args, **kwargs)

            with mock.patch("agent_pack.review._ask_role_reviewer", return_value=("simplifier-craft", "vigil", "Verdict: approve")), \
                 mock.patch("agent_pack.review.os.read", side_effect=spy_read), \
                 mock.patch.object(Path, "read_text", new=guard_read_text):
                out = run_role_review(repo, base, head, "org/repo#100", roles, ledger_path=big_ledger)

            self.assertEqual(out["trial_id"], "T-2501")
            self.assertLessEqual(bytes_read, 16_384, f"expected O(1) tail read, read {bytes_read} of {big_size} bytes")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(big_ledger.stat().st_mode), 0o600)

            # 2) Tail edge cases: missing trailing newline, trailing blank lines, >8 KB last line, and corrupt tail fallback.
            edge_ledger = Path(td) / "edge-ledger.jsonl"
            edge_ledger.write_text(json.dumps({"trial_id": "T-0009"}), encoding="utf-8")  # no trailing newline
            with mock.patch("agent_pack.review._ask_role_reviewer", return_value=("simplifier-craft", "vigil", "Verdict: approve")):
                out_nl = run_role_review(repo, base, head, "org/repo#101", roles, ledger_path=edge_ledger)
            self.assertEqual(out_nl["trial_id"], "T-0010")
            parsed_lines = [json.loads(ln) for ln in edge_ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual([r["trial_id"] for r in parsed_lines], ["T-0009", "T-0010"])

            with edge_ledger.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"trial_id": "T-0011", "big": "z" * 18_000}) + "\n\n   \n")
            with mock.patch("agent_pack.review._ask_role_reviewer", return_value=("simplifier-craft", "vigil", "Verdict: approve")):
                out_long = run_role_review(repo, base, head, "org/repo#102", roles, ledger_path=edge_ledger)
            self.assertEqual(out_long["trial_id"], "T-0012")

            with edge_ledger.open("a", encoding="utf-8") as fh:
                fh.write("{corrupt-tail\n")
            with mock.patch("agent_pack.review._ask_role_reviewer", return_value=("simplifier-craft", "vigil", "Verdict: approve")):
                out_corrupt = run_role_review(repo, base, head, "org/repo#103", roles, ledger_path=edge_ledger)
            self.assertEqual(out_corrupt["trial_id"], "T-0013")

            # 3) Concurrent reviews serialize trial_id assignment and JSONL appends with zero duplicates.
            conc_ledger, conc_report = Path(td) / "conc-ledger.jsonl", Path(td) / "conc-report.md"
            workers = 10
            barrier = threading.Barrier(workers)

            def concurrent_ask(spec: dict, prompt: str, keys: dict, timeout_s: float) -> tuple[str, str, str]:
                barrier.wait(timeout=5.0)
                return spec["name"], "vigil", "Verdict: approve\n- ok"

            with mock.patch("agent_pack.review._ask_role_reviewer", side_effect=concurrent_ask):
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    futs = [
                        pool.submit(
                            run_role_review, repo, base, head, f"org/repo#{i}", roles,
                            ledger_path=conc_ledger, report_path=conc_report,
                        )
                        for i in range(workers)
                    ]
                    outs = [f.result(timeout=15) for f in futs]

            expected_ids = [f"T-{i:04d}" for i in range(1, workers + 1)]
            self.assertEqual(sorted(o["trial_id"] for o in outs), expected_ids)
            ledger_records = [json.loads(ln) for ln in conc_ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual([r["trial_id"] for r in ledger_records], expected_ids)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(conc_ledger.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(conc_report.stat().st_mode), 0o600)

            # 4) Cross-process concurrent appends also serialize trial_id assignment via exclusive file lock.
            proc_script = (
                "import sys; from pathlib import Path; "
                "from agent_pack.review import _append_ledger_record; "
                "lp = Path(sys.argv[1]); "
                "[(_append_ledger_record(lp, {'trial_id': '', 'proc': sys.argv[2], 'n': i})) for i in range(4)]"
            )
            env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
            procs = [subprocess.Popen([sys.executable, "-c", proc_script, str(conc_ledger), str(p)], env=env) for p in range(4)]
            for proc in procs:
                self.assertEqual(proc.wait(timeout=15), 0)
            all_records = [json.loads(ln) for ln in conc_ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual([r["trial_id"] for r in all_records], [f"T-{i:04d}" for i in range(1, workers + 16 + 1)])

    def test_merge_gate_veto_incomplete_base_branch_and_trim(self) -> None:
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
            repo_cfg = {"name": "org/app", "path": td, "public": True, "base_branch": "main"}
            pr = {
                "number": 12, "headRefOid": head, "headRefName": "worker/demo-1-fix", "baseRefName": "main",
                "isDraft": False, "url": "https://github.com/org/app/pull/12", "files": [{"path": "src/a.py"}],
                "statusCheckRollup": [{"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}],
            }
            fake_diff = subprocess.CompletedProcess(["gh"], 0, stdout="+x = 1\n", stderr="")

            # PR targeting non-base branch is skipped before gates
            non_main = {**pr, "baseRefName": "release/v1"}
            self.assertEqual(evaluate_pr(cfg, repo_cfg, non_main, {}, dry_run=True)["status"], "skip_non_base_branch")

            # Missing, unparseable ('comment'), or errored ('error') veto-role verdict fails CLOSED (never auto-merges)
            with mock.patch("agent_pack.bridges.run_cmd", return_value=fake_diff):
                res_missing = evaluate_pr(cfg, repo_cfg, pr, {}, dry_run=True)
                res_comment = evaluate_pr(cfg, repo_cfg, pr, {"role_reviews": {f"org/app#12@{head[:9]}": {"trial_id": "T-0", "verdicts": {"user-sentinel": "comment"}}}}, dry_run=True)
                res_error = evaluate_pr(cfg, repo_cfg, pr, {"role_reviews": {f"org/app#12@{head[:9]}": {"trial_id": "T-0", "verdicts": {"user-sentinel": "error"}}}}, dry_run=True)
            self.assertEqual(res_missing["status"], "blocked_role_incomplete")
            self.assertEqual(res_comment["status"], "blocked_role_incomplete")
            self.assertEqual(res_error["status"], "blocked_role_incomplete")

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

    def test_merge_uses_github_merge_commit_premerge_refresh_and_closeout_hygiene(self) -> None:
        head, merge_oid = "c" * 40, "d" * 40
        cfg = {"project": "demo", "channels": {}, "roles": {}, "repos": [
            {"name": "org/public-app", "public": True},
            {"name": "org/secret-priv", "public": False},
        ]}
        repo_cfg = {"name": "org/public-app", "path": "/tmp/nonexistent", "base_branch": "main"}
        pr = {"number": 5, "headRefOid": head, "headRefName": "worker/demo-5-fix", "url": "https://github.com/org/public-app/pull/5"}

        # Pre-merge refresh catches same-head CI regression or base branch retargeting and blocks merge
        for live_bad in (
            {"isDraft": False, "baseRefName": "main", "headRefOid": head, "statusCheckRollup": [{"name": "test", "status": "COMPLETED", "conclusion": "FAILURE"}]},
            {"isDraft": False, "baseRefName": "other", "headRefOid": head, "statusCheckRollup": [{"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}]},
        ):
            with mock.patch("agent_pack.bridges.gh_json", return_value=live_bad), \
                 mock.patch("agent_pack.bridges.run_cmd") as mock_run:
                res = _merge_and_record(cfg, repo_cfg, pr, {"trial_id": "T-9", "verdicts": {"user-sentinel": "approve"}}, {"item_sources": {}})
            self.assertEqual(res["status"], "blocked_stale_premerge")
            mock_run.assert_not_called()

        # Successful merge omits --admin by default and records GitHub mergeCommit.oid even if local fetch fails
        state: dict = {"item_sources": {}}
        merge_cmds: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["gh", "pr", "merge"]:
                merge_cmds.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="fetch failed")

        live_ok = {"isDraft": False, "baseRefName": "main", "headRefOid": head, "statusCheckRollup": [{"name": "test", "status": "COMPLETED", "conclusion": "SUCCESS"}]}
        with mock.patch("agent_pack.bridges.run_cmd", side_effect=fake_run), \
             mock.patch("agent_pack.bridges.gh_json", side_effect=[live_ok, {"state": "MERGED", "mergeCommit": {"oid": merge_oid}}]):
            res_ok = _merge_and_record(cfg, repo_cfg, pr, {"trial_id": "T-9", "verdicts": {"user-sentinel": "approve"}}, state)
        self.assertIsNone(res_ok)
        self.assertNotIn("--admin", merge_cmds[0])
        self.assertEqual(state["merged_prs"]["org/public-app#5"]["merge_sha"], merge_oid)

        # Overlapping bridge state saves preserve independently owned keys and release flags
        with tempfile.TemporaryDirectory() as td:
            scfg = {"state_path": str(Path(td) / "state.json")}
            s_intake = load_state(scfg)
            s_merge = load_state(scfg)
            s_release = load_state(scfg)
            s_intake["seen_issues"]["org/a#1"] = {"action": "filed"}
            s_intake["item_sources"]["demo-1"] = {"kind": "github_issue"}
            save_state(scfg, s_intake, merge_keys=("seen_issues", "seen_slack_ts", "item_sources"))
            s_release["merged_prs"]["org/a#1"] = {"repo": "org/a", "released_in": "v1.0.0", "release_verified": "PASS"}
            s_release["ops_offset"] = 12
            save_state(scfg, s_release, merge_keys=("merged_prs", "verified_releases", "pin_alerts", "ops_alerts", "ops_offset"))
            s_merge["merged_prs"]["org/a#1"] = {"repo": "org/a", "released_in": None}
            s_merge["merged_prs"]["org/a#2"] = {"repo": "org/a", "released_in": None}
            save_state(scfg, s_merge, merge_keys=("role_reviews", "escalated_prs", "merged_prs"))
            final = load_state(scfg)
            self.assertIn("org/a#1", final["seen_issues"])
            self.assertEqual(final["merged_prs"]["org/a#1"]["released_in"], "v1.0.0")
            self.assertIn("org/a#2", final["merged_prs"])
            self.assertEqual(final["ops_offset"], 12)

        # Public source issue routed to private repo must NOT leak private repo URL in GitHub closeout comment
        posted_cmds: list[list[str]] = []
        priv_url = "https://github.com/org/secret-priv/pull/99"
        close_state = {
            "verified_releases": {"v1.2.3": {"verdict": "PASS"}},
            "merged_prs": {
                "org/secret-priv#99": {
                    "repo": "org/secret-priv", "url": priv_url,
                    "source": {"kind": "github_issue", "repo": "org/public-app", "number": 42},
                }
            },
        }
        with mock.patch("agent_pack.bridges.run_cmd", side_effect=lambda cmd, **kw: (posted_cmds.append(cmd), subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""))[1]):
            _verify_and_closeout(cfg, close_state, "v1.2.3", ["org/secret-priv#99"], dry_run=False)
        self.assertEqual(len(posted_cmds), 1)
        body = posted_cmds[0][posted_cmds[0].index("--body") + 1]
        self.assertNotIn("secret-priv", body)
        self.assertIn("v1.2.3", body)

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

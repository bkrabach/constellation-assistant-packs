"""Tests for J1/J3 parity receipt producers and `--receipts-dir` ingestion (no VMs, no model calls)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from click.testing import CliRunner

from agent_pack.cli import main as cli_main
from agent_pack.parity import load_parity_spec, make_cell, parity_report_dict, run_parity_matrix
from agent_pack.parity_receipts import (
    build_j3_request,
    load_receipts_dir,
    produce_j1_sandbox_receipt,
    produce_j3_reality_check_receipt,
    write_receipt,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PARITY_SPEC_PATH = REPO_ROOT / "teams" / "ecosystem-council" / "parity" / "journeys.toml"
VERSION = "0.145.32"
NOW = datetime.now(timezone.utc)


def _baseline(name: str = "ubuntu-command", **overrides) -> dict:
    item = {
        "id": name,
        "revision": 1,
        "created_at": "2026-01-01T00:00:00+00:00",
        "spec": {"provider": "qemu", "guest_os": "linux", "architecture": "x86_64", "guest_agent": True},
        "retired": False,
        "purged": False,
        "quarantine": None,
        "source_instance_id": None,
    }
    item.update(overrides)
    return item


class FakeSandbox:
    """Fake `sandbox-computer` argv runner that records every call."""

    def __init__(
        self, *, baselines=None, exit_code=0, stdout=f"amplifier-unified {VERSION}\n", fail=None, state="destroyed",
        rc=None, override=None,
    ):
        self.rc, self.override = rc or {}, override or {}
        self.baselines = [_baseline()] if baselines is None else baselines
        self.exit_code, self.stdout, self.fail, self.state = exit_code, stdout, fail, state
        self.calls: list[list[str]] = []
        self.operation_id = ""

    def verbs(self) -> list[str]:
        return [argv[1] for argv in self.calls]

    def __call__(self, argv, timeout_s):
        rc, stdout, stderr = self._reply(argv, timeout_s)
        verb = argv[1]
        if verb in self.override:
            stdout = json.dumps({**json.loads(stdout), **self.override[verb]})
        return self.rc.get(verb, rc), stdout, stderr

    def _reply(self, argv, timeout_s):
        self.calls.append(argv)
        verb = argv[1]
        if verb == "acquire":
            self.operation_id = argv[argv.index("--operation-id") + 1]
            self.acquired = {
                "id": "sb-1",
                "operation_id": self.operation_id,
                "owner": argv[argv.index("--owner") + 1],
                "baseline_id": argv[argv.index("--baseline") + 1],
                "baseline_revision": int(argv[argv.index("--revision") + 1]),
                "state": "running",
            }
        if self.fail == verb:
            raise subprocess.TimeoutExpired(argv, timeout_s)
        if verb == "engines":
            engine = {"name": "qemu", "installed": True, "host_compatible": True, "accelerator_accessible": True, "version": "10.2.1"}
            return 0, json.dumps([engine]), ""
        if verb == "baselines":
            return 0, json.dumps(self.baselines), ""
        if verb == "acquire":
            return 0, json.dumps(self.acquired), ""
        if verb == "instances":
            return 0, json.dumps([{"id": "sb-1", "operation_id": self.operation_id}]), ""
        if verb == "exec":
            result = {"instance_id": "sb-1", "exit_code": self.exit_code, "stdout": self.stdout, "stderr": "", "timed_out": False}
            return (1 if self.exit_code else 0), json.dumps(result), ""
        if verb == "destroy":
            return 0, json.dumps({"id": "sb-1", "state": self.state}), ""
        raise AssertionError(f"unexpected verb {verb}")


def _report(result: str = "pass", *, surface: str = "web", version: str = VERSION, evidence: bool = True) -> str:
    shot = "![chat](evidence/01-chat.png)\n" if evidence else ""
    return f"# J3\n\n{shot}\n`PARITY-VERDICT: journey=J3 surface={surface} result={result} version={version}`\n"


def _log(
    report: str | None = None,
    *,
    status: str = "done",
    failed: bool = False,
    when: datetime = NOW,
    target: str | None = "https://app.example.test",
    directory: Path | None = None,
) -> str:
    started = {"target": target, "directory": str(directory) if directory else None}
    events = [{"kind": "started", "time": when.isoformat(), "data": started}]
    if failed:
        events.append({"kind": "failed", "time": when.isoformat(), "data": {"code": "no-report", "message": "agent ended"}})
    elif report is not None:
        data = {"status": status, "report": report, "elapsed_seconds": 12.5}
        events.append({"kind": "finished", "time": when.isoformat(), "data": data})
    return "".join(json.dumps(e) + "\n" for e in events)


def _check_dir(root: Path) -> Path:
    """A check directory holding the evidence file `_report` cites."""
    (root / "evidence").mkdir(parents=True, exist_ok=True)
    (root / "evidence" / "01-chat.png").write_bytes(b"png")
    return root


def _cell(receipt: dict) -> dict:
    return receipt["results"][0]


class J1ProducerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = load_parity_spec(PARITY_SPEC_PATH)

    def _produce(self, fake, **kwargs):
        kwargs.setdefault("verify_argv", ["/bin/sh", "-c", "install-and-check"])
        return produce_j1_sandbox_receipt(
            self.spec, "linux-x86_64", expected_version=VERSION, runner=fake, **kwargs
        )

    def test_real_acquire_verify_destroy_passes_clean_room(self) -> None:
        fake = FakeSandbox()
        receipt = self._produce(fake)
        cell = _cell(receipt)
        self.assertEqual(cell["status"], "PASS", cell["detail"])
        self.assertIs(cell["evidence"]["clean_room_verified"], True)
        self.assertEqual(cell["evidence"]["version"], VERSION)
        self.assertEqual(fake.verbs(), ["engines", "baselines", "acquire", "exec", "destroy"])
        exec_argv = fake.calls[3]
        self.assertEqual(exec_argv[exec_argv.index("--") + 1 :], ["/bin/sh", "-c", "install-and-check"])
        self.assertEqual(receipt["spec_id"], self.spec.id)
        self.assertEqual(receipt["expected_version"], VERSION)

    def test_missing_or_unclean_baseline_is_unavailable_without_creating_a_guest(self) -> None:
        unclean = [
            _baseline(source_instance_id="sb-used"),
            _baseline(retired=True),
            _baseline(spec={"provider": "qemu", "guest_os": "linux", "architecture": "x86_64", "guest_agent": False}),
        ]
        for baselines in ([], unclean):
            fake = FakeSandbox(baselines=baselines)
            cell = _cell(self._produce(fake))
            self.assertEqual(cell["status"], "UNAVAILABLE")
            self.assertIs(cell["evidence"]["clean_room_verified"], False)
            self.assertIn("source-onboard", cell["detail"])
            self.assertNotIn("acquire", fake.verbs())
        fake = FakeSandbox()
        cell = _cell(self._produce(fake, verify_argv=None))
        self.assertEqual(cell["status"], "UNAVAILABLE")
        self.assertNotIn("acquire", fake.verbs())

    def test_verify_failure_is_fail_and_still_destroys(self) -> None:
        fake = FakeSandbox(exit_code=3, stdout="installer broke")
        cell = _cell(self._produce(fake))
        self.assertEqual(cell["status"], "FAIL")
        self.assertIs(cell["evidence"]["clean_room_verified"], False)
        self.assertEqual(fake.verbs()[-1], "destroy")

    def test_timeouts_and_interrupts_still_destroy_the_guest(self) -> None:
        fake = FakeSandbox(fail="exec")
        self.assertEqual(_cell(self._produce(fake))["status"], "UNAVAILABLE")
        self.assertEqual(fake.verbs()[-1], "destroy")

        # Acquire that times out may still have created the clone: find it by operation id.
        fake = FakeSandbox(fail="acquire")
        self.assertEqual(_cell(self._produce(fake))["status"], "UNAVAILABLE")
        self.assertEqual(fake.verbs()[-2:], ["instances", "destroy"])

        class Interrupted(FakeSandbox):
            def __call__(self, argv, timeout_s):
                if argv[1] == "exec":
                    self.calls.append(argv)
                    raise KeyboardInterrupt
                return super().__call__(argv, timeout_s)

        fake = Interrupted()
        with self.assertRaises(KeyboardInterrupt):
            self._produce(fake)
        self.assertEqual(fake.verbs()[-1], "destroy")

        # No receipt survives an interrupt, so an unconfirmed destroy must still be reported.
        fake = Interrupted(state="running")
        with self.assertLogs("agent_pack.parity_receipts", "WARNING") as logs:
            with self.assertRaises(KeyboardInterrupt):
                self._produce(fake)
        self.assertIn("destroy --instance-id sb-1", logs.output[0])

    def test_version_must_be_observed_and_cleanup_confirmed(self) -> None:
        cell = _cell(self._produce(FakeSandbox(stdout="installed ok\n")))
        self.assertEqual((cell["status"], cell["evidence"]["clean_room_verified"]), ("UNAVAILABLE", False))
        upgraded = f"amplifier-unified 0.145.31\nupgrading\namplifier-unified {VERSION}\n"
        self.assertEqual(_cell(self._produce(FakeSandbox(stdout=upgraded)))["status"], "PASS")
        self.assertEqual(_cell(self._produce(FakeSandbox(stdout="amplifier-unified 0.1.0")))["status"], "DRIFT")
        cell = _cell(self._produce(FakeSandbox(state="running")))
        self.assertEqual(cell["status"], "UNAVAILABLE")
        self.assertIn("destroy --instance-id sb-1", cell["detail"])

    def test_nonzero_status_is_rejected_even_when_stdout_is_json(self) -> None:
        for verb in ("baselines", "acquire", "exec", "destroy"):
            with self.subTest(verb=verb):
                fake = FakeSandbox(rc={verb: 1})
                cell = _cell(self._produce(fake))
                self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
                self.assertIs(cell["evidence"]["clean_room_verified"], False)
                if verb == "acquire":
                    self.assertEqual(fake.verbs()[-3:], ["acquire", "instances", "destroy"])
        # A failing guest command must be reported with the matching CLI status.
        self.assertEqual(_cell(self._produce(FakeSandbox(exit_code=3, rc={"exec": 0})))["status"], "UNAVAILABLE")

    def test_guest_identity_must_match_before_clean_room_is_verified(self) -> None:
        mismatches = {
            "acquire": [
                {"operation_id": "other"}, {"owner": "other"}, {"baseline_id": "other"},
                {"baseline_revision": 2}, {"state": "stopped"},
            ],
            "exec": [{"instance_id": "sb-other"}],
            "destroy": [{"id": "sb-other"}],
        }
        for verb, overrides in mismatches.items():
            for override in overrides:
                with self.subTest(verb=verb, override=override):
                    fake = FakeSandbox(override={verb: override})
                    cell = _cell(self._produce(fake))
                    self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
                    self.assertIs(cell["evidence"]["clean_room_verified"], False)
                    self.assertIn("destroy", fake.verbs())
                    if verb == "acquire":
                        self.assertNotIn("exec", fake.verbs())

    def test_cli_turns_sigterm_and_sighup_into_cleanup(self) -> None:
        with mock.patch("agent_pack.cli.signal.signal") as register:
            CliRunner().invoke(
                cli_main,
                ["parity", "produce-j1", str(PARITY_SPEC_PATH), "--surface", "headless-cli", "--expected-version", VERSION],
            )
        registered = {call.args[0] for call in register.call_args_list}
        expected = {getattr(signal, n) for n in ("SIGTERM", "SIGHUP") if hasattr(signal, n)}
        self.assertLessEqual(expected, registered)

    def test_non_sandbox_cells_and_bad_inputs_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            produce_j1_sandbox_receipt(self.spec, "headless-cli", expected_version=VERSION)
        with self.assertRaises(ValueError):
            produce_j1_sandbox_receipt(self.spec, "linux-x86_64", expected_version="latest")
        fake = FakeSandbox()
        cell = _cell(produce_j1_sandbox_receipt(self.spec, "windows-x86_64", expected_version=VERSION, runner=fake))
        self.assertEqual(cell["status"], "UNAVAILABLE")
        self.assertEqual(fake.calls, [])

    def test_windows_export_ingestion_checks_provenance_and_keeps_its_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            export = Path(td)
            artifact = json.dumps({"surface_id": "windows-x86_64", "passed": True, "version": VERSION}).encode()
            provenance = {
                "guest_path": "C:\\sandbox\\output\\result.json",
                "guest_scope_observation": {"guest_absent": True},
                "sha256": hashlib.sha256(artifact).hexdigest(),
                "exported_at": "2026-01-02T03:04:05+00:00",
            }
            (export / "artifact").write_bytes(artifact)
            (export / "provenance.json").write_text(json.dumps(provenance))

            def ingest():
                return produce_j1_sandbox_receipt(
                    self.spec, "windows-x86_64", expected_version=VERSION, windows_export=export
                )

            receipt = ingest()
            self.assertEqual(_cell(receipt)["status"], "PASS")
            self.assertIs(_cell(receipt)["evidence"]["clean_room_verified"], True)
            self.assertEqual(receipt["generated_at"], "2026-01-02T03:04:05+00:00")
            (export / "artifact").write_bytes(artifact + b" ")
            with self.assertRaises(ValueError):
                ingest()


class J3ProducerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = load_parity_spec(PARITY_SPEC_PATH)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = _check_dir(Path(self.tmp.name))

    def _convert(self, log: str, surface: str = "web") -> dict:
        path = self.root / "events.jsonl"
        path.write_text(log)
        return produce_j3_reality_check_receipt(self.spec, surface, expected_version=VERSION, from_jsonl=path)

    def test_from_jsonl_passes_only_with_bound_verdict_evidence_and_version(self) -> None:
        when = NOW - timedelta(hours=30)
        receipt = self._convert(_log(_report(), when=when))
        cell = _cell(receipt)
        self.assertEqual(cell["status"], "PASS", cell["detail"])
        self.assertEqual(cell["evidence"]["runner"], "reality-check")
        self.assertEqual(cell["evidence"]["artifact_count"], 1)
        self.assertEqual(cell["evidence"]["duration_ms"], 12500)
        self.assertIs(cell["evidence"]["model_assessed"], True)
        self.assertNotIn("app.example.test", json.dumps(receipt))
        self.assertEqual(receipt["generated_at"], when.isoformat())  # conversion never refreshes a check

        expectations = {
            "UNAVAILABLE": [
                _log("# All good, everything passed\n"),
                _log(_report(surface="linux-x86_64")),
                _log(_report("not-checked")),
                _log(_report(evidence=False)),
                _log(_report(version="unknown")),
                _log(_report(), status="cancelled"),
                _log(_report("<pass|fail|not-checked>")),
                _log(failed=True),
                _log(None),
                _log(_report()) [:-40],  # truncated mid-write
            ],
            "FAIL": [_log(_report("fail")), _log(_report() + _report("fail"))],
            "DRIFT": [_log(_report(version="0.1.0"))],
        }
        for status, logs in expectations.items():
            for index, log in enumerate(logs):
                with self.subTest(status=status, index=index):
                    self.assertEqual(_cell(self._convert(log))["status"], status)

    def test_contradictory_terminal_events_never_pass(self) -> None:
        def terminal(log: str) -> str:
            return log.splitlines(keepends=True)[-1]

        done = _log(_report())
        for extra in (_log(failed=True), _log(_report("fail")), done):
            with self.subTest(extra=extra[-60:]):
                cell = _cell(self._convert(done + terminal(extra)))
                self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
                self.assertIn("2 terminal events", cell["detail"])

        # Appending a second truncated check's `started` event must never reuse the earlier `finished`.
        second_started = json.dumps({"kind": "started", "data": {"target": "https://other.example.test"}}) + "\n"
        cell = _cell(self._convert(done + second_started))
        self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
        self.assertIn("2 started events", cell["detail"])

        # A terminal-only log with zero `started` events lacks provenance and must not pass.
        cell = _cell(self._convert(terminal(done)))
        self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
        self.assertIn("0 started events", cell["detail"])

        # A `started` event appearing after a terminal event is also incoherent.
        cell = _cell(self._convert(terminal(done) + second_started))
        self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
        self.assertIn("after its terminal event", cell["detail"])

    def test_only_evidence_files_in_the_check_directory_count(self) -> None:
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        secret = Path(outside.name) / "shot.png"
        secret.write_bytes(b"png")
        os.symlink(secret, self.root / "evidence" / "link.png")
        os.symlink(outside.name, self.root / "evidence" / "linked")
        for bad in ("evidence/made-up.png", "evidence/link.png", "evidence/linked/shot.png", "evidence/../events.jsonl"):
            with self.subTest(bad=bad):
                cell = _cell(self._convert(_log(_report() + f"![x]({bad})\n")))
                self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
                self.assertEqual(cell["evidence"]["artifact_count"], 1)
        # Sentence punctuation and folder mentions are not extra files.
        self.assertEqual(_cell(self._convert(_log(_report() + "See evidence/01-chat.png.")))["status"], "PASS")

        # A JSONL on its own cannot back up what it cites.
        lone = Path(outside.name) / "check.jsonl"
        lone.write_text(_log(_report()))
        cell = _cell(
            produce_j3_reality_check_receipt(self.spec, "web", expected_version=VERSION, from_jsonl=lone)
        )
        self.assertEqual((cell["status"], cell["evidence"]["artifact_count"]), ("UNAVAILABLE", 0), cell["detail"])

    def test_imported_checks_must_target_the_surface_they_claim(self) -> None:
        def status(surface: str, target: str | None) -> str:
            return _cell(self._convert(_log(_report(surface=surface), target=target), surface))["status"]

        self.assertEqual(status("macos-arm64", "the installed desktop app"), "PASS")
        self.assertEqual(status("macos-arm64", "https://app.example.test"), "UNAVAILABLE")
        self.assertEqual(status("macos-arm64", None), "UNAVAILABLE")
        self.assertEqual(status("web", "the installed desktop app"), "UNAVAILABLE")

    def test_request_never_states_the_expected_version(self) -> None:
        self.assertNotIn(VERSION, build_j3_request(self.spec, "web"))
        self.assertNotIn("Expected", build_j3_request(self.spec, "web"))

    def test_live_run_uses_bounded_check_software_with_spec_request(self) -> None:
        calls: list[tuple[list[str], float]] = []

        def runner(argv, timeout_s):
            calls.append((argv, timeout_s))
            if argv[1] == "manifest":
                return 0, json.dumps({"name": "reality-check", "version": "0.11.6"}), ""
            return exit_code, _log(_report(), directory=self.root), ""

        exit_code = 0
        receipt = produce_j3_reality_check_receipt(
            self.spec, "web", expected_version=VERSION, target="https://app.example.test", timeout_s=900, runner=runner
        )
        cell = _cell(receipt)
        self.assertEqual(cell["status"], "PASS", cell["detail"])
        self.assertEqual(cell["evidence"]["tool_version"], "0.11.6")
        self.assertEqual(cell["evidence"]["exit_code"], 0)
        argv, outer = calls[1]
        self.assertEqual(argv[argv.index("--timeout-seconds") + 1], "900")
        self.assertEqual(outer, 1020)
        request = argv[argv.index("--request") + 1]
        self.assertEqual(request, build_j3_request(self.spec, "web"))
        for invariant in self.spec.journey_by_id("J3").shared_invariants:
            self.assertIn(invariant, request)
        self.assertEqual(cell["evidence"]["artifact_count"], 1)

        exit_code = 1
        cell = _cell(
            produce_j3_reality_check_receipt(
                self.spec, "web", expected_version=VERSION, target="https://app.example.test", runner=runner
            )
        )
        self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
        self.assertIn("exited 1", cell["detail"])

        # Live runs must reject a mismatched or missing observed target instead of substituting it.
        exit_code = 0
        cell = _cell(
            produce_j3_reality_check_receipt(
                self.spec, "web", expected_version=VERSION, target="https://different.example.test", runner=runner
            )
        )
        self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
        self.assertIn("does not match", cell["detail"])

        def missing_target_runner(argv, timeout_s):
            if argv[1] == "manifest":
                return 0, json.dumps({"name": "reality-check", "version": "0.11.6"}), ""
            return 0, _log(_report(), target=None, directory=self.root), ""

        cell = _cell(
            produce_j3_reality_check_receipt(
                self.spec, "web", expected_version=VERSION, target="https://app.example.test", runner=missing_target_runner
            )
        )
        self.assertEqual(cell["status"], "UNAVAILABLE", cell["detail"])
        self.assertIn("missing", cell["detail"])

    def test_live_run_failures_are_unavailable_and_native_surfaces_refuse_urls(self) -> None:
        def missing(argv, timeout_s):
            raise FileNotFoundError(argv[0])

        def timeout(argv, timeout_s):
            if argv[1] == "manifest":
                return 0, json.dumps({"name": "reality-check", "version": "0.11.6"}), ""
            raise subprocess.TimeoutExpired(argv, timeout_s)

        for runner in (missing, timeout):
            receipt = produce_j3_reality_check_receipt(
                self.spec, "web", expected_version=VERSION, target="https://app.example.test", runner=runner
            )
            self.assertEqual(_cell(receipt)["status"], "UNAVAILABLE")
        receipt = produce_j3_reality_check_receipt(
            self.spec, "macos-arm64", expected_version=VERSION, target="https://app.example.test", runner=missing
        )
        self.assertIn("web client", _cell(receipt)["detail"])


class ReceiptsDirTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = load_parity_spec(PARITY_SPEC_PATH)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "receipts"
        self.root.mkdir()

    def _write(self, name, journey="J3", surface="web", status="PASS", *, version=VERSION, age_hours=0.0, **top):
        evidence = {"version": VERSION}
        if journey == "J1":
            evidence["clean_room_verified"] = True
        payload = {
            "schema_version": 1,
            "spec_id": self.spec.id,
            "spec_version": self.spec.version,
            "generated_at": (NOW - timedelta(hours=age_hours)).isoformat(),
            "expected_version": version,
            "results": [{"journey_id": journey, "surface_id": surface, "status": status, "evidence": evidence}],
        }
        payload.update(top)
        write_receipt(payload, self.root / name)

    def _run(self, **kwargs):
        kwargs.setdefault("expected_version", VERSION)
        kwargs.setdefault("journey_filter", ["J3"])
        kwargs.setdefault("surface_filter", ["web"])
        return run_parity_matrix(self.spec, receipts_dir=self.root, **kwargs)

    def test_fresh_receipt_is_merged_and_written_private(self) -> None:
        self._write("a.json")
        self.assertEqual(stat.S_IMODE((self.root / "a.json").stat().st_mode), 0o600)
        report = self._run()
        self.assertEqual([c.status for c in report.results], ["PASS"])
        self.assertEqual(report.receipt_warnings, ())
        self.assertNotIn("receipt_warnings", parity_report_dict(report))

    def test_stale_mismatched_and_foreign_receipts_never_pass(self) -> None:
        self._write("stale.json", age_hours=25)
        self._write("future.json", age_hours=-2)
        self._write("version.json", version="0.1.0")
        self._write("spec.json", spec_version="9.9.9")
        (self.root / "broken.json").write_text("{")
        report = self._run()
        self.assertEqual([c.status for c in report.results], ["UNAVAILABLE"])
        self.assertEqual(len(report.receipt_warnings), 5)
        self.assertEqual(len(parity_report_dict(report)["receipt_warnings"]), 5)

    def test_receipt_top_level_version_is_not_injected_as_evidence(self) -> None:
        self._write("a.json", results=[{"journey_id": "J3", "surface_id": "web", "status": "PASS"}])
        self.assertEqual([c.status for c in self._run().results], ["UNAVAILABLE"])

    def test_newest_valid_receipt_wins(self) -> None:
        self._write("z-old.json", status="PASS", age_hours=3)
        self._write("new.json", status="UNAVAILABLE", age_hours=1)
        self._write("newest-but-invalid.json", status="FAIL", spec_version="9.9.9")
        cells, _ = load_receipts_dir(self.root, self.spec, expected_version=VERSION)
        self.assertEqual([c.status for c in cells], ["UNAVAILABLE"])

    def test_versioned_run_rejects_a_receipt_without_expected_version(self) -> None:
        for name, version in (("missing.json", None), ("blank.json", "")):
            self._write(name, version=version)
        cells, warnings = load_receipts_dir(self.root, self.spec, expected_version=VERSION)
        self.assertEqual((cells, len(warnings)), ([], 2))
        self.assertIn("expected_version missing", warnings[0])

    @unittest.skipIf(not hasattr(os, "getuid") or os.getuid() == 0, "needs a non-root-owned symlink")
    def test_symlinked_parent_is_rejected(self) -> None:
        (self.root / "nested").mkdir()
        deeper = self.root / "nested" / "receipts"
        deeper.mkdir()
        os.symlink(self.root, Path(self.tmp.name) / "alias")
        with self.assertRaises(ValueError):
            load_receipts_dir(Path(self.tmp.name) / "alias" / "nested" / "receipts", self.spec)
        self.assertEqual(load_receipts_dir(deeper, self.spec), ([], []))

    def test_symlinks_and_traversal_are_rejected(self) -> None:
        outside = Path(self.tmp.name) / "outside.json"
        self._write("real.json")
        (self.root / "real.json").rename(outside)
        os.symlink(outside, self.root / "link.json")
        cells, warnings = load_receipts_dir(self.root, self.spec)
        self.assertEqual(cells, [])
        self.assertIn("symlink", warnings[0])
        linked_dir = Path(self.tmp.name) / "linked"
        os.symlink(self.root, linked_dir)
        for bad in (linked_dir, self.root / ".." / "receipts", outside):
            with self.assertRaises(ValueError):
                load_receipts_dir(bad, self.spec)
        self.assertEqual(load_receipts_dir(self.root / "absent", self.spec)[0], [])

    def test_explicit_results_and_live_probes_take_precedence(self) -> None:
        self._write("j3.json")
        journey = self.spec.journey_by_id("J3")
        explicit = make_cell(journey, self.spec.surfaces["web"], "FAIL", "operator", source="external")
        self.assertEqual([c.status for c in self._run(external_results=[explicit]).results], ["FAIL"])

        def down(url, timeout_s):
            return 503, ""

        def manifest(argv, timeout_s):
            return 0, json.dumps({"name": "reality-check", "version": "0.11.6"}), ""

        live = {"target_map": {"web": "https://app.example.test"}, "http_fetcher": down, "runner": manifest}
        # Live precheck failure is never masked by a passing receipt.
        self.assertEqual([c.status for c in self._run(**live).results], ["FAIL"])
        # A receipt for a mapped direct-probe cell is ignored, not an error.
        self._write("j2.json", journey="J2")
        report = self._run(journey_filter=["J2"], **live)
        self.assertEqual([(c.status, c.source) for c in report.results], [("FAIL", "probe")])

    def test_cli_produce_then_run_with_receipts_env(self) -> None:
        log = _check_dir(Path(self.tmp.name) / "check") / "events.jsonl"
        log.write_text(_log(_report()))
        cli = CliRunner()
        base = [str(PARITY_SPEC_PATH), "--surface", "web", "--expected-version", VERSION]
        made = cli.invoke(
            cli_main, ["parity", "produce-j3", *base, "--from-jsonl", str(log), "--receipts-dir", str(self.root)]
        )
        self.assertEqual(made.exit_code, 0, made.output)
        self.assertTrue((self.root / "j3-web.json").is_file())
        run = cli.invoke(
            cli_main,
            ["parity", "run", str(PARITY_SPEC_PATH), "--journey", "J3", "--surface", "web",
             "--expected-version", VERSION, "--json"],
            env={"PARITY_RECEIPTS_DIR": str(self.root)},
        )
        self.assertEqual(json.loads(run.output)["results"][0]["status"], "PASS", run.output)
        printed = cli.invoke(cli_main, ["parity", "produce-j3", *base, "--print-request"])
        self.assertIn("PARITY-VERDICT: journey=J3 surface=web", printed.output)
        log.write_text(_log(None))
        unavailable = cli.invoke(cli_main, ["parity", "produce-j3", *base, "--from-jsonl", str(log)])
        self.assertEqual(unavailable.exit_code, 2, unavailable.output)


if __name__ == "__main__":
    unittest.main()

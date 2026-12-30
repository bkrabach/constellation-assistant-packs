"""Tests for Cross-Environment Parity Journey specs, matrix execution, and CLI."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from click.testing import CliRunner

from agent_pack.cli import main as cli_main
from agent_pack.parity import (
    ParityCellResult,
    _default_http_health_fetcher,
    check_parity_gate,
    evaluate_parity_results,
    load_external_results,
    load_parity_spec,
    make_cell,
    parity_report_dict,
    parity_spec_summary_dict,
    parse_target_map,
    render_parity_markdown,
    run_dtu_cli_probe,
    run_parity_matrix,
    run_reach_diagnostics_probe,
    run_reality_check_probe,
    run_sandbox_journey_probe,
    sanitize_report_tag,
    sanitize_text,
    validate_parity_spec,
    write_parity_report_artifacts,
)
from agent_pack.team import load_team_pack, team_summary_dict, validate_team_pack

REPO_ROOT = Path(__file__).resolve().parents[1]
TEAM_DIR = REPO_ROOT / "teams" / "ecosystem-council"
PARITY_SPEC_PATH = TEAM_DIR / "parity" / "journeys.toml"


def _healthy_reach_payload(
    *,
    os_name: str | None = "linux",
    arch: str | None = "x86_64",
    version: str = "0.145.32",
    reachable: bool = True,
    health_status: str = "ok",
    http_status: int | object = 200,
    health_error: str | None = None,
    service_status: str | None = "running",
    service_error: str | None = None,
    helper_running: bool = True,
    helper_reachable: bool = True,
    helper_version: str = "0.6.13",
    reach_error: str | None = None,
) -> dict:
    plat: dict = {
        "hostname": "example-private-host",
        "user": "example-private-user",
    }
    if os_name is not None:
        plat["os"] = os_name
    if arch is not None:
        plat["arch"] = arch
    return {
        "schema_version": 1,
        "platform": plat,
        "service": {"manager": "systemd", "status": service_status, "error": service_error},
        "health": {
            "reachable": reachable,
            "status": health_status,
            "http_status": http_status,
            "version": version,
            "error": health_error if health_error is not None else (None if reachable else "connection refused"),
        },
        "reach": {
            "version": helper_version,
            "helper_version": helper_version,
            "helper_running": helper_running,
            "helper_reachable": helper_reachable,
            "access_mode": "full-computer",
            "error": reach_error,
        },
        "recent_errors": {"entries": [{"message": "sensitive-log-line-should-not-be-copied"}]},
    }


def _all_required_passing_cells(spec, *, overrides: dict[tuple[str, str], ParityCellResult] | None = None) -> list[ParityCellResult]:
    """Build a complete set of passing cells for every tier-1 x recommended cell in `spec`."""
    ovr = overrides or {}
    cells: list[ParityCellResult] = []
    for journey in spec.journeys:
        if journey.release_gate != "recommended":
            continue
        for sid in journey.surfaces:
            surface = spec.surfaces[sid]
            if surface.tier != "tier-1":
                continue
            key = (journey.id, sid)
            if key in ovr:
                cells.append(ovr[key])
            else:
                cells.append(make_cell(journey, surface, "PASS", "verified"))
    return cells


class ParitySpecAndTeamIntegrationTests(unittest.TestCase):
    def test_ecosystem_council_parity_spec_is_valid_and_complete(self) -> None:
        self.assertEqual(validate_parity_spec(PARITY_SPEC_PATH), [])
        spec = load_parity_spec(PARITY_SPEC_PATH)
        self.assertEqual(spec.id, "ecosystem-council-parity")

        tier1 = {s.id for s in spec.surfaces.values() if s.tier == "tier-1"}
        preview = {s.id for s in spec.surfaces.values() if s.tier == "preview"}
        self.assertEqual(tier1, {"macos-arm64", "windows-x86_64", "linux-x86_64", "web", "headless-cli"})
        self.assertEqual(preview, {"macos-x86_64", "windows-arm64", "linux-arm64", "responsive-mobile"})

        self.assertEqual([j.id for j in spec.journeys], ["J1", "J2", "J3", "J4", "J5", "J6"])
        slugs = [j.slug for j in spec.journeys]
        self.assertEqual(
            slugs,
            [
                "install-upgrade-lifecycle",
                "auth-health-storage",
                "core-chat-canvas-media",
                "reach-device-control",
                "shortcuts-notifications-idioms",
                "responsive-mobile-readiness",
            ],
        )

        # Verify surface_probes overrides resolve cleanly.
        j1 = spec.journey_by_id("J1")
        j2 = spec.journey_by_id("J2")
        assert j1 is not None and j2 is not None
        self.assertEqual(j1.probe_for_surface("linux-x86_64"), "sandbox-journey")
        self.assertEqual(j1.probe_for_surface("headless-cli"), "dtu-cli")
        self.assertEqual(j2.probe_for_surface("linux-x86_64"), "reach-diagnostics")
        self.assertEqual(j2.probe_for_surface("web"), "reality-check")
        self.assertEqual(j2.probe_for_surface("headless-cli"), "dtu-cli")

        summary = parity_spec_summary_dict(spec)
        self.assertEqual(len(summary["surfaces"]), 9)
        self.assertEqual(len(summary["journeys"]), 6)

    def test_team_pack_validates_linked_parity_spec_and_rejects_broken_or_escaped_paths(self) -> None:
        self.assertEqual(validate_team_pack(TEAM_DIR), [])
        team = load_team_pack(TEAM_DIR)
        self.assertIsNotNone(team.parity_spec)
        assert team.parity_spec is not None
        self.assertEqual(team.parity_spec.id, "ecosystem-council-parity")
        summary = team_summary_dict(team)
        self.assertEqual(summary["parity_spec"]["journeys"], 6)
        self.assertEqual(summary["parity_spec"]["surfaces"], 9)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "charter" / "contracts").mkdir(parents=True)
            (root / "charter" / "VISION.md").write_text("# Vision\nTest.\n", encoding="utf-8")
            (root / "charter" / "contracts" / "c.v1.md").write_text(
                "# Contract\n## Commitments\n- One.\n**Check:** Ok.\n**Left open:** None.\n",
                encoding="utf-8",
            )
            (root / "roles" / "alpha-lead").mkdir(parents=True)
            (root / "roles" / "alpha-lead" / "instructions.md").write_text("# Alpha\nWork.\n", encoding="utf-8")
            (root / "roles" / "alpha-lead" / "role.toml").write_text(
                'schema = 1\nslug = "alpha-lead"\nname = "Alpha Lead"\nmission = "Test"\nrouting_role = "general"\n'
                'charter_contracts = ["c.v1.md"]\n',
                encoding="utf-8",
            )

            # Escaping path rejected
            (root / "team.toml").write_text(
                'schema = 1\nid = "demo-team"\nname = "Demo"\nparity_spec = "../escape.toml"\nroles = ["alpha-lead"]\n',
                encoding="utf-8",
            )
            errs = validate_team_pack(root)
            self.assertTrue(errs and "escapes team directory" in errs[0], errs)

            # Broken parity spec file rejected during team validation
            (root / "parity").mkdir()
            (root / "parity" / "bad.toml").write_text('schema = 99\nid = "bad"\n', encoding="utf-8")
            (root / "team.toml").write_text(
                'schema = 1\nid = "demo-team"\nname = "Demo"\nparity_spec = "parity/bad.toml"\nroles = ["alpha-lead"]\n',
                encoding="utf-8",
            )
            errs = validate_team_pack(root)
            self.assertTrue(errs and "Unsupported parity spec schema" in errs[0], errs)

    def test_parity_spec_validation_rejects_invalid_definitions(self) -> None:
        cases = [
            (
                "boolean_schema",
                'schema = true\nid = "demo-parity"\n',
                "Unsupported parity spec schema",
            ),
            (
                "unknown_surface_in_journey",
                'schema = 1\nid = "demo-parity"\n'
                '[[surfaces]]\nid = "linux-x86_64"\nname = "Linux"\nos = "linux"\narch = "x86_64"\ntier = "tier-1"\n'
                '[[journeys]]\nid = "J1"\nslug = "install"\ntitle = "Install"\nprobe_kind = "reach-diagnostics"\n'
                'release_gate = "recommended"\nsurfaces = ["macos-arm64"]\nshared_invariants = ["Works"]\n',
                "unknown surface",
            ),
            (
                "invalid_tier",
                'schema = 1\nid = "demo-parity"\n'
                '[[surfaces]]\nid = "linux-x86_64"\nname = "Linux"\nos = "linux"\narch = "x86_64"\ntier = "tier-9"\n'
                '[[journeys]]\nid = "J1"\nslug = "install"\ntitle = "Install"\nprobe_kind = "reach-diagnostics"\n'
                'release_gate = "recommended"\nsurfaces = ["linux-x86_64"]\nshared_invariants = ["Works"]\n',
                "invalid tier",
            ),
            (
                "invalid_probe_kind",
                'schema = 1\nid = "demo-parity"\n'
                '[[surfaces]]\nid = "linux-x86_64"\nname = "Linux"\nos = "linux"\narch = "x86_64"\ntier = "tier-1"\n'
                '[[journeys]]\nid = "J1"\nslug = "install"\ntitle = "Install"\nprobe_kind = "magic-probe"\n'
                'release_gate = "recommended"\nsurfaces = ["linux-x86_64"]\nshared_invariants = ["Works"]\n',
                "invalid probe_kind",
            ),
            (
                "invalid_surface_probes_ref",
                'schema = 1\nid = "demo-parity"\n'
                '[[surfaces]]\nid = "linux-x86_64"\nname = "Linux"\nos = "linux"\narch = "x86_64"\ntier = "tier-1"\n'
                '[[surfaces]]\nid = "web"\nname = "Web"\nos = "web"\narch = "noarch"\ntier = "tier-1"\n'
                '[[journeys]]\nid = "J1"\nslug = "install"\ntitle = "Install"\nprobe_kind = "reach-diagnostics"\n'
                'release_gate = "recommended"\nsurfaces = ["linux-x86_64"]\nshared_invariants = ["Works"]\n'
                '[journeys.surface_probes]\nweb = "reality-check"\n',
                "not in journey surfaces",
            ),
            (
                "empty_invariants",
                'schema = 1\nid = "demo-parity"\n'
                '[[surfaces]]\nid = "linux-x86_64"\nname = "Linux"\nos = "linux"\narch = "x86_64"\ntier = "tier-1"\n'
                '[[journeys]]\nid = "J1"\nslug = "install"\ntitle = "Install"\nprobe_kind = "reach-diagnostics"\n'
                'release_gate = "recommended"\nsurfaces = ["linux-x86_64"]\nshared_invariants = []\n',
                "must not be empty",
            ),
        ]
        with tempfile.TemporaryDirectory() as td:
            for name, body, expected_err in cases:
                p = Path(td) / f"{name}.toml"
                p.write_text(body, encoding="utf-8")
                errs = validate_parity_spec(p)
                self.assertTrue(errs and expected_err in errs[0], (name, errs))

        with self.assertRaises(ValueError):
            parse_target_map(["missing-equals"])
        with self.assertRaises(ValueError):
            parse_target_map(["linux-x86_64="])


class ParityGateAndProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.spec = load_parity_spec(PARITY_SPEC_PATH)

    def test_release_gate_never_allows_empty_or_partial_runs_and_enforces_spec_truth(self) -> None:
        # Empty results MUST return "unverified" (never "allow"), and "block" under strict coverage.
        empty_soft = evaluate_parity_results(self.spec, [])
        self.assertEqual(empty_soft.release_gate_decision, "unverified")
        self.assertFalse(empty_soft.coverage_complete)
        self.assertEqual(len(empty_soft.unverified_tier1_recommended), 16)

        empty_strict = evaluate_parity_results(self.spec, [], require_complete_tier1_coverage=True)
        self.assertEqual(empty_strict.release_gate_decision, "block")
        self.assertFalse(empty_strict.coverage_complete)
        self.assertEqual(len(empty_strict.blocking_findings), 16)

        # Complete tier-1 x recommended coverage + valid INTENTIONAL_IDIOM + preview/advisory failures -> "allow"!
        j1 = self.spec.journey_by_id("J1")
        j2 = self.spec.journey_by_id("J2")
        j4 = self.spec.journey_by_id("J4")
        j5 = self.spec.journey_by_id("J5")
        j6 = self.spec.journey_by_id("J6")
        assert j1 and j2 and j4 and j5 and j6

        full_cells = _all_required_passing_cells(
            self.spec,
            overrides={
                ("J1", "macos-arm64"): make_cell(
                    j1,
                    self.spec.surfaces["macos-arm64"],
                    "INTENTIONAL_IDIOM",
                    "Uses macOS menu-bar status item instead of Windows tray.",
                    {"idiom": "menu-bar-status-item"},
                ),
            },
        )
        full_cells.extend(
            [
                make_cell(j1, self.spec.surfaces["windows-arm64"], "FAIL", "Preview ARM64 installer regression."),
                make_cell(j5, self.spec.surfaces["linux-x86_64"], "DRIFT", "Advisory notification timing lag."),
                make_cell(j6, self.spec.surfaces["responsive-mobile"], "FAIL", "Minor drawer overlap on 320px."),
            ]
        )

        allow_report = evaluate_parity_results(self.spec, full_cells)
        self.assertEqual(allow_report.release_gate_decision, "allow")
        self.assertTrue(allow_report.coverage_complete)
        self.assertEqual(len(allow_report.blocking_findings), 0)
        self.assertEqual(len(allow_report.intentional_idioms), 1)
        self.assertEqual(len(allow_report.advisory_findings), 3)

        # Tier-1 FAIL on recommended journey MUST block, even if adapter spoofs surface_tier="preview" & release_gate="advisory"!
        spoofed_fail = _all_required_passing_cells(
            self.spec,
            overrides={
                ("J2", "windows-x86_64"): ParityCellResult(
                    "J2",
                    "wrong-slug",
                    "advisory",
                    "windows-x86_64",
                    "preview",
                    "reach-diagnostics",
                    "FAIL",
                    "HTTP 503",
                ),
            },
        )
        fail_report = evaluate_parity_results(self.spec, spoofed_fail)
        self.assertEqual(fail_report.release_gate_decision, "block")
        self.assertEqual(len(fail_report.blocking_findings), 1)
        self.assertEqual(fail_report.blocking_findings[0]["surface_id"], "windows-x86_64")
        self.assertEqual(fail_report.blocking_findings[0]["surface_tier"], "tier-1")
        self.assertEqual(fail_report.blocking_findings[0]["release_gate"], "recommended")
        self.assertEqual(fail_report.blocking_findings[0]["journey_slug"], "auth-health-storage")

        # Tier-1 DRIFT on recommended journey MUST block!
        drift_cells = _all_required_passing_cells(
            self.spec,
            overrides={
                ("J2", "macos-arm64"): make_cell(j2, self.spec.surfaces["macos-arm64"], "DRIFT", "Version mismatch"),
            },
        )
        drift_report = evaluate_parity_results(self.spec, drift_cells)
        self.assertEqual(drift_report.release_gate_decision, "block")
        self.assertEqual(drift_report.blocking_findings[0]["status"], "DRIFT")

        # Tier-1 UNAVAILABLE on recommended yields "unverified" (never "allow") by default,
        # and "block" when strict coverage is requested.
        unavail_cells = _all_required_passing_cells(
            self.spec,
            overrides={
                ("J4", "windows-x86_64"): make_cell(j4, self.spec.surfaces["windows-x86_64"], "UNAVAILABLE", "Host offline"),
            },
        )
        soft_report = evaluate_parity_results(self.spec, unavail_cells)
        self.assertEqual(soft_report.release_gate_decision, "unverified")
        self.assertFalse(soft_report.coverage_complete)
        self.assertEqual(len(soft_report.unverified_tier1_recommended), 1)

        strict_report = evaluate_parity_results(self.spec, unavail_cells, require_complete_tier1_coverage=True)
        self.assertEqual(strict_report.release_gate_decision, "block")
        self.assertFalse(strict_report.coverage_complete)
        self.assertEqual(len(strict_report.blocking_findings), 1)

    def test_intentional_idiom_validation_downgrades_undeclared_idioms_to_drift(self) -> None:
        # 1) Unlisted explicit evidence.idiom on J1/macos-arm64 becomes DRIFT and blocks.
        j1 = self.spec.journey_by_id("J1")
        assert j1 is not None
        bad_idiom_cells = _all_required_passing_cells(
            self.spec,
            overrides={
                ("J1", "macos-arm64"): make_cell(
                    j1,
                    self.spec.surfaces["macos-arm64"],
                    "INTENTIONAL_IDIOM",
                    "Claiming crash is intentional",
                    {"idiom": "totally-undeclared-idiom"},
                ),
            },
        )
        rep = evaluate_parity_results(self.spec, bad_idiom_cells)
        self.assertEqual(rep.release_gate_decision, "block")
        self.assertEqual(len(rep.intentional_idioms), 0)
        self.assertEqual(len(rep.blocking_findings), 1)
        self.assertEqual(rep.blocking_findings[0]["status"], "DRIFT")

        # 2) Journey with empty allowed_os_idioms or OS-mismatched allowed_os_idioms downgrades INTENTIONAL_IDIOM to DRIFT.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mini.toml"
            p.write_text(
                'schema = 1\nid = "mini-parity"\n'
                '[[surfaces]]\nid = "macos-arm64"\nname = "macOS"\nos = "macos"\narch = "arm64"\ntier = "tier-1"\n'
                '[[surfaces]]\nid = "windows-x86_64"\nname = "Win"\nos = "windows"\narch = "x86_64"\ntier = "tier-1"\n'
                '[[journeys]]\nid = "J1"\nslug = "strict-core"\ntitle = "Strict"\nprobe_kind = "reach-diagnostics"\n'
                'release_gate = "recommended"\nsurfaces = ["macos-arm64", "windows-x86_64"]\n'
                'shared_invariants = ["Identical behavior"]\n'
                'allowed_os_idioms = ["macOS uses menu-bar status item."]\n'
                '[[journeys]]\nid = "J2"\nslug = "no-idioms"\ntitle = "No Idioms"\nprobe_kind = "reach-diagnostics"\n'
                'release_gate = "recommended"\nsurfaces = ["macos-arm64"]\n'
                'shared_invariants = ["Zero idioms allowed"]\n',
                encoding="utf-8",
            )
            mini = load_parity_spec(p)
            mj1 = mini.journey_by_id("J1")
            mj2 = mini.journey_by_id("J2")
            assert mj1 and mj2

            # J1 allows macOS idiom (with explicit matching idiom >= 3 chars), does NOT allow Windows idiom;
            # J2 allows NO idioms at all.
            cells = [
                make_cell(
                    mj1,
                    mini.surfaces["macos-arm64"],
                    "INTENTIONAL_IDIOM",
                    "Menu bar item",
                    {"idiom": "menu-bar-status-item"},
                ),
                make_cell(
                    mj1,
                    mini.surfaces["windows-x86_64"],
                    "INTENTIONAL_IDIOM",
                    "Unlisted Windows deviation",
                    {"idiom": "system-tray-icon"},
                ),
                make_cell(
                    mj2,
                    mini.surfaces["macos-arm64"],
                    "INTENTIONAL_IDIOM",
                    "No idioms allowed here",
                    {"idiom": "menu-bar-status-item"},
                ),
            ]
            mrep = evaluate_parity_results(mini, cells)
            self.assertEqual(mrep.release_gate_decision, "block")
            self.assertEqual(len(mrep.intentional_idioms), 1)
            self.assertEqual(mrep.intentional_idioms[0]["surface_id"], "macos-arm64")
            self.assertEqual(len(mrep.blocking_findings), 2)
            self.assertTrue(all(f["status"] == "DRIFT" for f in mrep.blocking_findings))

            # Missing or too-short (< 3 alnum chars) evidence.idiom MUST be downgraded to DRIFT even on an allowed surface.
            for bad_ev in (None, {}, {"idiom": ""}, {"idiom": "me"}, {"idiom": "---"}):
                rep_missing = evaluate_parity_results(
                    mini,
                    [
                        make_cell(mj1, mini.surfaces["macos-arm64"], "INTENTIONAL_IDIOM", "No idiom tag", bad_ev),
                        make_cell(mj1, mini.surfaces["windows-x86_64"], "PASS", "ok"),
                        make_cell(mj2, mini.surfaces["macos-arm64"], "PASS", "ok"),
                    ],
                )
                self.assertEqual(rep_missing.release_gate_decision, "block", bad_ev)
                self.assertEqual(len(rep_missing.intentional_idioms), 0, bad_ev)
                self.assertEqual(rep_missing.blocking_findings[0]["status"], "DRIFT", bad_ev)

    def test_reach_diagnostics_probe_local_flag_os_arch_service_version_and_remote_offline(self) -> None:
        j2 = self.spec.journey_by_id("J2")
        j4 = self.spec.journey_by_id("J4")
        assert j2 is not None and j4 is not None
        linux = self.spec.surfaces["linux-x86_64"]
        macos = self.spec.surfaces["macos-arm64"]
        windows = self.spec.surfaces["windows-x86_64"]

        recorded_argvs: list[list[str]] = []

        def ok_runner(argv: list[str], _timeout: float) -> tuple[int, str, str]:
            recorded_argvs.append(list(argv))
            if "--device" in argv:
                dev = argv[argv.index("--device") + 1]
                if dev == "mac-device-1":
                    return 0, json.dumps(_healthy_reach_payload(os_name="darwin", arch="aarch64", version="0.145.32")), ""
                if dev == "win-amd64":
                    return 0, json.dumps(_healthy_reach_payload(os_name="windows", arch="amd64", version="0.145.32")), ""
                if dev == "win-unhealthy":
                    return 0, json.dumps(_healthy_reach_payload(os_name="windows", arch="x86_64", reachable=False, health_status="error", http_status=503)), ""
                if dev == "win-stopped-svc":
                    return 0, json.dumps(_healthy_reach_payload(os_name="windows", arch="x86_64", service_status="stopped")), ""
                if dev == "win-reach-down":
                    return 0, json.dumps(_healthy_reach_payload(os_name="windows", arch="x86_64", helper_running=True, helper_reachable=False)), ""
                if dev == "win-missing-os":
                    return 0, json.dumps(_healthy_reach_payload(os_name=None, arch="x86_64")), ""
                if dev == "win-missing-arch":
                    return 0, json.dumps(_healthy_reach_payload(os_name="windows", arch=None)), ""
                if dev == "win-wrong-arch":
                    return 0, json.dumps(_healthy_reach_payload(os_name="windows", arch="arm64")), ""
                if dev == "sleeping-pc":
                    return 1, "", "Error: remote device unreachable: connection refused"
            return 0, json.dumps(_healthy_reach_payload(os_name="linux", arch="x86_64", version="0.145.32")), ""

        # Local target MUST pass explicit --local so AMPLIFIER_REACH_DEVICE cannot hijack it.
        local_res = run_reach_diagnostics_probe(j2, linux, "local", reach_bin="amplifier-reach", expected_version="v0.145.32", runner=ok_runner)
        self.assertEqual(local_res.status, "PASS")
        self.assertEqual(recorded_argvs[-1], ["amplifier-reach", "--local", "diagnostics", "--json"])
        ev_json = json.dumps(local_res.evidence)
        self.assertNotIn("example-private-host", ev_json)
        self.assertNotIn("example-private-user", ev_json)
        self.assertNotIn("sensitive-log-line", ev_json)

        # Remote target passes --device cleanly; darwin->macos, aarch64->arm64, amd64->x86_64.
        mac_res = run_reach_diagnostics_probe(j2, macos, "mac-device-1", reach_bin="amplifier-reach", expected_version="0.145.32", runner=ok_runner)
        self.assertEqual(mac_res.status, "PASS")
        self.assertEqual(recorded_argvs[-1], ["amplifier-reach", "--device", "mac-device-1", "diagnostics", "--json"])
        self.assertEqual(mac_res.evidence["reported_os"], "macos")
        self.assertEqual(mac_res.evidence["reported_arch"], "arm64")

        win_ok = run_reach_diagnostics_probe(j2, windows, "win-amd64", reach_bin="amplifier-reach", expected_version="0.145.32", runner=ok_runner)
        self.assertEqual(win_ok.status, "PASS")
        self.assertEqual(win_ok.evidence["reported_arch"], "x86_64")

        # Expected version mismatch reports DRIFT on BOTH J2 AND J4 (no early return bypassing version check!).
        ver_drift_j2 = run_reach_diagnostics_probe(j2, linux, "local", reach_bin="amplifier-reach", expected_version="0.146.0", runner=ok_runner)
        self.assertEqual(ver_drift_j2.status, "DRIFT")
        self.assertIn("0.146.0", ver_drift_j2.detail)

        ver_drift_j4 = run_reach_diagnostics_probe(j4, macos, "mac-device-1", reach_bin="amplifier-reach", expected_version="0.146.0", runner=ok_runner)
        self.assertEqual(ver_drift_j4.status, "DRIFT")
        self.assertIn("0.146.0", ver_drift_j4.detail)

        # Missing or mismatched platform.os / platform.arch -> FAIL / DRIFT (never PASS).
        self.assertEqual(run_reach_diagnostics_probe(j2, windows, "win-missing-os", runner=ok_runner).status, "FAIL")
        self.assertEqual(run_reach_diagnostics_probe(j2, windows, "win-missing-arch", runner=ok_runner).status, "FAIL")
        self.assertEqual(run_reach_diagnostics_probe(j2, windows, "win-wrong-arch", runner=ok_runner).status, "DRIFT")
        os_drift = run_reach_diagnostics_probe(j2, windows, "local", reach_bin="amplifier-reach", runner=ok_runner)
        self.assertEqual(os_drift.status, "DRIFT")
        self.assertIn("expected 'windows'", os_drift.detail)

        # Stopped host service fails J2; unhealthy host fails J2; unhealthy Reach helper fails J4.
        svc_fail = run_reach_diagnostics_probe(j2, windows, "win-stopped-svc", reach_bin="amplifier-reach", runner=ok_runner)
        self.assertEqual(svc_fail.status, "FAIL")
        self.assertIn("service", svc_fail.detail.lower())

        self.assertEqual(run_reach_diagnostics_probe(j2, windows, "win-unhealthy", runner=ok_runner).status, "FAIL")
        self.assertEqual(run_reach_diagnostics_probe(j4, windows, "win-reach-down", runner=ok_runner).status, "FAIL")
        self.assertEqual(run_reach_diagnostics_probe(j4, macos, "mac-device-1", expected_version="0.145.32", runner=ok_runner).status, "PASS")

        # Offline/unreachable/timeout remote host -> UNAVAILABLE (not product FAIL); local timeout -> FAIL.
        def timeout_runner(_argv: list[str], t: float) -> tuple[int, str, str]:
            raise subprocess.TimeoutExpired(_argv, t)

        self.assertEqual(run_reach_diagnostics_probe(j2, windows, "sleeping-pc", runner=ok_runner).status, "UNAVAILABLE")
        self.assertEqual(run_reach_diagnostics_probe(j2, macos, "mac-device-1", runner=timeout_runner).status, "UNAVAILABLE")
        self.assertEqual(run_reach_diagnostics_probe(j2, linux, "local", runner=timeout_runner).status, "FAIL")

        # Option injection in device name is rejected without calling runner.
        calls_before = len(recorded_argvs)
        bad_dev = run_reach_diagnostics_probe(j2, macos, "--evil-flag", runner=ok_runner)
        self.assertEqual(bad_dev.status, "FAIL")
        self.assertEqual(len(recorded_argvs), calls_before)

        # Local non-zero exit, nested Reach JSON error objects, invalid JSON, and OS errors -> FAIL/UNAVAILABLE cleanly.
        self.assertEqual(run_reach_diagnostics_probe(j2, linux, "local", runner=lambda _a, _t: (2, "", "boom")).status, "FAIL")
        syn_nested_tok = "syn" + "tok_" + "AbCdEfGhIjKlMn"
        nested_err = json.dumps({"error": {"code": -32000, "message": f"failed with Bearer {syn_nested_tok}"}})
        nested_res = run_reach_diagnostics_probe(j2, linux, "local", runner=lambda _a, _t: (1, "", nested_err))
        self.assertEqual(nested_res.status, "FAIL")
        self.assertIn("-32000: failed with Bearer [REDACTED]", nested_res.detail)
        self.assertNotIn(syn_nested_tok, nested_res.detail)

        nested_offline = json.dumps({"error": {"code": "DEVICE_OFFLINE", "message": "target unreachable"}})
        nested_off_res = run_reach_diagnostics_probe(j2, macos, "mac-device-1", runner=lambda _a, _t: (1, "", nested_offline))
        self.assertEqual(nested_off_res.status, "UNAVAILABLE")
        self.assertIn("DEVICE_OFFLINE: target unreachable", nested_off_res.detail)
        self.assertEqual(run_reach_diagnostics_probe(j2, linux, "local", runner=lambda _a, _t: (0, "{not-json", "")).status, "FAIL")
        self.assertEqual(run_reach_diagnostics_probe(j2, linux, "local", runner=lambda _a, _t: (_ for _ in ()).throw(PermissionError("denied"))).status, "FAIL")
        self.assertEqual(run_reach_diagnostics_probe(j2, linux, "local", runner=lambda _a, _t: (_ for _ in ()).throw(OSError("bad exec"))).status, "FAIL")
        self.assertEqual(
            run_reach_diagnostics_probe(
                j2, linux, "local", runner=lambda _a, _t: (_ for _ in ()).throw(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad byte"))
            ).status,
            "FAIL",
        )

        # Invalid timeout values (nan, inf, <=0, >300, bool) raise ValueError.
        for bad_timeout in (0.0, -1.0, math.nan, math.inf, -math.inf, 301.0, True):
            with self.assertRaises(ValueError):
                run_reach_diagnostics_probe(j2, linux, "local", timeout_s=bad_timeout, runner=ok_runner)  # type: ignore[arg-type]

        # Missing target or missing binary -> UNAVAILABLE.
        self.assertEqual(run_reach_diagnostics_probe(j2, linux, None, runner=ok_runner).status, "UNAVAILABLE")
        self.assertEqual(
            run_reach_diagnostics_probe(j2, linux, "local", reach_bin="nonexistent-reach-binary-xyz").status,
            "UNAVAILABLE",
        )

    def test_failure_path_confidentiality_redacts_synthetic_secrets_paths_and_untyped_evidence(self) -> None:
        # Dynamically assemble synthetic secret shapes so tests stay GitGuardian-safe while testing real redaction.
        syn_bearer = "syn" + "tok_" + "A1b2C3d4E5f6G7h8I9j0"
        syn_jwt = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36P"
        syn_api_key = "k9876543210" + "abcdefXYZ"
        syn_url_pass = "super" + "SecretPass123"
        syn_query_tok = "qry" + "Tok99887766"
        syn_home = "/" + "home/" + "alice" + "/.config/token.toml"
        syn_mac = "/" + "Users/" + "alice" + "/Library/secret.json"
        syn_win = "C:" + "\\Users\\" + "alice\\AppData\\secret.json"
        syn_ip = "100.64." + "12.34"

        j2 = self.spec.journey_by_id("J2")
        j4 = self.spec.journey_by_id("J4")
        assert j2 is not None and j4 is not None
        linux = self.spec.surfaces["linux-x86_64"]

        # 1) Subprocess stderr carrying secrets, paths, URL creds, and private IPs MUST be redacted.
        raw_stderr = (
            f"Authorization: Bearer {syn_bearer} jwt={syn_jwt} api_key={syn_api_key} "
            f"https://user:{syn_url_pass}@host.invalid/api?token={syn_query_tok} "
            f"{syn_home} {syn_mac} {syn_win} {syn_ip}"
        )
        res_stderr = run_reach_diagnostics_probe(j2, linux, "local", runner=lambda _a, _t: (1, "", raw_stderr))
        self.assertEqual(res_stderr.status, "FAIL")

        # 2) health.error / reach.error + untyped/oversized payload fields MUST be sanitized and bounded.
        dirty_payload = _healthy_reach_payload(
            os_name="linux",
            arch="x86_64",
            reachable=False,
            health_status="error",
            http_status={"unexpected": syn_bearer},
            health_error=f"failed Bearer {syn_bearer} at {syn_home} {syn_ip}",
            reach_error=f"token={syn_api_key} {syn_mac}",
            version="v" + "9" * 400,
        )
        res_health = run_reach_diagnostics_probe(j2, linux, "local", runner=lambda _a, _t: (0, json.dumps(dirty_payload), ""))
        self.assertEqual(res_health.status, "FAIL")
        self.assertIsNone(res_health.evidence.get("http_status"))
        self.assertLessEqual(len(res_health.evidence.get("host_version") or ""), 120)

        res_reach = run_reach_diagnostics_probe(j4, linux, "local", runner=lambda _a, _t: (0, json.dumps(dirty_payload), ""))
        self.assertEqual(res_reach.status, "FAIL")

        # 3) Custom evidence with disallowed keys, nested objects, or secrets is stripped/sanitized by make_cell.
        cell = make_cell(
            j2,
            linux,
            "FAIL",
            f"Adapter failed with Bearer {syn_bearer} at {syn_win}",
            {
                "status": f"token={syn_api_key}",
                "raw_stderr": raw_stderr,
                "nested": {"secret": syn_jwt},
                "duration_ms": math.nan,
            },
        )
        self.assertNotIn("raw_stderr", cell.evidence)
        self.assertNotIn("nested", cell.evidence)
        self.assertNotIn("duration_ms", cell.evidence)

        combined_out = json.dumps(
            [res_stderr.detail, res_stderr.evidence, res_health.detail, res_health.evidence, res_reach.detail, cell.detail, cell.evidence]
        )
        for forbidden in (syn_bearer, syn_jwt, syn_api_key, syn_url_pass, syn_query_tok, "alice", syn_ip):
            self.assertNotIn(forbidden, combined_out)

        # Direct sanitize_text checks: quoted JSON keys, secret_key=, Slack xoxb- tokens, and bounded linear timing.
        syn_slack = "xox" + "b-" + "1234567890" + "-abcdefABCDEF1234"
        syn_json_tok = "tokVal" + "9876543210"
        syn_json_acc = "accVal" + "1122334455"
        syn_json_key = "keyVal" + "5544332211"
        syn_sec_key = "secVal" + "6677889900"
        quoted_sample = (
            f'{{"token":"{syn_json_tok}", "access_token": "{syn_json_acc}", '
            f"'api_key': '{syn_json_key}'}} secret_key={syn_sec_key} {syn_slack}"
        )
        redacted_quoted = sanitize_text(quoted_sample, limit=300)
        for forbidden in (syn_slack, syn_json_tok, syn_json_acc, syn_json_key, syn_sec_key):
            self.assertNotIn(forbidden, redacted_quoted)
        self.assertIn("[REDACTED]", redacted_quoted)
        self.assertIn("[REDACTED]", sanitize_text(f"Bearer {syn_bearer}"))

        # 10.x and 172.16-31.x private IPs MUST be redacted while 3-part semver tokens like 10.2.1 remain intact.
        syn_ip10 = "10.0." + "12.34"
        syn_ip172 = "172.16." + "8.9"
        redacted_ips = sanitize_text(f"qemu 10.2.1 host={syn_ip10} peer={syn_ip172}")
        self.assertIn("10.2.1", redacted_ips)
        self.assertNotIn(syn_ip10, redacted_ips)
        self.assertNotIn(syn_ip172, redacted_ips)
        self.assertIn("[REDACTED_IP]", redacted_ips)

        # 100 KB eyJ... dash / alternating runs MUST stay strictly bounded and fast (< 0.25s).
        for adversarial in ("eyJ" + "-" * 100_000, "eyJ" + "a-" * 50_000):
            t0 = time.monotonic()
            out = sanitize_text(adversarial, limit=120)
            elapsed = time.monotonic() - t0
            self.assertLessEqual(len(out), 120)
            self.assertLess(elapsed, 0.25, f"sanitize_text took {elapsed:.3f}s on 100 KB input")

    def test_run_parity_matrix_pluggable_adapters_resilience_scope_and_markdown(self) -> None:
        # Filtered run records scope.filtered=True and reports "unverified" (never vacuous "allow")
        # because non-selected tier-1 recommended cells were not evaluated.
        report = run_parity_matrix(
            self.spec,
            target_map={"linux-x86_64": "local", "macos-arm64": "mac-1"},
            surface_filter=["linux-x86_64", "macos-arm64", "windows-arm64"],
            journey_filter=["J1", "J2", "J4"],
            expected_version="0.145.32",
            runner=lambda argv, _t: (
                0,
                json.dumps(
                    _healthy_reach_payload(
                        os_name="darwin" if "--device" in argv else "linux",
                        arch="arm64" if "--device" in argv else "x86_64",
                        version="0.145.32",
                    )
                ),
                "",
            ),
            probe_adapters={
                "sandbox-journey": lambda j, s, _tgt: make_cell(
                    j,
                    s,
                    "INTENTIONAL_IDIOM" if s.id == "macos-arm64" else ("FAIL" if s.tier == "preview" else "PASS"),
                    "Menu bar native idiom" if s.id == "macos-arm64" else "Checked in sandbox",
                    {"idiom": "menu-bar-status-item"} if s.id == "macos-arm64" else None,
                )
            },
        )
        self.assertEqual(report.release_gate_decision, "unverified")
        self.assertFalse(report.coverage_complete)
        self.assertTrue(report.filtered)
        doc = parity_report_dict(report)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(
            doc["scope"],
            {"surfaces": ["linux-x86_64", "macos-arm64", "windows-arm64"], "journeys": ["J1", "J2", "J4"], "filtered": True},
        )
        self.assertEqual(doc["summary"]["PASS"], 5)
        self.assertEqual(doc["summary"]["INTENTIONAL_IDIOM"], 1)
        self.assertEqual(doc["summary"]["FAIL"], 1)

        md = render_parity_markdown(report)
        self.assertIn("# Cross-Environment Parity Matrix", md)
        self.assertIn("- **Scope:** `filtered`", md)
        self.assertIn("| J2 | recommended | PASS | PASS | - |", md)
        self.assertIn("## Advisory / Preview Findings (Non-Blocking)", md)
        self.assertIn("## Intentional OS Idioms (Non-Blocking)", md)

        # Crashing adapter is caught per-cell cleanly without crashing the whole matrix.
        def crashing_adapter(_j, s, _t):
            if s.id == "linux-x86_64":
                raise RuntimeError("boom at /" + "home/alice/secret")
            return make_cell(_j, s, "PASS", "ok")

        resilient = run_parity_matrix(
            self.spec,
            surface_filter=["linux-x86_64", "macos-arm64"],
            journey_filter=["J1"],
            probe_adapters={"sandbox-journey": crashing_adapter},
        )
        self.assertEqual(resilient.release_gate_decision, "block")
        by_sid = {c.surface_id: c for c in resilient.results}
        self.assertEqual(by_sid["linux-x86_64"].status, "FAIL")
        self.assertNotIn("alice", by_sid["linux-x86_64"].detail)
        self.assertEqual(by_sid["macos-arm64"].status, "PASS")

        # Unknown filter, target_map surface, or invalid timeout raises ValueError.
        with self.assertRaises(ValueError):
            run_parity_matrix(self.spec, target_map={"unknown-os": "local"})
        with self.assertRaises(ValueError):
            run_parity_matrix(self.spec, surface_filter=["unknown-os"])
        with self.assertRaises(ValueError):
            run_parity_matrix(self.spec, journey_filter=["J99"])
        with self.assertRaises(ValueError):
            run_parity_matrix(self.spec, timeout_s=math.inf)


class ParityCliAndHygieneTests(unittest.TestCase):
    def test_cli_parity_validate_and_show(self) -> None:
        runner = CliRunner()

        r_val = runner.invoke(cli_main, ["parity", "validate", str(PARITY_SPEC_PATH), "--json"])
        self.assertEqual(r_val.exit_code, 0, r_val.output)
        val_doc = json.loads(r_val.output)
        self.assertTrue(val_doc["ok"])
        self.assertEqual(val_doc["tier1_surfaces"], 5)
        self.assertEqual(val_doc["preview_surfaces"], 4)
        self.assertEqual(val_doc["journeys"], ["J1", "J2", "J3", "J4", "J5", "J6"])

        r_show = runner.invoke(cli_main, ["parity", "show", str(PARITY_SPEC_PATH), "--json"])
        self.assertEqual(r_show.exit_code, 0, r_show.output)
        show_doc = json.loads(r_show.output)
        self.assertEqual(show_doc["id"], "ecosystem-council-parity")
        self.assertEqual(len(show_doc["journeys"]), 6)

        r_show_text = runner.invoke(cli_main, ["parity", "show", str(PARITY_SPEC_PATH)])
        self.assertEqual(r_show_text.exit_code, 0, r_show_text.output)
        self.assertIn("install-upgrade-lifecycle", r_show_text.output)

        # Team CLI validate also reflects the linked parity spec.
        r_team = runner.invoke(cli_main, ["team", "validate", str(TEAM_DIR), "--json"])
        self.assertEqual(r_team.exit_code, 0, r_team.output)
        team_doc = json.loads(r_team.output)
        self.assertTrue(team_doc["ok"])
        self.assertEqual(team_doc["parity_spec"]["journeys"], 6)

    def test_cli_parity_run_results_file_strict_coverage_and_subprocess_stub(self) -> None:
        runner = CliRunner()
        spec = load_parity_spec(PARITY_SPEC_PATH)

        # Mutually exclusive flags and bad timeouts rejected cleanly.
        r_bad = runner.invoke(cli_main, ["parity", "run", str(PARITY_SPEC_PATH), "--json", "--markdown"])
        self.assertNotEqual(r_bad.exit_code, 0)
        r_bad_to = runner.invoke(cli_main, ["parity", "run", str(PARITY_SPEC_PATH), "--timeout", "nan"])
        self.assertNotEqual(r_bad_to.exit_code, 0)
        r_neg_to = runner.invoke(cli_main, ["parity", "run", str(PARITY_SPEC_PATH), "--timeout", "0"])
        self.assertNotEqual(r_neg_to.exit_code, 0)

        # Default run with no targets maps all cells to UNAVAILABLE -> "unverified" (never "allow"),
        # and "block" (exit 1) under --strict-coverage.
        r_soft = runner.invoke(cli_main, ["parity", "run", str(PARITY_SPEC_PATH), "--journey", "J2", "--json"])
        self.assertEqual(r_soft.exit_code, 0, r_soft.output)
        soft_doc = json.loads(r_soft.output)
        self.assertEqual(soft_doc["release_gate_decision"], "unverified")
        self.assertFalse(soft_doc["coverage_complete"])
        self.assertTrue(soft_doc["scope"]["filtered"])

        r_strict = runner.invoke(
            cli_main,
            ["parity", "run", str(PARITY_SPEC_PATH), "--journey", "J2", "--strict-coverage", "--markdown"],
        )
        self.assertEqual(r_strict.exit_code, 1, r_strict.output)
        self.assertIn("**Release gate (`recommended`):** `block`", r_strict.output)

        # --results-file feeds external sandbox-journey / reality-check / dtu-cli verdicts into the exact evaluator.
        with tempfile.TemporaryDirectory() as td:
            # Build external verdicts for all non-Reach tier-1 recommended cells + macOS/Windows Reach cells,
            # leaving Linux J2/J4 for the live Reach stub below (or all 16 via two files!).
            ext_sandbox_and_ui = []
            for j in spec.journeys:
                if j.release_gate != "recommended":
                    continue
                for sid in j.surfaces:
                    if spec.surfaces[sid].tier != "tier-1":
                        continue
                    if os.name == "posix" and sid == "linux-x86_64" and j.id in {"J2", "J4"}:
                        continue
                    ev = {"runner": "external-ci", "disallowed_blob": {"secret": "drop-me"}}
                    if j.probe_for_surface(sid) == "sandbox-journey" or (j.probe_for_surface(sid) == "dtu-cli" and j.id != "J2"):
                        ev["clean_room_verified"] = True
                    ext_sandbox_and_ui.append(
                        {
                            "journey_id": j.id,
                            "surface_id": sid,
                            # Deliberately spoof tier/gate/source to verify loader ignores untrusted metadata.
                            "surface_tier": "preview",
                            "release_gate": "advisory",
                            "source": "probe",
                            "status": "PASS",
                            "detail": "External harness passed",
                            "evidence": ev,
                        }
                    )

            res_file = Path(td) / "external-results.json"
            res_file.write_text(
                json.dumps({"expected_version": "0.145.32", "results": ext_sandbox_and_ui}),
                encoding="utf-8",
            )

            loaded_ext = load_external_results(res_file, spec)
            self.assertEqual(len(loaded_ext), len(ext_sandbox_and_ui))
            self.assertTrue(all(c.surface_tier == "tier-1" and c.release_gate == "recommended" for c in loaded_ext))
            self.assertTrue(all(c.source == "external" for c in loaded_ext))
            self.assertTrue(all(c.evidence.get("version") == "0.145.32" for c in loaded_ext))
            self.assertTrue(all("disallowed_blob" not in c.evidence for c in loaded_ext))

            if os.name == "posix":
                stub = Path(td) / "fake-reach"
                stub.write_text(
                    f"#!{sys.executable}\n"
                    "import json, sys\n"
                    "if '--device' in sys.argv and sys.argv[sys.argv.index('--device') + 1] == 'bad-host':\n"
                    "    print(json.dumps({'platform': {'os': 'windows', 'arch': 'x86_64'}, 'service': {'status': 'stopped'}, 'health': {'reachable': False, 'status': 'error', 'http_status': 500}, 'reach': {'helper_running': False, 'helper_reachable': False}}))\n"
                    "elif '--local' in sys.argv:\n"
                    "    print(json.dumps({'platform': {'os': 'linux', 'arch': 'x86_64'}, 'service': {'status': 'running'}, 'health': {'reachable': True, 'status': 'ok', 'http_status': 200, 'version': '0.145.32'}, 'reach': {'helper_running': True, 'helper_reachable': True, 'helper_version': '0.6.13', 'access_mode': 'full-computer'}}))\n"
                    "else:\n"
                    "    sys.stderr.write('missing --local or --device\\n')\n"
                    "    sys.exit(2)\n",
                    encoding="utf-8",
                )
                stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

                # Full strict-coverage run combining --results-file + live --local Reach stub -> "allow"!
                r_full_allow = runner.invoke(
                    cli_main,
                    [
                        "parity", "run", str(PARITY_SPEC_PATH),
                        "--results-file", str(res_file),
                        "--target-map", "linux-x86_64=local",
                        "--expected-version", "0.145.32",
                        "--reach-bin", str(stub),
                        "--strict-coverage",
                        "--json",
                    ],
                )
                self.assertEqual(r_full_allow.exit_code, 0, r_full_allow.output)
                allow_doc = json.loads(r_full_allow.output)
                self.assertEqual(allow_doc["release_gate_decision"], "allow")
                self.assertTrue(allow_doc["coverage_complete"])
                self.assertFalse(allow_doc["scope"]["filtered"])
                self.assertEqual(allow_doc["summary"]["PASS"], 16)
                by_key = {(r["journey_id"], r["surface_id"]): r for r in allow_doc["results"]}
                self.assertEqual(by_key[("J2", "linux-x86_64")]["source"], "probe")
                self.assertEqual(by_key[("J4", "linux-x86_64")]["source"], "probe")
                self.assertEqual(by_key[("J1", "linux-x86_64")]["source"], "external")
                self.assertEqual(by_key[("J3", "web")]["source"], "external")

                # Partial filtered run with only Linux J2+J4 passing -> "unverified" (NOT "allow")!
                r_partial = runner.invoke(
                    cli_main,
                    [
                        "parity", "run", str(PARITY_SPEC_PATH),
                        "--journey", "J2", "--journey", "J4",
                        "--surface", "linux-x86_64",
                        "--target-map", "linux-x86_64=local",
                        "--expected-version", "0.145.32",
                        "--reach-bin", str(stub),
                        "--json",
                    ],
                )
                self.assertEqual(r_partial.exit_code, 0, r_partial.output)
                partial_doc = json.loads(r_partial.output)
                self.assertEqual(partial_doc["release_gate_decision"], "unverified")
                self.assertFalse(partial_doc["coverage_complete"])
                self.assertTrue(partial_doc["scope"]["filtered"])
                self.assertEqual(partial_doc["summary"]["PASS"], 2)

                # Failing Windows host blocks immediately (exit 1).
                r_fail = runner.invoke(
                    cli_main,
                    [
                        "parity", "run", str(PARITY_SPEC_PATH),
                        "--journey", "J2",
                        "--surface", "windows-x86_64",
                        "--target-map", "windows-x86_64=bad-host",
                        "--reach-bin", str(stub),
                        "--json",
                    ],
                )
                self.assertEqual(r_fail.exit_code, 1, r_fail.output)
                fail_doc = json.loads(r_fail.output)
                self.assertEqual(fail_doc["release_gate_decision"], "block")
                self.assertEqual(fail_doc["summary"]["FAIL"], 1)

    def test_external_results_expected_version_provenance_and_live_override_protection(self) -> None:
        runner = CliRunner()
        spec = load_parity_spec(PARITY_SPEC_PATH)

        all_tier1_items = []
        for j in spec.journeys:
            if j.release_gate != "recommended":
                continue
            for sid in j.surfaces:
                if spec.surfaces[sid].tier != "tier-1":
                    continue
                ev: dict[str, object] = {"runner": "external-ci"}
                if j.probe_for_surface(sid) == "sandbox-journey" or (j.probe_for_surface(sid) == "dtu-cli" and j.id != "J2"):
                    ev["clean_room_verified"] = True
                all_tier1_items.append(
                    {
                        "journey_id": j.id,
                        "surface_id": sid,
                        "status": "PASS",
                        "detail": "External harness passed",
                        "evidence": ev,
                    }
                )

        with tempfile.TemporaryDirectory() as td:
            # 1) Stale external --results-file (0.145.31) with --expected-version 0.145.99 --strict-coverage -> DRIFT + block!
            stale_file = Path(td) / "stale.json"
            stale_file.write_text(
                json.dumps({"expected_version": "0.145.31", "results": all_tier1_items}),
                encoding="utf-8",
            )
            r_stale = runner.invoke(
                cli_main,
                [
                    "parity", "run", str(PARITY_SPEC_PATH),
                    "--results-file", str(stale_file),
                    "--expected-version", "0.145.99",
                    "--strict-coverage",
                    "--json",
                ],
            )
            self.assertEqual(r_stale.exit_code, 1, r_stale.output)
            stale_doc = json.loads(r_stale.output)
            self.assertEqual(stale_doc["release_gate_decision"], "block")
            self.assertEqual(stale_doc["summary"]["DRIFT"], 16)
            self.assertEqual(stale_doc["summary"]["PASS"], 0)
            tier1_stale = [
                r for r in stale_doc["results"] if r["surface_tier"] == "tier-1" and r["release_gate"] == "recommended"
            ]
            self.assertEqual(len(tier1_stale), 16)
            self.assertTrue(all(r["source"] == "external" and r["status"] == "DRIFT" for r in tier1_stale))
            self.assertTrue(all("0.145.31" in r["detail"] and "0.145.99" in r["detail"] for r in tier1_stale))

            # 2) External --results-file missing version with --expected-version -> UNAVAILABLE + unverified (block under --strict-coverage)!
            noversion_file = Path(td) / "noversion.json"
            noversion_file.write_text(json.dumps({"results": all_tier1_items}), encoding="utf-8")

            r_nover_soft = runner.invoke(
                cli_main,
                [
                    "parity", "run", str(PARITY_SPEC_PATH),
                    "--results-file", str(noversion_file),
                    "--expected-version", "0.145.99",
                    "--json",
                ],
            )
            self.assertEqual(r_nover_soft.exit_code, 0, r_nover_soft.output)
            nover_soft_doc = json.loads(r_nover_soft.output)
            self.assertEqual(nover_soft_doc["release_gate_decision"], "unverified")
            self.assertFalse(nover_soft_doc["coverage_complete"])
            self.assertEqual(nover_soft_doc["summary"]["PASS"], 0)
            tier1_nover = [
                r for r in nover_soft_doc["results"] if r["surface_tier"] == "tier-1" and r["release_gate"] == "recommended"
            ]
            self.assertEqual(len(tier1_nover), 16)
            self.assertTrue(all(r["source"] == "external" and r["status"] == "UNAVAILABLE" for r in tier1_nover))
            self.assertTrue(all("missing version evidence" in r["detail"] for r in tier1_nover))

            r_nover_strict = runner.invoke(
                cli_main,
                [
                    "parity", "run", str(PARITY_SPEC_PATH),
                    "--results-file", str(noversion_file),
                    "--expected-version", "0.145.99",
                    "--strict-coverage",
                    "--json",
                ],
            )
            self.assertEqual(r_nover_strict.exit_code, 1, r_nover_strict.output)
            nover_strict_doc = json.loads(r_nover_strict.output)
            self.assertEqual(nover_strict_doc["release_gate_decision"], "block")
            self.assertEqual(len(nover_strict_doc["blocking_findings"]), 16)

            # 3) Matching external version (with v-prefix normalization) + per-cell version override precedence.
            matching_items = [dict(item, evidence=dict(item["evidence"])) for item in all_tier1_items]
            matching_items[0]["evidence"]["version"] = "v0.145.99"
            matching_file = Path(td) / "matching.json"
            matching_file.write_text(
                json.dumps({"expected_version": "0.145.99", "results": matching_items}),
                encoding="utf-8",
            )
            r_match = runner.invoke(
                cli_main,
                [
                    "parity", "run", str(PARITY_SPEC_PATH),
                    "--results-file", str(matching_file),
                    "--expected-version", "0.145.99",
                    "--strict-coverage",
                    "--json",
                ],
            )
            self.assertEqual(r_match.exit_code, 0, r_match.output)
            match_doc = json.loads(r_match.output)
            self.assertEqual(match_doc["release_gate_decision"], "allow")
            self.assertEqual(match_doc["summary"]["PASS"], 16)
            tier1_match = [
                r for r in match_doc["results"] if r["surface_tier"] == "tier-1" and r["release_gate"] == "recommended"
            ]
            self.assertTrue(all(r["source"] == "external" and r["status"] == "PASS" for r in tier1_match))
            non_tier1_match = [
                r for r in match_doc["results"] if not (r["surface_tier"] == "tier-1" and r["release_gate"] == "recommended")
            ]
            self.assertTrue(all(r["source"] == "probe" for r in non_tier1_match))

            # Per-cell stale version MUST override top-level expected_version and block!
            mixed_items = [dict(item, evidence=dict(item["evidence"])) for item in all_tier1_items]
            mixed_items[0]["evidence"]["version"] = "0.145.30"
            mixed_file = Path(td) / "mixed.json"
            mixed_file.write_text(
                json.dumps({"expected_version": "0.145.99", "results": mixed_items}),
                encoding="utf-8",
            )
            r_mixed = runner.invoke(
                cli_main,
                [
                    "parity", "run", str(PARITY_SPEC_PATH),
                    "--results-file", str(mixed_file),
                    "--expected-version", "0.145.99",
                    "--json",
                ],
            )
            self.assertEqual(r_mixed.exit_code, 1, r_mixed.output)
            mixed_doc = json.loads(r_mixed.output)
            self.assertEqual(mixed_doc["release_gate_decision"], "block")
            self.assertEqual(mixed_doc["summary"]["DRIFT"], 1)
            self.assertEqual(mixed_doc["summary"]["PASS"], 15)

            # 4) External INTENTIONAL_IDIOM cell also enforces expected_version (missing -> UNAVAILABLE, wrong -> DRIFT).
            j1 = spec.journey_by_id("J1")
            assert j1 is not None
            ext_idiom_nover = make_cell(
                j1,
                spec.surfaces["macos-arm64"],
                "INTENTIONAL_IDIOM",
                "Uses macOS menu-bar status item.",
                {"idiom": "menu-bar-status-item"},
                source="external",
            )
            rep_idiom_nover = evaluate_parity_results(spec, [ext_idiom_nover], expected_version="0.145.99")
            self.assertEqual(rep_idiom_nover.results[0].status, "UNAVAILABLE")

            ext_idiom_stale = make_cell(
                j1,
                spec.surfaces["macos-arm64"],
                "INTENTIONAL_IDIOM",
                "Uses macOS menu-bar status item.",
                {"idiom": "menu-bar-status-item", "version": "0.145.31"},
                source="external",
            )
            rep_idiom_stale = evaluate_parity_results(spec, [ext_idiom_stale], expected_version="0.145.99")
            self.assertEqual(rep_idiom_stale.results[0].status, "DRIFT")
            self.assertEqual(rep_idiom_stale.release_gate_decision, "block")

            # 5) External results MUST NOT override live reach-diagnostics, dtu-cli (J2), or mapped web reality-check (J2) cells!
            j2 = spec.journey_by_id("J2")
            j3 = spec.journey_by_id("J3")
            assert j2 is not None and j3 is not None
            with self.assertRaises(ValueError) as ctx:
                run_parity_matrix(
                    spec,
                    target_map={"linux-x86_64": "local"},
                    external_results=[
                        make_cell(j2, spec.surfaces["linux-x86_64"], "PASS", "spoofed", {"version": "0.145.99"}, source="external")
                    ],
                )
            self.assertIn("cannot override live reach-diagnostics cell", str(ctx.exception))

            with self.assertRaises(ValueError) as ctx_dtu:
                run_parity_matrix(
                    spec,
                    target_map={"headless-cli": "local"},
                    external_results=[
                        make_cell(j2, spec.surfaces["headless-cli"], "PASS", "spoofed", {"version": "0.145.99"}, source="external")
                    ],
                )
            self.assertIn("cannot override live dtu-cli cell", str(ctx_dtu.exception))

            with self.assertRaises(ValueError) as ctx_web:
                run_parity_matrix(
                    spec,
                    target_map={"web": "https://127.0.0.1:8941"},
                    external_results=[
                        make_cell(j2, spec.surfaces["web"], "PASS", "spoofed", {"version": "0.145.99"}, source="external")
                    ],
                )
            self.assertIn("cannot override live reality-check cell", str(ctx_web.exception))

            # Mapped web J3 / headless-cli J1 external PASS MUST NOT mask live HTTP 503 or live version drift!
            masked_web_503 = run_parity_matrix(
                spec,
                target_map={"web": "https://127.0.0.1:8941"},
                surface_filter=["web"],
                journey_filter=["J3"],
                expected_version="0.145.99",
                external_results=[
                    make_cell(j3, spec.surfaces["web"], "PASS", "stale ui ok", {"version": "0.145.99"}, source="external")
                ],
                runner=lambda _a, _t: (0, json.dumps({"name": "reality-check", "version": "0.11.6"}), ""),
                http_fetcher=lambda _u, _t: (503, "service unavailable"),
            )
            self.assertEqual(masked_web_503.release_gate_decision, "block")
            self.assertEqual(masked_web_503.results[0].status, "FAIL")
            self.assertEqual(masked_web_503.results[0].source, "probe")

            masked_cli_drift = run_parity_matrix(
                spec,
                target_map={"headless-cli": "local"},
                surface_filter=["headless-cli"],
                journey_filter=["J1"],
                expected_version="0.145.99",
                external_results=[
                    make_cell(j1, spec.surfaces["headless-cli"], "PASS", "stale cli ok", {"version": "0.145.99"}, source="external")
                ],
                runner=lambda a, _t: (0, "amplifier 0.145.31\n", "") if a[1:] == ["--version"] else (0, json.dumps({"universes": []}), ""),
            )
            self.assertEqual(masked_cli_drift.release_gate_decision, "block")
            self.assertEqual(masked_cli_drift.results[0].status, "DRIFT")
            self.assertEqual(masked_cli_drift.results[0].source, "probe")

            # External PASS on sandbox-journey without clean_room_verified=True MUST downgrade to UNAVAILABLE!
            for bad_ev in ({"version": "0.145.99"}, {"version": "0.145.99", "clean_room_verified": False}):
                unverified_sbx = evaluate_parity_results(
                    spec,
                    [make_cell(j1, spec.surfaces["linux-x86_64"], "PASS", "no clean room", bad_ev, source="external")],
                    expected_version="0.145.99",
                )
                self.assertEqual(unverified_sbx.results[0].status, "UNAVAILABLE", bad_ev)
                self.assertIn("clean_room_verified=true", unverified_sbx.results[0].detail)

            # Non-reach cell (J1 sandbox-journey with clean_room_verified=True) on the same live-mapped surface IS allowed alongside live J2/J4 probes.
            combo = run_parity_matrix(
                spec,
                target_map={"linux-x86_64": "local"},
                surface_filter=["linux-x86_64"],
                journey_filter=["J1", "J2"],
                expected_version="0.145.99",
                external_results=[
                    make_cell(
                        j1,
                        spec.surfaces["linux-x86_64"],
                        "PASS",
                        "sandbox ok",
                        {"version": "v0.145.99", "clean_room_verified": True},
                        source="external",
                    )
                ],
                runner=lambda _a, _t: (0, json.dumps(_healthy_reach_payload(os_name="linux", arch="x86_64", version="0.145.99")), ""),
            )
            by_jid = {c.journey_id: c for c in combo.results}
            self.assertEqual(by_jid["J1"].source, "external")
            self.assertEqual(by_jid["J1"].status, "PASS")
            self.assertEqual(by_jid["J2"].source, "probe")
            self.assertEqual(by_jid["J2"].status, "PASS")

    def test_dtu_cli_probe_adapter_honest_j1_j2_host_health_versions_and_redaction(self) -> None:
        spec = load_parity_spec(PARITY_SPEC_PATH)
        j1 = spec.journey_by_id("J1")
        j2 = spec.journey_by_id("J2")
        assert j1 is not None and j2 is not None
        headless = spec.surfaces["headless-cli"]

        calls: list[list[str]] = []

        def ok_runner(argv: list[str], _timeout: float) -> tuple[int, str, str]:
            calls.append(list(argv))
            if argv[1:] == ["--version"]:
                # Include a Python version prefix to verify we strictly extract Amplifier's own version token!
                return 0, "Python 3.12.1\namplifier-unified 0.145.32\n", ""
            if argv[1:] == ["list"]:
                return 0, json.dumps({"universes": [{"name": "demo"}], "unreadable": []}), ""
            if argv[1:] == ["--local", "diagnostics", "--json"]:
                return 0, json.dumps(_healthy_reach_payload(os_name="linux", arch="x86_64", version="0.145.32")), ""
            return 2, "", "unexpected args"

        # J1 (install-upgrade-lifecycle) MUST NEVER return vacuous PASS from --version + DTU list!
        res_j1 = run_dtu_cli_probe(j1, headless, "local", expected_version="v0.145.32", runner=ok_runner)
        self.assertEqual(res_j1.status, "UNAVAILABLE")
        self.assertFalse(res_j1.evidence["clean_room_verified"])
        self.assertIn("--results-file", res_j1.detail)

        # J1 with 0 DTU universes ALSO stays UNAVAILABLE and scopes honestly as CLI-only.
        res_j1_zero = run_dtu_cli_probe(
            j1,
            headless,
            "local",
            expected_version="0.145.32",
            runner=lambda a, _t: (0, "amplifier 0.145.32\n", "") if a[1:] == ["--version"] else (0, json.dumps({"universes": []}), ""),
        )
        self.assertEqual(res_j1_zero.status, "UNAVAILABLE")
        self.assertIn("CLI-only", res_j1_zero.detail)
        self.assertNotIn("DTU ready", res_j1_zero.detail)

        # J2 requires BOTH strict Amplifier CLI version AND actual running host health (reach --local or loopback URL).
        calls.clear()
        res_j2_reach = run_dtu_cli_probe(j2, headless, "local", expected_version="v0.145.32", runner=ok_runner)
        self.assertEqual(res_j2_reach.status, "PASS")
        self.assertEqual(res_j2_reach.source, "probe")
        self.assertEqual(res_j2_reach.evidence["version"], "0.145.32")
        self.assertEqual(res_j2_reach.evidence["host_version"], "0.145.32")
        self.assertEqual(res_j2_reach.evidence["health_probe"], "reach-local")
        self.assertEqual(res_j2_reach.evidence["universes_count"], 1)
        self.assertEqual(
            calls,
            [
                ["amplifier-unified", "--version"],
                ["digital-twin-universe", "list"],
                ["amplifier-reach", "--local", "diagnostics", "--json"],
            ],
        )

        # J2 with configured loopback HTTP /api/health and 0 DTU universes -> PASS scoped strictly as CLI-only!
        res_j2_http = run_dtu_cli_probe(
            j2,
            headless,
            "http://127.0.0.1:8941",
            expected_version="0.145.32",
            runner=lambda a, _t: (0, "amplifier 0.145.32\n", "") if a[1:] == ["--version"] else (0, json.dumps({"universes": []}), ""),
            http_fetcher=lambda _u, _t: (200, json.dumps({"ok": True, "version": "0.145.32"})),
        )
        self.assertEqual(res_j2_http.status, "PASS")
        self.assertEqual(res_j2_http.evidence["health_probe"], "http-health")
        self.assertIn("CLI-only", res_j2_http.detail)
        self.assertNotIn("DTU ready", res_j2_http.detail)

        # J2 where host health cannot be verified (reach missing/failing) -> UNAVAILABLE (never false PASS!).
        res_j2_no_health = run_dtu_cli_probe(
            j2,
            headless,
            "local",
            expected_version="0.145.32",
            runner=lambda a, _t: (
                (0, "amplifier 0.145.32\n", "")
                if a[1:] == ["--version"]
                else ((0, json.dumps({"universes": []}), "") if a[1:] == ["list"] else (1, "", "reach not configured"))
            ),
        )
        self.assertEqual(res_j2_no_health.status, "UNAVAILABLE")
        self.assertIn("could not be verified", res_j2_no_health.detail)

        # J2 where running host reports unhealthy (HTTP 503) -> FAIL; where host version differs -> DRIFT.
        res_j2_unhealthy = run_dtu_cli_probe(
            j2,
            headless,
            "http://127.0.0.1:8941",
            expected_version="0.145.32",
            runner=lambda a, _t: (0, "amplifier 0.145.32\n", "") if a[1:] == ["--version"] else (0, json.dumps({"universes": []}), ""),
            http_fetcher=lambda _u, _t: (503, "down"),
        )
        self.assertEqual(res_j2_unhealthy.status, "FAIL")

        res_j2_host_drift = run_dtu_cli_probe(
            j2,
            headless,
            "http://127.0.0.1:8941",
            expected_version="0.145.32",
            runner=lambda a, _t: (0, "amplifier 0.145.32\n", "") if a[1:] == ["--version"] else (0, json.dumps({"universes": []}), ""),
            http_fetcher=lambda _u, _t: (200, json.dumps({"ok": True, "version": "0.145.31"})),
        )
        self.assertEqual(res_j2_host_drift.status, "DRIFT")

        # Unrelated version output like "Python 3.12.1" alone MUST NOT be mistaken for Amplifier's version -> FAIL!
        self.assertEqual(
            run_dtu_cli_probe(j2, headless, "local", runner=lambda _a, _t: (0, "Python 3.12.1\n", "")).status,
            "FAIL",
        )

        # Version mismatch -> DRIFT (even on J1).
        res_drift = run_dtu_cli_probe(j1, headless, "local", expected_version="0.145.99", runner=ok_runner)
        self.assertEqual(res_drift.status, "DRIFT")
        self.assertIn("0.145.32", res_drift.detail)
        self.assertIn("0.145.99", res_drift.detail)

        # Local DTU tooling faults (unreadable manifests / invalid JSON) -> UNAVAILABLE (not product FAIL).
        def bad_dtu_runner(argv: list[str], _timeout: float) -> tuple[int, str, str]:
            if argv[1:] == ["--version"]:
                return 0, "amplifier 0.145.32\n", ""
            if argv[1:] == ["--local", "diagnostics", "--json"]:
                return 0, json.dumps(_healthy_reach_payload(os_name="linux", arch="x86_64", version="0.145.32")), ""
            return 0, json.dumps({"universes": [], "unreadable": ["corrupt.toml"]}), ""

        self.assertEqual(run_dtu_cli_probe(j2, headless, "local", runner=bad_dtu_runner).status, "UNAVAILABLE")
        self.assertEqual(
            run_dtu_cli_probe(
                j2,
                headless,
                "local",
                runner=lambda a, _t: (
                    (0, "amplifier 0.145.32", "")
                    if a[1:] == ["--version"]
                    else (
                        (0, json.dumps(_healthy_reach_payload(os_name="linux", arch="x86_64", version="0.145.32")), "")
                        if a[1:] == ["--local", "diagnostics", "--json"]
                        else (0, "{bad-json", "")
                    )
                ),
            ).status,
            "UNAVAILABLE",
        )

        # Secret redaction on CLI failure stderr + non-loopback URL / option injection / timeout -> FAIL.
        syn_tok = "syn" + "tok_" + "ZzYyXxWwVvUu123456"
        res_err = run_dtu_cli_probe(j2, headless, "local", runner=lambda _a, _t: (1, "", f"Bearer {syn_tok} failed"))
        self.assertEqual(res_err.status, "FAIL")
        self.assertNotIn(syn_tok, res_err.detail)
        self.assertIn("[REDACTED]", res_err.detail)
        self.assertEqual(run_dtu_cli_probe(j2, headless, "local", runner=lambda _a, _t: (0, "no version here", "")).status, "FAIL")
        self.assertEqual(
            run_dtu_cli_probe(
                j2, headless, "local", runner=lambda a, t: (_ for _ in ()).throw(subprocess.TimeoutExpired(a, t))
            ).status,
            "FAIL",
        )
        self.assertEqual(run_dtu_cli_probe(j2, headless, "--evil", runner=ok_runner).status, "FAIL")
        self.assertEqual(run_dtu_cli_probe(j2, headless, "https://192.0.2.10:8941", runner=ok_runner).status, "FAIL")

        # Remote target, missing target, missing binaries -> UNAVAILABLE.
        self.assertEqual(run_dtu_cli_probe(j2, headless, "remote-host-1", runner=ok_runner).status, "UNAVAILABLE")
        self.assertEqual(run_dtu_cli_probe(j2, headless, None, runner=ok_runner).status, "UNAVAILABLE")
        self.assertEqual(
            run_dtu_cli_probe(j2, headless, "local", unified_bin="nonexistent-unified-bin-xyz").status,
            "UNAVAILABLE",
        )

    def test_reality_check_probe_adapter_url_policy_health_consistency_and_honesty(self) -> None:
        spec = load_parity_spec(PARITY_SPEC_PATH)
        j2 = spec.journey_by_id("J2")
        j3 = spec.journey_by_id("J3")
        assert j2 is not None and j3 is not None
        web = spec.surfaces["web"]
        linux = spec.surfaces["linux-x86_64"]

        rc_calls: list[list[str]] = []
        http_calls: list[str] = []

        def rc_runner(argv: list[str], _timeout: float) -> tuple[int, str, str]:
            rc_calls.append(list(argv))
            return 0, json.dumps({"smart_tool_format": 1, "name": "reality-check", "version": "0.11.6"}), ""

        def ok_http(url: str, _timeout: float) -> tuple[int, str]:
            http_calls.append(url)
            return 200, json.dumps({"ok": True, "app": "amplifier-unified", "version": "0.145.32"})

        # J2/web: healthy /api/health + matching expected_version + explicit health_probe provenance -> PASS
        for allowed_url in (
            "https://127.0.0.1:8941",
            "http://127.0.0.1:8941",
            "http://localhost:8941",
            "http://[::1]:8941",
            "https://192.0.2.10:8941",
        ):
            res_j2 = run_reality_check_probe(
                j2, web, allowed_url, expected_version="0.145.32", runner=rc_runner, http_fetcher=ok_http
            )
            self.assertEqual(res_j2.status, "PASS", allowed_url)
            self.assertEqual(res_j2.probe_kind, "reality-check")
            self.assertEqual(res_j2.evidence["health_probe"], "http-health")
            self.assertEqual(res_j2.evidence["tool_version"], "0.11.6")
            self.assertEqual(res_j2.evidence["host_version"], "0.145.32")

        # J2/web version mismatch -> DRIFT
        res_drift = run_reality_check_probe(
            j2, web, "https://127.0.0.1:8941/api/health", expected_version="0.145.99", runner=rc_runner, http_fetcher=ok_http
        )
        self.assertEqual(res_drift.status, "DRIFT")
        self.assertEqual(http_calls[-1], "https://127.0.0.1:8941/api/health")

        # Contradictory or incomplete health JSON payloads MUST FAIL!
        for bad_health in (
            {"ok": True, "status": "error", "version": "0.145.32"},
            {"ok": False, "status": "ok", "version": "0.145.32"},
            {"ok": True, "status": "degraded", "version": "0.145.32"},
            {"ok": True, "error": "db down", "version": "0.145.32"},
            {"version": "0.145.32"},
        ):
            res_bad_health = run_reality_check_probe(
                j2,
                web,
                "https://127.0.0.1:8941",
                expected_version="0.145.32",
                runner=rc_runner,
                http_fetcher=lambda _u, _t, doc=bad_health: (200, json.dumps(doc)),
            )
            self.assertEqual(res_bad_health.status, "FAIL", bad_health)

        # BadStatusLine and RecursionError MUST be caught cleanly inside run_reality_check_probe -> FAIL.
        for exc_obj in (http.client.BadStatusLine("truncated"), RecursionError("deep nesting")):
            res_exc = run_reality_check_probe(
                j2,
                web,
                "https://127.0.0.1:8941",
                runner=rc_runner,
                http_fetcher=lambda _u, _t, e=exc_obj: (_ for _ in ()).throw(e),
            )
            self.assertEqual(res_exc.status, "FAIL", type(exc_obj).__name__)
            self.assertEqual(res_exc.evidence["health_probe"], "http-health")

        # J3/web (interactive UI journey): healthy web stays UNAVAILABLE; down web / version drift -> FAIL / DRIFT.
        res_j3_honest = run_reality_check_probe(
            j3, web, "https://127.0.0.1:8941", expected_version="0.145.32", runner=rc_runner, http_fetcher=ok_http
        )
        self.assertEqual(res_j3_honest.status, "UNAVAILABLE")
        self.assertIn("--results-file", res_j3_honest.detail)
        self.assertEqual(
            run_reality_check_probe(
                j3, web, "https://127.0.0.1:8941", expected_version="0.146.0", runner=rc_runner, http_fetcher=ok_http
            ).status,
            "DRIFT",
        )
        self.assertEqual(
            run_reality_check_probe(
                j3, web, "https://127.0.0.1:8941", runner=rc_runner, http_fetcher=lambda _u, _t: (503, "down")
            ).status,
            "FAIL",
        )

        # Non-web interactive surface and non-URL web target -> UNAVAILABLE (not product FAIL!).
        res_desktop = run_reality_check_probe(j3, linux, "local", runner=rc_runner, http_fetcher=ok_http)
        self.assertEqual(res_desktop.status, "UNAVAILABLE")
        res_non_url = run_reality_check_probe(j2, web, "local", runner=rc_runner, http_fetcher=ok_http)
        self.assertEqual(res_non_url.status, "UNAVAILABLE")
        self.assertIn("non-URL", res_non_url.detail)

        # Unsafe URLs AND plaintext http:// to non-loopback hosts refused fail-closed WITHOUT calling runner/fetcher!
        rc_before = len(rc_calls)
        http_before = len(http_calls)
        for bad_url in (
            "--evil-flag",
            "file:///etc/passwd",
            "ftp://example.invalid/health",
            "http://192.0.2.10:8941",
            "http://app.example.invalid/api/health",
            "https://user:pass@app.example.invalid",
            "https://app.example.invalid/api?token=secret",
            "https://app.example.invalid/path#frag",
            "http://bad host/health",
        ):
            bad_res = run_reality_check_probe(j2, web, bad_url, runner=rc_runner, http_fetcher=ok_http)
            self.assertEqual(bad_res.status, "FAIL", bad_url)
        self.assertEqual(len(rc_calls), rc_before)
        self.assertEqual(len(http_calls), http_before)

        # Missing target, missing binary, OR broken local reality-check manifest -> UNAVAILABLE (tooling fault, not product FAIL).
        self.assertEqual(run_reality_check_probe(j2, web, None, runner=rc_runner, http_fetcher=ok_http).status, "UNAVAILABLE")
        self.assertEqual(
            run_reality_check_probe(j2, web, "https://127.0.0.1:8941", reality_check_bin="nonexistent-rc-xyz").status,
            "UNAVAILABLE",
        )
        self.assertEqual(
            run_reality_check_probe(j2, web, "https://127.0.0.1:8941", runner=lambda _a, _t: (1, "", "broken")).status,
            "UNAVAILABLE",
        )

    def test_default_http_health_fetcher_and_no_redirect_handler(self) -> None:
        spec = load_parity_spec(PARITY_SPEC_PATH)
        j2 = spec.journey_by_id("J2")
        assert j2 is not None
        web = spec.surfaces["web"]
        redirect_target_hits: list[str] = []

        class _TestHealthHandler(BaseHTTPRequestHandler):
            def log_message(self, _format: str, *_args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/ok/api/health":
                    body = json.dumps({"ok": True, "version": "0.145.32"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/redirect/api/health":
                    self.send_response(302)
                    self.send_header("Location", "/followed")
                    self.end_headers()
                elif self.path == "/followed":
                    redirect_target_hits.append(self.path)
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"ok": true}')
                elif self.path == "/down/api/health":
                    body = b'{"ok": false}'
                    self.send_response(503)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/badstatus/api/health":
                    self.connection.close()
                else:
                    self.send_response(404)
                    self.end_headers()

        server = HTTPServer(("127.0.0.1", 0), _TestHealthHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code_ok, body_ok = _default_http_health_fetcher(f"http://127.0.0.1:{port}/ok/api/health", 5.0)
            self.assertEqual(code_ok, 200)
            self.assertEqual(json.loads(body_ok)["version"], "0.145.32")

            # _NoRedirectHandler MUST refuse 302 without following Location!
            code_redir, _ = _default_http_health_fetcher(f"http://127.0.0.1:{port}/redirect/api/health", 5.0)
            self.assertEqual(code_redir, 302)
            self.assertEqual(redirect_target_hits, [])

            code_503, _ = _default_http_health_fetcher(f"http://127.0.0.1:{port}/down/api/health", 5.0)
            self.assertEqual(code_503, 503)

            # Abrupt socket close triggers BadStatusLine, caught cleanly by run_reality_check_probe as FAIL.
            rc_stub = lambda _a, _t: (0, json.dumps({"name": "reality-check", "version": "0.11.6"}), "")
            bad_line_res = run_reality_check_probe(
                j2, web, f"http://127.0.0.1:{port}/badstatus", runner=rc_stub
            )
            self.assertEqual(bad_line_res.status, "FAIL")
            self.assertEqual(bad_line_res.evidence["health_probe"], "http-health")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_sandbox_journey_probe_adapter_engine_readiness_and_no_false_j1_pass(self) -> None:
        spec = load_parity_spec(PARITY_SPEC_PATH)
        j1 = spec.journey_by_id("J1")
        assert j1 is not None
        linux = spec.surfaces["linux-x86_64"]
        macos = spec.surfaces["macos-arm64"]

        engines_json = json.dumps(
            [
                {
                    "name": "qemu",
                    "installed": True,
                    "version": "10.2.1",
                    "host_compatible": True,
                    "accelerator_accessible": True,
                },
                {
                    "name": "tart",
                    "installed": False,
                    "version": None,
                    "host_compatible": False,
                    "accelerator_accessible": False,
                },
            ]
        )

        # Healthy KVM/QEMU engine on local Linux MUST stay UNAVAILABLE for J1 (never false-green clean-room PASS!).
        res_linux = run_sandbox_journey_probe(j1, linux, "local", expected_version="0.145.32", runner=lambda _a, _t: (0, engines_json, ""))
        self.assertEqual(res_linux.status, "UNAVAILABLE")
        self.assertEqual(res_linux.source, "probe")
        self.assertEqual(res_linux.evidence["backend"], "qemu")
        self.assertEqual(res_linux.evidence["tool_version"], "10.2.1")
        self.assertTrue(res_linux.evidence["engine_installed"])
        self.assertTrue(res_linux.evidence["engine_compatible"])
        self.assertTrue(res_linux.evidence["accelerator_accessible"])
        self.assertFalse(res_linux.evidence["clean_room_verified"])
        self.assertIn("--results-file", res_linux.detail)

        # Missing local hypervisor/accelerator OR broken sandbox-computer engines -> UNAVAILABLE (not product FAIL!).
        broken_kvm = json.dumps(
            [{"name": "qemu", "installed": True, "version": "10.2.1", "host_compatible": True, "accelerator_accessible": False}]
        )
        res_broken = run_sandbox_journey_probe(j1, linux, "local", runner=lambda _a, _t: (0, broken_kvm, ""))
        self.assertEqual(res_broken.status, "UNAVAILABLE")
        self.assertFalse(res_broken.evidence["accelerator_accessible"])

        # Incompatible engine on this host (tart checked locally on Linux) -> UNAVAILABLE.
        res_incompat = run_sandbox_journey_probe(j1, macos, "local", runner=lambda _a, _t: (0, engines_json, ""))
        self.assertEqual(res_incompat.status, "UNAVAILABLE")
        self.assertFalse(res_incompat.evidence["engine_compatible"])

        # Remote target, missing target, missing binary, bad JSON -> UNAVAILABLE; option injection -> FAIL.
        self.assertEqual(run_sandbox_journey_probe(j1, macos, "mac-host-1", runner=lambda _a, _t: (0, engines_json, "")).status, "UNAVAILABLE")
        self.assertEqual(run_sandbox_journey_probe(j1, linux, None, runner=lambda _a, _t: (0, engines_json, "")).status, "UNAVAILABLE")
        self.assertEqual(
            run_sandbox_journey_probe(j1, linux, "local", sandbox_bin="nonexistent-sandbox-bin-xyz").status,
            "UNAVAILABLE",
        )
        self.assertEqual(run_sandbox_journey_probe(j1, linux, "local", runner=lambda _a, _t: (0, "{}", "")).status, "UNAVAILABLE")
        self.assertEqual(run_sandbox_journey_probe(j1, linux, "--evil", runner=lambda _a, _t: (0, engines_json, "")).status, "FAIL")

    def test_output_dir_atomic_artifacts_and_check_gate_cli(self) -> None:
        runner = CliRunner()
        spec = load_parity_spec(PARITY_SPEC_PATH)

        # Tag sanitization prevents path traversal and normalizes v-prefix.
        self.assertEqual(sanitize_report_tag("v0.145.32"), "0.145.32")
        self.assertEqual(sanitize_report_tag(None), "unversioned")
        self.assertEqual(sanitize_report_tag("../0.145.32"), "0.145.32")
        with self.assertRaises(ValueError):
            sanitize_report_tag("...")

        all_tier1_items = []
        for j in spec.journeys:
            if j.release_gate != "recommended":
                continue
            for sid in j.surfaces:
                if spec.surfaces[sid].tier != "tier-1":
                    continue
                ev: dict[str, object] = {"runner": "ci", "version": "0.145.32"}
                if j.probe_for_surface(sid) == "sandbox-journey" or (j.probe_for_surface(sid) == "dtu-cli" and j.id != "J2"):
                    ev["clean_room_verified"] = True
                all_tier1_items.append(
                    {
                        "journey_id": j.id,
                        "surface_id": sid,
                        "status": "PASS",
                        "detail": "Verified clean-room receipt",
                        "evidence": ev,
                    }
                )

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "reports"
            res_file = Path(td) / "full-pass.json"
            res_file.write_text(
                json.dumps({"expected_version": "0.145.32", "results": all_tier1_items}),
                encoding="utf-8",
            )

            # 1) parity run --output-dir writes both parity-0.145.32.json and .md atomically.
            r_run = runner.invoke(
                cli_main,
                [
                    "parity", "run", str(PARITY_SPEC_PATH),
                    "--results-file", str(res_file),
                    "--expected-version", "v0.145.32",
                    "--output-dir", str(out_dir),
                    "--strict-coverage",
                    "--json",
                ],
            )
            self.assertEqual(r_run.exit_code, 0, r_run.output)
            json_art = out_dir / "parity-0.145.32.json"
            md_art = out_dir / "parity-0.145.32.md"
            self.assertTrue(json_art.is_file())
            self.assertTrue(md_art.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(json_art.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(md_art.stat().st_mode), 0o600)

            # 2) check-gate passes (exit 0) for exact spec + matching version + basename-only report_path!
            r_gate_ok = runner.invoke(
                cli_main,
                [
                    "parity", "check-gate", str(PARITY_SPEC_PATH), str(json_art),
                    "--expected-version", "0.145.32", "--strict-coverage", "--json",
                ],
            )
            self.assertEqual(r_gate_ok.exit_code, 0, r_gate_ok.output)
            gate_ok = json.loads(r_gate_ok.output)
            self.assertTrue(gate_ok["ok"])
            self.assertEqual(gate_ok["decision"], "allow")
            self.assertTrue(gate_ok["version_matches"])
            self.assertTrue(gate_ok["fresh"])
            self.assertEqual(gate_ok["report_path"], "parity-0.145.32.json")
            self.assertNotIn(str(out_dir), r_gate_ok.output)

            # Missing --expected-version is rejected by CLI!
            r_missing_ver = runner.invoke(cli_main, ["parity", "check-gate", str(PARITY_SPEC_PATH), str(json_art)])
            self.assertNotEqual(r_missing_ver.exit_code, 0)

            # 3) check-gate blocks (exit 1) when requested version mismatches!
            r_gate_mismatch = runner.invoke(
                cli_main,
                ["parity", "check-gate", str(PARITY_SPEC_PATH), str(json_art), "--expected-version", "0.145.33", "--json"],
            )
            self.assertEqual(r_gate_mismatch.exit_code, 1, r_gate_mismatch.output)
            gate_mm = json.loads(r_gate_mismatch.output)
            self.assertEqual(gate_mm["decision"], "block")
            self.assertFalse(gate_mm["version_matches"])

            # 4) Unverified report -> exit 2 by default, exit 1 under --strict-coverage.
            unverified_report = evaluate_parity_results(spec, [], expected_version="0.145.32")
            unv_json, _ = write_parity_report_artifacts(unverified_report, out_dir, tag="0.145.32-unv")
            r_unv = runner.invoke(
                cli_main,
                ["parity", "check-gate", str(PARITY_SPEC_PATH), str(unv_json), "--expected-version", "0.145.32", "--json"],
            )
            self.assertEqual(r_unv.exit_code, 2, r_unv.output)
            self.assertEqual(json.loads(r_unv.output)["decision"], "unverified")

            r_unv_strict = runner.invoke(
                cli_main,
                [
                    "parity", "check-gate", str(PARITY_SPEC_PATH), str(unv_json),
                    "--expected-version", "0.145.32", "--strict-coverage", "--json",
                ],
            )
            self.assertEqual(r_unv_strict.exit_code, 1, r_unv_strict.output)
            self.assertEqual(json.loads(r_unv_strict.output)["decision"], "block")

            # 5) Blocking parity run (--strict-coverage with empty results) STILL writes artifacts atomically before exit 1.
            block_out = Path(td) / "blocked-reports"
            r_block_art = runner.invoke(
                cli_main,
                [
                    "parity", "run", str(PARITY_SPEC_PATH),
                    "--expected-version", "0.145.34",
                    "--output-dir", str(block_out),
                    "--strict-coverage",
                    "--json",
                ],
            )
            self.assertEqual(r_block_art.exit_code, 1, r_block_art.output)
            self.assertTrue((block_out / "parity-0.145.34.json").is_file())
            self.assertTrue((block_out / "parity-0.145.34.md").is_file())
            v_block = check_parity_gate(spec, block_out / "parity-0.145.34.json", expected_version="0.145.34")
            self.assertEqual(v_block["decision"], "block")

    def test_check_parity_gate_spec_binding_tamper_modes_and_freshness(self) -> None:
        spec = load_parity_spec(PARITY_SPEC_PATH)
        now_utc = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)

        full_cells = []
        for j in spec.journeys:
            if j.release_gate != "recommended":
                continue
            for sid in j.surfaces:
                if spec.surfaces[sid].tier != "tier-1":
                    continue
                ev: dict[str, object] = {"runner": "ci", "version": "0.145.32"}
                if j.probe_for_surface(sid) == "sandbox-journey" or (j.probe_for_surface(sid) == "dtu-cli" and j.id != "J2"):
                    ev["clean_room_verified"] = True
                full_cells.append(make_cell(j, spec.surfaces[sid], "PASS", "verified", ev, source="external"))
        base_report = evaluate_parity_results(
            spec,
            full_cells,
            expected_version="0.145.32",
            generated_at=now_utc.isoformat(),
        )
        base_doc = parity_report_dict(base_report)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            def _check(name: str, doc: dict, **kwargs: object) -> dict:
                p = root / f"{name}.json"
                p.write_text(json.dumps(doc), encoding="utf-8")
                return check_parity_gate(spec, p, expected_version="0.145.32", now=now_utc, **kwargs)  # type: ignore[arg-type]

            # Baseline valid report -> allow.
            ok_v = _check("valid", base_doc)
            self.assertEqual(ok_v["decision"], "allow")
            self.assertEqual(ok_v["report_path"], "valid.json")

            # 1) Deleted cells + tampered summary allow -> BLOCK!
            deleted = json.loads(json.dumps(base_doc))
            deleted["results"] = deleted["results"][:-1]
            v_del = _check("deleted", deleted)
            self.assertEqual(v_del["decision"], "block")
            self.assertFalse(v_del["coverage_complete"])
            self.assertEqual(v_del["unverified_count"], 1)

            # 2) Relabelled surface_tier="preview" & release_gate="advisory" on a FAIL cell -> BLOCK!
            relabelled = json.loads(json.dumps(base_doc))
            relabelled["results"][0]["status"] = "FAIL"
            relabelled["results"][0]["surface_tier"] = "preview"
            relabelled["results"][0]["release_gate"] = "advisory"
            v_relab = _check("relabelled", relabelled)
            self.assertEqual(v_relab["decision"], "block")
            self.assertEqual(v_relab["blocking_findings"][0]["surface_tier"], "tier-1")
            self.assertEqual(v_relab["blocking_findings"][0]["release_gate"], "recommended")

            # 3) Unknown / malformed statuses ("fail", "SKIPPED", None) -> BLOCK!
            for idx, bad_status in enumerate(("fail", "SKIPPED", None)):
                bad_st = json.loads(json.dumps(base_doc))
                bad_st["results"][0]["status"] = bad_status
                v_st = _check(f"bad-status-{idx}", bad_st)
                self.assertEqual(v_st["decision"], "block", bad_status)
                self.assertTrue(v_st["integrity_errors"], bad_status)

            # 4) Wrong spec_id or wrong spec_version -> BLOCK!
            wrong_sid = json.loads(json.dumps(base_doc))
            wrong_sid["spec_id"] = "other-parity-spec"
            self.assertEqual(_check("wrong-spec-id", wrong_sid)["decision"], "block")

            wrong_sver = json.loads(json.dumps(base_doc))
            wrong_sver["spec_version"] = "9.9.9"
            self.assertEqual(_check("wrong-spec-ver", wrong_sver)["decision"], "block")

            # 5) Flipped summary flags: block with empty blocking_findings gets honest block reason (NOT "passed")!
            flipped_block = json.loads(json.dumps(base_doc))
            flipped_block["release_gate_decision"] = "block"
            v_flip = _check("flipped-block", flipped_block)
            self.assertEqual(v_flip["decision"], "block")
            self.assertNotIn("passed", v_flip["reason"].lower())

            # Injected attacker fields in raw blocking_findings are NOT echoed into projected blocking_findings.
            injected = json.loads(json.dumps(base_doc))
            injected["blocking_findings"] = [{"evil_key": "injected-value"}]
            v_inj = _check("injected-blocking", injected)
            self.assertEqual(v_inj["decision"], "block")
            self.assertNotIn("injected-value", json.dumps(v_inj["blocking_findings"]))

            # 6) Sandbox PASS/INTENTIONAL_IDIOM and J1/dtu-cli PASS/INTENTIONAL_IDIOM stripped of clean_room_verified -> caught!
            no_cr = json.loads(json.dumps(base_doc))
            for cell in no_cr["results"]:
                if cell["probe_kind"] == "sandbox-journey":
                    cell["source"] = "probe"
                    cell["evidence"]["clean_room_verified"] = False
                    break
            v_nocr = _check("no-clean-room", no_cr)
            self.assertEqual(v_nocr["decision"], "block")
            self.assertTrue(v_nocr["integrity_errors"])

            # Sandbox INTENTIONAL_IDIOM without clean_room_verified=true cannot satisfy coverage in gate or evaluate_parity_results.
            idiom_no_cr = json.loads(json.dumps(base_doc))
            j1 = spec.journey_by_id("J1")
            assert j1 is not None
            linux_surface = spec.surfaces["linux-x86_64"]
            headless_surface = spec.surfaces["headless-cli"]
            linux_idiom = j1.allowed_os_idioms[2]
            for cell in idiom_no_cr["results"]:
                if cell["journey_id"] == "J1" and cell["surface_id"] == "linux-x86_64":
                    cell["status"] = "INTENTIONAL_IDIOM"
                    cell["evidence"]["idiom"] = linux_idiom
                    cell["evidence"]["clean_room_verified"] = False
            v_idiom_nocr = _check("idiom-no-clean-room", idiom_no_cr)
            self.assertEqual(v_idiom_nocr["decision"], "block")
            self.assertTrue(v_idiom_nocr["integrity_errors"])

            eval_idiom_nocr = evaluate_parity_results(
                spec,
                [
                    make_cell(
                        j1,
                        linux_surface,
                        "INTENTIONAL_IDIOM",
                        "Allowed OS idiom without clean-room receipt",
                        {"version": "0.145.32", "idiom": linux_idiom, "clean_room_verified": False},
                        source="external",
                    ),
                    make_cell(
                        j1,
                        headless_surface,
                        "PASS",
                        "Headless J1 without clean-room receipt",
                        {"version": "0.145.32"},
                        source="external",
                    ),
                ],
                expected_version="0.145.32",
                require_complete_tier1_coverage=True,
            )
            self.assertEqual(eval_idiom_nocr.release_gate_decision, "block")
            by_key = {(c.journey_id, c.surface_id): c for c in eval_idiom_nocr.results}
            self.assertEqual(by_key[("J1", "linux-x86_64")].status, "UNAVAILABLE")
            self.assertEqual(by_key[("J1", "headless-cli")].status, "UNAVAILABLE")

            dtu_j1_no_cr = json.loads(json.dumps(base_doc))
            for cell in dtu_j1_no_cr["results"]:
                if cell["journey_id"] == "J1" and cell["surface_id"] == "headless-cli":
                    cell["evidence"].pop("clean_room_verified", None)
            v_dtu_nocr = _check("dtu-j1-no-clean-room", dtu_j1_no_cr)
            self.assertEqual(v_dtu_nocr["decision"], "block")
            self.assertTrue(v_dtu_nocr["integrity_errors"])

            # 7) Freshness: stale (>24h), missing, unparseable, naive, or future generated_at -> unverified (block under strict).
            for name, ts in (
                ("stale", (now_utc - timedelta(hours=25)).isoformat()),
                ("missing", None),
                ("garbage", "not-a-timestamp"),
                ("naive", "2026-12-30T12:00:00"),
                ("future", (now_utc + timedelta(hours=2)).isoformat()),
            ):
                ts_doc = json.loads(json.dumps(base_doc))
                ts_doc["generated_at"] = ts
                v_soft = _check(f"ts-soft-{name}", ts_doc, strict_coverage=False)
                self.assertEqual(v_soft["decision"], "unverified", name)
                self.assertFalse(v_soft["fresh"], name)

                v_strict = _check(f"ts-strict-{name}", ts_doc, strict_coverage=True)
                self.assertEqual(v_strict["decision"], "block", name)
                self.assertFalse(v_strict["fresh"], name)

            # Empty expected_version or invalid max_age_hours raises ValueError.
            with self.assertRaises(ValueError):
                check_parity_gate(spec, root / "valid.json", expected_version="")
            with self.assertRaises(ValueError):
                check_parity_gate(spec, root / "valid.json", expected_version="0.145.32", max_age_hours=0.0)

    def test_parity_files_contain_no_private_paths_ips_or_uuids(self) -> None:
        win_user_re = re.compile(r"[A-Za-z]:\\Users\\[a-zA-Z0-9._-]+")
        # Sanity-check the Windows-path regex actually matches a single-backslash path (not double-escaped).
        self.assertIsNotNone(win_user_re.search("C:" + "\\Users\\" + "someone\\docs"))

        private_patterns = [
            re.compile(r"/home/[a-zA-Z0-9._-]+/"),
            re.compile(r"/Users/[a-zA-Z0-9._-]+/"),
            win_user_re,
            re.compile(r"19:[a-zA-Z0-9_@-]+@thread\.tacv2"),
            re.compile(r"\b(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|192\.168)\.\d+\.\d+\b"),
            re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE),
        ]
        scan_paths = [
            PARITY_SPEC_PATH,
            REPO_ROOT / "src" / "agent_pack" / "parity.py",
            REPO_ROOT / "src" / "agent_pack" / "parity_receipts.py",
            REPO_ROOT / "tests" / "test_parity_receipts.py",
            Path(__file__).resolve(),
        ]
        for path in scan_paths:
            text = path.read_text(encoding="utf-8")
            for pat in private_patterns:
                match = pat.search(text)
                self.assertIsNone(match, f"Private pattern {match.group(0) if match else ''} found in {path}")


if __name__ == "__main__":
    unittest.main()

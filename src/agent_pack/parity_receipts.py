"""J1 (clean-room sandbox) and J3 (Reality Check) parity receipt producers and `--receipts-dir` ingestion.

A receipt is an ordinary `--results-file` JSON document. Producers only claim what they observed:
anything missing, unparseable, or unrun is `UNAVAILABLE`, never `PASS`.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Any
import uuid

from .parity import (
    DEFAULT_MAX_REPORT_AGE_HOURS,
    CommandRunner,
    ParityCellResult,
    ParityJourney,
    ParitySpec,
    ParitySurface,
    _BARE_SEMVER_RE,
    _SANDBOX_BACKEND_ENGINE_MAP,
    _atomic_write_text,
    _check_report_freshness,
    _default_command_runner,
    _extract_cli_version,
    _extract_sanitized_error,
    _normalize_arch,
    _normalize_os,
    _normalize_version,
    _parse_external_payload,
    _parse_iso_utc,
    _probe_reality_check_manifest,
    _validate_http_url,
    _validate_max_age_hours,
    make_cell,
    run_sandbox_journey_probe,
    sanitize_text,
)

SANDBOX_OWNER = "agent-pack-parity"
_MAX_RECEIPT_BYTES = 1024 * 1024
_MAX_RECEIPT_FILES = 200
_MAX_CHECK_LOG_BYTES = 50 * 1024 * 1024
_MAX_PRODUCER_TIMEOUT_S = 3600.0

# One line, binding the verdict to a journey, surface, and the version the check actually observed.
_VERDICT_RE = re.compile(
    r"^[ \t>*`-]*PARITY-VERDICT:[ \t]+journey=([A-Za-z0-9_-]+)[ \t]+surface=([a-z0-9_-]+)"
    r"[ \t]+result=(pass|fail|not-checked)[ \t]+version=([A-Za-z0-9._+-]+)[`*. \t]*$",
    re.MULTILINE,
)
_EVIDENCE_REF_RE = re.compile(r"evidence/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]*\.[A-Za-z0-9]+")


def _read_regular_file(path: Path, max_bytes: int) -> bytes:
    """Read a bounded regular file, refusing symlinks and special files."""
    if path.is_symlink():
        raise ValueError(f"{path.name!r} is a symlink")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise ValueError(f"{path.name!r} is not a regular file")
            data = fh.read(max_bytes + 1)
    except OSError as exc:
        raise ValueError(f"Could not read {path.name!r}: {exc.strerror or type(exc).__name__}") from exc
    if len(data) > max_bytes:
        raise ValueError(f"{path.name!r} exceeds {max_bytes} bytes")
    return data


def _json_object(data: bytes | str, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{label} is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"{label} JSON root must be an object")
    return payload


def _cell_for(spec: ParitySpec, journey_id: str, surface_id: str, probe_kind: str) -> tuple[ParityJourney, ParitySurface]:
    journey = spec.journey_by_id(journey_id)
    if journey is None or surface_id not in journey.surfaces:
        raise ValueError(f"Surface {surface_id!r} is not declared for journey {journey_id} in spec {spec.id!r}")
    if journey.probe_for_surface(surface_id) != probe_kind:
        raise ValueError(
            f"({journey.id}, {surface_id}) is a {journey.probe_for_surface(surface_id)!r} cell, not {probe_kind!r}"
        )
    return journey, spec.surfaces[surface_id]


def _require_version(expected_version: str) -> str:
    cleaned = (expected_version or "").strip()
    if not _BARE_SEMVER_RE.fullmatch(cleaned):
        raise ValueError("expected_version must be a release version such as 1.2.3")
    return cleaned


def _receipt(
    spec: ParitySpec, cell: ParityCellResult, *, expected_version: str, generated_at: datetime
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "spec_id": spec.id,
        "spec_version": spec.version,
        "generated_at": generated_at.astimezone(timezone.utc).isoformat(),
        "expected_version": expected_version,
        "results": [
            {
                "journey_id": cell.journey_id,
                "surface_id": cell.surface_id,
                "status": cell.status,
                "detail": cell.detail,
                "evidence": dict(cell.evidence),
            }
        ],
    }


def write_receipt(receipt: dict[str, Any], dest: Path) -> Path:
    """Atomically write a receipt with 0600 permissions."""
    _atomic_write_text(dest.expanduser(), json.dumps(receipt, indent=2) + "\n")
    return dest


def _version_verdict(observed: str | None, expected: str, what: str) -> tuple[str, str]:
    if not observed:
        return "UNAVAILABLE", f"{what} passed but reported no observed version (expected {expected})"
    if _normalize_version(observed) != _normalize_version(expected):
        return "DRIFT", f"Observed version {observed} != expected {expected}"
    return "PASS", f"{what} passed on {observed}"


# --- J1: clean-room sandbox -------------------------------------------------


def _sandbox_json(
    exec_fn: CommandRunner, argv: list[str], timeout_s: float, *, ok_codes: tuple[int, ...] = (0,)
) -> tuple[Any, str | None, int | None]:
    """Run a sandbox-computer command; return (parsed stdout JSON, sanitized error, exit status).

    An exit status outside `ok_codes` is an error even when stdout parses.
    """
    try:
        rc, stdout, stderr = exec_fn(argv, timeout_s)
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout_s:g}s", None
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"could not execute ({type(exc).__name__})", None
    if rc in ok_codes:
        try:
            return json.loads(stdout), None, rc
        except (ValueError, RecursionError):
            pass
    return None, _extract_sanitized_error(stdout, stderr, default=f"exit code {rc}"), rc


def _eligible_baselines(baselines: Any, surface: ParitySurface, engine: str, wanted: str | None) -> list[dict[str, Any]]:
    """Baselines that can host a verifiable clean-room clone, newest first.

    Captured baselines (`source_instance_id`) carry state from a used machine, so they are never clean rooms.
    """
    eligible = []
    for item in baselines if isinstance(baselines, list) else []:
        boot = item.get("spec") if isinstance(item, dict) else None
        if not isinstance(boot, dict) or (wanted and item.get("id") != wanted):
            continue
        if (
            (boot.get("provider") or boot.get("engine")) == engine
            and _normalize_os(boot.get("guest_os")) == surface.os
            and _normalize_arch(boot.get("architecture")) == surface.arch
            and boot.get("guest_agent") is True
            and not any(item.get(k) for k in ("retired", "purged", "quarantine", "source_instance_id"))
        ):
            eligible.append(item)
    return sorted(eligible, key=lambda b: (str(b.get("created_at")), b.get("revision") or 0), reverse=True)


def _destroy_guest(exec_fn: CommandRunner, sandbox_bin: str, operation_id: str, instance_id: str | None) -> str | None:
    """Destroy the guest owned by `operation_id`; return a warning if disposal cannot be confirmed."""
    if not instance_id:
        # Acquire may have timed out or failed after creating the clone.
        listed, err, _ = _sandbox_json(exec_fn, [sandbox_bin, "instances"], 60.0)
        if err or not isinstance(listed, list):
            return f"could not list instances to clean up operation {operation_id}"
        instance_id = next(
            (i.get("id") for i in listed if isinstance(i, dict) and i.get("operation_id") == operation_id), None
        )
        if not instance_id:
            return None
    value, err, _ = _sandbox_json(
        exec_fn,
        [sandbox_bin, "destroy", "--instance-id", str(instance_id), "--owner", SANDBOX_OWNER, "--force"],
        120.0,
    )
    if err or not isinstance(value, dict) or (value.get("id"), value.get("state")) != (instance_id, "destroyed"):
        return f"run: sandbox-computer destroy --instance-id {instance_id} --owner {SANDBOX_OWNER}"
    return None


def _run_clean_room(
    spec_cell: tuple[ParityJourney, ParitySurface],
    *,
    expected_version: str,
    verify_argv: list[str] | None,
    baseline: str | None,
    network: str,
    sandbox_bin: str,
    timeout_s: float,
    runner: CommandRunner | None,
) -> ParityCellResult:
    journey, surface = spec_cell
    exec_fn = runner or _default_command_runner
    ready = run_sandbox_journey_probe(journey, surface, "local", sandbox_bin=sandbox_bin, runner=runner)
    if not all(ready.evidence.get(k) is True for k in ("engine_installed", "engine_compatible", "accelerator_accessible")):
        return ready
    engine = _SANDBOX_BACKEND_ENGINE_MAP[surface.sandbox_backend]
    evidence = {
        "runner": "sandbox-computer",
        "backend": engine,
        "tool_version": ready.evidence.get("tool_version"),
        "clean_room_verified": False,
    }

    def cell(status: str, detail: str, **extra: Any) -> ParityCellResult:
        return make_cell(journey, surface, status, detail, {**evidence, **extra}, source="external")

    listed, err, _ = _sandbox_json(exec_fn, [sandbox_bin, "baselines"], 60.0)
    if err:
        return cell("UNAVAILABLE", f"sandbox-computer baselines failed: {err}")
    eligible = _eligible_baselines(listed, surface, engine, baseline)
    if not eligible:
        return cell(
            "UNAVAILABLE",
            f"No clean {engine} {surface.os}/{surface.arch} baseline with a guest agent"
            f"{f' named {baseline}' if baseline else ''}; import one (sandbox-computer source-onboard or baseline-import)",
        )
    if not verify_argv:
        return cell("UNAVAILABLE", "No --verify-cmd supplied, so nothing can be verified; no guest was created")

    chosen = eligible[0]
    operation_id = f"parity-j1-{surface.id}-{uuid.uuid4().hex[:12]}"
    instance_id: str | None = None
    warning: str | None = None
    try:
        value, err, _ = _sandbox_json(
            exec_fn,
            [
                sandbox_bin, "acquire",
                "--baseline", str(chosen.get("id")),
                "--revision", str(chosen.get("revision")),
                "--operation-id", operation_id,
                "--owner", SANDBOX_OWNER,
                "--retention", "destroy",
                "--network", network,
            ],
            300.0,
        )
        value = value if isinstance(value, dict) else {}
        # Only an instance proven to be ours is targeted directly; otherwise cleanup looks it up by operation id.
        if value.get("operation_id") == operation_id and value.get("owner") == SANDBOX_OWNER and value.get("id"):
            instance_id = str(value["id"])
        if (
            instance_id is None
            or value.get("baseline_id") != chosen.get("id")
            or value.get("baseline_revision") != chosen.get("revision")
            or value.get("state") != "running"
        ):
            why = err or "returned instance does not match the requested operation, owner, baseline, revision, and running state"
            result = cell("UNAVAILABLE", f"Could not acquire clean-room guest: {why}")
        else:
            run, err, rc = _sandbox_json(
                exec_fn,
                [
                    sandbox_bin, "exec",
                    "--instance-id", instance_id,
                    "--owner", SANDBOX_OWNER,
                    "--timeout", f"{timeout_s:g}",
                    "--", *verify_argv,
                ],
                timeout_s + 30.0,
                ok_codes=(0, 1),  # `exec` exits 1 when the guest command fails
            )
            run = run if isinstance(run, dict) else {}
            code = run.get("exit_code")
            if err or not isinstance(code, int) or run.get("timed_out"):
                result = cell("UNAVAILABLE", f"Guest verification did not complete: {err or 'no exit status'}")
            elif run.get("instance_id") != instance_id:
                result = cell("UNAVAILABLE", "Guest verification result is not from the acquired instance")
            elif rc != (1 if code else 0):
                result = cell("UNAVAILABLE", f"Guest verification exit status is inconsistent (command {rc}, guest {code})")
            elif code != 0:
                msg = _extract_sanitized_error(run.get("stdout") or "", run.get("stderr") or "", default="no output")
                result = cell("FAIL", f"Guest verification exited {code}: {msg}", exit_code=code)
            else:
                lines = reversed(str(run.get("stdout") or "").splitlines())
                observed = next((v for line in lines if (v := _extract_cli_version(line))), None)
                status, detail = _version_verdict(observed, expected_version, "Clean-room guest verification")
                result = cell(
                    status,
                    f"{detail} (baseline {chosen.get('id')})",
                    exit_code=0,
                    version=observed,
                    clean_room_verified=status == "PASS",
                )
    finally:
        warning = _destroy_guest(exec_fn, sandbox_bin, operation_id, instance_id)
        if warning:
            # An interrupt leaves no receipt, so report a possible orphan guest here too (stderr).
            logging.getLogger(__name__).warning("Guest cleanup unconfirmed; %s", warning)
    if warning:
        status = "FAIL" if result.status == "FAIL" else "UNAVAILABLE"
        return cell(status, f"Guest cleanup unconfirmed; {warning}. Verdict was {result.status}")
    return result


def _ingest_windows_export(
    spec_cell: tuple[ParityJourney, ParitySurface], export_dir: Path, *, expected_version: str
) -> tuple[ParityCellResult, datetime]:
    """Convert a `sandbox-computer windows-sandbox --action export` staging directory.

    The guest result must be `{"surface_id": ..., "passed": true|false, "version": ...}`.
    """
    journey, surface = spec_cell
    if surface.os != "windows":
        raise ValueError("A Windows Sandbox export can only satisfy a windows surface")
    if export_dir.is_symlink():
        raise ValueError("Windows export directory must not be a symlink")
    provenance = _json_object(_read_regular_file(export_dir / "provenance.json", _MAX_RECEIPT_BYTES), "provenance.json")
    artifact = _read_regular_file(export_dir / "artifact", _MAX_RECEIPT_BYTES)
    observation = provenance.get("guest_scope_observation")
    exported_at = _parse_iso_utc(provenance.get("exported_at"))
    if (
        not isinstance(observation, dict)
        or observation.get("guest_absent") is not True
        or not str(provenance.get("guest_path") or "").startswith("C:\\sandbox\\output\\")
        or provenance.get("sha256") != hashlib.sha256(artifact).hexdigest()
        or exported_at is None
    ):
        raise ValueError("Not an intact Windows Sandbox export (provenance, disposal, path, or sha256 check failed)")
    guest = _json_object(artifact, "Windows Sandbox result")
    if guest.get("surface_id") != surface.id or not isinstance(guest.get("passed"), bool):
        raise ValueError(f"Windows Sandbox result must set surface_id={surface.id!r} and a boolean 'passed'")
    observed = guest.get("version") if isinstance(guest.get("version"), str) else None
    if guest["passed"]:
        status, detail = _version_verdict(observed, expected_version, "Windows Sandbox verification")
    else:
        status, detail = "FAIL", "Windows Sandbox verification reported passed=false"
    evidence = {"runner": "windows-sandbox", "version": observed, "clean_room_verified": status == "PASS"}
    return make_cell(journey, surface, status, detail, evidence, source="external"), exported_at


def produce_j1_sandbox_receipt(
    spec: ParitySpec,
    surface_id: str,
    *,
    expected_version: str,
    verify_argv: list[str] | None = None,
    baseline: str | None = None,
    network: str = "none",
    windows_export: Path | None = None,
    sandbox_bin: str = "sandbox-computer",
    timeout_s: float = 600.0,
    runner: CommandRunner | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run (or ingest) a J1 clean-room verification and return a receipt.

    Guest cleanup is attempted on every exit path; unconfirmed destruction prevents PASS.

    `verify_argv` runs inside the guest, never on the host. It must exit 0 on success and print the
    installed version (for example the output of `amplifier-unified --version`) as its last version line.
    """
    journey, surface = _cell_for(spec, "J1", surface_id, "sandbox-journey")
    expected = _require_version(expected_version)
    if network not in {"none", "internet-only"}:
        raise ValueError("network must be 'none' or 'internet-only'")
    if not 0 < timeout_s <= _MAX_PRODUCER_TIMEOUT_S:
        raise ValueError(f"timeout_s must be in (0, {_MAX_PRODUCER_TIMEOUT_S:g}]")
    if windows_export is not None:
        # Keep the export's own timestamp so re-ingesting an old export cannot refresh it.
        cell, observed_at = _ingest_windows_export((journey, surface), windows_export, expected_version=expected)
        return _receipt(spec, cell, expected_version=expected, generated_at=observed_at)
    if _SANDBOX_BACKEND_ENGINE_MAP.get(surface.sandbox_backend) == "windows-sandbox":
        cell = make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            "Run the journey with `sandbox-computer windows-sandbox` on a Windows host, then pass --windows-export",
            {"runner": "windows-sandbox", "clean_room_verified": False},
            source="external",
        )
    else:
        cell = _run_clean_room(
            (journey, surface),
            expected_version=expected,
            verify_argv=verify_argv,
            baseline=baseline,
            network=network,
            sandbox_bin=sandbox_bin,
            timeout_s=timeout_s,
            runner=runner,
        )
    return _receipt(spec, cell, expected_version=expected, generated_at=now or datetime.now(timezone.utc))


# --- J3: Reality Check ------------------------------------------------------


def build_j3_request(spec: ParitySpec, surface_id: str) -> str:
    """Build the `reality-check check-software --request` text whose report this module can convert.

    It never states the expected version, so the observed version cannot be an echo of the request.
    """
    journey, surface = _cell_for(spec, "J3", surface_id, "reality-check")
    invariants = "\n".join(f"- {item}" for item in journey.shared_invariants)
    idioms = "\n".join(f"- {item}" for item in journey.allowed_os_idioms) or "- none"
    return (
        f"Check the '{journey.title}' journey on {surface.name} only.\n"
        f"Every one of these must hold:\n{invariants}\n"
        f"These platform differences are intentional and are not failures:\n{idioms}\n"
        "First observe the version the running software reports. If you cannot reach or use this exact platform, "
        "or cannot exercise an item, the result is not-checked.\n"
        "End the report with exactly one line in this form (result is pass only when every item passed with "
        "recorded evidence, each file cited as evidence/<name>; version is the one you observed, or unknown):\n"
        f"PARITY-VERDICT: journey={journey.id} surface={surface.id} "
        "result=<pass|fail|not-checked> version=<observed>"
    )


def _verdict_from_report(
    spec_cell: tuple[ParityJourney, ParitySurface], report: str, *, check_status: str, expected_version: str
) -> tuple[str, str, str | None]:
    """Return (status, detail, observed_version) strictly from the report's PARITY-VERDICT line(s)."""
    journey, surface = spec_cell
    matches = [m for m in _VERDICT_RE.findall(report) if m[0] == journey.id and m[1] == surface.id]
    if not matches:
        return "UNAVAILABLE", f"Report has no PARITY-VERDICT line for ({journey.id}, {surface.id})", None
    results = {m[2] for m in matches}
    versions = {m[3].rstrip(".") for m in matches} - {"unknown"}
    observed = versions.pop() if len(versions) == 1 else None
    if "fail" in results:
        return "FAIL", "Reality Check reported a failed invariant; see its report", observed
    if "not-checked" in results:
        return "UNAVAILABLE", "Reality Check could not check every invariant", observed
    if check_status != "done":
        return "UNAVAILABLE", f"Reality Check did not finish (status={check_status})", observed
    if not _EVIDENCE_REF_RE.search(report):
        return "UNAVAILABLE", "Report claims pass but cites no recorded evidence file", observed
    status, detail = _version_verdict(observed, expected_version, "Reality Check (model-assessed)")
    return status, detail, observed


def _target_refusal(surface: ParitySurface, target: Any) -> str | None:
    """Why `target` cannot stand for `surface`, for live runs and imported checks alike."""
    if not isinstance(target, str) or not target.strip():
        return "Check names no target, so the surface it exercised is unknown"
    if surface.os == "web":
        try:
            _validate_http_url(target)
        except ValueError as exc:
            return str(exc)
    elif "://" in target:
        return f"A URL only exercises the web client, not the native {surface.id} surface"
    return None


def _count_evidence_files(refs: set[str], check_dir: Path | None) -> int:
    """How many cited paths are regular files inside `check_dir`, with no symlink or `..` in the way."""
    if check_dir is None or not check_dir.is_dir():
        return 0
    root = check_dir.resolve()
    return sum(1 for ref in refs if (root / ref).is_file() and (root / ref).resolve() == root / ref)


def _j3_from_check(
    spec_cell: tuple[ParityJourney, ParitySurface],
    check: dict[str, Any],
    *,
    expected_version: str,
    check_dir: Path | None,
    tool_version: str | None = None,
    exit_code: int | None = None,
    fallback_time: datetime,
) -> tuple[ParityCellResult, datetime]:
    """Convert a normalized check {status, report, time, target, elapsed_seconds, error} into a cell."""
    journey, surface = spec_cell
    observed_at = _parse_iso_utc(check.get("time"))
    report = check.get("report") if isinstance(check.get("report"), str) else ""
    observed: str | None = None
    refs = set(_EVIDENCE_REF_RE.findall(report))
    verified = _count_evidence_files(refs, check_dir)
    refusal = check.get("error") or _target_refusal(surface, check.get("target"))
    if refusal:
        status, detail = "UNAVAILABLE", str(refusal)
    else:
        status, detail, observed = _verdict_from_report(
            spec_cell, report, check_status=str(check.get("status")), expected_version=expected_version
        )
        if status == "PASS" and observed_at is None:
            status, detail = "UNAVAILABLE", "Check has no completion timestamp, so freshness cannot be established"
        elif status == "PASS" and exit_code not in (None, 0):
            status, detail = "UNAVAILABLE", f"Report claims pass but reality-check exited {exit_code}"
        elif status == "PASS" and verified != len(refs):
            status, detail = "UNAVAILABLE", (
                f"Only {verified} of {len(refs)} cited evidence files exist in the check directory "
                "(convert the events.jsonl inside it)"
            )
    elapsed = check.get("elapsed_seconds")
    evidence = {
        "runner": "reality-check",
        "tool_version": tool_version,
        "version": observed,
        "model_assessed": True,
        "exit_code": exit_code,
        "duration_ms": int(elapsed * 1000) if isinstance(elapsed, (int, float)) else None,
        "artifact_count": verified,
    }
    evidence = {k: v for k, v in evidence.items() if v is not None}
    return make_cell(journey, surface, status, detail, evidence, source="external"), observed_at or fallback_time


def _check_from_events(log: str) -> dict[str, Any]:
    """Reduce `check-software` JSONL to its outcome.

    Requires one coherent started->terminal sequence: missing terminal means truncated/killed, multiple started
    or terminal events (or started after terminal) indicate concatenated/ambiguous runs and never pass.
    """
    started_events: list[tuple[int, dict[str, Any]]] = []
    terminals: list[tuple[int, dict[str, Any], dict[str, Any]]] = []
    for idx, line in enumerate(log.splitlines()):
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(event, dict):
            continue
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        if event.get("kind") == "started":
            started_events.append((idx, data))
        elif event.get("kind") in ("finished", "failed"):
            terminals.append((idx, event, data))
    if len(started_events) > 1:
        return {"error": f"Reality Check log has {len(started_events)} started events; expected one coherent check"}
    target = started_events[0][1].get("target") if started_events else None
    directory = started_events[0][1].get("directory") if started_events else None
    if not terminals:
        return {"error": "Reality Check log has no finished or failed event (truncated or killed)", "target": target}
    if len(terminals) > 1:
        return {"error": f"Reality Check log has {len(terminals)} terminal events; a check ends once", "target": target}
    term_idx, event, data = terminals[0]
    if started_events and started_events[0][0] > term_idx:
        return {"error": "Reality Check log has a started event after its terminal event", "target": target}
    if event["kind"] == "failed":
        error = f"Reality Check failed ({data.get('code')}): {data.get('message')}"
        return {"error": error, "time": event.get("time"), "target": target}
    return {"directory": directory, **data, "time": event.get("time"), "target": target}


def produce_j3_reality_check_receipt(
    spec: ParitySpec,
    surface_id: str,
    *,
    expected_version: str,
    target: str | None = None,
    from_jsonl: Path | None = None,
    checks_directory: Path | None = None,
    reality_check_bin: str = "reality-check",
    timeout_s: float = 1800.0,
    runner: CommandRunner | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run `reality-check check-software` for J3, or convert a completed one, into a receipt.

    Conversion keeps the check's own completion time, so an old check never becomes fresh again. PASS needs
    every cited evidence file on disk: beside an imported `events.jsonl`, or in the live check's directory.
    """
    journey, surface = _cell_for(spec, "J3", surface_id, "reality-check")
    expected = _require_version(expected_version)
    if (target is None) == (from_jsonl is None):
        raise ValueError("Supply exactly one of target or from_jsonl")
    if not 0 < timeout_s <= _MAX_PRODUCER_TIMEOUT_S:
        raise ValueError(f"timeout_s must be in (0, {_MAX_PRODUCER_TIMEOUT_S:g}]")
    current = now or datetime.now(timezone.utc)
    tool_version: str | None = None
    exit_code: int | None = None
    check_dir: Path | None = None

    if from_jsonl is not None:
        log = _read_regular_file(from_jsonl, _MAX_CHECK_LOG_BYTES).decode("utf-8", errors="replace")
        check = _check_from_events(log)
        check_dir = from_jsonl.parent
    else:
        assert target is not None
        if target.strip().startswith("-"):
            raise ValueError("target must not start with '-'")
        refusal = _target_refusal(surface, target)
        if refusal is None:
            status, detail, tool_version = _probe_reality_check_manifest(reality_check_bin, 30.0, runner)
            refusal = detail if status else None
        if refusal is not None:
            check = {"error": refusal, "target": target}
        else:
            argv = [
                reality_check_bin, "check-software",
                "--request", build_j3_request(spec, surface_id),
                "--target", target,
                "--ask-first", "never",
                "--timeout-seconds", str(max(1, int(timeout_s))),
                "--origin", "agent-pack:parity-produce-j3",
            ]
            if checks_directory is not None:
                argv.extend(["--checks-directory", str(checks_directory)])
            try:
                exit_code, stdout, stderr = (runner or _default_command_runner)(argv, timeout_s + 120.0)
            except subprocess.TimeoutExpired:
                check = {"error": f"Reality Check exceeded {timeout_s:g}s and was stopped", "target": target}
            except (OSError, UnicodeDecodeError) as exc:
                check = {"error": f"Reality Check could not execute ({type(exc).__name__})", "target": target}
            else:
                check = _check_from_events(stdout)
                observed_target = check.get("target")
                if observed_target is None:
                    check["target"] = target
                elif not isinstance(observed_target, str) or observed_target.strip() != target.strip():
                    check.setdefault(
                        "error",
                        "Reality Check observed target does not match the requested target",
                    )
                if isinstance(check.get("directory"), str):
                    check_dir = Path(check["directory"])
                if check.get("error") and "no finished or failed" in check["error"]:
                    check["error"] = "Reality Check ended without a result: " + _extract_sanitized_error(
                        "", stderr, default=f"exit code {exit_code}"
                    )
                if now is None:
                    current = datetime.now(timezone.utc)

    cell, observed_at = _j3_from_check(
        (journey, surface),
        check,
        expected_version=expected,
        check_dir=check_dir,
        tool_version=tool_version,
        exit_code=exit_code,
        fallback_time=current,
    )
    return _receipt(spec, cell, expected_version=expected, generated_at=observed_at)


# --- Ingestion --------------------------------------------------------------


def load_receipts_dir(
    receipts_dir: Path,
    spec: ParitySpec,
    *,
    expected_version: str | None = None,
    max_age_hours: float = DEFAULT_MAX_REPORT_AGE_HOURS,
    now: datetime | None = None,
) -> tuple[list[ParityCellResult], list[str]]:
    """Load fresh, matching `*.json` receipts; return (cells, warnings about every file skipped).

    For one cell, the newest valid receipt wins, whatever its status.
    """
    max_age = _validate_max_age_hours(max_age_hours)
    root = receipts_dir.expanduser()
    # Root-owned parent links (such as macOS /var) are the operating system's own; any other link is refused.
    linked = root.is_symlink() or any(p.is_symlink() and p.lstat().st_uid != 0 for p in root.absolute().parents)
    if ".." in root.parts or linked:
        raise ValueError("receipts_dir must not contain '..' or pass through a symlink")
    if not root.exists():
        return [], ["Receipts directory does not exist yet"]
    if not root.is_dir():
        raise ValueError("receipts_dir is not a directory")
    paths = sorted(root.glob("*.json"))
    if len(paths) > _MAX_RECEIPT_FILES:
        raise ValueError(f"receipts_dir holds more than {_MAX_RECEIPT_FILES} JSON files")

    want = _normalize_version(expected_version)
    warnings: list[str] = []
    found: dict[tuple[str, str], tuple[datetime, ParityCellResult]] = {}
    for path in paths:
        try:
            payload = _json_object(_read_regular_file(path, _MAX_RECEIPT_BYTES), "receipt")
            if payload.get("spec_id") != spec.id or payload.get("spec_version") != spec.version:
                raise ValueError("spec_id/spec_version does not match this run")
            fresh, _, reason = _check_report_freshness(payload.get("generated_at"), max_age_hours=max_age, now=now)
            if not fresh:
                raise ValueError(reason or "stale receipt")
            got = _normalize_version(payload.get("expected_version"))
            if want and got != want:
                raise ValueError(f"expected_version {got or 'missing'} != run {want}")
            # No version injection: a receipt's PASS must carry the version it actually observed.
            cells = _parse_external_payload(payload, path.name, spec, inject_version=False)
        except ValueError as exc:
            warnings.append(sanitize_text(f"Skipped receipt {path.name}: {exc}"))
            continue
        generated_at = _parse_iso_utc(payload["generated_at"])
        assert generated_at is not None
        for cell in cells:
            key = (cell.journey_id, cell.surface_id)
            if key not in found or generated_at >= found[key][0]:
                found[key] = (generated_at, cell)
    return [cell for _, cell in found.values()], warnings

"""Cross-environment parity journey spec loading, validation, and matrix execution."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import http.client
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
from typing import Any, Callable
import urllib.error
from urllib.parse import urlsplit
import urllib.request

VALID_TIERS = frozenset({"tier-1", "preview"})
VALID_PROBE_KINDS = frozenset({"reach-diagnostics", "sandbox-journey", "reality-check", "dtu-cli"})
VALID_RELEASE_GATES = frozenset({"recommended", "advisory"})
VALID_STATUSES = frozenset({"PASS", "FAIL", "DRIFT", "INTENTIONAL_IDIOM", "UNAVAILABLE"})
VALID_RELEASE_DECISIONS = frozenset({"allow", "unverified", "block"})
VALID_CELL_SOURCES = frozenset({"probe", "external"})

MAX_TIMEOUT_S = 300.0
DEFAULT_MAX_REPORT_AGE_HOURS = 24.0
_MAX_DETAIL_LEN = 240
_MAX_EVIDENCE_STR_LEN = 120
_MAX_SANITIZE_INPUT_LEN = 4096
_MAX_HTTP_BODY_BYTES = 65536
_MAX_URL_LEN = 512

ALLOWED_EVIDENCE_KEYS = frozenset(
    {
        "reported_os",
        "reported_arch",
        "host_version",
        "health_probe",
        "health_reachable",
        "health_status",
        "http_status",
        "service_status",
        "helper_version",
        "helper_running",
        "helper_reachable",
        "access_mode",
        "idiom",
        "runner",
        "backend",
        "version",
        "tool_version",
        "universes_count",
        "unreadable_count",
        "engine_installed",
        "engine_compatible",
        "accelerator_accessible",
        "clean_room_verified",
        "duration_ms",
        "exit_code",
        "artifact_count",
        "model_assessed",
        "viewport",
        "os",
        "arch",
        "reachable",
        "status",
    }
)

_SPEC_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
_SURFACE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,40}$")
_JOURNEY_ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{1,20}$")
_JOURNEY_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,60}$")
_SAFE_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_AMPLIFIER_CLI_VERSION_RE = re.compile(
    r"(?i)^\s*amplifier(?:[-_ ]?unified)?(?:,\s*version|\s+version|\s*[:=])?\s+v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)(?:\s|$)"
)
_BARE_SEMVER_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_SANDBOX_BACKEND_ENGINE_MAP = {
    "qemu-kvm": "qemu",
    "qemu": "qemu",
    "tart": "tart",
    "windows-sandbox": "windows-sandbox",
}

_OS_ALIASES = {
    "darwin": "macos",
    "macos": "macos",
    "osx": "macos",
    "win32": "windows",
    "windows": "windows",
    "linux": "linux",
    "web": "web",
}

_ARCH_ALIASES = {
    "amd64": "x86_64",
    "x86_64": "x86_64",
    "x64": "x86_64",
    "arm64": "arm64",
    "aarch64": "arm64",
    "noarch": "noarch",
}

_HEALTHY_SERVICE_STATUSES = frozenset({"running", "active"})

_REMOTE_UNREACHABLE_MARKERS = (
    "unreachable",
    "offline",
    "timed out",
    "timeout",
    "connection refused",
    "connection reset",
    "connection closed",
    "no route to host",
    "network is unreachable",
    "host is down",
    "name or service not known",
    "temporary failure in name resolution",
    "could not connect",
    "failed to connect",
    "cannot connect",
    "not reachable",
    "econnrefused",
    "ehostunreach",
    "etimedout",
)

# Linear-time redaction patterns (no nested quantifiers / catastrophic backtracking).
_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Authorization[\"']?\s*:\s*[\"']?(?:Bearer|Basic|Token)\s+)[^\s\"',;}{]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}"), r"\1[REDACTED]"),
    (
        re.compile(
            r"(?i)\b((?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
            r"auth[_-]?token|bearer[_-]?token|x-api-key|token|secret|password|passwd)"
            r"[\"']?\s*[:=]\s*[\"']?)[^\s\"',;}{]{4,}"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)([?&](?:token|key|api_key|apikey|secret|secret_key|sig|code|password|access_token)=)[^&#\s]+"),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1[REDACTED]@"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"), "[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9_-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"\b(?:gh[pousr]|github_pat|xox[baprs]|sk|pk|pat|ak)_[A-Za-z0-9_-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "[REDACTED]"),
    (re.compile(r"/home/[A-Za-z0-9._-]+"), "/home/[REDACTED]"),
    (re.compile(r"/Users/[A-Za-z0-9._-]+"), "/Users/[REDACTED]"),
    (re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+"), r"[DRIVE]:\\Users\\[REDACTED]"),
    (re.compile(r"[A-Za-z]:/Users/[A-Za-z0-9._-]+"), "[DRIVE]:/Users/[REDACTED]"),
    (
        re.compile(
            r"\b(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"
        ),
        "[REDACTED_IP]",
    ),
)

_IDIOM_OS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "macos": ("macos", "darwin", "osx"),
    "windows": ("windows", "win32"),
    "linux": ("linux", "ubuntu", "systemd", "webkitgtk"),
    "web": ("web client", "browser", "web notification", "https origin"),
    "headless": ("headless",),
    "mobile": ("mobile",),
}


@dataclass(frozen=True)
class ParitySurface:
    id: str
    name: str
    os: str
    arch: str
    tier: str
    sandbox_backend: str = "none"
    idioms: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParityJourney:
    id: str
    slug: str
    title: str
    probe_kind: str
    release_gate: str
    surfaces: tuple[str, ...]
    shared_invariants: tuple[str, ...]
    allowed_os_idioms: tuple[str, ...] = ()
    surface_probes: dict[str, str] = field(default_factory=dict)

    def probe_for_surface(self, surface_id: str) -> str:
        return self.surface_probes.get(surface_id, self.probe_kind)


@dataclass(frozen=True)
class ParitySpec:
    id: str
    version: str
    description: str
    spec_path: Path
    surfaces: dict[str, ParitySurface]
    journeys: tuple[ParityJourney, ...]

    def journey_by_id(self, journey_ref: str) -> ParityJourney | None:
        for journey in self.journeys:
            if journey.id == journey_ref or journey.slug == journey_ref:
                return journey
        return None


@dataclass(frozen=True)
class ParityCellResult:
    journey_id: str
    journey_slug: str
    release_gate: str
    surface_id: str
    surface_tier: str
    probe_kind: str
    status: str
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    source: str = "probe"

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid parity cell status {self.status!r}; expected one of {sorted(VALID_STATUSES)}")
        if self.surface_tier not in VALID_TIERS:
            raise ValueError(f"Invalid surface tier {self.surface_tier!r}")
        if self.release_gate not in VALID_RELEASE_GATES:
            raise ValueError(f"Invalid release gate {self.release_gate!r}")
        if self.source not in VALID_CELL_SOURCES:
            raise ValueError(f"Invalid parity cell source {self.source!r}; expected one of {sorted(VALID_CELL_SOURCES)}")


@dataclass(frozen=True)
class ParityReport:
    spec_id: str
    spec_version: str
    generated_at: str
    expected_version: str | None
    surfaces: tuple[str, ...]
    journeys: tuple[str, ...]
    filtered: bool
    results: tuple[ParityCellResult, ...]
    release_gate_decision: str
    coverage_complete: bool
    blocking_findings: tuple[dict[str, Any], ...]
    unverified_tier1_recommended: tuple[dict[str, Any], ...]
    advisory_findings: tuple[dict[str, Any], ...]
    intentional_idioms: tuple[dict[str, Any], ...]
    receipt_warnings: tuple[str, ...] = ()


CommandRunner = Callable[[list[str], float], tuple[int, str, str]]
HttpHealthFetcher = Callable[[str, float], tuple[int, str]]
ProbeAdapter = Callable[[ParityJourney, ParitySurface, str | None], ParityCellResult]


def _is_schema_one(raw: Any) -> bool:
    return isinstance(raw, int) and not isinstance(raw, bool) and raw == 1


def _non_empty_str(raw: Any, field_name: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return raw.strip()


def _str_tuple(raw: Any, field_name: str, *, required: bool = False) -> tuple[str, ...]:
    if raw is None:
        if required:
            raise ValueError(f"{field_name} must be a non-empty list of strings")
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ValueError(f"{field_name} must be a list of non-empty strings")
    items = tuple(x.strip() for x in raw)
    if required and not items:
        raise ValueError(f"{field_name} must not be empty")
    return items


def _normalize_os(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    val = raw.strip().lower()
    return _OS_ALIASES.get(val, val)


def _normalize_arch(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    val = raw.strip().lower()
    return _ARCH_ALIASES.get(val, val)


def _normalize_version(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    return raw.strip().lstrip("vV").strip()


def _validate_timeout(timeout_s: float) -> float:
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise ValueError(f"timeout_s must be a finite number in (0, {MAX_TIMEOUT_S:g}]")
    val = float(timeout_s)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_S:
        raise ValueError(f"timeout_s must be finite and in (0, {MAX_TIMEOUT_S:g}], got {timeout_s!r}")
    return val


def sanitize_text(text: Any, limit: int = _MAX_DETAIL_LEN) -> str:
    """Collapse whitespace, redact secret/path/IP shapes, and bound text length."""
    if text is None:
        return ""
    raw = text if isinstance(text, str) else str(text)
    if len(raw) > _MAX_SANITIZE_INPUT_LEN:
        raw = raw[:_MAX_SANITIZE_INPUT_LEN]
    cleaned = " ".join(raw.split())
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    if limit > 3 and len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned[:limit]


def _sanitize_evidence(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Restrict evidence to allowlisted keys with bounded, sanitized scalar values."""
    if not isinstance(raw, dict):
        return {}
    clean: dict[str, Any] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or key not in ALLOWED_EVIDENCE_KEYS:
            continue
        if val is None or isinstance(val, bool):
            clean[key] = val
        elif isinstance(val, int):
            clean[key] = val
        elif isinstance(val, float):
            if math.isfinite(val):
                clean[key] = val
        elif isinstance(val, str):
            clean[key] = sanitize_text(val, limit=_MAX_EVIDENCE_STR_LEN)
    return clean


def _extract_sanitized_error(stdout: str, stderr: str, *, default: str) -> str:
    """Extract a bounded, sanitized error message without echoing raw stderr blobs."""
    for stream in (stderr, stdout):
        if not stream or not stream.strip():
            continue
        stripped = stream.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                for key in ("error", "message", "detail"):
                    val = parsed.get(key)
                    if isinstance(val, str) and val.strip():
                        return sanitize_text(val, limit=160)
                    if isinstance(val, dict):
                        code = val.get("code")
                        msg = val.get("message") or val.get("detail") or val.get("error")
                        code_str = (
                            str(code).strip()
                            if isinstance(code, (str, int)) and not isinstance(code, bool) and str(code).strip()
                            else ""
                        )
                        if isinstance(msg, str) and msg.strip():
                            combined = f"{code_str}: {msg.strip()}" if code_str else msg.strip()
                            return sanitize_text(combined, limit=160)
                        if code_str:
                            return sanitize_text(code_str, limit=160)
        first_line = next((line.strip() for line in stripped.splitlines() if line.strip()), "")
        if first_line:
            return sanitize_text(first_line, limit=160)
    return default


def _is_remote_unreachable_error(stdout: str, stderr: str) -> bool:
    """Return True if Reach CLI output indicates an offline/unreachable remote host."""
    combined = f"{stderr or ''}\n{stdout or ''}".lower()
    for marker in _REMOTE_UNREACHABLE_MARKERS:
        if marker in combined:
            return True
    stripped = (stdout or "").strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            status = str(parsed.get("status") or "").strip().lower()
            if status in {"unreachable", "offline", "timeout"}:
                return True
    return False


def make_cell(
    journey: ParityJourney,
    surface: ParitySurface,
    status: str,
    detail: str = "",
    evidence: dict[str, Any] | None = None,
    *,
    source: str = "probe",
) -> ParityCellResult:
    """Construct a spec-authoritative, sanitized ParityCellResult."""
    return ParityCellResult(
        journey_id=journey.id,
        journey_slug=journey.slug,
        release_gate=journey.release_gate,
        surface_id=surface.id,
        surface_tier=surface.tier,
        probe_kind=journey.probe_for_surface(surface.id),
        status=status,
        detail=sanitize_text(detail, limit=_MAX_DETAIL_LEN),
        evidence=_sanitize_evidence(evidence),
        source=source,
    )


def _default_command_runner(argv: list[str], timeout_s: float) -> tuple[int, str, str]:
    proc = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout_s)
    return proc.returncode, proc.stdout, proc.stderr


def _parse_surfaces(raw_surfaces: Any, spec_path: Path) -> dict[str, ParitySurface]:
    if not isinstance(raw_surfaces, list) or not raw_surfaces:
        raise ValueError(f"Parity spec {spec_path} must declare at least one [[surfaces]] entry")
    surfaces: dict[str, ParitySurface] = {}
    for idx, entry in enumerate(raw_surfaces):
        if not isinstance(entry, dict):
            raise ValueError(f"surfaces[{idx}] must be a table")
        sid = _non_empty_str(entry.get("id"), f"surfaces[{idx}].id")
        if not _SURFACE_ID_RE.fullmatch(sid):
            raise ValueError(f"Invalid surface id {sid!r}; expected {_SURFACE_ID_RE.pattern}")
        if sid in surfaces:
            raise ValueError(f"Duplicate surface id {sid!r}")
        tier = _non_empty_str(entry.get("tier"), f"surfaces.{sid}.tier")
        if tier not in VALID_TIERS:
            raise ValueError(f"Surface {sid!r} has invalid tier {tier!r}; expected one of {sorted(VALID_TIERS)}")
        surfaces[sid] = ParitySurface(
            id=sid,
            name=_non_empty_str(entry.get("name"), f"surfaces.{sid}.name"),
            os=_normalize_os(_non_empty_str(entry.get("os"), f"surfaces.{sid}.os")),
            arch=_normalize_arch(_non_empty_str(entry.get("arch"), f"surfaces.{sid}.arch")),
            tier=tier,
            sandbox_backend=str(entry.get("sandbox_backend") or "none").strip() or "none",
            idioms=_str_tuple(entry.get("idioms"), f"surfaces.{sid}.idioms"),
        )
    return surfaces


def _parse_journeys(raw_journeys: Any, surfaces: dict[str, ParitySurface], spec_path: Path) -> tuple[ParityJourney, ...]:
    if not isinstance(raw_journeys, list) or not raw_journeys:
        raise ValueError(f"Parity spec {spec_path} must declare at least one [[journeys]] entry")
    journeys: list[ParityJourney] = []
    seen_ids: set[str] = set()
    seen_slugs: set[str] = set()
    for idx, entry in enumerate(raw_journeys):
        if not isinstance(entry, dict):
            raise ValueError(f"journeys[{idx}] must be a table")
        jid = _non_empty_str(entry.get("id"), f"journeys[{idx}].id")
        if not _JOURNEY_ID_RE.fullmatch(jid):
            raise ValueError(f"Invalid journey id {jid!r}; expected {_JOURNEY_ID_RE.pattern}")
        if jid in seen_ids:
            raise ValueError(f"Duplicate journey id {jid!r}")
        seen_ids.add(jid)

        slug = _non_empty_str(entry.get("slug"), f"journeys.{jid}.slug")
        if not _JOURNEY_SLUG_RE.fullmatch(slug):
            raise ValueError(f"Invalid journey slug {slug!r}; expected {_JOURNEY_SLUG_RE.pattern}")
        if slug in seen_slugs:
            raise ValueError(f"Duplicate journey slug {slug!r}")
        seen_slugs.add(slug)

        probe_kind = _non_empty_str(entry.get("probe_kind"), f"journeys.{jid}.probe_kind")
        if probe_kind not in VALID_PROBE_KINDS:
            raise ValueError(
                f"Journey {jid!r} has invalid probe_kind {probe_kind!r}; expected one of {sorted(VALID_PROBE_KINDS)}"
            )
        release_gate = _non_empty_str(entry.get("release_gate"), f"journeys.{jid}.release_gate")
        if release_gate not in VALID_RELEASE_GATES:
            raise ValueError(
                f"Journey {jid!r} has invalid release_gate {release_gate!r}; expected one of {sorted(VALID_RELEASE_GATES)}"
            )

        j_surfaces = _str_tuple(entry.get("surfaces"), f"journeys.{jid}.surfaces", required=True)
        if len(set(j_surfaces)) != len(j_surfaces):
            raise ValueError(f"Journey {jid!r} lists duplicate surface IDs")
        for sid in j_surfaces:
            if sid not in surfaces:
                raise ValueError(f"Journey {jid!r} references unknown surface {sid!r}")

        surface_probes_raw = entry.get("surface_probes") or {}
        if not isinstance(surface_probes_raw, dict):
            raise ValueError(f"journeys.{jid}.surface_probes must be a table")
        surface_probes: dict[str, str] = {}
        for psid, pkind in surface_probes_raw.items():
            if psid not in j_surfaces:
                raise ValueError(f"Journey {jid!r} surface_probes references surface {psid!r} not in journey surfaces")
            pkind_s = _non_empty_str(pkind, f"journeys.{jid}.surface_probes.{psid}")
            if pkind_s not in VALID_PROBE_KINDS:
                raise ValueError(f"Journey {jid!r} surface_probes.{psid} has invalid probe_kind {pkind_s!r}")
            surface_probes[psid] = pkind_s

        journeys.append(
            ParityJourney(
                id=jid,
                slug=slug,
                title=_non_empty_str(entry.get("title"), f"journeys.{jid}.title"),
                probe_kind=probe_kind,
                release_gate=release_gate,
                surfaces=j_surfaces,
                shared_invariants=_str_tuple(entry.get("shared_invariants"), f"journeys.{jid}.shared_invariants", required=True),
                allowed_os_idioms=_str_tuple(entry.get("allowed_os_idioms"), f"journeys.{jid}.allowed_os_idioms"),
                surface_probes=surface_probes,
            )
        )
    return tuple(journeys)


def load_parity_spec(spec_path: Path) -> ParitySpec:
    """Load and validate a declarative cross-environment parity TOML specification."""
    resolved = spec_path.resolve()
    if not resolved.is_file():
        raise ValueError(f"Parity spec not found: {resolved}")
    raw = tomllib.loads(resolved.read_text(encoding="utf-8"))
    if not _is_schema_one(raw.get("schema")):
        raise ValueError(f"Unsupported parity spec schema in {resolved}; expected schema = 1")
    spec_id = _non_empty_str(raw.get("id"), "id")
    if not _SPEC_ID_RE.fullmatch(spec_id):
        raise ValueError(f"Invalid parity spec id {spec_id!r}; expected {_SPEC_ID_RE.pattern}")
    surfaces = _parse_surfaces(raw.get("surfaces"), resolved)
    journeys = _parse_journeys(raw.get("journeys"), surfaces, resolved)
    return ParitySpec(
        id=spec_id,
        version=_non_empty_str(raw.get("version") or "0.1.0", "version"),
        description=str(raw.get("description") or "").strip(),
        spec_path=resolved,
        surfaces=surfaces,
        journeys=journeys,
    )


def validate_parity_spec(spec_path: Path) -> list[str]:
    """Validate a parity spec TOML file and return a list of errors (empty if valid)."""
    try:
        load_parity_spec(spec_path)
    except Exception as exc:
        return [str(exc)]
    return []


def parity_spec_summary_dict(spec: ParitySpec) -> dict[str, Any]:
    """Return a JSON-serializable summary of a loaded ParitySpec."""
    return {
        "id": spec.id,
        "version": spec.version,
        "description": spec.description,
        "spec_path": str(spec.spec_path),
        "surfaces": [
            {
                "id": s.id,
                "name": s.name,
                "os": s.os,
                "arch": s.arch,
                "tier": s.tier,
                "sandbox_backend": s.sandbox_backend,
                "idioms": list(s.idioms),
            }
            for s in spec.surfaces.values()
        ],
        "journeys": [
            {
                "id": j.id,
                "slug": j.slug,
                "title": j.title,
                "probe_kind": j.probe_kind,
                "release_gate": j.release_gate,
                "surfaces": list(j.surfaces),
                "surface_probes": dict(j.surface_probes),
                "shared_invariants": list(j.shared_invariants),
                "allowed_os_idioms": list(j.allowed_os_idioms),
            }
            for j in spec.journeys
        ],
    }


def parse_target_map(entries: tuple[str, ...] | list[str]) -> dict[str, str]:
    """Parse repeatable `SURFACE=TARGET` mappings into a dictionary."""
    mapping: dict[str, str] = {}
    for raw in entries:
        if "=" not in raw:
            raise ValueError(f"Invalid target mapping {raw!r}; expected SURFACE=TARGET")
        surface_id, target = raw.split("=", 1)
        surface_id, target = surface_id.strip(), target.strip()
        if not surface_id or not target:
            raise ValueError(f"Invalid target mapping {raw!r}; both SURFACE and TARGET must be non-empty")
        mapping[surface_id] = target
    return mapping


def load_external_results(results_path: Path, spec: ParitySpec) -> list[ParityCellResult]:
    """Load structured cell verdicts from a JSON file and normalize them against `spec`."""
    resolved = results_path.resolve()
    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Could not read results file {resolved}: {exc}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in results file {resolved}: {exc.msg}") from exc

    return _parse_external_payload(payload, resolved, spec)


def _parse_external_payload(
    payload: Any, resolved: Path | str, spec: ParitySpec, *, inject_version: bool = True
) -> list[ParityCellResult]:
    """Validate a decoded results document and normalize its cells against `spec`."""
    file_expected_version: str | None = None
    if isinstance(payload, dict):
        raw_items = payload.get("results")
        if not isinstance(raw_items, list):
            raise ValueError(f"Results file {resolved} JSON object must contain a 'results' list")
        top_ver = payload.get("expected_version")
        if top_ver is not None:
            if not isinstance(top_ver, str):
                raise ValueError(f"Results file {resolved}: expected_version must be a string")
            if top_ver.strip():
                file_expected_version = top_ver.strip()
    elif isinstance(payload, list):
        raw_items = payload
    else:
        raise ValueError(f"Results file {resolved} must contain a JSON array or an object with a 'results' list")

    loaded: list[ParityCellResult] = []
    seen_keys: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise ValueError(f"Results file {resolved}: results[{idx}] must be an object")
        journey_ref = item.get("journey_id") or item.get("journey_slug")
        if not isinstance(journey_ref, str) or not journey_ref.strip():
            raise ValueError(f"Results file {resolved}: results[{idx}] missing non-empty journey_id")
        journey = spec.journey_by_id(journey_ref.strip())
        if journey is None:
            raise ValueError(f"Results file {resolved}: results[{idx}] references unknown journey {journey_ref!r}")

        surface_id = item.get("surface_id")
        if not isinstance(surface_id, str) or not surface_id.strip():
            raise ValueError(f"Results file {resolved}: results[{idx}] missing non-empty surface_id")
        surface_id = surface_id.strip()
        if surface_id not in spec.surfaces:
            raise ValueError(f"Results file {resolved}: results[{idx}] references unknown surface {surface_id!r}")
        if surface_id not in journey.surfaces:
            raise ValueError(
                f"Results file {resolved}: results[{idx}] surface {surface_id!r} is not declared for journey {journey.id!r}"
            )

        key = (journey.id, surface_id)
        if key in seen_keys:
            raise ValueError(f"Results file {resolved}: duplicate verdict for cell ({journey.id}, {surface_id})")
        seen_keys.add(key)

        status = item.get("status")
        if not isinstance(status, str) or status.strip() not in VALID_STATUSES:
            raise ValueError(
                f"Results file {resolved}: results[{idx}] has invalid status {status!r}; "
                f"expected one of {sorted(VALID_STATUSES)}"
            )
        detail = item.get("detail")
        if detail is not None and not isinstance(detail, str):
            raise ValueError(f"Results file {resolved}: results[{idx}].detail must be a string")
        evidence = item.get("evidence")
        if evidence is not None and not isinstance(evidence, dict):
            raise ValueError(f"Results file {resolved}: results[{idx}].evidence must be an object")

        ev_dict = dict(evidence) if evidence is not None else {}
        has_cell_version = (
            isinstance(ev_dict.get("version"), str) and bool(ev_dict["version"].strip())
        ) or (
            isinstance(ev_dict.get("host_version"), str) and bool(ev_dict["host_version"].strip())
        )
        if inject_version and file_expected_version and not has_cell_version:
            ev_dict["version"] = file_expected_version

        loaded.append(
            make_cell(
                journey,
                spec.surfaces[surface_id],
                status.strip(),
                detail or "",
                ev_dict,
                source="external",
            )
        )
    return loaded


def _validate_reach_target(target: str) -> str:
    cleaned = target.strip()
    if not cleaned or cleaned.startswith("-") or not _SAFE_DEVICE_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid Reach target {target!r}")
    return cleaned


def run_reach_diagnostics_probe(
    journey: ParityJourney,
    surface: ParitySurface,
    target: str | None,
    *,
    reach_bin: str = "amplifier-reach",
    expected_version: str | None = None,
    timeout_s: float = 30.0,
    runner: CommandRunner | None = None,
) -> ParityCellResult:
    """Execute `amplifier-reach (--local | --device <target>) diagnostics --json` safely via argv."""
    valid_timeout = _validate_timeout(timeout_s)
    if not target:
        return make_cell(journey, surface, "UNAVAILABLE", f"No target mapped for surface {surface.id!r}")
    try:
        clean_target = _validate_reach_target(target)
    except ValueError as exc:
        return make_cell(journey, surface, "FAIL", str(exc))

    resolved_bin = reach_bin
    if runner is None:
        found = shutil.which(reach_bin)
        if not found:
            return make_cell(journey, surface, "UNAVAILABLE", f"Reach binary {reach_bin!r} is not installed or not in PATH")
        resolved_bin = found

    is_remote = clean_target.lower() != "local"
    argv = [resolved_bin]
    if is_remote:
        argv.extend(["--device", clean_target])
    else:
        argv.append("--local")
    argv.extend(["diagnostics", "--json"])

    exec_fn = runner or _default_command_runner
    try:
        rc, stdout, stderr = exec_fn(argv, valid_timeout)
    except FileNotFoundError:
        return make_cell(journey, surface, "UNAVAILABLE", f"Reach binary {reach_bin!r} could not be executed")
    except subprocess.TimeoutExpired:
        if is_remote:
            return make_cell(journey, surface, "UNAVAILABLE", f"Remote Reach target timed out after {valid_timeout:g}s")
        return make_cell(journey, surface, "FAIL", f"Local Reach diagnostics timed out after {valid_timeout:g}s")
    except (PermissionError, OSError, UnicodeDecodeError) as exc:
        return make_cell(
            journey,
            surface,
            "FAIL",
            f"Reach probe execution error ({type(exc).__name__}): {sanitize_text(str(exc), limit=160)}",
        )

    if rc != 0:
        err_msg = _extract_sanitized_error(stdout, stderr, default=f"exit code {rc}")
        if is_remote and _is_remote_unreachable_error(stdout, stderr):
            return make_cell(journey, surface, "UNAVAILABLE", f"Remote Reach target unreachable (rc={rc}): {err_msg}")
        return make_cell(journey, surface, "FAIL", f"Reach diagnostics failed (rc={rc}): {err_msg}")

    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return make_cell(journey, surface, "FAIL", f"Reach diagnostics returned invalid JSON: {sanitize_text(exc.msg, limit=120)}")
    if not isinstance(payload, dict):
        return make_cell(journey, surface, "FAIL", "Reach diagnostics JSON root must be an object")

    return _evaluate_reach_payload(journey, surface, payload, expected_version=expected_version)


def _opt_str(raw: Any, *, limit: int = _MAX_EVIDENCE_STR_LEN) -> str | None:
    if not isinstance(raw, str):
        return None
    val = sanitize_text(raw, limit=limit)
    return val or None


def _opt_bool(raw: Any) -> bool | None:
    return raw if isinstance(raw, bool) else None


def _opt_int(raw: Any) -> int | None:
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else None


def _evaluate_reach_payload(
    journey: ParityJourney,
    surface: ParitySurface,
    payload: dict[str, Any],
    *,
    expected_version: str | None = None,
) -> ParityCellResult:
    plat = payload.get("platform") if isinstance(payload.get("platform"), dict) else {}
    health = payload.get("health") if isinstance(payload.get("health"), dict) else {}
    service = payload.get("service") if isinstance(payload.get("service"), dict) else {}
    reach = payload.get("reach") if isinstance(payload.get("reach"), dict) else {}

    reported_os = _normalize_os(plat.get("os") or plat.get("system"))
    reported_arch = _normalize_arch(plat.get("arch"))
    host_version = _opt_str(health.get("version"))
    health_status = (_opt_str(health.get("status")) or "").lower()
    http_status = _opt_int(health.get("http_status"))
    reachable = health.get("reachable") is True
    health_error = _opt_str(health.get("error"), limit=160)
    service_status = (_opt_str(service.get("status")) or "").lower() or None
    service_error = _opt_str(service.get("error"), limit=160)
    helper_running = _opt_bool(reach.get("helper_running"))
    helper_reachable = _opt_bool(reach.get("helper_reachable"))
    helper_version = _opt_str(reach.get("helper_version") or reach.get("version"))
    access_mode = _opt_str(reach.get("access_mode"))
    reach_error = _opt_str(reach.get("error"), limit=160)

    evidence: dict[str, Any] = _sanitize_evidence(
        {
            "reported_os": reported_os or None,
            "reported_arch": reported_arch or None,
            "host_version": host_version,
            "health_reachable": reachable,
            "health_status": health_status or None,
            "http_status": http_status,
            "service_status": service_status,
            "helper_version": helper_version,
            "helper_running": helper_running,
            "helper_reachable": helper_reachable,
            "access_mode": access_mode,
        }
    )

    # Enforce strict platform identity (OS and architecture must be present and match the declared surface).
    if surface.os in {"macos", "windows", "linux"}:
        if not reported_os:
            return make_cell(journey, surface, "FAIL", f"Reach diagnostics omitted platform.os (expected {surface.os!r})", evidence)
        if reported_os != surface.os:
            return make_cell(journey, surface, "DRIFT", f"Target reported os={reported_os!r}, expected {surface.os!r}", evidence)

    expected_arch = _normalize_arch(surface.arch)
    if expected_arch and expected_arch != "noarch":
        if not reported_arch:
            return make_cell(
                journey, surface, "FAIL", f"Reach diagnostics omitted platform.arch (expected {expected_arch!r})", evidence
            )
        if reported_arch != expected_arch:
            return make_cell(
                journey, surface, "DRIFT", f"Target reported arch={reported_arch!r}, expected {expected_arch!r}", evidence
            )

    if journey.slug == "reach-device-control":
        if helper_running is not True or helper_reachable is not True or reach_error:
            reason = reach_error or f"helper_running={helper_running}, helper_reachable={helper_reachable}"
            return make_cell(journey, surface, "FAIL", f"Reach helper unhealthy: {reason}", evidence)
    else:
        if not reachable or health_status != "ok" or http_status != 200 or health_error:
            reason = health_error or f"reachable={reachable}, status={health_status or 'missing'}, http_status={http_status}"
            return make_cell(journey, surface, "FAIL", f"Host health check failed: {reason}", evidence)

        if service_error or service_status not in _HEALTHY_SERVICE_STATUSES:
            reason = service_error or f"status={service_status or 'missing'}"
            return make_cell(journey, surface, "FAIL", f"Host service unhealthy: {reason}", evidence)

        if helper_running is False or helper_reachable is False or reach_error:
            reason = reach_error or f"running={helper_running}, reachable={helper_reachable}"
            return make_cell(journey, surface, "FAIL", f"Reach helper degraded ({reason})", evidence)

    # Validate expected_version across ALL Reach-probed journeys (including J4).
    expected_norm = _normalize_version(expected_version)
    if expected_norm:
        observed_norm = _normalize_version(host_version)
        if observed_norm != expected_norm:
            return make_cell(
                journey,
                surface,
                "DRIFT",
                f"Observed host version {host_version or 'missing'} != expected {expected_version}",
                evidence,
            )

    if journey.slug == "reach-device-control":
        return make_cell(
            journey,
            surface,
            "PASS",
            f"Reach helper {helper_version or 'ok'} reachable ({access_mode or 'ready'})",
            evidence,
        )
    return make_cell(
        journey,
        surface,
        "PASS",
        f"Host healthy ({host_version or 'ok'}, HTTP {http_status}, service={service_status or 'ok'})",
        evidence,
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, f"HTTP redirects disabled ({msg})", headers, fp)


def _validate_http_url(target: str, *, allow_only_loopback: bool = False) -> str:
    """Validate an HTTP(S) base or health URL with loopback/HTTPS destination policy."""
    cleaned = target.strip()
    if not cleaned or len(cleaned) > _MAX_URL_LEN or cleaned.startswith("-"):
        raise ValueError(f"Invalid HTTP(S) target URL {sanitize_text(target, limit=80)!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Invalid HTTP(S) target URL: contains whitespace or control characters")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme {parsed.scheme!r}; expected http or https")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Invalid HTTP(S) target URL: missing hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Invalid HTTP(S) target URL: embedded credentials are not allowed")
    if parsed.query or parsed.fragment:
        raise ValueError("Invalid HTTP(S) target URL: query parameters and fragments are not allowed")
    _ = parsed.port  # Validates port range (1..65535) if present.
    if allow_only_loopback and host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Only loopback HTTP(S) hosts (127.0.0.1, localhost, ::1) are allowed here, got {sanitize_text(host, limit=80)!r}"
        )
    if scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise ValueError(
            "Plaintext http:// health probes are only permitted for loopback hosts (127.0.0.1, localhost, ::1); use https://"
        )
    return cleaned


def _health_endpoint_for_url(base_url: str) -> str:
    parsed = urlsplit(base_url)
    if parsed.path.rstrip("/").endswith("/api/health"):
        return base_url
    return f"{base_url.rstrip('/')}/api/health"


def _default_http_health_fetcher(url: str, timeout_s: float) -> tuple[int, str]:
    """Fetch a bounded JSON health response without proxies or redirects."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status_code = int(getattr(resp, "status", 200))
            body = resp.read(_MAX_HTTP_BODY_BYTES).decode("utf-8", errors="replace")
            return status_code, body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(4096).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        finally:
            try:
                exc.close()
            except Exception:
                pass
        return int(exc.code), body


def _probe_http_health(
    base_url: str,
    timeout_s: float,
    *,
    http_fetcher: HttpHealthFetcher | None = None,
    label: str = "Web",
) -> tuple[str | None, str | None, dict[str, Any]]:
    """Fetch and validate an `/api/health` endpoint with consistent positive health checks.

    Returns `(error_status, error_detail, health_evidence)`. `error_status` is None on HTTP 200 healthy JSON.
    """
    health_url = _health_endpoint_for_url(base_url)
    fetch_fn = http_fetcher or _default_http_health_fetcher
    base_ev: dict[str, Any] = {"health_probe": "http-health"}
    try:
        http_status, body = fetch_fn(health_url, timeout_s)
    except (TimeoutError, subprocess.TimeoutExpired):
        return (
            "FAIL",
            f"{label} health probe timed out after {timeout_s:g}s",
            {**base_ev, "health_reachable": False},
        )
    except (urllib.error.URLError, http.client.HTTPException, OSError, UnicodeDecodeError, RecursionError) as exc:
        reason = getattr(exc, "reason", exc)
        return (
            "FAIL",
            f"{label} health probe failed: {sanitize_text(str(reason), limit=160)}",
            {**base_ev, "health_reachable": False},
        )

    if http_status != 200:
        return (
            "FAIL",
            f"{label} health endpoint returned HTTP {http_status}",
            {**base_ev, "health_reachable": False, "http_status": http_status},
        )
    try:
        health_doc = json.loads(body)
    except (json.JSONDecodeError, RecursionError) as exc:
        err_msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return (
            "FAIL",
            f"{label} health endpoint returned invalid JSON: {sanitize_text(err_msg, limit=120)}",
            {**base_ev, "health_reachable": False, "http_status": http_status},
        )
    if not isinstance(health_doc, dict):
        return (
            "FAIL",
            f"{label} health JSON root must be an object",
            {**base_ev, "health_reachable": False, "http_status": http_status},
        )

    has_ok = "ok" in health_doc
    ok_raw = health_doc.get("ok")
    has_status = "status" in health_doc
    status_raw = health_doc.get("status")
    status_norm = status_raw.strip().lower() if isinstance(status_raw, str) else None
    health_error = _opt_str(health_doc.get("error"), limit=160)
    host_version = _opt_str(health_doc.get("version"))

    reported_status = status_norm if status_norm else ("ok" if ok_raw is True else None)
    evidence: dict[str, Any] = {
        **base_ev,
        "health_reachable": True,
        "health_status": reported_status,
        "http_status": http_status,
        "host_version": host_version,
        "version": host_version,
    }

    # Require consistent positive indicators: reject contradictory combinations like {"ok": true, "status": "error"}.
    if health_error:
        return "FAIL", f"{label} health payload reported error: {health_error}", evidence
    if has_ok and ok_raw is not True:
        return "FAIL", f"{label} health payload reported ok={ok_raw!r}", evidence
    if has_status and status_norm != "ok":
        return (
            "FAIL",
            f"{label} health payload reported inconsistent/unhealthy status={sanitize_text(status_raw, limit=40)!r}",
            evidence,
        )
    if not (ok_raw is True or status_norm == "ok"):
        return "FAIL", f"{label} health payload missing positive ok/status indicator", evidence

    return None, None, evidence


def _run_probe_cmd(
    argv: list[str],
    timeout_s: float,
    runner: CommandRunner | None,
    *,
    label: str,
) -> tuple[str | None, str | None, tuple[int, str, str] | None]:
    """Run an argv-only command and return (error_status, error_detail, (rc, stdout, stderr))."""
    exec_fn = runner or _default_command_runner
    try:
        result = exec_fn(argv, timeout_s)
    except FileNotFoundError:
        return "UNAVAILABLE", f"{label} binary {argv[0]!r} could not be executed", None
    except subprocess.TimeoutExpired:
        return "FAIL", f"{label} command timed out after {timeout_s:g}s", None
    except (PermissionError, OSError, UnicodeDecodeError) as exc:
        return (
            "FAIL",
            f"{label} execution error ({type(exc).__name__}): {sanitize_text(str(exc), limit=160)}",
            None,
        )
    return None, None, result


def _resolve_probe_binary(bin_name: str, runner: CommandRunner | None) -> str | None:
    if runner is not None:
        return bin_name
    return shutil.which(bin_name)


def _extract_cli_version(stdout: str) -> str | None:
    """Extract Amplifier's own semver token from `amplifier-unified --version` output."""
    text = stdout or ""
    for line in text.splitlines():
        match = _AMPLIFIER_CLI_VERSION_RE.search(line)
        if match:
            return match.group(1)
    stripped = text.strip()
    if stripped and "\n" not in stripped:
        bare = _BARE_SEMVER_RE.fullmatch(stripped)
        if bare:
            return bare.group(1)
    return None


def _probe_dtu_environment(
    dtu_bin: str,
    timeout_s: float,
    runner: CommandRunner | None,
) -> tuple[str | None, int | None, int]:
    """Inspect optional local `digital-twin-universe list` state.

    Returns `(tooling_fault_detail, universes_count_or_none, unreadable_count)`.
    Missing DTU binary is not an error (returns `(None, None, 0)` so callers scope honestly as CLI-only).
    """
    if not dtu_bin:
        return None, None, 0
    resolved_dtu = _resolve_probe_binary(dtu_bin, runner)
    if not resolved_dtu:
        return None, None, 0
    err_status, err_detail, dtu_out = _run_probe_cmd([resolved_dtu, "list"], timeout_s, runner, label="DTU")
    if err_status == "UNAVAILABLE":
        return None, None, 0
    if err_status or dtu_out is None:
        return err_detail or "DTU list failed", None, 0
    dtu_rc, dtu_stdout, dtu_stderr = dtu_out
    if dtu_rc != 0:
        msg = _extract_sanitized_error(dtu_stdout, dtu_stderr, default=f"exit code {dtu_rc}")
        return f"DTU list failed (rc={dtu_rc}): {msg}", None, 0
    try:
        dtu_payload = json.loads(dtu_stdout)
    except (json.JSONDecodeError, RecursionError) as exc:
        err_msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return f"DTU list returned invalid JSON: {sanitize_text(err_msg, limit=120)}", None, 0
    if not isinstance(dtu_payload, dict) or not isinstance(dtu_payload.get("universes"), list):
        return "DTU list JSON missing required 'universes' array", None, 0
    unreadable = dtu_payload.get("unreadable") if isinstance(dtu_payload.get("unreadable"), list) else []
    if unreadable:
        return (
            f"DTU environment reported {len(unreadable)} unreadable universe(s)",
            len(dtu_payload["universes"]),
            len(unreadable),
        )
    return None, len(dtu_payload["universes"]), 0


def _probe_local_reach_host_health(
    reach_bin: str,
    timeout_s: float,
    runner: CommandRunner | None,
) -> tuple[str | None, str | None, dict[str, Any]]:
    """Verify running local host health via `amplifier-reach --local diagnostics --json`."""
    base_ev: dict[str, Any] = {"health_probe": "reach-local"}
    resolved_reach = _resolve_probe_binary(reach_bin, runner)
    if not resolved_reach:
        return (
            "UNAVAILABLE",
            f"Local host health could not be verified ({reach_bin!r} is not installed or not in PATH)",
            {**base_ev, "health_reachable": False},
        )
    err_status, err_detail, cmd_out = _run_probe_cmd(
        [resolved_reach, "--local", "diagnostics", "--json"],
        timeout_s,
        runner,
        label="Reach",
    )
    if err_status or cmd_out is None:
        return (
            "UNAVAILABLE",
            f"Local host health could not be verified via {reach_bin}: {err_detail or 'probe failed'}",
            {**base_ev, "health_reachable": False},
        )
    rc, stdout, stderr = cmd_out
    if rc != 0:
        msg = _extract_sanitized_error(stdout, stderr, default=f"exit code {rc}")
        return (
            "UNAVAILABLE",
            f"Local host health could not be verified via {reach_bin} (rc={rc}): {msg}",
            {**base_ev, "health_reachable": False},
        )
    try:
        payload = json.loads(stdout)
    except (json.JSONDecodeError, RecursionError) as exc:
        err_msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return (
            "UNAVAILABLE",
            f"Local host health diagnostics returned invalid JSON: {sanitize_text(err_msg, limit=120)}",
            {**base_ev, "health_reachable": False},
        )
    if not isinstance(payload, dict):
        return "UNAVAILABLE", "Local host health diagnostics JSON root must be an object", {**base_ev, "health_reachable": False}

    health = payload.get("health") if isinstance(payload.get("health"), dict) else {}
    service = payload.get("service") if isinstance(payload.get("service"), dict) else {}
    reachable = health.get("reachable") is True
    health_status = (_opt_str(health.get("status")) or "").lower()
    http_status = _opt_int(health.get("http_status"))
    host_version = _opt_str(health.get("version"))
    health_error = _opt_str(health.get("error"), limit=160)
    service_status = (_opt_str(service.get("status")) or "").lower() or None
    service_error = _opt_str(service.get("error"), limit=160)

    ev = {
        **base_ev,
        "health_reachable": reachable,
        "health_status": health_status or None,
        "http_status": http_status,
        "service_status": service_status,
        "host_version": host_version,
    }
    if not reachable or health_status != "ok" or http_status != 200 or health_error:
        reason = health_error or f"reachable={reachable}, status={health_status or 'missing'}, http_status={http_status}"
        return "FAIL", f"Local host health check failed: {reason}", ev
    if service_error or service_status not in _HEALTHY_SERVICE_STATUSES:
        reason = service_error or f"status={service_status or 'missing'}"
        return "FAIL", f"Local host service unhealthy: {reason}", ev
    return None, None, ev


def run_dtu_cli_probe(
    journey: ParityJourney,
    surface: ParitySurface,
    target: str | None,
    *,
    unified_bin: str = "amplifier-unified",
    dtu_bin: str = "digital-twin-universe",
    reach_bin: str = "amplifier-reach",
    expected_version: str | None = None,
    timeout_s: float = 30.0,
    runner: CommandRunner | None = None,
    http_fetcher: HttpHealthFetcher | None = None,
) -> ParityCellResult:
    """Verify headless CLI version and (for J2) running host health without fabricating J1 clean-room PASS."""
    valid_timeout = _validate_timeout(timeout_s)
    if not target or not target.strip():
        return make_cell(journey, surface, "UNAVAILABLE", f"No target mapped for surface {surface.id!r}", {"runner": "dtu-cli"})
    if target.strip().startswith("-"):
        return make_cell(journey, surface, "FAIL", f"Invalid dtu-cli target {sanitize_text(target, limit=80)!r}", {"runner": "dtu-cli"})

    loopback_url: str | None = None
    if "://" in target:
        try:
            loopback_url = _validate_http_url(target, allow_only_loopback=True)
        except ValueError as exc:
            return make_cell(journey, surface, "FAIL", str(exc), {"runner": "dtu-cli"})
    else:
        try:
            clean_target = _validate_reach_target(target)
        except ValueError as exc:
            return make_cell(journey, surface, "FAIL", str(exc), {"runner": "dtu-cli"})
        if clean_target.lower() != "local":
            return make_cell(
                journey,
                surface,
                "UNAVAILABLE",
                f"Remote dtu-cli target cannot be probed locally for {surface.id!r}; supply --results-file",
                {"runner": "dtu-cli"},
            )

    resolved_unified = _resolve_probe_binary(unified_bin, runner)
    if not resolved_unified:
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"CLI binary {unified_bin!r} is not installed or not in PATH",
            {"runner": "dtu-cli"},
        )

    err_status, err_detail, ver_out = _run_probe_cmd([resolved_unified, "--version"], valid_timeout, runner, label="CLI")
    if err_status or ver_out is None:
        return make_cell(journey, surface, err_status or "FAIL", err_detail or "CLI probe failed", {"runner": "dtu-cli"})
    rc, stdout, stderr = ver_out
    if rc != 0:
        msg = _extract_sanitized_error(stdout, stderr, default=f"exit code {rc}")
        return make_cell(journey, surface, "FAIL", f"CLI --version failed (rc={rc}): {msg}", {"runner": "dtu-cli", "exit_code": rc})
    cli_version = _extract_cli_version(stdout)
    if not cli_version:
        return make_cell(
            journey,
            surface,
            "FAIL",
            "CLI --version output did not contain a parseable Amplifier version",
            {"runner": "dtu-cli"},
        )

    evidence: dict[str, Any] = {
        "runner": "dtu-cli",
        "version": cli_version,
        "host_version": cli_version,
    }
    expected_norm = _normalize_version(expected_version)
    if expected_norm and _normalize_version(cli_version) != expected_norm:
        return make_cell(
            journey,
            surface,
            "DRIFT",
            f"Observed CLI version {cli_version} != expected {expected_version}",
            evidence,
        )

    dtu_fault, universes_count, unreadable_count = _probe_dtu_environment(dtu_bin, valid_timeout, runner)
    if universes_count is not None:
        evidence["universes_count"] = universes_count
        evidence["unreadable_count"] = unreadable_count

    # J1 (install-upgrade-lifecycle) and non-J2 journeys ALWAYS require an explicit clean-room --results-file receipt.
    if journey.slug != "auth-health-storage":
        evidence["clean_room_verified"] = False
        scope_note = (
            f"{universes_count} DTU universe(s)"
            if universes_count is not None and universes_count > 0
            else "CLI-only, 0 DTU universes"
        )
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"CLI {cli_version} checked ({scope_note}), but clean-room {journey.slug} requires a verified --results-file receipt",
            evidence,
        )

    # J2 (auth-health-storage) requires BOTH strict CLI version match AND actual running host health verification.
    if loopback_url is not None:
        h_status, h_detail, h_ev = _probe_http_health(loopback_url, valid_timeout, http_fetcher=http_fetcher, label="Loopback host")
    else:
        h_status, h_detail, h_ev = _probe_local_reach_host_health(reach_bin, valid_timeout, runner)

    merged_ev = {**evidence, **h_ev}
    merged_ev["version"] = cli_version
    if h_ev.get("host_version"):
        merged_ev["host_version"] = h_ev["host_version"]

    if h_status:
        return make_cell(journey, surface, h_status, h_detail or "Local host health check failed", merged_ev)

    observed_host_ver = h_ev.get("host_version")
    if expected_norm and observed_host_ver and _normalize_version(observed_host_ver) != expected_norm:
        return make_cell(
            journey,
            surface,
            "DRIFT",
            f"Observed running host version {observed_host_ver} != expected {expected_version}",
            merged_ev,
        )
    if expected_norm and not observed_host_ver:
        return make_cell(
            journey,
            surface,
            "DRIFT",
            f"Running host health response omitted version (expected {expected_version})",
            merged_ev,
        )
    if observed_host_ver and _normalize_version(observed_host_ver) != _normalize_version(cli_version):
        return make_cell(
            journey,
            surface,
            "DRIFT",
            f"Running host version {observed_host_ver} != CLI version {cli_version}",
            merged_ev,
        )

    if dtu_fault:
        merged_ev["status"] = "degraded"
        return make_cell(journey, surface, "UNAVAILABLE", dtu_fault, merged_ev)

    merged_ev["status"] = "ok"
    http_status = h_ev.get("http_status")
    if universes_count is not None and universes_count > 0:
        detail = f"CLI {cli_version} + local host healthy (HTTP {http_status}, {universes_count} DTU universe(s))"
    else:
        detail = f"CLI-only {cli_version} + local host healthy (HTTP {http_status}; 0 DTU universes)"
    return make_cell(journey, surface, "PASS", detail, merged_ev)


def _probe_reality_check_manifest(
    rc_bin: str,
    timeout_s: float,
    runner: CommandRunner | None,
) -> tuple[str | None, str | None, str | None]:
    """Return (error_status, error_detail, tool_version) from `reality-check manifest`.

    Missing or broken local `reality-check` tooling is classified as UNAVAILABLE (not product FAIL).
    """
    resolved = _resolve_probe_binary(rc_bin, runner)
    if not resolved:
        return "UNAVAILABLE", f"Reality Check binary {rc_bin!r} is not installed or not in PATH", None
    err_status, err_detail, cmd_out = _run_probe_cmd([resolved, "manifest"], timeout_s, runner, label="Reality Check")
    if err_status or cmd_out is None:
        return "UNAVAILABLE", err_detail or "Reality Check manifest failed", None
    rc, stdout, stderr = cmd_out
    if rc != 0:
        msg = _extract_sanitized_error(stdout, stderr, default=f"exit code {rc}")
        return "UNAVAILABLE", f"Reality Check manifest failed (rc={rc}): {msg}", None
    try:
        payload = json.loads(stdout)
    except (json.JSONDecodeError, RecursionError) as exc:
        err_msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return "UNAVAILABLE", f"Reality Check manifest returned invalid JSON: {sanitize_text(err_msg, limit=120)}", None
    if not isinstance(payload, dict) or payload.get("name") != "reality-check":
        return "UNAVAILABLE", "Reality Check manifest JSON missing name='reality-check'", None
    return None, None, _opt_str(payload.get("version"))


def run_reality_check_probe(
    journey: ParityJourney,
    surface: ParitySurface,
    target: str | None,
    *,
    reality_check_bin: str = "reality-check",
    expected_version: str | None = None,
    timeout_s: float = 30.0,
    runner: CommandRunner | None = None,
    http_fetcher: HttpHealthFetcher | None = None,
) -> ParityCellResult:
    """Verify `reality-check` readiness and (for web surfaces) live `/api/health` + version parity."""
    valid_timeout = _validate_timeout(timeout_s)
    if not target or not target.strip():
        return make_cell(journey, surface, "UNAVAILABLE", f"No target mapped for surface {surface.id!r}", {"runner": "reality-check"})
    if target.strip().startswith("-"):
        return make_cell(
            journey,
            surface,
            "FAIL",
            f"Invalid reality-check target {sanitize_text(target, limit=80)!r}",
            {"runner": "reality-check"},
        )

    clean_url: str | None = None
    if surface.os == "web":
        if "://" not in target:
            return make_cell(
                journey,
                surface,
                "UNAVAILABLE",
                f"Web surface {surface.id!r} requires an HTTP(S) URL target (received non-URL target); supply a URL or --results-file",
                {"runner": "reality-check"},
            )
        try:
            clean_url = _validate_http_url(target)
        except ValueError as exc:
            return make_cell(journey, surface, "FAIL", str(exc), {"runner": "reality-check"})
    else:
        try:
            _validate_reach_target(target)
        except ValueError as exc:
            return make_cell(journey, surface, "FAIL", str(exc), {"runner": "reality-check"})

    err_status, err_detail, rc_version = _probe_reality_check_manifest(reality_check_bin, valid_timeout, runner)
    if err_status:
        return make_cell(journey, surface, err_status, err_detail or "Reality Check unavailable", {"runner": "reality-check"})

    base_ev: dict[str, Any] = {"runner": "reality-check", "tool_version": rc_version}
    if surface.os != "web" or clean_url is None:
        base_ev["status"] = "ready"
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"Reality Check {rc_version or 'ok'} installed; interactive UI journey {journey.slug} on {surface.id} requires a verified --results-file receipt",
            base_ev,
        )

    h_status, h_detail, h_ev = _probe_http_health(clean_url, valid_timeout, http_fetcher=http_fetcher, label="Web")
    evidence = {**base_ev, **h_ev}
    if h_status:
        return make_cell(journey, surface, h_status, h_detail or "Web health probe failed", evidence)

    host_version = h_ev.get("host_version")
    http_status = h_ev.get("http_status")
    expected_norm = _normalize_version(expected_version)
    if expected_norm and _normalize_version(host_version) != expected_norm:
        return make_cell(
            journey,
            surface,
            "DRIFT",
            f"Observed web host version {host_version or 'missing'} != expected {expected_version}",
            evidence,
        )

    if journey.slug == "auth-health-storage":
        return make_cell(
            journey,
            surface,
            "PASS",
            f"Web HTTP health OK ({host_version or 'ok'}, HTTP {http_status}) with reality-check {rc_version or 'ok'}",
            evidence,
        )
    return make_cell(
        journey,
        surface,
        "UNAVAILABLE",
        f"Reality Check {rc_version or 'ok'} and web HTTP health OK ({host_version or 'ok'}), but interactive journey {journey.slug} requires a verified --results-file receipt",
        evidence,
    )


def run_sandbox_journey_probe(
    journey: ParityJourney,
    surface: ParitySurface,
    target: str | None,
    *,
    sandbox_bin: str = "sandbox-computer",
    expected_version: str | None = None,
    timeout_s: float = 30.0,
    runner: CommandRunner | None = None,
) -> ParityCellResult:
    """Query `sandbox-computer engines` for hypervisor readiness without fabricating clean-room J1 PASS.

    Local sandbox tooling or hypervisor faults are classified as UNAVAILABLE (not product FAIL).
    """
    _ = expected_version  # Clean-room PASS always requires an external verified receipt.
    valid_timeout = _validate_timeout(timeout_s)
    expected_engine = _SANDBOX_BACKEND_ENGINE_MAP.get(surface.sandbox_backend)
    if not expected_engine:
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"Surface {surface.id!r} has no supported sandbox backend ({surface.sandbox_backend!r})",
            {"runner": "sandbox-computer", "clean_room_verified": False},
        )
    if not target or not target.strip():
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"No target mapped for surface {surface.id!r}",
            {"runner": "sandbox-computer", "backend": expected_engine, "clean_room_verified": False},
        )
    try:
        clean_target = _validate_reach_target(target)
    except ValueError as exc:
        return make_cell(journey, surface, "FAIL", str(exc), {"runner": "sandbox-computer", "backend": expected_engine})
    if clean_target.lower() != "local":
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"Remote sandbox target cannot be probed locally for {surface.id!r}; supply a verified --results-file receipt",
            {"runner": "sandbox-computer", "backend": expected_engine, "clean_room_verified": False},
        )

    resolved_bin = _resolve_probe_binary(sandbox_bin, runner)
    if not resolved_bin:
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"Sandbox binary {sandbox_bin!r} is not installed or not in PATH",
            {"runner": "sandbox-computer", "backend": expected_engine, "clean_room_verified": False},
        )

    err_status, err_detail, cmd_out = _run_probe_cmd([resolved_bin, "engines"], valid_timeout, runner, label="Sandbox")
    if err_status or cmd_out is None:
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            err_detail or "Sandbox engine check unavailable",
            {"runner": "sandbox-computer", "backend": expected_engine, "clean_room_verified": False},
        )
    rc, stdout, stderr = cmd_out
    if rc != 0:
        msg = _extract_sanitized_error(stdout, stderr, default=f"exit code {rc}")
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"sandbox-computer engines failed (rc={rc}): {msg}",
            {"runner": "sandbox-computer", "backend": expected_engine, "exit_code": rc, "clean_room_verified": False},
        )
    try:
        engines = json.loads(stdout)
    except (json.JSONDecodeError, RecursionError) as exc:
        err_msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"sandbox-computer engines returned invalid JSON: {sanitize_text(err_msg, limit=120)}",
            {"runner": "sandbox-computer", "backend": expected_engine, "clean_room_verified": False},
        )
    if not isinstance(engines, list):
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            "sandbox-computer engines JSON root must be a list",
            {"runner": "sandbox-computer", "backend": expected_engine, "clean_room_verified": False},
        )

    matched = next((e for e in engines if isinstance(e, dict) and e.get("name") == expected_engine), None)
    if matched is None:
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"Sandbox engine {expected_engine!r} not reported by sandbox-computer",
            {"runner": "sandbox-computer", "backend": expected_engine, "clean_room_verified": False},
        )

    installed = matched.get("installed") is True
    compatible = matched.get("host_compatible") is True
    accel = matched.get("accelerator_accessible") is True
    eng_version = _opt_str(matched.get("version"))
    evidence = {
        "runner": "sandbox-computer",
        "backend": expected_engine,
        "tool_version": eng_version,
        "engine_installed": installed,
        "engine_compatible": compatible,
        "accelerator_accessible": accel,
        "clean_room_verified": False,
    }
    if not compatible:
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"Sandbox engine {expected_engine!r} is not host-compatible here; supply a verified --results-file receipt from a native host",
            evidence,
        )
    if not installed or not accel:
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"Local sandbox hypervisor {expected_engine!r} unavailable on this host (installed={installed}, accelerator_accessible={accel})",
            evidence,
        )
    return make_cell(
        journey,
        surface,
        "UNAVAILABLE",
        f"Sandbox engine {expected_engine} ({eng_version or 'ok'}) ready, but clean-room {journey.slug} requires a verified --results-file receipt",
        evidence,
    )


def _norm_phrase(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[-_]+", " ", (text or "").strip().lower())).strip()


def _idiom_entry_applies_to_surface(allowed_entry: str, surface: ParitySurface) -> bool:
    """Return True if an allowed_os_idioms entry applies to `surface` (or is platform-generic)."""
    low = allowed_entry.lower()
    mentioned: set[str] = set()
    for tag, keywords in _IDIOM_OS_KEYWORDS.items():
        if any(kw in low for kw in keywords):
            mentioned.add(tag)

    # No OS-specific keywords mentioned -> generic cross-OS idiom policy (e.g. "Each OS uses...").
    if not mentioned:
        return True

    surface_tags = {surface.os}
    if "headless" in surface.id:
        surface_tags.add("headless")
    if "mobile" in surface.id:
        surface_tags.add("mobile")
    if mentioned & surface_tags:
        return True

    norm_entry = _norm_phrase(allowed_entry)
    for idiom in surface.idioms:
        if _norm_phrase(idiom) in norm_entry:
            return True
    return False


def _has_matching_allowed_idiom(journey: ParityJourney, surface: ParitySurface, cell: ParityCellResult) -> bool:
    """Verify an INTENTIONAL_IDIOM verdict cites a matching entry from `allowed_os_idioms`."""
    if not journey.allowed_os_idioms:
        return False

    applicable = [entry for entry in journey.allowed_os_idioms if _idiom_entry_applies_to_surface(entry, surface)]
    if not applicable:
        return False

    claimed = cell.evidence.get("idiom")
    if not isinstance(claimed, str):
        return False
    norm_claimed = _norm_phrase(claimed)
    if len(re.sub(r"[^a-z0-9]+", "", norm_claimed)) < 3:
        return False
    return any(norm_claimed in _norm_phrase(entry) for entry in applicable)


def _finding_entry(cell: ParityCellResult) -> dict[str, Any]:
    return {
        "journey_id": cell.journey_id,
        "journey_slug": cell.journey_slug,
        "surface_id": cell.surface_id,
        "surface_tier": cell.surface_tier,
        "release_gate": cell.release_gate,
        "probe_kind": cell.probe_kind,
        "source": cell.source,
        "status": cell.status,
        "detail": cell.detail,
    }


def _enforce_external_version(
    status: str,
    detail: str,
    evidence: dict[str, Any],
    *,
    source: str,
    expected_version: str | None,
) -> tuple[str, str]:
    """Enforce expected_version on external PASS/INTENTIONAL_IDIOM cells."""
    expected_norm = _normalize_version(expected_version)
    if not expected_norm or source != "external" or status not in {"PASS", "INTENTIONAL_IDIOM"}:
        return status, detail
    observed_raw = evidence.get("version") or evidence.get("host_version")
    observed_norm = _normalize_version(observed_raw)
    if not observed_norm:
        return (
            "UNAVAILABLE",
            sanitize_text(
                f"External {status} verdict missing version evidence for expected release {expected_version}",
                limit=_MAX_DETAIL_LEN,
            ),
        )
    if observed_norm != expected_norm:
        return (
            "DRIFT",
            sanitize_text(
                f"Observed external version {observed_raw} != expected {expected_version}",
                limit=_MAX_DETAIL_LEN,
            ),
        )
    return status, detail


def evaluate_parity_results(
    spec: ParitySpec,
    results: list[ParityCellResult] | tuple[ParityCellResult, ...],
    *,
    surfaces: tuple[str, ...] | None = None,
    journeys: tuple[str, ...] | None = None,
    expected_version: str | None = None,
    require_complete_tier1_coverage: bool = False,
    generated_at: str | None = None,
) -> ParityReport:
    """Evaluate structured parity cell results strictly against `spec` into a release-gate report."""
    # Re-derive every cell's tier, release_gate, slug, and probe_kind strictly from `spec`.
    normalized_cells: list[ParityCellResult] = []
    cells_by_key: dict[tuple[str, str], ParityCellResult] = {}

    for raw_cell in results:
        if not isinstance(raw_cell, ParityCellResult):
            raise ValueError(f"Expected ParityCellResult, got {type(raw_cell).__name__}")
        journey = spec.journey_by_id(raw_cell.journey_id)
        if journey is None:
            raise ValueError(f"Result references unknown journey {raw_cell.journey_id!r}")
        if raw_cell.surface_id not in spec.surfaces:
            raise ValueError(f"Result references unknown surface {raw_cell.surface_id!r}")
        if raw_cell.surface_id not in journey.surfaces:
            raise ValueError(
                f"Result surface {raw_cell.surface_id!r} is not declared for journey {journey.id!r}"
            )
        surface = spec.surfaces[raw_cell.surface_id]
        key = (journey.id, surface.id)
        if key in cells_by_key:
            raise ValueError(f"Duplicate result for cell ({journey.id}, {surface.id})")

        sanitized_evidence = _sanitize_evidence(raw_cell.evidence)
        status = raw_cell.status
        detail = sanitize_text(raw_cell.detail, limit=_MAX_DETAIL_LEN)
        source = raw_cell.source

        if status == "INTENTIONAL_IDIOM":
            candidate = make_cell(journey, surface, status, detail, sanitized_evidence, source=source)
            if not _has_matching_allowed_idiom(journey, surface, candidate):
                status = "DRIFT"
                reason = detail or "undeclared intentional idiom"
                detail = sanitize_text(
                    f"INTENTIONAL_IDIOM rejected (no matching allowed_os_idioms on {journey.id} for {surface.id}): {reason}",
                    limit=_MAX_DETAIL_LEN,
                )

        status, detail = _enforce_external_version(
            status,
            detail,
            sanitized_evidence,
            source=source,
            expected_version=expected_version,
        )

        probe_kind_for_cell = journey.probe_for_surface(surface.id)
        requires_clean_room = probe_kind_for_cell == "sandbox-journey" or (
            probe_kind_for_cell == "dtu-cli" and journey.id != "J2"
        )
        if (
            source == "external"
            and status in {"PASS", "INTENTIONAL_IDIOM"}
            and requires_clean_room
            and sanitized_evidence.get("clean_room_verified") is not True
        ):
            status = "UNAVAILABLE"
            detail = sanitize_text(
                f"External {probe_kind_for_cell} result for ({journey.id}, {surface.id}) requires evidence.clean_room_verified=true",
                limit=_MAX_DETAIL_LEN,
            )

        cell = make_cell(journey, surface, status, detail, sanitized_evidence, source=source)
        normalized_cells.append(cell)
        cells_by_key[key] = cell

    blocking: list[dict[str, Any]] = []
    unverified_tier1: list[dict[str, Any]] = []
    advisory: list[dict[str, Any]] = []
    idioms: list[dict[str, Any]] = []

    for cell in normalized_cells:
        entry = _finding_entry(cell)
        if cell.status == "INTENTIONAL_IDIOM":
            idioms.append(entry)
            continue

        is_tier1_recommended = cell.surface_tier == "tier-1" and cell.release_gate == "recommended"
        if cell.status in {"FAIL", "DRIFT"}:
            if is_tier1_recommended:
                blocking.append(entry)
            else:
                advisory.append(entry)
        elif cell.status == "UNAVAILABLE" and is_tier1_recommended:
            unverified_tier1.append(entry)
            if require_complete_tier1_coverage:
                blocking.append(entry)

    # Derive required tier-1 x recommended cells strictly from the full `spec` so partial/empty runs
    # can NEVER produce a vacuous "allow".
    required_tier1_keys: list[tuple[ParityJourney, ParitySurface]] = []
    for journey in spec.journeys:
        if journey.release_gate != "recommended":
            continue
        for sid in journey.surfaces:
            surface = spec.surfaces[sid]
            if surface.tier == "tier-1":
                required_tier1_keys.append((journey, surface))

    for req_journey, req_surface in required_tier1_keys:
        if (req_journey.id, req_surface.id) not in cells_by_key:
            missing_entry = {
                "journey_id": req_journey.id,
                "journey_slug": req_journey.slug,
                "surface_id": req_surface.id,
                "surface_tier": req_surface.tier,
                "release_gate": req_journey.release_gate,
                "probe_kind": req_journey.probe_for_surface(req_surface.id),
                "status": "UNAVAILABLE",
                "detail": "Required tier-1 recommended cell was not evaluated in this run",
            }
            unverified_tier1.append(missing_entry)
            if require_complete_tier1_coverage:
                blocking.append(missing_entry)

    selected_surfaces = surfaces if surfaces is not None else tuple(spec.surfaces.keys())
    selected_journeys = journeys if journeys is not None else tuple(j.id for j in spec.journeys)
    is_filtered = (set(selected_surfaces) != set(spec.surfaces.keys())) or (
        set(selected_journeys) != {j.id for j in spec.journeys}
    )

    has_any_evidence = len(normalized_cells) > 0
    coverage_complete = len(unverified_tier1) == 0 and (len(required_tier1_keys) > 0 or has_any_evidence)

    if blocking:
        decision = "block"
    elif not coverage_complete:
        decision = "unverified"
    else:
        decision = "allow"

    return ParityReport(
        spec_id=spec.id,
        spec_version=spec.version,
        generated_at=generated_at or datetime.now(timezone.utc).isoformat(),
        expected_version=expected_version,
        surfaces=selected_surfaces,
        journeys=selected_journeys,
        filtered=is_filtered,
        results=tuple(normalized_cells),
        release_gate_decision=decision,
        coverage_complete=coverage_complete,
        blocking_findings=tuple(blocking),
        unverified_tier1_recommended=tuple(unverified_tier1),
        advisory_findings=tuple(advisory),
        intentional_idioms=tuple(idioms),
    )


def _is_direct_live_probe_cell(journey: ParityJourney, surface: ParitySurface) -> bool:
    """Return True if this cell directly produces live PASS verdicts when its surface is mapped."""
    probe_kind = journey.probe_for_surface(surface.id)
    if probe_kind == "reach-diagnostics":
        return True
    if probe_kind == "dtu-cli" and journey.slug == "auth-health-storage":
        return True
    if probe_kind == "reality-check" and surface.os == "web" and journey.slug == "auth-health-storage":
        return True
    return False


def _has_live_precheck_probe(journey: ParityJourney, surface: ParitySurface) -> bool:
    """Return True if a mapped surface still runs a live health/version precheck before accepting external PASS."""
    probe_kind = journey.probe_for_surface(surface.id)
    if probe_kind == "dtu-cli" and journey.slug != "auth-health-storage":
        return True
    if probe_kind == "reality-check" and surface.os == "web" and journey.slug != "auth-health-storage":
        return True
    return False


def _invoke_probe_adapter(
    adapters: dict[str, ProbeAdapter],
    journey: ParityJourney,
    surface: ParitySurface,
    target: str | None,
) -> ParityCellResult:
    """Execute one probe adapter safely and enforce cell identity."""
    probe_kind = journey.probe_for_surface(surface.id)
    adapter = adapters.get(probe_kind)
    if adapter is None:
        return make_cell(
            journey,
            surface,
            "UNAVAILABLE",
            f"No automated probe adapter configured for probe_kind={probe_kind!r}",
        )
    try:
        cell = adapter(journey, surface, target)
    except Exception as exc:
        return make_cell(
            journey,
            surface,
            "FAIL",
            f"Probe adapter error ({type(exc).__name__}): {sanitize_text(str(exc), limit=160)}",
        )
    if not isinstance(cell, ParityCellResult):
        return make_cell(
            journey,
            surface,
            "FAIL",
            f"Probe adapter returned invalid type {type(cell).__name__}",
        )
    if cell.journey_id != journey.id or cell.surface_id != surface.id:
        return make_cell(
            journey,
            surface,
            "FAIL",
            f"Probe adapter returned mismatched cell ({cell.journey_id}, {cell.surface_id}) "
            f"for ({journey.id}, {surface.id})",
        )
    return cell


def run_parity_matrix(
    spec: ParitySpec,
    *,
    target_map: dict[str, str] | None = None,
    surface_filter: list[str] | tuple[str, ...] | None = None,
    journey_filter: list[str] | tuple[str, ...] | None = None,
    probe_adapters: dict[str, ProbeAdapter] | None = None,
    external_results: list[ParityCellResult] | tuple[ParityCellResult, ...] | None = None,
    reach_bin: str = "amplifier-reach",
    unified_bin: str = "amplifier-unified",
    dtu_bin: str = "digital-twin-universe",
    reality_check_bin: str = "reality-check",
    sandbox_bin: str = "sandbox-computer",
    expected_version: str | None = None,
    timeout_s: float = 30.0,
    require_complete_tier1_coverage: bool = False,
    runner: CommandRunner | None = None,
    http_fetcher: HttpHealthFetcher | None = None,
    receipts_dir: Path | None = None,
    receipts_max_age_hours: float = DEFAULT_MAX_REPORT_AGE_HOURS,
) -> ParityReport:
    """Run the parity matrix across selected journeys and surfaces using pluggable probes.

    `receipts_dir` receipts only fill cells: explicit `external_results` win over them, and they never
    replace a mapped live probe or mask a failed live precheck.
    """
    valid_timeout = _validate_timeout(timeout_s)
    targets = dict(target_map or {})
    for sid in targets:
        if sid not in spec.surfaces:
            raise ValueError(f"target_map references unknown surface {sid!r}")

    if surface_filter:
        selected_surfaces: list[str] = []
        for sid in surface_filter:
            if sid not in spec.surfaces:
                raise ValueError(f"Unknown surface filter {sid!r}")
            if sid not in selected_surfaces:
                selected_surfaces.append(sid)
    else:
        selected_surfaces = list(spec.surfaces.keys())

    if journey_filter:
        selected_journeys: list[ParityJourney] = []
        seen_j: set[str] = set()
        for ref in journey_filter:
            found = spec.journey_by_id(ref)
            if found is None:
                raise ValueError(f"Unknown journey filter {ref!r}")
            if found.id not in seen_j:
                seen_j.add(found.id)
                selected_journeys.append(found)
    else:
        selected_journeys = list(spec.journeys)

    external_by_key: dict[tuple[str, str], ParityCellResult] = {}
    for ext in external_results or ():
        if not isinstance(ext, ParityCellResult):
            raise ValueError(f"external_results must contain ParityCellResult items, got {type(ext).__name__}")
        ext_journey = spec.journey_by_id(ext.journey_id)
        if ext_journey is None:
            raise ValueError(f"external_results references unknown journey {ext.journey_id!r}")
        if ext.surface_id not in spec.surfaces or ext.surface_id not in ext_journey.surfaces:
            raise ValueError(
                f"external_results references invalid surface {ext.surface_id!r} for journey {ext_journey.id!r}"
            )
        ext_surface = spec.surfaces[ext.surface_id]
        ext_probe_kind = ext_journey.probe_for_surface(ext.surface_id)
        if ext.surface_id in targets and _is_direct_live_probe_cell(ext_journey, ext_surface):
            raise ValueError(
                f"external_results cannot override live {ext_probe_kind} cell ({ext_journey.id}, {ext.surface_id}) "
                f"when a live target is mapped for surface {ext.surface_id!r}"
            )
        key = (ext_journey.id, ext.surface_id)
        if key in external_by_key:
            raise ValueError(f"external_results contains duplicate verdict for cell ({ext_journey.id}, {ext.surface_id})")
        external_by_key[key] = make_cell(
            ext_journey,
            ext_surface,
            ext.status,
            ext.detail,
            ext.evidence,
            source="external",
        )

    receipt_warnings: list[str] = []
    if receipts_dir is not None:
        from .parity_receipts import load_receipts_dir

        receipts, receipt_warnings = load_receipts_dir(
            receipts_dir, spec, expected_version=expected_version, max_age_hours=receipts_max_age_hours
        )
        for cell in receipts:
            journey = spec.journey_by_id(cell.journey_id)
            assert journey is not None
            if cell.surface_id in targets and _is_direct_live_probe_cell(journey, spec.surfaces[cell.surface_id]):
                continue
            external_by_key.setdefault((cell.journey_id, cell.surface_id), cell)

    adapters: dict[str, ProbeAdapter] = {
        "reach-diagnostics": lambda j, s, tgt: run_reach_diagnostics_probe(
            j,
            s,
            tgt,
            reach_bin=reach_bin,
            expected_version=expected_version,
            timeout_s=valid_timeout,
            runner=runner,
        ),
        "dtu-cli": lambda j, s, tgt: run_dtu_cli_probe(
            j,
            s,
            tgt,
            unified_bin=unified_bin,
            dtu_bin=dtu_bin,
            reach_bin=reach_bin,
            expected_version=expected_version,
            timeout_s=valid_timeout,
            runner=runner,
            http_fetcher=http_fetcher,
        ),
        "reality-check": lambda j, s, tgt: run_reality_check_probe(
            j,
            s,
            tgt,
            reality_check_bin=reality_check_bin,
            expected_version=expected_version,
            timeout_s=valid_timeout,
            runner=runner,
            http_fetcher=http_fetcher,
        ),
        "sandbox-journey": lambda j, s, tgt: run_sandbox_journey_probe(
            j,
            s,
            tgt,
            sandbox_bin=sandbox_bin,
            expected_version=expected_version,
            timeout_s=valid_timeout,
            runner=runner,
        ),
    }
    if probe_adapters:
        adapters.update(probe_adapters)

    selected_surface_set = set(selected_surfaces)
    results: list[ParityCellResult] = []
    for journey in selected_journeys:
        for sid in journey.surfaces:
            if sid not in selected_surface_set:
                continue
            surface = spec.surfaces[sid]
            key = (journey.id, surface.id)
            if key in external_by_key:
                # Never allow an external receipt to mask live HTTP 503 or live version drift on a mapped target.
                if sid in targets and _has_live_precheck_probe(journey, surface):
                    live_precheck = _invoke_probe_adapter(adapters, journey, surface, targets.get(sid))
                    if live_precheck.status in {"FAIL", "DRIFT"}:
                        results.append(live_precheck)
                        continue
                results.append(external_by_key[key])
                continue
            results.append(_invoke_probe_adapter(adapters, journey, surface, targets.get(sid)))

    report = evaluate_parity_results(
        spec,
        results,
        surfaces=tuple(selected_surfaces),
        journeys=tuple(j.id for j in selected_journeys),
        expected_version=expected_version,
        require_complete_tier1_coverage=require_complete_tier1_coverage,
    )
    return replace(report, receipt_warnings=tuple(receipt_warnings))


def parity_report_dict(report: ParityReport) -> dict[str, Any]:
    """Serialize a ParityReport into a structured JSON-compatible dictionary."""
    counts = {status: 0 for status in sorted(VALID_STATUSES)}
    for cell in report.results:
        counts[cell.status] = counts.get(cell.status, 0) + 1
    counts["total"] = len(report.results)

    payload = {
        "schema_version": 1,
        "spec_id": report.spec_id,
        "spec_version": report.spec_version,
        "generated_at": report.generated_at,
        "expected_version": report.expected_version,
        "scope": {
            "surfaces": list(report.surfaces),
            "journeys": list(report.journeys),
            "filtered": report.filtered,
        },
        "release_gate_decision": report.release_gate_decision,
        "coverage_complete": report.coverage_complete,
        "summary": counts,
        "blocking_findings": list(report.blocking_findings),
        "unverified_tier1_recommended": list(report.unverified_tier1_recommended),
        "advisory_findings": list(report.advisory_findings),
        "intentional_idioms": list(report.intentional_idioms),
        "results": [
            {
                "journey_id": c.journey_id,
                "journey_slug": c.journey_slug,
                "release_gate": c.release_gate,
                "surface_id": c.surface_id,
                "surface_tier": c.surface_tier,
                "probe_kind": c.probe_kind,
                "source": c.source,
                "status": c.status,
                "detail": c.detail,
                "evidence": dict(c.evidence),
            }
            for c in report.results
        ],
    }
    if report.receipt_warnings:
        payload["receipt_warnings"] = list(report.receipt_warnings)
    return payload


def _md_escape(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ").strip()


def render_parity_markdown(report: ParityReport) -> str:
    """Render a concise Markdown parity matrix table and release-gate summary."""
    cell_index = {(c.journey_id, c.surface_id): c for c in report.results}
    counts = {status: 0 for status in sorted(VALID_STATUSES)}
    for c in report.results:
        counts[c.status] = counts.get(c.status, 0) + 1

    scope_label = "filtered" if report.filtered else "full"
    lines = [
        f"# Cross-Environment Parity Matrix (`{report.spec_id}` v{report.spec_version})",
        "",
        f"- **Release gate (`recommended`):** `{report.release_gate_decision}`",
        f"- **Tier-1 recommended coverage complete:** `{'yes' if report.coverage_complete else 'no'}`",
        f"- **Scope:** `{scope_label}` ({len(report.journeys)} journey(s), {len(report.surfaces)} surface(s))",
    ]
    if report.expected_version:
        lines.append(f"- **Expected version:** `{report.expected_version}`")
    lines.append(
        f"- **Summary:** PASS={counts['PASS']} FAIL={counts['FAIL']} DRIFT={counts['DRIFT']} "
        f"INTENTIONAL_IDIOM={counts['INTENTIONAL_IDIOM']} UNAVAILABLE={counts['UNAVAILABLE']}"
    )
    lines.append("")

    if report.surfaces and report.journeys:
        header = ["Journey", "Gate", *report.surfaces]
        lines.append("| " + " | ".join(header) + " |")
        lines.append("| " + " | ".join(["---"] * len(header)) + " |")
        gate_by_journey: dict[str, str] = {}
        for c in report.results:
            gate_by_journey.setdefault(c.journey_id, c.release_gate)
        for jid in report.journeys:
            row = [jid, gate_by_journey.get(jid, "-")]
            for sid in report.surfaces:
                cell = cell_index.get((jid, sid))
                row.append(cell.status if cell is not None else "-")
            lines.append("| " + " | ".join(row) + " |")
        lines.append("")

    sections = [
        ("## Blocking Findings (Tier-1 `recommended` Gate)", report.blocking_findings, False),
        ("## Unverified Tier-1 Surfaces (Never Assumed Green)", report.unverified_tier1_recommended, True),
        ("## Advisory / Preview Findings (Non-Blocking)", report.advisory_findings, False),
        ("## Intentional OS Idioms (Non-Blocking)", report.intentional_idioms, False),
    ]
    for title, items, show_probe in sections:
        if not items:
            continue
        lines.extend([title, ""])
        for item in items:
            tag = f"(`{item['probe_kind']}`)" if show_probe else f"[{item['status']}]"
            lines.append(f"- **{item['journey_id']} / `{item['surface_id']}`** {tag}: {_md_escape(item['detail'])}")
        lines.append("")

    if report.receipt_warnings:
        lines.extend(["## Skipped Receipts", ""])
        lines.extend(f"- {_md_escape(warning)}" for warning in report.receipt_warnings)

    return "\n".join(lines).rstrip() + "\n"


def sanitize_report_tag(raw_tag: str | None) -> str:
    """Normalize a release version or artifact tag into a safe filename component."""
    if raw_tag is None or not str(raw_tag).strip():
        return "unversioned"
    norm = _normalize_version(str(raw_tag))
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", norm).strip(".-")
    if not cleaned:
        raise ValueError(f"Invalid parity report tag {raw_tag!r}")
    return cleaned[:64]


def _atomic_write_text(dest: Path, content: str) -> None:
    """Atomically write UTF-8 text to `dest` with 0600 permissions on POSIX."""
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(dest.parent),
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def write_parity_report_artifacts(
    report: ParityReport,
    output_dir: Path,
    *,
    tag: str | None = None,
) -> tuple[Path, Path]:
    """Atomically write `parity-<tag>.json` and `parity-<tag>.md` into `output_dir`."""
    safe_tag = sanitize_report_tag(tag if tag is not None else report.expected_version)
    out_root = output_dir.expanduser().resolve()
    out_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    json_path = (out_root / f"parity-{safe_tag}.json").resolve()
    md_path = (out_root / f"parity-{safe_tag}.md").resolve()
    if json_path.parent != out_root or md_path.parent != out_root:
        raise ValueError(f"Artifact path escapes output directory for tag {safe_tag!r}")
    _atomic_write_text(json_path, json.dumps(parity_report_dict(report), indent=2) + "\n")
    _atomic_write_text(md_path, render_parity_markdown(report))
    return json_path, md_path


def _validate_max_age_hours(max_age_hours: float) -> float:
    if isinstance(max_age_hours, bool) or not isinstance(max_age_hours, (int, float)):
        raise ValueError("max_age_hours must be a finite positive number")
    val = float(max_age_hours)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"max_age_hours must be finite and > 0, got {max_age_hours!r}")
    return val


def _parse_iso_utc(raw: Any) -> datetime | None:
    """Parse a timezone-aware ISO-8601 timestamp into UTC, returning None if invalid or naive."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    return dt.astimezone(timezone.utc)


def _check_report_freshness(
    generated_at_raw: Any,
    *,
    max_age_hours: float,
    now: datetime | None,
) -> tuple[bool, float | None, str | None]:
    """Validate ISO-8601 `generated_at` timestamp against `max_age_hours`."""
    parsed = _parse_iso_utc(generated_at_raw)
    if parsed is None:
        return False, None, "Report generated_at timestamp is missing or invalid ISO-8601"
    ref_now = (now if now is not None else datetime.now(timezone.utc)).astimezone(timezone.utc)
    age_hours = (ref_now - parsed).total_seconds() / 3600.0
    if age_hours < -0.25:
        return False, round(age_hours, 4), f"Report generated_at timestamp is in the future ({-age_hours:.2f}h ahead)"
    if age_hours > max_age_hours:
        return False, round(age_hours, 4), f"Report is stale ({age_hours:.2f}h old > max_age_hours={max_age_hours:g})"
    return True, round(age_hours, 4), None


def _parse_report_cells_for_gate(
    spec: ParitySpec,
    raw_results: list[Any],
    *,
    want_norm: str,
    expected_version: str,
) -> tuple[list[ParityCellResult], list[str]]:
    """Parse serialized report `results` into spec-authoritative ParityCellResults, recording tamper/integrity errors."""
    parsed_cells: list[ParityCellResult] = []
    integrity_errors: list[str] = []
    seen_keys: set[tuple[str, str]] = set()

    for idx, raw_cell in enumerate(raw_results):
        if not isinstance(raw_cell, dict):
            integrity_errors.append(f"results[{idx}] is not a JSON object")
            continue
        journey_ref = raw_cell.get("journey_id")
        if not isinstance(journey_ref, str) or not journey_ref.strip():
            integrity_errors.append(f"results[{idx}] missing non-empty journey_id")
            continue
        journey = spec.journey_by_id(journey_ref.strip())
        if journey is None:
            integrity_errors.append(f"results[{idx}] references unknown journey {sanitize_text(journey_ref, limit=64)!r}")
            continue

        surface_ref = raw_cell.get("surface_id")
        if not isinstance(surface_ref, str) or not surface_ref.strip():
            integrity_errors.append(f"results[{idx}] missing non-empty surface_id")
            continue
        surface_id = surface_ref.strip()
        if surface_id not in spec.surfaces or surface_id not in journey.surfaces:
            integrity_errors.append(
                f"results[{idx}] references invalid surface {sanitize_text(surface_id, limit=64)!r} for journey {journey.id!r}"
            )
            continue
        surface = spec.surfaces[surface_id]

        key = (journey.id, surface.id)
        if key in seen_keys:
            integrity_errors.append(f"Duplicate cell ({journey.id}, {surface.id}) in results[{idx}]")
            continue
        seen_keys.add(key)

        status = raw_cell.get("status")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            integrity_errors.append(
                f"Invalid status {sanitize_text(status, limit=40)!r} for ({journey.id}, {surface.id})"
            )
            continue

        source = raw_cell.get("source")
        if not isinstance(source, str) or source not in VALID_CELL_SOURCES:
            integrity_errors.append(
                f"Invalid source {sanitize_text(source, limit=40)!r} for ({journey.id}, {surface.id})"
            )
            continue

        detail = raw_cell.get("detail")
        if detail is not None and not isinstance(detail, str):
            integrity_errors.append(f"Invalid detail type for ({journey.id}, {surface.id})")
            continue

        evidence = raw_cell.get("evidence")
        if evidence is not None and not isinstance(evidence, dict):
            integrity_errors.append(f"Invalid evidence type for ({journey.id}, {surface.id})")
            continue

        ev_clean = _sanitize_evidence(evidence)
        is_tier1_rec = surface.tier == "tier-1" and journey.release_gate == "recommended"
        if status in {"PASS", "INTENTIONAL_IDIOM"} and source == "probe":
            cver = _normalize_version(ev_clean.get("version") or ev_clean.get("host_version"))
            if cver and cver != want_norm:
                integrity_errors.append(
                    f"Probe cell ({journey.id}, {surface.id}) version {cver} != expected {expected_version}"
                )
            elif is_tier1_rec and not cver:
                integrity_errors.append(
                    f"Tier-1 probe cell ({journey.id}, {surface.id}) missing version evidence for {expected_version}"
                )
        probe_kind_for_gate = journey.probe_for_surface(surface.id)
        requires_clean_room = probe_kind_for_gate == "sandbox-journey" or (
            probe_kind_for_gate == "dtu-cli" and journey.id != "J2"
        )
        if (
            status in {"PASS", "INTENTIONAL_IDIOM"}
            and requires_clean_room
            and ev_clean.get("clean_room_verified") is not True
        ):
            integrity_errors.append(
                f"{probe_kind_for_gate} {status} for ({journey.id}, {surface.id}) requires evidence.clean_room_verified=true"
            )

        # Always construct via make_cell(journey, surface, ...) so relabelled surface_tier / release_gate are ignored.
        parsed_cells.append(make_cell(journey, surface, status, detail or "", ev_clean, source=source))

    return parsed_cells, integrity_errors


def check_parity_gate(
    spec: ParitySpec,
    report_path: Path,
    *,
    expected_version: str,
    strict_coverage: bool = False,
    max_age_hours: float = DEFAULT_MAX_REPORT_AGE_HOURS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate a saved parity JSON artifact strictly against `spec`, `expected_version`, and freshness.

    Re-evaluates every cell through `evaluate_parity_results(spec, ...)` so deleted cells,
    relabelled `surface_tier`/`release_gate`, unknown statuses, or tampered summary flags
    cannot produce `allow`. Note: unsigned local JSON files cannot prevent deliberate full
    fabrication without external cryptographic signing/attestation.
    """
    if not isinstance(spec, ParitySpec):
        raise ValueError(f"Expected ParitySpec, got {type(spec).__name__}")
    want_norm = _normalize_version(expected_version)
    if not want_norm:
        raise ValueError("expected_version must be a non-empty version string")
    valid_max_age = _validate_max_age_hours(max_age_hours)

    resolved = report_path.expanduser().resolve()
    report_name = resolved.name
    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Could not read parity report {report_name!r}: {sanitize_text(str(exc), limit=160)}") from exc
    try:
        payload = json.loads(raw_text)
    except (json.JSONDecodeError, RecursionError) as exc:
        err_msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        raise ValueError(f"Invalid JSON in parity report {report_name!r}: {sanitize_text(err_msg, limit=120)}") from exc
    if not isinstance(payload, dict) or not _is_schema_one(payload.get("schema_version")):
        raise ValueError(f"Unsupported parity report schema in {report_name!r}; expected schema_version = 1")

    report_decision = payload.get("release_gate_decision")
    if not isinstance(report_decision, str) or report_decision not in VALID_RELEASE_DECISIONS:
        raise ValueError(f"Invalid release_gate_decision {report_decision!r} in {report_name!r}")
    report_cov_complete = payload.get("coverage_complete")
    if not isinstance(report_cov_complete, bool):
        raise ValueError(f"Invalid coverage_complete flag in {report_name!r}")

    raw_results = payload.get("results")
    raw_blocking = payload.get("blocking_findings")
    raw_unverified = payload.get("unverified_tier1_recommended")
    if not isinstance(raw_results, list) or not isinstance(raw_blocking, list) or not isinstance(raw_unverified, list):
        raise ValueError(f"Parity report {report_name!r} missing required list sections")

    report_spec_id = payload.get("spec_id")
    report_spec_version = payload.get("spec_version")
    report_ver = payload.get("expected_version")
    generated_at_raw = payload.get("generated_at")

    integrity_errors: list[str] = []
    reasons: list[str] = []

    if report_spec_id != spec.id:
        integrity_errors.append(
            f"Report spec_id {sanitize_text(report_spec_id, limit=64)!r} != expected {spec.id!r}"
        )
    if report_spec_version != spec.version:
        integrity_errors.append(
            f"Report spec_version {sanitize_text(report_spec_version, limit=64)!r} != expected {spec.version!r}"
        )

    version_matches = True
    if report_ver is not None and not isinstance(report_ver, str):
        version_matches = False
        integrity_errors.append("Report expected_version must be a string")
    else:
        got_norm = _normalize_version(report_ver)
        if not got_norm:
            version_matches = False
            reasons.append(f"Report is missing expected_version (cannot verify release {expected_version})")
        elif got_norm != want_norm:
            version_matches = False
            reasons.append(
                f"Report expected_version {sanitize_text(report_ver, limit=64)} != requested {expected_version}"
            )

    fresh, age_hours, freshness_reason = _check_report_freshness(
        generated_at_raw,
        max_age_hours=valid_max_age,
        now=now,
    )

    parsed_cells, cell_errors = _parse_report_cells_for_gate(
        spec,
        raw_results,
        want_norm=want_norm,
        expected_version=expected_version,
    )
    integrity_errors.extend(cell_errors)

    rebuilt = evaluate_parity_results(
        spec,
        parsed_cells,
        expected_version=expected_version,
        require_complete_tier1_coverage=strict_coverage,
        generated_at=generated_at_raw if isinstance(generated_at_raw, str) else None,
    )

    # Detect tampered top-level summary claims against the spec-rebuilt report.
    if report_decision == "allow" and rebuilt.release_gate_decision != "allow":
        integrity_errors.append(
            f"Report claims release_gate_decision='allow' despite rebuilt decision {rebuilt.release_gate_decision!r}"
        )
    if report_cov_complete and not rebuilt.coverage_complete:
        integrity_errors.append("Report claims coverage_complete=true despite incomplete tier-1 coverage")
    if raw_blocking and not rebuilt.blocking_findings:
        integrity_errors.append("Report recorded non-empty blocking_findings inconsistent with re-evaluated results")

    decision = rebuilt.release_gate_decision
    if report_decision == "block" and decision != "block":
        decision = "block"
        reasons.append("Report itself recorded release_gate_decision='block'")

    if not version_matches:
        decision = "block"
    if integrity_errors:
        decision = "block"
        reasons.extend(integrity_errors)

    if rebuilt.blocking_findings:
        decision = "block"
        reasons.append(f"{len(rebuilt.blocking_findings)} blocking tier-1 finding(s)")
    elif rebuilt.unverified_tier1_recommended:
        if decision == "allow":
            decision = "unverified"
        reasons.append(
            f"Tier-1 recommended coverage incomplete ({len(rebuilt.unverified_tier1_recommended)} unverified cell(s))"
        )

    if not fresh:
        reasons.append(freshness_reason or "Report freshness check failed")
        if strict_coverage:
            decision = "block"
        elif decision == "allow":
            decision = "unverified"

    if reasons:
        reason_text = "; ".join(reasons)
    elif decision == "allow":
        reason_text = "All tier-1 recommended parity checks passed"
    elif decision == "unverified":
        reason_text = "Tier-1 recommended parity coverage is incomplete"
    else:
        reason_text = "Parity release gate blocked"

    projected_blocking = list(rebuilt.blocking_findings)
    projected_unverified = list(rebuilt.unverified_tier1_recommended)
    return {
        "ok": decision == "allow",
        "decision": decision,
        "report_decision": report_decision,
        "report_path": report_name,
        "spec_id": spec.id,
        "spec_version": spec.version,
        "report_spec_id": sanitize_text(report_spec_id, limit=64) if isinstance(report_spec_id, str) else None,
        "report_spec_version": sanitize_text(report_spec_version, limit=64) if isinstance(report_spec_version, str) else None,
        "generated_at": sanitize_text(generated_at_raw, limit=64) if isinstance(generated_at_raw, str) else None,
        "fresh": fresh,
        "age_hours": age_hours,
        "max_age_hours": valid_max_age,
        "report_expected_version": sanitize_text(report_ver, limit=64) if isinstance(report_ver, str) else None,
        "requested_expected_version": expected_version,
        "version_matches": version_matches,
        "coverage_complete": rebuilt.coverage_complete,
        "blocking_count": len(projected_blocking) + len(integrity_errors),
        "unverified_count": len(projected_unverified),
        "integrity_errors": integrity_errors,
        "blocking_findings": projected_blocking,
        "unverified_tier1_recommended": projected_unverified,
        "reason": reason_text,
    }

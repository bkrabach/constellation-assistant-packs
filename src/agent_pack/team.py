"""Declarative multi-agent Team Pack loading, validation, and role rendering."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import tomllib
from typing import Any

from .pack import substitute_vars
from .parity import ParitySpec, load_parity_spec

_ROLE_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
_BEADS_PROJECT_RE = re.compile(r"^[a-z][a-z0-9_]{1,30}$")
_ROUTING_ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


@dataclass
class CharterDoc:
    charter_dir: Path
    vision_path: Path
    contracts: dict[str, Path]


@dataclass
class TeamRole:
    slug: str
    name: str
    mission: str
    role_dir: Path
    instructions_path: Path
    routing_role: str
    charter_contracts: list[str] = field(default_factory=list)
    checked_by: list[str] = field(default_factory=list)
    powers: list[str] = field(default_factory=list)
    prohibitions: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    can_veto: bool = False
    can_escalate_to_human: bool = False
    resolve_handback_eligible: bool = False
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class LoadedTeamPack:
    id: str
    name: str
    version: str
    team_dir: Path
    charter: CharterDoc
    repos: list[str]
    work_plane: dict[str, Any]
    execution_tiers: dict[str, Any]
    release_channels: dict[str, Any]
    governance: dict[str, Any]
    surfaces: dict[str, Any]
    sweeps: list[dict[str, Any]]
    roles: dict[str, TeamRole]
    parity_spec: ParitySpec | None = None
    raw: dict[str, Any] = field(default_factory=dict)


def _resolve_within(root: Path, rel: str, label: str) -> Path:
    if not rel or Path(rel).is_absolute():
        raise ValueError(f"{label} must be a relative path inside {root}")
    candidate = (root / rel).resolve()
    root_resolved = root.resolve()
    if candidate != root_resolved and root_resolved not in candidate.parents:
        raise ValueError(f"{label} escapes team directory: {rel!r}")
    return candidate


def _str_list(raw: Any, field_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ValueError(f"{field_name} must be a list of non-empty strings")
    return [x.strip() for x in raw]


def _strict_bool(raw: Any, field_name: str, *, default: bool = False) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise ValueError(f"{field_name} must be a boolean (true/false), got {type(raw).__name__}")
    return raw


def _is_schema_one(raw: Any) -> bool:
    return isinstance(raw, int) and not isinstance(raw, bool) and raw == 1


def _load_charter(team_root: Path, charter_rel: str) -> CharterDoc:
    charter_dir = _resolve_within(team_root, charter_rel, "charter")
    if not charter_dir.is_dir():
        raise ValueError(f"Charter directory not found: {charter_dir}")

    vision_path = charter_dir / "VISION.md"
    if not vision_path.is_file() or not vision_path.read_text(encoding="utf-8").strip():
        raise ValueError(f"Charter VISION.md missing or empty: {vision_path}")

    contracts_dir = charter_dir / "contracts"
    if not contracts_dir.is_dir():
        raise ValueError(f"Charter contracts directory not found: {contracts_dir}")

    contracts: dict[str, Path] = {}
    for md_path in sorted(contracts_dir.glob("*.md")):
        if md_path.name.lower() == "readme.md":
            continue
        if not md_path.read_text(encoding="utf-8").strip():
            raise ValueError(f"Charter contract file is empty: {md_path}")
        contracts[md_path.name] = md_path.resolve()

    if not contracts:
        raise ValueError(f"Charter contracts directory contains no contract files: {contracts_dir}")

    return CharterDoc(
        charter_dir=charter_dir,
        vision_path=vision_path.resolve(),
        contracts=contracts,
    )


def _load_role(team_root: Path, slug: str) -> TeamRole:
    if not _ROLE_SLUG_RE.fullmatch(slug):
        raise ValueError(f"Invalid role slug {slug!r}; expected lowercase slug matching {_ROLE_SLUG_RE.pattern}")
    role_dir = _resolve_within(team_root, f"roles/{slug}", f"role {slug}")
    manifest_path = role_dir / "role.toml"
    instr_path = role_dir / "instructions.md"
    if not manifest_path.is_file():
        raise ValueError(f"Missing role manifest: {manifest_path}")
    if not instr_path.is_file() or not instr_path.read_text(encoding="utf-8").strip():
        raise ValueError(f"Missing or empty role instructions: {instr_path}")

    raw = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    if not _is_schema_one(raw.get("schema")):
        raise ValueError(f"Unsupported role schema in {manifest_path}")
    declared_slug = str(raw.get("slug") or "").strip()
    if declared_slug != slug:
        raise ValueError(f"Role manifest slug {declared_slug!r} does not match directory slug {slug!r}")
    name = str(raw.get("name") or "").strip()
    mission = str(raw.get("mission") or "").strip()
    routing_role = str(raw.get("routing_role") or "general").strip()
    if not name:
        raise ValueError(f"Role {slug!r} must declare a non-empty name")
    if not mission:
        raise ValueError(f"Role {slug!r} must declare a non-empty mission")
    if not _ROUTING_ROLE_RE.fullmatch(routing_role):
        raise ValueError(f"Role {slug!r} has invalid routing_role {routing_role!r}")

    return TeamRole(
        slug=slug,
        name=name,
        mission=mission,
        role_dir=role_dir,
        instructions_path=instr_path.resolve(),
        routing_role=routing_role,
        charter_contracts=_str_list(raw.get("charter_contracts"), f"roles.{slug}.charter_contracts"),
        checked_by=_str_list(raw.get("checked_by"), f"roles.{slug}.checked_by"),
        powers=_str_list(raw.get("powers"), f"roles.{slug}.powers"),
        prohibitions=_str_list(raw.get("prohibitions"), f"roles.{slug}.prohibitions"),
        capabilities=_str_list(raw.get("capabilities"), f"roles.{slug}.capabilities"),
        can_veto=_strict_bool(raw.get("can_veto"), f"roles.{slug}.can_veto", default=False),
        can_escalate_to_human=_strict_bool(
            raw.get("can_escalate_to_human"), f"roles.{slug}.can_escalate_to_human", default=False
        ),
        resolve_handback_eligible=_strict_bool(
            raw.get("resolve_handback_eligible"), f"roles.{slug}.resolve_handback_eligible", default=False
        ),
        raw=raw,
    )


def _validate_role_refs(roles: dict[str, TeamRole], charter: CharterDoc) -> None:
    for slug, role in roles.items():
        for checker in role.checked_by:
            if checker == slug:
                raise ValueError(f"Role {slug!r} cannot list itself in checked_by")
            if checker not in roles:
                raise ValueError(f"Role {slug!r} references unknown checked_by role {checker!r}")
        for contract_name in role.charter_contracts:
            if "/" in contract_name or "\\" in contract_name or ".." in contract_name:
                raise ValueError(f"Role {slug!r} has invalid contract filename {contract_name!r}")
            if contract_name not in charter.contracts:
                raise ValueError(f"Role {slug!r} references unknown charter contract {contract_name!r}")


def _validate_sweeps(raw_sweeps: Any, roles: dict[str, TeamRole]) -> list[dict[str, Any]]:
    sweeps = [dict(s) for s in (raw_sweeps or [])]
    seen_sweeps: set[str] = set()
    for sweep in sweeps:
        sid = str(sweep.get("id") or "").strip()
        if not sid:
            raise ValueError("Every [[sweeps]] entry must declare a non-empty id")
        if sid in seen_sweeps:
            raise ValueError(f"Duplicate sweep id {sid!r}")
        seen_sweeps.add(sid)
        sweep["resolve_eligible"] = _strict_bool(
            sweep.get("resolve_eligible"), f"sweeps.{sid}.resolve_eligible", default=False
        )
        for ref_key in ("owner", "tracked_by", "sla_watched_by"):
            ref_val = str(sweep.get(ref_key) or "").strip()
            if ref_key == "owner" and not ref_val:
                raise ValueError(f"Sweep {sid!r} must declare an owner role")
            if ref_val and ref_val not in roles:
                raise ValueError(f"Sweep {sid!r} {ref_key} references unknown role {ref_val!r}")
    return sweeps


def _validate_work_plane_and_governance(
    work_plane: dict[str, Any],
    governance: dict[str, Any],
    roles: dict[str, TeamRole],
) -> None:
    if work_plane.get("backend") == "beads":
        project = str(work_plane.get("project") or "").strip()
        if not _BEADS_PROJECT_RE.fullmatch(project):
            raise ValueError(
                f"work_plane.project {project!r} must match Beads project format {_BEADS_PROJECT_RE.pattern}"
            )
    for wp_bool in ("allow_free_reassignment", "fallback_to_json"):
        if wp_bool in work_plane:
            _strict_bool(work_plane[wp_bool], f"work_plane.{wp_bool}")
    intake_role = str(work_plane.get("default_intake_role") or "").strip()
    if intake_role and intake_role not in roles:
        raise ValueError(f"work_plane.default_intake_role references unknown role {intake_role!r}")
    for gov_bool in (
        "structured_verdicts_only",
        "disallow_prose_heuristics",
        "forbid_raw_provider_uuids",
        "require_cross_family_peer_review",
        "require_distinct_families",
    ):
        if gov_bool in governance:
            _strict_bool(governance[gov_bool], f"governance.{gov_bool}")
    esc_role = str(governance.get("escalation_funnel_role") or "").strip()
    if esc_role and esc_role not in roles:
        raise ValueError(f"governance.escalation_funnel_role references unknown role {esc_role!r}")


def load_team_pack(team_dir: Path) -> LoadedTeamPack:
    """Load and cross-validate a declarative Team Pack directory."""
    resolved = team_dir.resolve()
    manifest_path = resolved / "team.toml"
    if not manifest_path.is_file():
        raise ValueError(f"Team manifest not found: {manifest_path}")

    raw = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    if not _is_schema_one(raw.get("schema")):
        raise ValueError(f"Unsupported team schema in {manifest_path}")

    team_id = str(raw.get("id") or "").strip()
    if not _ROLE_SLUG_RE.fullmatch(team_id):
        raise ValueError(f"Invalid team id {team_id!r} in {manifest_path}")
    team_name = str(raw.get("name") or "").strip()
    if not team_name:
        raise ValueError(f"Team manifest {manifest_path} must declare a non-empty name")
    version = str(raw.get("version") or "0.1.0").strip()

    charter = _load_charter(resolved, str(raw.get("charter") or "charter").strip())
    role_slugs = _str_list(raw.get("roles"), "roles")
    if not role_slugs:
        raise ValueError(f"Team manifest {manifest_path} must declare at least one role")
    if len(set(role_slugs)) != len(role_slugs):
        raise ValueError(f"Team manifest {manifest_path} contains duplicate role slugs")

    roles = {slug: _load_role(resolved, slug) for slug in role_slugs}
    _validate_role_refs(roles, charter)

    work_plane = dict(raw.get("work_plane") or {})
    governance = dict(raw.get("governance") or {})
    _validate_work_plane_and_governance(work_plane, governance, roles)
    sweeps = _validate_sweeps(raw.get("sweeps"), roles)

    parity_spec: ParitySpec | None = None
    parity_rel = raw.get("parity_spec")
    if parity_rel is not None:
        if not isinstance(parity_rel, str) or not parity_rel.strip():
            raise ValueError(f"parity_spec in {manifest_path} must be a non-empty relative path string")
        parity_path = _resolve_within(resolved, parity_rel.strip(), "parity_spec")
        parity_spec = load_parity_spec(parity_path)

    return LoadedTeamPack(
        id=team_id,
        name=team_name,
        version=version,
        team_dir=resolved,
        charter=charter,
        repos=_str_list(raw.get("repos"), "repos"),
        work_plane=work_plane,
        execution_tiers=dict(raw.get("execution_tiers") or {}),
        release_channels=dict(raw.get("release_channels") or {}),
        governance=governance,
        surfaces=dict(raw.get("surfaces") or {}),
        sweeps=sweeps,
        roles=roles,
        parity_spec=parity_spec,
        raw=raw,
    )


def validate_team_pack(team_dir: Path) -> list[str]:
    """Validate a Team Pack directory and return a list of error messages (empty if valid)."""
    try:
        load_team_pack(team_dir)
    except Exception as exc:
        return [str(exc)]
    return []


def render_role_instructions(
    team: LoadedTeamPack,
    role_slug: str,
    variables: dict[str, str] | None = None,
    *,
    include_charter: bool = True,
) -> str:
    """Render a role's Markdown instructions with optional Charter Vision & owned contracts."""
    if role_slug not in team.roles:
        raise ValueError(f"Unknown role {role_slug!r} in team {team.id!r}")
    role = team.roles[role_slug]
    vars_map = dict(variables or {})
    vars_map.setdefault("team_id", team.id)
    vars_map.setdefault("team_name", team.name)
    vars_map.setdefault("role_slug", role.slug)
    vars_map.setdefault("role_name", role.name)

    chunks: list[str] = [
        substitute_vars(role.instructions_path.read_text(encoding="utf-8").strip(), vars_map)
    ]
    if include_charter:
        vision_text = substitute_vars(team.charter.vision_path.read_text(encoding="utf-8").strip(), vars_map)
        chunks.append(f"---\n\n## Charter Vision\n\n{vision_text}")
        for contract_name in role.charter_contracts:
            c_path = team.charter.contracts[contract_name]
            c_text = substitute_vars(c_path.read_text(encoding="utf-8").strip(), vars_map)
            chunks.append(f"---\n\n## Governing Contract: `{contract_name}`\n\n{c_text}")

    return "\n\n".join(chunks).strip() + "\n"


def team_summary_dict(team: LoadedTeamPack) -> dict[str, Any]:
    """Return a clean JSON-serializable summary of a loaded Team Pack."""
    summary: dict[str, Any] = {
        "id": team.id,
        "name": team.name,
        "version": team.version,
        "team_dir": str(team.team_dir),
        "repos": list(team.repos),
        "work_plane": dict(team.work_plane),
        "charter": {
            "vision": str(team.charter.vision_path.relative_to(team.team_dir)),
            "contracts": sorted(team.charter.contracts.keys()),
        },
        "sweeps": [
            {"id": s["id"], "owner": s["owner"], "cadence": s.get("cadence", ""), "resolve_eligible": bool(s.get("resolve_eligible", False))}
            for s in team.sweeps
        ],
        "roles": [
            {
                "slug": r.slug,
                "name": r.name,
                "routing_role": r.routing_role,
                "checked_by": list(r.checked_by),
                "charter_contracts": list(r.charter_contracts),
                "can_veto": r.can_veto,
                "can_escalate_to_human": r.can_escalate_to_human,
                "resolve_handback_eligible": r.resolve_handback_eligible,
            }
            for r in team.roles.values()
        ],
    }
    if team.parity_spec is not None:
        summary["parity_spec"] = {
            "id": team.parity_spec.id,
            "path": str(team.parity_spec.spec_path.relative_to(team.team_dir)),
            "surfaces": len(team.parity_spec.surfaces),
            "journeys": len(team.parity_spec.journeys),
        }
    return summary

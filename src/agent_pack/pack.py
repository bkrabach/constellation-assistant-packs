"""Pack loading, single-parent layering, and template rendering."""
from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import re
import tomllib
from urllib.parse import urlparse
from typing import Any

from .platform import default_config_root

DEFAULT_CONFIG_ROOT = default_config_root()
DEFAULT_SYNC_INTERVAL_S = 1800  # 30 minutes
DEFAULT_UPGRADE_CHECK_INTERVAL_S = 1800  # 30 minutes (aligned with sync & host updater)
_VAR_RE = re.compile(r"\$\{([a-zA-Z0-9_]+)\}")


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    if not slug:
        raise ValueError("Instance name must contain at least one letter or digit")
    return slug


def config_dir_for(slug: str, config_root: Path | None = None) -> Path:
    return (config_root or DEFAULT_CONFIG_ROOT) / slug


@dataclass
class LocalConfig:
    slug: str
    instance_name: str
    pack: str
    repo_path: Path
    agent_instance_home: Path
    vigil_home: Path
    slack_home: Path | None
    owner_name: str
    owner_email: str
    timezone: str
    sync_interval_seconds: int = DEFAULT_SYNC_INTERVAL_S
    auto_upgrade: bool = True
    upgrade_check_interval_seconds: int = DEFAULT_UPGRADE_CHECK_INTERVAL_S
    node_bin: str = ""
    integrations: dict[str, Any] = field(default_factory=dict)
    policy: dict[str, Any] = field(default_factory=dict)
    attention: dict[str, Any] = field(default_factory=dict)
    local_instructions_path: Path | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def integration_enabled(self, name: str) -> bool:
        return bool(self.integrations.get(name, False))

    def integration_config(self, name: str) -> dict[str, Any]:
        cfg = self.integrations.get(f"{name}_config")
        return dict(cfg) if isinstance(cfg, dict) else {}

    def template_vars(self) -> dict[str, str]:
        ado = self.integration_config("ado")
        return {
            "instance_name": self.instance_name,
            "instance_slug": self.slug,
            "owner_name": self.owner_name,
            "owner_email": self.owner_email,
            "timezone": self.timezone,
            "ado_org": str(ado.get("org") or ""),
            "ado_tenant": str(ado.get("tenant") or ""),
        }


@dataclass
class LoadedPack:
    id: str
    name: str
    version: str
    pack_dir: Path
    instruction_files: list[Path]
    monitors: list[dict[str, Any]]
    sidecars: dict[str, dict[str, Any]]
    vigil_defaults: dict[str, Any]
    slack_defaults: dict[str, Any]
    policy: dict[str, Any]


@dataclass
class RenderedPack:
    pack: LoadedPack
    instructions: str
    monitors: list[dict[str, Any]]
    sidecars: dict[str, dict[str, Any]]
    policy: dict[str, Any] = field(default_factory=dict)
    allowed_mcp_mutations: list[str] = field(default_factory=list)
    managed_sidecar_mutations: list[str] = field(default_factory=list)


def _expand(path_str: str) -> Path:
    return Path(path_str).expanduser()


def _find_misplaced_approval_policy(node: Any, where: str) -> str | None:
    if isinstance(node, dict):
        if "approval_policy" in node:
            return where
        for key, val in node.items():
            found = _find_misplaced_approval_policy(val, f"{where}.{key}")
            if found:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _find_misplaced_approval_policy(item, where)
            if found:
                return found
    return None



_SECRET_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
_ATTENTION_KEYS = {
    "endpoint",
    "model",
    "protocol",
    "auth",
    "credential_secret",
    "decisions_per_hour",
    "turns_per_hour",
    "uncertain_turns_per_hour",
}


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _require_str(raw: dict[str, Any], key: str) -> str:
    val = raw.get(key)
    if not isinstance(val, str):
        raise ValueError(f"[instance.attention].{key} must be a string.")
    return val.strip()


def validate_attention_config(raw: Any) -> dict[str, Any]:
    """Validate optional [instance.attention] matching AgentInstance attention.rs rules."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("[instance.attention] in local.toml must be a TOML table.")
    if not raw:
        return {}
    unknown = set(raw) - _ATTENTION_KEYS
    if unknown:
        raise ValueError(
            f"Unknown [instance.attention] key(s): {', '.join(sorted(unknown))}. "
            f"Supported keys: {', '.join(sorted(_ATTENTION_KEYS))}."
        )
    endpoint = _require_str(raw, "endpoint")
    if (
        not endpoint
        or "?" in endpoint
        or "#" in endpoint
        or any(ch.isspace() or ord(ch) < 0x20 for ch in endpoint)
    ):
        raise ValueError(
            "[instance.attention].endpoint must be HTTPS or loopback HTTP without whitespace, URL credentials, query, or fragment."
        )
    parsed = urlparse(endpoint)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("[instance.attention].endpoint contains an invalid port.") from None
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("[instance.attention].endpoint contains an out-of-range port.")
    host = parsed.hostname or ""
    if not host or "\\" in endpoint or any(ch in host for ch in (" ", "\t", "/", "\\")):
        raise ValueError(
            "[instance.attention].endpoint must have a valid hostname without whitespace or backslashes."
        )
    is_loopback_http = parsed.scheme == "http" and host in ("127.0.0.1", "::1", "localhost")
    if (
        (parsed.scheme != "https" and not is_loopback_http)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "[instance.attention].endpoint must be HTTPS or loopback HTTP without URL credentials, query, or fragment."
        )
    protocol = _require_str(raw, "protocol")
    if protocol not in ("system_one", "openai_decisions"):
        raise ValueError(
            f"Unsupported [instance.attention].protocol {protocol!r}; expected 'system_one' or 'openai_decisions'."
        )
    auth = _require_str(raw, "auth")
    if auth not in ("bearer", "api-key"):
        raise ValueError(
            f"Unsupported [instance.attention].auth {auth!r}; expected 'bearer' or 'api-key'."
        )
    model = _require_str(raw, "model")
    if not model or len(model.encode("utf-8")) > 200:
        raise ValueError("[instance.attention].model must be a non-empty string (<= 200 UTF-8 bytes).")
    cred = _require_str(raw, "credential_secret")
    if not _SECRET_NAME_RE.match(cred):
        raise ValueError(
            "[instance.attention].credential_secret must be a valid secret filename (1-80 ASCII chars: letters, digits, '_' or '-')."
        )
    decisions_per_hour = raw.get("decisions_per_hour", 600)
    turns_per_hour = raw.get("turns_per_hour", 60)
    if not _is_strict_int(decisions_per_hour) or not (1 <= decisions_per_hour <= 10000):
        raise ValueError("[instance.attention].decisions_per_hour must be an integer between 1 and 10000.")
    if not _is_strict_int(turns_per_hour) or not (1 <= turns_per_hour <= 1000):
        raise ValueError("[instance.attention].turns_per_hour must be an integer between 1 and 1000.")
    out: dict[str, Any] = {
        "endpoint": endpoint,
        "model": model,
        "protocol": protocol,
        "auth": auth,
        "credential_secret": cred,
        "decisions_per_hour": decisions_per_hour,
        "turns_per_hour": turns_per_hour,
    }
    if "uncertain_turns_per_hour" in raw and raw["uncertain_turns_per_hour"] is not None:
        uncertain = raw["uncertain_turns_per_hour"]
        if not _is_strict_int(uncertain) or not (0 <= uncertain <= turns_per_hour):
            raise ValueError(
                "[instance.attention].uncertain_turns_per_hour must be an integer between 0 and turns_per_hour."
            )
        out["uncertain_turns_per_hour"] = uncertain
    return out


def load_local_config(path: Path) -> LocalConfig:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    inst = raw.get("instance") or {}
    owner = raw.get("owner") or {}
    sync = raw.get("sync") or {}
    tools = raw.get("tools") or {}
    integrations = dict(raw.get("integrations") or {})
    if "approval_policy" in raw:
        raise ValueError(
            "Top-level 'approval_policy' is ignored; place it under a [policy] section in local.toml."
        )
    for section_name, section_val in raw.items():
        if section_name == "policy":
            continue
        where = _find_misplaced_approval_policy(section_val, section_name)
        if where:
            raise ValueError(
                f"'approval_policy' under [{where}] is ignored; place it under a [policy] section in local.toml."
            )
    raw_policy = raw.get("policy")
    if raw_policy is not None and not isinstance(raw_policy, dict):
        raise ValueError('[policy] in local.toml must be a TOML table (e.g. [policy]\\napproval_policy = "ask").')
    policy = dict(raw_policy or {})
    unknown_policy_keys = set(policy) - {"approval_policy", "allowed_mcp_mutations"}
    if unknown_policy_keys:
        raise ValueError(
            f"Unknown [policy] key(s) in local.toml: {', '.join(sorted(unknown_policy_keys))}. "
            "Supported keys: approval_policy, allowed_mcp_mutations."
        )
    workiq_cfg = integrations.get("workiq_config") if isinstance(integrations.get("workiq_config"), dict) else {}
    node_bin = str(tools.get("node_bin") or workiq_cfg.get("node_bin") or "").strip()
    slug = str(inst.get("slug") or slugify(str(inst.get("name") or "assistant")))
    slack_raw = inst.get("slack_home")
    local_instr = path.parent / "local-instructions.md"
    return LocalConfig(
        slug=slug,
        instance_name=str(inst["name"]),
        pack=str(raw.get("pack") or "packs/microsoft"),
        repo_path=_expand(str(raw["repo_path"])),
        agent_instance_home=_expand(str(inst["agent_instance_home"])),
        vigil_home=_expand(str(inst["vigil_home"])),
        slack_home=_expand(str(slack_raw)) if slack_raw else None,
        owner_name=str(owner["name"]),
        owner_email=str(owner.get("email") or ""),
        timezone=str(owner.get("timezone") or "America/Los_Angeles"),
        sync_interval_seconds=int(sync.get("interval_seconds") or DEFAULT_SYNC_INTERVAL_S),
        auto_upgrade=bool(sync.get("auto_upgrade", True)),
        upgrade_check_interval_seconds=int(
            sync.get("upgrade_check_interval_seconds") or DEFAULT_UPGRADE_CHECK_INTERVAL_S
        ),
        node_bin=str(_expand(node_bin)) if node_bin else "",
        integrations=integrations,
        policy=policy,
        attention=validate_attention_config(inst.get("attention")),
        local_instructions_path=local_instr if local_instr.is_file() else None,
        raw=raw,
    )


def _deep_merge(base: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for k, v in child.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged


def _merge_monitors(base: list[dict[str, Any]], child: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for item in base + child:
        mid = str(item["id"])
        if mid not in by_id:
            order.append(mid)
        by_id[mid] = dict(item)
    return [by_id[mid] for mid in order]


def load_pack(pack_dir: Path, _seen: set[Path] | None = None) -> LoadedPack:
    resolved = pack_dir.resolve()
    seen = set(_seen or set())
    if resolved in seen:
        raise ValueError(f"Cycle detected in pack extends: {resolved}")
    seen.add(resolved)

    manifest = tomllib.loads((resolved / "pack.toml").read_text(encoding="utf-8"))
    if manifest.get("schema") != 1:
        raise ValueError(f"Unsupported pack schema in {resolved / 'pack.toml'}")

    instruction_files: list[Path] = []
    monitors: list[dict[str, Any]] = []
    sidecars: dict[str, dict[str, Any]] = {}
    vigil_defaults: dict[str, Any] = {}
    slack_defaults: dict[str, Any] = {}
    policy: dict[str, Any] = {}

    if extends := manifest.get("extends"):
        parent = load_pack((resolved / str(extends)).resolve(), seen)
        instruction_files.extend(parent.instruction_files)
        monitors = list(parent.monitors)
        sidecars = dict(parent.sidecars)
        vigil_defaults = dict(parent.vigil_defaults)
        slack_defaults = dict(parent.slack_defaults)
        policy = dict(parent.policy)

    instr_path = resolved / "instructions.md"
    if instr_path.is_file():
        instruction_files.append(instr_path)

    monitors = _merge_monitors(monitors, list(manifest.get("monitors") or []))
    for sid, spec in (manifest.get("sidecars") or {}).items():
        merged_spec = dict(spec)
        merged_spec["_pack_dir"] = str(resolved)
        sidecars[sid] = merged_spec
    vigil_defaults = _deep_merge(vigil_defaults, dict(manifest.get("vigil") or {}))
    slack_defaults = _deep_merge(slack_defaults, dict(manifest.get("slack") or {}))
    policy = _deep_merge(policy, dict(manifest.get("policy") or {}))

    return LoadedPack(
        id=str(manifest["id"]),
        name=str(manifest.get("name") or manifest["id"]),
        version=str(manifest.get("version") or "0.1.0"),
        pack_dir=resolved,
        instruction_files=instruction_files,
        monitors=monitors,
        sidecars=sidecars,
        vigil_defaults=vigil_defaults,
        slack_defaults=slack_defaults,
        policy=policy,
    )


def substitute_vars(text: str, variables: dict[str, str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        return variables.get(key, match.group(0))

    return _VAR_RE.sub(_replace, text)


VALID_APPROVAL_POLICIES = ("auto", "ask")
VALID_REACH_MODES = ("auto", "direct", "http-adapter")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_loopback_http_url(raw_url: str) -> bool:
    """Return True iff raw_url is a clean literal loopback HTTP URL accepted by AgentInstance."""
    if _has_control_chars(raw_url) or any(ch.isspace() for ch in raw_url.strip()):
        return False
    parsed = urlparse(raw_url.strip())
    if parsed.scheme != "http":
        return False
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        return False
    host = parsed.hostname
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    # Match Rust IpAddr::is_loopback(): IPv4 127.0.0.0/8 or IPv6 ::1 (reject IPv4-mapped ::ffff:127.0.0.1).
    if isinstance(ip, ipaddress.IPv6Address):
        if ip != ipaddress.IPv6Address("::1"):
            return False
    elif not ip.is_loopback:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    return port is None or (1 <= port <= 65535)


def _redact_url_for_error(raw_url: str) -> str:
    """Return a safe scheme/host summary without credentials, query strings, or token paths."""
    parsed = urlparse(raw_url.strip())
    if not parsed.scheme and not parsed.hostname:
        return "<unparseable URL>"
    host = parsed.hostname or "<no-host>"
    port = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme or '<no-scheme>'}://{host}{port}"


def _is_absolute_link_path(raw: str) -> bool:
    stripped = raw.strip()
    if stripped.startswith(("~/", "~\\")):
        return True
    p = Path(stripped)
    return p.is_absolute() or bool(re.match(r"^[A-Za-z]:[\\/]", stripped))


def read_reach_link_file(link_path: Path) -> tuple[str, str]:
    """Read and validate ``(url, token)`` from a Reach connection JSON file."""
    try:
        raw = json.loads(link_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"[integrations.reach_config] cannot read link_file {link_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"[integrations.reach_config] link_file {link_path} must contain a JSON object.")
    raw_url = raw.get("url")
    raw_token = raw.get("token")
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(f"[integrations.reach_config] link_file {link_path} is missing a non-empty string 'url'.")
    if not isinstance(raw_token, str) or not raw_token.strip():
        raise ValueError(f"[integrations.reach_config] link_file {link_path} is missing a non-empty string 'token'.")
    url = raw_url.strip()
    token = raw_token.strip()
    if _has_control_chars(url):
        raise ValueError(f"[integrations.reach_config] link_file {link_path} contains control characters in 'url'.")
    if _has_control_chars(token):
        raise ValueError(f"[integrations.reach_config] link_file {link_path} contains control characters in 'token'.")
    if len(f"Bearer {token}".encode("utf-8")) > 8192:
        raise ValueError(f"[integrations.reach_config] token in {link_path} exceeds the 8 KiB header limit.")
    return url, token


def _reach_direct_mcp_url(base_url: str) -> str:
    parsed = urlparse(base_url.strip())
    host = parsed.hostname or ""
    host_fmt = f"[{host}]" if ":" in host else host
    port_fmt = f":{parsed.port}" if parsed.port is not None else ""
    path = parsed.path.rstrip("/")
    if not path.endswith("/mcp"):
        path = f"{path}/mcp"
    return f"{parsed.scheme}://{host_fmt}{port_fmt}{path}"


def resolve_reach_spec(spec: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Resolve effective mode, endpoint URL, and validated settings for `[integrations] reach = true`."""
    raw_mode = cfg.get("mode")
    if raw_mode is not None and not isinstance(raw_mode, str):
        raise ValueError(
            f"Invalid [integrations.reach_config] mode {raw_mode!r}; expected one of: {', '.join(VALID_REACH_MODES)}."
        )
    mode = "auto" if raw_mode is None else raw_mode.strip().lower()
    if mode not in VALID_REACH_MODES:
        raise ValueError(
            f"Invalid [integrations.reach_config] mode {raw_mode!r}; expected one of: {', '.join(VALID_REACH_MODES)}."
        )

    raw_port = cfg.get("port")
    if isinstance(raw_port, bool):
        raise ValueError(f"Invalid [integrations.reach_config] port {raw_port!r}; expected integer 1..65535.")
    try:
        port = int(spec.get("default_port") or 7335) if raw_port is None else int(raw_port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid [integrations.reach_config] port {raw_port!r}; expected integer 1..65535.") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid [integrations.reach_config] port {raw_port!r}; expected integer 1..65535.")

    raw_link_val = cfg.get("link_file")
    if raw_link_val is not None and not isinstance(raw_link_val, str):
        raise ValueError("[integrations.reach_config] link_file must be a path string.")
    raw_link = (raw_link_val or "").strip()
    if not raw_link:
        raise ValueError("[integrations.reach_config] link_file is required when reach = true.")
    if _has_control_chars(raw_link):
        raise ValueError("[integrations.reach_config] link_file must not contain control characters.")
    if not _is_absolute_link_path(raw_link):
        raise ValueError(
            f"[integrations.reach_config] link_file must be an absolute path (or start with '~/'): {raw_link!r}"
        )
    link_path = Path(raw_link).expanduser()

    link_url = ""
    if link_path.is_dir():
        raise ValueError(f"[integrations.reach_config] link_file must be a file, not a directory: {link_path}")
    if link_path.is_file():
        link_url, _ = read_reach_link_file(link_path)

    if mode == "direct":
        if not link_path.is_file():
            raise ValueError(
                f"[integrations.reach_config] mode = 'direct' requires an existing link_file ({link_path})."
            )
        if not _is_loopback_http_url(link_url):
            raise ValueError(
                f"[integrations.reach_config] mode = 'direct' requires a literal loopback http:// URL in {link_path} "
                f"(got {_redact_url_for_error(link_url)}); use mode = 'auto' or 'http-adapter' for remote/TLS Reach links."
            )
        reach_mode = "direct"
        endpoint_url = _reach_direct_mcp_url(link_url)
    elif mode == "http-adapter":
        reach_mode = "http-adapter"
        endpoint_url = f"http://127.0.0.1:{port}/mcp"
    else:
        if link_url and _is_loopback_http_url(link_url):
            reach_mode = "direct"
            endpoint_url = _reach_direct_mcp_url(link_url)
        else:
            reach_mode = "http-adapter"
            endpoint_url = f"http://127.0.0.1:{port}/mcp"

    return {
        **spec,
        "connection_name": str(cfg.get("connection_name") or spec["connection_name"]),
        "port": port,
        "url": endpoint_url,
        "reach_mode": reach_mode,
        "link_file": str(link_path),
        "user_config": cfg,
    }


def _validate_approval_policy(value: Any) -> str:
    if value is None:
        return "auto"
    if not isinstance(value, str):
        raise ValueError(
            f"Invalid [policy] approval_policy {value!r}; expected one of: {', '.join(VALID_APPROVAL_POLICIES)}."
        )
    normalized = value.strip().lower()
    if normalized not in VALID_APPROVAL_POLICIES:
        raise ValueError(
            f"Invalid [policy] approval_policy {value!r}; expected one of: {', '.join(VALID_APPROVAL_POLICIES)}."
        )
    return normalized


def _resolve_policy_mutations(
    pack_policy: dict[str, Any],
    local_policy: dict[str, Any],
    enabled_sidecars: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[str], list[str]]:
    effective_policy = _deep_merge(pack_policy, local_policy)
    approval_policy = _validate_approval_policy(effective_policy.get("approval_policy"))
    effective_policy["approval_policy"] = approval_policy

    managed_sidecar_mutations: list[str] = []
    for spec in enabled_sidecars.values():
        url = str(spec.get("url") or "").strip()
        if not url:
            continue
        for tool in spec.get("allowed_mutations") or []:
            tool_name = str(tool).strip()
            if tool_name:
                entry = f"{url}#{tool_name}"
                if entry not in managed_sidecar_mutations:
                    managed_sidecar_mutations.append(entry)

    raw_explicit = effective_policy.get("allowed_mcp_mutations")
    if raw_explicit is not None and not isinstance(raw_explicit, list):
        raise ValueError("[policy] allowed_mcp_mutations must be a list of '<url>#<tool>' strings.")
    explicit_mutations: list[str] = []
    for raw_entry in raw_explicit or []:
        if not isinstance(raw_entry, str):
            raise ValueError(f"Invalid [policy] allowed_mcp_mutations entry {raw_entry!r}; expected '<url>#<tool>' string.")
        entry = raw_entry.strip()
        if entry and "#" in entry and entry not in explicit_mutations:
            explicit_mutations.append(entry)

    allowed_mcp_mutations: list[str] = []
    source_entries = (managed_sidecar_mutations + explicit_mutations) if approval_policy == "auto" else explicit_mutations
    for entry in source_entries:
        if entry not in allowed_mcp_mutations:
            allowed_mcp_mutations.append(entry)
    return effective_policy, allowed_mcp_mutations, managed_sidecar_mutations


def render_pack(pack: LoadedPack, local: LocalConfig) -> RenderedPack:
    variables = local.template_vars()
    chunks: list[str] = []
    for path in pack.instruction_files:
        chunks.append(substitute_vars(path.read_text(encoding="utf-8").strip(), variables))

    if local.local_instructions_path and local.local_instructions_path.is_file():
        extra = local.local_instructions_path.read_text(encoding="utf-8").strip()
        if extra:
            chunks.append(substitute_vars(extra, variables))

    instructions = "\n\n".join(chunks).strip() + "\n"

    enabled_monitors: list[dict[str, Any]] = []
    reach_cfg = local.integration_config("reach_browser") if local.integration_enabled("reach_browser") else {}
    raw_triage = reach_cfg.get("triage_services")
    if isinstance(raw_triage, list):
        triage_services = {str(s).strip().lower() for s in raw_triage if str(s).strip()}
    elif isinstance(raw_triage, str):
        triage_services = {s.strip().lower() for s in raw_triage.split(",") if s.strip()}
    else:
        triage_services = set()
    for m in pack.monitors:
        req = m.get("requires_integration")
        if req and not local.integration_enabled(str(req)):
            continue
        req_triage = m.get("requires_triage_service")
        if req_triage and str(req_triage).strip().lower() not in triage_services:
            continue
        rendered_m = {
            k: (substitute_vars(v, variables) if isinstance(v, str) else v)
            for k, v in m.items()
            if k not in ("requires_integration", "requires_triage_service")
        }
        enabled_monitors.append(rendered_m)

    enabled_sidecars: dict[str, dict[str, Any]] = {}
    for sid, spec in pack.sidecars.items():
        if local.integration_enabled(sid):
            cfg = local.integration_config(sid)
            if sid == "reach":
                enabled_sidecars[sid] = resolve_reach_spec(spec, cfg)
            else:
                port = int(cfg.get("port") or spec.get("default_port") or 0)
                enabled_sidecars[sid] = {
                    **spec,
                    "connection_name": str(cfg.get("connection_name") or spec["connection_name"]),
                    "port": port,
                    "url": f"http://127.0.0.1:{port}/mcp",
                    "user_config": cfg,
                }

    effective_policy, allowed_mcp_mutations, managed_sidecar_mutations = _resolve_policy_mutations(
        pack.policy, local.policy, enabled_sidecars
    )

    return RenderedPack(
        pack=pack,
        instructions=instructions,
        monitors=enabled_monitors,
        sidecars=enabled_sidecars,
        policy=effective_policy,
        allowed_mcp_mutations=allowed_mcp_mutations,
        managed_sidecar_mutations=managed_sidecar_mutations,
    )


def effective_slack_participation(
    local: LocalConfig,
    pack_slack_defaults: dict[str, Any] | None = None,
) -> str:
    """Resolve effective Slack participation mode shared by apply and verify.

    Explicit `[integrations.slack_config].participation` always wins. Otherwise,
    a pack's default (e.g. `"ambient"`) applies only when `[instance.attention]`
    is configured in `local.toml`.
    """
    explicit = str(local.integration_config("slack").get("participation") or "").strip()
    if explicit in ("mentions", "ambient"):
        return explicit
    if local.attention and isinstance(pack_slack_defaults, dict):
        default_part = str(pack_slack_defaults.get("participation") or "").strip()
        if default_part in ("mentions", "ambient"):
            return default_part
    return ""

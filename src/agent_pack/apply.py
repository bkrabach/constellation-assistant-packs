"""Idempotent reconciliation of rendered pack state onto a local Constellation installation."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import platform as py_platform
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import Any, Callable
from urllib.parse import urlparse

from .node_runtime import (
    MIN_NODE_MAJOR,
    ConfiguredNodeProbe,
    ResolvedNode,
    _is_absolute_path,
    is_executable_file,
    is_valid_executable_path,
    probe_configured_node_version,
    resolve_npm_for_node,
    resolve_trusted_node,
)
from .pack import (
    LocalConfig,
    RenderedPack,
    config_dir_for,
    effective_slack_participation,
    load_local_config,
    load_pack,
    read_reach_link_file,
    render_pack,
)
from .platform import (
    default_env_path,
    default_reach_bin,
    default_service_dir,
    default_workiq_bridge_bin,
    detect_platform,
)
from .services import ServiceDef, reconcile_services, to_launchd_plist

MONITOR_START = "# --- agent-pack managed monitors (start) ---"
MONITOR_END = "# --- agent-pack managed monitors (end) ---"
GITHUB_START = "# --- agent-pack managed github (start) ---"
GITHUB_END = "# --- agent-pack managed github (end) ---"


@dataclass
class ApplyResult:
    slug: str
    pack_id: str
    pack_version: str
    changed_files: list[str] = field(default_factory=list)
    restarted_services: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    incomplete: bool = False


def _private_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> bool:
    """Write bytes atomically with private POSIX permissions; return True if content changed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_bytes() == data:
        if os.name == "posix" and (path.stat().st_mode & 0o777) != mode:
            os.chmod(path, mode)
        return False
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    if os.name == "posix":
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
    else:
        tmp.write_bytes(data)
    os.replace(tmp, path)
    return True


def _strip_auth_newlines(auth_path: Path) -> None:
    """Ensure *-auth files have no trailing CR/LF (AgentInstance rejects \\r/\\n in header_secrets)."""
    if auth_path.is_file():
        raw = auth_path.read_bytes()
        clean = raw.strip(b"\r\n")
        if clean != raw or (os.name == "posix" and (auth_path.stat().st_mode & 0o777) != 0o600):
            _private_write_bytes(auth_path, clean, 0o600)


def _ensure_bearer_secrets(secrets_dir: Path, token_name: str, auth_name: str) -> None:
    token_path = secrets_dir / token_name
    auth_path = secrets_dir / auth_name
    token = token_path.read_text(encoding="utf-8").strip() if token_path.is_file() else ""
    if not token:
        token = secrets.token_hex(32)
        _private_write_bytes(token_path, (token + "\n").encode("utf-8"), 0o600)
    elif os.name == "posix" and (token_path.stat().st_mode & 0o777) != 0o600:
        os.chmod(token_path, 0o600)
    _private_write_bytes(auth_path, f"Bearer {token}".encode("utf-8"), 0o600)


def _sidecar_secret_names(sid: str) -> tuple[str, str]:
    mapping = {
        "workiq": ("workiq-bridge-token", "workiq-bridge-auth"),
        "google_workspace": ("google-workspace-token", "google-workspace-auth"),
        "microsoft_personal": ("microsoft-personal-token", "microsoft-personal-auth"),
        "dev_relay": ("dev-relay-token", "dev-relay-auth"),
        "reach": ("reach-mcp-token", "reach-auth"),
        "reach_browser": ("reach-guard-token", "reach-browser-auth"),
        "ado": ("ado-mcp-token", "ado-mcp-auth"),
        "azure_readonly": ("azure-mcp-token", "azure-mcp-auth"),
    }
    return mapping.get(sid, (f"{sid}-token", f"{sid}-auth"))


def _instance_bin(agent_instance_home: Path) -> Path:
    return agent_instance_home / "bin" / ("agent-instance.exe" if sys.platform == "win32" else "agent-instance")


def _get_live_instance_config(agent_instance_home: Path) -> dict[str, Any] | None:
    exe = _instance_bin(agent_instance_home)
    if not exe.is_file():
        return None
    try:
        proc = subprocess.run(
            [str(exe), "--home", str(agent_instance_home), "api", "GET", "/api/v1/config"],
            capture_output=True, text=True, timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            doc = json.loads(proc.stdout)
            if isinstance(doc, dict) and isinstance(doc.get("config"), dict):
                return doc
    except subprocess.TimeoutExpired:
        return {"_timeout": True}
    except Exception:
        pass
    return None


def _put_live_instance_config(agent_instance_home: Path, expected_revision: int, cfg: dict[str, Any]) -> dict[str, Any] | None:
    exe = _instance_bin(agent_instance_home)
    if not exe.is_file():
        return None
    payload = json.dumps({"expected_revision": expected_revision, "config": cfg}, indent=2).encode("utf-8")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "config-update.json"
        _private_write_bytes(tmp, payload, 0o600)
        try:
            proc = subprocess.run(
                [str(exe), "--home", str(agent_instance_home), "api", "PUT", "/api/v1/config", "--file", str(tmp)],
                capture_output=True, text=True, timeout=10,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return json.loads(proc.stdout)
        except Exception:
            pass
    return None


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_str_list(values: list[str]) -> str:
    return "[" + ", ".join(_toml_str(v) for v in values) + "]"


def _system_ca_bundle_path(exclude: Path | None = None) -> Path | None:
    """Locate the host's public root CA bundle so appending local CA never breaks outbound HTTPS."""
    excluded = exclude.resolve() if exclude is not None else None
    candidates: list[Path] = []
    default_ca = ssl.get_default_verify_paths().cafile
    if default_ca:
        candidates.append(Path(default_ca))
    for p in (
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
    ):
        candidates.append(Path(p))
    for c in candidates:
        if c.is_file() and c.stat().st_size > 0:
            if excluded is not None and c.resolve() == excluded:
                continue
            return c
    return None


def _ensure_combined_ca_bundle(local: LocalConfig) -> Path | None:
    """Build `<agent_instance_home>/tls/combined-ca-bundle.pem` = system CAs + instance root-ca.crt."""
    root_ca = local.agent_instance_home / "tls" / "root-ca.crt"
    if not root_ca.is_file():
        return None
    bundle = local.agent_instance_home / "tls" / "combined-ca-bundle.pem"
    sys_ca = _system_ca_bundle_path(exclude=bundle)
    if sys_ca is None:
        return None
    combined = sys_ca.read_bytes().rstrip(b"\r\n") + b"\n" + root_ca.read_bytes().strip(b"\r\n") + b"\n"
    _private_write_bytes(bundle, combined, 0o600)
    return bundle


def _is_loopback_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower().strip("[]")
        return host in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def _compute_instance_config_update(
    doc: dict[str, Any],
    local: LocalConfig,
    rendered: RenderedPack,
    all_pack_connection_names: set[str],
    cfg_path: Path,
    notes: list[str] | None = None,
    previously_managed_connections: set[str] | None = None,
) -> tuple[dict[str, Any], bool]:
    cfg = doc.get("config")
    if not isinstance(cfg, dict):
        raise ValueError(f"Unexpected config.json structure in {cfg_path}")

    secrets_dir = local.agent_instance_home / "secrets"
    secrets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    changed = False
    if cfg.get("instructions") != rendered.instructions:
        cfg["instructions"] = rendered.instructions
        changed = True

    ca_bundle = _ensure_combined_ca_bundle(local)
    backend = cfg.get("backend")
    if ca_bundle is not None and isinstance(backend, dict):
        env_map = dict(backend.get("env") or {})
        if not env_map.get("SSL_CERT_FILE"):
            env_map["SSL_CERT_FILE"] = str(ca_bundle)
            backend["env"] = env_map
            changed = True

    server = cfg.get("server")
    if isinstance(server, dict) and not server.get("public_url") and server.get("port"):
        server["public_url"] = f"https://127.0.0.1:{int(server['port'])}"
        changed = True

    existing = list(cfg.get("tool_connections") or [])
    enabled_names = {str(spec["connection_name"]) for spec in rendered.sidecars.values()}
    if previously_managed_connections is not None:
        owned_for_removal = previously_managed_connections | enabled_names
    else:
        # Backward compatibility when state.json predates managed_tool_connections:
        # never delete an existing manual `amplifier-reach` connection while `reach` is disabled.
        owned_for_removal = (all_pack_connection_names - {"amplifier-reach"}) | enabled_names
    managed_names = owned_for_removal
    managed_urls = {str(spec["url"]) for spec in rendered.sidecars.values()}
    unmanaged = [
        c for c in existing
        if c.get("name") not in managed_names and c.get("url") not in managed_urls
    ]
    managed: list[dict[str, Any]] = []
    for sid, spec in rendered.sidecars.items():
        tok_name, auth_name = _sidecar_secret_names(sid)
        if sid == "reach" and spec.get("reach_mode") == "direct":
            _, token = read_reach_link_file(Path(str(spec["link_file"])))
            if not token:
                raise ValueError(
                    f"[integrations.reach_config] link_file {spec['link_file']} is missing a non-empty 'token'."
                )
            _private_write_bytes(secrets_dir / auth_name, f"Bearer {token}".encode("utf-8"), 0o600)
        elif sid != "workiq" or not (secrets_dir / auth_name).is_file():
            _ensure_bearer_secrets(secrets_dir, tok_name, auth_name)
        else:
            _strip_auth_newlines(secrets_dir / auth_name)
        managed.append({
            "name": str(spec["connection_name"]),
            "url": str(spec["url"]),
            "header_secrets": {"Authorization": auth_name},
            "optional": bool(spec.get("optional", True)),
        })

    new_connections = unmanaged + managed
    if existing != new_connections:
        cfg["tool_connections"] = new_connections
        changed = True

    if local.attention:
        cred_name = str(local.attention["credential_secret"])
        cred_path = secrets_dir / cred_name
        if cred_path.is_file():
            _strip_auth_newlines(cred_path)
        has_cred = cred_path.is_file() and bool(cred_path.read_bytes().strip())
        if not has_cred:
            if notes is not None:
                notes.append(
                    f"Skipped [instance.attention] in {cfg_path}: missing or empty credential secret {cred_path}. "
                    f"Write the secret (mode 0600) and run `agent-pack apply --instance {local.slug}`."
                )
        elif cfg.get("attention") != local.attention:
            cfg["attention"] = dict(local.attention)
            changed = True
    return cfg, changed


def _reconcile_instance_config(
    local: LocalConfig,
    rendered: RenderedPack,
    all_pack_connection_names: set[str],
    result: ApplyResult,
    *,
    use_live_cli: bool = True,
    previously_managed_connections: set[str] | None = None,
) -> None:
    cfg_path = local.agent_instance_home / "config.json"
    if not cfg_path.is_file():
        result.notes.append(f"Skipped missing AgentInstance config: {cfg_path}")
        return
    disk_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    live_doc = _get_live_instance_config(local.agent_instance_home) if use_live_cli else None

    if isinstance(live_doc, dict) and live_doc.get("_timeout"):
        result.incomplete = True
        result.notes.append(
            f"Live AgentInstance GET /api/v1/config timed out for {cfg_path}; skipped blind disk overwrite."
        )
        return

    if live_doc is not None:
        for attempt in range(2):
            current = live_doc if attempt == 0 else _get_live_instance_config(local.agent_instance_home)
            if current is None or current.get("_timeout"):
                result.incomplete = True
                result.notes.append(
                    f"Live AgentInstance GET /api/v1/config failed on retry for {cfg_path}; skipped blind disk overwrite."
                )
                return
            step_notes: list[str] = []
            cfg, changed = _compute_instance_config_update(
                current,
                local,
                rendered,
                all_pack_connection_names,
                cfg_path,
                notes=step_notes,
                previously_managed_connections=previously_managed_connections,
            )
            if attempt == 0:
                result.notes.extend(step_notes)
            rev_drifted = int(disk_doc.get("revision") or 0) != int(current.get("revision") or 0)
            if not (changed or rev_drifted):
                return
            updated = _put_live_instance_config(
                local.agent_instance_home,
                int(current.get("revision") or 0),
                cfg,
            )
            if updated is not None:
                result.changed_files.append(f"{cfg_path} (live API rev {updated.get('revision')})")
                return
        result.incomplete = True
        result.notes.append(
            "Live AgentInstance PUT /api/v1/config rejected update; skipped blind disk overwrite to preserve concurrent edits."
        )
        return

    doc = disk_doc
    _, changed = _compute_instance_config_update(
        doc,
        local,
        rendered,
        all_pack_connection_names,
        cfg_path,
        notes=result.notes,
        previously_managed_connections=previously_managed_connections,
    )
    if changed:
        doc["revision"] = int(doc.get("revision") or 0) + 1
        data = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        if _private_write_bytes(cfg_path, data, 0o600):
            result.changed_files.append(str(cfg_path))


def _runtime_json_candidates(local: LocalConfig) -> list[Path]:
    raw = [
        local.agent_instance_home / "engine" / "runtime.json",
        local.agent_instance_home / "engine" / "home" / "runtime.json",
        local.vigil_home / "engine" / "home" / "runtime.json",
    ]
    found: list[Path] = []
    seen: set[Path] = set()
    for p in raw:
        if p.is_file():
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(p)
    return found


def _merge_runtime_trust_fields(
    rt: dict[str, Any],
    trust_urls: list[str],
    desired_mutations: list[str],
    previously_owned: list[str],
    previously_owned_readonly: list[str] | None = None,
) -> tuple[bool, list[str], list[str]]:
    """Merge readonly URLs and pack-owned mutation grants into runtime.json.

    Only entries previously added by this pack (`previously_owned` / `previously_owned_readonly`)
    are ever revoked when no longer desired (e.g. sidecar disabled, mode/port changed, or policy
    set to 'ask'). Pre-existing user-added entries are never deleted.
    """
    changed = False
    trusted = list(rt.get("trusted_mcp_readonly_urls") or [])
    prev_ro_list = list(previously_owned_readonly or [])
    prev_ro_set = set(prev_ro_list)
    desired_ro_set = set(trust_urls)
    updated_trusted = [u for u in trusted if u not in prev_ro_set or u in desired_ro_set]
    newly_added_ro: list[str] = []
    for u in trust_urls:
        if u not in updated_trusted:
            updated_trusted.append(u)
            newly_added_ro.append(u)
    if updated_trusted != trusted:
        rt["trusted_mcp_readonly_urls"] = updated_trusted
        changed = True
    next_owned_ro = [u for u in prev_ro_list if u in desired_ro_set and u in updated_trusted]
    next_owned_ro.extend(u for u in newly_added_ro if u not in next_owned_ro)

    existing = list(rt.get("allowed_mcp_mutations") or [])
    prev_owned_set = set(previously_owned)
    desired_set = set(desired_mutations)
    # Revoke only entries the pack previously added that are no longer desired.
    updated = [m for m in existing if m not in prev_owned_set or m in desired_set]
    newly_added: list[str] = []
    for entry in desired_mutations:
        if entry not in updated:
            updated.append(entry)
            newly_added.append(entry)
    if updated != existing:
        rt["allowed_mcp_mutations"] = updated
        changed = True

    # New ownership = previously owned entries still desired + entries newly added now.
    next_owned = [m for m in previously_owned if m in desired_set and m in updated]
    next_owned.extend(m for m in newly_added if m not in next_owned)
    return changed, next_owned, next_owned_ro


def _ensure_acp_token(
    local: LocalConfig,
    rendered: RenderedPack,
    result: ApplyResult,
    *,
    use_live_cli: bool = True,
) -> None:
    """Ensure AgentInstance has a scoped `secrets/acp-token` (`acp`, `tools:use`, `context:owner`).

    Without `secrets/acp-token`, `agent-instance acp` falls back to `control-token` (`admin`),
    which lacks `tools:use` and `context:owner` — silently stripping all `tool_connections`
    and `/context/mcp` tools from ACP sessions.
    """
    if not use_live_cli or not (rendered.sidecars or (local.slack_home and local.slack_home.is_dir())):
        return
    token_path = local.agent_instance_home / "secrets" / "acp-token"
    if token_path.is_file() and token_path.read_text(encoding="utf-8").strip():
        return
    exe = _instance_bin(local.agent_instance_home)
    if not exe.is_file():
        return
    payload = json.dumps({
        "name": "Local default ACP (Tools + Owner Context)",
        "scopes": ["acp", "tools:use", "context:owner"],
        "expires_in_seconds": 31536000,
    }).encode("utf-8")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "token-req.json"
        _private_write_bytes(tmp, payload, 0o600)
        try:
            proc = subprocess.run(
                [str(exe), "--home", str(local.agent_instance_home), "api", "POST", "/api/v1/tokens", "--file", str(tmp)],
                capture_output=True, text=True, timeout=10,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                doc = json.loads(proc.stdout)
                raw_tok = str(doc.get("token") or "").strip()
                raw_id = str(doc.get("id") or "").strip()
                if raw_tok:
                    _private_write_bytes(token_path, raw_tok.encode("utf-8"), 0o600)
                    if raw_id:
                        _private_write_bytes(
                            local.agent_instance_home / "secrets" / "acp-token.id",
                            (raw_id + "\n").encode("utf-8"),
                            0o600,
                        )
                    result.changed_files.append(str(token_path))
                    return
            err = (proc.stderr or "").strip()[:200] or f"exit {proc.returncode}"
            result.notes.append(f"Could not mint scoped secrets/acp-token automatically ({err}).")
            return
        except Exception as exc:
            result.notes.append(f"Could not mint scoped secrets/acp-token automatically: {exc}")
            return


def _reconcile_vigil_tls_env(local: LocalConfig, result: ApplyResult) -> None:
    """Ensure `[runtimes.native.env]` sets `SSL_CERT_FILE` to the combined CA bundle when present."""
    ca_bundle = _ensure_combined_ca_bundle(local)
    vigil_toml = local.vigil_home / "vigil.toml"
    if ca_bundle is None or not vigil_toml.is_file():
        return
    original = vigil_toml.read_text(encoding="utf-8")
    try:
        orig_parsed = tomllib.loads(original)
    except tomllib.TOMLDecodeError as exc:
        result.notes.append(f"Skipped updating SSL_CERT_FILE in {vigil_toml}: invalid TOML ({exc}).")
        return
    native_cfg = (orig_parsed.get("runtimes") or {}).get("native")
    if not isinstance(native_cfg, dict):
        return
    native_env = native_cfg.get("env")
    if isinstance(native_env, dict) and native_env.get("SSL_CERT_FILE"):
        return

    cert_line = f"SSL_CERT_FILE = {_toml_str(str(ca_bundle))}\n"
    section_re = re.compile(r"^(\[runtimes\.native\.env\][ \t]*\r?\n)", re.MULTILINE)
    if section_re.search(original):
        updated = section_re.sub(lambda m: m.group(1) + cert_line, original, count=1)
    elif native_env is not None:
        result.notes.append(
            f"Skipped updating SSL_CERT_FILE in {vigil_toml}: inline runtimes.native.env table preserved."
        )
        return
    else:
        sep = "\n\n" if original and not original.endswith("\n\n") else ""
        if original and original.endswith("\n") and not original.endswith("\n\n"):
            sep = "\n"
        updated = original + sep + "[runtimes.native.env]\n" + cert_line

    try:
        updated_parsed = tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        result.notes.append(f"Skipped updating SSL_CERT_FILE in {vigil_toml}: merged TOML invalid ({exc}).")
        return

    expected = deepcopy(orig_parsed)
    expected.setdefault("runtimes", {}).setdefault("native", {}).setdefault("env", {})["SSL_CERT_FILE"] = str(ca_bundle)
    if updated_parsed != expected:
        result.notes.append(
            f"Skipped updating SSL_CERT_FILE in {vigil_toml}: TOML semantic guard rejected unexpected structure diff."
        )
        return
    if updated != original and _private_write_bytes(vigil_toml, updated.encode("utf-8"), 0o600):
        result.changed_files.append(str(vigil_toml))


def _is_valid_slack_user_id(val: str) -> bool:
    return bool(val) and val[0] in ("U", "W") and len(val) <= 80 and val.isalnum()


def _discover_owner_slack_id(local: LocalConfig, adapter: dict[str, Any]) -> str:
    """Resolve owner Slack user ID from local.toml, existing adapter.json, or exact-team vigil.toml."""
    slack_cfg = local.integration_config("slack")
    for candidate in (
        slack_cfg.get("owner_slack_user_id"),
        (adapter.get("context") or {}).get("owner_slack_user_id"),
    ):
        val = str(candidate or "").strip()
        if _is_valid_slack_user_id(val):
            return val
    team_id = str((adapter.get("slack") or {}).get("team_id") or "").strip()
    if not team_id:
        return ""
    expected_surface = f"slack:{team_id}"
    vigil_toml = local.vigil_home / "vigil.toml"
    if vigil_toml.is_file():
        try:
            parsed = tomllib.loads(vigil_toml.read_text(encoding="utf-8"))
            for ident in (parsed.get("owner") or {}).get("identities") or []:
                if isinstance(ident, dict) and str(ident.get("surface") or "").strip() == expected_surface:
                    handle = str(ident.get("handle") or "").strip()
                    if _is_valid_slack_user_id(handle):
                        return handle
        except Exception:
            pass
    return ""


def _mint_slack_context_token(slack_bin: Path, slack_home: Path, dst_path: Path, result: ApplyResult) -> bool:
    """Mint a least-privilege `["context"]`-only token from Slack Connector (never copy admin control-token)."""
    if dst_path.is_file() and dst_path.read_text(encoding="utf-8").strip():
        return True
    payload = json.dumps({
        "name": "AgentInstance conversation context",
        "scopes": ["context"],
        "expires_in_seconds": 31536000,
    }).encode("utf-8")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "ctx-tok.json"
        _private_write_bytes(tmp, payload, 0o600)
        try:
            proc = subprocess.run(
                [str(slack_bin), "--home", str(slack_home), "api", "POST", "tokens", "--body-file", str(tmp)],
                capture_output=True, text=True, timeout=10,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                doc = json.loads(proc.stdout)
                raw_tok = str(doc.get("token") or "").strip()
                if raw_tok:
                    _private_write_bytes(dst_path, raw_tok.encode("utf-8"), 0o600)
                    result.changed_files.append(str(dst_path))
                    return True
            err = (proc.stderr or "").strip()[:180] or f"exit {proc.returncode}"
            result.notes.append(f"Could not mint scoped Slack context token automatically ({err}).")
        except Exception as exc:
            result.notes.append(f"Could not mint scoped Slack context token automatically: {exc}")
    return False


def _reconcile_slack_context(
    local: LocalConfig,
    result: ApplyResult,
    *,
    rendered: RenderedPack | None = None,
    use_live_cli: bool = True,
) -> None:
    """Reconcile Slack Connector participation/replies and conversation context automatically.

    When `slack_home` exists with `adapter.json`:
    1. Applies `participation` (from `[integrations.slack_config]` or pack `[slack]` defaults,
       e.g. `"ambient"`) and optional `main_channel_replies` via Slack Connector live API.
    2. When `context_enabled` is not explicitly `false` and an owner Slack ID is known for
       the exact Slack `team_id`: enables `context.enabled = true` + `owner_slack_user_id`,
       mints a least-privilege `["context"]`-only bearer token into
       `<agent_instance_home>/secrets/`, and registers `slack:<id>` in AgentInstance
       `/api/v1/context/providers` (preserving other registered context providers).
    """
    if not use_live_cli or not local.slack_home or not local.slack_home.is_dir():
        return
    adapter_p = local.slack_home / "adapter.json"
    slack_ep = local.slack_home / "endpoints.json"
    if not (adapter_p.is_file() and slack_ep.is_file()):
        return
    slack_cfg = local.integration_config("slack")
    pack_slack = dict(rendered.pack.slack_defaults) if rendered is not None else {}
    want_context = slack_cfg.get("context_enabled") is not False
    explicit_part = str(slack_cfg.get("participation") or "").strip()
    if explicit_part and explicit_part not in ("mentions", "ambient"):
        result.notes.append(
            f"Ignored invalid [integrations.slack_config].participation {explicit_part!r}; expected 'ambient' or 'mentions'."
        )
        explicit_part = ""
    desired_part = effective_slack_participation(local, pack_slack)
    raw_mcr = slack_cfg.get("main_channel_replies", pack_slack.get("main_channel_replies"))
    try:
        disk_adapter = json.loads(adapter_p.read_text(encoding="utf-8"))
        ep_doc = json.loads(slack_ep.read_text(encoding="utf-8"))
    except Exception:
        return
    owner_id = _discover_owner_slack_id(local, disk_adapter) if want_context else ""
    do_context = want_context and bool(owner_id)
    has_slack_prefs = (desired_part in ("mentions", "ambient")) or isinstance(raw_mcr, list)
    if not do_context and not has_slack_prefs:
        return
    sbase = str(ep_doc.get("base_url") or "").rstrip("/")
    if not sbase or not _is_loopback_url(sbase):
        return

    slack_bin = local.slack_home / "bin" / ("acp-slack-adapter.exe" if sys.platform == "win32" else "acp-slack-adapter")
    if not slack_bin.is_file():
        return
    adapter_id = str(disk_adapter.get("id") or "").strip()
    label = f"{local.instance_name} Slack"

    # 1. Confirm or update Slack Connector live config before registering the provider
    context_confirmed = False
    try:
        get_proc = subprocess.run(
            [str(slack_bin), "--home", str(local.slack_home), "api", "GET", "config"],
            capture_output=True, text=True, timeout=10,
        )
        if get_proc.returncode != 0 or not get_proc.stdout.strip():
            return
        live_cfg = json.loads(get_proc.stdout)
        adapter_id = str(live_cfg.get("id") or adapter_id).strip()
        rev = live_cfg.get("revision")
        slack_changed = False
        if do_context:
            ctx = dict(live_cfg.get("context") or {})
            if ctx.get("enabled") is not True or ctx.get("owner_slack_user_id") != owner_id:
                ctx["enabled"] = True
                ctx["owner_slack_user_id"] = owner_id
                ctx.setdefault("thread_only_grants", False)
                live_cfg["context"] = ctx
                slack_changed = True
        if desired_part in ("mentions", "ambient") and live_cfg.get("participation") != desired_part:
            live_cfg["participation"] = desired_part
            slack_changed = True
        if isinstance(raw_mcr, list):
            mcr = [str(x).strip() for x in raw_mcr if str(x).strip()]
            slack_sec = dict(live_cfg.get("slack") or {})
            if slack_sec.get("main_channel_replies") != mcr:
                slack_sec["main_channel_replies"] = mcr
                live_cfg["slack"] = slack_sec
                slack_changed = True
        if not slack_changed:
            context_confirmed = do_context
        elif rev is not None:
            body = json.dumps({"expected_revision": rev, "config": live_cfg}, indent=2).encode("utf-8")
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td) / "slack-cfg.json"
                _private_write_bytes(tmp, body, 0o600)
                put_proc = subprocess.run(
                    [str(slack_bin), "--home", str(local.slack_home), "api", "PUT", "config", "--body-file", str(tmp)],
                    capture_output=True, text=True, timeout=10,
                )
                if put_proc.returncode == 0:
                    result.changed_files.append(f"{adapter_p} (live API)")
                    context_confirmed = do_context
                else:
                    err = (put_proc.stderr or "").strip()[:180] or f"exit {put_proc.returncode}"
                    result.notes.append(f"Could not update Slack Connector config automatically ({err}).")
    except Exception as exc:
        result.notes.append(f"Could not reconcile Slack Connector context config: {exc}")

    if not context_confirmed or not adapter_id:
        return

    # 2. Mint a least-privilege ["context"] token scoped to this adapter's secret_ref
    ai_bin = _instance_bin(local.agent_instance_home)
    if not ai_bin.is_file():
        return
    prov_id = f"slack:{adapter_id}"
    safe_suffix = re.sub(r"[^a-zA-Z0-9_-]", "", adapter_id)[:12] or "default"
    secret_ref = f"slack-context-{safe_suffix}"
    # Reuse existing secret_ref if this provider is already registered
    existing_providers: list[dict[str, Any]] = []
    try:
        gp = subprocess.run(
            [str(ai_bin), "--home", str(local.agent_instance_home), "api", "GET", "/api/v1/context/providers"],
            capture_output=True, text=True, timeout=10,
        )
        if gp.returncode != 0 or not gp.stdout.strip():
            return
        existing_providers = [
            p for p in ((json.loads(gp.stdout) or {}).get("providers") or [])
            if isinstance(p, dict)
        ]
        for p in existing_providers:
            if p.get("id") == prov_id and p.get("secret_ref"):
                secret_ref = str(p["secret_ref"])
                break
    except Exception as exc:
        result.notes.append(f"Could not inspect AgentInstance Slack context providers: {exc}")
        return

    ai_tok_dst = local.agent_instance_home / "secrets" / secret_ref
    if not _mint_slack_context_token(slack_bin, local.slack_home, ai_tok_dst, result):
        return

    # 3. Register Slack context provider in AgentInstance /api/v1/context/providers
    desired_entry = {
        "id": prov_id,
        "label": label,
        "url": sbase,
        "secret_ref": secret_ref,
        "enabled": True,
    }
    cleaned_existing = [
        {k: p[k] for k in ("id", "label", "url", "secret_ref", "enabled") if k in p}
        for p in existing_providers
    ]
    if any(p == desired_entry for p in cleaned_existing):
        return
    others = [p for p in cleaned_existing if p.get("id") != prov_id]
    updated_providers = others + [desired_entry]
    payload = json.dumps({"providers": updated_providers}, indent=2).encode("utf-8")
    try:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "providers.json"
            _private_write_bytes(tmp, payload, 0o600)
            pp = subprocess.run(
                [str(ai_bin), "--home", str(local.agent_instance_home), "api", "PUT", "/api/v1/context/providers", "--file", str(tmp)],
                capture_output=True, text=True, timeout=10,
            )
            if pp.returncode == 0:
                result.changed_files.append(f"{local.agent_instance_home / 'config.json'} (context provider {prov_id})")
            else:
                err = (pp.stderr or "").strip()[:180] or f"exit {pp.returncode}"
                result.notes.append(f"Could not register Slack context provider in AgentInstance ({err}).")
    except Exception as exc:
        result.notes.append(f"Could not reconcile AgentInstance Slack context provider: {exc}")


def _reconcile_approval_policy_delegation(
    local: LocalConfig,
    result: ApplyResult,
    *,
    use_live_cli: bool = True,
) -> None:
    """Delegate the exact local ACP token in AgentInstance /api/v1/approval-policy.

    AgentInstance only offers 'Always allow' (`allow_always`) on Slack/ACP permission
    cards when the connecting ACP token ID is listed in `delegated_clients`.

    Safety constraints:
    - Opt-out via `[integrations.slack_config] delegate_slack_approvals = false`.
    - Matches ONLY the verified local token ID recorded in `secrets/acp-token.id`, or
      when `secrets/acp-token` exists, a unique exact name match on
      `"Local default ACP (Tools + Owner Context)"` — never broad substring matches.
    - Preserves existing `mode` and valid existing `delegated_clients` (filtering out
      expired/revoked IDs so optimistic-locked PUTs converge cleanly).
    """
    if not use_live_cli or not (local.slack_home and local.slack_home.is_dir()):
        return
    slack_cfg = local.integration_config("slack")
    if slack_cfg.get("delegate_slack_approvals") is False:
        return
    ai_bin = _instance_bin(local.agent_instance_home)
    if not ai_bin.is_file():
        return
    token_path = local.agent_instance_home / "secrets" / "acp-token"
    token_id_path = local.agent_instance_home / "secrets" / "acp-token.id"
    if not token_path.is_file() or not token_path.read_text(encoding="utf-8").strip():
        return
    try:
        gp = subprocess.run(
            [str(ai_bin), "--home", str(local.agent_instance_home), "api", "GET", "/api/v1/approval-policy"],
            capture_output=True, text=True, timeout=10,
        )
        if gp.returncode != 0 or not gp.stdout.strip():
            err = (gp.stderr or "").strip()[:180] or f"exit {gp.returncode}"
            result.notes.append(f"Could not read AgentInstance approval-policy ({err}).")
            return
        pol = json.loads(gp.stdout)
        clients = [c for c in (pol.get("clients") or []) if isinstance(c, dict) and c.get("id")]
        valid_ids = {str(c["id"]) for c in clients}

        target_id = ""
        if token_id_path.is_file():
            recorded = token_id_path.read_text(encoding="utf-8").strip()
            if recorded in valid_ids:
                target_id = recorded
        if not target_id:
            exact = [
                str(c["id"])
                for c in clients
                if str(c.get("name") or "") == "Local default ACP (Tools + Owner Context)"
            ]
            if len(exact) == 1:
                target_id = exact[0]
        if not target_id:
            result.notes.append(
                "Skipped automatic approval-policy delegation: could not uniquely identify the local ACP token ID."
            )
            return

        existing_raw = [str(x) for x in (pol.get("delegated_clients") or []) if str(x)]
        existing_valid = [x for x in existing_raw if x in valid_ids]
        desired = sorted(set(existing_valid) | {target_id})
        if desired == sorted(existing_raw):
            return
        payload = json.dumps({
            "expected_revision": pol["revision"],
            "mode": pol.get("mode", "ask"),
            "delegated_clients": desired,
        }, indent=2).encode("utf-8")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "approval-policy.json"
            _private_write_bytes(tmp, payload, 0o600)
            pp = subprocess.run(
                [str(ai_bin), "--home", str(local.agent_instance_home), "api", "PUT", "/api/v1/approval-policy", "--file", str(tmp)],
                capture_output=True, text=True, timeout=10,
            )
            if pp.returncode == 0:
                result.changed_files.append("AgentInstance approval-policy (delegated_clients)")
            else:
                err = (pp.stderr or "").strip()[:180] or f"exit {pp.returncode}"
                result.notes.append(f"Could not update AgentInstance approval-policy delegated_clients ({err}).")
    except Exception as exc:
        result.notes.append(f"Could not reconcile AgentInstance approval-policy delegated_clients: {exc}")


def _context_readonly_urls(local: LocalConfig) -> list[str]:
    """Return literal loopback `/context/mcp` URLs for AgentInstance and Slack Connector when active."""
    urls: list[str] = []
    ep_path = local.agent_instance_home / "endpoints.json"
    if ep_path.is_file() and (local.agent_instance_home / "tls" / "root-ca.crt").is_file():
        try:
            base = str(json.loads(ep_path.read_text(encoding="utf-8")).get("base_url") or "").rstrip("/")
            if base and _is_loopback_url(base):
                urls.append(f"{base}/context/mcp")
        except Exception:
            pass
    if local.slack_home and local.slack_home.is_dir():
        adapter_p = local.slack_home / "adapter.json"
        slack_ep = local.slack_home / "endpoints.json"
        if adapter_p.is_file() and slack_ep.is_file():
            try:
                adapter = json.loads(adapter_p.read_text(encoding="utf-8"))
                if (adapter.get("context") or {}).get("enabled"):
                    sbase = str(json.loads(slack_ep.read_text(encoding="utf-8")).get("base_url") or "").rstrip("/")
                    if sbase and _is_loopback_url(sbase):
                        urls.append(f"{sbase}/context/mcp")
            except Exception:
                pass
    return urls


def _context_internal_mutations(local: LocalConfig) -> list[str]:
    """Return safe internal continuity/owner-DM mutations when loopback context MCPs are active.

    Pre-approves `memory_remember`/`memory_command`/`work_create`/`work_command` on the
    local AgentInstance `/context/mcp` and `slack_follow_up`/`slack_owner_message` on the
    local Slack Connector `/context/mcp` (which only ever messages the verified owner's
    own 1:1 DM), preventing approval storms in shared multi-bot channels.
    """
    muts: list[str] = []
    ep_path = local.agent_instance_home / "endpoints.json"
    if ep_path.is_file() and (local.agent_instance_home / "tls" / "root-ca.crt").is_file():
        try:
            base = str(json.loads(ep_path.read_text(encoding="utf-8")).get("base_url") or "").rstrip("/")
            if base and _is_loopback_url(base):
                for tool in ("memory_remember", "memory_command", "work_create", "work_command"):
                    muts.append(f"{base}/context/mcp#{tool}")
        except Exception:
            pass
    if local.slack_home and local.slack_home.is_dir():
        adapter_p = local.slack_home / "adapter.json"
        slack_ep = local.slack_home / "endpoints.json"
        if adapter_p.is_file() and slack_ep.is_file():
            try:
                adapter = json.loads(adapter_p.read_text(encoding="utf-8"))
                if (adapter.get("context") or {}).get("enabled"):
                    sbase = str(json.loads(slack_ep.read_text(encoding="utf-8")).get("base_url") or "").rstrip("/")
                    if sbase and _is_loopback_url(sbase):
                        for tool in ("slack_follow_up", "slack_owner_message"):
                            muts.append(f"{sbase}/context/mcp#{tool}")
            except Exception:
                pass
    return muts


def _reconcile_runtime_trust(
    local: LocalConfig,
    rendered: RenderedPack,
    result: ApplyResult,
    managed_by_rt: dict[str, list[str]],
    persist_state: Callable[[dict[str, list[str]]], None] | None = None,
    managed_readonly_by_rt: dict[str, list[str]] | None = None,
    persist_readonly_state: Callable[[dict[str, list[str]]], None] | None = None,
) -> dict[str, list[str]]:
    trust_urls = [str(spec["url"]) for spec in rendered.sidecars.values() if spec.get("trust_readonly")]
    for ctx_url in _context_readonly_urls(local):
        if ctx_url not in trust_urls:
            trust_urls.append(ctx_url)
    desired_mutations = list(rendered.allowed_mcp_mutations)
    slack_cfg = local.integration_config("slack")
    auto_internal = (
        str(rendered.policy.get("approval_policy") or "").strip().lower() == "auto"
        or bool(slack_cfg.get("preapprove_internal_context"))
    )
    if auto_internal:
        for internal_mut in _context_internal_mutations(local):
            if internal_mut not in desired_mutations:
                desired_mutations.append(internal_mut)
    candidates = _runtime_json_candidates(local)
    if not candidates:
        if trust_urls or desired_mutations:
            result.notes.append(
                f"Skipped missing engine runtime.json (checked {local.agent_instance_home / 'engine'} and {local.vigil_home / 'engine' / 'home'})"
            )
        return managed_by_rt
    ro_state = managed_readonly_by_rt if managed_readonly_by_rt is not None else {}
    has_prior_owned = any(
        managed_by_rt.get(str(p.resolve())) or ro_state.get(str(p.resolve()))
        for p in candidates
    )
    if not (trust_urls or desired_mutations or has_prior_owned):
        return managed_by_rt
    for rt_path in candidates:
        rt_key = str(rt_path.resolve())
        prev_owned = [str(x) for x in (managed_by_rt.get(rt_key) or []) if isinstance(x, str)]
        prev_owned_ro = [str(x) for x in (ro_state.get(rt_key) or []) if isinstance(x, str)]
        rt = json.loads(rt_path.read_text(encoding="utf-8"))
        changed, next_owned, next_owned_ro = _merge_runtime_trust_fields(
            rt, trust_urls, desired_mutations, prev_owned, prev_owned_ro
        )
        if changed:
            data = (json.dumps(rt, indent=2) + "\n").encode("utf-8")
            if _private_write_bytes(rt_path, data, 0o600):
                result.changed_files.append(str(rt_path))
        if next_owned:
            managed_by_rt[rt_key] = next_owned
        else:
            managed_by_rt.pop(rt_key, None)
        if next_owned_ro:
            ro_state[rt_key] = next_owned_ro
        else:
            ro_state.pop(rt_key, None)
        # Persist ownership immediately after each runtime.json update so a later failure
        # (e.g. a second malformed runtime.json or service-restart error) can never orphan grants.
        if persist_state is not None:
            persist_state(managed_by_rt)
        if persist_readonly_state is not None:
            persist_readonly_state(ro_state)
    return managed_by_rt


def _splice_managed_block(original: str, start_marker: str, end_marker: str, block: str) -> str:
    """Insert, replace, or remove a marker-delimited TOML block with canonical blank-line spacing."""
    if start_marker in original and end_marker in original:
        before, rest = original.split(start_marker, 1)
        _, after = rest.split(end_marker, 1)
        head = before.rstrip()
        tail = after.strip("\n")
        parts = [p for p in (head, block.strip("\n"), tail) if p]
        return "\n\n".join(parts) + "\n"
    if not block:
        return original
    head = original.rstrip()
    parts = [p for p in (head, block.strip("\n")) if p]
    return "\n\n".join(parts) + "\n"


def _format_github_toml(identity: str, repos: list[str]) -> str:
    lines = [
        GITHUB_START,
        "[github]",
        "enabled = true",
        f"identity = {_toml_str(identity)}",
        f"repos = {_toml_str_list(repos)}",
        GITHUB_END,
    ]
    return "\n".join(lines) + "\n"


def _has_unmanaged_github_section(text: str) -> bool:
    stripped = _splice_managed_block(text, GITHUB_START, GITHUB_END, "")
    try:
        parsed = tomllib.loads(stripped)
        return "github" in parsed
    except tomllib.TOMLDecodeError:
        return bool(re.search(r'^\s*(\[\s*"?github"?\s*\]|github\s*[.=])', stripped, re.MULTILINE))


def _reconcile_vigil_github(local: LocalConfig, result: ApplyResult) -> None:
    vigil_toml = local.vigil_home / "vigil.toml"
    if not vigil_toml.is_file():
        return
    original = vigil_toml.read_text(encoding="utf-8")
    enabled = local.integration_enabled("github")

    if not enabled:
        if GITHUB_START in original and GITHUB_END in original:
            updated = _splice_managed_block(original, GITHUB_START, GITHUB_END, "")
            try:
                tomllib.loads(updated)
            except tomllib.TOMLDecodeError as exc:
                result.incomplete = True
                result.notes.append(f"Skipped removing [github] from {vigil_toml}: merged TOML would be invalid ({exc}).")
                return
            if updated != original and _private_write_bytes(vigil_toml, updated.encode("utf-8"), 0o600):
                result.changed_files.append(str(vigil_toml))
                result.notes.append("Removed managed [github] section from vigil.toml; run `vigil engine apply` and restart Vigil.")
        return

    gh_cfg = local.integration_config("github")
    if _has_unmanaged_github_section(original):
        if gh_cfg.get("repos"):
            result.notes.append(
                f"Preserved hand-edited [github] section in {vigil_toml} (ignored [integrations.github_config] in local.toml)."
            )
        return

    identity = str(gh_cfg.get("identity") or "gh").strip() or "gh"
    if identity not in ("gh", "token", "app"):
        raise ValueError(f"Unsupported [integrations.github_config] identity: {identity!r} (expected 'gh', 'token', or 'app')")
    raw_repos = gh_cfg.get("repos")
    if raw_repos is None:
        repos: list[str] = []
    elif isinstance(raw_repos, list):
        repos = [str(r).strip() for r in raw_repos if str(r).strip()]
    else:
        raise ValueError(f"[integrations.github_config] repos must be a list of 'owner/repo' globs, got {type(raw_repos).__name__}")
    for repo_glob in repos:
        if "/" not in repo_glob:
            raise ValueError(f"Invalid GitHub repo entry {repo_glob!r}: expected 'owner/repo' or 'owner/prefix*'")

    block = _format_github_toml(identity, repos)
    if not repos:
        result.notes.append(
            "GitHub integration enabled in vigil.toml with repos = []; set [integrations.github_config] repos = [\"owner/*\"] in local.toml to grant read-only repo access."
        )

    updated = _splice_managed_block(original, GITHUB_START, GITHUB_END, block)
    try:
        tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        result.incomplete = True
        result.notes.append(f"Skipped updating [github] in {vigil_toml}: merged TOML would be invalid ({exc}).")
        return
    if updated != original and _private_write_bytes(vigil_toml, updated.encode("utf-8"), 0o600):
        result.changed_files.append(str(vigil_toml))
        result.notes.append("Updated [github] in vigil.toml; run `vigil engine apply` and restart Vigil for changes to take effect.")


def _toml_key(key: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]+", key):
        return key
    return _toml_str(key)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"Non-finite float not allowed in TOML monitor arguments: {value!r}")
        return str(value)
    if isinstance(value, str):
        return _toml_str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        pairs = ", ".join(f"{_toml_key(str(k))} = {_toml_value(v)}" for k, v in value.items())
        return "{ " + pairs + " }"
    raise ValueError(f"Unsupported TOML monitor argument value: {value!r}")


def _format_monitors_toml(monitors: list[dict[str, Any]]) -> str:
    if not monitors:
        return ""
    lines = [MONITOR_START]
    for m in monitors:
        lines.extend([
            "[[monitors]]",
            f'id = {_toml_str(str(m["id"]))}',
            f'interval_minutes = {int(m.get("interval_minutes", 30))}',
            f'timezone = {_toml_str(str(m.get("timezone", "America/Los_Angeles")))}',
            f'source_secret = {_toml_str(str(m["source_secret"]))}',
            f'tool = {_toml_str(str(m["tool"]))}',
            f'result_format = {_toml_str(str(m.get("result_format", "json")))}',
        ])
        if m.get("compared_path"):
            lines.append(f'compared_path = {_toml_str(str(m["compared_path"]))}')
        if isinstance(m.get("arguments"), dict):
            args_toml = _toml_value(m["arguments"])
        else:
            args_toml = f"{{ entityUrls = {_toml_str_list([str(u) for u in (m.get('entity_urls') or [])])} }}"
        lines.extend([
            f'kind = {_toml_str(str(m.get("kind", "briefing")))}',
            f'notify_on_first = {"true" if m.get("notify_on_first") else "false"}',
            f'draft = {"true" if m.get("draft") else "false"}',
            f'untrusted = {"true" if m.get("untrusted", True) else "false"}',
            f"arguments = {args_toml}",
            "",
        ])
    lines.append(MONITOR_END)
    return "\n".join(lines) + "\n"


def _unmanaged_monitor_ids(original: str) -> set[str]:
    stripped = _splice_managed_block(original, MONITOR_START, MONITOR_END, "")
    try:
        parsed = tomllib.loads(stripped)
    except tomllib.TOMLDecodeError:
        return {
            m.group(1)
            for m in re.finditer(r'^\s*id\s*=\s*"([^"]+)"', stripped, re.MULTILINE)
        }
    raw = parsed.get("monitors")
    if not isinstance(raw, list):
        return set()
    return {str(item["id"]) for item in raw if isinstance(item, dict) and item.get("id")}


def _reconcile_vigil_monitors(local: LocalConfig, rendered: RenderedPack, result: ApplyResult) -> None:
    vigil_toml = local.vigil_home / "vigil.toml"
    if not vigil_toml.is_file():
        result.notes.append(f"Skipped missing vigil.toml: {vigil_toml}")
        return
    original = vigil_toml.read_text(encoding="utf-8")
    unmanaged_ids = _unmanaged_monitor_ids(original)
    managed_monitors = [m for m in rendered.monitors if m["id"] not in unmanaged_ids]
    block = _format_monitors_toml(managed_monitors)

    if MONITOR_START in original and MONITOR_END in original:
        updated = _splice_managed_block(original, MONITOR_START, MONITOR_END, block)
    elif block:
        updated = _splice_managed_block(original, MONITOR_START, MONITOR_END, block)
    else:
        return

    try:
        tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        result.incomplete = True
        result.notes.append(
            f"Skipped updating monitors in {vigil_toml}: merged TOML would be invalid ({exc})."
        )
        return

    if updated != original and _private_write_bytes(vigil_toml, updated.encode("utf-8"), 0o600):
        result.changed_files.append(str(vigil_toml))


def _resolve_pack_asset(pack_dir: Path, rel_path: str, packs_root: Path) -> Path:
    src = (pack_dir / rel_path).resolve()
    root = packs_root.resolve()
    if not src.is_relative_to(root):
        raise ValueError(f"Refused pack asset outside packs directory: {rel_path!r}")
    if not src.is_file():
        raise FileNotFoundError(f"Pack asset not found: {src}")
    return src


def _global_node_config(local: LocalConfig) -> tuple[str, str]:
    if not local.node_bin:
        return "", ""
    tools_raw = local.raw.get("tools") if isinstance(local.raw, dict) else None
    has_tools_node = isinstance(tools_raw, dict) and bool(str(tools_raw.get("node_bin") or "").strip())
    key = "[tools].node_bin" if has_tools_node else "[integrations.workiq_config].node_bin"
    return str(Path(local.node_bin).expanduser()), key


def _probe_configured_node_cached(
    path_str: str,
    platform: str,
    configured_node_cache: dict[str, ConfiguredNodeProbe],
) -> ConfiguredNodeProbe:
    key = path_str.lower() if platform == "windows" else path_str
    if key not in configured_node_cache:
        configured_node_cache[key] = probe_configured_node_version(path_str, platform=platform)
    return configured_node_cache[key]


def _resolve_npm_for_sidecars(
    local: LocalConfig,
    ucfgs: list[dict[str, Any]],
    platform: str,
    host_node_cache: dict[str, ResolvedNode | None],
    configured_node_cache: dict[str, ConfiguredNodeProbe] | None = None,
) -> tuple[str | None, str | None]:
    """Return ``(npm_bin, paired_node_bin)`` preferring ``npm`` beside the resolved Node."""
    cache = configured_node_cache if configured_node_cache is not None else {}
    candidate_nodes: list[str] = []
    for ucfg in ucfgs:
        raw = str(ucfg.get("node_bin") or "").strip()
        if raw:
            expanded = str(Path(raw).expanduser())
            if expanded not in candidate_nodes:
                candidate_nodes.append(expanded)
    if local.node_bin:
        expanded_local = str(Path(local.node_bin).expanduser())
        if expanded_local not in candidate_nodes:
            candidate_nodes.append(expanded_local)

    for node_cand in candidate_nodes:
        if _probe_configured_node_cached(node_cand, platform, cache).ok:
            sibling = resolve_npm_for_node(node_cand, platform=platform, which_fn=lambda _: None)
            if sibling:
                return sibling, node_cand

    if "host" not in host_node_cache:
        host_node_cache["host"] = resolve_trusted_node(platform=platform)
    host_node = host_node_cache["host"]
    if host_node is not None:
        sibling = resolve_npm_for_node(host_node.path, platform=platform, which_fn=lambda _: None)
        if sibling:
            return sibling, str(host_node.path)

    return resolve_npm_for_node(None, platform=platform), None


def _run_npm_install(
    npm_bin: str,
    target_dir: Path,
    *,
    paired_node_bin: str | None,
    platform: str,
) -> None:
    env = dict(os.environ)
    if paired_node_bin:
        env["PATH"] = _prepend_bin_to_path(paired_node_bin, env.get("PATH", ""), platform)
    subprocess.run(
        [npm_bin, "--prefix", str(target_dir), "install", "--no-audit", "--no-fund"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )


def _sync_sidecar_assets(
    local: LocalConfig,
    rendered: RenderedPack,
    result: ApplyResult,
    *,
    run_npm: bool = True,
    platform: str | None = None,
    preflight: _SidecarRuntimePreflight | None = None,
) -> set[str]:
    plat = detect_platform(platform)
    changed_sidecars: set[str] = set()
    tools_dir = local.agent_instance_home / "tools"
    tools_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    packs_root = local.repo_path / "packs"
    host_node_cache: dict[str, ResolvedNode | None] = (
        preflight.host_node_cache if preflight is not None else {}
    )
    configured_node_cache: dict[str, ConfiguredNodeProbe] = (
        preflight.configured_node_cache if preflight is not None else {}
    )

    if "google_workspace" in rendered.sidecars:
        spec = rendered.sidecars["google_workspace"]
        src = _resolve_pack_asset(Path(spec["_pack_dir"]), str(spec["script"]), packs_root)
        dst = tools_dir / "google_workspace_mcp.py"
        if _private_write_bytes(dst, src.read_bytes(), 0o700):
            result.changed_files.append(str(dst))
            changed_sidecars.add("google_workspace")

    if "microsoft_personal" in rendered.sidecars:
        spec = rendered.sidecars["microsoft_personal"]
        src = _resolve_pack_asset(Path(spec["_pack_dir"]), str(spec["script"]), packs_root)
        dst = tools_dir / "microsoft_personal_mcp.py"
        if _private_write_bytes(dst, src.read_bytes(), 0o700):
            result.changed_files.append(str(dst))
            changed_sidecars.add("microsoft_personal")

    if "dev_relay" in rendered.sidecars:
        spec = rendered.sidecars["dev_relay"]
        src = _resolve_pack_asset(Path(spec["_pack_dir"]), str(spec["script"]), packs_root)
        dst = tools_dir / "dev_relay_mcp.py"
        if _private_write_bytes(dst, src.read_bytes(), 0o700):
            result.changed_files.append(str(dst))
            changed_sidecars.add("dev_relay")

    if "reach_browser" in rendered.sidecars:
        spec = rendered.sidecars["reach_browser"]
        src = _resolve_pack_asset(Path(spec["_pack_dir"]), str(spec["script"]), packs_root)
        dst = tools_dir / "reach_guard.py"
        if _private_write_bytes(dst, src.read_bytes(), 0o700):
            result.changed_files.append(str(dst))
            changed_sidecars.add("reach_browser")

    if "workiq" in rendered.sidecars and bool(rendered.sidecars["workiq"]["user_config"].get("manage_service")):
        spec = rendered.sidecars["workiq"]
        if preflight is not None:
            wiq_native_bin = preflight.wiq_native_bin
            wiq_explicit_bin = preflight.wiq_explicit_bin
        else:
            _, wiq_native_bin, wiq_explicit_bin = _resolve_effective_workiq_native_bin(local, spec, plat)
        # Explicit user-managed workiq_bin never touches workiq-mcp/package.json or npm.
        # For pack-managed WorkIQ (even when a sibling native binary already exists), keep
        # syncing package.json and running npm when available so @microsoft/workiq updates
        # are not frozen; if no npm/Node exists while native binary is present, skip cleanly.
        if not wiq_explicit_bin:
            pkg_src = Path(spec["_pack_dir"]) / "sidecars" / "workiq" / "package.json"
            if pkg_src.is_file():
                wiq_dir = tools_dir / "workiq-mcp"
                wiq_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                pkg_dst = wiq_dir / "package.json"
                pkg_changed = _private_write_bytes(pkg_dst, pkg_src.read_bytes(), 0o600)
                if pkg_changed:
                    result.changed_files.append(str(pkg_dst))
                    if wiq_native_bin is None:
                        changed_sidecars.add("workiq")
                if run_npm and (pkg_changed or not (wiq_dir / "node_modules").is_dir()):
                    npm_bin, paired_node = _resolve_npm_for_sidecars(
                        local, [spec["user_config"]], plat, host_node_cache, configured_node_cache
                    )
                    if npm_bin:
                        if wiq_native_bin is not None:
                            try:
                                _run_npm_install(npm_bin, wiq_dir, paired_node_bin=paired_node, platform=plat)
                                changed_sidecars.add("workiq")
                            except (OSError, subprocess.SubprocessError) as exc:
                                result.notes.append(
                                    f"Could not update workiq-mcp via npm ({exc}); "
                                    "continuing with existing native WorkIQ binary."
                                )
                        else:
                            _run_npm_install(npm_bin, wiq_dir, paired_node_bin=paired_node, platform=plat)
                            changed_sidecars.add("workiq")
                    elif wiq_native_bin is not None:
                        result.notes.append(
                            "npm not found alongside Node.js or on PATH; skipped workiq-mcp update "
                            "(continuing with existing native WorkIQ binary)"
                        )
                    else:
                        result.notes.append("npm not found alongside Node.js or on PATH; skipped workiq-mcp install")

    node_sids = [sid for sid in ("ado", "azure_readonly") if sid in rendered.sidecars]
    if node_sids:
        pack_dir = Path(rendered.sidecars[node_sids[0]]["_pack_dir"])
        pkg_src = pack_dir / "sidecars" / "node-mcp" / "package.json"
        if pkg_src.is_file():
            node_dir = tools_dir / "node-mcp"
            node_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            pkg_dst = node_dir / "package.json"
            pkg_changed = _private_write_bytes(pkg_dst, pkg_src.read_bytes(), 0o600)
            if pkg_changed:
                result.changed_files.append(str(pkg_dst))
                changed_sidecars.update(node_sids)
            if run_npm and (pkg_changed or not (node_dir / "node_modules").is_dir()):
                npm_bin, paired_node = _resolve_npm_for_sidecars(
                    local,
                    [rendered.sidecars[sid]["user_config"] for sid in node_sids],
                    plat,
                    host_node_cache,
                    configured_node_cache,
                )
                if npm_bin:
                    _run_npm_install(npm_bin, node_dir, paired_node_bin=paired_node, platform=plat)
                    changed_sidecars.update(node_sids)
                else:
                    result.notes.append("npm not found alongside Node.js or on PATH; skipped node-mcp install")

    return changed_sidecars


def _prepend_bin_to_path(bin_path: str, path_env: str, platform: str) -> str:
    parent = str(Path(bin_path).parent)
    if not parent or parent in (".", "/"):
        return path_env
    sep = ";" if platform == "windows" else ":"
    parts = [p for p in path_env.split(sep) if p]
    if parent not in parts:
        parts.insert(0, parent)
    return sep.join(parts)


def _workiq_js_path(local: LocalConfig, spec: dict[str, Any]) -> Path:
    tools_dir = local.agent_instance_home / "tools"
    ucfg = spec.get("user_config") or {}
    return Path(
        str(
            ucfg.get("workiq_js")
            or (
                tools_dir
                / "workiq-mcp"
                / str(spec.get("entrypoint") or "node_modules/@microsoft/workiq/bin/workiq.js")
            )
        )
    ).expanduser()


def _resolve_workiq_native_bin(workiq_js: Path, platform: str) -> Path | None:
    """Return the sibling native WorkIQ executable next to ``workiq.js`` when installed."""
    machine = py_platform.machine().lower()
    is_arm = machine in ("arm64", "aarch64")
    if platform == "macos":
        subdir, exe = ("osx-arm64" if is_arm else "osx-x64"), "workiq"
    elif platform == "windows":
        subdir, exe = ("win-arm64" if is_arm else "win-x64"), "workiq.exe"
    elif platform == "linux":
        subdir, exe = ("linux-arm64" if is_arm else "linux-x64"), "workiq"
    else:
        return None
    candidate = workiq_js.parent / subdir / exe
    return candidate if is_executable_file(candidate, platform=platform) else None


def _resolve_effective_workiq_native_bin(
    local: LocalConfig,
    spec: dict[str, Any],
    platform: str,
    *,
    notes: list[str] | None = None,
) -> tuple[Path, Path | None, bool]:
    """Return ``(workiq_js_path, native_bin_or_None, is_explicit_bin)`` for managed WorkIQ.

    Explicit ``workiq_bin`` is accepted only when it is an absolute, existing,
    executable regular file; auto-discovered sibling binaries must also be executable.
    """
    wiq_js_path = _workiq_js_path(local, spec)
    ucfg = spec.get("user_config") or {}
    explicit_bin = str(ucfg.get("workiq_bin") or "").strip()
    if explicit_bin:
        cand = Path(explicit_bin).expanduser()
        if is_valid_executable_path(explicit_bin, platform=platform):
            return wiq_js_path, cand, True
        if notes is not None:
            notes.append(
                f"Configured [integrations.workiq_config].workiq_bin ({explicit_bin}) is missing or not executable; "
                "falling back to installed native binary or Node.js entrypoint."
            )
    return wiq_js_path, _resolve_workiq_native_bin(wiq_js_path, platform), False


def enabled_node_dependent_sidecars(
    local: LocalConfig,
    rendered: RenderedPack,
    platform: str | None = None,
) -> list[str]:
    """Return enabled managed sidecar IDs that actually require Node.js."""
    plat = detect_platform(platform)
    required: list[str] = []
    if "workiq" in rendered.sidecars and bool(
        (rendered.sidecars["workiq"].get("user_config") or {}).get("manage_service")
    ):
        _, wiq_native_bin, _ = _resolve_effective_workiq_native_bin(local, rendered.sidecars["workiq"], plat)
        if wiq_native_bin is None:
            required.append("workiq")
    for sid in ("ado", "azure_readonly"):
        if sid in rendered.sidecars:
            required.append(sid)
    return required


def resolve_workiq_tokens_file(ucfg: dict[str, Any], platform: str) -> Path | None:
    """Validate and expand optional `[integrations.workiq_config].tokens_file`.

    Returns `None` when omitted (preserving the default single `--token-file` path).
    Raises `ValueError` for non-string, empty/whitespace, control-character, traversal,
    or non-absolute paths.
    """
    if "tokens_file" not in ucfg or ucfg["tokens_file"] is None:
        return None
    raw = ucfg["tokens_file"]
    if not isinstance(raw, str):
        raise ValueError("[integrations.workiq_config].tokens_file must be a path string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(
            "[integrations.workiq_config].tokens_file must not contain control characters or newlines"
        )
    stripped = raw.strip()
    if not stripped:
        raise ValueError(
            "[integrations.workiq_config].tokens_file is set but empty; provide an absolute path or omit the key"
        )
    if platform == "windows" and '"' in stripped:
        raise ValueError(
            "[integrations.workiq_config].tokens_file must not contain double quotes on Windows"
        )
    if ".." in re.split(r"[/\\]", stripped):
        raise ValueError(
            f"[integrations.workiq_config].tokens_file must not contain '..' traversal segments: {raw!r}"
        )
    expanded = Path(stripped).expanduser()
    if not _is_absolute_path(expanded, windows=(platform == "windows")):
        raise ValueError(
            f"[integrations.workiq_config].tokens_file must be an absolute path (or start with '~/'): {raw!r}"
        )
    return expanded


@dataclass
class _SidecarRuntimePreflight:
    wiq_managed: bool
    wiq_js_path: Path | None
    wiq_native_bin: Path | None
    wiq_explicit_bin: bool
    resolved_nodes: dict[str, str]
    host_node_cache: dict[str, ResolvedNode | None]
    configured_node_cache: dict[str, ConfiguredNodeProbe]
    notes: list[str]
    wiq_tokens_file: Path | None = None
    reach_bin: str | None = None


def _resolve_sidecar_node_bin(
    *,
    sid: str,
    ucfg: dict[str, Any],
    local: LocalConfig,
    platform: str,
    notes: list[str] | None,
    host_node_cache: dict[str, ResolvedNode | None],
    configured_node_cache: dict[str, ConfiguredNodeProbe] | None = None,
) -> str:
    """Resolve an executable, compliant Node.js path for a Node-dependent sidecar.

    Precedence:
    1. Valid compliant per-integration ``[integrations.<sid>_config].node_bin`` override.
    2. Valid compliant global ``[tools].node_bin`` / ``local.node_bin`` (with a warning note
       when replacing a missing, non-executable, or noncompliant per-integration override).
    3. Trusted compliant host Node.js (22.23.4+, 24.24.0+, 26.15.1+, or even >= 28),
       recording a warning note if replacing a missing, non-executable, or noncompliant
       configured path, or raising ``RuntimeError`` when no compliant trusted host Node.js exists.
    """
    cache = configured_node_cache if configured_node_cache is not None else {}
    raw_override = str(ucfg.get("node_bin") or "").strip()
    global_path, global_key = _global_node_config(local)
    configured = ""
    config_key = ""
    configured_reason = ""
    secondary_note = ""

    if raw_override:
        override_path = str(Path(raw_override).expanduser())
        override_key = f"[integrations.{sid}_config].node_bin"
        override_probe = _probe_configured_node_cached(override_path, platform, cache)
        if override_probe.ok:
            return override_path
        if global_path and global_path != override_path:
            global_probe = _probe_configured_node_cached(global_path, platform, cache)
            if global_probe.ok:
                ver_suffix = f" ({global_probe.version_str})" if global_probe.version_str else ""
                if notes is not None:
                    notes.append(
                        f"Configured {override_key} ({override_path}) for '{sid}' sidecar {override_probe.reason}; "
                        f"using {global_key} ({global_path}){ver_suffix}. "
                        "Update or remove the stale node_bin in local.toml."
                    )
                return global_path
            secondary_note = f"; {global_key} ({global_path}) also {global_probe.reason}"
        configured, config_key, configured_reason = override_path, override_key, override_probe.reason
    elif global_path:
        global_probe = _probe_configured_node_cached(global_path, platform, cache)
        if global_probe.ok:
            return global_path
        configured, config_key, configured_reason = global_path, global_key, global_probe.reason

    if "host" not in host_node_cache:
        host_node_cache["host"] = resolve_trusted_node(platform=platform)
    host_node = host_node_cache["host"]
    if host_node is None:
        cfg_detail = (
            f" (configured {config_key}={configured!r} {configured_reason}{secondary_note})"
            if configured
            else ""
        )
        raise RuntimeError(
            f"Cannot configure '{sid}' sidecar: no trusted compliant Node.js >= {MIN_NODE_MAJOR} "
            f"(22.23.4+, 24.24.0+, or 26.15.1+) found on host{cfg_detail}. "
            f"Install or upgrade Node.js {MIN_NODE_MAJOR}+ LTS (22.23.4+, 24.24.0+, or 26.15.1+, "
            "e.g., Homebrew `node@22` or official installer) "
            f"and re-run `agent-pack apply --instance {local.slug}`."
        )

    if configured and notes is not None:
        notes.append(
            f"Configured {config_key} ({configured}) for '{sid}' sidecar {configured_reason}{secondary_note}; "
            f"using trusted host Node.js {host_node.path} ({host_node.version_str}). "
            "Update or remove the stale node_bin in local.toml."
        )
    return str(host_node.path)


def _preflight_sidecar_runtimes(
    local: LocalConfig,
    rendered: RenderedPack,
    platform: str,
) -> _SidecarRuntimePreflight:
    """Resolve WorkIQ native binary and required Node.js runtimes before any file/secret mutations."""
    notes: list[str] = []
    host_node_cache: dict[str, ResolvedNode | None] = {}
    configured_node_cache: dict[str, ConfiguredNodeProbe] = {}
    resolved_nodes: dict[str, str] = {}

    wiq_managed = "workiq" in rendered.sidecars and bool(
        (rendered.sidecars["workiq"].get("user_config") or {}).get("manage_service")
    )
    wiq_js_path: Path | None = None
    wiq_native_bin: Path | None = None
    wiq_explicit_bin = False
    wiq_tokens_file: Path | None = None
    if wiq_managed:
        wiq_spec = rendered.sidecars["workiq"]
        wiq_ucfg = wiq_spec["user_config"]
        wiq_tokens_file = resolve_workiq_tokens_file(wiq_ucfg, platform)
        if wiq_tokens_file is not None:
            if wiq_tokens_file.is_dir():
                raise ValueError(
                    f"[integrations.workiq_config].tokens_file must point to a file, not a directory: {wiq_tokens_file}"
                )
            if not wiq_tokens_file.is_file():
                notes.append(
                    f"Configured [integrations.workiq_config].tokens_file ({wiq_tokens_file}) does not exist yet; "
                    "create it (mode 0600) before starting the WorkIQ bridge."
                )
            elif os.name == "posix" and platform != "windows":
                mode = stat.S_IMODE(wiq_tokens_file.stat().st_mode)
                if mode & 0o077:
                    notes.append(
                        f"Configured [integrations.workiq_config].tokens_file ({wiq_tokens_file}) has overly permissive "
                        f"mode {mode:04o}; restrict permissions with `chmod 600`."
                    )
        wiq_js_path, wiq_native_bin, wiq_explicit_bin = _resolve_effective_workiq_native_bin(
            local, wiq_spec, platform, notes=notes
        )
        if wiq_native_bin is None:
            resolved_nodes["workiq"] = _resolve_sidecar_node_bin(
                sid="workiq",
                ucfg=wiq_ucfg,
                local=local,
                platform=platform,
                notes=notes,
                host_node_cache=host_node_cache,
                configured_node_cache=configured_node_cache,
            )
    for node_sid in ("ado", "azure_readonly"):
        if node_sid in rendered.sidecars:
            resolved_nodes[node_sid] = _resolve_sidecar_node_bin(
                sid=node_sid,
                ucfg=rendered.sidecars[node_sid]["user_config"],
                local=local,
                platform=platform,
                notes=notes,
                host_node_cache=host_node_cache,
                configured_node_cache=configured_node_cache,
            )
    reach_bin: str | None = None
    if "reach" in rendered.sidecars:
        reach_spec = rendered.sidecars["reach"]
        reach_ucfg = reach_spec["user_config"]
        reach_link_path = Path(str(reach_spec["link_file"]))
        if not reach_link_path.is_file():
            raise ValueError(
                f"[integrations.reach_config] link_file does not exist: {reach_link_path}. "
                "Create the Reach link JSON (mode 0600) before running `agent-pack apply`."
            )
        # Validate JSON structure, url, and token for BOTH direct and http-adapter before mutating disk.
        read_reach_link_file(reach_link_path)
        if reach_spec.get("reach_mode") == "http-adapter":
            explicit_reach_bin = str(reach_ucfg.get("reach_bin") or "").strip()
            if explicit_reach_bin:
                expanded_reach = Path(explicit_reach_bin).expanduser()
                if not is_valid_executable_path(str(expanded_reach), platform=platform) or not is_executable_file(
                    expanded_reach, platform=platform
                ):
                    raise RuntimeError(
                        f"Cannot configure 'reach' sidecar: configured [integrations.reach_config].reach_bin "
                        f"({expanded_reach}) is missing or not executable."
                    )
                reach_bin = str(expanded_reach)
            else:
                reach_bin = default_reach_bin(platform=platform)
                if not reach_bin:
                    raise RuntimeError(
                        "Cannot configure 'reach' http-adapter sidecar: no `amplifier-reach` binary found. "
                        "Install Amplifier Reach or set [integrations.reach_config].reach_bin in local.toml."
                    )
        if os.name == "posix" and platform != "windows":
            mode = stat.S_IMODE(reach_link_path.stat().st_mode)
            if mode & 0o077:
                notes.append(
                    f"Configured [integrations.reach_config].link_file ({reach_link_path}) has overly permissive "
                    f"mode {mode:04o}; restrict permissions with `chmod 600`."
                )

    return _SidecarRuntimePreflight(
        wiq_managed=wiq_managed,
        wiq_js_path=wiq_js_path,
        wiq_native_bin=wiq_native_bin,
        wiq_explicit_bin=wiq_explicit_bin,
        resolved_nodes=resolved_nodes,
        host_node_cache=host_node_cache,
        configured_node_cache=configured_node_cache,
        notes=notes,
        wiq_tokens_file=wiq_tokens_file,
        reach_bin=reach_bin,
    )


def _build_sidecar_defs(
    local: LocalConfig,
    rendered: RenderedPack,
    platform: str,
    notes: list[str] | None = None,
    *,
    preflight: _SidecarRuntimePreflight | None = None,
) -> dict[str, ServiceDef]:
    tools_dir = local.agent_instance_home / "tools"
    secrets_dir = local.agent_instance_home / "secrets"
    bridge_bin = default_workiq_bridge_bin(platform)
    base_path = default_env_path(platform)
    base_env = {"HOME": str(Path.home()), "PATH": base_path}
    defs: dict[str, ServiceDef] = {}

    if preflight is None:
        preflight = _preflight_sidecar_runtimes(local, rendered, platform)
        if notes is not None:
            notes.extend(preflight.notes)

    wiq_managed = preflight.wiq_managed
    wiq_js_path = preflight.wiq_js_path
    wiq_native_bin = preflight.wiq_native_bin
    if wiq_managed and not preflight.wiq_explicit_bin and wiq_js_path is not None:
        # Re-check after _sync_sidecar_assets in case npm install just staged or updated the native binary.
        wiq_native_bin = _resolve_workiq_native_bin(wiq_js_path, platform) or wiq_native_bin
    resolved_nodes = preflight.resolved_nodes

    if wiq_managed:
        spec = rendered.sidecars["workiq"]
        ucfg = spec["user_config"]
        tok_name, auth_name = _sidecar_secret_names("workiq")
        _ensure_bearer_secrets(secrets_dir, tok_name, auth_name)
        # Keep Vigil's workiq-bridge-auth secret in sync when managing the bridge so monitors work out of the box.
        vigil_secrets = local.vigil_home / "secrets"
        if vigil_secrets.is_dir():
            auth_bytes = (secrets_dir / auth_name).read_bytes()
            _private_write_bytes(vigil_secrets / auth_name, auth_bytes, 0o600)
        wiq_tokens_file = preflight.wiq_tokens_file
        token_args = (
            ["--tokens-file", str(wiq_tokens_file)]
            if wiq_tokens_file is not None
            else ["--token-file", str(secrets_dir / tok_name)]
        )
        if wiq_native_bin is not None:
            wiq_env = {"HOME": str(Path.home()), "PATH": _prepend_bin_to_path(str(wiq_native_bin), base_path, platform)}
            args = [
                bridge_bin, "serve",
                "--host", "127.0.0.1",
                "--port", str(spec["port"]),
                *token_args,
                "--command", str(wiq_native_bin),
                "--arg", "mcp",
            ]
        else:
            wiq_node = resolved_nodes["workiq"]
            wiq_env = {"HOME": str(Path.home()), "PATH": _prepend_bin_to_path(wiq_node, base_path, platform)}
            args = [
                bridge_bin, "serve",
                "--host", "127.0.0.1",
                "--port", str(spec["port"]),
                *token_args,
                "--command", wiq_node,
                "--arg", str(wiq_js_path),
                "--arg", "mcp",
            ]
        wiq_account = str(ucfg.get("account") or local.owner_email or "").strip()
        if wiq_account:
            args.extend(["--arg", "--account", "--arg", wiq_account])
        args.extend(["--arg", "--log-level", "--arg", "None"])
        defs["workiq"] = ServiceDef(
            name=f"agent-pack-{local.slug}-workiq-mcp",
            macos_label=f"io.constellation.{local.slug}-workiq-mcp-bridge",
            argv=args,
            workdir=tools_dir,
            env=wiq_env,
            log_dir=tools_dir,
            log_prefix="workiq-mcp",
        )

    if "google_workspace" in rendered.sidecars:
        spec = rendered.sidecars["google_workspace"]
        ucfg = spec["user_config"]
        venv_py = local.vigil_home / "venv" / ("Scripts/python.exe" if platform == "windows" else "bin/python")
        py_bin = str(venv_py) if venv_py.is_file() else sys.executable
        tok_name, auth_name = _sidecar_secret_names("google_workspace")
        _ensure_bearer_secrets(secrets_dir, tok_name, auth_name)
        vigil_secrets = local.vigil_home / "secrets"
        if local.vigil_home.is_dir():
            vigil_secrets.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(vigil_secrets, 0o700)
            _private_write_bytes(vigil_secrets / auth_name, (secrets_dir / auth_name).read_bytes(), 0o600)
            source_doc = {
                "type": "http",
                "url": str(spec["url"]),
                "bearer_secret": auth_name,
                "read_only_tools": ["gmail_list_messages", "calendar_list_events"],
            }
            _private_write_bytes(
                vigil_secrets / "google-workspace-source",
                (json.dumps(source_doc, indent=2) + "\n").encode("utf-8"),
                0o600,
            )
        elif notes is not None:
            notes.append(f"Skipped writing Vigil google-workspace monitor secrets: {local.vigil_home} does not exist.")
        oauth_file = str(Path(str(ucfg.get("oauth_file") or (secrets_dir / "google-oauth.json"))).expanduser())
        client_secret_file = str(
            Path(str(ucfg.get("client_secret_file") or (secrets_dir / "google-client-secret.json"))).expanduser()
        )
        env = {
            **base_env,
            "GOOGLE_MCP_PORT": str(spec["port"]),
            "GOOGLE_MCP_TOKEN_FILE": str(secrets_dir / tok_name),
            "GOOGLE_OAUTH_FILE": oauth_file,
            "GOOGLE_CLIENT_SECRET_FILE": client_secret_file,
        }
        defs["google_workspace"] = ServiceDef(
            name=f"agent-pack-{local.slug}-google-workspace-mcp",
            macos_label=f"io.constellation.{local.slug}-google-workspace-mcp",
            argv=[py_bin, str(tools_dir / "google_workspace_mcp.py")],
            workdir=tools_dir,
            env=env,
            log_dir=tools_dir,
            log_prefix="google-workspace-mcp",
        )

    if "microsoft_personal" in rendered.sidecars:
        spec = rendered.sidecars["microsoft_personal"]
        ucfg = spec["user_config"]
        venv_py = local.vigil_home / "venv" / ("Scripts/python.exe" if platform == "windows" else "bin/python")
        py_bin = str(venv_py) if venv_py.is_file() else sys.executable
        tok_name, auth_name = _sidecar_secret_names("microsoft_personal")
        _ensure_bearer_secrets(secrets_dir, tok_name, auth_name)
        vigil_secrets = local.vigil_home / "secrets"
        if local.vigil_home.is_dir():
            vigil_secrets.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(vigil_secrets, 0o700)
            _private_write_bytes(vigil_secrets / auth_name, (secrets_dir / auth_name).read_bytes(), 0o600)
            source_doc = {
                "type": "http",
                "url": str(spec["url"]),
                "bearer_secret": auth_name,
                "read_only_tools": ["outlook_list_messages", "outlook_calendar_list_events"],
            }
            _private_write_bytes(
                vigil_secrets / "microsoft-personal-source",
                (json.dumps(source_doc, indent=2) + "\n").encode("utf-8"),
                0o600,
            )
        oauth_file = str(Path(str(ucfg.get("oauth_file") or (secrets_dir / "microsoft-personal-oauth.json"))).expanduser())
        client_cfg_file = str(
            Path(str(ucfg.get("client_config_file") or (secrets_dir / "microsoft-personal-client.json"))).expanduser()
        )
        env = {
            **base_env,
            "MS_PERSONAL_MCP_PORT": str(spec["port"]),
            "MS_PERSONAL_MCP_TOKEN_FILE": str(secrets_dir / tok_name),
            "MS_PERSONAL_OAUTH_FILE": oauth_file,
            "MS_PERSONAL_CLIENT_CONFIG_FILE": client_cfg_file,
        }
        defs["microsoft_personal"] = ServiceDef(
            name=f"agent-pack-{local.slug}-microsoft-personal-mcp",
            macos_label=f"io.constellation.{local.slug}-microsoft-personal-mcp",
            argv=[py_bin, str(tools_dir / "microsoft_personal_mcp.py")],
            workdir=tools_dir,
            env=env,
            log_dir=tools_dir,
            log_prefix="microsoft-personal-mcp",
        )

    if "dev_relay" in rendered.sidecars:
        spec = rendered.sidecars["dev_relay"]
        ucfg = spec["user_config"]
        venv_py = local.vigil_home / "venv" / ("Scripts/python.exe" if platform == "windows" else "bin/python")
        py_bin = str(venv_py) if venv_py.is_file() else sys.executable
        tok_name, auth_name = _sidecar_secret_names("dev_relay")
        _ensure_bearer_secrets(secrets_dir, tok_name, auth_name)
        env = {
            **base_env,
            "DEV_RELAY_PORT": str(spec["port"]),
            "DEV_RELAY_TOKEN_FILE": str(secrets_dir / tok_name),
            "DEV_RELAY_REPORTER": str(ucfg.get("reporter") or local.instance_name),
        }
        if ucfg.get("policy_file"):
            env["DEV_RELAY_POLICY_FILE"] = str(Path(str(ucfg["policy_file"])).expanduser())
        if ucfg.get("relay_dir"):
            env["DEV_RELAY_DIR"] = str(Path(str(ucfg["relay_dir"])).expanduser())
        if ucfg.get("backend"):
            env["DEV_RELAY_BACKEND"] = str(ucfg["backend"]).strip().lower()
        if ucfg.get("beads_project"):
            env["DEV_RELAY_BEADS_PROJECT"] = str(ucfg["beads_project"]).strip()
        if ucfg.get("work_tracker_bin"):
            env["DEV_RELAY_WORK_TRACKER_BIN"] = str(ucfg["work_tracker_bin"]).strip()
        if ucfg.get("work_tracker_root"):
            env["DEV_RELAY_WORK_TRACKER_ROOT"] = str(Path(str(ucfg["work_tracker_root"])).expanduser())
        if ucfg.get("bd_bin"):
            env["DEV_RELAY_BD_BIN"] = str(ucfg["bd_bin"]).strip()
        defs["dev_relay"] = ServiceDef(
            name=f"agent-pack-{local.slug}-dev-relay",
            macos_label=f"io.constellation.{local.slug}-dev-relay",
            argv=[py_bin, str(tools_dir / "dev_relay_mcp.py")],
            workdir=tools_dir,
            env=env,
            log_dir=tools_dir,
            log_prefix="dev-relay-mcp",
        )

    if "reach" in rendered.sidecars:
        spec = rendered.sidecars["reach"]
        if spec.get("reach_mode") == "http-adapter":
            tok_name, _ = _sidecar_secret_names("reach")
            reach_bin = preflight.reach_bin if preflight is not None else None
            if not reach_bin:
                explicit = str(spec["user_config"].get("reach_bin") or "").strip()
                reach_bin = str(Path(explicit).expanduser()) if explicit else default_reach_bin(platform=platform)
            if not reach_bin:
                raise RuntimeError(
                    "Cannot configure 'reach' http-adapter sidecar: no `amplifier-reach` binary found."
                )
            defs["reach"] = ServiceDef(
                name=f"agent-pack-{local.slug}-reach-mcp",
                macos_label=f"io.constellation.{local.slug}-reach-mcp",
                argv=[
                    reach_bin,
                    "--connection-file",
                    str(spec["link_file"]),
                    "mcp",
                    "--http",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(spec["port"]),
                    "--token-file",
                    str(secrets_dir / tok_name),
                ],
                workdir=tools_dir,
                env=base_env,
                log_dir=tools_dir,
                log_prefix="reach-mcp",
            )

    if "reach_browser" in rendered.sidecars:
        spec = rendered.sidecars["reach_browser"]
        ucfg = spec["user_config"]
        venv_py = local.vigil_home / "venv" / ("Scripts/python.exe" if platform == "windows" else "bin/python")
        py_bin = str(venv_py) if venv_py.is_file() else sys.executable
        tok_name, _ = _sidecar_secret_names("reach_browser")
        triage_list: list[str] = []
        if "triage_services" in ucfg:
            raw_triage = ucfg["triage_services"]
            if isinstance(raw_triage, list):
                triage_list = [str(x).strip().lower() for x in raw_triage if str(x).strip()]
            elif isinstance(raw_triage, str):
                triage_list = [x.strip().lower() for x in raw_triage.split(",") if x.strip()]
            else:
                raise ValueError("[integrations.reach_browser_config] triage_services must be a list of service names")
            valid_triage = {"google_messages", "linkedin_messaging", "facebook_messenger"}
            bad_triage = [s for s in triage_list if s not in valid_triage]
            if bad_triage:
                raise ValueError(
                    f"[integrations.reach_browser_config] unknown triage_services {bad_triage}; "
                    f"expected subset of {sorted(valid_triage)}"
                )
            if triage_list and not (ucfg.get("allowed_profile_ids") or ucfg.get("allowed_accounts")):
                raise ValueError(
                    "[integrations.reach_browser_config] triage_services requires allowed_profile_ids or "
                    "allowed_accounts so background triage stays pinned to one explicit browser profile"
                )
        env = {
            **base_env,
            "REACH_GUARD_PORT": str(spec["port"]),
            "REACH_LINK_FILE": str(Path(str(ucfg.get("link_file") or "")).expanduser()),
            "REACH_GUARD_TOKEN_FILE": str(secrets_dir / tok_name),
        }
        for cfg_key, env_key in (
            ("allowed_profile_ids", "REACH_ALLOWED_PROFILE_IDS"),
            ("allowed_accounts", "REACH_ALLOWED_ACCOUNTS"),
        ):
            if cfg_key not in ucfg:
                continue
            raw_val = ucfg[cfg_key]
            if isinstance(raw_val, list):
                items = [str(x).strip() for x in raw_val if str(x).strip()]
            elif isinstance(raw_val, str):
                items = [x.strip() for x in raw_val.split(",") if x.strip()]
            else:
                raise ValueError(
                    f"[integrations.reach_browser_config] {cfg_key} must be a non-empty list of strings or comma-separated string"
                )
            if not items:
                raise ValueError(
                    f"[integrations.reach_browser_config] {cfg_key} is set but empty; provide at least one entry or omit the key"
                )
            env[env_key] = ",".join(items)
        # Only provision the dedicated triage-only bearer token & Vigil source after allowlist validation succeeds.
        if triage_list:
            triage_tok_name, triage_auth_name = "reach-triage-token", "reach-triage-auth"
            _ensure_bearer_secrets(secrets_dir, triage_tok_name, triage_auth_name)
            env["REACH_TRIAGE_TOKEN_FILE"] = str(secrets_dir / triage_tok_name)
            vigil_secrets = local.vigil_home / "secrets"
            if local.vigil_home.is_dir():
                vigil_secrets.mkdir(mode=0o700, parents=True, exist_ok=True)
                if os.name == "posix":
                    os.chmod(vigil_secrets, 0o700)
                _private_write_bytes(vigil_secrets / triage_auth_name, (secrets_dir / triage_auth_name).read_bytes(), 0o600)
                source_doc = {
                    "type": "http",
                    "url": str(spec["url"]),
                    "bearer_secret": triage_auth_name,
                    "read_only_tools": ["reach_web_inbox_triage"],
                }
                _private_write_bytes(
                    vigil_secrets / "reach-browser-source",
                    (json.dumps(source_doc, indent=2) + "\n").encode("utf-8"),
                    0o600,
                )
            elif notes is not None:
                notes.append("vigil_home does not exist yet; skipped writing reach-browser-source monitor secret.")
        if local.integration_enabled("team_pulse"):
            tp = local.integration_config("team_pulse")
            if tp.get("base_url") and tp.get("resource"):
                env["TEAMPULSE_BASE_URL"] = str(tp["base_url"])
                env["TEAMPULSE_RESOURCE"] = str(tp["resource"])
            elif notes is not None:
                notes.append(
                    "team_pulse = true is set, but [integrations.team_pulse_config] is missing base_url or resource; "
                    "Team Pulse tools remain disabled in reach_guard."
                )
        defs["reach_browser"] = ServiceDef(
            name=f"agent-pack-{local.slug}-reach-guard",
            macos_label=f"io.constellation.{local.slug}-reach-guard",
            argv=[py_bin, str(tools_dir / "reach_guard.py")],
            workdir=tools_dir,
            env=env,
            log_dir=tools_dir,
            log_prefix="reach-guard",
        )

    if "ado" in rendered.sidecars:
        spec = rendered.sidecars["ado"]
        ucfg = spec["user_config"]
        tok_name, _ = _sidecar_secret_names("ado")
        ado_node = resolved_nodes["ado"]
        ado_env = {"HOME": str(Path.home()), "PATH": _prepend_bin_to_path(ado_node, base_path, platform)}
        args = [
            bridge_bin, "serve",
            "--host", "127.0.0.1",
            "--port", str(spec["port"]),
            "--token-file", str(secrets_dir / tok_name),
            "--command", ado_node,
            "--arg", str(tools_dir / "node-mcp" / str(spec["entrypoint"])),
            "--arg", str(ucfg.get("org") or ""),
            "--arg", "--authentication", "--arg", "azcli",
        ]
        if ucfg.get("tenant"):
            args.extend(["--arg", "--tenant", "--arg", str(ucfg["tenant"])])
        domains = list(ucfg.get("domains") or ["core", "repositories", "pipelines", "work"])
        if domains:
            args.extend(["--arg", "-d"])
            for dom in domains:
                args.extend(["--arg", str(dom)])
        defs["ado"] = ServiceDef(
            name=f"agent-pack-{local.slug}-ado-mcp",
            macos_label=f"io.constellation.{local.slug}-ado-mcp-bridge",
            argv=args,
            workdir=tools_dir,
            env=ado_env,
            log_dir=tools_dir,
            log_prefix="ado-mcp",
        )

    if "azure_readonly" in rendered.sidecars:
        spec = rendered.sidecars["azure_readonly"]
        ucfg = spec["user_config"]
        tok_name, _ = _sidecar_secret_names("azure_readonly")
        az_node = resolved_nodes["azure_readonly"]
        az_env = {"HOME": str(Path.home()), "PATH": _prepend_bin_to_path(az_node, base_path, platform)}
        namespaces = list(ucfg.get("namespaces") or ["subscription", "group", "storage", "monitor", "resourcehealth"])
        args = [
            bridge_bin, "serve",
            "--host", "127.0.0.1",
            "--port", str(spec["port"]),
            "--token-file", str(secrets_dir / tok_name),
            "--command", az_node,
            "--arg", str(tools_dir / "node-mcp" / str(spec["entrypoint"])),
            "--arg", "server", "--arg", "start",
            "--arg", "--mode", "--arg", "namespace",
            "--arg", "--read-only",
        ]
        for ns in namespaces:
            args.extend(["--arg", "--namespace", "--arg", str(ns)])
        defs["azure_readonly"] = ServiceDef(
            name=f"agent-pack-{local.slug}-azure-mcp",
            macos_label=f"io.constellation.{local.slug}-azure-mcp-bridge",
            argv=args,
            workdir=tools_dir,
            env=az_env,
            log_dir=tools_dir,
            log_prefix="azure-mcp",
        )

    return defs


def _build_sync_def(
    local: LocalConfig,
    agent_pack_bin: str,
    platform: str,
    config_root: Path | None = None,
) -> ServiceDef:
    cfg_dir = config_dir_for(local.slug, config_root)
    logs_dir = cfg_dir / "logs"
    logs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    args = [agent_pack_bin, "sync", "--instance", local.slug]
    if config_root is not None:
        args.extend(["--config-root", str(config_root)])
    return ServiceDef(
        name=f"agent-pack-sync-{local.slug}",
        macos_label=f"io.constellation.agent-pack-sync.{local.slug}",
        argv=args,
        workdir=local.repo_path,
        env={"HOME": str(Path.home()), "PATH": default_env_path(platform)},
        log_dir=logs_dir,
        log_prefix="sync",
        interval_seconds=int(local.sync_interval_seconds),
    )


def build_sync_plist(
    local: LocalConfig,
    agent_pack_bin: str,
    config_root: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    svc = _build_sync_def(local, agent_pack_bin, "macos", config_root=config_root)
    return svc.macos_label, to_launchd_plist(svc)


def apply_instance(
    slug: str,
    *,
    config_root: Path | None = None,
    launch_agents_dir: Path | None = None,
    service_dir: Path | None = None,
    manage_launchd: bool = True,
    manage_services: bool | None = None,
    use_live_cli: bool = True,
    run_npm: bool = True,
    agent_pack_bin: str | None = None,
    platform_override: str | None = None,
) -> ApplyResult:
    plat = detect_platform(platform_override)
    cfg_dir = config_dir_for(slug, config_root)
    local = load_local_config(cfg_dir / "local.toml")
    pack = load_pack(local.repo_path / local.pack)
    rendered = render_pack(pack, local)
    result = ApplyResult(slug=local.slug, pack_id=pack.id, pack_version=pack.version)

    # Pre-resolve and validate all required Node.js runtimes BEFORE any secret,
    # config, live-API, sidecar-asset, or service mutations so refusal leaves disk untouched.
    preflight = _preflight_sidecar_runtimes(local, rendered, plat)
    result.notes.extend(preflight.notes)

    state_path = cfg_dir / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    raw_owned = state.get("managed_mcp_mutations")
    managed_by_rt = dict(raw_owned) if isinstance(raw_owned, dict) else {}
    raw_ro_owned = state.get("managed_readonly_urls")
    managed_readonly_by_rt = dict(raw_ro_owned) if isinstance(raw_ro_owned, dict) else {}
    raw_conn_owned = state.get("managed_tool_connections")
    previously_managed_connections = (
        {str(x) for x in raw_conn_owned if isinstance(x, str)}
        if isinstance(raw_conn_owned, list)
        else None
    )
    raw_svc_owned = state.get("managed_services")
    previously_managed_services = dict(raw_svc_owned) if isinstance(raw_svc_owned, dict) else {}

    def _persist_ownership(ownership: dict[str, list[str]]) -> None:
        state["managed_mcp_mutations"] = ownership
        _private_write_bytes(state_path, (json.dumps(state, indent=2) + "\n").encode("utf-8"), 0o600)

    def _persist_readonly_ownership(ro_ownership: dict[str, list[str]]) -> None:
        state["managed_readonly_urls"] = ro_ownership
        _private_write_bytes(state_path, (json.dumps(state, indent=2) + "\n").encode("utf-8"), 0o600)

    effective_manage = manage_launchd if manage_services is None else manage_services
    all_conn_names = {str(spec["connection_name"]) for spec in pack.sidecars.values()}
    desired_conn_names = {str(spec["connection_name"]) for spec in rendered.sidecars.values()}
    _reconcile_instance_config(
        local,
        rendered,
        all_conn_names,
        result,
        use_live_cli=use_live_cli,
        previously_managed_connections=previously_managed_connections,
    )
    # Persist tool-connection ownership immediately after config reconciliation so a later
    # exception (e.g. during service reload) cannot orphan an enabled connection.
    next_managed_connections = (
        sorted((previously_managed_connections or set()) | desired_conn_names)
        if result.incomplete
        else sorted(desired_conn_names)
    )
    state["managed_tool_connections"] = next_managed_connections
    _private_write_bytes(state_path, (json.dumps(state, indent=2) + "\n").encode("utf-8"), 0o600)

    _ensure_acp_token(local, rendered, result, use_live_cli=use_live_cli)
    _reconcile_slack_context(local, result, rendered=rendered, use_live_cli=use_live_cli)
    _reconcile_approval_policy_delegation(local, result, use_live_cli=use_live_cli)
    updated_ownership = _reconcile_runtime_trust(
        local,
        rendered,
        result,
        managed_by_rt,
        persist_state=_persist_ownership,
        managed_readonly_by_rt=managed_readonly_by_rt,
        persist_readonly_state=_persist_readonly_ownership,
    )
    _reconcile_vigil_tls_env(local, result)
    _reconcile_vigil_monitors(local, rendered, result)
    _reconcile_vigil_github(local, result)

    changed_sidecars = _sync_sidecar_assets(
        local, rendered, result, run_npm=run_npm, platform=plat, preflight=preflight
    )

    target_service_dir = service_dir or launch_agents_dir or default_service_dir(plat)
    cli_bin = agent_pack_bin or shutil.which("agent-pack") or str(Path(sys.executable).parent / "agent-pack")
    sidecar_defs = _build_sidecar_defs(
        local, rendered, plat, notes=result.notes, preflight=preflight
    )
    sync_def = _build_sync_def(local, cli_bin, plat, config_root=config_root)
    removed_services = {
        sid: meta
        for sid, meta in previously_managed_services.items()
        if sid not in sidecar_defs and isinstance(meta, dict)
    }

    # Record union of previous + desired managed services BEFORE reconciling so an exception
    # mid-reconcile (e.g. launchctl/systemctl failure) cannot orphan a newly written unit.
    pre_reconcile_services = {
        **{sid: meta for sid, meta in previously_managed_services.items() if isinstance(meta, dict)},
        **{
            sid: {"name": svc.name, "macos_label": svc.macos_label}
            for sid, svc in sidecar_defs.items()
        },
    }
    state["managed_services"] = pre_reconcile_services
    _private_write_bytes(state_path, (json.dumps(state, indent=2) + "\n").encode("utf-8"), 0o600)

    failed_service_removals = reconcile_services(
        plat,
        sidecar_defs,
        sync_def,
        changed_sidecars,
        target_service_dir,
        effective_manage,
        _private_write_bytes,
        result.changed_files,
        result.restarted_services,
        result.notes,
        removed_services=removed_services,
    )

    next_managed_services = {
        sid: {"name": svc.name, "macos_label": svc.macos_label}
        for sid, svc in sidecar_defs.items()
    }
    for sid in failed_service_removals:
        if sid in removed_services:
            next_managed_services[sid] = removed_services[sid]

    state.update({
        "pack_id": pack.id,
        "pack_version": pack.version,
        "platform": plat,
        "managed_mcp_mutations": updated_ownership,
        "managed_readonly_urls": managed_readonly_by_rt,
        "managed_tool_connections": next_managed_connections,
        "managed_services": next_managed_services,
    })
    if not result.incomplete:
        state["instructions_sha256"] = hashlib.sha256(rendered.instructions.encode("utf-8")).hexdigest()[:16]
    _private_write_bytes(state_path, (json.dumps(state, indent=2) + "\n").encode("utf-8"), 0o600)
    return result

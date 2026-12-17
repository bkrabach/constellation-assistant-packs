"""Idempotent reconciliation of rendered pack state onto a local Constellation installation."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import plistlib
import secrets
import shutil
import subprocess
import sys
from typing import Any

from .pack import LocalConfig, RenderedPack, config_dir_for, load_local_config, load_pack, render_pack

MONITOR_START = "# --- agent-pack managed monitors (start) ---"
MONITOR_END = "# --- agent-pack managed monitors (end) ---"


@dataclass
class ApplyResult:
    slug: str
    pack_id: str
    pack_version: str
    changed_files: list[str] = field(default_factory=list)
    restarted_services: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _private_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> bool:
    """Write bytes atomically with private mode; return True if content changed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file() and path.read_bytes() == data:
        if (path.stat().st_mode & 0o777) != mode:
            os.chmod(path, mode)
        return False
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    return True


def _ensure_bearer_secrets(secrets_dir: Path, token_name: str, auth_name: str) -> None:
    """Create a loopback bearer token + `Bearer <token>` auth secret once if absent."""
    token_path = secrets_dir / token_name
    auth_path = secrets_dir / auth_name
    if token_path.is_file() and auth_path.is_file():
        return
    token = token_path.read_text(encoding="utf-8").strip() if token_path.is_file() else secrets.token_hex(32)
    _private_write_bytes(token_path, (token + "\n").encode("utf-8"), 0o600)
    _private_write_bytes(auth_path, f"Bearer {token}\n".encode("utf-8"), 0o600)


def _sidecar_secret_names(sid: str) -> tuple[str, str]:
    mapping = {
        "workiq": ("workiq-bridge-token", "workiq-bridge-auth"),
        "reach_browser": ("reach-guard-token", "reach-browser-auth"),
        "ado": ("ado-mcp-token", "ado-mcp-auth"),
        "azure_readonly": ("azure-mcp-token", "azure-mcp-auth"),
    }
    return mapping.get(sid, (f"{sid}-token", f"{sid}-auth"))


def _reconcile_instance_config(
    local: LocalConfig,
    rendered: RenderedPack,
    all_pack_connection_names: set[str],
    result: ApplyResult,
) -> None:
    cfg_path = local.agent_instance_home / "config.json"
    if not cfg_path.is_file():
        result.notes.append(f"Skipped missing AgentInstance config: {cfg_path}")
        return
    doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg = doc.get("config")
    if not isinstance(cfg, dict):
        raise ValueError(f"Unexpected config.json structure in {cfg_path}")

    secrets_dir = local.agent_instance_home / "secrets"
    secrets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    changed = False
    if cfg.get("instructions") != rendered.instructions:
        cfg["instructions"] = rendered.instructions
        changed = True

    existing = list(cfg.get("tool_connections") or [])
    unmanaged = [c for c in existing if c.get("name") not in all_pack_connection_names]
    managed: list[dict[str, Any]] = []
    for sid, spec in rendered.sidecars.items():
        tok_name, auth_name = _sidecar_secret_names(sid)
        if sid != "workiq" or not (secrets_dir / auth_name).is_file():
            _ensure_bearer_secrets(secrets_dir, tok_name, auth_name)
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

    if changed:
        doc["revision"] = int(doc.get("revision") or 0) + 1
        data = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        if _private_write_bytes(cfg_path, data, 0o600):
            result.changed_files.append(str(cfg_path))


def _reconcile_runtime_trust(local: LocalConfig, rendered: RenderedPack, result: ApplyResult) -> None:
    """Ensure enabled read-only sidecars are trusted in runtime.json.

    Never adds new write mutations to `allowed_mcp_mutations` automatically.
    """
    rt_path = local.agent_instance_home / "engine" / "runtime.json"
    if not rt_path.is_file():
        result.notes.append(f"Skipped missing engine runtime.json: {rt_path}")
        return
    rt = json.loads(rt_path.read_text(encoding="utf-8"))
    trusted = list(rt.get("trusted_mcp_readonly_urls") or [])
    added = False
    for spec in rendered.sidecars.values():
        if spec.get("trust_readonly") and spec["url"] not in trusted:
            trusted.append(spec["url"])
            added = True
    if added:
        rt["trusted_mcp_readonly_urls"] = trusted
        data = (json.dumps(rt, indent=2) + "\n").encode("utf-8")
        if _private_write_bytes(rt_path, data, 0o600):
            result.changed_files.append(str(rt_path))


def _format_monitors_toml(monitors: list[dict[str, Any]]) -> str:
    if not monitors:
        return ""
    lines = [MONITOR_START]
    for m in monitors:
        lines.append("[[monitors]]")
        lines.append(f'id = {json.dumps(str(m["id"]))}')
        lines.append(f'interval_minutes = {int(m.get("interval_minutes", 30))}')
        lines.append(f'timezone = {json.dumps(str(m.get("timezone", "America/Los_Angeles")))}')
        lines.append(f'source_secret = {json.dumps(str(m["source_secret"]))}')
        lines.append(f'tool = {json.dumps(str(m["tool"]))}')
        lines.append(f'result_format = {json.dumps(str(m.get("result_format", "json")))}')
        if m.get("compared_path"):
            lines.append(f'compared_path = {json.dumps(str(m["compared_path"]))}')
        lines.append(f'kind = {json.dumps(str(m.get("kind", "briefing")))}')
        lines.append(f'notify_on_first = {"true" if m.get("notify_on_first") else "false"}')
        lines.append(f'draft = {"true" if m.get("draft") else "false"}')
        lines.append(f'untrusted = {"true" if m.get("untrusted", True) else "false"}')
        entity_urls = list(m.get("entity_urls") or [])
        lines.append(f"arguments = {{ entityUrls = {json.dumps(entity_urls)} }}")
        lines.append("")
    lines.append(MONITOR_END)
    return "\n".join(lines) + "\n"


def _reconcile_vigil_monitors(local: LocalConfig, rendered: RenderedPack, result: ApplyResult) -> None:
    vigil_toml = local.vigil_home / "vigil.toml"
    if not vigil_toml.is_file():
        result.notes.append(f"Skipped missing vigil.toml: {vigil_toml}")
        return
    original = vigil_toml.read_text(encoding="utf-8")
    block = _format_monitors_toml(rendered.monitors)

    if MONITOR_START in original and MONITOR_END in original:
        before, rest = original.split(MONITOR_START, 1)
        _, after = rest.split(MONITOR_END, 1)
        updated = before.rstrip() + ("\n\n" + block if block else "\n") + after.lstrip("\n")
    elif block:
        # Avoid duplicating monitors if they already exist with the same ids outside the marker block.
        existing_ids = {m["id"] for m in rendered.monitors if f'id = "{m["id"]}"' in original}
        missing = [m for m in rendered.monitors if m["id"] not in existing_ids]
        if not missing:
            return
        updated = original.rstrip() + "\n\n" + _format_monitors_toml(missing)
    else:
        return

    if updated != original:
        if _private_write_bytes(vigil_toml, updated.encode("utf-8"), 0o600):
            result.changed_files.append(str(vigil_toml))


def _sync_sidecar_assets(
    local: LocalConfig,
    rendered: RenderedPack,
    result: ApplyResult,
    *,
    run_npm: bool = True,
) -> set[str]:
    """Copy sidecar scripts & install pinned npm packages only when content changed.

    Returns set of sidecar IDs whose runtime code/deps changed.
    """
    changed_sidecars: set[str] = set()
    tools_dir = local.agent_instance_home / "tools"
    tools_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    if "reach_browser" in rendered.sidecars:
        spec = rendered.sidecars["reach_browser"]
        src = Path(spec["_pack_dir"]) / str(spec["script"])
        dst = tools_dir / "reach_guard.py"
        if _private_write_bytes(dst, src.read_bytes(), 0o700):
            result.changed_files.append(str(dst))
            changed_sidecars.add("reach_browser")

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
                npm_bin = shutil.which("npm")
                if npm_bin:
                    subprocess.run(
                        [npm_bin, "--prefix", str(node_dir), "install", "--no-audit", "--no-fund"],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    changed_sidecars.update(node_sids)
                else:
                    result.notes.append("npm not found on PATH; skipped node-mcp install")

    return changed_sidecars


def build_sync_plist(
    local: LocalConfig,
    agent_pack_bin: str,
    config_root: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    label = f"io.constellation.agent-pack-sync.{local.slug}"
    cfg_dir = config_dir_for(local.slug, config_root)
    logs_dir = cfg_dir / "logs"
    logs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    args = [agent_pack_bin, "sync", "--instance", local.slug]
    if config_root is not None:
        args.extend(["--config-root", str(config_root)])
    payload: dict[str, Any] = {
        "Label": label,
        "ProgramArguments": args,
        "WorkingDirectory": str(local.repo_path),
        "RunAtLoad": False,
        "StartInterval": int(local.sync_interval_seconds),
        "EnvironmentVariables": {
            "HOME": str(Path.home()),
            "PATH": f"{Path.home()}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        },
        "StandardOutPath": str(logs_dir / "sync.stdout.log"),
        "StandardErrorPath": str(logs_dir / "sync.stderr.log"),
    }
    return label, payload


def _launchd_base_path() -> str:
    return f"{Path.home()}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


def _sidecar_plist(
    label: str,
    argv: list[str],
    tools_dir: Path,
    log_prefix: str,
    env: dict[str, str],
) -> tuple[str, dict[str, Any]]:
    return (
        label,
        {
            "Label": label,
            "ProgramArguments": argv,
            "WorkingDirectory": str(tools_dir),
            "RunAtLoad": True,
            "KeepAlive": True,
            "ThrottleInterval": 5,
            "EnvironmentVariables": env,
            "StandardOutPath": str(tools_dir / f"{log_prefix}.stdout.log"),
            "StandardErrorPath": str(tools_dir / f"{log_prefix}.stderr.log"),
        },
    )


def _reach_guard_plist(local: LocalConfig, spec: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    tools_dir = local.agent_instance_home / "tools"
    secrets_dir = local.agent_instance_home / "secrets"
    ucfg = spec["user_config"]
    py_bin = str(local.vigil_home / "venv" / "bin" / "python")
    if not Path(py_bin).is_file():
        py_bin = sys.executable
    tok_name, _ = _sidecar_secret_names("reach_browser")
    env = {
        "HOME": str(Path.home()),
        "PATH": _launchd_base_path(),
        "REACH_GUARD_PORT": str(spec["port"]),
        "REACH_LINK_FILE": str(Path(str(ucfg.get("link_file") or "")).expanduser()),
        "REACH_GUARD_TOKEN_FILE": str(secrets_dir / tok_name),
    }
    if local.integration_enabled("team_pulse"):
        tp = local.integration_config("team_pulse")
        if tp.get("base_url") and tp.get("resource"):
            env["TEAMPULSE_BASE_URL"] = str(tp["base_url"])
            env["TEAMPULSE_RESOURCE"] = str(tp["resource"])
    return _sidecar_plist(
        f"io.constellation.{local.slug}-reach-guard",
        [py_bin, str(tools_dir / "reach_guard.py")],
        tools_dir,
        "reach-guard",
        env,
    )


def _ado_plist(local: LocalConfig, spec: dict[str, Any], bridge_bin: str, node_bin: str) -> tuple[str, dict[str, Any]]:
    tools_dir = local.agent_instance_home / "tools"
    secrets_dir = local.agent_instance_home / "secrets"
    ucfg = spec["user_config"]
    tok_name, _ = _sidecar_secret_names("ado")
    args = [
        bridge_bin, "serve",
        "--host", "127.0.0.1",
        "--port", str(spec["port"]),
        "--token-file", str(secrets_dir / tok_name),
        "--command", node_bin,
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
    return _sidecar_plist(
        f"io.constellation.{local.slug}-ado-mcp-bridge",
        args,
        tools_dir,
        "ado-mcp",
        {"HOME": str(Path.home()), "PATH": _launchd_base_path()},
    )


def _azure_plist(local: LocalConfig, spec: dict[str, Any], bridge_bin: str, node_bin: str) -> tuple[str, dict[str, Any]]:
    tools_dir = local.agent_instance_home / "tools"
    secrets_dir = local.agent_instance_home / "secrets"
    ucfg = spec["user_config"]
    tok_name, _ = _sidecar_secret_names("azure_readonly")
    namespaces = list(ucfg.get("namespaces") or ["subscription", "group", "storage", "monitor", "resourcehealth"])
    args = [
        bridge_bin, "serve",
        "--host", "127.0.0.1",
        "--port", str(spec["port"]),
        "--token-file", str(secrets_dir / tok_name),
        "--command", node_bin,
        "--arg", str(tools_dir / "node-mcp" / str(spec["entrypoint"])),
        "--arg", "server", "--arg", "start",
        "--arg", "--mode", "--arg", "namespace",
        "--arg", "--read-only",
    ]
    for ns in namespaces:
        args.extend(["--arg", "--namespace", "--arg", str(ns)])
    return _sidecar_plist(
        f"io.constellation.{local.slug}-azure-mcp-bridge",
        args,
        tools_dir,
        "azure-mcp",
        {"HOME": str(Path.home()), "PATH": _launchd_base_path()},
    )


def _build_sidecar_plists(local: LocalConfig, rendered: RenderedPack) -> dict[str, tuple[str, dict[str, Any]]]:
    bridge_bin = str(Path.home() / "Library/Application Support/WorkIQBridge/venv/bin/workiq-mcp-bridge")
    node_bin = shutil.which("node") or "/opt/homebrew/bin/node"
    plists: dict[str, tuple[str, dict[str, Any]]] = {}
    if "reach_browser" in rendered.sidecars:
        plists["reach_browser"] = _reach_guard_plist(local, rendered.sidecars["reach_browser"])
    if "ado" in rendered.sidecars:
        plists["ado"] = _ado_plist(local, rendered.sidecars["ado"], bridge_bin, node_bin)
    if "azure_readonly" in rendered.sidecars:
        plists["azure_readonly"] = _azure_plist(local, rendered.sidecars["azure_readonly"], bridge_bin, node_bin)
    return plists


def _reload_launch_agent(label: str, plist_path: Path) -> None:
    uid = os.getuid()
    subprocess.run(["launchctl", "bootout", f"gui/{uid}/{label}"], capture_output=True)
    subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)], check=True, capture_output=True)


def apply_instance(
    slug: str,
    *,
    config_root: Path | None = None,
    launch_agents_dir: Path | None = None,
    manage_launchd: bool = True,
    run_npm: bool = True,
    agent_pack_bin: str | None = None,
) -> ApplyResult:
    cfg_dir = config_dir_for(slug, config_root)
    local = load_local_config(cfg_dir / "local.toml")
    pack = load_pack(local.repo_path / local.pack)
    rendered = render_pack(pack, local)
    result = ApplyResult(slug=local.slug, pack_id=pack.id, pack_version=pack.version)

    all_conn_names = {str(spec["connection_name"]) for spec in pack.sidecars.values()}
    _reconcile_instance_config(local, rendered, all_conn_names, result)
    _reconcile_runtime_trust(local, rendered, result)
    _reconcile_vigil_monitors(local, rendered, result)

    changed_sidecars = _sync_sidecar_assets(local, rendered, result, run_npm=run_npm)

    la_dir = launch_agents_dir or (Path.home() / "Library" / "LaunchAgents")
    la_dir.mkdir(parents=True, exist_ok=True)

    # Reconcile enabled sidecar LaunchAgents and restart only those whose plist or assets changed.
    for sid, (label, payload) in _build_sidecar_plists(local, rendered).items():
        ppath = la_dir / f"{label}.plist"
        plist_changed = _private_write_bytes(ppath, plistlib.dumps(payload), 0o600)
        if plist_changed:
            result.changed_files.append(str(ppath))
        if manage_launchd and (plist_changed or sid in changed_sidecars):
            _reload_launch_agent(label, ppath)
            result.restarted_services.append(label)

    # Reconcile the 30-minute auto-sync LaunchAgent.
    cli_bin = agent_pack_bin or shutil.which("agent-pack") or str(Path(sys.executable).parent / "agent-pack")
    sync_label, sync_payload = build_sync_plist(local, cli_bin, config_root=config_root)
    sync_plist = la_dir / f"{sync_label}.plist"
    sync_changed = _private_write_bytes(sync_plist, plistlib.dumps(sync_payload), 0o600)
    if sync_changed:
        result.changed_files.append(str(sync_plist))
        if manage_launchd:
            _reload_launch_agent(sync_label, sync_plist)
            result.restarted_services.append(sync_label)

    # Save lightweight apply state.
    state_path = cfg_dir / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    state.update({
        "pack_id": pack.id,
        "pack_version": pack.version,
        "instructions_sha256": hashlib.sha256(rendered.instructions.encode("utf-8")).hexdigest()[:16],
    })
    _private_write_bytes(state_path, (json.dumps(state, indent=2) + "\n").encode("utf-8"), 0o600)
    return result

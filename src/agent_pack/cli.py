"""Thin Click CLI for agent-pack (macOS, Linux/WSL, and Windows)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import urllib.error
import urllib.request
import webbrowser
import click

from .apply import _private_write_bytes, apply_instance
from .pack import DEFAULT_CONFIG_ROOT, DEFAULT_SYNC_INTERVAL_S, config_dir_for, load_local_config, load_pack, render_pack, slugify
from .platform import (
    default_agent_instance_home,
    default_packs_repo_dir,
    default_reach_link_file,
    default_slack_home,
    default_vigil_home,
    detect_platform,
    is_wsl,
)
from .sync import sync_instance
from .upgrade import ALL_COMPONENTS, upgrade_instance
from .verify import verify_instance


def _detect_timezone() -> str:
    tz_link = Path("/etc/localtime")
    try:
        resolved = str(tz_link.resolve())
        if "zoneinfo/" in resolved:
            return resolved.split("zoneinfo/", 1)[1]
    except OSError:
        pass
    return "America/Los_Angeles"


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _write_local_toml(path: Path, data: dict) -> None:
    inst = data["instance"]
    owner = data["owner"]
    integ = data["integrations"]
    lines = [
        f'pack = {json.dumps(data["pack"])}',
        f'repo_path = {json.dumps(data["repo_path"])}',
        "",
        "[instance]",
        f'slug = {json.dumps(inst["slug"])}',
        f'name = {json.dumps(inst["name"])}',
        f'agent_instance_home = {json.dumps(inst["agent_instance_home"])}',
        f'vigil_home = {json.dumps(inst["vigil_home"])}',
        f'slack_home = {json.dumps(inst["slack_home"])}',
        "",
        "[owner]",
        f'name = {json.dumps(owner["name"])}',
        f'email = {json.dumps(owner["email"])}',
        f'timezone = {json.dumps(owner["timezone"])}',
        "",
        "[sync]",
        f'interval_seconds = {int(data["sync_interval_seconds"])}',
        "",
        "[integrations]",
        f'google_workspace = {"true" if integ.get("google_workspace") else "false"}',
        f'microsoft_personal = {"true" if integ.get("microsoft_personal") else "false"}',
        f'dev_relay = {"true" if integ.get("dev_relay") else "false"}',
        f'workiq = {"true" if integ["workiq"] else "false"}',
        f'reach = {"true" if integ.get("reach") else "false"}',
        f'reach_browser = {"true" if integ["reach_browser"] else "false"}',
        f'team_pulse = {"true" if integ["team_pulse"] else "false"}',
        f'ado = {"true" if integ["ado"] else "false"}',
        f'azure_readonly = {"true" if integ["azure_readonly"] else "false"}',
        f'github = {"true" if integ["github"] else "false"}',
        "",
    ]
    if integ.get("workiq") and integ.get("workiq_manage_service"):
        lines.extend([
            "[integrations.workiq_config]",
            "manage_service = true",
            "port = 47910",
            "",
        ])
    if integ.get("ado") and integ.get("ado_org"):
        lines.extend([
            "[integrations.ado_config]",
            f'org = {json.dumps(integ["ado_org"])}',
            f'tenant = {json.dumps(integ.get("ado_tenant") or "")}',
            "",
        ])
    if integ.get("reach_browser") and integ.get("reach_link_file"):
        lines.extend([
            "[integrations.reach_browser_config]",
            f'link_file = {json.dumps(integ["reach_link_file"])}',
            "",
        ])
    if integ.get("github"):
        lines.extend([
            "[integrations.github_config]",
            f'identity = {json.dumps(integ.get("github_identity") or "gh", ensure_ascii=False)}',
            f'repos = {json.dumps(list(integ.get("github_repos") or []), ensure_ascii=False)}',
            "",
        ])
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    body = ("\n".join(lines) + "\n").encode("utf-8")
    if os.name == "posix":
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, body)
        finally:
            os.close(fd)
    else:
        path.write_bytes(body)


@click.group()
def main() -> None:
    """Declarative agent packs and automatic sync for Constellation assistants."""


@main.command()
def doctor() -> None:
    """Check local prerequisites for running a Constellation assistant pack."""
    plat = detect_platform()
    label = f"{plat} (WSL)" if is_wsl() else plat
    click.echo(f"  {'platform':12s} {label}")
    checks: dict[str, str | None] = {
        "git": shutil.which("git"),
        "gh": shutil.which("gh"),
        "node": shutil.which("node"),
        "npm": shutil.which("npm"),
        "workiq-bridge": shutil.which("workiq-mcp-bridge"),
        "az": shutil.which("az"),
    }
    if plat == "macos":
        checks["launchctl"] = shutil.which("launchctl")
    elif plat == "linux":
        checks["systemctl"] = shutil.which("systemctl")
        checks["crontab"] = shutil.which("crontab")
    elif plat == "windows":
        checks["schtasks"] = shutil.which("schtasks")

    for name, found in checks.items():
        mark = "OK" if found else "MISSING"
        click.echo(f"  {name:12s} {mark:8s} {found or ''}")
    if checks["gh"]:
        r = subprocess.run([checks["gh"], "auth", "status"], capture_output=True, text=True)
        click.echo(f"  {'gh auth':12s} {'OK' if r.returncode == 0 else 'LOGIN'}")


@main.command()
@click.option("--repo", type=click.Path(path_type=Path), default=default_packs_repo_dir(), show_default=True)
@click.option("--pack", default="packs/microsoft", show_default=True)
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option("--interval", "interval_seconds", default=DEFAULT_SYNC_INTERVAL_S, show_default=True, help="Auto-sync interval in seconds (default 1800 = 30m).")
@click.option("--name", "instance_name", default=None, help="Assistant display name.")
@click.option("--owner-name", default=None, help="Your display name.")
@click.option("--owner-email", default=None, help="Your email (optional for personal pack).")
@click.option("--timezone", "tz", default=None, help="IANA timezone (e.g. America/Los_Angeles).")
@click.option("--agent-instance-home", default=None, help="Override AgentInstance home directory.")
@click.option("--vigil-home", default=None, help="Override Vigil home directory.")
@click.option("--slack-home", default=None, help="Override Slack connector home directory.")
@click.option("--workiq/--no-workiq", default=None, help="Enable Microsoft 365 WorkIQ integration.")
@click.option("--google-workspace/--no-google-workspace", "google_workspace", default=None, help="Enable Google Workspace / Gmail MCP integration.")
@click.option("--microsoft-personal/--no-microsoft-personal", "microsoft_personal", default=None, help="Enable Personal Microsoft (Outlook/OneDrive/To Do, consumers) MCP integration.")
@click.option("--dev-relay/--no-dev-relay", "dev_relay", default=None, help="Enable optional least-privilege Bot-to-Dev Worker Relay MCP integration.")
@click.option("--reach/--no-reach", default=None, help="Enable guarded browser integration.")
@click.option("--reach-link-file", default=None, help="Guarded browser link file path.")
@click.option("--ado/--no-ado", default=None, help="Enable Azure DevOps MCP.")
@click.option("--ado-org", default="", help="Azure DevOps organization name.")
@click.option("--ado-tenant", default="", help="Optional Azure Entra tenant ID.")
@click.option("--azure-readonly/--no-azure-readonly", default=None, help="Enable Azure read-only MCP.")
@click.option("--github/--no-github", default=None, help="Enable Vigil built-in GitHub integration.")
@click.option("--github-identity", default="gh", type=click.Choice(["gh", "token", "app"]), show_default=True, help="Vigil GitHub identity.")
@click.option("--github-repo", "github_repos", multiple=True, help="Allowed read-only GitHub repo glob (repeatable, e.g. owner/*).")
@click.option("--yes", "-y", is_flag=True, help="Non-interactive mode: accept defaults for any omitted options.")
@click.option("--no-apply", is_flag=True, help="Write local.toml without applying immediately.")
def init(
    repo: Path,
    pack: str,
    config_root: Path,
    interval_seconds: int,
    instance_name: str | None,
    owner_name: str | None,
    owner_email: str | None,
    tz: str | None,
    agent_instance_home: str | None,
    vigil_home: str | None,
    slack_home: str | None,
    workiq: bool | None,
    google_workspace: bool | None,
    microsoft_personal: bool | None,
    dev_relay: bool | None,
    reach: bool | None,
    reach_link_file: str | None,
    ado: bool | None,
    ado_org: str,
    ado_tenant: str,
    azure_readonly: bool | None,
    github: bool | None,
    github_identity: str,
    github_repos: tuple[str, ...],
    yes: bool,
    no_apply: bool,
) -> None:
    """Onboard a new or existing local assistant instance (interactive or --yes)."""
    plat = detect_platform()
    instance_name = instance_name or ("Assistant" if yes else click.prompt("Assistant name", default="Assistant"))
    slug = slugify(instance_name)
    owner_name = owner_name or (os.environ.get("USER") or os.environ.get("USERNAME") or "Owner" if yes else click.prompt("Your display name"))
    owner_email = owner_email if owner_email is not None else ("" if yes else click.prompt("Email (optional for personal pack)", default=""))
    tz = tz or (_detect_timezone() if yes else click.prompt("Timezone", default=_detect_timezone()))

    def_ai = str(default_agent_instance_home(slug, plat))
    def_vigil = str(default_vigil_home(slug, plat))
    def_slack = str(default_slack_home(slug, plat))
    ai_home = agent_instance_home or (def_ai if yes else click.prompt("AgentInstance home", default=def_ai))
    v_home = vigil_home or (def_vigil if yes else click.prompt("Vigil home", default=def_vigil))
    s_home = slack_home if slack_home is not None else (def_slack if yes else click.prompt("Slack connector home (blank if unused)", default=def_slack))

    pack_lower = pack.lower()
    is_google_pack = "google" in pack_lower
    is_ms_personal_pack = "microsoft-personal" in pack_lower
    is_dev_relay_pack = "dev-relay" in pack_lower
    is_ms_pack = "microsoft" in pack_lower and not is_ms_personal_pack
    gws_on = (is_google_pack if yes else click.confirm("Enable Google Workspace (Gmail, Calendar, Drive, Tasks, Contacts)?", default=is_google_pack)) if google_workspace is None else google_workspace
    ms_personal_on = (is_ms_personal_pack if yes else click.confirm("Enable Personal Microsoft (Outlook, Calendar, OneDrive, To Do)?", default=is_ms_personal_pack)) if microsoft_personal is None else microsoft_personal
    dev_relay_on = (is_dev_relay_pack if yes else click.confirm("Enable Bot-to-Dev Worker Relay MCP?", default=is_dev_relay_pack)) if dev_relay is None else dev_relay
    workiq_on = (is_ms_pack if yes else click.confirm("Enable WorkIQ (Microsoft 365)?", default=is_ms_pack)) if workiq is None else workiq
    reach_on = (False if yes else click.confirm("Enable guarded Amplifier Reach browser?", default=False)) if reach is None else reach
    reach_link = reach_link_file or ""
    if reach_on and not reach_link:
        def_reach = str(default_reach_link_file(slug, plat))
        reach_link = def_reach if yes else click.prompt("Reach browser-only link file", default=def_reach)
    ado_on = (False if yes else click.confirm("Enable Azure DevOps MCP?", default=False)) if ado is None else ado
    if ado_on and not ado_org and not yes:
        ado_org = click.prompt("Azure DevOps org name", default="")
        ado_tenant = click.prompt("Azure Entra tenant ID (optional)", default="")
    azure_on = (False if yes else click.confirm("Enable Azure read-only MCP?", default=False)) if azure_readonly is None else azure_readonly
    github_on = (False if yes else click.confirm("Enable Vigil built-in GitHub?", default=False)) if github is None else github
    gh_repos = [r.strip() for r in github_repos if r.strip()]

    cfg_dir = config_dir_for(slug, config_root)
    local_toml = cfg_dir / "local.toml"
    _write_local_toml(local_toml, {
        "pack": pack,
        "repo_path": str(repo.expanduser().resolve()),
        "sync_interval_seconds": interval_seconds,
        "instance": {
            "slug": slug,
            "name": instance_name,
            "agent_instance_home": ai_home,
            "vigil_home": v_home,
            "slack_home": s_home,
        },
        "owner": {"name": owner_name, "email": owner_email, "timezone": tz},
        "integrations": {
            "google_workspace": gws_on,
            "microsoft_personal": ms_personal_on,
            "dev_relay": dev_relay_on,
            "workiq": workiq_on,
            "workiq_manage_service": bool(workiq_on and not _port_in_use(47910)),
            "reach_browser": reach_on,
            "reach_link_file": reach_link,
            "team_pulse": False,
            "ado": ado_on,
            "ado_org": ado_org,
            "ado_tenant": ado_tenant,
            "azure_readonly": azure_on,
            "github": github_on,
            "github_identity": github_identity,
            "github_repos": gh_repos,
        },
    })
    local_instr = cfg_dir / "local-instructions.md"
    if not local_instr.exists():
        local_instr.write_text("# Add personal assistant preferences here (preserved across pack updates).\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(local_instr, 0o600)

    click.echo(f"Wrote {local_toml}")
    if not no_apply:
        res = apply_instance(slug, config_root=config_root)
        click.echo(f"Applied {res.pack_id} v{res.pack_version}: {len(res.changed_files)} file(s) updated, {len(res.restarted_services)} service(s) reloaded.")
        for note in res.notes:
            click.echo(f"  note: {note}")


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under agent-pack config dir.")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option("--no-services", "--no-launchd", "no_services", is_flag=True, help="Write files/units without reloading OS services.")
def apply(slug: str, config_root: Path, no_services: bool) -> None:
    """Re-render and apply the pack to the local instance immediately."""
    res = apply_instance(slug, config_root=config_root, manage_services=not no_services)
    click.echo(f"Applied {res.pack_id} v{res.pack_version} for {res.slug}")
    for f in res.changed_files:
        click.echo(f"  updated: {f}")
    for svc in res.restarted_services:
        click.echo(f"  reloaded: {svc}")
    for note in res.notes:
        click.echo(f"  note: {note}")


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under agent-pack config dir.")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option("--force", is_flag=True, help="Apply even if git commit SHA is unchanged.")
@click.option("--no-services", "--no-launchd", "no_services", is_flag=True, help="Write files/units without reloading OS services.")
@click.option("--no-upgrade", is_flag=True, help="Skip automatic idle-safe component upgrades during this sync.")
@click.option("--upgrade-now", is_flag=True, help="Force an immediate upstream version check and idle-safe upgrade.")
def sync(slug: str, config_root: Path, force: bool, no_services: bool, no_upgrade: bool, upgrade_now: bool) -> None:
    """Pull latest pack commits (`git pull --ff-only`), apply if changed, and auto-upgrade components when idle."""
    auto_up = False if no_upgrade else (True if upgrade_now else None)
    res = sync_instance(
        slug,
        force=force,
        config_root=config_root,
        manage_launchd=not no_services,
        auto_upgrade=auto_up,
        force_upgrade_check=upgrade_now,
    )
    click.echo(f"[{res.status}] {res.slug}: {res.message}")
    if res.applied:
        for f in res.applied.changed_files:
            click.echo(f"  updated: {f}")
        for svc in res.applied.restarted_services:
            click.echo(f"  reloaded: {svc}")
        for note in res.applied.notes:
            click.echo(f"  note: {note}")
    if res.upgrade and res.upgrade.status != "skipped":
        click.echo(f"  upgrade [{res.upgrade.status}]: {res.upgrade.detail}")


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under agent-pack config dir.")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
def status(slug: str, config_root: Path) -> None:
    """Show installed pack state, auto-sync cadence, and auto-upgrade status."""
    cfg_dir = config_dir_for(slug, config_root)
    local = load_local_config(cfg_dir / "local.toml")
    state_path = cfg_dir / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    plat = state.get("platform") or detect_platform()
    click.echo(f"Instance:     {local.instance_name} ({local.slug})")
    click.echo(f"Platform:     {plat}")
    click.echo(f"Pack:         {local.pack} ({state.get('pack_id', '?')} v{state.get('pack_version', '?')})")
    click.echo(f"Repo:         {local.repo_path}")
    click.echo(f"Synced SHA:   {state.get('synced_sha', 'not synced yet')}")
    click.echo(f"Synced At:    {state.get('synced_at', '-')}")
    click.echo(f"Auto-sync:    every {max(1, local.sync_interval_seconds // 60)} min")
    up_state = f"enabled (check every {max(1, local.upgrade_check_interval_seconds // 60)} min, when idle / auto-heal)" if local.auto_upgrade else "disabled"
    click.echo(f"Auto-upgrade: {up_state}")
    if state.get("pending_upgrade"):
        click.echo(f"Pending upg:  {state.get('pending_upgrade_components') or 'yes'} ({state.get('pending_upgrade_reason') or 'waiting for idle'})")


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under agent-pack config dir.")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option("--timeout", default=10.0, type=float, show_default=True, help="Per-check timeout in seconds.")
@click.option("--no-versions", is_flag=True, help="Skip upstream component version checks.")
@click.option("--live-auth", is_flag=True, help="Run an active read-only WorkIQ `/me` probe to verify M365 sign-in (may trigger sign-in UI if expired).")
@click.option("--json", "as_json", is_flag=True, help="Print machine-readable JSON report.")
def verify(slug: str, config_root: Path, timeout: float, no_versions: bool, live_auth: bool, as_json: bool) -> None:
    """Pre-flight verification of Vigil daemon, `vigil acp` handshake, MCP sidecars, Slack, and component versions."""
    report = verify_instance(slug, config_root=config_root, timeout_s=timeout, check_versions=not no_versions, live_auth=live_auth)
    if as_json:
        click.echo(json.dumps({
            "slug": report.slug,
            "ok": report.ok,
            "checks": [
                {"name": c.name, "ok": c.ok, "optional": c.optional, "detail": c.detail, "remedy": c.remedy}
                for c in report.checks
            ],
        }, indent=2))
    else:
        for c in report.checks:
            tag = "OK" if c.ok else ("WARN" if c.optional else "FAIL")
            click.echo(f"  [{tag:4s}] {c.name:26s} {c.detail}")
            if not c.ok and c.remedy:
                click.echo(f"         fix: {c.remedy}")
    if not report.ok:
        raise click.exceptions.Exit(1)


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under agent-pack config dir.")
@click.option("--only", "only", multiple=True, type=click.Choice(ALL_COMPONENTS), help="Upgrade only specific component(s); repeatable.")
@click.option("--dry-run", is_flag=True, help="Show planned upgrades without modifying binaries or restarting services.")
@click.option("--force", is_flag=True, help="Reinstall even if installed version matches latest.")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
def upgrade(slug: str, only: tuple[str, ...], dry_run: bool, force: bool, config_root: Path) -> None:
    """Upgrade Vigil, agent-runtime, workiq-mcp-bridge, and Slack Connector without touching personalization."""
    report = upgrade_instance(slug, components=only or None, dry_run=dry_run, force=force, config_root=config_root)
    for s in report.steps:
        click.echo(f"  [{s.action.upper():10s}] {s.component:18s} {s.detail}")
    if not report.ok:
        raise click.exceptions.Exit(1)


def _install_google_client_secret(src: Path, dst: Path) -> None:
    from urllib.parse import urlparse

    raw_bytes = src.read_bytes()
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("JSON must be an object")
        inner = doc.get("installed") or doc.get("web") or doc
        if not isinstance(inner, dict) or not str(inner.get("client_id") or "").strip():
            raise ValueError("missing client_id")
        auth_uri = str(inner.get("auth_uri") or "https://accounts.google.com/o/oauth2/v2/auth").strip()
        token_uri = str(inner.get("token_uri") or "https://oauth2.googleapis.com/token").strip()
        if urlparse(auth_uri).scheme != "https" or urlparse(auth_uri).hostname != "accounts.google.com":
            raise ValueError(f"non-Google auth_uri: {auth_uri!r}")
        if urlparse(token_uri).scheme != "https" or urlparse(token_uri).hostname != "oauth2.googleapis.com":
            raise ValueError(f"non-Google token_uri: {token_uri!r}")
    except Exception as exc:
        raise click.ClickException(f"Invalid Google OAuth client JSON ({src}): {exc}") from exc
    _private_write_bytes(dst, raw_bytes, 0o600)


@main.command("google-setup")
@click.option("--instance", "slug", required=True, help="Instance slug under agent-pack config dir.")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option(
    "--client-secret",
    "client_secret_src",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Optional Google Desktop OAuth client_secret.json to install into instance secrets (0600).",
)
@click.option("--no-browser", is_flag=True, help="Print the one-time setup URL instead of opening a local browser.")
@click.option("--json", "as_json", is_flag=True, help="Print JSON payload with setup_url and port.")
def google_setup(
    slug: str,
    config_root: Path,
    client_secret_src: Path | None,
    no_browser: bool,
    as_json: bool,
) -> None:
    """Open or print a one-time setup link for the Google Workspace MCP connector."""
    cfg_dir = config_dir_for(slug, config_root)
    local_path = cfg_dir / "local.toml"
    if not local_path.is_file():
        raise click.ClickException(f"No assistant pack config found for {slug!r} ({local_path}). Run `agent-pack init` first.")
    try:
        local = load_local_config(local_path)
    except Exception as exc:
        raise click.ClickException(f"Could not load {local_path}: {exc}") from exc
    if not local.integration_enabled("google_workspace"):
        raise click.ClickException(
            f'Google Workspace integration is not enabled for {slug}. Set `pack = "packs/google-workspace"` and `google_workspace = true` in {local_path}, then run `agent-pack apply --instance {slug}`.'
        )
    try:
        rendered = render_pack(load_pack(local.repo_path / local.pack), local)
    except Exception as exc:
        raise click.ClickException(f"Could not load pack {local.pack!r}: {exc}") from exc
    spec = rendered.sidecars.get("google_workspace")
    if not spec:
        raise click.ClickException(f"Pack {local.pack} does not declare a google_workspace sidecar.")
    port = int(spec["port"])
    secrets_dir = local.agent_instance_home / "secrets"

    if client_secret_src is not None:
        dst = Path(str(spec["user_config"].get("client_secret_file") or (secrets_dir / "google-client-secret.json"))).expanduser()
        _install_google_client_secret(client_secret_src, dst)
        if not as_json:
            click.echo(f"Installed OAuth client JSON (0600) -> {dst}")

    tok_path = secrets_dir / "google-workspace-token"
    if not tok_path.is_file():
        raise click.ClickException(
            f"Missing bearer token at {tok_path}. Run `agent-pack apply --instance {slug}` first."
        )
    token = tok_path.read_text(encoding="utf-8").strip()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/setup/session",
        data=b"",
        headers={"Authorization": f"Bearer {token}", "Host": f"127.0.0.1:{port}"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise click.ClickException(
            f"Google Workspace sidecar on 127.0.0.1:{port} returned HTTP {exc.code}. "
            f"Verify bearer token sync with `agent-pack apply --instance {slug}`."
        ) from exc
    except Exception as exc:
        raise click.ClickException(
            f"Could not reach google-workspace sidecar on 127.0.0.1:{port} ({exc}). "
            f"Verify `agent-pack verify --instance {slug}`."
        ) from exc

    expected_prefix = f"http://127.0.0.1:{port}/setup/login?ticket="
    if not isinstance(payload, dict) or not isinstance(payload.get("setup_url"), str) or not payload["setup_url"].startswith(expected_prefix):
        raise click.ClickException(f"Unexpected setup response from google-workspace sidecar on 127.0.0.1:{port}.")

    setup_url = payload["setup_url"]
    expires_in = payload.get("expires_in", 180)
    if as_json:
        click.echo(json.dumps({"port": port, "setup_url": setup_url, "expires_in": expires_in}))
        return
    if not no_browser and webbrowser.open(setup_url):
        click.echo(f"Opening Google Workspace setup UI on http://127.0.0.1:{port}/setup ...")
        return
    click.echo(f"One-time setup URL (valid {expires_in}s):\n{setup_url}")
    click.echo(f"\nRemote host tip: forward port {port} from your laptop (`ssh -L {port}:127.0.0.1:{port} <host>`) before opening.")


def _install_microsoft_client_id(client_id: str, dst: Path) -> None:
    import re

    cid = client_id.strip()
    if not re.fullmatch(r"[0-9a-fA-F-]{16,64}", cid):
        raise click.ClickException("Invalid Microsoft Application (client) ID (expected 16–64 hex/hyphen characters).")
    payload = json.dumps({"client_id": cid, "authority": "consumers"}, indent=2) + "\n"
    _private_write_bytes(dst, payload.encode("utf-8"), 0o600)


@main.command("microsoft-setup")
@click.option("--instance", "slug", required=True, help="Instance slug under agent-pack config dir.")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option(
    "--client-id",
    default=None,
    help="Optional personal Microsoft Entra Application (client) ID to save into instance secrets (0600, consumers authority).",
)
@click.option("--no-browser", is_flag=True, help="Print the one-time setup URL instead of opening a local browser.")
@click.option("--json", "as_json", is_flag=True, help="Print JSON payload with setup_url and port.")
def microsoft_setup(
    slug: str,
    config_root: Path,
    client_id: str | None,
    no_browser: bool,
    as_json: bool,
) -> None:
    """Open or print a one-time setup link for the Microsoft Personal MCP connector."""
    cfg_dir = config_dir_for(slug, config_root)
    local_path = cfg_dir / "local.toml"
    if not local_path.is_file():
        raise click.ClickException(f"No assistant pack config found for {slug!r} ({local_path}). Run `agent-pack init` first.")
    try:
        local = load_local_config(local_path)
    except Exception as exc:
        raise click.ClickException(f"Could not load {local_path}: {exc}") from exc
    if not local.integration_enabled("microsoft_personal"):
        raise click.ClickException(
            f'Microsoft Personal integration is not enabled for {slug}. Set `microsoft_personal = true` in {local_path}, then run `agent-pack apply --instance {slug}`.'
        )
    try:
        rendered = render_pack(load_pack(local.repo_path / local.pack), local)
    except Exception as exc:
        raise click.ClickException(f"Could not load pack {local.pack!r}: {exc}") from exc
    spec = rendered.sidecars.get("microsoft_personal")
    if not spec:
        raise click.ClickException(f"Pack {local.pack} does not declare a microsoft_personal sidecar.")
    port = int(spec["port"])
    secrets_dir = local.agent_instance_home / "secrets"

    if client_id is not None:
        dst = Path(str(spec["user_config"].get("client_config_file") or (secrets_dir / "microsoft-personal-client.json"))).expanduser()
        _install_microsoft_client_id(client_id, dst)
        if not as_json:
            click.echo(f"Saved Microsoft Personal client config (0600, consumers) -> {dst}")

    tok_path = secrets_dir / "microsoft-personal-token"
    if not tok_path.is_file():
        raise click.ClickException(
            f"Missing bearer token at {tok_path}. Run `agent-pack apply --instance {slug}` first."
        )
    token = tok_path.read_text(encoding="utf-8").strip()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/setup/session",
        data=b"",
        headers={"Authorization": f"Bearer {token}", "Host": f"127.0.0.1:{port}"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise click.ClickException(
            f"Microsoft Personal sidecar on 127.0.0.1:{port} returned HTTP {exc.code}. "
            f"Verify bearer token sync with `agent-pack apply --instance {slug}`."
        ) from exc
    except Exception as exc:
        raise click.ClickException(
            f"Could not reach microsoft-personal sidecar on 127.0.0.1:{port} ({exc}). "
            f"Verify `agent-pack verify --instance {slug}`."
        ) from exc

    expected_prefix = f"http://127.0.0.1:{port}/setup/login?ticket="
    if not isinstance(payload, dict) or not isinstance(payload.get("setup_url"), str) or not payload["setup_url"].startswith(expected_prefix):
        raise click.ClickException(f"Unexpected setup response from microsoft-personal sidecar on 127.0.0.1:{port}.")

    setup_url = payload["setup_url"]
    expires_in = payload.get("expires_in_seconds", payload.get("expires_in", 180))
    if as_json:
        click.echo(json.dumps({"port": port, "setup_url": setup_url, "expires_in": expires_in}))
        return
    if not no_browser and webbrowser.open(setup_url):
        click.echo(f"Opening Microsoft Personal setup UI on http://127.0.0.1:{port}/setup ...")
        return
    click.echo(f"One-time setup URL (valid {expires_in}s):\n{setup_url}")
    click.echo(f"\nRemote host tip: forward port {port} from your laptop (`ssh -L {port}:127.0.0.1:{port} <host>`) before opening.")


@main.command()
@click.option("--name", required=True, help="Assistant display name (e.g., Nova).")
@click.option("--pack", default="packs/google-workspace", show_default=True, help="Pack path inside the packs repository.")
@click.option("--slug", default=None, help="Optional lowercase slug (defaults to slugified --name).")
@click.option("--owner-name", default=None, help="Owner display name (auto-detected from git/OS if omitted).")
@click.option("--owner-email", default=None, help="Owner email (auto-detected from git if omitted).")
@click.option("--timezone", default=None, help="IANA timezone (auto-detected from OS if omitted).")
@click.option("--repo", "repo_path", type=click.Path(path_type=Path), default=None, help="Local packs repo path.")
@click.option("--config-root", type=click.Path(path_type=Path), default=None, help="Override ~/.config/agent-pack root.")
@click.option("--agent-instance-home", type=click.Path(path_type=Path), default=None, help="Override Agent Instance home.")
@click.option("--vigil-home", type=click.Path(path_type=Path), default=None, help="Override Vigil home.")
@click.option("--slack-home", type=click.Path(path_type=Path), default=None, help="Override Slack Connector home.")
@click.option("--slack/--no-slack", "enable_slack", default=True, show_default=True, help="Install and wire Slack Connector.")
@click.option("--slack-tls", is_flag=True, help="Provision local per-installation TLS certs during Slack native-setup (--tls).")
@click.option("--workiq/--no-workiq", default=None, help="Enable Microsoft 365 WorkIQ integration.")
@click.option("--google-workspace/--no-google-workspace", "google_workspace", default=None, help="Enable Google Workspace / Gmail.")
@click.option("--microsoft-personal/--no-microsoft-personal", "microsoft_personal", default=None, help="Enable Personal Microsoft (consumers).")
@click.option("--dev-relay/--no-dev-relay", "dev_relay", default=None, help="Enable Bot-to-Dev Worker Relay MCP.")
@click.option("--reach/--no-reach", default=None, help="Enable guarded browser integration (reach_browser).")
@click.option("--full-reach/--no-full-reach", "full_reach", default=None, help="Enable full Amplifier Reach MCP integration (reach).")
@click.option("--github/--no-github", default=None, help="Enable read-only GitHub integration.")
@click.option("--approval-policy", type=click.Choice(["ask", "auto"]), default="ask", show_default=True, help="Tool write approval policy.")
@click.option("--overwrite-config", is_flag=True, help="Overwrite an existing local.toml.")
@click.option("--dry-run", is_flag=True, help="Preview all bootstrap steps without modifying files or installing binaries.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON output.")
def bootstrap(
    name: str,
    pack: str,
    slug: str | None,
    owner_name: str | None,
    owner_email: str | None,
    timezone: str | None,
    repo_path: Path | None,
    config_root: Path | None,
    agent_instance_home: Path | None,
    vigil_home: Path | None,
    slack_home: Path | None,
    enable_slack: bool,
    slack_tls: bool,
    workiq: bool | None,
    google_workspace: bool | None,
    microsoft_personal: bool | None,
    dev_relay: bool | None,
    reach: bool | None,
    full_reach: bool | None,
    github: bool | None,
    approval_policy: str,
    overwrite_config: bool,
    dry_run: bool,
    as_json: bool,
) -> None:
    """Install, wire, apply, and verify Agent Instance + Vigil + optional Slack Connector in one pass."""
    from .bootstrap import bootstrap_assistant

    overrides = {
        k: v
        for k, v in (
            ("workiq", workiq),
            ("google_workspace", google_workspace),
            ("microsoft_personal", microsoft_personal),
            ("dev_relay", dev_relay),
            ("reach_browser", reach),
            ("reach", full_reach),
            ("github", github),
        )
        if v is not None
    }
    report = bootstrap_assistant(
        name=name,
        pack=pack,
        slug=slug,
        owner_name=owner_name,
        owner_email=owner_email,
        timezone=timezone,
        repo_path=repo_path,
        config_root=config_root,
        agent_instance_home=agent_instance_home,
        vigil_home=vigil_home,
        slack_home=slack_home,
        enable_slack=enable_slack,
        slack_tls=slack_tls,
        integrations=overrides or None,
        approval_policy=approval_policy,
        overwrite_config=overwrite_config,
        dry_run=dry_run,
    )
    if as_json:
        click.echo(json.dumps(report.to_dict(), indent=2))
    else:
        header = f"Bootstrap {'dry-run ' if dry_run else ''}for {report.instance_name} ({report.slug}) [{report.pack}]"
        click.echo(header)
        for s in report.steps:
            click.echo(f"  [{s.status.upper():17s}] {s.name:20s} {s.detail}")
        if report.next_steps:
            click.echo("\nNext steps:")
            for idx, step in enumerate(report.next_steps, 1):
                click.echo(f"  {idx}. {step}")
    if not report.ok:
        raise SystemExit(1)


@main.group()
def team() -> None:
    """Validate, inspect, and render declarative multi-agent Team Packs."""


@team.command("validate")
@click.argument("team_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON validation result.")
def team_validate(team_dir: Path, as_json: bool) -> None:
    """Validate a Team Pack manifest, Charter, and role references."""
    from .team import load_team_pack, validate_team_pack

    errors = validate_team_pack(team_dir)
    if errors:
        if as_json:
            click.echo(json.dumps({"ok": False, "team_dir": str(team_dir.resolve()), "errors": errors}, indent=2))
        else:
            for err in errors:
                click.echo(f"  [FAIL] {err}")
        raise click.exceptions.Exit(1)
    loaded = load_team_pack(team_dir)
    if as_json:
        payload = {
            "ok": True,
            "id": loaded.id,
            "version": loaded.version,
            "roles": list(loaded.roles.keys()),
            "contracts": sorted(loaded.charter.contracts.keys()),
        }
        if loaded.parity_spec is not None:
            payload["parity_spec"] = {
                "id": loaded.parity_spec.id,
                "surfaces": len(loaded.parity_spec.surfaces),
                "journeys": len(loaded.parity_spec.journeys),
            }
        click.echo(json.dumps(payload, indent=2))
    else:
        parity_note = (
            f", {len(loaded.parity_spec.journeys)} parity journey(s)"
            if loaded.parity_spec is not None
            else ""
        )
        click.echo(
            f"[OK] {loaded.id} v{loaded.version}: {len(loaded.roles)} role(s), "
            f"{len(loaded.charter.contracts)} contract(s), {len(loaded.sweeps)} sweep(s){parity_note}."
        )


@team.command("show")
@click.argument("team_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON summary.")
def team_show(team_dir: Path, as_json: bool) -> None:
    """Display roles, charter contracts, work-plane config, and sweeps for a Team Pack."""
    from .team import load_team_pack, team_summary_dict

    try:
        loaded = load_team_pack(team_dir)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    if as_json:
        click.echo(json.dumps(team_summary_dict(loaded), indent=2))
        return
    click.echo(f"Team:       {loaded.name} ({loaded.id} v{loaded.version})")
    wp = loaded.work_plane
    click.echo(f"Work plane: {wp.get('backend', 'unspecified')} / project={wp.get('project', '-')} ({wp.get('model', '-')})")
    click.echo(f"Contracts:  {', '.join(sorted(loaded.charter.contracts.keys()))}")
    click.echo("Roles:")
    for r in loaded.roles.values():
        checks = ", ".join(r.checked_by) or "-"
        click.echo(f"  - {r.slug:20s} role={r.routing_role:14s} checked_by=[{checks}]")


@team.command("render")
@click.argument("team_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--role", "role_slug", required=True, help="Role slug to render.")
@click.option("--no-charter", is_flag=True, help="Render only the role instructions without Charter context.")
def team_render(team_dir: Path, role_slug: str, no_charter: bool) -> None:
    """Render one role's instructions (with Charter Vision and owned contracts)."""
    from .team import load_team_pack, render_role_instructions

    try:
        loaded = load_team_pack(team_dir)
        text = render_role_instructions(loaded, role_slug, include_charter=not no_charter)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(text, nl=False)


@main.group()
def parity() -> None:
    """Validate, inspect, and execute Cross-Environment Parity matrices."""


@parity.command("validate")
@click.argument("spec_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON validation result.")
def parity_validate(spec_path: Path, as_json: bool) -> None:
    """Validate a declarative cross-environment parity journey spec."""
    from .parity import load_parity_spec, validate_parity_spec

    errors = validate_parity_spec(spec_path)
    if errors:
        if as_json:
            click.echo(json.dumps({"ok": False, "spec_path": str(spec_path.resolve()), "errors": errors}, indent=2))
        else:
            for err in errors:
                click.echo(f"  [FAIL] {err}")
        raise click.exceptions.Exit(1)

    loaded = load_parity_spec(spec_path)
    tier1_count = sum(1 for s in loaded.surfaces.values() if s.tier == "tier-1")
    preview_count = sum(1 for s in loaded.surfaces.values() if s.tier == "preview")
    if as_json:
        click.echo(json.dumps({
            "ok": True,
            "id": loaded.id,
            "version": loaded.version,
            "tier1_surfaces": tier1_count,
            "preview_surfaces": preview_count,
            "journeys": [j.id for j in loaded.journeys],
        }, indent=2))
    else:
        click.echo(
            f"[OK] {loaded.id} v{loaded.version}: {tier1_count} tier-1 + {preview_count} preview surface(s), "
            f"{len(loaded.journeys)} journey(s)."
        )


@parity.command("show")
@click.argument("spec_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON summary.")
def parity_show(spec_path: Path, as_json: bool) -> None:
    """Show surfaces, tiers, and canonical journeys declared in a parity spec."""
    from .parity import load_parity_spec, parity_spec_summary_dict

    try:
        loaded = load_parity_spec(spec_path)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(parity_spec_summary_dict(loaded), indent=2))
        return

    click.echo(f"Spec:     {loaded.id} v{loaded.version}")
    if loaded.description:
        click.echo(f"Summary:  {loaded.description}")
    click.echo("Surfaces:")
    for s in loaded.surfaces.values():
        click.echo(f"  - {s.id:20s} tier={s.tier:8s} os={s.os:8s} arch={s.arch:8s} backend={s.sandbox_backend}")
    click.echo("Journeys:")
    for j in loaded.journeys:
        click.echo(
            f"  - {j.id:4s} {j.slug:30s} gate={j.release_gate:11s} probe={j.probe_kind:18s} "
            f"surfaces={len(j.surfaces)}"
        )


@parity.command("run")
@click.argument("spec_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--target-map",
    "target_entries",
    multiple=True,
    help="Map a surface ID to a probe target as SURFACE=TARGET (repeatable, e.g. linux-x86_64=local).",
)
@click.option(
    "--results-file",
    "results_files",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Load external structured cell verdicts from JSON file(s) (repeatable; e.g. sandbox-journey, reality-check, dtu-cli).",
)
@click.option(
    "--receipts-dir",
    type=click.Path(file_okay=False, path_type=Path),
    envvar="PARITY_RECEIPTS_DIR",
    default=None,
    help="Merge fresh *.json receipts from this directory (env: PARITY_RECEIPTS_DIR).",
)
@click.option(
    "--receipts-max-age-hours",
    default=24.0,
    type=float,
    show_default=True,
    help="Skip receipts older than this (finite, > 0).",
)
@click.option("--surface", "surfaces", multiple=True, help="Restrict execution to specific surface ID(s).")
@click.option("--journey", "journeys", multiple=True, help="Restrict execution to specific journey ID(s) or slug(s).")
@click.option("--expected-version", default=None, help="Optional expected host version (flags version mismatch as DRIFT).")
@click.option("--reach-bin", default="amplifier-reach", show_default=True, help="Executable name or path for reach-diagnostics probes.")
@click.option("--unified-bin", default="amplifier-unified", show_default=True, help="Executable name or path for headless CLI version probes.")
@click.option("--dtu-bin", default="digital-twin-universe", show_default=True, help="Executable name or path for DTU environment readiness probes.")
@click.option("--reality-check-bin", default="reality-check", show_default=True, help="Executable name or path for reality-check probes.")
@click.option("--sandbox-bin", default="sandbox-computer", show_default=True, help="Executable name or path for sandbox-journey engine probes.")
@click.option(
    "--output-dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Optional directory to atomically write parity-<tag>.json and parity-<tag>.md artifacts.",
)
@click.option(
    "--timeout",
    "timeout_s",
    default=30.0,
    type=float,
    show_default=True,
    help="Per-probe command timeout in seconds (finite, 0 < timeout <= 300).",
)
@click.option("--strict-coverage", is_flag=True, help="Block release gate if any required tier-1 recommended cell is missing or UNAVAILABLE.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON report.")
@click.option("--markdown", "as_markdown", is_flag=True, help="Emit concise Markdown parity matrix (default).")
def parity_run(
    spec_path: Path,
    target_entries: tuple[str, ...],
    results_files: tuple[Path, ...],
    receipts_dir: Path | None,
    receipts_max_age_hours: float,
    surfaces: tuple[str, ...],
    journeys: tuple[str, ...],
    expected_version: str | None,
    reach_bin: str,
    unified_bin: str,
    dtu_bin: str,
    reality_check_bin: str,
    sandbox_bin: str,
    output_dir: Path | None,
    timeout_s: float,
    strict_coverage: bool,
    as_json: bool,
    as_markdown: bool,
) -> None:
    """Execute the cross-environment parity matrix and emit a release-gate report."""
    from .parity import (
        load_external_results,
        load_parity_spec,
        parity_report_dict,
        parse_target_map,
        render_parity_markdown,
        run_parity_matrix,
        write_parity_report_artifacts,
    )

    if as_json and as_markdown:
        raise click.UsageError("Choose at most one of --json or --markdown.")

    try:
        spec = load_parity_spec(spec_path)
        target_map = parse_target_map(target_entries)
        external_results = []
        for rf in results_files:
            external_results.extend(load_external_results(rf, spec))
        report = run_parity_matrix(
            spec,
            target_map=target_map,
            surface_filter=surfaces or None,
            journey_filter=journeys or None,
            external_results=external_results or None,
            reach_bin=reach_bin,
            unified_bin=unified_bin,
            dtu_bin=dtu_bin,
            reality_check_bin=reality_check_bin,
            sandbox_bin=sandbox_bin,
            expected_version=expected_version,
            timeout_s=timeout_s,
            require_complete_tier1_coverage=strict_coverage,
            receipts_dir=receipts_dir,
            receipts_max_age_hours=receipts_max_age_hours,
        )
        if output_dir is not None:
            write_parity_report_artifacts(report, output_dir)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(parity_report_dict(report), indent=2))
    else:
        click.echo(render_parity_markdown(report), nl=False)

    if report.release_gate_decision == "block":
        raise click.exceptions.Exit(1)


def _receipt_options(command):
    """Options shared by the receipt producers."""
    for option in reversed(
        [
            click.argument("spec_path", type=click.Path(exists=True, dir_okay=False, path_type=Path)),
            click.option("--surface", "surface_id", required=True, help="Surface ID from the spec."),
            click.option("--expected-version", required=True, help="Exact release version under test."),
            click.option("--output", type=click.Path(dir_okay=False, path_type=Path), help="Receipt file to write."),
            click.option(
                "--receipts-dir",
                type=click.Path(file_okay=False, path_type=Path),
                help="Write <journey>-<surface>.json here (for `parity run --receipts-dir`).",
            ),
        ]
    ):
        command = option(command)
    return command


def _emit_receipt(receipt: dict, output: Path | None, receipts_dir: Path | None) -> None:
    """Write and print a receipt; exit 0 PASS, 1 FAIL/DRIFT, 2 UNAVAILABLE."""
    from .parity_receipts import write_receipt

    cell = receipt["results"][0]
    # One file per cell, so a rerun replaces the previous result.
    per_cell = receipts_dir / f"{cell['journey_id'].lower()}-{cell['surface_id']}.json" if receipts_dir else None
    for dest in (output, per_cell):
        if dest is not None:
            write_receipt(receipt, dest)
    click.echo(json.dumps(receipt, indent=2))
    status = cell["status"]
    if status != "PASS":
        raise click.exceptions.Exit(2 if status == "UNAVAILABLE" else 1)


@parity.command("produce-j1")
@_receipt_options
@click.option(
    "--verify-cmd",
    help="Command run INSIDE the guest; must exit 0 and print the installed version. Quoted like a shell line.",
)
@click.option("--baseline", help="Sandbox baseline name (default: newest eligible clean baseline).")
@click.option("--network", type=click.Choice(["none", "internet-only"]), default="none", show_default=True)
@click.option(
    "--windows-export",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    help="Ingest a `sandbox-computer windows-sandbox --action export` staging directory.",
)
@click.option("--sandbox-bin", default="sandbox-computer", show_default=True)
@click.option("--timeout", "timeout_s", default=600.0, type=float, show_default=True, help="Guest command timeout.")
def parity_produce_j1(
    spec_path: Path,
    surface_id: str,
    expected_version: str,
    output: Path | None,
    receipts_dir: Path | None,
    verify_cmd: str | None,
    baseline: str | None,
    network: str,
    windows_export: Path | None,
    sandbox_bin: str,
    timeout_s: float,
) -> None:
    """Produce a J1 clean-room sandbox receipt (guest cleanup attempted; unconfirmed cleanup prevents PASS)."""
    from .parity import load_parity_spec
    from .parity_receipts import produce_j1_sandbox_receipt

    # Turn SIGTERM/SIGHUP into an exception so guest cleanup is still attempted.
    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda signum, _frame: sys.exit(128 + signum))
    try:
        receipt = produce_j1_sandbox_receipt(
            load_parity_spec(spec_path),
            surface_id,
            expected_version=expected_version,
            verify_argv=shlex.split(verify_cmd) if verify_cmd else None,
            baseline=baseline,
            network=network,
            windows_export=windows_export,
            sandbox_bin=sandbox_bin,
            timeout_s=timeout_s,
        )
        _emit_receipt(receipt, output, receipts_dir)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


@parity.command("produce-j3")
@_receipt_options
@click.option("--target", help="Run a new check-software against this URL (web) or target description (native).")
@click.option(
    "--from-jsonl",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Convert a finished check's events.jsonl (in its check directory) without re-running the model.",
)
@click.option("--print-request", is_flag=True, help="Only print the check-software request to use.")
@click.option("--checks-directory", type=click.Path(file_okay=False, path_type=Path), help="reality-check storage.")
@click.option("--reality-check-bin", default="reality-check", show_default=True)
@click.option("--timeout", "timeout_s", default=1800.0, type=float, show_default=True, help="Check timeout.")
def parity_produce_j3(
    spec_path: Path,
    surface_id: str,
    expected_version: str,
    output: Path | None,
    receipts_dir: Path | None,
    target: str | None,
    from_jsonl: Path | None,
    print_request: bool,
    checks_directory: Path | None,
    reality_check_bin: str,
    timeout_s: float,
) -> None:
    """Produce a J3 Reality Check receipt (model-backed only with --target)."""
    from .parity import load_parity_spec
    from .parity_receipts import build_j3_request, produce_j3_reality_check_receipt

    try:
        spec = load_parity_spec(spec_path)
        if print_request:
            click.echo(build_j3_request(spec, surface_id))
            return
        receipt = produce_j3_reality_check_receipt(
            spec,
            surface_id,
            expected_version=expected_version,
            target=target,
            from_jsonl=from_jsonl,
            checks_directory=checks_directory,
            reality_check_bin=reality_check_bin,
            timeout_s=timeout_s,
        )
        _emit_receipt(receipt, output, receipts_dir)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


@parity.command("check-gate")
@click.argument("spec_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("report_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--expected-version", required=True, help="Exact release version the parity report must match.")
@click.option(
    "--max-age-hours",
    default=24.0,
    type=float,
    show_default=True,
    help="Maximum allowed report age in hours (finite, > 0).",
)
@click.option("--strict-coverage", is_flag=True, help="Block if tier-1 recommended coverage is incomplete or report is stale.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON gate verdict.")
def parity_check_gate(
    spec_path: Path,
    report_path: Path,
    expected_version: str,
    max_age_hours: float,
    strict_coverage: bool,
    as_json: bool,
) -> None:
    """Validate a saved parity report JSON strictly against a canonical parity spec, version, and freshness policy."""
    from .parity import check_parity_gate, load_parity_spec

    try:
        spec = load_parity_spec(spec_path)
        verdict = check_parity_gate(
            spec,
            report_path,
            expected_version=expected_version,
            strict_coverage=strict_coverage,
            max_age_hours=max_age_hours,
        )
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(verdict, indent=2))
    else:
        click.echo(f"[{verdict['decision'].upper()}] {verdict['reason']}")

    if verdict["decision"] == "block":
        raise click.exceptions.Exit(1)
    if verdict["decision"] == "unverified":
        raise click.exceptions.Exit(2)


@main.group()
def worker() -> None:
    """Run a scoped autonomous Beads worker (one item, one isolated turn at a time)."""


def _load_worker(config_path: Path):
    from .worker import WorkerConfigError, load_worker_config

    try:
        return load_worker_config(config_path)
    except WorkerConfigError as exc:
        raise click.ClickException(str(exc)) from exc


@worker.command("validate-config")
@click.argument("config_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def worker_validate_config(config_path: Path) -> None:
    """Validate a worker TOML config without claiming anything."""
    cfg = _load_worker(config_path)
    routes = ", ".join(route.name for route in cfg.routes)
    click.echo(f"[OK] project={cfg.project} actor={cfg.actor} routes={routes}")
    click.echo(f"     never modifies: {', '.join(cfg.forbidden_repos)}")


@worker.command("run")
@click.argument("config_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--once", is_flag=True, help="Make one claim attempt, then exit.")
@click.option("--max-items", type=click.IntRange(min=1), help="Exit after working this many items.")
def worker_run(config_path: Path, once: bool, max_items: int | None) -> None:
    """Claim and work ready items until stopped."""
    import logging

    from .worker import WorkerError, run_worker, succeeded

    cfg = _load_worker(config_path)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        records = run_worker(cfg, once=once, max_items=max_items)
    except WorkerError as exc:
        raise click.ClickException(str(exc)) from exc
    if once:
        click.echo(json.dumps(records[0] if records else {"outcome": "idle"}, indent=2))
        if records and not succeeded(records[0]):
            raise click.exceptions.Exit(1)


@worker.command("build-sandbox")
@click.option(
    "--tag",
    default="amplifier-worker-sandbox:latest",
    show_default=True,
    help="Docker image tag to build or inspect.",
)
@click.option(
    "--amplifier-version",
    default=None,
    help="Amplifier release version to install (e.g. 0.145.47 or 'experimental'; defaults to host Amplifier version or latest experimental).",
)
@click.option(
    "--arch",
    default="x86_64",
    show_default=True,
    help="Target Linux archive architecture (e.g. x86_64).",
)
@click.option(
    "--docker-bin",
    default="docker",
    show_default=True,
    help="Docker CLI executable name or path.",
)
@click.option("--no-cache", is_flag=True, help="Pass --no-cache to docker build.")
@click.option(
    "--check-update",
    is_flag=True,
    help="Compare the built image's org.amplifier.version label against the target version without building.",
)
@click.option("--dry-run", is_flag=True, help="Print the exact docker build command without running Docker.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON output.")
def worker_build_sandbox(
    tag: str,
    amplifier_version: str | None,
    arch: str,
    docker_bin: str,
    no_cache: bool,
    check_update: bool,
    dry_run: bool,
    as_json: bool,
) -> None:
    """Build or check the generic Docker sandbox image for `agent-pack worker`."""
    from .sandbox_image import SandboxImageError, build_sandbox_image, check_sandbox_image_update

    if check_update and dry_run:
        raise click.UsageError("Choose at most one of --check-update or --dry-run.")

    try:
        if check_update:
            result = check_sandbox_image_update(
                tag=tag,
                amplifier_version=amplifier_version,
                docker_bin=docker_bin,
                arch=arch,
            )
        else:
            on_output = None if (dry_run or as_json) else (lambda line: click.echo(line, nl=False, err=True))
            result = build_sandbox_image(
                tag=tag,
                amplifier_version=amplifier_version,
                docker_bin=docker_bin,
                arch=arch,
                no_cache=no_cache,
                dry_run=dry_run,
                on_output=on_output,
            )
    except SandboxImageError as exc:
        raise click.ClickException(str(exc)) from exc

    if as_json:
        click.echo(json.dumps(result, indent=2))
        return

    if check_update:
        state = "REBUILD NEEDED" if result["needs_rebuild"] else "UP TO DATE"
        cur = result["image_version"] or ("missing" if not result["image_exists"] else "unlabeled")
        click.echo(
            f"[{state}] {result['tag']} image={cur} target={result['target_version']} "
            f"({result['version_source']}, reason={result['reason']})"
        )
        return

    if dry_run:
        click.echo(f"[DRY-RUN] {result['tag']} (Amplifier {result['amplifier_version']}, {result['version_source']})")
        click.echo(f"  command: {shlex.join(result['command'])}")
        click.echo(f"  label:   {result['label']}")
        return

    click.echo(
        f"[OK] Built {result['tag']} (Amplifier {result['amplifier_version']}, "
        f"label {result['label']})"
    )


@main.group()
def patrol() -> None:
    """Inspect, run, and reset adaptive-backoff proactive council patrols."""


def _load_patrol(base_config: Path, overlay: Path | None):
    from .patrols import PatrolConfigError, load_patrol_config

    try:
        return load_patrol_config(base_config, overlay)
    except PatrolConfigError as exc:
        raise click.ClickException(str(exc)) from exc


@patrol.command("status")
@click.argument("base_config", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--overlay", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional private/local overlay TOML.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON status.")
def patrol_status_cmd(base_config: Path, overlay: Path | None, as_json: bool) -> None:
    """Show each patrol's adaptive backoff interval, last run, next due time, and repo change status."""
    from .patrols import patrol_status

    cfg = _load_patrol(base_config, overlay)
    rows = patrol_status(cfg)
    if as_json:
        click.echo(json.dumps(rows, indent=2))
        return
    for row in rows:
        flag = "DUE" if row["due"] else "WAIT"
        chg = " repo-changed" if row["repo_changed"] else ""
        click.echo(
            f"  [{flag:4s}] {row['id']:18s} interval={row['current_interval_hours']:g}h "
            f"last={row['last_run_at'] or 'never'} next={row['next_due_at']} ({row['reason']}{chg})"
        )


@patrol.command("run")
@click.argument("base_config", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--overlay", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional private/local overlay TOML.")
@click.option("--patrol", "patrol_id", default=None, help="Run only this patrol ID.")
@click.option("--force", is_flag=True, help="Run even if not yet due according to adaptive backoff.")
@click.option("--dry-run", is_flag=True, help="Evaluate and invoke runner without filing items, notifying, or mutating state.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON run report.")
def patrol_run_cmd(
    base_config: Path,
    overlay: Path | None,
    patrol_id: str | None,
    force: bool,
    dry_run: bool,
    as_json: bool,
) -> None:
    """Evaluate due patrols and run them with busy-skip, dedup, and boundary guardrails."""
    from .patrols import PatrolConfigError, run_patrols

    cfg = _load_patrol(base_config, overlay)
    try:
        records = run_patrols(cfg, patrol_id=patrol_id, force=force, dry_run=dry_run)
    except PatrolConfigError as exc:
        raise click.ClickException(str(exc)) from exc
    if as_json:
        click.echo(json.dumps(records, indent=2))
    else:
        for rec in records:
            extra = f" next={rec['next_interval_hours']:g}h" if "next_interval_hours" in rec else ""
            err = f" error={rec['error']}" if "error" in rec else ""
            click.echo(f"  [{rec['outcome']:16s}] {rec['id']:18s} filed={rec.get('filed_count', 0)}{extra}{err}")
    if any(rec.get("outcome") in ("error", "partial_failure") for rec in records):
        raise click.exceptions.Exit(1)


@patrol.command("reset")
@click.argument("base_config", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--overlay", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional private/local overlay TOML.")
@click.option("--patrol", "patrol_id", default=None, help="Reset only this patrol ID.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON result.")
def patrol_reset_cmd(base_config: Path, overlay: Path | None, patrol_id: str | None, as_json: bool) -> None:
    """Reset patrol backoff interval back to base_interval_hours."""
    from .patrols import PatrolConfigError, reset_patrols

    cfg = _load_patrol(base_config, overlay)
    try:
        rows = reset_patrols(cfg, patrol_id=patrol_id)
    except PatrolConfigError as exc:
        raise click.ClickException(str(exc)) from exc
    if as_json:
        click.echo(json.dumps(rows, indent=2))
    else:
        for row in rows:
            click.echo(f"  [RESET] {row['id']:18s} interval={row['current_interval_hours']:g}h")


@patrol.command("precheck")
@click.argument("base_config", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--overlay", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional private/local overlay TOML.")
@click.option("--patrol", "patrol_id", default=None, help="Run precheck only for this patrol ID.")
@click.option("--kind", type=click.Choice(["drift", "craft", "trace", "sentinel"]), default=None, help="Override built-in precheck kind.")
def patrol_precheck_cmd(
    base_config: Path,
    overlay: Path | None,
    patrol_id: str | None,
    kind: str | None,
) -> None:
    """Run read-only council patrol precheck(s) and print structured JSON output."""
    from .patrols import PatrolConfigError, PatrolError, run_patrol_precheck

    cfg = _load_patrol(base_config, overlay)
    try:
        results = run_patrol_precheck(cfg, patrol_id=patrol_id, kind=kind)
    except (PatrolConfigError, PatrolError) as exc:
        raise click.ClickException(str(exc)) from exc
    payload = results[patrol_id] if patrol_id is not None else results
    click.echo(json.dumps(payload, indent=2))


@patrol.command("vigil-run")
@click.option("--vigil-home", type=click.Path(path_type=Path), required=True, help="Vigil home directory for the target role mind.")
@click.option("--workdir", type=click.Path(path_type=Path), default=None, help="Working directory passed to Vigil ACP session/new.")
@click.option("--vigil-bin", default="", help="Optional explicit Vigil CLI executable path.")
@click.option("--fallback-vigil-bin", default="", help="Optional fallback Vigil executable if <vigil-home>/venv/bin/vigil is absent.")
@click.option("--timeout", "timeout_s", type=float, default=600.0, show_default=True, help="Maximum seconds for the bounded ACP turn.")
def patrol_vigil_run_cmd(
    vigil_home: Path,
    workdir: Path | None,
    vigil_bin: str,
    fallback_vigil_bin: str,
    timeout_s: float,
) -> None:
    """Run one bounded read-only patrol prompt from stdin against a Vigil mind over ACP stdio."""
    from .patrols import PatrolConfigError, PatrolError, _validate_timeout_s, run_vigil_prompt

    try:
        timeout_s = _validate_timeout_s(timeout_s, "timeout")
    except PatrolConfigError as exc:
        raise click.ClickException(str(exc)) from exc
    prompt = sys.stdin.read()
    try:
        reply = run_vigil_prompt(
            prompt,
            vigil_home=vigil_home,
            workdir=workdir,
            vigil_bin=vigil_bin,
            fallback_vigil_bin=fallback_vigil_bin,
            timeout_s=timeout_s,
        )
    except (PatrolError, PatrolConfigError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(reply)


@patrol.command("profile-host")
@click.option(
    "--service",
    default="amplifier-unified.service",
    show_default=True,
    help="systemd --user service name to profile (Linux hosts).",
)
@click.option(
    "--seconds",
    type=float,
    default=15.0,
    show_default=True,
    help="Bounded sampling window in seconds (1..60).",
)
@click.option(
    "--db",
    "db_paths",
    multiple=True,
    type=click.Path(path_type=Path),
    help="SQLite DB path(s) to monitor for WAL/SHM mutation (repeatable; defaults to ~/.amplifier-unified/app.sqlite3).",
)
def patrol_profile_host_cmd(
    service: str,
    seconds: float,
    db_paths: tuple[Path, ...],
) -> None:
    """Capture a read-only live CPU/IO/SQLite-WAL host profile snapshot as JSON."""
    from .host_profile import profile_service

    try:
        report = profile_service(
            service=service,
            seconds=seconds,
            db_paths=list(db_paths) if db_paths else None,
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(json.dumps(report, indent=2))
    if report.get("supported") and not report.get("running", True):
        raise click.exceptions.Exit(1)


@main.group()
def review() -> None:
    """Run commit-bound dual-family or role-based code reviews."""


@review.command("dual")
@click.option("--repo", envvar="REVIEW_REPO", required=True)
@click.option("--base", "base_sha", envvar="REVIEW_BASE_SHA", required=True)
@click.option("--head", "head_sha", envvar="REVIEW_HEAD_SHA", required=True)
@click.option("--branch", envvar="REVIEW_BRANCH", default="")
@click.option("--item-id", envvar="REVIEW_ITEM_ID", default="")
@click.option("--reviews-dir", type=click.Path(path_type=Path), default=None)
@click.option("--keys-file", type=click.Path(path_type=Path), default=None)
@click.option("--openai-model", default=None)
@click.option("--anthropic-model", default=None)
@click.option("--max-diff-chars", type=int, default=350_000, show_default=True)
def review_dual_cmd(
    repo: str, base_sha: str, head_sha: str, branch: str, item_id: str, reviews_dir: Path | None,
    keys_file: Path | None, openai_model: str | None, anthropic_model: str | None, max_diff_chars: int,
) -> None:
    """Run independent two-family (OpenAI + Anthropic) review and print worker-compatible JSON."""
    from .review import DEFAULT_REVIEWS_DIR, run_dual_review
    from .worker import redact

    try:
        out = run_dual_review(repo, base_sha, head_sha, branch=branch, item_id=item_id,
                              reviews_dir=reviews_dir or DEFAULT_REVIEWS_DIR, keys_file=keys_file,
                              openai_model=openai_model, anthropic_model=anthropic_model, max_diff_chars=max_diff_chars)
    except Exception as exc:
        click.echo(json.dumps({"reviews": [], "error": redact(f"{type(exc).__name__}: {exc}")}))
        raise click.exceptions.Exit(1)
    click.echo(json.dumps({"reviews": out["reviews"]}))


@review.command("roles")
@click.option("--repo", required=True)
@click.option("--ref", "head_sha", default="HEAD", show_default=True)
@click.option("--base", "base_sha", default="")
@click.option("--artifact", required=True)
@click.option("--config", "base_config", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None)
@click.option("--overlay", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None)
@click.option("--vigil-role", "vigil_roles", multiple=True, help="NAME=VIGIL_HOME (repeatable).")
@click.option("--gemini-role", "gemini_roles", multiple=True, help="NAME[=PERSONA_PATH] (repeatable).")
@click.option("--model-review-log", type=click.Path(path_type=Path), default=None)
@click.option("--context", default="")
@click.option("--ledger", "ledger_path", type=click.Path(path_type=Path), default=None)
@click.option("--report", "report_path", type=click.Path(path_type=Path), default=None)
@click.option("--max-diff-chars", type=int, default=250_000, show_default=True)
def review_roles_cmd(
    repo: str, head_sha: str, base_sha: str, artifact: str, base_config: Path | None, overlay: Path | None,
    vigil_roles: tuple[str, ...], gemini_roles: tuple[str, ...], model_review_log: Path | None,
    context: str, ledger_path: Path | None, report_path: Path | None, max_diff_chars: int,
) -> None:
    """Run parallel role-based code review on a source-first diff."""
    from .bridges import load_autonomy_config
    from .review import run_role_review
    from .worker import redact

    cfg = load_autonomy_config(base_config, overlay) if base_config else {}
    roles: list[dict] = list(cfg.get("role_reviewers") or [])
    roles.extend({"name": s.partition("=")[0].strip(), "backend": "vigil", "vigil_home": s.partition("=")[2].strip()} for s in vigil_roles)
    roles.extend({"name": s.partition("=")[0].strip(), "backend": "gemini", **({"persona_path": s.partition("=")[2].strip()} if s.partition("=")[2].strip() else {})} for s in gemini_roles)
    try:
        out = run_role_review(repo, base_sha, head_sha, artifact, roles, model_review_log=model_review_log, context=context,
                              ledger_path=ledger_path or cfg.get("ledger_path"), report_path=report_path or cfg.get("report_path"), max_diff_chars=max_diff_chars)
    except Exception as exc:
        raise click.ClickException(redact(str(exc))) from exc
    click.echo(json.dumps(out, indent=2))


@main.group()
def bridge() -> None:
    """Run autonomous intake, merge-gate, and release/ops bridges (Public Base + Private Overlay)."""


def _bridge_args(fn):
    for opt in (click.option("--dry-run", is_flag=True), click.option("--overlay", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None),
                click.argument("base_config", type=click.Path(exists=True, dir_okay=False, path_type=Path))):
        fn = opt(fn)
    return fn


@bridge.command("intake")
@_bridge_args
@click.option("--init-baseline", is_flag=True)
def bridge_intake_cmd(base_config: Path, overlay: Path | None, init_baseline: bool, dry_run: bool) -> None:
    """Bridge 1: Watch GitHub issues and optional Slack intake -> deduplicated work-tracker items."""
    from .bridges import load_autonomy_config, run_intake_bridge

    click.echo(json.dumps(run_intake_bridge(load_autonomy_config(base_config, overlay), init_baseline=init_baseline, dry_run=dry_run), indent=2))


@bridge.command("merge-gate")
@_bridge_args
def bridge_merge_gate_cmd(base_config: Path, overlay: Path | None, dry_run: bool) -> None:
    """Bridge 2: Enforce exact-head dual approval, boundaries, green CI, and role vetoes before auto-merging."""
    from .bridges import load_autonomy_config, run_merge_gate_bridge

    click.echo(json.dumps(run_merge_gate_bridge(load_autonomy_config(base_config, overlay), dry_run=dry_run), indent=2))


@bridge.command("release")
@_bridge_args
@click.option("--init-baseline", is_flag=True)
def bridge_release_cmd(base_config: Path, overlay: Path | None, init_baseline: bool, dry_run: bool) -> None:
    """Bridge 3: Track merged PRs into releases, run verification, post closeouts, and mine ops anomalies."""
    from .bridges import load_autonomy_config, run_release_bridge

    click.echo(json.dumps(run_release_bridge(load_autonomy_config(base_config, overlay), init_baseline=init_baseline, dry_run=dry_run), indent=2))

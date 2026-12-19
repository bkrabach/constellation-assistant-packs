"""Thin Click CLI for agent-pack (macOS, Linux/WSL, and Windows)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import click

from .apply import apply_instance
from .pack import DEFAULT_CONFIG_ROOT, DEFAULT_SYNC_INTERVAL_S, config_dir_for, load_local_config, slugify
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
        f'workiq = {"true" if integ["workiq"] else "false"}',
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

    workiq_on = (True if yes else click.confirm("Enable WorkIQ (Microsoft 365)?", default=True)) if workiq is None else workiq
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
def sync(slug: str, config_root: Path, force: bool, no_services: bool) -> None:
    """Pull latest pack commits (`git pull --ff-only`) and apply if changed."""
    res = sync_instance(slug, force=force, config_root=config_root, manage_launchd=not no_services)
    click.echo(f"[{res.status}] {res.slug}: {res.message}")
    if res.applied:
        for f in res.applied.changed_files:
            click.echo(f"  updated: {f}")
        for svc in res.applied.restarted_services:
            click.echo(f"  reloaded: {svc}")
        for note in res.applied.notes:
            click.echo(f"  note: {note}")


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under agent-pack config dir.")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
def status(slug: str, config_root: Path) -> None:
    """Show installed pack state and 30-minute auto-sync configuration."""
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
    click.echo(f"Auto-sync:    every {local.sync_interval_seconds // 60} min")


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

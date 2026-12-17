"""Thin Click CLI for agent-pack."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import click

from .apply import apply_instance
from .pack import DEFAULT_CONFIG_ROOT, DEFAULT_SYNC_INTERVAL_S, config_dir_for, load_local_config, slugify
from .sync import sync_instance


def _detect_timezone() -> str:
    tz_link = Path("/etc/localtime")
    try:
        resolved = str(tz_link.resolve())
        if "zoneinfo/" in resolved:
            return resolved.split("zoneinfo/", 1)[1]
    except OSError:
        pass
    return "America/Los_Angeles"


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
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, ("\n".join(lines) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


@click.group()
def main() -> None:
    """Declarative agent packs and automatic sync for Constellation assistants."""


@main.command()
def doctor() -> None:
    """Check local prerequisites for running a Constellation assistant pack."""
    checks = {
        "git": shutil.which("git"),
        "gh": shutil.which("gh"),
        "node": shutil.which("node"),
        "npm": shutil.which("npm"),
        "az": shutil.which("az"),
        "launchctl": shutil.which("launchctl"),
    }
    for name, found in checks.items():
        mark = "OK" if found else "MISSING"
        click.echo(f"  {name:12s} {mark:8s} {found or ''}")
    gh_bin = checks["gh"]
    if gh_bin:
        r = subprocess.run([gh_bin, "auth", "status"], capture_output=True, text=True)
        click.echo(f"  {'gh auth':12s} {'OK' if r.returncode == 0 else 'LOGIN'}")


@main.command()
@click.option("--repo", type=click.Path(path_type=Path), default=Path.home() / ".local/share/constellation-packs", show_default=True)
@click.option("--pack", default="packs/microsoft", show_default=True)
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option("--interval", "interval_seconds", default=DEFAULT_SYNC_INTERVAL_S, show_default=True, help="Auto-sync interval in seconds (default 1800 = 30m).")
@click.option("--no-apply", is_flag=True, help="Write local.toml without applying immediately.")
def init(repo: Path, pack: str, config_root: Path, interval_seconds: int, no_apply: bool) -> None:
    """Interactive onboarding for a new or existing local assistant instance."""
    instance_name = click.prompt("Assistant name", default="Assistant")
    slug = slugify(instance_name)
    owner_name = click.prompt("Your display name")
    owner_email = click.prompt("Work email", default="")
    tz = click.prompt("Timezone", default=_detect_timezone())

    default_ai = str(Path.home() / "Library/Application Support/AgentInstance" / slug)
    default_vigil = str(Path.home() / ".local/share/vigil" / slug)
    default_slack = str(Path.home() / "Library/Application Support/acp-slack-adapter" / slug)
    ai_home = click.prompt("AgentInstance home", default=default_ai)
    vigil_home = click.prompt("Vigil home", default=default_vigil)
    slack_home = click.prompt("Slack connector home (blank if unused)", default=default_slack)

    workiq = click.confirm("Enable WorkIQ (Microsoft 365)?", default=True)
    reach = click.confirm("Enable guarded Amplifier Reach browser?", default=False)
    reach_link = ""
    if reach:
        reach_link = click.prompt(
            "Reach browser-only link file",
            default=str(Path.home() / "Library/Application Support/Reach" / f"{slug}-browser-link.json"),
        )
    ado = click.confirm("Enable Azure DevOps MCP?", default=False)
    ado_org = click.prompt("Azure DevOps org name", default="") if ado else ""
    ado_tenant = click.prompt("Azure Entra tenant ID (optional)", default="") if ado else ""
    azure_ro = click.confirm("Enable Azure read-only MCP?", default=False)
    github = click.confirm("Enable Vigil built-in GitHub?", default=False)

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
            "vigil_home": vigil_home,
            "slack_home": slack_home,
        },
        "owner": {"name": owner_name, "email": owner_email, "timezone": tz},
        "integrations": {
            "workiq": workiq,
            "reach_browser": reach,
            "reach_link_file": reach_link,
            "team_pulse": False,
            "ado": ado,
            "ado_org": ado_org,
            "ado_tenant": ado_tenant,
            "azure_readonly": azure_ro,
            "github": github,
        },
    })
    local_instr = cfg_dir / "local-instructions.md"
    if not local_instr.exists():
        local_instr.write_text("# Add personal assistant preferences here (preserved across pack updates).\n", encoding="utf-8")
        os.chmod(local_instr, 0o600)

    click.echo(f"Wrote {local_toml} (0600)")
    if not no_apply:
        res = apply_instance(slug, config_root=config_root)
        click.echo(f"Applied {res.pack_id} v{res.pack_version}: {len(res.changed_files)} file(s) updated, {len(res.restarted_services)} service(s) reloaded.")
        for note in res.notes:
            click.echo(f"  note: {note}")


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under ~/.config/agent-pack/")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option("--no-launchd", is_flag=True, help="Write files/plists without calling launchctl.")
def apply(slug: str, config_root: Path, no_launchd: bool) -> None:
    """Re-render and apply the pack to the local instance immediately."""
    res = apply_instance(slug, config_root=config_root, manage_launchd=not no_launchd)
    click.echo(f"Applied {res.pack_id} v{res.pack_version} for {res.slug}")
    for f in res.changed_files:
        click.echo(f"  updated: {f}")
    for svc in res.restarted_services:
        click.echo(f"  reloaded: {svc}")
    for note in res.notes:
        click.echo(f"  note: {note}")


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under ~/.config/agent-pack/")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
@click.option("--force", is_flag=True, help="Apply even if git commit SHA is unchanged.")
@click.option("--no-launchd", is_flag=True, help="Write files/plists without calling launchctl.")
def sync(slug: str, config_root: Path, force: bool, no_launchd: bool) -> None:
    """Pull latest pack commits (`git pull --ff-only`) and apply if changed."""
    res = sync_instance(slug, force=force, config_root=config_root, manage_launchd=not no_launchd)
    click.echo(f"[{res.status}] {res.slug}: {res.message}")
    if res.applied:
        for f in res.applied.changed_files:
            click.echo(f"  updated: {f}")
        for svc in res.applied.restarted_services:
            click.echo(f"  reloaded: {svc}")


@main.command()
@click.option("--instance", "slug", required=True, help="Instance slug under ~/.config/agent-pack/")
@click.option("--config-root", type=click.Path(path_type=Path), default=DEFAULT_CONFIG_ROOT, show_default=True)
def status(slug: str, config_root: Path) -> None:
    """Show installed pack state and 30-minute auto-sync configuration."""
    cfg_dir = config_dir_for(slug, config_root)
    local = load_local_config(cfg_dir / "local.toml")
    state_path = cfg_dir / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    click.echo(f"Instance:     {local.instance_name} ({local.slug})")
    click.echo(f"Pack:         {local.pack} ({state.get('pack_id', '?')} v{state.get('pack_version', '?')})")
    click.echo(f"Repo:         {local.repo_path}")
    click.echo(f"Synced SHA:   {state.get('synced_sha', 'not synced yet')}")
    click.echo(f"Synced At:    {state.get('synced_at', '-')}")
    click.echo(f"Auto-sync:    every {local.sync_interval_seconds // 60} min (io.constellation.agent-pack-sync.{local.slug})")

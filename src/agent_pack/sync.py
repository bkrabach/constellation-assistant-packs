"""Automatic git-based sync: `git pull --ff-only` + apply only when HEAD changes."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess

from .apply import ApplyResult, apply_instance
from .pack import config_dir_for, load_local_config


@dataclass
class SyncResult:
    slug: str
    status: str  # "up_to_date" | "updated" | "deferred" | "offline"
    previous_sha: str | None
    current_sha: str | None
    applied: ApplyResult | None = None
    message: str = ""


def _git_head(repo: Path) -> str:
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def sync_instance(
    slug: str,
    *,
    force: bool = False,
    config_root: Path | None = None,
    launch_agents_dir: Path | None = None,
    manage_launchd: bool = True,
    run_npm: bool = True,
    agent_pack_bin: str | None = None,
) -> SyncResult:
    cfg_dir = config_dir_for(slug, config_root)
    local = load_local_config(cfg_dir / "local.toml")
    state_path = cfg_dir / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    last_sha = state.get("synced_sha")

    pull = subprocess.run(
        ["git", "-C", str(local.repo_path), "pull", "--ff-only", "--quiet"],
        capture_output=True,
        text=True,
        env={**dict(__import__("os").environ), "GIT_TERMINAL_PROMPT": "0"},
    )
    if pull.returncode != 0:
        return SyncResult(
            slug=slug,
            status="offline",
            previous_sha=last_sha,
            current_sha=last_sha,
            message=pull.stderr.strip() or "git pull failed (offline or diverged)",
        )

    head = _git_head(local.repo_path)
    if not force and last_sha == head:
        return SyncResult(
            slug=slug,
            status="up_to_date",
            previous_sha=last_sha,
            current_sha=head,
            message="Already at latest commit",
        )

    applied = apply_instance(
        slug,
        config_root=config_root,
        launch_agents_dir=launch_agents_dir,
        manage_launchd=manage_launchd,
        run_npm=run_npm,
        agent_pack_bin=agent_pack_bin,
    )
    if applied.incomplete:
        return SyncResult(
            slug=slug,
            status="deferred",
            previous_sha=last_sha,
            current_sha=last_sha,
            applied=applied,
            message=f"Deferred {head[:8]} (incomplete apply; will retry on next sync)",
        )

    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {}
    state["synced_sha"] = head
    state["synced_at"] = datetime.now(timezone.utc).isoformat()
    state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")

    return SyncResult(
        slug=slug,
        status="updated",
        previous_sha=last_sha,
        current_sha=head,
        applied=applied,
        message=f"Updated {last_sha[:8] if last_sha else 'none'} -> {head[:8]}",
    )

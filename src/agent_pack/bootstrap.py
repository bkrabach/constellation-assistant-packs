"""Single idempotent bootstrap for an Amplifier Constellation assistant.

Installs and wires Constellation components in one resumable pass:
  1. Write/preserve `~/.config/agent-pack/<slug>/local.toml` (mode 0600); when an existing
     `local.toml` is preserved, its homes, pack, owner, and timezone are authoritative.
  2. Install `agent-instance` (latest GitHub release, SHA-256 verified against the release's
     `.sha256` file, zip-slip / tar-symlink guarded) and run `setup --no-browser --skip-runtime`.
  3. Install `vigil` in its private venv, initialize `vigil.toml`, and install Vigil's
     SHA-256-pinned `agent-runtime` binary (resuming `engine install` if a prior run stopped mid-way).
  4. Wire `Agent Instance -> Vigil` inside `config.json`'s real `{"revision", "config": {...}}`
     envelope (preserving live daemon authority: never blindly overwriting disk if live `config set`
     rejects an update).
  5. Optionally install `acp-slack-adapter` (latest GitHub release, SHA-256 verified), run
     `native-setup [--tls]`, and wire `Slack Connector -> Agent Instance -> Vigil`.
  6. Run real `apply_instance(slug, config_root=...)` (instructions, sidecars, monitors, runtime
     trust, 30-min auto-sync scheduler) and propagate `incomplete` into overall status.
  7. Run real `verify_instance(slug, config_root=..., check_acp=False, check_mcp=False, check_versions=False)`
     and report exact remaining human auth steps.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import platform as py_platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from typing import Any, Callable

from .apply import apply_instance
from .pack import config_dir_for, load_local_config, slugify
from .platform import (
    default_agent_instance_home,
    default_config_root,
    default_packs_repo_dir,
    default_reach_link_file,
    default_slack_home,
    default_vigil_home,
    detect_platform,
)
from .upgrade import (
    SLACK_REPO,
    VIGIL_REPO,
    _fetch_latest_release,
    _http_get_bytes,
    _http_get_text,
    _slack_asset_suffix,
    _venv_python,
)
from .verify import VerifyReport, verify_instance

AGENT_INSTANCE_REPO = "microsoft/amplifier-constellation-instance"


@dataclass
class BootstrapStep:
    name: str
    status: str  # "installed" | "configured" | "already_installed" | "planned" | "skipped" | "failed"
    detail: str


@dataclass
class BootstrapReport:
    slug: str
    instance_name: str
    pack: str
    dry_run: bool
    agent_instance_home: str
    vigil_home: str
    slack_home: str
    config_path: str
    steps: list[BootstrapStep] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    verify: VerifyReport | None = None

    @property
    def ok(self) -> bool:
        return all(s.status != "failed" for s in self.steps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "slug": self.slug,
            "instance_name": self.instance_name,
            "pack": self.pack,
            "dry_run": self.dry_run,
            "agent_instance_home": self.agent_instance_home,
            "vigil_home": self.vigil_home,
            "slack_home": self.slack_home,
            "config_path": self.config_path,
            "steps": [{"name": s.name, "status": s.status, "detail": s.detail} for s in self.steps],
            "next_steps": list(self.next_steps),
            "verify": (
                {
                    "ok": self.verify.ok,
                    "checks": [
                        {"name": c.name, "ok": c.ok, "detail": c.detail, "optional": c.optional, "remedy": c.remedy}
                        for c in self.verify.checks
                    ],
                }
                if self.verify
                else None
            ),
        }


def _private_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    if os.name == "posix":
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
    else:
        tmp.write_bytes(data)
    os.replace(tmp, path)


def _validate_release_url(url: str, repo: str) -> str:
    prefix = f"https://github.com/{repo}/releases/download/"
    if not url.startswith(prefix):
        raise ValueError(f"Refused download URL outside {prefix}: {url!r}")
    return url


def _verify_sha256(archive_bytes: bytes, sha_text: str, asset_name: str) -> str:
    tokens = [ln.strip() for ln in sha_text.splitlines() if ln.strip()]
    if not tokens:
        raise ValueError(f"Empty SHA-256 checksum file for {asset_name}")
    expected = tokens[0].split()[0].lower()
    if len(expected) != 64 or not all(ch in "0123456789abcdef" for ch in expected):
        raise ValueError(f"Malformed SHA-256 checksum for {asset_name}")
    actual = hashlib.sha256(archive_bytes).hexdigest().lower()
    if actual != expected:
        raise ValueError(f"SHA-256 mismatch for {asset_name}: expected {expected}, got {actual}")
    return actual


def _target_triple(plat: str, machine: str | None = None) -> str:
    arch = (machine or py_platform.machine()).lower()
    is_arm = arch in ("arm64", "aarch64")
    if plat == "macos":
        return "aarch64-apple-darwin" if is_arm else "x86_64-apple-darwin"
    if plat == "windows":
        return "aarch64-pc-windows-msvc" if is_arm else "x86_64-pc-windows-msvc"
    return "aarch64-unknown-linux-gnu" if is_arm else "x86_64-unknown-linux-gnu"


def _pick_agent_instance_asset(
    release: dict[str, Any],
    plat: str,
    machine: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    triple = _target_triple(plat, machine)
    by_name = {str(a.get("name") or ""): a for a in (release.get("assets") or []) if isinstance(a, dict)}
    for candidate in (f"agent-instance-consumer-{triple}.zip", f"agent-instance-{triple}.tar.gz"):
        asset, sha = by_name.get(candidate), by_name.get(candidate + ".sha256")
        if asset and sha:
            return asset, sha
    raise RuntimeError(f"No verified agent-instance release asset found for {triple} in {AGENT_INSTANCE_REPO}.")


def _pick_slack_asset(release: dict[str, Any], plat: str) -> tuple[dict[str, Any], dict[str, Any]]:
    triple, ext = _slack_asset_suffix(plat)
    assets = [a for a in (release.get("assets") or []) if isinstance(a, dict)]
    arch_a = next((a for a in assets if str(a.get("name", "")).endswith(f"{triple}{ext}")), None)
    sha_a = next((a for a in assets if str(a.get("name", "")).endswith(f"{triple}{ext}.sha256")), None)
    if not arch_a or not sha_a:
        raise RuntimeError(f"Release {release.get('tag_name')} missing asset or .sha256 for {triple}{ext}")
    return arch_a, sha_a


def _safe_extract_zip(archive: Path, resolved_dest: Path) -> None:
    with zipfile.ZipFile(archive, "r") as zf:
        for member in zf.infolist():
            target = (resolved_dest / member.filename).resolve()
            if not target.is_relative_to(resolved_dest):
                raise RuntimeError(f"Refused archive entry escaping destination: {member.filename!r}")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(member))
                unix_mode = (member.external_attr >> 16) & 0o777
                if os.name == "posix" and unix_mode:
                    os.chmod(target, unix_mode)


def _safe_extract_tar(archive: Path, resolved_dest: Path) -> None:
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise RuntimeError(f"Refused symlink entry in archive: {member.name!r}")
            target = (resolved_dest / member.name).resolve()
            if not target.is_relative_to(resolved_dest):
                raise RuntimeError(f"Refused archive entry escaping destination: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile() and (src := tf.extractfile(member)) is not None:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(src.read())
                if os.name == "posix" and member.mode:
                    os.chmod(target, member.mode & 0o777)


def _safe_extract_archive(archive: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest.resolve()
    if archive.name.endswith(".zip"):
        _safe_extract_zip(archive, resolved_dest)
    else:
        _safe_extract_tar(archive, resolved_dest)


def _find_extracted_binary(root: Path, exe_name: str) -> Path:
    for p in sorted(root.rglob(exe_name)):
        if p.is_file() and not p.is_symlink():
            if os.name == "posix":
                os.chmod(p, p.stat().st_mode | 0o755)
            return p
    raise RuntimeError(f"Extracted archive did not contain {exe_name!r}.")


def _detect_timezone() -> str:
    try:
        lt = Path("/etc/localtime")
        if lt.is_symlink() and "/zoneinfo/" in str(lt.resolve()):
            return str(lt.resolve()).split("/zoneinfo/", 1)[1]
    except OSError:
        pass
    try:
        tz_file = Path("/etc/timezone")
        if tz_file.is_file() and (val := tz_file.read_text(encoding="utf-8").strip()):
            return val
    except OSError:
        pass
    return "America/Los_Angeles"


def _detect_git_value(key: str) -> str:
    git_bin = shutil.which("git")
    if not git_bin:
        return ""
    try:
        proc = subprocess.run([git_bin, "config", "--get", key], capture_output=True, text=True, timeout=5)
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _detect_os_user() -> str:
    return (os.environ.get("USER") or os.environ.get("USERNAME") or "owner").strip() or "owner"


def _apply_vigil_backend_fields(
    envelope: dict[str, Any],
    vigil_bin: Path,
    vigil_home: Path,
) -> tuple[dict[str, Any], bool]:
    """Update Agent Instance's real `{\"revision\": N, \"config\": {...}}` envelope in place.

    Agent Instance denies unknown top-level and backend fields, so backend keys are strictly
    `command`, `args`, `env`, `secret_env`, `working_directory`, and `allowed_working_roots`.
    """
    updated = json.loads(json.dumps(envelope))
    cfg = updated.get("config")
    if not isinstance(cfg, dict):
        raise RuntimeError("Agent Instance config.json must contain a 'config' object (expected {revision, config})")
    cur_backend = cfg.get("backend") if isinstance(cfg.get("backend"), dict) else {}
    desired_backend = {
        "command": str(vigil_bin),
        "args": ["acp", "--home", str(vigil_home)],
        "env": dict(cur_backend.get("env") or {}) if isinstance(cur_backend.get("env"), dict) else {},
        "secret_env": dict(cur_backend.get("secret_env") or {}) if isinstance(cur_backend.get("secret_env"), dict) else {},
        "working_directory": "${AGENT_HOME}/workspace",
        "allowed_working_roots": ["${AGENT_HOME}/workspace"],
    }
    changed = cur_backend != desired_backend
    cfg["backend"] = desired_backend
    for flag in ("setup_complete", "enabled"):
        if cfg.get(flag) is not True:
            cfg[flag] = True
            changed = True
    updated["config"] = cfg
    return updated, changed


def _wire_instance_to_vigil(
    agent_instance_home: Path,
    vigil_home: Path,
    plat: str,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> str:
    """Wire Agent Instance's backend to Vigil ACP.

    When the live Agent Instance daemon responds to `config get`, updates go strictly through
    `config set --expected-revision` (retrying once on revision conflict) and NEVER fall back
    to overwriting `config.json` on disk if the live daemon rejects the update.
    """
    cfg_path = agent_instance_home / "config.json"
    if not cfg_path.is_file():
        raise RuntimeError(f"Missing Agent Instance config.json at {cfg_path}")
    inst_bin = agent_instance_home / "bin" / ("agent-instance.exe" if plat == "windows" else "agent-instance")
    vigil_bin = vigil_home / "venv" / ("Scripts/vigil.exe" if plat == "windows" else "bin/vigil")

    if inst_bin.is_file():
        live_status = _try_wire_instance_live(inst_bin, agent_instance_home, vigil_bin, vigil_home, runner)
        if live_status is not None:
            return live_status

    disk_env = json.loads(cfg_path.read_text(encoding="utf-8"))
    updated, changed = _apply_vigil_backend_fields(disk_env, vigil_bin, vigil_home)
    if not changed:
        return "already_wired (disk)"
    if type(updated.get("revision")) is int:
        updated["revision"] += 1
    _private_write_bytes(cfg_path, (json.dumps(updated, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), 0o600)
    return "wired in config.json (offline)"


def _try_wire_instance_live(
    inst_bin: Path,
    agent_instance_home: Path,
    vigil_bin: Path,
    vigil_home: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> str | None:
    """Return status string if daemon is live, None if daemon is offline, or raise on live rejection.

    Uses `agent-instance --home <h> api GET|PUT /api/v1/config` (matching apply.py), NOT
    `config get` (which reads config.json from disk even when no daemon is running).
    Once a live daemon response is observed, any subsequent read failure or PUT rejection
    raises immediately and NEVER falls back to an offline disk overwrite.
    """
    live_observed = False
    for attempt in range(2):
        try:
            get_proc = runner(
                [str(inst_bin), "--home", str(agent_instance_home), "api", "GET", "/api/v1/config"],
                capture_output=True, text=True, timeout=15,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Live agent-instance GET /api/v1/config timed out for {agent_instance_home} (refusing disk overwrite)"
            ) from exc
        except (OSError, subprocess.SubprocessError) as exc:
            if live_observed:
                raise RuntimeError(f"Live agent-instance daemon became unreachable after revision conflict (refusing disk overwrite): {exc}") from exc
            return None
        if get_proc.returncode != 0 or not get_proc.stdout.strip():
            if live_observed:
                err = (get_proc.stderr or get_proc.stdout or "").strip()
                raise RuntimeError(f"Live agent-instance GET /api/v1/config failed on retry (refusing disk overwrite): {err[:300]}")
            return None
        live_env = json.loads(get_proc.stdout)
        if not isinstance(live_env, dict) or not isinstance(live_env.get("config"), dict):
            if live_observed:
                raise RuntimeError("Live agent-instance GET /api/v1/config returned unexpected payload on retry (refusing disk overwrite)")
            return None
        live_observed = True
        updated, changed = _apply_vigil_backend_fields(live_env, vigil_bin, vigil_home)
        if not changed:
            return "already_wired (live API)"
        put_body: dict[str, Any] = {"config": updated["config"]}
        if type(live_env.get("revision")) is int:
            put_body["expected_revision"] = live_env["revision"]
        tmp_path = agent_instance_home / f".bootstrap-config-{os.getpid()}.json"
        _private_write_bytes(tmp_path, (json.dumps(put_body, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), 0o600)
        try:
            set_proc = runner(
                [str(inst_bin), "--home", str(agent_instance_home), "api", "PUT", "/api/v1/config", "--file", str(tmp_path)],
                capture_output=True, text=True, timeout=15,
            )
        finally:
            tmp_path.unlink(missing_ok=True)
        if set_proc.returncode == 0:
            return "wired via live agent-instance API"
        err = (set_proc.stderr or set_proc.stdout or "").strip()
        if attempt == 0 and ("409" in err or "revision" in err.lower() or "conflict" in err.lower()):
            continue
        raise RuntimeError(f"Live agent-instance daemon rejected PUT /api/v1/config (refusing disk overwrite): {err[:300]}")
    raise RuntimeError("Live agent-instance daemon rejected PUT /api/v1/config after retry (refusing disk overwrite)")


def _run_slack_config_offline(
    slack_bin: Path,
    slack_home: Path,
    candidate: dict[str, Any],
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> subprocess.CompletedProcess[str]:
    tmp_path = slack_home / f".bootstrap-adapter-{os.getpid()}.json"
    _private_write_bytes(tmp_path, (json.dumps(candidate, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), 0o600)
    try:
        return runner(
            [str(slack_bin), "--home", str(slack_home), "config", "set", "--offline", "--file", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=20,
        )
    finally:
        tmp_path.unlink(missing_ok=True)


def _apply_slack_wiring_fields(
    doc: dict[str, Any],
    inst_bin: Path,
    agent_instance_home: Path,
    instance_name: str,
) -> tuple[dict[str, Any], bool]:
    updated = json.loads(json.dumps(doc))
    acp = updated.get("acp") if isinstance(updated.get("acp"), dict) else {}
    desired_acp = {
        "command": str(inst_bin),
        "args": ["acp", "--home", str(agent_instance_home)],
        "cwd": str(agent_instance_home / "workspace"),
    }
    changed = any(acp.get(k) != v for k, v in desired_acp.items())
    acp.update(desired_acp)
    updated["acp"] = acp
    if updated.get("label") in ("", "Slack connection"):
        updated["label"] = instance_name
        changed = True
    ctx = updated.get("context") if isinstance(updated.get("context"), dict) else {}
    if ctx.get("enabled") is not True:
        ctx["enabled"] = True
        updated["context"] = ctx
        changed = True
    return updated, changed


def _run_slack_config_live(
    slack_bin: Path,
    slack_home: Path,
    inst_bin: Path,
    agent_instance_home: Path,
    instance_name: str,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> str:
    # Read the full live config first, apply our wiring edits onto THAT live document
    # (preserving concurrent edits), and send {"expected_revision": N, "config": updated_live}.
    get_proc = runner(
        [str(slack_bin), "--home", str(slack_home), "api", "GET", "config"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if get_proc.returncode != 0 or not get_proc.stdout.strip():
        err = (get_proc.stderr or get_proc.stdout or "").strip()
        raise RuntimeError(f"Live acp-slack-adapter GET config failed (refusing stale PUT): {err[:300]}")
    live_doc = json.loads(get_proc.stdout)
    if not isinstance(live_doc, dict) or type(live_doc.get("revision")) is not int:
        raise RuntimeError("Live acp-slack-adapter GET config missing integer 'revision' (refusing stale PUT)")
    updated_live, changed = _apply_slack_wiring_fields(live_doc, inst_bin, agent_instance_home, instance_name)
    if not changed:
        return "already_wired via live API (Slack -> Agent Instance)"
    payload = {"expected_revision": live_doc["revision"], "config": updated_live}
    tmp_path = slack_home / f".bootstrap-adapter-live-{os.getpid()}.json"
    _private_write_bytes(tmp_path, (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), 0o600)
    try:
        live_proc = runner(
            [str(slack_bin), "--home", str(slack_home), "api", "PUT", "config", "--body-file", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=20,
        )
    finally:
        tmp_path.unlink(missing_ok=True)
    if live_proc.returncode == 0:
        return "wired Slack -> Agent Instance via live API (context=enabled)"
    raise RuntimeError(f"Live acp-slack-adapter PUT config failed: {(live_proc.stderr or live_proc.stdout).strip()[:300]}")


def _wire_slack_to_instance(
    slack_home: Path,
    agent_instance_home: Path,
    instance_name: str,
    plat: str,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> str:
    """Wire Slack Connector -> Agent Instance -> Vigil with Conversation Context enabled."""
    adapter_path = slack_home / "adapter.json"
    if not adapter_path.is_file():
        raise RuntimeError(f"Missing Slack Connector adapter.json at {adapter_path}")
    slack_bin = slack_home / "bin" / ("acp-slack-adapter.exe" if plat == "windows" else "acp-slack-adapter")
    inst_bin = agent_instance_home / "bin" / ("agent-instance.exe" if plat == "windows" else "agent-instance")
    doc, changed = _apply_slack_wiring_fields(
        json.loads(adapter_path.read_text(encoding="utf-8")),
        inst_bin,
        agent_instance_home,
        instance_name,
    )
    if not changed:
        return "already_wired (Slack -> Agent Instance)"

    if not slack_bin.is_file():
        _private_write_bytes(adapter_path, (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), 0o600)
        return "wired adapter.json (offline)"

    proc = _run_slack_config_offline(slack_bin, slack_home, doc, runner)
    if proc.returncode == 0:
        return "wired Slack -> Agent Instance (context=enabled)"
    err = (proc.stderr or proc.stdout or "").lower()
    if "stop the service" in err:
        return _run_slack_config_live(slack_bin, slack_home, inst_bin, agent_instance_home, instance_name, runner)
    if "conversation context requires" in err:
        fallback = json.loads(json.dumps(doc))
        fallback["context"]["enabled"] = False
        if _run_slack_config_offline(slack_bin, slack_home, fallback, runner).returncode == 0:
            return "wired Slack -> Agent Instance (context deferred until first start on <0.18.6 connector)"
    raise RuntimeError(f"acp-slack-adapter config set failed: {(proc.stderr or proc.stdout).strip()[:300]}")


def _format_bootstrap_local_toml(
    *,
    pack: str,
    repo_path: Path,
    slug: str,
    name: str,
    agent_instance_home: Path,
    vigil_home: Path,
    slack_home: Path | None,
    owner_name: str,
    owner_email: str,
    timezone: str,
    integrations: dict[str, bool],
    approval_policy: str,
    plat: str,
) -> str:
    def q(val: str) -> str:
        return json.dumps(val, ensure_ascii=False)

    lines = [
        f"pack = {q(pack)}",
        f"repo_path = {q(str(repo_path))}",
        "",
        "[instance]",
        f"slug = {q(slug)}",
        f"name = {q(name)}",
        f"agent_instance_home = {q(str(agent_instance_home))}",
        f"vigil_home = {q(str(vigil_home))}",
    ]
    if slack_home is not None:
        lines.append(f"slack_home = {q(str(slack_home))}")
    lines += [
        "",
        "[owner]",
        f"name = {q(owner_name)}",
        f"email = {q(owner_email)}",
        f"timezone = {q(timezone)}",
        "",
        "[sync]",
        "interval_seconds = 1800",
        "auto_upgrade = true",
        "upgrade_check_interval_seconds = 1800",
        "",
        "[policy]",
        f"approval_policy = {q(approval_policy)}",
        "allowed_mcp_mutations = []",
        "",
        "[integrations]",
    ]
    for key in ("google_workspace", "microsoft_personal", "dev_relay", "workiq", "reach", "reach_browser", "team_pulse", "ado", "azure_readonly", "github"):
        lines.append(f'{key} = {"true" if integrations.get(key) else "false"}')
    if integrations.get("workiq"):
        lines += ["", "[integrations.workiq_config]", "port = 47910", "manage_service = true"]
    if integrations.get("reach"):
        lines += ["", "[integrations.reach_config]", 'mode = "auto"', "port = 7335", f"link_file = {q(str(default_reach_link_file(slug, plat)))}"]
    if integrations.get("reach_browser"):
        lines += ["", "[integrations.reach_browser_config]", "port = 7334", f"link_file = {q(str(default_reach_link_file(slug, plat)))}"]
    return "\n".join(lines) + "\n"


def _resolve_integrations(pack: str, overrides: dict[str, bool] | None) -> dict[str, bool]:
    pack_lower = pack.lower()
    integ = {
        "google_workspace": "google" in pack_lower,
        "microsoft_personal": "microsoft-personal" in pack_lower,
        "dev_relay": "dev-relay" in pack_lower,
        "workiq": "microsoft" in pack_lower and "microsoft-personal" not in pack_lower,
        "reach": False,
        "reach_browser": False,
        "team_pulse": False,
        "ado": False,
        "azure_readonly": False,
        "github": False,
    }
    for k, v in (overrides or {}).items():
        if v is not None:
            integ[k] = bool(v)
    return integ


def _install_agent_instance_step(
    *,
    inst_home: Path,
    name: str,
    plat: str,
    dry_run: bool,
    text_fetcher: Callable[[str, float], str],
    bytes_fetcher: Callable[[str, float], bytes],
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> BootstrapStep:
    exe_name = "agent-instance.exe" if plat == "windows" else "agent-instance"
    inst_bin = inst_home / "bin" / exe_name
    if (inst_home / "config.json").is_file() and inst_bin.is_file():
        return BootstrapStep("agent_instance", "already_installed", f"Found existing {inst_home}")
    if dry_run:
        return BootstrapStep("agent_instance", "planned", f"Would fetch SHA-256 verified {AGENT_INSTANCE_REPO} release and run setup --home {inst_home}")
    try:
        rel = _fetch_latest_release(AGENT_INSTANCE_REPO, 15.0, text_fetcher)
        if not rel:
            raise RuntimeError(f"Could not fetch latest release metadata from {AGENT_INSTANCE_REPO}")
        asset, sha_asset = _pick_agent_instance_asset(rel, plat)
        arch_url = _validate_release_url(str(asset["browser_download_url"]), AGENT_INSTANCE_REPO)
        sha_url = _validate_release_url(str(sha_asset["browser_download_url"]), AGENT_INSTANCE_REPO)
        archive_bytes = bytes_fetcher(arch_url, 120.0)
        _verify_sha256(archive_bytes, text_fetcher(sha_url, 15.0), str(asset["name"]))
        with tempfile.TemporaryDirectory() as td:
            arch_path = Path(td) / str(asset["name"])
            arch_path.write_bytes(archive_bytes)
            extract_dir = Path(td) / "extract"
            _safe_extract_archive(arch_path, extract_dir)
            staged_bin = _find_extracted_binary(extract_dir, exe_name)
            proc = runner([str(staged_bin), "setup", "--home", str(inst_home), "--name", name, "--no-browser", "--skip-runtime"], capture_output=True, text=True, timeout=120)
            if proc.returncode != 0:
                raise RuntimeError((proc.stderr or proc.stdout).strip()[:400] or f"exit {proc.returncode}")
            if not inst_bin.is_file():
                inst_bin.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(staged_bin, inst_bin)
                if os.name == "posix":
                    os.chmod(inst_bin, 0o755)
        return BootstrapStep("agent_instance", "installed", f"Installed {rel.get('tag_name') or 'latest'} (SHA-256 verified) at {inst_home}")
    except Exception as exc:
        return BootstrapStep("agent_instance", "failed", str(exc))


def _install_vigil_step(
    *,
    v_home: Path,
    inst_home: Path,
    name: str,
    owner_name: str,
    timezone: str,
    plat: str,
    dry_run: bool,
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> tuple[BootstrapStep, list[str]]:
    vigil_bin = v_home / "venv" / ("Scripts/vigil.exe" if plat == "windows" else "bin/vigil")
    rt_bin = v_home / "engine" / "bin" / ("agent-runtime.exe" if plat == "windows" else "agent-runtime")
    has_vigil = (v_home / "vigil.toml").is_file() and vigil_bin.is_file()
    has_runtime = rt_bin.is_file()
    vigil_next = [
        f"Configure model credentials & start Vigil for {name}: "
        f"{vigil_bin} --home {v_home} engine init -- --provider <provider> --model <model> && "
        f"{vigil_bin} --home {v_home} serve  "
        "(or register a user service unit to keep Vigil running in the background)"
    ]
    if has_vigil and has_runtime:
        rt_cfg = v_home / "engine" / "home" / "runtime.json"
        needs_init = not rt_cfg.is_file() or "provider" not in rt_cfg.read_text(encoding="utf-8", errors="ignore")
        return BootstrapStep("vigil", "already_installed", f"Found existing {v_home} (with pinned agent-runtime)"), (vigil_next if needs_init else [])
    if dry_run:
        return BootstrapStep("vigil", "planned", f"Would install {VIGIL_REPO} into {v_home / 'venv'}, init vigil.toml, and install pinned agent-runtime"), []
    try:
        v_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(v_home, 0o700)
        venv_dir = v_home / "venv"
        uv_bin = shutil.which("uv")
        if not vigil_bin.is_file():
            if not venv_dir.is_dir():
                cmd = [uv_bin, "venv", str(venv_dir)] if uv_bin else [sys.executable, "-m", "venv", str(venv_dir)]
                p = runner(cmd, capture_output=True, text=True, timeout=60)
                if p.returncode != 0:
                    raise RuntimeError(f"venv creation failed: {(p.stderr or p.stdout).strip()[:300]}")
            v_py = _venv_python(venv_dir)
            repo_url = f"git+https://github.com/{VIGIL_REPO}.git"
            pip_cmd = [uv_bin, "pip", "install", "--python", str(v_py), repo_url] if uv_bin else [str(v_py), "-m", "pip", "install", "--quiet", repo_url]
            p = runner(pip_cmd, capture_output=True, text=True, timeout=180)
            if p.returncode != 0:
                raise RuntimeError(f"vigil install failed: {(p.stderr or p.stdout).strip()[:300]}")
        if not (v_home / "vigil.toml").is_file():
            p = runner(
                [str(vigil_bin), "--home", str(v_home), "init", "--name", name, "--owner-name", owner_name,
                 "--os-user", _detect_os_user(), "--timezone", timezone, "--workspace", str(inst_home / "workspace"),
                 "--profile", "personal-assistant"],
                capture_output=True, text=True, timeout=60,
            )
            if p.returncode != 0:
                raise RuntimeError(f"vigil init failed: {(p.stderr or p.stdout).strip()[:300]}")
        if not has_runtime:
            p_eng = runner([str(vigil_bin), "--home", str(v_home), "engine", "install"], capture_output=True, text=True, timeout=180)
            if p_eng.returncode != 0:
                raise RuntimeError(f"vigil engine install failed: {(p_eng.stderr or p_eng.stdout).strip()[:300]}")
        detail = f"Resumed pinned agent-runtime install at {v_home}" if has_vigil else f"Installed Vigil + pinned agent-runtime at {v_home}"
        return BootstrapStep("vigil", "installed", detail), vigil_next
    except Exception as exc:
        return BootstrapStep("vigil", "failed", str(exc)), []


def _install_slack_step(
    *,
    s_home: Path | None,
    inst_home: Path,
    name: str,
    plat: str,
    slack_tls: bool,
    dry_run: bool,
    text_fetcher: Callable[[str, float], str],
    bytes_fetcher: Callable[[str, float], bytes],
    runner: Callable[..., subprocess.CompletedProcess[str]],
) -> tuple[BootstrapStep, str | None]:
    if s_home is None:
        return BootstrapStep("slack_connector", "skipped", "Disabled via --no-slack"), None
    if dry_run:
        tls_note = " with --tls" if slack_tls else ""
        return BootstrapStep("slack_connector", "planned", f"Would fetch SHA-256 verified {SLACK_REPO} release, run native-setup{tls_note} at {s_home}, and wire Slack -> Agent Instance"), None
    exe_name = "acp-slack-adapter.exe" if plat == "windows" else "acp-slack-adapter"
    slack_bin = s_home / "bin" / exe_name
    try:
        if (s_home / "adapter.json").is_file() and slack_bin.is_file():
            existing = json.loads((s_home / "adapter.json").read_text(encoding="utf-8"))
            existing_wt = (existing.get("server") or {}).get("web_transport")
            if slack_tls and existing_wt != "https":
                raise RuntimeError(
                    f"Existing Slack installation at {s_home} uses web_transport={existing_wt!r}, "
                    "not 'https'. Transport cannot be switched in place; create a fresh --slack-home or omit --slack-tls."
                )
            detail = _wire_slack_to_instance(s_home, inst_home, name, plat, runner)
            return BootstrapStep("slack_connector", "already_installed", f"Preserved {s_home}; {detail}"), None
        rel = _fetch_latest_release(SLACK_REPO, 15.0, text_fetcher)
        if not rel:
            raise RuntimeError(f"Could not fetch latest release metadata from {SLACK_REPO}")
        asset, sha_asset = _pick_slack_asset(rel, plat)
        arch_url = _validate_release_url(str(asset["browser_download_url"]), SLACK_REPO)
        sha_url = _validate_release_url(str(sha_asset["browser_download_url"]), SLACK_REPO)
        archive_bytes = bytes_fetcher(arch_url, 120.0)
        _verify_sha256(archive_bytes, text_fetcher(sha_url, 15.0), str(asset["name"]))
        with tempfile.TemporaryDirectory() as td:
            arch_path = Path(td) / str(asset["name"])
            arch_path.write_bytes(archive_bytes)
            extract_dir = Path(td) / "extract"
            _safe_extract_archive(arch_path, extract_dir)
            staged_bin = _find_extracted_binary(extract_dir, exe_name)
            setup_cmd = [str(staged_bin), "--home", str(s_home), "native-setup"] + (["--tls"] if slack_tls else [])
            proc = runner(setup_cmd, capture_output=True, text=True, timeout=60)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip()[:400]
                if slack_tls and ("--tls" in err or "unexpected argument" in err.lower()):
                    raise RuntimeError(f"Installed Slack Connector {rel.get('tag_name')} does not support --tls (requires >=0.18.6): {err}")
                raise RuntimeError(err or f"exit {proc.returncode}")
        detail = _wire_slack_to_instance(s_home, inst_home, name, plat, runner)
        next_step = f"Connect Slack workspace: {slack_bin} --home {s_home} native-start --request-id <UUID> --no-browser"
        return BootstrapStep("slack_connector", "installed", f"Installed {rel.get('tag_name') or 'latest'} (SHA-256 verified); {detail}"), next_step
    except Exception as exc:
        return BootstrapStep("slack_connector", "failed", str(exc)), None


def _apply_and_verify_steps(
    *,
    inst_slug: str,
    cfg_root: Path,
    cfg_path: Path,
    pack: str,
    dry_run: bool,
    manage_services: bool,
    platform_override: str | None,
    report: BootstrapReport,
) -> None:
    if dry_run:
        report.steps.append(BootstrapStep("apply_pack", "planned", f"Would apply {pack} and install 30-min auto-sync for {inst_slug}"))
        report.steps.append(BootstrapStep("verify", "planned", f"Would run offline agent-pack verify --instance {inst_slug}"))
        return
    try:
        apply_res = apply_instance(
            inst_slug,
            config_root=cfg_root,
            manage_services=manage_services,
            platform_override=platform_override,
        )
        if apply_res.incomplete:
            report.steps.append(BootstrapStep("apply_pack", "failed", "; ".join(apply_res.incomplete)))
            return
        report.steps.append(BootstrapStep("apply_pack", "configured", f"Applied {apply_res.pack_id} v{apply_res.pack_version} ({len(apply_res.changed_files)} updated file(s))"))
        local = load_local_config(cfg_path)
        if local.integration_enabled("google_workspace"):
            report.next_steps.append(f"Connect Google Workspace: agent-pack google-setup --instance {inst_slug}")
        if local.integration_enabled("microsoft_personal"):
            report.next_steps.append(f"Connect Personal Microsoft: agent-pack microsoft-setup --instance {inst_slug}")
    except Exception as exc:
        report.steps.append(BootstrapStep("apply_pack", "failed", str(exc)))
        return
    try:
        v_report = verify_instance(
            inst_slug,
            config_root=cfg_root,
            check_acp=False,
            check_mcp=False,
            check_versions=False,
            live_auth=False,
        )
        report.verify = v_report
        ok_n = sum(1 for c in v_report.checks if c.ok)
        # During initial bootstrap, Vigil/Slack services may not be started yet until model/Slack auth;
        # config_files must pass, while stopped daemons are surfaced clearly in verify.checks.
        cfg_check = next((c for c in v_report.checks if c.name == "config_files"), None)
        if cfg_check is not None and not cfg_check.ok:
            report.steps.append(BootstrapStep("verify", "failed", f"config_files failed: {cfg_check.detail}"))
        else:
            report.steps.append(BootstrapStep("verify", "configured", f"Verified {ok_n}/{len(v_report.checks)} offline checks OK"))
    except Exception as exc:
        report.steps.append(BootstrapStep("verify", "failed", str(exc)))


def bootstrap_assistant(
    *,
    name: str,
    pack: str = "packs/google-workspace",
    slug: str | None = None,
    owner_name: str | None = None,
    owner_email: str | None = None,
    timezone: str | None = None,
    repo_path: Path | None = None,
    config_root: Path | None = None,
    agent_instance_home: Path | None = None,
    vigil_home: Path | None = None,
    slack_home: Path | None = None,
    enable_slack: bool = True,
    slack_tls: bool = False,
    integrations: dict[str, bool] | None = None,
    approval_policy: str = "ask",
    overwrite_config: bool = False,
    dry_run: bool = False,
    manage_services: bool = True,
    platform_override: str | None = None,
    text_fetcher: Callable[[str, float], str] = _http_get_text,
    bytes_fetcher: Callable[[str, float], bytes] = _http_get_bytes,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> BootstrapReport:
    """Install, wire, apply, and verify a complete Constellation assistant in one idempotent pass."""
    plat = detect_platform(platform_override)
    inst_slug = slugify(slug or name)
    cfg_root = config_root or default_config_root(plat)
    cfg_path = config_dir_for(inst_slug, cfg_root) / "local.toml"

    # Preserved local.toml is the single source of truth so homes/pack never diverge on rerun.
    if cfg_path.is_file() and not overwrite_config:
        existing = load_local_config(cfg_path)
        pack = existing.pack
        name = existing.instance_name
        repo = existing.repo_path
        inst_home = existing.agent_instance_home
        v_home = existing.vigil_home
        s_home = existing.slack_home if enable_slack else None
        resolved_owner = existing.owner_name
        resolved_email = existing.owner_email
        resolved_tz = existing.timezone
        step1 = BootstrapStep("local_config", "already_installed", f"Preserved existing {cfg_path}")
    else:
        repo = (repo_path or default_packs_repo_dir(plat)).expanduser()
        inst_home = (agent_instance_home or default_agent_instance_home(inst_slug, plat)).expanduser()
        v_home = (vigil_home or default_vigil_home(inst_slug, plat)).expanduser()
        s_home = ((slack_home or default_slack_home(inst_slug, plat)).expanduser()) if enable_slack else None
        resolved_owner = (owner_name or _detect_git_value("user.name") or _detect_os_user()).strip()
        resolved_email = (owner_email or _detect_git_value("user.email") or "").strip()
        resolved_tz = (timezone or _detect_timezone()).strip()
        resolved_integ = _resolve_integrations(pack, integrations)
        if dry_run:
            step1 = BootstrapStep("local_config", "planned", f"Would write {cfg_path} (pack={pack})")
        else:
            toml_text = _format_bootstrap_local_toml(
                pack=pack, repo_path=repo, slug=inst_slug, name=name,
                agent_instance_home=inst_home, vigil_home=v_home, slack_home=s_home,
                owner_name=resolved_owner, owner_email=resolved_email, timezone=resolved_tz,
                integrations=resolved_integ, approval_policy=approval_policy, plat=plat,
            )
            _private_write_bytes(cfg_path, toml_text.encode("utf-8"), 0o600)
            step1 = BootstrapStep("local_config", "configured", f"Wrote {cfg_path}")

    report = BootstrapReport(
        slug=inst_slug, instance_name=name, pack=pack, dry_run=dry_run,
        agent_instance_home=str(inst_home), vigil_home=str(v_home),
        slack_home=str(s_home) if s_home else "", config_path=str(cfg_path),
        steps=[step1],
    )

    s2 = _install_agent_instance_step(
        inst_home=inst_home, name=name, plat=plat, dry_run=dry_run,
        text_fetcher=text_fetcher, bytes_fetcher=bytes_fetcher, runner=runner,
    )
    report.steps.append(s2)
    if s2.status == "failed":
        return report

    s3, vigil_next = _install_vigil_step(
        v_home=v_home, inst_home=inst_home, name=name, owner_name=resolved_owner,
        timezone=resolved_tz, plat=plat, dry_run=dry_run, runner=runner,
    )
    report.steps.append(s3)
    report.next_steps.extend(vigil_next)
    if s3.status == "failed":
        return report

    if dry_run:
        report.steps.append(BootstrapStep("wire_instance_vigil", "planned", f"Would wire {inst_home}/config.json -> Vigil ACP at {v_home}"))
    else:
        try:
            report.steps.append(BootstrapStep("wire_instance_vigil", "configured", _wire_instance_to_vigil(inst_home, v_home, plat, runner)))
        except Exception as exc:
            report.steps.append(BootstrapStep("wire_instance_vigil", "failed", str(exc)))
            return report

    s5, slack_next = _install_slack_step(
        s_home=s_home, inst_home=inst_home, name=name, plat=plat, slack_tls=slack_tls,
        dry_run=dry_run, text_fetcher=text_fetcher, bytes_fetcher=bytes_fetcher, runner=runner,
    )
    report.steps.append(s5)
    if slack_next:
        report.next_steps.append(slack_next)
    if s5.status == "failed":
        return report

    _apply_and_verify_steps(
        inst_slug=inst_slug, cfg_root=cfg_root, cfg_path=cfg_path, pack=pack,
        dry_run=dry_run, manage_services=manage_services, platform_override=platform_override,
        report=report,
    )
    return report

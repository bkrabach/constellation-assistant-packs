"""OS-native background service & 30-minute auto-sync registration.

Supports macOS (launchd), Linux/Ubuntu/WSL (systemd --user + cron note),
and Windows (per-user Scheduled Tasks via schtasks).
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import subprocess
import time
from typing import Any, Callable


@dataclass
class ServiceDef:
    name: str
    macos_label: str
    argv: list[str]
    workdir: Path
    env: dict[str, str]
    log_dir: Path
    log_prefix: str
    interval_seconds: int | None = None  # None = persistent daemon; int = periodic sync


WriteFn = Callable[[Path, bytes, int], bool]


def to_launchd_plist(svc: ServiceDef) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "Label": svc.macos_label,
        "ProgramArguments": svc.argv,
        "WorkingDirectory": str(svc.workdir),
        "EnvironmentVariables": svc.env,
        "StandardOutPath": str(svc.log_dir / f"{svc.log_prefix}.stdout.log"),
        "StandardErrorPath": str(svc.log_dir / f"{svc.log_prefix}.stderr.log"),
    }
    if svc.interval_seconds is not None:
        payload["RunAtLoad"] = False
        payload["StartInterval"] = int(svc.interval_seconds)
    else:
        payload["RunAtLoad"] = True
        payload["KeepAlive"] = True
        payload["ThrottleInterval"] = 2
    return payload


def _reload_launch_agent(label: str, plist_path: Path) -> None:
    uid = os.getuid()
    domain = f"gui/{uid}"
    service = f"{domain}/{label}"
    subprocess.run(["launchctl", "bootout", service], capture_output=True)
    # launchctl bootout tears down KeepAlive services asynchronously; wait briefly until unloaded.
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        probe = subprocess.run(["launchctl", "print", service], capture_output=True)
        if probe.returncode != 0:
            break
        time.sleep(0.2)
    last_err = ""
    for attempt in range(5):
        res = subprocess.run(["launchctl", "bootstrap", domain, str(plist_path)], capture_output=True, text=True)
        if res.returncode == 0:
            return
        last_err = (res.stderr or res.stdout or "").strip()
        if attempt < 4:
            time.sleep(0.5)
    raise RuntimeError(f"launchctl bootstrap failed for {label} ({plist_path}): {last_err}")


def _systemd_quote(argv: list[str]) -> str:
    return " ".join(shlex.quote(a) for a in argv)


def to_systemd_service(svc: ServiceDef) -> str:
    lines = [
        "[Unit]",
        f"Description=Constellation {svc.name}",
        "",
        "[Service]",
        f"Type={'oneshot' if svc.interval_seconds is not None else 'simple'}",
        f"WorkingDirectory={svc.workdir}",
        f"ExecStart={_systemd_quote(svc.argv)}",
        "UMask=0077",
    ]
    for k, v in svc.env.items():
        lines.append(f'Environment="{k}={v}"')
    if svc.interval_seconds is None:
        lines.extend(["Restart=on-failure", "RestartSec=2"])
    lines.extend([
        f"StandardOutput=append:{svc.log_dir / f'{svc.log_prefix}.stdout.log'}",
        f"StandardError=append:{svc.log_dir / f'{svc.log_prefix}.stderr.log'}",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ])
    return "\n".join(lines)


def to_systemd_timer(svc: ServiceDef) -> str:
    secs = max(60, int(svc.interval_seconds or 1800))
    return "\n".join([
        "[Unit]",
        f"Description=Periodic auto-sync for {svc.name}",
        "",
        "[Timer]",
        "OnBootSec=2m",
        f"OnUnitActiveSec={secs}s",
        "Persistent=true",
        "",
        "[Install]",
        "WantedBy=timers.target",
        "",
    ])


def _systemd_user_available() -> bool:
    if not shutil.which("systemctl"):
        return False
    probe = subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True)
    return probe.returncode in (0, 1) and probe.stdout.strip() in ("running", "degraded", "starting")


def to_windows_cmd(svc: ServiceDef) -> str:
    lines = ["@echo off", "setlocal"]
    for k, v in svc.env.items():
        if k == "HOME":
            continue
        lines.append(f'set "{k}={v}"')
    quoted = " ".join(f'"{a}"' for a in svc.argv)
    stdout_log = svc.log_dir / f"{svc.log_prefix}.stdout.log"
    stderr_log = svc.log_dir / f"{svc.log_prefix}.stderr.log"
    lines.append(f'cd /d "{svc.workdir}"')
    lines.append(f'{quoted} >> "{stdout_log}" 2>> "{stderr_log}"')
    return "\r\n".join(lines) + "\r\n"


def _unload_launch_agent(label: str, plist_path: Path) -> bool:
    """Unload a launchd agent and remove its plist.

    Return True only on successful bootout or confirmed absence ('Could not find service');
    indeterminate launchctl errors return False so ownership is retained for retry.
    """
    uid = os.getuid()
    bootout = subprocess.run(
        ["launchctl", "bootout", f"gui/{uid}/{label}"],
        check=False,
        capture_output=True,
        text=True,
    )
    if bootout.returncode != 0:
        probe = subprocess.run(
            ["launchctl", "print", f"gui/{uid}/{label}"],
            check=False,
            capture_output=True,
            text=True,
        )
        probe_msg = f"{probe.stdout}\n{probe.stderr}".lower()
        confirmed_absent = probe.returncode != 0 and "could not find service" in probe_msg
        if not confirmed_absent:
            return False
    if plist_path.is_file():
        plist_path.unlink(missing_ok=True)
    return not plist_path.exists()


def _reconcile_macos(
    sidecars: dict[str, ServiceDef],
    sync_def: ServiceDef,
    changed_sidecars: set[str],
    service_dir: Path,
    manage_services: bool,
    write_fn: WriteFn,
    changed_files: list[str],
    restarted: list[str],
    removed_services: dict[str, dict[str, str]] | None = None,
) -> set[str]:
    failed_removals: set[str] = set()
    for sid, removed in (removed_services or {}).items():
        label = str(removed.get("macos_label") or "").strip()
        if not label:
            continue
        ppath = service_dir / f"{label}.plist"
        existed = ppath.is_file()
        if manage_services:
            if not _unload_launch_agent(label, ppath):
                failed_removals.add(sid)
                continue
            if existed:
                changed_files.append(str(ppath))
        elif existed:
            ppath.unlink(missing_ok=True)
            changed_files.append(str(ppath))

    for sid, svc in sidecars.items():
        ppath = service_dir / f"{svc.macos_label}.plist"
        changed = write_fn(ppath, plistlib.dumps(to_launchd_plist(svc)), 0o600)
        if changed:
            changed_files.append(str(ppath))
        if manage_services and (changed or sid in changed_sidecars):
            _reload_launch_agent(svc.macos_label, ppath)
            restarted.append(svc.macos_label)

    sync_plist = service_dir / f"{sync_def.macos_label}.plist"
    if write_fn(sync_plist, plistlib.dumps(to_launchd_plist(sync_def)), 0o600):
        changed_files.append(str(sync_plist))
        if manage_services:
            _reload_launch_agent(sync_def.macos_label, sync_plist)
            restarted.append(sync_def.macos_label)
    return failed_removals


def _reconcile_linux(
    sidecars: dict[str, ServiceDef],
    sync_def: ServiceDef,
    changed_sidecars: set[str],
    service_dir: Path,
    manage_services: bool,
    write_fn: WriteFn,
    changed_files: list[str],
    restarted: list[str],
    notes: list[str],
    removed_services: dict[str, dict[str, str]] | None = None,
) -> set[str]:
    to_restart: list[str] = []
    removed_units: list[str] = []
    failed_removals: set[str] = set()
    systemd_ok = _systemd_user_available() if manage_services else False
    for sid, removed in (removed_services or {}).items():
        name = str(removed.get("name") or "").strip()
        if not name:
            continue
        unit = f"{name}.service"
        spath = service_dir / unit
        if manage_services:
            if not systemd_ok:
                failed_removals.add(sid)
                notes.append(f"Deferred removal of {unit}: systemd --user is not available.")
                continue
            stop = subprocess.run(
                ["systemctl", "--user", "disable", "--now", unit],
                check=False,
                capture_output=True,
                text=True,
            )
            if stop.returncode != 0:
                show = subprocess.run(
                    ["systemctl", "--user", "show", "-p", "LoadState", "-p", "ActiveState", "--value", unit],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                lines = [ln.strip().lower() for ln in show.stdout.splitlines() if ln.strip()]
                confirmed_absent = (
                    show.returncode == 0
                    and len(lines) >= 2
                    and lines[0] == "not-found"
                    and lines[1] in ("inactive", "failed")
                )
                if not confirmed_absent:
                    failed_removals.add(sid)
                    notes.append(f"Failed to stop/disable removed service {unit}; will retry on next sync.")
                    continue
        removed_units.append(unit)
        if spath.is_file():
            spath.unlink(missing_ok=True)
            changed_files.append(str(spath))

    for sid, svc in sidecars.items():
        spath = service_dir / f"{svc.name}.service"
        changed = write_fn(spath, to_systemd_service(svc).encode("utf-8"), 0o600)
        if changed:
            changed_files.append(str(spath))
        if changed or sid in changed_sidecars:
            to_restart.append(f"{svc.name}.service")

    sync_svc = service_dir / f"{sync_def.name}.service"
    sync_tmr = service_dir / f"{sync_def.name}.timer"
    s1 = write_fn(sync_svc, to_systemd_service(sync_def).encode("utf-8"), 0o600)
    s2 = write_fn(sync_tmr, to_systemd_timer(sync_def).encode("utf-8"), 0o600)
    if s1:
        changed_files.append(str(sync_svc))
    if s2:
        changed_files.append(str(sync_tmr))
    if s1 or s2:
        to_restart.append(f"{sync_def.name}.timer")

    if not (manage_services and (to_restart or removed_units)):
        return failed_removals
    if systemd_ok:
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True, capture_output=True)
        for unit in to_restart:
            subprocess.run(["systemctl", "--user", "enable", "--now", unit], check=True, capture_output=True)
            if unit.endswith(".service"):
                subprocess.run(["systemctl", "--user", "restart", unit], check=True, capture_output=True)
            restarted.append(unit)
    else:
        mins = max(1, int((sync_def.interval_seconds or 1800) // 60))
        notes.append(
            f"systemd --user is not running (common on WSL without systemd). "
            f"Units written to {service_dir}. Cron fallback: */{mins} * * * * {_systemd_quote(sync_def.argv)}"
        )
    return failed_removals


def _reconcile_windows(
    sidecars: dict[str, ServiceDef],
    sync_def: ServiceDef,
    changed_sidecars: set[str],
    service_dir: Path,
    manage_services: bool,
    write_fn: WriteFn,
    changed_files: list[str],
    restarted: list[str],
    removed_services: dict[str, dict[str, str]] | None = None,
) -> set[str]:
    has_schtasks = bool(shutil.which("schtasks"))
    failed_removals: set[str] = set()
    for sid, removed in (removed_services or {}).items():
        name = str(removed.get("name") or "").strip()
        if not name:
            continue
        tname = f"Constellation-{name}"
        cpath = service_dir / f"{name}.cmd"
        if manage_services:
            if not has_schtasks:
                failed_removals.add(sid)
                continue
            end = subprocess.run(
                ["schtasks", "/End", "/TN", tname],
                check=False,
                capture_output=True,
                text=True,
            )
            task_absent = False
            if end.returncode != 0:
                query = subprocess.run(
                    ["schtasks", "/Query", "/TN", tname, "/FO", "LIST"],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                qmsg = f"{query.stdout}\n{query.stderr}".lower()
                task_absent = query.returncode != 0 and (
                    "cannot find" in qmsg or "does not exist" in qmsg
                )
                confirmed_stopped = query.returncode == 0 and any(
                    re.search(r"^\s*status:\s*(ready|disabled)\s*$", ln)
                    for ln in qmsg.splitlines()
                )
                if not (task_absent or confirmed_stopped):
                    failed_removals.add(sid)
                    continue
            if not task_absent:
                deleted = subprocess.run(
                    ["schtasks", "/Delete", "/TN", tname, "/F"],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if deleted.returncode != 0:
                    query = subprocess.run(
                        ["schtasks", "/Query", "/TN", tname],
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    qmsg = f"{query.stdout}\n{query.stderr}".lower()
                    confirmed_absent = query.returncode != 0 and (
                        "cannot find" in qmsg or "does not exist" in qmsg
                    )
                    if not confirmed_absent:
                        failed_removals.add(sid)
                        continue
        if cpath.is_file():
            cpath.unlink(missing_ok=True)
            changed_files.append(str(cpath))

    for sid, svc in sidecars.items():
        cpath = service_dir / f"{svc.name}.cmd"
        changed = write_fn(cpath, to_windows_cmd(svc).encode("utf-8"), 0o600)
        if changed:
            changed_files.append(str(cpath))
        if manage_services and has_schtasks and (changed or sid in changed_sidecars):
            tname = f"Constellation-{svc.name}"
            subprocess.run(
                ["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/TN", tname, "/TR", f'"{cpath}"'],
                check=True,
                capture_output=True,
            )
            subprocess.run(["schtasks", "/Run", "/TN", tname], check=False, capture_output=True)
            restarted.append(tname)

    sync_cmd = service_dir / f"{sync_def.name}.cmd"
    if write_fn(sync_cmd, to_windows_cmd(sync_def).encode("utf-8"), 0o600):
        changed_files.append(str(sync_cmd))
        if manage_services and has_schtasks:
            tname = f"Constellation-{sync_def.name}"
            mins = max(1, int((sync_def.interval_seconds or 1800) // 60))
            subprocess.run(
                ["schtasks", "/Create", "/F", "/SC", "MINUTE", "/MO", str(mins), "/TN", tname, "/TR", f'"{sync_cmd}"'],
                check=True,
                capture_output=True,
            )
            restarted.append(tname)
    return failed_removals


def reconcile_services(
    platform: str,
    sidecars: dict[str, ServiceDef],
    sync_def: ServiceDef,
    changed_sidecars: set[str],
    service_dir: Path,
    manage_services: bool,
    write_fn: WriteFn,
    changed_files: list[str],
    restarted: list[str],
    notes: list[str],
    *,
    removed_services: dict[str, dict[str, str]] | None = None,
) -> set[str]:
    service_dir.mkdir(parents=True, exist_ok=True)
    if platform == "macos":
        return _reconcile_macos(
            sidecars, sync_def, changed_sidecars, service_dir, manage_services,
            write_fn, changed_files, restarted, removed_services=removed_services,
        )
    if platform == "linux":
        return _reconcile_linux(
            sidecars, sync_def, changed_sidecars, service_dir, manage_services,
            write_fn, changed_files, restarted, notes, removed_services=removed_services,
        )
    if platform == "windows":
        return _reconcile_windows(
            sidecars, sync_def, changed_sidecars, service_dir, manage_services,
            write_fn, changed_files, restarted, removed_services=removed_services,
        )
    notes.append(f"No background scheduler backend for platform '{platform}'")
    return set((removed_services or {}).keys())

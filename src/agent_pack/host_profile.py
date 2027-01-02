"""Read-only live host profile snapshot for Linux systemd services.

Captures a bounded windowed delta (default 15s) of a running systemd user
service: per-thread CPU ticks, per-thread ``/proc/<pid>/task/*/io`` deltas,
open file descriptors, RSS memory, and SQLite database/WAL/SHM mutation deltas.
Gracefully degrades on non-Linux platforms without raising.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import datetime
import math
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

DEFAULT_SERVICE = "amplifier-unified.service"
DEFAULT_WINDOW_S = 15.0
MIN_WINDOW_S = 1.0
MAX_WINDOW_S = 60.0


def _validate_service_name(service: str) -> str:
    cleaned = service.strip() if isinstance(service, str) else ""
    if not cleaned or cleaned.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"invalid systemd service name {service!r}")
    return cleaned


def _format_db_path(path: Path) -> str:
    try:
        rel = path.expanduser().resolve().relative_to(Path.home().resolve())
        return f"~/{rel.as_posix()}"
    except (OSError, ValueError):
        return str(path)


def _find_service_pid(service: str) -> int | None:
    service = _validate_service_name(service)
    try:
        res = subprocess.run(
            ["systemctl", "--user", "show", "-p", "MainPID", "--value", "--", service],
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    val = (res.stdout or "").strip()
    if val.isdigit() and int(val) > 0:
        return int(val)
    return None


def _parse_proc_io(text: str) -> dict[str, int]:
    """Parse ``/proc/<pid>/io`` or ``/proc/<pid>/task/<tid>/io`` key-value lines."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, raw_val = line.split(":", 1)
        val = raw_val.strip()
        if val.isdigit():
            out[key.strip()] = int(val)
    return out


def _read_proc_io(path: Path) -> dict[str, int]:
    try:
        return _parse_proc_io(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return {}


def _parse_thread_stat(raw: str) -> dict[str, Any]:
    """Parse ``/proc/<pid>/task/<tid>/stat`` into ``comm`` and total ``cpu_ticks``."""
    try:
        lp = raw.find("(")
        rp = raw.rfind(")")
        if lp == -1 or rp <= lp:
            return {"comm": "unknown", "cpu_ticks": 0}
        comm = raw[lp + 1 : rp]
        fields = raw[rp + 2 :].split()
        if len(fields) <= 12:
            return {"comm": comm or "unknown", "cpu_ticks": 0}
        utime = int(fields[11])
        stime = int(fields[12])
        return {"comm": comm, "cpu_ticks": utime + stime}
    except (ValueError, IndexError):
        return {"comm": "unknown", "cpu_ticks": 0}


def _read_thread_stat(tid_dir: Path) -> dict[str, Any]:
    try:
        raw = (tid_dir / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"comm": "unknown", "cpu_ticks": 0}
    return _parse_thread_stat(raw)


def _snapshot_threads(pid: int) -> dict[str, dict[str, Any]]:
    snap: dict[str, dict[str, Any]] = {}
    task_root = Path(f"/proc/{pid}/task")
    try:
        entries = list(task_root.iterdir())
    except OSError:
        return snap
    for tid_dir in entries:
        if not tid_dir.name.isdigit():
            continue
        st = _read_thread_stat(tid_dir)
        io = _read_proc_io(tid_dir / "io")
        snap[tid_dir.name] = {
            "comm": st["comm"],
            "cpu_ticks": st["cpu_ticks"],
            "rchar": io.get("rchar", 0),
            "wchar": io.get("wchar", 0),
            "read_bytes": io.get("read_bytes", 0),
            "write_bytes": io.get("write_bytes", 0),
            "syscr": io.get("syscr", 0),
            "syscw": io.get("syscw", 0),
        }
    return snap


def _snapshot_sqlite_files(db_paths: Sequence[Path]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for base in db_paths:
        expanded = base.expanduser()
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{expanded}{suffix}")
            display = _format_db_path(p)
            try:
                st = p.stat()
                out[display] = {"exists": True, "size": st.st_size, "mtime_ns": st.st_mtime_ns}
            except OSError:
                out[display] = {"exists": False, "size": 0, "mtime_ns": 0}
    return out


def _compute_thread_deltas(
    before: Mapping[str, Mapping[str, Any]],
    after: Mapping[str, Mapping[str, Any]],
    *,
    dt: float,
    clk_tck: int,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Compute sorted per-thread CPU and I/O rate deltas over ``dt`` seconds."""
    if dt <= 0.0 or clk_tck <= 0:
        return []
    deltas: list[dict[str, Any]] = []
    for tid, cur in after.items():
        prev = before.get(tid)
        if prev is None:
            continue
        cpu_pct = round(100.0 * max(0, int(cur.get("cpu_ticks", 0)) - int(prev.get("cpu_ticks", 0))) / (clk_tck * dt), 2)
        dr = max(0, int(cur.get("rchar", 0)) - int(prev.get("rchar", 0)))
        dw = max(0, int(cur.get("wchar", 0)) - int(prev.get("wchar", 0)))
        dwb = max(0, int(cur.get("write_bytes", 0)) - int(prev.get("write_bytes", 0)))
        dsysc = max(
            0,
            (int(cur.get("syscr", 0)) - int(prev.get("syscr", 0)))
            + (int(cur.get("syscw", 0)) - int(prev.get("syscw", 0))),
        )
        if cpu_pct > 0 or dr > 0 or dw > 0 or dwb > 0:
            deltas.append(
                {
                    "tid": tid,
                    "comm": str(cur.get("comm", "unknown")),
                    "cpu_pct": cpu_pct,
                    "rchar_kb_s": round(dr / 1024.0 / dt, 2),
                    "wchar_kb_s": round(dw / 1024.0 / dt, 2),
                    "write_bytes_kb_s": round(dwb / 1024.0 / dt, 2),
                    "io_syscalls_s": round(dsysc / dt, 1),
                }
            )
    deltas.sort(key=lambda x: (x["cpu_pct"], x["write_bytes_kb_s"], x["rchar_kb_s"]), reverse=True)
    return deltas[:limit]


def _compute_sqlite_deltas(
    before: Mapping[str, Mapping[str, Any]],
    after: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    deltas: dict[str, dict[str, Any]] = {}
    for p_str, s1 in after.items():
        s0 = before.get(p_str, {"exists": False, "size": 0, "mtime_ns": 0})
        if s1 != s0 or s1.get("exists"):
            deltas[p_str] = {
                "exists": bool(s1.get("exists")),
                "size_kb": round(int(s1.get("size", 0)) / 1024.0, 1),
                "delta_bytes": int(s1.get("size", 0)) - int(s0.get("size", 0)),
                "mutated": (
                    s1.get("mtime_ns") != s0.get("mtime_ns")
                    or bool(s1.get("exists")) != bool(s0.get("exists"))
                ),
            }
    return deltas


def _read_rss_mb(pid: int) -> float | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                return round(kb / 1024.0, 1)
    except (OSError, ValueError, IndexError):
        pass
    return None


def _count_open_fds(pid: int) -> int | None:
    fd_dir = Path(f"/proc/{pid}/fd")
    try:
        return sum(1 for _ in fd_dir.iterdir())
    except OSError:
        return None


def _clk_tck() -> int:
    try:
        return int(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
    except (AttributeError, KeyError, OSError, ValueError):
        return 100


def profile_service(
    service: str = DEFAULT_SERVICE,
    seconds: float = DEFAULT_WINDOW_S,
    db_paths: Sequence[str | Path] | None = None,
) -> dict[str, Any]:
    """Capture a bounded read-only live profile of a systemd user service on Linux."""
    service = _validate_service_name(service)
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds <= 0:
        raise ValueError(f"seconds must be a finite positive number, got {seconds!r}")

    if not sys.platform.startswith("linux") or not Path("/proc").is_dir():
        return {
            "supported": False,
            "platform": sys.platform,
            "service": service,
            "reason": "Linux /proc live host profiling is only supported on Linux hosts.",
        }

    pid = _find_service_pid(service)
    if not pid:
        return {
            "supported": True,
            "running": False,
            "platform": sys.platform,
            "service": service,
            "error": f"service_not_running:{service}",
        }

    resolved_dbs = (
        [Path(p) for p in db_paths]
        if db_paths
        else [Path.home() / ".amplifier-unified" / "app.sqlite3"]
    )
    clk_tck = _clk_tck()
    window = max(MIN_WINDOW_S, min(float(seconds), MAX_WINDOW_S))

    t0 = time.monotonic()
    th0 = _snapshot_threads(pid)
    io0 = _read_proc_io(Path(f"/proc/{pid}/io"))
    db0 = _snapshot_sqlite_files(resolved_dbs)
    fd0 = _count_open_fds(pid)

    time.sleep(window)

    dt = max(time.monotonic() - t0, 0.001)
    th1 = _snapshot_threads(pid)
    io1 = _read_proc_io(Path(f"/proc/{pid}/io"))
    db1 = _snapshot_sqlite_files(resolved_dbs)
    fd1 = _count_open_fds(pid)

    thread_deltas = _compute_thread_deltas(th0, th1, dt=dt, clk_tck=clk_tck, limit=10)
    sqlite_deltas = _compute_sqlite_deltas(db0, db1)
    ts_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "supported": True,
        "running": True,
        "platform": sys.platform,
        "ts_utc": ts_utc,
        "service": service,
        "pid": pid,
        "window_s": round(dt, 2),
        "rss_mb": _read_rss_mb(pid),
        "open_fds": {"before": fd0, "after": fd1},
        "thread_count": len(th1),
        "process_io_note": "/proc/<pid>/io includes reaped child subprocesses; prefer per-thread deltas below.",
        "process_io_delta_kb": {
            k: round(max(0, io1.get(k, 0) - io0.get(k, 0)) / 1024.0, 1)
            for k in ("rchar", "wchar", "read_bytes", "write_bytes")
        },
        "top_active_threads": thread_deltas,
        "sqlite_files": sqlite_deltas,
    }

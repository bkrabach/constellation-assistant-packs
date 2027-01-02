"""Synthetic /proc fixture tests for Linux host profiler §7/§9 invariants."""
from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
from typing import Any
import unittest
from unittest import mock

from agent_pack.host_profile import (
    _compute_thread_churn,
    _compute_thread_deltas,
    _parse_proc_uptime,
    _parse_stat_starttime_ticks,
    _snapshot_threads,
    profile_service,
)


def _make_stat_line(
    pid: int,
    comm: str,
    *,
    utime: int = 0,
    stime: int = 0,
    starttime: int = 1000,
) -> str:
    """Build a valid 22-field Linux /proc/<pid>[/task/<tid>]/stat line."""
    return (
        f"{pid} ({comm}) S 1 1 1 0 -1 4194304 0 0 0 0 "
        f"{utime} {stime} 0 0 20 0 4 0 {starttime}\n"
    )


def _thread_snap(
    comm: str,
    *,
    cpu_ticks: int = 0,
    starttime_ticks: int = 1000,
    rchar: int = 0,
    wchar: int = 0,
    write_bytes: int = 0,
    cancelled_write_bytes: int = 0,
    syscr: int = 0,
    syscw: int = 0,
) -> dict[str, Any]:
    return {
        "comm": comm,
        "cpu_ticks": cpu_ticks,
        "starttime_ticks": starttime_ticks,
        "rchar": rchar,
        "wchar": wchar,
        "write_bytes": write_bytes,
        "cancelled_write_bytes": cancelled_write_bytes,
        "syscr": syscr,
        "syscw": syscw,
    }


def _write_proc_io(
    path: Path,
    *,
    rchar: int = 0,
    wchar: int = 0,
    syscr: int = 0,
    syscw: int = 0,
    read_bytes: int = 0,
    write_bytes: int = 0,
    cancelled_write_bytes: int = 0,
) -> None:
    path.write_text(
        f"rchar: {rchar}\nwchar: {wchar}\nsyscr: {syscr}\nsyscw: {syscw}\n"
        f"read_bytes: {read_bytes}\nwrite_bytes: {write_bytes}\n"
        f"cancelled_write_bytes: {cancelled_write_bytes}\n",
        encoding="utf-8",
    )


def _write_proc_process(
    proc_root: Path,
    pid: int,
    *,
    comm: str = "amplifier-web",
    starttime: int = 100000,
    rss_kb: int = 204800,
    fd_count: int = 4,
    io: dict[str, int] | None = None,
    threads: dict[int, dict[str, Any]] | None = None,
) -> Path:
    pid_dir = proc_root / str(pid)
    (pid_dir / "fd").mkdir(parents=True, exist_ok=True)
    (pid_dir / "task").mkdir(parents=True, exist_ok=True)
    (pid_dir / "stat").write_text(
        _make_stat_line(pid, comm, utime=10, stime=5, starttime=starttime),
        encoding="utf-8",
    )
    (pid_dir / "status").write_text(f"Name:\t{comm}\nVmRSS:\t{rss_kb} kB\n", encoding="utf-8")
    _write_proc_io(pid_dir / "io", **(io or {}))
    for i in range(fd_count):
        (pid_dir / "fd" / str(i)).write_text("", encoding="utf-8")
    for tid, cfg in (threads or {}).items():
        tdir = pid_dir / "task" / str(tid)
        tdir.mkdir(parents=True, exist_ok=True)
        (tdir / "stat").write_text(
            _make_stat_line(
                tid,
                str(cfg.get("comm", f"t-{tid}")),
                utime=int(cfg.get("utime", 0)),
                stime=int(cfg.get("stime", 0)),
                starttime=int(cfg.get("starttime", starttime)),
            ),
            encoding="utf-8",
        )
        _write_proc_io(tdir / "io", **(cfg.get("io") or {}))
    return pid_dir


class TestHostProfileSyntheticProc(unittest.TestCase):
    def test_stat_starttime_and_proc_uptime_parsers(self) -> None:
        raw = _make_stat_line(1234, "worker (io) pool", utime=120, stime=30, starttime=22877781)
        self.assertEqual(_parse_stat_starttime_ticks(raw), 22877781)
        self.assertIsNone(_parse_stat_starttime_ticks("corrupt"))
        self.assertIsNone(_parse_stat_starttime_ticks("12 (short) S 1 2 3"))
        self.assertIsNone(_parse_stat_starttime_ticks(_make_stat_line(12, "neg", starttime=-5)))

        self.assertEqual(_parse_proc_uptime("228777.81 4304042.11\n"), 228777.81)
        self.assertIsNone(_parse_proc_uptime(""))
        self.assertIsNone(_parse_proc_uptime("not-a-float 1.0\n"))
        self.assertIsNone(_parse_proc_uptime("-10.0 0.0\n"))
        self.assertIsNone(_parse_proc_uptime("nan 0.0\n"))

    def test_thread_deltas_and_churn_handle_spawned_exited_cancelled_and_tid_reuse(self) -> None:
        before = {
            "100": _thread_snap("main", cpu_ticks=100, starttime_ticks=1000),
            "101": _thread_snap("exited-worker", cpu_ticks=80, starttime_ticks=1100, rchar=4096),
            "102": _thread_snap("reused-old", cpu_ticks=500, starttime_ticks=1200, rchar=100000),
            "103": _thread_snap("temp-unlinker", cpu_ticks=10, starttime_ticks=1300, cancelled_write_bytes=4096),
        }
        after = {
            "100": dict(before["100"]),
            "102": _thread_snap("reused-new", cpu_ticks=40, starttime_ticks=5500),
            "103": {**before["103"], "cancelled_write_bytes": 14336},
            "104": _thread_snap(
                "spawned-busy",
                cpu_ticks=120,
                starttime_ticks=5600,
                wchar=10240,
                write_bytes=10240,
                cancelled_write_bytes=20480,
                syscw=10,
            ),
            "105": _thread_snap("spawned-quiet", cpu_ticks=0, starttime_ticks=5700),
        }

        deltas = _compute_thread_deltas(before, after, dt=10.0, clk_tck=100, limit=10)
        by_tid = {d["tid"]: d for d in deltas}

        self.assertNotIn("100", by_tid)
        self.assertEqual([d["tid"] for d in deltas], ["104", "102", "103", "105"])
        self.assertEqual(by_tid["104"]["cpu_pct"], 12.0)
        self.assertEqual(by_tid["104"]["write_bytes_kb_s"], 1.0)
        self.assertEqual(by_tid["104"]["cancelled_write_bytes_kb_s"], 2.0)
        self.assertTrue(by_tid["104"]["spawned_during_window"])
        self.assertEqual(by_tid["102"]["comm"], "reused-new")
        self.assertEqual(by_tid["102"]["cpu_pct"], 4.0)
        self.assertTrue(by_tid["102"]["spawned_during_window"])
        self.assertEqual(by_tid["103"]["cancelled_write_bytes_kb_s"], 1.0)
        self.assertFalse(by_tid["103"]["spawned_during_window"])
        self.assertTrue(by_tid["105"]["spawned_during_window"])

        churn, exited = _compute_thread_churn(before, after)
        self.assertEqual(churn, {"before": 4, "after": 5, "spawned": 3, "exited": 2})
        self.assertEqual(
            exited,
            [{"tid": "101", "comm": "exited-worker"}, {"tid": "102", "comm": "reused-old"}],
        )

    def test_snapshot_threads_skips_vanished_tid_without_ghost_entry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proc_root = Path(td)
            pid_dir = _write_proc_process(
                proc_root,
                900,
                threads={900: {"comm": "main", "utime": 10, "io": {"cancelled_write_bytes": 4096}}},
            )
            (pid_dir / "task" / "901").mkdir(parents=True)
            snap = _snapshot_threads(900, proc_root=proc_root)
            self.assertEqual(list(snap.keys()), ["900"])
            self.assertEqual(snap["900"]["cancelled_write_bytes"], 4096)

    def test_profile_service_reports_cancelled_writes_ephemeral_threads_and_uptime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc_root = root / "proc"
            proc_root.mkdir()
            db_path = root / "app.sqlite3"
            wal_path = root / "app.sqlite3-wal"
            db_path.write_bytes(b"db")
            wal_path.write_bytes(b"w" * 4096)

            (proc_root / "uptime").write_text("5000.00 10000.00\n", encoding="utf-8")
            pid_dir = _write_proc_process(
                proc_root,
                4200,
                comm="amplifier (main)",
                starttime=100000,  # 1000.0s -> uptime0 = 4000.0s
                rss_kb=204800,
                fd_count=6,
                io={"rchar": 1024, "wchar": 2048, "write_bytes": 4096, "cancelled_write_bytes": 2048},
                threads={
                    4200: {"comm": "main (loop)", "utime": 100, "stime": 20, "io": {"rchar": 1024, "syscr": 5}},
                    4201: {"comm": "idle-bg", "utime": 10, "starttime": 100010},
                    4202: {"comm": "wal-temp", "utime": 5, "starttime": 100020, "io": {"cancelled_write_bytes": 1024}},
                    4203: {"comm": "exiting-worker", "utime": 25, "stime": 5, "starttime": 100030},
                },
            )

            def _advance_window(_window: float) -> None:
                (proc_root / "uptime").write_text("5010.00 10020.00\n", encoding="utf-8")
                _write_proc_io(
                    pid_dir / "io",
                    rchar=11264,
                    wchar=22528,
                    read_bytes=4096,
                    write_bytes=14336,
                    cancelled_write_bytes=22528,
                )
                (pid_dir / "task" / "4200" / "stat").write_text(
                    _make_stat_line(4200, "main (loop)", utime=140, stime=30, starttime=100000),
                    encoding="utf-8",
                )
                _write_proc_io(pid_dir / "task" / "4200" / "io", rchar=11264, syscr=25)
                _write_proc_io(pid_dir / "task" / "4202" / "io", cancelled_write_bytes=11264)
                shutil.rmtree(pid_dir / "task" / "4203")
                t_new = pid_dir / "task" / "4204"
                t_new.mkdir()
                (t_new / "stat").write_text(
                    _make_stat_line(4204, "pool-worker-new", utime=60, stime=20, starttime=500500),
                    encoding="utf-8",
                )
                _write_proc_io(t_new / "io", wchar=20480, write_bytes=20480, cancelled_write_bytes=10240, syscw=15)
                wal_path.write_bytes(b"w" * 12288)

            with (
                mock.patch("agent_pack.host_profile.sys.platform", "linux"),
                mock.patch("agent_pack.host_profile._clk_tck", return_value=100),
                mock.patch("agent_pack.host_profile._find_service_pid", return_value=4200),
                mock.patch("agent_pack.host_profile.time.monotonic", side_effect=[100.0, 110.0]),
                mock.patch("agent_pack.host_profile.time.sleep", side_effect=_advance_window),
            ):
                report = profile_service(
                    service="amplifier-unified.service",
                    seconds=10.0,
                    db_paths=[db_path],
                    proc_root=proc_root,
                )

            self.assertTrue(report["supported"])
            self.assertTrue(report["running"])
            self.assertFalse(report["restarted_during_window"])
            self.assertEqual(report["process_uptime_s"], 4010.0)
            self.assertFalse(report["startup_skew"])
            self.assertEqual(report["rss_mb"], 200.0)
            self.assertEqual(report["open_fds"], {"before": 6, "after": 6})
            self.assertEqual(report["thread_count"], 4)
            self.assertEqual(report["thread_churn"], {"before": 4, "after": 4, "spawned": 1, "exited": 1})
            self.assertEqual(report["exited_threads"], [{"tid": "4203", "comm": "exiting-worker"}])
            self.assertEqual(report["process_io_delta_kb"]["cancelled_write_bytes"], 20.0)
            self.assertEqual(report["process_io_delta_kb"]["write_bytes"], 10.0)

            threads_by_tid = {t["tid"]: t for t in report["top_active_threads"]}
            self.assertNotIn("4201", threads_by_tid)
            self.assertEqual([t["tid"] for t in report["top_active_threads"]], ["4204", "4200", "4202"])
            self.assertTrue(threads_by_tid["4204"]["spawned_during_window"])
            self.assertEqual(threads_by_tid["4204"]["cpu_pct"], 8.0)
            self.assertEqual(threads_by_tid["4204"]["write_bytes_kb_s"], 2.0)
            self.assertEqual(threads_by_tid["4204"]["cancelled_write_bytes_kb_s"], 1.0)
            self.assertFalse(threads_by_tid["4202"]["spawned_during_window"])
            self.assertEqual(threads_by_tid["4202"]["cancelled_write_bytes_kb_s"], 1.0)

    def test_profile_service_flags_startup_skew_and_handles_missing_uptime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proc_root = Path(td) / "proc"
            proc_root.mkdir()
            db_path = Path(td) / "app.sqlite3"
            (proc_root / "uptime").write_text("1003.00 2000.00\n", encoding="utf-8")
            _write_proc_process(
                proc_root,
                7100,
                starttime=100000,
                threads={7100: {"comm": "main", "utime": 10, "starttime": 100000}},
            )

            def _advance_15s(_window: float) -> None:
                (proc_root / "uptime").write_text("1018.00 2030.00\n", encoding="utf-8")

            with (
                mock.patch("agent_pack.host_profile.sys.platform", "linux"),
                mock.patch("agent_pack.host_profile._clk_tck", return_value=100),
                mock.patch("agent_pack.host_profile._find_service_pid", return_value=7100),
                mock.patch("agent_pack.host_profile.time.monotonic", side_effect=[10.0, 25.0]),
                mock.patch("agent_pack.host_profile.time.sleep", side_effect=_advance_15s),
            ):
                skewed = profile_service(
                    service="amplifier-unified.service",
                    seconds=15.0,
                    db_paths=[db_path],
                    proc_root=proc_root,
                )

            self.assertEqual(skewed["process_uptime_s"], 18.0)
            self.assertTrue(skewed["startup_skew"])

            # Missing /proc/uptime degrades gracefully instead of raising.
            (proc_root / "uptime").unlink()
            with (
                mock.patch("agent_pack.host_profile.sys.platform", "linux"),
                mock.patch("agent_pack.host_profile._clk_tck", return_value=100),
                mock.patch("agent_pack.host_profile._find_service_pid", return_value=7100),
                mock.patch("agent_pack.host_profile.time.monotonic", side_effect=[10.0, 20.0]),
                mock.patch("agent_pack.host_profile.time.sleep"),
            ):
                no_uptime = profile_service(
                    service="amplifier-unified.service",
                    seconds=10.0,
                    db_paths=[db_path],
                    proc_root=proc_root,
                )

            self.assertIsNone(no_uptime["process_uptime_s"])
            self.assertFalse(no_uptime["startup_skew"])

    def test_profile_service_detects_mid_window_pid_restart_without_false_zero_deltas(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc_root = root / "proc"
            proc_root.mkdir()
            db_path = root / "app.sqlite3"
            db_path.write_bytes(b"sqlite")

            (proc_root / "uptime").write_text("5000.00 10000.00\n", encoding="utf-8")
            old_dir = _write_proc_process(
                proc_root,
                4200,
                starttime=100000,
                io={"rchar": 4096, "write_bytes": 4096},
                threads={4200: {"comm": "main", "utime": 50, "starttime": 100000}},
            )

            def _simulate_restart(_window: float) -> None:
                (proc_root / "uptime").write_text("5015.00 10030.00\n", encoding="utf-8")
                shutil.rmtree(old_dir)
                _write_proc_process(
                    proc_root,
                    5300,
                    starttime=501300,  # started 2.0s ago
                    rss_kb=102400,
                    threads={5300: {"comm": "main", "utime": 5, "starttime": 501300}},
                )

            with (
                mock.patch("agent_pack.host_profile.sys.platform", "linux"),
                mock.patch("agent_pack.host_profile._clk_tck", return_value=100),
                mock.patch("agent_pack.host_profile._find_service_pid", side_effect=[4200, 5300]),
                mock.patch("agent_pack.host_profile.time.monotonic", side_effect=[100.0, 115.0]),
                mock.patch("agent_pack.host_profile.time.sleep", side_effect=_simulate_restart),
            ):
                report = profile_service(
                    service="amplifier-unified.service",
                    seconds=15.0,
                    db_paths=[db_path],
                    proc_root=proc_root,
                )

            self.assertTrue(report["supported"])
            self.assertTrue(report["running"])
            self.assertTrue(report["restarted_during_window"])
            self.assertEqual(report["pid"], 5300)
            self.assertEqual(report["pid_before"], 4200)
            self.assertEqual(report["pid_after"], 5300)
            self.assertEqual(report["process_uptime_s"], 2.0)
            self.assertTrue(report["startup_skew"])
            self.assertEqual(report["rss_mb"], 100.0)
            for omitted in ("process_io_delta_kb", "top_active_threads", "thread_count", "open_fds"):
                self.assertNotIn(omitted, report)

    def test_profile_service_detects_same_pid_reuse_and_mid_window_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc_root = root / "proc"
            proc_root.mkdir()
            db_path = root / "app.sqlite3"

            (proc_root / "uptime").write_text("5000.00 10000.00\n", encoding="utf-8")
            pid_dir = _write_proc_process(
                proc_root,
                4200,
                starttime=100000,
                threads={4200: {"comm": "main", "utime": 50, "starttime": 100000}},
            )

            def _simulate_pid_reuse(_window: float) -> None:
                (proc_root / "uptime").write_text("5010.00 10020.00\n", encoding="utf-8")
                (pid_dir / "stat").write_text(
                    _make_stat_line(4200, "amplifier-web", utime=1, stime=1, starttime=500800),
                    encoding="utf-8",
                )

            with (
                mock.patch("agent_pack.host_profile.sys.platform", "linux"),
                mock.patch("agent_pack.host_profile._clk_tck", return_value=100),
                mock.patch("agent_pack.host_profile._find_service_pid", side_effect=[4200, 4200]),
                mock.patch("agent_pack.host_profile.time.monotonic", side_effect=[100.0, 110.0]),
                mock.patch("agent_pack.host_profile.time.sleep", side_effect=_simulate_pid_reuse),
            ):
                reused = profile_service(
                    service="amplifier-unified.service",
                    seconds=10.0,
                    db_paths=[db_path],
                    proc_root=proc_root,
                )

            self.assertTrue(reused["restarted_during_window"])
            self.assertEqual(reused["process_uptime_s"], 2.0)
            self.assertTrue(reused["startup_skew"])
            self.assertNotIn("process_io_delta_kb", reused)
            self.assertNotIn("top_active_threads", reused)

            # Mid-window stop: MainPID clears to None and /proc/<pid> disappears.
            with (
                mock.patch("agent_pack.host_profile.sys.platform", "linux"),
                mock.patch("agent_pack.host_profile._clk_tck", return_value=100),
                mock.patch("agent_pack.host_profile._find_service_pid", side_effect=[4200, None]),
                mock.patch("agent_pack.host_profile.time.monotonic", side_effect=[100.0, 110.0]),
                mock.patch("agent_pack.host_profile.time.sleep", side_effect=lambda _: shutil.rmtree(pid_dir)),
            ):
                stopped = profile_service(
                    service="amplifier-unified.service",
                    seconds=10.0,
                    db_paths=[db_path],
                    proc_root=proc_root,
                )

            self.assertFalse(stopped["running"])
            self.assertFalse(stopped["restarted_during_window"])
            self.assertTrue(stopped["stopped_during_window"])
            self.assertNotIn("process_io_delta_kb", stopped)
            self.assertNotIn("top_active_threads", stopped)

            # Race: /proc/<pid> vanishes before post-sleep stat read while systemd still reports old PID.
            pid_dir = _write_proc_process(proc_root, 4300, starttime=100000)
            with (
                mock.patch("agent_pack.host_profile.sys.platform", "linux"),
                mock.patch("agent_pack.host_profile._clk_tck", return_value=100),
                mock.patch("agent_pack.host_profile._find_service_pid", side_effect=[4300, 4300]),
                mock.patch("agent_pack.host_profile.time.monotonic", side_effect=[100.0, 110.0]),
                mock.patch("agent_pack.host_profile.time.sleep", side_effect=lambda _: shutil.rmtree(pid_dir)),
            ):
                vanished = profile_service(
                    service="amplifier-unified.service",
                    seconds=10.0,
                    db_paths=[db_path],
                    proc_root=proc_root,
                )

            self.assertFalse(vanished["running"])
            self.assertTrue(vanished["stopped_during_window"])
            self.assertNotIn("process_io_delta_kb", vanished)


if __name__ == "__main__":
    unittest.main()

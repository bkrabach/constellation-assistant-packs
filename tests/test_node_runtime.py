"""Hermetic unit tests for stdlib-only trusted Node.js runtime resolution."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from unittest.mock import patch

from agent_pack.node_runtime import (
    COMPLIANT_NODE_FLOORS,
    MIN_NODE_MAJOR,
    NODE_PROBE_EXPR,
    NODE_PROBE_TIMEOUT_SECONDS,
    WINDOWS_CREATE_NO_WINDOW,
    is_compliant_node_version,
    is_trusted_node_path,
    is_valid_configured_node_bin,
    parse_node_version,
    probe_configured_node_version,
    probe_node_candidate,
    resolve_npm_for_node,
    resolve_trusted_node,
)


def _fake_stat(mode: int, uid: int = 0, gid: int = 0) -> os.stat_result:
    return os.stat_result((mode, 1, 1, 1, uid, gid, 1024, 0, 0, 0))


class NodeRuntimeTests(unittest.TestCase):
    def test_parse_node_version_is_strict(self) -> None:
        self.assertEqual(parse_node_version("v0.0.0"), (0, 0, 0))
        self.assertEqual(parse_node_version("v22.0.0"), (22, 0, 0))
        self.assertEqual(parse_node_version("v22.14.3"), (22, 14, 3))
        self.assertEqual(parse_node_version("v24.1.0"), (24, 1, 0))
        self.assertEqual(parse_node_version("v999999999.0.0"), (999999999, 0, 0))
        for bad in (
            "",
            "22.14.0",
            "v22.0",
            "v22.0.0.1",
            "v22.0.0-nightly",
            "v22.0.0-rc.1",
            "v22.0.0+build1",
            "v22.0.0\n",
            " v22.0.0",
            "node v22.0.0",
            "v２２.０.０",
            "v٢٢.0.0",
            "v022.0.0",
            "v22.01.0",
            "v22.0.00",
            "v1000000000.0.0",
            "v" + ("9" * 5000) + ".0.0",
        ):
            self.assertIsNone(parse_node_version(bad), f"expected rejection for {bad!r}")

    def test_posix_trust_predicate_enforces_ownership_permissions_temp_cwd_and_roots(self) -> None:
        self_uid = 501
        admin_gid = 80
        other_gid = 20
        trusted_root = Path("/opt/pkg")
        good_bin = trusted_root / "bin" / "node"

        def _make_stat(overrides: dict[Path, os.stat_result]):
            def _stat(p: Path) -> os.stat_result:
                if p in overrides:
                    return overrides[p]
                if p == good_bin:
                    return _fake_stat(stat.S_IFREG | 0o755, uid=self_uid, gid=other_gid)
                return _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0)

            return _stat

        common = dict(
            platform="macos",
            home=Path("/home/dev"),
            cwd=Path("/workspace/project"),
            temp_dirs=[Path("/tmp"), Path("/var/tmp")],
            trusted_roots=[trusted_root],
            access_fn=lambda _p, _m: True,
            getuid_fn=lambda: self_uid,
            trusted_group_gids={0, admin_gid},
            resolve_fn=lambda p: p,
        )

        # 1. Valid self-owned binary under root-owned 0755 ancestors -> trusted.
        self.assertEqual(
            is_trusted_node_path(good_bin, stat_fn=_make_stat({}), **common),
            good_bin,
        )

        # 2. Group-writable ancestor owned by root with trusted admin group (0775) -> trusted.
        self.assertEqual(
            is_trusted_node_path(
                good_bin,
                stat_fn=_make_stat({trusted_root: _fake_stat(stat.S_IFDIR | 0o775, uid=0, gid=admin_gid)}),
                **common,
            ),
            good_bin,
        )

        # 3. Group-writable ancestor with untrusted group -> rejected.
        self.assertIsNone(
            is_trusted_node_path(
                good_bin,
                stat_fn=_make_stat({trusted_root: _fake_stat(stat.S_IFDIR | 0o775, uid=0, gid=other_gid)}),
                **common,
            )
        )

        # 4. World-writable ancestor -> rejected.
        self.assertIsNone(
            is_trusted_node_path(
                good_bin,
                stat_fn=_make_stat({trusted_root / "bin": _fake_stat(stat.S_IFDIR | 0o777, uid=self_uid, gid=0)}),
                **common,
            )
        )

        # 5. Binary owned by another user -> rejected.
        self.assertIsNone(
            is_trusted_node_path(
                good_bin,
                stat_fn=_make_stat({good_bin: _fake_stat(stat.S_IFREG | 0o755, uid=9999, gid=0)}),
                **common,
            )
        )

        # 6. Ancestor owned by another user -> rejected.
        self.assertIsNone(
            is_trusted_node_path(
                good_bin,
                stat_fn=_make_stat({trusted_root: _fake_stat(stat.S_IFDIR | 0o755, uid=9999, gid=0)}),
                **common,
            )
        )

        # 7. Non-executable file or directory -> rejected.
        self.assertIsNone(
            is_trusted_node_path(
                good_bin,
                stat_fn=_make_stat({good_bin: _fake_stat(stat.S_IFREG | 0o644, uid=self_uid, gid=0)}),
                **common,
            )
        )
        self.assertIsNone(
            is_trusted_node_path(
                good_bin,
                stat_fn=_make_stat({good_bin: _fake_stat(stat.S_IFDIR | 0o755, uid=self_uid, gid=0)}),
                **common,
            )
        )

        # 8. Bare/relative names, temp dirs, CWD, and outside trusted roots -> rejected.
        self.assertIsNone(is_trusted_node_path(Path("node"), stat_fn=_make_stat({}), **common))
        self.assertIsNone(is_trusted_node_path(Path("./node"), stat_fn=_make_stat({}), **common))
        self.assertIsNone(is_trusted_node_path(Path("/tmp/node"), stat_fn=_make_stat({Path("/tmp/node"): _fake_stat(stat.S_IFREG | 0o755)}), **common))
        self.assertIsNone(is_trusted_node_path(Path("/workspace/project/node"), stat_fn=_make_stat({Path("/workspace/project/node"): _fake_stat(stat.S_IFREG | 0o755)}), **common))
        self.assertIsNone(is_trusted_node_path(Path("/untrusted/bin/node"), stat_fn=_make_stat({Path("/untrusted/bin/node"): _fake_stat(stat.S_IFREG | 0o755)}), **common))

        # 9. Symlink in temp dir pointing to trusted binary -> rejected.
        self.assertIsNone(
            is_trusted_node_path(
                Path("/tmp/sneaky-node"),
                stat_fn=_make_stat({}),
                **{**common, "resolve_fn": lambda _p: good_bin},
            )
        )

        # 10. Symlink in world-writable dir pointing to trusted binary -> rejected.
        bad_link_dir = Path("/var/badlink")
        self.assertIsNone(
            is_trusted_node_path(
                bad_link_dir / "node",
                stat_fn=_make_stat({bad_link_dir: _fake_stat(stat.S_IFDIR | 0o777, uid=0, gid=0)}),
                **{**common, "resolve_fn": lambda _p: good_bin},
            )
        )

        # 11. Running from / or $HOME still allows trusted installations, while rejecting ~/node directly.
        self.assertEqual(
            is_trusted_node_path(good_bin, stat_fn=_make_stat({}), **{**common, "cwd": Path("/")}),
            good_bin,
        )
        nvm_bin = Path("/home/dev/.nvm/versions/node/v22.14.0/bin/node")
        self.assertEqual(
            is_trusted_node_path(
                nvm_bin,
                stat_fn=_make_stat({nvm_bin: _fake_stat(stat.S_IFREG | 0o755, uid=self_uid, gid=0)}),
                **{**common, "cwd": Path("/home/dev"), "trusted_roots": [Path("/home/dev/.nvm")]},
            ),
            nvm_bin,
        )
        self.assertIsNone(
            is_trusted_node_path(
                Path("/home/dev/node"),
                stat_fn=_make_stat({Path("/home/dev/node"): _fake_stat(stat.S_IFREG | 0o755, uid=self_uid, gid=0)}),
                **{**common, "cwd": Path("/home/dev"), "trusted_roots": [Path("/home/dev")]},
            )
        )

    def test_windows_trust_predicate_and_probe_creationflags(self) -> None:
        win_env = {
            "ProgramFiles": r"C:\Program Files",
            "UserProfile": r"C:\Profiles\dev",
            "TEMP": r"C:\Profiles\dev\AppData\Local\Temp",
            "SYSTEMROOT": r"C:\Windows",
            "COMSPEC": r"C:\Windows\System32\cmd.exe",
        }
        pf_node = Path(r"C:\Program Files\nodejs\node.exe")
        profile_node = Path(r"C:\Profiles\dev\AppData\Local\Programs\nodejs\node.exe")
        temp_in_profile = Path(r"C:\Profiles\dev\AppData\Local\Temp\node.exe")
        arbitrary_node = Path(r"D:\Untrusted\node.exe")
        non_exe = Path(r"C:\Program Files\nodejs\node.cmd")

        def _stat_reg(_p: Path) -> os.stat_result:
            return _fake_stat(stat.S_IFREG | 0o755)

        common = dict(
            platform="windows",
            home=Path(r"C:\Profiles\dev"),
            env=win_env,
            cwd=Path(r"C:\Work\repo"),
            temp_dirs=[Path(r"C:\Profiles\dev\AppData\Local\Temp")],
            stat_fn=_stat_reg,
            resolve_fn=lambda p: p,
        )

        self.assertEqual(is_trusted_node_path(pf_node, **common), pf_node)
        self.assertEqual(is_trusted_node_path(profile_node, **common), profile_node)
        self.assertIsNone(is_trusted_node_path(temp_in_profile, **common))
        self.assertIsNone(is_trusted_node_path(arbitrary_node, **common))
        self.assertIsNone(is_trusted_node_path(non_exe, **common))
        self.assertIsNone(is_trusted_node_path(Path("node.exe"), **common))

        calls: list[tuple[list[str], dict[str, object]]] = []

        def _fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append((argv, dict(kwargs)))
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"v": "v22.23.4", "e": str(pf_node)}), stderr=""
            )

        res = probe_node_candidate(pf_node, run_fn=_fake_run, **common)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.version, (22, 23, 4))
        self.assertEqual(res.path, pf_node)
        self.assertEqual(len(calls), 1)
        argv, kw = calls[0]
        self.assertEqual(argv, [str(pf_node), "-p", NODE_PROBE_EXPR])
        self.assertEqual(kw["timeout"], NODE_PROBE_TIMEOUT_SECONDS)
        self.assertEqual(kw["creationflags"], WINDOWS_CREATE_NO_WINDOW)
        self.assertEqual(kw["cwd"], r"C:\Program Files\nodejs")
        self.assertEqual(kw["env"]["PATH"], "")
        self.assertNotIn("NODE_OPTIONS", kw["env"])

    def test_resolve_trusted_node_selects_highest_compliant_and_revalidates_exec_path(self) -> None:
        self_uid = 501
        root = Path("/opt/homebrew")
        link_v22 = root / "bin" / "node"
        cellar_v22 = root / "Cellar" / "node@22" / "22.23.4" / "bin" / "node"
        v20 = root / "opt" / "node@20" / "bin" / "node"
        v22_old = root / "opt" / "node@22-old" / "bin" / "node"
        v24_old = root / "opt" / "node@24-old" / "bin" / "node"
        v24 = root / "opt" / "node@24" / "bin" / "node"
        v25_odd = root / "opt" / "node@25-odd" / "bin" / "node"
        prerelease = root / "opt" / "node@25" / "bin" / "node"
        trampoline = root / "opt" / "trampoline" / "bin" / "node"
        untrusted = Path("/tmp/attacker/node")

        resolve_map = {link_v22: cellar_v22}
        versions = {
            cellar_v22: ("v22.23.4", str(cellar_v22)),
            v20: ("v20.19.0", str(v20)),
            v22_old: ("v22.23.3", str(v22_old)),
            v24_old: ("v24.23.9", str(v24_old)),
            v24: ("v24.24.0", str(v24)),
            v25_odd: ("v25.2.1", str(v25_odd)),
            prerelease: ("v25.0.0-nightly", str(prerelease)),
            trampoline: ("v26.15.1", "/tmp/evil/node"),
        }
        all_files = {cellar_v22, v20, v22_old, v24_old, v24, v25_odd, prerelease, trampoline, untrusted}

        def _stat(p: Path) -> os.stat_result:
            if p in all_files:
                return _fake_stat(stat.S_IFREG | 0o755, uid=self_uid, gid=0)
            return _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0)

        probed_bins: list[str] = []

        def _fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            probed_bins.append(argv[0])
            self.assertEqual(argv[1:], ["-p", NODE_PROBE_EXPR])
            self.assertEqual(kwargs["timeout"], 5.0)
            self.assertEqual(kwargs["env"], {"HOME": "/home/dev", "PATH": "/usr/bin:/bin"})
            ver, exec_p = versions[Path(argv[0])]
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"v": ver, "e": exec_p}), stderr="")

        common = dict(
            platform="macos",
            home=Path("/home/dev"),
            cwd=Path("/workspace/app"),
            temp_dirs=[Path("/tmp")],
            trusted_roots=[root],
            stat_fn=_stat,
            access_fn=lambda _p, _m: True,
            getuid_fn=lambda: self_uid,
            trusted_group_gids={0},
            resolve_fn=lambda p: resolve_map.get(p, p),
            run_fn=_fake_run,
        )

        # Untrusted candidate must NEVER be executed; trampoline execPath in /tmp rejected;
        # v20 (< 22), below-floor v22.23.3/v24.23.9, odd v25.2.1, and prerelease rejected;
        # compliant v24.24.0 beats v22.23.4; symlink deduplicated against cellar_v22.
        best = resolve_trusted_node(
            candidates=[untrusted, v20, v22_old, v24_old, link_v22, cellar_v22, v25_odd, prerelease, trampoline, v24],
            min_major=MIN_NODE_MAJOR,
            **common,
        )
        self.assertIsNotNone(best)
        assert best is not None
        self.assertEqual(best.path, v24)
        self.assertEqual(best.version, (24, 24, 0))
        self.assertNotIn(str(untrusted), probed_bins)
        self.assertEqual(probed_bins.count(str(cellar_v22)), 1)

        # Odd v25.2.1 must never beat compliant v22.23.4, and stable symlink path is preserved.
        only_v22_and_odd = resolve_trusted_node(candidates=[link_v22, cellar_v22, v25_odd], **common)
        self.assertIsNotNone(only_v22_and_odd)
        assert only_v22_and_odd is not None
        self.assertEqual(only_v22_and_odd.path, link_v22)
        self.assertEqual(only_v22_and_odd.exec_path, cellar_v22)
        self.assertEqual(only_v22_and_odd.version, (22, 23, 4))

    def test_compliance_floors_match_lts_policy(self) -> None:
        self.assertEqual(COMPLIANT_NODE_FLOORS, {22: (22, 23, 4), 24: (24, 24, 0), 26: (26, 15, 1)})
        for good in ((22, 23, 4), (22, 24, 0), (24, 24, 0), (26, 15, 1), (28, 0, 0)):
            ok, reason = is_compliant_node_version(good)
            self.assertTrue(ok, f"expected {good} compliant, got {reason}")
        for bad in ((20, 19, 0), (22, 23, 3), (23, 11, 0), (24, 23, 9), (25, 2, 1), (26, 15, 0), (27, 0, 0)):
            ok, _reason = is_compliant_node_version(bad)
            self.assertFalse(ok, f"expected {bad} non-compliant")

    def test_linux_pam_umask_usergroups_allows_private_egid_and_rejects_shared_or_root(self) -> None:
        euid = 54321
        private_egid = 54321
        shared_gid = 100
        nvm_root = Path("/home/alice/.nvm")
        nvm_bin = nvm_root / "versions" / "node" / "v22.23.4" / "bin" / "node"

        def _stat_usergroup(p: Path) -> os.stat_result:
            if p == nvm_bin:
                return _fake_stat(stat.S_IFREG | 0o775, uid=euid, gid=private_egid)
            if str(p).startswith("/home/alice"):
                return _fake_stat(stat.S_IFDIR | 0o775, uid=euid, gid=private_egid)
            return _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0)

        common = dict(
            platform="linux",
            home=Path("/home/alice"),
            cwd=Path("/workspace"),
            temp_dirs=[Path("/tmp")],
            trusted_roots=[nvm_root],
            access_fn=lambda _p, _m: True,
            getuid_fn=lambda: euid,
            getgid_fn=lambda: private_egid,
            trusted_group_gids={0},
            resolve_fn=lambda p: p,
        )

        class _FakeGrp:
            def __init__(self, name: str, mem: list[str]) -> None:
                self.gr_name = name
                self.gr_mem = mem

        class _FakePwd:
            def __init__(self, name: str) -> None:
                self.pw_name = name

        # 1. Linux UPG (alice:alice, gr_mem=[]) with 0775 -> trusted.
        with patch("grp.getgrgid", return_value=_FakeGrp("alice", [])), \
             patch("pwd.getpwuid", return_value=_FakePwd("alice")):
            self.assertEqual(is_trusted_node_path(nvm_bin, stat_fn=_stat_usergroup, **common), nvm_bin)

        # 2. Group has another member (gr_mem=["bob"]) -> rejected.
        with patch("grp.getgrgid", return_value=_FakeGrp("alice", ["bob"])), \
             patch("pwd.getpwuid", return_value=_FakePwd("alice")):
            self.assertIsNone(is_trusted_node_path(nvm_bin, stat_fn=_stat_usergroup, **common))

        # 3. Shared primary group (gr_name="users" != "alice") -> rejected.
        with patch("grp.getgrgid", return_value=_FakeGrp("users", [])), \
             patch("pwd.getpwuid", return_value=_FakePwd("alice")):
            self.assertIsNone(is_trusted_node_path(nvm_bin, stat_fn=_stat_usergroup, **common))

        # 4. Root-owned 0775 dir with user's private egid -> rejected (only st_uid == euid allowed).
        def _stat_root_owned_dir(p: Path) -> os.stat_result:
            if p == nvm_root:
                return _fake_stat(stat.S_IFDIR | 0o775, uid=0, gid=private_egid)
            return _stat_usergroup(p)

        with patch("grp.getgrgid", return_value=_FakeGrp("alice", [])), \
             patch("pwd.getpwuid", return_value=_FakePwd("alice")):
            self.assertIsNone(is_trusted_node_path(nvm_bin, stat_fn=_stat_root_owned_dir, **common))

        # 5. euid == 0 must NOT bypass group-writable check via egid.
        self.assertIsNone(
            is_trusted_node_path(
                nvm_bin,
                stat_fn=lambda p: _fake_stat(
                    (stat.S_IFREG if p == nvm_bin else stat.S_IFDIR) | 0o775, uid=0, gid=shared_gid
                ),
                **{**common, "getuid_fn": lambda: 0, "getgid_fn": lambda: shared_gid},
            )
        )

        # 6. macOS must NOT allow 0775 owned by euid:egid (shared staff group).
        self.assertIsNone(
            is_trusted_node_path(
                nvm_bin,
                stat_fn=_stat_usergroup,
                **{**common, "platform": "macos"},
            )
        )

    def test_probe_handles_timeout_bad_json_and_nonzero_exit(self) -> None:
        self_uid = 501
        root = Path("/opt/pkg")
        node_bin = root / "bin" / "node"

        def _stat(p: Path) -> os.stat_result:
            if p == node_bin:
                return _fake_stat(stat.S_IFREG | 0o755, uid=self_uid, gid=0)
            return _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0)

        common = dict(
            platform="linux",
            home=Path("/home/dev"),
            cwd=Path("/workspace"),
            temp_dirs=[Path("/tmp")],
            trusted_roots=[root],
            stat_fn=_stat,
            access_fn=lambda _p, _m: True,
            getuid_fn=lambda: self_uid,
            trusted_group_gids={0},
            resolve_fn=lambda p: p,
        )

        self.assertIsNone(
            probe_node_candidate(
                node_bin,
                run_fn=lambda argv, **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(argv, 5)),
                **common,
            )
        )
        self.assertIsNone(
            probe_node_candidate(
                node_bin,
                run_fn=lambda argv, **_kw: subprocess.CompletedProcess(argv, 1, stdout="", stderr="err"),
                **common,
            )
        )
        self.assertIsNone(
            probe_node_candidate(
                node_bin,
                run_fn=lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, stdout="not-json", stderr=""),
                **common,
            )
        )

    def test_resolve_npm_for_node_and_configured_node_bin_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / "node22" / "bin"
            bin_dir.mkdir(parents=True)
            node_bin = bin_dir / "node"
            npm_bin = bin_dir / "npm"
            node_bin.write_text("#!/bin/sh\necho v26.15.1\n", encoding="utf-8")
            npm_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            node_bin.chmod(0o755)
            npm_bin.chmod(0o755)

            self.assertTrue(is_valid_configured_node_bin(str(node_bin), platform="macos"))
            self.assertFalse(is_valid_configured_node_bin("node", platform="macos"))
            self.assertFalse(is_valid_configured_node_bin(str(root / "missing" / "node"), platform="macos"))

            # Noncompliant or failing executable configured node_bin is rejected.
            bad_odd = bin_dir / "node-v25"
            bad_odd.write_text("#!/bin/sh\necho v25.0.0\n", encoding="utf-8")
            bad_odd.chmod(0o755)
            self.assertFalse(is_valid_configured_node_bin(str(bad_odd), platform="macos"))

            bad_floor = bin_dir / "node-v22-old"
            bad_floor.write_text("#!/bin/sh\necho v22.23.2\n", encoding="utf-8")
            bad_floor.chmod(0o755)
            self.assertFalse(is_valid_configured_node_bin(str(bad_floor), platform="macos"))

            bad_empty = bin_dir / "node-empty"
            bad_empty.write_text("#!/bin/sh\n", encoding="utf-8")
            bad_empty.chmod(0o755)
            self.assertFalse(is_valid_configured_node_bin(str(bad_empty), platform="macos"))

            # Sibling npm preferred over PATH npm.
            found = resolve_npm_for_node(node_bin, platform="macos", which_fn=lambda _: "/other/path/npm")
            self.assertEqual(found, str(npm_bin))

            # Remove sibling npm -> falls back to PATH npm.
            npm_bin.unlink()
            fallback = resolve_npm_for_node(node_bin, platform="macos", which_fn=lambda _: "/other/path/npm")
            self.assertEqual(fallback, "/other/path/npm")

    def test_probe_configured_node_version_enforces_compliance_and_hardened_probe_options(self) -> None:
        win_env = {
            "SYSTEMROOT": r"C:\Windows",
            "COMSPEC": r"C:\Windows\System32\cmd.exe",
            "NODE_OPTIONS": "--require /evil.js",
        }
        win_node = r"C:\Program Files\nodejs\node.exe"
        calls: list[tuple[list[str], dict[str, object]]] = []

        def _stat_reg(_p: Path) -> os.stat_result:
            return _fake_stat(stat.S_IFREG | 0o755)

        def _make_run(rc: int, out: object, err: object = ""):
            def _run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[object]:
                calls.append((list(argv), dict(kwargs)))
                return subprocess.CompletedProcess(argv, rc, stdout=out, stderr=err)

            return _run

        ok_res = probe_configured_node_version(
            win_node,
            platform="windows",
            home=Path(r"C:\Profiles\dev"),
            env=win_env,
            stat_fn=_stat_reg,
            run_fn=_make_run(0, "v24.24.0\n"),  # type: ignore[arg-type]
        )
        self.assertTrue(ok_res.ok)
        self.assertEqual(ok_res.version, (24, 24, 0))
        self.assertEqual(ok_res.version_str, "v24.24.0")
        self.assertEqual(len(calls), 1)
        argv, kw = calls[0]
        self.assertEqual(argv, [win_node, "--version"])
        self.assertEqual(kw["encoding"], "utf-8")
        self.assertEqual(kw["errors"], "replace")
        self.assertEqual(kw["timeout"], NODE_PROBE_TIMEOUT_SECONDS)
        self.assertEqual(kw["cwd"], r"C:\Program Files\nodejs")
        self.assertEqual(kw["stdin"], subprocess.DEVNULL)
        self.assertEqual(kw["creationflags"], WINDOWS_CREATE_NO_WINDOW)
        self.assertEqual(kw["env"]["PATH"], "")  # type: ignore[index]
        self.assertNotIn("NODE_OPTIONS", kw["env"])  # type: ignore[operator]

        odd_res = probe_configured_node_version(
            win_node,
            platform="windows",
            env=win_env,
            stat_fn=_stat_reg,
            run_fn=_make_run(0, "v25.0.0\n"),  # type: ignore[arg-type]
        )
        self.assertFalse(odd_res.ok)
        self.assertEqual(odd_res.version_str, "v25.0.0")
        self.assertIn("v25.0.0", odd_res.reason)
        self.assertIn("non-LTS", odd_res.reason)

        floor_res = probe_configured_node_version(
            win_node,
            platform="windows",
            env=win_env,
            stat_fn=_stat_reg,
            run_fn=_make_run(0, "v22.23.2\n"),  # type: ignore[arg-type]
        )
        self.assertFalse(floor_res.ok)
        self.assertIn("v22.23.2", floor_res.reason)
        self.assertIn("22.23.4", floor_res.reason)

        bad_bytes_res = probe_configured_node_version(
            win_node,
            platform="windows",
            env=win_env,
            stat_fn=_stat_reg,
            run_fn=_make_run(0, b"\xff\xfegarbage"),  # type: ignore[arg-type]
        )
        self.assertFalse(bad_bytes_res.ok)
        self.assertIn("unrecognized", bad_bytes_res.reason)

        exit_res = probe_configured_node_version(
            win_node,
            platform="windows",
            env=win_env,
            stat_fn=_stat_reg,
            run_fn=_make_run(127, "", "dyld: library not loaded"),  # type: ignore[arg-type]
        )
        self.assertFalse(exit_res.ok)
        self.assertIn("failed `--version`", exit_res.reason)
        self.assertIn("library not loaded", exit_res.reason)

        timeout_res = probe_configured_node_version(
            win_node,
            platform="windows",
            env=win_env,
            stat_fn=_stat_reg,
            run_fn=lambda argv, **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(argv, 5)),
        )
        self.assertFalse(timeout_res.ok)
        self.assertIn("failed `--version`", timeout_res.reason)

    def test_posix_normpath_and_windows_systemroot_temp_tasks_exclusions(self) -> None:
        self_uid = 501
        root = Path("/opt/pkg")

        def _stat_ok(_p: Path) -> os.stat_result:
            return _fake_stat(stat.S_IFREG | 0o755, uid=self_uid, gid=0)

        posix_common = dict(
            platform="macos",
            home=Path("/home/dev"),
            cwd=Path("/workspace/app"),
            temp_dirs=[Path("/tmp")],
            trusted_roots=[root],
            stat_fn=_stat_ok,
            access_fn=lambda _p, _m: True,
            getuid_fn=lambda: self_uid,
            trusted_group_gids={0},
            resolve_fn=lambda p: p,
        )
        # Traversal out of trusted root into /tmp and leading //tmp must be rejected.
        self.assertIsNone(is_trusted_node_path(Path("/opt/pkg/../tmp/node"), **posix_common))
        self.assertIsNone(is_trusted_node_path(Path("//tmp/node"), **posix_common))
        self.assertIsNone(is_trusted_node_path(Path("/opt/pkg/../../tmp/node"), **posix_common))

        win_env = {
            "ProgramFiles": r"C:\Program Files",
            "UserProfile": r"C:\Profiles\dev",
            "SystemRoot": r"C:\Windows",
            "COMSPEC": r"C:\Windows\System32\cmd.exe",
        }
        win_common = dict(
            platform="windows",
            home=Path(r"C:\Profiles\dev"),
            env=win_env,
            cwd=Path(r"C:\Work\repo"),
            stat_fn=_stat_ok,
            resolve_fn=lambda p: p,
        )
        # SystemRoot itself is not in default_trusted_roots, and SystemRoot\Temp + Windows\Tasks are disallowed even if rooted.
        self.assertIsNone(is_trusted_node_path(Path(r"C:\Windows\System32\node.exe"), **win_common))
        self.assertIsNone(
            is_trusted_node_path(
                Path(r"C:\Windows\Temp\node.exe"),
                trusted_roots=[Path(r"C:\Windows")],
                **win_common,
            )
        )
        self.assertIsNone(
            is_trusted_node_path(
                Path(r"C:\Windows\Tasks\node.exe"),
                trusted_roots=[Path(r"C:\Windows")],
                **win_common,
            )
        )
        self.assertIsNone(
            is_trusted_node_path(
                Path(r"C:\Program Files\..\Windows\Temp\node.exe"),
                trusted_roots=[Path(r"C:\Program Files"), Path(r"C:\Windows")],
                **win_common,
            )
        )

    def test_candidate_level_exception_containment_and_guarded_utf8_decoding(self) -> None:
        self_uid = 501
        root = Path("/opt/pkg")
        bad_pre_os = root / "bad-pre-os" / "node"
        bad_pre_val = root / "bad-pre-val" / "node"
        bad_pre_type = root / "bad-pre-type" / "node"
        bad_symlink_loop = root / "bad-loop" / "node"
        bad_probe_uni = root / "bad-probe-uni" / "node"
        bad_probe_sub = root / "bad-probe-sub" / "node"
        bad_deep_json = root / "bad-deep-json" / "node"
        bad_surrogate_exec = root / "bad-surrogate" / "node"
        bad_post_val = root / "bad-post-val" / "node"
        bad_bytes_out = root / "bad-bytes" / "node"
        good_node = root / "good" / "bin" / "node"

        all_nodes = {
            bad_pre_os,
            bad_pre_val,
            bad_pre_type,
            bad_symlink_loop,
            bad_probe_uni,
            bad_probe_sub,
            bad_deep_json,
            bad_surrogate_exec,
            bad_post_val,
            bad_bytes_out,
            good_node,
        }

        def _stat(p: Path) -> os.stat_result:
            if p == bad_pre_os:
                raise OSError("EIO on broken mount")
            if p == bad_pre_val:
                raise ValueError("bad path value")
            if p == bad_pre_type:
                raise TypeError("unexpected stat type")
            if p == root / "post-crash" / "node":
                raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
            if p in all_nodes:
                return _fake_stat(stat.S_IFREG | 0o755, uid=self_uid, gid=0)
            return _fake_stat(stat.S_IFDIR | 0o755, uid=0, gid=0)

        def _resolve(p: Path) -> Path:
            if p == bad_symlink_loop:
                raise RuntimeError(f"Symlink loop from {p}")
            return p

        seen_encoding: list[tuple[object, object]] = []

        def _fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[object]:
            seen_encoding.append((kwargs.get("encoding"), kwargs.get("errors")))
            exe = Path(argv[0])
            if exe == bad_probe_uni:
                raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
            if exe == bad_probe_sub:
                raise subprocess.SubprocessError("boom")
            if exe == bad_deep_json:
                # Deeply nested JSON triggers RecursionError in json.loads.
                return subprocess.CompletedProcess(argv, 0, stdout=("[" * 5000) + ("]" * 5000), stderr="")
            if exe == bad_surrogate_exec:
                # Valid JSON containing an unpaired UTF-16 surrogate in execPath.
                return subprocess.CompletedProcess(
                    argv, 0, stdout='{"v":"v24.24.0","e":"/opt/pkg/good/bin/node\\ud800"}', stderr=""
                )
            if exe == bad_post_val:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=json.dumps({"v": "v24.24.0", "e": "/opt/pkg/post-crash/node"}), stderr=""
                )
            if exe == bad_bytes_out:
                return subprocess.CompletedProcess(argv, 0, stdout=b"\xff\xfenot-utf8", stderr=b"")
            if exe == good_node:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=json.dumps({"v": "v22.23.4", "e": str(good_node)}), stderr=""
                )
            raise AssertionError(f"Unexpected candidate: {exe}")

        best = resolve_trusted_node(
            candidates=[
                bad_pre_os,
                bad_pre_val,
                bad_pre_type,
                bad_symlink_loop,
                Path("/opt/pkg/\ud800/node"),
                bad_probe_uni,
                bad_probe_sub,
                bad_deep_json,
                bad_surrogate_exec,
                bad_post_val,
                bad_bytes_out,
                good_node,
            ],
            platform="linux",
            home=Path("/home/dev"),
            cwd=Path("/workspace"),
            temp_dirs=[Path("/tmp")],
            trusted_roots=[root],
            stat_fn=_stat,
            access_fn=lambda _p, _m: True,
            getuid_fn=lambda: self_uid,
            trusted_group_gids={0},
            resolve_fn=_resolve,
            run_fn=_fake_run,  # type: ignore[arg-type]
        )
        self.assertIsNotNone(best)
        assert best is not None
        self.assertEqual(best.path, good_node)
        self.assertEqual(best.version, (22, 23, 4))
        self.assertTrue(seen_encoding)
        self.assertTrue(all(enc == "utf-8" and err == "replace" for enc, err in seen_encoding))

        # Real filesystem symlink loop on Path.resolve(strict=True) is safely contained (Py 3.11-3.13+).
        with tempfile.TemporaryDirectory() as td:
            loop_dir = Path(td)
            link_a = loop_dir / "node_a"
            link_b = loop_dir / "node_b"
            link_a.symlink_to(link_b)
            link_b.symlink_to(link_a)
            self.assertIsNone(
                is_trusted_node_path(
                    link_a,
                    platform="linux",
                    home=Path("/home/dev"),
                    cwd=Path("/workspace"),
                    temp_dirs=[],
                    trusted_roots=[loop_dir],
                )
            )


if __name__ == "__main__":
    unittest.main()

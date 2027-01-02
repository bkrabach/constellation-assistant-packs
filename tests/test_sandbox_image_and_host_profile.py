"""Unit tests for generic worker sandbox image builder and built-in Linux host profiler."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

from click.testing import CliRunner

from agent_pack.cli import main as cli_main
from agent_pack.host_profile import (
    _compute_sqlite_deltas,
    _compute_thread_deltas,
    _parse_proc_io,
    _parse_thread_stat,
    profile_service,
)
from agent_pack.patrol_prechecks import parse_precheck_config, run_craft_precheck
from agent_pack.patrols import PatrolConfigError, load_patrol_config
from agent_pack.sandbox_image import (
    AMPLIFIER_VERSION_LABEL,
    DEFAULT_SANDBOX_TAG,
    SandboxImageError,
    build_sandbox_command,
    build_sandbox_image,
    check_sandbox_image_update,
    detect_host_amplifier_version,
    fetch_latest_amplifier_version,
    list_sandbox_assets,
    load_sandbox_asset,
    resolve_target_amplifier_version,
    stage_sandbox_context,
    validate_amplifier_version,
    validate_image_tag,
)
from agent_pack.worker import _docker_container_identity, _docker_host_env

REPO_ROOT = Path(__file__).resolve().parent.parent
BASE_PATROLS_TOML = REPO_ROOT / "teams" / "ecosystem-council" / "patrols.base.toml"

# Generic hygiene markers that must never appear in packaged public sandbox assets.
_FORBIDDEN_ASSET_PATTERNS = (
    r"/home/(?!worker\b)[A-Za-z0-9._-]+/",
    r"/Users/[A-Za-z0-9._-]+/",
    r"C:\\Users\\[A-Za-z0-9._-]+\\",
    r"-personal\b",
)


def _write_exec_script(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o755)
    return path


def _make_fake_docker(
    root: Path,
    *,
    write_label: bool = True,
    override_label: str | None = None,
) -> tuple[Path, Path, Path]:
    root.mkdir(parents=True, exist_ok=True)
    log_file = root / "docker.log.json"
    label_file = root / "built_label.txt"
    script = _write_exec_script(
        root / "fake-docker.py",
        f"""
import json, pathlib, sys

log_path = pathlib.Path({str(log_file)!r})
label_path = pathlib.Path({str(label_file)!r})
write_label = {write_label!r}
override_label = {override_label!r}
args = sys.argv[1:]
if args[:1] == ["build"]:
    ctx = pathlib.Path(args[-1])
    ver = ""
    for i, a in enumerate(args):
        if a == "--build-arg" and i + 1 < len(args) and args[i + 1].startswith("AMPLIFIER_VERSION="):
            ver = args[i + 1].split("=", 1)[1]
    record = {{
        "args": args,
        "has_dockerfile": (ctx / "Dockerfile").is_file(),
        "has_entrypoint": (ctx / "entrypoint.sh").is_file(),
    }}
    log_path.write_text(json.dumps(record), encoding="utf-8")
    if write_label:
        label_path.write_text(override_label if override_label is not None else ver, encoding="utf-8")
    print("Step 1/4 : FROM ubuntu:24.04")
    sys.exit(0)
if args[:2] == ["image", "inspect"]:
    if not label_path.is_file():
        sys.stderr.write("Error: No such image: " + args[-1] + "\\n")
        sys.exit(1)
    print(label_path.read_text(encoding="utf-8").strip())
    sys.exit(0)
sys.stderr.write("unexpected args: " + str(args) + "\\n")
sys.exit(2)
""",
    )
    return script, log_file, label_file


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_stub_sandbox_runtime(sandbox_root: Path) -> Path:
    """Create a minimal stub Amplifier Python tree to exercise entrypoint.sh end-to-end."""
    py_bin = sandbox_root / "python" / "bin" / "python3.13"
    stub_pkg_root = sandbox_root / "stub_site"
    amp_web_dir = stub_pkg_root / "amplifier_web"
    py_bin.parent.mkdir(parents=True, exist_ok=True)
    amp_web_dir.mkdir(parents=True, exist_ok=True)

    # Minimal YAML serializer (JSON is valid YAML 1.2) so entrypoint runs even without PyYAML.
    (stub_pkg_root / "yaml.py").write_text(
        "import json\n"
        "def safe_dump(obj, sort_keys=False):\n"
        "    return json.dumps(obj, indent=2, sort_keys=sort_keys) + '\\n'\n",
        encoding="utf-8",
    )
    (amp_web_dir / "__init__.py").write_text("", encoding="utf-8")
    (amp_web_dir / "__main__.py").write_text(
        """
import http.server, json, os, pathlib, sys

args = sys.argv[1:]
if "serve" in args:
    port = int(args[args.index("--port") + 1])
    pid_file = pathlib.Path(os.environ["STUB_SERVE_PID_FILE"])
    pid_file.write_text(str(os.getpid()), encoding="utf-8")

    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/health":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_args):
            pass

    http.server.ThreadingHTTPServer(("127.0.0.1", port), _H).serve_forever()
elif "acp" in args:
    assert "--agent-created" in args, f"missing --agent-created in {args}"
    line = sys.stdin.readline()
    req = json.loads(line)
    resp = {"jsonrpc": "2.0", "id": req.get("id", 1), "result": {"protocolVersion": 1, "agentInfo": {"name": "stub"}}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
else:
    sys.exit(2)
""",
        encoding="utf-8",
    )

    # Wrapper executable acting as packaged python3.13: enforces -I on every entrypoint call
    # and runs with -P (never searching cwd) while injecting stub_site for test modules.
    wrapper = (
        f"#!{sys.executable}\n"
        "import os, sys\n"
        f"stub_site = {str(stub_pkg_root)!r}\n"
        "raw_args = sys.argv[1:]\n"
        "if '-I' not in raw_args:\n"
        "    sys.stderr.write(f'missing -I isolation flag in {raw_args!r}\\n')\n"
        "    sys.exit(99)\n"
        "args = ['-P' if a == '-I' else a for a in raw_args]\n"
        "env = dict(os.environ)\n"
        "env['PYTHONPATH'] = stub_site\n"
        f"os.execve({sys.executable!r}, [{sys.executable!r}, *args], env)\n"
    )
    py_bin.write_text(wrapper, encoding="utf-8")
    if os.name == "posix":
        os.chmod(py_bin, 0o755)
    return py_bin


class TestSandboxImageBuilder(unittest.TestCase):
    def test_packaged_assets_exist_declared_in_pyproject_and_public_safe(self) -> None:
        self.assertEqual(list_sandbox_assets(), ("Dockerfile", "entrypoint.sh"))
        dockerfile = load_sandbox_asset("Dockerfile")
        entrypoint = load_sandbox_asset("entrypoint.sh")

        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pkg_data = pyproject["tool"]["setuptools"]["package-data"]["agent_pack"]
        self.assertIn("sandbox_assets/Dockerfile", pkg_data)
        self.assertIn("sandbox_assets/entrypoint.sh", pkg_data)

        self.assertIn("ARG AMPLIFIER_VERSION=", dockerfile)
        self.assertIn(f'LABEL {AMPLIFIER_VERSION_LABEL}="${{AMPLIFIER_VERSION}}"', dockerfile)
        self.assertIn("COPY entrypoint.sh /usr/local/bin/worker-sandbox-entrypoint.sh", dockerfile)
        self.assertIn("AMPLIFIER_WORKER_MODEL", entrypoint)
        self.assertIn("acp --agent-created", entrypoint)
        self.assertIn("export PORT", entrypoint)
        # Ensure entrypoint does not hardcode provider-specific model defaults.
        self.assertNotIn('"default_model": "', entrypoint)

        for name, content in (("Dockerfile", dockerfile), ("entrypoint.sh", entrypoint)):
            for pat in _FORBIDDEN_ASSET_PATTERNS:
                self.assertIsNone(
                    re.search(pat, content, re.IGNORECASE),
                    f"forbidden private/host pattern {pat!r} found in packaged {name}",
                )

        if os.name == "posix":
            ep_path = REPO_ROOT / "src" / "agent_pack" / "sandbox_assets" / "entrypoint.sh"
            proc = subprocess.run(["bash", "-n", str(ep_path)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_stage_sandbox_context_writes_executable_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = stage_sandbox_context(Path(td) / "ctx")
            self.assertTrue((ctx / "Dockerfile").is_file())
            ep = ctx / "entrypoint.sh"
            self.assertTrue(ep.is_file())
            if os.name == "posix":
                self.assertTrue(bool(stat.S_IMODE(ep.stat().st_mode) & 0o111))

    def test_validation_rejects_unsafe_inputs(self) -> None:
        self.assertEqual(validate_amplifier_version("v0.145.47"), "0.145.47")
        self.assertEqual(validate_amplifier_version("0.145.47-rc.1"), "0.145.47-rc.1")
        for bad_ver in ("", "latest", "0.145.47;rm -rf /", "../0.145.47"):
            with self.assertRaises(SandboxImageError):
                validate_amplifier_version(bad_ver)

        self.assertEqual(validate_image_tag("my-sandbox:v1"), "my-sandbox:v1")
        for bad_tag in ("", "-bad", "img with space", "img@sha256:abc"):
            with self.assertRaises(SandboxImageError):
                validate_image_tag(bad_tag)

    def test_build_sandbox_command_and_dry_run_cli(self) -> None:
        cmd = build_sandbox_command(
            tag="custom-worker:1.0",
            amplifier_version="v0.145.47",
            context_dir="/tmp/ctx",
            docker_bin="/usr/bin/docker",
            arch="x86_64",
            no_cache=True,
        )
        self.assertEqual(
            cmd,
            [
                "/usr/bin/docker",
                "build",
                "--build-arg",
                "AMPLIFIER_VERSION=0.145.47",
                "--build-arg",
                "AMPLIFIER_ARCH=x86_64",
                "-t",
                "custom-worker:1.0",
                "--no-cache",
                "/tmp/ctx",
            ],
        )

        runner = CliRunner()
        res = runner.invoke(
            cli_main,
            [
                "worker",
                "build-sandbox",
                "--tag",
                "my-worker-sandbox:latest",
                "--amplifier-version",
                "0.145.47",
                "--docker-bin",
                "/usr/local/bin/docker",
                "--dry-run",
                "--json",
            ],
        )
        self.assertEqual(res.exit_code, 0, res.output)
        payload = json.loads(res.output)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["tag"], "my-worker-sandbox:latest")
        self.assertEqual(payload["amplifier_version"], "0.145.47")
        self.assertEqual(payload["version_source"], "explicit")
        self.assertEqual(payload["label"], "org.amplifier.version=0.145.47")
        self.assertEqual(
            payload["command"],
            [
                "/usr/local/bin/docker",
                "build",
                "--build-arg",
                "AMPLIFIER_VERSION=0.145.47",
                "--build-arg",
                "AMPLIFIER_ARCH=x86_64",
                "-t",
                "my-worker-sandbox:latest",
                "<build-context>",
            ],
        )

    def test_build_sandbox_executes_fake_docker_and_checks_update_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_docker, log_file, _ = _make_fake_docker(Path(td))

            before = check_sandbox_image_update(
                tag=DEFAULT_SANDBOX_TAG,
                amplifier_version="0.145.47",
                docker_bin=str(fake_docker),
            )
            self.assertFalse(before["image_exists"])
            self.assertTrue(before["needs_rebuild"])
            self.assertEqual(before["reason"], "image_missing")

            runner = CliRunner()
            built_res = runner.invoke(
                cli_main,
                [
                    "worker",
                    "build-sandbox",
                    "--tag",
                    DEFAULT_SANDBOX_TAG,
                    "--amplifier-version",
                    "0.145.47",
                    "--docker-bin",
                    str(fake_docker),
                    "--json",
                ],
            )
            self.assertEqual(built_res.exit_code, 0, built_res.output)
            built = json.loads(built_res.output)
            self.assertTrue(built["ok"])
            self.assertEqual(built["image_version"], "0.145.47")

            logged = json.loads(log_file.read_text(encoding="utf-8"))
            self.assertTrue(logged["has_dockerfile"])
            self.assertTrue(logged["has_entrypoint"])
            self.assertIn("AMPLIFIER_VERSION=0.145.47", logged["args"])

            same = check_sandbox_image_update(
                tag=DEFAULT_SANDBOX_TAG,
                amplifier_version="0.145.47",
                docker_bin=str(fake_docker),
            )
            self.assertFalse(same["needs_rebuild"])
            self.assertEqual(same["reason"], "up_to_date")

            cli_check = runner.invoke(
                cli_main,
                [
                    "worker",
                    "build-sandbox",
                    "--tag",
                    DEFAULT_SANDBOX_TAG,
                    "--amplifier-version",
                    "0.145.48",
                    "--docker-bin",
                    str(fake_docker),
                    "--check-update",
                    "--json",
                ],
            )
            self.assertEqual(cli_check.exit_code, 0, cli_check.output)
            stale = json.loads(cli_check.output)
            self.assertTrue(stale["needs_rebuild"])
            self.assertEqual(stale["reason"], "version_mismatch")
            self.assertEqual(stale["image_version"], "0.145.47")
            self.assertEqual(stale["target_version"], "0.145.48")

    def test_build_sandbox_rejects_missing_or_stale_post_build_image(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Case 1: docker build exits 0, but local image is missing (e.g. BuildKit without --load).
            missing_docker, _, _ = _make_fake_docker(root / "missing", write_label=False)
            with self.assertRaises(SandboxImageError) as ctx_missing:
                build_sandbox_image(
                    tag=DEFAULT_SANDBOX_TAG,
                    amplifier_version="0.145.47",
                    docker_bin=str(missing_docker),
                )
            self.assertIn("not found afterward", str(ctx_missing.exception))

            # Case 2: docker build exits 0, but tag still points to an older image label.
            stale_docker, _, _ = _make_fake_docker(root / "stale", write_label=True, override_label="0.145.40")
            with self.assertRaises(SandboxImageError) as ctx_stale:
                build_sandbox_image(
                    tag=DEFAULT_SANDBOX_TAG,
                    amplifier_version="0.145.47",
                    docker_bin=str(stale_docker),
                )
            self.assertIn("0.145.40", str(ctx_stale.exception))
            self.assertIn("0.145.47", str(ctx_stale.exception))

            runner = CliRunner()
            cli_fail = runner.invoke(
                cli_main,
                [
                    "worker",
                    "build-sandbox",
                    "--tag",
                    DEFAULT_SANDBOX_TAG,
                    "--amplifier-version",
                    "0.145.47",
                    "--docker-bin",
                    str(stale_docker),
                ],
            )
            self.assertNotEqual(cli_fail.exit_code, 0)

    @unittest.skipUnless(os.name == "posix", "entrypoint.sh requires POSIX bash")
    def test_entrypoint_executes_settings_seeding_health_check_acp_bridge_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = stage_sandbox_context(root / "ctx")
            ep = ctx / "entrypoint.sh"
            sandbox_root = root / "opt-amp"
            _make_stub_sandbox_runtime(sandbox_root)
            home_dir = root / "worker-home"
            home_dir.mkdir(mode=0o755)
            ws_dir = root / "workspace"
            ws_dir.mkdir()
            # Plant conflicting module names in the mounted checkout to verify -I import isolation.
            for conflict_mod in ("yaml.py", "urllib.py", "http.py"):
                (ws_dir / conflict_mod).write_text(
                    'raise RuntimeError("untrusted workspace module must not be imported during bootstrap")\n',
                    encoding="utf-8",
                )
            serve_log = root / "serve.log"
            pid_file = root / "serve.pid"
            port = _free_local_port()

            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home_dir),
                "AMPLIFIER_SANDBOX_ROOT": str(sandbox_root),
                "AMPLIFIER_SANDBOX_WORKSPACE": str(ws_dir),
                "AMPLIFIER_SANDBOX_SERVE_LOG": str(serve_log),
                "AMPLIFIER_SANDBOX_PORT": str(port),
                "STUB_SERVE_PID_FILE": str(pid_file),
                "GOOGLE_API_KEY": "test-google-key",
                "OPENAI_API_KEY": "test-openai-key",
                "AMPLIFIER_WORKER_MODEL": "custom-primary-model",
            }

            # 1. --exec escape hatch seeds 0600 settings.yaml and 0700 dirs without starting serve.
            exec_proc = subprocess.run(
                [str(ep), "--exec", "true"],
                cwd=str(ws_dir),
                env=base_env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(exec_proc.returncode, 0, exec_proc.stderr)
            settings_path = home_dir / ".amplifier" / "settings.yaml"
            self.assertEqual(stat.S_IMODE(settings_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((home_dir / ".amplifier-sessions").stat().st_mode), 0o700)
            seeded = json.loads(settings_path.read_text(encoding="utf-8"))
            providers = seeded["config"]["providers"]
            self.assertEqual([p["id"] for p in providers], ["gemini", "openai"])
            self.assertEqual(providers[0]["config"]["default_model"], "custom-primary-model")
            self.assertNotIn("default_model", providers[1]["config"])

            # 2. Full startup path from ws_dir: serve -> /api/health -> acp --agent-created -> cleanup trap.
            init_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1}}) + "\n"
            acp_proc = subprocess.run(
                [str(ep)],
                cwd=str(ws_dir),
                input=init_req,
                env=base_env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(acp_proc.returncode, 0, acp_proc.stderr)
            resp = json.loads(acp_proc.stdout.strip())
            self.assertEqual(resp["id"], 1)
            self.assertEqual(resp["result"]["protocolVersion"], 1)

            # Verify cleanup trap terminated the background serve process.
            serve_pid = int(pid_file.read_text(encoding="utf-8").strip())
            with self.assertRaises(ProcessLookupError):
                os.kill(serve_pid, 0)

    @unittest.skipUnless(
        os.environ.get("RUN_DOCKER_SANDBOX_TESTS") == "1" and shutil.which("docker"),
        "set RUN_DOCKER_SANDBOX_TESTS=1 with Docker available to run live container build & ACP smoke test",
    )
    def test_docker_build_and_entrypoint_acp_smoke(self) -> None:
        tag = f"agent-pack-sandbox-smoke:{os.getpid()}"
        version = os.environ.get("AMPLIFIER_SANDBOX_TEST_VERSION", "0.145.47")
        env = _docker_host_env()
        try:
            built = build_sandbox_image(tag=tag, amplifier_version=version)
            self.assertTrue(built["ok"])
            self.assertEqual(built["image_version"], version)

            user_spec, home_tmpfs = _docker_container_identity("docker", env)
            with tempfile.TemporaryDirectory() as td:
                for conflict_mod in ("yaml.py", "urllib.py", "http.py"):
                    (Path(td) / conflict_mod).write_text(
                        'raise RuntimeError("untrusted workspace module must not be imported")\n',
                        encoding="utf-8",
                    )
                init_req = json.dumps({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": 1, "clientCapabilities": {}},
                }) + "\n"
                with subprocess.Popen(
                    [
                        "docker", "run", "--rm", "-i", "--init",
                        "--user", user_spec,
                        "--memory", "2g",
                        "--pids-limit", "256",
                        "--tmpfs", "/tmp:rw,size=256m",
                        "--tmpfs", home_tmpfs,
                        "-e", "HOME=/home/worker",
                        "-e", "AMPLIFIER_HOME=/home/worker/.amplifier",
                        "-e", "AMPLIFIER_WEB_HOME=/home/worker/.amplifier-unified",
                        "-e", "AMPLIFIER_SESSION_STATE_HOME=/home/worker/.amplifier-sessions",
                        "-e", "AMPLIFIER_TERMINAL_HOME=/home/worker/.amplifier-terminal",
                        "-e", "AMPLIFIER_UNIFIED_IMPORT_HOME=/home/worker/.amplifier-import",
                        "-v", f"{td}:/workspace:rw",
                        "-w", "/workspace",
                        tag,
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                ) as proc:
                    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
                    try:
                        proc.stdin.write(init_req)
                        proc.stdin.flush()
                        resp_line = proc.stdout.readline()
                    finally:
                        proc.stdin.close()
                    stderr_out = proc.stderr.read()
                    rc = proc.wait(timeout=30)
                self.assertTrue(resp_line.strip(), f"expected JSON-RPC response; rc={rc} stderr:\n{stderr_out}")
                resp = json.loads(resp_line)
                self.assertEqual(resp.get("id"), 1)
                self.assertIn("result", resp)
                self.assertEqual(rc, 0, f"stderr:\n{stderr_out}")
        finally:
            subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, env=env, check=False)

    def test_version_resolution_host_and_github_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_amp = _write_exec_script(
                Path(td) / "amplifier-unified",
                'print("amplifier 0.145.47")\n',
            )
            self.assertEqual(detect_host_amplifier_version(str(fake_amp)), "0.145.47")
            ver, src = resolve_target_amplifier_version(None, amplifier_bin=str(fake_amp))
            self.assertEqual((ver, src), ("0.145.47", "host"))

        fake_releases = [
            {
                "tag_name": "v0.145.49",
                "draft": False,
                "prerelease": True,
                "assets": [{"name": "amplifier-unified-0.145.49-linux-x86_64.zip"}],
            },
            {
                "tag_name": "v0.145.47",
                "draft": False,
                "prerelease": False,
                "assets": [{"name": "amplifier-unified-0.145.47-linux-x86_64.zip"}],
            },
        ]

        class _Resp:
            def __enter__(self) -> "_Resp":
                return self

            def __exit__(self, *_exc: object) -> bool:
                return False

            def read(self) -> bytes:
                return json.dumps(fake_releases).encode("utf-8")

        with mock.patch("agent_pack.sandbox_image.urllib.request.urlopen", return_value=_Resp()):
            self.assertEqual(fetch_latest_amplifier_version(channel="experimental"), "0.145.49")
            self.assertEqual(fetch_latest_amplifier_version(channel="stable"), "0.145.47")
            with mock.patch("agent_pack.sandbox_image.detect_host_amplifier_version", return_value=None):
                self.assertEqual(resolve_target_amplifier_version(None), ("0.145.49", "github:experimental"))
            self.assertEqual(resolve_target_amplifier_version("experimental"), ("0.145.49", "github:experimental"))


class TestHostProfilerAndCraftIntegration(unittest.TestCase):
    def test_parse_proc_io(self) -> None:
        sample = (
            "rchar: 10240\n"
            "wchar: 4096\n"
            "syscr: 12\n"
            "syscw: 8\n"
            "read_bytes: 0\n"
            "write_bytes: 8192\n"
            "cancelled_write_bytes: 4096\n"
            "malformed line without colon\n"
            "non_numeric: abc\n"
        )
        parsed = _parse_proc_io(sample)
        self.assertEqual(
            parsed,
            {
                "rchar": 10240,
                "wchar": 4096,
                "syscr": 12,
                "syscw": 8,
                "read_bytes": 0,
                "write_bytes": 8192,
                "cancelled_write_bytes": 4096,
            },
        )

    def test_parse_thread_stat_handles_spaces_and_parens_in_comm(self) -> None:
        # Format: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt utime stime ...
        raw = "1234 (worker (io) pool) S 1 2 3 0 -1 4194304 10 0 0 0 150 45 0 0 20 0 4 0 999\n"
        st = _parse_thread_stat(raw)
        self.assertEqual(st, {"comm": "worker (io) pool", "cpu_ticks": 195})

        self.assertEqual(_parse_thread_stat("corrupt"), {"comm": "unknown", "cpu_ticks": 0})
        self.assertEqual(_parse_thread_stat("12 (short) S 1 2"), {"comm": "short", "cpu_ticks": 0})

    def test_compute_thread_deltas_and_sqlite_deltas(self) -> None:
        before = {
            "100": {"comm": "main", "cpu_ticks": 100, "rchar": 1024, "wchar": 2048, "write_bytes": 0, "cancelled_write_bytes": 0, "syscr": 1, "syscw": 2},
            "101": {"comm": "idle", "cpu_ticks": 50, "rchar": 0, "wchar": 0, "write_bytes": 0, "cancelled_write_bytes": 0, "syscr": 0, "syscw": 0},
            "102": {"comm": "writer", "cpu_ticks": 200, "rchar": 0, "wchar": 1024, "write_bytes": 4096, "cancelled_write_bytes": 1024, "syscr": 0, "syscw": 5},
        }
        after = {
            "100": {"comm": "main", "cpu_ticks": 150, "rchar": 11264, "wchar": 2048, "write_bytes": 0, "cancelled_write_bytes": 0, "syscr": 11, "syscw": 2},
            "101": {"comm": "idle", "cpu_ticks": 50, "rchar": 0, "wchar": 0, "write_bytes": 0, "cancelled_write_bytes": 0, "syscr": 0, "syscw": 0},
            "102": {"comm": "writer", "cpu_ticks": 200, "rchar": 0, "wchar": 11264, "write_bytes": 14336, "cancelled_write_bytes": 11264, "syscr": 0, "syscw": 15},
            "103": {"comm": "new-thread", "cpu_ticks": 999, "rchar": 0, "wchar": 0, "write_bytes": 0, "cancelled_write_bytes": 0, "syscr": 0, "syscw": 0},
        }
        deltas = _compute_thread_deltas(before, after, dt=10.0, clk_tck=100, limit=10)
        self.assertEqual([d["tid"] for d in deltas], ["103", "100", "102"])
        self.assertEqual(deltas[0]["cpu_pct"], 99.9)
        self.assertTrue(deltas[0]["spawned_during_window"])
        self.assertEqual(deltas[1]["cpu_pct"], 5.0)
        self.assertEqual(deltas[1]["rchar_kb_s"], 1.0)
        self.assertEqual(deltas[1]["io_syscalls_s"], 1.0)
        self.assertFalse(deltas[1]["spawned_during_window"])
        self.assertEqual(deltas[2]["write_bytes_kb_s"], 1.0)
        self.assertEqual(deltas[2]["cancelled_write_bytes_kb_s"], 1.0)

        sq = _compute_sqlite_deltas(
            {"~/app.sqlite3-wal": {"exists": True, "size": 4096, "mtime_ns": 100}},
            {"~/app.sqlite3-wal": {"exists": True, "size": 12288, "mtime_ns": 200}},
        )
        self.assertEqual(sq["~/app.sqlite3-wal"]["delta_bytes"], 8192)
        self.assertTrue(sq["~/app.sqlite3-wal"]["mutated"])
        self.assertEqual(sq["~/app.sqlite3-wal"]["size_kb"], 12.0)

    def test_non_linux_graceful_fallback_library_and_cli(self) -> None:
        with mock.patch("agent_pack.host_profile.sys.platform", "darwin"):
            report = profile_service(service="amplifier-unified.service", seconds=5.0)
            self.assertFalse(report["supported"])
            self.assertEqual(report["platform"], "darwin")
            self.assertEqual(report["service"], "amplifier-unified.service")
            self.assertIn("Linux", report["reason"])

            runner = CliRunner()
            res = runner.invoke(cli_main, ["patrol", "profile-host", "--seconds", "5"])
            self.assertEqual(res.exit_code, 0, res.output)
            parsed = json.loads(res.output)
            self.assertFalse(parsed["supported"])
            self.assertEqual(parsed["platform"], "darwin")

    def test_profile_service_validation(self) -> None:
        with self.assertRaises(ValueError):
            profile_service(service="-bad.service")
        with self.assertRaises(ValueError):
            profile_service(seconds=0)
        with self.assertRaises(ValueError):
            profile_service(seconds=float("nan"))

    def test_craft_precheck_invokes_builtin_host_profiler_when_profile_service_configured(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "app.sqlite3"
            overlay = root / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(root / "state.json"))}

[[patrols]]
id = "simplifier-craft"
repos = []

[patrols.precheck_config]
include_github_prs = false
profile_service = "custom-host.service"
profile_seconds = 5.0
profile_db_paths = [{json.dumps(str(db_path))}]
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "simplifier-craft")
            fake_snapshot = {
                "supported": True,
                "running": True,
                "service": "custom-host.service",
                "rss_mb": 212.5,
                "top_active_threads": [],
                "sqlite_files": {},
            }
            with mock.patch("agent_pack.patrol_prechecks.profile_service", return_value=fake_snapshot) as mocked:
                res = run_craft_precheck(cfg, patrol)
            mocked.assert_called_once_with(
                service="custom-host.service",
                seconds=5.0,
                db_paths=(db_path.resolve(),),
            )
            self.assertEqual(res["precheck"], "craft")
            self.assertEqual(res["live_host_profile"], fake_snapshot)

    def test_craft_precheck_config_validation_and_disable_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            anchor = Path(td)
            with self.assertRaises(PatrolConfigError):
                parse_precheck_config({"profile_service": "-bad"}, anchor, "p", error_cls=PatrolConfigError)
            with self.assertRaises(PatrolConfigError):
                parse_precheck_config({"profile_seconds": 999}, anchor, "p", error_cls=PatrolConfigError)
            with self.assertRaises(PatrolConfigError):
                parse_precheck_config({"builtin_host_profile": "yes"}, anchor, "p", error_cls=PatrolConfigError)

            overlay = anchor / "overlay.toml"
            overlay.write_text(
                f"""
project = "demo_council"
state_path = {json.dumps(str(anchor / "state.json"))}

[[patrols]]
id = "simplifier-craft"
repos = []

[patrols.precheck_config]
include_github_prs = false
builtin_host_profile = false
profile_service = "custom-host.service"
""",
                encoding="utf-8",
            )
            cfg = load_patrol_config(BASE_PATROLS_TOML, overlay)
            patrol = next(p for p in cfg.patrols if p.id == "simplifier-craft")
            with mock.patch("agent_pack.patrol_prechecks.profile_service") as mocked:
                res = run_craft_precheck(cfg, patrol)
            mocked.assert_not_called()
            self.assertIsNone(res["live_host_profile"])


if __name__ == "__main__":
    unittest.main()

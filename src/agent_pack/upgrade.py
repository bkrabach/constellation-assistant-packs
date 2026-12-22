"""Version checks and safe binary-only upgrades for Constellation runtime components.

Covers Vigil, `agent-runtime`, `workiq-mcp-bridge`, and Slack Connector without
touching user personalization (`local.toml`, `local-instructions.md`, `vigil.toml`,
`state.sqlite3`, `secrets/`, `adapter.json`, or Slack tokens).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import platform as py_platform
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
import zipfile
from typing import Any, Callable

from .pack import LocalConfig, config_dir_for, load_local_config
from .platform import default_workiq_bridge_bin, detect_platform

VIGIL_REPO = "bkrabach/amplifier-constellation-vigil"
WORKIQ_BRIDGE_REPO = "bkrabach/workiq-mcp-bridge"
SLACK_REPO = "microsoft/amplifier-acp-slack"
ALL_COMPONENTS = ("vigil", "agent-runtime", "workiq-mcp-bridge", "slack-connector")


@dataclass
class ComponentVersion:
    name: str
    installed: str | None
    latest: str | None
    status: str  # "up_to_date" | "outdated" | "missing" | "unknown"
    installed_path: str = ""
    detail: str = ""
    installed_sha: str | None = None
    latest_sha: str | None = None


@dataclass
class UpgradeStepResult:
    component: str
    action: str  # "upgraded" | "up_to_date" | "planned" | "skipped" | "failed"
    before: str | None
    after: str | None
    detail: str


@dataclass
class UpgradeReport:
    slug: str
    dry_run: bool
    steps: list[UpgradeStepResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(s.action != "failed" for s in self.steps)


def parse_semver(raw: str | None) -> tuple[int, ...] | None:
    if not raw:
        return None
    m = re.search(r"v?(\d+(?:\.\d+)+)", raw)
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def is_outdated(
    installed: str | None,
    latest: str | None,
    installed_sha: str | None = None,
    latest_sha: str | None = None,
) -> bool | None:
    if not installed or not latest:
        return None
    v_inst, v_lat = parse_semver(installed), parse_semver(latest)
    if v_inst is not None and v_lat is not None:
        if v_inst != v_lat:
            return v_inst < v_lat
    if installed_sha and latest_sha:
        return not (latest_sha.startswith(installed_sha) or installed_sha.startswith(latest_sha))
    return False if (v_inst is not None and v_lat is not None) else (installed.strip() != latest.strip())


_GITHUB_TOKEN_HOSTS = {"api.github.com", "raw.githubusercontent.com", "github.com"}


def _is_github_token_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme.lower() == "https" and (parsed.hostname or "").lower() in _GITHUB_TOKEN_HOSTS


def _github_headers(url: str) -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "constellation-agent-pack"}
    if _is_github_token_url(url):
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return headers


class _ScopedAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Drop Authorization headers whenever a redirect leaves HTTPS GitHub token hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and not _is_github_token_url(new_req.full_url):
            new_req.remove_header("Authorization")
            new_req.unredirected_hdrs.pop("Authorization", None)
        return new_req


_SCOPED_OPENER = urllib.request.build_opener(_ScopedAuthRedirectHandler())


def _http_get_text(url: str, timeout_s: float) -> str:
    req = urllib.request.Request(url, headers=_github_headers(url), method="GET")
    with _SCOPED_OPENER.open(req, timeout=timeout_s) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _http_get_bytes(url: str, timeout_s: float) -> bytes:
    req = urllib.request.Request(url, headers=_github_headers(url), method="GET")
    with _SCOPED_OPENER.open(req, timeout=timeout_s) as resp:
        return resp.read()


def _venv_python(venv_dir: Path) -> Path:
    return venv_dir / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def _bridge_venv_python(exe: Path | None) -> Path:
    """Resolve the Python interpreter for a workiq-mcp-bridge entrypoint (handling uv tool symlinks)."""
    if not exe:
        return Path("")
    try:
        resolved = exe.resolve()
        candidate = _venv_python(resolved.parent.parent)
        if candidate.is_file():
            return candidate
    except OSError:
        pass
    return _venv_python(exe.parent.parent)


def _dist_version_and_sha(python_bin: Path, dist_name: str, timeout_s: float) -> tuple[str | None, str | None]:
    if not python_bin.is_file():
        return None, None
    code = (
        f"import importlib.metadata as m, json\nd = m.distribution({dist_name!r})\n"
        "du = d.read_text('direct_url.json')\n"
        "sha = ((json.loads(du).get('vcs_info') or {}).get('commit_id') or '')[:7] if du else None\n"
        "print(json.dumps({'version': d.version, 'sha': sha or None}))\n"
    )
    try:
        proc = subprocess.run([str(python_bin), "-c", code], capture_output=True, text=True, timeout=timeout_s)
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            return data.get("version"), data.get("sha")
    except Exception:
        pass
    return None, None


def _vigil_pinned_runtime_version(vigil_venv_py: Path, timeout_s: float) -> str | None:
    if not vigil_venv_py.is_file():
        return None
    try:
        proc = subprocess.run(
            [str(vigil_venv_py), "-c", "import vigil.engine as e; print(getattr(e, 'DEFAULT_VERSION', ''))"],
            capture_output=True, text=True, timeout=timeout_s,
        )
        return proc.stdout.strip() or None if proc.returncode == 0 else None
    except Exception:
        return None


def _binary_version(exe: Path, timeout_s: float) -> str | None:
    if not exe.is_file():
        return None
    try:
        proc = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=timeout_s)
        out = (proc.stdout or proc.stderr).strip()
        m = re.search(r"(\d+(?:\.\d+)+)", out)
        return m.group(1) if m else (out or None)
    except Exception:
        return None


def _discover_workiq_bridge_exe(local: LocalConfig, platform: str) -> Path | None:
    for candidate in (shutil.which("workiq-mcp-bridge"), default_workiq_bridge_bin(platform)):
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    if platform == "macos":
        launch_dir = Path.home() / "Library" / "LaunchAgents"
        for label in (f"io.constellation.{local.slug}-workiq-mcp-bridge.plist", "io.constellation.workiq-mcp-bridge.plist"):
            pl = launch_dir / label
            if pl.is_file():
                try:
                    argv = plistlib.loads(pl.read_bytes()).get("ProgramArguments") or []
                    if argv and Path(argv[0]).is_file():
                        return Path(argv[0])
                except Exception:
                    pass
    return None


def _fetch_repo_version_and_sha(repo: str, timeout_s: float, fetcher: Callable[[str, float], str]) -> tuple[str | None, str | None]:
    ver, sha = None, None
    try:
        m = re.search(r'^\s*version\s*=\s*"([^"]+)"', fetcher(f"https://raw.githubusercontent.com/{repo}/main/pyproject.toml", timeout_s), re.MULTILINE)
        ver = m.group(1) if m else None
    except Exception:
        pass
    try:
        raw_sha = json.loads(fetcher(f"https://api.github.com/repos/{repo}/commits/main", timeout_s)).get("sha")
        sha = raw_sha[:7] if isinstance(raw_sha, str) and len(raw_sha) >= 7 else None
    except Exception:
        pass
    return ver, sha


def _fetch_vigil_upstream_runtime_version(timeout_s: float, fetcher: Callable[[str, float], str]) -> str | None:
    try:
        m = re.search(r'DEFAULT_VERSION\s*=\s*"([^"]+)"', fetcher(f"https://raw.githubusercontent.com/{VIGIL_REPO}/main/src/vigil/engine.py", timeout_s))
        return m.group(1) if m else None
    except Exception:
        return None


def _fetch_latest_release(repo: str, timeout_s: float, fetcher: Callable[[str, float], str]) -> dict[str, Any] | None:
    try:
        return json.loads(fetcher(f"https://api.github.com/repos/{repo}/releases/latest", timeout_s))
    except Exception:
        return None


def _status_from_compare(installed: str | None, latest: str | None, inst_sha: str | None, lat_sha: str | None) -> str:
    if not installed:
        return "missing"
    cmp = is_outdated(installed, latest, inst_sha, lat_sha)
    return "unknown" if cmp is None else ("outdated" if cmp else "up_to_date")


def _fmt_ver_detail(inst: str | None, lat: str | None, inst_sha: str | None, lat_sha: str | None, status: str) -> str:
    if not inst:
        return f"not installed (latest: {lat or 'unknown'})"
    inst_s = f"{inst} ({inst_sha})" if inst_sha else inst
    lat_s = f"{lat} ({lat_sha})" if lat_sha else (lat or "unknown")
    if status == "up_to_date":
        return f"{inst_s} (up to date)"
    if status == "outdated":
        return f"{inst_s} -> {lat_s} available"
    return f"{inst_s} (latest: {lat_s})"


def check_component_versions(
    local: LocalConfig,
    *,
    check_remote: bool = True,
    timeout_s: float = 8.0,
    fetcher: Callable[[str, float], str] | None = None,
) -> list[ComponentVersion]:
    fetch = fetcher or _http_get_text
    plat = detect_platform()
    results: list[ComponentVersion] = []

    vigil_py = _venv_python(local.vigil_home / "venv")
    v_inst, v_sha = _dist_version_and_sha(vigil_py, "amplifier-constellation-vigil", timeout_s)
    v_lat, v_lat_sha = _fetch_repo_version_and_sha(VIGIL_REPO, timeout_s, fetch) if check_remote else (None, None)
    v_status = _status_from_compare(v_inst, v_lat, v_sha, v_lat_sha)
    results.append(ComponentVersion("vigil", v_inst, v_lat, v_status, str(local.vigil_home / "venv"), _fmt_ver_detail(v_inst, v_lat, v_sha, v_lat_sha, v_status), v_sha, v_lat_sha))

    rt_bin = local.vigil_home / "engine" / "bin" / ("agent-runtime.exe" if plat == "windows" else "agent-runtime")
    rt_inst = _binary_version(rt_bin, timeout_s)
    rt_lat = (_fetch_vigil_upstream_runtime_version(timeout_s, fetch) if check_remote else None) or _vigil_pinned_runtime_version(vigil_py, timeout_s)
    rt_status = _status_from_compare(rt_inst, rt_lat, None, None)
    results.append(ComponentVersion("agent-runtime", rt_inst, rt_lat, rt_status, str(rt_bin), _fmt_ver_detail(rt_inst, rt_lat, None, None, rt_status)))

    if local.integration_enabled("workiq"):
        wb_exe = _discover_workiq_bridge_exe(local, plat)
        wb_py = _bridge_venv_python(wb_exe)
        wb_inst, wb_sha = _dist_version_and_sha(wb_py, "workiq-mcp-bridge", timeout_s) if wb_exe else (None, None)
        wb_lat, wb_lat_sha = _fetch_repo_version_and_sha(WORKIQ_BRIDGE_REPO, timeout_s, fetch) if check_remote else (None, None)
        wb_status = _status_from_compare(wb_inst, wb_lat, wb_sha, wb_lat_sha)
        results.append(ComponentVersion("workiq-mcp-bridge", wb_inst, wb_lat, wb_status, str(wb_exe) if wb_exe else "", _fmt_ver_detail(wb_inst, wb_lat, wb_sha, wb_lat_sha, wb_status), wb_sha, wb_lat_sha))

    if local.slack_home and local.slack_home.is_dir():
        sc_bin = local.slack_home / "bin" / ("acp-slack-adapter.exe" if plat == "windows" else "acp-slack-adapter")
        sc_inst = _binary_version(sc_bin, timeout_s)
        rel = _fetch_latest_release(SLACK_REPO, timeout_s, fetch) if check_remote else None
        sc_lat = str(rel.get("tag_name") or "").lstrip("v") or None if rel else None
        sc_status = _status_from_compare(sc_inst, sc_lat, None, None)
        results.append(ComponentVersion("slack-connector", sc_inst, sc_lat, sc_status, str(sc_bin), _fmt_ver_detail(sc_inst, sc_lat, None, None, sc_status)))

    return results


def _pip_install_git(python_bin: Path, repo_url: str, pkg_name: str, timeout_s: float) -> None:
    uv_bin = shutil.which("uv")
    if uv_bin:
        proc = subprocess.run([uv_bin, "pip", "install", "--python", str(python_bin), "--reinstall-package", pkg_name, f"git+{repo_url}"], capture_output=True, text=True, timeout=timeout_s)
        if proc.returncode == 0:
            return
    proc = subprocess.run([str(python_bin), "-m", "pip", "install", "--upgrade", "--force-reinstall", "--no-deps", f"git+{repo_url}"], capture_output=True, text=True, timeout=timeout_s)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip()[-300:] or f"install failed for {pkg_name}")


def _restart_service(platform: str, macos_labels: tuple[str, ...], linux_unit: str) -> None:
    if platform == "macos":
        uid = os.getuid()
        launch_dir = Path.home() / "Library" / "LaunchAgents"
        for label in macos_labels:
            if (launch_dir / f"{label}.plist").is_file():
                subprocess.run(["launchctl", "kickstart", "-k", f"gui/{uid}/{label}"], check=False, capture_output=True)
                return
    elif platform == "linux":
        subprocess.run(["systemctl", "--user", "restart", linux_unit], check=False, capture_output=True)


def _extract_member_bytes(archive_bytes: bytes, *, is_zip: bool, binary_name: str) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / ("release.zip" if is_zip else "release.tar.gz")
        tmp.write_bytes(archive_bytes)
        if is_zip:
            with zipfile.ZipFile(tmp) as zf:
                for member in zf.namelist():
                    if Path(member).name == binary_name:
                        return zf.read(member)
        else:
            with tarfile.open(tmp, "r:gz") as tf:
                for member in tf.getmembers():
                    if member.isfile() and Path(member.name).name == binary_name:
                        f = tf.extractfile(member)
                        if f is not None:
                            return f.read()
    raise ValueError(f"Archive did not contain {binary_name}")


def _validate_and_extract_slack_binary(
    archive_bytes: bytes,
    expected_sha256: str,
    *,
    is_zip: bool,
    binary_name: str,
) -> bytes:
    """Verify the archive SHA-256 and extract the Slack Connector binary bytes in memory."""
    actual_sha = hashlib.sha256(archive_bytes).hexdigest().lower()
    clean_expected = expected_sha256.strip().split()[0].lower()
    if actual_sha != clean_expected:
        raise ValueError(f"SHA-256 mismatch for Slack Connector archive: expected {clean_expected}, got {actual_sha}")
    return _extract_member_bytes(archive_bytes, is_zip=is_zip, binary_name=binary_name)


def _replace_slack_binary(slack_home: Path, raw_bin: bytes, *, binary_name: str) -> Path:
    """Atomically replace `<slack_home>/bin/<binary_name>`, backing up the previous binary as `.prev`."""
    bin_dir = slack_home / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    dst, prev, staged = bin_dir / binary_name, bin_dir / f"{binary_name}.prev", bin_dir / f".{binary_name}.new"
    try:
        staged.write_bytes(raw_bin)
        if os.name == "posix":
            os.chmod(staged, 0o755)
        if dst.is_file() and dst.read_bytes() != raw_bin:
            shutil.copy2(dst, prev)
        last_perm_err: PermissionError | None = None
        for attempt in range(5):
            try:
                os.replace(staged, dst)
                last_perm_err = None
                break
            except PermissionError as exc:
                last_perm_err = exc
                if attempt < 4:
                    time.sleep(0.2)
        if last_perm_err is not None:
            raise last_perm_err
        return dst
    finally:
        if staged.exists():
            try:
                staged.unlink()
            except OSError:
                pass


def upgrade_slack_binary_from_archive(
    slack_home: Path,
    archive_bytes: bytes,
    expected_sha256: str,
    *,
    is_zip: bool,
    binary_name: str,
) -> Path:
    """Verify SHA-256 and replace ONLY `<slack_home>/bin/<binary_name>` (backing up `.prev`)."""
    raw_bin = _validate_and_extract_slack_binary(
        archive_bytes,
        expected_sha256,
        is_zip=is_zip,
        binary_name=binary_name,
    )
    return _replace_slack_binary(slack_home, raw_bin, binary_name=binary_name)


_KNOWN_NATIVE_MANAGERS = frozenset({"launch_agent", "systemd_user", "scheduled_task"})
_SAFE_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,254}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_NATIVE_LIFECYCLE_MIN_TIMEOUT_S = 65.0
_DRIFT_STOP_MARKERS = ("managed executable changed", "recorded executable version")


def _is_canonical_uuid(value: str) -> bool:
    if not value or "\x00" in value:
        return False
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        return False
    return str(parsed) == value


def read_slack_native_pinned_sha(slack_home: Path) -> tuple[str | None, str | None, str | None]:
    """Return `(req_id, pinned_sha, error_detail)` from `<slack_home>/native-manager`."""
    nm_dir = slack_home / "native-manager"
    active_path = nm_dir / "active.json"
    try:
        active_doc = json.loads(active_path.read_text(encoding="utf-8"))
        raw_req_id = active_doc.get("request_id") if isinstance(active_doc, dict) else None
    except FileNotFoundError:
        return None, None, "native-manager/active.json is missing"
    except (OSError, ValueError, RecursionError) as exc:
        return None, None, f"Could not read native-manager/active.json: {exc}"
    if not isinstance(raw_req_id, str) or not _is_canonical_uuid(raw_req_id):
        return None, None, "native-manager/active.json has missing or invalid request_id"
    req_id = raw_req_id

    try:
        requests_dir = (nm_dir / "requests").resolve()
        req_path = (requests_dir / f"{req_id}.json").resolve()
        if req_path.parent != requests_dir or not req_path.is_file():
            return req_id, None, f"native-manager active request {req_id[:8]} file is missing"
        req_doc = json.loads(req_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        return req_id, None, f"Could not read native-manager request {req_id[:8]}: {exc}"
    binding = req_doc.get("binding") if isinstance(req_doc, dict) else None
    raw_sha = binding.get("binary_sha256") if isinstance(binding, dict) else None
    if not isinstance(raw_sha, str) or not _SHA256_HEX_RE.fullmatch(raw_sha):
        return req_id, None, f"native-manager request {req_id[:8]} has missing or invalid binding.binary_sha256"
    return req_id, raw_sha, None


def _slack_native_enrollment(slack_home: Path) -> dict[str, Any] | None:
    """Read and validate `<slack_home>/native-manager/enrollment.json`.

    Returns `None` only when `enrollment.json` is genuinely absent (`FileNotFoundError`).
    Raises `RuntimeError` if `enrollment.json` is inaccessible (`PermissionError`),
    malformed, or missing a valid `service.manager` / `service.name` (fail closed).
    """
    enrollment_path = slack_home / "native-manager" / "enrollment.json"
    try:
        raw = enrollment_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"Malformed or inaccessible Slack Connector native-manager/enrollment.json: {exc}") from exc
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise RuntimeError(f"Malformed Slack Connector native-manager/enrollment.json: {exc}") from exc
    if not isinstance(doc, dict):
        raise RuntimeError("Malformed Slack Connector native-manager/enrollment.json: expected JSON object")
    svc = doc.get("service")
    if not isinstance(svc, dict):
        raise RuntimeError("Malformed Slack Connector native-manager/enrollment.json: missing service object")
    manager = str(svc.get("manager") or "").strip().lower()
    name = str(svc.get("name") or "").strip()
    if manager not in _KNOWN_NATIVE_MANAGERS:
        raise RuntimeError(f"Unsupported Slack Connector native-manager service manager: {manager!r}")
    if not name or not _SAFE_SERVICE_NAME_RE.match(name):
        raise RuntimeError(f"Invalid Slack Connector native-manager service name: {name!r}")
    return doc


def _parse_native_json(stdout: str, label: str) -> dict[str, Any]:
    text = stdout.strip()
    if not text:
        raise RuntimeError(f"acp-slack-adapter {label} returned empty output")
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise RuntimeError(f"acp-slack-adapter {label} returned invalid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise RuntimeError(f"acp-slack-adapter {label} returned non-object JSON")
    return doc


def _query_slack_native_status(slack_home: Path, bin_path: Path, timeout_s: float = 15.0) -> str | None:
    if not bin_path.is_file():
        return None
    try:
        proc = subprocess.run(
            [str(bin_path), "--home", str(slack_home), "native-status"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    try:
        doc = _parse_native_json(proc.stdout, "native-status")
    except RuntimeError:
        return None
    state = str(doc.get("state") or "").strip()
    return state or None


def _is_file_lock_available(lock_path: Path) -> bool:
    """Non-blocking probe matching upstream `InstallationLock::try_acquire`.

    Returns True only on genuine absence (`FileNotFoundError`) or confirmed exclusive
    lock acquisition; returns False on `PermissionError` or any other `OSError` (fail closed).
    """
    try:
        fh = lock_path.open("r+b")
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        if os.name == "posix":
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return False
            try:
                return True
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        else:
            import msvcrt

            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                return False
            try:
                return True
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    finally:
        fh.close()


def _is_service_lock_available(slack_home: Path) -> bool:
    return _is_file_lock_available(slack_home / "service.lock")


def _is_slack_binary_drifted(slack_home: Path, bin_path: Path) -> bool:
    """Return True only when a valid 64-hex pinned SHA-256 differs from the on-disk binary."""
    if not bin_path.is_file():
        return False
    _req_id, pinned_sha, err = read_slack_native_pinned_sha(slack_home)
    if err or not pinned_sha or not _SHA256_HEX_RE.fullmatch(pinned_sha):
        return False
    try:
        actual_sha = hashlib.sha256(bin_path.read_bytes()).hexdigest().lower()
    except OSError:
        return False
    return actual_sha != pinned_sha


def _can_force_stop_drifted_service(slack_home: Path, bin_path: Path, stop_output: str) -> bool:
    """Allow OS-level force-stop ONLY for confirmed binary drift with no active lifecycle/update worker."""
    lower = stop_output.lower()
    if not any(marker in lower for marker in _DRIFT_STOP_MARKERS):
        return False
    if not _is_slack_binary_drifted(slack_home, bin_path):
        return False
    if not _is_file_lock_available(slack_home / "native-updates" / "worker.lock"):
        return False
    if not _is_file_lock_available(slack_home / "native-manager" / "owner.lock"):
        return False
    return True


def _wait_slack_service_inactive(
    slack_home: Path,
    bin_path: Path,
    deadline_s: float = 15.0,
    poll_interval_s: float = 0.25,
) -> bool:
    """Wait until `native-status` confirms `state == 'inactive'` AND `service.lock` is free."""
    end = time.monotonic() + max(deadline_s, 0.0)
    while True:
        status = _query_slack_native_status(slack_home, bin_path, timeout_s=10.0)
        if status == "inactive" and _is_service_lock_available(slack_home):
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(poll_interval_s)


def _force_stop_enrolled_slack_service(
    slack_home: Path,
    bin_path: Path,
    enrollment: dict[str, Any],
    timeout_s: float,
) -> None:
    """Stop the exact enrolled OS service for confirmed hash-drift recovery and verify inactivity."""
    svc = enrollment["service"]
    manager = str(svc["manager"]).strip().lower()
    name = str(svc["name"]).strip()
    if manager == "launch_agent":
        getuid = getattr(os, "getuid", None)
        if not callable(getuid):
            raise RuntimeError("Cannot run launchctl bootout on a platform without os.getuid()")
        cmd = ["launchctl", "bootout", f"gui/{getuid()}/{name}"]
    elif manager == "systemd_user":
        cmd = ["systemctl", "--user", "stop", "--no-block", "--", name]
    elif manager == "scheduled_task":
        cmd = ["schtasks", "/End", "/TN", name]
    else:
        raise RuntimeError(f"Unsupported native-manager service manager: {manager!r}")

    proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=min(timeout_s, 20.0))
    if not _wait_slack_service_inactive(slack_home, bin_path, deadline_s=min(timeout_s, 15.0)):
        os_err = (proc.stderr or proc.stdout).strip()[-200:]
        detail = f" ({cmd[0]} exit {proc.returncode}: {os_err})" if proc.returncode != 0 and os_err else ""
        raise RuntimeError(
            f"Drifted Slack Connector service {name!r} did not reach confirmed inactive state with free service.lock{detail}; aborting before binary replacement"
        )


def _run_strict_native_stop(slack_home: Path, bin_path: Path, timeout_s: float) -> tuple[bool, str, str]:
    """Run `native-stop`; return `(confirmed_inactive, req_id, raw_output)`."""
    req_id = str(uuid.uuid4())
    stop_timeout = max(timeout_s, _NATIVE_LIFECYCLE_MIN_TIMEOUT_S)
    proc = subprocess.run(
        [str(bin_path), "--home", str(slack_home), "native-stop", "--request-id", req_id],
        capture_output=True,
        text=True,
        timeout=stop_timeout,
    )
    combined = f"{proc.stderr}\n{proc.stdout}".strip()
    if proc.returncode == 0:
        doc = _parse_native_json(proc.stdout, f"native-stop (request_id={req_id})")
        state = str(doc.get("state") or "").strip()
        if state == "inactive":
            return True, req_id, combined
        raise RuntimeError(
            f"acp-slack-adapter native-stop (request_id={req_id}) returned state={state!r} instead of 'inactive'; aborting before binary replacement"
        )
    return False, req_id, combined


def _stop_slack_native_service(
    slack_home: Path,
    bin_path: Path,
    enrollment: dict[str, Any],
    timeout_s: float,
) -> None:
    """Stop a `native-manager`-enrolled Slack Connector BEFORE replacing its binary."""
    if not bin_path.is_file():
        raise RuntimeError(f"Expected Slack Connector binary missing at {bin_path}; cannot safely stop enrolled service")
    stopped, req_id, combined = _run_strict_native_stop(slack_home, bin_path, timeout_s)
    if stopped:
        return
    if _can_force_stop_drifted_service(slack_home, bin_path, combined):
        _force_stop_enrolled_slack_service(slack_home, bin_path, enrollment, min(timeout_s, 30.0))
        return
    detail = combined[-300:] or "non-zero exit"
    raise RuntimeError(
        f"acp-slack-adapter native-stop (request_id={req_id}) failed ({detail}); aborting before binary replacement"
    )


def _start_slack_native_service(slack_home: Path, bin_path: Path, timeout_s: float) -> str:
    """Start a `native-manager`-enrolled Slack Connector via `native-start` and require `state == 'ready'`."""
    req_id = str(uuid.uuid4())
    start_timeout = max(timeout_s, _NATIVE_LIFECYCLE_MIN_TIMEOUT_S)
    proc = subprocess.run(
        [str(bin_path), "--home", str(slack_home), "native-start", "--request-id", req_id],
        capture_output=True,
        text=True,
        timeout=start_timeout,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[-300:] or f"exit {proc.returncode}"
        raise RuntimeError(
            f"acp-slack-adapter native-start (request_id={req_id}) failed ({detail}); previous binary preserved as .prev"
        )
    doc = _parse_native_json(proc.stdout, f"native-start (request_id={req_id})")
    state = str(doc.get("state") or "").strip()
    if state != "ready":
        raise RuntimeError(
            f"acp-slack-adapter native-start (request_id={req_id}) reported state={state!r} instead of 'ready'; previous binary preserved as .prev"
        )
    return req_id


def _restore_slack_binary_bytes(dst: Path, prior_bytes: bytes) -> None:
    staged = dst.with_name(f".{dst.name}.rollback")
    try:
        staged.write_bytes(prior_bytes)
        if os.name == "posix":
            os.chmod(staged, 0o755)
        os.replace(staged, dst)
    finally:
        if staged.exists():
            try:
                staged.unlink()
            except OSError:
                pass


def _rollback_slack_after_failed_start(
    slack_home: Path,
    dst: Path,
    prior_bytes: bytes | None,
    timeout_s: float,
) -> str:
    """Safely roll back to `prior_bytes` after a failed `native-start`.

    - If the failed start admitted a new active request (pinned hash != `sha256(prior_bytes)`),
      run a strict `native-stop` with the NEW binary to stop any crash-looping/hung service
      and fence the unfinished start BEFORE restoring `prior_bytes`.
    - If the failed start never admitted a new request (e.g. unrunnable binary or pre-admission
      failure, so pinned hash still matches `prior_bytes`), confirm `service.lock` is free,
      restore `prior_bytes`, and restart via `native-start` (which re-checks inactivity/fences).
    """
    if prior_bytes is None:
        return "rollback skipped (no prior binary bytes captured)"
    try:
        if dst.is_file() and dst.read_bytes() == prior_bytes:
            return "rollback skipped (binary bytes unchanged by this run)"
    except OSError as exc:
        return f"rollback skipped (could not read current binary: {exc})"

    prior_sha = hashlib.sha256(prior_bytes).hexdigest()
    _req_id, pinned_sha, pin_err = read_slack_native_pinned_sha(slack_home)
    need_fence = pin_err is not None or pinned_sha != prior_sha
    if need_fence:
        try:
            fenced, fence_req, fence_out = _run_strict_native_stop(slack_home, dst, timeout_s)
        except Exception as exc:
            return f"rollback skipped (failed to fence unfinished start: {exc})"
        if not fenced:
            return f"rollback skipped (fence native-stop {fence_req[:8]} failed: {fence_out[-160:]})"
    elif not _is_service_lock_available(slack_home):
        return "rollback skipped (service.lock is still held; .prev preserved)"

    try:
        _restore_slack_binary_bytes(dst, prior_bytes)
        rb_req = _start_slack_native_service(slack_home, dst, timeout_s)
        prefix = "fenced failed start, " if need_fence else ""
        return f"{prefix}rolled back to prior binary, and restarted (request_id={rb_req[:8]})"
    except Exception as rb_exc:
        return f"rollback failed: {rb_exc}"


def _slack_asset_suffix(platform: str) -> tuple[str, str]:
    arch = "aarch64" if py_platform.machine().lower() in ("arm64", "aarch64") else "x86_64"
    if platform == "macos":
        return f"{arch}-apple-darwin", ".zip"
    if platform == "windows":
        return f"{arch}-pc-windows-msvc", ".zip"
    return f"{arch}-unknown-linux-gnu", ".tar.gz"


def _upgrade_vigil(local: LocalConfig, v: ComponentVersion, plat: str, timeout_s: float) -> UpgradeStepResult:
    vigil_py = _venv_python(local.vigil_home / "venv")
    _pip_install_git(vigil_py, f"https://github.com/{VIGIL_REPO}.git", "amplifier-constellation-vigil", timeout_s)
    _restart_service(plat, (f"io.vigil.{local.slug}",), f"vigil-{local.slug}.service")
    after, sha = _dist_version_and_sha(vigil_py, "amplifier-constellation-vigil", 10.0)
    return UpgradeStepResult("vigil", "upgraded", v.installed, f"{after} ({sha})" if sha else after, "Reinstalled Vigil in venv and restarted service; vigil.toml/state/secrets untouched.")


def _upgrade_runtime(local: LocalConfig, v: ComponentVersion, plat: str, timeout_s: float) -> UpgradeStepResult:
    vigil_bin = local.vigil_home / "venv" / ("Scripts/vigil.exe" if plat == "windows" else "bin/vigil")
    proc = subprocess.run([str(vigil_bin), "--home", str(local.vigil_home), "engine", "install"], capture_output=True, text=True, timeout=timeout_s)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip()[-300:] or "vigil engine install failed")
    _restart_service(plat, (f"io.vigil.{local.slug}",), f"vigil-{local.slug}.service")
    rt_bin = local.vigil_home / "engine" / "bin" / ("agent-runtime.exe" if plat == "windows" else "agent-runtime")
    return UpgradeStepResult("agent-runtime", "upgraded", v.installed, _binary_version(rt_bin, 10.0), "Installed pinned agent-runtime binary and restarted Vigil; engine config/keys untouched.")


def _upgrade_workiq_bridge(local: LocalConfig, v: ComponentVersion, plat: str, timeout_s: float) -> UpgradeStepResult:
    wb_exe = _discover_workiq_bridge_exe(local, plat)
    wb_py = _bridge_venv_python(wb_exe)
    if wb_exe and wb_py.is_file():
        _pip_install_git(wb_py, f"https://github.com/{WORKIQ_BRIDGE_REPO}.git", "workiq-mcp-bridge", timeout_s)
        after, sha = _dist_version_and_sha(wb_py, "workiq-mcp-bridge", 10.0)
    else:
        uv_bin = shutil.which("uv")
        if not uv_bin:
            raise RuntimeError("uv not found and no existing workiq-mcp-bridge venv discovered")
        proc = subprocess.run([uv_bin, "tool", "install", "--upgrade", "--reinstall", f"git+https://github.com/{WORKIQ_BRIDGE_REPO}"], capture_output=True, text=True, timeout=timeout_s)
        if proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout).strip()[-300:] or "uv tool install failed")
        after, sha = v.latest, v.latest_sha
    _restart_service(plat, (f"io.constellation.{local.slug}-workiq-mcp-bridge", "io.constellation.workiq-mcp-bridge"), f"agent-pack-{local.slug}-workiq-mcp.service")
    return UpgradeStepResult("workiq-mcp-bridge", "upgraded", v.installed, f"{after} ({sha})" if sha else after, "Upgraded workiq-mcp-bridge and restarted service; auth tokens untouched.")


def _upgrade_slack_connector(
    local: LocalConfig,
    v: ComponentVersion,
    plat: str,
    timeout_s: float,
    fetcher: Callable[[str, float], str],
    bytes_fetcher: Callable[[str, float], bytes],
) -> UpgradeStepResult:
    if not local.slack_home:
        raise RuntimeError("slack_home is not configured")
    rel = _fetch_latest_release(SLACK_REPO, timeout_s, fetcher)
    if not rel:
        raise RuntimeError(f"Could not fetch latest release metadata from {SLACK_REPO}")
    triple, ext = _slack_asset_suffix(plat)
    assets = rel.get("assets") or []
    arch_a = next((a for a in assets if str(a.get("name", "")).endswith(f"{triple}{ext}")), None)
    sha_a = next((a for a in assets if str(a.get("name", "")).endswith(f"{triple}{ext}.sha256")), None)
    if not arch_a or not sha_a:
        raise RuntimeError(f"Release {rel.get('tag_name')} missing asset or .sha256 for {triple}{ext}")
    bin_name = "acp-slack-adapter.exe" if plat == "windows" else "acp-slack-adapter"
    raw_bin = _validate_and_extract_slack_binary(
        bytes_fetcher(str(arch_a["browser_download_url"]), timeout_s),
        fetcher(str(sha_a["browser_download_url"]), timeout_s),
        is_zip=(ext == ".zip"),
        binary_name=bin_name,
    )
    existing_bin = local.slack_home / "bin" / bin_name
    enrollment = _slack_native_enrollment(local.slack_home)
    if enrollment is not None:
        if _query_slack_native_status(local.slack_home, existing_bin, timeout_s=10.0) == "retired":
            raise RuntimeError("Slack Connector native installation is retired; re-enroll before upgrading")
        prior_bytes = existing_bin.read_bytes() if existing_bin.is_file() else None
        _stop_slack_native_service(local.slack_home, existing_bin, enrollment, timeout_s)
        try:
            dst = _replace_slack_binary(local.slack_home, raw_bin, binary_name=bin_name)
        except Exception as swap_exc:
            if existing_bin.is_file():
                try:
                    _start_slack_native_service(local.slack_home, existing_bin, timeout_s)
                except Exception as rb_exc:
                    raise RuntimeError(f"Binary replacement failed ({swap_exc}); restart of previous binary also failed ({rb_exc})") from swap_exc
            raise
        try:
            _start_slack_native_service(local.slack_home, dst, timeout_s)
        except Exception as start_exc:
            rb_note = _rollback_slack_after_failed_start(local.slack_home, dst, prior_bytes, timeout_s)
            raise RuntimeError(f"{start_exc} ({rb_note})") from start_exc
        detail = (
            "Verified SHA-256, stopped native service, backed up .prev, replaced binary, "
            "and re-registered via native-start; adapter.json/secrets/state untouched."
        )
    else:
        dst = _replace_slack_binary(local.slack_home, raw_bin, binary_name=bin_name)
        _restart_service(plat, (f"com.amplifier.acp-slack-adapter.{local.slug}",), f"acp-slack-adapter-{local.slug}.service")
        detail = "Verified SHA-256, backed up .prev, replaced binary only; adapter.json/secrets/state untouched."
    return UpgradeStepResult("slack-connector", "upgraded", v.installed, _binary_version(dst, timeout_s) or str(rel.get("tag_name", "")).lstrip("v"), detail)


def _upgrade_one(
    local: LocalConfig,
    v: ComponentVersion,
    plat: str,
    timeout_s: float,
    fetcher: Callable[[str, float], str],
    bytes_fetcher: Callable[[str, float], bytes],
) -> UpgradeStepResult:
    if v.name == "vigil":
        return _upgrade_vigil(local, v, plat, timeout_s)
    if v.name == "agent-runtime":
        return _upgrade_runtime(local, v, plat, timeout_s)
    if v.name == "workiq-mcp-bridge":
        return _upgrade_workiq_bridge(local, v, plat, timeout_s)
    return _upgrade_slack_connector(local, v, plat, timeout_s, fetcher, bytes_fetcher)


def upgrade_instance(
    slug: str,
    *,
    components: tuple[str, ...] | list[str] | None = None,
    dry_run: bool = False,
    force: bool = False,
    config_root: Path | None = None,
    timeout_s: float = 90.0,
    fetcher: Callable[[str, float], str] | None = None,
    bytes_fetcher: Callable[[str, float], bytes] | None = None,
) -> UpgradeReport:
    fetch = fetcher or _http_get_text
    bytes_fetch = bytes_fetcher or _http_get_bytes
    local = load_local_config(config_dir_for(slug, config_root) / "local.toml")
    plat = detect_platform()
    selected = set(components) if components else set(ALL_COMPONENTS)
    versions = check_component_versions(local, check_remote=True, timeout_s=min(timeout_s, 15.0), fetcher=fetch)
    report = UpgradeReport(slug=local.slug, dry_run=dry_run)
    for v in versions:
        if v.name not in selected:
            continue
        if v.status == "up_to_date" and not force:
            report.steps.append(UpgradeStepResult(v.name, "up_to_date", v.installed, v.installed, v.detail))
        elif v.status == "missing" and v.name != "workiq-mcp-bridge":
            report.steps.append(UpgradeStepResult(v.name, "skipped", None, None, f"Not installed at {v.installed_path}"))
        elif dry_run:
            report.steps.append(UpgradeStepResult(v.name, "planned", v.installed, v.latest, f"Would upgrade {v.detail}"))
        else:
            try:
                report.steps.append(_upgrade_one(local, v, plat, timeout_s, fetch, bytes_fetch))
            except Exception as exc:
                report.steps.append(UpgradeStepResult(v.name, "failed", v.installed, None, str(exc)))
    return report

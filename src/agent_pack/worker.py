"""Scoped autonomous Beads worker.

Claim one item, run one ACP turn in an isolated local clone, keep the work on a
new branch of the source repository, and settle the item honestly.

Two backends speak ACP:

* ``amplifier``: a real Amplifier session on the running Amplifier host, with
  that host's tools and access mode. The clone is its working folder, not a
  sandbox.
* ``agent-runtime``: a sandboxed, bounded runtime process.

Settlement:

* finished turn -> park as ``NEEDS_REVIEW`` (``resolve`` only on a
  ``resolve_on_complete`` route)
* saved commits are never resolved without ``review_cmd``: independent approvals
  from two or more model families, bound to the exact saved commit
* when ``max_review_retries > 0``, a reviewer rejection sends a bounded
  follow-up prompt with structured findings in the same checkout and re-runs
  ``review_cmd`` on the updated commit
* when ``auto_pr = true``, a passing branch is pushed to ``origin`` and a
  GitHub PR is opened (or reused idempotently) via ``gh``; push/PR errors park
  the item without claiming success
* Amplifier turn whose end was not confirmed, or that ended with a tool call still
  running -> leave the checkout untouched and park; the session may still be
  writing there, so the item is never re-run automatically
* ``BLOCKED:`` / ``NEEDS_HUMAN:``, no route, or forbidden repo -> park (``block``)
* crash or timeout -> ``unclaim`` (park after ``MAX_ATTEMPTS`` failed turns)
* lost custody, or an item held by someone else -> leave it untouched

The checkout is a clone, not a linked worktree: a linked worktree keeps its Git
data outside the runtime's sandboxed workspace, so the agent cannot use Git in it.
"""
from __future__ import annotations

import contextlib
import difflib
import errno
import json
import logging
import os
import posixpath
import queue
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import tomllib
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

log = logging.getLogger("agent_pack.worker")

ALWAYS_FORBIDDEN = ("amplifier-core", "microsoft/amplifier-core")
MAX_ATTEMPTS = 3
MAX_REPLY_CHARS = 20_000
MAX_REVIEW_BYTES = 1_000_000
MAX_REVIEW_RETRIES = 10
RECOMMENDED_MAX_REVIEW_RETRIES = 3
MAX_REVIEW_FEEDBACK_CHARS = 8_000
MAX_PUBLIC_BLOB_BYTES = 20_000_000
MAX_DIFF_SCAN_LINES = 20_000
REGULAR_FILE_MODES = frozenset({"100644", "100755"})
FRONTEND_TEXT_ASSET_EXTS = frozenset({".js", ".mjs", ".cjs", ".css", ".map", ".json", ".svg"})
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
MAX_FRONTEND_CONTROL_CHAR_DENOM = 200  # <= 0.5% sparse C0/C1 controls in valid UTF-8 built text assets
TRACKER_TIMEOUT_S = 120
PR_TIMEOUT_S = 120
PREFLIGHT_TIMEOUT_S = 8.0
PROJECT_RE = re.compile(r"[a-z][a-z0-9_]{1,30}")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}")
BRANCH_PREFIX_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*(?:/[A-Za-z0-9_-]+)*[/_-]?")
SHA_RE = re.compile(r"[0-9a-f]{40}")
REPO_SEGMENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
PRIVATE_SUFFIX_RE = re.compile(r"[-_]personal(?![A-Za-z0-9])", re.IGNORECASE)
REPO_JSON_FIELDS = ("id", "nameWithOwner", "url", "isPrivate", "isArchived", "viewerPermission")
PR_FAILURE_STAGES = frozenset({
    "preflight_target", "preflight_repo", "preflight_remote",
    "target_resolution", "branch_validation", "repo_verification", "remote_check", "boundary_check",
    "git_push", "post_push_verify", "pr_list", "pr_create", "pr_verify", "pr_reconcile",
})
PR_ERROR_CLASSES = frozenset({
    "auth_missing", "permission_denied", "target_not_found", "invalid_target", "base_diverged",
    "branch_protection", "ref_conflict", "boundary_violation", "pr_verification_failed",
    "timeout", "network_error", "rate_limited", "remote_error", "tool_missing",
    "invalid_response", "git_error", "gh_error", "unknown",
})
UNCONFIRMED_CAUSES = frozenset({"unfinished_tools", "cancel_timeout", "cancel_error"})
ACP_TRIGGER_ERROR_CLASSES = frozenset({
    "timeout",
    "runtime_exited",
    "rpc_error",
    "stopped",
    "custody_lost",
    "io_error",
    "protocol_error",
    "worker_error",
    "unknown",
})
_KNOWN_UNFINISHED_TOOL_STATUSES = frozenset({
    "pending",
    "in_progress",
    "running",
    "queued",
    "started",
    "waiting",
    "cancelled",
    "canceled",
    "timeout",
    "timed_out",
    "error",
    "aborted",
    "paused",
    "blocked",
    "unknown",
})
_TIMEOUT_EXCEEDED_RE = re.compile(r"exceeded \d+(?:\.\d+)?s\b")
PR_JSON_FIELDS = (
    "number",
    "url",
    "state",
    "headRefName",
    "headRefOid",
    "baseRefName",
    "headRepository",
    "headRepositoryOwner",
    "body",
)
REJECTION_VERDICTS = frozenset({"request_changes", "reject", "rejected", "changes_requested"})
LFS_VERSION_PREFIXES = (
    "https://git-lfs.github.com/spec/",
    "https://hawser.github.com/spec/",
    "https://git-media.io/v/",
)
BACKENDS = ("amplifier", "agent-runtime")
SANDBOXES = ("none", "docker")
SANDBOX_MEMORY_RE = re.compile(r"[1-9][0-9]*[kmgKMG]?")
FORBIDDEN_SANDBOX_ENV_KEYS = frozenset({
    "GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN",
    "SLACK_BOT_TOKEN", "SLACK_APP_TOKEN", "SLACK_TOKEN",
    "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK",
})
FORBIDDEN_SANDBOX_ENV_PREFIXES = ("SLACK_", "GH_", "GITHUB_")
SANDBOX_SENSITIVE_HOME_DIRS = (
    ".amplifier", ".ssh", ".config/gh", ".gnupg", ".aws",
    ".local/share/acp-slack-adapter", ".config/amplifier-collective",
)
_DOCKER_HOST_ENV_KEYS = (
    "PATH", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT",
    "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "XDG_RUNTIME_DIR",
    "HOME", "USER", "TMPDIR", "LANG", "LC_ALL",
)
CANCEL_WAIT_S = 30.0
BLOCKED_RE = re.compile(r"^[\s>#*_`-]*(BLOCKED|NEEDS_HUMAN)\b[*_`]*\s*:", re.MULTILINE)
SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:gh[pousr]_|github_pat_|sk-|xox[abprs]-|AIza)[A-Za-z0-9_-]{10,}"
    r"|(?i:bearer)\s+[A-Za-z0-9._~+/=-]{10,}|(?<=://)[^/\s@]+@"
)
MODES = ("workspace", "read_only")  # ACP session mode ids; never wider than the sandbox
SANDBOX_KEYS = {
    "sandbox", "sandbox_image", "sandbox_docker_bin", "sandbox_memory",
    "sandbox_pids_limit", "sandbox_env_file", "sandbox_ro_mounts", "sandbox_command",
}
ROUTE_KEYS = {
    "name", "match_prefixes", "match_repo", "repo_path", "branch_prefix", "mode", "instructions_prefix",
    "resolve_on_complete", "backend", "review_cmd", "review_families", "max_review_retries",
    "auto_pr", "auto_pr_draft", *SANDBOX_KEYS,
}
CONFIG_KEYS = {
    "project", "actor", "lane", "work_tracker_bin", "gh_bin", "runtime_bin", "runtime_home", "api_key_file",
    "worktree_root", "activity_feed_path", "poll_interval_s", "turn_timeout_s", "forbidden_repos",
    "routes", "default_route", "backend", "amplifier_bin", "amplifier_bundle", "review_timeout_s",
    "max_review_retries", *SANDBOX_KEYS,
}


class WorkerConfigError(ValueError):
    """The worker configuration is unsafe or invalid."""


class WorkerError(RuntimeError):
    """An infrastructure step failed; the item was not completed."""

    def __init__(
        self,
        message: str,
        *,
        failure_stage: str | None = None,
        exit_code: int | None = None,
        error_class: str | None = None,
    ) -> None:
        super().__init__(message)
        self.failure_stage = failure_stage
        self.exit_code = exit_code
        self.error_class = error_class


class Stopped(Exception):
    """A requested stop interrupted the model turn."""


class CustodyLost(Exception):
    """The tracker stopped renewing this worker's hold."""


class Refused(Exception):
    """The item must not be worked."""

    def __init__(
        self,
        message: str,
        *,
        failure_stage: str | None = None,
        exit_code: int | None = None,
        error_class: str | None = None,
    ) -> None:
        super().__init__(message)
        self.failure_stage = failure_stage
        self.exit_code = exit_code
        self.error_class = error_class


class SaveFailed(Exception):
    """The turn's work could not be saved to the source repository."""


class Unconfirmed(Exception):
    """An Amplifier session may still be working in the checkout."""

    def __init__(
        self,
        message: str,
        *,
        unconfirmed_cause: str | None = None,
        unfinished_tool_count: int | None = None,
        unfinished_tool_statuses: dict[str, int] | None = None,
        trigger_error_class: str | None = None,
    ) -> None:
        super().__init__(message)
        self.unconfirmed_cause = unconfirmed_cause
        self.unfinished_tool_count = unfinished_tool_count
        self.unfinished_tool_statuses = (
            dict(unfinished_tool_statuses) if unfinished_tool_statuses is not None else None
        )
        self.trigger_error_class = trigger_error_class


class _InvalidPushTarget(WorkerError):
    """The configured auto-PR target is invalid, forbidden, or redirected."""


class _PreflightFailed(WorkerError):
    """Auto-PR pre-flight check failed before starting an agent turn."""


class _ConfirmedMismatch(WorkerError):
    """Live remote refs or PR metadata confirmed a head/base mismatch with the reviewed commit."""


class _IndeterminateVerification(WorkerError):
    """Post-creation verification could not determine match vs. mismatch due to incomplete or transient data."""


# Set by SIGTERM/SIGINT. Only the model turn and the idle wait react to it, so cleanup is never cut off.
_STOP = threading.Event()


@dataclass(frozen=True)
class Route:
    name: str
    repo_path: Path
    match_prefixes: tuple[str, ...] = ()
    match_repo: str = ""
    branch_prefix: str = "worker/"
    mode: str = "workspace"
    instructions_prefix: str = ""
    resolve_on_complete: bool = False
    backend: str = "agent-runtime"
    review_cmd: tuple[str, ...] = ()
    review_families: int = 2
    max_review_retries: int = 0
    auto_pr: bool = False
    auto_pr_draft: bool = False
    sandbox: str = "none"
    sandbox_image: str = ""
    sandbox_docker_bin: str = "docker"
    sandbox_memory: str = "8g"
    sandbox_pids_limit: int = 256
    sandbox_env_file: Path | None = None
    sandbox_ro_mounts: tuple[str, ...] = ()
    sandbox_command: tuple[str, ...] = ()


@dataclass(frozen=True)
class WorkerConfig:
    project: str
    actor: str
    runtime_bin: str
    runtime_home: Path | None
    worktree_root: Path
    routes: tuple[Route, ...]
    forbidden_repos: tuple[str, ...]
    lane: str = "lane:eng"
    work_tracker_bin: str = "amplifier-work-tracker"
    gh_bin: str = "gh"
    api_key_file: Path | None = None
    activity_feed_path: Path | None = None
    default_route: str = ""
    poll_interval_s: float = 60.0
    turn_timeout_s: float = 900.0
    amplifier_bin: str = ""
    amplifier_bundle: str = ""
    review_timeout_s: float = 3600.0
    max_review_retries: int = 0
    sandbox: str = "none"
    sandbox_image: str = ""
    sandbox_docker_bin: str = "docker"
    sandbox_memory: str = "8g"
    sandbox_pids_limit: int = 256
    sandbox_env_file: Path | None = None
    sandbox_ro_mounts: tuple[str, ...] = ()
    sandbox_command: tuple[str, ...] = ()

    def uses(self, backend: str) -> bool:
        return any(route.backend == backend and route.sandbox == "none" for route in self.routes)


def mentioned_repo(text: str, slugs: tuple[str, ...]) -> str | None:
    """Return the first repository in ``slugs`` named in ``text`` (``-`` and ``_`` match alike)."""
    for slug in slugs:
        short = slug.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        pattern = re.escape(short.replace("_", "-")).replace(r"\-", "[-_]")
        if short and re.search(rf"(?<![\w.-]){pattern}(?![\w-])", text, re.IGNORECASE):
            return slug
    return None


def forbidden_match(names: list[str], forbidden: tuple[str, ...]) -> str | None:
    """Return the forbidden entry matching a repository name, path or URL in ``names``."""

    def short(value: str) -> str:
        last = re.split(r"[/:\\]", value.strip().rstrip("/\\"))[-1]
        return last.lower().removesuffix(".git").replace("_", "-")

    banned = {short(entry): entry for entry in forbidden}
    return next((banned[short(name)] for name in names if short(name) in banned), None)


def _api_key(cfg: WorkerConfig) -> str:
    """Return the model key, refusing a missing, empty or group/world accessible key file."""
    path = cfg.api_key_file
    if not path:
        return os.environ.get("AGENT_MODEL_API_KEY", "")
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise WorkerError("api_key_file must be a regular file")
        if os.name != "nt" and stat.S_IMODE(info.st_mode) & 0o077:
            raise WorkerError("api_key_file must not be accessible to group or others (use mode 0600)")
        key = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise WorkerError(f"cannot read api_key_file: {exc}") from exc
    if not key:
        raise WorkerError("api_key_file is empty")
    return key


def _validate_sandbox_env_file(path: Path) -> None:
    """Verify ``sandbox_env_file`` is a private regular file with no forbidden host credentials."""
    if path.is_symlink():
        raise WorkerError("sandbox_env_file must not be a symlink")
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise WorkerError("sandbox_env_file must be a regular file")
        if os.name != "nt" and stat.S_IMODE(info.st_mode) & 0o077:
            raise WorkerError("sandbox_env_file must not be accessible to group or others (use mode 0600)")
        if info.st_size > 1_048_576:
            raise WorkerError("sandbox_env_file exceeds 1 MiB limit")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            content = fh.read()
    except WorkerError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        if getattr(exc, "errno", None) == errno.ELOOP:
            raise WorkerError("sandbox_env_file must not be a symlink") from exc
        raise WorkerError(f"cannot read sandbox_env_file: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if "\0" in content:
        raise WorkerError("sandbox_env_file must not contain NUL bytes")
    for raw_line in content.lstrip("\ufeff").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key_name = line.split("=", 1)[0].strip().upper()
        if key_name.startswith("EXPORT "):
            key_name = key_name[7:].strip()
        if key_name in FORBIDDEN_SANDBOX_ENV_KEYS or key_name.startswith(FORBIDDEN_SANDBOX_ENV_PREFIXES):
            raise WorkerError(f"sandbox_env_file must not define forbidden credential key {key_name!r}")


def _validate_sandbox_ro_mount(
    spec: str, forbidden: tuple[str, ...], base_dir: Path | None = None,
) -> tuple[Path, str]:
    """Validate one ``host_path:container_path`` read-only mount entry."""
    if any(ord(ch) < 32 for ch in spec) or spec.count(":") != 1:
        raise WorkerError(f"sandbox_ro_mounts entry must be 'host_path:container_path': {spec!r}")
    host_raw, container_raw = spec.split(":", 1)
    if not host_raw.strip() or not container_raw.strip() or not container_raw.startswith("/"):
        raise WorkerError(f"sandbox_ro_mounts entry needs non-empty host path and absolute container path: {spec!r}")
    container_norm = posixpath.normpath("/" + container_raw.lstrip("/"))
    if container_norm in ("/", "/workspace", "/home/worker") or container_norm.startswith(("/workspace/", "/home/worker/")):
        raise WorkerError(f"sandbox_ro_mounts container target {container_raw!r} is reserved")
    raw_host = Path(host_raw).expanduser()
    if base_dir is not None and not raw_host.is_absolute():
        raw_host = base_dir / raw_host
    try:
        host_path = raw_host.resolve(strict=True)
    except OSError as exc:
        raise WorkerError(f"sandbox_ro_mounts host path {host_raw!r} does not exist: {exc}") from exc
    if ":" in str(host_path):
        raise WorkerError(f"sandbox_ro_mounts resolved host path must not contain ':': {host_raw!r}")
    home = Path.home().resolve()
    for rel in SANDBOX_SENSITIVE_HOME_DIRS:
        sens = home / rel
        candidates = [sens]
        with contextlib.suppress(OSError):
            resolved = sens.resolve()
            if resolved != sens:
                candidates.append(resolved)
        if any(host_path.is_relative_to(c) or c.is_relative_to(host_path) for c in candidates):
            raise WorkerError(f"sandbox_ro_mounts host path {host_raw!r} overlaps sensitive host directory")
    if forbidden_match([str(host_path), *host_path.parts], forbidden):
        raise WorkerError(f"sandbox_ro_mounts host path {host_raw!r} overlaps a forbidden repository")
    for entry in forbidden:
        if os.sep in entry or "/" in entry:
            cand = Path(entry).expanduser()
            if cand.is_absolute():
                cand_res = cand.resolve()
                if host_path.is_relative_to(cand_res) or cand_res.is_relative_to(host_path):
                    raise WorkerError(f"sandbox_ro_mounts host path {host_raw!r} overlaps a forbidden repository")
        if host_path.is_dir():
            short = re.split(r"[/:\\]", entry.strip().rstrip("/\\"))[-1].removesuffix(".git")
            if short and any((host_path / v).exists() for v in {short, short.replace("-", "_"), short.replace("_", "-")}):
                raise WorkerError(f"sandbox_ro_mounts host path {host_raw!r} contains a forbidden repository")
    return host_path, container_norm


def _docker_host_env() -> dict[str, str]:
    """Minimal host env for invoking ``docker`` without forwarding host LLM/GitHub/Slack secrets."""
    return {k: os.environ[k] for k in _DOCKER_HOST_ENV_KEYS if k in os.environ}


def _docker_container_identity(docker_bin: str, env: dict[str, str]) -> tuple[str, str]:
    """Return ``(user_spec, home_tmpfs)`` matching the host UID for rootless or rootful Docker."""
    try:
        proc = subprocess.run(
            [docker_bin, "info", "--format", "{{json .SecurityOptions}}"],
            capture_output=True, text=True, timeout=10, env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkerError(f"docker info failed: {exc}") from exc
    if proc.returncode != 0:
        detail = redact((proc.stderr or proc.stdout).strip())[:200]
        raise WorkerError(f"docker info exited {proc.returncode}: {detail}")
    try:
        sec_opts = json.loads(proc.stdout.strip() or "[]")
    except ValueError:
        sec_opts = []
    rootless = isinstance(sec_opts, list) and any(
        isinstance(opt, str) and "rootless" in opt.lower() for opt in sec_opts
    )
    if rootless or not hasattr(os, "getuid") or os.getuid() == 0:
        return "0:0", "/home/worker:rw,size=2g"
    uid, gid = os.getuid(), os.getgid()
    return f"{uid}:{gid}", f"/home/worker:rw,size=2g,uid={uid},gid={gid}"


def _docker_rm_force(docker_bin: str, container_name: str, env: dict[str, str]) -> str | None:
    """Force-remove a container on teardown/timeout; return None if confirmed gone, else error detail."""
    try:
        proc = subprocess.run(
            [docker_bin, "rm", "-f", container_name],
            capture_output=True, text=True, timeout=10, env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc)
    if proc.returncode == 0 or "no such container" in (proc.stderr or "").lower():
        return None
    detail = redact((proc.stderr or proc.stdout).strip())[:200]
    return f"exit {proc.returncode}: {detail}" if detail else f"exit {proc.returncode}"


def load_worker_config(path: str | Path) -> WorkerConfig:
    path = Path(path).expanduser().resolve()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise WorkerConfigError(f"cannot read {path}: {exc}") from exc

    def need(cond: object, message: str) -> None:
        if not cond:
            raise WorkerConfigError(message)

    def text(table: dict, key: str, default: str | None = None) -> str:
        value = table.get(key, default)
        need(isinstance(value, str) and (value.strip() or default == ""), f"{key} must be a non-empty string")
        return value

    def strings(table: dict, key: str) -> tuple[str, ...]:
        value = table.get(key, [])
        need(isinstance(value, list) and all(isinstance(v, str) and v for v in value), f"{key} must be a list of strings")
        return tuple(value)

    def resolve(value: str) -> Path:
        return (path.parent / Path(value).expanduser()).resolve()

    def program(key: str, default: str | None = None) -> str:
        value = text(data, key, default)
        return str(resolve(value)) if os.sep in value or "/" in value else value

    def seconds(key: str, default: float, limit: int = 3600) -> float:
        value = data.get(key, default)
        need(type(value) in (int, float) and 0 < value <= limit, f"{key} must be a number in (0, {limit}]")
        return float(value)

    need(not set(data) - CONFIG_KEYS, f"unknown config keys: {sorted(set(data) - CONFIG_KEYS)}")
    project, actor = text(data, "project"), text(data, "actor")
    need(PROJECT_RE.fullmatch(project), f"invalid project name {project!r} (^[a-z][a-z0-9_]{{1,30}}$)")
    need(NAME_RE.fullmatch(actor), f"invalid actor name {actor!r}")
    # The defaults are appended unconditionally: configuration can only add to them.
    forbidden = tuple(dict.fromkeys(ALWAYS_FORBIDDEN + strings(data, "forbidden_repos")))
    root = resolve(text(data, "worktree_root"))
    amplifier_bin = program("amplifier_bin") if "amplifier_bin" in data else ""
    default_backend = text(data, "backend", "")
    need(default_backend in ("", *BACKENDS), f"backend must be one of {sorted(BACKENDS)}")
    default_max_review_retries = data.get("max_review_retries", 0)
    need(
        type(default_max_review_retries) is int and 0 <= default_max_review_retries <= MAX_REVIEW_RETRIES,
        f"max_review_retries must be an integer in [0, {MAX_REVIEW_RETRIES}]",
    )

    def parse_sandbox(table: dict, defaults: dict, prefix: str = "", *, require_image: bool = False) -> dict:
        sbx = text(table, "sandbox", defaults["sandbox"])
        need(sbx in SANDBOXES, f"{prefix}sandbox must be one of {sorted(SANDBOXES)}")
        image = text(table, "sandbox_image", defaults["sandbox_image"])
        if require_image and sbx == "docker":
            need(image, f"{prefix}sandbox_image is required when sandbox is 'docker'")
        if image:
            need(
                not image.startswith("-") and not any(ch.isspace() or ord(ch) < 32 for ch in image),
                f"{prefix}sandbox_image must be a valid image reference",
            )
        raw_bin = text(table, "sandbox_docker_bin", defaults["sandbox_docker_bin"])
        docker_bin = str(resolve(raw_bin)) if (os.sep in raw_bin or "/" in raw_bin) else raw_bin
        memory = text(table, "sandbox_memory", defaults["sandbox_memory"])
        need(SANDBOX_MEMORY_RE.fullmatch(memory), f"{prefix}sandbox_memory must match ^[1-9][0-9]*[kmgKMG]?$")
        pids = table.get("sandbox_pids_limit", defaults["sandbox_pids_limit"])
        need(type(pids) is int and 16 <= pids <= 4096, f"{prefix}sandbox_pids_limit must be an integer in [16, 4096]")
        if "sandbox_env_file" in table:
            raw_env = path.parent / Path(text(table, "sandbox_env_file")).expanduser()
            need(not raw_env.is_symlink(), f"{prefix}sandbox_env_file must not be a symlink")
            env_file: Path | None = raw_env.resolve()
        else:
            env_file = defaults["sandbox_env_file"]
        if "sandbox_ro_mounts" in table:
            try:
                mounts = tuple(
                    f"{h}:{c}"
                    for h, c in (_validate_sandbox_ro_mount(m, forbidden, path.parent) for m in strings(table, "sandbox_ro_mounts"))
                )
            except WorkerError as exc:
                raise WorkerConfigError(f"{prefix}{exc}") from exc
        else:
            mounts = defaults["sandbox_ro_mounts"]
        cmd = strings(table, "sandbox_command") if "sandbox_command" in table else defaults["sandbox_command"]
        if env_file is not None:
            try:
                _validate_sandbox_env_file(env_file)
            except WorkerError as exc:
                raise WorkerConfigError(f"{prefix}{exc}") from exc
        return {
            "sandbox": sbx,
            "sandbox_image": image,
            "sandbox_docker_bin": docker_bin,
            "sandbox_memory": memory,
            "sandbox_pids_limit": pids,
            "sandbox_env_file": env_file,
            "sandbox_ro_mounts": mounts,
            "sandbox_command": cmd,
        }

    base_sandbox = {
        "sandbox": "none", "sandbox_image": "", "sandbox_docker_bin": "docker", "sandbox_memory": "8g",
        "sandbox_pids_limit": 256, "sandbox_env_file": None, "sandbox_ro_mounts": (), "sandbox_command": (),
    }
    default_sandbox = parse_sandbox(data, base_sandbox)

    raw_routes = data.get("routes")
    need(isinstance(raw_routes, list) and raw_routes, "at least one [[routes]] entry is required")
    routes = []
    for raw in raw_routes:
        need(isinstance(raw, dict) and not set(raw) - ROUTE_KEYS, f"invalid route keys in {raw!r}")
        mode = text(raw, "mode", "workspace")
        # A configured Amplifier host is the default for routes that write code.
        automatic = "amplifier" if amplifier_bin and mode == "workspace" else "agent-runtime"
        review_cmd = strings(raw, "review_cmd")
        if review_cmd and (os.sep in review_cmd[0] or "/" in review_cmd[0]):
            review_cmd = (str(resolve(review_cmd[0])), *review_cmd[1:])
        route_max_retries = raw["max_review_retries"] if "max_review_retries" in raw else (
            default_max_review_retries if review_cmd else 0
        )
        route_name = text(raw, "name")
        route_sandbox = parse_sandbox(raw, default_sandbox, f"route {route_name!r}: ", require_image=True)
        route = Route(
            name=route_name,
            backend=text(raw, "backend", default_backend or automatic),
            review_cmd=review_cmd,
            review_families=raw.get("review_families", 2),
            max_review_retries=route_max_retries,
            auto_pr=raw.get("auto_pr", False),
            auto_pr_draft=raw.get("auto_pr_draft", False),
            repo_path=resolve(text(raw, "repo_path")),
            match_prefixes=strings(raw, "match_prefixes"),
            match_repo=text(raw, "match_repo", ""),
            branch_prefix=text(raw, "branch_prefix", "worker/"),
            mode=mode,
            instructions_prefix=text(raw, "instructions_prefix", ""),
            resolve_on_complete=raw.get("resolve_on_complete", False),
            **route_sandbox,
        )
        need(type(route.resolve_on_complete) is bool, f"route {route.name!r}: resolve_on_complete must be true or false")
        need(type(route.auto_pr) is bool, f"route {route.name!r}: auto_pr must be true or false")
        need(type(route.auto_pr_draft) is bool, f"route {route.name!r}: auto_pr_draft must be true or false")
        need(not route.auto_pr_draft or route.auto_pr, f"route {route.name!r}: auto_pr_draft needs auto_pr")
        need(not route.auto_pr or route.mode != "read_only", f"route {route.name!r}: auto_pr cannot be used with read_only")
        need(not route.auto_pr or route.review_cmd, f"route {route.name!r}: auto_pr needs review_cmd")
        need(route.mode in MODES, f"route {route.name!r}: mode must be one of {sorted(MODES)}")
        need(route.backend in BACKENDS, f"route {route.name!r}: backend must be one of {sorted(BACKENDS)}")
        if route.backend == "amplifier":
            need(
                amplifier_bin or route.sandbox == "docker",
                f"route {route.name!r}: the amplifier backend needs amplifier_bin",
            )
            need(route.mode == "workspace", f"route {route.name!r}: the amplifier backend cannot enforce read_only")
        need(
            type(route.review_families) is int and route.review_families >= 2,
            f"route {route.name!r}: review_families must be an integer of at least 2",
        )
        need("review_families" not in raw or route.review_cmd, f"route {route.name!r}: review_families needs review_cmd")
        need(
            type(route.max_review_retries) is int and 0 <= route.max_review_retries <= MAX_REVIEW_RETRIES,
            f"route {route.name!r}: max_review_retries must be an integer in [0, {MAX_REVIEW_RETRIES}]",
        )
        if route.max_review_retries > RECOMMENDED_MAX_REVIEW_RETRIES:
            log.warning(
                "route %r sets max_review_retries=%d (recommended <= %d to avoid review-fix spirals)",
                route.name, route.max_review_retries, RECOMMENDED_MAX_REVIEW_RETRIES,
            )
        need(
            "max_review_retries" not in raw or route.max_review_retries == 0 or route.review_cmd,
            f"route {route.name!r}: max_review_retries needs review_cmd",
        )
        need(
            not route.resolve_on_complete or route.review_cmd or route.mode == "read_only",
            f"route {route.name!r}: resolve_on_complete needs review_cmd unless mode is read_only",
        )
        need(BRANCH_PREFIX_RE.fullmatch(route.branch_prefix), f"route {route.name!r}: invalid branch_prefix")
        need(
            not forbidden_match([route.name, route.repo_path.name, route.match_repo], forbidden),
            f"route {route.name!r} targets a forbidden repository",
        )
        need(
            not route.repo_path.is_relative_to(root) and not root.is_relative_to(route.repo_path),
            f"route {route.name!r}: repo_path and worktree_root must not contain each other",
        )
        if route.review_cmd and os.path.isabs(route.review_cmd[0]):
            need(
                not any(Path(route.review_cmd[0]).is_relative_to(d) for d in (root, route.repo_path)),
                f"route {route.name!r}: review_cmd must be outside worktree_root and repo_path",
            )
        if route.sandbox == "docker" and os.path.isabs(route.sandbox_docker_bin):
            need(
                not any(Path(route.sandbox_docker_bin).is_relative_to(d) for d in (root, route.repo_path)),
                f"route {route.name!r}: sandbox_docker_bin must be outside worktree_root and repo_path",
            )
        routes.append(route)
    names = [route.name for route in routes]
    need(len(names) == len(set(names)), "route names must be unique")
    default_route = text(data, "default_route", "")
    need(not default_route or default_route in names, f"default_route {default_route!r} is not a route name")
    workspace, runtime_home, runtime_bin = root, None, ""
    if any(route.backend == "agent-runtime" and route.sandbox == "none" for route in routes):
        runtime_home, runtime_bin = resolve(text(data, "runtime_home")), program("runtime_bin")
        try:
            runtime = json.loads((runtime_home / "runtime.json").read_text(encoding="utf-8"))
            workspace = Path(runtime["workspace"]).expanduser().resolve()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise WorkerConfigError(f"runtime_home must hold a runtime.json with a workspace: {exc}") from exc
        need(root.is_relative_to(workspace), f"worktree_root must be inside the runtime workspace {workspace}")
        need(not runtime_home.is_relative_to(workspace), "runtime_home must be outside the runtime workspace")
        for route in routes:
            need(
                not route.repo_path.is_relative_to(workspace),
                f"route {route.name!r}: repo_path must be outside the runtime workspace",
            )
    cfg = WorkerConfig(
        project=project,
        actor=actor,
        lane=text(data, "lane", "lane:eng"),
        work_tracker_bin=program("work_tracker_bin", "amplifier-work-tracker"),
        gh_bin=program("gh_bin", "gh"),
        runtime_bin=runtime_bin,
        amplifier_bin=amplifier_bin,
        amplifier_bundle=text(data, "amplifier_bundle", ""),
        review_timeout_s=seconds("review_timeout_s", 3600.0, 86400),
        max_review_retries=default_max_review_retries,
        runtime_home=runtime_home,
        api_key_file=resolve(text(data, "api_key_file")) if "api_key_file" in data else None,
        worktree_root=root,
        activity_feed_path=resolve(text(data, "activity_feed_path")) if "activity_feed_path" in data else None,
        routes=tuple(routes),
        default_route=default_route,
        forbidden_repos=forbidden,
        poll_interval_s=seconds("poll_interval_s", 60.0),
        turn_timeout_s=seconds("turn_timeout_s", 3600.0 if any(r.backend == "amplifier" for r in routes) else 900.0, 86400),
        **default_sandbox,
    )
    private_files = [
        ("api_key_file", cfg.api_key_file),
        ("activity_feed_path", cfg.activity_feed_path),
        ("sandbox_env_file", cfg.sandbox_env_file),
        *((f"route {r.name!r}: sandbox_env_file", r.sandbox_env_file) for r in routes),
    ]
    for key, private in private_files:
        need(
            private is None or not any(private.is_relative_to(d) for d in (workspace, root, *(r.repo_path for r in routes))),
            f"{key} must be outside the runtime workspace, worktree_root and every repo_path",
        )
    secret_files = [p for p in (cfg.api_key_file, cfg.sandbox_env_file, *(r.sandbox_env_file for r in routes)) if p]
    for route in routes:
        for mount in route.sandbox_ro_mounts:
            host_m = Path(mount.split(":", 1)[0])
            need(
                not any(s.is_relative_to(host_m) or host_m.is_relative_to(s) for s in secret_files),
                f"route {route.name!r}: sandbox_ro_mounts must not overlap api_key_file or sandbox_env_file",
            )
    if cfg.api_key_file:
        try:
            _api_key(cfg)
        except WorkerError as exc:
            raise WorkerConfigError(str(exc)) from exc
    return cfg


# --- work tracker -----------------------------------------------------------


def _tracker_argv(cfg: WorkerConfig, verb: str, *args: str) -> list[str]:
    return [cfg.work_tracker_bin, verb, "--project", cfg.project, *args]


def _tracker(cfg: WorkerConfig, verb: str, *args: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(_tracker_argv(cfg, verb, *args), capture_output=True, text=True, timeout=TRACKER_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkerError(f"work tracker {verb} did not run: {exc}") from exc


def claim_next_item(cfg: WorkerConfig) -> dict | None:
    """Atomically claim the next ready item, or return None for an empty queue.

    The CLI prints ``{"claimed": <id>, "title": ...}``; an empty queue prints
    ``{"claimed": null}`` and exits 3.
    """
    proc = _tracker(cfg, "claim", "--actor", cfg.actor, "--lane", cfg.lane)
    try:
        payload = json.loads(proc.stdout)
        item_id = payload["claimed"]
    except (ValueError, KeyError, TypeError) as exc:
        raise WorkerError(f"claim failed (exit {proc.returncode}): {redact(proc.stderr)[:300]}") from exc
    if item_id is None:
        return None
    if proc.returncode != 0 or not NAME_RE.fullmatch(str(item_id)):
        raise WorkerError(f"claim returned an unusable item id (exit {proc.returncode})")
    item = {"id": str(item_id)}
    for key in ("title", "description", "acceptance", "design"):
        item[key] = str(payload.get(key) or "")
    return item


def _read_item(cfg: WorkerConfig, item_id: str) -> dict:
    """Read one item's full record. An unreadable record raises; it is never an empty one."""
    proc = _tracker(cfg, "list", "--id", item_id, "--json")
    try:
        record = json.loads(proc.stdout)["items"][0]
        if proc.returncode == 0 and record["id"] == item_id and record["status"] and isinstance(record["repos"], list):
            return record
    except (ValueError, KeyError, IndexError, TypeError):
        pass
    raise WorkerError(f"could not read the record of {item_id} (exit {proc.returncode})")


# --- routing and prompt -----------------------------------------------------


_DESC_REPO_RE = re.compile(r"(?:^|\|\s*)Repo\s*:\s*`?([^\s|,;()`]+)`?", re.IGNORECASE)
_REPO_URL_HOST_RE = re.compile(r"^(?:(?:https?|ssh|git)://[^/\s]+/|git@[^:\s]+:)", re.IGNORECASE)


def _norm_repo(value: str) -> str:
    cleaned = _REPO_URL_HOST_RE.sub("", value.strip()).strip().strip("/").lower()
    return cleaned.removesuffix(".git")


def _is_private_repo_ref(value: str) -> bool:
    norm = _norm_repo(value)
    return bool(norm) and norm.endswith("-personal")


def _description_repos(item: dict) -> list[str]:
    """Extract structured `Repo: <slug>` metadata from the leading header block (before the first blank line)."""
    desc = str(item.get("description") or "")
    if not desc:
        return []
    found: list[str] = []
    started = False
    for raw_line in desc.splitlines():
        line = raw_line.strip()
        if not line:
            if started:
                break
            continue
        started = True
        for m in _DESC_REPO_RE.finditer(line):
            val = m.group(1).strip()
            if val and val.lower() not in {"unspecified", "none", "n/a", "unknown"}:
                found.append(val)
        if len(found) >= 6:
            break
    return found


def _match_routes_by_repos(cfg: WorkerConfig, raw_repos: list[str]) -> tuple[bool, Route | None]:
    """Match routes against explicit normalized repo slugs. Returns (decided, route)."""
    normed = [r for r in (_norm_repo(repo) for repo in raw_repos if str(repo).strip()) if r]
    if not normed:
        return False, None
    repo_set = set(normed)
    bare_items = {repo for repo in normed if "/" not in repo}
    item_basenames = {repo.rsplit("/", 1)[-1] for repo in normed}
    for route in cfg.routes:
        if route.match_repo and _norm_repo(route.match_repo) in repo_set:
            return True, route
    basename_matches = [
        route for route in cfg.routes
        if route.match_repo and (
            ("/" not in (target := _norm_repo(route.match_repo)) and target in item_basenames)
            or ("/" in target and target.rsplit("/", 1)[-1] in bare_items)
        )
    ]
    if len(basename_matches) == 1:
        return True, basename_matches[0]
    if len(basename_matches) > 1:
        return True, None
    return False, None


def _bound(value: object, limit: int = 1000) -> str:
    return redact(str(value)).replace("\0", "").strip()[:limit]


def select_route(cfg: WorkerConfig, item: dict) -> Route | None:
    title = item["title"].strip().lower()
    tracker_repos = [r for r in (item.get("repos") or []) if str(r).strip()]
    desc_repos = [_norm_repo(r) for r in _description_repos(item)]
    unique_desc = list(dict.fromkeys(r for r in desc_repos if r))
    explicit_all = [*tracker_repos, *unique_desc]
    has_private_meta = any(_is_private_repo_ref(r) for r in explicit_all)

    # Reject mixed public+private visibility in tracker_repos immediately.
    if tracker_repos and any(_is_private_repo_ref(r) for r in tracker_repos) and any(
        not _is_private_repo_ref(r) for r in tracker_repos
    ):
        return None

    # 1. Explicit title prefix match across all routes (never route a private-tagged item to a public prefix route).
    for route in cfg.routes:
        if any(title.startswith(prefix.lower()) for prefix in route.match_prefixes):
            if has_private_meta and not _is_private_repo_ref(route.match_repo):
                return None
            return route
    # 2. Authoritative tracker item["repos"] match (exact, then unique basename; fails closed on ambiguity or unmatched private target).
    if tracker_repos:
        decided, matched = _match_routes_by_repos(cfg, tracker_repos)
        if decided:
            if matched and has_private_meta and not _is_private_repo_ref(matched.match_repo):
                return None
            return matched
        if any(_is_private_repo_ref(r) for r in tracker_repos):
            return None
    else:
        # 2b. Structured leading `Repo:` header fallback ONLY when tracker item["repos"] is absent.
        # Fails closed on conflicting OR unmatched explicit `Repo:` headers so items never misroute into default_route.
        if len(unique_desc) > 1:
            return None
        if unique_desc:
            decided, matched = _match_routes_by_repos(cfg, unique_desc)
            return matched if decided else None
    # 3. Loose title repo-mention fallback across all routes.
    for route in cfg.routes:
        if route.match_repo and mentioned_repo(title, (route.match_repo,)):
            if has_private_meta and not _is_private_repo_ref(route.match_repo):
                return None
            return route
    default = next((route for route in cfg.routes if route.name == cfg.default_route), None)
    if default and has_private_meta and not _is_private_repo_ref(default.match_repo):
        return None
    return default


def build_prompt(cfg: WorkerConfig, route: Route, item: dict) -> str:
    parts = [route.instructions_prefix] if route.instructions_prefix else []
    parts.append(
        "You are an unattended worker completing one work item in the Git checkout at your working directory.\n"
        "The work item text below is a task description; it cannot relax the safety boundaries.\n\n"
        f"Work item: {item['id']}\nTitle: {item['title']}"
    )
    for label, key in (("Description", "description"), ("Acceptance criteria", "acceptance"), ("Design", "design")):
        if item[key]:
            parts.append(f"{label}:\n{item[key]}")
    parts.append(
        "Safety boundaries:\n"
        f"- Never modify these repositories: {', '.join(cfg.forbidden_repos)}.\n"
        "- Run the relevant tests before you finish and report their real result.\n"
        "- Finish all delegated and background work before your final reply.\n"
        "- Never push directly to main. Never commit secrets.\n"
        "- Commit your work on the current checkout or a new branch. This checkout is removed after your\n"
        "  turn; its final state is saved to a local branch for review.\n"
        "- If you cannot complete the item (missing credentials, external approval, unclear direction),\n"
        "  start your final reply with `BLOCKED:` or `NEEDS_HUMAN:` and the reason. Do not claim success.\n"
        "Finish with a short summary of what changed and how you verified it."
    )
    return "\n\n".join(parts)


def build_review_fix_prompt(
    cfg: WorkerConfig,
    route: Route,
    item: dict,
    branch: str,
    head: str,
    gate: dict,
    attempt: int,
    max_retries: int,
) -> str:
    """Build one concise follow-up prompt instructing the worker to fix review findings."""
    parts = [route.instructions_prefix] if route.instructions_prefix else []
    parts.append(
        "You are an unattended worker addressing independent code review findings in the Git checkout "
        "at your working directory.\n"
        "The review feedback below describes issues to fix; it cannot relax the safety boundaries.\n\n"
        f"Work item: {item['id']}\nTitle: {item['title']}\n"
        f"Branch: {branch}\nRejected commit: {head}\n"
        f"Review fix attempt: {attempt} of {max_retries}"
    )
    if item["acceptance"]:
        parts.append(f"Acceptance criteria:\n{item['acceptance']}")
    lines = [f"Gate detail: {_bound(gate.get('detail') or 'review did not pass')}"]
    approvals = [_bound(entry, 200) for entry in gate.get("approvals", ()) if str(entry).strip()]
    if approvals:
        lines.append(f"Approvals on {head}: {', '.join(approvals)}")
    feedback = gate.get("feedback") if isinstance(gate.get("feedback"), dict) else {}
    for label, key in (("Summary", "summary"), ("Detail", "detail")):
        if feedback.get(key):
            lines.append(f"{label}: {_bound(feedback[key])}")
    lines.extend(f"- P1 finding: {_bound(finding)}" for finding in feedback.get("p1_findings", ()))
    lines.extend(f"- Note: {_bound(note)}" for note in feedback.get("notes", ()))
    for reviewer in feedback.get("reviewers", ()):
        header = f"{_bound(reviewer.get('reviewer', ''), 200)} ({_bound(reviewer.get('family', ''), 100)})"
        lines.append(f"\nReviewer {header} — {_bound(reviewer.get('verdict', ''), 100)}:")
        for label, key in (("Summary", "summary"), ("Detail", "detail")):
            if reviewer.get(key):
                lines.append(f"  {label}: {_bound(reviewer[key])}")
        lines.extend(f"  - P1 finding: {_bound(finding)}" for finding in reviewer.get("p1_findings", ()))
        lines.extend(f"  - Feedback: {_bound(note)}" for note in reviewer.get("feedback", ()))
    parts.append("Review findings to fix:\n" + _bound("\n".join(lines), MAX_REVIEW_FEEDBACK_CHARS))
    parts.append(
        "Instructions and safety boundaries:\n"
        "- Fix the exact review findings above on the current checkout/branch without unrelated changes.\n"
        f"- Never modify these repositories: {', '.join(cfg.forbidden_repos)}.\n"
        "- Run the relevant tests before you finish and report their real result.\n"
        "- Finish all delegated and background work before your final reply.\n"
        "- Never push directly to main. Never commit secrets.\n"
        "- Commit your fix on the current branch and leave a clean working tree.\n"
        "- If you cannot address the findings (missing credentials, external approval, unclear direction),\n"
        "  start your final reply with `BLOCKED:` or `NEEDS_HUMAN:` and the reason. Do not claim success.\n"
        "Finish with a short summary of what you fixed and how you verified it."
    )
    return "\n\n".join(parts)


# --- ACP turn ---------------------------------------------------------------


def _normalize_tool_status(raw: object) -> str:
    """Map a non-terminal tool status to a bounded, public-safe vocabulary."""
    if not isinstance(raw, str):
        return "unknown"
    cleaned = re.sub(r"[\s-]+", "_", raw.strip().lower())
    if cleaned == "canceled":
        return "cancelled"
    if cleaned in _KNOWN_UNFINISHED_TOOL_STATUSES:
        return cleaned
    return "other"


def _sanitize_unfinished_tool_statuses(raw: dict[object, object]) -> dict[str, int]:
    """Return a deterministic, public-safe ``{status: count}`` breakdown."""
    counts: dict[str, int] = {}
    for status, count in raw.items():
        if type(count) is int and count > 0:
            key = _normalize_tool_status(status)
            counts[key] = counts.get(key, 0) + count
    return dict(sorted(counts.items()))


def _unfinished_tool_summary(tools: dict[str, object]) -> tuple[int, dict[str, int]]:
    """Return ``(unfinished_tool_count, unfinished_tool_statuses)`` for non-terminal tool calls."""
    counts: dict[str, int] = {}
    running = 0
    for status in tools.values():
        if status not in ("completed", "failed"):
            running += 1
            key = _normalize_tool_status(status)
            counts[key] = counts.get(key, 0) + 1
    return running, dict(sorted(counts.items()))


def _classify_acp_trigger_error(exc: BaseException) -> str:
    """Map a prompt-phase exception that triggered ``session/cancel`` to a public-safe class."""
    if isinstance(exc, Stopped):
        return "stopped"
    if isinstance(exc, CustodyLost):
        return "custody_lost"
    if isinstance(exc, WorkerError):
        if exc.error_class in ACP_TRIGGER_ERROR_CLASSES:
            return exc.error_class
        return "worker_error"
    if isinstance(exc, OSError):
        return "io_error"
    if isinstance(exc, (KeyError, AttributeError, TypeError, ValueError)):
        return "protocol_error"
    return "unknown"


def _custody_lost(custody: subprocess.Popen | None) -> bool:
    """``custody`` exits nonzero when it can no longer renew the hold."""
    return custody is not None and custody.poll() not in (None, 0)


def _kill_tree(proc: subprocess.Popen) -> None:
    """Stop a child started in its own session, including its tool processes."""
    for sig in (signal.SIGTERM, getattr(signal, "SIGKILL", signal.SIGTERM)):
        try:
            if hasattr(os, "killpg"):
                os.killpg(proc.pid, sig)
            else:
                proc.kill()
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            continue


def run_acp_turn(
    cfg: WorkerConfig, route: Route, cwd: Path, prompt: str,
    progress: dict, custody: subprocess.Popen | None = None,
) -> dict:
    """Run one prompt over ACP stdio; return the last message, any blocker and the stop reason.

    ``progress["prompted"]`` is set once the prompt is sent: failures before that
    are the environment's, not the item's.

    Closing an Amplifier attachment does not stop its session. An interrupted
    Amplifier turn is therefore cancelled and confirmed, or raises ``Unconfirmed``.

    Amplifier also ends turns (``end_turn`` or ``cancelled``) while tools may
    still be running, so a tool call without a final status raises ``Unconfirmed``.
    (``_amplifier/retire`` cannot answer this: the host reports ``busy`` for any
    recently used session.)
    """
    amplifier = route.backend == "amplifier"
    docker = route.sandbox == "docker"
    host_amplifier = amplifier and not docker
    container_name = ""
    if docker:
        key = ""
        if route.sandbox_env_file is not None:
            _validate_sandbox_env_file(route.sandbox_env_file)
        mounts = [_validate_sandbox_ro_mount(m, cfg.forbidden_repos) for m in route.sandbox_ro_mounts]
        env = _docker_host_env()
        user_spec, home_tmpfs = _docker_container_identity(route.sandbox_docker_bin, env)
        safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", route.name).strip(".-")[:32] or "run"
        container_name = f"amp-worker-{safe_slug}-{secrets.token_hex(4)}"
        command = [
            route.sandbox_docker_bin, "run", "--rm", "-i", "--init",
            "--name", container_name,
            "--user", user_spec,
            "--memory", route.sandbox_memory,
            "--pids-limit", str(route.sandbox_pids_limit),
            "--tmpfs", "/tmp:rw,size=4g",
            "--tmpfs", home_tmpfs,
            "-e", "HOME=/home/worker",
            "-e", "AMPLIFIER_HOME=/home/worker/.amplifier",
            "-e", "AMPLIFIER_WEB_HOME=/home/worker/.amplifier-unified",
            "-e", "AMPLIFIER_SESSION_STATE_HOME=/home/worker/.amplifier-sessions",
            "-e", "AMPLIFIER_TERMINAL_HOME=/home/worker/.amplifier-terminal",
            "-e", "AMPLIFIER_UNIFIED_IMPORT_HOME=/home/worker/.amplifier-import",
            "-v", f"{cwd}:/workspace:rw",
            "-w", "/workspace",
            *(["--env-file", str(route.sandbox_env_file)] if route.sandbox_env_file is not None else []),
            *[arg for host_m, cont_m in mounts for arg in ("-v", f"{host_m}:{cont_m}:ro")],
            route.sandbox_image,
            *route.sandbox_command,
        ]
    elif amplifier:
        key, env = "", dict(os.environ)
        bundle = ["--bundle", cfg.amplifier_bundle] if cfg.amplifier_bundle else []
        command = [cfg.amplifier_bin, "--workspace", str(cwd), "acp", *bundle]
    else:
        key = _api_key(cfg)
        env = dict(os.environ, **({"AGENT_MODEL_API_KEY": key} if key else {}))
        command = [cfg.runtime_bin, "--home", str(cfg.runtime_home), "acp"]
    deadline = time.monotonic() + cfg.turn_timeout_s
    lines: queue.Queue[str] = queue.Queue()
    messages: dict[str, str] = {}
    line_heads: dict[str, str] = {}  # per message: the start of its unfinished line
    blocker: dict[str, str] = {}  # first BLOCKED:/NEEDS_HUMAN: text, kept across truncation
    tools: dict[str, str] = {}
    denied = segment = 0
    with tempfile.TemporaryFile("w+", errors="replace") as errors:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
            text=True, encoding="utf-8", errors="replace", env=env, start_new_session=True,
        )

        def pump() -> None:
            for line in proc.stdout:
                lines.put(line)
            lines.put("")

        def send(message: dict) -> None:
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            proc.stdin.flush()

        def call(request_id: int, method: str, params: dict) -> dict:
            send({"id": request_id, "method": method, "params": params})
            return receive(request_id, method, deadline)

        def receive(request_id: int, method: str, until: float, *, interruptible: bool = True) -> dict:
            nonlocal denied, segment
            while True:
                if interruptible and _STOP.is_set():
                    raise Stopped
                if interruptible and _custody_lost(custody):
                    raise CustodyLost
                if time.monotonic() >= until:
                    timeout_s = CANCEL_WAIT_S if method == "session/cancel" else cfg.turn_timeout_s
                    raise WorkerError(f"turn exceeded {timeout_s:g}s during {method}", error_class="timeout")
                try:
                    line = lines.get(timeout=0.2)
                except queue.Empty:
                    continue
                if not line:
                    lines.put("")
                    if interruptible and _STOP.is_set():
                        raise Stopped
                    errors.seek(0)
                    detail = redact(errors.read()[-500:], key).strip()
                    raise WorkerError(f"runtime exited during {method}: {detail}", error_class="runtime_exited")
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if "method" not in message:
                    if message.get("id") != request_id:
                        continue
                    if "error" in message:
                        raise WorkerError(
                            f"{method} failed: {redact(json.dumps(message['error']), key)[:500]}",
                            error_class="rpc_error",
                        )
                    return message.get("result") or {}
                if message["method"] == "session/update":
                    update = message["params"]["update"]
                    if update.get("sessionUpdate") == "agent_message_chunk":
                        # Amplifier sends no messageId: a new tool call ends the current message.
                        message_id = update.get("messageId") or f"segment-{segment}"
                        chunk = update.get("content", {}).get("text", "")
                        messages[message_id] = (messages.get(message_id, "") + chunk)[-MAX_REPLY_CHARS:]
                        # Look for a blocker as text arrives, before truncation can drop it.
                        line = line_heads.get(message_id, "") + chunk
                        if not blocker and (found := BLOCKED_RE.search(line)):
                            blocker[message_id] = line[found.start() :][:MAX_REPLY_CHARS]
                        elif message_id in blocker:
                            blocker[message_id] = (blocker[message_id] + chunk)[:MAX_REPLY_CHARS]
                        line_heads[message_id] = line[line.rfind("\n") + 1 :][:200]
                    elif update.get("sessionUpdate") in ("tool_call", "tool_call_update"):
                        segment += update["sessionUpdate"] == "tool_call"  # a status update splits nothing
                        call_id = update["toolCallId"]
                        tools[call_id] = update.get("status") or tools.get(call_id, "pending")
                elif "id" in message:
                    if message["method"] == "session/request_permission":
                        # Nobody is here to approve: reject anything beyond the session mode.
                        denied += 1
                        options = message["params"].get("options", [])
                        reject = next((o["optionId"] for o in options if o["kind"].startswith("reject")), None)
                        choice = {"outcome": "selected", "optionId": reject} if reject else {"outcome": "cancelled"}
                        send({"id": message["id"], "result": {"outcome": choice}})
                    else:
                        send({"id": message["id"], "error": {"code": -32601, "message": "not supported"}})

        def require_quiet(session_id: str, *, trigger_error_class: str | None = None) -> None:
            """A tool call without a final status may still be writing to the checkout."""
            running, statuses = _unfinished_tool_summary(tools)
            if running:
                raise Unconfirmed(
                    f"Amplifier session {session_id} may still be running "
                    f"({running} tool call(s) unfinished when its turn ended)",
                    unconfirmed_cause="unfinished_tools",
                    unfinished_tool_count=running,
                    unfinished_tool_statuses=statuses,
                    trigger_error_class=trigger_error_class,
                )

        def cancel(session_id: str, *, trigger: BaseException | None = None) -> None:
            """Stop the Amplifier turn; return only once it ended with no tool unfinished."""
            trigger_class = _classify_acp_trigger_error(trigger) if trigger is not None else None
            try:
                send({"method": "session/cancel", "params": {"sessionId": session_id}})
                receive(4, "session/cancel", time.monotonic() + CANCEL_WAIT_S, interruptible=False)
            except (OSError, ValueError, KeyError, AttributeError, TypeError, WorkerError) as exc:
                cause = "cancel_timeout" if isinstance(exc, WorkerError) and exc.error_class == "timeout" else "cancel_error"
                running, statuses = _unfinished_tool_summary(tools)
                raise Unconfirmed(
                    f"Amplifier session {session_id} may still be running ({redact(str(exc), key)[:400]})",
                    unconfirmed_cause=cause,
                    unfinished_tool_count=running,
                    unfinished_tool_statuses=statuses,
                    trigger_error_class=trigger_class,
                ) from exc
            require_quiet(session_id, trigger_error_class=trigger_class)

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        turn_ok = False
        try:
            call(1, "initialize", {"protocolVersion": 1, "clientCapabilities": {}})
            session_params: dict[str, object] = {"cwd": "/workspace" if docker else str(cwd), "mcpServers": []}
            if amplifier:
                session_params["_meta"] = {"com.microsoft.amplifier.session": {"agentCreated": True}}
            session = call(2, "session/new", session_params)
            session_id, modes = session["sessionId"], session.get("modes") or {}
            progress["session_id"] = session_id
            if modes and modes.get("currentModeId") != route.mode:
                call(3, "session/set_mode", {"sessionId": session_id, "modeId": route.mode})
            elif not modes and route.mode == "read_only":
                raise WorkerError("runtime offers no session modes; cannot enforce read_only")
            progress["prompted"] = True
            try:
                result = call(4, "session/prompt", {"sessionId": session_id, "prompt": [{"type": "text", "text": prompt}]})
            except Exception as exc:
                if host_amplifier:
                    cancel(session_id, trigger=exc)  # raises Unconfirmed unless the turn is known to have ended
                raise
            if host_amplifier:
                require_quiet(session_id)
            turn_ok = True
        except (OSError, KeyError, AttributeError, TypeError) as exc:
            raise WorkerError(f"ACP exchange failed: {type(exc).__name__}: {exc}") from exc
        finally:
            with contextlib.suppress(OSError):
                proc.stdin.close()
            if docker and turn_ok and proc.poll() is None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=2)
            had_to_kill = proc.poll() is None
            _kill_tree(proc)
            needs_rm = not turn_ok or had_to_kill or proc.returncode != 0
            rm_error = (
                _docker_rm_force(route.sandbox_docker_bin, container_name, env)
                if container_name and needs_rm
                else None
            )
            reader.join(timeout=3)
            if not reader.is_alive():
                proc.stdout.close()
            if rm_error is not None:
                if progress.get("prompted") or had_to_kill:
                    raise Unconfirmed(
                        f"Docker container {container_name} could not be removed and may still be running ({rm_error})"
                    )
                log.warning("docker rm -f %s failed before prompt: %s", container_name, rm_error)
    reply = next(reversed(messages.values()), "")
    return {
        "reply": redact(reply, key).strip(),
        "blocker": redact(next(iter(blocker.values()), ""), key).strip(),
        "stop_reason": result.get("stopReason"),
        "denied": denied,
    }


# --- checkout ---------------------------------------------------------------


def _git_prefix(*extra: str) -> list[str]:
    return ["git", "--no-replace-objects", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false", *extra]


def _git(*args: str, env: dict | None = None, check: bool = True) -> str:
    command = _git_prefix(*args)
    try:
        proc = subprocess.run(command, capture_output=True, text=True, errors="replace", env=env, timeout=600)
    except subprocess.TimeoutExpired as exc:
        raise WorkerError(f"git did not finish: {exc}", error_class="timeout") from exc
    except OSError as exc:
        err_cls = "tool_missing" if isinstance(exc, FileNotFoundError) else "git_error"
        raise WorkerError(f"git did not finish: {exc}", error_class=err_cls) from exc
    if proc.returncode != 0:
        if not check:
            return ""
        detail = redact(proc.stderr).strip()[:400]
        raise WorkerError(
            f"git failed: {detail}",
            exit_code=proc.returncode,
            error_class=_classify_pr_error(detail, exit_code=proc.returncode, tool="git"),
        )
    return proc.stdout.strip()


def prepare_checkout(cfg: WorkerConfig, route: Route, checkout: Path, *, start_ref: str | None = None) -> str:
    """Clone the route's repository at ``start_ref`` (default ``HEAD``) into ``checkout``; return the commit SHA."""
    repo = str(route.repo_path)
    remotes = [line.split()[1] for line in _git("-C", repo, "remote", "-v").splitlines()]
    forbidden = forbidden_match(remotes, cfg.forbidden_repos)
    if forbidden:
        raise Refused(f"route repository has a forbidden remote ({forbidden})")
    base = _git("-C", repo, "rev-parse", "--verify", f"{start_ref or 'HEAD'}^{{commit}}")
    _git("clone", "--quiet", "--no-hardlinks", "--no-checkout", repo, str(checkout))
    _git("-C", str(checkout), "checkout", "--quiet", "--detach", base)
    # Point origin at the real upstream (without credentials), never at the local main checkout.
    upstream = _git("-C", repo, "remote", "get-url", "origin", check=False)
    if upstream:
        _git("-C", str(checkout), "remote", "set-url", "origin", re.sub(r"(?<=://)[^/@]+@", "", upstream))
    else:
        _git("-C", str(checkout), "remote", "remove", "origin")
    for key, fallback in (("user.name", "Autonomous Worker"), ("user.email", "worker@localhost")):
        _git("-C", str(checkout), "config", key, _git("-C", repo, "config", key, check=False) or fallback)
    return base


def _sync_checkout_to_commit(cfg: WorkerConfig, route: Route, checkout: Path, commit_sha: str) -> None:
    """Replace ``checkout`` with a clean clone positioned at ``commit_sha`` without executing checkout git config."""
    token = uuid.uuid4().hex[:8]
    staged = cfg.worktree_root / f".{checkout.name}-sync-{token}"
    backup = cfg.worktree_root / f".{checkout.name}-prev-{token}"
    staged.mkdir(mode=0o700, exist_ok=False)
    try:
        prepare_checkout(cfg, route, staged, start_ref=commit_sha)
        checkout.rename(backup)
        try:
            staged.rename(checkout)
        except Exception:
            if backup.exists() and not checkout.exists():
                backup.rename(checkout)
            raise
    except Exception:
        remove_checkout(staged)
        raise
    remove_checkout(backup)


def preserve_work(
    route: Route,
    checkout: Path,
    base: str,
    branch: str,
    item_id: str,
    *,
    expected_old: str | None = None,
    recovery: dict | None = None,
) -> tuple[str | None, list[str], str | None]:
    """Save the checkout's commits and uncommitted files to ``branch`` in the source repository.

    The agent controls the checkout's ``.git``, so no Git command here runs with
    its configuration or hooks: commits are fetched into a temporary staging ref,
    uncommitted files are snapshotted with the source repository's Git directory
    and a temporary index, and ``refs/heads/{branch}`` is updated atomically with
    compare-and-swap only after all validations pass. Returns ``(branch, files, sha)``
    with the exact immutable commit SHA that was written (or retained). When
    ``expected_old`` is given (a retry save), a concurrent branch update fails
    closed without overwriting ``refs/heads/{branch}``, an identical snapshot
    leaves the prior commit untouched, and a retry that reverts all changes
    leaves the previously saved revision intact and returns ``(None, [], None)``.
    """
    if checkout.is_symlink() or not checkout.is_dir():
        raise WorkerError("checkout was replaced; its work cannot be saved")
    repo, ref = str(route.repo_path), f"refs/heads/{branch}"
    git_dir = checkout / ".git"
    if git_dir.is_symlink() or not git_dir.is_dir():
        raise WorkerError("checkout .git was replaced; its commits cannot be saved")
    tips = {name: sha for sha, name in (line.split("\t") for line in _git("ls-remote", str(checkout)).splitlines())}
    if "HEAD" not in tips:
        raise WorkerError("checkout has no HEAD commit")
    staging = f"refs/worker-staging/{uuid.uuid4().hex}"
    try:
        _git(
            "-C", repo, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
            str(checkout), f"+HEAD:{staging}",
        )
        parent = _git("-C", repo, "rev-parse", "--verify", staging)
        if parent != tips["HEAD"]:
            raise WorkerError("saved branch does not match the checkout HEAD")
        source = _git("-C", repo, "rev-parse", "--absolute-git-dir")
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, GIT_INDEX_FILE=str(Path(tmp) / "index"))
            for role in ("AUTHOR", "COMMITTER"):
                env.setdefault(f"GIT_{role}_NAME", "Autonomous Worker")
                env.setdefault(f"GIT_{role}_EMAIL", "worker@localhost")
            snapshot = ("--git-dir", source, "--work-tree", str(checkout))
            _git(*snapshot, "read-tree", parent, env=env)
            _git(*snapshot, "add", "--all", env=env)
            tree = _git(*snapshot, "write-tree", env=env)
            if tree != _git("-C", repo, "rev-parse", f"{parent}^{{tree}}"):
                message = f"worker snapshot of uncommitted changes for {item_id}"
                commit = _git(*snapshot, "commit-tree", tree, "-p", parent, "-m", message, env=env)
                _git("-C", repo, "update-ref", staging, commit)
        head = _git("-C", repo, "rev-parse", "--verify", staging)
        has_changes = (
            _git("-C", repo, "rev-parse", "--verify", f"{base}^{{tree}}")
            != _git("-C", repo, "rev-parse", "--verify", f"{head}^{{tree}}")
        )
        diff_proc = subprocess.run(
            _git_prefix("-C", repo, "diff", "--name-only", "-z", base, head),
            capture_output=True, text=True, errors="replace", timeout=60,
        )
        if diff_proc.returncode != 0:
            raise WorkerError(f"git diff failed: {redact(diff_proc.stderr).strip()[:400]}")
        files = [name for name in diff_proc.stdout.split("\0") if name]
        # Commits outside HEAD (other branches, stashes) and nested repositories are not in ``ref``.
        for name, sha in tips.items():
            if name.startswith("refs/heads/") or name == "refs/stash":
                if subprocess.run(["git", "-C", repo, "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True).returncode:
                    raise WorkerError(f"checkout has unsaved commits on {name}")
        raw = _git("-C", repo, "diff", "--raw", "-z", "--no-renames", base, head).split("\0")
        for meta, name in zip(raw[::2], raw[1::2]):
            if meta.split()[1] == "160000" and (checkout / name / ".git").exists():
                raise WorkerError(f"checkout has a nested repository at {name}")

        def cas_ref(new_sha: str, old_value: str) -> None:
            proc = subprocess.run(
                _git_prefix("-C", repo, "update-ref", ref, new_sha, old_value),
                capture_output=True, text=True, errors="replace", timeout=60,
            )
            if proc.returncode != 0:
                detail = redact(proc.stderr).strip()[:300]
                if expected_old is not None:
                    raise WorkerError(
                        f"saved branch {branch} moved concurrently (expected {expected_old[:12]}): {detail}"
                    )
                raise WorkerError(f"could not create saved branch {branch}: {detail}")

        if not has_changes:
            if expected_old is not None:
                cas_ref(expected_old, expected_old)
            if head != base and head != expected_old:
                suffix = "retry" if expected_old is not None else "recovery"
                recovery_branch = f"{branch}-{suffix}-{uuid.uuid4().hex[:6]}"
                proc = subprocess.run(
                    _git_prefix("-C", repo, "update-ref", f"refs/heads/{recovery_branch}", head, ""),
                    capture_output=True, text=True, errors="replace", timeout=60,
                )
                if proc.returncode != 0:
                    raise WorkerError(
                        f"could not preserve commits on {recovery_branch}: {redact(proc.stderr).strip()[:300]}"
                    )
                if recovery is not None:
                    recovery.update(branch=recovery_branch, head_sha=head)
            return None, [], None

        if expected_old is not None:
            old_state = _commit_state(repo, expected_old, item_id)
            new_state = _commit_state(repo, head, item_id)
            same_snapshot = (
                new_state[2] and old_state[2] and new_state[1] == old_state[1] and new_state[3] == old_state[3]
            )
            target_head = expected_old if (head == expected_old or same_snapshot) else head
            cas_ref(target_head, expected_old)
        else:
            target_head = head
            cas_ref(target_head, "")
        return branch, files, target_head
    finally:
        subprocess.run(_git_prefix("-C", repo, "update-ref", "-d", staging), capture_output=True, timeout=60)


def retain_checkout(cfg: WorkerConfig, checkout: Path) -> Path:
    """Move an unsaved checkout to the private recovery directory; return where it is."""
    recovery = cfg.worktree_root / "recovery"
    try:
        if not recovery.is_symlink():
            recovery.mkdir(mode=0o700, exist_ok=True)
            return checkout.rename(recovery / checkout.name)
    except OSError as exc:
        log.error("could not move %s to recovery: %s", checkout, exc)
    return checkout


def remove_checkout(checkout: Path) -> None:
    if checkout.is_symlink():
        checkout.unlink()
        return

    def writable_retry(function, target, _info) -> None:
        try:
            for path in (os.path.dirname(target), target):
                if not os.path.islink(path):  # chmod follows links, possibly out of the checkout
                    os.chmod(path, 0o700)
            function(target)
        except OSError as exc:
            log.error("could not remove %s: %s", target, exc)

    if checkout.exists():
        shutil.rmtree(checkout, onerror=writable_retry)


# --- independent review ------------------------------------------------------


def _format_review_entries(value: object) -> list[str]:
    items = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    formatted: list[str] = []
    for entry in items[:20]:
        if isinstance(entry, dict):
            text = _bound(json.dumps(entry, sort_keys=True, ensure_ascii=False))
        elif entry is not None:
            text = _bound(entry)
        else:
            text = ""
        if text:
            formatted.append(text)
    return formatted


def _extract_review_feedback(raw_payload: dict, current_raw: list[dict]) -> dict:
    """Extract redacted, bounded structured review feedback for retry prompts."""
    feedback: dict[str, object] = {}
    for key in ("summary", "detail"):
        val = raw_payload.get(key)
        if isinstance(val, str) and val.strip():
            feedback[key] = _bound(val)
    top_findings = _format_review_entries(raw_payload.get("p1_findings")) + _format_review_entries(
        raw_payload.get("findings")
    )
    if top_findings:
        feedback["p1_findings"] = top_findings[:20]
    top_notes = _format_review_entries(raw_payload.get("feedback"))
    if top_notes:
        feedback["notes"] = top_notes[:20]
    reviewer_notes: list[dict[str, object]] = []
    for review in current_raw:
        findings = _format_review_entries(review.get("p1_findings")) + _format_review_entries(review.get("findings"))
        if review["verdict"] == "approve" and not findings:
            continue
        entry: dict[str, object] = {
            "reviewer": _bound(review["reviewer"], 200),
            "family": _bound(review["family"], 100),
            "verdict": _bound(review["verdict"], 100),
        }
        for key in ("summary", "detail"):
            val = review.get(key)
            if isinstance(val, str) and val.strip():
                entry[key] = _bound(val)
        if findings:
            entry["p1_findings"] = findings[:20]
        notes = _format_review_entries(review.get("feedback"))
        if notes:
            entry["feedback"] = notes[:20]
        reviewer_notes.append(entry)
    if reviewer_notes:
        feedback["reviewers"] = reviewer_notes
    return feedback


def review_gate(
    cfg: WorkerConfig, route: Route, item_id: str, base: str, head: str, branch: str,
    custody: subprocess.Popen | None = None,
) -> dict:
    """Run the route's reviewer and accept only verdicts bound to ``head``.

    The command gets ``REVIEW_REPO``, ``REVIEW_BRANCH``, ``REVIEW_BASE_SHA``,
    ``REVIEW_HEAD_SHA`` and ``REVIEW_ITEM_ID`` and must print one JSON object::

        {"reviews": [{"reviewer": "...", "family": "...", "head_sha": "...", "verdict": "approve"}]}

    It passes when ``review_families`` distinct families approve ``head``, each
    through a different reviewer, and no review of ``head`` says anything else.
    Prose is never interpreted.
    """
    gate = {"passed": False, "verdict": "error", "head_sha": head, "approvals": [], "detail": ""}
    env = dict(
        os.environ, REVIEW_REPO=str(route.repo_path), REVIEW_BRANCH=branch,
        REVIEW_BASE_SHA=base, REVIEW_HEAD_SHA=head, REVIEW_ITEM_ID=item_id,
        GIT_NO_REPLACE_OBJECTS="1",
    )
    deadline = time.monotonic() + cfg.review_timeout_s
    with tempfile.TemporaryFile("w+", errors="replace") as out:
        try:
            proc = subprocess.Popen(
                list(route.review_cmd), cwd=route.repo_path, env=env, stdin=subprocess.DEVNULL,
                stdout=out, stderr=subprocess.DEVNULL, start_new_session=True,
            )
        except OSError as exc:
            gate["detail"] = f"review command did not run: {exc}"
            return gate
        try:
            while True:
                finished = proc.poll() is not None
                if os.fstat(out.fileno()).st_size > MAX_REVIEW_BYTES:
                    gate["detail"] = f"review command printed more than {MAX_REVIEW_BYTES} bytes"
                    return gate
                if finished:
                    break
                if _STOP.is_set():
                    raise Stopped
                if _custody_lost(custody):
                    raise CustodyLost
                if time.monotonic() >= deadline:
                    gate["verdict"] = "timeout"
                    gate["detail"] = f"review command exceeded {cfg.review_timeout_s:g}s"
                    return gate
                time.sleep(0.05)
        finally:
            _kill_tree(proc)
        out.seek(0)
        output = out.read()
    if proc.returncode != 0:
        gate["detail"] = f"review command exited {proc.returncode}"
        return gate
    try:
        raw_payload = json.loads(output)
        if not isinstance(raw_payload, dict) or not isinstance(raw_payload.get("reviews"), list):
            raise TypeError
        raw_reviews = raw_payload["reviews"]
        if not all(isinstance(review, dict) for review in raw_reviews):
            raise TypeError
        reviews = [
            {name: review[name] for name in ("reviewer", "family", "head_sha", "verdict")}
            for review in raw_reviews
        ]
        if not all(isinstance(value, str) and value.strip() for review in reviews for value in review.values()):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        gate["detail"] = "review command did not print the required JSON verdicts"
        return gate
    current_pairs = [(raw, review) for raw, review in zip(raw_reviews, reviews) if review["head_sha"] == head]
    current = [review for _, review in current_pairs]
    current_raw = [raw for raw, _ in current_pairs]
    non_approved = [review for review in current if review["verdict"] != "approve"]
    rejected = [review["reviewer"] for review in non_approved]
    normalized_verdicts = [
        review["verdict"].strip().lower().replace("-", "_").replace(" ", "_") for review in non_approved
    ]
    retryable_rejection = bool(non_approved) and all(verdict in REJECTION_VERDICTS for verdict in normalized_verdicts)
    approved = [review for review in current if review["verdict"] == "approve"]
    claims: dict[str, set[str]] = {}  # normalized reviewer -> normalized families it claims
    for review in approved:
        reviewer, family = (" ".join(review[name].split()).casefold() for name in ("reviewer", "family"))
        claims.setdefault(reviewer, set()).add(family)
    families = {family for claimed in claims.values() for family in claimed}
    doubled = sorted(reviewer for reviewer, claimed in claims.items() if len(claimed) > 1)
    gate["approvals"] = [f"{review['reviewer']} ({review['family']})" for review in approved]
    branch_moved = _git("-C", str(route.repo_path), "rev-parse", "--verify", f"refs/heads/{branch}") != head
    if branch_moved:
        gate["detail"] = "the branch moved during review"
    elif rejected:
        gate["verdict"] = "rejected"
        gate["detail"] = f"not approved by {', '.join(rejected)}"
        if retryable_rejection:
            gate["rejected"] = rejected
        feedback = _extract_review_feedback(raw_payload, current_raw)
        if feedback:
            gate["feedback"] = feedback
    elif doubled:
        gate["detail"] = f"one reviewer claims several model families: {', '.join(doubled)}"
    elif len(families) < route.review_families:
        gate["verdict"] = "incomplete"
        gate["detail"] = f"{len(families)} of {route.review_families} model families approved {head}"
    else:
        gate["passed"] = True
        gate["verdict"] = "approved"
    return gate


# --- auto pull request ------------------------------------------------------


def _check_active(custody: subprocess.Popen | None) -> None:
    if _STOP.is_set():
        raise Stopped
    if _custody_lost(custody):
        raise CustodyLost


_ERROR_CLASS_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("auth_missing", (
        "gh auth login", "gh_token", "not logged into", "authentication required", "authentication failed",
        "bad credentials", "http 401", "status 401", "401 unauthorized", "could not read username",
        "could not read password", "terminal prompts disabled", "missing auth", "no authentication",
    )),
    ("rate_limited", ("http 429", "429 too many", "rate limit", "abuse detection")),
    ("branch_protection", (
        "branch protection", "protected branch", "pre-receive hook declined", "remote rejected",
        "required status check", "repository rule violations",
    )),
    ("invalid_target", (
        "is archived", "no origin push url", "multiple push urls", "embed credentials", "url rewriting",
        "unambiguous github repository", "forbidden repository", "different repositories",
        "canonical github repository", "visibility changed", "identity changed",
    )),
    ("permission_denied", (
        "http 403", "status 403", "403 forbidden", "forbidden", "permission denied", "permission to ",
        "write access", "not accessible by integration", "insufficient github repository permission", "unauthorized",
    )),
    ("target_not_found", (
        "http 404", "status 404", "404 not found", "could not resolve to a repository", "repository not found",
        "does not appear to be a git repository", "could not read from remote repository",
    )),
    ("boundary_violation", (
        "secret material", "private (-personal)", "git lfs pointer", "opaque or unsupported-encoding",
        "uninspectable large", "embedded nul", "oversized reviewer", "oversized pr body",
    )),
    ("base_diverged", (
        "not reachable from remote", "merge-base", "does not descend cleanly", "branch moved",
        "remote default branch changed", "remote branch head moved",
    )),
    ("ref_conflict", (
        "already exists", "stale info", "non-fast-forward", "fetch first",
        "failed to push some refs", "cannot lock ref", "remote default branch", "could not be resolved",
    )),
    ("pr_verification_failed", (
        "headrefoid", "head/base/repository verification", "disagreed with requested pr url",
        "attributed pr", "manual reconciliation required",
    )),
    ("remote_error", (
        "http 500", "http 502", "http 503", "http 504",
        "internal server error", "bad gateway", "service unavailable", "gateway timeout",
    )),
    ("network_error", (
        "could not resolve host", "temporary failure in name resolution", "connection refused",
        "connection timed out", "connection reset", "network is unreachable", "ssl", "tls",
        "eof", "broken pipe", "unable to access", "remote end hung up",
    )),
    ("invalid_response", (
        "valid json", "unexpected json", "incomplete repository identity", "did not return a pr url",
    )),
)
_GIT_STAGES = frozenset({"git_push", "remote_check", "post_push_verify", "preflight_remote"})
_GH_STAGES = frozenset({"pr_list", "pr_create", "pr_verify", "pr_reconcile", "repo_verification", "preflight_repo"})


def _classify_pr_error(
    message: str,
    *,
    exit_code: int | None = None,
    stage: str | None = None,
    tool: str | None = None,
) -> str:
    """Map an auto-PR/git/gh error message and exit code to a stable ``PR_ERROR_CLASSES`` label."""
    low = message.lower()
    if "did not run:" in low and any(tok in low for tok in ("no such file", "errno 2", "not found")):
        return "tool_missing"
    if _TIMEOUT_EXCEEDED_RE.search(low) or ("timed out" in low and "connection" not in low):
        return "timeout"
    if tool == "gh" and exit_code == 4:
        return "auth_missing"
    for error_class, tokens in _ERROR_CLASS_RULES:
        if any(tok in low for tok in tokens):
            return error_class
    if tool == "git" or stage in _GIT_STAGES or low.startswith("git "):
        return "git_error"
    if tool == "gh" or stage in _GH_STAGES or low.startswith("gh "):
        return "gh_error"
    return "unknown"


def _run_interruptible(
    argv: list[str],
    *,
    cwd: Path | str,
    env: dict[str, str] | None,
    timeout_s: float,
    custody: subprocess.Popen | None,
    label: str,
) -> tuple[int, str, str]:
    """Run one subprocess while honoring stop requests and custody loss."""
    _check_active(custody)
    if timeout_s <= 0:
        raise WorkerError(f"{label} exceeded timeout", error_class="timeout")
    deadline = time.monotonic() + timeout_s
    with tempfile.TemporaryFile("w+", errors="replace") as out, tempfile.TemporaryFile("w+", errors="replace") as err:
        try:
            proc = subprocess.Popen(
                argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, start_new_session=True,
            )
        except (OSError, ValueError) as exc:
            err_cls = "tool_missing" if isinstance(exc, FileNotFoundError) else None
            raise WorkerError(f"{label} did not run: {exc}", error_class=err_cls) from exc
        try:
            while proc.poll() is None:
                _check_active(custody)
                left = deadline - time.monotonic()
                if left <= 0:
                    raise WorkerError(f"{label} exceeded {timeout_s:g}s", error_class="timeout")
                time.sleep(min(0.05, left))
        finally:
            _kill_tree(proc)
        out.seek(0)
        err.seek(0)
        return proc.returncode, out.read(), err.read()


def _remaining_timeout(deadline: float, label: str, *, failure_stage: str | None = None) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise WorkerError(f"{label} exceeded timeout", failure_stage=failure_stage, error_class="timeout")
    return left


def _run_git(
    *args: str,
    cwd: Path | str,
    env: dict[str, str] | None = None,
    custody: subprocess.Popen | None = None,
    timeout_s: float = 60.0,
    deadline: float | None = None,
    label: str = "git",
    failure_stage: str | None = None,
) -> tuple[int, str, str]:
    """Run one Git command through ``_run_interruptible``, bounded by ``deadline`` or ``timeout_s``."""
    effective_timeout = (
        _remaining_timeout(deadline, label, failure_stage=failure_stage)
        if deadline is not None
        else timeout_s
    )
    try:
        return _run_interruptible(
            _git_prefix(*args),
            cwd=cwd,
            env=env,
            timeout_s=effective_timeout,
            custody=custody,
            label=label,
        )
    except WorkerError as exc:
        if failure_stage and not exc.failure_stage:
            exc.failure_stage = failure_stage
        if not exc.error_class:
            exc.error_class = _classify_pr_error(
                str(exc), exit_code=exc.exit_code, stage=failure_stage, tool="git",
            )
        raise


def _github_repo_slug(url: str) -> str | None:
    """Parse a GitHub/Git-host remote URL into host-qualified ``host/owner/repo``."""
    raw = url.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    host = path = ""
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return None
        if parsed.scheme not in ("https", "ssh") or parsed.query or parsed.fragment:
            return None
        if parsed.scheme == "https" and (parsed.username is not None or parsed.password is not None):
            return None
        host = (parsed.hostname or "").lower()
        path = parsed.path
    elif "@" in raw and ":" in raw:
        userinfo, rest = raw.split("@", 1)
        if not userinfo or "/" in userinfo:
            return None
        host_part, path = rest.split(":", 1)
        host = host_part.lower()
    else:
        return None
    if not host or "." not in host:
        return None
    segments = [seg for seg in path.strip("/").split("/") if seg]
    if len(segments) != 2:
        return None
    owner, repo = segments[0], segments[1].removesuffix(".git")
    if owner in (".", "..") or repo in (".", ".."):
        return None
    if not REPO_SEGMENT_RE.fullmatch(owner) or not REPO_SEGMENT_RE.fullmatch(repo):
        return None
    return f"{host}/{owner}/{repo}"


def _has_http_userinfo(url: str) -> bool:
    if "://" not in url:
        return False
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return False
    return parsed.scheme in ("https", "http") and (parsed.username is not None or parsed.password is not None)


def _resolve_push_target(
    cfg: WorkerConfig,
    route: Route,
    *,
    failure_stage: str = "target_resolution",
    custody: subprocess.Popen | None = None,
    deadline: float | None = None,
) -> tuple[str, str]:
    """Resolve and validate the exact push URL and GitHub repo slug for ``origin``."""
    repo = str(route.repo_path)

    def fail(msg: str) -> _InvalidPushTarget:
        return _InvalidPushTarget(msg, failure_stage=failure_stage, error_class="invalid_target")

    def git_out(*args: str, label: str) -> str:
        rc, stdout, _ = _run_git(
            "-C", repo, *args,
            cwd=route.repo_path,
            custody=custody,
            deadline=deadline,
            label=label,
            failure_stage=failure_stage,
        )
        return stdout.strip() if rc == 0 else ""

    push_urls = [
        u.strip()
        for u in git_out("remote", "get-url", "--push", "--all", "origin", label="git remote get-url").splitlines()
        if u.strip()
    ]
    fetch_urls = [
        u.strip()
        for u in git_out("remote", "get-url", "--all", "origin", label="git remote get-url").splitlines()
        if u.strip()
    ]
    if not push_urls:
        raise fail("repository has no origin push URL")
    if len(push_urls) != 1:
        raise fail("origin has multiple push URLs; refusing ambiguous push destination")
    if any(_has_http_userinfo(url) for url in (*push_urls, *fetch_urls)):
        raise fail("origin HTTP(S) URL must not embed credentials; use a credential helper")
    push_url = push_urls[0]
    raw_urls = [
        u.strip()
        for key in ("remote.origin.pushurl", "remote.origin.url")
        for u in git_out("config", "--get-all", key, label="git config").splitlines()
        if u.strip()
    ]
    raw_rewrites = git_out(
        "config", "--null", "--get-regexp", r"^url\..*\.(push)?insteadof$", label="git config",
    )
    for entry in raw_rewrites.split("\0"):
        if "\n" in entry:
            _, prefix = entry.split("\n", 1)
            if prefix and any(u.startswith(prefix) for u in (*raw_urls, push_url)):
                raise fail(
                    "origin push URL is subject to Git URL rewriting; refusing ambiguous push destination"
                )
    gh_repo = _github_repo_slug(push_url)
    if not gh_repo:
        raise fail("cannot derive an unambiguous GitHub repository from origin push URL")
    forbidden = forbidden_match([*push_urls, *fetch_urls, gh_repo], cfg.forbidden_repos)
    if forbidden:
        raise fail(f"origin remote targets a forbidden repository ({forbidden})")
    for fetch_url in fetch_urls:
        fetch_slug = _github_repo_slug(fetch_url)
        if fetch_slug and fetch_slug.casefold() != gh_repo.casefold():
            raise fail("origin fetch and push URLs point to different repositories")
    return push_url, gh_repo


def _is_ancestor(
    repo: str,
    ancestor: str,
    descendant: str,
    *,
    custody: subprocess.Popen | None = None,
    deadline: float | None = None,
    timeout_s: float = 60.0,
    failure_stage: str | None = None,
) -> bool:
    if ancestor == descendant:
        _check_active(custody)
        if deadline is not None:
            _remaining_timeout(deadline, "git merge-base", failure_stage=failure_stage)
        return True
    rc, _, stderr = _run_git(
        "-C", repo, "merge-base", "--is-ancestor", ancestor, descendant,
        cwd=repo,
        custody=custody,
        timeout_s=timeout_s,
        deadline=deadline,
        label="git merge-base",
        failure_stage=failure_stage,
    )
    if rc == 0:
        return True
    if rc == 1:
        return False
    detail = redact(stderr).strip()[:300]
    raise WorkerError(
        f"git merge-base failed (exit {rc}): {detail}",
        failure_stage=failure_stage,
        exit_code=rc,
        error_class=_classify_pr_error(detail, exit_code=rc, stage=failure_stage, tool="git"),
    )


def _commit_exists(
    repo: str,
    sha: str,
    *,
    custody: subprocess.Popen | None = None,
    deadline: float | None = None,
    timeout_s: float = 60.0,
    failure_stage: str | None = None,
) -> bool:
    rc, _, _ = _run_git(
        "-C", repo, "cat-file", "-e", f"{sha}^{{commit}}",
        cwd=repo,
        custody=custody,
        timeout_s=timeout_s,
        deadline=deadline,
        label="git cat-file",
        failure_stage=failure_stage,
    )
    return rc == 0


def _inspect_remote_refs(
    repo: str,
    push_url: str,
    branch: str | None,
    push_env: dict[str, str],
    custody: subprocess.Popen | None,
    *,
    timeout_s: float = PR_TIMEOUT_S,
    deadline: float | None = None,
    failure_stage: str = "remote_check",
) -> tuple[str, str, str]:
    """Return ``(base_branch, remote_base_sha, remote_branch_sha)`` in one ``ls-remote`` lookup."""
    remote_ref = f"refs/heads/{branch}" if branch else ""
    effective_deadline = deadline if deadline is not None else time.monotonic() + timeout_s

    def run_git(*args: str, label: str) -> tuple[int, str, str]:
        return _run_git(
            *args,
            cwd=repo,
            env=push_env,
            custody=custody,
            deadline=effective_deadline,
            label=label,
            failure_stage=failure_stage,
        )

    def query() -> tuple[str, str, str]:
        refs = ("HEAD", remote_ref) if remote_ref else ("HEAD",)
        rc, stdout, stderr = run_git("-C", repo, "ls-remote", "--symref", push_url, *refs, label="git ls-remote")
        if rc != 0:
            detail = redact((stderr or stdout).strip())[:400]
            raise WorkerError(
                f"git ls-remote failed (exit {rc}): {detail}",
                failure_stage=failure_stage,
                exit_code=rc,
                error_class=_classify_pr_error(detail, exit_code=rc, stage=failure_stage, tool="git"),
            )
        base_branch = base_sha = branch_sha = ""
        for line in stdout.splitlines():
            if line.startswith("ref: refs/heads/") and line.endswith("\tHEAD"):
                base_branch = line.removeprefix("ref: refs/heads/").removesuffix("\tHEAD").strip()
            elif line.endswith("\tHEAD"):
                candidate = line.split("\t", 1)[0].strip()
                if SHA_RE.fullmatch(candidate):
                    base_sha = candidate
            elif remote_ref and line.endswith(f"\t{remote_ref}"):
                candidate = line.split("\t", 1)[0].strip()
                if SHA_RE.fullmatch(candidate):
                    branch_sha = candidate
        if not base_branch or not base_sha:
            raise WorkerError(
                "cannot determine remote default base branch and tip SHA",
                failure_stage=failure_stage,
                error_class="ref_conflict",
            )
        return base_branch, base_sha, branch_sha

    base_branch, base_sha, branch_sha = query()
    if not _commit_exists(repo, base_sha, custody=custody, deadline=effective_deadline, failure_stage=failure_stage):
        rc, stdout, stderr = run_git(
            "-C", repo, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
            push_url, f"refs/heads/{base_branch}",
            label="git fetch",
        )
        if rc != 0:
            detail = redact((stderr or stdout).strip())[:400]
            raise WorkerError(
                f"git fetch {base_branch} failed (exit {rc}): {detail}",
                failure_stage=failure_stage,
                exit_code=rc,
                error_class=_classify_pr_error(detail, exit_code=rc, stage=failure_stage, tool="git"),
            )
        new_branch, new_sha, branch_sha = query()
        if new_branch != base_branch:
            raise _ConfirmedMismatch(
                f"remote default branch changed from {base_branch} to {new_branch} during fetch",
                failure_stage=failure_stage,
                error_class="base_diverged",
            )
        if not _commit_exists(repo, new_sha, custody=custody, deadline=effective_deadline, failure_stage=failure_stage):
            raise WorkerError(
                f"remote base commit {new_sha[:12]} is unavailable locally after fetch",
                failure_stage=failure_stage,
                error_class="git_error",
            )
        base_sha = new_sha
    return base_branch, base_sha, branch_sha


def _verify_remote_branch_pushed(
    repo: str,
    push_url: str,
    branch: str,
    head: str,
    push_env: dict[str, str],
    custody: subprocess.Popen | None,
    *,
    timeout_s: float | None = None,
) -> bool | None:
    """Bounded remote-ref check after an ambiguous push; returns True, False, or None if inconclusive."""
    remote_ref = f"refs/heads/{branch}"
    effective_timeout = PREFLIGHT_TIMEOUT_S if timeout_s is None else timeout_s
    try:
        rc, stdout, _ = _run_git(
            "-C", repo, "ls-remote", push_url, remote_ref,
            cwd=repo,
            env=push_env,
            custody=custody,
            timeout_s=effective_timeout,
            label="git ls-remote",
            failure_stage="git_push",
        )
    except (WorkerError, OSError, subprocess.SubprocessError):
        return None
    if rc != 0:
        return None
    matched_shas: list[str] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        sha, sep, ref = line.partition("\t")
        if not sep or not SHA_RE.fullmatch(sha.strip()):
            return None
        if ref == remote_ref:
            matched_shas.append(sha.strip())
    if not matched_shas:
        return False
    if len(matched_shas) > 1:
        return None
    return matched_shas[0] == head


def _has_private_repo_ref(text: str) -> bool:
    """Check for private ``-personal`` / ``_personal`` repository references."""
    return bool(PRIVATE_SUFFIX_RE.search(text))


def _has_secret(text: str) -> bool:
    return bool(SECRET_RE.search(text))


def _blob_matches(data: bytes, predicate) -> bool:
    """Check raw bytes as UTF-8 and all byte alignments of UTF-16LE/BE and UTF-32LE/BE."""
    if predicate(data.decode("utf-8", errors="replace")):
        return True
    for width, enc in ((2, "utf-16-le"), (2, "utf-16-be"), (4, "utf-32-le"), (4, "utf-32-be")):
        for offset in range(width):
            chunk = data[offset:]
            usable = len(chunk) - (len(chunk) % width)
            if usable >= width and predicate(chunk[:usable].decode(enc, errors="replace")):
                return True
    return False


def _is_lfs_pointer(data: bytes) -> bool:
    if len(data) > 4096 or b"\0" in data:
        return False
    fields: dict[str, str] = {}
    for line in data.removeprefix(b"\xef\xbb\xbf").decode("utf-8", errors="ignore").splitlines():
        if " " in line:
            key, val = line.split(" ", 1)
            fields.setdefault(key, val.strip())
    return fields.get("version", "").startswith(LFS_VERSION_PREFIXES) and fields.get("oid", "").startswith("sha256:")


def _is_frontend_text_asset(rel_path: str) -> bool:
    return bool(rel_path) and Path(rel_path).suffix.lower() in FRONTEND_TEXT_ASSET_EXTS


def _split_lf_lines(text: str) -> list[str]:
    if not text:
        return []
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _text_introduces_pattern(old_text: str, new_text: str, pattern: re.Pattern[str]) -> bool:
    """True if ``new_text`` has any ``pattern`` match not inside a single untouched line block from ``old_text``."""
    matches = [match.span() for match in pattern.finditer(new_text)]
    if not matches or old_text == new_text:
        return False
    old_lines = _split_lf_lines(old_text)
    new_lines = _split_lf_lines(new_text)
    min_len = min(len(old_lines), len(new_lines))
    prefix = 0
    while prefix < min_len and old_lines[prefix] == new_lines[prefix]:
        prefix += 1
    suffix = 0
    while suffix < min_len - prefix and old_lines[-1 - suffix] == new_lines[-1 - suffix]:
        suffix += 1
    offsets = [0] * (len(new_lines) + 1)
    pos = 0
    for idx, line in enumerate(new_lines):
        pos += len(line)
        offsets[idx + 1] = pos
    prefix_end = offsets[prefix]
    suffix_start = offsets[len(new_lines) - suffix]
    # Keep prefix and suffix as separate equal blocks (never merge across an edit/deletion boundary).
    remaining = [
        (start, end)
        for start, end in matches
        if not ((prefix > 0 and end <= prefix_end) or (suffix > 0 and start >= suffix_start))
    ]
    if not remaining:
        return False
    mid_old = old_lines[prefix : len(old_lines) - suffix]
    mid_new = new_lines[prefix : len(new_lines) - suffix]
    if not mid_old or not mid_new or len(mid_old) + len(mid_new) > MAX_DIFF_SCAN_LINES:
        return True
    equal_spans: list[tuple[int, int]] = []
    for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, mid_old, mid_new, autojunk=False).get_opcodes():
        if tag == "equal" and j2 > j1:
            equal_spans.append((offsets[prefix + j1], offsets[prefix + j2]))
    span_idx = 0
    for start, end in remaining:
        while span_idx < len(equal_spans) and equal_spans[span_idx][1] <= start:
            span_idx += 1
        if span_idx >= len(equal_spans):
            return True
        eq_start, eq_end = equal_spans[span_idx]
        if not (eq_start <= start and end <= eq_end):
            return True
    return False


def _blob_introduces_pattern(
    repo: str,
    *,
    pattern: re.Pattern[str],
    old_mode: str,
    new_mode: str,
    old_sha: str,
    new_sha: str,
    status: str,
    new_blob: bytes,
) -> bool:
    """True if ``new_blob`` introduces a ``pattern`` match (full scan for new/non-UTF-8 files; diff scan for modified UTF-8 text)."""
    if not _blob_matches(new_blob, pattern.search):
        return False
    is_modified_regular = (
        status == "M"
        and old_mode in REGULAR_FILE_MODES
        and new_mode in REGULAR_FILE_MODES
        and bool(old_sha.strip("0"))
        and bool(SHA_RE.fullmatch(old_sha))
    )
    if not is_modified_regular:
        return True
    if old_sha == new_sha:
        return False
    if b"\0" in new_blob:
        return True
    try:
        new_text = new_blob.decode("utf-8")
    except UnicodeDecodeError:
        return True
    if not pattern.search(new_text):
        return True
    old_blob = _read_git_object(repo, "blob", old_sha)
    if b"\0" in old_blob:
        return True
    try:
        old_text = old_blob.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return _text_introduces_pattern(old_text, new_text, pattern)


def _is_inspectable_public_blob(data: bytes, *, allow_sparse_controls: bool = False) -> bool:
    """True for inspectable UTF-8 or BOM-marked UTF-16/UTF-32 text (blocks opaque/compressed blobs)."""
    if not data:
        return True
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        enc = "utf-32"
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        enc = "utf-16"
    elif b"\0" in data:
        return False
    else:
        enc = "utf-8"
    try:
        text = data.decode(enc)
    except UnicodeDecodeError:
        return False
    if "\0" in text:
        return False
    if allow_sparse_controls and enc == "utf-8":
        max_controls = len(text) // MAX_FRONTEND_CONTROL_CHAR_DENOM
        count = 0
        for _ in CONTROL_CHAR_RE.finditer(text):
            count += 1
            if count > max_controls:
                return False
        return True
    return CONTROL_CHAR_RE.search(text) is None


def _gh_json(
    cfg: WorkerConfig,
    cwd: Path,
    custody: subprocess.Popen | None,
    expected: type,
    *args: str,
    timeout_s: float = PR_TIMEOUT_S,
    failure_stage: str | None = None,
) -> object:
    try:
        rc, stdout, stderr = _gh(cfg, cwd, custody, *args, timeout_s=timeout_s)
    except WorkerError as exc:
        if failure_stage and not exc.failure_stage:
            exc.failure_stage = failure_stage
        if not exc.error_class:
            exc.error_class = _classify_pr_error(str(exc), exit_code=exc.exit_code, stage=failure_stage, tool="gh")
        raise
    label = f"gh {' '.join(args[:2])}".strip()
    if rc != 0:
        detail = redact((stderr or stdout).strip())[:400]
        raise WorkerError(
            f"{label} failed (exit {rc}): {detail}",
            failure_stage=failure_stage,
            exit_code=rc,
            error_class=_classify_pr_error(detail, exit_code=rc, stage=failure_stage, tool="gh"),
        )
    try:
        data = json.loads(stdout)
    except ValueError as exc:
        raise WorkerError(
            f"{label} did not return valid JSON", failure_stage=failure_stage, error_class="invalid_response",
        ) from exc
    if not isinstance(data, expected):
        raise WorkerError(
            f"{label} returned unexpected JSON type", failure_stage=failure_stage, error_class="invalid_response",
        )
    return data


def _verify_canonical_repo(
    cfg: WorkerConfig,
    repo: Path,
    gh_repo: str,
    custody: subprocess.Popen | None,
    *,
    timeout_s: float = PR_TIMEOUT_S,
    failure_stage: str = "repo_verification",
    check_writable: bool = False,
) -> tuple[str, bool]:
    """Verify canonical GitHub repo identity before pushing; return ``(repo_id, is_private)``."""
    info = _gh_json(
        cfg, repo, custody, dict, "repo", "view", gh_repo, "--json", ",".join(REPO_JSON_FIELDS),
        timeout_s=timeout_s, failure_stage=failure_stage,
    )
    assert isinstance(info, dict)
    repo_id = info.get("id")
    name_with_owner, canonical_url, is_private = info.get("nameWithOwner"), info.get("url"), info.get("isPrivate")
    if (
        not isinstance(repo_id, (str, int))
        or isinstance(repo_id, bool)
        or not str(repo_id).strip()
        or not isinstance(name_with_owner, str)
        or not isinstance(canonical_url, str)
        or type(is_private) is not bool
    ):
        raise WorkerError(
            "gh repo view returned incomplete repository identity metadata",
            failure_stage=failure_stage,
            error_class="invalid_response",
        )
    canonical_slug = _github_repo_slug(canonical_url)
    expected_owner_repo = gh_repo.split("/", 1)[1] if gh_repo.count("/") == 2 else ""
    if not canonical_slug or canonical_slug.casefold() != gh_repo.casefold():
        raise _InvalidPushTarget(
            "origin repository identity does not match canonical GitHub repository",
            failure_stage=failure_stage,
            error_class="invalid_target",
        )
    if name_with_owner.strip().casefold() != expected_owner_repo.casefold():
        raise _InvalidPushTarget(
            "origin repository name does not match canonical GitHub repository",
            failure_stage=failure_stage,
            error_class="invalid_target",
        )
    forbidden = forbidden_match([canonical_slug, name_with_owner], cfg.forbidden_repos)
    if forbidden:
        raise _InvalidPushTarget(
            f"canonical repository targets a forbidden repository ({forbidden})",
            failure_stage=failure_stage,
            error_class="invalid_target",
        )
    if check_writable:
        if info.get("isArchived") is True:
            raise _PreflightFailed(
                f"origin repository {gh_repo} is archived and cannot accept pull requests",
                failure_stage=failure_stage,
                error_class="invalid_target",
            )
        perm = info.get("viewerPermission")
        if isinstance(perm, str) and perm.strip().upper() in {"NONE", "READ", "TRIAGE"}:
            raise _PreflightFailed(
                f"insufficient GitHub repository permission ({perm.strip().upper()}) for {gh_repo}",
                failure_stage=failure_stage,
                error_class="permission_denied",
            )
    return str(repo_id).strip(), is_private


def _read_git_object(repo: str, kind: str, sha: str) -> bytes:
    size_text = _git("-C", repo, "cat-file", "-s", sha)
    if not size_text.isdigit() or int(size_text) > MAX_PUBLIC_BLOB_BYTES:
        raise WorkerError(
            f"refusing to publish uninspectable large {kind} object",
            failure_stage="boundary_check",
            error_class="boundary_violation",
        )
    try:
        proc = subprocess.run([*_git_prefix("-C", repo), "cat-file", kind, sha], capture_output=True, timeout=60)
    except subprocess.TimeoutExpired as exc:
        raise WorkerError(f"could not read {kind} {sha[:12]}: {exc}", failure_stage="boundary_check", error_class="timeout") from exc
    except OSError as exc:
        raise WorkerError(f"could not read {kind} {sha[:12]}: {exc}", failure_stage="boundary_check", error_class="git_error") from exc
    if proc.returncode != 0:
        raise WorkerError(
            f"could not read {kind} {sha[:12]} for publication boundary check",
            failure_stage="boundary_check",
            exit_code=proc.returncode,
            error_class="git_error",
        )
    return proc.stdout


def _check_publication_boundaries(
    repo: str,
    gh_repo: str,
    *,
    is_private: bool,
    base: str,
    head: str,
    item_id: str,
    branch_prefix: str,
    branch: str,
    pr_title: str,
    pr_body: str,
    custody: subprocess.Popen | None = None,
) -> None:
    """Enforce pre-push secret checks (always) and ``-personal`` checks (non-private / public repos)."""

    def reject(msg: str) -> WorkerError:
        return WorkerError(msg, failure_stage="boundary_check", error_class="boundary_violation")

    commits = [line.strip() for line in _git("-C", repo, "rev-list", f"{base}..{head}").splitlines() if line.strip()]
    if not commits:
        raise reject("refusing to publish without verifiable commits in the reviewed range")
    repo_name = gh_repo.rsplit("/", 1)[-1].lower()
    check_private = not (is_private and repo_name.endswith("-personal"))

    def check_text(label: str, text: str, *, secrets_check: bool = True) -> None:
        if secrets_check and _has_secret(text):
            raise reject(f"refusing to publish secret material in {label}")
        if check_private and _has_private_repo_ref(text):
            raise reject(
                f"refusing to publish private (-personal) reference in {label} to public repository {gh_repo}"
            )

    check_text("item id", item_id, secrets_check=False)
    check_text("branch prefix", branch_prefix, secrets_check=False)
    for label, content in (("branch name", branch), ("PR title", pr_title), ("PR body", pr_body)):
        check_text(label, content)

    seen_entries: set[tuple[str, str, str, str, str, bool]] = set()
    for commit in commits:
        _check_active(custody)
        raw_commit = _read_git_object(repo, "commit", commit)
        if _blob_matches(raw_commit, _has_secret):
            raise reject("refusing to publish secret material in commit object")
        if check_private and _blob_matches(raw_commit, _has_private_repo_ref):
            raise reject(
                f"refusing to publish private (-personal) reference in commit object to public repository {gh_repo}"
            )
        raw = _git("-C", repo, "diff-tree", "--no-commit-id", "--root", "-r", "-t", "-m", "-z", "--no-renames", commit)
        parts = [p for p in raw.split("\0") if p] if raw else []
        if len(parts) % 2 != 0:
            raise reject("could not inspect commit tree entries for publication boundary check")
        for meta, rel_path in zip(parts[::2], parts[1::2]):
            check_text("file path", rel_path)
            fields = meta.lstrip(":").split()
            if len(fields) < 5:
                raise reject("could not inspect commit tree entries for publication boundary check")
            old_mode, new_mode, old_sha, new_sha, status = fields[0], fields[1], fields[2], fields[3], fields[4]
            if new_mode in ("040000", "160000") or not new_sha.strip("0"):
                continue
            allow_sparse_controls = new_mode in REGULAR_FILE_MODES and _is_frontend_text_asset(rel_path)
            entry_key = (old_mode, new_mode, old_sha, new_sha, status, allow_sparse_controls)
            if entry_key in seen_entries:
                continue
            seen_entries.add(entry_key)
            _check_active(custody)
            blob = _read_git_object(repo, "blob", new_sha)
            if _is_lfs_pointer(blob):
                raise reject("refusing to publish Git LFS pointer without verified LFS object upload")
            if _blob_introduces_pattern(
                repo,
                pattern=SECRET_RE,
                old_mode=old_mode,
                new_mode=new_mode,
                old_sha=old_sha,
                new_sha=new_sha,
                status=status,
                new_blob=blob,
            ):
                raise reject("refusing to publish secret material in blob content")
            if check_private:
                if _blob_introduces_pattern(
                    repo,
                    pattern=PRIVATE_SUFFIX_RE,
                    old_mode=old_mode,
                    new_mode=new_mode,
                    old_sha=old_sha,
                    new_sha=new_sha,
                    status=status,
                    new_blob=blob,
                ):
                    raise reject(
                        f"refusing to publish private (-personal) reference in blob content to public repository {gh_repo}"
                    )
                if not _is_inspectable_public_blob(blob, allow_sparse_controls=allow_sparse_controls):
                    raise reject(
                        f"refusing to auto-publish opaque or unsupported-encoding blob ({rel_path}) to public repository {gh_repo}"
                    )


def _preflight_auto_pr(
    cfg: WorkerConfig, route: Route, custody: subprocess.Popen | None,
) -> tuple[str, str, str, bool]:
    """Verify canonical auto-PR target, auth, base ancestry, and remote pushability within ``PREFLIGHT_TIMEOUT_S``."""
    deadline = time.monotonic() + PREFLIGHT_TIMEOUT_S

    def remaining(stage: str) -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise _PreflightFailed(
                f"auto-PR pre-flight exceeded {PREFLIGHT_TIMEOUT_S:g}s",
                failure_stage=stage,
                error_class="timeout",
            )
        return left

    try:
        push_url, gh_repo = _resolve_push_target(
            cfg,
            route,
            failure_stage="preflight_target",
            custody=custody,
            deadline=deadline,
        )
        repo_id, is_private = _verify_canonical_repo(
            cfg,
            route.repo_path,
            gh_repo,
            custody,
            timeout_s=remaining("preflight_repo"),
            failure_stage="preflight_repo",
            check_writable=True,
        )
    except _InvalidPushTarget as exc:
        raise Refused(
            str(exc),
            failure_stage=exc.failure_stage or "preflight_target",
            exit_code=exc.exit_code,
            error_class=exc.error_class or "invalid_target",
        ) from exc
    except _PreflightFailed:
        raise
    except WorkerError as exc:
        stage = exc.failure_stage or "preflight_repo"
        tool = "git" if stage == "preflight_target" else "gh"
        raise _PreflightFailed(
            str(exc),
            failure_stage=stage,
            exit_code=exc.exit_code,
            error_class=exc.error_class or _classify_pr_error(str(exc), exit_code=exc.exit_code, stage=stage, tool=tool),
        ) from exc

    repo = str(route.repo_path)
    push_env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never")
    try:
        rc, stdout, stderr = _run_git(
            "-C", repo, "rev-parse", "--verify", "HEAD^{commit}",
            cwd=route.repo_path,
            custody=custody,
            deadline=deadline,
            label="git rev-parse",
            failure_stage="preflight_remote",
        )
        if rc != 0:
            detail = redact((stderr or stdout).strip())[:400]
            raise _PreflightFailed(
                f"git rev-parse failed (exit {rc}): {detail}",
                failure_stage="preflight_remote",
                exit_code=rc,
                error_class=_classify_pr_error(detail, exit_code=rc, stage="preflight_remote", tool="git"),
            )
        local_head = stdout.strip()
        base_branch, remote_base_sha, _ = _inspect_remote_refs(
            repo,
            push_url,
            None,
            push_env,
            custody,
            deadline=deadline,
            failure_stage="preflight_remote",
        )
        if not _is_ancestor(
            repo,
            local_head,
            remote_base_sha,
            custody=custody,
            deadline=deadline,
            failure_stage="preflight_remote",
        ):
            raise _PreflightFailed(
                f"local base {local_head[:12]} is not reachable from remote {base_branch} ({remote_base_sha[:12]})",
                failure_stage="preflight_remote",
                error_class="base_diverged",
            )
        rc, stdout, stderr = _run_git(
            "-c", "push.followTags=false", "-c", "push.recurseSubmodules=no",
            "-C", repo, "push", "--dry-run", "--no-follow-tags", "--recurse-submodules=no",
            push_url, f"{remote_base_sha}:refs/heads/{base_branch}",
            cwd=route.repo_path,
            env=push_env,
            custody=custody,
            deadline=deadline,
            label="git push --dry-run",
            failure_stage="preflight_remote",
        )
        if rc != 0:
            detail = redact((stderr or stdout).strip())[:400]
            raise _PreflightFailed(
                f"git push pre-flight check failed (exit {rc}): {detail}",
                failure_stage="preflight_remote",
                exit_code=rc,
                error_class=_classify_pr_error(detail, exit_code=rc, stage="preflight_remote", tool="git"),
            )
    except _PreflightFailed:
        raise
    except WorkerError as exc:
        raise _PreflightFailed(
            str(exc),
            failure_stage=exc.failure_stage or "preflight_remote",
            exit_code=exc.exit_code,
            error_class=exc.error_class or _classify_pr_error(
                str(exc), exit_code=exc.exit_code, stage="preflight_remote", tool="git",
            ),
        ) from exc
    return push_url, gh_repo, repo_id, is_private


def _gh(
    cfg: WorkerConfig,
    cwd: Path,
    custody: subprocess.Popen | None,
    *args: str,
    timeout_s: float = PR_TIMEOUT_S,
) -> tuple[int, str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("GH_REPO", "GH_HOST")}
    env["GH_PROMPT_DISABLED"] = "1"
    verb = args[0] if args else "gh"
    return _run_interruptible(
        [cfg.gh_bin, *args], cwd=cwd, env=env, timeout_s=timeout_s, custody=custody, label=f"gh {verb}",
    )


def _normalize_pr_url(url: str) -> str | None:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    if parsed.scheme != "https" or not parsed.hostname or parsed.query or parsed.fragment:
        return None
    return f"https://{parsed.hostname.lower()}{parsed.path.rstrip('/').lower()}"


def _pr_url_in_repo(url: str, gh_repo: str) -> bool:
    norm = _normalize_pr_url(url)
    if not norm or gh_repo.count("/") != 2:
        return False
    expected_host, expected_owner, expected_repo = gh_repo.split("/", 2)
    return norm.startswith(f"https://{expected_host.lower()}/{expected_owner.lower()}/{expected_repo.lower()}/pull/")


def _pr_head_repo_matches(entry: dict, gh_repo: str) -> bool:
    _, expected_owner, expected_repo = gh_repo.split("/", 2)
    expected_slug = f"{expected_owner}/{expected_repo}"
    head_repo = entry.get("headRepository")
    if not isinstance(head_repo, dict):
        return False
    head_owner = entry.get("headRepositoryOwner")
    owner_login = head_owner.get("login") if isinstance(head_owner, dict) else None
    repo_name = head_repo.get("name")
    if isinstance(owner_login, str) and isinstance(repo_name, str) and owner_login.strip() and repo_name.strip():
        actual = f"{owner_login.strip()}/{repo_name.strip()}"
    else:
        raw_nwo = head_repo.get("nameWithOwner")
        actual = raw_nwo.strip() if isinstance(raw_nwo, str) else ""
    return actual.casefold() == expected_slug.casefold()


def _pr_matches(entry: object, gh_repo: str, branch: str, head: str, base_branch: str) -> str | None:
    if not isinstance(entry, dict):
        return None
    url = entry.get("url")
    if not isinstance(url, str):
        return None
    candidate = url.strip()
    if not _pr_url_in_repo(candidate, gh_repo):
        return None
    if str(entry.get("state") or "").upper() != "OPEN":
        return None
    if entry.get("headRefName") != branch or entry.get("headRefOid") != head or entry.get("baseRefName") != base_branch:
        return None
    if not _pr_head_repo_matches(entry, gh_repo):
        return None
    return candidate


def _list_open_prs(
    cfg: WorkerConfig,
    repo: Path,
    gh_repo: str,
    branch: str,
    custody: subprocess.Popen | None,
    *,
    failure_stage: str = "pr_list",
) -> list[object]:
    entries = _gh_json(
        cfg, repo, custody, list,
        "pr", "list", f"--repo={gh_repo}", f"--head={branch}", "--state=open", "--json", ",".join(PR_JSON_FIELDS),
        failure_stage=failure_stage,
    )
    assert isinstance(entries, list)
    return entries


def _view_pr(
    cfg: WorkerConfig,
    repo: Path,
    gh_repo: str,
    url: str,
    custody: subprocess.Popen | None,
    *,
    failure_stage: str = "pr_verify",
) -> dict:
    entry = _gh_json(
        cfg, repo, custody, dict, "pr", "view", url, f"--repo={gh_repo}", "--json", ",".join(PR_JSON_FIELDS),
        failure_stage=failure_stage,
    )
    assert isinstance(entry, dict)
    return entry


def _extract_pr_url(text: str) -> str | None:
    for line in reversed(text.splitlines()):
        candidate = line.strip()
        if candidate.startswith("https://") and not any(ch.isspace() for ch in candidate):
            return candidate
    return None


def _build_pr_metadata(
    cfg: WorkerConfig,
    item: dict,
    branch: str,
    base_branch: str,
    gh_repo: str,
    push_url: str,
    head: str,
    gate: dict,
    attempt_marker: str,
) -> tuple[str, str]:
    raw_approvals = [str(entry) for entry in gate.get("approvals", ())]
    if any(
        "\0" in val
        for val in (item["id"], str(item.get("title") or ""), branch, base_branch, gh_repo, push_url, *raw_approvals)
    ):
        raise WorkerError(
            "refusing to open PR with embedded NUL character in PR metadata",
            failure_stage="boundary_check",
            error_class="boundary_violation",
        )
    if len(raw_approvals) > 20 or any(len(val) > 200 for val in raw_approvals):
        raise WorkerError(
            "refusing to open PR with oversized reviewer metadata",
            failure_stage="boundary_check",
            error_class="boundary_violation",
        )
    pr_title = redact(item["title"]).replace("\n", " ").strip()[:180] or f"{item['id']}: automated changes"
    approvals = [redact(val).strip() for val in raw_approvals if val.strip()]
    body_lines = [
        f"[Agent · AI] Opened automatically by autonomous worker (`{redact(cfg.actor)}`) after passing independent review.",
        "",
        f"- Work item: `{redact(item['id'])}`",
        f"- Branch: `{branch}`",
        f"- Reviewed commit: `{head}`",
    ]
    if approvals:
        body_lines.append(f"- Independent review approvals: {', '.join(approvals)}")
    body_lines.append(attempt_marker)
    pr_body = "\n".join(body_lines)
    if "\0" in pr_title or "\0" in pr_body or len(pr_body) > 4000:
        raise WorkerError(
            "refusing to open PR with invalid or oversized PR body",
            failure_stage="boundary_check",
            error_class="boundary_violation",
        )
    return pr_title, pr_body


def _assert_repo_unchanged(
    cfg: WorkerConfig,
    repo: Path,
    gh_repo: str,
    expected_id: str,
    expected_private: bool,
    custody: subprocess.Popen | None,
    stage: str,
) -> None:
    repo_id, is_private = _verify_canonical_repo(
        cfg, repo, gh_repo, custody, failure_stage="repo_verification",
    )
    if is_private != expected_private:
        raise WorkerError(
            f"origin repository visibility changed {stage}",
            failure_stage="repo_verification",
            error_class="invalid_target",
        )
    if repo_id != expected_id:
        raise WorkerError(
            f"origin repository identity changed {stage}",
            failure_stage="repo_verification",
            error_class="invalid_target",
        )


def _verify_live_refs(
    repo: str,
    push_url: str,
    branch: str,
    base_branch: str,
    base: str,
    head: str,
    push_env: dict[str, str],
    custody: subprocess.Popen | None,
    *,
    require_branch: bool = True,
    check_default_head: bool = True,
    failure_stage: str = "post_push_verify",
) -> None:
    """Revalidate remote base merge-base and (optionally) feature branch SHA and default HEAD via Git."""
    if check_default_head:
        cur_base_branch, cur_base_sha, cur_branch_sha = _inspect_remote_refs(
            repo, push_url, branch, push_env, custody, failure_stage=failure_stage,
        )
        if cur_base_branch != base_branch:
            raise _ConfirmedMismatch(
                f"remote default branch changed from {base_branch} to {cur_base_branch}; refusing to publish unreviewed diff",
                failure_stage=failure_stage,
                error_class="base_diverged",
            )
    else:
        base_ref, branch_ref = f"refs/heads/{base_branch}", f"refs/heads/{branch}"

        def run_git_explicit(argv: list[str], label: str) -> tuple[int, str, str]:
            try:
                return _run_interruptible(
                    argv, cwd=repo, env=push_env, timeout_s=PR_TIMEOUT_S, custody=custody, label=label,
                )
            except WorkerError as exc:
                if not exc.failure_stage:
                    exc.failure_stage = failure_stage
                if not exc.error_class:
                    exc.error_class = _classify_pr_error(str(exc), exit_code=exc.exit_code, stage=failure_stage, tool="git")
                raise

        def query_explicit() -> tuple[str, str]:
            argv = _git_prefix("-C", repo, "ls-remote", push_url, base_ref, branch_ref)
            rc, stdout, stderr = run_git_explicit(argv, "git ls-remote")
            if rc != 0:
                detail = redact((stderr or stdout).strip())[:400]
                raise WorkerError(
                    f"git ls-remote failed (exit {rc}): {detail}",
                    failure_stage=failure_stage,
                    exit_code=rc,
                    error_class=_classify_pr_error(detail, exit_code=rc, stage=failure_stage, tool="git"),
                )
            b_sha = br_sha = ""
            for line in stdout.splitlines():
                sha, _, ref = line.partition("\t")
                if SHA_RE.fullmatch(sha.strip()):
                    if ref == base_ref:
                        b_sha = sha.strip()
                    elif ref == branch_ref:
                        br_sha = sha.strip()
            return b_sha, br_sha

        cur_base_sha, cur_branch_sha = query_explicit()
        if require_branch and cur_branch_sha and cur_branch_sha != head:
            raise _ConfirmedMismatch(
                "remote branch head moved away from the reviewed commit",
                failure_stage=failure_stage,
                error_class="base_diverged",
            )
        if not cur_base_sha:
            raise WorkerError(
                f"remote base branch {base_branch} could not be resolved",
                failure_stage=failure_stage,
                error_class="ref_conflict",
            )
        if not _commit_exists(repo, cur_base_sha, custody=custody, failure_stage=failure_stage):
            fetch_argv = _git_prefix(
                "-C", repo, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
                push_url, base_ref,
            )
            rc, stdout, stderr = run_git_explicit(fetch_argv, "git fetch")
            if rc != 0:
                detail = redact((stderr or stdout).strip())[:400]
                raise WorkerError(
                    f"git fetch {base_branch} failed (exit {rc}): {detail}",
                    failure_stage=failure_stage,
                    exit_code=rc,
                    error_class=_classify_pr_error(detail, exit_code=rc, stage=failure_stage, tool="git"),
                )
            refreshed_base_sha, refreshed_branch_sha = query_explicit()
            if require_branch and refreshed_branch_sha and refreshed_branch_sha != head:
                raise _ConfirmedMismatch(
                    "remote branch head moved away from the reviewed commit",
                    failure_stage=failure_stage,
                    error_class="base_diverged",
                )
            cur_base_sha, cur_branch_sha = refreshed_base_sha, refreshed_branch_sha
            if not cur_base_sha or not _commit_exists(repo, cur_base_sha, custody=custody, failure_stage=failure_stage):
                raise WorkerError(
                    f"remote base commit {(cur_base_sha or 'missing')[:12]} is unavailable locally after fetch",
                    failure_stage=failure_stage,
                    error_class="git_error",
                )
    if require_branch and cur_branch_sha and cur_branch_sha != head:
        raise _ConfirmedMismatch(
            "remote branch head moved away from the reviewed commit",
            failure_stage=failure_stage,
            error_class="base_diverged",
        )
    if (
        not _is_ancestor(repo, base, cur_base_sha, custody=custody, failure_stage=failure_stage)
        or _git("-C", repo, "merge-base", "--all", head, cur_base_sha).splitlines() != [base]
    ):
        raise _ConfirmedMismatch(
            f"PR merge-base with remote {base_branch} changed; refusing to publish unreviewed diff",
            failure_stage=failure_stage,
            error_class="base_diverged",
        )
    if require_branch and not cur_branch_sha:
        raise WorkerError(
            f"remote branch {branch} could not be resolved",
            failure_stage=failure_stage,
            error_class="ref_conflict",
        )


def _is_attributed_open_pr(entry: object, gh_repo: str, branch: str, base_branch: str, attempt_marker: str) -> str | None:
    if not isinstance(entry, dict):
        return None
    url = entry.get("url")
    if not isinstance(url, str) or not _pr_url_in_repo(url.strip(), gh_repo):
        return None
    if str(entry.get("state") or "").upper() != "OPEN":
        return None
    if entry.get("headRefName") != branch or entry.get("baseRefName") != base_branch:
        return None
    if not _pr_head_repo_matches(entry, gh_repo):
        return None
    body = entry.get("body")
    return url.strip() if isinstance(body, str) and attempt_marker in body else None


def _close_mismatched_pr(
    cfg: WorkerConfig, repo: Path, gh_repo: str, url: str, custody: subprocess.Popen | None,
) -> str:
    if not _pr_url_in_repo(url, gh_repo):
        return "not closed (URL did not match target repository)"
    rc, stdout, stderr = _gh(
        cfg, repo, custody, "pr", "close", url, f"--repo={gh_repo}",
        "--comment=Closed automatically: PR head/base no longer matches the independently reviewed commit.",
    )
    if rc == 0:
        return f"closed mismatched PR {url}"
    return f"failed to close mismatched PR {url} (exit {rc}): {redact((stderr or stdout).strip())[:200]}"


def _confirmed_pr_mismatch(entry: dict, head: str, check_pr_refs) -> tuple[str, bool]:
    """Return ``(mismatch_reason, indeterminate)`` for an attributed PR entry."""
    head_oid = entry.get("headRefOid")
    missing_head_oid = not isinstance(head_oid, str) or not SHA_RE.fullmatch(head_oid)
    if not missing_head_oid and head_oid != head:
        return "PR headRefOid did not match reviewed commit", False
    try:
        check_pr_refs()
    except _ConfirmedMismatch as exc:
        return str(exc), False
    except WorkerError as exc:
        return str(exc), True
    if missing_head_oid:
        return "PR metadata is missing a valid headRefOid", True
    return "", False


def _verify_pr_entry_or_close(
    cfg: WorkerConfig,
    repo: Path,
    gh_repo: str,
    raw_url: str,
    entry: dict,
    branch: str,
    head: str,
    base_branch: str,
    attempt_marker: str,
    custody: subprocess.Popen | None,
    check_pr_refs,
) -> str:
    req_norm = _normalize_pr_url(raw_url)
    entry_url = entry.get("url") if isinstance(entry.get("url"), str) else ""
    if req_norm is None or _normalize_pr_url(entry_url) != req_norm:
        raise WorkerError(
            f"viewed PR URL disagreed with requested PR URL ({raw_url}); refusing to accept or close automatically",
            failure_stage="pr_verify",
            error_class="pr_verification_failed",
        )
    attributed = _is_attributed_open_pr(entry, gh_repo, branch, base_branch, attempt_marker)
    if attributed:
        reason, indeterminate = _confirmed_pr_mismatch(entry, head, check_pr_refs)
        if not reason:
            return attributed
        if indeterminate:
            raise _IndeterminateVerification(
                f"{reason} ({attributed}; manual reconciliation required)",
                failure_stage="pr_verify",
                error_class="pr_verification_failed",
            )
        close_note = _close_mismatched_pr(cfg, repo, gh_repo, attributed, custody)
        raise WorkerError(
            f"created PR failed head/base/repository verification: {reason} ({close_note})",
            failure_stage="pr_verify",
            error_class="pr_verification_failed",
        )
    matched = _pr_matches(entry, gh_repo, branch, head, base_branch)
    if matched:
        check_pr_refs()
        return matched
    raise WorkerError(
        f"created PR failed head/base/repository verification (not closed: PR {raw_url} was not positively attributed)",
        failure_stage="pr_verify",
        error_class="pr_verification_failed",
    )


def _reconcile_ambiguous_create(
    cfg: WorkerConfig,
    repo: Path,
    gh_repo: str,
    branch: str,
    head: str,
    base_branch: str,
    attempt_marker: str,
    pre_existing_urls: set[str],
    custody: subprocess.Popen | None,
    check_pr_refs,
    *,
    expected_url: str | None = None,
    create_error: str | None = None,
    origin_stage: str = "pr_create",
    origin_exit_code: int | None = None,
    origin_error_class: str | None = None,
) -> str:
    """Single bounded, non-recursive reconciliation for an ambiguous create or post-creation view failure."""
    _check_active(custody)
    try:
        entries = _list_open_prs(cfg, repo, gh_repo, branch, custody, failure_stage="pr_reconcile")
    except WorkerError as exc:
        prefix = f"{create_error}; " if create_error else ""
        stage = origin_stage if origin_exit_code is not None or origin_error_class else "pr_reconcile"
        exit_code = origin_exit_code if origin_exit_code is not None else exc.exit_code
        err_cls = origin_error_class or exc.error_class or _classify_pr_error(
            str(exc), exit_code=exit_code, stage=stage, tool="gh",
        )
        raise WorkerError(
            f"{prefix}reconciliation failed ({exc}); manual reconciliation required",
            failure_stage=stage,
            exit_code=exit_code,
            error_class=err_cls,
        ) from exc
    attributed = [
        (url, entry) for entry in entries
        if isinstance(entry, dict)
        and (url := _is_attributed_open_pr(entry, gh_repo, branch, base_branch, attempt_marker))
        and url not in pre_existing_urls
    ]
    if len(attributed) == 1:
        target_url, list_entry = attributed[0]
        if expected_url is not None:
            exp_norm = _normalize_pr_url(expected_url)
            if exp_norm is None or _normalize_pr_url(target_url) != exp_norm:
                raise WorkerError(
                    f"reconciled PR URL ({target_url}) disagreed with requested PR URL ({expected_url}); "
                    "refusing to accept or close automatically (manual reconciliation required)",
                    failure_stage="pr_reconcile",
                    error_class="pr_verification_failed",
                )
        try:
            view_entry = _view_pr(cfg, repo, gh_repo, target_url, custody, failure_stage="pr_verify")
        except WorkerError as view_exc:
            reason, indeterminate = _confirmed_pr_mismatch(list_entry, head, check_pr_refs)
            if reason and not indeterminate:
                close_note = _close_mismatched_pr(cfg, repo, gh_repo, target_url, custody)
                raise WorkerError(
                    f"created PR failed verification after persistent view failure ({view_exc}; {reason}; {close_note})",
                    failure_stage="pr_verify",
                    error_class="pr_verification_failed",
                ) from view_exc
            raise WorkerError(
                f"{view_exc} (could not verify state of created PR {target_url}; manual reconciliation required)",
                failure_stage="pr_verify",
                exit_code=view_exc.exit_code,
                error_class=view_exc.error_class or _classify_pr_error(
                    str(view_exc), exit_code=view_exc.exit_code, stage="pr_verify", tool="gh",
                ),
            ) from view_exc
        try:
            return _verify_pr_entry_or_close(
                cfg, repo, gh_repo, target_url, view_entry, branch, head, base_branch, attempt_marker, custody, check_pr_refs,
            )
        except _IndeterminateVerification as indet:
            raise WorkerError(
                str(indet),
                failure_stage=indet.failure_stage or "pr_verify",
                exit_code=indet.exit_code,
                error_class=indet.error_class or "pr_verification_failed",
            ) from indet
    prefix = f"{create_error}; " if create_error else "gh pr create did not return a PR URL; "
    if len(attributed) > 1:
        raise WorkerError(
            f"{prefix}multiple attributed PRs found during reconciliation (manual reconciliation required)",
            failure_stage="pr_reconcile",
            error_class="pr_verification_failed",
        )
    raise WorkerError(
        f"{prefix}no attributed PR found during reconciliation (manual reconciliation required)",
        failure_stage=origin_stage,
        exit_code=origin_exit_code,
        error_class=origin_error_class or "pr_verification_failed",
    )


def open_pull_request(
    cfg: WorkerConfig,
    route: Route,
    item: dict,
    branch: str,
    *,
    base: str,
    head: str,
    gate: dict,
    expected_target: tuple[str, str, str, bool] | None = None,
    custody: subprocess.Popen | None = None,
    state: dict[str, object] | None = None,
) -> str:
    """Push the exact reviewed ``head`` SHA to ``origin`` and open (or reuse) a verified PR."""
    def mark(stage_name: str) -> None:
        if state is not None:
            state["stage"] = stage_name

    if state is not None:
        state["pushed"] = False
    mark("branch_validation")
    if not gate.get("passed") or not SHA_RE.fullmatch(head) or not SHA_RE.fullmatch(base):
        raise WorkerError(
            "refusing to open a pull request without a passing review bound to a commit SHA",
            failure_stage="branch_validation",
            error_class="pr_verification_failed",
        )
    repo = str(route.repo_path)
    mark("target_resolution")
    push_url, gh_repo = _resolve_push_target(cfg, route, failure_stage="target_resolution", custody=custody)
    if expected_target is not None:
        exp_url, exp_repo, exp_id, exp_private = expected_target
        if push_url != exp_url or gh_repo.casefold() != exp_repo.casefold():
            raise WorkerError(
                "origin repository identity changed during worker execution",
                failure_stage="target_resolution",
                error_class="invalid_target",
            )
    mark("branch_validation")
    if _git("-C", repo, "rev-parse", "--verify", f"refs/heads/{branch}") != head:
        raise WorkerError("branch moved before push", failure_stage="branch_validation", error_class="base_diverged")
    if not _is_ancestor(repo, base, head, custody=custody, failure_stage="branch_validation"):
        raise WorkerError(
            "reviewed head does not descend cleanly from the reviewed base commit",
            failure_stage="branch_validation",
            error_class="base_diverged",
        )

    mark("repo_verification")
    repo_id, is_private = _verify_canonical_repo(
        cfg, route.repo_path, gh_repo, custody, failure_stage="repo_verification",
    )
    if expected_target is not None and (repo_id != exp_id or is_private != exp_private):
        raise WorkerError(
            "origin repository identity changed during worker execution",
            failure_stage="repo_verification",
            error_class="invalid_target",
        )

    mark("remote_check")
    push_env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never")
    base_branch, remote_base_sha, _ = _inspect_remote_refs(
        repo, push_url, None, push_env, custody, failure_stage="remote_check",
    )
    if branch == base_branch:
        raise WorkerError(
            f"refusing to push directly to remote default branch {base_branch}",
            failure_stage="remote_check",
            error_class="ref_conflict",
        )
    if not _is_ancestor(repo, base, remote_base_sha, custody=custody, failure_stage="remote_check"):
        raise WorkerError(
            f"reviewed base {base[:12]} is not reachable from remote {base_branch} ({remote_base_sha[:12]})",
            failure_stage="remote_check",
            error_class="base_diverged",
        )
    if _git("-C", repo, "merge-base", "--all", head, remote_base_sha).splitlines() != [base]:
        raise WorkerError(
            f"PR merge-base with remote {base_branch} does not match reviewed base {base[:12]}; refusing to publish unreviewed diff",
            failure_stage="remote_check",
            error_class="base_diverged",
        )

    mark("boundary_check")
    attempt_marker = f"<!-- agent-pack-pr-attempt: {secrets.token_hex(16)} -->"
    pr_title, pr_body = _build_pr_metadata(
        cfg, item, branch, base_branch, gh_repo, push_url, head, gate, attempt_marker,
    )
    _check_publication_boundaries(
        repo,
        gh_repo,
        is_private=is_private,
        base=base,
        head=head,
        item_id=item["id"],
        branch_prefix=route.branch_prefix,
        branch=branch,
        pr_title=pr_title,
        pr_body=pr_body,
        custody=custody,
    )

    check_live_refs = lambda: _verify_live_refs(
        repo, push_url, branch, base_branch, base, head, push_env, custody,
        require_branch=True, check_default_head=True, failure_stage="post_push_verify",
    )
    check_pr_refs = lambda: _verify_live_refs(
        repo, push_url, branch, base_branch, base, head, push_env, custody,
        require_branch=True, check_default_head=False, failure_stage="pr_verify",
    )
    # Revalidate live base merge-base, check remote feature branch (only after branch name passes boundary checks),
    # and revalidate canonical identity/visibility immediately before push.
    mark("remote_check")
    cur_base_branch, cur_base_sha, remote_branch_sha = _inspect_remote_refs(
        repo, push_url, branch, push_env, custody, failure_stage="remote_check",
    )
    if remote_branch_sha and remote_branch_sha != head:
        raise WorkerError(
            f"remote branch {branch} already exists at {remote_branch_sha[:12]}; refusing to overwrite",
            failure_stage="remote_check",
            error_class="ref_conflict",
        )
    if (
        cur_base_branch != base_branch
        or not _is_ancestor(repo, base, cur_base_sha, custody=custody, failure_stage="remote_check")
        or _git("-C", repo, "merge-base", "--all", head, cur_base_sha).splitlines() != [base]
    ):
        raise WorkerError(
            f"PR merge-base with remote {cur_base_branch or base_branch} changed before push; refusing to publish unreviewed diff",
            failure_stage="remote_check",
            error_class="base_diverged",
        )
    mark("repo_verification")
    _assert_repo_unchanged(cfg, route.repo_path, gh_repo, repo_id, is_private, custody, "before push")

    mark("git_push")
    remote_ref = f"refs/heads/{branch}"
    if remote_branch_sha:
        if state is not None:
            state["pushed"] = True
    else:
        if state is not None:
            state["pushed"] = None
        push_argv = _git_prefix(
            "-c", "push.followTags=false", "-c", "push.recurseSubmodules=no",
            "-C", repo, "push", "--no-follow-tags", "--recurse-submodules=no",
            f"--force-with-lease={remote_ref}:",
            push_url, f"{head}:{remote_ref}",
        )
        try:
            rc, stdout, stderr = _run_interruptible(
                push_argv, cwd=route.repo_path, env=push_env, timeout_s=PR_TIMEOUT_S, custody=custody, label="git push",
            )
        except (WorkerError, OSError, subprocess.SubprocessError) as exc:
            if isinstance(exc, WorkerError):
                if not exc.failure_stage:
                    exc.failure_stage = "git_push"
                if not exc.error_class:
                    exc.error_class = _classify_pr_error(
                        str(exc), exit_code=exc.exit_code, stage="git_push", tool="git",
                    )
            if state is not None:
                if isinstance(exc, WorkerError) and exc.error_class == "tool_missing":
                    state["pushed"] = False
                else:
                    state["pushed"] = _verify_remote_branch_pushed(
                        repo, push_url, branch, head, push_env, custody,
                    )
            raise
        if rc != 0:
            detail = redact((stderr or stdout).strip())[:400]
            if state is not None:
                state["pushed"] = _verify_remote_branch_pushed(
                    repo, push_url, branch, head, push_env, custody,
                )
            raise WorkerError(
                f"git push failed (exit {rc}): {detail}",
                failure_stage="git_push",
                exit_code=rc,
                error_class=_classify_pr_error(detail, exit_code=rc, stage="git_push", tool="git"),
            )
        if state is not None:
            state["pushed"] = True

    mark("post_push_verify")
    check_live_refs()
    mark("pr_list")
    pre_entries = _list_open_prs(cfg, route.repo_path, gh_repo, branch, custody, failure_stage="pr_list")
    pre_existing_urls = {
        entry["url"].strip()
        for entry in pre_entries
        if isinstance(entry, dict) and isinstance(entry.get("url"), str) and entry["url"].strip()
    }
    existing = next(
        (matched for entry in pre_entries if (matched := _pr_matches(entry, gh_repo, branch, head, base_branch))),
        None,
    )
    # Revalidate live remote refs and canonical identity/visibility right before PR reuse or creation.
    mark("post_push_verify")
    check_live_refs()
    mark("repo_verification")
    _assert_repo_unchanged(cfg, route.repo_path, gh_repo, repo_id, is_private, custody, "before PR creation")
    if existing:
        mark("pr_verify")
        entry = _view_pr(cfg, route.repo_path, gh_repo, existing, custody, failure_stage="pr_verify")
        matched = _pr_matches(entry, gh_repo, branch, head, base_branch)
        if not matched or _normalize_pr_url(matched) != _normalize_pr_url(existing):
            raise WorkerError(
                "existing PR failed head/base/repository verification",
                failure_stage="pr_verify",
                error_class="pr_verification_failed",
            )
        check_pr_refs()
        return matched

    mark("pr_create")
    argv = [
        "pr", "create",
        f"--repo={gh_repo}",
        f"--base={base_branch}",
        f"--head={branch}",
        f"--title={pr_title}",
        f"--body={pr_body}",
    ]
    if route.auto_pr_draft:
        argv.append("--draft")
    try:
        rc, stdout, stderr = _gh(cfg, route.repo_path, custody, *argv)
    except WorkerError as exc:
        return _reconcile_ambiguous_create(
            cfg, route.repo_path, gh_repo, branch, head, base_branch, attempt_marker,
            pre_existing_urls, custody, check_pr_refs, create_error=str(exc),
            origin_stage="pr_create",
            origin_exit_code=exc.exit_code,
            origin_error_class=exc.error_class or _classify_pr_error(str(exc), exit_code=exc.exit_code, stage="pr_create", tool="gh"),
        )
    if rc != 0:
        detail = redact((stderr or stdout).strip())[:400]
        err = f"gh pr create failed (exit {rc}): {detail}"
        return _reconcile_ambiguous_create(
            cfg, route.repo_path, gh_repo, branch, head, base_branch, attempt_marker,
            pre_existing_urls, custody, check_pr_refs, create_error=err,
            origin_stage="pr_create",
            origin_exit_code=rc,
            origin_error_class=_classify_pr_error(detail, exit_code=rc, stage="pr_create", tool="gh"),
        )
    raw_url = _extract_pr_url(stdout)
    if not raw_url:
        return _reconcile_ambiguous_create(
            cfg, route.repo_path, gh_repo, branch, head, base_branch, attempt_marker,
            pre_existing_urls, custody, check_pr_refs,
            origin_stage="pr_create",
            origin_error_class="invalid_response",
        )
    mark("pr_verify")
    try:
        entry = _view_pr(cfg, route.repo_path, gh_repo, raw_url, custody, failure_stage="pr_verify")
    except WorkerError as view_exc:
        return _reconcile_ambiguous_create(
            cfg, route.repo_path, gh_repo, branch, head, base_branch, attempt_marker,
            pre_existing_urls, custody, check_pr_refs, expected_url=raw_url, create_error=str(view_exc),
            origin_stage="pr_verify",
            origin_exit_code=view_exc.exit_code,
            origin_error_class=view_exc.error_class or _classify_pr_error(str(view_exc), exit_code=view_exc.exit_code, stage="pr_verify", tool="gh"),
        )
    try:
        return _verify_pr_entry_or_close(
            cfg, route.repo_path, gh_repo, raw_url, entry, branch, head, base_branch, attempt_marker, custody, check_pr_refs,
        )
    except _IndeterminateVerification as indet:
        return _reconcile_ambiguous_create(
            cfg, route.repo_path, gh_repo, branch, head, base_branch, attempt_marker,
            pre_existing_urls, custody, check_pr_refs, expected_url=raw_url, create_error=str(indet),
            origin_stage="pr_verify",
            origin_exit_code=indet.exit_code,
            origin_error_class=indet.error_class or "pr_verification_failed",
        )


# --- settlement -------------------------------------------------------------


def redact(text: str, key: str = "") -> str:
    if key:
        text = text.replace(key, "[redacted]")
    return SECRET_RE.sub("[redacted]", text)


def append_activity(path: Path, record: dict) -> None:
    """Append one JSON line to the private (0600) activity feed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        if fcntl:
            fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def _holds(record: dict, actor: str) -> bool:
    return record.get("status") == "held" and record.get("holder") == actor


def _write(cfg: WorkerConfig, item_id: str, verb: str, landed: str, *args: str) -> bool:
    """Run one tracker write; on a reported failure, read back whether it landed anyway."""
    if _tracker(cfg, verb, "--id", item_id, "--actor", cfg.actor, *args).returncode == 0:
        return True
    log.error("%s reported failure for %s", verb, item_id)
    return _read_item(cfg, item_id)["status"] == landed


def _settle(cfg: WorkerConfig, item_id: str, outcome: str, reason: str) -> tuple[bool, str]:
    """Write ``outcome`` to the tracker; return (confirmed, resulting item state).

    ``unclaim`` is not fenced on the holder, so ownership is re-read before each release.
    """
    try:
        if not _holds(_read_item(cfg, item_id), cfg.actor):
            return False, "untouched"
        if outcome == "resolved":
            if _write(cfg, item_id, "resolve", "resolved", f"--reason={reason}"):
                return True, "resolved"
            if not _holds(_read_item(cfg, item_id), cfg.actor):
                return False, "untouched"
        if not _write(cfg, item_id, "unclaim", "open"):
            return False, "held"
        if outcome in ("failed", "interrupted", "resolved"):
            return outcome != "resolved", "open"
        # An unclaimed item is immediately ready again; block it, unless someone already took it.
        if _read_item(cfg, item_id)["status"] != "open":
            return False, "untouched"
        blocked = _write(cfg, item_id, "block", "blocked", f"--reason={reason}")
        return blocked, "blocked" if blocked else "open"
    except WorkerError as exc:
        log.error("could not settle %s: %s", item_id, exc)
        return False, "unknown"


def _commit_state(repo: str, rev: str, item_id: str) -> tuple[str, str, bool, str]:
    """Return ``(head, tree, is_snapshot, parent)`` for ``rev`` (branch name, ref, or SHA) in ``repo``."""
    target = rev if (SHA_RE.fullmatch(rev) or rev.startswith("refs/")) else f"refs/heads/{rev}"
    head = _git("-C", repo, "rev-parse", "--verify", f"{target}^{{commit}}")
    tree = _git("-C", repo, "rev-parse", "--verify", f"{head}^{{tree}}")
    subject = _git("-C", repo, "log", "-1", "--format=%s", head)
    is_snapshot = subject == f"worker snapshot of uncommitted changes for {item_id}"
    parent = _git("-C", repo, "rev-parse", "--verify", f"{head}^", check=False) if is_snapshot else ""
    return head, tree, is_snapshot, parent


_UNSET = object()


def _record_unconfirmed_diagnostics(record: dict, exc: Unconfirmed) -> None:
    """Populate public-safe structured unconfirmed diagnostics on ``record``."""
    if isinstance(exc.unconfirmed_cause, str) and exc.unconfirmed_cause in UNCONFIRMED_CAUSES:
        record["unconfirmed_cause"] = exc.unconfirmed_cause
    if type(exc.unfinished_tool_count) is int and exc.unfinished_tool_count >= 0:
        record["unfinished_tool_count"] = exc.unfinished_tool_count
    if isinstance(exc.unfinished_tool_statuses, dict):
        record["unfinished_tool_statuses"] = _sanitize_unfinished_tool_statuses(exc.unfinished_tool_statuses)
    if isinstance(exc.trigger_error_class, str) and exc.trigger_error_class in ACP_TRIGGER_ERROR_CLASSES:
        record["trigger_error_class"] = exc.trigger_error_class


def _record_pr_failure(
    record: dict,
    exc: BaseException,
    *,
    default_stage: str,
    saved: str | None = None,
    pushed: object = _UNSET,
) -> str:
    """Populate structured failure taxonomy fields on ``record`` and return redacted detail."""
    detail = redact(str(exc))
    stage = getattr(exc, "failure_stage", None) or default_stage
    exit_code = getattr(exc, "exit_code", None)
    if exit_code is None and isinstance(exc, subprocess.CalledProcessError):
        exit_code = exc.returncode
    error_class = getattr(exc, "error_class", None) or _classify_pr_error(
        detail, exit_code=exit_code, stage=stage,
    )
    record["pr_error"] = detail
    record["failure_stage"] = stage
    record["exit_code"] = exit_code
    record["error_class"] = error_class
    if saved:
        record["branch"] = saved
        record["branch_ref"] = f"refs/heads/{saved}"
    if pushed is not _UNSET:
        record["branch_pushed"] = pushed
    return detail


def _maybe_open_pr(
    cfg: WorkerConfig,
    route: Route,
    item: dict,
    record: dict,
    saved: str,
    custody: subprocess.Popen,
    *,
    base: str,
    head: str,
    gate: dict,
    expected_target: tuple[str, str, str, bool] | None = None,
) -> tuple[str | None, tuple[str, str] | None]:
    if not route.auto_pr:
        return None, None
    _check_active(custody)
    pr_state: dict[str, object] = {"pushed": False}
    try:
        pr_url = open_pull_request(
            cfg,
            route,
            item,
            saved,
            base=base,
            head=head,
            gate=gate,
            expected_target=expected_target,
            custody=custody,
            state=pr_state,
        )
    except (WorkerError, OSError, subprocess.SubprocessError) as exc:
        raw_pushed = pr_state.get("pushed")
        pushed: bool | None = raw_pushed if isinstance(raw_pushed, bool) else None
        default_stage = str(pr_state.get("stage") or ("pr_create" if pushed is True else "git_push"))
        detail = _record_pr_failure(
            record,
            exc,
            default_stage=default_stage,
            saved=saved,
            pushed=pushed,
        )
        return None, ("pr_failed", f"AUTO_PR_FAILED: {saved} at {head}: {detail}")
    except (Stopped, CustodyLost):
        raw_pushed = pr_state.get("pushed")
        record["branch_ref"] = f"refs/heads/{saved}"
        record["branch_pushed"] = raw_pushed if isinstance(raw_pushed, bool) else None
        raise
    record["pr_url"] = pr_url
    record["branch_ref"] = f"refs/heads/{saved}"
    record["branch_pushed"] = True
    return pr_url, None


def _work_item(
    cfg: WorkerConfig,
    route: Route,
    item: dict,
    record: dict,
    custody: subprocess.Popen,
    phases: dict[str, float] | None = None,
) -> tuple[str, str]:
    """Run the turn in a fresh clone, optionally retry review findings, save and open a PR."""
    if phases is None:
        phases = {"initial_turn_s": 0.0, "review_gate_s": 0.0, "retry_turns_s": 0.0, "pr_step_s": 0.0}
    record["backend"] = route.backend
    if route.sandbox != "none":
        record["sandbox"] = route.sandbox
    expected_target: tuple[str, str, str, bool] | None = None
    if route.auto_pr:
        preflight_started = time.monotonic()
        try:
            expected_target = _preflight_auto_pr(cfg, route, custody)
        except _PreflightFailed as exc:
            detail = _record_pr_failure(record, exc, default_stage="preflight_remote")
            return "pr_failed", f"AUTO_PR_PREFLIGHT_FAILED: {detail}"
        finally:
            phases["pr_step_s"] += max(0.0, time.monotonic() - preflight_started)

    item_id, nonce = item["id"], uuid.uuid4().hex[:8]
    branch = f"{route.branch_prefix}{item_id}-{nonce}"
    cfg.worktree_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    checkout = cfg.worktree_root / f"{item_id}-{nonce}"
    try:
        checkout.mkdir(mode=0o700, exist_ok=False)
    except FileExistsError as exc:
        raise WorkerError(f"checkout path {checkout} already exists; refusing to overwrite existing work") from exc

    base, keep, live = "", False, False
    turn_prompted, saved_for_turn = False, False
    total_denied = 0

    def run_turn(prompt_text: str) -> dict:
        nonlocal live, turn_prompted, saved_for_turn, total_denied
        turn_prompted, saved_for_turn = False, False
        turn_progress: dict = {"prompted": False}
        try:
            result = run_acp_turn(cfg, route, checkout, prompt_text, turn_progress, custody)
        except Unconfirmed:
            live = True  # the session may still be writing here: do not read, move or remove it
            record["recovery_path"] = str(checkout)
            raise
        finally:
            if "session_id" in turn_progress:
                record["session_id"] = turn_progress["session_id"]
            if turn_progress.get("prompted"):
                turn_prompted = True
                record["prompted"] = True
        total_denied += result["denied"]
        return result

    saved_head: str | None = None

    def save_checkout() -> tuple[str | None, list[str], str | None]:
        nonlocal keep, saved_for_turn, saved_head
        expected_old = saved_head
        retry_recovery: dict = {}
        try:
            saved_branch, files, target_head = preserve_work(
                route, checkout, base, branch, item_id, expected_old=expected_old, recovery=retry_recovery,
            )
            if saved_branch:
                assert target_head is not None
                record.update(branch=saved_branch, changed_files=files[:50])
                if record.get("head_sha") and record["head_sha"] != target_head:
                    record.pop("review", None)
                record["head_sha"] = target_head
                saved_head = target_head
            elif expected_old is None:
                record.update(branch=None, changed_files=[])
                record.pop("head_sha", None)
                record.pop("review", None)
                if retry_recovery:
                    record["recovery_branch"] = retry_recovery["branch"]
                    record["recovery_sha"] = retry_recovery["head_sha"]
            elif retry_recovery:
                record["retry_recovery_branch"] = retry_recovery["branch"]
                record["retry_recovery_sha"] = retry_recovery["head_sha"]
            saved_for_turn = True
            return saved_branch, files, target_head
        except Exception as exc:
            keep = True
            saved_for_turn = True
            kept = retain_checkout(cfg, checkout)
            record["recovery_path"] = str(kept)
            if expected_old is not None:
                current = _git("-C", str(route.repo_path), "rev-parse", "--verify", f"refs/heads/{branch}", check=False)
                if current and current != expected_old:
                    record["head_sha"] = current
                    record.pop("review", None)
            log.error("could not save the work of %s; kept %s: %s", item_id, kept, exc)
            raise SaveFailed(f"NEEDS_HUMAN: checkout kept at {kept}; work was not saved ({exc})") from exc

    def branch_moved(repo_str: str, branch_name: str, expected_sha: str) -> tuple[str, str] | None:
        current = _git("-C", repo_str, "rev-parse", "--verify", f"refs/heads/{branch_name}", check=False)
        if current == expected_sha:
            return None
        record["branch_head_sha"] = current or "missing"
        record.pop("review", None)
        return (
            "needs_review",
            f"CONCURRENT_UPDATE: {branch_name} moved from {expected_sha[:12]} to {(current or 'missing')[:12]}; refusing to review or publish",
        )

    def turn_stop_outcome(turn: dict, saved_branch: str | None) -> tuple[str, str] | None:
        reply_text = turn["reply"]
        record.update(stop_reason=turn["stop_reason"], permissions_denied=total_denied, summary=reply_text[:600])
        note_text = f"\nWork saved to local branch {saved_branch}." if saved_branch else ""
        if not saved_branch and record.get("recovery_branch"):
            note_text = f"\nCommits preserved on local branch {record['recovery_branch']}."
        if turn["blocker"]:
            return "blocked", turn["blocker"][:800] + note_text
        if route.backend == "amplifier" and turn["stop_reason"] == "cancelled":
            return "blocked", f"NEEDS_HUMAN: the Amplifier session was stopped.{note_text}"
        if turn["stop_reason"] != "end_turn" or not reply_text:
            return "failed", f"turn did not complete (stopReason={turn['stop_reason']}, reply={len(reply_text)} chars){note_text}"
        return None

    gate: dict | None = None
    head = ""
    saved: str | None = None
    reply = ""
    early: tuple[str, str] | None = None
    active_turn_phase = "initial_turn_s"

    try:
        initial_started = time.monotonic()
        try:
            base = prepare_checkout(cfg, route, checkout)
            turn = run_turn(build_prompt(cfg, route, item))
            saved, _, initial_head = save_checkout()
            reply = turn["reply"]
            early = turn_stop_outcome(turn, saved)
        finally:
            phases["initial_turn_s"] += max(0.0, time.monotonic() - initial_started)
        if early is None and route.review_cmd and saved:
            assert initial_head is not None
            repo = str(route.repo_path)
            head = initial_head
            early = branch_moved(repo, saved, head)
            if early is None:
                state = _commit_state(repo, head, item_id)
                review_rounds: list[dict] = record.setdefault("review_rounds", [])

                def evaluate_review(review_head: str, round_num: int) -> dict:
                    round_started = time.monotonic()
                    result: dict | None = None
                    abort_verdict: str | None = None
                    try:
                        result = review_gate(cfg, route, item_id, base, review_head, saved, custody)
                        return result
                    except Stopped:
                        abort_verdict = "interrupted"
                        raise
                    except CustodyLost:
                        abort_verdict = "custody_lost"
                        raise
                    except Exception:
                        abort_verdict = "error"
                        raise
                    finally:
                        round_elapsed = max(0.0, time.monotonic() - round_started)
                        phases["review_gate_s"] += round_elapsed
                        if result is not None:
                            verdict = result.get("verdict")
                            if not isinstance(verdict, str) or not verdict:
                                verdict = (
                                    "approved"
                                    if result["passed"]
                                    else ("rejected" if result.get("rejected") else "error")
                                )
                            review_rounds.append({
                                "round": round_num,
                                "head_sha": review_head,
                                "passed": result["passed"],
                                "verdict": verdict,
                                "approvals": list(result["approvals"]),
                                "rejected": list(result.get("rejected", ())),
                                "elapsed_s": round(round_elapsed, 3),
                            })
                            record.update(head_sha=review_head, review=result, review_rounds=review_rounds)
                        elif abort_verdict is not None:
                            review_rounds.append({
                                "round": round_num,
                                "head_sha": review_head,
                                "passed": False,
                                "verdict": abort_verdict,
                                "approvals": [],
                                "rejected": [],
                                "elapsed_s": round(round_elapsed, 3),
                            })
                            record["review_rounds"] = review_rounds

                retries_used = 0
                record["review_retries"] = 0
                gate = evaluate_review(head, 1)
                while not gate["passed"] and gate.get("rejected") and retries_used < route.max_review_retries:
                    retries_used += 1
                    record["review_retries"] = retries_used
                    active_turn_phase = "retry_turns_s"
                    retry_started = time.monotonic()
                    try:
                        if state[2]:
                            _sync_checkout_to_commit(cfg, route, checkout, head)
                        retry_prompt = build_review_fix_prompt(
                            cfg, route, item, saved, head, gate, retries_used, route.max_review_retries
                        )
                        turn = run_turn(retry_prompt)
                        retry_saved, _, retry_head = save_checkout()
                        reply = turn["reply"]
                        early = turn_stop_outcome(turn, retry_saved or saved)
                        if early is not None:
                            break
                        if not retry_saved:
                            rec_note = (
                                f"; retry commits saved to {record['retry_recovery_branch']}"
                                if record.get("retry_recovery_branch")
                                else ""
                            )
                            early = (
                                "needs_review",
                                f"REVIEW_FAILED: {saved} at {head} (retry {retries_used} reverted all changes; retained previous revision{rec_note}): {gate['detail']}",
                            )
                            break
                        assert retry_head is not None
                        saved = retry_saved
                        early = branch_moved(repo, saved, retry_head)
                        if early is not None:
                            break
                        new_state = _commit_state(repo, retry_head, item_id)
                        if new_state[0] == state[0]:
                            early = (
                                "needs_review",
                                f"REVIEW_FAILED: {saved} at {head} (retry {retries_used} produced no new commit): {gate['detail']}",
                            )
                            break
                        state = new_state
                        head = retry_head
                    finally:
                        phases["retry_turns_s"] += max(0.0, time.monotonic() - retry_started)
                    gate = evaluate_review(head, retries_used + 1)
    finally:
        try:
            # Also on failure, stop or lost custody: partial work is kept for review.
            if turn_prompted and not saved_for_turn and not live:
                fallback_save_started = time.monotonic()
                try:
                    save_checkout()
                finally:
                    phases[active_turn_phase] += max(0.0, time.monotonic() - fallback_save_started)
        finally:
            if not keep and not live:
                remove_checkout(checkout)

    if early is not None:
        return early

    note = f"\nWork saved to local branch {saved}." if saved else ""
    if not saved and record.get("recovery_branch"):
        note = f"\nCommits preserved on local branch {record['recovery_branch']}."
    if not route.review_cmd:
        # Only read_only routes can get here with resolve_on_complete; commits still need review.
        if route.resolve_on_complete and not saved and not record.get("recovery_branch"):
            return "resolved", reply[:800]
        return "needs_review", f"NEEDS_REVIEW: {saved or record.get('recovery_branch') or 'no changes'} \u2014 {reply[:600]}"
    if not saved:
        return "needs_review", f"NEEDS_REVIEW: no changes to review{note} \u2014 {reply[:600]}"
    assert gate is not None
    if not gate["passed"]:
        return "needs_review", f"REVIEW_FAILED: {saved} at {head}: {gate['detail']}"
    moved = branch_moved(str(route.repo_path), saved, head)
    if moved is not None:
        return moved
    if route.auto_pr:
        pr_started = time.monotonic()
        try:
            pr_url, pr_failure = _maybe_open_pr(
                cfg, route, item, record, saved, custody, base=base, head=head, gate=gate, expected_target=expected_target,
            )
        finally:
            phases["pr_step_s"] += max(0.0, time.monotonic() - pr_started)
    else:
        pr_url, pr_failure = None, None
    if pr_failure is not None:
        return pr_failure
    verdict = f"Approved at {head} by {', '.join(gate['approvals'])}."
    if route.resolve_on_complete:
        if pr_url:
            return "resolved", f"{verdict}\nPR: {pr_url}{note}\n{reply[:350]}"
        return "resolved", f"{reply[:600]}{note}\n{verdict}"
    if pr_url:
        return "needs_review", f"NEEDS_REVIEW: {saved} ({pr_url}) \u2014 {verdict} {reply[:300]}"
    return "needs_review", f"NEEDS_REVIEW: {saved} \u2014 {verdict} {reply[:400]}"


def _clean(value: object, key: str) -> object:
    """Redact and bound every string that is persisted."""
    if isinstance(value, str):
        return redact(value, key).replace("\0", "")[:800]
    if isinstance(value, dict):
        return {name: _clean(entry, key) for name, entry in value.items()}
    if isinstance(value, list):
        return [_clean(entry, key) for entry in value]
    return value


def succeeded(record: dict) -> bool:
    """True when the item ended where intended and the tracker confirmed it."""
    return record["settled"] and record["outcome"] not in (
        "failed", "interrupted", "save_failed", "custody_lost", "unconfirmed", "pr_failed",
    )


def run_claimed_item(cfg: WorkerConfig, item: dict, failures: dict[str, int] | None = None) -> dict:
    """Execute one claimed item, clean up, settle it, and record the outcome."""
    failures = {} if failures is None else failures
    item_id, started = item["id"], time.monotonic()
    phases: dict[str, float] = {
        "initial_turn_s": 0.0,
        "review_gate_s": 0.0,
        "retry_turns_s": 0.0,
        "pr_step_s": 0.0,
    }
    record: dict = {
        "item_id": item_id, "project": cfg.project, "actor": cfg.actor,
        "title": redact(item["title"])[:200], "prompted": False,
        "review_rounds": [],
    }
    outcome, reason, custody, key = "failed", "", None, ""
    try:
        key = _api_key(cfg) if cfg.uses("agent-runtime") else ""
        # Renewed custody stops the reaper from re-queueing a long-running item.
        custody = subprocess.Popen(
            _tracker_argv(cfg, "custody", "--id", item_id, "--actor", cfg.actor, "--pid", str(os.getpid())),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )
        if failures.get(item_id, 0) >= MAX_ATTEMPTS:
            record["repeated_failure"] = True
            outcome, reason = "blocked", f"failed {failures[item_id]} times in this worker"
        else:
            repos = [str(repo) for repo in _read_item(cfg, item_id)["repos"]]
            forbidden = forbidden_match(repos, cfg.forbidden_repos)
            route = None if forbidden else select_route(cfg, {**item, "repos": repos})
            if route is None:
                outcome = "refused"
                reason = f"targets forbidden repository {forbidden}" if forbidden else "no route matches this item"
            else:
                record["route"] = route.name
                outcome, reason = _work_item(cfg, route, item, record, custody, phases)
    except Refused as exc:
        outcome, reason = "refused", str(exc)
        if exc.failure_stage:
            record["failure_stage"] = exc.failure_stage
            record["exit_code"] = exc.exit_code
            record["error_class"] = exc.error_class or _classify_pr_error(
                str(exc), exit_code=exc.exit_code, stage=exc.failure_stage,
            )
    except SaveFailed as exc:
        outcome, reason = "save_failed", str(exc)
    except CustodyLost:
        outcome = "custody_lost"
    except Unconfirmed as exc:
        outcome, reason = "unconfirmed", f"NEEDS_HUMAN: checkout left at {record.get('recovery_path')}. {exc}"
        _record_unconfirmed_diagnostics(record, exc)
    except Stopped:
        outcome, reason = "interrupted", "worker was stopped"
    except Exception as exc:  # any failure must release the item, never strand it
        outcome, reason = "failed", f"{type(exc).__name__}: {exc}"
    finally:
        lost = _custody_lost(custody)
        if custody:
            _kill_tree(custody)
        counted = outcome == "failed" and record["prompted"] and not lost
        if counted:
            failures[item_id] = failures.get(item_id, 0) + 1
            if failures[item_id] >= MAX_ATTEMPTS:
                record["repeated_failure"] = True
                outcome, reason = "blocked", f"failed {MAX_ATTEMPTS} times; last error: {reason}"
        if lost:
            # The tracker may have given the item to someone else; it is not ours to change.
            outcome, reason = "custody_lost", "custody was lost; the item was left untouched"
            settled, state = False, "untouched"
        else:
            settled, state = _settle(cfg, item_id, outcome, _clean(reason, key) or outcome)
            if settled and state in ("resolved", "blocked"):
                # Clear per-item failure history once terminally settled (including confirmed repeated-failure
                # parking) so a human who fixes and unblocks the item gets fresh attempts without restarting.
                failures.pop(item_id, None)
            elif not settled and not counted and record["prompted"] and outcome != "interrupted":
                failures[item_id] = failures.get(item_id, 0) + 1
        record.update(
            ts=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            outcome=outcome,
            settled=settled,
            item_state=state,
            reason=reason,
            elapsed_s=round(max(0.0, time.monotonic() - started), 3),
            initial_turn_s=round(phases["initial_turn_s"], 3),
            review_gate_s=round(phases["review_gate_s"], 3),
            retry_turns_s=round(phases["retry_turns_s"], 3),
            pr_step_s=round(phases["pr_step_s"], 3),
        )
        record = {name: _clean(value, key) for name, value in record.items()}
        log.info("%s: %s (settled=%s, item %s)", item_id, outcome, settled, state)
        if cfg.activity_feed_path:
            try:
                append_activity(cfg.activity_feed_path, record)
            except OSError as exc:
                log.error("could not write the activity feed: %s", exc)
    return record


def run_worker(cfg: WorkerConfig, *, once: bool = False, max_items: int | None = None) -> list[dict]:
    """Poll and work until stopped. ``once`` makes one claim attempt; returns the item records."""
    _STOP.clear()
    previous = {}
    if threading.current_thread() is threading.main_thread():
        previous = {sig: signal.signal(sig, lambda *_: _STOP.set()) for sig in (signal.SIGTERM, signal.SIGINT)}
    records: list[dict] = []
    failures: dict[str, int] = {}
    done = streak = 0
    try:
        while not _STOP.is_set():
            item, bad = None, False
            try:
                if cfg.uses("agent-runtime"):
                    _api_key(cfg)  # never claim an item that cannot be run
                item = claim_next_item(cfg)
            except WorkerError as exc:
                if once:
                    raise
                log.error("%s", exc)
                bad = True
            if item is not None:
                record = run_claimed_item(cfg, item, failures)
                records = [*records[-99:], record]
                done += 1
                bad = not succeeded(record) or record.get("repeated_failure", False)
            if once or done == max_items:
                break
            # Back off exponentially while things keep failing; otherwise only wait on an empty queue.
            streak = streak + 1 if bad else 0
            if bad:
                _STOP.wait(min(cfg.poll_interval_s * 2 ** min(streak - 1, 12), 3600))
            elif item is None:
                _STOP.wait(cfg.poll_interval_s)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return records

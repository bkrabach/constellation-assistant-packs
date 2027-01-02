"""Reusable, config-driven council patrol prechecks (drift, craft, trace, sentinel).

Strictly generic public-base implementation: zero hardcoded host paths, personal
usernames, persona names, private repository names, or channel identifiers.
Watched repositories and optional local bindings come from patrol configuration
and private overlays.
"""
from __future__ import annotations

from collections import Counter
import contextlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import time
from typing import TYPE_CHECKING, Any

from .host_profile import DEFAULT_SERVICE as DEFAULT_PROFILE_SERVICE
from .host_profile import DEFAULT_WINDOW_S as DEFAULT_PROFILE_WINDOW_S
from .host_profile import MAX_WINDOW_S as MAX_PROFILE_WINDOW_S
from .host_profile import _validate_service_name, profile_service
from .worker import (
    ACP_TRIGGER_ERROR_CLASSES,
    PRIVATE_SUFFIX_RE,
    UNCONFIRMED_CAUSES,
    _sanitize_unfinished_tool_statuses,
    forbidden_match,
    redact,
)

if TYPE_CHECKING:
    from .patrols import PatrolConfig, PatrolSpec

BUILTIN_PRECHECKS = frozenset({"drift", "craft", "trace", "sentinel"})

PRECHECK_CONFIG_KEYS = frozenset({
    "commit_limit",
    "pr_limit",
    "include_github_prs",
    "gh_bin",
    "git_timeout_s",
    # drift (intent-steward)
    "pin_checks",
    "overlay_tools_dir",
    "public_modules_dir",
    # craft (simplifier-craft)
    "profile_cmd",
    "builtin_host_profile",
    "profile_service",
    "profile_seconds",
    "profile_db_paths",
    "symbol_checks",
    "dependabot_authors",
    # trace (evolution-lab)
    "worker_activity_path",
    "review_ledger_path",
    "activity_window",
    "activity_sample",
    "ledger_window",
    "ledger_sample",
    # sentinel (user-sentinel)
    "leak_patterns",
    "leak_exclude_paths",
    "permission_check_paths",
    "check_state_path_permissions",
    "agent_branch_prefixes",
    "ai_attribution_markers",
})

_PIN_CHECK_KEYS = frozenset({"source_repo", "pin_file", "target_repo", "json_path", "name"})
_SYMBOL_CHECK_KEYS = frozenset({"repo", "pattern", "paths", "name"})
_GITHUB_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SAFE_REV_RE = re.compile(r"^[0-9a-fA-F]{4,64}$")
HOME_PATH_RE = re.compile(r"(?:/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/|C:\\Users\\[A-Za-z0-9._-]+\\)", re.IGNORECASE)
PRIVATE_TOKEN_RE = re.compile(rf"[A-Za-z0-9_./:-]*{PRIVATE_SUFFIX_RE.pattern}", re.IGNORECASE)
DEFAULT_AI_ATTRIBUTION_MARKERS = ("[Agent \u00b7 AI]",)
_MAX_LEAK_SCAN_BYTES = 2 * 1024 * 1024


# --- shared path, git, and sanitization helpers -----------------------------


def _resolve_path(raw: str, anchor: Path) -> Path:
    p = Path(raw).expanduser()
    return p.resolve() if p.is_absolute() else (anchor / p).resolve()


def _resolve_argv(argv: list[str], anchor: Path) -> tuple[str, ...]:
    if not argv:
        return ()
    prog = argv[0]
    first = str(_resolve_path(prog, anchor)) if (os.sep in prog or "/" in prog or prog.startswith("~")) else prog
    return (first, *argv[1:])


def _resolve_repo_list(entries: list[str], anchor: Path) -> tuple[str, ...]:
    prefixes = ("~", "/", "./", "../") if os.sep == "/" else ("~", "/", "./", "../", f".{os.sep}", f"..{os.sep}")
    return tuple(str(_resolve_path(r, anchor)) if r.startswith(prefixes) else r for r in entries)


def _safe_git_detailed(repo_dir: Path, args: list[str], *, timeout_s: float = 25.0) -> tuple[int, str, str]:
    if not math.isfinite(timeout_s) or timeout_s <= 0.0:
        return -1, "", "timeout"
    cmd = [
        "git",
        "--no-replace-objects",
        "-c", f"core.hooksPath={os.devnull}",
        "-c", "core.fsmonitor=false",
        "-C", str(repo_dir),
        *args,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except OSError as exc:
        return -1, "", type(exc).__name__
    if proc.returncode == 0:
        return 0, proc.stdout or "", ""
    return proc.returncode, proc.stdout or "", f"exit_{proc.returncode}"


def _safe_git_raw(repo_dir: Path, args: list[str], *, timeout_s: float = 25.0) -> tuple[int, str]:
    rc, out, _ = _safe_git_detailed(repo_dir, args, timeout_s=timeout_s)
    return rc, out


def _safe_git(repo_dir: Path, args: list[str], *, timeout_s: float = 25.0) -> tuple[int, str]:
    rc, out = _safe_git_raw(repo_dir, args, timeout_s=timeout_s)
    return rc, out.strip()


def _git_origin_url(repo_dir: Path) -> str:
    rc, out = _safe_git(repo_dir, ["remote", "get-url", "origin"], timeout_s=5.0)
    return out if rc == 0 else ""


def _slug_from_origin(origin: str) -> str:
    m = re.search(r"[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", origin)
    return m.group(1) if m else ""


def _is_configured_local_repo_path(repo: str) -> bool:
    if not repo:
        return False
    if "://" in repo or repo.startswith("git@"):
        return False
    p = Path(repo).expanduser()
    if p.is_absolute() or repo.startswith(("~", "/", "./", "../")):
        return True
    if os.sep != "/" and (repo.startswith((f".{os.sep}", f"..{os.sep}")) or os.sep in repo):
        return True
    return not bool(_GITHUB_SLUG_RE.fullmatch(repo))


def _inspect_local_git_repo(repo: str) -> tuple[Path | None, str]:
    p = Path(repo).expanduser()
    try:
        st = os.stat(p)
    except FileNotFoundError:
        return None, "checkout_missing"
    except PermissionError:
        return None, "checkout_inaccessible:PermissionError"
    except OSError as exc:
        return None, f"checkout_inaccessible:{type(exc).__name__}"
    if not stat.S_ISDIR(st.st_mode):
        return None, "checkout_not_directory"
    try:
        os.stat(p / ".git")
    except FileNotFoundError:
        return None, "git_metadata_missing"
    except PermissionError:
        return None, "git_metadata_inaccessible:PermissionError"
    except OSError as exc:
        return None, f"git_metadata_inaccessible:{type(exc).__name__}"
    return p, ""


def _is_local_git_repo(repo: str) -> Path | None:
    local_dir, _ = _inspect_local_git_repo(repo)
    return local_dir


def _repo_display_slug(repo: str) -> str:
    """Return a clean public-safe repo slug (never exposing local home paths)."""
    p = Path(repo).expanduser()
    if p.is_absolute() or repo.startswith(("~", "./", "../")):
        if p.is_dir() and (p / ".git").exists():
            origin = _git_origin_url(p)
            if origin and (slug := _slug_from_origin(origin)):
                return slug
        return p.name or "local-repo"
    return repo


def _repo_candidates(repo: str) -> tuple[str, ...]:
    """Return configured repo ref plus resolved Git origin URL and slug when local."""
    candidates = [repo]
    local_dir = _is_local_git_repo(repo)
    if local_dir is not None:
        origin = _git_origin_url(local_dir)
        if origin:
            candidates.append(origin)
            if slug := _slug_from_origin(origin):
                candidates.append(slug)
    return tuple(dict.fromkeys(c for c in candidates if c))


def _repo_private_entries(repo: str, *, explicit_private: bool = False) -> tuple[str, ...]:
    """Return private identifiers (configured ref and/or resolved origin slug) for marker derivation."""
    entries: list[str] = []
    if explicit_private or PRIVATE_SUFFIX_RE.search(repo):
        entries.append(repo)
    local_dir = _is_local_git_repo(repo)
    if local_dir is not None:
        origin = _git_origin_url(local_dir)
        slug = _slug_from_origin(origin) if origin else ""
        if slug and (explicit_private or PRIVATE_SUFFIX_RE.search(slug)):
            entries.append(slug)
        elif origin and (explicit_private or PRIVATE_SUFFIX_RE.search(origin)):
            entries.append(origin)
    return tuple(dict.fromkeys(entries))


def _is_private_target(repo: str, private_repos: tuple[str, ...]) -> bool:
    if not repo:
        return False
    candidates = _repo_candidates(repo)
    if any(PRIVATE_SUFFIX_RE.search(c) for c in candidates):
        return True
    if not private_repos:
        return False
    resolved_private = tuple(dict.fromkeys(c for p in private_repos for c in _repo_candidates(p)))
    return bool(forbidden_match(list(candidates), resolved_private))


def _is_private_resolved(
    ref: str,
    local_dir: Path | None,
    slug: str,
    private_repos: tuple[str, ...],
) -> bool:
    if _is_private_target(ref, private_repos):
        return True
    if local_dir is not None and _is_private_target(str(local_dir), private_repos):
        return True
    if slug and _is_private_target(slug, private_repos):
        return True
    return False


def _apply_leak_patterns(
    text: str,
    compiled_leak_patterns: tuple[re.Pattern[str], ...] | list[re.Pattern[str]],
) -> str:
    if not compiled_leak_patterns or not text:
        return text
    cleaned = text
    for pat_re in compiled_leak_patterns:
        cleaned = pat_re.sub("[redacted-private]", cleaned)

    def _scrub_token(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok in ("[redacted]", "[redacted-private]", "[redacted-path]"):
            return tok
        for pat_re in compiled_leak_patterns:
            tok = pat_re.sub("[redacted-private]", tok)
        if "/" in tok:
            segs: list[str] = []
            for seg in tok.split("/"):
                if seg and seg not in ("[redacted]", "[redacted-private]", "[redacted-path]"):
                    for pat_re in compiled_leak_patterns:
                        seg = pat_re.sub("[redacted-private]", seg)
                segs.append(seg)
            tok = "/".join(segs)
        return tok

    out_lines: list[str] = []
    for raw_line in cleaned.splitlines(keepends=True):
        nl = "\r\n" if raw_line.endswith("\r\n") else ("\n" if raw_line.endswith("\n") else ("\r" if raw_line.endswith("\r") else ""))
        body = raw_line[: len(raw_line) - len(nl)] if nl else raw_line
        for pat_re in compiled_leak_patterns:
            body = pat_re.sub("[redacted-private]", body)
        stripped = body.strip()
        if stripped and stripped != body:
            san_stripped = stripped
            for pat_re in compiled_leak_patterns:
                san_stripped = pat_re.sub("[redacted-private]", san_stripped)
            if san_stripped != stripped:
                body = body.replace(stripped, san_stripped, 1)
        body = re.sub(r"\S+", _scrub_token, body)
        out_lines.append(body + nl)
    return "".join(out_lines)


def _sanitize_public_text(
    text: str,
    private_markers: tuple[str, ...],
    compiled_leak_patterns: tuple[re.Pattern[str], ...] | list[re.Pattern[str]] = (),
) -> str:
    cleaned = redact(text)
    cleaned = _apply_leak_patterns(cleaned, compiled_leak_patterns)
    cleaned = HOME_PATH_RE.sub("[redacted-path]/", cleaned)
    cleaned = PRIVATE_TOKEN_RE.sub("[redacted-private]", cleaned)
    for marker in sorted(private_markers, key=len, reverse=True):
        if len(marker) >= 3:
            cleaned = re.sub(re.escape(marker), "[redacted-private]", cleaned, flags=re.IGNORECASE)
    return cleaned


def _sanitize_path_text(
    raw_path: str,
    private_markers: tuple[str, ...],
    compiled_leak_patterns: tuple[re.Pattern[str], ...] | list[re.Pattern[str]] = (),
) -> str:
    cleaned = _sanitize_public_text(raw_path, private_markers, compiled_leak_patterns)
    if not compiled_leak_patterns or "/" not in cleaned:
        return cleaned
    parts: list[str] = []
    for seg in cleaned.split("/"):
        if seg and seg not in ("[redacted-path]", "[redacted-private]"):
            parts.append(_sanitize_public_text(seg, private_markers, compiled_leak_patterns))
        else:
            parts.append(seg)
    return "/".join(parts)


def _sanitize_commit_line(
    line: str,
    private_markers: tuple[str, ...],
    compiled_leak_patterns: tuple[re.Pattern[str], ...] | list[re.Pattern[str]] = (),
) -> str:
    parts = line.split(" ", 1)
    if len(parts) == 2:
        sha, subject = parts
        safe_subject = _sanitize_public_text(subject, private_markers, compiled_leak_patterns)
        return _sanitize_public_text(f"{sha} {safe_subject}", private_markers, compiled_leak_patterns)
    return _sanitize_public_text(line, private_markers, compiled_leak_patterns)


def _sanitize_grep_line(
    line: str,
    private_markers: tuple[str, ...],
    compiled_leak_patterns: tuple[re.Pattern[str], ...] | list[re.Pattern[str]] = (),
) -> str:
    parts = line.split(":", 2)
    if len(parts) == 3:
        rel_path, lineno, content = parts
        safe_path = _sanitize_path_text(rel_path, private_markers, compiled_leak_patterns)
        safe_content = _sanitize_public_text(content, private_markers, compiled_leak_patterns)
        if compiled_leak_patterns and safe_content == content:
            stripped = content.strip()
            if stripped and stripped != content:
                san_stripped = _sanitize_public_text(stripped, private_markers, compiled_leak_patterns)
                if san_stripped != stripped:
                    safe_content = content.replace(stripped, san_stripped, 1)
        return _sanitize_public_text(f"{safe_path}:{lineno}:{safe_content}", private_markers, compiled_leak_patterns)
    return _sanitize_public_text(line, private_markers, compiled_leak_patterns)


def _unique_key(mapping: dict[str, Any], key: str) -> str:
    if key not in mapping:
        return key
    idx = 2
    while f"{key}#{idx}" in mapping:
        idx += 1
    return f"{key}#{idx}"


def _resolve_repo_ref(ref: str, watched_repos: tuple[str, ...]) -> tuple[str, Path | None]:
    local = _is_local_git_repo(ref)
    if local is not None:
        return _repo_display_slug(ref), local
    for watched in watched_repos:
        w_local = _is_local_git_repo(watched)
        if w_local is None:
            continue
        w_slug = _repo_display_slug(watched)
        if ref == w_slug or ref == w_local.name:
            return w_slug, w_local
    return _repo_display_slug(ref), None


# --- config parsing & validation --------------------------------------------


def parse_precheck_config(
    raw: Any,
    anchor: Path,
    prefix: str,
    *,
    error_cls: type[Exception] = ValueError,
) -> dict[str, Any]:
    """Validate and path-resolve a ``[patrols.precheck_config]`` table."""

    def need(cond: object, msg: str) -> None:
        if not cond:
            raise error_cls(msg)

    def str_list(val: Any, name: str) -> list[str]:
        need(
            isinstance(val, list) and all(isinstance(v, str) and v.strip() for v in val),
            f"{name} must be a list of non-empty strings",
        )
        return [v.strip() for v in val]

    def pos_int(val: Any, name: str, upper: int) -> int:
        need(type(val) is int and 1 <= val <= upper, f"{name} must be an integer in 1..{upper}")
        return int(val)

    need(isinstance(raw, dict), f"{prefix} must be a table")
    unknown = sorted(set(raw) - PRECHECK_CONFIG_KEYS)
    need(not unknown, f"{prefix}: unknown keys {unknown}")

    out: dict[str, Any] = {}
    for key, upper in (
        ("commit_limit", 100),
        ("pr_limit", 100),
        ("activity_window", 1000),
        ("activity_sample", 1000),
        ("ledger_window", 1000),
        ("ledger_sample", 1000),
    ):
        if key in raw:
            out[key] = pos_int(raw[key], f"{prefix}.{key}", upper)

    if "include_github_prs" in raw:
        val = raw["include_github_prs"]
        need(
            type(val) is bool or (isinstance(val, str) and val.strip() == "auto"),
            f"{prefix}.include_github_prs must be true, false, or 'auto'",
        )
        out["include_github_prs"] = val if type(val) is bool else "auto"

    if "gh_bin" in raw:
        val = raw["gh_bin"]
        need(isinstance(val, str) and val.strip(), f"{prefix}.gh_bin must be a non-empty string")
        out["gh_bin"] = _resolve_argv([val.strip()], anchor)[0]

    if "git_timeout_s" in raw:
        val = raw["git_timeout_s"]
        need(
            type(val) in (int, float) and math.isfinite(val) and 0.0 < float(val) <= 120.0,
            f"{prefix}.git_timeout_s must be a finite number in (0, 120]",
        )
        out["git_timeout_s"] = float(val)

    for key in ("overlay_tools_dir", "public_modules_dir", "worker_activity_path", "review_ledger_path"):
        if key in raw:
            val = raw[key]
            need(isinstance(val, str) and val.strip(), f"{prefix}.{key} must be a non-empty string")
            out[key] = _resolve_path(val.strip(), anchor)

    if "profile_cmd" in raw:
        out["profile_cmd"] = _resolve_argv(str_list(raw["profile_cmd"], f"{prefix}.profile_cmd"), anchor)

    if "builtin_host_profile" in raw:
        need(
            type(raw["builtin_host_profile"]) is bool,
            f"{prefix}.builtin_host_profile must be true or false",
        )
        out["builtin_host_profile"] = raw["builtin_host_profile"]

    if "profile_service" in raw:
        val = raw["profile_service"]
        need(isinstance(val, str) and val.strip(), f"{prefix}.profile_service must be a non-empty string")
        try:
            out["profile_service"] = _validate_service_name(val)
        except ValueError as exc:
            raise error_cls(f"{prefix}.profile_service: {exc}") from exc

    if "profile_seconds" in raw:
        val = raw["profile_seconds"]
        need(
            type(val) in (int, float) and math.isfinite(val) and 0.0 < float(val) <= MAX_PROFILE_WINDOW_S,
            f"{prefix}.profile_seconds must be a finite number in (0, {MAX_PROFILE_WINDOW_S:g}]",
        )
        out["profile_seconds"] = float(val)

    if "profile_db_paths" in raw:
        out["profile_db_paths"] = tuple(
            _resolve_path(p, anchor) for p in str_list(raw["profile_db_paths"], f"{prefix}.profile_db_paths")
        )

    if "permission_check_paths" in raw:
        out["permission_check_paths"] = tuple(
            _resolve_path(p, anchor) for p in str_list(raw["permission_check_paths"], f"{prefix}.permission_check_paths")
        )

    if "check_state_path_permissions" in raw:
        need(
            type(raw["check_state_path_permissions"]) is bool,
            f"{prefix}.check_state_path_permissions must be true or false",
        )
        out["check_state_path_permissions"] = raw["check_state_path_permissions"]

    for key in ("dependabot_authors", "leak_exclude_paths", "agent_branch_prefixes", "ai_attribution_markers"):
        if key in raw:
            out[key] = tuple(str_list(raw[key], f"{prefix}.{key}"))

    if "leak_patterns" in raw:
        pats = str_list(raw["leak_patterns"], f"{prefix}.leak_patterns")
        for pat in pats:
            try:
                re.compile(pat, re.IGNORECASE)
            except re.error as exc:
                raise error_cls(f"{prefix}.leak_patterns: invalid regex {pat!r}: {exc}") from exc
        out["leak_patterns"] = tuple(pats)

    if "pin_checks" in raw:
        need(isinstance(raw["pin_checks"], list), f"{prefix}.pin_checks must be a list of tables")
        parsed_pins: list[dict[str, str]] = []
        for idx, entry in enumerate(raw["pin_checks"]):
            ep = f"{prefix}.pin_checks[{idx}]"
            need(isinstance(entry, dict), f"{ep} must be a table")
            need(not (set(entry) - _PIN_CHECK_KEYS), f"{ep}: unknown keys {sorted(set(entry) - _PIN_CHECK_KEYS)}")
            for req in ("source_repo", "pin_file", "target_repo"):
                need(isinstance(entry.get(req), str) and entry[req].strip(), f"{ep}.{req} must be a non-empty string")
            item = {
                "source_repo": _resolve_repo_list([entry["source_repo"].strip()], anchor)[0],
                "pin_file": entry["pin_file"].strip(),
                "target_repo": _resolve_repo_list([entry["target_repo"].strip()], anchor)[0],
                "json_path": "source.revision",
            }
            if "json_path" in entry:
                need(
                    isinstance(entry["json_path"], str) and entry["json_path"].strip(),
                    f"{ep}.json_path must be a non-empty string",
                )
                item["json_path"] = entry["json_path"].strip()
            if "name" in entry:
                need(isinstance(entry["name"], str) and entry["name"].strip(), f"{ep}.name must be a non-empty string")
                item["name"] = entry["name"].strip()
            parsed_pins.append(item)
        out["pin_checks"] = tuple(parsed_pins)

    if "symbol_checks" in raw:
        need(isinstance(raw["symbol_checks"], list), f"{prefix}.symbol_checks must be a list of tables")
        parsed_syms: list[dict[str, Any]] = []
        for idx, entry in enumerate(raw["symbol_checks"]):
            ep = f"{prefix}.symbol_checks[{idx}]"
            need(isinstance(entry, dict), f"{ep} must be a table")
            need(not (set(entry) - _SYMBOL_CHECK_KEYS), f"{ep}: unknown keys {sorted(set(entry) - _SYMBOL_CHECK_KEYS)}")
            for req in ("repo", "pattern"):
                need(isinstance(entry.get(req), str) and entry[req].strip(), f"{ep}.{req} must be a non-empty string")
            item: dict[str, Any] = {
                "repo": _resolve_repo_list([entry["repo"].strip()], anchor)[0],
                "pattern": entry["pattern"].strip(),
                "paths": (),
            }
            if "paths" in entry:
                item["paths"] = tuple(str_list(entry["paths"], f"{ep}.paths"))
            if "name" in entry:
                need(isinstance(entry["name"], str) and entry["name"].strip(), f"{ep}.name must be a non-empty string")
                item["name"] = entry["name"].strip()
            parsed_syms.append(item)
        out["symbol_checks"] = tuple(parsed_syms)

    return out


# --- internal precheck helpers ----------------------------------------------


def _should_query_github(repo: str, local_dir: Path | None, mode: bool | str) -> str | None:
    if mode is False:
        return None
    slug = _repo_display_slug(repo)
    if not _GITHUB_SLUG_RE.fullmatch(slug):
        return None
    if mode is True:
        return slug
    # "auto": only query GitHub when a local checkout actually points to github.com
    if local_dir is not None and "github.com" in _git_origin_url(local_dir).lower():
        return slug
    return None


def _gh_pr_list(
    gh_bin: str,
    slug: str,
    *,
    state: str,
    limit: int,
    fields: str,
    timeout_s: float,
) -> list[dict[str, Any]]:
    cmd = [gh_bin, "pr", "list", "--repo", slug, "--state", state, "--limit", str(limit), "--json", fields]
    with contextlib.suppress(OSError, subprocess.TimeoutExpired, ValueError):
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout_s)
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict)]
    return []


def _recent_commits(
    repos: tuple[str, ...],
    *,
    limit: int,
    timeout_s: float,
    sanitize_public: bool = False,
    private_markers: tuple[str, ...] = (),
    compiled_leak_patterns: tuple[re.Pattern[str], ...] = (),
) -> dict[str, list[str]]:
    recent: dict[str, list[str]] = {}
    for repo in repos:
        local_dir = _is_local_git_repo(repo)
        if local_dir is None:
            continue
        slug = _repo_display_slug(repo)
        key = (
            _unique_key(recent, _sanitize_path_text(slug, private_markers, compiled_leak_patterns))
            if sanitize_public
            else slug
        )
        rc, out = _safe_git(local_dir, ["log", "-n", str(limit), "--oneline"], timeout_s=timeout_s)
        lines = out.splitlines() if rc == 0 and out else []
        recent[key] = (
            [_sanitize_commit_line(ln, private_markers, compiled_leak_patterns) for ln in lines]
            if sanitize_public
            else lines
        )
    return recent


def _json_lookup(data: Any, dotted_path: str) -> Any:
    cur = data
    for key in dotted_path.split("."):
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return None
    return cur


def _read_tail_lines(path: Path, max_lines: int, *, max_bytes: int = 262_144) -> list[str]:
    """Read up to ``max_lines`` non-empty trailing lines in O(1) memory."""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                raw = fh.read()
                nl = raw.find(b"\n")
                raw = raw[nl + 1 :] if nl != -1 else raw
            else:
                raw = fh.read()
    except OSError:
        return []
    lines = [ln.strip() for ln in raw.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    return lines[-max_lines:]


def _format_audit_path(path: Path, root: Path | None = None) -> str:
    try:
        rel = path.resolve().relative_to(Path.home().resolve())
        return f"~/{rel.as_posix()}"
    except (OSError, ValueError):
        pass
    if root is not None and path != root:
        with contextlib.suppress(OSError, ValueError):
            rel = path.resolve().relative_to(root.resolve())
            return f"{root.name}/{rel.as_posix()}"
    return path.name


def _audit_permissions(paths: tuple[Path, ...], *, max_depth: int = 3) -> list[str]:
    """Return regular files under ``paths`` whose POSIX mode is looser than owner-only."""
    if os.name != "posix":  # pragma: no cover - Windows
        return []
    bad: list[str] = []
    seen: set[Path] = set()

    def _inspect_file(fp: Path, root: Path) -> None:
        if fp in seen:
            return
        seen.add(fp)
        with contextlib.suppress(OSError):
            st = os.lstat(fp)
            if not stat.S_ISREG(st.st_mode):
                return
            mode = stat.S_IMODE(st.st_mode)
            if mode not in (0o600, 0o700, 0o400):
                bad.append(f"{mode:o} {_format_audit_path(fp, root)}")

    for root in paths:
        with contextlib.suppress(OSError):
            st = os.lstat(root)
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISREG(st.st_mode):
                _inspect_file(root, root)
            elif stat.S_ISDIR(st.st_mode):
                base_depth = len(root.parts)
                for cur, dirs, files in os.walk(root, followlinks=False):
                    cur_path = Path(cur)
                    depth = len(cur_path.parts) - base_depth
                    if depth >= max_depth:
                        dirs[:] = []
                    for name in files:
                        _inspect_file(cur_path / name, root)
    return sorted(bad)[:25]


# --- the four generic council prechecks -------------------------------------


def _classify_pin_drift(
    src_dir: Path | None,
    tgt_dir: Path | None,
    pinned_rev: str,
    tgt_head: str,
    rc_head: int,
    *,
    timeout_s: float,
) -> tuple[str, list[str]]:
    """Classify pin drift between source pin revision and local target HEAD."""
    if src_dir is None or tgt_dir is None:
        return "checkout_unavailable", []
    if not pinned_rev:
        return "pin_missing", []
    if not _SAFE_REV_RE.fullmatch(pinned_rev):
        return "pinned_revision_unknown", []
    if rc_head != 0 or not tgt_head or not _SAFE_REV_RE.fullmatch(tgt_head):
        return "git_error", []
    rc_cat, _ = _safe_git(tgt_dir, ["cat-file", "-e", f"{pinned_rev}^{{commit}}"], timeout_s=timeout_s)
    if rc_cat == -1:
        return "git_error", []
    if rc_cat != 0:
        return "pinned_revision_unknown", []
    rc_log, log_out = _safe_git(tgt_dir, ["log", "--oneline", f"{pinned_rev}..{tgt_head}"], timeout_s=timeout_s)
    if rc_log != 0:
        return "git_error", []
    if log_out:
        return "lagging", log_out.splitlines()[:12]
    if tgt_head.lower().startswith(pinned_rev.lower()):
        return "in_sync", []
    rc_anc, _ = _safe_git(tgt_dir, ["merge-base", "--is-ancestor", tgt_head, pinned_rev], timeout_s=timeout_s)
    return ("target_behind_pin" if rc_anc == 0 else "git_error"), []


def run_drift_precheck(cfg: PatrolConfig, patrol: PatrolSpec) -> dict[str, Any]:
    """Cross-repo pin drift, recent commits, overlay-vs-public inventory, and open PRs."""
    pc = patrol.precheck_config
    commit_limit = int(pc.get("commit_limit", 6))
    pr_limit = int(pc.get("pr_limit", 8))
    include_gh = pc.get("include_github_prs", "auto")
    gh_bin = str(pc.get("gh_bin", "gh"))
    timeout_s = float(pc.get("git_timeout_s", 25.0))
    is_public = patrol.notify_visibility == "public"
    compiled_leak_pats = tuple(
        re.compile(p, re.IGNORECASE)
        for p in pc.get("leak_patterns", ())
        if isinstance(p, str) and p
    )
    target_repos = tuple(r for r in patrol.repos if not (is_public and _is_private_target(r, patrol.private_repos)))

    pin_drift: list[dict[str, Any]] = []
    for entry in pc.get("pin_checks", ()):
        src_slug, src_dir = _resolve_repo_ref(entry["source_repo"], patrol.repos)
        tgt_slug, tgt_dir = _resolve_repo_ref(entry["target_repo"], patrol.repos)
        if is_public and (
            _is_private_resolved(entry["source_repo"], src_dir, src_slug, patrol.private_repos)
            or _is_private_resolved(entry["target_repo"], tgt_dir, tgt_slug, patrol.private_repos)
        ):
            continue
        pin_rel = entry["pin_file"]
        json_path = entry.get("json_path", "source.revision")
        pinned_rev = ""
        if src_dir is not None:
            candidate = (src_dir / pin_rel).resolve()
            with contextlib.suppress(OSError, ValueError):
                if candidate.is_relative_to(src_dir.resolve()) and candidate.is_file():
                    val = _json_lookup(json.loads(candidate.read_text(encoding="utf-8")), json_path)
                    if isinstance(val, str):
                        pinned_rev = val.strip()
        tgt_head = ""
        rc_head = -1
        if tgt_dir is not None:
            rc_head, out = _safe_git(tgt_dir, ["rev-parse", "HEAD"], timeout_s=timeout_s)
            if rc_head == 0:
                tgt_head = out
        status, unpinned = _classify_pin_drift(
            src_dir, tgt_dir, pinned_rev, tgt_head, rc_head, timeout_s=timeout_s
        )
        out_src = _sanitize_path_text(src_slug, patrol.private_markers, compiled_leak_pats) if is_public else src_slug
        out_tgt = _sanitize_path_text(tgt_slug, patrol.private_markers, compiled_leak_pats) if is_public else tgt_slug
        out_pin = _sanitize_path_text(pin_rel, patrol.private_markers, compiled_leak_pats) if is_public else pin_rel
        out_name = entry.get("name") or f"{out_src}:{out_pin}->{out_tgt}"
        if is_public:
            out_name = _sanitize_public_text(out_name, patrol.private_markers, compiled_leak_pats)
            unpinned = [_sanitize_commit_line(ln, patrol.private_markers, compiled_leak_pats) for ln in unpinned]
        safe_pinned = (
            pinned_rev[:12]
            if pinned_rev and _SAFE_REV_RE.fullmatch(pinned_rev)
            else ("[invalid-revision]" if pinned_rev else "")
        )
        safe_head = (
            tgt_head[:12]
            if tgt_head and _SAFE_REV_RE.fullmatch(tgt_head)
            else ("[invalid-revision]" if tgt_head else "")
        )
        pin_drift.append({
            "name": out_name,
            "source_repo": out_src,
            "pin_file": out_pin,
            "target_repo": out_tgt,
            "pinned_revision": safe_pinned,
            "target_head": safe_head,
            "status": status,
            "unpinned_commit_count": len(unpinned),
            "unpinned_commits": unpinned,
        })

    overlay_tools_dir: Path | None = pc.get("overlay_tools_dir")
    public_modules_dir: Path | None = pc.get("public_modules_dir")
    overlay_tools = (
        sorted(p.name for p in overlay_tools_dir.iterdir() if p.is_file() and p.suffix in (".py", ".sh"))
        if isinstance(overlay_tools_dir, Path) and overlay_tools_dir.is_dir()
        else []
    )
    public_modules = (
        sorted(p.name for p in public_modules_dir.glob("*.py") if p.is_file())
        if isinstance(public_modules_dir, Path) and public_modules_dir.is_dir()
        else []
    )

    open_prs: dict[str, list[dict[str, Any]]] = {}
    queried_open: set[str] = set()
    for repo in target_repos:
        slug = _should_query_github(repo, _is_local_git_repo(repo), include_gh)
        if slug and slug not in queried_open:
            queried_open.add(slug)
            raw_prs = _gh_pr_list(
                gh_bin, slug, state="open", limit=pr_limit, fields="number,title,createdAt,headRefName", timeout_s=timeout_s
            )
            pr_key = (
                _unique_key(open_prs, _sanitize_path_text(slug, patrol.private_markers, compiled_leak_pats))
                if is_public
                else slug
            )
            if is_public:
                open_prs[pr_key] = [
                    {
                        **p,
                        "title": (
                            _sanitize_public_text(p["title"], patrol.private_markers, compiled_leak_pats)
                            if isinstance(p.get("title"), str)
                            else p.get("title")
                        ),
                        "headRefName": (
                            _sanitize_path_text(p["headRefName"], patrol.private_markers, compiled_leak_pats)
                            if isinstance(p.get("headRefName"), str)
                            else p.get("headRefName")
                        ),
                    }
                    for p in raw_prs
                ]
            else:
                open_prs[pr_key] = raw_prs

    return {
        "precheck": "drift",
        "pin_drift": pin_drift,
        "recent_commits": _recent_commits(
            target_repos,
            limit=commit_limit,
            timeout_s=timeout_s,
            sanitize_public=is_public,
            private_markers=patrol.private_markers,
            compiled_leak_patterns=compiled_leak_pats,
        ),
        "overlay_tools_candidates_for_public_promotion": overlay_tools,
        "public_modules": public_modules,
        "open_prs": open_prs,
    }


def run_craft_precheck(cfg: PatrolConfig, patrol: PatrolSpec) -> dict[str, Any]:
    """Optional host profiling snapshot, recent commits, symbol checks, and open Dependabot PRs."""
    pc = patrol.precheck_config
    commit_limit = int(pc.get("commit_limit", 6))
    pr_limit = int(pc.get("pr_limit", 10))
    include_gh = pc.get("include_github_prs", "auto")
    gh_bin = str(pc.get("gh_bin", "gh"))
    timeout_s = float(pc.get("git_timeout_s", 25.0))
    profile_cmd: tuple[str, ...] = pc.get("profile_cmd", ())
    dependabot_authors: tuple[str, ...] = pc.get("dependabot_authors", ("dependabot",))
    is_public = patrol.notify_visibility == "public"
    compiled_leak_pats = tuple(
        re.compile(p, re.IGNORECASE)
        for p in pc.get("leak_patterns", ())
        if isinstance(p, str) and p
    )
    target_repos = tuple(r for r in patrol.repos if not (is_public and _is_private_target(r, patrol.private_repos)))

    live_profile: dict[str, Any] | None = None
    use_builtin_profile = pc.get("builtin_host_profile")
    if profile_cmd:
        try:
            proc = subprocess.run(
                list(profile_cmd),
                cwd=str(patrol.workdir),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=min(45.0, patrol.timeout_s),
            )
            raw_out = redact((proc.stdout or "").strip())
            if raw_out:
                try:
                    parsed = json.loads(raw_out)
                    live_profile = parsed if isinstance(parsed, dict) else {"value": parsed}
                except ValueError:
                    live_profile = {"raw": raw_out[:500]}
            elif proc.returncode != 0:
                live_profile = {"error": f"profile_cmd exited {proc.returncode}: {redact(proc.stderr).strip()[:300]}"}
            else:
                live_profile = {}
        except (OSError, subprocess.TimeoutExpired) as exc:
            live_profile = {"error": f"profile_cmd failed: {type(exc).__name__}"}
    elif use_builtin_profile is True or (use_builtin_profile is None and bool(pc.get("profile_service"))):
        try:
            svc = str(pc.get("profile_service") or DEFAULT_PROFILE_SERVICE)
            win = min(float(pc.get("profile_seconds", DEFAULT_PROFILE_WINDOW_S)), patrol.timeout_s)
            dbs = pc.get("profile_db_paths")
            live_profile = profile_service(
                service=svc,
                seconds=win,
                db_paths=dbs,
            )
        except (ValueError, OSError) as exc:
            live_profile = {"error": f"builtin_host_profile failed: {type(exc).__name__}"}

    symbol_refs: list[dict[str, Any]] = []
    for entry in pc.get("symbol_checks", ()):
        slug, repo_dir = _resolve_repo_ref(entry["repo"], patrol.repos)
        if is_public and _is_private_resolved(entry["repo"], repo_dir, slug, patrol.private_repos):
            continue
        pattern = entry["pattern"]
        paths = list(entry.get("paths") or ())
        matches: list[str] = []
        if repo_dir is not None:
            args = ["grep", "-n", "-e", pattern, "--", *paths] if paths else ["grep", "-n", "-e", pattern]
            rc, out = _safe_git(repo_dir, args, timeout_s=timeout_s)
            if rc == 0 and out:
                matches = out.splitlines()[:20]
        out_slug = _sanitize_path_text(slug, patrol.private_markers, compiled_leak_pats) if is_public else slug
        out_name = entry.get("name") or pattern
        if is_public:
            out_name = _sanitize_public_text(out_name, patrol.private_markers, compiled_leak_pats)
            matches = [_sanitize_grep_line(ln, patrol.private_markers, compiled_leak_pats) for ln in matches]
        symbol_refs.append({
            "name": out_name,
            "repo": out_slug,
            "pattern": _sanitize_public_text(pattern, patrol.private_markers, compiled_leak_pats) if is_public else pattern,
            "matches": matches,
        })

    dep_prs: dict[str, list[dict[str, Any]]] = {}
    queried_dep: set[str] = set()
    for repo in target_repos:
        slug = _should_query_github(repo, _is_local_git_repo(repo), include_gh)
        if slug and slug not in queried_dep:
            queried_dep.add(slug)
            prs = _gh_pr_list(
                gh_bin, slug, state="open", limit=pr_limit, fields="number,title,author,createdAt", timeout_s=timeout_s
            )
            dep_key = (
                _unique_key(dep_prs, _sanitize_path_text(slug, patrol.private_markers, compiled_leak_pats))
                if is_public
                else slug
            )
            dep_prs[dep_key] = [
                {
                    "number": p.get("number"),
                    "title": (
                        _sanitize_public_text(p["title"], patrol.private_markers, compiled_leak_pats)
                        if is_public and isinstance(p.get("title"), str)
                        else p.get("title")
                    ),
                    "createdAt": p.get("createdAt"),
                }
                for p in prs
                if any(
                    tok.lower() in str((p.get("author") or {}).get("login") or "").lower()
                    for tok in dependabot_authors
                )
            ]

    return {
        "precheck": "craft",
        "live_host_profile": live_profile,
        "recent_commits": _recent_commits(
            target_repos,
            limit=commit_limit,
            timeout_s=timeout_s,
            sanitize_public=is_public,
            private_markers=patrol.private_markers,
            compiled_leak_patterns=compiled_leak_pats,
        ),
        "symbol_refs": symbol_refs,
        "open_dependabot_prs": dep_prs,
    }


def run_trace_precheck(cfg: PatrolConfig, patrol: PatrolSpec) -> dict[str, Any]:
    """Bounded operational trace summary from worker-activity and review-ledger JSONL logs."""
    pc = patrol.precheck_config
    activity_path: Path | None = pc.get("worker_activity_path")
    ledger_path: Path | None = pc.get("review_ledger_path")
    activity_window = int(pc.get("activity_window", 20))
    activity_sample = int(pc.get("activity_sample", 8))
    ledger_window = int(pc.get("ledger_window", 10))
    ledger_sample = int(pc.get("ledger_sample", 6))

    worker_events: list[dict[str, Any]] = []
    if isinstance(activity_path, Path) and activity_path.is_file():
        for ln in _read_tail_lines(activity_path, activity_window):
            with contextlib.suppress(ValueError):
                ev = json.loads(ln)
                if isinstance(ev, dict):
                    entry: dict[str, Any] = {
                        "item_id": ev.get("item_id"),
                        "route": ev.get("route"),
                        "outcome": ev.get("outcome"),
                        "elapsed_s": ev.get("elapsed_s"),
                        "review_retries": ev.get("review_retries", 0),
                        "pr_url": ev.get("pr_url"),
                        "ts": ev.get("ts"),
                    }
                    for phase_key in ("initial_turn_s", "review_gate_s", "retry_turns_s", "pr_step_s"):
                        phase_val = ev.get(phase_key)
                        if isinstance(phase_val, (int, float)) and not isinstance(phase_val, bool) and math.isfinite(phase_val):
                            entry[phase_key] = phase_val
                    raw_rounds = ev.get("review_rounds")
                    if isinstance(raw_rounds, list):
                        entry["review_rounds"] = [
                            {
                                "round": r.get("round"),
                                "verdict": r.get("verdict")
                                or ("approved" if r.get("passed") else ("rejected" if r.get("rejected") else "error")),
                                "passed": r.get("passed"),
                                "elapsed_s": r.get("elapsed_s"),
                            }
                            for r in raw_rounds[:20]
                            if isinstance(r, dict)
                        ]
                    for key in ("failure_stage", "exit_code", "error_class", "branch", "branch_ref", "branch_pushed"):
                        if key in ev:
                            entry[key] = ev.get(key)
                    raw_cause = ev.get("unconfirmed_cause")
                    if isinstance(raw_cause, str) and raw_cause in UNCONFIRMED_CAUSES:
                        entry["unconfirmed_cause"] = raw_cause
                    raw_count = ev.get("unfinished_tool_count")
                    if type(raw_count) is int and raw_count >= 0:
                        entry["unfinished_tool_count"] = raw_count
                    raw_statuses = ev.get("unfinished_tool_statuses")
                    if isinstance(raw_statuses, dict):
                        entry["unfinished_tool_statuses"] = _sanitize_unfinished_tool_statuses(raw_statuses)
                    raw_trigger = ev.get("trigger_error_class")
                    if isinstance(raw_trigger, str) and raw_trigger in ACP_TRIGGER_ERROR_CLASSES:
                        entry["trigger_error_class"] = raw_trigger
                    worker_events.append(entry)

    trials: list[dict[str, Any]] = []
    if isinstance(ledger_path, Path) and ledger_path.is_file():
        for ln in _read_tail_lines(ledger_path, ledger_window):
            with contextlib.suppress(ValueError):
                t = json.loads(ln)
                if isinstance(t, dict):
                    reviewers = t.get("role_reviewers")
                    verdicts = (
                        {k: (v.get("verdict") if isinstance(v, dict) else v) for k, v in reviewers.items()}
                        if isinstance(reviewers, dict)
                        else {}
                    )
                    trials.append({
                        "trial_id": t.get("trial_id"),
                        "artifact": t.get("artifact"),
                        "full_diff_chars": t.get("full_diff_chars"),
                        "truncated": t.get("truncated"),
                        "role_verdicts": verdicts,
                    })

    outcomes = dict(Counter(e["outcome"] for e in worker_events if e.get("outcome") is not None))
    return {
        "precheck": "trace",
        "recent_worker_outcomes": outcomes,
        "recent_worker_events": worker_events[-activity_sample:],
        "recent_role_review_trials": trials[-ledger_sample:],
    }


_MAX_LEAK_DIAGNOSTICS = 25


def _sanitize_leak_path(
    rel_path: str,
    private_markers: tuple[str, ...],
    compiled_leak_pats: tuple[re.Pattern[str], ...] | list[re.Pattern[str]],
) -> str:
    return _sanitize_path_text(rel_path, private_markers, compiled_leak_pats)


def _match_path_leak_reasons(
    rel_path: str,
    *,
    check_optional: bool,
    fixed_re: re.Pattern[str] | None,
    compiled_leak_pats: tuple[re.Pattern[str], ...] | list[re.Pattern[str]],
) -> list[str]:
    reasons: list[str] = []
    if PRIVATE_SUFFIX_RE.search(rel_path):
        reasons.append("private_repo_suffix")
    if check_optional:
        if fixed_re is not None and fixed_re.search(rel_path):
            reasons.append("private_marker")
        segs = [s for line in rel_path.splitlines() for s in line.split("/") if s]
        if any(pat_re.search(rel_path) or any(pat_re.search(seg) for seg in segs) for pat_re in compiled_leak_pats):
            reasons.append("leak_pattern")
    return reasons


def _scan_repo_private_leaks(
    repo_dir: Path,
    *,
    exclude_specs: list[str],
    private_markers: tuple[str, ...],
    leak_patterns: tuple[str, ...],
    timeout_s: float,
    max_leaks: int = 15,
) -> dict[str, Any]:
    """Scan tracked text files for mandatory -personal refs, private markers, and regex leak patterns.

    Returns explicit completeness status, sanitized location + rule-category leak records (never
    raw matched line content), and sanitized failure/truncation diagnostics so an incomplete scan
    is never represented as clean. Mandatory private-repo-suffix detection covers all tracked
    public files independently of optional pattern exclusions.
    """
    deadline = time.monotonic() + timeout_s
    fixed_markers = [m for m in private_markers if len(m) >= 3]
    fixed_re = re.compile("|".join(re.escape(m) for m in fixed_markers), re.IGNORECASE) if fixed_markers else None
    compiled_leak_pats = tuple(re.compile(p, re.IGNORECASE) for p in leak_patterns)
    can_prescan = not any(tok in p for p in leak_patterns for tok in ("\\A", "\\Z", "-m", "(?"))
    prescan_leak_pats = tuple(re.compile(p, re.IGNORECASE | re.MULTILINE) for p in leak_patterns) if can_prescan else ()

    complete = True
    leaks: list[str] = []
    diagnostics: list[str] = []
    omitted_diag_noted = False

    def add_diag(msg: str) -> None:
        nonlocal complete, omitted_diag_noted
        complete = False
        safe_msg = _sanitize_public_text(msg, private_markers, compiled_leak_pats)
        if len(diagnostics) < _MAX_LEAK_DIAGNOSTICS:
            diagnostics.append(safe_msg)
        elif not omitted_diag_noted:
            diagnostics.append("additional_diagnostics_omitted")
            omitted_diag_noted = True

    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        add_diag("scan_deadline_exceeded (scanned 0 files)")
        return {"complete": complete, "leaks": leaks, "diagnostics": diagnostics, "scanned_files": 0}

    rc_all, raw_all, err_all = _safe_git_detailed(repo_dir, ["ls-files", "-z", "--", "."], timeout_s=remaining)
    if rc_all != 0:
        add_diag(f"git_ls_files_failed:{err_all or f'exit_{rc_all}'}")
        return {"complete": complete, "leaks": leaks, "diagnostics": diagnostics, "scanned_files": 0}

    all_files = [p for p in raw_all.split("\x00") if p]
    if not all_files:
        return {"complete": True, "leaks": [], "diagnostics": [], "scanned_files": 0}

    optional_files: set[str]
    if exclude_specs and (fixed_re is not None or compiled_leak_pats):
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            add_diag(f"scan_deadline_exceeded (scanned 0/{len(all_files)} files)")
            return {"complete": complete, "leaks": leaks, "diagnostics": diagnostics, "scanned_files": 0}
        rc_opt, raw_opt, err_opt = _safe_git_detailed(
            repo_dir, ["ls-files", "-z", "--", ".", *exclude_specs], timeout_s=remaining
        )
        if rc_opt != 0:
            add_diag(f"git_ls_files_exclude_failed:{err_opt or f'exit_{rc_opt}'}")
            optional_files = set(all_files)
        else:
            optional_files = {p for p in raw_opt.split("\x00") if p}
    else:
        optional_files = set(all_files)

    resolved_root = repo_dir.resolve()
    scanned_files = 0
    aborted = False

    for rel_path in all_files:
        if time.monotonic() >= deadline:
            add_diag(f"scan_deadline_exceeded (scanned {scanned_files}/{len(all_files)} files)")
            break

        check_optional = rel_path in optional_files
        safe_path: str | None = None

        path_reasons = _match_path_leak_reasons(
            rel_path,
            check_optional=check_optional,
            fixed_re=fixed_re,
            compiled_leak_pats=compiled_leak_pats,
        )
        if path_reasons:
            safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
            leaks.append(f"{safe_path}:0: [redacted-private] ({', '.join(path_reasons)}, path)")
            if len(leaks) >= max_leaks:
                add_diag(f"max_leaks_reached (limit={max_leaks})")
                break

        full_path = repo_dir / rel_path
        try:
            st = os.lstat(full_path)
            if stat.S_ISLNK(st.st_mode):
                if not full_path.parent.resolve().is_relative_to(resolved_root):
                    if safe_path is None:
                        safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
                    add_diag(f"path_outside_repo:{safe_path}")
                    continue
                target = os.readlink(full_path)
                symlink_reasons = _match_path_leak_reasons(
                    target,
                    check_optional=check_optional,
                    fixed_re=fixed_re,
                    compiled_leak_pats=compiled_leak_pats,
                )
                if symlink_reasons:
                    if safe_path is None:
                        safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
                    leaks.append(f"{safe_path}:0: [redacted-private] ({', '.join(symlink_reasons)}, symlink)")
                    if len(leaks) >= max_leaks:
                        add_diag(f"max_leaks_reached (limit={max_leaks})")
                        break
                scanned_files += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                if safe_path is None:
                    safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
                entry_kind = "directory_or_submodule" if stat.S_ISDIR(st.st_mode) else "non_regular_file"
                add_diag(f"unscannable_entry:{safe_path} ({entry_kind})")
                continue
            if not full_path.resolve().is_relative_to(resolved_root):
                if safe_path is None:
                    safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
                add_diag(f"path_outside_repo:{safe_path}")
                continue
            if st.st_size == 0:
                scanned_files += 1
                continue
            with full_path.open("rb") as fh:
                raw = fh.read(_MAX_LEAK_SCAN_BYTES + 1)
        except OSError as exc:
            if safe_path is None:
                safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
            add_diag(f"file_read_error:{safe_path} ({type(exc).__name__})")
            continue

        oversized = len(raw) > _MAX_LEAK_SCAN_BYTES
        if oversized:
            raw = raw[:_MAX_LEAK_SCAN_BYTES]

        if b"\x00" in raw:
            if safe_path is None:
                safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
            suffix = f" (exceeded {_MAX_LEAK_SCAN_BYTES} bytes)" if oversized else ""
            add_diag(f"binary_file_unscanned:{safe_path}{suffix}")
            bin_reasons: list[str] = []
            for probe in (
                raw.decode("utf-8", errors="ignore"),
                raw.replace(b"\x00", b"").decode("utf-8", errors="ignore"),
            ):
                if PRIVATE_SUFFIX_RE.search(probe) and "private_repo_suffix" not in bin_reasons:
                    bin_reasons.append("private_repo_suffix")
                if check_optional:
                    if fixed_re is not None and fixed_re.search(probe) and "private_marker" not in bin_reasons:
                        bin_reasons.append("private_marker")
                    if any(pat_re.search(probe) for pat_re in compiled_leak_pats) and "leak_pattern" not in bin_reasons:
                        bin_reasons.append("leak_pattern")
            if bin_reasons:
                leaks.append(f"{safe_path}:0: [redacted-private] ({', '.join(bin_reasons)}, binary)")
                if len(leaks) >= max_leaks:
                    add_diag(f"max_leaks_reached (limit={max_leaks})")
                    break
            continue

        if oversized:
            if safe_path is None:
                safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
            add_diag(f"file_truncated:{safe_path} (exceeded {_MAX_LEAK_SCAN_BYTES} bytes)")

        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")

        if not check_optional:
            if not PRIVATE_SUFFIX_RE.search(text):
                scanned_files += 1
                continue
        elif can_prescan and not (
            PRIVATE_SUFFIX_RE.search(text)
            or (fixed_re is not None and fixed_re.search(text))
            or any(pat_re.search(text) for pat_re in prescan_leak_pats)
        ):
            scanned_files += 1
            continue

        lines = text[:-1].split("\n") if text.endswith("\n") else text.split("\n")
        for lineno, line in enumerate(lines, 1):
            if (lineno & 0xFF) == 0 and time.monotonic() >= deadline:
                add_diag(f"scan_deadline_exceeded (scanned {scanned_files}/{len(all_files)} files)")
                aborted = True
                break
            reasons: list[str] = []
            if PRIVATE_SUFFIX_RE.search(line):
                reasons.append("private_repo_suffix")
            if check_optional:
                if fixed_re is not None and fixed_re.search(line):
                    reasons.append("private_marker")
                if any(pat_re.search(line) for pat_re in compiled_leak_pats):
                    reasons.append("leak_pattern")
            if reasons:
                if safe_path is None:
                    safe_path = _sanitize_leak_path(rel_path, private_markers, compiled_leak_pats)
                leaks.append(f"{safe_path}:{lineno}: [redacted-private] ({', '.join(reasons)})")
                if len(leaks) >= max_leaks:
                    add_diag(f"max_leaks_reached (limit={max_leaks})")
                    aborted = True
                    break
        if aborted:
            break
        scanned_files += 1

    return {
        "complete": complete,
        "leaks": leaks,
        "diagnostics": diagnostics,
        "scanned_files": scanned_files,
    }


def _sanitize_permission_entry(
    entry: str,
    private_markers: tuple[str, ...],
    compiled_leak_pats: tuple[re.Pattern[str], ...],
) -> str:
    parts = entry.split(" ", 1)
    if len(parts) == 2:
        mode, display_path = parts
        safe_path = _sanitize_path_text(display_path, private_markers, compiled_leak_pats)
        return _sanitize_public_text(f"{mode} {safe_path}", private_markers, compiled_leak_pats)
    return _sanitize_path_text(entry, private_markers, compiled_leak_pats)


def run_sentinel_precheck(cfg: PatrolConfig, patrol: PatrolSpec) -> dict[str, Any]:
    """Security, public/private boundary hygiene, forbidden-repo touch, permission, and AI-PR audit."""
    pc = patrol.precheck_config
    commit_limit = int(pc.get("commit_limit", 8))
    pr_limit = int(pc.get("pr_limit", 6))
    include_gh = pc.get("include_github_prs", "auto")
    gh_bin = str(pc.get("gh_bin", "gh"))
    timeout_s = float(pc.get("git_timeout_s", 25.0))
    leak_patterns: tuple[str, ...] = pc.get("leak_patterns", ())
    exclude_paths: tuple[str, ...] = pc.get("leak_exclude_paths", ("tests/",))
    perm_paths: tuple[Path, ...] = pc.get("permission_check_paths", ())
    check_state_perms = bool(pc.get("check_state_path_permissions", True))
    branch_prefixes: tuple[str, ...] = pc.get("agent_branch_prefixes", ("worker/",))
    attr_markers: tuple[str, ...] = pc.get("ai_attribution_markers", DEFAULT_AI_ATTRIBUTION_MARKERS)

    compiled_leak_pats = tuple(re.compile(p, re.IGNORECASE) for p in leak_patterns)
    public_repos = tuple(r for r in patrol.repos if not _is_private_target(r, patrol.private_repos))
    exclude_specs = [p if p.startswith(":!") else f":!{p}" for p in exclude_paths]
    forbidden_tokens = tuple(
        dict.fromkeys(
            tok.lower()
            for entry in cfg.forbidden_repos
            for tok in (entry, entry.rsplit("/", 1)[-1])
            if tok
        )
    )

    recent_commits: dict[str, list[str]] = {}
    private_leaks: dict[str, dict[str, Any]] = {}
    forbidden_touches: dict[str, list[str]] = {}
    recent_agent_prs: dict[str, list[dict[str, Any]]] = {}
    queried_gh_slugs: set[str] = set()

    for repo in public_repos:
        is_local_cfg = _is_configured_local_repo_path(repo)
        local_dir, unavailable_diag = _inspect_local_git_repo(repo) if is_local_cfg else (None, "")
        slug = _repo_display_slug(repo)
        safe_slug = _sanitize_path_text(slug, patrol.private_markers, compiled_leak_pats)
        if local_dir is not None:
            rc, out = _safe_git(local_dir, ["log", "-n", str(commit_limit), "--oneline"], timeout_s=timeout_s)
            commits_key = _unique_key(recent_commits, safe_slug)
            recent_commits[commits_key] = (
                [_sanitize_commit_line(ln, patrol.private_markers, compiled_leak_pats) for ln in out.splitlines()]
                if rc == 0 and out
                else []
            )

            leaks_key = _unique_key(private_leaks, safe_slug)
            private_leaks[leaks_key] = _scan_repo_private_leaks(
                local_dir,
                exclude_specs=exclude_specs,
                private_markers=patrol.private_markers,
                leak_patterns=leak_patterns,
                timeout_s=timeout_s,
            )

            rc_t, out_t = _safe_git(local_dir, ["log", "-n", "10", "--name-only", "--pretty=format:"], timeout_s=timeout_s)
            touches = (
                sorted({
                    _sanitize_path_text(ln.strip(), patrol.private_markers, compiled_leak_pats)
                    for ln in out_t.splitlines()
                    if ln.strip() and any(tok in ln.lower() for tok in forbidden_tokens)
                })[:10]
                if rc_t == 0 and out_t
                else []
            )
            touches_key = _unique_key(forbidden_touches, safe_slug)
            forbidden_touches[touches_key] = touches
        elif is_local_cfg:
            leaks_key = _unique_key(private_leaks, safe_slug)
            private_leaks[leaks_key] = {
                "complete": False,
                "leaks": [],
                "diagnostics": [
                    _sanitize_public_text(
                        f"{unavailable_diag}:{safe_slug}",
                        patrol.private_markers,
                        compiled_leak_pats,
                    )
                ],
                "scanned_files": 0,
            }

        gh_slug = _should_query_github(repo, local_dir, include_gh)
        if gh_slug and gh_slug not in queried_gh_slugs:
            queried_gh_slugs.add(gh_slug)
            prs = _gh_pr_list(
                gh_bin, gh_slug, state="all", limit=pr_limit, fields="number,state,headRefName,title,body", timeout_s=timeout_s
            )
            safe_gh_slug = _unique_key(
                recent_agent_prs,
                _sanitize_path_text(gh_slug, patrol.private_markers, compiled_leak_pats),
            )
            recent_agent_prs[safe_gh_slug] = [
                {
                    "number": p.get("number"),
                    "state": (
                        _sanitize_public_text(p["state"], patrol.private_markers, compiled_leak_pats)
                        if isinstance(p.get("state"), str)
                        else p.get("state")
                    ),
                    "branch": (
                        _sanitize_path_text(p["headRefName"], patrol.private_markers, compiled_leak_pats)
                        if isinstance(p.get("headRefName"), str)
                        else p.get("headRefName")
                    ),
                    "has_ai_attribution": any(m in (p.get("body") or "") for m in attr_markers),
                }
                for p in prs
                if any(str(p.get("headRefName") or "").startswith(pref) for pref in branch_prefixes)
            ]

    audit_targets = list(perm_paths)
    if check_state_perms and cfg.state_path.exists():
        audit_targets.append(cfg.state_path)
    audited_perms = [
        _sanitize_permission_entry(entry, patrol.private_markers, compiled_leak_pats)
        for entry in _audit_permissions(tuple(audit_targets))
    ]

    return {
        "precheck": "sentinel",
        "recent_commits": recent_commits,
        "public_repo_private_leaks": private_leaks,
        "recent_forbidden_repo_touches": forbidden_touches,
        "non_0600_config_or_state_files": audited_perms,
        "recent_agent_prs": recent_agent_prs,
    }


_PRECHECK_DISPATCH = {
    "drift": run_drift_precheck,
    "craft": run_craft_precheck,
    "trace": run_trace_precheck,
    "sentinel": run_sentinel_precheck,
}


def run_builtin_precheck(
    cfg: PatrolConfig,
    patrol: PatrolSpec,
    kind: str | None = None,
) -> dict[str, Any]:
    """Dispatch one of the built-in council patrol prechecks (drift, craft, trace, sentinel)."""
    selected = (kind if kind is not None else patrol.precheck).strip()
    fn = _PRECHECK_DISPATCH.get(selected)
    if fn is None:
        raise ValueError(f"unknown built-in precheck {selected!r} (expected one of {sorted(BUILTIN_PRECHECKS)})")
    return fn(cfg, patrol)

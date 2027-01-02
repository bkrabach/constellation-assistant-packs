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
    "commit_limit", "pr_limit", "include_github_prs", "gh_bin", "git_timeout_s",
    # drift (intent-steward)
    "pin_checks", "overlay_tools_dir", "public_modules_dir",
    # craft (simplifier-craft)
    "profile_cmd", "builtin_host_profile", "profile_service", "profile_seconds", "profile_db_paths",
    "symbol_checks", "dependabot_authors",
    # trace (evolution-lab)
    "worker_activity_path", "review_ledger_path", "activity_window", "activity_sample", "ledger_window", "ledger_sample",
    # sentinel (user-sentinel)
    "leak_patterns", "leak_exclude_paths", "permission_check_paths", "check_state_path_permissions",
    "agent_branch_prefixes", "ai_attribution_markers",
})

_PIN_CHECK_KEYS = frozenset({"source_repo", "pin_file", "target_repo", "json_path", "name"})
_SYMBOL_CHECK_KEYS = frozenset({"repo", "pattern", "paths", "name"})
_GITHUB_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SAFE_REV_RE = re.compile(r"^[0-9a-fA-F]{4,64}$")
HOME_PATH_RE = re.compile(r"(?:/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/|C:\\Users\\[A-Za-z0-9._-]+\\)", re.IGNORECASE)
PRIVATE_TOKEN_RE = re.compile(rf"[A-Za-z0-9_./:-]*{PRIVATE_SUFFIX_RE.pattern}", re.IGNORECASE)
DEFAULT_AI_ATTRIBUTION_MARKERS = ("[Agent \u00b7 AI]",)
_MAX_LEAK_SCAN_BYTES = 2 * 1024 * 1024
_MAX_LEAK_DIAGNOSTICS = 25
_REDACTED_PLACEHOLDERS = frozenset({"[redacted]", "[redacted-private]", "[redacted-path]"})

_PRESERVED_SCHEMA_KEYS = frozenset({
    "precheck", "recent_commits", "public_repo_private_leaks",
    "recent_forbidden_repo_touches", "non_0600_config_or_state_files",
    "recent_agent_prs", "complete", "leaks", "diagnostics", "scanned_files",
    "number", "state", "branch", "has_ai_attribution",
    "pin_drift", "overlay_tools_candidates_for_public_promotion", "public_modules", "open_prs",
    "live_host_profile", "symbol_refs", "open_dependabot_prs",
    "recent_worker_outcomes", "recent_worker_events", "recent_role_review_trials",
    "id", "role", "outcome", "dry_run", "reason", "repo_changed", "summary",
    "filed_count", "filed", "rejected", "previous_interval_hours", "next_interval_hours",
    "error", "active_queue", "status", "patrol_id", "kind", "raw", "investigation_mode",
    "name", "source_repo", "pin_file", "target_repo", "pinned_revision",
    "target_head", "unpinned_commit_count", "unpinned_commits",
    "repo", "pattern", "matches", "title", "createdAt", "headRefName",
    "item_id", "route", "elapsed_s", "review_retries", "pr_url", "ts",
    "initial_turn_s", "review_gate_s", "retry_turns_s", "pr_step_s",
    "review_rounds", "round", "verdict", "passed", "head_sha", "approvals",
    "diff_chars", "files_changed", "fix_turn_s",
    "failure_stage", "exit_code", "error_class", "branch_ref", "branch_pushed",
    "unconfirmed_cause", "unfinished_tool_count", "unfinished_tool_statuses", "trigger_error_class",
    "trial_id", "artifact", "full_diff_chars", "truncated", "role_verdicts",
    "severity", "private_target",
})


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
    cmd = ["git", "--no-replace-objects", "-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false", "-C", str(repo_dir), *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except OSError as exc:
        return -1, "", type(exc).__name__
    return proc.returncode, proc.stdout or "", ("" if proc.returncode == 0 else f"exit_{proc.returncode}")


def _safe_git(repo_dir: Path, args: list[str], *, timeout_s: float = 25.0) -> tuple[int, str]:
    rc, out, _ = _safe_git_detailed(repo_dir, args, timeout_s=timeout_s)
    return rc, out.strip()


def _git_origin_url(repo_dir: Path) -> str:
    rc, out = _safe_git(repo_dir, ["remote", "get-url", "origin"], timeout_s=5.0)
    return out if rc == 0 else ""


def _slug_from_origin(origin: str) -> str:
    m = re.search(r"[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", origin)
    return m.group(1) if m else ""


def _is_configured_local_repo_path(repo: str) -> bool:
    if not repo or "://" in repo or repo.startswith("git@"):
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
    except OSError as exc:
        return None, f"checkout_inaccessible:{type(exc).__name__}"
    if not stat.S_ISDIR(st.st_mode):
        return None, "checkout_not_directory"
    try:
        os.stat(p / ".git")
    except FileNotFoundError:
        return None, "git_metadata_missing"
    except OSError as exc:
        return None, f"git_metadata_inaccessible:{type(exc).__name__}"
    return p, ""


def _is_local_git_repo(repo: str) -> Path | None:
    return _inspect_local_git_repo(repo)[0]


def _repo_display_slug(repo: str) -> str:
    """Return a clean public-safe repo slug (never exposing local home paths)."""
    p = Path(repo).expanduser()
    if p.is_absolute() or repo.startswith(("~", "/", "./", "../")):
        if p.is_dir() and (p / ".git").exists():
            origin = _git_origin_url(p)
            if origin and (slug := _slug_from_origin(origin)):
                return slug
        return p.name or "local-repo"
    return repo


def _repo_candidates(repo: str) -> tuple[str, ...]:
    """Return configured repo ref plus resolved Git origin URL and slug when local."""
    candidates = [repo]
    if local_dir := _is_local_git_repo(repo):
        if origin := _git_origin_url(local_dir):
            candidates.append(origin)
            if slug := _slug_from_origin(origin):
                candidates.append(slug)
    return tuple(dict.fromkeys(c for c in candidates if c))


def _repo_private_entries(repo: str, *, explicit_private: bool = False) -> tuple[str, ...]:
    """Return private identifiers (configured ref and/or resolved origin slug) for marker derivation."""
    entries = [repo] if (explicit_private or PRIVATE_SUFFIX_RE.search(repo)) else []
    if local_dir := _is_local_git_repo(repo):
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


def _is_private_resolved(ref: str, local_dir: Path | None, slug: str, private_repos: tuple[str, ...]) -> bool:
    return any(
        _is_private_target(target, private_repos)
        for target in (ref, str(local_dir) if local_dir is not None else "", slug)
        if target
    )


def _apply_leak_patterns(text: str, compiled: tuple[re.Pattern[str], ...] | list[re.Pattern[str]]) -> str:
    if not compiled or not text:
        return text

    def sub_all(s: str) -> str:
        if not s or s in _REDACTED_PLACEHOLDERS:
            return s
        for pat_re in compiled:
            s = pat_re.sub("[redacted-private]", s)
        return s

    def scrub_token(match: re.Match[str]) -> str:
        tok = sub_all(match.group(0))
        if ":" in tok:
            tok = ":".join(
                "/".join(sub_all(seg) for seg in sub_all(part).split("/")) if "/" in part else sub_all(part)
                for part in tok.split(":")
            )
        elif "/" in tok:
            tok = "/".join(sub_all(seg) for seg in tok.split("/"))
        return tok

    cleaned = sub_all(text)
    out: list[str] = []
    for raw_line in cleaned.splitlines(keepends=True):
        nl = "\r\n" if raw_line.endswith("\r\n") else ("\n" if raw_line.endswith("\n") else ("\r" if raw_line.endswith("\r") else ""))
        body = sub_all(raw_line[: len(raw_line) - len(nl)] if nl else raw_line)
        stripped = body.strip()
        if stripped and stripped != body and (san := sub_all(stripped)) != stripped:
            body = body.replace(stripped, san, 1)
        out.append(re.sub(r"\S+", scrub_token, body) + nl)
    return "".join(out)


def _sanitize_public_text(
    text: str,
    private_markers: tuple[str, ...],
    compiled_leak_patterns: tuple[re.Pattern[str], ...] | list[re.Pattern[str]] = (),
) -> str:
    cleaned = _apply_leak_patterns(redact(text), compiled_leak_patterns)
    cleaned = HOME_PATH_RE.sub("[redacted-path]/", cleaned)
    cleaned = PRIVATE_TOKEN_RE.sub("[redacted-private]", cleaned)
    for marker in sorted(private_markers, key=len, reverse=True):
        if len(marker) >= 3:
            cleaned = re.sub(re.escape(marker), "[redacted-private]", cleaned, flags=re.IGNORECASE)
    return cleaned


def _unique_key(mapping: dict[str, Any], key: str) -> str:
    if key not in mapping:
        return key
    idx = 2
    while f"{key}#{idx}" in mapping:
        idx += 1
    return f"{key}#{idx}"


def _sanitize_tree(
    val: Any,
    *,
    public: bool,
    private_markers: tuple[str, ...],
    compiled_leak_patterns: tuple[re.Pattern[str], ...] | list[re.Pattern[str]] = (),
) -> Any:
    """Recursively sanitize strings and non-schema dict keys for public or redacted output."""
    if isinstance(val, str):
        return _sanitize_public_text(val, private_markers, compiled_leak_patterns) if public else redact(val)
    if isinstance(val, list):
        return [
            _sanitize_tree(x, public=public, private_markers=private_markers, compiled_leak_patterns=compiled_leak_patterns)
            for x in val
        ]
    if isinstance(val, dict):
        out: dict[Any, Any] = {}
        for k, v in val.items():
            if isinstance(k, str) and k not in _PRESERVED_SCHEMA_KEYS:
                safe_k: Any = _sanitize_public_text(k, private_markers, compiled_leak_patterns) if public else redact(k)
                if safe_k in out:
                    safe_k = _unique_key(out, safe_k)
            else:
                safe_k = k
            out[safe_k] = _sanitize_tree(
                v, public=public, private_markers=private_markers, compiled_leak_patterns=compiled_leak_patterns
            )
        return out
    return val


def _resolve_repo_ref(ref: str, watched_repos: tuple[str, ...]) -> tuple[str, Path | None]:
    if (local := _is_local_git_repo(ref)) is not None:
        return _repo_display_slug(ref), local
    for watched in watched_repos:
        if (w_local := _is_local_git_repo(watched)) is None:
            continue
        w_slug = _repo_display_slug(watched)
        if ref in (w_slug, w_local.name):
            return w_slug, w_local
    return _repo_display_slug(ref), None


# --- config parsing & validation --------------------------------------------


def parse_precheck_config(
    raw: Any, anchor: Path, prefix: str, *, error_cls: type[Exception] = ValueError,
) -> dict[str, Any]:
    """Validate and path-resolve a ``[patrols.precheck_config]`` table."""
    def need(cond: object, msg: str) -> None:
        if not cond:
            raise error_cls(msg)

    def str_list(val: Any, name: str) -> list[str]:
        need(isinstance(val, list) and all(isinstance(v, str) and v.strip() for v in val), f"{name} must be a list of non-empty strings")
        return [v.strip() for v in val]

    def non_empty_str(val: Any, name: str) -> str:
        need(isinstance(val, str) and val.strip(), f"{name} must be a non-empty string")
        return val.strip()

    need(isinstance(raw, dict), f"{prefix} must be a table")
    unknown = sorted(set(raw) - PRECHECK_CONFIG_KEYS)
    need(not unknown, f"{prefix}: unknown keys {unknown}")

    out: dict[str, Any] = {}
    for key, upper in (
        ("commit_limit", 100), ("pr_limit", 100),
        ("activity_window", 1000), ("activity_sample", 1000),
        ("ledger_window", 1000), ("ledger_sample", 1000),
    ):
        if key in raw:
            val = raw[key]
            need(type(val) is int and 1 <= val <= upper, f"{prefix}.{key} must be an integer in 1..{upper}")
            out[key] = int(val)

    if "include_github_prs" in raw:
        val = raw["include_github_prs"]
        need(type(val) is bool or (isinstance(val, str) and val.strip() == "auto"), f"{prefix}.include_github_prs must be true, false, or 'auto'")
        out["include_github_prs"] = val if type(val) is bool else "auto"

    if "gh_bin" in raw:
        out["gh_bin"] = _resolve_argv([non_empty_str(raw["gh_bin"], f"{prefix}.gh_bin")], anchor)[0]

    for key, upper in (("git_timeout_s", 120.0), ("profile_seconds", MAX_PROFILE_WINDOW_S)):
        if key in raw:
            val = raw[key]
            need(type(val) in (int, float) and math.isfinite(val) and 0.0 < float(val) <= upper, f"{prefix}.{key} must be a finite number in (0, {upper:g}]")
            out[key] = float(val)

    for key in ("overlay_tools_dir", "public_modules_dir", "worker_activity_path", "review_ledger_path"):
        if key in raw:
            out[key] = _resolve_path(non_empty_str(raw[key], f"{prefix}.{key}"), anchor)

    if "profile_cmd" in raw:
        out["profile_cmd"] = _resolve_argv(str_list(raw["profile_cmd"], f"{prefix}.profile_cmd"), anchor)

    for key in ("builtin_host_profile", "check_state_path_permissions"):
        if key in raw:
            need(type(raw[key]) is bool, f"{prefix}.{key} must be true or false")
            out[key] = raw[key]

    if "profile_service" in raw:
        val = non_empty_str(raw["profile_service"], f"{prefix}.profile_service")
        try:
            out["profile_service"] = _validate_service_name(val)
        except ValueError as exc:
            raise error_cls(f"{prefix}.profile_service: {exc}") from exc

    for key in ("profile_db_paths", "permission_check_paths"):
        if key in raw:
            out[key] = tuple(_resolve_path(p, anchor) for p in str_list(raw[key], f"{prefix}.{key}"))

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
            need(isinstance(entry, dict) and not (set(entry) - _PIN_CHECK_KEYS), f"{ep}: invalid table or keys")
            item = {
                "source_repo": _resolve_repo_list([non_empty_str(entry.get("source_repo"), f"{ep}.source_repo")], anchor)[0],
                "pin_file": non_empty_str(entry.get("pin_file"), f"{ep}.pin_file"),
                "target_repo": _resolve_repo_list([non_empty_str(entry.get("target_repo"), f"{ep}.target_repo")], anchor)[0],
                "json_path": non_empty_str(entry["json_path"], f"{ep}.json_path") if "json_path" in entry else "source.revision",
            }
            if "name" in entry:
                item["name"] = non_empty_str(entry["name"], f"{ep}.name")
            parsed_pins.append(item)
        out["pin_checks"] = tuple(parsed_pins)

    if "symbol_checks" in raw:
        need(isinstance(raw["symbol_checks"], list), f"{prefix}.symbol_checks must be a list of tables")
        parsed_syms: list[dict[str, Any]] = []
        for idx, entry in enumerate(raw["symbol_checks"]):
            ep = f"{prefix}.symbol_checks[{idx}]"
            need(isinstance(entry, dict) and not (set(entry) - _SYMBOL_CHECK_KEYS), f"{ep}: invalid table or keys")
            item: dict[str, Any] = {
                "repo": _resolve_repo_list([non_empty_str(entry.get("repo"), f"{ep}.repo")], anchor)[0],
                "pattern": non_empty_str(entry.get("pattern"), f"{ep}.pattern"),
                "paths": tuple(str_list(entry["paths"], f"{ep}.paths")) if "paths" in entry else (),
            }
            if "name" in entry:
                item["name"] = non_empty_str(entry["name"], f"{ep}.name")
            parsed_syms.append(item)
        out["symbol_checks"] = tuple(parsed_syms)

    return out


# --- internal precheck helpers ----------------------------------------------


def _compile_patterns(pc: Any) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in pc.get("leak_patterns", ()) if isinstance(p, str) and p)


def _should_query_github(repo: str, local_dir: Path | None, mode: bool | str) -> str | None:
    if mode is False:
        return None
    slug = _repo_display_slug(repo)
    if not _GITHUB_SLUG_RE.fullmatch(slug):
        return None
    if mode is True:
        return slug
    return slug if (local_dir is not None and "github.com" in _git_origin_url(local_dir).lower()) else None


def _gh_pr_list(gh_bin: str, slug: str, *, state: str, limit: int, fields: str, timeout_s: float) -> list[dict[str, Any]]:
    cmd = [gh_bin, "pr", "list", "--repo", slug, "--state", state, "--limit", str(limit), "--json", fields]
    with contextlib.suppress(OSError, subprocess.TimeoutExpired, ValueError):
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout_s)
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict)]
    return []


def _recent_commits(repos: tuple[str, ...], *, limit: int, timeout_s: float) -> dict[str, list[str]]:
    recent: dict[str, list[str]] = {}
    for repo in repos:
        if (local_dir := _is_local_git_repo(repo)) is None:
            continue
        rc, out = _safe_git(local_dir, ["log", "-n", str(limit), "--oneline"], timeout_s=timeout_s)
        recent[_unique_key(recent, _repo_display_slug(repo))] = out.splitlines() if rc == 0 and out else []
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
    return [ln.strip() for ln in raw.decode("utf-8", errors="replace").splitlines() if ln.strip()][-max_lines:]


def _format_audit_path(path: Path, root: Path | None = None) -> str:
    with contextlib.suppress(OSError, ValueError):
        return f"~/{path.resolve().relative_to(Path.home().resolve()).as_posix()}"
    if root is not None and path != root:
        with contextlib.suppress(OSError, ValueError):
            return f"{root.name}/{path.resolve().relative_to(root.resolve()).as_posix()}"
    return path.name


def _audit_permissions(paths: tuple[Path, ...], *, max_depth: int = 3) -> list[str]:
    """Return regular files under ``paths`` whose POSIX mode is looser than owner-only."""
    if os.name != "posix":  # pragma: no cover - Windows
        return []
    bad: list[str] = []
    seen: set[Path] = set()

    def inspect_file(fp: Path, root: Path) -> None:
        if fp in seen:
            return
        seen.add(fp)
        with contextlib.suppress(OSError):
            st = os.lstat(fp)
            if stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) not in (0o600, 0o700, 0o400):
                bad.append(f"{stat.S_IMODE(st.st_mode):o} {_format_audit_path(fp, root)}")

    for root in paths:
        with contextlib.suppress(OSError):
            st = os.lstat(root)
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISREG(st.st_mode):
                inspect_file(root, root)
            elif stat.S_ISDIR(st.st_mode):
                base_depth = len(root.parts)
                for cur, dirs, files in os.walk(root, followlinks=False):
                    cur_path = Path(cur)
                    if len(cur_path.parts) - base_depth >= max_depth:
                        dirs[:] = []
                    for name in files:
                        inspect_file(cur_path / name, root)
    return sorted(bad)[:25]


# --- the four generic council prechecks -------------------------------------


def _classify_pin_drift(
    src_dir: Path | None, tgt_dir: Path | None, pinned_rev: str, tgt_head: str, rc_head: int, *, timeout_s: float,
) -> tuple[str, list[str]]:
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
    commit_limit, pr_limit = int(pc.get("commit_limit", 6)), int(pc.get("pr_limit", 8))
    include_gh, gh_bin, timeout_s = pc.get("include_github_prs", "auto"), str(pc.get("gh_bin", "gh")), float(pc.get("git_timeout_s", 25.0))
    is_public = patrol.notify_visibility == "public"
    compiled = _compile_patterns(pc)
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
        pin_rel, pinned_rev = entry["pin_file"], ""
        if src_dir is not None:
            cand = (src_dir / pin_rel).resolve()
            with contextlib.suppress(OSError, ValueError):
                if cand.is_relative_to(src_dir.resolve()) and cand.is_file():
                    val = _json_lookup(json.loads(cand.read_text(encoding="utf-8")), entry.get("json_path", "source.revision"))
                    if isinstance(val, str):
                        pinned_rev = val.strip()
        rc_head, tgt_head = _safe_git(tgt_dir, ["rev-parse", "HEAD"], timeout_s=timeout_s) if tgt_dir is not None else (-1, "")
        status, unpinned = _classify_pin_drift(src_dir, tgt_dir, pinned_rev, tgt_head, rc_head, timeout_s=timeout_s)
        pin_drift.append({
            "name": entry.get("name") or f"{src_slug}:{pin_rel}->{tgt_slug}",
            "source_repo": src_slug,
            "pin_file": pin_rel,
            "target_repo": tgt_slug,
            "pinned_revision": pinned_rev[:12] if (pinned_rev and _SAFE_REV_RE.fullmatch(pinned_rev)) else ("[invalid-revision]" if pinned_rev else ""),
            "target_head": tgt_head[:12] if (tgt_head and _SAFE_REV_RE.fullmatch(tgt_head)) else ("[invalid-revision]" if tgt_head else ""),
            "status": status,
            "unpinned_commit_count": len(unpinned),
            "unpinned_commits": unpinned,
        })

    overlay_dir, public_dir = pc.get("overlay_tools_dir"), pc.get("public_modules_dir")
    overlay_tools = sorted(p.name for p in overlay_dir.iterdir() if p.is_file() and p.suffix in (".py", ".sh")) if isinstance(overlay_dir, Path) and overlay_dir.is_dir() else []
    public_modules = sorted(p.name for p in public_dir.glob("*.py") if p.is_file()) if isinstance(public_dir, Path) and public_dir.is_dir() else []

    open_prs: dict[str, list[dict[str, Any]]] = {}
    queried: set[str] = set()
    for repo in target_repos:
        slug = _should_query_github(repo, _is_local_git_repo(repo), include_gh)
        if slug and slug not in queried:
            queried.add(slug)
            open_prs[slug] = _gh_pr_list(gh_bin, slug, state="open", limit=pr_limit, fields="number,title,createdAt,headRefName", timeout_s=timeout_s)

    payload = {
        "precheck": "drift",
        "pin_drift": pin_drift,
        "recent_commits": _recent_commits(target_repos, limit=commit_limit, timeout_s=timeout_s),
        "overlay_tools_candidates_for_public_promotion": overlay_tools,
        "public_modules": public_modules,
        "open_prs": open_prs,
    }
    return _sanitize_tree(payload, public=is_public, private_markers=patrol.private_markers, compiled_leak_patterns=compiled)


def run_craft_precheck(cfg: PatrolConfig, patrol: PatrolSpec) -> dict[str, Any]:
    """Optional host profiling snapshot, recent commits, symbol checks, and open Dependabot PRs."""
    pc = patrol.precheck_config
    commit_limit, pr_limit = int(pc.get("commit_limit", 6)), int(pc.get("pr_limit", 10))
    include_gh, gh_bin, timeout_s = pc.get("include_github_prs", "auto"), str(pc.get("gh_bin", "gh")), float(pc.get("git_timeout_s", 25.0))
    profile_cmd: tuple[str, ...] = pc.get("profile_cmd", ())
    dependabot_authors: tuple[str, ...] = pc.get("dependabot_authors", ("dependabot",))
    is_public = patrol.notify_visibility == "public"
    compiled = _compile_patterns(pc)
    target_repos = tuple(r for r in patrol.repos if not (is_public and _is_private_target(r, patrol.private_repos)))

    live_profile: dict[str, Any] | None = None
    use_builtin = pc.get("builtin_host_profile")
    if profile_cmd:
        try:
            proc = subprocess.run(list(profile_cmd), cwd=str(patrol.workdir), capture_output=True, text=True, errors="replace", timeout=min(45.0, patrol.timeout_s))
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
    elif use_builtin is True or (use_builtin is None and bool(pc.get("profile_service"))):
        try:
            live_profile = profile_service(
                service=str(pc.get("profile_service") or DEFAULT_PROFILE_SERVICE),
                seconds=min(float(pc.get("profile_seconds", DEFAULT_PROFILE_WINDOW_S)), patrol.timeout_s),
                db_paths=pc.get("profile_db_paths"),
            )
        except (ValueError, OSError) as exc:
            live_profile = {"error": f"builtin_host_profile failed: {type(exc).__name__}"}

    symbol_refs: list[dict[str, Any]] = []
    for entry in pc.get("symbol_checks", ()):
        slug, repo_dir = _resolve_repo_ref(entry["repo"], patrol.repos)
        if is_public and _is_private_resolved(entry["repo"], repo_dir, slug, patrol.private_repos):
            continue
        pattern, paths, matches = entry["pattern"], list(entry.get("paths") or ()), []
        if repo_dir is not None:
            rc, out = _safe_git(repo_dir, ["grep", "-n", "-e", pattern, *(["--", *paths] if paths else [])], timeout_s=timeout_s)
            if rc == 0 and out:
                matches = out.splitlines()[:20]
        symbol_refs.append({"name": entry.get("name") or pattern, "repo": slug, "pattern": pattern, "matches": matches})

    dep_prs: dict[str, list[dict[str, Any]]] = {}
    queried: set[str] = set()
    for repo in target_repos:
        slug = _should_query_github(repo, _is_local_git_repo(repo), include_gh)
        if slug and slug not in queried:
            queried.add(slug)
            prs = _gh_pr_list(gh_bin, slug, state="open", limit=pr_limit, fields="number,title,author,createdAt", timeout_s=timeout_s)
            dep_prs[slug] = [
                {"number": p.get("number"), "title": p.get("title"), "createdAt": p.get("createdAt")}
                for p in prs
                if any(tok.lower() in str((p.get("author") or {}).get("login") or "").lower() for tok in dependabot_authors)
            ]

    payload = {
        "precheck": "craft",
        "live_host_profile": live_profile,
        "recent_commits": _recent_commits(target_repos, limit=commit_limit, timeout_s=timeout_s),
        "symbol_refs": symbol_refs,
        "open_dependabot_prs": dep_prs,
    }
    return _sanitize_tree(payload, public=is_public, private_markers=patrol.private_markers, compiled_leak_patterns=compiled)


def run_trace_precheck(cfg: PatrolConfig, patrol: PatrolSpec) -> dict[str, Any]:
    """Bounded operational trace summary from worker-activity and review-ledger JSONL logs."""
    pc = patrol.precheck_config
    activity_path, ledger_path = pc.get("worker_activity_path"), pc.get("review_ledger_path")
    worker_events: list[dict[str, Any]] = []
    if isinstance(activity_path, Path) and activity_path.is_file():
        for ln in _read_tail_lines(activity_path, int(pc.get("activity_window", 20))):
            with contextlib.suppress(ValueError):
                ev = json.loads(ln)
                if not isinstance(ev, dict):
                    continue
                entry: dict[str, Any] = {
                    k: ev.get(k, 0 if k == "review_retries" else None)
                    for k in ("item_id", "route", "outcome", "elapsed_s", "review_retries", "pr_url", "ts")
                }
                for phase_key in ("initial_turn_s", "review_gate_s", "retry_turns_s", "pr_step_s"):
                    val = ev.get(phase_key)
                    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
                        entry[phase_key] = val
                if isinstance(ev.get("review_rounds"), list):
                    rounds_out: list[dict[str, Any]] = []
                    for r in ev["review_rounds"][:20]:
                        if not isinstance(r, dict):
                            continue
                        row: dict[str, Any] = {
                            "round": r.get("round"),
                            "verdict": r.get("verdict") or ("approved" if r.get("passed") else ("rejected" if r.get("rejected") else "error")),
                            "passed": r.get("passed"),
                            "elapsed_s": r.get("elapsed_s"),
                        }
                        for int_key in ("diff_chars", "files_changed"):
                            ival = r.get(int_key)
                            if type(ival) is int and ival >= 0:
                                row[int_key] = ival
                        fix_s = r.get("fix_turn_s")
                        if isinstance(fix_s, (int, float)) and not isinstance(fix_s, bool) and math.isfinite(fix_s) and fix_s >= 0:
                            row["fix_turn_s"] = fix_s
                        rounds_out.append(row)
                    entry["review_rounds"] = rounds_out
                for key in ("failure_stage", "exit_code", "error_class", "branch", "branch_ref", "branch_pushed"):
                    if key in ev:
                        entry[key] = ev[key]
                if isinstance(ev.get("unconfirmed_cause"), str) and ev["unconfirmed_cause"] in UNCONFIRMED_CAUSES:
                    entry["unconfirmed_cause"] = ev["unconfirmed_cause"]
                if type(ev.get("unfinished_tool_count")) is int and ev["unfinished_tool_count"] >= 0:
                    entry["unfinished_tool_count"] = ev["unfinished_tool_count"]
                if isinstance(ev.get("unfinished_tool_statuses"), dict):
                    entry["unfinished_tool_statuses"] = _sanitize_unfinished_tool_statuses(ev["unfinished_tool_statuses"])
                if isinstance(ev.get("trigger_error_class"), str) and ev["trigger_error_class"] in ACP_TRIGGER_ERROR_CLASSES:
                    entry["trigger_error_class"] = ev["trigger_error_class"]
                worker_events.append(entry)

    trials: list[dict[str, Any]] = []
    if isinstance(ledger_path, Path) and ledger_path.is_file():
        for ln in _read_tail_lines(ledger_path, int(pc.get("ledger_window", 10))):
            with contextlib.suppress(ValueError):
                t = json.loads(ln)
                if isinstance(t, dict):
                    reviewers = t.get("role_reviewers")
                    trials.append({
                        "trial_id": t.get("trial_id"),
                        "artifact": t.get("artifact"),
                        "full_diff_chars": t.get("full_diff_chars"),
                        "truncated": t.get("truncated"),
                        "role_verdicts": {k: (v.get("verdict") if isinstance(v, dict) else v) for k, v in reviewers.items()} if isinstance(reviewers, dict) else {},
                    })

    return {
        "precheck": "trace",
        "recent_worker_outcomes": dict(Counter(e["outcome"] for e in worker_events if e.get("outcome") is not None)),
        "recent_worker_events": worker_events[-int(pc.get("activity_sample", 8)) :],
        "recent_role_review_trials": trials[-int(pc.get("ledger_sample", 6)) :],
    }


def _match_leak_reasons(
    text: str, *, check_optional: bool, fixed_re: re.Pattern[str] | None,
    compiled: tuple[re.Pattern[str], ...], split_segments: bool = False,
) -> list[str]:
    reasons: list[str] = []
    if PRIVATE_SUFFIX_RE.search(text):
        reasons.append("private_repo_suffix")
    if check_optional:
        if fixed_re is not None and fixed_re.search(text):
            reasons.append("private_marker")
        segs = [s for ln in text.splitlines() for s in ln.split("/") if s] if split_segments else ()
        if any(pat.search(text) or any(pat.search(s) for s in segs) for pat in compiled):
            reasons.append("leak_pattern")
    return reasons


def _scan_repo_private_leaks(
    repo_dir: Path, *, exclude_specs: list[str], private_markers: tuple[str, ...],
    leak_patterns: tuple[str, ...], timeout_s: float, max_leaks: int = 15,
) -> dict[str, Any]:
    """Scan tracked files for mandatory ``-personal`` refs, private markers, and regex leak patterns."""
    deadline = time.monotonic() + timeout_s
    fixed_markers = [m for m in private_markers if len(m) >= 3]
    fixed_re = re.compile("|".join(re.escape(m) for m in fixed_markers), re.IGNORECASE) if fixed_markers else None
    compiled = tuple(re.compile(p, re.IGNORECASE) for p in leak_patterns)
    complete, leaks, diagnostics, omitted = True, [], [], False

    def add_diag(msg: str) -> None:
        nonlocal complete, omitted
        complete = False
        safe_msg = _sanitize_public_text(msg, private_markers, compiled)
        if len(diagnostics) < _MAX_LEAK_DIAGNOSTICS:
            diagnostics.append(safe_msg)
        elif not omitted:
            diagnostics.append("additional_diagnostics_omitted")
            omitted = True

    def record_leak(entry: str) -> bool:
        leaks.append(entry)
        if len(leaks) >= max_leaks:
            add_diag(f"max_leaks_reached (limit={max_leaks})")
            return True
        return False

    rem = deadline - time.monotonic()
    if rem <= 0.0:
        add_diag("scan_deadline_exceeded (scanned 0 files)")
        return {"complete": False, "leaks": [], "diagnostics": diagnostics, "scanned_files": 0}

    rc_all, raw_all, err_all = _safe_git_detailed(repo_dir, ["ls-files", "-z", "--", "."], timeout_s=rem)
    if rc_all != 0:
        add_diag(f"git_ls_files_failed:{err_all or f'exit_{rc_all}'}")
        return {"complete": False, "leaks": [], "diagnostics": diagnostics, "scanned_files": 0}

    all_files = [p for p in raw_all.split("\x00") if p]
    if not all_files:
        return {"complete": True, "leaks": [], "diagnostics": [], "scanned_files": 0}

    optional_files = set(all_files)
    if exclude_specs and (fixed_re is not None or compiled):
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            add_diag(f"scan_deadline_exceeded (scanned 0/{len(all_files)} files)")
            return {"complete": False, "leaks": [], "diagnostics": diagnostics, "scanned_files": 0}
        rc_opt, raw_opt, err_opt = _safe_git_detailed(repo_dir, ["ls-files", "-z", "--", ".", *exclude_specs], timeout_s=rem)
        if rc_opt != 0:
            add_diag(f"git_ls_files_exclude_failed:{err_opt or f'exit_{rc_opt}'}")
        else:
            optional_files = {p for p in raw_opt.split("\x00") if p}

    resolved_root, scanned_files = repo_dir.resolve(), 0
    for rel_path in all_files:
        if time.monotonic() >= deadline:
            add_diag(f"scan_deadline_exceeded (scanned {scanned_files}/{len(all_files)} files)")
            break
        check_opt = rel_path in optional_files
        safe_path: str | None = None

        def sp() -> str:
            nonlocal safe_path
            if safe_path is None:
                safe_path = _sanitize_public_text(rel_path, private_markers, compiled)
            return safe_path

        if reasons := _match_leak_reasons(rel_path, check_optional=check_opt, fixed_re=fixed_re, compiled=compiled, split_segments=True):
            if record_leak(f"{sp()}:0: [redacted-private] ({', '.join(reasons)}, path)"):
                break

        full_path = repo_dir / rel_path
        try:
            st = os.lstat(full_path)
            if stat.S_ISLNK(st.st_mode):
                if not full_path.parent.resolve().is_relative_to(resolved_root):
                    add_diag(f"path_outside_repo:{sp()}")
                    continue
                if s_reasons := _match_leak_reasons(os.readlink(full_path), check_optional=check_opt, fixed_re=fixed_re, compiled=compiled, split_segments=True):
                    if record_leak(f"{sp()}:0: [redacted-private] ({', '.join(s_reasons)}, symlink)"):
                        break
                scanned_files += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                add_diag(f"unscannable_entry:{sp()} ({'directory_or_submodule' if stat.S_ISDIR(st.st_mode) else 'non_regular_file'})")
                continue
            if not full_path.resolve().is_relative_to(resolved_root):
                add_diag(f"path_outside_repo:{sp()}")
                continue
            if st.st_size == 0:
                scanned_files += 1
                continue
            with full_path.open("rb") as fh:
                raw = fh.read(_MAX_LEAK_SCAN_BYTES + 1)
        except OSError as exc:
            add_diag(f"file_read_error:{sp()} ({type(exc).__name__})")
            continue

        oversized = len(raw) > _MAX_LEAK_SCAN_BYTES
        if oversized:
            raw = raw[:_MAX_LEAK_SCAN_BYTES]
        if b"\x00" in raw:
            add_diag(f"binary_file_unscanned:{sp()}{f' (exceeded {_MAX_LEAK_SCAN_BYTES} bytes)' if oversized else ''}")
            bin_reasons: list[str] = []
            for probe in (raw.decode("utf-8", errors="ignore"), raw.replace(b"\x00", b"").decode("utf-8", errors="ignore")):
                for r in _match_leak_reasons(probe, check_optional=check_opt, fixed_re=fixed_re, compiled=compiled):
                    if r not in bin_reasons:
                        bin_reasons.append(r)
            if bin_reasons and record_leak(f"{sp()}:0: [redacted-private] ({', '.join(bin_reasons)}, binary)"):
                break
            continue
        if oversized:
            add_diag(f"file_truncated:{sp()} (exceeded {_MAX_LEAK_SCAN_BYTES} bytes)")

        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        if not check_opt and not PRIVATE_SUFFIX_RE.search(text):
            scanned_files += 1
            continue
        aborted = False
        lines = text[:-1].split("\n") if text.endswith("\n") else text.split("\n")
        for lineno, line in enumerate(lines, 1):
            if (lineno & 0xFF) == 0 and time.monotonic() >= deadline:
                add_diag(f"scan_deadline_exceeded (scanned {scanned_files}/{len(all_files)} files)")
                aborted = True
                break
            if l_reasons := _match_leak_reasons(line, check_optional=check_opt, fixed_re=fixed_re, compiled=compiled):
                if record_leak(f"{sp()}:{lineno}: [redacted-private] ({', '.join(l_reasons)})"):
                    aborted = True
                    break
        if aborted:
            break
        scanned_files += 1

    return {"complete": complete, "leaks": leaks, "diagnostics": diagnostics, "scanned_files": scanned_files}


def run_sentinel_precheck(cfg: PatrolConfig, patrol: PatrolSpec) -> dict[str, Any]:
    """Security, public/private boundary hygiene, forbidden-repo touch, permission, and AI-PR audit."""
    pc = patrol.precheck_config
    commit_limit, pr_limit = int(pc.get("commit_limit", 8)), int(pc.get("pr_limit", 6))
    include_gh, gh_bin, timeout_s = pc.get("include_github_prs", "auto"), str(pc.get("gh_bin", "gh")), float(pc.get("git_timeout_s", 25.0))
    leak_patterns: tuple[str, ...] = pc.get("leak_patterns", ())
    exclude_specs = [p if p.startswith(":!") else f":!{p}" for p in pc.get("leak_exclude_paths", ("tests/",))]
    branch_prefixes: tuple[str, ...] = pc.get("agent_branch_prefixes", ("worker/",))
    attr_markers: tuple[str, ...] = pc.get("ai_attribution_markers", DEFAULT_AI_ATTRIBUTION_MARKERS)
    compiled = _compile_patterns(pc)

    public_repos = tuple(r for r in patrol.repos if not _is_private_target(r, patrol.private_repos))
    forbidden_tokens = tuple(dict.fromkeys(tok.lower() for e in cfg.forbidden_repos for tok in (e, e.rsplit("/", 1)[-1]) if tok))

    recent_commits: dict[str, list[str]] = {}
    private_leaks: dict[str, dict[str, Any]] = {}
    forbidden_touches: dict[str, list[str]] = {}
    recent_agent_prs: dict[str, list[dict[str, Any]]] = {}
    queried: set[str] = set()

    for repo in public_repos:
        is_local = _is_configured_local_repo_path(repo)
        local_dir, unavail_diag = _inspect_local_git_repo(repo) if is_local else (None, "")
        slug = _repo_display_slug(repo)
        if local_dir is not None:
            rc, out = _safe_git(local_dir, ["log", "-n", str(commit_limit), "--oneline"], timeout_s=timeout_s)
            recent_commits[_unique_key(recent_commits, slug)] = out.splitlines() if rc == 0 and out else []
            private_leaks[_unique_key(private_leaks, slug)] = _scan_repo_private_leaks(
                local_dir, exclude_specs=exclude_specs, private_markers=patrol.private_markers,
                leak_patterns=leak_patterns, timeout_s=timeout_s,
            )
            rc_t, out_t = _safe_git(local_dir, ["log", "-n", "10", "--name-only", "--pretty=format:"], timeout_s=timeout_s)
            forbidden_touches[_unique_key(forbidden_touches, slug)] = (
                sorted({ln.strip() for ln in out_t.splitlines() if ln.strip() and any(tok in ln.lower() for tok in forbidden_tokens)})[:10]
                if rc_t == 0 and out_t
                else []
            )
        elif is_local:
            private_leaks[_unique_key(private_leaks, slug)] = {
                "complete": False, "leaks": [], "diagnostics": [f"{unavail_diag}:{slug}"], "scanned_files": 0,
            }

        gh_slug = _should_query_github(repo, local_dir, include_gh)
        if gh_slug and gh_slug not in queried:
            queried.add(gh_slug)
            prs = _gh_pr_list(gh_bin, gh_slug, state="all", limit=pr_limit, fields="number,state,headRefName,title,body", timeout_s=timeout_s)
            recent_agent_prs[_unique_key(recent_agent_prs, gh_slug)] = [
                {
                    "number": p.get("number"),
                    "state": p.get("state"),
                    "branch": p.get("headRefName"),
                    "has_ai_attribution": any(m in (p.get("body") or "") for m in attr_markers),
                }
                for p in prs
                if any(str(p.get("headRefName") or "").startswith(pref) for pref in branch_prefixes)
            ]

    audit_targets = list(pc.get("permission_check_paths", ()))
    if bool(pc.get("check_state_path_permissions", True)) and cfg.state_path.exists():
        audit_targets.append(cfg.state_path)

    payload = {
        "precheck": "sentinel",
        "recent_commits": recent_commits,
        "public_repo_private_leaks": private_leaks,
        "recent_forbidden_repo_touches": forbidden_touches,
        "non_0600_config_or_state_files": _audit_permissions(tuple(audit_targets)),
        "recent_agent_prs": recent_agent_prs,
    }
    return _sanitize_tree(payload, public=True, private_markers=patrol.private_markers, compiled_leak_patterns=compiled)


_PRECHECK_DISPATCH = {
    "drift": run_drift_precheck,
    "craft": run_craft_precheck,
    "trace": run_trace_precheck,
    "sentinel": run_sentinel_precheck,
}


def run_builtin_precheck(cfg: PatrolConfig, patrol: PatrolSpec, kind: str | None = None) -> dict[str, Any]:
    """Dispatch one of the built-in council patrol prechecks (drift, craft, trace, sentinel)."""
    selected = (kind if kind is not None else patrol.precheck).strip()
    fn = _PRECHECK_DISPATCH.get(selected)
    if fn is None:
        raise ValueError(f"unknown built-in precheck {selected!r} (expected one of {sorted(BUILTIN_PRECHECKS)})")
    return fn(cfg, patrol)

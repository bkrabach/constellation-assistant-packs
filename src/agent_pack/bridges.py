"""Autonomous Bridges 1-3 (intake, merge-gate, release/ops) with Public-Base + Private-Overlay config."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tomllib
from typing import Any
import urllib.parse
import urllib.request

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

from .review import DEFAULT_REVIEWS_DIR, run_role_review, write_json_atomic
from .worker import ALWAYS_FORBIDDEN, PRIVATE_SUFFIX_RE

SECRET_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"
    r"|xox[abp]-[A-Za-z0-9-]{20,}|xapp-[0-9]+-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{25,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)
SKIP_ISSUE_LABELS = frozenset({"rfc", "design", "proposal", "epic", "enhancement", "triage:design-first", "no-auto-intake"})
RFC_TITLE_RE = re.compile(r"^\s*\[(?:rfc|design|proposal|epic)\]", re.I)
SLACK_TRIGGER_RE = re.compile(r"^(?:(?:<@[A-Z0-9]+>\s*)?(?:bug|fix|intake|todo|issue)\s*:\s*)(.+)$", re.I | re.S)
_NEG_PREFIX = r"\b(?:zero|no|without|never|don't|do\s+not|not\s+modifying|outside)\s+(?:(?:modify(?:ing)?|touch(?:ing)?|chang(?:e|ing))\s+)?`?"
_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_PATH_KEYS = ("state_path", "reviews_dir", "activity_feed_path", "slack_secrets_root", "ledger_path", "report_path")
_STATE_KEYS = ("seen_issues", "seen_slack_ts", "item_sources", "role_reviews", "escalated_prs", "merged_prs", "verified_releases", "pin_alerts", "ops_offset", "ops_alerts")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in overlay.items():
        if k in ("repos", "role_reviewers") and isinstance(v, list):
            by_name = {str(x["name"]): dict(x) for x in (out.get(k) or []) if x.get("name")}
            unnamed = [dict(x) for x in (out.get(k) or []) if not x.get("name")]
            for item in v:
                if name := str(item.get("name") or ""):
                    by_name[name] = {**by_name.get(name, {}), **item}
                else:
                    unnamed.append(dict(item))
            out[k] = [*by_name.values(), *unnamed]
        elif k == "forbidden_patterns" and isinstance(v, list):
            out[k] = list(dict.fromkeys([*(out.get(k) or []), *v]))
        elif isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_autonomy_config(base_path: str | Path, overlay_path: str | Path | None = None) -> dict[str, Any]:
    """Load Public Base TOML and optionally layer a Private Overlay TOML without weakening guardrails."""
    cfg: dict[str, Any] = tomllib.loads(Path(base_path).expanduser().read_text(encoding="utf-8"))
    if overlay_path is not None:
        cfg = _deep_merge(cfg, tomllib.loads(Path(overlay_path).expanduser().read_text(encoding="utf-8")))
    cfg["forbidden_patterns"] = list(dict.fromkeys([*ALWAYS_FORBIDDEN, *(cfg.get("forbidden_patterns") or [])]))
    for k, val in (("project", "ecosystem_council"), ("work_tracker_bin", "amplifier-work-tracker"), ("branch_prefix", "worker/"),
                   ("state_path", "~/.local/share/agent-pack/autonomy-state.json"), ("reviews_dir", str(DEFAULT_REVIEWS_DIR)),
                   ("veto_roles", ["user-sentinel"]), ("veto_verdicts", ["request_changes", "burn_it_down"]),
                   ("max_followup_depth", 1), ("channels", {}), ("roles", {}), ("repos", [])):
        cfg.setdefault(k, val)
    for key in _PATH_KEYS:
        if cfg.get(key):
            cfg[key] = str(Path(str(cfg[key])).expanduser())
    for repo in cfg["repos"]:
        if repo.get("path"):
            repo["path"] = str(Path(str(repo["path"])).expanduser())
    return cfg


def load_state(cfg: dict[str, Any]) -> dict[str, Any]:
    p = Path(cfg["state_path"])
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {k: (0 if k == "ops_offset" else {}) for k in _STATE_KEYS}


def save_state(cfg: dict[str, Any], state: dict[str, Any], *, merge_keys: tuple[str, ...] | None = None) -> None:
    p = Path(cfg["state_path"])
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(p.with_suffix(p.suffix + ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        target = json.loads(p.read_text(encoding="utf-8")) if (merge_keys and p.is_file()) else state
        if merge_keys and p.is_file():
            for k in merge_keys:
                val = state.get(k)
                if k == "ops_offset":
                    target[k] = max(int(target.get(k) or 0), int(val or 0))
                elif isinstance(val, dict):
                    cur = target.setdefault(k, {})
                    for sk, sv in val.items():
                        cur[sk] = {**cur[sk], **{fk: fv for fk, fv in sv.items() if fv is not None or fk not in cur[sk]}} if isinstance(sv, dict) and isinstance(cur.get(sk), dict) else sv
                else:
                    target[k] = val
        write_json_atomic(p, target, sort_keys=True)
    finally:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def run_cmd(cmd: list[str], *, cwd: str | None = None, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout, check=check)


def gh_json(args: list[str], *, timeout: int = 45) -> Any:
    return json.loads(run_cmd(["gh", *args], timeout=timeout).stdout or "null")


def slack_api(cfg: dict[str, Any], role: str, method: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    root, prefix = cfg.get("slack_secrets_root"), str((cfg.get("slack") or {}).get("dir_prefix") or "")
    cands = (Path(root) / f"{prefix}{role}" / "secrets" / "slack.json", Path(root) / role / "secrets" / "slack.json") if root else ()
    if not (tok := next((str(json.loads(c.read_text(encoding="utf-8")).get("bot_token") or "").strip() for c in cands if c.is_file()), "")):
        return {"ok": False, "error": f"missing_token:{role}"}
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {tok}", **({"Content-Type": "application/json; charset=utf-8"} if data else {})}
    with urllib.request.urlopen(urllib.request.Request(f"https://slack.com/api/{method}", data=data, headers=headers, method="POST" if data else "GET"), timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_slack(cfg: dict[str, Any], role: str, channel_key: str, text: str, *, thread_ts: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    if not (channel_id := (cfg.get("channels") or {}).get(channel_key) or (channel_key if channel_key.startswith(("C", "D", "G")) else "")):
        return {"ok": False, "skipped": True, "reason": f"unconfigured_channel:{channel_key}"}
    body = text.strip()
    if dry_run:
        return {"ok": True, "dry_run": True, "channel": channel_id, "text": body}
    try:
        return slack_api(cfg, role, "chat.postMessage", {"channel": channel_id, "text": body, **({"thread_ts": thread_ts} if thread_ts else {})})
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def check_diff_boundaries(diff_text: str, changed_files: list[str], *, public_repo: bool, forbidden_patterns: list[str]) -> list[str]:
    """Check exact diff for forbidden paths, leaked secrets, or private-suffix refs in public repos."""
    forbidden = list(dict.fromkeys([*ALWAYS_FORBIDDEN, *forbidden_patterns]))
    violations = [f"forbidden_path:{p}" for p in changed_files if any(f.lower() in p.lower() for f in forbidden)]
    added = "\n".join(ln[1:] for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    if SECRET_RE.search(added):
        violations.append("secret_pattern_in_added_lines")
    if public_repo and (PRIVATE_SUFFIX_RE.search(added) or any(PRIVATE_SUFFIX_RE.search(p) for p in changed_files)):
        violations.append("private_personal_ref_in_public_repo")
    return violations


def is_design_or_rfc_issue(title: str, labels: list[Any] | None) -> bool:
    return bool(RFC_TITLE_RE.match(title or "")) or any(
        str(lb.get("name") if isinstance(lb, dict) else lb).strip().lower() in SKIP_ISSUE_LABELS for lb in (labels or [])
    )


def mentions_forbidden(cfg: dict[str, Any], text: str) -> bool:
    """Return True if text affirmatively references a forbidden pattern (ignoring negated guardrails)."""
    patterns = sorted(set([*ALWAYS_FORBIDDEN, *(cfg.get("forbidden_patterns") or [])]), key=len, reverse=True)
    scrubbed = text
    for pat in patterns:
        scrubbed = re.sub(rf"{_NEG_PREFIX}{re.escape(pat)}`?(?:\s+(?:changes?|edits?|modifications?))?\b", "", scrubbed, flags=re.I)
    low = scrubbed.lower()
    return any(p.lower() in low for p in patterns)


def infer_route(cfg: dict[str, Any], source_repo: str, title: str, body: str) -> tuple[str, str]:
    blob = f"{title}\n{body}"
    for r in cfg.get("repos") or []:
        if any(re.search(h, blob, re.I) for h in (r.get("route_hints") or [])):
            return str(r["name"]), str(r.get("prefix") or "")
    target = next((r for r in (cfg.get("repos") or []) if r["name"] == source_repo), None) or (cfg["repos"][0] if cfg.get("repos") else {"name": source_repo, "prefix": ""})
    return str(target["name"]), str(target.get("prefix") or "")


def _is_private_repo(cfg: dict[str, Any], repo_name: str) -> bool:
    entry = next((r for r in (cfg.get("repos") or []) if str(r.get("name") or "") == repo_name), None)
    return (entry is not None and entry.get("public") is False) or bool(PRIVATE_SUFFIX_RE.search(repo_name))


def already_in_beads(items: list[dict[str, Any]], marker: str, title_core: str, *, url: str = "") -> str | None:
    pat = re.compile(rf"(?<![A-Za-z0-9_/-]){re.escape(marker)}(?!\d)", re.I) if marker else None
    url_pat = re.compile(rf"{re.escape(url.strip())}(?!\d)", re.I) if url.strip() else None
    low_t = title_core.lower()[:60]
    for it in items:
        blob = "\n".join(str(it.get(k) or "") for k in ("title", "description", "resolution"))
        if (pat and pat.search(blob)) or (url_pat and url_pat.search(blob)):
            return str(it.get("id"))
        if not pat and not url_pat and len(low_t) >= 24 and low_t in str(it.get("title") or "").lower():
            return str(it.get("id"))
    return None


def add_beads_item(cfg: dict[str, Any], title: str, description: str, acceptance: str, *, dry_run: bool = False) -> str:
    if dry_run:
        return "dry-run-item"
    out = run_cmd([cfg["work_tracker_bin"], "add", "--project", cfg["project"], "--description", description, "--acceptance", acceptance, title], timeout=30).stdout.strip()
    try:
        if item_id := str((parsed := json.loads(out)).get("added") or parsed.get("id") or "").strip():
            return item_id
    except Exception:
        pass
    if m := re.search(rf"\b({re.escape(cfg['project'])}-[a-z0-9]+)\b", out, re.I):
        return m.group(1)
    raise RuntimeError(f"unexpected work-tracker add output: {out[:200]}")


def find_dual_approval_receipt(reviews_dir: str | Path, head_sha: str, *, required_families: tuple[str, ...] = ("openai", "anthropic")) -> tuple[bool, Path | None, str]:
    """Verify an exact-head dual-family approval receipt exists with zero P1 findings or rejections."""
    if not _FULL_SHA_RE.fullmatch(head_sha or ""):
        return False, None, "invalid_head_sha"
    rdir, required = Path(reviews_dir).expanduser(), set(required_families)
    if not rdir.is_dir():
        return False, None, "reviews_dir_missing"
    for path in sorted(rdir.glob(f"*{head_sha[:9]}*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if str(data.get("head_sha") or "") != head_sha:
            continue
        hr = [r for r in (data.get("reviews") or []) if isinstance(r, dict) and str(r.get("head_sha") or "") == head_sha]
        if hr and all(str(r.get("verdict") or "").lower() == "approve" and isinstance(r.get("p1_findings"), list) and not r["p1_findings"] for r in hr) and required.issubset({str(r.get("family") or "") for r in hr}):
            return True, path, "dual_approved"
    return False, None, "missing_exact_head_dual_approval"


def classify_checks(rollup: list[dict[str, Any]] | None) -> tuple[str, list[str]]:
    if not rollup:
        return "none", ["no_status_checks"]
    pending, failed = [], []
    for c in rollup:
        name, status, conc = str(c.get("name") or c.get("context") or "check"), str(c.get("status") or c.get("state") or "").upper(), str(c.get("conclusion") or c.get("state") or "").upper()
        if status in ("QUEUED", "IN_PROGRESS", "PENDING", "WAITING", "REQUESTED") or conc in ("", "PENDING", "QUEUED", "IN_PROGRESS", "EXPECTED"):
            pending.append(name)
        elif conc != "SUCCESS":
            failed.append(f"{name}:{conc or status}")
    return ("failed", failed) if failed else (("pending", pending) if pending else ("green", []))


def _handle_github_issue(cfg: dict[str, Any], repo: str, iss: dict[str, Any], state: dict[str, Any], items: list[dict[str, Any]], *, init_baseline: bool, dry_run: bool) -> dict[str, Any] | None:
    num, key = int(iss["number"]), f"{repo}#{int(iss['number'])}"
    seen, sources = state.setdefault("seen_issues", {}), state.setdefault("item_sources", {})
    if key in seen:
        return None
    url, title, body, author = str(iss.get("url") or ""), str(iss.get("title") or "").strip(), str(iss.get("body") or "").strip(), str((iss.get("author") or {}).get("login") or "").strip()
    role, chan = str((cfg.get("roles") or {}).get("intake") or "chief-of-staff"), ("intake" if "intake" in (cfg.get("channels") or {}) else "collective")
    if init_baseline:
        seen[key] = {"action": "baseline", "ts": _now(), "author": author, "url": url}
        return None
    if is_design_or_rfc_issue(title, iss.get("labels")):
        seen[key] = {"action": "skipped_rfc_design", "ts": _now(), "author": author, "url": url}
        return {"kind": "skipped_rfc_design", "key": key}
    if existing := already_in_beads(items, key, title, url=url):
        seen[key] = {"action": "already_tracked", "item_id": existing, "ts": _now(), "url": url}
        return None
    if mentions_forbidden(cfg, f"{title}\n{body}"):
        seen[key] = {"action": "escalated_forbidden", "ts": _now(), "url": url}
        post_slack(cfg, role, chan, f"Escalated {key} (`{title[:80]}`) — mentions forbidden boundary; needs human approval. {url}", dry_run=dry_run)
        return {"kind": "escalated_forbidden", "key": key}
    if author.lower() not in {a.lower() for a in cfg.get("trusted_github_authors", [])}:
        seen[key] = {"action": "untrusted_brief", "author": author, "ts": _now(), "url": url}
        post_slack(cfg, role, chan, f"External GitHub issue {key} by `{author}` (brief-only, not auto-filed): `{title[:90]}` — {url}", dry_run=dry_run)
        return {"kind": "untrusted_brief", "key": key, "author": author}
    target, prefix = infer_route(cfg, repo, title, body)
    if _is_private_repo(cfg, repo) and not _is_private_repo(cfg, target):
        seen[key] = {"action": "escalated_private_to_public", "target_repo": target, "ts": _now(), "url": url}
        post_slack(cfg, role, chan, f"Escalated private issue `{key}` routed toward public `{target}`; needs human approval.", dry_run=dry_run)
        return {"kind": "escalated_private_to_public", "key": key, "target_repo": target}
    iid = add_beads_item(cfg, f"{title} ({key})" if title.startswith("[") else f"{prefix} {title} ({key})".strip(),
                         f"Severity: medium | Repo: {target} | Source: {url} (author `{author}`)\n\n### Original Issue ({key})\n{body[:6000]}\n\nKeep the fix minimal, well-tested, inside `{target}` (never modify `amplifier-core`), and reference `{key}` in the PR.",
                         f"Given {key}, when fixed in {target}, the defect is resolved with regression tests, zero amplifier-core changes, and passing suites.", dry_run=dry_run)
    seen[key] = {"action": "filed", "item_id": iid, "target_repo": target, "ts": _now(), "url": url}
    sources[iid] = {"kind": "github_issue", "repo": repo, "number": num, "url": url, "target_repo": target, "filed_at": _now()}
    post_slack(cfg, role, chan, f"Queued `{key}` -> `{iid}` (`{target}`): {title[:90]} — {url}", dry_run=dry_run)
    return {"kind": "filed_github", "key": key, "item_id": iid, "target_repo": target}


def _scan_slack_intake(cfg: dict[str, Any], state: dict[str, Any], items: list[dict[str, Any]], *, init_baseline: bool, dry_run: bool) -> list[dict[str, Any]]:
    chan = "intake" if "intake" in (cfg.get("channels") or {}) else "collective"
    if not (channel_id := (cfg.get("channels") or {}).get(chan)) or not cfg.get("slack_secrets_root"):
        return []
    role, trusted = str((cfg.get("roles") or {}).get("intake") or "chief-of-staff"), set(cfg.get("trusted_slack_users", []))
    seen, sources = state.setdefault("seen_slack_ts", {}), state.setdefault("item_sources", {})
    try:
        resp = slack_api(cfg, role, f"conversations.history?{urllib.parse.urlencode({'channel': channel_id, 'limit': 15})}")
    except Exception as exc:
        return [{"kind": "slack_error", "error": f"{type(exc).__name__}: {exc}"}]
    if not resp.get("ok"):
        return [{"kind": "slack_error", "error": resp.get("error")}]
    actions, default_repo = [], str((cfg.get("repos") or [{}])[0].get("name") or "")
    for msg in reversed(resp.get("messages") or []):
        ts = str(msg.get("ts") or "")
        if not ts or ts in seen or msg.get("bot_id") or msg.get("subtype"):
            continue
        if init_baseline or not (m := SLACK_TRIGGER_RE.match(str(msg.get("text") or "").strip())):
            seen[ts] = {"action": "baseline" if init_baseline else "ignored_non_intake", "ts": _now()}
            continue
        payload, user = m.group(1).strip(), str(msg.get("user") or "")
        first = payload.splitlines()[0][:110].strip()
        if user not in trusted:
            seen[ts] = {"action": "untrusted_slack", "user": user, "ts": _now()}
        elif mentions_forbidden(cfg, payload):
            seen[ts] = {"action": "escalated_forbidden", "ts": _now()}
            post_slack(cfg, role, chan, "Needs human approval — request mentions a forbidden boundary.", thread_ts=ts, dry_run=dry_run)
            actions.append({"kind": "escalated_slack_forbidden", "ts": ts})
        elif existing := already_in_beads(items, "", first):
            seen[ts] = {"action": "already_tracked", "item_id": existing, "ts": _now()}
        else:
            target, prefix = infer_route(cfg, default_repo, first, payload)
            iid = add_beads_item(cfg, first if first.startswith("[") else f"{prefix} {first}".strip(),
                                 f"Severity: medium | Repo: {target} | Source: Slack ({channel_id} ts={ts})\n\n### User Feedback\n{payload[:6000]}\n\nKeep the fix minimal, well-tested, inside `{target}` (never modify `amplifier-core`).",
                                 f"Given the Slack feedback, when resolved in {target}, the reported issue is fixed with regression tests and zero amplifier-core changes.", dry_run=dry_run)
            seen[ts] = {"action": "filed", "item_id": iid, "target_repo": target, "ts": _now()}
            sources[iid] = {"kind": "slack", "channel": channel_id, "thread_ts": ts, "target_repo": target, "filed_at": _now()}
            post_slack(cfg, role, chan, f"Queued as `{iid}` (`{target}`). I'll report back once merged and released.", thread_ts=ts, dry_run=dry_run)
            actions.append({"kind": "filed_slack", "ts": ts, "item_id": iid, "target_repo": target})
    return actions


def run_intake_bridge(cfg: dict[str, Any], *, init_baseline: bool = False, dry_run: bool = False) -> dict[str, Any]:
    """Bridge 1: Watch GitHub issues and optional Slack intake channel -> deduplicated Beads items."""
    state = load_state(cfg)
    items = [] if init_baseline else (json.loads(run_cmd([cfg["work_tracker_bin"], "list", "--project", cfg["project"], "--limit", "200", "--json"], timeout=30).stdout or "{}").get("items") or [])
    gh_actions: list[dict[str, Any]] = []
    for repo_cfg in (r for r in (cfg.get("repos") or []) if r.get("watch_issues")):
        try:
            issues = gh_json(["issue", "list", "--repo", repo_cfg["name"], "--state", "open", "--limit", "15", "--json", "number,title,body,author,url,labels,createdAt"]) or []
            gh_actions.extend(act for iss in issues if (act := _handle_github_issue(cfg, repo_cfg["name"], iss, state, items, init_baseline=init_baseline, dry_run=dry_run)))
        except Exception as exc:
            gh_actions.append({"kind": "error", "repo": repo_cfg["name"], "error": str(exc)})
    slack_actions = _scan_slack_intake(cfg, state, items, init_baseline=init_baseline, dry_run=dry_run)
    if not dry_run:
        save_state(cfg, state, merge_keys=("seen_issues", "seen_slack_ts", "item_sources"))
    return {"ts_utc": _now(), "init_baseline": init_baseline, "dry_run": dry_run, "github": gh_actions, "slack": slack_actions}


def _fetch_verified_pr_head(local_path: str, base_branch: str, num: int, head: str) -> tuple[str | None, str]:
    """Fetch pull/{num}/head and verify git rev-parse matches the exact 40-char headRefOid."""
    if not _FULL_SHA_RE.fullmatch(head):
        return None, ""
    pr_ref = f"refs/remotes/origin/pr-{num}"
    run_cmd(["git", "-C", local_path, "fetch", "origin", base_branch, f"+pull/{num}/head:{pr_ref}"], timeout=45)
    fetched = run_cmd(["git", "-C", local_path, "rev-parse", pr_ref], timeout=20).stdout.strip()
    if fetched != head:
        return None, fetched
    base_sha = run_cmd(["git", "-C", local_path, "merge-base", f"origin/{base_branch}", head], timeout=20).stdout.strip()
    if not _FULL_SHA_RE.fullmatch(base_sha):
        return None, fetched
    return base_sha, fetched


def _is_valid_role_review_entry(cfg: dict[str, Any], role_out: Any, head: str) -> bool:
    """Return True iff role_out is bound to exact 40-char head_sha with complete veto-role verdicts."""
    if not isinstance(role_out, dict) or not _FULL_SHA_RE.fullmatch(head):
        return False
    if role_out.get("stale") or role_out.get("dry_run") or role_out.get("error"):
        return False
    if str(role_out.get("head_sha") or "") != head:
        return False
    verdicts = role_out.get("verdicts")
    if not isinstance(verdicts, dict):
        return False
    complete = {"approve", "trim", *(str(v) for v in (cfg.get("veto_verdicts") or ["request_changes", "burn_it_down"]))}
    return all(verdicts.get(r) in complete for r in sorted(set(cfg.get("veto_roles", []))))


def _run_pr_role_review(
    cfg: dict[str, Any], repo_cfg: dict[str, Any], num: int, branch: str, head: str, receipt_path: Path, dry_run: bool,
    *, base_sha: str | None = None,
) -> dict[str, Any]:
    if not cfg.get("role_review_cmd") and not cfg.get("role_reviewers"):
        return {"trial_id": None, "head_sha": head, "verdicts": {}}
    local_path, repo, base_branch = repo_cfg["path"], repo_cfg["name"], str(repo_cfg.get("base_branch") or "main")
    if dry_run:
        return {"trial_id": "dry-run", "head_sha": head, "verdicts": {n: "approve" for n in ([str(r["name"]) for r in (cfg.get("role_reviewers") or [])] or list(cfg.get("veto_roles") or []))}, "dry_run": True}
    if base_sha is None:
        base_sha, fetched = _fetch_verified_pr_head(local_path, base_branch, num, head)
        if base_sha is None:
            return {"stale": True, "expected_head": head, "fetched_head": fetched}
    elif not _FULL_SHA_RE.fullmatch(head) or not _FULL_SHA_RE.fullmatch(base_sha):
        return {"stale": True, "expected_head": head, "fetched_head": ""}
    ctx = f"Autonomous Merge Gate check on {branch} ({head[:9]})"
    if cmd := cfg.get("role_review_cmd"):
        argv = cmd if isinstance(cmd, list) else shlex.split(str(cmd))
        out = json.loads(run_cmd([*argv, "--repo", local_path, "--base", base_sha, "--ref", head, "--artifact", f"{repo}#{num}", "--model-review-log", str(receipt_path), "--context", ctx], timeout=210).stdout)
    else:
        out = run_role_review(local_path, base_sha, head, f"{repo}#{num}", cfg["role_reviewers"], model_review_log=receipt_path, context=ctx, ledger_path=cfg.get("ledger_path"), report_path=cfg.get("report_path"))
    if not isinstance(out, dict) or not isinstance(out.get("verdicts"), dict):
        return {"error": "invalid_role_review_output", "head_sha": head, "verdicts": {}}
    if out.get("head_sha") and str(out["head_sha"]) != head:
        return {"stale": True, "expected_head": head, "fetched_head": str(out["head_sha"])}
    return {**out, "head_sha": head}


def _escalate_pr(cfg: dict[str, Any], state: dict[str, Any], pr_key: str, role_key: str, default_role: str, msg: str, meta: dict[str, Any], dry_run: bool) -> None:
    if pr_key not in (escalated := state.setdefault("escalated_prs", {})):
        escalated[pr_key] = {**meta, "ts": _now()}
        post_slack(cfg, str((cfg.get("roles") or {}).get(role_key) or default_role), "intake" if "intake" in (cfg.get("channels") or {}) else "collective", msg, dry_run=dry_run)


def _merge_and_record(cfg: dict[str, Any], repo_cfg: dict[str, Any], pr: dict[str, Any], role_out: dict[str, Any], state: dict[str, Any]) -> dict[str, Any] | None:
    repo, local_path, num = repo_cfg["name"], repo_cfg["path"], int(pr["number"])
    head, branch, url, base_branch = str(pr["headRefOid"]), str(pr["headRefName"]), str(pr["url"]), str(repo_cfg.get("base_branch") or "main")
    live = gh_json(["pr", "view", str(num), "--repo", repo, "--json", "isDraft,baseRefName,headRefOid,statusCheckRollup"]) or {}
    ci_state, ci_details = classify_checks(live.get("statusCheckRollup"))
    if live.get("isDraft") or str(live.get("baseRefName") or "") != base_branch or str(live.get("headRefOid") or "") != head or ci_state != "green":
        return {"pr": f"{repo}#{num}@{head[:9]}", "status": "blocked_stale_premerge", "ci_state": ci_state, "details": ci_details[:5]}
    run_cmd(["gh", "pr", "merge", str(num), "--repo", repo, f"--{cfg.get('merge_method', 'squash')}", "--delete-branch", "--match-head-commit", head, *(["--admin"] if cfg.get("use_admin", False) else [])], timeout=60)
    merged_info = gh_json(["pr", "view", str(num), "--repo", repo, "--json", "state,mergeCommit"]) or {}
    merge_sha = str((merged_info.get("mergeCommit") or {}).get("oid") or "").strip()
    if str(merged_info.get("state") or "").upper() != "MERGED" or not merge_sha:
        raise RuntimeError(f"could not verify merged commit SHA for {repo}#{num}")
    m = re.search(rf"({re.escape(cfg['project'])}-[a-z0-9]+)", branch, re.I)
    item_id, verdicts = (m.group(1) if m else ""), (role_out.get("verdicts") or {})
    state.setdefault("merged_prs", {})[f"{repo}#{num}"] = {
        "repo": repo, "number": num, "url": url, "branch": branch, "head_sha": head, "merge_sha": merge_sha, "item_id": item_id,
        "source": (state.get("item_sources") or {}).get(item_id), "trial_id": role_out.get("trial_id"), "role_verdicts": verdicts, "merged_at_utc": _now(), "released_in": None,
    }
    if cfg.get("state_path"):
        save_state(cfg, state, merge_keys=("merged_prs",))
    try:
        if local_path and run_cmd(["git", "-C", local_path, "fetch", "origin", base_branch], timeout=45, check=False).returncode == 0 and not run_cmd(["git", "-C", local_path, "status", "--porcelain"], timeout=15, check=False).stdout.strip():
            run_cmd(["git", "-C", local_path, "pull", "--ff-only", "origin", base_branch], timeout=30, check=False)
    except Exception:
        pass
    post_slack(cfg, str((cfg.get("roles") or {}).get("merge_gate") or "release-shepherd"), "releases",
               f"Auto-merged `{repo}#{num}` (`{merge_sha[:9]}`) — Dual `2/2`, Roles `{sum(1 for v in verdicts.values() if v == 'approve')}/{len(verdicts)}`, CI green. {url}")
    return None


def _check_role_veto(cfg: dict[str, Any], repo: str, num: int, head: str, url: str, role_out: dict[str, Any], state: dict[str, Any], dry_run: bool) -> dict[str, Any] | None:
    raw_verdicts = role_out.get("verdicts")
    pr_key, verdicts, veto_roles = f"{repo}#{num}@{head[:9]}", (raw_verdicts if isinstance(raw_verdicts, dict) else {}), sorted(set(cfg.get("veto_roles", [])))
    if role_out.get("error"):
        _escalate_pr(cfg, state, pr_key, "sentinel", "user-sentinel", f"HELD auto-merge on `{repo}#{num}` (`{head[:9]}`): role review error `{role_out.get('error')}` — {url}", {"reason": "role_error", "error": str(role_out.get("error"))}, dry_run)
        return {"pr": pr_key, "status": "blocked_role_incomplete", "error": str(role_out.get("error"))}
    if vetoes := [f"{r}:{verdicts.get(r)}" for r in veto_roles if verdicts.get(r) in set(cfg.get("veto_verdicts", ["request_changes", "burn_it_down"]))]:
        _escalate_pr(cfg, state, pr_key, "sentinel", "user-sentinel", f"VETOED auto-merge on `{repo}#{num}` (`{head[:9]}`): `{', '.join(vetoes)}` (trial `{role_out.get('trial_id')}`). Needs review — {url}", {"reason": "role_veto", "vetoes": vetoes, "trial_id": role_out.get("trial_id")}, dry_run)
        return {"pr": pr_key, "status": "vetoed_by_role", "vetoes": vetoes, "trial_id": role_out.get("trial_id")}
    if incomplete := [f"{r}:{verdicts.get(r) or 'missing'}" for r in veto_roles if verdicts.get(r) not in ("approve", "trim")]:
        _escalate_pr(cfg, state, pr_key, "sentinel", "user-sentinel", f"HELD auto-merge on `{repo}#{num}` (`{head[:9]}`): incomplete veto-role review `{', '.join(incomplete)}` — {url}", {"reason": "role_incomplete", "missing": incomplete}, dry_run)
        return {"pr": pr_key, "status": "blocked_role_incomplete", "missing": incomplete}
    return None


def evaluate_pr(cfg: dict[str, Any], repo_cfg: dict[str, Any], pr: dict[str, Any], state: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
    repo, num, head, branch, url = repo_cfg["name"], int(pr["number"]), str(pr["headRefOid"]), str(pr["headRefName"]), str(pr["url"])
    pr_key, base_branch = f"{repo}#{num}@{head[:9]}", str(repo_cfg.get("base_branch") or "main")
    if pr.get("isDraft"):
        return {"pr": pr_key, "status": "skip_draft"}
    if str(pr.get("baseRefName") or "") != base_branch:
        return {"pr": pr_key, "status": "skip_non_base_branch", "base": str(pr.get("baseRefName") or ""), "expected": base_branch}
    if not _FULL_SHA_RE.fullmatch(head):
        return {"pr": pr_key, "status": "blocked_stale_head", "expected_head": head, "fetched_head": ""}
    ok_dual, receipt_path, dual_reason = find_dual_approval_receipt(cfg["reviews_dir"], head)
    if not ok_dual or receipt_path is None:
        return {"pr": pr_key, "status": "waiting_dual_approval", "reason": dual_reason}
    base_sha, fetched = _fetch_verified_pr_head(repo_cfg["path"], base_branch, num, head)
    if base_sha is None:
        return {"pr": pr_key, "status": "blocked_stale_head", "expected_head": head, "fetched_head": fetched}
    diff_text = run_cmd(["git", "-C", repo_cfg["path"], "diff", f"{base_sha}..{head}"], timeout=45).stdout
    changed_files = [p for p in run_cmd(["git", "-C", repo_cfg["path"], "diff", "--no-renames", "--name-only", "-z", f"{base_sha}..{head}"], timeout=20).stdout.split("\0") if p]
    if violations := check_diff_boundaries(diff_text, changed_files, public_repo=bool(repo_cfg.get("public", True)), forbidden_patterns=cfg.get("forbidden_patterns", [])):
        _escalate_pr(cfg, state, pr_key, "sentinel", "user-sentinel", f"BLOCKED auto-merge on `{repo}#{num}` (`{head[:9]}`): `{', '.join(violations)}` — {url}", {"reason": "boundary_violation", "violations": violations}, dry_run)
        return {"pr": pr_key, "status": "blocked_boundary", "violations": violations}
    ci_state, ci_details = classify_checks(pr.get("statusCheckRollup"))
    if ci_state in ("pending", "none"):
        return {"pr": pr_key, "status": f"waiting_ci_{ci_state}", "details": ci_details[:5]}
    if ci_state == "failed":
        _escalate_pr(cfg, state, pr_key, "merge_gate", "release-shepherd", f"Hold on `{repo}#{num}` (`{head[:9]}`): CI failed ({', '.join(ci_details[:4])}) — {url}", {"reason": "ci_failed", "details": ci_details}, dry_run)
        return {"pr": pr_key, "status": "blocked_ci_failed", "details": ci_details}
    cache_key, role_cache = f"{repo}#{num}@{head}", state.setdefault("role_reviews", {})
    cached = role_cache.get(cache_key)
    if _is_valid_role_review_entry(cfg, cached, head):
        role_out = {**cached, "verdicts": dict(cached["verdicts"])}
    else:
        role_out = _run_pr_role_review(cfg, repo_cfg, num, branch, head, receipt_path, dry_run, base_sha=base_sha)
        if role_out.get("stale"):
            return {"pr": pr_key, "status": "blocked_stale_head", "expected_head": head, "fetched_head": role_out.get("fetched_head", "")}
        if not dry_run and _is_valid_role_review_entry(cfg, role_out, head):
            role_cache[cache_key] = {**role_out, "head_sha": head, "verdicts": dict(role_out["verdicts"])}
    if veto_res := _check_role_veto(cfg, repo, num, head, url, role_out, state, dry_run):
        return veto_res
    if not dry_run and (stale := _merge_and_record(cfg, repo_cfg, pr, role_out, state)):
        return stale
    verdicts = role_out.get("verdicts") or {}
    return {"pr": pr_key, "status": "auto_merged" if not dry_run else "would_auto_merge", "role_approvals": f"{sum(1 for v in verdicts.values() if v == 'approve')}/{len(verdicts)}", "trial_id": role_out.get("trial_id")}


def run_merge_gate_bridge(cfg: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
    """Bridge 2: Evaluate open agent-branch PRs across auto_merge repos and squash-merge on 4/4 gates."""
    state, raw_prefix, results = load_state(cfg), cfg.get("branch_prefix") or "worker/", []
    prefixes = tuple([raw_prefix] if isinstance(raw_prefix, str) else raw_prefix)
    for repo_cfg in (r for r in (cfg.get("repos") or []) if r.get("auto_merge")):
        try:
            prs = gh_json(["pr", "list", "--repo", repo_cfg["name"], "--state", "open", "--limit", "20", "--json", "number,title,headRefName,headRefOid,baseRefName,isDraft,url,mergeable,files,statusCheckRollup"]) or []
        except Exception as exc:
            results.append({"repo": repo_cfg["name"], "status": "list_error", "error": str(exc)})
            continue
        for pr in (p for p in prs if str(p.get("headRefName") or "").startswith(prefixes)):
            try:
                results.append(evaluate_pr(cfg, repo_cfg, pr, state, dry_run=dry_run))
            except Exception as exc:
                results.append({"pr": f"{repo_cfg['name']}#{pr.get('number')}", "status": "error", "error": f"{type(exc).__name__}: {exc}"})
    if not dry_run:
        save_state(cfg, state, merge_keys=("role_reviews", "escalated_prs", "merged_prs"))
    return {"ts_utc": _now(), "dry_run": dry_run, "results": results}


def _collect_pin_matches(cfg: dict[str, Any], rel_path: str, latest_tag: str, state: dict[str, Any], pin_children: list[dict[str, Any]], *, dry_run: bool) -> tuple[list[str], list[dict[str, Any]]]:
    included, actions, merged_prs, pin_alerts = [], [], state["merged_prs"], state.setdefault("pin_alerts", {})
    merge_role = str((cfg.get("roles") or {}).get("merge_gate") or "release-shepherd")
    for child in pin_children:
        if not (keys := [k for k, v in merged_prs.items() if v.get("repo") == child["name"] and not v.get("released_in")]):
            continue
        pin_file = str(child.get("pin_file") or "components/web-client.source.json")
        try:
            pinned: Any = json.loads(run_cmd(["git", "-C", rel_path, "show", f"{latest_tag}:{pin_file}"], timeout=15, check=False).stdout)
            for part in (child.get("pin_json_path") or ["source", "revision"]):
                pinned = pinned[part]
        except Exception:
            continue
        run_cmd(["git", "-C", child["path"], "fetch", "origin", str(child.get("base_branch") or "main")], timeout=45, check=False)
        for key in keys:
            if (wsha := str(merged_prs[key].get("merge_sha") or "")) and run_cmd(["git", "-C", child["path"], "merge-base", "--is-ancestor", wsha, str(pinned)], timeout=15, check=False).returncode == 0:
                included.append(key)
            elif key not in pin_alerts:
                pin_alerts[key] = {"latest_tag": latest_tag, "pinned_rev": str(pinned)[:9], "ts": _now()}
                post_slack(cfg, merge_role, "releases", f"`{key}` is not yet pinned in `{latest_tag}` (`{pin_file}` at `{str(pinned)[:9]}`); tracking for next release.", dry_run=dry_run)
                actions.append({"kind": "pin_pending", "key": key, "latest_tag": latest_tag})
    return included, actions


def _verify_and_closeout(cfg: dict[str, Any], state: dict[str, Any], latest_tag: str, included: list[str], *, dry_run: bool) -> list[dict[str, Any]]:
    verified, merged_prs = state.setdefault("verified_releases", {}), state["merged_prs"]
    if latest_tag in verified:
        verdict = str(verified[latest_tag].get("verdict") or "UNKNOWN")
    elif dry_run:
        verdict = "DRY_RUN_PASS"
    else:
        vcmd = cfg.get("verify_cmd")
        res = run_cmd(vcmd if isinstance(vcmd, list) else shlex.split(str(vcmd)), timeout=int(cfg.get("verify_timeout_s") or 420), check=False) if vcmd else None
        verdict = "PASS" if (res is None or res.returncode == 0) else f"FAIL(rc={res.returncode})"
        verified[latest_tag] = {"verdict": verdict, "ts_utc": _now(), "prs": included}
    merge_role, gh_label = str((cfg.get("roles") or {}).get("merge_gate") or "release-shepherd"), str((cfg.get("roles") or {}).get("github_author_label") or "Release Shepherd · AI")
    post_slack(cfg, merge_role, "releases", f"Release `{latest_tag}` includes {', '.join(f'`{k}`' for k in included)} — verification: **{verdict}**.", dry_run=dry_run)
    actions: list[dict[str, Any]] = []
    for key in included:
        info = merged_prs[key]
        if not dry_run:
            info["released_in"], info["release_verified"] = latest_tag, verdict
        if verdict == "PASS" and (src := info.get("source") or {}):
            src_repo = str(src.get("repo") or "")
            suppress = _is_private_repo(cfg, str(info.get("repo") or "")) and src.get("kind") == "github_issue" and not _is_private_repo(cfg, src_repo)
            plain = f"Fixed, shipped in `{latest_tag}`, and verified (`PASS`)." if suppress else f"Fixed in {info.get('url')}, shipped in `{latest_tag}`, and verified (`PASS`)."
            if src.get("kind") == "github_issue" and src_repo and src.get("number") and not dry_run:
                run_cmd(["gh", "issue", "comment", str(src["number"]), "--repo", src_repo, "--body", f"[{gh_label}] {plain}"], timeout=30, check=False)
            elif src.get("kind") == "slack" and src.get("channel"):
                post_slack(cfg, merge_role, str(src["channel"]), plain, thread_ts=src.get("thread_ts"), dry_run=dry_run)
        actions.append({"kind": "release_verified", "tag": latest_tag, "pr": key, "verdict": verdict})
    return actions


def _check_releases(cfg: dict[str, Any], state: dict[str, Any], *, dry_run: bool) -> list[dict[str, Any]]:
    if not (rel_cfg := next((r for r in (cfg.get("repos") or []) if r.get("release_repo")), None)):
        return []
    repo, local_path, merged_prs = rel_cfg["name"], rel_cfg["path"], state.setdefault("merged_prs", {})
    pin_children = [r for r in (cfg.get("repos") or []) if r.get("pin_parent_repo") == repo]
    pending_rel = [k for k, v in merged_prs.items() if v.get("repo") == repo and not v.get("released_in")]
    if not pending_rel and not any(v.get("repo") == c["name"] and not v.get("released_in") for c in pin_children for v in merged_prs.values()):
        return []
    releases = gh_json(["release", "list", "--repo", repo, "--limit", "5", "--json", "tagName,publishedAt,isDraft,isPrerelease"]) or []
    if not (latest_tag := next((str(r["tagName"]) for r in releases if not r.get("isDraft")), "")):
        return []
    run_cmd(["git", "-C", local_path, "fetch", "origin", str(rel_cfg.get("base_branch") or "main"), "--tags"], timeout=60, check=False)
    included = [k for k in pending_rel if merged_prs[k].get("merge_sha")
                and run_cmd(["git", "-C", local_path, "merge-base", "--is-ancestor", str(merged_prs[k]["merge_sha"]), latest_tag], timeout=15, check=False).returncode == 0]
    pin_inc, actions = _collect_pin_matches(cfg, local_path, latest_tag, state, pin_children, dry_run=dry_run)
    return actions + (_verify_and_closeout(cfg, state, latest_tag, [*included, *pin_inc], dry_run=dry_run) if (included or pin_inc) else [])


def _mine_ops(cfg: dict[str, Any], state: dict[str, Any], *, dry_run: bool) -> list[dict[str, Any]]:
    feed = Path(cfg["activity_feed_path"]) if cfg.get("activity_feed_path") else None
    if not feed or not feed.is_file():
        return []
    lines = feed.read_text(encoding="utf-8", errors="replace").splitlines()
    offset = 0 if (raw_off := int(state.get("ops_offset") or 0)) > len(lines) else raw_off
    actions, ops_alerts = [], state.setdefault("ops_alerts", {})
    ops_role, ops_chan = str((cfg.get("roles") or {}).get("ops") or "evolution-lab"), ("ops" if "ops" in (cfg.get("channels") or {}) else "lab")
    for raw in lines[offset:]:
        try:
            ev = json.loads(raw)
        except Exception:
            continue
        if (outcome := str(ev.get("outcome") or "")) not in ("save_failed", "pr_failed", "custody_lost"):
            continue
        item_id, title, ts = str(ev.get("item_id") or "unknown"), str(ev.get("title") or ""), str(ev.get("ts") or "")
        if (alert_key := f"{item_id}:{outcome}:{ts}") in ops_alerts:
            continue
        reason = str(ev.get("pr_error") or ev.get("reason") or outcome)[:280]
        ops_alerts[alert_key] = {"outcome": outcome, "reason": reason, "ts_utc": _now()}
        post_slack(cfg, ops_role, ops_chan, f"Worker ops anomaly `{outcome}` on `{item_id}` (`{title[:65]}`): `{reason}`", dry_run=dry_run)
        followup_repo = str(cfg.get("ops_followup_repo") or "")
        if int(cfg.get("max_followup_depth") or 1) >= 1 and outcome == "pr_failed" and not title.startswith(("[Ops]", "[Packs]", "[Bridge]")) and followup_repo and "Unknown JSON field" in reason:
            fid = add_beads_item(cfg, f"[Ops] Auto-PR failure detected in worker ({item_id})", f"Severity: high | Repo: {followup_repo} | Depth: 1\n\nObserved error on `{item_id}`:\n```\n{reason}\n```",
                                 "Root cause in worker auto-PR flow is fixed with a focused regression test; zero amplifier-core changes.", dry_run=dry_run)
            actions.append({"kind": "ops_filed_beads", "alert_key": alert_key, "filed_id": fid})
        else:
            actions.append({"kind": "ops_alerted", "alert_key": alert_key, "outcome": outcome})
    if not dry_run:
        state["ops_offset"] = len(lines)
    return actions


def run_release_bridge(cfg: dict[str, Any], *, init_baseline: bool = False, dry_run: bool = False) -> dict[str, Any]:
    """Bridge 3: Track merged PRs into releases, verify, post closeouts, and mine worker-activity anomalies."""
    state = load_state(cfg)
    if init_baseline:
        feed = Path(cfg["activity_feed_path"]) if cfg.get("activity_feed_path") else None
        state["ops_offset"] = len(feed.read_text(encoding="utf-8", errors="replace").splitlines()) if feed and feed.is_file() else 0
        if not dry_run:
            save_state(cfg, state, merge_keys=("ops_offset",))
        return {"ts_utc": _now(), "init_baseline": True, "ops_offset": state["ops_offset"]}
    rel_actions, ops_actions = _check_releases(cfg, state, dry_run=dry_run), _mine_ops(cfg, state, dry_run=dry_run)
    if not dry_run:
        save_state(cfg, state, merge_keys=("merged_prs", "verified_releases", "pin_alerts", "ops_alerts", "ops_offset"))
    return {"ts_utc": _now(), "dry_run": dry_run, "releases": rel_actions, "ops": ops_actions}

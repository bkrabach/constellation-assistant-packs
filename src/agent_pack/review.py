"""Commit-bound dual-family and role-based code review helpers."""
from __future__ import annotations

import concurrent.futures
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any
import urllib.request

DEFAULT_DUAL_MAX_DIFF_CHARS, DEFAULT_ROLE_MAX_DIFF_CHARS = 350_000, 250_000
DEFAULT_OPENAI_MODEL, DEFAULT_ANTHROPIC_MODEL, DEFAULT_GEMINI_MODEL = "gpt-6.3-astra", "claude-fable-5-2", "gemini-4-neon"
DEFAULT_REVIEWS_DIR = Path.home() / ".local/share/agent-pack/reviews"


class ReviewError(RuntimeError):
    """Raised when a review cannot be executed or parsed."""


def _git(repo: str | Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True, stderr=subprocess.DEVNULL)


def write_json_atomic(path: Path, payload: dict[str, Any], *, sort_keys: bool = False) -> None:
    """Atomically write JSON with 0700 parent dir and 0600 file permissions."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=sort_keys)
            fh.write("\n")
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def load_keys_file(keys_file: str | Path | None = None) -> dict[str, str]:
    path = Path(keys_file or os.environ.get("AMPLIFIER_KEYS_FILE") or Path.home() / ".amplifier/keys.env").expanduser()
    if not path.is_file():
        return {}
    return {
        k.strip(): v.strip().strip('"').strip("'")
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if (line := raw.strip()) and not line.startswith("#") and "=" in line
        for k, v in (line.split("=", 1),)
    }


def resolve_api_key(provider: str, keys: dict[str, str], env_names: tuple[str, ...]) -> str:
    for name in env_names:
        if val := (os.environ.get(name) or keys.get(name) or "").strip():
            return val
    prefix = f"AMPLIFIER_PROVIDER_{provider.upper()}_"
    return next((v.strip() for k, v in keys.items() if k.startswith(prefix) and k.endswith("_API_KEY") and v.strip()), "")


def extract_json_object(text: str) -> dict[str, Any]:
    body = text.strip()
    if body.startswith("```"):
        body = re.sub(r"^```(?:json)?\s*|\s*```$", "", body, flags=re.DOTALL).strip()
    start, end = body.find("{"), body.rfind("}")
    if start == -1 or end <= start:
        raise ReviewError("no JSON object in reviewer response")
    parsed = json.loads(body[start : end + 1])
    if not isinstance(parsed, dict):
        raise ReviewError("reviewer response JSON must be an object")
    return parsed


def normalize_verdict(raw: Any) -> str:
    v = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    return "approve" if v in {"approve", "approved"} else "request_changes"


def extract_role_verdict(text: str) -> str:
    pat = r"verdict\s*[:=-]\s*`?(approve|request[\s_-]+changes|changes[\s_-]+requested|trim|burn[\s_-]+it[\s_-]+down)`?(?!\s*\|)"
    matches = re.findall(pat, text or "", re.I)
    if not matches:
        return "comment"
    raw = re.sub(r"[\s-]+", "_", matches[-1].strip().lower())
    return "request_changes" if raw == "changes_requested" else raw


def is_test_path(path: str) -> bool:
    low = path.lower()
    return low.startswith(("tests/", "test/", "__tests__/")) or any(t in low for t in ("/tests/", "/test/", ".test.", "-browser.")) or low.endswith("_test.py")


def build_prioritized_diff(repo: str | Path, diff_range: str, max_chars: int = DEFAULT_ROLE_MAX_DIFF_CHARS) -> tuple[str, int, bool]:
    """Build git diff with source files ordered before test files and explicit truncation disclosure."""
    names = [n for n in _git(repo, "diff", "--name-only", diff_range).splitlines() if n.strip()]
    ordered = sorted(names, key=lambda p: (1 if is_test_path(p) else 0, p))
    raw = "".join(_git(repo, "diff", diff_range, "--", p) for p in ordered) if ordered else _git(repo, "diff", diff_range)
    if (full_len := len(raw)) <= max_chars:
        return raw, full_len, False
    return raw[:max_chars] + f"\n\n[DIFF TRUNCATED: showing first {max_chars:,} of {full_len:,} chars; source files prioritized before test files]\n", full_len, True


def _post_json(url: str, body: dict[str, Any], headers: dict[str, str], timeout_s: float) -> dict[str, Any]:
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers={"Content-Type": "application/json", **headers}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _review_family(family: str, api_key: str, model: str, prompt: str, head_sha: str, timeout_s: float) -> dict[str, Any]:
    if family == "openai":
        payload = _post_json("https://api.openai.com/v1/responses", {"model": model, "input": prompt, "reasoning": {"effort": "medium"}},
                             {"Authorization": f"Bearer {api_key}"}, timeout_s)
        parts = ([payload["output_text"]] if isinstance(payload.get("output_text"), str) else []) + [
            c["text"] for item in payload.get("output") or [] for c in item.get("content") or [] if isinstance(c.get("text"), str)
        ]
    else:
        payload = _post_json("https://api.anthropic.com/v1/messages", {
            "model": model, "max_tokens": int(os.environ.get("AGENT_PACK_REVIEW_ANTHROPIC_MAX_TOKENS", "24576")),
            "output_config": {"effort": "medium"}, "messages": [{"role": "user", "content": prompt}],
        }, {"x-api-key": api_key, "anthropic-version": "2023-06-01"}, timeout_s)
        parts = [b.get("text", "") for b in payload.get("content") or [] if b.get("type") == "text"]
    parsed = extract_json_object("\n".join(parts))
    if not isinstance(parsed.get("verdict"), str) or not parsed["verdict"].strip():
        raise ReviewError(f"{family} reviewer response missing string verdict")
    if not isinstance(parsed.get("p1_findings"), list):
        raise ReviewError(f"{family} reviewer response missing list p1_findings")
    return {"reviewer": model, "family": family, "head_sha": head_sha, "verdict": normalize_verdict(parsed["verdict"]),
            "summary": str(parsed.get("summary") or "").strip(), "p1_findings": parsed["p1_findings"]}


def run_dual_review(
    repo: str | Path, base_sha: str, head_sha: str, *, branch: str = "", item_id: str = "",
    reviews_dir: str | Path | None = None, keys_file: str | Path | None = None,
    openai_model: str | None = None, anthropic_model: str | None = None,
    max_diff_chars: int = DEFAULT_DUAL_MAX_DIFF_CHARS, timeout_s: float = 300.0,
) -> dict[str, Any]:
    """Run independent two-family (OpenAI + Anthropic) code review bound to exact head_sha."""
    if (resolved := _git(repo, "rev-parse", head_sha).strip()) != head_sha:
        raise ReviewError(f"head_sha mismatch: expected {head_sha}, got {resolved}")
    log, stat = _git(repo, "log", "--oneline", f"{base_sha}..{head_sha}"), _git(repo, "diff", "--stat", f"{base_sha}..{head_sha}")
    diff, full_len, truncated = build_prioritized_diff(repo, f"{base_sha}..{head_sha}", max_diff_chars)
    cov = f"full ({full_len:,} chars)" if not truncated else f"truncated ({max_diff_chars:,}/{full_len:,} chars)"
    prompt = (
        f"You are an independent senior code reviewer reviewing commit {head_sha} (base {base_sha}, branch {branch}, item {item_id}, diff {cov}).\n"
        "Check for REAL, REACHABLE P0/P1 defects: correctness bugs, credential-hygiene regressions, missing core regression tests, "
        "broken boundaries (never modifying amplifier-core; never leaking private names or paths into public repos), and unnecessary complexity or scope creep.\n"
        "Anti-bloat rule: Do NOT demand speculative defensive machinery against trusted operator-owned local config/CLI paths or moving-goalpost wrappers across rounds. "
        "Prefer minimal, surgical code; approve if there are zero real, reachable P0/P1 defects.\n"
        'Return ONLY valid JSON: {"verdict": "approve" | "request_changes", "summary": "one line", "p1_findings": []}\n\n'
        f"## Commits\n{log}\n## Diff stat\n{stat}\n## Diff\n{diff}\n"
    )
    keys = load_keys_file(keys_file)
    oa_key, an_key = resolve_api_key("openai", keys, ("OPENAI_API_KEY",)), resolve_api_key("anthropic", keys, ("ANTHROPIC_API_KEY",))
    if not oa_key or not an_key:
        raise ReviewError("missing OpenAI or Anthropic review API key")
    oa_model = openai_model or os.environ.get("AGENT_PACK_REVIEW_OPENAI_MODEL") or DEFAULT_OPENAI_MODEL
    an_model = anthropic_model or os.environ.get("AGENT_PACK_REVIEW_ANTHROPIC_MODEL") or DEFAULT_ANTHROPIC_MODEL
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_oa = pool.submit(_review_family, "openai", oa_key, oa_model, prompt, head_sha, timeout_s)
        f_an = pool.submit(_review_family, "anthropic", an_key, an_model, prompt, head_sha, timeout_s)
        reviews = [f_oa.result(), f_an.result()]
    receipt_path: str | None = None
    if reviews_dir is not None:
        rpath = Path(reviews_dir).expanduser() / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', item_id or 'review')}-{head_sha[:9]}.json"
        write_json_atomic(rpath, {"item_id": item_id, "branch": branch, "base_sha": base_sha, "head_sha": head_sha, "reviews": reviews})
        receipt_path = str(rpath)
    return {"reviews": reviews, "receipt_path": receipt_path}


def _ask_role_reviewer(spec: dict[str, Any], prompt: str, keys: dict[str, str], timeout_s: float) -> tuple[str, str, str]:
    name, backend = str(spec["name"]), str(spec.get("backend") or "vigil").lower()
    if backend == "vigil":
        from .patrols import run_vigil_prompt
        txt = run_vigil_prompt(prompt, vigil_home=spec["vigil_home"], workdir=spec.get("workdir"), vigil_bin=str(spec.get("vigil_bin") or ""), fallback_vigil_bin=str(spec.get("fallback_vigil_bin") or ""), timeout_s=timeout_s)
        return name, str(spec.get("model") or "vigil"), txt.strip()
    if backend == "gemini":
        model = str(spec.get("model") or os.environ.get("AGENT_PACK_REVIEW_GEMINI_MODEL") or DEFAULT_GEMINI_MODEL)
        persona = str(spec.get("persona") or "")
        if not persona and spec.get("persona_path") and Path(str(spec["persona_path"])).expanduser().is_file():
            persona = Path(str(spec["persona_path"])).expanduser().read_text(encoding="utf-8", errors="replace")[:5000]
        kf = Path(str(spec["api_key_file"])).expanduser() if spec.get("api_key_file") else None
        if not (gkey := (kf.read_text(encoding="utf-8").strip() if kf and kf.is_file() else "") or resolve_api_key("gemini", keys, ("GEMINI_API_KEY", "GOOGLE_API_KEY"))):
            raise ReviewError(f"missing Gemini API key for role {name!r}")
        payload = _post_json(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent", {"contents": [{"parts": [{"text": f"{persona}\n\n---\n{prompt}" if persona else prompt}]}]}, {"x-goog-api-key": gkey}, timeout_s)
        return name, model, "".join(p.get("text", "") for p in payload["candidates"][0]["content"]["parts"] if not p.get("thought")).strip()
    raise ReviewError(f"unsupported role reviewer backend: {backend!r}")


def _write_role_outputs(lp: Path | None, report_path: str | Path | None, trial_num: int, record: dict[str, Any], roles: list[dict[str, Any]]) -> None:
    if lp is not None:
        lp.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with lp.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    if report_path is not None:
        rp = Path(report_path).expanduser()
        rp.parent.mkdir(parents=True, exist_ok=True)
        rr = record["role_reviewers"]
        rows = [f"| **{m}** | generic model | `{i.get('verdict')}` ({i.get('p1_count')} P1s) | {str(i.get('summary', ''))[:260]} |" for m, i in record["model_reviewers"].items()] + [
            f"| **{s.get('label') or s['name']}** | `{rr[s['name']]['model']}` | `{rr[s['name']]['verdict']}` | {rr[s['name']]['text'].replace(chr(10), ' ')[:320]} |"
            for s in roles if s["name"] in rr
        ]
        ctx = f"- **Context:** {record['context']}\n" if record["context"] else ""
        with rp.open("a", encoding="utf-8") as fh:
            fh.write(f"\n---\n\n## Trial #{trial_num} — `{record['artifact']}` (`{record['commit']}`)\n\n- **Date:** {record['ts_utc']} · **Diff:** `{record['full_diff_chars']:,}` chars (`truncated={record['truncated']}`)\n{ctx}\n| Reviewer | Model / Role | Verdict | Key Findings |\n|---|---|---|---|\n" + "\n".join(rows) + "\n")


def run_role_review(
    repo: str | Path, base_sha: str, head_sha: str, artifact: str, roles: list[dict[str, Any]], *,
    model_review_log: str | Path | None = None, context: str = "", ledger_path: str | Path | None = None,
    report_path: str | Path | None = None, keys_file: str | Path | None = None,
    max_diff_chars: int = DEFAULT_ROLE_MAX_DIFF_CHARS, timeout_s: float = 180.0,
) -> dict[str, Any]:
    """Run configured role reviewers in parallel on a source-first diff and log structured verdicts."""
    if not roles:
        raise ReviewError("at least one role reviewer is required")
    head_short, diff_range = _git(repo, "rev-parse", "--short", head_sha).strip(), (f"{base_sha}..{head_sha}" if base_sha else f"{head_sha}~1..{head_sha}")
    stat, (diff, full_len, truncated) = _git(repo, "diff", "--stat", diff_range)[:10_000], build_prioritized_diff(repo, diff_range, max_diff_chars)
    model_reviewers = {
        str(r.get("reviewer") or "unknown"): {"verdict": r.get("verdict"), "p1_count": len(r.get("p1_findings") or []), "summary": str(r.get("summary") or "")}
        for r in (json.loads(Path(model_review_log).expanduser().read_text(encoding="utf-8")).get("reviews") or []
                  if model_review_log and Path(model_review_log).expanduser().is_file() else [])
    }
    cov = f"Full untruncated diff ({full_len:,} chars, source files ordered before tests)." if not truncated else f"TRUNCATED diff (showing {max_diff_chars:,} of {full_len:,} chars; source files prioritized before tests)."
    prompt = (f"Provide a concise role-specific review (under 180 words, bullet points, zero fluff) of `{artifact}` (`{head_short}`).\n"
              f"Include `Verdict: approve | request_changes | trim | burn_it_down` and your top 2-3 findings strictly through YOUR role's lens.\nDiff coverage: {cov}\n"
              + (f"Context: {context}\n" if context else "") + f"\n## Diff stat\n```\n{stat}\n```\n## Diff\n```diff\n{diff}\n```\n")
    keys, role_results = load_keys_file(keys_file), {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(roles))) as pool:
        for fut in [pool.submit(_ask_role_reviewer, spec, prompt, keys, timeout_s) for spec in roles]:
            name, model, txt = fut.result(timeout=timeout_s + 30)
            role_results[name] = {"model": model, "verdict": extract_role_verdict(txt), "text": txt}
    lp = Path(ledger_path).expanduser() if ledger_path is not None else None
    trial_num = (sum(1 for ln in lp.read_text(encoding="utf-8").splitlines() if ln.strip()) + 1) if lp and lp.is_file() else 1
    trial_id = f"T-{trial_num:04d}"
    record = {"trial_id": trial_id, "ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "artifact": artifact, "commit": head_short,
              "diff_chars": len(diff), "full_diff_chars": full_len, "truncated": truncated, "model_reviewers": model_reviewers, "role_reviewers": role_results, "context": context}
    _write_role_outputs(lp, report_path, trial_num, record, roles)
    return {"trial_id": trial_id, "artifact": artifact, "commit": head_short, "full_diff_chars": full_len, "truncated": truncated, "verdicts": {k: v["verdict"] for k, v in role_results.items()}}

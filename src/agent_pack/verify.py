"""Pre-flight verification for a local Amplifier Constellation assistant installation.

Checks config files, Vigil daemon status, live `vigil acp` initialize handshake,
enabled loopback MCP sidecars, and (when configured) Slack Connector status so
broken backends are caught BEFORE opening Slack Connector setup.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

from .apply import enabled_node_dependent_sidecars
from .node_runtime import MIN_NODE_MAJOR, is_valid_configured_node_bin
from .pack import LocalConfig, RenderedPack, config_dir_for, effective_slack_participation, load_local_config, load_pack, render_pack
from .runtime_checks import (
    check_agent_pack_install,
    check_node_runtime,
    check_teams_workiq_adapter,
    check_workiq_service,
)
from .upgrade import check_component_versions, read_slack_native_pinned_sha


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str
    remedy: str = ""
    optional: bool = False


@dataclass
class VerifyReport:
    slug: str
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(c.ok or c.optional for c in self.checks)


def _vigil_executable(vigil_home: Path) -> Path:
    if sys.platform == "win32":
        return vigil_home / "venv" / "Scripts" / "vigil.exe"
    return vigil_home / "venv" / "bin" / "vigil"


def _check_config_files(local: LocalConfig) -> CheckResult:
    missing: list[str] = []
    for p in (local.agent_instance_home / "config.json", local.vigil_home / "vigil.toml"):
        if not p.is_file():
            missing.append(str(p))
    if missing:
        return CheckResult(
            name="config_files",
            ok=False,
            detail=f"Missing required files: {', '.join(missing)}",
            remedy="Install Vigil / AgentInstance first, then run `agent-pack apply --instance " + local.slug + "`.",
        )
    try:
        doc = json.loads((local.agent_instance_home / "config.json").read_text(encoding="utf-8"))
        conns = len((doc.get("config") or {}).get("tool_connections") or [])
        disk_rev = doc.get("revision")
    except Exception as exc:
        return CheckResult(name="config_files", ok=False, detail=f"Invalid config.json: {exc}")

    # Detect live AgentInstance config revision drift when the Instance binary is present and running.
    inst_bin = local.agent_instance_home / "bin" / ("agent-instance.exe" if sys.platform == "win32" else "agent-instance")
    if inst_bin.is_file():
        try:
            proc = subprocess.run(
                [str(inst_bin), "--home", str(local.agent_instance_home), "api", "GET", "/api/v1/config"],
                capture_output=True, text=True, timeout=5,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                live_rev = json.loads(proc.stdout).get("revision")
                if live_rev is not None and disk_rev is not None and int(live_rev) != int(disk_rev):
                    return CheckResult(
                        name="config_files",
                        ok=False,
                        detail=f"Live AgentInstance config drift (live rev {live_rev} != disk rev {disk_rev})",
                        remedy=f"Run `agent-pack apply --instance {local.slug}` to reconcile through the live Instance API.",
                    )
                return CheckResult(
                    name="config_files",
                    ok=True,
                    detail=f"config.json (rev {live_rev}, {conns} tool connections, live API in sync) + vigil.toml present",
                )
        except Exception:
            pass
    return CheckResult(name="config_files", ok=True, detail=f"config.json ({conns} tool connections) + vigil.toml present")


def _check_vigil_status(local: LocalConfig, vigil_bin: Path, timeout_s: float) -> CheckResult:
    if not vigil_bin.is_file():
        return CheckResult(
            name="vigil_daemon",
            ok=False,
            detail=f"Vigil executable not found at {vigil_bin}",
            remedy="Install Vigil (install.sh on macOS/Linux, install.ps1 on Windows) and start the daemon.",
        )
    try:
        proc = subprocess.run(
            [str(vigil_bin), "--home", str(local.vigil_home), "status", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except Exception as exc:
        return CheckResult(name="vigil_daemon", ok=False, detail=f"Failed invoking vigil status: {exc}")
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["daemon not responding"]
        return CheckResult(
            name="vigil_daemon",
            ok=False,
            detail=msg[0],
            remedy=f"Start the Vigil daemon for {local.slug} before connecting Slack.",
        )
    try:
        data = json.loads(proc.stdout)
        agent = data.get("agent") or local.instance_name
        ver = data.get("version") or (data.get("self") or {}).get("vigil_version") or "?"
        return CheckResult(name="vigil_daemon", ok=True, detail=f"{agent} alive (vigil v{ver})")
    except Exception:
        return CheckResult(name="vigil_daemon", ok=True, detail="Vigil daemon responded")


def _check_vigil_acp(local: LocalConfig, vigil_bin: Path, timeout_s: float) -> CheckResult:
    if not vigil_bin.is_file():
        return CheckResult(
            name="vigil_acp",
            ok=False,
            detail=f"Vigil executable missing: {vigil_bin}",
            remedy="Install Vigil first.",
        )
    proc = subprocess.Popen(
        [str(vigil_bin), "--home", str(local.vigil_home), "acp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        req = (
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": 1, "clientCapabilities": {}},
            }) + "\n"
        ).encode("utf-8")
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(req)
        proc.stdin.flush()
        # Keep stdin open until we receive the initialize response (closing stdin early tears down the child runtime).
        import threading

        lines: list[str] = []

        def _read_resp() -> None:
            assert proc.stdout is not None
            for raw in proc.stdout:
                text = raw.decode("utf-8", errors="replace").strip()
                if text.startswith("{"):
                    lines.append(text)
                    break

        t = threading.Thread(target=_read_resp, daemon=True)
        t.start()
        t.join(timeout=timeout_s)
        try:
            proc.stdin.close()
        except Exception:
            pass
        if not lines:
            proc.kill()
            _, err = proc.communicate(timeout=3)
            err_tail = err.decode("utf-8", errors="replace").strip()[-240:]
            return CheckResult(
                name="vigil_acp",
                ok=False,
                detail=f"No ACP initialize response within {timeout_s:.0f}s ({err_tail or 'empty stdout'})",
                remedy="Check Vigil logs and ensure `vigil engine init` succeeded; Slack Connector will report 'needs attention' until `vigil acp` answers initialize.",
            )
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        resp = json.loads(lines[0])
        if "error" in resp:
            err_obj = resp["error"]
            detail = err_obj.get("data", {}).get("details") or err_obj.get("message") or str(err_obj)
            return CheckResult(
                name="vigil_acp",
                ok=False,
                detail=f"ACP initialize error: {detail}",
                remedy="Check Vigil runtime / engine status (`vigil status`) before connecting Slack.",
            )
        result = resp.get("result") or {}
        agent_info = result.get("agentInfo") or {}
        mind_on = ((result.get("_meta") or {}).get("dev.vigil") or {}).get("mind") is True
        if agent_info.get("name") == "vigil" and mind_on:
            rt_name = (((result.get("_meta") or {}).get("dev.vigil") or {}).get("runtimeAgentInfo") or {}).get("name") or "runtime"
            return CheckResult(name="vigil_acp", ok=True, detail=f"ACP initialize OK (vigil + mind + {rt_name})")
        return CheckResult(
            name="vigil_acp",
            ok=False,
            detail=f"Unexpected ACP initialize response (mind={mind_on}, agent={agent_info.get('name')})",
            remedy="Verify the Vigil daemon is running (otherwise the shim falls back to raw runtime without mind).",
        )
    except Exception as exc:
        proc.kill()
        proc.wait()
        return CheckResult(name="vigil_acp", ok=False, detail=f"ACP handshake failed: {exc}")


def _probe_bridge_health(url: str, timeout_s: float) -> dict[str, Any] | None:
    """Query sibling ``/health`` endpoint on a local MCP bridge when available."""
    if not url.endswith("/mcp"):
        return None
    health_url = url[:-4] + "/health"
    req = urllib.request.Request(health_url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=min(timeout_s, 3.0)) as resp:
            doc = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def _node_remediation(slug: str | None) -> str:
    inst = slug or "<instance>"
    return (
        f"Install or upgrade Node.js {MIN_NODE_MAJOR}+ LTS, update or remove any stale node_bin in local.toml, "
        f"and run `agent-pack apply --instance {inst}`."
    )


def _collect_required_node_bins(
    local: LocalConfig,
    rendered: RenderedPack,
    node_sids: list[str],
) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add(label: str, raw_val: str) -> None:
        cleaned = raw_val.strip()
        if not cleaned:
            return
        expanded = str(Path(cleaned).expanduser())
        key = (label, expanded)
        if key not in seen:
            seen.add(key)
            entries.append(key)

    tools_raw = local.raw.get("tools") if isinstance(local.raw, dict) else None
    raw_tools_node = str(tools_raw.get("node_bin") or "").strip() if isinstance(tools_raw, dict) else ""
    if raw_tools_node:
        _add("[tools].node_bin", raw_tools_node)

    any_fallback = False
    for sid in node_sids:
        ucfg = rendered.sidecars[sid].get("user_config") or {}
        raw_override = str(ucfg.get("node_bin") or "").strip()
        if raw_override:
            _add(f"[integrations.{sid}_config].node_bin", raw_override)
        else:
            any_fallback = True

    if (
        any_fallback
        and local.node_bin
        and not any(path == str(Path(local.node_bin).expanduser()) for _, path in entries)
    ):
        _add("local.node_bin", local.node_bin)
    return entries


def _check_node_bin(
    local: LocalConfig,
    rendered: RenderedPack,
    *,
    platform: str | None = None,
) -> CheckResult | None:
    """Validate configured ``node_bin`` paths strictly when enabled sidecars require Node.js."""
    node_sids = enabled_node_dependent_sidecars(local, rendered, platform=platform)
    if not node_sids:
        return None
    entries = _collect_required_node_bins(local, rendered, node_sids)
    if not entries:
        return None

    missing = [
        f"{label}={path_str}"
        for label, path_str in entries
        if not is_valid_configured_node_bin(path_str, platform=platform)
    ]
    if missing:
        return CheckResult(
            name="node_bin",
            ok=False,
            detail=f"Configured node_bin missing or not executable on disk: {', '.join(missing)}",
            remedy=_node_remediation(local.slug),
        )
    summary = ", ".join(f"{label}={path_str}" for label, path_str in entries)
    return CheckResult(
        name="node_bin",
        ok=True,
        detail=f"Configured node_bin executable ({summary})",
    )


def _bridge_health_issue(
    name: str,
    health: dict[str, Any] | None,
    optional: bool,
    slug: str | None,
) -> CheckResult | None:
    if not health:
        return None
    if name == "workiq" and health.get("auth_required"):
        last_err = health.get("last_error") if isinstance(health.get("last_error"), dict) else {}
        detail = str(last_err.get("message") or "WorkIQ bridge reports re-authentication is required")[:220]
        remedy = str(last_err.get("remedy") or "Run `workiq auth login --account <email>` in your work browser profile, then retry.")
        return CheckResult(name=f"mcp:{name}", ok=False, detail=detail, remedy=remedy, optional=optional)
    if health.get("node_source") == "missing":
        last_err = health.get("last_error") if isinstance(health.get("last_error"), dict) else {}
        extra = str(last_err.get("message") or health.get("configured_node") or "").strip()
        suffix = f" ({extra[:160]})" if extra else ""
        remedy = str(last_err.get("remedy") or "") or _node_remediation(slug)
        return CheckResult(
            name=f"mcp:{name}",
            ok=False,
            detail=f"Bridge reports node_source=missing{suffix}",
            remedy=remedy,
            optional=optional,
        )
    return None


def _probe_mcp_endpoint(
    name: str,
    url: str,
    auth_file: Path,
    optional: bool,
    timeout_s: float,
    *,
    slug: str | None = None,
) -> CheckResult:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
    }
    if auth_file.is_file():
        headers["Authorization"] = auth_file.read_text(encoding="utf-8").strip()
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            body = raw
            for line in raw.splitlines():
                if line.startswith("data:"):
                    body = line[5:].strip()
                    break
            data = json.loads(body)
            if isinstance(data.get("error"), dict):
                err = data["error"]
                err_data = err.get("data") if isinstance(err.get("data"), dict) else {}
                err_msg = str(err.get("message") or err)[:220]
                health = _probe_bridge_health(url, timeout_s)
                if health and health.get("node_source") == "missing":
                    remedy = str(err_data.get("remedy") or "") or _node_remediation(slug)
                    return CheckResult(
                        name=f"mcp:{name}",
                        ok=False,
                        detail=f"MCP error: {err_msg} (bridge node_source=missing)",
                        remedy=remedy,
                        optional=optional,
                    )
                remedy = str(err_data.get("remedy") or "") or (
                    "Check `workiq-mcp-bridge` logs and upstream command/auth."
                    if name == "workiq"
                    else f"Check `{name}` sidecar logs on {url}."
                )
                return CheckResult(name=f"mcp:{name}", ok=False, detail=f"MCP error: {err_msg}", remedy=remedy, optional=optional)
            health = _probe_bridge_health(url, timeout_s)
            health_err = _bridge_health_issue(name, health, optional, slug)
            if health_err is not None:
                return health_err
            tools = (data.get("result") or {}).get("tools") or []
            notes: list[str] = []
            remedy = ""
            if name == "workiq":
                notes.append("transport/discovery only — pass --live-auth to verify M365 auth")
            if health and health.get("node_fallback") is True:
                fb_path = str(health.get("node_path") or health.get("resolved_node") or "").strip()
                fb_tag = f"node_fallback active ({fb_path})" if fb_path else "node_fallback active"
                inst = slug or "<instance>"
                notes.append(f"{fb_tag} — run `agent-pack apply --instance {inst}` to update service")
                remedy = f"Run `agent-pack apply --instance {inst}` to persist the resolved Node.js binary in the service definition."
            suffix = ("; " + "; ".join(notes)) if notes else ""
            return CheckResult(
                name=f"mcp:{name}",
                ok=True,
                detail=f"HTTP {resp.status} ({len(tools)} tools{suffix})",
                remedy=remedy,
                optional=optional,
            )
    except urllib.error.HTTPError as exc:
        health = _probe_bridge_health(url, timeout_s)
        if health and health.get("node_source") == "missing":
            return CheckResult(
                name=f"mcp:{name}",
                ok=False,
                detail=f"{url} returned HTTP {exc.code} (bridge node_source=missing)",
                remedy=_node_remediation(slug),
                optional=optional,
            )
        remedy = (
            "Install `workiq-mcp-bridge` (`uv tool install git+https://github.com/bkrabach/workiq-mcp-bridge`) "
            "and start the bridge service."
            if name == "workiq"
            else f"Verify the `{name}` sidecar service is running on {url}."
        )
        return CheckResult(name=f"mcp:{name}", ok=False, detail=f"{url} unreachable ({exc})", remedy=remedy, optional=optional)
    except Exception as exc:
        remedy = (
            "Install `workiq-mcp-bridge` (`uv tool install git+https://github.com/bkrabach/workiq-mcp-bridge`) "
            "and start the bridge service."
            if name == "workiq"
            else f"Verify the `{name}` sidecar service is running on {url}."
        )
        return CheckResult(name=f"mcp:{name}", ok=False, detail=f"{url} unreachable ({exc})", remedy=remedy, optional=optional)


def _probe_workiq_live_auth(url: str, auth_file: Path, timeout_s: float) -> CheckResult:
    """Explicit opt-in read-only `/me` probe to verify live WorkIQ M365 authentication."""
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
    }
    if auth_file.is_file():
        headers["Authorization"] = auth_file.read_text(encoding="utf-8").strip()
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "fetch",
            "arguments": {"entityUrls": ["/me?$select=displayName,mail,userPrincipalName"]},
        },
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    remedy = (
        "Run `workiq auth logout` then foreground interactive `workiq auth login --account <email>` "
        "in Terminal (click Always Allow on macOS Keychain; use Edge/Safari with Platform SSO if Token Protection 530084 appears), "
        "then restart `workiq-mcp-bridge`."
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            body = raw
            for line in raw.splitlines():
                if line.startswith("data:"):
                    body = line[5:].strip()
                    break
            doc = json.loads(body)
            if isinstance(doc.get("error"), dict):
                err = doc["error"]
                err_data = err.get("data") if isinstance(err.get("data"), dict) else {}
                err_msg = str(err.get("message") or err)[:220]
                err_remedy = str(err_data.get("remedy") or "") or remedy
                return CheckResult(name="workiq_live_auth", ok=False, detail=f"WorkIQ MCP error: {err_msg}", remedy=err_remedy)
            res = doc.get("result") or {}
            if res.get("isError"):
                return CheckResult(name="workiq_live_auth", ok=False, detail=f"WorkIQ tool error: {str(res.get('content'))[:180]}", remedy=remedy)
            results = (res.get("structuredContent") or {}).get("results") or []
            first = results[0] if results else {}
            status = first.get("statusCode")
            user = first.get("data") if isinstance(first.get("data"), dict) else {}
            if status == 200 and (user.get("displayName") or user.get("mail") or user.get("userPrincipalName")):
                who = user.get("mail") or user.get("userPrincipalName") or user.get("displayName")
                return CheckResult(name="workiq_live_auth", ok=True, detail=f"M365 auth verified ({who})")
            return CheckResult(name="workiq_live_auth", ok=False, detail=f"Unexpected /me response (status={status})", remedy=remedy)
    except TimeoutError:
        return CheckResult(
            name="workiq_live_auth",
            ok=False,
            detail=f"WorkIQ /me timed out after {timeout_s:.0f}s (likely waiting on interactive Entra sign-in or blocked by Token Protection 530084)",
            remedy=remedy,
        )
    except Exception as exc:
        msg = str(exc)
        if "timed out" in msg.lower():
            return CheckResult(
                name="workiq_live_auth",
                ok=False,
                detail=f"WorkIQ /me timed out after {timeout_s:.0f}s (likely waiting on interactive Entra sign-in or blocked by Token Protection 530084)",
                remedy=remedy,
            )
        return CheckResult(name="workiq_live_auth", ok=False, detail=f"WorkIQ live auth probe failed: {msg[:180]}", remedy=remedy)


def _check_slack_connector(local: LocalConfig, timeout_s: float) -> CheckResult | None:
    if not local.slack_home or not local.slack_home.is_dir():
        return None
    exe = local.slack_home / "bin" / ("acp-slack-adapter.exe" if sys.platform == "win32" else "acp-slack-adapter")
    if not exe.is_file():
        return CheckResult(
            name="slack_connector",
            ok=False,
            optional=True,
            detail=f"Slack Connector binary not found in {local.slack_home}",
            remedy="Optional: install Slack Connector from https://github.com/microsoft/amplifier-acp-slack/releases.",
        )
    try:
        proc = subprocess.run(
            [str(exe), "--home", str(local.slack_home), "api", "GET", "status"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if proc.returncode != 0:
            return CheckResult(
                name="slack_connector",
                ok=False,
                optional=True,
                detail=(proc.stderr or proc.stdout).strip()[:200] or "status command failed",
                remedy="Start Slack Connector and open its authenticated one-time setup link.",
            )
        doc: dict[str, Any] = json.loads(proc.stdout)
        conn_state = ((doc.get("state") or {}).get("slack_connection") or {}).get("state") or "unknown"
        rt_state = (doc.get("runtime") or {}).get("state") or "unknown"
        healthy = rt_state == "running" and conn_state == "connected"
        return CheckResult(
            name="slack_connector",
            ok=healthy,
            optional=True,
            detail=f"runtime={rt_state}, slack={conn_state}",
            remedy="" if healthy else (
                f'Run `"{exe}" --home "{local.slack_home}" api POST setup/slack --body-file <authorize.json>` '
                '(with `{"action":"authorize"}`; works locally or remotely) or open the connector\'s authenticated setup URL.'
            ),
        )
    except Exception as exc:
        return CheckResult(name="slack_connector", ok=False, optional=True, detail=f"Slack status check failed: {exc}")


def _check_slack_native_binding(local: LocalConfig) -> CheckResult | None:
    """Verify `<slack_home>/bin/acp-slack-adapter` matches `native-manager`'s active `binary_sha256`.

    When an installation uses `native-manager`, replacing the binary in place without
    running `native-stop` -> replace -> `native-start` leaves `native-manager/requests/<id>.json`
    pinned to the old binary hash, causing `Native launch installation changed` crash loops
    on the next service restart.
    """
    if not local.slack_home or not local.slack_home.is_dir():
        return None
    enrollment_path = local.slack_home / "native-manager" / "enrollment.json"
    try:
        enrollment_path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return CheckResult(
            name="slack_native_binding",
            ok=False,
            optional=True,
            detail=f"Could not access native-manager/enrollment.json: {exc}",
            remedy=f"Check permissions on {enrollment_path} and re-verify.",
        )
    exe = local.slack_home / "bin" / ("acp-slack-adapter.exe" if sys.platform == "win32" else "acp-slack-adapter")
    if not exe.is_file():
        return None

    remedy = (
        f"Run `agent-pack upgrade --instance {local.slug} --only slack-connector --force` "
        f"(or stop the enrolled service offline and run `\"{exe}\" --home \"{local.slack_home}\" native-start --request-id <uuid>`)."
    )
    req_id, pinned_sha, err = read_slack_native_pinned_sha(local.slack_home)
    if err or not req_id or not pinned_sha:
        return CheckResult(
            name="slack_native_binding",
            ok=False,
            optional=True,
            detail=err or "invalid native-manager state",
            remedy=remedy,
        )

    try:
        actual_sha = hashlib.sha256(exe.read_bytes()).hexdigest().lower()
    except OSError as exc:
        return CheckResult(
            name="slack_native_binding",
            ok=False,
            optional=True,
            detail=f"Could not read Slack Connector binary for hash check: {exc}",
            remedy=remedy,
        )
    if actual_sha != pinned_sha:
        return CheckResult(
            name="slack_native_binding",
            ok=False,
            optional=True,
            detail=(
                f"binary SHA-256 ({actual_sha[:12]}) != native-manager pinned hash ({pinned_sha[:12]}) "
                f"in request {req_id[:8]}; next restart will fail with 'Native launch installation changed'"
            ),
            remedy=remedy,
        )
    return CheckResult(
        name="slack_native_binding",
        ok=True,
        optional=True,
        detail=f"binary SHA-256 matches native-manager request {req_id[:8]} ({actual_sha[:12]})",
    )


def _extract_home_arg(args: list[Any]) -> str | None:
    for i, arg in enumerate(args):
        s = str(arg)
        if s == "--home" and i + 1 < len(args):
            return str(args[i + 1])
        if s.startswith("--home="):
            return s.split("=", 1)[1]
    return None


def _check_slack_acp_target(local: LocalConfig) -> CheckResult | None:
    if not local.slack_home or not local.slack_home.is_dir():
        return None
    adapter_path = local.slack_home / "adapter.json"
    if not adapter_path.is_file():
        return None
    try:
        adapter = json.loads(adapter_path.read_text(encoding="utf-8"))
        acp = adapter.get("acp") or {}
        cmd = str(acp.get("command") or "").strip()
        args = list(acp.get("args") or [])
    except Exception as exc:
        return CheckResult(
            name="slack_acp_target",
            ok=False,
            optional=True,
            detail=f"Invalid adapter.json: {exc}",
            remedy=f"Repair or regenerate {adapter_path}.",
        )
    if not cmd:
        return CheckResult(
            name="slack_acp_target",
            ok=False,
            optional=True,
            detail="Slack Connector acp.command is empty",
            remedy=f"Configure acp.command in {adapter_path} before completing Slack setup.",
        )
    cmd_path = Path(cmd).expanduser()
    cmd_name = cmd_path.name.lower()
    ai_bin = local.agent_instance_home / "bin" / ("agent-instance.exe" if sys.platform == "win32" else "agent-instance")
    if ai_bin.is_file() and "vigil" in cmd_name and "agent-instance" not in cmd_name:
        return CheckResult(
            name="slack_acp_target",
            ok=False,
            optional=True,
            detail=f"Slack points directly to {cmd_name} (bypasses AgentInstance config.json pack instructions)",
            remedy=f'Point Slack Connector acp.command to "{ai_bin}" with args ["acp", "--home", "{local.agent_instance_home}"], and point AgentInstance backend at Vigil.',
        )
    if not cmd_path.is_file():
        return CheckResult(
            name="slack_acp_target",
            ok=False,
            optional=True,
            detail=f"Slack Connector acp.command does not exist: {cmd}",
            remedy=f"Update acp.command in {adapter_path} to a valid executable.",
        )
    if "agent-instance" in cmd_name:
        home_arg = _extract_home_arg(args)
        if not home_arg or Path(home_arg).expanduser().resolve() != local.agent_instance_home.resolve():
            return CheckResult(
                name="slack_acp_target",
                ok=False,
                optional=True,
                detail=f"Slack Connector agent-instance --home ({home_arg or 'missing'}) does not match {local.agent_instance_home}",
                remedy=f'Set acp.args to ["acp", "--home", "{local.agent_instance_home}"] in {adapter_path}.',
            )
    return CheckResult(name="slack_acp_target", ok=True, optional=True, detail=f"ACP target: {cmd_name}")


def _check_acp_token_scopes(
    local: LocalConfig,
    needs_acp_token: bool,
    timeout_s: float,
) -> CheckResult | None:
    """Verify AgentInstance has a scoped `secrets/acp-token` (`acp`, `tools:use`, `context:owner`)."""
    inst_bin = local.agent_instance_home / "bin" / ("agent-instance.exe" if sys.platform == "win32" else "agent-instance")
    if not needs_acp_token or not inst_bin.is_file():
        return None
    token_path = local.agent_instance_home / "secrets" / "acp-token"
    if not token_path.is_file() or not token_path.read_text(encoding="utf-8").strip():
        return CheckResult(
            name="acp_token_scopes",
            ok=False,
            detail=f"Missing {token_path} — AgentInstance falls back to control-token (admin only) and strips all MCP tool_connections!",
            remedy=f"Run `agent-pack apply --instance {local.slug}` to mint a scoped `acp` + `tools:use` + `context:owner` token.",
        )
    try:
        proc = subprocess.run(
            [str(inst_bin), "--home", str(local.agent_instance_home), "api", "GET", "/api/v1/tokens"],
            capture_output=True, text=True, timeout=min(timeout_s, 8.0),
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            err = (proc.stderr or proc.stdout).strip()[:160] or f"exit {proc.returncode}"
            return CheckResult(
                name="acp_token_scopes",
                ok=False,
                detail=f"secrets/acp-token present, but live token verification failed ({err})",
                remedy="Ensure AgentInstance is running and inspect `agent-instance api GET /api/v1/tokens`.",
            )
        parsed = json.loads(proc.stdout)
        tokens = parsed if isinstance(parsed, list) else (parsed.get("tokens") if isinstance(parsed, dict) else [])
        required = {"acp", "tools:use", "context:owner"}
        import time
        now_ms = int(time.time() * 1000)

        def _not_expired(entry: dict[str, Any]) -> bool:
            exp = entry.get("expires_at")
            if exp is None:
                return True
            try:
                return int(exp) > now_ms
            except (TypeError, ValueError):
                return False

        matching = [
            t for t in (tokens or [])
            if isinstance(t, dict)
            and required.issubset(set(t.get("scopes") or []))
            and not t.get("revoked")
            and _not_expired(t)
        ]
        if matching:
            return CheckResult(
                name="acp_token_scopes",
                ok=True,
                detail="secrets/acp-token present; active unexpired token grants acp + tools:use + context:owner",
            )
        return CheckResult(
            name="acp_token_scopes",
            ok=False,
            detail="secrets/acp-token exists but no active unexpired AgentInstance token grants acp + tools:use + context:owner",
            remedy=f"Remove stale {token_path} and re-run `agent-pack apply --instance {local.slug}` to mint a fresh scoped ACP token.",
        )
    except Exception as exc:
        return CheckResult(
            name="acp_token_scopes",
            ok=False,
            detail=f"secrets/acp-token present, but live token verification errored ({exc})",
            remedy="Ensure AgentInstance is running and inspect `agent-instance api GET /api/v1/tokens`.",
        )


def _check_slack_context(local: LocalConfig, timeout_s: float = 8.0) -> CheckResult | None:
    """Report Slack Connector participation mode, owner link, and AgentInstance context provider."""
    if not local.slack_home or not local.slack_home.is_dir():
        return None
    adapter_path = local.slack_home / "adapter.json"
    if not adapter_path.is_file():
        return None
    try:
        adapter = json.loads(adapter_path.read_text(encoding="utf-8"))
        participation = str(adapter.get("participation") or "mentions")
        ctx = adapter.get("context") or {}
        ctx_on = bool(ctx.get("enabled"))
        owner_id = str(ctx.get("owner_slack_user_id") or "").strip()
    except Exception:
        return None
    provider_registered: bool | None = None
    inst_bin = local.agent_instance_home / "bin" / ("agent-instance.exe" if sys.platform == "win32" else "agent-instance")
    if ctx_on and inst_bin.is_file():
        try:
            proc = subprocess.run(
                [str(inst_bin), "--home", str(local.agent_instance_home), "api", "GET", "/api/v1/context/providers"],
                capture_output=True, text=True, timeout=min(timeout_s, 5.0),
            )
            if proc.returncode == 0 and proc.stdout.strip():
                provs = (json.loads(proc.stdout) or {}).get("providers") or []
                provider_registered = any(
                    isinstance(p, dict) and str(p.get("id") or "").startswith("slack:") and p.get("enabled")
                    for p in provs
                )
        except Exception:
            provider_registered = None

    ok = ctx_on and bool(owner_id) and (provider_registered is True if inst_bin.is_file() else True)
    parts = [f"participation={participation}", f"context={'enabled' if ctx_on else 'disabled'}"]
    if owner_id:
        parts.append(f"owner={owner_id}")
    elif ctx_on:
        parts.append("owner=missing")
    if provider_registered is True:
        parts.append("provider=registered")
    elif provider_registered is False:
        parts.append("provider=not_registered")
    elif ctx_on and inst_bin.is_file():
        parts.append("provider=unverified")
    remedy = "" if ok else (
        f"Enable conversation context with owner_slack_user_id (and optionally participation='ambient') in {adapter_path} and register the Slack context provider in AgentInstance."
    )
    return CheckResult(name="slack_context", ok=ok, optional=True, detail=", ".join(parts), remedy=remedy)




def _check_instance_attention(local: LocalConfig) -> CheckResult | None:
    """Report AgentInstance host-owned System-1 attention status and secret presence."""
    cfg_path = local.agent_instance_home / "config.json"
    if not cfg_path.is_file():
        return None
    try:
        doc = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg = doc.get("config") if isinstance(doc, dict) else None
        att = cfg.get("attention") if isinstance(cfg, dict) else None
    except Exception as exc:
        return CheckResult(
            name="instance_attention",
            ok=False,
            optional=True,
            detail=f"Invalid AgentInstance config.json: {exc}",
        )
    if not isinstance(att, dict) or not att:
        if local.attention:
            cred_name = str(local.attention.get("credential_secret") or "attention-key")
            return CheckResult(
                name="instance_attention",
                ok=False,
                optional=True,
                detail=f"[instance.attention] configured in local.toml but not applied in {cfg_path.name}",
                remedy=(
                    f"Ensure {local.agent_instance_home / 'secrets' / cred_name} exists (mode 0600) "
                    f"and run `agent-pack apply --instance {local.slug}`."
                ),
            )
        return CheckResult(
            name="instance_attention",
            ok=True,
            optional=True,
            detail="not configured (ambient Slack uses 2-turn main-model fallback; configure [instance.attention] in local.toml for fast System-1 gating)",
        )
    proto = str(att.get("protocol") or "unknown")
    model = str(att.get("model") or "unknown")
    cred_name = str(att.get("credential_secret") or "").strip()
    cred_path = local.agent_instance_home / "secrets" / cred_name if cred_name else None
    if not cred_path or not cred_path.is_file() or not cred_path.read_bytes().strip():
        return CheckResult(
            name="instance_attention",
            ok=False,
            optional=True,
            detail=f"{proto} ({model}) configured, but credential secret {cred_name!r} is missing or empty",
            remedy=f"Write the attention API key to {local.agent_instance_home / 'secrets' / (cred_name or 'attention-key')} (mode 0600).",
        )
    if local.attention:
        mismatches = [
            k for k, v in local.attention.items()
            if att.get(k) != v
        ]
        if "uncertain_turns_per_hour" not in local.attention and att.get("uncertain_turns_per_hour") is not None:
            mismatches.append("uncertain_turns_per_hour")
        if mismatches:
            return CheckResult(
                name="instance_attention",
                ok=False,
                optional=True,
                detail=(
                    f"enabled ({proto}, model={model}, secret={cred_name}) "
                    f"but differs from [instance.attention] in local.toml ({', '.join(mismatches)})"
                ),
                remedy=f"Run `agent-pack apply --instance {local.slug}` to reconcile AgentInstance attention.",
            )
    return CheckResult(
        name="instance_attention",
        ok=True,
        optional=True,
        detail=f"enabled ({proto}, model={model}, secret={cred_name})",
    )


def _check_slack_participation(
    local: LocalConfig,
    rendered: RenderedPack | None = None,
) -> CheckResult | None:
    """Report Slack Connector participation mode (ambient vs mentions) and drift from effective config."""
    if not local.slack_home or not local.slack_home.is_dir():
        return None
    adapter_path = local.slack_home / "adapter.json"
    if not adapter_path.is_file():
        return None
    try:
        adapter = json.loads(adapter_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(adapter, dict):
        return None
    part = str(adapter.get("participation") or "mentions")
    slack_sec = adapter.get("slack") if isinstance(adapter.get("slack"), dict) else {}
    mcr = slack_sec.get("main_channel_replies") or []
    mcr_note = f", main_channel_replies={len(mcr)}" if isinstance(mcr, list) and mcr else ""
    pack_slack = dict(rendered.pack.slack_defaults) if rendered is not None else {}
    desired = effective_slack_participation(local, pack_slack)
    if desired and part != desired:
        return CheckResult(
            name="slack_participation",
            ok=False,
            optional=True,
            detail=f"participation={part}{mcr_note} (effective config expects {desired!r})",
            remedy=f"Run `agent-pack apply --instance {local.slug}` to reconcile Slack participation.",
        )
    return CheckResult(
        name="slack_participation",
        ok=True,
        optional=True,
        detail=f"participation={part}{mcr_note}",
    )


def verify_instance(
    slug: str,
    *,
    config_root: Path | None = None,
    timeout_s: float = 10.0,
    check_acp: bool = True,
    check_mcp: bool = True,
    check_versions: bool = True,
    live_auth: bool = False,
) -> VerifyReport:
    cfg_dir = config_dir_for(slug, config_root)
    local = load_local_config(cfg_dir / "local.toml")
    pack = load_pack(local.repo_path / local.pack)
    rendered = render_pack(pack, local)
    report = VerifyReport(slug=local.slug)

    report.checks.append(_check_config_files(local))
    node_bin_res = _check_node_bin(local, rendered)
    if node_bin_res is not None:
        report.checks.append(node_bin_res)
    needs_acp = bool(rendered.sidecars) or bool(local.slack_home and local.slack_home.is_dir())
    acp_tok_res = _check_acp_token_scopes(local, needs_acp, timeout_s)
    if acp_tok_res is not None:
        report.checks.append(acp_tok_res)
    vigil_bin = _vigil_executable(local.vigil_home)
    report.checks.append(_check_vigil_status(local, vigil_bin, timeout_s))
    if check_acp:
        report.checks.append(_check_vigil_acp(local, vigil_bin, timeout_s))

    if check_mcp:
        secrets_dir = local.agent_instance_home / "secrets"
        secret_map = {
            "workiq": "workiq-bridge-auth",
            "google_workspace": "google-workspace-auth",
            "microsoft_personal": "microsoft-personal-auth",
            "dev_relay": "dev-relay-auth",
            "reach_browser": "reach-browser-auth",
            "ado": "ado-mcp-auth",
            "azure_readonly": "azure-mcp-auth",
        }
        for sid, spec in rendered.sidecars.items():
            auth_name = secret_map.get(sid, f"{sid}-auth")
            report.checks.append(
                _probe_mcp_endpoint(
                    str(spec["connection_name"]),
                    str(spec["url"]),
                    secrets_dir / auth_name,
                    optional=bool(spec.get("optional", True)),
                    timeout_s=timeout_s,
                    slug=local.slug,
                )
            )
            if sid == "workiq" and live_auth:
                report.checks.append(
                    _probe_workiq_live_auth(
                        str(spec["url"]),
                        secrets_dir / auth_name,
                        timeout_s=max(timeout_s, 15.0),
                    )
                )

    slack_res = _check_slack_connector(local, timeout_s)
    if slack_res is not None:
        report.checks.append(slack_res)
    slack_binding = _check_slack_native_binding(local)
    if slack_binding is not None:
        report.checks.append(slack_binding)
    slack_target = _check_slack_acp_target(local)
    if slack_target is not None:
        report.checks.append(slack_target)
    slack_ctx = _check_slack_context(local)
    if slack_ctx is not None:
        report.checks.append(slack_ctx)
    slack_part = _check_slack_participation(local, rendered=rendered)
    if slack_part is not None:
        report.checks.append(slack_part)
    inst_att = _check_instance_attention(local)
    if inst_att is not None:
        report.checks.append(inst_att)

    for raw_check in (
        check_workiq_service(local),
        check_node_runtime(local, rendered, timeout_s=min(timeout_s, 5.0)),
    ):
        if raw_check is not None:
            report.checks.append(CheckResult(**raw_check))

    if check_versions:
        for cv in check_component_versions(local, check_remote=True, timeout_s=min(timeout_s, 8.0)):
            remedy = (
                f"Run `agent-pack upgrade --instance {local.slug} --only {cv.name}` (preserves all personalization)."
                if cv.status == "outdated"
                else ""
            )
            report.checks.append(
                CheckResult(
                    name=f"version:{cv.name}",
                    ok=(cv.status != "outdated"),
                    optional=True,
                    detail=cv.detail,
                    remedy=remedy,
                )
            )
        report.checks.append(CheckResult(**check_agent_pack_install(local, timeout_s=min(timeout_s, 8.0))))
        teams_wiq = check_teams_workiq_adapter(local, timeout_s=min(timeout_s, 8.0))
        if teams_wiq is not None:
            report.checks.append(CheckResult(**teams_wiq))

    return report

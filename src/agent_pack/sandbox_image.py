"""Generic rootless-Docker worker sandbox image builder and version checker.

Packages a self-contained Amplifier Linux runtime inside an ephemeral container
image used by ``agent-pack worker`` when ``sandbox = "docker"`` is enabled.
"""
from __future__ import annotations

from collections.abc import Callable
from importlib import resources
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any
import urllib.error
import urllib.request

from .worker import _docker_host_env, redact

DEFAULT_SANDBOX_TAG = "amplifier-worker-sandbox:latest"
DEFAULT_SANDBOX_ARCH = "x86_64"
AMPLIFIER_VERSION_LABEL = "org.amplifier.version"
AMPLIFIER_RELEASES_API = "https://api.github.com/repos/microsoft/amplifier-unified/releases?per_page=10"
SANDBOX_ASSET_NAMES = ("Dockerfile", "entrypoint.sh")

_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z._-]+)?$")
_SEMVER_SEARCH_RE = re.compile(r"\b([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)\b")
_ARCH_RE = re.compile(r"^[a-z0-9_]+$")
_NO_SUCH_IMAGE_MARKERS = ("no such image", "no such object", "not found")


class SandboxImageError(RuntimeError):
    """Raised when sandbox image validation, version lookup, or Docker build fails."""


def list_sandbox_assets() -> tuple[str, ...]:
    """Return the packaged sandbox build asset filenames."""
    return SANDBOX_ASSET_NAMES


def load_sandbox_asset(name: str) -> str:
    """Read a packaged sandbox build asset (``Dockerfile`` or ``entrypoint.sh``)."""
    if name not in SANDBOX_ASSET_NAMES:
        raise SandboxImageError(f"unknown sandbox asset {name!r} (expected one of {SANDBOX_ASSET_NAMES})")
    asset = resources.files("agent_pack").joinpath("sandbox_assets", name)
    try:
        return asset.read_text(encoding="utf-8")
    except (FileNotFoundError, OSError) as exc:
        raise SandboxImageError(f"packaged sandbox asset {name!r} is missing: {exc}") from exc


def validate_image_tag(tag: str) -> str:
    """Validate a Docker image tag reference."""
    cleaned = tag.strip() if isinstance(tag, str) else ""
    if (
        not cleaned
        or cleaned.startswith("-")
        or "@" in cleaned
        or any(ch.isspace() or ord(ch) < 32 for ch in cleaned)
    ):
        raise SandboxImageError(f"invalid Docker image tag {tag!r}")
    return cleaned


def validate_amplifier_version(version: str) -> str:
    """Normalize (strip optional leading ``v``) and validate an Amplifier release version."""
    cleaned = version.strip() if isinstance(version, str) else ""
    if cleaned.startswith(("v", "V")):
        cleaned = cleaned[1:]
    if not cleaned or not _SEMVER_RE.fullmatch(cleaned):
        raise SandboxImageError(
            f"invalid Amplifier version {version!r} (expected semver such as '0.145.47')"
        )
    return cleaned


def validate_arch(arch: str) -> str:
    """Validate the target Linux CPU architecture for the Amplifier archive."""
    cleaned = arch.strip() if isinstance(arch, str) else ""
    if not cleaned or not _ARCH_RE.fullmatch(cleaned):
        raise SandboxImageError(f"invalid architecture {arch!r} (expected e.g. 'x86_64')")
    return cleaned


def detect_host_amplifier_version(amplifier_bin: str | None = None) -> str | None:
    """Return the locally installed Amplifier CLI semver string, or ``None`` if unavailable."""
    candidates: list[str] = []
    if amplifier_bin:
        candidates.append(amplifier_bin)
    else:
        for name in ("amplifier-unified", "amplifier"):
            found = shutil.which(name)
            if found:
                candidates.append(found)
    for binary in candidates:
        try:
            proc = subprocess.run(
                [binary, "--version"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode != 0:
            continue
        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        match = _SEMVER_SEARCH_RE.search(combined)
        if match:
            return match.group(1)
    return None


def fetch_latest_amplifier_version(
    *,
    channel: str = "experimental",
    arch: str = DEFAULT_SANDBOX_ARCH,
    timeout_s: float = 10.0,
) -> str | None:
    """Query GitHub releases for the latest Amplifier Linux archive version."""
    arch = validate_arch(arch)
    req = urllib.request.Request(
        AMPLIFIER_RELEASES_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "constellation-agent-pack",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            releases = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return None
    if not isinstance(releases, list):
        return None
    expected_suffix = f"-linux-{arch}.zip"
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        if channel == "stable" and rel.get("prerelease"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        try:
            ver = validate_amplifier_version(tag)
        except SandboxImageError:
            continue
        assets = rel.get("assets")
        if isinstance(assets, list):
            expected_name = f"amplifier-unified-{ver}{expected_suffix}"
            if any(isinstance(a, dict) and a.get("name") == expected_name for a in assets):
                return ver
    return None


def resolve_target_amplifier_version(
    amplifier_version: str | None = None,
    *,
    amplifier_bin: str | None = None,
    arch: str = DEFAULT_SANDBOX_ARCH,
    timeout_s: float = 10.0,
) -> tuple[str, str]:
    """Resolve ``(version, source)`` from explicit input, host CLI, or GitHub releases."""
    arch = validate_arch(arch)
    if amplifier_version is not None:
        raw = amplifier_version.strip()
        lower = raw.lower()
        if lower in ("experimental", "latest", "stable"):
            channel = "stable" if lower == "stable" else "experimental"
            fetched = fetch_latest_amplifier_version(channel=channel, arch=arch, timeout_s=timeout_s)
            if not fetched:
                raise SandboxImageError(
                    f"could not determine latest {channel} Amplifier release from GitHub; "
                    "pass an explicit --amplifier-version (e.g. 0.145.47)"
                )
            return fetched, f"github:{channel}"
        return validate_amplifier_version(raw), "explicit"

    host_ver = detect_host_amplifier_version(amplifier_bin)
    if host_ver:
        return host_ver, "host"

    fetched = fetch_latest_amplifier_version(channel="experimental", arch=arch, timeout_s=timeout_s)
    if fetched:
        return fetched, "github:experimental"

    raise SandboxImageError(
        "could not detect a local Amplifier version or reach GitHub releases; "
        "pass --amplifier-version <X.Y.Z>"
    )


def inspect_sandbox_image(
    tag: str = DEFAULT_SANDBOX_TAG,
    *,
    docker_bin: str = "docker",
) -> tuple[bool, str | None]:
    """Inspect a local Docker image and return ``(image_exists, org_amplifier_version)``."""
    tag = validate_image_tag(tag)
    cmd = [
        docker_bin,
        "image",
        "inspect",
        "--format",
        f'{{{{index .Config.Labels "{AMPLIFIER_VERSION_LABEL}"}}}}',
        tag,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15,
            env=_docker_host_env(),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SandboxImageError(f"docker image inspect failed: {exc}") from exc

    if proc.returncode != 0:
        err_low = (proc.stderr or proc.stdout or "").lower()
        if any(marker in err_low for marker in _NO_SUCH_IMAGE_MARKERS):
            return False, None
        detail = redact((proc.stderr or proc.stdout or "").strip())[:300]
        raise SandboxImageError(f"docker image inspect exited {proc.returncode}: {detail}")

    label_val = (proc.stdout or "").strip()
    if not label_val or label_val == "<no value>":
        return True, None
    return True, label_val


def check_sandbox_image_update(
    tag: str = DEFAULT_SANDBOX_TAG,
    *,
    amplifier_version: str | None = None,
    docker_bin: str = "docker",
    amplifier_bin: str | None = None,
    arch: str = DEFAULT_SANDBOX_ARCH,
) -> dict[str, Any]:
    """Compare the local sandbox image's ``org.amplifier.version`` label to the target version."""
    tag = validate_image_tag(tag)
    arch = validate_arch(arch)
    target_version, version_source = resolve_target_amplifier_version(
        amplifier_version,
        amplifier_bin=amplifier_bin,
        arch=arch,
    )
    exists, image_version = inspect_sandbox_image(tag, docker_bin=docker_bin)
    if not exists:
        reason = "image_missing"
        needs_rebuild = True
    elif not image_version:
        reason = "label_missing"
        needs_rebuild = True
    elif image_version != target_version:
        reason = "version_mismatch"
        needs_rebuild = True
    else:
        reason = "up_to_date"
        needs_rebuild = False

    return {
        "tag": tag,
        "arch": arch,
        "label": AMPLIFIER_VERSION_LABEL,
        "image_exists": exists,
        "image_version": image_version,
        "target_version": target_version,
        "version_source": version_source,
        "needs_rebuild": needs_rebuild,
        "reason": reason,
    }


def build_sandbox_command(
    *,
    tag: str,
    amplifier_version: str,
    context_dir: Path | str,
    docker_bin: str = "docker",
    arch: str = DEFAULT_SANDBOX_ARCH,
    no_cache: bool = False,
) -> list[str]:
    """Construct the exact ``docker build`` argv for the worker sandbox image."""
    tag = validate_image_tag(tag)
    ver = validate_amplifier_version(amplifier_version)
    arch = validate_arch(arch)
    cmd = [
        docker_bin,
        "build",
        "--build-arg",
        f"AMPLIFIER_VERSION={ver}",
        "--build-arg",
        f"AMPLIFIER_ARCH={arch}",
        "-t",
        tag,
    ]
    if no_cache:
        cmd.append("--no-cache")
    cmd.append(str(context_dir))
    return cmd


def stage_sandbox_context(dest_dir: Path) -> Path:
    """Write packaged ``Dockerfile`` and ``entrypoint.sh`` into ``dest_dir``."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    for name in SANDBOX_ASSET_NAMES:
        target = dest_dir / name
        target.write_text(load_sandbox_asset(name), encoding="utf-8")
        if name.endswith(".sh") and os.name == "posix":
            os.chmod(target, 0o755)
    return dest_dir


def _run_docker_build(
    cmd: list[str],
    *,
    docker_bin: str,
    on_output: Callable[[str], None] | None = None,
) -> None:
    tail_lines: list[str] = []
    try:
        with subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            env=_docker_host_env(),
        ) as proc:
            assert proc.stdout is not None
            for line in proc.stdout:
                if on_output is not None:
                    on_output(line)
                tail_lines.append(line.rstrip("\n"))
                if len(tail_lines) > 40:
                    del tail_lines[0]
            returncode = proc.wait()
    except OSError as exc:
        raise SandboxImageError(f"failed to launch {docker_bin!r}: {exc}") from exc

    if returncode != 0:
        detail = redact("\n".join(tail_lines[-20:])).strip()
        raise SandboxImageError(
            f"docker build exited {returncode}" + (f":\n{detail}" if detail else "")
        )


def build_sandbox_image(
    *,
    tag: str = DEFAULT_SANDBOX_TAG,
    amplifier_version: str | None = None,
    docker_bin: str = "docker",
    amplifier_bin: str | None = None,
    arch: str = DEFAULT_SANDBOX_ARCH,
    no_cache: bool = False,
    dry_run: bool = False,
    on_output: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Build the generic worker sandbox Docker image from packaged templates."""
    tag = validate_image_tag(tag)
    arch = validate_arch(arch)
    target_version, version_source = resolve_target_amplifier_version(
        amplifier_version,
        amplifier_bin=amplifier_bin,
        arch=arch,
    )

    if dry_run:
        cmd = build_sandbox_command(
            tag=tag,
            amplifier_version=target_version,
            context_dir="<build-context>",
            docker_bin=docker_bin,
            arch=arch,
            no_cache=no_cache,
        )
        return {
            "ok": True,
            "dry_run": True,
            "tag": tag,
            "amplifier_version": target_version,
            "version_source": version_source,
            "arch": arch,
            "label": f"{AMPLIFIER_VERSION_LABEL}={target_version}",
            "assets": list(SANDBOX_ASSET_NAMES),
            "command": cmd,
        }

    with tempfile.TemporaryDirectory(prefix="agent-pack-sandbox-") as td:
        ctx_dir = stage_sandbox_context(Path(td))
        cmd = build_sandbox_command(
            tag=tag,
            amplifier_version=target_version,
            context_dir=ctx_dir,
            docker_bin=docker_bin,
            arch=arch,
            no_cache=no_cache,
        )
        _run_docker_build(cmd, docker_bin=docker_bin, on_output=on_output)

    exists, image_version = inspect_sandbox_image(tag, docker_bin=docker_bin)
    if not exists:
        raise SandboxImageError(
            f"docker build exited 0, but local image {tag!r} was not found afterward "
            "(ensure your Docker builder loads built images locally)"
        )
    if image_version != target_version:
        raise SandboxImageError(
            f"docker build exited 0, but local image {tag!r} has {AMPLIFIER_VERSION_LABEL}="
            f"{image_version!r} instead of expected {target_version!r}"
        )
    return {
        "ok": True,
        "dry_run": False,
        "tag": tag,
        "amplifier_version": target_version,
        "version_source": version_source,
        "arch": arch,
        "label": f"{AMPLIFIER_VERSION_LABEL}={target_version}",
        "image_exists": exists,
        "image_version": image_version,
        "command": cmd,
    }

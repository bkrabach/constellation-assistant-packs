#!/usr/bin/env bash
set -euo pipefail

# Ephemeral container-local directories (live on --tmpfs /home/worker, destroyed on --rm)
export HOME="${HOME:-/home/worker}"
export AMPLIFIER_HOME="${AMPLIFIER_HOME:-$HOME/.amplifier}"
export AMPLIFIER_WEB_HOME="${AMPLIFIER_WEB_HOME:-$HOME/.amplifier-unified}"
export AMPLIFIER_SESSION_STATE_HOME="${AMPLIFIER_SESSION_STATE_HOME:-$HOME/.amplifier-sessions}"
export AMPLIFIER_TERMINAL_HOME="${AMPLIFIER_TERMINAL_HOME:-$HOME/.amplifier-terminal}"
export AMPLIFIER_UNIFIED_IMPORT_HOME="${AMPLIFIER_UNIFIED_IMPORT_HOME:-$HOME/.amplifier-import}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/tmp/xdg-cache}"
export UV_CACHE_DIR="${UV_CACHE_DIR:-/tmp/uv-cache}"

mkdir -p -m 0700 "$AMPLIFIER_HOME" "$AMPLIFIER_WEB_HOME" "$AMPLIFIER_SESSION_STATE_HOME" \
         "$AMPLIFIER_TERMINAL_HOME" "$AMPLIFIER_UNIFIED_IMPORT_HOME" "$XDG_CACHE_HOME" "$UV_CACHE_DIR"
chmod 0700 "$HOME" "$AMPLIFIER_HOME" "$AMPLIFIER_WEB_HOME" "$AMPLIFIER_SESSION_STATE_HOME" \
           "$AMPLIFIER_TERMINAL_HOME" "$AMPLIFIER_UNIFIED_IMPORT_HOME"

# Locate the packaged Python interpreter inside $AMPLIFIER_SANDBOX_ROOT
SANDBOX_ROOT="${AMPLIFIER_SANDBOX_ROOT:-/opt/amplifier-sandbox}"
WORKSPACE_DIR="${AMPLIFIER_SANDBOX_WORKSPACE:-/workspace}"
SERVE_LOG="${AMPLIFIER_SANDBOX_SERVE_LOG:-/tmp/amplifier-sandbox-serve.log}"

AMP_PY=""
for rel in python/bin/python3.13 python/bin/python3 \
           */python/bin/python3.13 */python/bin/python3 \
           updates/applications/*/*/payload/python/bin/python3.13 \
           updates/applications/*/*/payload/python/bin/python3 \
           bootstrap/python/bin/python3.13 bootstrap/python/bin/python3; do
  for cand in "$SANDBOX_ROOT"/$rel; do
    if [ -x "$cand" ] && [ -f "$cand" ]; then
      AMP_PY="$cand"
      break 2
    fi
  done
done
if [ -z "$AMP_PY" ]; then
  echo "worker-sandbox-entrypoint: could not find packaged Amplifier Python under $SANDBOX_ROOT" >&2
  exit 1
fi
export AMP_SANDBOX_PYTHON="$AMP_PY"

# Seed a disposable settings.yaml strictly from scoped LLM API env vars (zero host secrets)
"$AMP_PY" -B -I - <<'PY'
import os, pathlib, yaml

amp_home = pathlib.Path(os.environ["AMPLIFIER_HOME"])
worker_model = (os.environ.get("AMPLIFIER_WORKER_MODEL") or "").strip()

specs = (
    ("gemini", "provider-gemini", "GOOGLE_API_KEY", "AMPLIFIER_GEMINI_MODEL"),
    ("anthropic", "provider-anthropic", "ANTHROPIC_API_KEY", "AMPLIFIER_ANTHROPIC_MODEL"),
    ("openai", "provider-openai", "OPENAI_API_KEY", "AMPLIFIER_OPENAI_MODEL"),
)
providers = []
for provider_id, module, key_env, model_env in specs:
    if not os.environ.get(key_env):
        continue
    cfg_entry = {
        "api_key": f"${{{key_env}}}",
        "priority": len(providers) + 1,
    }
    model = (os.environ.get(model_env) or "").strip()
    if not model and len(providers) == 0 and worker_model:
        model = worker_model
    if model:
        cfg_entry["default_model"] = model
    providers.append({
        "id": provider_id,
        "module": module,
        "config": cfg_entry,
    })

cfg = {
    "config": {
        "providers": providers,
        "tools": [
            {"module": "tool-bash", "config": {"safety_profile": "permissive"}},
        ],
    }
}
settings_path = amp_home / "settings.yaml"
settings_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
os.chmod(settings_path, 0o600)
PY

# Optional escape hatch for non-ACP verification commands (e.g., isolation regression tests)
if [ "${1:-}" = "--exec" ]; then
  shift
  exec "$@"
fi

PORT="${AMPLIFIER_SANDBOX_PORT:-18941}"
case "$PORT" in
  ''|*[!0-9]*)
    echo "worker-sandbox-entrypoint: invalid AMPLIFIER_SANDBOX_PORT '$PORT'" >&2
    exit 1
    ;;
esac
export PORT
"$AMP_PY" -B -I -m amplifier_web \
  --data-dir "$AMPLIFIER_WEB_HOME" \
  --workspace "$WORKSPACE_DIR" \
  --bind 127.0.0.1 \
  --port "$PORT" \
  --no-open \
  serve >"$SERVE_LOG" 2>&1 &
SRV_PID=$!

cleanup() {
  kill "$SRV_PID" 2>/dev/null || true
  wait "$SRV_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Wait for ephemeral container-local server health
READY=0
for _ in $(seq 1 60); do
  if "$AMP_PY" -B -I -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/api/health', timeout=2).read()" >/dev/null 2>&1; then
    READY=1
    break
  fi
  if ! kill -0 "$SRV_PID" 2>/dev/null; then
    break
  fi
  sleep 0.5
done

if [ "$READY" -ne 1 ]; then
  echo "worker-sandbox-entrypoint: container Amplifier server failed to start:" >&2
  tail -n 40 "$SERVE_LOG" >&2 || true
  exit 1
fi

# Bridge container stdio directly to container-local ACP server (inherits --agent-created)
"$AMP_PY" -B -I -m amplifier_web \
  --data-dir "$AMPLIFIER_WEB_HOME" \
  --workspace "$WORKSPACE_DIR" \
  acp --agent-created "$@"

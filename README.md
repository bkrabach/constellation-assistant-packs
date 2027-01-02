# Amplifier Constellation Assistant Packs

> **AI Agent setting this up for a user?**
> Follow the complete cross-platform setup playbook at **https://bkrabach.github.io/constellation-assistant-packs-docs/setup-for-agents.md**.
> Auto-detect the user's OS, timezone, and git name/email so you only ask what they want to name their assistant and which optional integrations they want — handle all installation, 30-minute auto-sync, and turnkey Slack Connector setup on their behalf, pausing only for interactive sign-in clicks.

Declarative agent compositions and automatic 30-minute sync for [Amplifier Constellation](https://github.com/microsoft/amplifier-constellation) assistants on **macOS, Windows, and Linux**.

- **End-user onboarding site:** https://bkrabach.github.io/constellation-assistant-packs-docs/
- **WorkIQ HTTP MCP Bridge (public):** https://github.com/bkrabach/workiq-mcp-bridge (`uv tool install git+https://github.com/bkrabach/workiq-mcp-bridge`)

## Structure

- **`packs/personal-assistant/`** — Supplier-neutral personal executive assistant base pack (role, communication style, commitment/proactive discipline, Vigil & Slack defaults). Kept 100% Microsoft-free.
- **`packs/google-workspace/`** — Personal Google Workspace & Gmail composition extending `personal-assistant`: loopback Streamable HTTP MCP sidecar (21 Gmail, Calendar, Drive, Tasks, and Contacts tools with strict `readOnlyHint` separation), multi-account `account="all"` aggregation with email aliases, built-in `/setup` browser wizard (`agent-pack google-setup`), and proactive 30-minute Gmail inbox & Google Calendar monitors (plus optional `microsoft_personal`, `dev_relay`, and guarded `reach_browser` sidecars).
- **`packs/microsoft-personal/`** — Personal Microsoft account (`consumers` authority) composition extending `personal-assistant`: loopback Streamable HTTP MCP sidecar (20 Microsoft Graph v1.0 tools for Outlook Mail, Calendar, OneDrive, To Do, and Contacts), built-in `/setup` browser wizard (`agent-pack microsoft-setup`), and 30-minute Outlook inbox & calendar monitors.
- **`packs/dev-relay/`** — Optional least-privilege Bot-to-Dev ticket relay sidecar (`dev_relay_policy_get`, `dev_relay_list`, `dev_relay_get`, `dev_relay_submit`, `dev_relay_evaluate_verdicts`) supporting `amplifier-work-tracker` (Beads) as the primary queue-based atomic work-plane backend (with pre-submit atomic JSON fallback when unavailable), `[dispatch.roles]` routing-role resolution and advisory structured peer-review verdict checks, without exposing SSH, Reach, or policy-write privileges.
- **`teams/ecosystem-council/`** — Declarative 7-role Constellation Team Pack (`team.toml`, native `amplifier-converge` Charter under `charter/` including `charter/references/performance-engineering.md`, public adaptive-backoff patrol base config `patrols.base.toml`, cross-environment parity journey spec under `parity/journeys.toml`, and role definitions under `roles/`) for autonomous operation of the Amplifier ecosystem (`field-support`, `platform-parity`, `simplifier-craft`, `release-conductor`, `user-sentinel`, `intent-steward`, `evolution-lab`). The council never modifies `amplifier-core` without explicit human authorization.
- **`packs/microsoft/`** — Microsoft 365 & engineering composition extending `personal-assistant`: WorkIQ monitors (inbox, calendar, Teams), M365 & engineering guidance, guarded Amplifier Reach browser proxy (plus optional integration if your team runs [Amplifier Team Pulse](https://github.com/microsoft/amplifier-bundle-team-pulse)), and pinned Azure DevOps / Azure read-only MCP bridges.
- **`src/agent_pack/`** — Reusable Python library + thin Click CLI (`agent-pack`) that renders layered instructions/configs, validates/inspects/renders multi-agent Team Packs (`agent-pack team`), validates and executes Cross-Environment Parity matrices (`agent-pack parity`), runs adaptive-backoff council patrols and read-only prechecks (`agent-pack patrol` via `patrols.py` and `patrol_prechecks.py`), runs scoped autonomous workers (`agent-pack worker`), and keeps installations automatically synced every 30 minutes without touching local preferences, secrets, or learned memory.

## Quick Start (macOS, Windows, Linux)

1. Authenticate with GitHub, clone this repo, and install `agent-pack` + `workiq-mcp-bridge`:
   ```bash
   gh auth login && gh auth setup-git
   git clone https://github.com/bkrabach/constellation-assistant-packs ~/.local/share/constellation-packs
   uv tool install -e ~/.local/share/constellation-packs
   uv tool install git+https://github.com/bkrabach/workiq-mcp-bridge
   ```
2. Check prerequisites (platform scheduler, `git`, `gh`, `node`, `npm`, `az`):
   ```bash
   agent-pack doctor
   ```
3. Initialize your personal assistant (interactive, or pass `--yes` with flags for agent-driven setup). Installs the 30-minute OS-native auto-sync (`launchd` on macOS, `systemd --user` timer / cron on Linux & WSL2, Task Scheduler on Windows):
   ```bash
   agent-pack init --repo ~/.local/share/constellation-packs
   ```

## Customizing Your Assistant

Your personal configuration lives outside the git checkout at `~/.config/agent-pack/<slug>/`:

- **`local.toml`** (`0600`) — Your assistant's name, owner details, timezone, enabled integrations, ADO org, GitHub repo globs, optional `[integrations.workiq_config].tokens_file` (multi-token/scoped WorkIQ bridge config passed via `--tokens-file`), and sync cadence (`interval_seconds = 1800` by default).
- **`local-instructions.md`** (optional) — Personal preferences appended after the pack's instructions on every sync.

## How Automatic Updates Work

`agent-pack init` installs a lightweight LaunchAgent (`io.constellation.agent-pack-sync.<slug>`) that runs `agent-pack sync --instance <slug>` every **30 minutes**:

1. Runs `git pull --ff-only` in `~/.local/share/constellation-packs` (quietly no-ops if offline or commit SHA unchanged).
2. When a new commit lands:
   - Re-renders `instructions` (`personal-assistant` + `microsoft` + your `local-instructions.md`) into Agent Instance `config.json`.
   - Reconciles pack-managed `[[monitors]]` in `vigil.toml` (leaving your quiet hours, GitHub repos, and learned memory untouched).
   - Updates pinned sidecar code/dependencies and restarts only changed sidecars.
3. **Preserved on every sync:** `local.toml`, `local-instructions.md`, all `secrets/`, SQLite memory/journals/commitments, and your `[policy]` setting (`approval_policy = "auto"` pre-approves enabled WorkIQ/Reach pack tools by default; set `[policy]\napproval_policy = "ask"` in `local.toml` and run `agent-pack apply --instance <slug>` to require per-action prompts).

## CLI Commands

```bash
agent-pack doctor                          # Check local prerequisites
agent-pack bootstrap --name <Name>         # One-command idempotent install & wiring (Instance + Vigil + optional Slack + pack)
agent-pack init --repo <path>              # Interactive onboarding + install 30-min auto-sync
agent-pack apply --instance <slug>     # Re-render and apply immediately
agent-pack sync --instance <slug>      # git pull --ff-only + apply if commit changed
agent-pack status --instance <slug>    # Show synced commit, pack version, and auto-sync state
agent-pack verify --instance <slug>    # Verify Vigil, ACP handshake, MCP bridges, Slack & component versions
agent-pack google-setup --instance <slug>     # Open or print one-time Google Workspace browser setup link
agent-pack microsoft-setup --instance <slug>  # Open or print one-time Microsoft Personal browser setup link
agent-pack upgrade --instance <slug>          # Safely upgrade core binaries without touching personalization
agent-pack team validate <team-dir> [--json]                       # Validate a Team Pack manifest, Charter, roles, and parity spec
agent-pack team show <team-dir> [--json]                           # Display roles, Charter contracts, work-plane config, and sweeps
agent-pack team render <team-dir> --role <slug> [--no-charter]     # Render one role's instructions (with Charter Vision and owned contracts)
agent-pack parity validate <spec.toml>        # Validate a cross-environment parity journey spec
agent-pack parity show <spec.toml>            # Show declared surfaces, tiers, and canonical journeys
agent-pack parity run <spec.toml> [options]   # Run parity probes / --results-file verdicts, optionally write --output-dir artifacts
agent-pack parity check-gate <spec.toml> <report.json> --expected-version <ver>  # Re-verify a saved report against spec, version, and freshness
agent-pack parity produce-j1 <spec.toml> --surface <id> --expected-version <ver>  # Clean-room sandbox receipt (guest cleanup attempted)
agent-pack parity produce-j3 <spec.toml> --surface <id> --expected-version <ver>  # Reality Check receipt (run or convert a finished check)
agent-pack worker validate-config <worker.toml>           # Check a worker config without claiming anything
agent-pack worker run <worker.toml> [--once] [--max-items N]  # Claim and work ready items
agent-pack worker build-sandbox [--tag <tag>] [--amplifier-version <ver>] [--check-update] [--dry-run] [--json]  # Build or version-check the generic Docker sandbox image
agent-pack patrol status <base.toml> [--overlay <overlay.toml>] [--json]  # Show adaptive backoff interval, last run, next due time, and repo change status
agent-pack patrol run <base.toml> [--overlay <overlay.toml>] [--patrol <id>] [--force] [--dry-run] [--json]  # Evaluate due patrols and run them with busy-skip, dedup, and boundary guardrails
agent-pack patrol reset <base.toml> [--overlay <overlay.toml>] [--patrol <id>] [--json]  # Reset patrol backoff interval back to base_interval_hours
agent-pack patrol precheck <base.toml> [--overlay <overlay.toml>] [--patrol <id>] [--kind drift|craft|trace|sentinel]  # Run read-only council patrol precheck(s) and print structured JSON
agent-pack patrol profile-host [--service <unit>] [--seconds 15] [--db <path>]  # Capture a read-only Linux CPU/IO/SQLite-WAL host profile snapshot as JSON
agent-pack patrol vigil-run --vigil-home <dir> [--workdir <dir>] [--vigil-bin <path>] [--fallback-vigil-bin <path>] [--timeout <sec>]  # Run one bounded read-only patrol prompt from stdin against a Vigil mind over ACP stdio
```

> **Receipts:** producers write `0600` JSON (`--output` / `--receipts-dir`) and exit `0` (`PASS`), `1` (`FAIL`/`DRIFT`), or `2` (`UNAVAILABLE`). J1 sets `clean_room_verified` only when `--verify-cmd` exits `0` inside a freshly acquired guest (or an intact `--windows-export`) and prints the expected version; guest cleanup is attempted, and unconfirmed destruction prevents `PASS`. J3 is model-assessed: it passes only on an explicit `PARITY-VERDICT` line (see `produce-j3 --print-request`) with the observed version, an exit `0` live run or a single terminal event, and every cited `evidence/` file present in the check directory (convert that directory's `events.jsonl`, which keeps its original timestamp). `parity run --receipts-dir <dir>` (or `PARITY_RECEIPTS_DIR`) merges fresh receipts for the same spec and version; the newest valid receipt per cell wins, they never override `--results-file` or a mapped live probe, and skipped files are listed under `receipt_warnings`.

> **Parity report artifacts & gate honesty:** `agent-pack parity run --output-dir <dir>` atomically writes `0600` `parity-<tag>.json` and `parity-<tag>.md` artifacts. `agent-pack parity check-gate` binds the report to the canonical `<spec.toml>`, re-evaluates every cell via the spec (catching deleted cells, relabelled tiers/gates, unknown statuses, version mismatches, and stale `generated_at` timestamps beyond `--max-age-hours`, default `24`), and exits `0` (`allow`), `1` (`block`), or `2` (`unverified`). Unsigned local JSON reports cannot prevent deliberate full fabrication without external cryptographic signing or attestation.

## Scoped Autonomous Worker

`agent-pack worker run` claims one ready work-tracker item, runs one ACP turn in a fresh local clone, saves any work to a new branch in the source repository, and settles the item.

| Backend | What runs | Use it for |
| --- | --- | --- |
| `amplifier` | A real Amplifier session on the running Amplifier host (`amplifier acp`), with that host's tools and access mode | Engineering work. Default for `workspace` routes when `amplifier_bin` is set |
| `agent-runtime` | A sandboxed, bounded `agent-runtime` process | Read-only, bounded and lab jobs. Default otherwise |

Set `backend` at the top level or per route. An `amplifier`-only config needs no `runtime_bin`, `runtime_home` or model key.

```toml
project = "my_project"
actor = "autonomous-worker"
runtime_bin = "/path/to/agent-runtime"
runtime_home = "/path/to/worker-runtime"          # holds runtime.json; outside its workspace
worktree_root = "/path/to/worker-workspace/runs"  # inside the runtime.json workspace
activity_feed_path = "activity.jsonl"             # optional, 0600
# api_key_file = "model-key"                      # optional, 0600
default_route = "main"
# amplifier_bin = "/path/to/amplifier"            # enables the amplifier backend
# amplifier_bundle = "work"                       # optional
# gh_bin = "gh"                                   # GitHub CLI used by auto_pr routes
# max_review_retries = 0                          # default review-fix retries on routes with review_cmd (recommended 0..3; max 10)
# turn_timeout_s = 14400                          # default 3600 with amplifier routes, else 900
# sandbox = "docker"                              # none (default) | docker (ephemeral container per turn)
# sandbox_image = "worker-sandbox:latest"         # required when sandbox = "docker"
# sandbox_docker_bin = "docker"                   # optional docker CLI path
# sandbox_memory = "8g"                           # container --memory limit (default 8g)
# sandbox_pids_limit = 256                        # container --pids-limit (16..4096, default 256)
# sandbox_env_file = "llm-keys.env"               # optional 0600 LLM-only --env-file (rejects GitHub/Slack/AWS/SSH keys)
# sandbox_ro_mounts = ["/opt/tools:/opt/tools"]   # optional host:container :ro mounts (rejects sensitive dirs & forbidden repos)
# sandbox_command = []                            # optional command/args passed after sandbox_image

[[routes]]
name = "main"
repo_path = "/path/to/project"                    # outside the runtime workspace
mode = "workspace"                                # workspace (sandbox writes) | read_only
# resolve_on_complete = true                      # needs review_cmd, unless mode is read_only
# backend = "amplifier"                           # amplifier | agent-runtime
# sandbox = "docker"                              # optional per-route override (inherits top-level sandbox_* defaults)
# review_cmd = ["/path/to/review-hook"]           # independent review, bound to the saved commit
# review_families = 2                             # distinct model families that must approve (minimum 2)
# max_review_retries = 2                          # optional per-route override (needs review_cmd)
# auto_pr = true                                  # push reviewed branch to origin and open/reuse a PR (needs review_cmd)
# auto_pr_draft = false                           # open auto-created PRs as drafts (needs auto_pr)
```

| Result of the turn | Item |
| --- | --- |
| Finished (`end_turn`) | blocked as `NEEDS_REVIEW: <branch> — <summary>` (`no changes` if nothing was saved) |
| Finished, on a `resolve_on_complete` route | resolved once `review_cmd` approves the saved commit; a `read_only` route without one resolves only when nothing was saved |
| Reply has a line starting `BLOCKED:` / `NEEDS_HUMAN:`, no matching route, or a forbidden repository | blocked with the reason |
| Crash, timeout or stop | released to ready; blocked after 3 failed turns in one worker process |
| Failure before the prompt is sent (key, runtime start, unreadable item, clone) | released; never counted against the item |
| Custody lost, or the item is held by someone else | left untouched; the turn is stopped |
| Work cannot be saved | blocked as `NEEDS_HUMAN`; the checkout is kept in `worktree_root/recovery/` |
| Review hook does not approve the saved commit | retried up to `max_review_retries` times with structured findings when a reviewer rejects, otherwise blocked as `REVIEW_FAILED` and never resolved |
| Auto-PR push or `gh` failure on an `auto_pr` route | branch kept locally; blocked as `AUTO_PR_FAILED` and never resolved |
| Amplifier turn whose end is not confirmed, or that ends with a tool call still running | blocked as `NEEDS_HUMAN`, never re-run automatically; the checkout is left untouched in `worktree_root` |
| Amplifier session someone stopped | blocked as `NEEDS_HUMAN`, never re-run automatically |

Requeue a blocked item with `amplifier-work-tracker block --clear`. Failures back off exponentially. The activity feed records `outcome`, `settled` (the tracker confirmed it), `item_state`, `elapsed_s`, and per-phase durations (`initial_turn_s`, `review_gate_s`, `retry_turns_s`, `pr_step_s`); `--once` exits nonzero when the item was not settled or the turn failed.

### Independent review

`review_cmd` runs after the work is saved, with `REVIEW_REPO`, `REVIEW_BRANCH`, `REVIEW_BASE_SHA`, `REVIEW_HEAD_SHA` and `REVIEW_ITEM_ID`. It must print only this JSON:

```json
{"reviews": [{"reviewer": "a", "family": "vendor-a", "head_sha": "<REVIEW_HEAD_SHA>", "verdict": "approve"}]}
```

The gate passes only when `review_families` distinct families approve that exact commit, each through a different `reviewer`, and no review of it says anything else. Output over 1 MB fails the gate. Prose and verdicts for other commits never count. The activity feed records `head_sha`, `review`, `review_retries`, and per-round `review_rounds` telemetry (`round`, `head_sha`, `passed`, `verdict`, `approvals`, `rejected`, `elapsed_s`, `diff_chars`, `files_changed`, and `fix_turn_s` on retry rounds), so a later merge can require the same commit (`gh pr merge --match-head-commit`). The hook is trusted operator code: keep it outside the repository and `worktree_root`.

### Boundaries

An unsandboxed `amplifier` session (`sandbox = "none"`) is **not sandboxed**. The clone is its working folder; the session can do whatever the Amplifier host's access mode allows. The worker rejects permission requests, so a host in Ask mode denies those actions. On a timeout or stop the worker cancels the session and waits for the host to confirm. The host can end a turn while delegated or background tools still run, so the worker treats any tool call without a final status as still running, even after a cancel, and keeps the checkout.

Opting in with `sandbox = "docker"` (top-level or per route) runs each ACP turn inside an ephemeral container (`docker run --rm -i --init --user ... --memory ... --pids-limit ...`) with tmpfs `/tmp` and `/home/worker`, isolated `HOME`/`AMPLIFIER_*_HOME` variables, only the single checkout mounted at `/workspace:rw`, and zero host `$HOME`, `~/.amplifier`, `~/.ssh`, GitHub, or Slack credentials. Build the generic sandbox image from packaged templates with `agent-pack worker build-sandbox` (pass `--amplifier-version <ver>` or omit it to match the host Amplifier version / latest `experimental`, `--dry-run` to preview the exact `docker build` command, or `--check-update` to compare the image's `org.amplifier.version` label against the target version). Before launch the worker queries `docker info` and selects `--user 0:0` on a rootless daemon (where container UID 0 maps to the invoking host user) or `--user <uid>:<gid>` with a matching `/home/worker` tmpfs on a standard rootful daemon so files written in `/workspace` remain host-user-owned and removable. Host-side checkout preparation, `preserve_work`, `review_cmd`, and `auto_pr` remain outside the container. `sandbox_env_file` (must be a non-symlink `0600` regular file) rejects `GITHUB_TOKEN`, `GH_*`, `SLACK_*`, `AWS_SECRET_ACCESS_KEY`, and `SSH_AUTH_SOCK`, and `sandbox_ro_mounts` rejects sensitive host directories (`~/.amplifier`, `~/.ssh`, `~/.config/gh`, `~/.gnupg`, `~/.aws`, `~/.local/share/acp-slack-adapter`, `~/.config/amplifier-collective`), reserved container targets (`/`, `/workspace`, `/home/worker`), and forbidden repositories. On timeout, stop, or forced teardown the worker runs `docker rm -f <name>`; if removal cannot be confirmed while the container may still be running, the checkout is kept untouched and the item is parked as `NEEDS_HUMAN` (`unconfirmed`).

By default the worker does not push or merge; opting in with `auto_pr = true` on a route pushes the exact reviewed commit SHA to `origin` and opens (or reuses) a pull request via `gh` with explicit `[Agent · AI]` attribution, still without merging. Auto-PR routes pin and revalidate canonical repository identity/visibility (`gh repo view`), verify live remote refs and reviewed merge-base via Git, block committed secrets and Git LFS pointers on all repos, block `-personal` references and uninspectable opaque/compressed blobs on public or non-`-personal` repos, verify the created PR via `gh pr view` (automatically closing only a positively attributed newly created PR on a confirmed head/base mismatch), and park any push or `gh` failure as `AUTO_PR_FAILED` with the reviewed local branch intact. With the runtime's default isolated command network the agent cannot push or open pull requests, and its commands see only its workspace and system programs. The key file and activity feed must be outside the runtime workspace and every `repo_path`; `recovery/` is inside the workspace, so move kept checkouts you care about. `amplifier-core` is always forbidden, matched on the item's `repos`, the route and the repository's remotes (not on prose); `forbidden_repos` can only add to that list. A clone is used rather than `git worktree`, because the sandbox cannot read Git data outside its workspace.

## Adaptive-Backoff Council Patrols

`agent-pack patrol` runs the generic adaptive-backoff proactive patrol engine (`src/agent_pack/patrols.py`) and built-in read-only prechecks (`src/agent_pack/patrol_prechecks.py`) using a **Public Base + Private Overlay** layering model (see `teams/ecosystem-council/charter/contracts/public-base-private-overlay.v1.md`).

- **Public base (`teams/ecosystem-council/patrols.base.toml`)** — Kept strictly generic and untouched on disk. Declares the four council patrols, their built-in read-only prechecks, charter/reference files (including `charter/references/performance-engineering.md`), adaptive backoff defaults (`base_interval_hours = 4.0`, `backoff_step_hours = 2.0`, `max_interval_hours = 24.0`), queue/filing caps (`busy_queue_threshold = 4`, `max_items_per_run = 2`), and mandatory `forbidden_repos` (`amplifier-core`, `microsoft/amplifier-core`).
- **Private/local overlay (`--overlay <overlay.toml>`)** — Layers local repository paths, `private_repos`/`private_markers`, runner selection (`runner = "acp"` default, `runner = "vigil"` with `vigil_home`, `sandbox = "docker"` with read-only `:ro` repo mounts, or custom `runner_cmd`), opt-in open-ended investigative mode (`investigation_mode = "open"` to let agents explore watched repos freely instead of relying solely on canned precheck JSON), per-patrol `prompt_overlay`, `[patrols.precheck_config]` bindings, and `notify_cmd` onto the base by matching patrol `id`. Overlays merge `[patrols.precheck_config]` tables and union `forbidden_repos`, `private_repos`, and `private_markers`; they may tighten schedules or add forbidden repos, but can never strip mandatory `amplifier-core` protection or leak private markers into public filings.

| Patrol `id` | Built-in `precheck` | Read-only precheck scope |
| --- | --- | --- |
| `simplifier-craft` | `craft` | Optional built-in Linux host profiler (`builtin_host_profile` / `profile_service`) or external `profile_cmd`, `symbol_checks`, recent commits, and Dependabot PRs |
| `user-sentinel` | `sentinel` | Public leak/hygiene scan, forbidden-repo touches, sensitive file permissions, and agent PR attribution |
| `intent-steward` | `drift` | Cross-repo `pin_checks` status, overlay-vs-public inventory, recent commits, and open PRs |
| `evolution-lab` | `trace` | Worker `activity.jsonl` and review-ledger telemetry, retries, failure patterns, and unconfirmed causes |

Example local overlay (`patrols.overlay.toml` kept outside the public checkout):

```toml
repos = [
  "/path/to/constellation-assistant-packs",
  "/path/to/amplifier-unified",
]
state_path = "~/.local/share/agent-pack/patrol-state.json"

# Optional: run patrols through Vigil role minds instead of the default headless ACP runner.
# runner = "vigil"
# vigil_home = "/path/to/vigil-homes/{id}"   # {id} and {role} expand per patrol

[[patrols]]
id = "intent-steward"
prompt_overlay = "Prioritize CLI and documentation drift across watched repositories."

[[patrols]]
id = "evolution-lab"
[patrols.precheck_config]
worker_activity_path = "/path/to/worker/activity.jsonl"
review_ledger_path = "/path/to/worker/review-ledger.jsonl"
```

Common patrol and team-pack commands:

```bash
# Inspect Team Pack roles/contracts and render one role's full instructions
agent-pack team show teams/ecosystem-council
agent-pack team render teams/ecosystem-council --role intent-steward

# Check due state, adaptive intervals, and watched-repo HEAD changes
agent-pack patrol status teams/ecosystem-council/patrols.base.toml --overlay /path/to/patrols.overlay.toml

# Run built-in read-only prechecks without invoking an LLM or mutating state
agent-pack patrol precheck teams/ecosystem-council/patrols.base.toml --overlay /path/to/patrols.overlay.toml --patrol intent-steward
agent-pack patrol precheck teams/ecosystem-council/patrols.base.toml --overlay /path/to/patrols.overlay.toml --kind sentinel

# Capture a read-only Linux CPU/IO/SQLite-WAL snapshot (or enable `builtin_host_profile = true` in craft precheck_config)
agent-pack patrol profile-host --service amplifier-unified.service --seconds 15

# Dry-run or execute due patrols (or force one patrol with JSON output)
agent-pack patrol run teams/ecosystem-council/patrols.base.toml --overlay /path/to/patrols.overlay.toml --dry-run
agent-pack patrol run teams/ecosystem-council/patrols.base.toml --overlay /path/to/patrols.overlay.toml --patrol simplifier-craft --force --json

# Reset backoff interval(s) back to base_interval_hours
agent-pack patrol reset teams/ecosystem-council/patrols.base.toml --overlay /path/to/patrols.overlay.toml --patrol intent-steward

# Run one bounded read-only prompt from stdin against a Vigil mind over ACP stdio
printf '%s\n' 'Audit watched repositories and return JSON findings.' \
  | agent-pack patrol vigil-run --vigil-home /path/to/vigil-home --workdir /path/to/workdir --timeout 600
```

Backoff resets to `base_interval_hours` whenever a patrol files new work or a watched local Git repository's `HEAD` changes, and otherwise increases linearly by `backoff_step_hours` up to `max_interval_hours`. Patrol runs skip without advancing backoff when the tracker's ready/in-progress queue reaches `busy_queue_threshold`, deduplicate against open/seen findings, cap filings at `max_items_per_run`, and write lock/state files with `0600` permissions.

## Autonomous Bridges & Dual/Role Review

`agent-pack review` and `agent-pack bridge` promote the commit-bound review loop and Bridges 1–3 (`src/agent_pack/review.py`, `src/agent_pack/bridges.py`) under the same **Public Base (`teams/ecosystem-council/autonomy.base.toml`) + Private Overlay (`--overlay`)** model:

```bash
# Independent two-family review (plugs directly into worker.toml's review_cmd)
agent-pack review dual --repo /path/to/repo --base <base-sha> --head <head-sha> --reviews-dir ~/.local/share/agent-pack/reviews

# Parallel role-based review on a 250k-char source-first diff
agent-pack review roles --repo /path/to/repo --base origin/main --ref HEAD --artifact org/repo#42 \
  --config teams/ecosystem-council/autonomy.base.toml --overlay /path/to/autonomy.overlay.toml

# Bridges 1-3 (intake, deterministic 4-gate merge-gate, release verification + ops trace miner)
agent-pack bridge intake teams/ecosystem-council/autonomy.base.toml --overlay /path/to/autonomy.overlay.toml --dry-run
agent-pack bridge merge-gate teams/ecosystem-council/autonomy.base.toml --overlay /path/to/autonomy.overlay.toml --dry-run
agent-pack bridge release teams/ecosystem-council/autonomy.base.toml --overlay /path/to/autonomy.overlay.toml --dry-run
```

Bridge 1 skips RFC/design issues (`rfc`, `design`, `proposal`, `epic`, `enhancement`, `triage:design-first`, `no-auto-intake`, `[RFC]` titles), ignores negated boundary guardrails (such as `"zero amplifier-core changes"`), enforces trusted-author gating, and deduplicates against existing work-tracker items. Bridge 2 requires an exact-head two-family approval receipt (`p1_findings == []`), clean diff boundaries, 100% green CI, and zero `veto_roles` vetoes before squash-merging with `--match-head-commit`. Bridge 3 tracks merged PRs into releases (including pinned child repos), runs optional `verify_cmd`, posts closeouts (using role attribution only on shared-account GitHub comments, never redundant tags on dedicated Slack bots), and mines `worker-activity.jsonl` anomalies with a depth-1 follow-up cap.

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
- **`packs/dev-relay/`** — Optional least-privilege Bot-to-Dev ticket relay sidecar (`dev_relay_policy_get`, `dev_relay_list`, `dev_relay_get`, `dev_relay_submit`, `dev_relay_evaluate_verdicts`, `dev_relay_policy_propose`) supporting `amplifier-work-tracker` (Beads) as the primary queue-based atomic work-plane backend (with pre-submit atomic JSON fallback when unavailable), `[dispatch.roles]` routing-role resolution, advisory structured peer-review verdict checks, and staged redacted policy change proposals ready for Git PR submission without exposing SSH, Reach, or silent policy-overwrite privileges.
- **`teams/amplifier-ring/`** — Declarative 7-role Constellation Team Pack (`team.toml`, native `amplifier-converge` Charter under `charter/`, cross-environment parity journey spec under `parity/journeys.toml`, and role definitions under `roles/`) for autonomous operation of the Amplifier product ring (`field-support`, `platform-parity`, `simplifier-craft`, `release-conductor`, `user-sentinel`, `intent-steward`, `evolution-lab`).
- **`packs/microsoft/`** — Microsoft 365 & engineering composition extending `personal-assistant`: WorkIQ monitors (inbox, calendar, Teams), M365 & engineering guidance, guarded Amplifier Reach browser proxy (plus optional integration if your team runs [Amplifier Team Pulse](https://github.com/microsoft/amplifier-bundle-team-pulse)), and pinned Azure DevOps / Azure read-only MCP bridges.
- **`src/agent_pack/`** — Reusable Python library + thin Click CLI (`agent-pack`) that renders layered instructions/configs, validates/renders multi-agent Team Packs (`agent-pack team`), validates and executes Cross-Environment Parity matrices (`agent-pack parity`), and keeps installations automatically synced every 30 minutes without touching local preferences, secrets, or learned memory.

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
agent-pack team validate <team-dir>           # Validate a Team Pack manifest, Charter, roles, and parity spec
agent-pack parity validate <spec.toml>        # Validate a cross-environment parity journey spec
agent-pack parity show <spec.toml>            # Show declared surfaces, tiers, and canonical journeys
agent-pack parity run <spec.toml> [options]   # Run parity probes / --results-file verdicts, optionally write --output-dir artifacts
agent-pack parity check-gate <spec.toml> <report.json> --expected-version <ver>  # Re-verify a saved report against spec, version, and freshness
agent-pack parity produce-j1 <spec.toml> --surface <id> --expected-version <ver>  # Clean-room sandbox receipt (guest cleanup attempted)
agent-pack parity produce-j3 <spec.toml> --surface <id> --expected-version <ver>  # Reality Check receipt (run or convert a finished check)
agent-pack worker validate-config <worker.toml>           # Check a worker config without claiming anything
agent-pack worker run <worker.toml> [--once] [--max-items N]  # Claim and work ready items
```

> **Receipts:** producers write `0600` JSON (`--output` / `--receipts-dir`) and exit `0` (`PASS`), `1` (`FAIL`/`DRIFT`), or `2` (`UNAVAILABLE`). J1 sets `clean_room_verified` only when `--verify-cmd` exits `0` inside a freshly acquired guest (or an intact `--windows-export`) and prints the expected version; guest cleanup is attempted, and unconfirmed destruction prevents `PASS`. J3 is model-assessed: it passes only on an explicit `PARITY-VERDICT` line (see `produce-j3 --print-request`) with the observed version, an exit `0` live run or a single terminal event, and every cited `evidence/` file present in the check directory (convert that directory's `events.jsonl`, which keeps its original timestamp). `parity run --receipts-dir <dir>` (or `PARITY_RECEIPTS_DIR`) merges fresh receipts for the same spec and version; the newest valid receipt per cell wins, they never override `--results-file` or a mapped live probe, and skipped files are listed under `receipt_warnings`.

> **Parity report artifacts & gate honesty:** `agent-pack parity run --output-dir <dir>` atomically writes `0600` `parity-<tag>.json` and `parity-<tag>.md` artifacts. `agent-pack parity check-gate` binds the report to the canonical `<spec.toml>`, re-evaluates every cell via the spec (catching deleted cells, relabelled tiers/gates, unknown statuses, version mismatches, and stale `generated_at` timestamps beyond `--max-age-hours`, default `24`), and exits `0` (`allow`), `1` (`block`), or `2` (`unverified`). Unsigned local JSON reports cannot prevent deliberate full fabrication without external cryptographic signing or attestation.

## Scoped Autonomous Worker

`agent-pack worker run` claims one ready work-tracker item, runs one ACP turn with `agent-runtime` in a fresh local clone, saves any work to a new branch in the source repository, and settles the item.

```toml
project = "my_project"
actor = "autonomous-worker"
runtime_bin = "/path/to/agent-runtime"
runtime_home = "/path/to/worker-runtime"          # holds runtime.json; outside its workspace
worktree_root = "/path/to/worker-workspace/runs"  # inside the runtime.json workspace
activity_feed_path = "activity.jsonl"             # optional, 0600
# api_key_file = "model-key"                      # optional, 0600
default_route = "main"

[[routes]]
name = "main"
repo_path = "/path/to/project"                    # outside the runtime workspace
mode = "workspace"                                # workspace (sandbox writes) | read_only
# resolve_on_complete = true                      # only for non-code or self-verifying routes
```

| Result of the turn | Item |
| --- | --- |
| Finished (`end_turn`) | blocked as `NEEDS_REVIEW: <branch> — <summary>` (`no changes` if nothing was saved) |
| Finished, on a `resolve_on_complete` route | resolved, naming the saved branch |
| Reply has a line starting `BLOCKED:` / `NEEDS_HUMAN:`, no matching route, or a forbidden repository | blocked with the reason |
| Crash, timeout or stop | released to ready; blocked after 3 failed turns in one worker process |
| Failure before the prompt is sent (key, runtime start, unreadable item, clone) | released; never counted against the item |
| Custody lost, or the item is held by someone else | left untouched; the turn is stopped |
| Work cannot be saved | blocked as `NEEDS_HUMAN`; the checkout is kept in `worktree_root/recovery/` |

Requeue a blocked item with `amplifier-work-tracker block --clear`. Failures back off exponentially. The activity feed records `outcome`, `settled` (the tracker confirmed it) and `item_state`; `--once` exits nonzero when the item was not settled or the turn failed.

The worker does not review, test, push or merge the branch. With the runtime's default isolated command network the agent cannot push or open pull requests, and its commands see only its workspace and system programs. The key file and activity feed must be outside the runtime workspace and every `repo_path`; `recovery/` is inside the workspace, so move kept checkouts you care about. `amplifier-core` is always forbidden, matched on the item's `repos`, the route and the repository's remotes (not on prose); `forbidden_repos` can only add to that list. A clone is used rather than `git worktree`, because the sandbox cannot read Git data outside its workspace.

# Contract: Finite Mechanical Fences & Attention Firewall (`finite-fences.v1`)

- **Primary Owners:** `simplifier-craft`, `intent-steward`, `user-sentinel`
- **Status:** Active

## Principle

Strong frontier models work best inside a **small, explicit, kernel-backed set of real mechanical fences**—not a sprawling tangle of brittle regexes, ceremonial checklists, and approval popups.

Every time a guardrail accumulates past what is load-bearing, it slows throughput, breaks valid work with false positives, and drains human attention. Therefore, the council enforces a **Finite Fences Budget** and an **Attention Firewall**.

## Commitments

All autonomous execution, review, and delivery rely on **8 explicit load-bearing mechanical walls** (the Finite Fences Budget) plus an **Attention Firewall**:

1. **Kernel/Container Isolation:** Unattended worker turns execute in ephemeral rootless containers (`sandbox = "docker"`) or mount/PID namespaces (`bwrap`) with zero host `$HOME`, `~/.amplifier`, `~/.ssh`, or GitHub/Slack credentials mounted.
2. **Atomic Work Custody:** All multi-agent claims go through the shared work tracker (`work-tracker` / Beads) so two workers never collide on one item.
3. **Forbidden-Core Boundary:** `amplifier-core` (and configured `forbidden_repos`) cannot be modified without explicit human authorization.
4. **Diff-Based Public-Safety Boundary:** Added lines and changed filenames on public repos cannot introduce secrets or private `-personal` references.
5. **Exact-Head Independent Verification:** Auto-merge requires an exact-head two-family review receipt (`0` P1s), green CI on that exact SHA, and non-vacuous executable verification (agents never self-certify completion).
6. **Hostile-Critic Veto Gate:** Designated sentinel/adversarial critic roles hold merge veto power to block silent regressions, mock-mirage tests, and review-spiral bloat.
7. **Bounded Loops & Recursion Cap:** Automated review retries (`<= 3`), turn timeouts, and self-filed follow-up depth (`depth = 1`) are hard-capped so no loop burns unbounded tokens or time.
8. **Private Permissions & Attribution:** Local state/secret files stay `0600`, and shared-account external posts (GitHub PRs/comments, Teams) carry explicit AI attribution (dedicated bot accounts omit redundant footers).

- **No fence creep:** Adding a new mechanical fence requires proving why the existing 8 do not cover a real, observed failure—or retiring an obsolete fence in the same PR.
- **Periodic Trust Reset:** Whenever harness code or review rails accumulate workarounds for older model limitations, `simplifier-craft` leads a deletion pass to strip redundant machinery and re-verify against the curated replay ledger.
- **Attention Firewall:** Keep routine diffs, tool logs, and internal bookkeeping behind the scenes; compress human escalations into adversarial-critic-vetted Yes/No choices.

**Check:** `agent-pack team validate` confirms this contract is present, the live worker/bridge configs enforce only these 8 mechanical walls, and periodic Trust Reset passes keep net harness complexity shrinking rather than growing.

**Left open:** Internal investigation steps, tool selection inside read-only/containerized sandboxes (`investigation_mode = "open"`), persona tone in private rooms, and model selection per role.

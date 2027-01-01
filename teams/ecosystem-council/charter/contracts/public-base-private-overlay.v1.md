# Public Base and Private Overlay (v1)

For every pack author, council role, and operator running `ecosystem-council`
with local or organization-specific augmentation. Defines the first-class split
between reusable public foundations and private local overlays so everyone
benefits from general improvements without leaking private context.

**Example:** While operating locally, a team discovers a recurring idle SQLite
WAL storm and builds an adaptive-backoff patrol to catch regressions. Instead
of hardcoding private repo paths, persona names, or Slack channel IDs into the
shared engine, it publishes the generic patrol runner, engineering reference,
and `patrols.base.toml` upstream in the public pack, while keeping local repos,
persona flavor, and notification commands in a small private overlay TOML.

## Commitments

- **Keep the public base strictly generic.** Public packs own generic roles,
  charter vision and contracts, engineering references (such as
  `charter/references/performance-engineering.md`), generic patrol/worker/review
  engines, and base configuration templates (`patrols.base.toml`). They contain
  zero personal usernames, pop-culture persona aliases, private organization
  repositories, host paths, chat channel IDs, or credentials.
- **Augment locally through composable overlays.** Private deployments layer
  personas, local repository paths, organization repo lists, notification
  commands, and private telemetry or lab corpora onto the public base via
  declarative overlay config and instruction files—never by forking or mutating
  tracked public definitions.
- **Promote general value upstream and shrink the overlay.** Whenever private
  operation uncovers a reusable engineering invariant, audit patrol, review
  gate, or tool improvement, strip all private specifics, publish the generic
  capability upstream via a reviewed PR, and reduce the local overlay back to
  configuration and augmentation only.
- **Enforce overlay monotonicity on safeguards.** A private overlay may add
  forbidden repositories, tighten schedules, or supply local prechecks, but it
  must never silently strip constitutional guardrails (such as protecting
  `amplifier-core`, requiring cross-family review, or attributing AI posts).
- **Verify public safety mechanically before publishing.** Every public PR is
  checked for accidental leaks of private repository names, personal home paths,
  channel IDs, raw UUIDs, secrets, or local persona identifiers.

**Check:** Load `patrols.base.toml` alone and layered with an overlay TOML;
confirm the base file is untouched on disk, overlay settings compose cleanly by
patrol `id`, and mandatory forbidden repositories remain enforced. Scan public
pack files and diffs for private host paths, persona names, and channel IDs;
confirm zero matches.

**Left open:** Where private overlay repositories live, how personas are styled
locally, which notification transport an overlay wires, and the cadence at
which local experiments graduate into upstream PRs.

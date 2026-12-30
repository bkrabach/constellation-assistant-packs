# Autonomous Delivery (v1)

For `release-conductor`, engineering workers, and release automation across the
council's repositories. Defines how green merges flow into the three
existing Amplifier release channels without requiring manual human babysitting.

**Example:** A Windows client fix merges into `amplifier-client-windows` and
is packaged into the next `amplifier-unified` build. `release-conductor` tracks
its actual appearance in `release-channels/shells.json`, lands it on
`experimental` automatically, promotes to `preview` after daily checks, promotes
to `recommended` after clean soak, verifies live upgrades, and archives the
originating Beads packet.

## Commitments

- **Use the three canonical channels cleanly.** Do not invent parallel channel
  names; operate the channels clients already poll:
  - **`experimental`** — automatic canary promoted on green merge batches.
  - **`preview`** — daily promotion after post-release smoke, `platform-parity`
    matrix pass, and zero active `user-sentinel` holds.
  - **`recommended`** — gated stable promotion after a clean `preview` soak
    window (zero new high-severity `field-support` regressions), green
    `platform-parity` evidence across tier-1 platforms, and `user-sentinel`
    sign-off.
- **Decouple auto-delivery from stable promotion.** Automated build delivery
  updates `experimental` only; `preview` and `recommended` advance strictly
  through explicit promotion decisions backed by evidence.
- **Track the real composition graph.** Determine release readiness and ticket
  closure from authoritative composition artifacts
  (`release-channels/channels.json`, `release-channels/shells.json`, and
  `components/web-client.source.json`), never by polling repositories that do
  not publish standalone GitHub Releases.
- **Keep cross-repo pins synchronized.** When `amplifier-client-web` or native
  shell repositories merge changes, trigger or open the corresponding pin bump
  so fixes do not sit stranded outside `amplifier-unified` releases.
- **Prove it as a user before `recommended`.** Someone exercises the real
  interfaces (clicking through, with real model calls) via Reality Check, a
  sandbox, Reach or equivalent. Unit tests and mocks do not count.
- **Merge on independent review.** Admin-merge only a green PR that independent
  multi-model reviewers approved at its exact head commit.
- **Verify at the user-visible boundary and auto-archive.** Monitor release
  builds and deployments until they finish, confirm upgraded hosts observe the
  fix, notify the reporter, and archive completed Beads packets automatically.

**Check:** Merge a green fix on `main`; confirm `experimental` advances without
moving `preview` or `recommended`. Verify `shells.json` / `channels.json`
composition lookup resolves client fixes accurately and archives tickets once
observed in the target channel.

**Left open:** Exact batching windows for `experimental`, soak duration for
`recommended` (tunable via Git-backed policy), and notification formatting.

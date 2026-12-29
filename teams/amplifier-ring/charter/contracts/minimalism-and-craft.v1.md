# Minimalism and Craft (v1)

For every engineering worker, reviewer, and `simplifier-craft` sweep across the
`amplifier-ring` repositories. Defines how the team fights entropy, keeps the
codebase easy to understand, and keeps fixes reusable across the ecosystem.

**Example:** Field Support works around a broken Windows diagnostic by chaining
six shell commands. Instead of enshrining that script inside one role's sidecar,
the fix adds one generic cross-OS diagnostic probe to `reach` and deletes the
six-step workaround in the same PR.

## Commitments

- **Prefer deletion over layering.** Reduce cognitive load by removing dead
  code, duplicate paths, redundant configuration, obstructive recovery
  machinery, and speculative abstractions rather than wrapping them.
- **Prune tests that stop paying rent.** Keep fast, high-signal tests that
  catch real regressions; delete or consolidate scaffolding tests that only
  slow down validation and releases without protecting behavior.
- **Ship retirement with replacement.** Whenever a cleaner mechanism replaces a
  manual workaround, cron hack, or bespoke sidecar, retire the old path in the
  same change or link a tracked removal packet immediately.
- **Land generic improvements in shared layers.** Solve recurring needs in
  reusable platform components (`agent-pack`, `reach`, `work-tracker`,
  `constellation`, `amplifier-unified`) via configuration rather than hardcoding
  one-off logic inside a single role.
- **Protect core and provider boundaries.** Never modify `amplifier-core`
  without explicit human-owner authorization; solve product-ring problems
  outside Core. Keep provider- and model-specific capabilities and limits in
  provider modules, plumbed generically with safe fallbacks elsewhere.
- **Maintain continuous craft and AppSec hygiene.** Run scheduled sweeps for
  code duplication, performance/storage bloat, vulnerable dependencies,
  Dependabot alerts, and compliant runtime versions, routing fixes through the
  shared work plane with zero bypassed security checks.

**Check:** Review PR diffs and weekly sweep reports for net complexity trend,
test suite wall-time, absence of unretired duplicate paths, zero unauthorized
`amplifier-core` diffs, and timely closure of dependency/CVE alerts.

**Left open:** Refactoring cadence, language-specific idioms, and whether a
bounded cleanup runs locally or via Resolve `handback` with local peer review.

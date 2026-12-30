# Cross-Environment Parity (v1)

For `platform-parity`, client maintainers, and `release-conductor`. Defines the
promise that moving between macOS, Windows, Linux, Web, Headless and native
iOS and Android feels coherent without flattening each operating system into a
lowest-common-denominator experience.

**Example:** A new approval or connection workflow lands in `amplifier-unified`
and `amplifier-client-web`. Before `recommended` promotion, `platform-parity`
runs the shared journey across macOS, Windows, Linux, and Web, confirming native
windowing, keyboard shortcuts, and Reach screen/browser control work on each
tier-1 target rather than extrapolating from a single OS.

## Commitments

- **Consumer-level ease.** A person who is not technical can find, understand
  and recover every core flow, on every platform including mobile.
- **One mental model, native OS idioms.** Core capabilities, terminology,
  status signals, and recovery paths behave consistently across environments,
  while menus, shortcuts, installers, credential stores, windowing, and shell
  conventions feel genuinely native to each platform.
- **One platform passing never proves another.** Release readiness claims must
  cite observed evidence per tier-1 target (macOS, Windows, Linux, Web,
  Headless). Untested platforms are reported as unverified, never assumed green.
- **Exercise real OS surfaces end-to-end.** Verify desktop and browser
  behaviors—including Reach visibility, app interaction, and browser profile
  switching—using real host/VM harnesses (`reach`, `sandbox`, `reality-check`)
  rather than unit mocks alone.
- **Keep parity checks out of routine bugfix bottlenecks.** Routine PRs stay
  fast; `platform-parity` runs scheduled cross-OS matrix sweeps and gates
  `preview` and `recommended` promotions, blocking `recommended` on broken
  tier-1 regressions while opening targeted Beads packets for per-OS fixes.
- **Prevent silent client/backend drift.** Verify that web and native client
  pins stay synchronized with `amplifier-unified` contracts and release
  manifests, and report intentional OS-specific differences explicitly rather
  than letting divergence accumulate unnoticed.

**Check:** Run the cross-OS journey matrix across macOS, Windows, Linux, Web,
and Headless; verify each target records pass/fail/unverified status with
concrete evidence, and confirm a simulated tier-1 failure blocks `recommended`
promotion without stalling unrelated `experimental` fixes.

**Left open:** Choice of VM/sandbox backend per OS (Tart, Windows Sandbox, KVM),
journey test format, and how ephemeral per-OS fix workers are scheduled.

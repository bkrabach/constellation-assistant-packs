# System-Wide Performance Engineering Guidance

This document is operational guidance for any agent responsible for designing features, reviewing changes, or monitoring and improving system-wide performance in Amplifier. Treat these as first-principles invariants to apply before writing code, during code review, and during live profiling.

---

## 1. Cost Must Scale With Active Work, Never With Accumulated History

A system that feels instant with 10 sessions will degrade into sluggishness at 1,000 sessions if *any* hot path, UI refresh, or periodic task scales with total historical volume (`O(history)`) instead of current activity (`O(active)` or `O(delta)`).

- **Test every design against 100× history:** Before landing a query, projection, file scan, or state update, ask whether its CPU, memory, and I/O stay flat as historical conversations, records, and files grow 100×. If not, fix the complexity class now.
- **Never hide `O(N)` behind restrictive user/agent caps:** Artificial caps that cripple workflows are a symptom of an unfixed scaling bug. Fix the index, data layout, or incremental path instead.
- **Ship deltas, not monoliths:** Incremental updates, keyed storage rows, and bounded paginated reads keep both memory and wire traffic proportional to what actually changed.

---

## 2. Idle Must Mean Zero Work

Background timers are the quietest source of sustained CPU burn, disk wear, and latency jitter in long-running services. A "tiny" 5 ms query or 10 KiB write running every 2 seconds looks invisible in unit tests, yet produces 43,000 database opens, continuous WAL checkpoint churn, and gigabytes of daily I/O on an idle machine.

- **Prefer event-driven wakeups over fixed polling.** When a timer is genuinely required:
  - **Skip empty work before touching disk or SQLite.** If nothing changed in memory or on disk since the last verified pass, do not open a database, run retention sweeps, or recompute summaries. Merely opening and closing a WAL-mode SQLite database creates and deletes shared-memory (`-shm`) files every cycle.
  - **Separate ownership checks from lease writes.** Do not acquire write transactions or rewrite lease/heartbeat rows on every tick while plenty of TTL remains. Throttle idle renewals (e.g., renew at half-TTL, clamping backward clock jumps immediately) and always refresh the full lease window inside the dispatch/claim path when real work starts.
  - **Split fast responsiveness from slow housekeeping.** Time-based retention, periodic integrity checks, and compaction belong on coarse cadences (minutes to hours), never on a 2-second loop.
  - **Never compute work whose consumer isn't present or whose inputs haven't changed.** Guard expensive queries behind the actual precondition that uses their result.

---

## 3. Protect the Event Loop as a Sacred Resource

In a single-threaded async host, the main event loop is the latency bottleneck for every connected client and active session.

- **Keep blocking I/O and heavy CPU off the event loop:** No cold database opens, full scans, directory walks, or large JSON serialization/deserialization passes on the event loop.
- **Beware the threadpool illusion:** Offloading wasteful work to worker threads hides main-thread stalls while still burning CPU, page cache, memory bandwidth, and disk I/O. Eliminate unnecessary work first; offload only genuinely necessary blocking work.
- **Keep locks narrow:** Never hold a host-wide lock across disk I/O, subprocesses, network calls, or scans over unbounded collections.

---

## 4. Keep One Authoritative Representation; Separate Hot State From Cold Evidence

Both slowness and fragility grow out of duplicating the same truth across multiple layers (in-memory monoliths, mirror blobs, JSON snapshots, SQLite tables, and log files) and trying to keep every copy synchronized on every event.

- **Draw a hard line between hot state and cold evidence:**
  - *Hot operational state* is the small, current metadata required for routing, active execution, and visible UI.
  - *Cold durable evidence* (transcripts, tool payloads, historical revisions, raw provider captures, archived logs) belongs keyed and indexed on disk, loaded strictly on demand — never eagerly hydrated into RAM or pushed onto live state broadcasts.
- **Avoid monolithic blob rewrites:** Storing growing collections inside one JSON column forces full read-modify-write-serialize cycles on every minor change. Use keyed rows and incremental updates.
- **Do not persist ephemeral noise:** Streaming deltas, transient UI acknowledgments, and already-authoritative mirrors should not trigger durable writes or state broadcasts.

---

## 5. Respect Storage and Query Engine Physics

Most production I/O storms come from treating an embedded database or filesystem as an abstract dictionary instead of a physical B-tree and page cache.

- **Inspect `EXPLAIN QUERY PLAN` on realistic data and the exact shipped SQLite version.** Planner decisions change across SQLite releases, and an empty test table hides full scans. Never trust a query without checking its real plan.
- **Match partial indexes literally.** Parameterized filters (`col = ?`) can fail to match partial index predicates (`WHERE col = 'literal'`), silently falling back to a full scan or the wrong index.
- **Scan from the small side.** Queries like `ORDER BY seq DESC LIMIT 1 OFFSET max_records` walk the entire retained table just to trim a handful of excess rows. Compute the excess and trim from the oldest/smallest side in a single atomic statement.
- **Treat every write as expensive.** A 50-byte update still dirties a 4 KiB page, appends to the WAL, advances checkpoint pressure, and wakes filesystem watchers. Throttle non-essential metadata writes (such as repeat client attach timestamps) and skip no-op writes when serialized state is unchanged.
- **Configure storage pragmas deliberately and safely:**
  - Use `PRAGMA temp_store=MEMORY` on sort/query connections so temporary B-trees do not spill files to disk.
  - Pool warm read-only connections instead of repeatedly opening cold ones on hot read paths.
  - Use `PRAGMA mmap_size` only on databases whose lifecycle cannot be externally truncated or shrunk mid-read (avoiding fatal `SIGBUS` faults on POSIX and file-shrink interference on Windows).
  - Never weaken primary durability guarantees (`PRAGMA synchronous=FULL` on canonical state) to chase synthetic throughput.

---

## 6. Simplify Before Caching — and Make Every Cache Fail-Safe

Over-engineered performance patches often leave a system both more brittle and slower overall by stacking caches and repair machinery on top of unnecessary work.

Follow this strict order of operations:
1. **Delete unnecessary work** (stop doing work that nobody reads or that repeats identical inputs).
2. **Fix the data layout or query plan** (index, key, paginate, or batch properly).
3. **Only then, add a small, bounded cache** if repeated identical reads remain measurably hot.

Whenever you introduce a cache or fast-path skip, it must satisfy all five rules:
1. **Authoritative validation:** Key validity on exact revisions, monotonic generations, or full file/database stat stamps — never rely on loose time-only TTLs for correctness.
2. **Account for every writer:** Enumerate *all* writers to the underlying store (including background deletion, housekeeping, recovery, and out-of-band processes) and ensure every one invalidates the cache.
3. **Never cache uncommitted state:** Only admit observations verified after commit; handle rollback, mid-flight cancellation, and concurrent modification without poisoning the cache.
4. **No mutable aliasing:** Isolate cached objects from mutable application state (copy on publish or keep immutable) so callers cannot silently corrupt cached entries.
5. **Strict memory bounds:** Cap every in-memory cache with deterministic eviction (e.g., bounded LRU) so memory never grows with session lifetime.

---

## 7. Measure the Live System Before Designing and After Shipping

Intuition about bottlenecks in multi-layer systems is frequently wrong. Let live evidence choose the target and verify the outcome.

- **Decompose live profiles before guessing:** Capture per-thread CPU (main loop vs. background workers), per-thread `rchar` / `wchar` / `write_bytes` / `cancelled_write_bytes` and syscall rates in 1-second buckets, WAL file mutation frequency, open file descriptors, and concurrent request rates.
- **Reproduce in isolation against real-sized data:** Before editing code, reproduce the exact observed kilobytes, syscalls, or milliseconds with an isolated benchmark against production-scale data. If your isolated measurement does not match the live signature, you have not found the real cause yet.
- **Know your telemetry's blind spots:**
  - OS process-level `/proc/<pid>/io` rolls exited child subprocesses' lifetime `rchar` into the parent when reaped — distinguish steady-state host threads from normal child-process retirement.
  - Memory-mapped reads bypass `read()` syscalls (`rchar`) while still consuming CPU — always track both CPU and I/O.
  - Short-uptime lifetime averages are skewed by startup reads — always compare steady-state windowed rates alongside lifetime averages.
- **Verify on the live deployment:** Unit tests prove correctness; only a live post-deploy profile under comparable workload proves the performance problem is actually gone.

---

## 8. Pin Every Performance Invariant Mechanically

Performance fixes rot quickly unless the test suite breaks the moment someone reintroduces the bottleneck.

- **Pin the mechanism, not just the output:**
  - Assert `EXPLAIN QUERY PLAN` on the **actual SQL executed by production code** (not a duplicated test string).
  - Assert exact database open counts, SQLite write counts (`total_changes`), and zero-work idle behavior across repeated ticks.
- **Verify your tests are non-vacuous:** Temporarily revert or break each guard you added and confirm the test fails for the intended reason. A fast-path that skips opening a DB can accidentally make an inner SQL-trace test pass vacuously.
- **Test adversarially across platforms:** Cover concurrent writers, cancellation during worker threads, external file replacement/corruption, backward clock steps, and cross-platform OS differences (for example, `st_ctime` is creation time on Windows rather than POSIX metadata-change time, and open SQLite connections block file replacement on Windows).
- **Keep filesystem hygiene bounded:** Anything that creates per-item files (temp files, lock files, archives, payload spills) must have a safe, idempotent, bounded cleanup path so unused files do not accumulate indefinitely.

---

## 9. Operating Loop for Ongoing Performance Stewardship

When monitoring or investigating a performance issue, follow this loop:

1. **Profile live:** Capture a short (15–30 s) per-thread CPU + I/O + WAL + request-rate snapshot on a real loaded host. Identify the single highest-impact periodic or hot-path signature.
2. **Isolate & prove:** Trace the exact periodic cadence, byte count, or CPU burst to a specific code path and reproduce the exact numbers against real-scale data.
3. **Choose the simplest fix:** Prefer deleting waste or fixing a query/layout over adding caching or orchestration layers. Keep PRs small, focused, and easy to reason about.
4. **Verify adversarially:** Run cross-version tests, mutation/fuzz checks on equivalence, and independent adversarial reviews before merging.
5. **Confirm live & leave clean:** Deploy, re-run the exact same live profile under comparable load, record honest before/after metrics (including remaining caveats), and stop when steady-state overhead is down in the noise.

# 07 — Deterministic simulation testing: plan

Status: plan, not built. Written 2026-12-18 after the encrypted-rollout hardening
series (`d6d707d`, `8764c4b`, `79df140`) exposed exactly the failure class this
harness exists for. Sibling of `04-papers-and-formal-grounding.md` (what a Lean
spec would buy, and why it comes later, not instead).

## The gap this fills

The four existing test tiers (unit, proptest, in-process multi-node, real-kernel)
all share one blind spot: **they run on real tokio with real timing**. Two of the
bugs that cost the most this week are invisible to all four tiers by construction:

1. **Interleaving-dependent correctness.** The replay guard rejected legitimate
   out-of-order concurrent auth (329 µs apart) — a failure that only exists in a
   specific arrival order the real scheduler never reproduces on demand.
2. **Sustained-degradation behavior.** The 300 ms dial budget vs a 1.5-RTT
   encrypted handshake, and the ~5-tears/min cross-host churn, are properties of
   a *partially broken network*. Loopback has no loss; the namespaces have a
   clean veth. Neither tier can dial "lose 2% of frames, delay cross-host RTT
   to 40 ms, blackhole one arc for 2 s" as a test input.

The control experiment (encryption on vs off, same churn) was the right method —
but it costs a full redeploy and ten minutes per data point. A simulation harness
makes that experiment a 2-second test case, repeatable 1000× with different seeds.

## Design

One new crate-internal test harness (not a new published crate — `ntkd`'s
`test-util` feature plus a `crates/ntk-qspn/tests/sim/` module first; promote to
`ntk-testing` only if a second consumer appears):

- **Virtual clock.** Wrap the existing `tokio::time::pause()` pattern (already the
  house convention) in a `Sim` struct owning the advance policy. All actors keep
  their real production code — no forks, no `#[cfg]` seams inside managers. The
  only injected doubles are the ones the DI architecture already mandates:
  `FakeRpcClient` (stub side) and `FakeNetlink` (kernel side).
- **Medium v2.** Promote the two existing in-memory `Medium` copies
  (`crates/ntkd/tests/multi_node.rs:92`, `crates/ntkd/src/node/negotiation_tests.rs:53`)
  into the harness with a policy layer: per-link `{rtt_ms, loss_pct, reorder_pct,
  duplicate_pct, blackhole_until}`. Deterministic PRNG (xorshift, seeded) drives
  every policy decision — same seed, same run, byte-identical operation logs.
- **Scheduler.** Single-threaded cooperative executor over the actors' mpsc
  queues (the actors are already lock-free-by-actor; `research/notes/06` §Concurrency
  says their correctness depends on exactly this shape). This makes every run
  reproducible to the microsecond — the property neither tokio nor the namespaces
  give us.
- **Assertions.** On `FakeNetlink::operations()` (house rule: assert the ordered
  op log, and prove *zero* ops for unchanged snapshots) plus snapshot-level
  invariants checked after every quiescence point.

## Invariants (the actual payoff)

Safety (must never happen):

1. **Loop-freedom under churn** — no installed route path visits a node twice,
   at any point after quiescence, for any loss/reorder seed. (Today: proptest
   checks `revise_etp` on synthetic topologies; this checks the *actors* under
   a broken network.)
2. **Implicit-withdrawal scoping** — a withdrawal never propagates past the arc
   that motivated it, even when delivery is reordered so responses cross.
3. **No duplicate arcs per neighbour** — the symmetric-discovery race family
   (already pinned by two unit tests) held under 10k random interleavings.

Liveness (must eventually happen, bounded virtual time):

4. **Convergence** — after the last network event, all nodes' route tables agree
   and every `Established` arc's confirmation succeeds within 3 monitor ticks
   (the tolerance added in `79df140` becomes a *tested* contract, not a hope).
5. **Stability** — zero netlink operations over a 10-minute virtual window with
   steady-state loss; today's churn (~5 self-healing tears/min cross-host) is
   precisely the regression this pins to zero when the peer is actually alive.

## Increments

1. `Sim` + Medium v2 + seed replay, wired to the existing in-process multi-node
   scenario (2 nodes, clean link) — proves parity with today's `Medium` tests.
   ~1 day.
2. Loss/reorder/blackhole policies + invariant 5 (stability under loss) against
   the *current* known churn — first run should reproduce the mesh's behavior
   and give the sustained-blackhole question (parked 2026-12-18) a 2-second
   repro instead of a redeploy-and-watch loop. ~1 day.
3. Invariants 1–4 as property tests over seeded runs (proptest `seed` strategy
   drives the medium PRNG). ~2 days.
4. Fold into CI as a `sim` job (fast: virtual time, no privileges). ~0.5 day.

## Why not Lean (yet)

A Lean spec of `revise`/`update_map` proves the *algorithm* loop-free for all
inputs; this harness proves the *system* — actors, retries, auth, delivery —
converges for all *seeds*. The system-level claims are the ones that have
actually been false in production-shaped runs, and sim testing costs days, not
weeks, and needs no spec-drift maintenance (it tests the real code). The Lean
spec remains the right artifact for the publication angle (first independent
correctness artifact for QSPN — see note 04); build it after the harness, against
invariants the harness has already shaken down.
## First-run findings (2026-12-18, `crates/ntkd/tests/sim.rs`)

Increments 1-3 landed in one pass: `tests/sim.rs` + `tests/sim/{prng,medium,harness,invariants}.rs`
drive the real `lifecycle::run` and real neighborhood/qspn actors over `FakeRpcClient`/`FakeNetlink`
on a paused current-thread runtime. What the first runs shook out:

**Harness bugs the harness itself had (all fixed, all invisible at n=2):**

1. *Unicast misroute* — the sim stub factory resolved every unicast to whichever node joined the
   broadcast domain first (`peers_on(..).next()`), ignoring the arc's actual neighbour. Two-node
   meshes cannot express this; a 3-node mesh froze one arc in `Discovered` forever. Fixed by
   deriving the peer index from the `nic_mac` octet. Lesson: any harness shortcut that happens to
   be correct at n=2 is a landmine at n=3.
2. *Virtual-clock grant starvation* — the per-call policy grant (50 ms virtual) expired while
   every mesh timer also advanced the same virtual clock; in-memory replies microseconds away
   timed out. Default grant is now 5 s; only a genuine stall (blackhole/loss) should ever see it.
3. *OS entropy in the driven code* — two per-process randomness sources leaked into replay:
   `next_arc_monitor_wait`'s `RandomState` draw (fixed by a degenerate `[min, max]` interval in
   the harness — no production change) and `DefaultArcIdSource` (OS-seeded; `ArcId`s tie-break
   qspn ordering, so two runs of one seed could diverge). The latter got a real DI seam:
   `NodeInputs::arc_id_source`, `None` in production, a seeded SplitMix64 counter in the sim.
   Determinism is now structural, not lucky.

**Production findings (real bugs, fixed):**

4. *Coordinator cancel race* — `Manager::run`'s `select!` let the cancel arm win against a command
   already *sent* but not yet *received*, dropping it with its future: `spawn_background` work
   scheduled microseconds before teardown silently vanished (surfaced as a ~60% flake in
   `teardown_reaps_tracked_background_work_instead_of_aborting_it`). Fix: drain the channel with
   `try_recv` before the reap — the reap's own "must not race a still-applying propagation"
   contract, extended to the command buffer. 10/10 after, was 2/5 before.
5. *One-sided blackhole anchoring* — **upstream behaviour, faithfully inherited, recorded here so
   it is not re-discovered**: when a path failure tears one direction but not the other (or a
   re-discovery race lets one side re-export first), the surviving side's `request_arc` is dropped
   with "already exported here (dest never told)" — `neighborhood.vala:497-500` — and the losing
   side re-requests into the drop every `PENDING_ARC_TTL`, forever. An idle mesh has no data-plane
   traffic to kill the anchored arc. `sustained_blackhole` pins the real contract (at least one
   direction rebuilds); the gap stays visible in that test's comment. Fixing it means a protocol
   change (a re-ack), deliberately not taken here.

**Production finding 6 (seed 12, fixed): debounced bad-link retry lost wakeup.**

`seeded_runs` seed 12 stalled in 2 of 12 fresh processes. Both endpoints of the 0↔2 pair showed
`Established` neighbourhood arcs while their selected routes to each other stayed at indirect cost
20 instead of direct cost 10. Ordered traces proved the sequence: the first bad-link retry added a
fresh qspn arc, that arc failed inside the 500 ms debounce window, and `retry_removed_arc` returned
without preserving a later retry. The physical link stayed up, so no subsequent `ArcAdded` supplied
another wakeup.

The retry now uses Tokio's monotonic clock, preserves the original debounce deadline, coalesces one
trailing request per link in the steady-state loop, and re-arms after an `add_arc` error. Physical
link removal and generation adoption discard stale requests. QSPN event subscriptions precede
monitor startup, diagnostic collectors record and survive channel lag, and the focused regression
covers both the original lost wakeup and recovery after an injected trailing `add_arc` failure.
Final verification: 12 of 12 fresh seeded-sweep processes passed with the existing assertions and
400 virtual-second convergence budget unchanged.

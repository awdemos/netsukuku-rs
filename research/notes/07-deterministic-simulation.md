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
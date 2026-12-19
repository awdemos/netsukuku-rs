// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Deterministic simulation tests — `research/notes/07-deterministic-simulation.md`.
//!
//! Every test here runs on a `current_thread` + `start_paused` tokio runtime:
//! one cooperative scheduler, one virtual clock, a seeded PRNG steering every
//! delivery decision. A run is reproducible to the millisecond, and ten virtual
//! minutes of mesh history cost microseconds of wall clock. That is the whole
//! point: the failure classes the real-time tiers cannot express as *inputs*
//! (sustained blackholes, 2% loss, duplicate frames, arrival-order churn) are
//! ordinary test parameters here.

#[path = "sim/harness.rs"]
mod harness;
#[path = "sim/invariants.rs"]
mod invariants;
#[path = "sim/medium.rs"]
mod medium;
#[path = "sim/prng.rs"]
mod prng;

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use harness::{SimNode, spawn_node, wait_until};
use medium::{LinkPolicy, Medium};
use ntk_netlink::Operation;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

const DOMAIN: &str = "eth0";
// Past `PENDING_ARC_TTL` (180 s): under loss, a stuck `Discovered` arc only
// recovers via the manager's stale-pending reap, so anything shorter judges
// the mesh mid-recovery-stall rather than mid-convergence. Virtual time makes
// the width cheap.
const CONVERGE: Duration = Duration::from_secs(400);

#[derive(Default)]
struct TraceCapture(std::sync::Mutex<Vec<String>>);

#[derive(Default)]
struct TraceVisitor(String);

impl Visit for TraceVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        write!(self.0, "{}={value:?}", field.name()).unwrap();
    }
}

impl TraceCapture {
    fn events(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl Subscriber for TraceCapture {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        matches!(metadata.target(), "ntkd::sim_trace" | "ntk_qspn::events")
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = TraceVisitor::default();
        event.record(&mut visitor);
        self.0.lock().unwrap().push(visitor.0);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct ArcEventLog {
    events: Vec<String>,
    lagged: u64,
}

async fn collect_arc_events(
    mut rx: tokio::sync::broadcast::Receiver<ntk_qspn::QspnEvent>,
    log: Arc<std::sync::Mutex<ArcEventLog>>,
) {
    loop {
        match rx.recv().await {
            Ok(ev) => {
                let text = format!("{ev:?}");
                if text.contains("Arc") || text.contains("arc") {
                    log.lock().unwrap().events.push(text);
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                log.lock().unwrap().lagged += missed;
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Brings up `n` nodes on one shared domain with `policy` applied to every
/// node's inbound deliveries, and waits for full convergence.
async fn mesh(n: u32, seed: u64, policy: LinkPolicy) -> Vec<SimNode> {
    mesh_with(n, seed, policy).await.0
}

/// [`mesh`], but hands the medium back so tests can pull the network out from
/// under the running mesh — the input no real-time tier can express.
async fn mesh_with(n: u32, seed: u64, policy: LinkPolicy) -> (Vec<SimNode>, Arc<Medium>) {
    mesh_with_trace(n, seed, policy, None).await
}

async fn mesh_with_trace(
    n: u32,
    seed: u64,
    policy: LinkPolicy,
    trace: Option<&TraceCapture>,
) -> (Vec<SimNode>, Arc<Medium>) {
    let medium = Arc::new(Medium::new(seed));
    for idx in 0..n {
        medium.set_policy(idx as u8, policy.clone());
    }
    let mut nodes = Vec::with_capacity(n as usize);
    let mut qspn_event_receivers = Vec::with_capacity(n as usize);
    for idx in 0..n {
        let (node, qspn_events) = spawn_node(idx, &[DOMAIN], &medium).await;
        nodes.push(node);
        qspn_event_receivers.push(qspn_events);
    }
    // Capture the qspn arc lifecycle per node — the failure dump below needs
    // to distinguish "never added" from "added then silently withdrawn".
    // Receivers are obtained by `spawn_node` before monitoring starts.
    let arc_events: Vec<Arc<std::sync::Mutex<ArcEventLog>>> = qspn_event_receivers
        .into_iter()
        .map(|rx| {
            let log = Arc::new(std::sync::Mutex::new(ArcEventLog::default()));
            tokio::spawn(collect_arc_events(rx, log.clone()));
            log
        })
        .collect();
    // Convergence means *routing*, not arcs: an arc reaches Established the
    // instant negotiation resolves, so an arcs-only predicate is true before a
    // single monitor tick has run. Wait for full cost agreement (every node
    // knows every other position, all agreeing) — that needs the monitor to
    // sample cost, the ArcAdded event to reach the daemon, and the ETP
    // exchanges to settle, i.e. real virtual time has passed.
    let converged = wait_until(
        || {
            nodes.iter().all(|node| {
                node.neighborhood
                    .snapshot()
                    .borrow()
                    .iter()
                    .filter(|a| a.state == ntk_neighborhood::ArcState::Established)
                    .count()
                    == nodes.len() - 1
            }) && invariants::fully_converged(&nodes)
        },
        CONVERGE,
    )
    .await;
    let cost_dump: CostDump = nodes
        .iter()
        .map(|node| {
            (
                node.idx as u32,
                (0..n)
                    .map(|pos| (pos, harness::cost_at(&node.qspn().snapshot(), pos)))
                    .collect(),
            )
        })
        .collect();
    let event_dump: Vec<(u32, u64, Vec<String>)> = nodes
        .iter()
        .zip(&arc_events)
        .map(|(node, log)| {
            let guard = log.lock().unwrap();
            let tail = &guard.events[guard.events.len().saturating_sub(14)..];
            (node.idx as u32, guard.lagged, tail.to_vec())
        })
        .collect();
    let trace_dump = trace.map(TraceCapture::events);
    assert!(
        converged,
        "mesh of {n} never converged (seed {seed}); costs: {cost_dump:?}; arc events: {event_dump:?}; arc states: {:?}; ordered trace: {trace_dump:?}",
        nodes
            .iter()
            .map(|node| {
                let s = node.neighborhood.snapshot();
                (
                    node.idx,
                    s.borrow()
                        .iter()
                        .map(|a| (a.neighbour_mac.clone(), format!("{:?}", a.state)))
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>()
    );
    (nodes, medium)
}

fn main_table_routes(nodes: &[SimNode]) -> Vec<Operation> {
    nodes
        .iter()
        .flat_map(|node| node.kernel.operations().into_iter())
        .filter(|op| match op {
            Operation::AddRoute(spec) | Operation::ChangeRoute(spec) => {
                spec.table != CAPABILITY_PROBE_TABLE
            }
            Operation::RemoveRoute(key) => key.table != CAPABILITY_PROBE_TABLE,
            _ => false,
        })
        .collect()
}

/// The *live* main-table route set: the op log is append-only, so its length
/// can never express a withdrawal — fold it instead. `(node, destination,
/// table)` for every route currently installed.
fn live_main_routes(nodes: &[SimNode]) -> Vec<(u32, String, u32)> {
    let mut live: Vec<(u32, String, u32)> = Vec::new();
    for node in nodes {
        for op in node.kernel.operations() {
            match op {
                Operation::AddRoute(spec) | Operation::ChangeRoute(spec) => {
                    if spec.table != CAPABILITY_PROBE_TABLE {
                        let key = (node.idx as u32, spec.destination.to_string(), spec.table);
                        if let Some(pos) = live.iter().position(|e| *e == key) {
                            live.remove(pos);
                        }
                        live.push(key);
                    }
                }
                Operation::RemoveRoute(key) => {
                    if key.table != CAPABILITY_PROBE_TABLE
                        && let Some(pos) = live.iter().position(|e| {
                            *e == (node.idx as u32, key.destination.to_string(), key.table)
                        })
                    {
                        live.remove(pos);
                    }
                }
                _ => {}
            }
        }
    }
    live
}

const CAPABILITY_PROBE_TABLE: u32 = 0xFFFF_FFF0;

/// Per-node cost vectors, for convergence-failure diagnostics.
type CostDump = Vec<(u32, Vec<(u32, Option<ntk_common::Cost>)>)>;

#[tokio::test(flavor = "current_thread")]
async fn arc_event_collector_records_lagged_and_keeps_collecting() {
    let (tx, rx) = tokio::sync::broadcast::channel(2);
    let log = Arc::new(std::sync::Mutex::new(ArcEventLog::default()));
    let collector = tokio::spawn(collect_arc_events(rx, log.clone()));

    for arc in 1..=4 {
        tx.send(ntk_qspn::QspnEvent::ArcRemoved {
            arc: ntk_qspn::ArcId::from(arc),
            bad_link: true,
        })
        .unwrap();
    }
    drop(tx);
    collector.await.unwrap();

    let log = log.lock().unwrap();
    assert_eq!(log.lagged, 2);
    assert_eq!(
        log.events,
        (3..=4)
            .map(|arc| {
                format!(
                    "{:?}",
                    ntk_qspn::QspnEvent::ArcRemoved {
                        arc: ntk_qspn::ArcId::from(arc),
                        bad_link: true,
                    }
                )
            })
            .collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------------------------
// Increment 1 — parity: the simulation harness reproduces what the real-time
// medium proves, with clean links.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn clean_link_converges_and_installs_routes() {
    let nodes = mesh(2, 1, LinkPolicy::default()).await;
    invariants::assert_all_arcs_established(&nodes, "clean");
    invariants::assert_loop_free(&nodes, "clean");
    invariants::assert_no_duplicate_arcs(&nodes, "clean");
    invariants::assert_costs_agree(&nodes, "clean");
    assert!(
        !main_table_routes(&nodes).is_empty(),
        "converged mesh must have installed at least one main-table route; node0 ops: {:?}; node0 qspn: {:?}",
        nodes[0].kernel.operations(),
        nodes[0].qspn().snapshot()
    );
}

// ---------------------------------------------------------------------------------------------
// Increment 2 — lossy links converge, then go *quiet*: the stability invariant.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn lossy_link_converges_then_ten_virtual_minutes_of_zero_churn() {
    let nodes = mesh(
        3,
        7,
        LinkPolicy {
            rtt_ms: 3,
            jitter_ms: 5,
            // 2‰, not 2%: the sim compresses the monitor cadence to 1-3 ms so
            // a 600 s soak still covers ~300k ticks, and at 2% loss three
            // consecutive lost nops (the 79df140 teardown contract) happen
            // often enough to re-converge the mesh several times — churn the
            // invariant must not judge. At 2‰ the drops are still plentiful
            // (hundreds of frames, exercising retransmission) while a full
            // triple-loss is vanishingly rare per tick. Production's 28-30 s
            // cadence has the same *ratio* problem inverted; keep the
            // soak's meaning, not its arithmetic.
            loss_permille: 2,
            call_timeout_ms: 80,
            ..Default::default()
        },
    )
    .await;
    invariants::assert_all_arcs_established(&nodes, "lossy");
    invariants::assert_costs_agree(&nodes, "lossy");

    let before = main_table_routes(&nodes);
    // Ten virtual minutes of steady state. Any route rewrite in there is churn:
    // a healthy mesh with a lossy link retransmits, it does not re-converge.
    tokio::time::sleep(Duration::from_secs(600)).await;
    let after = main_table_routes(&nodes);
    assert_eq!(
        before,
        after,
        "steady-state mesh issued {} netlink operations over 10 virtual minutes — churn, not stability",
        after.len() - before.len()
    );
    invariants::assert_all_arcs_established(&nodes, "lossy-after-soak");
    invariants::assert_loop_free(&nodes, "lossy-after-soak");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn duplicate_frames_are_survivable() {
    let nodes = mesh(
        3,
        11,
        LinkPolicy {
            dup_permille: 500,
            call_timeout_ms: 80,
            ..Default::default()
        },
    )
    .await;
    invariants::assert_all_arcs_established(&nodes, "dup");
    invariants::assert_no_duplicate_arcs(&nodes, "dup");
    invariants::assert_costs_agree(&nodes, "dup");
    invariants::assert_loop_free(&nodes, "dup");
}

// ---------------------------------------------------------------------------------------------
// Increment 2 — the blackhole contracts (the 79df140 tolerance, tested as a
// system property rather than a unit one).
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn sustained_blackhole_tears_the_arc_down_and_recovers() {
    let (nodes, medium) = mesh_with(
        2,
        3,
        LinkPolicy {
            call_timeout_ms: 50,
            ..Default::default()
        },
    )
    .await;
    let routes_before = live_main_routes(&nodes).len();

    // 400 virtual ms of total loss in *both* directions: at a 50 ms call
    // grant and a 1-3 ms monitor tick, three consecutive timeouts land well
    // inside the window — the arc must die (sustained ambiguity is
    // indistinguishable from death, by design; this is `79df140`'s contract,
    // tested as a system property).
    //
    // Both directions, because that is what a real path failure looks like —
    // and because the protocol deliberately cannot heal a *one-sided* blackhole:
    // the surviving direction's `request_arc` is dropped with "already exported
    // here (dest never told)" (upstream-faithful), so the intact side anchors
    // the pair and the dead side re-requests into the drop every
    // PENDING_ARC_TTL. Observed in this harness before the both-directions
    // fix; the asymmetry is a property, not a bug — do not "fix" it here.
    medium.blackhole(0, 400);
    let torn = wait_until(
        || live_main_routes(&nodes).len() < routes_before,
        Duration::from_secs(2),
    )
    .await;
    assert!(
        torn,
        "a 400 ms sustained blackhole must tear the arc down and withdraw its route"
    );

    // When the window lifts, the mesh re-discovers and *at least one*
    // direction re-establishes. It cannot be "both": simultaneous
    // re-discovery is a race, and the loser's `request_arc` hits the winner's
    // already-exported arc, which upstream deliberately ignores —
    // `neighborhood.vala:497-500`: `if (new_arc.exported) return; // ignore
    // call. I already have the arc that this message would add.` — "dest never
    // told", so the losing side re-requests into the drop every
    // PENDING_ARC_TTL, forever. That is an upstream liveness gap (an idle mesh
    // has no data-plane traffic to kill the anchored arc), faithfully inherited
    // by this port; the harness pins the *real* contract here, and the gap
    // stays visible in this comment until the protocol grows a re-ack. Do not
    // "fix" the test by waiting longer — the loser never recovers on its own.
    let rebuilt = wait_until(
        || {
            nodes.iter().any(|node| {
                node.neighborhood
                    .snapshot()
                    .borrow()
                    .iter()
                    .any(|a| a.state == ntk_neighborhood::ArcState::Established)
            })
        },
        Duration::from_secs(30),
    )
    .await;
    assert!(
        rebuilt,
        "at least one direction must re-establish after the blackhole lifts"
    );
    // The winning side's view is loop-free; cost agreement is *not* asserted
    // here — the anchored loser knows nothing, and `assert_costs_agree`
    // requires universal knowledge by design.
    invariants::assert_loop_free(&nodes, "post-blackhole");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn brief_blackhole_keeps_the_arc_and_the_mesh_quiet() {
    let (nodes, medium) = mesh_with(
        2,
        5,
        LinkPolicy {
            call_timeout_ms: 50,
            ..Default::default()
        },
    )
    .await;
    let before = main_table_routes(&nodes);

    // 20 virtual ms — shorter than one call grant. The tolerance's whole
    // purpose: a brief gap must not churn a healthy mesh.
    medium.blackhole(1, 20);
    tokio::time::sleep(Duration::from_secs(5)).await;

    assert_eq!(
        before,
        main_table_routes(&nodes),
        "a 20 ms gap must not issue a single netlink operation"
    );
    invariants::assert_all_arcs_established(&nodes, "post-brief-blackhole");
}

// ---------------------------------------------------------------------------------------------
// Increment 3 — seeded sweeps: the invariants hold across delivery histories.
// ---------------------------------------------------------------------------------------------

#[test]
fn seeded_runs_hold_the_invariants() {
    for seed in 0..16u64 {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(seeded_scenario(seed));
    }
}

async fn seeded_scenario(seed: u64) {
    let trace = Arc::new(TraceCapture::default());
    let _guard = tracing::subscriber::set_default(trace.clone());
    // Policy parameters derived from the seed — a spread of link personalities,
    // not a fixed one repeated.
    let mut rng = prng::Prng::new(seed.wrapping_mul(0x5DEE_CE66).wrapping_add(1));
    let policy = LinkPolicy {
        rtt_ms: rng.below(10),
        jitter_ms: rng.below(10),
        loss_permille: rng.below(50) as u16,
        dup_permille: rng.below(20) as u16,
        call_timeout_ms: 60 + rng.below(60),
    };
    let nodes = mesh_with_trace(3, seed, policy, Some(&trace)).await.0;
    let context = &format!("seed {seed}; ordered trace: {:?}", trace.events());
    invariants::assert_all_arcs_established(&nodes, context);
    invariants::assert_loop_free(&nodes, context);
    invariants::assert_no_duplicate_arcs(&nodes, context);
    invariants::assert_costs_agree(&nodes, context);
}

/// A pair torn down under sustained loss must rebuild its *direct* route when
/// the link heals — regression cover for the seed-12 sim finding (a 0<->2 arc
/// stranded on the indirect cost for the whole convergence window in one
/// per-process ordering; see `research/notes/07-deterministic-simulation.md`).
/// Loss-free variant passes too; the loss parameters are seed 12's, kept so
/// the ETP-timeout/retry interaction is in the exercised path.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn torn_pair_rebuilds_its_direct_route_after_heal() {
    let policy = LinkPolicy {
        rtt_ms: 7,
        jitter_ms: 6,
        loss_permille: 22,
        dup_permille: 13,
        call_timeout_ms: 118,
    };
    let (nodes, medium) = mesh_with(3, 12, policy).await;
    let direct = |a: u32, b: u32| harness::cost_at(&nodes[a as usize].qspn().snapshot(), b);
    assert_eq!(
        direct(0, 2),
        Some(ntk_common::Cost::Finite(10)),
        "pre-blackhole: 0->2 direct"
    );

    medium.blackhole(0, 600);
    medium.blackhole(2, 600);
    let torn = wait_until(
        || live_main_routes(&nodes).len() < 6,
        Duration::from_secs(5),
    )
    .await;
    assert!(torn, "0<->2 must tear down under sustained loss");

    let rebuilt = wait_until(
        || direct(0, 2) == Some(ntk_common::Cost::Finite(10)),
        CONVERGE,
    )
    .await;
    assert!(
        rebuilt,
        "direct cost must return after the link heals; costs now: 0->2={:?} 2->0={:?}",
        direct(0, 2),
        direct(2, 0)
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn debounced_bad_link_failure_recovers_after_trailing_add_error() {
    let trace = Arc::new(TraceCapture::default());
    let _guard = tracing::subscriber::set_default(trace.clone());
    let medium = Arc::new(Medium::new(12));
    for idx in 0..2 {
        medium.set_policy(idx, LinkPolicy::default());
    }
    let (node0, mut qspn_events) = spawn_node(0, &[DOMAIN], &medium).await;
    let (node1, _) = spawn_node(1, &[DOMAIN], &medium).await;
    let nodes = vec![node0, node1];
    let converged = wait_until(
        || {
            nodes.iter().all(|node| {
                node.neighborhood
                    .snapshot()
                    .borrow()
                    .iter()
                    .filter(|arc| arc.state == ntk_neighborhood::ArcState::Established)
                    .count()
                    == 1
            }) && invariants::fully_converged(&nodes)
        },
        CONVERGE,
    )
    .await;
    assert!(converged, "the clean two-node mesh must converge first");

    // Close qspn's independent 250 ms gather-debounce window so arc_changed
    // below starts its failing gather immediately.
    tokio::time::advance(Duration::from_millis(300)).await;
    let current = nodes[0].qspn().current_arcs().await.unwrap();
    let [first] = current.as_slice() else {
        panic!("expected one initial qspn arc, got {current:?}");
    };
    let first = *first;
    let link = nodes[0]
        .started
        .running
        .registry
        .all()
        .first()
        .expect("the physical link must be registered")
        .id;

    for idx in 0..2 {
        medium.set_policy(
            idx,
            LinkPolicy {
                call_timeout_ms: 40,
                ..Default::default()
            },
        );
    }
    medium.blackhole(1, 5_000);
    nodes[0]
        .qspn()
        .arc_changed(first, ntk_common::Cost::Finite(10))
        .await
        .unwrap();
    let first_removed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match qspn_events.recv().await {
                Ok(ntk_qspn::QspnEvent::ArcRemoved {
                    arc,
                    bad_link: true,
                }) => {
                    break (arc, tokio::time::Instant::now());
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("qspn event stream closed before the first bad-link removal")
                }
            }
        }
    })
    .await
    .expect("the original bad-link removal must arrive inside the fixture budget");
    assert_eq!(first_removed.0, first, "the original arc must fail first");

    // Let the immediate retry start its fetch under the blackhole, then heal. That
    // in-flight fetch still times out, while the next Neighborhood NOP succeeds.
    let retry_started = wait_until(
        || {
            nodes[0]
                .started
                .running
                .registry
                .all()
                .first()
                .and_then(|entry| entry.qspn_arc)
                .is_some_and(|arc| arc != first)
        },
        Duration::from_secs(1),
    )
    .await;
    assert!(
        retry_started,
        "the first bad-link event must retry immediately"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    medium.blackhole(1, 0);

    let second_removed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match qspn_events.recv().await {
                Ok(ntk_qspn::QspnEvent::ArcRemoved {
                    arc,
                    bad_link: true,
                }) => {
                    break (arc, tokio::time::Instant::now());
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("qspn event stream closed before the second bad-link removal")
                }
            }
        }
    })
    .await
    .expect("the retry's bad-link removal must arrive inside the fixture budget");
    let removed = [first_removed, second_removed];
    assert_ne!(
        removed[1].0, first,
        "the immediate retry must use a new arc"
    );
    let retry_at = removed[0].1 + Duration::from_millis(500);
    assert!(
        removed[1].1 < retry_at,
        "the second failure must exercise the debounce window: {removed:?}"
    );
    let second = removed[1].0.as_u32();
    assert!(
        nodes[0]
            .neighborhood
            .snapshot()
            .borrow()
            .iter()
            .any(|arc| arc.state == ntk_neighborhood::ArcState::Established),
        "the physical link must survive the two qspn failures"
    );

    assert!(nodes[0].qspn().current_arcs().await.unwrap().is_empty());
    nodes[0].started.running.fail_next_bad_link_add_arc();

    let remaining = retry_at.saturating_duration_since(tokio::time::Instant::now());
    assert!(remaining >= Duration::from_millis(1));
    tokio::time::advance(remaining - Duration::from_millis(1)).await;
    assert!(
        nodes[0].qspn().current_arcs().await.unwrap().is_empty(),
        "the trailing retry must not run before the original deadline"
    );

    tokio::time::advance(Duration::from_millis(1)).await;
    let trailing_failed = wait_until(
        || {
            trace.events().iter().any(|event| {
                event.contains("outcome=\"add_arc_failed\"")
                    && event.contains(&format!("arc={second}"))
            })
        },
        Duration::from_secs(1),
    )
    .await;
    assert!(
        trailing_failed,
        "the first trailing attempt must hit the injected add_arc error: {:?}",
        trace.events()
    );
    assert!(nodes[0].qspn().current_arcs().await.unwrap().is_empty());

    tokio::time::advance(Duration::from_millis(500)).await;
    let retried = wait_until(
        || {
            nodes[0]
                .started
                .running
                .registry
                .all()
                .first()
                .and_then(|entry| entry.qspn_arc)
                .is_some_and(|arc| arc != removed[1].0)
        },
        Duration::from_secs(1),
    )
    .await;
    assert!(
        retried,
        "a later trailing attempt must recover from the add_arc error"
    );
    let trailing_entry = nodes[0]
        .started
        .running
        .registry
        .all()
        .first()
        .cloned()
        .expect("the trailing retry must retain the physical registry entry");
    let third = trailing_entry
        .qspn_arc
        .expect("the trailing retry must register its arc");
    assert_eq!(
        trailing_entry.id, link,
        "recovery must use the original physical link, not teardown and rediscovery"
    );
    assert_ne!(third, first);
    assert_ne!(third, removed[1].0);
    assert_eq!(nodes[0].qspn().current_arcs().await.unwrap(), vec![third]);

    let rebuilt = wait_until(
        || harness::cost_at(&nodes[0].qspn().snapshot(), 1) == Some(ntk_common::Cost::Finite(10)),
        Duration::from_secs(1),
    )
    .await;
    assert!(rebuilt, "the trailing arc must restore the direct route");
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(
        nodes[0].qspn().current_arcs().await.unwrap(),
        vec![third],
        "the healed link must not grow duplicate arcs or further retries"
    );

    let third_raw = third.as_u32();
    let successful_trailing_retries = trace
        .events()
        .iter()
        .filter(|event| {
            event.contains("outcome=\"success\"")
                && event.contains(&format!("arc={second}"))
                && event.contains(&format!("new_arc={third_raw}"))
        })
        .count();
    assert_eq!(
        successful_trailing_retries,
        1,
        "the quiet window must contain exactly one successful trailing retry for {second}->{third_raw}: {:?}",
        trace.events()
    );
    assert!(
        trace.events().iter().any(|event| {
            event.contains("outcome=\"debounce_refused\"")
                && event.contains(&format!("arc={second}"))
        }),
        "the second removal must reach retry_removed_arc during debounce: {:?}",
        trace.events()
    );
}

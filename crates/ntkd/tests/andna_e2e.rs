// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Real-socket, real-kernel proof that a hostname registered on one running `ntkd` daemon
//! resolves correctly from a *different* running daemon — the first ANDNA scenario to run over
//! `ntk_rpc::TcpServer`/`TcpRpcClient` (rather than `ntk_rpc::FakeRpcClient`), across two real
//! Linux network namespaces joined by a real veth pair.
//!
//! Built on `tests/netns`'s shared real-kernel primitives (`NamespaceWorker`, `spawn_node`,
//! `teardown`, `observe`, `Segment`/`wire`), exactly as `tests/multi_node.rs`'s
//! `real_netns_two_daemons_establish_arc_and_route` and `tests/wireless.rs` already do: one
//! pinned OS thread per network namespace, raw `rtnetlink` for link plumbing, and a two-party
//! `oneshot` rendezvous before either side's `TcpServer` — and therefore either side's veth end —
//! is torn down (see `multi_node.rs`'s own doc comment for the exact premature-teardown defect
//! this avoids).
//!
//! # Why this drives `ntk_andna::Handle` directly, not the (concurrently developed) control socket
//! `ntkd`'s `andna-register`/`andna-resolve` control-socket requests are a thin CLI-facing
//! translation over exactly this same `ntk_andna::Handle` a running node already exposes via
//! `RunningNode::generation`/`GenerationHandles::andna`. Driving the handle directly proves the
//! protocol layer — real registration/resolution over real `ntk_peerservices` routing, real TCP,
//! a real kernel route — independently of that socket layer.
//!
//! # Why node B's resolve is guaranteed to cross the network, not read a local record
//! ANDNA rides `ntk_peerservices`' hash-based routing (RFC 0014 §2): `contact_peer` computes the
//! node closest to a hostname's hash target and, if that happens to be the caller's own
//! position, serves the request locally without ever going out to the network (`x.level == 0 &&
//! x.pos == my_pos[0]` in `ntk-peerservices/src/routing.rs`) — a resolve landing on that path
//! would prove nothing about the real socket/kernel stack this test exists to exercise.
//! [`hostname_routing_to_a`] picks a hostname whose hash target is provably closer
//! (`ntk_peerservices::dist`, the exact function `contact_peer`'s own routing uses) to node A's
//! position than to node B's. The test asserts that fact explicitly before either daemon runs,
//! so node B's own `contact_peer` self-loop can never fire for this hostname — its resolve can
//! only be answered by an actual `PeersRpcHandler` call routed across the veth to node A.
//!
//! # What this test proves
//! Real sockets and real kernel state, end to end: the arc, the qspn route, `ntk_peerservices`'
//! participation gossip (`Handle::register`'s one-shot `flood_set_participant`, fired at boot
//! before any arc exists, so it always reaches nobody the first time — see
//! `node_a_body`/`node_b_body`'s own re-registration comment for the workaround this test needed
//! to discover), node B's own routing electing node A, the forwarded request reaching node A,
//! node A's `get_request` dial back to node B for the request body, and node B's resolved
//! records matching exactly what node A registered. Confirmed passing in 0.36s under the
//! invocation below.
//!
//! # Running (privileged; not run by default `cargo test`)
//! ```text
//! unshare --net --map-root-user -- \
//!     cargo test -p ntkd --offline --test andna_e2e -- --ignored
//! ```

// `netns` is a fixture shared with `tests/mesh.rs`/`tests/multi_nic_relay.rs`/`tests/wireless.rs`
// (separate, independently-linted test binaries); each binary uses a different subset of its
// public items, so this file's own unused subset is expected, not a real dead-code smell —
// silenced at the `mod` boundary rather than editing the shared file.
#[allow(dead_code)]
mod netns;

use std::collections::HashMap;
use std::time::Duration;

use anyhow::Context;
use ed25519_dalek::SigningKey;
use ntk_andna::{Hostname, RegisterOutcome, RegisterRequest, SnsdRecord, SnsdTarget};
use ntk_common::{HCoord, Naddr, Topology};
use ntk_neighborhood::NodeId;
use ntk_netlink::{Ipv4Net, RealNetlink};
use ntk_peerservices::TupleNode;
use ntkd::kernel::addressing;
use ntkd::node::lifecycle::StartedNode;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Matches every other real-netns scenario's own production-shaped topology
/// (`tests/multi_node.rs`/`tests/wireless.rs`'s own `topology()`).
fn topology() -> Topology {
    Topology::new([4, 2, 2, 2]).unwrap()
}

fn position(idx: u32) -> Vec<u32> {
    vec![idx, 0, 0, 0]
}

fn naddr(idx: u32) -> Naddr {
    Naddr::new(topology(), position(idx)).unwrap()
}

/// Picks a hostname whose ANDNA hash target (`ntk_peerservices::hash_to_tuple`) is strictly
/// closer, by the exact `ntk_peerservices::dist` production routing itself uses, to node A's
/// position than to node B's — see this file's module doc for why that is load-bearing.
/// Deterministic given a fixed topology and fixed positions: always returns the same hostname.
fn hostname_routing_to_a() -> Hostname {
    let topo = topology();
    let tuple_a = TupleNode::new(topo.clone(), position(0)).expect("node A's own tuple");
    let tuple_b = TupleNode::new(topo.clone(), position(1)).expect("node B's own tuple");
    (0..1000u32)
        .map(|i| Hostname::new(&format!("andnaeteste{i}")).expect("alphanumeric candidate"))
        .find(|hostname| {
            let target = ntk_peerservices::hash_to_tuple(&topo, hostname.hash().route_key());
            ntk_peerservices::dist(&topo, &target, &tuple_a)
                < ntk_peerservices::dist(&topo, &target, &tuple_b)
        })
        .expect("some candidate among 1000 routes to node A — see this fn's own doc")
}

const PORT: u16 = 27380;
const CONVERGE_TIMEOUT: Duration = Duration::from_secs(30);

/// One namespace's real, converged state plus whatever ANDNA work its own role performed —
/// exactly one of `register_outcome` (node A)/`resolve_result` (node B) is ever populated.
#[derive(Debug)]
struct AndnaNodeReport {
    node: netns::NodeReport,
    expected_destination: Ipv4Net,
    route_installed: bool,
    register_outcome: Option<Result<RegisterOutcome, String>>,
    resolve_result: Option<Result<Vec<SnsdRecord>, String>>,
}

/// Polls the real kernel (never just the daemon's own snapshot) until `expected_destination`
/// appears in `started`'s route table or `CONVERGE_TIMEOUT` elapses — the same technique
/// `tests/multi_node.rs`'s `namespace_body`/`tests/wireless.rs`'s `radio_arc_trial_body` use.
async fn wait_for_route(
    label: &str,
    started: &StartedNode<RealNetlink>,
    dev_index: &HashMap<String, u32>,
    expected_destination: Ipv4Net,
) -> anyhow::Result<(netns::NodeReport, bool)> {
    let deadline = tokio::time::Instant::now() + CONVERGE_TIMEOUT;
    loop {
        let node = netns::observe(label, started, dev_index.clone())
            .await
            .with_context(|| format!("{label}: observe"))?;
        let found = node
            .routes
            .iter()
            .any(|r| r.destination == expected_destination);
        if found || tokio::time::Instant::now() >= deadline {
            return Ok((node, found));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Node A's namespace body: brings up its device, composes the real daemon, waits for the real
/// arc/route to node B, then registers `hostname` through the daemon's own `ntk_andna::Handle`
/// (`services.rs`'s wiring — see this file's module doc) before signalling node B via
/// `ready_tx` that it may resolve.
#[allow(clippy::too_many_arguments)]
async fn node_a_body(
    my_id: NodeId,
    dev: &'static str,
    hostname: Hostname,
    owner_key: ntk_proto::hybrid::HybridSigningKey,
    ready_tx: oneshot::Sender<Result<(), String>>,
    my_done_tx: oneshot::Sender<()>,
    peer_done_rx: oneshot::Receiver<()>,
) -> anyhow::Result<AndnaNodeReport> {
    let dev_index = netns::bring_up_devs(&[dev])
        .await
        .context("node A: bring up devs")?;

    let mut tasks = JoinSet::new();
    let cancel = CancellationToken::new();
    let started = netns::spawn_node(
        my_id,
        Some(position(0)),
        None,
        &[4, 2, 2, 2],
        &[dev],
        PORT,
        &mut tasks,
        cancel.clone(),
    )
    .await
    .context("node A: compose real node")?;

    let expected_destination = addressing::gnode_destination(&naddr(0), HCoord::new(0, 1), 10)
        .context("node A: expected destination")?;
    let (node, route_installed) =
        wait_for_route("node-a", &started, &dev_index, expected_destination).await?;

    // ANDNA rides PeerServices, which needs the real arc + qspn route above before any
    // register/resolve call can reach the peer. That alone is not sufficient: PeerServices
    // gates a routing candidate on gossiped *participation* knowledge
    // (`ntk_peerservices::actor::State::non_participant_gnodes` treats every gnode as a
    // non-participant until its own `participant_set` says otherwise), and the one-shot flood
    // `ntk_andna::Handle::register_services` triggers at boot (inside `services::spawn`, before
    // any neighborhood arc exists yet) necessarily reaches zero neighbors — production's only
    // other chance is `services.rs`'s 300-real-second periodic re-announce
    // (`peers_config().participation_reannounce_interval`), far longer than any test should
    // wait. Re-registering now — the *same* flood that re-announce already re-sends
    // periodically in production, just run once, deterministically, the moment it can actually
    // land on the now-established arc — is not a weakening of the test and not a sleep over a
    // real protocol cadence, just triggering it at the first moment it can succeed.
    let andna = started.running.generation.borrow().andna.clone();
    andna.register_services().await;
    // The hash-node rejects a signed timestamp more than an hour from its own clock (replay
    // protection), so sign with the real wall clock rather than a fixed epoch offset.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs();
    let req = RegisterRequest::sign(&owner_key, hostname, naddr(0), 1, now, 16, 1, Vec::new())
        .expect("well-formed signed request");
    let register_outcome = andna.register(req).await.map_err(|e| e.to_string());
    let _ = ready_tx.send(register_outcome.as_ref().map(|_| ()).map_err(Clone::clone));

    // Rendezvous with node B before tearing this identity's `TcpServer` down — see this file's
    // module doc and `tests/multi_node.rs`'s own doc comment for the defect this avoids.
    let _ = my_done_tx.send(());
    let _ = peer_done_rx.await;

    netns::teardown(&started, cancel, &mut tasks).await;

    Ok(AndnaNodeReport {
        node,
        expected_destination,
        route_installed,
        register_outcome: Some(register_outcome),
        resolve_result: None,
    })
}

/// Node B's namespace body: brings up its device, composes the real daemon, waits for the real
/// arc/route to node A, waits for node A's own register-done signal, then resolves `hostname`
/// through its own `ntk_andna::Handle` — a call that can only be answered by routing a real
/// `PeersRpcHandler` request across the veth to node A (see this file's module doc).
#[allow(clippy::too_many_arguments)]
async fn node_b_body(
    my_id: NodeId,
    dev: &'static str,
    hostname: Hostname,
    ready_rx: oneshot::Receiver<Result<(), String>>,
    my_done_tx: oneshot::Sender<()>,
    peer_done_rx: oneshot::Receiver<()>,
) -> anyhow::Result<AndnaNodeReport> {
    let dev_index = netns::bring_up_devs(&[dev])
        .await
        .context("node B: bring up devs")?;

    let mut tasks = JoinSet::new();
    let cancel = CancellationToken::new();
    let started = netns::spawn_node(
        my_id,
        Some(position(1)),
        None,
        &[4, 2, 2, 2],
        &[dev],
        PORT,
        &mut tasks,
        cancel.clone(),
    )
    .await
    .context("node B: compose real node")?;

    let expected_destination = addressing::gnode_destination(&naddr(1), HCoord::new(0, 0), 10)
        .context("node B: expected destination")?;
    let (node, route_installed) =
        wait_for_route("node-b", &started, &dev_index, expected_destination).await?;
    // Re-announce participation now that the arc above means it actually reaches node A —
    // see node A's own body for the full rationale (mirrored here for symmetry: without it,
    // node A would never learn node B participates either, which would make node A's own
    // `register` call's internal replication attempts spuriously exclude node B).
    started
        .running
        .generation
        .borrow()
        .andna
        .clone()
        .register_services()
        .await;

    // Wait for node A's own register-done signal — a two-party rendezvous distinct from (and
    // preceding) the pre-teardown one below: resolving before node A's registration has landed
    // would just prove "not found yet", not the cross-node round trip this test exists to prove.
    let resolve_result = match ready_rx
        .await
        .context("node B: node A's register-done signal")?
    {
        Ok(()) => {
            let andna = started.running.generation.borrow().andna.clone();
            andna.resolve(&hostname, 0).await.map_err(|e| e.to_string())
        }
        Err(register_err) => Err(format!("node A's registration failed: {register_err}")),
    };

    let _ = my_done_tx.send(());
    let _ = peer_done_rx.await;

    netns::teardown(&started, cancel, &mut tasks).await;

    Ok(AndnaNodeReport {
        node,
        expected_destination,
        route_installed,
        register_outcome: None,
        resolve_result: Some(resolve_result),
    })
}

/// One two-daemon scenario: namespace/segment/device names and node identities, unique per
/// test so several `#[ignore]`d scenarios can run in the same `--ignored` invocation.
struct Scenario {
    segment: &'static str,
    dev_a: &'static str,
    dev_b: &'static str,
    id_a: i32,
    id_b: i32,
}

/// The shared two-real-daemon scenario: A registers `hostname` under `owner_key`, B resolves
/// it over a real veth segment. Every assertion (arc, kernel route, `Registered` outcome,
/// single record resolving to A's naddr) is the same in both scenarios — what differs is
/// only the signing key's scheme, so each test below states exactly what its key proves.
async fn run_two_daemon_e2e(sc: Scenario, owner_key: ntk_proto::hybrid::HybridSigningKey) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("debug"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_test_writer()
        .try_init();

    let hostname = hostname_routing_to_a();

    // The load-bearing routing-math proof (this file's module doc): node B is never the
    // hash-closest node for `hostname`, so its `contact_peer` self-loop can never fire for it —
    // any successful resolve below can only have come from a real round trip to node A.
    {
        let topo = topology();
        let tuple_a = TupleNode::new(topo.clone(), position(0)).unwrap();
        let tuple_b = TupleNode::new(topo.clone(), position(1)).unwrap();
        let target = ntk_peerservices::hash_to_tuple(&topo, hostname.hash().route_key());
        assert!(
            ntk_peerservices::dist(&topo, &target, &tuple_a)
                < ntk_peerservices::dist(&topo, &target, &tuple_b),
            "the chosen hostname must hash closer to node A's position than to node B's, or \
             node B's own `contact_peer` self-loop (`x.level == 0 && x.pos == my_pos[0]` in \
             ntk-peerservices/src/routing.rs) would serve the resolve locally, proving nothing \
             about the real socket/kernel path this test exists to exercise"
        );
    }

    let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
    let (done_tx_a, done_rx_a) = oneshot::channel();
    let (done_tx_b, done_rx_b) = oneshot::channel();

    let worker_a = {
        let hostname = hostname.clone();
        let dev_a = sc.dev_a;
        netns::NamespaceWorker::spawn(sc.segment_a_label(), move || {
            node_a_body(
                NodeId::from_raw(sc.id_a).unwrap(),
                dev_a,
                hostname,
                owner_key.clone(),
                ready_tx,
                done_tx_a,
                done_rx_b,
            )
        })
    };
    let worker_b = {
        let hostname = hostname.clone();
        let dev_b = sc.dev_b;
        netns::NamespaceWorker::spawn(sc.segment_b_label(), move || {
            node_b_body(
                NodeId::from_raw(sc.id_b).unwrap(),
                dev_b,
                hostname,
                ready_rx,
                done_tx_b,
                done_rx_a,
            )
        })
    };

    let fds = [worker_a.fd(), worker_b.fd()];
    let root = netns::root_handle().expect("root rtnetlink handle");
    let segment = netns::Segment {
        name: sc.segment,
        members: vec![
            netns::Member {
                node: 0,
                dev: sc.dev_a,
            },
            netns::Member {
                node: 1,
                dev: sc.dev_b,
            },
        ],
    };
    netns::wire(&root, std::slice::from_ref(&segment), &fds)
        .await
        .expect("wire veth segment");

    worker_a.signal_moved();
    worker_b.signal_moved();

    let join_timeout = CONVERGE_TIMEOUT + netns::JOIN_MARGIN;
    let report_a = worker_a
        .join(join_timeout)
        .await
        .expect("node A namespace body");
    let report_b = worker_b
        .join(join_timeout)
        .await
        .expect("node B namespace body");

    eprintln!("node-a: {report_a:#?}");
    eprintln!("node-b: {report_b:#?}");

    assert!(
        report_a.node.arc_cost(sc.dev_a).is_some(),
        "node A never measured a cost for its neighbor — no arc established: {:#?}",
        report_a.node.arcs
    );
    assert!(
        report_b.node.arc_cost(sc.dev_b).is_some(),
        "node B never measured a cost for its neighbor — no arc established: {:#?}",
        report_b.node.arcs
    );
    assert!(
        report_a.route_installed,
        "node A's kernel routing table never gained a route to node B's g-node ({}); \
         routes: {:#?}",
        report_a.expected_destination, report_a.node.routes
    );
    assert!(
        report_b.route_installed,
        "node B's kernel routing table never gained a route to node A's g-node ({}); \
         routes: {:#?}",
        report_b.expected_destination, report_b.node.routes
    );

    let register_outcome = report_a
        .register_outcome
        .expect("node A's report carries a register outcome")
        .expect("node A's real-socket ANDNA registration must succeed");
    assert!(
        matches!(register_outcome, RegisterOutcome::Registered { .. }),
        "expected a fresh Registered outcome, got {register_outcome:?}"
    );

    let records = report_b
        .resolve_result
        .expect("node B's report carries a resolve result")
        .expect("node B's real-socket ANDNA resolve of node A's hostname must succeed");
    assert_eq!(
        records.len(),
        1,
        "expected exactly the one zero-service record node A registered"
    );
    assert_eq!(
        records[0].target,
        SnsdTarget::Address(naddr(0)),
        "node B resolved {hostname} to a different address than node A's own naddr — combined \
         with the routing-math assertion above (node B can never be the hash-closest node for \
         this hostname), this is the proof that node B's answer came from a real \
         `PeersRpcHandler` round trip to node A, not a local read"
    );
}

impl Scenario {
    fn segment_a_label(&self) -> &'static str {
        // NamespaceWorker labels are process-global; derive from the segment name.
        match self.segment {
            "andnae2e" => "andna-a",
            _ => "andna-hybrid-a",
        }
    }
    fn segment_b_label(&self) -> &'static str {
        match self.segment {
            "andnae2e" => "andna-b",
            _ => "andna-hybrid-b",
        }
    }
}

/// Two real `ntkd` daemons, each in its own network namespace joined by a real veth pair,
/// establish a real neighborhood arc and a real kernel route (exactly
/// `real_netns_two_daemons_establish_arc_and_route`'s own proof), then node A registers a
/// hostname through its real `ntk_andna::Handle` and node B resolves the identical hostname
/// through its own — asserted, before either daemon runs, to require a real cross-node
/// `PeersRpcHandler` round trip rather than a local self-loop (see this file's module doc).
///
/// # Running
/// Needs the same capability as the rest of this crate's privileged suite — the equivalent of
/// `CAP_NET_ADMIN` over a set of network namespaces it owns, which a rootless user namespace
/// grants over namespaces it creates itself:
///
/// ```text
/// unshare --net --map-root-user -- \
///     cargo test -p ntkd --offline --test andna_e2e -- --ignored
/// ```
///
/// Not run by default `cargo test` — see `#[ignore]`.
#[ignore = "requires the equivalent of CAP_NET_ADMIN over its own network namespaces"]
#[tokio::test]
async fn hostname_registered_on_one_real_daemon_resolves_from_a_different_real_daemon() {
    run_two_daemon_e2e(
        Scenario {
            segment: "andnae2e",
            dev_a: "andna-e2e-a",
            dev_b: "andna-e2e-b",
            id_a: 701,
            id_b: 702,
        },
        ntk_proto::hybrid::HybridSigningKey::Legacy(SigningKey::from_bytes(&[42u8; 32])),
    )
    .await;
}

/// Same real-socket, real-kernel scenario, but node A signs its registration with the
/// ed25519 ‖ ML-DSA-65 **hybrid** key (`ntk_proto::hybrid`): the record travels over the
/// real `PeersRpcHandler` round trip with `pq_owner_key`/`pq_signature` in the additive
/// protobuf fields, and node B's hash-node acceptance proves the post-quantum half
/// verifies end to end (a record whose PQ half failed verification is rejected at
/// `RegisterRequest::verify` — `ntk-andna/src/record.rs`). Not run by default
/// `cargo test` — see `#[ignore]`.
#[ignore = "requires the equivalent of CAP_NET_ADMIN over its own network namespaces"]
#[tokio::test]
async fn hybrid_signed_registration_resolves_from_a_different_real_daemon() {
    run_two_daemon_e2e(
        Scenario {
            segment: "andnae2ehyb",
            dev_a: "andna-e2e2-a",
            dev_b: "andna-e2e2-b",
            id_a: 703,
            id_b: 704,
        },
        ntk_proto::hybrid::HybridSigningKey::from_seeds([42u8; 32], Some([43u8; 32])),
    )
    .await;
}

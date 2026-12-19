// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Node composition for the simulation harness — the same real-code stack as
//! `tests/multi_node.rs`' `spawn_node` (real `lifecycle::run`, real actors,
//! [`FakeNetlink`] per node), with two differences:
//!
//! 1. every delivery passes through [`Medium`]'s policy layer (RTT/jitter/loss/
//!    dup/blackhole, seeded);
//! 2. callers grant replies a virtual call timeout ([`PolicyClient`]), the
//!    simulation analogue of `TcpRpcClient`'s — without it a blackholed frame
//!    would hang a confirmation forever instead of surfacing the `Timeout` the
//!    production stack surfaces, and the 3-strike tolerance under test could
//!    never fire.
//!
//! Runs on `current_thread` + `start_paused` tokio runtimes: one cooperative
//! scheduler, one virtual clock, every run for a given seed byte-identical.

use std::sync::Arc;

use futures::future::BoxFuture;
use ntk_common::{Cost, HCoord, Naddr, Topology};
use ntk_neighborhood::{
    Arc as NeighborArc, FakeIpRouteManager, FixedRttProbe, LocalNic, NeighborhoodConfig,
    NeighborhoodRpcHandler, NeighborhoodStubFactory, NeighborhoodTiming, NodeId,
};
use ntk_netlink::{FakeNetlink, LinkInfo};
use ntk_proto::v1::{Auth, CallerContext, MethodCall, RemoteError, ResponsePayload, TypedValue};
use ntk_rpc::{FakeRpcClient, RpcClient, RpcError, RpcHandler};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use ntkd::kernel::config::NtkdConfig;
use ntkd::node::dispatch::Dispatcher;
use ntkd::node::lifecycle::{self, Dialer, NodeInputs, StartedNode};
use ntkd::node::peers::PeerLinks;
use ntkd::node::registry::LinkRegistry;

use super::medium::Medium;

// ---------------------------------------------------------------------------------------------
// Topology helpers (same conventions as tests/multi_node.rs)
// ---------------------------------------------------------------------------------------------

pub fn topology() -> Topology {
    Topology::new([4, 2, 2, 2]).unwrap()
}

pub fn config() -> NtkdConfig {
    NtkdConfig::from_str("gsizes = [4, 2, 2, 2]\nnics = []\nport = 269\n").unwrap()
}

pub fn position(idx: u32) -> Vec<u32> {
    vec![idx, 0, 0, 0]
}

#[allow(dead_code)]
pub fn naddr(idx: u32) -> Naddr {
    Naddr::new(topology(), position(idx)).unwrap()
}

pub fn nic_address(idx: u32, n: u8) -> String {
    format!("169.254.{}.{}", idx as u8 + 1, n)
}

pub fn nic_mac(idx: u32, domain_index: usize) -> String {
    format!("02:00:00:{idx:02x}:{domain_index:02x}:00")
}

fn addr_allocator(idx: u32) -> Box<dyn FnMut() -> String + Send> {
    let mut n = 0u8;
    Box::new(move || {
        n += 1;
        nic_address(idx, n)
    })
}

// ---------------------------------------------------------------------------------------------
// Policy-aware RPC seam
// ---------------------------------------------------------------------------------------------

/// A [`Dialer`] over the medium: resolves a unicast address to its node's
/// dispatcher and wraps it in a [`PolicyClient`] so every call the general
/// stub factories make is subject to that target's link policy.
#[derive(Debug)]
pub struct SimDialer {
    pub medium: Arc<Medium>,
}

impl Dialer for SimDialer {
    fn dial(&self, addr: &str, _port: u16) -> BoxFuture<'_, Option<Arc<dyn RpcClient>>> {
        let target = self.medium.dispatcher_with_idx(addr);
        Box::pin(async move {
            target.map(|(idx, d)| {
                let inner: Arc<dyn RpcClient> = Arc::new(FakeRpcClient::new(d));
                policy_client(&self.medium, idx, inner)
            })
        })
    }
}

/// Wraps `inner` so calls to `target` wait at most the policy's
/// `call_timeout_ms` (virtual) for a reply, and stall entirely while the target
/// is blackholed or the frame was drawn lost. Mirrors what a real TCP connection
/// does under the same conditions: the error the caller sees is a *timeout*,
/// never a medium-fabricated failure the peer never sent.
pub fn policy_client(
    medium: &Arc<Medium>,
    target: u8,
    inner: Arc<dyn RpcClient>,
) -> Arc<dyn RpcClient> {
    Arc::new(PolicyClient {
        medium: medium.clone(),
        target,
        inner,
    })
}

struct PolicyClient {
    medium: Arc<Medium>,
    target: u8,
    inner: Arc<dyn RpcClient>,
}

impl PolicyClient {
    /// Runs `f` under the target's loss/blackhole/timeout policy. `f` is
    /// invoked at most once (the loss/blackhole decision is taken up front,
    /// like the frame drop it models), and must hand back an owned future.
    async fn governed<T>(
        &self,
        f: impl FnOnce(Arc<dyn RpcClient>) -> BoxFuture<'static, Result<T, RpcError>>,
    ) -> Result<T, RpcError> {
        let policy = self.medium.policy_for(self.target);
        let lost = self.medium.lost(self.target);
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_millis(policy.call_timeout_ms.max(1));
        if !self.medium.blackholed(self.target) && !lost {
            let inner = self.inner.clone();
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            return match tokio::time::timeout(remaining, f(inner)).await {
                Ok(result) => result,
                Err(_elapsed) => Err(RpcError::Timeout),
            };
        }
        // Blackholed or lost: the frame is simply not there. Wait out the
        // grant in small virtual steps so the virtual clock (and every
        // other task) keeps advancing, then surface the timeout the
        // production stack would surface.
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        Err(RpcError::Timeout)
    }
}

impl RpcClient for PolicyClient {
    fn call<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
    ) -> BoxFuture<'a, Result<ResponsePayload, RpcError>> {
        Box::pin(async move {
            self.governed(move |inner| {
                Box::pin(async move { inner.call(caller, unicast_id, call).await })
            })
            .await
        })
    }

    fn notify<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
    ) -> BoxFuture<'a, Result<(), RpcError>> {
        Box::pin(async move {
            self.governed(move |inner| {
                Box::pin(async move { inner.notify(caller, unicast_id, call).await.map(|_| ()) })
            })
            .await
        })
    }

    fn call_authenticated<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
        auth: Option<Auth>,
    ) -> BoxFuture<'a, Result<ResponsePayload, RpcError>> {
        Box::pin(async move {
            self.governed(move |inner| {
                Box::pin(async move {
                    inner
                        .call_authenticated(caller, unicast_id, call, auth)
                        .await
                })
            })
            .await
        })
    }

    fn notify_authenticated<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
        auth: Option<Auth>,
    ) -> BoxFuture<'a, Result<(), RpcError>> {
        Box::pin(async move {
            self.governed(move |inner| {
                Box::pin(async move {
                    inner
                        .notify_authenticated(caller, unicast_id, call, auth)
                        .await
                        .map(|_| ())
                })
            })
            .await
        })
    }
}

/// Broadcast fan-out under the policy layer: each target's `handle` runs behind
/// its own RTT/jitter/loss/dup/blackhole decisions. Spawning (never awaiting
/// inline) is load-bearing exactly as in `tests/multi_node.rs`' `FanOutHandler`
/// — a receiver-calls-sender cycle deadlocks single-threaded actors otherwise.
#[derive(Debug)]
struct SimFanOut {
    medium: Arc<Medium>,
    targets: Vec<(u8, NeighborhoodRpcHandler)>,
}

impl RpcHandler for SimFanOut {
    fn handle<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
        auth: Option<Auth>,
    ) -> BoxFuture<'a, Result<ResponsePayload, RemoteError>> {
        Box::pin(async move {
            for (idx, target) in self.targets.clone() {
                let delay = self.medium.delay_ms(idx);
                let lost = self.medium.lost(idx);
                let dup = self.medium.duplicated(idx);
                let blackholed = self.medium.blackholed(idx);
                if blackholed || lost {
                    continue;
                }
                for copy in 0..1 + u8::from(dup) {
                    let target = target.clone();
                    let caller = caller.clone();
                    let unicast_id = unicast_id.clone();
                    let call = call.clone();
                    let auth = auth.clone();
                    let medium = self.medium.clone();
                    tokio::spawn(async move {
                        if delay > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        }
                        // A frame delivered late into a blackhole window is still
                        // dropped — the window, not the frame's birth time, decides.
                        if medium.blackholed(idx) {
                            return;
                        }
                        let _ = target.handle(caller, unicast_id, call, auth).await;
                        let _ = copy;
                    });
                }
            }
            Ok(ResponsePayload::default())
        })
    }
}

/// [`NeighborhoodStubFactory`] over the medium — the negotiation-time seam
/// neighborhood needs before any general outbound connection exists.
#[derive(Debug)]
pub struct SimNeighborhoodStubFactory {
    pub self_idx: u8,
    pub medium: Arc<Medium>,
}

impl NeighborhoodStubFactory for SimNeighborhoodStubFactory {
    fn broadcast(&self, dev: &str) -> Arc<dyn RpcClient> {
        let targets = self
            .medium
            .peers_on(dev, self.self_idx)
            .into_iter()
            .map(|(idx, h)| {
                (
                    idx,
                    NeighborhoodRpcHandler::for_broadcast(h, dev.to_owned()),
                )
            })
            .collect();
        Arc::new(FakeRpcClient::new(Arc::new(SimFanOut {
            medium: self.medium.clone(),
            targets,
        })))
    }

    fn unicast(&self, arc: &NeighborArc) -> Arc<dyn RpcClient> {
        // Resolve the arc's *actual* neighbour. The medium's membership list
        // is in join order, so grabbing its first entry silently misroutes
        // every unicast to whichever node joined the domain first — a 2-node
        // mesh hides it, a 3-node mesh freezes one arc in `Discovered`
        // forever (found by the simulation harness itself). The peer index
        // is encoded in the neighbour MAC by the `nic_mac` convention
        // (`02:00:00:{idx:02x}:{dev:02x}:00`).
        let target_idx = arc
            .neighbour_mac
            .split(':')
            .nth(3)
            .and_then(|b| u8::from_str_radix(b, 16).ok());
        let (idx, peer) = self
            .medium
            .peers_on(&arc.my_dev, self.self_idx)
            .into_iter()
            .find(|(peer_idx, _)| target_idx == Some(*peer_idx))
            .unwrap_or_else(|| {
                let self_idx = self.self_idx;
                panic!(
                    "sim medium: no peer {} on domain {} for node {self_idx}",
                    arc.neighbour_mac, arc.my_dev
                )
            });
        let inner: Arc<dyn RpcClient> = Arc::new(FakeRpcClient::new(Arc::new(
            NeighborhoodRpcHandler::for_unicast(peer),
        )));
        policy_client(&self.medium, idx, inner)
    }
}

// ---------------------------------------------------------------------------------------------
// Node
// ---------------------------------------------------------------------------------------------

pub struct SimNode {
    /// Kept alive rather than read: dropping a `JoinSet` aborts its tasks,
    /// which would tear the node's actors down mid-test.
    #[allow(dead_code)]
    pub tasks: JoinSet<()>,
    /// See `tasks`: the token graph must outlive the test body's interest.
    #[allow(dead_code)]
    pub cancel: CancellationToken,
    pub kernel: Arc<FakeNetlink>,
    pub neighborhood: ntk_neighborhood::Handle,
    pub started: StartedNode<FakeNetlink>,
    pub idx: u8,
}

impl SimNode {
    pub fn qspn(&self) -> ntk_qspn::QspnHandle {
        self.started.running.generation.borrow().qspn.clone()
    }

    #[allow(dead_code)]
    pub fn route_table(&self) -> u32 {
        self.started.running.route_table
    }
}

/// Composes one simulated daemon over [`FakeNetlink`], joining `domains` (in
/// order — determines each [`nic_address`]) on the shared [`Medium`].
/// Deterministic per-node `ArcId` source: SplitMix64 seeded from the run seed,
/// mapped into the protocol's `1..=0x7FFF_FFFF` range. Production uses an
/// OS-seeded source — right for a real mesh, wrong for replay: `ArcId` values
/// tie-break qspn's ordering, so two runs of one seed can diverge on ordering
/// alone. See `NodeInputs::arc_id_source`.
struct SeededArcIdSource(std::sync::atomic::AtomicU64);

impl SeededArcIdSource {
    fn new(seed: u64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(seed))
    }
}

impl ntk_qspn::ArcIdSource for SeededArcIdSource {
    fn next(&self) -> u32 {
        let mut z = self
            .0
            .fetch_add(0x9E37_79B9_7F4A_7C15, std::sync::atomic::Ordering::Relaxed);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        1 + ((z >> 1) as u32 % 0x7FFF_FFFF)
    }
}

pub async fn spawn_node(
    idx: u32,
    domains: &[&str],
    medium: &Arc<Medium>,
) -> (
    SimNode,
    tokio::sync::broadcast::Receiver<ntk_qspn::QspnEvent>,
) {
    let mut links = vec![LinkInfo {
        index: 1,
        name: "lo".into(),
        is_up: true,
    }];
    for (i, dev) in domains.iter().enumerate() {
        links.push(LinkInfo {
            index: (i + 2) as u32,
            name: (*dev).to_owned(),
            is_up: true,
        });
    }
    let neighborhood_kernel = FakeNetlink::with_links(links.clone());
    let routing_kernel = Arc::new(FakeNetlink::with_links(links));

    let self_idx = idx as u8;
    let stub_factory = Arc::new(SimNeighborhoodStubFactory {
        self_idx,
        medium: medium.clone(),
    });

    let my_id = NodeId::from_raw((idx + 1) as i32).unwrap();
    let neighborhood_config = NeighborhoodConfig {
        my_id,
        max_arcs: 8,
        kernel: neighborhood_kernel,
        stub_factory,
        ip_route_manager: Arc::new(FakeIpRouteManager::new()),
        rtt_probe: Arc::new(FixedRttProbe(Some(10))),
        timing: NeighborhoodTiming {
            radar_interval: std::time::Duration::from_millis(15),
            // Degenerate [min, max] on purpose: the real picker draws from OS
            // randomness (`RandomState`), which would reshuffle every wake-up
            // ordering and break the harness's seed-is-fate contract. A fixed
            // 2 ms keeps ticks frequent and replay identical.
            arc_monitor_interval: (
                std::time::Duration::from_millis(2),
                std::time::Duration::from_millis(2),
            ),
        },
        new_linklocal_address: addr_allocator(idx),
        signing_key: None,
        noise_static: None,
        require_auth: false,
    };

    let mut tasks = JoinSet::new();
    let cancel = CancellationToken::new();
    let (neighborhood, neighborhood_join) =
        ntk_neighborhood::Manager::spawn(neighborhood_config, cancel.child_token());
    tasks.spawn(async move {
        if let Err(err) = neighborhood_join.await {
            tracing::error!("sim: neighborhood manager task died: {err:?}");
        }
    });

    for dev in domains {
        medium.join_domain(dev, self_idx, neighborhood.clone());
    }

    let dialer = Arc::new(SimDialer {
        medium: medium.clone(),
    });
    let started = lifecycle::run(
        NodeInputs {
            arc_id_source: Some(Arc::new(SeededArcIdSource::new(
                medium.seed() ^ ((idx as u64) << 32),
            ))),
            config: config(),
            neighborhood: neighborhood.clone(),
            registry: Arc::new(LinkRegistry::new()),
            links: Arc::new(PeerLinks::new()),
            routing_kernel: routing_kernel.clone(),
            dialer,
            initial_position: Some(position(idx)),
            preformed: None,
            my_id,
        },
        &mut tasks,
        cancel.child_token(),
    )
    .await
    .expect("lifecycle::run");
    let qspn_events = started.running.generation.borrow().qspn.subscribe_events();

    // Same guarantee as tests/multi_node.rs: `run()`'s last step spawns
    // `run_steady_state`, which must subscribe to the neighborhood's broadcast
    // *before* the first event can fire. A yield is the cheapest guarantee.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    for (i, dev) in domains.iter().enumerate() {
        neighborhood
            .start_monitor(LocalNic {
                dev: (*dev).to_owned(),
                mac: nic_mac(idx, i),
            })
            .await
            .expect("start_monitor");
    }

    medium.register_dispatcher(idx, started.dispatcher.clone());

    (
        SimNode {
            tasks,
            cancel,
            kernel: routing_kernel,
            neighborhood,
            started,
            idx: self_idx,
        },
        qspn_events,
    )
}

/// Polls a predicate until true or the *virtual* deadline passes.
pub async fn wait_until(mut check: impl FnMut() -> bool, timeout: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
}

/// Cheapest cross-node route cost in a snapshot (level 0, position `pos`), or
/// `None` when unknown — mirrors `tests/multi_node.rs`' helper.
#[allow(dead_code)]
pub fn cost_at(snapshot: &ntk_qspn::RouteSnapshot, pos: u32) -> Option<Cost> {
    snapshot
        .levels
        .first()
        .and_then(|l| l.iter().find(|e| e.destination == HCoord::new(0, pos)))
        .and_then(|e| e.paths.first())
        .map(|p| p.cost)
}

/// The `Dispatcher` type re-exported for callers building custom seams.
#[allow(dead_code)]
pub type AnyDispatcher = Dispatcher;

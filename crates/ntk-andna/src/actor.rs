// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! The single-owner actor holding this node's ANDNA state, and [`Handle`], the only interaction
//! path — both this crate's own [`crate::service::AndnaService`]/[`crate::service::CounterService`]
//! (inbound, from the network) and top-level `register`/`resolve`/`renew` callers (outbound, to
//! the network) go through it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ntk_common::Topology;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::time;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::counter::{CounterCache, CounterRejected};
use crate::error::Error;
use crate::hostname::{Hostname, HostnameHash};
use crate::record::{Cache, HostedRecord, RegisterOutcome, RegisterRejected, RegisterRequest};
use crate::route::counter_route_key;
use crate::service::{AndnaService, CounterService, andna_service_id, counter_service_id};
use crate::snsd::SnsdRecord;
use crate::substrate::AndnaSubstrate;
use crate::wire;

/// Current unix time in seconds — the only wall-clock read in this crate. Every domain function
/// ([`crate::record::Cache::register`], [`crate::counter::CounterCache::try_reserve`], ...) takes
/// `now` as an explicit parameter instead of reading a clock itself, so tests inject arbitrary
/// times directly rather than needing `tokio::time::pause`/`advance`.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Everything that can go wrong in a top-level [`Handle::register`]/[`Handle::resolve`]/
/// [`Handle::renew`] call.
#[derive(Debug, thiserror::Error)]
pub enum AndnaError {
    /// The caller-constructed request's own signature didn't verify — checked locally before
    /// any network round trip.
    #[error("signature verification failed")]
    InvalidSignature,
    /// The substrate could not route the request to any node.
    #[error("routing failed: {0}")]
    Routing(#[from] ntk_peerservices::ContactPeerError),
    /// A reply from the network failed to decode.
    #[error("wire decode error: {0}")]
    Decode(#[from] Error),
    /// The Counter service declined to reserve capacity for this hostname.
    #[error("counter service denied capacity: {0}")]
    CounterDenied(String),
    /// The Andna hash-node declined the registration.
    #[error("hash-node rejected registration: {0}")]
    Rejected(String),
}

/// A read-only snapshot of the records this node currently holds — both as the `Andna` hash-node
/// role (`hosted`) and the `Counter` role (`counters`, live reservation count per registrant
/// position) — published on every change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Hostnames held under the `Andna` hash-node/replica role.
    pub hosted: BTreeMap<Hostname, HostedRecord>,
    /// Live reservation count per registrant position, held under the `Counter` role.
    pub counters: BTreeMap<Vec<u32>, usize>,
}

/// Notifications published on a [`broadcast`] stream in place of upstream's GObject signals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Registered { hostname: Hostname, expires_at: u64 },
    Renewed { hostname: Hostname, expires_at: u64 },
    Expired { hostname: Hostname },
}

enum Cmd {
    Register {
        req: Box<RegisterRequest>,
        now: u64,
        reply: oneshot::Sender<Result<RegisterOutcome, RegisterRejected>>,
    },
    Resolve {
        hostname: Hostname,
        service: u16,
        now: u64,
        reply: oneshot::Sender<Vec<SnsdRecord>>,
    },
    CounterReserve {
        registrant: Vec<u32>,
        hash: HostnameHash,
        now: u64,
        reply: oneshot::Sender<Result<usize, CounterRejected>>,
    },
    PurgeExpired {
        now: u64,
    },
}

struct State {
    cache: Cache,
    counters: CounterCache,
    config: Config,
    snapshot_tx: watch::Sender<Snapshot>,
    events_tx: broadcast::Sender<Event>,
}

impl State {
    fn publish_snapshot(&self, now: u64) {
        let hosted = self.cache.records().clone();
        let counters = self.counters.snapshot(now);
        let _ = self.snapshot_tx.send(Snapshot { hosted, counters });
    }

    fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Register { req, now, reply } => {
                let outcome = self.cache.register(
                    &req,
                    now,
                    self.config.name_ttl,
                    self.config.min_renewal_interval,
                    self.config.max_snsd_records_per_service,
                    self.config.max_snsd_records_total,
                    self.config.max_hosted_records,
                );
                match &outcome {
                    Ok(applied) => {
                        let event = match *applied {
                            RegisterOutcome::Registered { expires_at } => Event::Registered {
                                hostname: req.hostname.clone(),
                                expires_at,
                            },
                            RegisterOutcome::Renewed { expires_at } => Event::Renewed {
                                hostname: req.hostname.clone(),
                                expires_at,
                            },
                        };
                        let _ = self.events_tx.send(event);
                        // Patch only the changed hostname into the published snapshot rather
                        // than cloning every hosted record on each registration.
                        if let Some(record) = self.cache.records().get(&req.hostname).cloned() {
                            let hostname = req.hostname.clone();
                            self.snapshot_tx.send_modify(|s| {
                                s.hosted.insert(hostname, record);
                            });
                        }
                    }
                    Err(rejected) => {
                        tracing::debug!(
                            hostname = %req.hostname,
                            %rejected,
                            "ntk-andna: registration rejected"
                        );
                    }
                }
                let _ = reply.send(outcome);
            }
            Cmd::Resolve {
                hostname,
                service,
                now,
                reply,
            } => {
                let mut rng = rand::rng();
                let records = self.cache.resolve(&hostname, service, now, &mut rng);
                let _ = reply.send(records);
            }
            Cmd::CounterReserve {
                registrant,
                hash,
                now,
                reply,
            } => {
                let outcome = self.counters.try_reserve(
                    &registrant,
                    hash,
                    now,
                    self.config.name_ttl,
                    self.config.max_hostnames_per_registrant,
                    self.config.max_counter_registrants,
                );
                if let Ok(count) = outcome {
                    self.snapshot_tx.send_modify(|s| {
                        s.counters.insert(registrant, count);
                    });
                }
                let _ = reply.send(outcome);
            }
            Cmd::PurgeExpired { now } => {
                let expired = self.cache.purge_expired(now);
                self.counters.purge_expired(now);
                for hostname in expired {
                    let _ = self.events_tx.send(Event::Expired { hostname });
                }
                self.publish_snapshot(now);
            }
        }
    }
}

/// The single-owner actor. Spawn with [`Manager::run`]; interact only through the [`Handle`] it
/// returns.
pub struct Manager {
    state: State,
    cmd_rx: mpsc::Receiver<Cmd>,
}

impl std::fmt::Debug for Manager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Manager").finish_non_exhaustive()
    }
}

impl Manager {
    /// Builds a `Manager` and its [`Handle`], bound to `substrate` (the PeerServices instance
    /// this node's `Andna`/`Counter` services run on and whose `contact_peer`/`replicate` the
    /// `Handle`'s own `register`/`resolve`/`renew` use).
    #[must_use]
    pub fn new(substrate: Arc<dyn AndnaSubstrate>, config: Config) -> (Self, Handle) {
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (snapshot_tx, snapshot_rx) = watch::channel(Snapshot::default());
        let (events_tx, _events_rx) = broadcast::channel(256);
        let state = State {
            cache: Cache::new(),
            counters: CounterCache::new(),
            config,
            snapshot_tx,
            events_tx: events_tx.clone(),
        };
        let handle = Handle {
            config,
            cmd_tx,
            snapshot_rx,
            events_tx,
            substrate,
        };
        (Self { state, cmd_rx }, handle)
    }

    /// Runs the actor loop until `cancel` fires or every [`Handle`] is dropped. `State::handle`
    /// never awaits, so this loop can never violate the "never await an outbound RPC inside the
    /// command loop" rule — the only outbound calls this crate makes
    /// ([`Handle::register`]/[`Handle::resolve`]/[`Handle::renew`]) run in the caller's own task,
    /// never inside this loop.
    pub async fn run(mut self, cancel: CancellationToken) {
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                cmd = self.cmd_rx.recv() => match cmd {
                    Some(cmd) => self.state.handle(cmd),
                    None => return,
                },
            }
        }
    }
}

/// Cheap-clone handle to a running [`Manager`]. The only way to interact with it.
#[derive(Clone)]
pub struct Handle {
    config: Config,
    cmd_tx: mpsc::Sender<Cmd>,
    snapshot_rx: watch::Receiver<Snapshot>,
    events_tx: broadcast::Sender<Event>,
    substrate: Arc<dyn AndnaSubstrate>,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle").finish_non_exhaustive()
    }
}

impl Handle {
    /// `None` once the actor has shut down (cancelled or every sender dropped): inbound handlers
    /// run in detached tasks that can outlive it, so that must never panic.
    async fn call<T>(&self, f: impl FnOnce(oneshot::Sender<T>) -> Cmd) -> Option<T> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(f(tx)).await.ok()?;
        rx.await.ok()
    }

    /// The [`Topology`] the underlying substrate runs on.
    #[must_use]
    pub fn topology(&self) -> &Topology {
        self.substrate.topology()
    }

    /// A read-only, always-current snapshot of the records this node holds.
    #[must_use]
    pub fn snapshot(&self) -> watch::Receiver<Snapshot> {
        self.snapshot_rx.clone()
    }

    /// Subscribes to registration/renewal/expiry events.
    #[must_use]
    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.events_tx.subscribe()
    }

    /// Drops every expired hostname/reservation, publishing an [`Event::Expired`] per hostname
    /// freed. Lazy expiry already makes this optional for *correctness* ([`Cache::resolve`] and
    /// [`Cache::register`] both check expiry on access) — it exists to reclaim memory, which
    /// matters because [`Config::max_hosted_records`]/[`Config::max_counter_registrants`] only
    /// stay meaningful caps if something actually calls this on a live daemon; see
    /// [`run_expiry_reclaimer`], the driver this crate ships for that purpose.
    pub async fn purge_expired(&self, now: u64) {
        // A stopped actor has nothing left to purge.
        let _ = self.cmd_tx.send(Cmd::PurgeExpired { now }).await;
    }

    /// This node's current [`Config`], as constructed at [`Manager::new`] — read-only, for
    /// callers (e.g. [`run_expiry_reclaimer`]) that need a value from it without reaching into
    /// the actor.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }
    /// Executes an inbound registration/renewal against this node's local Andna cache — called
    /// by [`crate::service::AndnaService::exec`], never directly by network-facing code.
    pub(crate) async fn handle_register(
        &self,
        req: RegisterRequest,
        now: u64,
    ) -> Option<Result<RegisterOutcome, RegisterRejected>> {
        self.call(|reply| Cmd::Register {
            req: Box::new(req),
            now,
            reply,
        })
        .await
    }

    /// Executes an inbound resolve against this node's local Andna cache — called by
    /// [`crate::service::AndnaService::exec`].
    pub(crate) async fn handle_resolve(
        &self,
        hostname: Hostname,
        service: u16,
        now: u64,
    ) -> Option<Vec<SnsdRecord>> {
        self.call(|reply| Cmd::Resolve {
            hostname,
            service,
            now,
            reply,
        })
        .await
    }

    /// Executes an inbound reservation against this node's local Counter cache — called by
    /// [`crate::service::CounterService::exec`].
    pub(crate) async fn handle_counter_reserve(
        &self,
        registrant: Vec<u32>,
        hash: HostnameHash,
        now: u64,
    ) -> Option<Result<usize, CounterRejected>> {
        self.call(|reply| Cmd::CounterReserve {
            registrant,
            hash,
            now,
            reply,
        })
        .await
    }

    /// Registers this node's `Andna`/`Counter` services on the substrate — call once per node
    /// before any [`Handle::register`]/[`Handle::resolve`] call is expected to reach it.
    pub async fn register_services(&self) {
        self.substrate
            .register(Arc::new(AndnaService::new(self.clone())))
            .await;
        self.substrate
            .register(Arc::new(CounterService::new(self.clone())))
            .await;
    }

    /// Registers or renews `req.hostname`: reserves capacity at the Counter service keyed by
    /// `req.owner_naddr` (RFC 0007), then replicates the registration to
    /// [`Config::replication_factor`] nodes closest to the hostname's hash target (RFC 0014
    /// §2.2 step 5). The first replica's reply is authoritative for the caller; the rest exist
    /// purely for failover, not consensus.
    ///
    /// # Errors
    /// [`AndnaError::InvalidSignature`] if `req` doesn't verify against its own `owner_key`
    /// (checked locally, before any network call); [`AndnaError::Routing`] if no node could be
    /// reached; [`AndnaError::CounterDenied`] if the registrant's 256-hostname cap is exhausted;
    /// [`AndnaError::Rejected`] if the hash-node declined the registration (collision, stale
    /// sequence, ...).
    ///
    /// Replication can land on fewer than [`Config::replication_factor`] nodes when routing is
    /// partially exhausted (e.g. participant maps still converging after a mesh restart). ANDNA
    /// records have no anti-entropy repair, so a partially replicated registration stays
    /// partial until the next register/renew re-replicates it; such outcomes are logged at
    /// `warn` level rather than failed, since the first replica did accept the record.
    pub async fn register(&self, req: RegisterRequest) -> Result<RegisterOutcome, AndnaError> {
        req.verify().map_err(|_| AndnaError::InvalidSignature)?;
        let topology = self.substrate.topology().clone();

        // Routed by *this node's* position, never `req.owner_naddr`: the Counter keys its cap by
        // the verified `client_tuple` (this node), so a self-declared owner address would let one
        // registrant spread reservations across counter nodes and multiply its allowance.
        let counter_target =
            ntk_peerservices::hash_to_tuple(&topology, counter_route_key(self.substrate.my_pos()));
        let counter_reply = self
            .substrate
            .contact_peer(
                counter_service_id(),
                counter_target,
                wire::pack_counter_request(req.hostname.hash()),
                self.config.call_timeout,
            )
            .await?;
        if let Err(reason) = wire::unpack_counter_reply(&counter_reply)? {
            return Err(AndnaError::CounterDenied(reason));
        }

        let andna_target =
            ntk_peerservices::hash_to_tuple(&topology, req.hostname.hash().route_key());
        let replies = self
            .substrate
            .replicate(
                andna_service_id(),
                andna_target,
                wire::pack_register_request(&req),
                self.config.call_timeout,
                self.config.replication_factor,
            )
            .await;
        let first = replies.first().ok_or(AndnaError::Routing(
            ntk_peerservices::ContactPeerError::NoParticipants,
        ))?;
        let outcome = wire::unpack_register_reply(first)?;
        let disagreeing = replies
            .iter()
            .skip(1)
            .filter(|r| {
                wire::unpack_register_reply(r).is_ok_and(|other| other.is_ok() != outcome.is_ok())
            })
            .count();
        if disagreeing > 0 {
            tracing::warn!(
                hostname = %req.hostname,
                disagreeing,
                "ntk-andna: replicas disagree with the first reply on this registration"
            );
        }
        let collected = replies.len();
        if (collected as u32) < self.config.replication_factor {
            tracing::warn!(
                hostname = %req.hostname,
                collected,
                replication_factor = self.config.replication_factor,
                "ntk-andna: registration replicated to fewer nodes than the configured factor; failover redundancy stays reduced until a later registration or renewal re-replicates"
            );
        }
        outcome.map_err(AndnaError::Rejected)
    }

    /// An ANDNA renewal *is* a registration whose `sequence` strictly increases past the stored
    /// record's (`crate::record`'s module doc comment) — this is a thin alias for
    /// [`Handle::register`], kept as a separate name for call-site clarity per this crate's
    /// contracted `register`/`resolve`/`renew` surface.
    pub async fn renew(&self, req: RegisterRequest) -> Result<RegisterOutcome, AndnaError> {
        self.register(req).await
    }

    /// Resolves `hostname` for `service` via the Andna hash-node closest to its hash target.
    /// If that node cannot be reached or knows no record (it lost its in-memory cache, or the
    /// name was never replicated to it), falls back to the next
    /// [`Config::replication_factor`] replicas and answers from the first one that has records —
    /// the failover the registration-time replication exists for.
    ///
    /// # Errors
    /// [`AndnaError::Routing`] if no node could be reached.
    pub async fn resolve(
        &self,
        hostname: &Hostname,
        service: u16,
    ) -> Result<Vec<SnsdRecord>, AndnaError> {
        let target =
            ntk_peerservices::hash_to_tuple(self.substrate.topology(), hostname.hash().route_key());
        let request = wire::pack_resolve_request(hostname, service);
        let primary = self
            .substrate
            .contact_peer(
                andna_service_id(),
                target.clone(),
                request.clone(),
                self.config.call_timeout,
            )
            .await
            .map(|reply| wire::unpack_resolve_reply(&reply))
            .map_err(AndnaError::from);
        if let Ok(Ok(records)) = &primary
            && !records.is_empty()
        {
            return Ok(records.clone());
        }

        let replies = self
            .substrate
            .replicate(
                andna_service_id(),
                target,
                request,
                self.config.call_timeout,
                self.config.replication_factor,
            )
            .await;
        for reply in &replies {
            if let Ok(records) = wire::unpack_resolve_reply(reply)
                && !records.is_empty()
            {
                return Ok(records);
            }
        }
        Ok(primary??)
    }
}
/// Drives [`Handle::purge_expired`] on [`Config::expiry_purge_interval`] for as long as `cancel`
/// stays alive — nothing else in this crate ever calls `purge_expired` on its own (that method's
/// own doc), so without a driver like this expired hostnames/reservations are never reclaimed
/// and the capacity caps this crate enforces can fill up permanently with an attacker's
/// already-expired garbage. Callers (`ntkd::node::services::spawn`) `tasks.spawn` this directly,
/// the same convention as [`Manager::run`], with their own [`CancellationToken`] child.
///
/// This is a plain interval loop, not the single-owner actor's own command loop — it only ever
/// sends into [`Handle`]'s existing `mpsc` channel (never a raw outbound RPC), so it carries none
/// of that loop's own "never await an outbound call" constraint.
pub async fn run_expiry_reclaimer(handle: Handle, cancel: CancellationToken) {
    let mut ticker = time::interval(handle.config.expiry_purge_interval);
    ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = ticker.tick() => handle.purge_expired(unix_now()).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::future::BoxFuture;
    use ntk_common::Naddr;
    use ntk_peerservices::{ContactPeerError, PeerService, ServiceId, TupleNode};
    use ntk_proto::v1::TypedValue;

    use super::*;

    /// A substrate that is never asked to route anything: these tests only exercise the local
    /// command channel.
    struct IdleSubstrate {
        topology: Topology,
        my_pos: Naddr,
    }

    impl AndnaSubstrate for IdleSubstrate {
        fn topology(&self) -> &Topology {
            &self.topology
        }
        fn my_pos(&self) -> &Naddr {
            &self.my_pos
        }
        fn register(&self, _service: Arc<dyn PeerService>) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
        fn contact_peer(
            &self,
            _p_id: ServiceId,
            _target: TupleNode,
            _request: TypedValue,
            _timeout: Duration,
        ) -> BoxFuture<'_, Result<TypedValue, ContactPeerError>> {
            Box::pin(async { Err(ContactPeerError::NoParticipants) })
        }
        fn replicate(
            &self,
            _p_id: ServiceId,
            _target: TupleNode,
            _request: TypedValue,
            _timeout: Duration,
            _q: u32,
        ) -> BoxFuture<'_, Vec<TypedValue>> {
            Box::pin(async { Vec::new() })
        }
    }

    #[tokio::test]
    async fn inbound_calls_after_the_actor_stopped_return_none_instead_of_panicking() {
        let topology = Topology::new([2, 2]).unwrap();
        let my_pos = Naddr::new(topology.clone(), vec![0, 0]).unwrap();
        let (manager, handle) = Manager::new(
            Arc::new(IdleSubstrate { topology, my_pos }),
            Config::default(),
        );
        let cancel = CancellationToken::new();
        let task = tokio::spawn(manager.run(cancel.clone()));
        cancel.cancel();
        task.await.unwrap();

        let hash = Hostname::new("example").unwrap().hash();
        assert!(
            handle
                .handle_counter_reserve(vec![0, 0], hash, 0)
                .await
                .is_none()
        );
        assert!(
            handle
                .handle_resolve(Hostname::new("example").unwrap(), 0, 0)
                .await
                .is_none()
        );
        handle.purge_expired(0).await;
    }

    /// Primary hash-node knows nothing; only a later replica holds the records.
    struct FailoverSubstrate {
        idle: IdleSubstrate,
        records: Vec<SnsdRecord>,
    }

    impl AndnaSubstrate for FailoverSubstrate {
        fn topology(&self) -> &Topology {
            self.idle.topology()
        }
        fn my_pos(&self) -> &Naddr {
            self.idle.my_pos()
        }
        fn register(&self, _service: Arc<dyn PeerService>) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
        fn contact_peer(
            &self,
            _p_id: ServiceId,
            _target: TupleNode,
            _request: TypedValue,
            _timeout: Duration,
        ) -> BoxFuture<'_, Result<TypedValue, ContactPeerError>> {
            Box::pin(async { Ok(wire::pack_resolve_reply(&[])) })
        }
        fn replicate(
            &self,
            _p_id: ServiceId,
            _target: TupleNode,
            _request: TypedValue,
            _timeout: Duration,
            _q: u32,
        ) -> BoxFuture<'_, Vec<TypedValue>> {
            let replies = vec![
                wire::pack_resolve_reply(&[]),
                wire::pack_resolve_reply(&self.records),
            ];
            Box::pin(async move { replies })
        }
    }

    #[tokio::test]
    async fn resolve_falls_back_to_a_replica_when_the_primary_has_no_record() {
        let topology = Topology::new([2, 2]).unwrap();
        let my_pos = Naddr::new(topology.clone(), vec![0, 0]).unwrap();
        let record = SnsdRecord::new(
            0,
            16,
            1,
            crate::snsd::SnsdTarget::Alias(Hostname::new("elsewhere").unwrap()),
        )
        .unwrap();
        let substrate = FailoverSubstrate {
            idle: IdleSubstrate { topology, my_pos },
            records: vec![record.clone()],
        };
        let (_manager, handle) = Manager::new(Arc::new(substrate), Config::default());

        let resolved = handle
            .resolve(&Hostname::new("example").unwrap(), 0)
            .await
            .unwrap();
        assert_eq!(resolved, vec![record]);
    }

    /// Records the target of every `contact_peer` call, then fails it.
    struct RecordingSubstrate {
        idle: IdleSubstrate,
        targets: std::sync::Mutex<Vec<Vec<u32>>>,
    }

    impl AndnaSubstrate for RecordingSubstrate {
        fn topology(&self) -> &Topology {
            self.idle.topology()
        }
        fn my_pos(&self) -> &Naddr {
            self.idle.my_pos()
        }
        fn register(&self, _service: Arc<dyn PeerService>) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
        fn contact_peer(
            &self,
            _p_id: ServiceId,
            target: TupleNode,
            _request: TypedValue,
            _timeout: Duration,
        ) -> BoxFuture<'_, Result<TypedValue, ContactPeerError>> {
            self.targets
                .lock()
                .unwrap()
                .push(target.positions().to_vec());
            Box::pin(async { Err(ContactPeerError::NoParticipants) })
        }
        fn replicate(
            &self,
            _p_id: ServiceId,
            _target: TupleNode,
            _request: TypedValue,
            _timeout: Duration,
            _q: u32,
        ) -> BoxFuture<'_, Vec<TypedValue>> {
            Box::pin(async { Vec::new() })
        }
    }

    #[tokio::test]
    async fn counter_is_routed_by_the_callers_own_address_not_the_declared_owner_address() {
        let topology = Topology::new([8, 8]).unwrap();
        let my_pos = Naddr::new(topology.clone(), vec![1, 2]).unwrap();
        let substrate = Arc::new(RecordingSubstrate {
            idle: IdleSubstrate {
                topology: topology.clone(),
                my_pos,
            },
            targets: std::sync::Mutex::new(Vec::new()),
        });
        let (_manager, handle) = Manager::new(substrate.clone(), Config::default());
        let key = ntk_proto::hybrid::HybridSigningKey::Legacy(
            ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]),
        );

        for (i, owner_pos) in [[0u32, 0u32], [7, 7], [3, 5]].into_iter().enumerate() {
            let owner = Naddr::new(topology.clone(), owner_pos.to_vec()).unwrap();
            let req = RegisterRequest::sign(
                &key,
                Hostname::new(&format!("h{i}")).unwrap(),
                owner,
                1,
                unix_now(),
                16,
                1,
                Vec::new(),
            )
            .unwrap();
            assert!(handle.register(req).await.is_err());
        }

        let targets = substrate.targets.lock().unwrap();
        assert_eq!(targets.len(), 3);
        assert!(
            targets.windows(2).all(|w| w[0] == w[1]),
            "varying owner_naddr must not move the counter target: {targets:?}"
        );
    }
}

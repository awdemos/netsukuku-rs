// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Medium v2: the in-process transport of `tests/multi_node.rs`' `Medium`, plus
//! the policy layer `research/notes/07-deterministic-simulation.md` calls for —
//! per-link RTT/jitter, loss, duplication, call timeouts and time-boxed
//! blackholes, all driven by a seeded PRNG and a *virtual* clock
//! (`tokio::time::Instant`, which the harness's `start_paused` runtimes control).
//!
//! Delivery model, matching what the real transport does to a message:
//! - **delay**: the handler invocation runs after `rtt + jitter` *virtual* ms;
//! - **loss / blackhole**: the message never arrives — a caller awaiting a reply
//!   stalls until its own call timeout fires, exactly like a lost frame on a
//!   real socket (the medium never fabricates an error the peer did not send);
//! - **duplication**: the handler sees the message twice (both copies are real
//!   deliveries; receivers' own dedup is under test, not the medium's mercy).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use ntk_neighborhood::Handle as NeighborhoodHandle;
use ntkd::node::dispatch::Dispatcher;

use super::prng::Prng;

/// Per-target delivery policy. `call_timeout_ms` is the *receiver-side* wait a
/// caller grants a reply before declaring the frame lost — the simulation analogue
/// of `TcpRpcClient`'s own call timeout on a real connection.
#[derive(Debug, Clone)]
pub struct LinkPolicy {
    pub rtt_ms: u64,
    pub jitter_ms: u64,
    pub loss_permille: u16,
    pub dup_permille: u16,
    pub call_timeout_ms: u64,
}

impl Default for LinkPolicy {
    fn default() -> Self {
        Self {
            rtt_ms: 0,
            jitter_ms: 0,
            loss_permille: 0,
            dup_permille: 0,
            // A generous virtual grant: the sim's virtual clock advances on
            // *every* timer in the system (radar, monitors, confirmations), so
            // a tight per-call budget spuriously expires while the mesh is busy
            // even though the reply is microseconds of real work away. Only a
            // genuine stall (blackhole/loss) should ever see this deadline —
            // tests that want fast timeout semantics lower it per target.
            call_timeout_ms: 5000,
        }
    }
}

#[derive(Debug, Default)]
pub struct Medium {
    domains: Mutex<HashMap<String, Vec<(u8, NeighborhoodHandle)>>>,
    /// Keyed by the node-index octet (see `harness::nic_address`), not the full
    /// address — an arc flap re-`start_monitor`ing with a fresh counter keeps
    /// resolving to the same node, same as `tests/multi_node.rs`' `Medium`.
    dispatchers: Mutex<HashMap<u8, Arc<Dispatcher>>>,
    policy: Mutex<HashMap<u8, LinkPolicy>>,
    /// Target index -> virtual deadline (a `tokio::time::Instant`, which the
    /// harness's paused runtimes control); deliveries to the target are dropped
    /// until the virtual clock passes it.
    blackholes: Mutex<HashMap<u8, tokio::time::Instant>>,
    rng: Mutex<Prng>,
    seed: u64,
}

impl Medium {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Mutex::new(Prng::new(seed)),
            seed,
            ..Self::default()
        }
    }

    /// The seed every draw in this run derives from — harness code that needs
    /// its own deterministic stream (e.g. per-node `ArcId`s) derives from it.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    // ---- topology ----------------------------------------------------------

    pub fn join_domain(&self, domain: &str, idx: u8, handle: NeighborhoodHandle) {
        self.domains
            .lock()
            .unwrap()
            .entry(domain.to_owned())
            .or_default()
            .push((idx, handle));
    }

    /// Every *other* member of a domain, as (index, handle) pairs.
    pub fn peers_on(&self, domain: &str, self_idx: u8) -> Vec<(u8, NeighborhoodHandle)> {
        self.domains
            .lock()
            .unwrap()
            .get(domain)
            .into_iter()
            .flatten()
            .filter(|(idx, _)| *idx != self_idx)
            .cloned()
            .collect()
    }

    pub fn register_dispatcher(&self, idx: u32, dispatcher: Arc<Dispatcher>) {
        self.dispatchers
            .lock()
            .unwrap()
            .insert(idx as u8, dispatcher);
    }

    /// The dispatcher a unicast address belongs to, and its node index.
    pub fn dispatcher_with_idx(&self, addr: &str) -> Option<(u8, Arc<Dispatcher>)> {
        let ip: Ipv4Addr = addr.parse().ok()?;
        let idx = ip.octets()[2].wrapping_sub(1);
        self.dispatchers
            .lock()
            .unwrap()
            .get(&idx)
            .map(|d| (idx, d.clone()))
    }

    // ---- policy ------------------------------------------------------------

    pub fn set_policy(&self, idx: u8, policy: LinkPolicy) {
        self.policy.lock().unwrap().insert(idx, policy);
    }

    pub fn policy_for(&self, idx: u8) -> LinkPolicy {
        self.policy
            .lock()
            .unwrap()
            .get(&idx)
            .cloned()
            .unwrap_or_default()
    }

    /// Drop every delivery to `idx` until `for_ms` *virtual* milliseconds have
    /// passed. This is the harness's answer to "the peer is alive but the path
    /// is gone" — the failure mode no other tier can express as a test input.
    pub fn blackhole(&self, idx: u8, for_ms: u64) {
        let until = tokio::time::Instant::now() + std::time::Duration::from_millis(for_ms);
        self.blackholes.lock().unwrap().insert(idx, until);
    }

    pub fn blackholed(&self, idx: u8) -> bool {
        self.blackholes
            .lock()
            .unwrap()
            .get(&idx)
            .is_some_and(|until| tokio::time::Instant::now() < *until)
    }

    /// `true` with the policy's loss probability. One draw per delivered
    /// message, taken at send time — the same frame stays lost for every
    /// retry of *that* message, and retries draw afresh (a lost frame is not
    /// permanently stuck; that is what blackholes are for).
    pub fn lost(&self, idx: u8) -> bool {
        let permille = self.policy_for(idx).loss_permille;
        if permille == 0 {
            return false;
        }
        self.rng.lock().unwrap().permille(permille)
    }

    pub fn duplicated(&self, idx: u8) -> bool {
        let permille = self.policy_for(idx).dup_permille;
        permille > 0 && self.rng.lock().unwrap().permille(permille)
    }

    /// Virtual-millisecond delay this policy adds to a delivery to `idx`.
    pub fn delay_ms(&self, idx: u8) -> u64 {
        let p = self.policy_for(idx);
        if p.rtt_ms == 0 && p.jitter_ms == 0 {
            return 0;
        }
        let jitter = if p.jitter_ms == 0 {
            0
        } else {
            self.rng.lock().unwrap().below(p.jitter_ms + 1)
        };
        p.rtt_ms + jitter
    }
}

// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Production-only transport composition: binds the real [`ntk_rpc::TcpServer`] and one
//! [`ntk_rpc::UdpBroadcaster`] per configured NIC, spawns [`ntk_neighborhood::Manager`] against
//! the real [`ntk_netlink::RealNetlink`] backend (the one call site allowed to name that
//! concrete type — see `crate::node::lifecycle`'s module doc on why `Manager<K>` can't be
//! spawned generically), and wires everything into [`crate::node::lifecycle::run`].

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use ntk_neighborhood::{
    IcmpRttProbe, LocalNic, NeighborhoodConfig, NeighborhoodRpcHandler, NodeId,
};
use ntk_netlink::RealNetlink;
use ntk_rpc::{RpcError, TcpServer, UdpBroadcaster};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::kernel::config::NtkdConfig;
use crate::node::ip_route::RealIpRouteManager;
use crate::node::lifecycle::{
    self, NodeInputs, StartedNode, TcpDialer, linklocal_allocator, synthetic_mac,
};
use crate::node::peers::PeerLinks;
use crate::node::registry::LinkRegistry;
use crate::node::stubs::NeighborhoodStubFactoryAdapter;

/// Turns a failed socket-bind syscall into a message naming the transport, the device (if any),
/// and the port — and, when the kernel refused the bind because the port is privileged, naming
/// the exact capability that fixes it. The one place the "was this EACCES/EPERM binding a port
/// below 1024" branch lives, so the UDP and TCP bind sites in [`start`] cannot drift apart.
///
/// Deliberately does not pre-check `CAP_NET_BIND_SERVICE` or `port < 1024` before calling
/// `bind`: the kernel, not this function, is the authority on whether an unprivileged process
/// may claim a given port right now. `net.ipv4.ip_unprivileged_port_start` can be lowered below
/// `port` (or the capability granted some other way, e.g. running as root), in which case
/// binding port 269 unprivileged legitimately succeeds — a pre-check keyed purely on
/// `port < 1024` would then refuse to start even though the kernel would have allowed it.
/// Interpreting the real errno of an actual failed bind can never be wrong that way.
fn describe_bind_failure(
    transport: &str,
    device: Option<&str>,
    port: u16,
    source: &io::Error,
) -> String {
    let target = match device {
        Some(dev) => format!("{transport} socket on {dev:?} port {port}"),
        None => format!("{transport} socket on port {port}"),
    };
    // `ErrorKind::PermissionDenied` covers EACCES; EPERM (raw os error 1) is included
    // explicitly since some kernels/LSMs report a privileged-port bind refusal that way and
    // std does not always classify it as `PermissionDenied`.
    let is_permission_denied = source.kind() == io::ErrorKind::PermissionDenied
        || matches!(source.raw_os_error(), Some(1) | Some(13));
    if is_permission_denied && port < 1024 {
        format!(
            "failed to bind {target}: {source} — ports below 1024 are privileged; grant \
             CAP_NET_BIND_SERVICE (AmbientCapabilities in the systemd unit) or set a port >= \
             1024 in the ntkd config"
        )
    } else {
        format!("failed to bind {target}: {source}")
    }
}

/// Per-identity cap on exported arcs. No config setting exists for this in the batch contract's
/// `NtkdConfig` (gsizes/nics/port only); a generous fixed default is used instead of inventing
/// an unrequested config surface.
const MAX_ARCS: usize = 64;

/// Runs the full production startup: binds transport, spawns neighborhood against the real
/// kernel, then delegates to [`lifecycle::run`] for the rest.
///
/// # Errors
/// Any I/O failure binding sockets, or an error from [`lifecycle::run`].
pub async fn start(
    config: NtkdConfig,
    nics: &[String],
    tasks: &mut JoinSet<()>,
    cancel: CancellationToken,
) -> anyhow::Result<StartedNode<RealNetlink>> {
    let registry = Arc::new(LinkRegistry::new());
    let links = Arc::new(PeerLinks::new());

    let netlink = RealNetlink::new()?;
    crate::kernel::preflight::check_nics(&netlink, nics).await?;
    crate::kernel::preflight::warn_address_space_conflicts(&netlink, config.address_octet()).await;

    let mut broadcasters = HashMap::new();
    for nic in nics {
        let broadcaster = match UdpBroadcaster::bind(Some(nic), config.port(), 1 << 16) {
            Ok(broadcaster) => broadcaster,
            Err(RpcError::Io(source)) => {
                return Err(anyhow::anyhow!(describe_bind_failure(
                    "UDP broadcast",
                    Some(nic),
                    config.port(),
                    &source
                )));
            }
            Err(other) => return Err(other.into()),
        };
        broadcasters.insert(nic.clone(), Arc::new(broadcaster));
    }
    // Noise transport identity, loaded before any bind so a missing/invalid seed fails
    // startup instead of leaving sockets half-up. `off` (the default) never touches the
    // file; `noise-ik` load-or-generates `<stem>-noise.key` beside the node key.
    let noise_identity = match (config.encryption(), config.node_key_path()) {
        (crate::kernel::config::EncryptionMode::NoiseIk, Some(key_path)) => {
            let noise_path = crate::node::noise_key::seed_path_for(key_path);
            Some(crate::node::noise_key::load_or_generate(&noise_path)?)
        }
        _ => None,
    };

    // Bound before any kernel state exists: a bind failure (port in use, privileged port
    // without CAP_NET_BIND_SERVICE) must not leave an installed identity address/rule behind.
    let server = match TcpServer::bind(format!("0.0.0.0:{}", config.port()).parse()?, 1 << 20).await
    {
        Ok(server) => server,
        Err(source) => {
            return Err(anyhow::anyhow!(describe_bind_failure(
                "TCP",
                None,
                config.port(),
                &source
            )));
        }
    };
    // Encryption enforcement lives in the server: with an identity, every accepted
    // connection must complete a Noise IK handshake before its first envelope.
    let server = match &noise_identity {
        Some(identity) => server.with_noise(identity.clone()),
        None => server,
    };

    let neighborhood_stub_factory = Arc::new(NeighborhoodStubFactoryAdapter {
        broadcasters: broadcasters.clone(),
        links: links.clone(),
        registry: registry.clone(),
        noise: noise_identity.clone().map(Arc::new),
    });
    let my_id = NodeId::generate();
    let signing_key = match config.node_key_path() {
        Some(path) => Some(crate::node::andna_key::load_or_generate_with(
            path,
            config.signing_scheme(),
        )?),
        None => None,
    };
    let neighborhood_config = NeighborhoodConfig {
        my_id,
        max_arcs: MAX_ARCS,
        kernel: netlink,
        stub_factory: neighborhood_stub_factory,
        ip_route_manager: Arc::new(RealIpRouteManager {
            kernel: RealNetlink::new()?,
        }),
        rtt_probe: Arc::new(IcmpRttProbe),
        timing: config.neighborhood_timing(),
        new_linklocal_address: linklocal_allocator(my_id),
        signing_key,
        noise_static: noise_identity.as_ref().map(ntk_rpc::NoiseIdentity::public),
        require_auth: config.require_auth(),
    };
    let (neighborhood, neighborhood_join) =
        ntk_neighborhood::Manager::spawn(neighborhood_config, cancel.child_token());
    tasks.spawn(async move {
        let _ = neighborhood_join.await;
    });

    for nic in nics {
        neighborhood
            .start_monitor(LocalNic {
                dev: nic.clone(),
                mac: synthetic_mac(nic, my_id),
            })
            .await?;
    }

    let routing_kernel = Arc::new(RealNetlink::new()?);
    // A config `network_id` only means something alongside a pinned position: a shared network
    // needs one known address per member. `run` rejects both `initial_position` and `preformed`,
    // so the two config fields collapse into exactly one of the two settings here.
    let (initial_position, preformed) = match (config.initial_position(), config.network_id()) {
        (Some(position), Some(network_id)) => (
            None,
            Some(lifecycle::PreformedNetwork {
                network_id,
                position,
            }),
        ),
        (None, Some(network_id)) => {
            anyhow::bail!(
                "config network_id = {network_id} requires initial_position: a shared hooking network needs a pinned position per member"
            )
        }
        (position, None) => (position, None),
    };
    let started = lifecycle::run(
        NodeInputs {
            arc_id_source: None,
            config: config.clone(),
            neighborhood: neighborhood.clone(),
            registry,
            links,
            routing_kernel,
            dialer: Arc::new(TcpDialer {
                noise: noise_identity.map(Arc::new),
                ..TcpDialer::default()
            }),
            initial_position,
            preformed,
            my_id,
        },
        tasks,
        cancel.clone(),
    )
    .await?;

    let dispatcher = started.dispatcher.clone();
    let server_cancel = cancel.child_token();
    tasks.spawn(async move {
        server.serve(dispatcher, server_cancel).await;
    });

    for (dev, broadcaster) in broadcasters {
        let handler = Arc::new(NeighborhoodRpcHandler::for_broadcast(
            neighborhood.clone(),
            dev,
        ));
        let broadcast_cancel = cancel.child_token();
        tasks.spawn(async move {
            ntk_neighborhood::serve_broadcast(broadcaster, handler, broadcast_cancel).await;
        });
    }

    Ok(started)
}

#[cfg(test)]
mod tests {
    use super::describe_bind_failure;
    use std::io;

    fn permission_denied() -> io::Error {
        io::Error::from_raw_os_error(13) // EACCES, what an unprivileged bind of port 269 returns
    }

    #[test]
    fn permission_denied_on_a_privileged_port_names_cap_net_bind_service() {
        let message = describe_bind_failure(
            "UDP broadcast",
            Some("enp0s31f6"),
            269,
            &permission_denied(),
        );
        assert!(
            message.contains("269"),
            "message must name the port: {message}"
        );
        assert!(
            message.contains("CAP_NET_BIND_SERVICE"),
            "message must name the capability: {message}"
        );
        assert!(
            message.contains(">= 1024"),
            "message must offer the non-privileged-port alternative: {message}"
        );
    }

    #[test]
    fn permission_denied_on_a_non_privileged_port_does_not_mention_the_capability() {
        let message = describe_bind_failure(
            "UDP broadcast",
            Some("enp0s31f6"),
            26900,
            &permission_denied(),
        );
        assert!(
            !message.contains("CAP_NET_BIND_SERVICE"),
            "a non-privileged port's EACCES is not the privileged-port trap, so the capability \
             hint would mislead: {message}"
        );
        assert!(
            message.contains("26900"),
            "message must still name the port: {message}"
        );
    }
}

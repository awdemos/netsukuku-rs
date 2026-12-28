// SPDX-FileCopyrightText: 2026 netsukuku-rs contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! `ntk-mesh`: bring up a real, rootless, multi-node netsukuku mesh for local experimentation.
//!
//! Each node is a genuine [`ntkd`] daemon — this tool calls the same
//! [`ntkd::node::supervisor::run`] production entry point `ntkd run` uses (real `RealNetlink`,
//! real UDP/TCP transport, real kernel routing tables, a status socket with ANDNA wired in) —
//! placed in its own network namespace, with the namespaces joined by one Linux bridge and one
//! veth pair per node. Nothing here is a mock: two nodes converge, install routes, and an
//! `andna-register` on one resolves from the other, exactly as the real-kernel `andna_e2e` test
//! exercises, but persistently and with the daemons left running so the `ntkd` CLI can drive them.
//!
//! # Why rootless, and how to run it
//!
//! Creating namespaces, bridges and veths needs `CAP_NET_ADMIN`, which an unprivileged user does
//! not have on the host — but *does* have inside a user namespace it maps itself to root in. So
//! the whole tool runs under one `unshare`, and each node worker then unshares a second, nested
//! namespace of its own (the same `nix::sched::unshare(CLONE_NEWNET)`-on-a-pinned-thread technique
//! `crates/ntkd/tests/netns/mod.rs` uses for its real-kernel fixtures):
//!
//! ```text
//! unshare --net --map-root-user -- ntk-mesh --nodes 2
//! ```
//!
//! The coordinator lives in that first (already-unshared) namespace: it creates the bridge and
//! the veths there and moves each node's end into that node's nested namespace. The bridge and the
//! root-side veth ends live in the coordinator's namespace; each node's end lives in its own. When
//! the process exits (Ctrl-C), every namespace is reclaimed by the kernel and the whole mesh
//! disappears — no manual `ip` cleanup, nothing left on the host.
//!
//! # Inter-host meshes
//!
//! `--vxlan-remote <peer-ip>` attaches the bridge to a VXLAN tunnel (plain unicast UDP, `l2miss`
//! flooding — no LAN multicast group, which is what makes it viable over Wi-Fi), so one mesh can
//! span two machines: each side runs the same flag pointed at the other, with a disjoint
//! `--position-offset` range. The vxlan socket sends from whatever namespace the tool runs in,
//! and the rootless outer namespace has no route to the LAN — so inter-host mode needs a
//! namespace that does: run as root on the host (`sudo ntk-mesh ...`, no `unshare` wrapper;
//! stale links from a previous run are removed at startup and on shutdown) or inside a container
//! whose netns NATs out. Single-host rootless mode is unchanged.
//!
//! # Scope
//!
//! This is a bring-up *tool*, not part of the daemon: the netlink plumbing below is a compact
//! reimplementation of the test harness's `link`/`NamespaceWorker` primitives for the fixed
//! N-node-on-one-bridge shape, deliberately kept out of `ntkd` so adding the tool does not
//! restructure the daemon crate. It wires N nodes onto a single shared broadcast domain (one
//! bridge); it does not model multiple segments, radios, or partition/heal — those are the test
//! suite's job.

use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::sync::mpsc;

use anyhow::{Context, Result};
use clap::Parser;
use futures::TryStreamExt;

/// One node to bring up: the name its end of the veth pair carries inside its own namespace, the
/// RPC port it binds, and where its config / status socket / ANDNA key live on the shared
/// filesystem (a network namespace does not virtualise the filesystem, so the `ntkd` CLI in any
/// shell can reach a node's status socket directly).
#[derive(Clone, Debug)]
struct NodeSpec {
    index: usize,
    dev: String,
    /// Temporary link name in the coordinator namespace before the veth end moves into the
    /// node's fresh namespace. Never `eth{index}`: in host mode a physical `eth0` NIC already
    /// exists in that namespace, which makes `create_veth("eth0", ...)` fail or risk matching
    /// the host NIC by name before the move.
    tmp_dev: String,
    port: u16,
    config_path: PathBuf,
    socket_path: PathBuf,
    andna_key_path: PathBuf,
    /// RPC-identity signing key (`NtkdConfig::node_key_path`). ANDNA's service demands a
    /// verified origin on registrations even with the global `require_auth` off
    /// (`PeerService::requires_origin_auth`); without a configured key every outbound request
    /// goes unsigned and remote replicas refuse it, so records only ever land on the registrar's
    /// own store. `ntkd` generates the file on first boot (`load_or_generate`).
    node_key_path: PathBuf,
}

#[derive(Parser, Debug)]
#[command(
    about = "Bring up a rootless multi-node netsukuku mesh (N real ntkd daemons in isolated netns over one bridge).",
    long_about = None
)]
struct Args {
    /// How many nodes to run.
    #[arg(long, default_value_t = 2)]
    nodes: usize,

    /// Per-level g-node sizes, comma-separated (must describe a topology that fits 10.0.0.0/8).
    #[arg(long, default_value = "4,2,2,2")]
    gsizes: String,

    /// RPC port every node binds. Each node lives in its own network namespace, so they all
    /// share one port (netsukuku nodes on a link discover each other on a single port — the test
    /// harness does the same); giving them different ports would silence the `here_i_am` radar,
    /// which is sourced to and received on the configured port.
    #[arg(long, default_value_t = 269)]
    port_base: u16,

    /// Directory for per-node configs, status sockets and ANDNA keys. Created if absent.
    /// Signature scheme for freshly generated (or in-place upgraded) node key files:
    /// `ed25519` (default — byte-identical wire output to before the hybrid scheme
    /// existed) or `hybrid-ml-dsa-65` (ed25519 ‖ ML-DSA-65, FIPS 204; see
    /// `ntk_proto::hybrid`). Existing key files keep their on-disk format — loading is
    /// format-driven; this only decides what a *missing* file generates and whether an
    /// existing 32-byte legacy file is upgraded in place (ed25519 seed preserved, so
    /// identity and hostname ownership survive the switch).
    #[arg(long, default_value = "ed25519")]
    signing_scheme: String,
    /// Transport encryption for RPC: `off` (default — byte-identical wire
    /// output to before transport encryption existed) or `noise-ik`
    /// (Noise_IK_25519_ChaChaPoly_SHA256 handshake before any envelope is
    /// read; the node's X25519 static is announced in every signed `Auth`
    /// and pinned for dials). Each node generates `noise.key` beside its
    /// `node_key_path` on first boot. Mixed meshes work in the rolling-upgrade
    /// shape: un-switched nodes talk to whoever they can, switched nodes only
    /// to each other — so switch every node to actually merge the mesh.
    #[arg(long, default_value = "off")]
    encryption: String,
    /// Top octet of the IPv4 space the daemons route in (default `10`, matching
    /// upstream). Move it only if the host already uses `10.0.0.0/8` — preflight warns.
    #[arg(long, default_value_t = 10)]
    address_octet: u8,
    #[arg(long, default_value = "/tmp/ntk-mesh")]
    state_dir: PathBuf,

    /// Tracing log level for the daemons (the first node to start sets it; `try_init` is once).
    #[arg(long, default_value = "info")]
    log_level: String,

    /// Name of the bridge that joins the nodes. Keep it short: each node's root-side veth end is
    /// named from it and Linux interface names cap at 15 characters.
    #[arg(long, default_value = "brmesh")]
    bridge: String,

    /// Interval (ms) between `here_i_am` radar broadcasts. Production default is 60000; the demo
    /// shortens it so two nodes converge in seconds. This is the neighborhood crate's own
    /// documented test seam (NeighborhoodTiming), surfaced through config rather than patched in.
    #[arg(long, default_value_t = 200)]
    radar_interval_ms: u64,

    /// Exported-arc monitor interval range (ms) as "min,max". Production default is "28000,30000".
    #[arg(long, default_value = "20,40")]
    arc_monitor_interval_ms: String,

    /// Optional ANDNA replication factor override (default: ntkd's `7`). Lower than node count avoids
    /// exhausting the mesh on every registration when q > N.
    #[arg(long)]
    andna_replication_factor: Option<u32>,

    /// Optional ANDNA RPC `call_timeout` override in ms (default: ntkd's 5000).
    #[arg(long)]
    andna_call_timeout_ms: Option<u64>,

    /// Optional PeerServices `min_timeout` floor in ms (default: ntkd's 500). Adds to
    /// `routing_timeout_small_ms` to form the per-hop routing budget.
    #[arg(long)]
    peers_min_timeout_ms: Option<u64>,

    /// Optional PeerServices `routing_timeout_small` in ms (default: ntkd's 200).
    #[arg(long)]
    routing_timeout_small_ms: Option<u64>,

    /// VXLAN endpoint of the *peer* host: turns the bridge into an overlay so the mesh spans two
    /// machines (each side points this at the other, with disjoint `--position-offset` ranges).
    /// The tunnel is unicast UDP with `l2miss` flooding — broadcast and unknown-destination
    /// frames ride the tunnel without any LAN multicast group. Requires a namespace with a route
    /// to the LAN (host mode under `sudo`, or a NATing container); see the module docs.
    #[arg(long)]
    vxlan_remote: Option<Ipv4Addr>,

    /// Source address for the vxlan outer socket (default: the kernel's route choice).
    #[arg(long)]
    vxlan_local: Option<Ipv4Addr>,

    /// VXLAN network identifier — both ends of a tunnel must agree.
    #[arg(long, default_value_t = 77)]
    vni: u32,

    /// UDP port of the vxlan outer socket, both ends.
    #[arg(long, default_value_t = 4789)]
    vxlan_port: u16,

    /// Name of the vxlan interface (kernel caps interface names at 15 characters).
    #[arg(long, default_value = "vxmesh")]
    vxlan_name: String,

    /// Added to every node's odometer index before deriving its position, so two hosts run
    /// disjoint position ranges in one mesh (host A `--position-offset 0`, host B
    /// `--position-offset 2`, each `--nodes 2`).
    #[arg(long, default_value_t = 0)]
    position_offset: usize,

    /// Shared hooking-network id: every node this tool starts carries the SAME id, so the whole
    /// set boots as ONE pre-formed hooking network instead of per-host network-of-ones. Point
    /// BOTH hosts at the same value (any i64) to join them into a single mesh — without it each
    /// host forms its own network and `decide_merge` loops declining, so ANDNA records never
    /// replicate across hosts. Default (unset): current behaviour, each identity mints its own.
    #[arg(long)]
    network_id: Option<i64>,
}

// -------------------------------------------------------------------------------------------
// Raw rtnetlink link plumbing — the primitives the daemon deliberately has no API for (link
// creation, namespace migration, link state). Mirrors `crates/ntkd/tests/netns/mod.rs`'s `link`
// module; nothing here shells out to `ip`.
// -------------------------------------------------------------------------------------------

async fn link_index(handle: &rtnetlink::Handle, name: &str) -> Result<u32> {
    handle
        .link()
        .get()
        .match_name(name.to_owned())
        .execute()
        .try_next()
        .await
        .with_context(|| format!("resolving link {name:?}"))?
        .map(|link| link.header.index)
        .ok_or_else(|| anyhow::anyhow!("link {name:?} not found"))
}

/// `ip link set <name> up`, natively.
async fn link_up(handle: &rtnetlink::Handle, name: &str) -> Result<()> {
    let index = link_index(handle, name).await?;
    handle
        .link()
        .change(rtnetlink::LinkUnspec::new_with_index(index).up().build())
        .execute()
        .await
        .with_context(|| format!("bringing {name:?} up"))?;
    Ok(())
}

/// `ip link add <a> type veth peer name <b>`.
async fn create_veth(handle: &rtnetlink::Handle, a: &str, b: &str) -> Result<()> {
    handle
        .link()
        .add(rtnetlink::LinkVeth::new(a, b).build())
        .execute()
        .await
        .with_context(|| format!("creating veth pair {a:?}/{b:?}"))?;
    Ok(())
}

/// `ip link add <name> type bridge` (created already up).
async fn create_bridge(handle: &rtnetlink::Handle, name: &str) -> Result<u32> {
    handle
        .link()
        .add(rtnetlink::LinkBridge::new(name).build())
        .execute()
        .await
        .with_context(|| format!("creating bridge {name:?}"))?;
    link_index(handle, name).await
}

/// `ip link set <port> master <bridge>` plus bringing the port up.
async fn attach_to_bridge(handle: &rtnetlink::Handle, port: &str, bridge_index: u32) -> Result<()> {
    let port_index = link_index(handle, port).await?;
    handle
        .link()
        .change(
            rtnetlink::LinkUnspec::new_with_index(port_index)
                .controller(bridge_index)
                .up()
                .build(),
        )
        .execute()
        .await
        .with_context(|| format!("attaching {port:?} to bridge"))?;
    Ok(())
}

/// `ip link add <name> type vxlan id <vni> remote <remote> dstport <port> l2miss`, natively.
/// `l2miss` floods broadcast, multicast and unknown-destination frames to the remote's *unicast*
/// address, so the overlay needs no LAN-wide multicast group — decisive on Wi-Fi, where
/// multicast flooding is unreliable.
async fn create_vxlan(
    handle: &rtnetlink::Handle,
    name: &str,
    vni: u32,
    remote: Ipv4Addr,
    local: Option<Ipv4Addr>,
    port: u16,
) -> Result<()> {
    let mut builder = rtnetlink::LinkVxlan::new(name, vni)
        .remote(remote)
        .port(port)
        .l2miss(true)
        // Deviation from a stock vxlan setup: learning is off.
        //
        // The tunnel is point-to-point (one `remote`, no multicast group), so FDB
        // learning buys nothing — unknown unicast floods to the configured remote
        // via l2miss anyway. Learning actively *hurts* when the container runs
        // rootless under slirp4netns: inbound VXLAN frames arrive with the slirp
        // gateway as outer source (e.g. 10.0.2.100), so the device learns every
        // peer MAC behind that bogus next-hop with the `self` flag, and all
        // unicast to peers is looped back locally instead of being encapsulated.
        // Broadcast (radar) keeps working — it uses the permanent `remote` entry —
        // which makes the failure look like a one-way link: discovery succeeds,
        // every unicast RPC (can_you_export, arc negotiation) times out.
        // Seen live on the fedora<->spark vca-mesh deployment, 2026-12-15.
        .learning(false);
    if let Some(local) = local {
        builder = builder.local(local);
    }
    handle
        .link()
        .add(builder.build())
        .execute()
        .await
        .with_context(|| format!("creating vxlan {name:?} (vni {vni}, remote {remote})"))?;
    Ok(())
}

/// Deletes `name` if a previous run left it behind (host-mode `Restart=always` and plain re-runs
/// both land here); a no-op when the link does not exist, and best-effort everywhere — in
/// outer-netns mode the kernel reclaims everything at process exit anyway.
async fn delete_link_if_exists(handle: &rtnetlink::Handle, name: &str) {
    if let Ok(Some(link)) = handle
        .link()
        .get()
        .match_name(name.to_owned())
        .execute()
        .try_next()
        .await
    {
        let _ = handle.link().del(link.header.index).execute().await;
    }
}

/// Moves `name` into the network namespace identified by `fd` (`IFLA_NET_NS_FD`).
async fn move_to_ns(handle: &rtnetlink::Handle, name: &str, fd: RawFd) -> Result<()> {
    let index = link_index(handle, name).await?;
    handle
        .link()
        .change(
            rtnetlink::LinkUnspec::new_with_index(index)
                .setns_by_fd(fd)
                .build(),
        )
        .execute()
        .await
        .with_context(|| format!("moving {name:?} into namespace"))?;
    Ok(())
}

/// Rename `name` to `new_name` inside the calling thread's network namespace.
async fn rename_link(handle: &rtnetlink::Handle, name: &str, new_name: &str) -> Result<()> {
    let index = link_index(handle, name).await?;
    handle
        .link()
        .change(
            rtnetlink::LinkUnspec::new_with_index(index)
                .name(new_name.to_owned())
                .build(),
        )
        .execute()
        .await
        .with_context(|| format!("renaming link {name:?} to {new_name:?}"))?;
    Ok(())
}

/// Coordinator-side temporary veth name and root-side veth name for node `index`.
/// Distinct from each other and from `eth{index}` / `lo`, and under the 15-byte name cap.
fn coord_veth_names(index: usize) -> (String, String) {
    (format!("nvh{index}"), format!("mp{index}"))
}

/// Brings `lo` and every device in `devs` up, over a rtnetlink connection scoped to the calling
/// (already-unshared) thread's namespace. A fresh namespace starts with only a down `lo`, and the
/// neighborhood refuses a down interface.
async fn bring_up_devs(devs: &[&str]) -> Result<()> {
    let (connection, handle, _) = rtnetlink::new_connection().context("rtnetlink connection")?;
    tokio::spawn(connection);
    for dev in devs {
        link_up(&handle, dev).await?;
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------
// One namespace's life, on its own pinned thread — one `unshare`, one current-thread runtime, for
// the thread's whole life (the technique `crates/ntkd/tests/netns/mod.rs` documents at length).
// -------------------------------------------------------------------------------------------

/// Spawns a thread that unshares a fresh network namespace, hands the coordinator its fd, waits
/// for the coordinator to move this node's veth end in, then runs `body` on a current-thread
/// runtime until it returns. The thread is deliberately detached: a node runs for the lifetime of
/// the process, and the kernel reclaims the namespace when the process exits.
fn spawn_node_thread<F, Fut>(label: String, body: F) -> Result<(RawFd, mpsc::Sender<()>)>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<()>>,
{
    let (fd_tx, fd_rx) = mpsc::channel();
    let (moved_tx, moved_rx) = mpsc::channel();
    let thread_label = label.clone();
    std::thread::Builder::new()
        .name(label.clone())
        .spawn(move || {
            let label = thread_label;
            let outcome = (|| -> Result<()> {
                nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)
                    .map_err(|errno| anyhow::anyhow!("{label}: unshare(CLONE_NEWNET): {errno}"))?;
                // Held open until this closure returns: the coordinator's `setns_by_fd` needs the
                // fd, and the namespace lives exactly as long as this open file.
                let ns_file = std::fs::File::open("/proc/thread-self/ns/net")
                    .with_context(|| format!("{label}: open own netns fd"))?;
                fd_tx
                    .send(ns_file.as_raw_fd())
                    .map_err(|_| anyhow::anyhow!("{label}: coordinator dropped fd channel"))?;
                moved_rx
                    .recv()
                    .map_err(|_| anyhow::anyhow!("{label}: coordinator dropped moved signal"))?;

                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .with_context(|| format!("{label}: build current-thread runtime"))?;
                let result = rt.block_on(body());
                drop(ns_file);
                result
            })();
            if let Err(err) = outcome {
                // A node that fails to start is fatal to the demo; say so loudly rather than
                // leaving a half-built mesh the operator has to reverse-engineer.
                eprintln!("[{label}] node failed to start: {err:#}");
            }
        })
        .with_context(|| format!("spawn namespace thread {label:?}"))?;
    // Block until the worker has unshared and is waiting for the go-ahead, then hand the
    // coordinator that go-ahead channel back so it can release the node once its veth end in.
    let fd = fd_rx
        .recv()
        .map_err(|_| anyhow::anyhow!("{label}: worker dropped fd channel"))?;
    Ok((fd, moved_tx))
}

/// One node's whole life inside its namespace: bring its devices up, then hand over to the real
/// daemon, which runs until the process is signalled.
async fn node_body(spec: NodeSpec, log_level: String) -> Result<()> {
    {
        let (connection, handle, _) =
            rtnetlink::new_connection().context("rtnetlink connection for link rename")?;
        let driver = tokio::spawn(connection);
        let rename_res = rename_link(&handle, &spec.tmp_dev, &spec.dev).await;
        driver.abort();
        rename_res?;
    }
    bring_up_devs(&["lo", &spec.dev]).await?;
    ntkd::node::supervisor::run(
        spec.config_path,
        vec![spec.dev],
        &log_level,
        spec.socket_path,
    )
    .await
}

/// Parses `"4,2,2,2"` into per-level g-node sizes (the same string `--gsizes` takes).
fn parse_gsizes(s: &str) -> Result<Vec<u32>> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.parse::<u32>()
                .with_context(|| format!("gsize {p:?} is not a number"))
        })
        .collect()
}

/// A distinct, valid g-node position for node `idx`, innermost level first — an odometer over
/// `gsizes`, so node 0 is `[0,0,..]`, node 1 `[1,0,..]`, and node `gsizes[0]` rolls to `[0,1,..]`.
/// This is the freeze the real-kernel tests hand `NodeInputs::initial_position`; it keeps the
/// demo mesh off the unfinished negotiated-merge path so real arcs and routes form.
fn position_for(idx: usize, gsizes: &[u32]) -> Vec<u32> {
    let mut pos = vec![0u32; gsizes.len().max(1)];
    let mut n = idx;
    for (level, slot) in pos.iter_mut().enumerate() {
        let g = usize::try_from(gsizes.get(level).copied().unwrap_or(1)).unwrap_or(1);
        *slot = (n % g) as u32;
        n /= g;
        if n == 0 {
            break;
        }
    }
    pos
}

fn tunables_toml(args: &Args) -> String {
    let mut out = String::new();
    if args.andna_replication_factor.is_some() || args.andna_call_timeout_ms.is_some() {
        out.push_str("\n[andna]\n");
        if let Some(q) = args.andna_replication_factor {
            out.push_str(&format!("replication_factor = {q}\n"));
        }
        if let Some(ms) = args.andna_call_timeout_ms {
            out.push_str(&format!("call_timeout_ms = {ms}\n"));
        }
    }
    if args.peers_min_timeout_ms.is_some() || args.routing_timeout_small_ms.is_some() {
        out.push_str("\n[peerservices]\n");
        if let Some(ms) = args.peers_min_timeout_ms {
            out.push_str(&format!("min_timeout_ms = {ms}\n"));
        }
        if let Some(ms) = args.routing_timeout_small_ms {
            out.push_str(&format!("routing_timeout_small_ms = {ms}\n"));
        }
    }
    out
}

fn write_config(spec: &NodeSpec, args: &Args) -> Result<()> {
    let gsizes = parse_gsizes(&args.gsizes)
        .with_context(|| format!("parsing --gsizes {:?}", args.gsizes))?;
    if gsizes.is_empty() {
        anyhow::bail!("--gsizes must name at least one level");
    }
    let position = position_for(spec.index + args.position_offset, &gsizes);
    let position_toml = position
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let (arc_min, arc_max) = args
        .arc_monitor_interval_ms
        .split_once(',')
        .with_context(|| {
            format!(
                "--arc-monitor-interval-ms must be \"min,max\", got {:?}",
                args.arc_monitor_interval_ms
            )
        })?;
    let arc_min: u64 = arc_min
        .trim()
        .parse()
        .with_context(|| "arc monitor min ms must be a number")?;
    let arc_max: u64 = arc_max
        .trim()
        .parse()
        .with_context(|| "arc monitor max ms must be a number")?;
    let scheme_toml = match args.signing_scheme.as_str() {
        "ed25519" => "ed25519",
        "hybrid-ml-dsa-65" => "hybrid-ml-dsa-65",
        other => anyhow::bail!(
            "--signing-scheme must be \"ed25519\" or \"hybrid-ml-dsa-65\", got \"{other}\""
        ),
    };
    // Same explicit-spelling discipline as the config's serde renames: the
    // kebab-case default would only accept `noise-ik` by luck of hyphen
    // count, so anything else is refused here rather than at daemon start.
    let encryption_toml = match args.encryption.as_str() {
        "off" | "noise-ik" => format!("\nencryption = \"{}\"", args.encryption),
        other => anyhow::bail!("--encryption must be \"off\" or \"noise-ik\", got \"{other}\""),
    };
    let network_id_toml = match args.network_id {
        Some(id) => format!("\nnetwork_id = {id}"),
        None => String::new(),
    };
    let text = format!(
        "gsizes = [{}]\nnics = [\"{}\"]\nport = {}\ninitial_position = [{}]\nandna_key_path = \"{}\"\nnode_key_path = \"{}\"\nsigning_scheme = \"{}\"\naddress_octet = {}{encryption_toml}{network_id_toml}\n\n[neighborhood_timing]\nradar_interval_ms = {}\narc_monitor_min_ms = {}\narc_monitor_max_ms = {}\n",
        args.gsizes,
        spec.dev,
        spec.port,
        position_toml,
        spec.andna_key_path.display(),
        spec.node_key_path.display(),
        scheme_toml,
        args.address_octet,
        args.radar_interval_ms,
        arc_min,
        arc_max,
    );
    let text = format!("{text}{}", tunables_toml(args));
    std::fs::write(&spec.config_path, text)
        .with_context(|| format!("writing config {}", spec.config_path.display()))?;
    Ok(())
}

/// The `ntkd` binary that ships beside this one, so the printed commands are copy-pasteable even
/// when `ntkd` is not on `PATH`.
fn sibling_ntkd() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("ntkd")))
        .unwrap_or_else(|| PathBuf::from("ntkd"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.nodes == 0 {
        anyhow::bail!("--nodes must be at least 1");
    }
    let gsizes = parse_gsizes(&args.gsizes)
        .with_context(|| format!("parsing --gsizes {:?}", args.gsizes))?;
    let capacity: usize = gsizes
        .iter()
        .map(|&g| usize::try_from(g).unwrap_or(1))
        .product();
    if args.position_offset.saturating_add(args.nodes) > capacity {
        anyhow::bail!(
            "--gsizes {:?} yields {} distinct positions, but --position-offset {} + --nodes {} needs more; \
             widen --gsizes or lower the offset",
            args.gsizes,
            capacity,
            args.position_offset,
            args.nodes
        );
    }
    std::fs::create_dir_all(&args.state_dir)
        .with_context(|| format!("creating state dir {}", args.state_dir.display()))?;

    let specs: Vec<NodeSpec> = (0..args.nodes)
        .map(|i| NodeSpec {
            index: i,
            dev: format!("eth{i}"),
            tmp_dev: coord_veth_names(i).0,
            port: args.port_base,
            config_path: args.state_dir.join(format!("node{i}.toml")),
            socket_path: args.state_dir.join(format!("node{i}.sock")),
            andna_key_path: args.state_dir.join(format!("node{i}-andna.key")),
            node_key_path: args.state_dir.join(format!("node{i}-node.key")),
        })
        .collect();
    for spec in &specs {
        write_config(spec, &args)?;
    }

    // Spawn every node first: each unshares its namespace and then blocks until the coordinator
    // has moved its veth end in, so collecting the fds here and wiring below cannot race a node
    // that started composing before its link existed.
    let mut fds = Vec::with_capacity(specs.len());
    let mut releases = Vec::with_capacity(specs.len());
    for (i, spec) in specs.iter().enumerate() {
        let spec = spec.clone();
        let log_level = args.log_level.clone();
        let (fd, release) =
            spawn_node_thread(format!("ntk-node{i}"), move || node_body(spec, log_level))?;
        fds.push(fd);
        releases.push(release);
    }

    // Coordinator side: bridge + one veth per node, in this (already-unshared) namespace.
    let (connection, handle, _) = rtnetlink::new_connection().context("rtnetlink connection")?;
    let _connection_driver = tokio::spawn(connection);
    // Host mode outlives a single run (systemd `Restart=always`, plain re-runs both land here):
    // clear whatever a previous run may have left in this namespace before creating ours.
    for i in 0..specs.len() {
        let (tmp_dev, root_port) = coord_veth_names(i);
        delete_link_if_exists(&handle, &tmp_dev).await;
        delete_link_if_exists(&handle, &root_port).await;
    }
    delete_link_if_exists(&handle, &args.vxlan_name).await;
    delete_link_if_exists(&handle, &args.bridge).await;
    let bridge_index = create_bridge(&handle, &args.bridge).await?;
    if let Some(remote) = args.vxlan_remote {
        create_vxlan(
            &handle,
            &args.vxlan_name,
            args.vni,
            remote,
            args.vxlan_local,
            args.vxlan_port,
        )
        .await?;
        attach_to_bridge(&handle, &args.vxlan_name, bridge_index).await?;
    }
    for (i, &fd) in fds.iter().enumerate() {
        // Root-side end: short and unique per node, independent of the (operator-chosen, possibly
        // long) bridge name, so it can never overrun the 15-character interface-name cap.
        let (tmp_dev, root_port) = coord_veth_names(i);
        create_veth(&handle, &tmp_dev, &root_port).await?;
        attach_to_bridge(&handle, &root_port, bridge_index).await?;
        move_to_ns(&handle, &tmp_dev, fd).await?;
    }
    // Release every node to start composing now that its link is in place.
    for release in releases {
        let _ = release.send(());
    }

    let ntkd = sibling_ntkd().display().to_string();
    println!(
        "mesh up: {} node(s) on bridge {:?}, state dir {}.",
        args.nodes,
        args.bridge,
        args.state_dir.display()
    );
    if let Some(remote) = args.vxlan_remote {
        println!(
            "  overlay: vxlan {:?} (vni {}, dst port {}) -> {remote}; l2miss flooding, no multicast group",
            args.vxlan_name, args.vni, args.vxlan_port
        );
    }
    for (i, spec) in specs.iter().enumerate() {
        println!(
            "  node {i} (nic {}): status socket {}",
            spec.dev,
            spec.socket_path.display()
        );
    }
    println!(
        "\nDrive it from any shell — a status socket is a plain unix file, reachable from outside the namespace:"
    );
    println!(
        "  {ntkd} status    --socket {}",
        specs[0].socket_path.display()
    );
    println!(
        "  {ntkd} andna-register --socket {} <hostname>",
        specs[0].socket_path.display()
    );
    if specs.len() > 1 {
        println!(
            "  {ntkd} andna-resolve --socket {} <hostname>",
            specs[1].socket_path.display()
        );
        println!(
            "\nResolving from a node that does not host the name exercises the DHT route, not a local lookup."
        );
    }
    println!("\nCtrl-C to tear the whole mesh down (every namespace is reclaimed by the kernel).");

    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .context("installing SIGTERM handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res.context("waiting for ctrl-c")?,
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c()
        .await
        .context("waiting for ctrl-c")?;
    println!("\nshutting down; namespaces reclaimed.");
    // In host mode the bridge and vxlan live in the *host* namespace and outlive the process;
    // remove them so the next start begins clean. Best-effort everywhere — in outer-netns mode
    // the kernel reclaims everything regardless and these are no-ops.
    delete_link_if_exists(&handle, &args.vxlan_name).await;
    delete_link_if_exists(&handle, &args.bridge).await;
    for i in 0..specs.len() {
        let (tmp_dev, root_port) = coord_veth_names(i);
        delete_link_if_exists(&handle, &tmp_dev).await;
        delete_link_if_exists(&handle, &root_port).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coord_veth_names_never_collide_with_host_nics_or_each_other() {
        let mut seen = std::collections::HashSet::new();
        for i in [0_usize, 1, 2, 15, 99, 9999] {
            let (tmp, root) = coord_veth_names(i);
            assert_ne!(tmp, format!("eth{i}"));
            assert_ne!(tmp, root);
            assert_ne!(tmp, "lo");
            assert_ne!(root, "lo");
            assert!(tmp.len() <= 15, "tmp veth name too long: {tmp}");
            assert!(root.len() <= 15, "root veth name too long: {root}");
            assert!(seen.insert(tmp));
            assert!(seen.insert(root));
        }
    }

    #[test]
    fn tunables_flags_emit_toml_accepted_by_ntkd_config() {
        let args = Args::parse_from([
            "ntk-mesh",
            "--andna-replication-factor",
            "5",
            "--andna-call-timeout-ms",
            "8000",
            "--peers-min-timeout-ms",
            "1200",
            "--routing-timeout-small-ms",
            "1200",
        ]);
        let text = format!(
            "gsizes = [8,2,2,2]\nnics = [\"eth0\"]\nport = 269\ninitial_position = [2,0,0,0]\n{}{}",
            "\n[neighborhood_timing]\nradar_interval_ms = 5000\narc_monitor_min_ms = 10000\narc_monitor_max_ms = 15000\n",
            tunables_toml(&args)
        );
        let cfg = ntkd::kernel::config::NtkdConfig::from_str(&text).unwrap();
        let tun = cfg.service_tunables();
        assert_eq!(tun.andna.replication_factor, 5);
        assert_eq!(
            tun.andna.call_timeout,
            std::time::Duration::from_millis(8000)
        );
        assert_eq!(
            tun.peers_min_timeout,
            Some(std::time::Duration::from_millis(1200))
        );
        assert_eq!(
            tun.peers_routing_timeout_small,
            Some(std::time::Duration::from_millis(1200))
        );

        let bare = Args::parse_from(["ntk-mesh"]);
        assert!(tunables_toml(&bare).is_empty());
    }
}

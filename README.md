# netsukuku-rs

<p align="center">
  <img src="assets/logo.svg" alt="netsukuku-rs" width="480">
</p>

A Rust implementation of the Netsukuku mesh network protocol: every node computes its own address,
finds its neighbours, builds its own routes, and resolves names peer to peer, with no central
server. It is a layer 3 routing daemon that writes real Linux routing tables over netlink, not a
TUN overlay.

This repository is an independently developed continuation of the original Rust port by M0Rf30.
Issues, pull requests and CI live here, at
[github.com/awdemos/netsukuku-rs](https://github.com/awdemos/netsukuku-rs). Note that the
`repository` field in the workspace `Cargo.toml` still points at
[github.com/M0Rf30/netsukuku-rs](https://github.com/M0Rf30/netsukuku-rs), so package metadata and
this prose disagree.

## What it does

Netsukuku is a routing protocol in which a node derives its address from the shape of the network,
learns its neighbours, and builds routes from what its neighbours tell it. There is no address
registry, no root of any name hierarchy, and no certificate authority in the design.

This port implements the current Netsukuku protocol stack:

- **QSPN v2**, the Netsukuku shortest-path routing scheme, with Extended Tracer Packets (ETP) and
  per-level `gsize(i)` fanout instead of the fixed 256-way split of the original design.
- **Neighborhood** discovery: link liveness and cost estimation.
- **Identities**: the registry of node identities, including duplication and migration handshakes.
- **Hooking**: the negotiation two separate networks run when they join.
- **Coordinator**: position reservation in the address space.
- **PeerServices**: a generic hierarchical DHT (distributed hash table) over the address space.
- **ANDNA**, the distributed hostname service, built as a client of PeerServices.

Two terms used throughout: a **g-node** is a group node, one of the fixed-fanout branching points in
the QSPN address tree, and a **gsize** is the fanout at one level of that tree.

## Requirements

- Linux. The daemon talks to the kernel over netlink (`rtnetlink`) and manages multiple routing
  tables plus policy rules. There is no TUN device and no subprocess calls to `ip`, `iptables` or
  `sysctl` anywhere in the workspace.
- A Rust toolchain at or above the workspace floor, `rust-version = "1.97"` in `Cargo.toml`.
- Root, or at least `CAP_NET_ADMIN`, to install real routes. The unprivileged test tier below uses
  user namespaces instead.
- No system `protoc`. `ntk-proto` and every module crate that defines RPC messages generate their
  prost code from `.proto` sources at build time with `protox`, a pure-Rust protoc.

## Build and test

```sh
cargo build --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

### Privileged tests

Some tests need real kernel state or root and are `#[ignore]`d, so they are not part of
`cargo test --workspace`:

| File | Needs |
|---|---|
| `crates/ntk-neighborhood/src/rtt.rs` | `CAP_NET_RAW` or `ping_group_range` for an ICMP socket |
| `crates/ntk-netlink/tests/real_netlink.rs` | `CAP_NET_ADMIN` |
| `crates/ntkd/tests/andna_e2e.rs` | `CAP_NET_ADMIN` over its own network namespaces |
| `crates/ntkd/tests/mesh.rs` | `CAP_NET_ADMIN` over its own network namespaces |
| `crates/ntkd/tests/multi_nic_relay.rs` | `CAP_NET_ADMIN` over its own network namespaces |
| `crates/ntkd/tests/multi_node.rs` | `CAP_NET_ADMIN` over its own network namespaces |
| `crates/ntkd/tests/wireless.rs` | `mac80211_hwsim` (the kernel's simulated 802.11 radios); most of these also need real root |

A network namespace is an isolated copy of the host's network stack, so these tests can create
links and routes without touching the machine they run on. On a host that allows unprivileged user
namespaces, the namespace-based files run rootless:

```sh
unshare --net --map-root-user -- sh -c 'ip link set lo up; cargo test -p ntk-netlink -- --ignored'
unshare --net --map-root-user -- cargo test -p ntk-neighborhood --lib -- --ignored
unshare --net --map-root-user -- cargo test -p ntkd --test andna_e2e -- --ignored
unshare --net --map-root-user -- cargo test -p ntkd --test mesh -- --ignored
unshare --net --map-root-user -- cargo test -p ntkd --test multi_nic_relay -- --ignored
unshare --net --map-root-user -- cargo test -p ntkd --test multi_node -- --ignored
```

`multi_node.rs` (two daemons, one hop) and `mesh.rs` (a chain of nodes, multi-hop forwarding plus
migration and partition regressions) read the installed kernel routes back through an independent
`RealNetlink` connection, so they check what the kernel actually holds and not just what the node
computed in memory.

`wireless.rs` needs `mac80211_hwsim` loaded first. One of its tests is read-only and needs no
privilege; the rest need real root in the initial user namespace, which `--map-root-user` does not
grant:

```sh
cargo test -p ntkd --test wireless -- --ignored hwsim_radio_discovery_never_returns_the_real_radio
sudo cargo test -p ntkd --test wireless -- --ignored
```

`.github/workflows/ci.yml` runs the privileged tier under `sudo` rather than `--map-root-user`
because GitHub-hosted runners restrict unprivileged user namespace creation by default.

## Running a node

Build the daemon and read `crates/ntkd/README.md` for its command line, which is the single
reference for every packaging path below. A working configuration file is at
`contrib/systemd/ntkd.toml`.

## Install

From this repository:

- **From source**: `cargo build --release -p ntkd` in a checkout.
- **systemd**: `contrib/systemd/` holds the unit file and a default config.
  `contrib/systemd/README.md` explains each capability the unit grants and why.
- **OpenWrt**: `contrib/openwrt/net/netsukuku-rs/` is a package feed directory with a `Config.in`,
  a `Makefile`, an init script and a default config. `contrib/openwrt/README.md` has the
  `feeds.conf` line and cross-compile notes.
- **Container**: `Containerfile` at the repository root builds the image;
  `contrib/container/README.md` covers running it, which needs at minimum
  `--cap-add=NET_ADMIN --network host`.

Maintained elsewhere, not published by this repository: crates.io releases of `ntkd`, the
`netsukuku-rs` and `netsukuku-rs-bin` Arch packages at
[M0Rf30/PKGBUILD](https://github.com/M0Rf30/PKGBUILD), and the multi-arch images at
`ghcr.io/m0rf30/netsukuku-rs`. They belong to the upstream project.

## Crate map

Thirteen crates under `crates/`. Arrows point from a crate to what it depends on:

```
ntk-common  (Topology, Naddr, HCoord, Cost, Fingerprint; no sibling deps)
ntk-proto   (wire schema + domain codec, prost/protox)                    -> ntk-common
ntk-rpc     (RpcClient/RpcHandler, TcpRpcClient, FakeRpcClient, TcpServer,
             UdpBroadcaster)                                              -> ntk-proto
ntk-netlink (native netlink: RealNetlink, FakeNetlink, TableAllocator,
             detect, cleanup; no sibling deps, std types only)
ntk-neighborhood (arc discovery, liveness, cost + hysteresis)  -> ntk-common, ntk-proto,
                                                                  ntk-rpc, ntk-netlink
ntk-identities   (identity registry, duplication/migration)    -> ntk-common, ntk-proto, ntk-rpc
ntk-qspn         (QSPN v2: ETP propagation, RouteSnapshot, eldership)
                                                             -> ntk-common, ntk-proto, ntk-rpc
ntk-peerservices (hierarchical DHT over the Naddr space)      -> ntk-common, ntk-proto, ntk-rpc
ntk-hooking      (join/merge state machine, find_shortest_mig)
                                                             -> ntk-common, ntk-proto, ntk-rpc
ntk-coordinator  (CoordinatorService: PeerService, reservation)
                                                             -> ntk-common, ntk-proto, ntk-rpc,
                                                                ntk-peerservices
ntk-andna        (hostname service, key ownership, two PeerServices
                  instances)                                    -> ntk-common, ntk-proto, ntk-rpc,
                                                                ntk-peerservices
ntkd             (composition root: binary + library, wires the node together)
                                                             -> all of the above
ntk-mesh         (binary that embeds a whole running node by calling
                  ntkd's supervisor entry point)                -> ntkd
```

`ntk-hooking` deliberately does not depend on `ntk-qspn`, `ntk-identities`,
`ntk-neighborhood` or `ntk-coordinator`. It defines its own `QspnView` and `CoordinatorClient`
traits and the daemon implements them, so hooking has no compile-time dependency on the concrete
routing and coordination stack.

Exact dependencies and feature flags are in each crate's `Cargo.toml`; the map above is the shape.

## Design decisions

**Layer 3 over netlink, no overlay.** The daemon owns kernel routing tables and policy rules through
`ntk-netlink`'s `TableAllocator`. `FakeNetlink` records the same operations `RealNetlink` would
issue, so tests assert intent without needing kernel state.

**Single-owner actors.** Each protocol module runs as one task that owns its state exclusively.
Other code sends commands over `mpsc` channels with `oneshot` replies, reads point-in-time state
through `tokio::sync::watch`, and observes transitions through `broadcast` events. Protocol state is
not shared behind `Arc<RwLock<_>>`. An outbound RPC is never awaited from inside a command loop;
doing so has caused deadlocks in this codebase and is treated as a defect class rather than a
one-off bug.

**PeerServices is the substrate, ANDNA is a client of it.** ANDNA does not hand-roll hash-node
placement or anti-abuse bookkeeping. It is two `PeerService` instances registered on the generic
`ntk-peerservices` DHT, and Coordinator is built the same way. This follows the Vala-era
generalization rather than being a Rust-specific choice.

**Application-layer authentication is the floor, transport encryption comes later.**
`ntk-rpc`'s `TcpRpcClient` and `TcpServer` speak the wire protocol in the clear by default. On top
of that, `ntk-proto::auth` signs messages with ed25519, optionally combined with ML-DSA-65 (the FIPS
204 post-quantum signature scheme), over a domain-separated, length-framed canonical encoding. It
covers ANDNA hostname ownership, per-arc peer identity pinned on first contact, and a request's
origin assertion. Everything is off by default (`require_auth = false`). The `Auth` field is an
optional protobuf field, so carrying it is wire-compatible and only enforcing it is a break. A
`Noise_IK_25519_ChaChaPoly_SHA256` transport-encryption core (Noise is a handshake pattern; IK is
one of its modes, mutual authentication against a key each node already announces) has landed in
`ntk-rpc` and is checked against the official Noise test vectors. Wiring it into the live RPC path
behind a per-node setting is the next step, default off.

**Pure-Rust crypto, `unsafe` denied workspace-wide.** The workspace lint `unsafe_code = "deny"`
applies to every crate, and the dependency tree carries no C or assembly crypto.

**Configurable address space.** The routed top octet is a setting rather than a hardcoded `10`.

**Globally unique values derive from `NodeId`.** Anything that must be unique across the network,
not just locally, derives from `ntk_neighborhood::NodeId`. Node-local values such as arc ids and
link ids have been mistaken for globally meaningful ones before.

## Differences from the reference implementations

The normative baseline for this port is Luca Dionisi's Vala rewrite of Netsukuku, not the 2005 C
daemon and not the full NTK_RFC wishlist. The C daemon still implements the original Npv7_HT design
(fixed 256-way g-node fanout, combined link probing plus hook-and-unhook merge logic, addressing and
NAT done by shelling out to `ip` and `iptables`). The Vala rewrite is what changed the protocol:
QSPN v2, the split of the old probe-and-hook logic into Neighborhood, Hooking and Coordinator, and
PeerServices as a generic DHT. The reasoning behind that choice, with document dating and RFC
adoption status, is in [`research/notes/03-specs-and-rfcs.md`](research/notes/03-specs-and-rfcs.md).

| Area | Status | Reason |
|---|---|---|
| IPv6 | Not implemented | Never implemented in any Netsukuku |
| Alpt-era RFC ideas: IGS (0003), bandwidth cost (0002), counter-gnode pubkey fix (0007), Viphilama (0010), Carciofo (0011), Net Split (0012), Local ANDNA (0015) | Not implemented | No Vala-era replacement found; see `research/notes/03-specs-and-rfcs.md` |
| Anonymizing address kind and `subnetlevel` (autonomous-subnet / NAT boundary) | Dropped | Reachable only through `iptables` in the legacy daemon. Porting them would mean shelling out, which this design rejects, or adopting a native nftables/netlink NAT crate, which has not been evaluated. `ntk-netlink` has no NAT concept |
| ANDNA | Built past the reference | `andna.vala` is a stub with no registration, resolution or anti-abuse logic, and its `serializables.vala` is empty. `ntk-andna` is derived from the legacy C implementation plus NTK_RFC 0009 (SNSD, the naming service) and NTK_RFC 0014 (the DHT substrate) |
| G-node migration | Open gap | See below |
| Host already routing `10.0.0.0/8` | Detected, warned about | `warn_address_space_conflicts` in `crates/ntkd/src/kernel/preflight.rs` lists every host address inside the range this daemon routes in and names it at startup. It warns rather than refuses: an overlap is a real hazard, but a 10/8 address on an idle interface is not a reason to refuse to route, and failing would break working deployments |

### G-node migration

Migrating a g-node to a new identity is currently a full data-plane blackout for the whole window,
not merely a missing second protocol stack. `rehook`/`migrate` in
`crates/ntkd/src/node/lifecycle.rs` tears down every kernel route the previous generation held
before the successor identity exists, and reinstalls routes only once the successor's own bootstrap
reports complete. Destination traffic to this node and transit traffic through it are both
unreachable for that gap. The wait is bounded by `QspnConfig::bootstrap_fallback_max_wait` in
`crates/ntk-qspn/src/config.rs`.

Upstream avoids the blackout with connectivity identities: a bridge keeps the migrating g-node's
external arcs alive while the guest re-hooks concurrently (see
`research/impl/vala/identities/identities.vala`).

Version 0.1.6 removed two blockers: the dispatcher resolves `Request.unicast_id` to a specific
identity, and a generation can hold its own routing table. What remains is ordering, keep the
outgoing generation serving while the successor bootstraps, then retire it. Ordering alone is not
enough. The successor converges by receiving its peers' ETPs, so it has to be reachable while it
bootstraps, so a peer has to name it in `unicast_id`, so that peer has to know its `IdentityId`.
Peers learn that from the identity-arc duplication protocol, and `ntk_identities::Handle::migrate`
is called with an empty devices map, so `run_migration_duplication` marks every arc broken and no
peer is told the successor exists. The map is empty because it describes per-identity pseudodevices,
which `ntk_identities::pseudo` names and nothing creates. Real per-identity layer 2 and layer 3
presence on a shared NIC, over `ntk-netlink` link creation, is the floor under this gap. Reordering
alone would keep the bridge serving but leave the successor unable to converge.

A departing node does announce itself. Upstream's `destroy` in
`research/impl/vala/qspn/qspn.vala` tells every neighbour the identity is going away so each drops
the arc and withdraws whatever ran through it, and unlike `prepare_destroy` it is not
connectivity-only, so it ports without the mechanism above. `QspnHandle::announce_destroy`
implements it and graceful shutdown calls it, so a node leaving no longer makes its peers wait out
the liveness probe.

It is deliberately not called on migration. With one identity per process, the arcs the successor
must enter through are the same ones the announcement tells peers to drop. Wiring it there was
tried: the peer removes the arc, the entering generation has nothing to bootstrap against,
`is_bootstrap_complete` never fires, and kernel installation stays suppressed. That is caught by
`discovering_a_peer_joins_and_adopts_the_negotiated_position`. Upstream can announce mid migration
only because the connectivity identity is still serving the old position. So the stale-position half
of this gap stays open for the same missing mechanism.

## Credits

- The Netsukuku protocol was designed by Andrea Lo Pumo (AlpT) and the Freaknet Medialab community.
  Original implementation: [github.com/Netsukuku/netsukuku](https://github.com/Netsukuku/netsukuku).
- The Vala respecification that this port follows is by Luca Dionisi.
- The original Rust port, from which this repository continues, is by M0Rf30.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

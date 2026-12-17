<p align="center">
  <img src="assets/logo.svg" alt="netsukuku-rs" width="480">
</p>

# netsukuku-rs

--

## What this is

A mesh network with no centre, in one Rust daemon. Every node computes its own address from the
network's shape, discovers its neighbours, builds its own routes (QSPN v2), and resolves names
peer-to-peer over a DHT (ANDNA) — no registry, no root servers, no certificates to buy. It is an
**L3 routing protocol, not a TUN overlay**: the daemon owns real kernel routing tables and policy
rules through native netlink (`rtnetlink`), with no TUN device and no shelling out to
`ip`/`iptables`/`sysctl` anywhere in the stack.

What distinguishes this implementation from the reference designs:

- **Post-quantum hybrid identity** — every signed message carries ed25519 ‖ ML-DSA-65 (FIPS 204)
  signatures, opt-in per node, wire-additive so hybrid and classical peers interoperate during a
  rolling upgrade.
- **Noise IK transport encryption** — node-to-node RPC is moving onto
  `Noise_IK_25519_ChaChaPoly_SHA256` (two messages, mutual authentication against the key each
  node already announces), pinned byte-for-byte against the official Noise test vectors.
  Enforcement is a per-node setting; off by default, so plaintext interop is never silently
  broken.
- **Pure-Rust crypto, `unsafe` denied workspace-wide** — no C or assembly crypto anywhere in the
  dependency tree.
- **Configurable address space** — the routed top octet is a setting, not a hardcoded `10`, with
  startup warnings for collisions with what the host already routes.
- **Single-owner actors, never locks over protocol state** — each protocol module is one task
  owning its state, exchanging commands and immutable snapshots; a defect class the design names
  and tests for, not just a convention.

Status: 700 unit/property tests plus 25 privilege-gated real-kernel tests (rootless via user
namespaces); a live four-node, two-host mesh runs this code with hybrid signing enabled.

The protocol was designed by Andrea Lo Pumo (AlpT) and the Freaknet Medialab community; the
normative spec for this port is Luca Dionisi's Vala respecification (Credits below). Upstream
implementations are dormant — this repository is the actively developed continuation.
GPL-3.0-or-later.

A Rust reimplementation of [Netsukuku](https://github.com/Netsukuku/netsukuku)'s **current**
protocol stack: QSPN v2 routing, Neighborhood discovery, Identities, Hooking (network-merge
negotiation), Coordinator, the generic PeerServices DHT substrate, and ANDNA (distributed hostname
service).

> **Canonical home: [github.com/awdemos/netsukuku-rs](https://github.com/awdemos/netsukuku-rs)** —
> issues, pull requests, and CI live there. This is an independently developed continuation of the
> original Rust port by M0Rf30; the upstream distribution channels mentioned below (crates.io
> releases, Arch packages, container images) belong to that project, not this one.

## 1. The old wired

The Internet you are reading this on has a centre. Addresses come from a registry, names come from
a hierarchy of servers rooted in a handful of organizations, and a route exists because someone
with the authority to announce it did so. Take the registries and the roots away and the network
does not degrade — it stops meaning anything.

Netsukuku starts from the opposite premise: a routing protocol in which every node computes its own
address, resolves names peer-to-peer, and builds its own routes out of nothing but its neighbours,
with no server, no registry, and no root anywhere in the design. This repository is a from-scratch
Rust implementation of that protocol as it stands today, not as it stood in 2005.

"Current" is a deliberate word choice. Netsukuku has two upstream lineages and only one is a live
protocol spec:

- The **C daemon** (`netsukuku/netsukuku`) still implements the original 2005-2007 Npv7_HT design —
  fixed 256-way g-node fanout, combined "Radar" link-probing + "Hook & Unhook" merge logic, ad-hoc
  ANDNA hash-node placement, IP addressing/NAT done by shelling out to `ip`(8)/`iptables`(8). Its
  `doc/` tree has exactly one commit since 2013; all activity since is build/CI maintenance. It is a
  legacy compatibility target, not a spec source.
- The **Vala rewrite** (2017-2020, lukisi) is the modular respecification that actually changed the
  protocol: QSPN v2 (Extended Tracer Packets, per-level `gsize(i)` instead of fixed 256), a 3-way
  split of the old radar+hook logic into Neighborhood / Hooking / Coordinator, and PeerServices as a
  generic hierarchical DHT that ANDNA (and Coordinator) sit on top of instead of hand-rolled
  placement logic.

This repository ports the Vala design, not the C one. The archaeology backing that decision —
document-stratum dating, RFC-by-RFC adoption status, line-cited divergences — is in
[`research/notes/03-specs-and-rfcs.md`](research/notes/03-specs-and-rfcs.md).

## 2. Crate map

Twelve crates, dependency arrows point from dependent to dependency:

```
ntk-common  (Topology, Naddr, HCoord, Cost, Fingerprint — no deps on any sibling crate)
ntk-proto   (39-method wire schema + domain codec, prost/protox)                 -> ntk-common
ntk-rpc     (RpcClient/RpcHandler, TcpRpcClient, FakeRpcClient, TcpServer,
             UdpBroadcaster)                                                     -> ntk-proto
ntk-netlink (native netlink: RealNetlink, FakeNetlink, TableAllocator, detect,
             cleanup — no sibling deps, speaks std types only)
ntk-neighborhood (arc discovery, liveness, EMA cost + hysteresis)        -> ntk-common, ntk-proto,
                                                                              ntk-rpc, ntk-netlink
ntk-identities   (identity registry, duplication/migration handshake)   -> ntk-common, ntk-proto,
                                                                              ntk-rpc
ntk-qspn         (QSPN v2: ETP propagation, RouteSnapshot, eldership)    -> ntk-common, ntk-proto,
                                                                              ntk-rpc
ntk-peerservices (hierarchical DHT over the Naddr space, NTK_RFC 0014)   -> ntk-common, ntk-proto,
                                                                              ntk-rpc
ntk-hooking      (join/merge state machine, find_shortest_mig)          -> ntk-common, ntk-proto,
                                                                              ntk-rpc
                 (deliberately NOT ntk-qspn/identities/neighborhood/coordinator —
                  it defines its own QspnView/CoordinatorClient traits and the daemon
                  implements them, so hooking has no compile-time dependency on the
                  concrete routing/coordination stack)
ntk-coordinator  (CoordinatorService: PeerService, position reservation) -> ntk-common, ntk-proto,
                                                                              ntk-rpc, ntk-peerservices
ntk-andna        (hostname service, ed25519 ownership, two PeerServices
                  instances per RFC 0014)                                -> ntk-common, ntk-proto,
                                                                              ntk-rpc, ntk-peerservices
ntkd             (composition root: binary + lib, wires all eleven crates
                  into a running node)                                   -> all of the above
```

Exact dependencies (including feature flags) live in each crate's `Cargo.toml`; the above is the
shape, not a substitute for reading them.

## 3. Install

- **From source**: `cargo install ntkd` (crates.io) or `cargo build --release -p ntkd` from a
  checkout — see §4 for the full workspace toolchain commands.
- **systemd**: `contrib/systemd/` holds the unit and default config, with
  `contrib/systemd/README.md` explaining every capability the unit grants and why. The Arch
  packages install these exact files from the release rather than carrying copies.
- **Arch Linux**: `netsukuku-rs` (built from source) and `netsukuku-rs-bin` are maintained at
  [M0Rf30/PKGBUILD](https://github.com/M0Rf30/PKGBUILD).
- **OpenWrt**: `contrib/openwrt/net/netsukuku-rs/` is a standard package; add it as a feed
  (`contrib/openwrt/README.md` has the exact `feeds.conf` line and cross-compile notes).
- **Container**: multi-arch images at `ghcr.io/m0rf30/netsukuku-rs`; needs
  `--cap-add=NET_ADMIN --network host` at minimum (`contrib/container/README.md` explains why,
  and why UPX compression is applied on OpenWrt only, never here).

Every path ships the same `ntkd` binary; `crates/ntkd/README.md` documents its CLI once, shared
by all of them.

## 4. Build, test, run

Toolchain: `rust-version = "1.97"` (workspace floor); developed and CI-verified against `1.98.0`.

```sh
cargo build --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

`ntk-proto` and every module crate that defines RPC messages generate their prost code from
`.proto` sources **at build time** via `protox` (a pure-Rust protoc). No system `protoc` install is
required anywhere.

### Privileged test tier

700 tests pass in the `cargo test --workspace` run above. 25 more, across seven files, need real
kernel or root privileges and are `#[ignore]`d — not part of that run:

| File | Ignored | Needs |
|---|---|---|
| `crates/ntk-neighborhood/src/rtt.rs` | 1 | `CAP_NET_RAW` or `ping_group_range` (ICMP socket) |
| `crates/ntk-netlink/tests/real_netlink.rs` | 6 | `CAP_NET_ADMIN` |
| `crates/ntkd/tests/andna_e2e.rs` | 2 | `CAP_NET_ADMIN` over its own network namespaces |
| `crates/ntkd/tests/mesh.rs` | 7 | `CAP_NET_ADMIN` over its own network namespaces — **3 of these currently fail; see §6 Maturity** |
| `crates/ntkd/tests/multi_nic_relay.rs` | 1 | `CAP_NET_ADMIN` over its own network namespaces |
| `crates/ntkd/tests/multi_node.rs` | 2 | `CAP_NET_ADMIN` over its own network namespaces |
| `crates/ntkd/tests/wireless.rs` | 6 | `mac80211_hwsim` loaded; 5 of the 6 also need real root |

The five `CAP_NET_ADMIN`-over-netns files run rootlessly via `unshare --map-root-user` (an
unprivileged user+network namespace) on a host that allows unprivileged user namespaces:

```sh
unshare --net --map-root-user -- sh -c 'ip link set lo up; cargo test -p ntk-netlink -- --ignored'
unshare --net --map-root-user -- cargo test -p ntk-neighborhood --lib -- --ignored
unshare --net --map-root-user -- cargo test -p ntkd --test andna_e2e -- --ignored
unshare --net --map-root-user -- cargo test -p ntkd --test mesh -- --ignored
unshare --net --map-root-user -- cargo test -p ntkd --test multi_nic_relay -- --ignored
unshare --net --map-root-user -- cargo test -p ntkd --test multi_node -- --ignored
```

`multi_node.rs` (two real daemons, one hop) and `mesh.rs` (up to a 4-node chain — multi-hop
forwarding plus migration/partition regression coverage) read installed kernel routes back
through an *independent* `RealNetlink` connection to confirm the routes are real, not merely
computed in memory. `wireless.rs` needs `mac80211_hwsim` loaded first; one of its six tests is
read-only and needs no privilege at all, the other five need real root in `init_user_ns`
(`--map-root-user` is not enough for those):

```sh
cargo test -p ntkd --test wireless -- --ignored hwsim_radio_discovery_never_returns_the_real_radio
sudo cargo test -p ntkd --test wireless -- --ignored
```

See `.github/workflows/ci.yml` for why CI runs the privileged tier under `sudo` instead of
`--map-root-user` (GitHub-hosted runners restrict unprivileged user namespace creation by
default).

### Running a node

```sh
cargo run -p ntkd -- run --config <path/to/config.toml> [--nic eth0 ...] [--log-level info] [--status-socket /tmp/ntkd.sock]
cargo run -p ntkd -- status [--socket /tmp/ntkd.sock]
cargo run -p ntkd -- andna-register <hostname> [--socket /tmp/ntkd.sock]
cargo run -p ntkd -- andna-resolve <hostname> [--socket /tmp/ntkd.sock]
```

See `ntkd::kernel::config::NtkdConfig` for the config file shape (topology `gsizes`, `nics`,
port, `require_auth`) — read §6's security note before setting `require_auth = true`.

--

## 5. Load-bearing design decisions

- **L3 via netlink, never a TUN overlay.** Netsukuku is a real routing protocol: it owns kernel
  routing tables (multiple tables + policy rules via `ntk-netlink`'s `TableAllocator`), not an
  overlay network tunneled through a virtual interface. There is no TUN device anywhere in the
  workspace and no subprocess calls to `ip`/`iptables`/`sysctl` — `ntk-netlink` speaks netlink
  directly (`rtnetlink`) even in tests (`FakeNetlink` records the same operations `RealNetlink` would
  issue, so tests assert real intent, not real kernel state).
- **Single-owner actors, never `Arc<RwLock<_>>` over protocol state.** Each protocol module (QSPN,
  Neighborhood, Hooking, PeerServices, Identities, ANDNA, Coordinator) runs as one task owning its
  state exclusively; other code talks to it over `mpsc` command channels with `oneshot` replies,
  reads consistent point-in-time state via `tokio::sync::watch`, and observes state transitions via
  `broadcast` events. An outbound RPC is never awaited from inside a command loop — blocking the
  actor on a peer's response has caused two confirmed deadlocks in this codebase (`ntk-qspn`, and
  `ntkd`'s `LazyLinkClient`) and is treated as a standing defect class, not a one-off bug.
- **PeerServices is the substrate, ANDNA is a client of it.** Rather than ANDNA hand-rolling its own
  hash-node placement and anti-abuse bookkeeping (as the legacy C/RFC-0007 design does), ANDNA is
  built as two `PeerService` instances registered on the generic `ntk-peerservices` hierarchical DHT
  (NTK_RFC 0014). Coordinator is built the same way. This is a direct port of the Vala-era
  generalization, not a Rust-specific choice.
- **Transport crypto lands incrementally; application-layer auth is the floor.** `ntk-rpc`'s
  `TcpRpcClient`/`TcpServer` speak the wire protocol in the clear by default. What exists instead
  is ed25519 (optionally ‖ ML-DSA-65) signing in `ntk-proto::auth`, over a domain-separated,
  length-framed canonical encoding: ANDNA hostname ownership, per-arc peer identity (pinned on
  first contact, as ANDNA pins a hostname's owner key), and a request's origin assertion, verified
  once at the servant rather than at every relay because verification costs ~26.8 µs against a
  503 ns unauthenticated round trip. All of it is off by default (`require_auth = false`), so the
  default build stays a faithful reference: the `Auth` field is an optional protobuf field, which
  makes carrying it wire-compatible and only *enforcing* it a break. On top of that, a
  `Noise_IK_25519_ChaChaPoly_SHA256` transport-encryption core (identities, handshake, official
  test-vector conformance) has landed in `ntk-rpc`; wiring it into the live RPC path behind a
  per-node `require_encryption`-style setting is the next increment, default off, so plaintext
  interoperability is never silently broken.
- Anything that must be unique across the whole network — not just locally — derives from
  `ntk_neighborhood::NodeId`. Three separate bugs in this codebase came from treating a node-local
  value (an arc id, a link id) as if it were globally meaningful; `NodeId` is the one type that
  actually is.

## 6. What differs from the reference

**On parity.** The normative baseline for this port is Luca Dionisi's Vala rewrite, not the 2005
C daemon and not the full NTK_RFC wishlist. A four-domain audit (kernel routing, QSPN, ANDNA, and
g-node migration) re-read this section line-by-line against that baseline in 2026-08 and rejected
its previous claim of "exactly one" real gap. The corrected taxonomy below has four kinds of
divergence, not three — ANDNA's status is its own kind — so read the reason for each bullet, not
the count.

- *Not in the normative upstream either* — IPv6 (never implemented in any Netsukuku), and the
  unported Alpt-era RFC ideas: IGS (0003), bandwidth cost (0002), the counter-gnode pubkey fix
  (0007), Viphilama (0010), Carciofo (0011), Net Split (0012), Local ANDNA (0015).
  `research/notes/03-specs-and-rfcs.md` records that none of these has a found vala-era
  replacement.
- *Present in the legacy C daemon, deliberately dropped* — everything reachable only through
  `iptables`: the anonymizing address kind and `subnetlevel` (autonomous-subnet/NAT boundary) from
  the legacy addressing scheme. The legacy daemon implements both via `iptables -t nat` SNAT/
  NETMAP rules; porting them would mean either shelling out (rejected design choice, see §5) or
  adopting a native nftables/netlink NAT crate, which has not been evaluated. `ntk-netlink`'s
  address/route/rule types have no NAT concept. This follows from the no-subprocess rule, which
  is a purpose of this port, not an omission from it.
- *Upstream has nothing to port — this port went further instead* — ANDNA. `andna.vala` is a
  13-line stub (`AndnaManager.init` and nothing else — no registration, no resolution, no
  counter/anti-abuse logic) and `serializables.vala` for the module is empty. `ntk-andna`'s
  design is derived instead from the legacy C implementation (`andna.c`/`andna_cache.c`/
  `snsd_cache.c`) plus NTK_RFC 0009 (SNSD) and NTK_RFC 0014 (the DHT substrate). This is the
  fourth kind the old three-bucket framing excluded: not absent, not dropped, but built past what
  the reference itself has — which is why the security note below matters, not less.
- *A real gap against the reference* — one, not one-of-a-different-kind. Three more the audit
  found (the Coordinator hand-off never being wired, the missing `10.0.0.0/8` collision check,
  and ANDNA's unenforced anti-Sybil cap) were closed after it; the middle one is described below
  because it is only partly closed:
  - **G-node migration is a full data-plane blackout for the whole window, not merely a missing
    second stack.** `rehook`/`migrate` tears down every kernel route the previous generation held
    before the successor identity exists (`crates/ntkd/src/node/lifecycle.rs:1298-1301`), and only
    reinstalls routes once the successor's own bootstrap reports complete (`:1373-1388`) — both
    destination traffic *to* this node and transit traffic *through* it are unreachable for the
    entire gap. Bounded, not unbounded: `QspnConfig::bootstrap_fallback_max_wait` caps the wait
    at 10s even with no qualifying peer ETP (`crates/ntk-qspn/src/config.rs:151`). Upstream
    avoids the blackout with connectivity identities — a bridge keeping the migrating g-node's
    external arcs alive while the guest re-hooks concurrently
    (`research/impl/vala/identities/identities.vala:441-577`).

    0.1.6 removed the two blockers this bullet used to cite — the dispatcher resolves
    `Request.unicast_id` to a specific identity, and a generation can hold its own routing table
    — so the remaining work is `migrate`'s ordering: keep the outgoing generation serving while
    the successor bootstraps, then retire it. But that ordering is the *last* step, not the whole
    fix. The successor converges by receiving its peers' ETPs, so it has to be reachable while it
    bootstraps, so a peer has to name it in `unicast_id`, so that peer has to know its
    `IdentityId`. Peers learn that from the identity-arc duplication protocol — and
    `ntk_identities::Handle::migrate` is called with an empty devices map
    (`crates/ntkd/src/node/lifecycle.rs:1418`), so `run_migration_duplication` marks every arc
    broken and no peer is ever told the successor exists. The map is empty because it describes
    per-identity *pseudodevices*, which `ntk_identities::pseudo` names and nothing creates. That
    — real per-identity L2/L3 presence on a shared NIC, over `ntk-netlink` link creation — is the
    actual floor under this gap. Reordering alone would keep the bridge serving but leave the
    successor unable to converge, which is worse than today.

    A departing node *does* now announce itself. Upstream's `destroy`
    (`research/impl/vala/qspn/qspn.vala:2481-2505`) tells every neighbour the identity is going
    away so each drops the arc and withdraws whatever ran through it, and unlike
    `prepare_destroy` it is explicitly not connectivity-only ("connectivity or not", and
    `connectivity_from_level` "could be also 0"), so it is portable without the mechanism above.
    `QspnHandle::announce_destroy` implements it and graceful shutdown calls it, so a node
    leaving no longer makes its peers wait out a ~28-30s liveness probe.

    It is deliberately **not** called on migration, and that is the finding rather than an
    omission. With one identity per process, the arcs the successor must enter through are the
    same ones the announcement tells peers to drop. Wiring it there was tried: the peer removes
    the arc, the entering generation has nothing to bootstrap against, `is_bootstrap_complete`
    never fires, and kernel installation stays suppressed — caught by
    `discovering_a_peer_joins_and_adopts_the_negotiated_position`. Upstream can announce mid
    migration only because the connectivity identity is still serving the old position. So the
    *stale-position* half of this gap stays open too, for the same missing mechanism.
  - **A host that already uses `10.0.0.0/8` is now detected, but only warned about.**
    `crates/ntkd/src/kernel/preflight.rs`'s `warn_address_space_conflicts` lists every host
    address inside the range this daemon routes in
    (`crates/ntkd/src/kernel/addressing.rs:1-2`) and names it at startup — on the machine this
    audit ran on that is `10.0.0.16/32` and `10.100.1.10/32`, from `tailscale0`/`wg0`. It
    deliberately warns rather than refuses: an overlap is a real hazard, but a 10/8 address on an
    idle interface is not a reason to refuse to route, and failing would break working
    deployments to prevent a hypothetical one. So the collision is no longer *silent*, but ntkd
    still does not avoid or negotiate around it — nothing narrows the space it claims.

### Security: hostname registration is attributable, and why that needed saying

ANDNA's Counter service caps live hostname reservations per registrant (NTK_RFC 0007) by keying
them to the requester's `client_tuple` — its position as `ntk-peerservices`' routing resolved it,
not a value the requester declares (`crates/ntk-andna/src/counter.rs:12-14`). That holds only if
the request's origin is authenticated: `client_tuple` travels end-to-end through relays, and only
an origin-auth signature (`crates/ntk-peerservices/src/origin_auth.rs`) stops a relay — or the
requester itself — from claiming any position it likes.

That verification used to be a no-op whenever `Config::require_auth` was `false`, which is the
default. The default is deliberate and stays: the wire `Auth` field is optional upstream, so
*enforcing* it globally is what breaks interoperability, not carrying it
(`crates/ntkd/src/kernel/config.rs:114-117`).

But that reasoning never applied to ANDNA. Vala has no ANDNA to interoperate with —
`research/impl/vala/andna/andna.vala` is 36 lines, its `serializables.vala` is empty, and
`ntkdrpc` declares no ANDNA method — so there is no unmodified upstream peer that enforcement
could lock out. And vanilla, whose C implementation this port reconstructs ANDNA from, verifies a
signature on every registration (`research/impl/c/netsukuku/src/andna.c:829-841`, rejecting with
`E_INVALID_SIGNATURE`) and again on the counter check (`:1181-1191`), with no toggle at all.

So `AndnaService`/`CounterService` now declare those two requests as requiring a verified origin
regardless of `require_auth` (`PeerService::requires_origin_auth`). Resolution stays open, which
is exactly where vanilla draws the line too (`andna.c:1604-1609` verifies nothing on a lookup).

Operational consequence: **a node needs `node_key_path` set to register a hostname on another
node.** Registering a name it happens to hash-own locally still works without one, since a local
request is provably attributable. Resolution never needs a key.

Two more defects this same audit found — a route-installer state desync that could wedge kernel
routing permanently, and a missing bootstrap-phase gate letting a still-hooking node inject
premature routing state into the network — were real gaps too, until this release: both are
fixed in 0.1.3 (`CHANGELOG.md`), not carried in the list above.

**Maturity.** 700 unit/property tests pass in the default `cargo test --workspace` run; 25 more
are `#[ignore]`d because they need real kernel/root privileges (§4 lists all seven files and
their invocations). Two real `ntkd` daemons, each in its own network namespace joined by a real
veth pair, do register and resolve an ANDNA hostname across that network —
`hostname_registered_on_one_real_daemon_resolves_from_a_different_real_daemon`
(`crates/ntkd/tests/andna_e2e.rs`) passes in 0.36s run under `unshare --net --map-root-user`.
`multi_node` (2 tests) and `multi_nic_relay` (1) also pass there.

**`crates/ntkd/tests/mesh.rs` is still partly red.** Run serially under
`unshare --net --map-root-user -- cargo test -p ntkd --test mesh -- --ignored --test-threads=1`,
it reports **4 passed / 3 failed** in ~830s. 0.1.3 took it there from 2 passed / 5 failed by
fixing five root causes (`CHANGELOG.md`). All three remaining failures share **one** cause, and it
is the migration gap listed above:

- `two_star_groups_merge_into_one_network` and
  `two_level_gnode_migrates_as_a_unit_into_merged_network` fail at the same shared assertion. A
  node holds a third, stale level-0 destination — a sibling's *pre-migration* position — that is
  never withdrawn, so its route set stays one entry too large forever.
- `partition_clean_severance_drops_exactly_the_unreachable_destinations` gets past pre-sever
  convergence and then keeps a level-1 route to the now-unreachable other slot. The partition makes
  both surviving nodes re-hook (`coordinator: reserve outcome ... new_pos` appears for each in its
  own log), and the stale destination survives that re-hook.

In every case nothing announces that an identity has retired, so peers keep routing to a position
its owner has left. Upstream does announce it, via the connectivity identity at
`qspn.vala:2226-2505` that this port does not implement. QSPN's implicit withdrawal itself is
**not** at fault: it was reviewed line-by-line against `qspn.vala:1074-1232` and `:1334-1816` and
found faithful.

Two earlier attributions of the severance failure were investigated and **disproven**, recorded
here so nobody re-runs them. It is not an `RpcError::is_remote` "local close" — `is_remote()` is
`matches!(self, Remote(_))`, so `ConnectionClosed` reports `false` for a peer-initiated EOF too,
and the flag never meant what it appeared to. And it is not the shared-per-neighbour connection
multiplexing: added `ntk-rpc` debug logging showed the close was a *server-side cancellation* on a
node that had simply finished its own observation early and torn itself down, because the scenario
had a barrier before the sever but none after it. That was a real harness defect and it is fixed;
it moved which worker fails without changing the count, which is how the underlying cause above
became visible.

Position collisions were ruled out as a cause, not assumed away: `derive_initial_position` is a
function of `NodeId` alone, and both `NodeId(601)`/`NodeId(603)` and `NodeId(601)`/`NodeId(604)`
collide under `Topology([8])`. That is by design — negotiated positions are collision-free by
construction (`crates/ntk-coordinator/src/actor.rs:94`), and a colliding *bootstrap* position is
resolved by arc retry. Both paths were verified working in live traces.

These failures predate 0.1.3, verified by re-running the suite with this release's fixes stashed
out. They are invisible in CI because the whole tier is `#[ignore]`d and the privileged CI job
covers only a subset (`.github/workflows/ci.yml`). They are left red rather than weakened.

So: single-process, two-node, multi-hop chain, level-1 aggregation and partition *detection* are
demonstrated on a real kernel. Partition *withdrawal* and cross-group merge are not. No deployment
beyond the test harness has been run. This is not battle-tested, and §6's gap list is a floor, not
a ceiling.

## 7. Research corpus

[`research/README.md`](research/README.md) indexes the reference material this port was built
against, plus the exact clone list needed to restore it. `research/notes/` (our own synthesis,
with `path:line` citations into the vendored sources) is committed. The vendored upstream clones
themselves — `research/impl/` (18 Vala repos plus the pinned C daemon), `research/related/`,
`research/papers/`, `research/specs/` — are gitignored: third-party, large (21 MB for all 18
Vala clones combined, 124 MB for the C daemon's full pinned history), and regenerable, not source
material this project owns. `research/README.md`'s own "Clone list" section gives the exact
commands — a `git clone --depth 1` per repo for `impl/vala/` and `related/`, a full clone pinned
to `886a24a` for `impl/c/netsukuku`, and the URLs `specs/`/`papers/` are derived from. That list
did not exist before this audit restored it: a fresh clone before 2026-08-27 had no way to
regenerate the corpus at all, despite this section's previous claim that it did.

**A fresh clone will not resolve `research/impl/vala/<path>:<line>` citations** until that
restore step runs — every doc comment in this workspace citing one is citing this machine's local
corpus, not something packaged with the crate or committed to git history (`AGENTS.md` already
warns about this; this README didn't, until now).

Two notes worth reading first: `research/notes/01-vala-core-routing.md` (§3 QSPN, §6-7 Hooking and
Coordinator) and `research/notes/02-vala-services-daemon.md` (§3 PeerServices, §5 the daemon).

--

## Credits

The protocol this repository implements is not ours. It was designed by Andrea Lo Pumo (AlpT) and
the community around the **Freaknet Medialab**, Catania, Italy, <www.freaknet.org>, together with
the **Poetry Hacklab**. The modular respecification this port actually follows — QSPN v2,
Neighborhood / Hooking / Coordinator, PeerServices as a generic substrate — is Luca Dionisi's
(lukisi) Vala rewrite; it is the normative source for this codebase, cited throughout
`research/notes/`.

This is a Rust implementation of their protocol, tested and built independently; any defect in it
is ours, not theirs.

## License

GPL-3.0-or-later, matching the upstream Netsukuku lineage. See [`LICENSE`](LICENSE).

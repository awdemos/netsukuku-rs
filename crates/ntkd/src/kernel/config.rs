// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! On-disk daemon configuration.
//!
//! Upstream's `ntkd` has no config file at all — its topology and NIC list are hard-wired
//! directly into `configuration()` (`research/impl/vala/ntkd/configuration.vala:31-67`, the
//! literal `foreach (int _g_exp in new int[]{2,1,1,1})` and `foreach (string dev in interfaces)`)
//! and its table/rule numbering lives in the static `research/impl/vala/system-ntkd/ntk.conf`.
//! This module is the minimal, single-source TOML equivalent of both: one small struct (per-level
//! g-node sizes plus the NIC list and TCP port), not a layered multi-source config system —
//! matching the scope `research/notes/06-rust-stack.md` calls for.

use std::path::Path;
use std::time::Duration;

use ntk_common::Topology;
use ntk_neighborhood::NeighborhoodTiming;

/// Which signature scheme freshly generated (or in-place upgraded) key
/// files use. See [`crate::node::andna_key`] for the on-disk formats and
/// [`ntk_proto::hybrid`] for the scheme itself.
fn default_address_octet() -> u8 {
    10
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum SigningScheme {
    /// ed25519 only — the historical scheme, and the default: a node that
    /// has not opted in produces byte-identical wire output to before the
    /// hybrid scheme existed.
    #[default]
    #[serde(rename = "ed25519")]
    Ed25519,
    /// ed25519 ‖ ML-DSA-65 hybrid (FIPS 204). Renamed explicitly: serde's
    /// kebab-case would fold the parameter number onto the scheme name
    /// (`hybrid-ml-dsa65`), and the deployed spelling is `hybrid-ml-dsa-65`.
    #[serde(rename = "hybrid-ml-dsa-65")]
    HybridMlDsa65,
}

/// Transport encryption mode for RPC connections (see `ntk_rpc::noise`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum EncryptionMode {
    /// Plaintext — the historical behaviour and the default: a node that has
    /// not opted in produces byte-identical wire output to before transport
    /// encryption existed, and interoperates with unmodified upstream peers.
    #[default]
    #[serde(rename = "off")]
    Off,
    /// Noise_IK_25519_ChaChaPoly_SHA256 on every inbound TCP connection: the
    /// handshake must complete before any envelope is read, so a plaintext
    /// peer is rejected by construction (there is no downgrade mode to
    /// misconfigure). The node's X25519 static public key is declared in
    /// `Auth.noise_static` (additive, unsigned — see `ntk.proto`). Requires
    /// `node_key_path`: the noise seed persists as `noise.key` beside it.
    #[serde(rename = "noise-ik")]
    NoiseIk,
}

/// The daemon's on-disk configuration: hierarchy shape, monitored interfaces, and RPC port.
///
/// Mirrors upstream's `configuration()` output (`naddr`'s topology, `devs`) plus the one port
/// number every `ntk-rpc` transport (`TcpServer`, `UdpBroadcaster`) needs to bind
/// (upstream has none — it is a Vala convention baked into `system_ntkd.vala`'s test harness,
/// not a real deployment concern; here it is an explicit, required config field instead).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct NtkdConfig {
    /// Per-level g-node sizes, index 0 innermost — see [`ntk_common::Topology::new`].
    gsizes: Vec<u32>,
    /// Names of the network interfaces to monitor for neighbours
    /// (`configuration.vala:65-67`'s `devs`).
    nics: Vec<String>,
    /// TCP/UDP port every RPC transport binds to.
    port: u16,
    /// Path to this node's persisted ANDNA ed25519 signing-key seed
    /// (`crate::node::andna_key::load_or_generate`). `None` (the default, and the value when
    /// this key is absent from the config file) refuses ANDNA registration outright rather than
    /// silently disabling it or guessing a global path — see `crate::node::status::serve`.
    #[serde(default)]
    andna_key_path: Option<std::path::PathBuf>,
    /// Path to this node's persisted RPC-identity ed25519 signing-key seed, used to sign
    /// outbound calls (`ntk_proto::auth`). Deliberately NOT the same key as
    /// [`NtkdConfig::andna_key_path`]: that one proves hostname ownership, so rotating a
    /// compromised transport key would otherwise forfeit every hostname this node registered.
    /// `None` (the default) leaves outbound traffic unsigned — the vanilla-reference behaviour.
    #[serde(default)]
    node_key_path: Option<std::path::PathBuf>,
    /// Signature scheme for *generated* and *upgraded* key files (see
    /// [`crate::node::andna_key`]): `ed25519` (default — byte-identical
    /// wire output to before the hybrid scheme existed) or
    /// `hybrid-ml-dsa-65` (ed25519 ‖ ML-DSA-65, FIPS 204; see
    /// [`ntk_proto::hybrid`]). Loading is format-driven and ignores this
    /// setting — an existing hybrid file always loads hybrid; the scheme only
    /// decides what a missing file generates and whether an existing
    /// 32-byte legacy file is upgraded in place (ed25519 seed preserved,
    /// so identity and hostname ownership survive the switch).
    #[serde(default)]
    signing_scheme: SigningScheme,
    /// Transport encryption mode (default `off` — byte-identical to before
    /// the setting existed). `noise-ik` requires `node_key_path`.
    #[serde(default)]
    encryption: EncryptionMode,
    /// Top octet of the IPv4 space this daemon routes in — `10.0.0.0/8` by
    /// default (upstream's fixed `10`, `ipv4_compute.vala`). The 24-bit topology encoding
    /// lives entirely below it, so this only relocates the space; capacity is unchanged.
    /// `10/8` collides constantly in practice (Docker pools, corporate VPNs, WireGuard),
    /// and startup preflight warns on overlaps — move it if the host already uses 10/8.
    #[serde(default = "default_address_octet")]
    address_octet: u8,
    /// Reject inbound RPCs that carry no valid `ntk_proto::auth` block.
    ///
    /// Defaults to `false`, which is the only setting interoperable with an unmodified upstream
    /// Vala node: the `Auth` field is an optional protobuf field, so adding it is wire-compatible
    /// and only *enforcing* it is not. Enabling this requires [`NtkdConfig::node_key_path`],
    /// since a node that demands authentication must be able to authenticate itself.
    ///
    /// # Enforcement is partial, and the surface is narrow
    ///
    /// `require_auth` gates exactly two module surfaces today: the neighborhood's five RPC
    /// methods (its manager rejects a `require_auth`-unmet `verified: None` unless the sender's
    /// MAC is already known — itself an impersonation window while the flag is off, documented
    /// on [`ntk_neighborhood::NeighborhoodConfig::require_auth`]) and `PeerService::exec`
    /// (`ntk_peerservices::Config::require_auth`). The remaining modules — qspn, identities,
    /// coordinator, hooking — receive the auth block and deliberately discard it: their methods
    /// must stay reachable pre-join (hooking/coordinator negotiation happens before any
    /// credential exists on a new node), and enforcing them uniformly is unfinished work, not a
    /// promise this flag makes. Do not read `require_auth = true` as "all inbound RPCs are
    /// authenticated".
    #[serde(default)]
    require_auth: bool,
    /// Optional override of the neighborhood's discovery cadence (the `here_i_am` radar
    /// interval and the exported-arc monitor interval). `None` (the default) reproduces
    /// upstream's real constants — 60 s radar, 28-30 s arc monitor — via
    /// [`NeighborhoodTiming::default`]. Lab/demo bring-up (e.g. `ntk-mesh`) sets millisecond
    /// values so a two-node mesh converges in seconds instead of minutes; this is
    /// [`ntk_neighborhood::NeighborhoodTiming`]'s own documented seam for "never sleep the real
    /// cadence", surfaced here because it is a per-deployment setting like `port`, not a
    /// test-only backdoor.
    #[serde(default)]
    neighborhood_timing: Option<NeighborhoodTimingConfig>,
    /// Optional ANDNA service overrides (`[andna]`). `None` keeps `ntk_andna::Config::default`.
    #[serde(default)]
    andna: Option<AndnaServiceOverride>,
    /// Optional PeerServices routing timeout overrides (`[peerservices]`). `None` keeps defaults.
    #[serde(default)]
    peerservices: Option<PeersServiceOverride>,
    /// Optional authoritative g-node position (innermost level first) pinning this identity to
    /// a known address instead of bootstrapping as its own network-of-one. `None` (the default)
    /// is the production negotiated path. Setting it is a *freeze* (mirrors
    /// [`crate::node::lifecycle::NodeInputs::initial_position`]): the position is never
    /// renegotiated, which is what lets a multi-node lab/demo mesh (`ntk-mesh`) form real arcs
    /// and routes without exercising the still-unfinished network-merge path that the `None`
    /// default would have to negotiate the first time two identities meet.
    #[serde(default)]
    initial_position: Option<Vec<u32>>,
    /// Optional shared hooking-network id. Several identities carrying the *same* `network_id`
    /// start as members of one pre-formed network rather than several network-of-ones that only
    /// meet afterwards (mirrors [`crate::node::lifecycle::NodeInputs::preformed`]: the position
    /// stays negotiable, `migrate` is never blocked). This is what makes two hosts running
    /// `ntk-mesh` join into ONE hooking network — without it each host boots a network-of-one
    /// and `decide_merge` loops declining forever, so ANDNA records never replicate across
    /// hosts. Requires `initial_position` (a shared network needs a known position per member);
    /// [`crate::node::transport::start`] rejects the combination otherwise. `None` (the
    /// default) keeps production behaviour: every identity mints its own `random_i64`.
    #[serde(default)]
    network_id: Option<i64>,
}

/// Millisecond-scale [`NeighborhoodTiming`] override, as written on disk. Plain `u64` millis
/// (not `Duration`) because TOML has no duration type; [`NtkdConfig::neighborhood_timing`]
/// does the conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub struct AndnaServiceOverride {
    pub replication_factor: Option<u32>,
    pub call_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub struct PeersServiceOverride {
    pub min_timeout_ms: Option<u64>,
    pub routing_timeout_small_ms: Option<u64>,
}

/// Resolved per-deployment ANDNA and PeerServices tunables derived from [`NtkdConfig`].
#[derive(Debug, Clone, Copy)]
pub struct ServiceTunables {
    pub andna: ntk_andna::Config,
    pub peers_min_timeout: Option<Duration>,
    pub peers_routing_timeout_small: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub struct NeighborhoodTimingConfig {
    /// Interval between `here_i_am` radar broadcasts on a monitored NIC, in ms.
    radar_interval_ms: u64,
    /// Inclusive `[min, max]` range, in ms, for an exported arc's monitor tick.
    arc_monitor_min_ms: u64,
    arc_monitor_max_ms: u64,
}

impl NtkdConfig {
    /// Reads and parses the config file at `path`.
    ///
    /// Every error names `path`. A parse failure otherwise reports only the offending field —
    /// `missing field \`nics\`` — with no indication of *which* file to edit, and the packaged
    /// config deliberately ships `nics` commented out (no interface can be a safe default: one
    /// that happens to exist would silently mesh over the operator's uplink), so that message is
    /// the first thing a new operator sees.
    ///
    /// # Errors
    /// [`ConfigError::Io`] if `path` cannot be read; [`ConfigError::Parse`] wrapping any
    /// parse/validation failure from [`NtkdConfig::from_str`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.display().to_string(),
            source: Box::new(source),
        })
    }

    /// Parses `text` as TOML and validates its topology.
    ///
    /// Named to mirror the batch contract's fixed signature, not [`std::str::FromStr`] — no
    /// trait impl exists for this type since a bare `parse()` would hide which error type is
    /// returned.
    ///
    /// # Errors
    /// [`ConfigError::Toml`] on malformed TOML; [`ConfigError::Topology`] if `gsizes` does not
    /// describe a valid [`Topology`] (e.g. empty, or a zero-sized level); [`ConfigError::Addressing`]
    /// if it needs more than the 24 address bits `10.0.0.0/8` offers.
    #[allow(
        clippy::should_implement_trait,
        reason = "contracted method name/signature, not a FromStr impl"
    )]
    pub fn from_str(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        let topology = config.topology()?;
        crate::kernel::addressing::check_topology_fits(&topology)?;
        if config.encryption != EncryptionMode::Off && config.node_key_path.is_none() {
            return Err(ConfigError::EncryptionWithoutKey);
        }
        if config.require_auth && config.node_key_path.is_none() {
            return Err(ConfigError::AuthWithoutKey);
        }
        Ok(config)
    }

    /// Validates and builds the [`Topology`] described by `NtkdConfig::gsizes`.
    ///
    /// # Errors
    /// [`ConfigError::Topology`] — see [`Topology::new`] for the exact validation rules.
    pub fn topology(&self) -> Result<Topology, ConfigError> {
        Topology::new(self.gsizes.iter().copied()).map_err(ConfigError::Topology)
    }

    /// Names of the network interfaces to monitor for neighbours.
    pub fn nics(&self) -> &[String] {
        &self.nics
    }

    /// The TCP/UDP port every RPC transport binds to.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Path to this node's persisted ANDNA signing-key seed, if configured.
    pub fn andna_key_path(&self) -> Option<&Path> {
        self.andna_key_path.as_deref()
    }

    /// Path to this node's persisted RPC-identity signing-key seed, if configured.
    pub fn node_key_path(&self) -> Option<&Path> {
        self.node_key_path.as_deref()
    }

    /// The configured [`EncryptionMode`] (default: [`EncryptionMode::Off`]).
    #[must_use]
    pub fn encryption(&self) -> EncryptionMode {
        self.encryption
    }

    /// The configured [`SigningScheme`] (default: [`SigningScheme::Ed25519`]).
    #[must_use]
    pub fn signing_scheme(&self) -> SigningScheme {
        self.signing_scheme
    }

    /// See the `address_octet` field.
    pub fn address_octet(&self) -> u8 {
        self.address_octet
    }

    /// Whether inbound RPCs lacking a valid authentication block must be rejected.
    pub fn require_auth(&self) -> bool {
        self.require_auth
    }

    /// Applies optional `[andna]` / `[peerservices]` overrides on top of crate defaults.
    #[must_use]
    pub fn service_tunables(&self) -> ServiceTunables {
        let mut andna = ntk_andna::Config::default();
        if let Some(a) = self.andna {
            if let Some(q) = a.replication_factor {
                andna.replication_factor = q;
            }
            if let Some(ms) = a.call_timeout_ms {
                andna.call_timeout = Duration::from_millis(ms);
            }
        }
        let (peers_min_timeout, peers_routing_timeout_small) = match self.peerservices {
            Some(p) => (
                p.min_timeout_ms.map(Duration::from_millis),
                p.routing_timeout_small_ms.map(Duration::from_millis),
            ),
            None => (None, None),
        };
        ServiceTunables {
            andna,
            peers_min_timeout,
            peers_routing_timeout_small,
        }
    }

    /// The neighborhood's discovery timing: [`NtkdConfig::neighborhood_timing`]'s override when
    /// configured, otherwise [`NeighborhoodTiming::default`]'s production cadence.
    pub fn neighborhood_timing(&self) -> NeighborhoodTiming {
        match self.neighborhood_timing {
            Some(t) => NeighborhoodTiming {
                radar_interval: Duration::from_millis(t.radar_interval_ms),
                arc_monitor_interval: (
                    Duration::from_millis(t.arc_monitor_min_ms),
                    Duration::from_millis(t.arc_monitor_max_ms),
                ),
            },
            None => NeighborhoodTiming::default(),
        }
    }

    /// This identity's authoritative g-node position, if pinned via config (`None` => negotiate).
    pub fn initial_position(&self) -> Option<Vec<u32>> {
        self.initial_position.clone()
    }

    /// The shared hooking-network id, if this identity joins a pre-formed network via config
    /// (`None` => mint a fresh `random_i64`, production behaviour).
    pub fn network_id(&self) -> Option<i64> {
        self.network_id
    }
}

/// Everything that can go wrong loading an [`NtkdConfig`].
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The config file could not be read. Carries the path, since the daemon is normally
    /// started by a unit file the operator did not type the path into.
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    /// The config at `path` parsed as TOML but was rejected. Wraps the underlying reason so a
    /// bare `missing field \`nics\`` still says which file to edit.
    #[error("failed to load config {path}: {source}")]
    Parse {
        path: String,
        source: Box<ConfigError>,
    },
    /// The config text is not valid TOML, or is missing/mistypes a required field.
    #[error("failed to parse config: {0}")]
    Toml(#[from] toml::de::Error),
    /// `gsizes` does not describe a valid topology.
    #[error("invalid topology: {0}")]
    Topology(#[from] ntk_common::Error),
    /// `gsizes` describes a topology too wide to encode into `10.0.0.0/8`.
    #[error("topology cannot be addressed: {0}")]
    Addressing(#[from] crate::kernel::addressing::AddressingError),
    /// `require_auth` was set without a `node_key_path`. Refused rather than defaulted: a node
    /// that rejects unauthenticated peers but cannot sign its own calls would be unreachable in
    /// both directions, which is a silent, hard-to-diagnose outage.
    #[error(
        "encryption is set but no node_key_path is configured (the noise seed persists beside it)"
    )]
    EncryptionWithoutKey,
    #[error("require_auth is set but no node_key_path is configured")]
    AuthWithoutKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
        gsizes = [4, 2, 2, 2]
        nics = ["eth0", "eth1"]
        port = 269
    "#;

    #[test]
    fn round_trips_valid_toml() {
        let config = NtkdConfig::from_str(VALID).expect("valid config parses");
        assert_eq!(config.nics(), ["eth0", "eth1"]);
        assert_eq!(config.port(), 269);
        assert_eq!(config.topology().expect("valid topology").levels(), 4);
    }

    #[test]
    fn andna_key_path_defaults_to_none_when_absent() {
        let config = NtkdConfig::from_str(VALID).expect("valid config parses");
        assert_eq!(config.andna_key_path(), None);
    }

    #[test]
    fn andna_key_path_parses_when_present() {
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0", "eth1"]
            port = 269
            andna_key_path = "/etc/ntkd/andna.key"
        "#;
        let config = NtkdConfig::from_str(text).expect("valid config parses");
        assert_eq!(
            config.andna_key_path(),
            Some(Path::new("/etc/ntkd/andna.key"))
        );
    }

    /// The deployed spelling is exactly what `ntk-mesh --signing-scheme` emits:
    /// serde's kebab-case would fold `HybridMlDsa65` into `hybrid-ml-dsa65`,
    /// so the variants carry explicit renames — this test pins that contract
    /// (a deployment died on the mismatch once already).
    #[test]
    fn address_octet_defaults_to_ten_and_parses_when_set() {
        let default = NtkdConfig::from_str(VALID).expect("valid config parses");
        assert_eq!(default.address_octet(), 10);
        let text = VALID.replace("port = 269", "port = 269\naddress_octet = 100");
        let config = NtkdConfig::from_str(&text).expect("valid config parses");
        assert_eq!(config.address_octet(), 100);
    }

    #[test]
    fn signing_scheme_parses_the_deployed_spelling() {
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0"]
            port = 269
            signing_scheme = "hybrid-ml-dsa-65"
        "#;
        let config = NtkdConfig::from_str(text).expect("valid config parses");
        assert_eq!(config.signing_scheme(), SigningScheme::HybridMlDsa65);
        let default = NtkdConfig::from_str(VALID).expect("valid config parses");
        assert_eq!(default.signing_scheme(), SigningScheme::Ed25519);
    }

    #[test]
    fn encryption_parses_the_deployed_spelling_and_defaults_off() {
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0"]
            port = 269
            node_key_path = "/etc/ntkd/node.key"
            encryption = "noise-ik"
        "#;
        let config = NtkdConfig::from_str(text).expect("valid config parses");
        assert_eq!(config.encryption(), EncryptionMode::NoiseIk);
        let default = NtkdConfig::from_str(VALID).expect("valid config parses");
        assert_eq!(default.encryption(), EncryptionMode::Off);
    }

    #[test]
    fn encryption_without_a_node_key_is_refused() {
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0"]
            port = 269
            encryption = "noise-ik"
        "#;
        assert!(matches!(
            NtkdConfig::from_str(text),
            Err(ConfigError::EncryptionWithoutKey)
        ));
    }

    #[test]
    fn encryption_rejects_unknown_spellings() {
        // The kebab-case serde default would fold `NoiseIk` onto `noise-ik`
        // only by luck of the hyphen count; the rename pins it explicitly, so
        // anything else — including the enum name itself — is a config error.
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0"]
            port = 269
            node_key_path = "/etc/ntkd/node.key"
            encryption = "NoiseIk"
        "#;
        assert!(NtkdConfig::from_str(text).is_err());
    }

    /// The vanilla-reference default: authentication is opt-in, so a config that never mentions
    /// it must leave the node unsigned and non-enforcing.
    #[test]
    fn auth_is_off_and_keyless_by_default() {
        let config = NtkdConfig::from_str(VALID).expect("valid config parses");
        assert_eq!(config.node_key_path(), None);
        assert!(!config.require_auth());
    }

    #[test]
    fn service_tunables_default_and_override() {
        let base = "gsizes = [8, 2, 2, 2]\nnics = [\"eth0\"]\nport = 269\n";
        let cfg = NtkdConfig::from_str(base).unwrap();
        let tun = cfg.service_tunables();
        assert_eq!(
            tun.andna.replication_factor,
            ntk_andna::Config::default().replication_factor
        );
        assert!(tun.peers_min_timeout.is_none());
        assert!(tun.peers_routing_timeout_small.is_none());

        let text = format!(
            "{base}[andna]\nreplication_factor = 5\ncall_timeout_ms = 8000\n\n[peerservices]\nmin_timeout_ms = 1200\nrouting_timeout_small_ms = 1200\n"
        );
        let cfg = NtkdConfig::from_str(&text).unwrap();
        let tun = cfg.service_tunables();
        assert_eq!(tun.andna.replication_factor, 5);
        assert_eq!(tun.andna.call_timeout, Duration::from_millis(8000));
        assert_eq!(tun.peers_min_timeout, Some(Duration::from_millis(1200)));
        assert_eq!(
            tun.peers_routing_timeout_small,
            Some(Duration::from_millis(1200))
        );
    }

    #[test]
    fn require_auth_without_a_node_key_is_refused() {
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0", "eth1"]
            port = 269
            require_auth = true
        "#;
        assert!(matches!(
            NtkdConfig::from_str(text),
            Err(ConfigError::AuthWithoutKey)
        ));
    }

    #[test]
    fn require_auth_with_a_node_key_parses() {
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0", "eth1"]
            port = 269
            require_auth = true
            node_key_path = "/etc/ntkd/node.key"
        "#;
        let config = NtkdConfig::from_str(text).expect("valid config parses");
        assert!(config.require_auth());
        assert_eq!(
            config.node_key_path(),
            Some(Path::new("/etc/ntkd/node.key"))
        );
    }

    /// The RPC identity and the ANDNA owner key are deliberately distinct: rotating a
    /// compromised transport key must not forfeit the hostnames this node registered.
    #[test]
    fn node_key_and_andna_key_are_independent() {
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0", "eth1"]
            port = 269
            node_key_path = "/etc/ntkd/node.key"
            andna_key_path = "/etc/ntkd/andna.key"
        "#;
        let config = NtkdConfig::from_str(text).expect("valid config parses");
        assert_ne!(config.node_key_path(), config.andna_key_path());
    }

    #[test]
    fn rejects_zero_gsize_as_config_error_not_panic() {
        let text = r#"
            gsizes = [4, 0, 2]
            nics = ["eth0"]
            port = 269
        "#;
        let err = NtkdConfig::from_str(text).expect_err("zero gsize is invalid");
        assert!(matches!(
            err,
            ConfigError::Topology(ntk_common::Error::ZeroGsize { level: 1 })
        ));
    }

    #[test]
    fn rejects_malformed_toml() {
        let err = NtkdConfig::from_str("not valid toml {{{").expect_err("malformed toml");
        assert!(matches!(err, ConfigError::Toml(_)));
    }

    #[test]
    fn rejects_a_topology_too_wide_for_the_address_space() {
        // 13 levels of 16 positions need 52 bits; only 22 are usable after the kind bits.
        let text = r#"
            gsizes = [16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16]
            nics = ["eth0"]
            port = 269
        "#;
        let err = NtkdConfig::from_str(text).expect_err("unaddressable topology");
        assert!(matches!(
            err,
            ConfigError::Addressing(
                crate::kernel::addressing::AddressingError::TopologyTooWide { .. }
            )
        ));
    }

    /// The vanilla-reference default: a config that never mentions discovery timing keeps
    /// upstream's real 60 s / 28-30 s cadence.
    #[test]
    fn neighborhood_timing_defaults_to_production_cadence() {
        let config = NtkdConfig::from_str(VALID).expect("valid config parses");
        let timing = config.neighborhood_timing();
        assert_eq!(timing.radar_interval, Duration::from_millis(60_000));
        assert_eq!(
            timing.arc_monitor_interval,
            (Duration::from_millis(28_000), Duration::from_millis(30_000))
        );
    }

    /// A lab/demo config shortens the cadence to milliseconds so a mesh converges in seconds.
    #[test]
    fn neighborhood_timing_overrides_parse_to_millis() {
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0"]
            port = 269
            [neighborhood_timing]
            radar_interval_ms = 200
            arc_monitor_min_ms = 20
            arc_monitor_max_ms = 40
        "#;
        let config = NtkdConfig::from_str(text).expect("timing override parses");
        let timing = config.neighborhood_timing();
        assert_eq!(timing.radar_interval, Duration::from_millis(200));
        assert_eq!(
            timing.arc_monitor_interval,
            (Duration::from_millis(20), Duration::from_millis(40))
        );
    }

    /// `initial_position` is opt-in: absent => the negotiated path, present => a frozen address.
    #[test]
    fn initial_position_defaults_to_none_and_parses_when_present() {
        let config = NtkdConfig::from_str(VALID).expect("valid config parses");
        assert_eq!(config.initial_position(), None);
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0"]
            port = 269
            initial_position = [1, 0, 0, 0]
        "#;
        let config = NtkdConfig::from_str(text).expect("initial_position parses");
        assert_eq!(config.initial_position(), Some(vec![1, 0, 0, 0]));
    }

    /// `network_id` is opt-in (production mints `random_i64`) and pairs with `initial_position`
    /// to express a pre-formed shared network; `transport::start` is what rejects the pair being
    /// half-set.
    #[test]
    fn network_id_defaults_to_none_and_parses_when_present() {
        let config = NtkdConfig::from_str(VALID).expect("valid config parses");
        assert_eq!(config.network_id(), None);
        let text = r#"
            gsizes = [4, 2, 2, 2]
            nics = ["eth0"]
            port = 269
            initial_position = [2, 0, 0, 0]
            network_id = -4721993112345678901
        "#;
        let config = NtkdConfig::from_str(text).expect("network_id parses");
        assert_eq!(config.network_id(), Some(-4721993112345678901));
        assert_eq!(config.initial_position(), Some(vec![2, 0, 0, 0]));
    }
}

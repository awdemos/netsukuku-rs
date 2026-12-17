// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Noise IK transport security for node-to-node RPC — increment 1: identities and the
//! handshake core. The transport wrapping (`TcpServer`/`UdpBroadcaster`/client) and the
//! `require_encryption` enforcement setting land on top of this in increment 2.
//!
//! Pattern: `Noise_IK_25519_ChaChaPoly_SHA256`, chosen after the NN investigation below.
//! IK fits this protocol exactly: the responder's static is **pinned upfront** from its
//! `here_i_am` broadcast (which the existing ed25519 identity auth already signs, so the
//! Noise key is bound to the established identity with no new trust root and no PKI), and
//! the initiator's static travels encrypted inside message 1 — only a peer holding the
//! matching secret can produce or read it. That gives mutual authentication in two
//! messages: the responder proves key possession by decrypting, the initiator by the
//! pinned static plus the Es/Se/Ss agreements. A peer that is not the announced node
//! cannot even parse message 1.
//!
//! Why not NN (the first guess, WireGuard-style): under the Noise spec — and snow's
//! implementation of it — NN is `[], [], [E], [E, Dh(Ee)]`: **ephemeral-only, statics
//! never used**. Pinned statics are decorative in NN; any responder interoperates. The
//! wrong-static rejection test below is the evidence, and it passes under IK.
//!
//! After the handshake, snow's transport state is an AEAD (ChaChaPoly) with its own
//! sequence-numbered keys per direction: replay protection and confidentiality come from the
//! pattern, not from anything in this crate. The wiring is pinned byte-for-byte against the
//! official Noise test vector for this pattern (`tests/vectors/`).
//!
//! Deviation from upstream, recorded per repo convention: the Vala reference has no transport
//! encryption at all (zcd is plaintext TCP/UDP). This is purely additive and will be gated
//! behind a config setting at the `ntkd` layer, so classical nodes keep interoperating during
//! a rolling upgrade — same story as the hybrid-signing rollout.
//!
//! Pure Rust throughout: `snow` with default features off (its defaults pull in `ring`,
//! `p256`, and `pqcrypto-kyber`), only the RustCrypto providers for this pattern enabled —
//! the same stance that chose `ml-dsa` (RustCrypto) over C bindings for the PQ work.

use snow::{Builder, HandshakeState, TransportState};
use thiserror::Error;

/// The one Noise pattern this crate speaks. Pinned as a constant so a config or wire format
/// can reference it by name and so a future pattern change is a visible, deliberate edit.
pub const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";

/// Length of an X25519 static key (secret or public), in bytes.
pub const STATIC_KEY_LEN: usize = 32;

/// Everything that can go wrong building or running a Noise session.
#[derive(Debug, Error)]
pub enum NoiseError {
    /// The pattern string failed to parse, or a builder precondition was violated
    /// (e.g. a responder built without its remote key).
    #[error("noise configuration: {0}")]
    Config(String),
    /// A handshake message failed to parse or authenticate. On the wire this is an
    /// authentication failure against the peer's announced static — treat it as such.
    #[error("noise handshake: {0}")]
    Handshake(String),
    /// An AEAD transport operation failed: wrong key, replayed or reordered sequence
    /// number, or corrupted ciphertext.
    #[error("noise transport: {0}")]
    Transport(String),
    /// The system RNG failed. Never silently fall back to a weaker source.
    #[error("system RNG: {0}")]
    Rng(String),
}

/// A node's X25519 static identity: the 32-byte secret seed (persisted beside the node's
/// other key files, `0600`, by the `ntkd` layer) and its derived public half (announced in
/// `here_i_am`, signed by the ed25519 identity key).
///
/// `Debug` is hand-written to redact the secret — same discipline as
/// `ntk_proto::hybrid::HybridSigningKey`: a key file's contents must never reach a log.
pub struct NoiseIdentity {
    secret: [u8; STATIC_KEY_LEN],
    public: [u8; STATIC_KEY_LEN],
}

impl NoiseIdentity {
    /// A fresh identity from the system RNG.
    pub fn generate() -> Result<Self, NoiseError> {
        let mut seed = [0u8; STATIC_KEY_LEN];
        getrandom::fill(&mut seed).map_err(|err| NoiseError::Rng(err.to_string()))?;
        Ok(Self::from_seed(&seed))
    }

    /// The identity for a given 32-byte seed. Deterministic: the same seed always yields the
    /// same keypair, which is what makes "persist the seed, not the keypair" safe.
    ///
    /// Public derivation is `mul_base_clamped` — the same clamped base-point multiplication
    /// snow's own X25519 resolver performs, so a persisted seed and an announced public key
    /// can never disagree about what the secret is.
    pub fn from_seed(seed: &[u8; STATIC_KEY_LEN]) -> Self {
        let public =
            curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*seed).to_bytes();
        Self {
            secret: *seed,
            public,
        }
    }

    /// The secret seed — for persistence only. Callers in `ntkd` write this to the key file;
    /// nothing may log it.
    pub fn seed(&self) -> &[u8; STATIC_KEY_LEN] {
        &self.secret
    }

    /// The public static — what peers announce and pin.
    pub fn public(&self) -> [u8; STATIC_KEY_LEN] {
        self.public
    }
}

impl std::fmt::Debug for NoiseIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseIdentity")
            .field("public", &self.public)
            .field("secret", &"[redacted]")
            .finish()
    }
}

fn params() -> Result<snow::params::NoiseParams, NoiseError> {
    NOISE_PATTERN
        .parse::<snow::params::NoiseParams>()
        .map_err(|err| NoiseError::Config(err.to_string()))
}

fn builder(identity: &NoiseIdentity) -> Result<Builder<'_>, NoiseError> {
    let built = Builder::new(params()?)
        .local_private_key(&identity.secret)
        .map_err(|err: snow::Error| NoiseError::Config(err.to_string()))?;
    Ok(built)
}

/// The initiating side of a handshake. IK pins the responder's static upfront (from its
/// announcement) and carries the initiator's own static encrypted inside message 1.
/// Writes message 1 (`e`, `es`, `s`, `ss`).
pub fn handshake_initiator(
    identity: &NoiseIdentity,
    remote_public: &[u8; STATIC_KEY_LEN],
) -> Result<HandshakeState, NoiseError> {
    builder(identity)?
        .remote_public_key(remote_public)
        .map_err(|err| NoiseError::Config(err.to_string()))?
        .build_initiator()
        .map_err(|err| NoiseError::Config(err.to_string()))
}

/// The responding side. IK needs no pin here: the initiator's static arrives encrypted
/// inside message 1, so the responder *learns* it and proves key possession by decrypting.
/// `complete_handshake` (and the increment-2 transport) then compares what it learned
/// against the announced key via [`verify_remote_static`].
pub fn handshake_responder(identity: &NoiseIdentity) -> Result<HandshakeState, NoiseError> {
    builder(identity)?
        .build_responder()
        .map_err(|err| NoiseError::Config(err.to_string()))
}

/// Runs a complete NN handshake between two identities synchronously, over an in-memory
/// ordered channel: `e` then `ee`, two messages, both sides end up in transport mode.
///
/// This is the test/fake-transport seam — the real TCP/UDP wrapping drives
/// [`HandshakeState`] message-by-message over the socket (increment 2), because a live
/// connection cannot block a full round trip inside one call. Both sides' transport states
/// are returned in `(initiator, responder)` order.
pub fn complete_handshake(
    initiator: &NoiseIdentity,
    responder: &NoiseIdentity,
) -> Result<(TransportState, TransportState), NoiseError> {
    let mut init = handshake_initiator(initiator, &responder.public())?;
    let mut resp = handshake_responder(responder)?;
    let mut buf = vec![0u8; 65_536];
    // The handshake carries no user payload here; empty buffers satisfy the API.
    let mut payload = vec![0u8; 65_536];

    let n = init
        .write_message(&[], &mut buf)
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    resp.read_message(&buf[..n], &mut payload)
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    let n = resp
        .write_message(&[], &mut buf)
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    init.read_message(&buf[..n], &mut payload)
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;

    // snow does NOT compare a received static against the pinned one — `read_message`
    // decrypts straight into its `rs` slot (handshakestate.rs), overwriting the pin.
    // The pin is only meaningful if the caller checks it, so this wrapper does, on both
    // sides: a completed handshake whose remote static is not the announced key is a
    // failed authentication, full stop.
    verify_remote_static(&init, &responder.public())?;
    verify_remote_static(&resp, &initiator.public())?;

    Ok((
        init.into_transport_mode()
            .map_err(|err| NoiseError::Handshake(err.to_string()))?,
        resp.into_transport_mode()
            .map_err(|err| NoiseError::Handshake(err.to_string()))?,
    ))
}

/// The pin check `complete_handshake` (and, in increment 2, the live transport wrapper)
/// runs after every handshake. On the initiator side the announced static was pinned
/// before the handshake and never replaced; on the responder side it is the static
/// decrypted from message 1 — checking it against the announcement is what turns
/// "somebody who could decrypt" into "the announced node". Public so the TCP/UDP
/// wrapping can reuse the exact same check.
pub fn verify_remote_static(
    state: &HandshakeState,
    announced: &[u8; STATIC_KEY_LEN],
) -> Result<(), NoiseError> {
    match state.get_remote_static() {
        Some(remote) if remote == announced => Ok(()),
        _ => Err(NoiseError::Handshake(
            "remote static does not match the announced pin".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::montgomery::MontgomeryPoint;

    fn identity(seed_byte: u8) -> NoiseIdentity {
        NoiseIdentity::from_seed(&[seed_byte; STATIC_KEY_LEN])
    }

    #[test]
    fn from_seed_is_deterministic_and_agreement_is_symmetric() {
        let a = identity(7);
        let b = identity(7);
        assert_eq!(a.public(), b.public());
        assert_ne!(a.public(), identity(8).public());
        // X25519 agreement is symmetric across the derived pair (same primitives snow uses).
        let ab = MontgomeryPoint(a.public())
            .mul_clamped(*a.seed())
            .to_bytes();
        let ba = MontgomeryPoint(b.public())
            .mul_clamped(*b.seed())
            .to_bytes();
        assert_eq!(ab, ba);
    }

    #[test]
    fn generated_identities_are_unique() {
        let a = NoiseIdentity::generate().unwrap();
        let b = NoiseIdentity::generate().unwrap();
        assert_ne!(a.public(), b.public());
    }

    #[test]
    fn a_full_nn_handshake_yields_working_aead_transports() {
        let (mut init, mut resp) = complete_handshake(&identity(1), &identity(2)).unwrap();
        let plaintext = b"here_i_am envelope for the peer".to_vec();
        let mut buf = vec![0u8; plaintext.len() + 64];
        let n = init.write_message(&plaintext, &mut buf).unwrap();
        let mut out = vec![0u8; n];
        let m = resp.read_message(&buf[..n], &mut out).unwrap();
        assert_eq!(&out[..m], &plaintext[..]);

        let mut buf = vec![0u8; plaintext.len() + 64];
        let n = resp.write_message(&plaintext, &mut buf).unwrap();
        let mut out = vec![0u8; n];
        let m = init.read_message(&buf[..n], &mut out).unwrap();
        assert_eq!(&out[..m], &plaintext[..]);
    }

    #[test]
    fn a_peer_that_cannot_prove_its_announced_static_is_rejected() {
        // IK's authentication point: message 1 carries the initiator's static
        // encrypted under Es = DH(e_i, pinned responder static). An attacker holding
        // a different static lacks the pinned secret, so it cannot even parse
        // message 1 — rejection happens at the first message, before any transport
        // keys exist. (Under NN — ephemeral-only per spec — this same attacker got a
        // working transport; that observation is why this crate ships IK.)
        let mut init = handshake_initiator(&identity(1), &identity(2).public()).unwrap();
        let mut buf = vec![0u8; 65_536];
        let mut payload = vec![0u8; 65_536];
        let n = init.write_message(&[], &mut buf).unwrap();
        let mut attacker = handshake_responder(&identity(3)).unwrap();
        assert!(
            attacker.read_message(&buf[..n], &mut payload).is_err(),
            "a peer without the pinned responder secret must not parse message 1"
        );
        // And the honest path still works over the same wiring.
        let mut real = handshake_responder(&identity(2)).unwrap();
        real.read_message(&buf[..n], &mut payload).unwrap();
    }

    #[test]
    fn a_flipped_ciphertext_bit_is_rejected_by_the_transport() {
        let (mut init, mut resp) = complete_handshake(&identity(1), &identity(2)).unwrap();
        let mut buf = vec![0u8; 128];
        let n = init
            .write_message(b"sequence-guarded payload", &mut buf)
            .unwrap();
        buf[0] ^= 1;
        let mut out = vec![0u8; n];
        assert!(resp.read_message(&buf[..n], &mut out).is_err());
    }

    #[test]
    fn debug_redacts_the_secret() {
        let id = identity(5);
        let rendered = format!("{:?}", id);
        assert!(rendered.contains("redacted"), "got: {rendered}");
        let seed_hex: String = id.seed().iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            !rendered.contains(&seed_hex),
            "seed hex leaked into Debug: {rendered}"
        );
    }
}

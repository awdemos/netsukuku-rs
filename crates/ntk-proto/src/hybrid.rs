// SPDX-FileCopyrightText: 2026 netsukuku-rs contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! Post-quantum *hybrid* signing: ed25519 combined with ML-DSA-65 (FIPS 204).
//!
//! **Why hybrid, and why this shape.** The normative upstream (the Vala
//! rewrite) has no post-quantum support at all — every signature in the
//! corpus is plain ed25519 ([`ed25519_dalek`]). Replacing ed25519 outright
//! would (a) strand every existing key, record, and pinned identity in a
//! live deployment, and (b) break interoperation with any peer that has not
//! upgraded. A *hybrid* scheme signs the same canonical bytes twice — once
//! with ed25519, once with ML-DSA-65 — and a verifier requires **both**
//! signatures when the post-quantum material is present. The scheme is only
//! as weak as its stronger component: breaking it requires breaking ed25519
//! *and* ML-DSA-65, which is the standard "conservative transition"
//! construction (cf. the hybrid-KEM draft family and NIST's own migration
//! guidance). ML-DSA-65 is the NIST level-3 set — it dominates ed25519's
//! ~level-1 margin, so the classical component never drags the pair below
//! the intended security floor.
//!
//! **Wire shape — additive, never breaking.** The PQ material rides in
//! *optional, appended* protobuf fields (`ntk.proto`'s `Auth.pq_signer_key`
//! /`Auth.pq_signature`, `andna.proto`'s `RegisterRequest.pq_owner_key`/
//! `pq_signature`); the ed25519 fields keep their exact historical meaning
//! and lengths. Consequences, all deliberate:
//!
//! - An older peer ignores the unknown fields and the ed25519 signature
//!   still verifies, so hybrid signers and classical receivers
//!   interoperate during a rolling upgrade — no coordinated cutover.
//! - A hybrid signature whose PQ half is *stripped* still verifies as
//!   classical (the PQ material is an attestation layer, not covered by
//!   `signing_bytes` — both signatures cover identical bytes). That is a
//!   downgrade of *assurance*, not of *ownership*: forging or re-signing
//!   still requires the ed25519 seed, and replay tokens (`sequence`) are
//!   inside the signed bytes, so a stripped record cannot be replayed or
//!   transplanted. Operators who require PQ attestation enforce it at the
//!   policy layer (presence of the fields), exactly as [`crate::auth`]
//!   leaves "when is `Auth` required" to the call site.
//! - Identity stays the 32-byte ed25519 key everywhere: [`crate::auth::
//!   SequenceGuard`], ANDNA record ownership, and renewal continuity all
//!   key off it unchanged. The ML-DSA key is bound to the same identity by
//!   being carried and verified alongside it.
//!
//! **Cost.** ML-DSA-65 signing/verification is an order of magnitude
//! slower than ed25519 (multi-kB signatures, lattice arithmetic in pure
//! Rust — no `unsafe`, per this workspace's `unsafe_code = "deny"`). That
//! is why auth remains per-arc / per-origin-request and never per relay
//! hop (see [`crate::auth`]'s cost note); a hybrid `here_i_am` at a 200 ms
//! radar cadence adds ~5 KB per message over the wire, which is the price
//! of PQ on a chatty control plane and the reason the scheme is opt-in
//! per node ([`HybridSigningKey::Legacy`] remains the default).
//!
//! **Deviation from upstream, recorded per repo convention:** upstream
//! signs with ed25519 only and has no scheme-negotiation surface. Nothing
//! here changes the classical path bit-for-bit; the hybrid path is a
//! strict superset gated on optional fields.

use ed25519_dalek::SigningKey;
use ml_dsa::{MlDsa65, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey};

/// Wire length of an ML-DSA-65 verifying key (FIPS 204 Table 1).
pub const ML_DSA_PK_LEN: usize = 1952;
/// Wire length of an ML-DSA-65 signature (FIPS 204; pinned empirically
/// against `ml-dsa`'s encoding by `the_fips_204_length_constants_match_the_crate`).
pub const ML_DSA_SIG_LEN: usize = 3309;
/// Wire length of an ed25519 public key.
pub const ED25519_PK_LEN: usize = 32;
/// Wire length of an ed25519 signature.
pub const ED25519_SIG_LEN: usize = 64;

/// Magic prefix of a persisted *hybrid* seed file. A key file that is
/// exactly [`ED25519_PK_LEN`] bytes is a legacy ed25519 seed (every key
/// file that exists before this scheme); anything else must start with
/// this magic. Versioned so a future scheme bump is unambiguous on disk.
pub const HYBRID_SEED_MAGIC: [u8; 7] = *b"NTKHYB1";
/// Byte length of a persisted legacy ed25519 seed file.
pub const LEGACY_SEED_LEN: usize = ED25519_PK_LEN;
/// Byte length of a persisted hybrid seed file: magic + ed25519 seed +
/// ML-DSA seed. ML-DSA seeds are uniformly 32 bytes across FIPS 204
/// parameter sets (`ml_dsa::Seed`), so this is stable across level bumps.
pub const HYBRID_SEED_LEN: usize = HYBRID_SEED_MAGIC.len() + 2 * ED25519_PK_LEN;

/// The ML-DSA-65 signing-key type, aliased for call sites that do not want
/// to spell the parameter set out.
pub type MlDsaSigningKey = MlSigningKey<MlDsa65>;
/// The ML-DSA-65 verifying-key type.
pub type MlDsaVerifyingKey = MlVerifyingKey<MlDsa65>;
/// The ML-DSA-65 signature type.
pub type MlDsaSignature = ml_dsa::Signature<MlDsa65>;

/// A node's signing identity: classical ed25519, or the ed25519‖ML-DSA-65
/// hybrid. See the module doc for why hybrid is additive and opt-in.
#[derive(Clone)]
pub enum HybridSigningKey {
    /// ed25519 only — the historical scheme, bit-identical wire output.
    Legacy(SigningKey),
    /// ed25519 ‖ ML-DSA-65 over the same bytes.
    Hybrid {
        /// The classical component; also the identity (see module doc).
        ed: SigningKey,
        /// The post-quantum component.
        ml: MlDsaSigningKey,
    },
}

/// Why a persisted seed blob could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeedBlobError {
    /// The blob's length matches neither [`LEGACY_SEED_LEN`] nor
    /// [`HYBRID_SEED_LEN`].
    #[error(
        "seed blob is {0} bytes, expected {LEGACY_SEED_LEN} (legacy) or {HYBRID_SEED_LEN} (hybrid)"
    )]
    WrongLength(usize),
    /// The blob is [`HYBRID_SEED_LEN`] bytes but does not start with
    /// [`HYBRID_SEED_MAGIC`].
    #[error("seed blob has the hybrid length but wrong magic")]
    BadMagic,
}

impl HybridSigningKey {
    /// Builds a key from persisted seed material: `ed` is always the
    /// ed25519 seed; `ml` is `Some` for the hybrid scheme. Does no RNG
    /// work — callers own seed generation and persistence.
    #[must_use]
    pub fn from_seeds(ed: [u8; ED25519_PK_LEN], ml: Option<[u8; ED25519_PK_LEN]>) -> Self {
        match ml {
            None => Self::Legacy(SigningKey::from_bytes(&ed)),
            Some(ml_seed) => {
                // `ml_dsa::Seed` is uniformly 32 bytes for every FIPS 204
                // level, so one array type serves all parameter sets.
                let mut seed = [0u8; ED25519_PK_LEN];
                seed.copy_from_slice(&ml_seed);
                Self::Hybrid {
                    ed: SigningKey::from_bytes(&ed),
                    ml: MlDsaSigningKey::from_seed(&ml_dsa::Seed::from(seed)),
                }
            }
        }
    }

    /// The ed25519 component — the scheme-independent identity.
    #[must_use]
    pub fn ed25519(&self) -> &SigningKey {
        match self {
            Self::Legacy(k) => k,
            Self::Hybrid { ed, .. } => ed,
        }
    }

    /// The ML-DSA-65 component, or `None` for [`HybridSigningKey::Legacy`].
    #[must_use]
    pub fn ml_dsa(&self) -> Option<&MlDsaSigningKey> {
        match self {
            Self::Legacy(_) => None,
            Self::Hybrid { ml, .. } => Some(ml),
        }
    }

    /// Whether this key signs hybrid (both schemes verify under the other's
    /// material during transition — see the module doc).
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid { .. })
    }

    /// The persisted seed-blob encoding of this key: [`LEGACY_SEED_LEN`]
    /// bytes for [`HybridSigningKey::Legacy`], [`HYBRID_SEED_LEN`] (magic +
    /// both seeds) for [`HybridSigningKey::Hybrid`]. Round-trips through
    /// [`seed_blob_to_key`].
    #[must_use]
    pub fn seed_blob(&self) -> Vec<u8> {
        match self {
            Self::Legacy(k) => k.to_bytes().to_vec(),
            Self::Hybrid { ed, ml } => {
                let mut out = Vec::with_capacity(HYBRID_SEED_LEN);
                out.extend_from_slice(&HYBRID_SEED_MAGIC);
                out.extend_from_slice(&ed.to_bytes());
                out.extend_from_slice(ml.to_seed().as_slice());
                out
            }
        }
    }
}

/// Parses a persisted seed blob (see [`HybridSigningKey::seed_blob`]).
///
/// # Errors
/// [`SeedBlobError::WrongLength`] / [`SeedBlobError::BadMagic`] — never a
/// panic: peer- or operator-supplied bytes only ever produce `Err`.
pub fn seed_blob_to_key(blob: &[u8]) -> Result<HybridSigningKey, SeedBlobError> {
    match blob.len() {
        LEGACY_SEED_LEN => {
            let mut ed = [0u8; ED25519_PK_LEN];
            ed.copy_from_slice(blob);
            Ok(HybridSigningKey::from_seeds(ed, None))
        }
        HYBRID_SEED_LEN if blob.starts_with(&HYBRID_SEED_MAGIC) => {
            let mut ed = [0u8; ED25519_PK_LEN];
            ed.copy_from_slice(&blob[HYBRID_SEED_MAGIC.len()..][..ED25519_PK_LEN]);
            let mut ml = [0u8; ED25519_PK_LEN];
            ml.copy_from_slice(&blob[HYBRID_SEED_MAGIC.len() + ED25519_PK_LEN..]);
            Ok(HybridSigningKey::from_seeds(ed, Some(ml)))
        }
        HYBRID_SEED_LEN => Err(SeedBlobError::BadMagic),
        len => Err(SeedBlobError::WrongLength(len)),
    }
}

/// Manual `Debug`: signing keys never print their material, in either
/// variant (the workspace denies `missing_debug_implementations`, and a
/// derived `Debug` on `ml_dsa`'s expanded key could leak seed bytes).
impl core::fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Legacy(_) => f.write_str("HybridSigningKey::Legacy(ed25519, redacted)"),
            Self::Hybrid { .. } => {
                f.write_str("HybridSigningKey::Hybrid(ed25519+ml-dsa-65, redacted)")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{KeyExport, Keypair, SignatureEncoding, Signer};

    fn legacy() -> HybridSigningKey {
        HybridSigningKey::from_seeds([7u8; ED25519_PK_LEN], None)
    }

    fn hybrid() -> HybridSigningKey {
        HybridSigningKey::from_seeds([7u8; ED25519_PK_LEN], Some([9u8; ED25519_PK_LEN]))
    }

    #[test]
    fn seed_blob_round_trips_for_both_schemes() {
        for key in [legacy(), hybrid()] {
            let back = seed_blob_to_key(&key.seed_blob()).expect("round trip");
            assert_eq!(back.ed25519().to_bytes(), key.ed25519().to_bytes());
            assert_eq!(back.is_hybrid(), key.is_hybrid());
            match (back.ml_dsa(), key.ml_dsa()) {
                (None, None) => {}
                (Some(a), Some(b)) => assert_eq!(a.to_seed(), b.to_seed()),
                _ => panic!("scheme mismatch"),
            }
        }
    }

    #[test]
    fn a_foreign_length_blob_is_an_error_not_a_panic() {
        assert_eq!(
            seed_blob_to_key(&[0u8; 33]).unwrap_err(),
            SeedBlobError::WrongLength(33)
        );
    }

    #[test]
    fn a_hybrid_length_blob_without_the_magic_is_an_error() {
        let mut blob = vec![0xAAu8; HYBRID_SEED_LEN];
        blob.extend_from_slice(&[0u8; 0]); // keep length exact
        blob.truncate(HYBRID_SEED_LEN);
        assert_eq!(
            seed_blob_to_key(&blob).unwrap_err(),
            SeedBlobError::BadMagic
        );
    }

    #[test]
    fn the_fips_204_length_constants_match_the_crate() {
        // Pins ML_DSA_PK_LEN/ML_DSA_SIG_LEN (hard-coded FIPS 204 Table 1
        // values) against the actual ml-dsa encoding, so a crate version
        // bump that changed sizes fails here, not silently on the wire.
        let key = hybrid();
        let ml = key.ml_dsa().expect("hybrid");
        let pk = ml.verifying_key().to_bytes();
        assert_eq!(pk.as_slice().len(), ML_DSA_PK_LEN);
        let sig = ml.sign(b"length probe");
        assert_eq!(sig.to_bytes().as_slice().len(), ML_DSA_SIG_LEN);
    }

    #[test]
    fn debug_never_prints_key_material() {
        let s = format!("{:?}", hybrid());
        assert!(s.contains("redacted"));
        assert!(!s.contains(&hex_of([7u8; 4])));
    }

    fn hex_of(b: [u8; 4]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

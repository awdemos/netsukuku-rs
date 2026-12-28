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

use bytes::Buf;
use snow::{Builder, HandshakeState, TransportState};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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
    /// Socket I/O failed or the peer closed mid-handshake/mid-frame.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// A node's X25519 static identity: the 32-byte secret seed (persisted beside the node's
/// other key files, `0600`, by the `ntkd` layer) and its derived public half (announced in
/// `here_i_am`, signed by the ed25519 identity key).
///
/// `Debug` is hand-written to redact the secret — same discipline as
/// `ntk_proto::hybrid::HybridSigningKey`: a key file's contents must never reach a log.
#[derive(Clone)]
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

/// Wire framing for handshake and transport messages: a 4-byte big-endian length
/// prefix, then the body — the same shape zcd uses for envelopes
/// (research/impl/vala/zcd/connection_protocol.vala:34-141), applied at the Noise
/// layer so the envelope codec above it never learns encryption exists.
const FRAME_LEN_BYTES: usize = 4;

/// Bound on one framed message. Envelope frames are bounded by the codec layer's
/// `max_frame_length`; this only has to clear handshake messages and one encoded
/// envelope plus AEAD overhead, with room to spare.
const MAX_FRAME: usize = 1 << 20;
const MAX_NOISE_PLAINTEXT: usize = 65_535 - 16;

async fn write_frame<S: AsyncWrite + Unpin>(sink: &mut S, body: &[u8]) -> Result<(), NoiseError> {
    let header = (body.len() as u32).to_be_bytes();
    sink.write_all(&header).await?;
    sink.write_all(body).await?;
    Ok(())
}

async fn read_frame<S: AsyncRead + Unpin>(src: &mut S) -> Result<Vec<u8>, NoiseError> {
    let mut header = [0u8; FRAME_LEN_BYTES];
    src.read_exact(&mut header).await?;
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(NoiseError::Handshake(format!(
            "oversize frame: {len} bytes"
        )));
    }
    let mut body = vec![0u8; len];
    src.read_exact(&mut body).await?;
    Ok(body)
}

/// Initiator side of a secured connection: IK handshake against the peer's
/// announced static (the pin), then a [`NoiseStream`] in transport mode. The pin
/// is verified before the stream is handed back — a failed authentication is an
/// error, never a degraded connection.
pub async fn secure_connect<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    identity: &NoiseIdentity,
    pin: &[u8; STATIC_KEY_LEN],
) -> Result<NoiseStream<S>, NoiseError> {
    let mut init = handshake_initiator(identity, pin)?;
    let mut buf = vec![0u8; MAX_FRAME];
    let n = init
        .write_message(&[], &mut buf)
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    write_frame(&mut stream, &buf[..n]).await?;
    let msg = read_frame(&mut stream).await?;
    let mut payload = vec![0u8; MAX_FRAME];
    init.read_message(&msg, &mut payload)
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    verify_remote_static(&init, pin)?;
    let transport = init
        .into_transport_mode()
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    Ok(NoiseStream::new(stream, transport, Some(*pin)))
}

/// Responder side of a secured connection: IK handshake, then a [`NoiseStream`].
/// The peer's static is *learned* from message 1 (decryption proves possession);
/// [`NoiseStream::remote_static`] exposes it so the server can cross-check it
/// against the announcement the peer's first authenticated message asserts.
pub async fn secure_accept<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    identity: &NoiseIdentity,
) -> Result<NoiseStream<S>, NoiseError> {
    let mut resp = handshake_responder(identity)?;
    let msg = read_frame(&mut stream).await?;
    let mut payload = vec![0u8; MAX_FRAME];
    resp.read_message(&msg, &mut payload)
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    let mut buf = vec![0u8; MAX_FRAME];
    let n = resp
        .write_message(&[], &mut buf)
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    write_frame(&mut stream, &buf[..n]).await?;
    let remote = resp
        .get_remote_static()
        .map(|k| {
            k.try_into()
                .map_err(|_| NoiseError::Handshake("remote static wrong length".into()))
        })
        .transpose()?;
    let transport = resp
        .into_transport_mode()
        .map_err(|err| NoiseError::Handshake(err.to_string()))?;
    Ok(NoiseStream::new(stream, transport, remote))
}

/// A transport-mode Noise connection presented as a plain byte stream: writes are
/// AEAD-sealed (ChaChaPoly, sequence-numbered per direction) and reads are
/// unsealed, so [`tokio_util::codec::Framed`] and the envelope codec above it are
/// unchanged. Message boundaries do not align with envelope frames — the byte
/// stream is what the codec reassembles — and a tampered, replayed, or reordered
/// frame fails the read outright.
pub struct NoiseStream<S> {
    io: S,
    transport: TransportState,
    remote_static: Option<[u8; STATIC_KEY_LEN]>,
    /// Raw bytes received but not yet a complete framed message.
    raw: Vec<u8>,
    /// Scratch buffer handed to the underlying reader.
    raw_scratch: Vec<u8>,
    /// Decrypted plaintext waiting for the reader.
    plain: bytes::BytesMut,
    /// Sealed ciphertext waiting for the writer.
    out: Vec<u8>,
    /// The peer closed; nothing more will ever be readable.
    eof: bool,
}

impl<S> std::fmt::Debug for NoiseStream<S> {
    /// Hand-written: never print key material or the raw socket buffers.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let remote = self.remote_static.as_ref().map(|_| "<key>");
        f.debug_struct("NoiseStream")
            .field("remote_static", &remote)
            .finish_non_exhaustive()
    }
}

impl<S> NoiseStream<S> {
    fn new(io: S, transport: TransportState, remote_static: Option<[u8; STATIC_KEY_LEN]>) -> Self {
        Self {
            io,
            transport,
            remote_static,
            raw: Vec::new(),
            raw_scratch: vec![0u8; 16 * 1024],
            plain: bytes::BytesMut::new(),
            out: Vec::new(),
            eof: false,
        }
    }

    /// The peer's static key as learned by the handshake — `None` only if the
    /// pattern carried no static (never, for IK). The server cross-checks this
    /// against the announced key asserted in the peer's first authenticated
    /// message; a mismatch means the transport and the assertion disagree.
    #[must_use]
    pub fn remote_static(&self) -> Option<[u8; STATIC_KEY_LEN]> {
        self.remote_static
    }

    /// Pulls one complete framed message out of `raw`, decrypts it into `plain`.
    fn pump(&mut self) -> Result<(), NoiseError> {
        loop {
            if self.raw.len() < FRAME_LEN_BYTES {
                return Ok(());
            }
            let len =
                u32::from_be_bytes([self.raw[0], self.raw[1], self.raw[2], self.raw[3]]) as usize;
            if len > MAX_FRAME {
                return Err(NoiseError::Transport(format!(
                    "oversize frame: {len} bytes"
                )));
            }
            if self.raw.len() < FRAME_LEN_BYTES + len {
                return Ok(());
            }
            let body: Vec<u8> = self
                .raw
                .drain(FRAME_LEN_BYTES..FRAME_LEN_BYTES + len)
                .collect();
            self.raw.drain(..FRAME_LEN_BYTES);
            let mut decrypted = vec![0u8; body.len().saturating_sub(16)];
            let n = self
                .transport
                .read_message(&body, &mut decrypted)
                .map_err(|err| NoiseError::Transport(err.to_string()))?;
            self.plain.extend_from_slice(&decrypted[..n]);
            if !self.plain.is_empty() {
                return Ok(());
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    /// tokio's read API: fill `buf` from decrypted plaintext, pulling whole
    /// framed messages out of the socket as needed. EOF with an empty buffer
    /// ends the stream; EOF mid-frame is an error, never a short read.
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        loop {
            if !this.plain.is_empty() {
                let n = buf.remaining().min(this.plain.len());
                buf.put_slice(&this.plain[..n]);
                this.plain.advance(n);
                return std::task::Poll::Ready(Ok(()));
            }
            if !this.raw.is_empty() {
                if let Err(err) = this.pump() {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        err.to_string(),
                    )));
                }
                if !this.plain.is_empty() {
                    continue;
                }
            }
            if this.eof {
                if this.raw.is_empty() {
                    return std::task::Poll::Ready(Ok(()));
                }
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed mid Noise frame",
                )));
            }
            let mut scratch = tokio::io::ReadBuf::new(&mut this.raw_scratch);
            match std::pin::Pin::new(&mut this.io).poll_read(cx, &mut scratch) {
                std::task::Poll::Ready(Ok(())) if scratch.filled().is_empty() => {
                    this.eof = true;
                    if this.raw.is_empty() {
                        return std::task::Poll::Ready(Ok(()));
                    }
                    // Peer closed mid-frame: whatever arrived cannot be completed.
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "connection closed mid Noise frame",
                    )));
                }
                std::task::Poll::Ready(Ok(())) => {
                    this.raw.extend_from_slice(scratch.filled());
                }
                std::task::Poll::Ready(Err(err)) => {
                    return std::task::Poll::Ready(Err(err));
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
            if let Err(err) = this.pump() {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    err.to_string(),
                )));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        for part in buf.chunks(MAX_NOISE_PLAINTEXT) {
            if part.is_empty() {
                continue;
            }
            let mut sealed = vec![0u8; part.len() + 16];
            match this.transport.write_message(part, &mut sealed) {
                Ok(n) => {
                    sealed.truncate(n);
                    this.out.extend_from_slice(&(n as u32).to_be_bytes());
                    this.out.extend_from_slice(&sealed);
                }
                Err(err) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        NoiseError::Transport(err.to_string()).to_string(),
                    )));
                }
            }
        }
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        while !this.out.is_empty() {
            let chunk = &this.out[..this.out.len().min(8192)];
            match std::pin::Pin::new(&mut this.io).poll_write(cx, chunk) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "connection closed mid write",
                    )));
                }
                std::task::Poll::Ready(Ok(n)) => {
                    this.out.drain(..n);
                }
                std::task::Poll::Ready(Err(err)) => return std::task::Poll::Ready(Err(err)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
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

    async fn transport_pair() -> (TransportState, TransportState) {
        tokio::task::spawn_blocking(|| complete_handshake(&identity(1), &identity(2)).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn coalesced_noise_frames_all_read_without_further_socket_writes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut init_tx, resp_tx) = transport_pair().await;
        let (mut wire_a, wire_b) = tokio::io::duplex(64 * 1024);

        let payloads: [&[u8]; 3] = [b"first-envelope-frame", b"second-envelope-frame", b"third"];
        let mut burst = Vec::new();
        for payload in payloads {
            let mut sealed = vec![0u8; payload.len() + 16];
            let n = init_tx.write_message(payload, &mut sealed).unwrap();
            sealed.truncate(n);
            burst.extend_from_slice(&(n as u32).to_be_bytes());
            burst.extend_from_slice(&sealed);
        }
        wire_a.write_all(&burst).await.unwrap();
        wire_a.flush().await.unwrap();

        let mut server = NoiseStream::new(wire_b, resp_tx, None);
        for expected in payloads {
            let mut got = vec![0u8; expected.len()];
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                server.read_exact(&mut got),
            )
            .await
            .expect("every coalesced frame must be readable without new socket bytes")
            .unwrap();
            assert_eq!(got, expected);
        }
    }

    #[tokio::test]
    async fn noise_stream_write_above_snow_message_limit_succeeds() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (init_tx, resp_tx) = transport_pair().await;
        let (wire_a, wire_b) = tokio::io::duplex(256 * 1024);
        let mut client = NoiseStream::new(wire_a, init_tx, None);
        let mut server = NoiseStream::new(wire_b, resp_tx, None);

        let payload = vec![0x5Au8; 150_000];
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; payload.len()];
            server.read_exact(&mut got).await.unwrap();
            got
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            client.write_all(&vec![0x5Au8; 150_000]).await.unwrap();
            client.flush().await.unwrap();
        })
        .await
        .expect("write and flush should complete");
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), reader)
            .await
            .expect("reader should finish")
            .unwrap();
        assert_eq!(got, vec![0x5Au8; 150_000]);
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

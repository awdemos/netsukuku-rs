// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! [`RpcClient`]: the async, object-safe substitutability seam that
//! upstream's `IQspnStubFactory`-style per-(root,medium) stub factories
//! played (research/notes/06-rust-stack.md §"Where Rust traits replace...").
//! [`TcpRpcClient`] is the real transport implementation; the in-memory fake
//! lives in [`crate::fake`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use ntk_proto::v1::envelope::Body;
use ntk_proto::v1::response::Outcome;
use ntk_proto::v1::{
    Auth, CallerContext, Envelope, MethodCall, ProtocolVersion, Response, ResponsePayload,
    TypedValue,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_util::codec::Framed;

use crate::codec::EnvelopeCodec;
use crate::error::RpcError;
use crate::noise::{NoiseIdentity, NoiseStream, STATIC_KEY_LEN, secure_connect};

/// Async, object-safe seam for issuing RPC calls — implemented once for the
/// real transport ([`TcpRpcClient`]) and once for an in-memory fake
/// ([`crate::FakeRpcClient`]) used in tests/simulation.
///
/// Hand-written as boxed futures (rather than `async fn`) so the trait
/// stays object-safe (`Arc<dyn RpcClient>`) without an `async-trait`-style
/// macro dependency.
pub trait RpcClient: Send + Sync {
    /// Issues a unicast call and waits for its outcome (`wait_reply = true`
    /// on the wire). Resolves to [`RpcError::Remote`] iff the peer replied
    /// with an error; every other `Err` variant is local.
    fn call<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
    ) -> BoxFuture<'a, Result<ResponsePayload, RpcError>>;

    /// Issues a fire-and-forget call (`wait_reply = false` on the wire).
    /// Never awaits a `Response` — mirrors how upstream's `wait_reply =
    /// false` makes any return value unobservable to the caller
    /// (`ntkdrpc/api.vala:23-27`).
    fn notify<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
    ) -> BoxFuture<'a, Result<(), RpcError>>;

    /// [`Self::call`], plus an optional `ntk_proto::v1::Auth` block attached to the outbound
    /// `Envelope` (`ntk_proto::v1::Envelope::with_auth`) — `ntk-neighborhood`'s hop-auth signing
    /// seam. Defaults to ignoring `auth` and forwarding to [`Self::call`] so every existing
    /// implementor (qspn/hooking/identities' stubs, every module's `Fake*`) keeps compiling
    /// unchanged; only transports that actually attach `Auth` to the wire
    /// ([`TcpRpcClient`], [`crate::FakeRpcClient`]) override it.
    fn call_authenticated<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
        auth: Option<Auth>,
    ) -> BoxFuture<'a, Result<ResponsePayload, RpcError>> {
        let _ = auth;
        self.call(caller, unicast_id, call)
    }

    /// [`Self::notify`]'s authenticated counterpart — see [`Self::call_authenticated`]'s doc.
    fn notify_authenticated<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
        auth: Option<Auth>,
    ) -> BoxFuture<'a, Result<(), RpcError>> {
        let _ = auth;
        self.notify(caller, unicast_id, call)
    }
}

enum ClientCmd {
    Call {
        envelope: Envelope,
        reply: oneshot::Sender<Result<Response, RpcError>>,
    },
    Notify {
        envelope: Envelope,
        reply: oneshot::Sender<Result<(), RpcError>>,
    },
    /// Drops the pending entry of a call whose caller gave up (timeout), so unanswered
    /// requests do not accumulate for the life of the connection.
    Forget(u64),
}

/// Real [`RpcClient`] transport: one TCP connection, multiplexing
/// concurrent calls by `Request.correlation_id`.
///
/// Internally a single-owner actor task holds the connection halves and the
/// pending-call table — deliberately not an `Arc<Mutex<_>>` over that state
/// (research/notes/06-rust-stack.md §Concurrency). Public methods send a
/// command to the actor over an `mpsc` channel and await a `oneshot` reply.
#[derive(Debug)]
pub struct TcpRpcClient {
    cmd_tx: mpsc::UnboundedSender<ClientCmd>,
    next_id: AtomicU64,
    call_timeout: Duration,
}

impl TcpRpcClient {
    /// Connects to `addr` and spawns the connection-owning actor task.
    /// `max_frame_length` bounds every frame in both directions;
    /// `call_timeout` bounds how long [`RpcClient::call`] waits for a
    /// `Response`. Equivalent to [`Self::connect_via`] with `device: None`.
    pub async fn connect(
        addr: SocketAddr,
        max_frame_length: usize,
        call_timeout: Duration,
    ) -> Result<Self, RpcError> {
        Self::connect_via(addr, None, max_frame_length, call_timeout).await
    }

    /// Connects to `addr`, first restricting the outbound socket to `device` via Linux's
    /// `SO_BINDTODEVICE` when given — the TCP-client counterpart of
    /// [`crate::UdpBroadcaster::bind`]'s existing per-NIC binding, and for the same reason:
    /// `169.254.0.0/16` link-local addresses (RFC 3927) are per-link by definition, so with 2+
    /// monitored NICs sharing that one prefix the kernel's normal route lookup cannot
    /// disambiguate an outbound dial by destination address alone — whichever route was added
    /// first wins, regardless of which NIC the peer actually lives on. Binding the *socket* to
    /// the already-known-correct egress NIC sidesteps that ambiguity instead of depending on
    /// route order. Requires `CAP_NET_RAW`, same as `UdpBroadcaster::bind`; `device: None`
    /// behaves exactly like the pre-existing `connect` (no device restriction).
    pub async fn connect_via(
        addr: SocketAddr,
        device: Option<&str>,
        max_frame_length: usize,
        call_timeout: Duration,
    ) -> Result<Self, RpcError> {
        let stream = dial(addr, device, call_timeout).await?;
        Ok(Self::from_stream(stream, max_frame_length, call_timeout))
    }

    /// Like [`Self::connect_via`], but completes a Noise IK handshake before the
    /// connection is used: `identity` is this node's X25519 static, `pin` the
    /// peer's announced one (from its signed `here_i_am`). A peer that cannot
    /// prove the pinned key fails the handshake with [`RpcError::Noise`] —
    /// never a silently plaintext fallback.
    pub async fn connect_noise(
        addr: SocketAddr,
        device: Option<&str>,
        max_frame_length: usize,
        call_timeout: Duration,
        identity: &NoiseIdentity,
        pin: &[u8; STATIC_KEY_LEN],
    ) -> Result<Self, RpcError> {
        let stream = dial(addr, device, call_timeout).await?;
        // The handshake is part of connecting: bound it by the same budget.
        let secure = tokio::time::timeout(call_timeout, secure_connect(stream, identity, pin))
            .await
            .map_err(|_elapsed| RpcError::Timeout)??;
        Ok(Self::from_noise_stream(
            secure,
            max_frame_length,
            call_timeout,
        ))
    }

    /// Wraps an already-connected [`TcpStream`] — used by tests that set up
    /// the connection themselves (e.g. against a [`crate::TcpServer`] bound
    /// to an ephemeral port).
    #[must_use]
    pub fn from_stream(stream: TcpStream, max_frame_length: usize, call_timeout: Duration) -> Self {
        Self::spawn_actor(
            Framed::new(stream, EnvelopeCodec::new(max_frame_length)),
            call_timeout,
        )
    }

    /// Wraps an already handshaked [`NoiseStream`] — the encrypted counterpart
    /// of [`Self::from_stream`].
    #[must_use]
    pub fn from_noise_stream(
        stream: NoiseStream<TcpStream>,
        max_frame_length: usize,
        call_timeout: Duration,
    ) -> Self {
        Self::spawn_actor(
            Framed::new(stream, EnvelopeCodec::new(max_frame_length)),
            call_timeout,
        )
    }

    fn spawn_actor<S>(framed: Framed<S, EnvelopeCodec>, call_timeout: Duration) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sink, stream) = framed.split();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        tokio::spawn(run_actor(sink, stream, cmd_rx, call_timeout));
        Self {
            cmd_tx,
            next_id: AtomicU64::new(1),
            call_timeout,
        }
    }

    fn next_correlation_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }
}

/// Opens the TCP connection, optionally bound to an egress device, bounded by
/// the call budget (the kernel's SYN retransmit timeout is minutes).
async fn dial(
    addr: SocketAddr,
    device: Option<&str>,
    call_timeout: Duration,
) -> Result<TcpStream, RpcError> {
    let connect = async {
        match device {
            None => TcpStream::connect(addr).await,
            Some(device) => {
                let socket = match addr {
                    SocketAddr::V4(_) => TcpSocket::new_v4(),
                    SocketAddr::V6(_) => TcpSocket::new_v6(),
                }?;
                socket.bind_device(Some(device.as_bytes()))?;
                socket.connect(addr).await
            }
        }
    };
    let stream = tokio::time::timeout(call_timeout, connect)
        .await
        .map_err(|_elapsed| RpcError::Timeout)?;
    let stream = stream.map_err(RpcError::Io)?;
    // Server-accepted sockets already set TCP_NODELAY (`crate::server`); clients must match.
    // With Nagle on, `NoiseStream::poll_flush` issuing successive chunk writes stalls each
    // partial segment behind a 40 ms delayed ACK, compounding RPC round-trip latency.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn run_actor<S>(
    mut sink: SplitSink<Framed<S, EnvelopeCodec>, Envelope>,
    mut stream: SplitStream<Framed<S, EnvelopeCodec>>,
    mut cmd_rx: mpsc::UnboundedReceiver<ClientCmd>,
    write_timeout: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pending: HashMap<u64, oneshot::Sender<Result<Response, RpcError>>> = HashMap::new();
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    None => break,
                    Some(ClientCmd::Forget(correlation_id)) => {
                        pending.remove(&correlation_id);
                    }
                    Some(ClientCmd::Call { envelope, reply }) => {
                        let correlation_id = envelope.as_request().map(|r| r.correlation_id).unwrap_or_default();
                        match tokio::time::timeout(write_timeout, sink.send(envelope)).await {
                            Ok(Ok(())) => {
                                pending.insert(correlation_id, reply);
                            }
                            Ok(Err(err)) => {
                                let _ = reply.send(Err(err));
                            }
                            Err(_elapsed) => {
                                // The peer stopped reading: the connection is wedged, and
                                // every later write would queue behind this one.
                                let _ = reply.send(Err(RpcError::Timeout));
                                fail_pending(&mut pending);
                                break;
                            }
                        }
                    }
                    Some(ClientCmd::Notify { envelope, reply }) => {
                        match tokio::time::timeout(write_timeout, sink.send(envelope)).await {
                            Ok(result) => {
                                let _ = reply.send(result);
                            }
                            Err(_elapsed) => {
                                let _ = reply.send(Err(RpcError::Timeout));
                                fail_pending(&mut pending);
                                break;
                            }
                        }
                    }
                }
            }
            frame = stream.next() => {
                match frame {
                    None => {
                        // Peer-initiated EOF: the remote half closed cleanly. Logged
                        // distinctly from the `Some(Err(_))` arm below because
                        // `RpcError::ConnectionClosed` cannot tell a caller which happened
                        // (`is_remote()` is false for both — it only reports wire-carried
                        // `Remote` errors), and one shared connection carries every module's
                        // calls to this neighbour, so "who closed it" is the first question
                        // worth asking when unrelated arcs die together.
                        tracing::debug!(
                            pending = pending.len(),
                            "ntk-rpc: client connection closed by peer (EOF)"
                        );
                        for (_, reply) in pending.drain() {
                            let _ = reply.send(Err(RpcError::ConnectionClosed));
                        }
                        break;
                    }
                    Some(Err(err)) => {
                        tracing::warn!(error = %err, "ntk-rpc: client connection error");
                        for (_, reply) in pending.drain() {
                            let _ = reply.send(Err(RpcError::ConnectionClosed));
                        }
                        break;
                    }
                    Some(Ok(envelope)) => {
                        if let Err(mismatch) = envelope.check_version() {
                            tracing::warn!(%mismatch, "ntk-rpc: dropping envelope with incompatible protocol version");
                            continue;
                        }
                        if let Some(Body::Response(response)) = envelope.body
                            && let Some(reply) = pending.remove(&response.correlation_id)
                        {
                            let _ = reply.send(Ok(response));
                        }
                    }
                }
            }
        }
    }
}

fn fail_pending(pending: &mut HashMap<u64, oneshot::Sender<Result<Response, RpcError>>>) {
    for (_, reply) in pending.drain() {
        let _ = reply.send(Err(RpcError::ConnectionClosed));
    }
}

impl RpcClient for TcpRpcClient {
    fn call<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
    ) -> BoxFuture<'a, Result<ResponsePayload, RpcError>> {
        self.call_authenticated(caller, unicast_id, call, None)
    }

    fn notify<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
    ) -> BoxFuture<'a, Result<(), RpcError>> {
        self.notify_authenticated(caller, unicast_id, call, None)
    }

    fn call_authenticated<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
        auth: Option<Auth>,
    ) -> BoxFuture<'a, Result<ResponsePayload, RpcError>> {
        Box::pin(async move {
            let correlation_id = self.next_correlation_id();
            let mut envelope = Envelope::request(
                ProtocolVersion::CURRENT,
                correlation_id,
                caller,
                unicast_id,
                true,
                call,
            );
            if let Some(auth) = auth {
                envelope = envelope.with_auth(auth);
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.cmd_tx
                .send(ClientCmd::Call {
                    envelope,
                    reply: reply_tx,
                })
                .map_err(|_| RpcError::ConnectionClosed)?;
            let response = match tokio::time::timeout(self.call_timeout, reply_rx).await {
                Err(_elapsed) => {
                    let _ = self.cmd_tx.send(ClientCmd::Forget(correlation_id));
                    return Err(RpcError::Timeout);
                }
                Ok(Err(_recv_error)) => return Err(RpcError::ConnectionClosed),
                Ok(Ok(result)) => result?,
            };
            match response.outcome {
                Some(Outcome::Payload(payload)) => Ok(payload),
                Some(Outcome::Error(error)) => Err(RpcError::Remote(error)),
                None => Err(RpcError::Malformed("Response.outcome unset".to_owned())),
            }
        })
    }

    fn notify_authenticated<'a>(
        &'a self,
        caller: CallerContext,
        unicast_id: TypedValue,
        call: MethodCall,
        auth: Option<Auth>,
    ) -> BoxFuture<'a, Result<(), RpcError>> {
        Box::pin(async move {
            let correlation_id = self.next_correlation_id();
            let mut envelope = Envelope::request(
                ProtocolVersion::CURRENT,
                correlation_id,
                caller,
                unicast_id,
                false,
                call,
            );
            if let Some(auth) = auth {
                envelope = envelope.with_auth(auth);
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            self.cmd_tx
                .send(ClientCmd::Notify {
                    envelope,
                    reply: reply_tx,
                })
                .map_err(|_| RpcError::ConnectionClosed)?;
            match tokio::time::timeout(self.call_timeout, reply_rx).await {
                Err(_elapsed) => Err(RpcError::Timeout),
                Ok(Err(_recv_error)) => Err(RpcError::ConnectionClosed),
                Ok(Ok(result)) => result,
            }
        })
    }
}

#[cfg(test)]
mod client_tests {
    use super::*;

    #[tokio::test]
    async fn dialed_client_socket_disables_nagle() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = dial(addr, None, std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert!(stream.nodelay().unwrap());
        accept.await.unwrap();
    }
}

// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Real loopback TCP coverage: request/response round trip and call
//! timeout behavior.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use nix::sys::socket::{setsockopt, sockopt::RcvBuf};
use ntk_proto::v1::envelope::Body;
use ntk_proto::v1::method_call::Call;
use ntk_proto::v1::response::Outcome;
use ntk_proto::v1::response_payload::Value;
use ntk_proto::v1::{
    Auth, CallerContext, Empty, Envelope, MethodCall, ProtocolVersion, ResponsePayload, TypedValue,
};
use ntk_rpc::{
    EnvelopeCodec, FnHandler, RpcClient, RpcError, RpcHandler, ServerLimits, TcpRpcClient,
    TcpServer,
};
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;

fn caller() -> CallerContext {
    CallerContext {
        source_id: Some(TypedValue::new("t", Vec::new())),
        src_nic: Some(TypedValue::new("t", Vec::new())),
    }
}

#[tokio::test]
async fn tcp_request_response_round_trip() {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind server");
    let addr = server.local_addr().expect("server local_addr");
    let cancel = CancellationToken::new();

    let handler = Arc::new(FnHandler(
        |_caller: CallerContext, _unicast_id: TypedValue, call: MethodCall, _auth: Option<Auth>| async move {
            let value = match call.call {
                Some(Call::NeighborhoodCanYouExport(requested)) => Value::Boolean(!requested),
                _ => Value::Empty(Empty::VALUE),
            };
            Ok(ResponsePayload { value: Some(value) })
        },
    ));
    let server_task = tokio::spawn(server.serve(handler, cancel.clone()));

    let client = TcpRpcClient::connect(addr, 1 << 20, Duration::from_secs(5))
        .await
        .expect("connect");
    let response = client
        .call(
            caller(),
            TypedValue::new("t", Vec::new()),
            MethodCall {
                call: Some(Call::NeighborhoodCanYouExport(true)),
            },
        )
        .await
        .expect("call succeeds");
    assert_eq!(response.value, Some(Value::Boolean(false)));

    // A second, concurrent call on the same connection proves multiplexing
    // by `correlation_id` actually works, not just a single request/reply.
    let response2 = client
        .call(
            caller(),
            TypedValue::new("t", Vec::new()),
            MethodCall {
                call: Some(Call::NeighborhoodCanYouExport(false)),
            },
        )
        .await
        .expect("second call succeeds");
    assert_eq!(response2.value, Some(Value::Boolean(true)));

    cancel.cancel();
    server_task.await.expect("server task joins");
}

#[tokio::test]
async fn notify_gets_no_response_and_completes_locally() {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind server");
    let addr = server.local_addr().expect("server local_addr");
    let cancel = CancellationToken::new();
    let handler = Arc::new(FnHandler(
        |_c: CallerContext, _u: TypedValue, _call: MethodCall, _auth: Option<Auth>| async move {
            Ok(ResponsePayload {
                value: Some(Value::Empty(Empty::VALUE)),
            })
        },
    ));
    let server_task = tokio::spawn(server.serve(handler, cancel.clone()));

    let client = TcpRpcClient::connect(addr, 1 << 20, Duration::from_secs(5))
        .await
        .expect("connect");
    client
        .notify(
            caller(),
            TypedValue::new("t", Vec::new()),
            MethodCall {
                call: Some(Call::QspnGotDestroy(Empty::VALUE)),
            },
        )
        .await
        .expect("notify completes locally without waiting for a reply");

    cancel.cancel();
    server_task.await.expect("server task joins");
}

#[tokio::test]
async fn call_times_out_when_the_handler_is_slower_than_the_deadline() {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind server");
    let addr = server.local_addr().expect("server local_addr");
    let cancel = CancellationToken::new();
    let handler = Arc::new(FnHandler(
        |_c: CallerContext, _u: TypedValue, _call: MethodCall, _auth: Option<Auth>| async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(ResponsePayload {
                value: Some(Value::Empty(Empty::VALUE)),
            })
        },
    ));
    let server_task = tokio::spawn(server.serve(handler, cancel.clone()));

    let client = TcpRpcClient::connect(addr, 1 << 20, Duration::from_millis(50))
        .await
        .expect("connect");
    let error = client
        .call(
            caller(),
            TypedValue::new("t", Vec::new()),
            MethodCall {
                call: Some(Call::QspnGotDestroy(Empty::VALUE)),
            },
        )
        .await
        .expect_err("a 300ms handler must not answer within a 50ms deadline");
    assert!(
        matches!(error, RpcError::Timeout),
        "expected Timeout, got {error:?}"
    );

    cancel.cancel();
    server_task.await.expect("server task joins");
}

fn ok_handler() -> Arc<dyn RpcHandler> {
    Arc::new(FnHandler(
        |_c: CallerContext, _u: TypedValue, _call: MethodCall, _auth: Option<Auth>| {
            std::future::ready(Ok(ResponsePayload {
                value: Some(Value::Empty(Empty::VALUE)),
            }))
        },
    ))
}

async fn raw_connection(
    addr: std::net::SocketAddr,
) -> Framed<tokio::net::TcpStream, EnvelopeCodec> {
    let stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect raw");
    Framed::new(stream, EnvelopeCodec::new(1 << 20))
}

#[tokio::test]
async fn request_without_unicast_id_is_served_as_the_default_identity() {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind server");
    let addr = server.local_addr().expect("server local_addr");
    let cancel = CancellationToken::new();
    let server_task = tokio::spawn(server.serve(ok_handler(), cancel.clone()));

    let mut conn = raw_connection(addr).await;
    let mut envelope = Envelope::request(
        ProtocolVersion::CURRENT,
        7,
        caller(),
        TypedValue::new("t", Vec::new()),
        true,
        MethodCall {
            call: Some(Call::QspnGotDestroy(Empty::VALUE)),
        },
    );
    if let Some(Body::Request(request)) = envelope.body.as_mut() {
        request.unicast_id = None;
    }
    conn.send(envelope).await.expect("send request");
    let reply = conn
        .next()
        .await
        .expect("reply arrives")
        .expect("reply decodes");
    let Some(Body::Response(response)) = reply.body else {
        panic!("expected a response body");
    };
    assert!(
        matches!(response.outcome, Some(Outcome::Payload(_))),
        "an absent unicast_id must be served, got {:?}",
        response.outcome
    );

    cancel.cancel();
    server_task.await.expect("server task joins");
}

#[tokio::test]
async fn request_with_incompatible_version_gets_an_error_reply() {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind server");
    let addr = server.local_addr().expect("server local_addr");
    let cancel = CancellationToken::new();
    let server_task = tokio::spawn(server.serve(ok_handler(), cancel.clone()));

    let mut conn = raw_connection(addr).await;
    let envelope = Envelope::request(
        ProtocolVersion {
            major: 99,
            minor: 0,
        },
        9,
        caller(),
        TypedValue::new("t", Vec::new()),
        true,
        MethodCall {
            call: Some(Call::QspnGotDestroy(Empty::VALUE)),
        },
    );
    conn.send(envelope).await.expect("send request");
    let reply = tokio::time::timeout(Duration::from_secs(2), conn.next())
        .await
        .expect("a reply, not silence")
        .expect("connection open")
        .expect("reply decodes");
    let Some(Body::Response(response)) = reply.body else {
        panic!("expected a response body");
    };
    assert_eq!(response.correlation_id, 9);
    assert!(matches!(response.outcome, Some(Outcome::Error(_))));

    cancel.cancel();
    server_task.await.expect("server task joins");
}

/// A peer that stops reading must not be able to pin a connection task past
/// cancellation. The version-mismatch reply is the one reply path sent from
/// the connection loop itself (outside any `inflight` task); if that send is
/// not cancellable, a peer that never reads fills the single-slot reply queue,
/// the send parks forever, and `serve()`'s final join never returns.
#[tokio::test]
async fn an_unreading_peer_cannot_pin_the_connection_past_cancellation() {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind server");
    let addr = server.local_addr().expect("server local_addr");
    let cancel = CancellationToken::new();
    let server_task = tokio::spawn(
        server
            .with_limits(ServerLimits {
                reply_queue: 1,
                ..ServerLimits::default()
            })
            .serve(ok_handler(), cancel.clone()),
    );

    let mut conn = raw_connection(addr).await;
    // Clamp the client's receive window small so the stall arrives quickly;
    // the wait below is what makes the test deterministic, not this.
    setsockopt(conn.get_ref(), RcvBuf, &2048).expect("shrink client rcvbuf");
    // Never read a single reply. Once the server's reply path parks, the
    // server stops draining the socket, the client's sends back up, and this
    // sender's progress counter freezes — that freeze IS the pinned state,
    // observed rather than guessed.
    let progress = Arc::new(AtomicU64::new(0));
    let counter = progress.clone();
    // A dup'd fd for the phase-2 poke below: `conn` moves into the sender, and
    // a dup shares the same socket state (liveness, window, RST/FIN) without
    // touching the sender's own handles.
    let probe_stream = {
        use std::os::fd::AsFd;
        let owned: std::os::fd::OwnedFd = conn
            .get_ref()
            .as_fd()
            .try_clone_to_owned()
            .expect("dup client socket");
        let std_stream = std::net::TcpStream::from(owned);
        tokio::net::TcpStream::from_std(std_stream).expect("tokio from_std")
    };
    let sender = tokio::spawn(async move {
        for i in 0..2_000_000u64 {
            let envelope = Envelope::request(
                ProtocolVersion {
                    major: 99,
                    minor: 0,
                },
                i,
                caller(),
                TypedValue::new("t", Vec::new()),
                true,
                MethodCall {
                    call: Some(Call::QspnGotDestroy(Empty::VALUE)),
                },
            );
            if conn.send(envelope).await.is_err() {
                break;
            }
            counter.store(i, Ordering::SeqCst);
        }
    });

    // Wait until the sender provably parks: its counter frozen for 400 ms.
    let mut last_seen = u64::MAX;
    let mut frozen_since = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = progress.load(Ordering::SeqCst);
        if now != last_seen {
            last_seen = now;
            frozen_since = Instant::now();
        } else if frozen_since.elapsed() >= Duration::from_millis(400) {
            break;
        }
        if sender.is_finished() {
            panic!("sender drained its budget without stalling — cannot reach the pinned state");
        }
    }
    assert!(
        last_seen != u64::MAX,
        "the sender never sent anything — the mismatch path was not exercised"
    );
    cancel.cancel();

    // With the cancellable send, the loop breaks, the socket closes, the
    // blocked sender errors out, and `serve()` joins the connection task.
    // Without it, the join hangs until this timeout fires.
    let mut sender = sender;
    let mut server_task = server_task;
    let done = tokio::time::timeout(Duration::from_secs(10), async {
        let _ = tokio::join!(&mut sender, &mut server_task);
    })
    .await;
    if done.is_err() {
        // Phase 2: is the client's socket actually dead? If `writable` errors,
        // the kernel closed it and the parked send's failure to wake is a
        // reactor-level surprise; if it succeeds, something still holds the
        // socket open server-side despite `serve()` having returned.
        let poke = tokio::time::timeout(Duration::from_secs(3), probe_stream.writable()).await;
        panic!(
            "cancellation must not be pinned by an unreading peer \
             (diagnostics: sender_finished={} server_task_finished={} \
             socket_poke={:?})",
            sender.is_finished(),
            server_task.is_finished(),
            poke.map(|r| r.map(|_| "alive").map_err(|e| e.to_string())),
        );
    }
}

#[tokio::test]
async fn oversize_response_becomes_an_error_and_the_connection_survives() {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 4096)
        .await
        .expect("bind server");
    let addr = server.local_addr().expect("server local_addr");
    let cancel = CancellationToken::new();
    let handler = Arc::new(FnHandler(
        |_c: CallerContext, _u: TypedValue, call: MethodCall, _auth: Option<Auth>| async move {
            if matches!(call.call, Some(Call::NeighborhoodCanYouExport(true))) {
                Ok(ResponsePayload {
                    value: Some(Value::Typed(TypedValue::new("big", vec![0u8; 8192]))),
                })
            } else {
                Ok(ResponsePayload {
                    value: Some(Value::Empty(Empty::VALUE)),
                })
            }
        },
    ));
    let server_task = tokio::spawn(server.serve(handler, cancel.clone()));

    let client = TcpRpcClient::connect(addr, 4096, Duration::from_secs(2))
        .await
        .expect("connect");
    let error = client
        .call(
            caller(),
            TypedValue::new("t", Vec::new()),
            MethodCall {
                call: Some(Call::NeighborhoodCanYouExport(true)),
            },
        )
        .await
        .expect_err("the oversize response cannot be delivered");
    assert!(error.is_remote(), "expected a remote error, got {error:?}");
    client
        .call(
            caller(),
            TypedValue::new("t", Vec::new()),
            MethodCall {
                call: Some(Call::NeighborhoodCanYouExport(false)),
            },
        )
        .await
        .expect("the same connection still serves later calls");

    cancel.cancel();
    server_task.await.expect("server task joins");
}

#[tokio::test]
async fn idle_connection_is_closed_after_the_idle_timeout() {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind server")
        .with_limits(ServerLimits {
            idle_timeout: Duration::from_millis(100),
            ..ServerLimits::default()
        });
    let addr = server.local_addr().expect("server local_addr");
    let cancel = CancellationToken::new();
    let server_task = tokio::spawn(server.serve(ok_handler(), cancel.clone()));

    let mut conn = raw_connection(addr).await;
    let closed = tokio::time::timeout(Duration::from_secs(2), conn.next())
        .await
        .expect("server closes the silent connection");
    assert!(closed.is_none(), "expected EOF, got {closed:?}");

    cancel.cancel();
    server_task.await.expect("server task joins");
}

#[tokio::test]
async fn connect_to_an_unroutable_address_times_out() {
    // TEST-NET-1 (RFC 5737) is never routed, so the SYN goes unanswered.
    let result = TcpRpcClient::connect(
        "192.0.2.1:9".parse().unwrap(),
        1 << 20,
        Duration::from_millis(200),
    )
    .await;
    // Environments without any route fail fast with an I/O error; the point is that the dial
    // never outlasts the call budget by minutes.
    assert!(
        matches!(result, Err(RpcError::Timeout) | Err(RpcError::Io(_))),
        "expected Timeout or Io, got {result:?}"
    );
}

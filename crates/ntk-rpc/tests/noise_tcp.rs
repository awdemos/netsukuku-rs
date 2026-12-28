// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Noise IK transport encryption over real loopback TCP — the increment-2
//! wiring of `crate::noise` into [`TcpServer`]/[`TcpRpcClient`]:
//!
//! 1. an encrypted pair completes calls (and multiplexes them),
//! 2. a plaintext client cannot reach an encrypted server — the handler never
//!    runs, which is the enforcement claim, not merely "the call failed",
//! 3. a client pinned to the wrong static is rejected by the handshake itself,
//! 4. a peer that completes the handshake but then asserts a *different*
//!    static in `Auth.noise_static` is killed by the server's cross-check.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use ntk_proto::v1::envelope::Body;
use ntk_proto::v1::method_call::Call;
use ntk_proto::v1::response_payload::Value;
use ntk_proto::v1::{
    Auth, CallerContext, Envelope, MethodCall, ProtocolVersion, Request, ResponsePayload,
    TypedValue,
};
use ntk_rpc::{
    EnvelopeCodec, FnHandler, NoiseIdentity, RpcClient, RpcError, TcpRpcClient, TcpServer,
    secure_connect,
};
use tokio::net::TcpStream;
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;

fn identity(seed: u8) -> NoiseIdentity {
    NoiseIdentity::from_seed(&[seed; 32])
}

fn caller() -> CallerContext {
    CallerContext {
        source_id: Some(TypedValue::new("t", Vec::new())),
        src_nic: Some(TypedValue::new("t", Vec::new())),
    }
}

fn probe_call() -> MethodCall {
    MethodCall {
        call: Some(Call::NeighborhoodCanYouExport(true)),
    }
}

/// An encrypted server whose handler records whether it ever ran, so tests
/// can assert *no dispatch happened* rather than inferring it from an error.
async fn spawn_recording_server(
    noise: Option<NoiseIdentity>,
    ran: Arc<AtomicBool>,
) -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind");
    let addr = server.local_addr().expect("local_addr");
    let server = match noise {
        Some(identity) => server.with_noise(identity),
        None => server,
    };
    let cancel = CancellationToken::new();
    let ran_for_handler = ran.clone();
    let handler = Arc::new(FnHandler(
        move |_c: CallerContext, _u: TypedValue, _call: MethodCall, _auth: Option<Auth>| {
            let ran = ran_for_handler.clone();
            async move {
                ran.store(true, Ordering::SeqCst);
                Ok(ResponsePayload {
                    value: Some(Value::Boolean(false)),
                })
            }
        },
    ));
    let task = tokio::spawn(server.serve(handler, cancel.clone()));
    (addr, cancel, task)
}

#[tokio::test]
async fn encrypted_pair_completes_and_multiplexes_calls() {
    let server_id = identity(1);
    let client_id = identity(2);
    let ran = Arc::new(AtomicBool::new(false));
    let (addr, cancel, task) = spawn_recording_server(Some(server_id.clone()), ran.clone()).await;

    let client = TcpRpcClient::connect_noise(
        addr,
        None,
        1 << 20,
        Duration::from_secs(5),
        &client_id,
        &server_id.public(),
    )
    .await
    .expect("noise connect");

    let response = client
        .call(caller(), TypedValue::new("t", Vec::new()), probe_call())
        .await
        .expect("call over encrypted stream");
    assert_eq!(response.value, Some(Value::Boolean(false)));

    // A second call on the same sealed connection: the transport-mode state
    // (sequence numbers, AEAD nonces) must carry multiplexed traffic. This
    // handler answers every probe with `false`, so both calls must agree.
    let response2 = client
        .call(
            caller(),
            TypedValue::new("t", Vec::new()),
            MethodCall {
                call: Some(Call::NeighborhoodCanYouExport(false)),
            },
        )
        .await
        .expect("second call");
    assert_eq!(response2.value, Some(Value::Boolean(false)));
    assert!(ran.load(Ordering::SeqCst));

    cancel.cancel();
    task.await.expect("server joins");
}

#[tokio::test]
async fn plaintext_client_never_reaches_the_handler_of_an_encrypted_server() {
    let server_id = identity(1);
    let ran = Arc::new(AtomicBool::new(false));
    let (addr, cancel, task) = spawn_recording_server(Some(server_id), ran.clone()).await;

    let client = TcpRpcClient::connect(addr, 1 << 20, Duration::from_secs(2))
        .await
        .expect("tcp connect (the handshake is what must fail)");
    let result = client
        .call(caller(), TypedValue::new("t", Vec::new()), probe_call())
        .await;
    assert!(
        result.is_err(),
        "a plaintext call must not succeed against an encrypted server"
    );
    assert!(
        !ran.load(Ordering::SeqCst),
        "the handler must never run for a peer that never handshook"
    );

    cancel.cancel();
    task.await.expect("server joins");
}

#[tokio::test]
async fn wrong_pin_is_rejected_by_the_handshake_itself() {
    let server_id = identity(1);
    let attacker_id = identity(3);
    let ran = Arc::new(AtomicBool::new(false));
    let (addr, cancel, task) = spawn_recording_server(Some(server_id), ran.clone()).await;

    // Pin a key the server does not hold: IK message 2 cannot be decrypted
    // (the static-static DH differs), so connect fails before any envelope.
    let err = TcpRpcClient::connect_noise(
        addr,
        None,
        1 << 20,
        Duration::from_secs(5),
        &attacker_id,
        &[7u8; 32],
    )
    .await
    .expect_err("wrong pin must not connect");
    assert!(
        matches!(err, RpcError::Noise(_)),
        "expected a Noise error, got {err:?}"
    );
    assert!(!ran.load(Ordering::SeqCst));

    cancel.cancel();
    task.await.expect("server joins");
}

#[tokio::test]
async fn server_kills_a_peer_that_asserts_a_different_static() {
    let server_id = identity(1);
    let client_id = identity(2);
    let ran = Arc::new(AtomicBool::new(false));
    let (addr, cancel, task) = spawn_recording_server(Some(server_id.clone()), ran.clone()).await;

    // Complete the handshake honestly, then send a request whose Auth block
    // asserts a *different* Noise static: transport proof and assertion
    // disagree, so the server must close instead of dispatching.
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut secure = secure_connect(stream, &client_id, &server_id.public())
        .await
        .expect("handshake");
    let mut framed = Framed::new(&mut secure, EnvelopeCodec::new(1 << 20));
    let envelope = Envelope {
        version: Some(ProtocolVersion::CURRENT),
        body: Some(Body::Request(Request {
            caller: Some(caller()),
            unicast_id: Some(TypedValue::new("t", Vec::new())),
            call: Some(probe_call()),
            correlation_id: 1,
            wait_reply: true,
        })),
        auth: Some(Auth {
            noise_static: vec![9u8; 32],
            ..Default::default()
        }),
    };
    framed
        .send(envelope)
        .await
        .expect("send mismatched assertion");

    let reply = framed.next().await;
    assert!(
        reply.is_none(),
        "the server must close the connection, not answer: {reply:?}"
    );
    assert!(!ran.load(Ordering::SeqCst));

    cancel.cancel();
    task.await.expect("server joins");
}

#[tokio::test]
async fn noise_server_delivers_notify_bursts_and_concurrent_calls_without_stall() {
    use tokio::sync::mpsc;

    let server_id = identity(11);
    let client_id = identity(12);
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind");
    let addr = server.local_addr().expect("local_addr");
    let server = server.with_noise(server_id.clone());
    let cancel = CancellationToken::new();

    let (tx, mut rx) = mpsc::unbounded_channel::<bool>();
    let handler = Arc::new(FnHandler(
        move |_c: CallerContext, _u: TypedValue, call: MethodCall, _auth: Option<Auth>| {
            let tx = tx.clone();
            async move {
                let val = match call.call {
                    Some(Call::NeighborhoodCanYouExport(v)) => v,
                    _ => false,
                };
                let _ = tx.send(val);
                Ok(ResponsePayload {
                    value: Some(Value::Boolean(val)),
                })
            }
        },
    ));
    let task = tokio::spawn(server.serve(handler, cancel.clone()));

    let client = TcpRpcClient::connect_noise(
        addr,
        None,
        1 << 20,
        Duration::from_secs(5),
        &client_id,
        &server_id.public(),
    )
    .await
    .expect("noise connect");

    tokio::time::timeout(Duration::from_secs(5), async {
        for i in 0..24u32 {
            client
                .notify(
                    caller(),
                    TypedValue::new("t", Vec::new()),
                    MethodCall {
                        call: Some(Call::NeighborhoodCanYouExport(i % 2 == 0)),
                    },
                )
                .await
                .expect("notify send");
        }
        let calls: Vec<_> = (0..8u32)
            .map(|i| {
                client.call(
                    caller(),
                    TypedValue::new("t", Vec::new()),
                    MethodCall {
                        call: Some(Call::NeighborhoodCanYouExport(i % 2 == 0)),
                    },
                )
            })
            .collect();
        let results = futures::future::join_all(calls).await;
        for r in results {
            assert!(r.expect("call").value.is_some());
        }
    })
    .await
    .expect("burst of calls must not time out");

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut count = 0;
        while count < 32 {
            rx.recv().await.expect("handler notification");
            count += 1;
        }
    })
    .await
    .expect("all 32 handler invocations must arrive without waiting on new traffic");

    cancel.cancel();
    task.await.unwrap();
}

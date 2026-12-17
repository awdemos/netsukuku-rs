// SPDX-FileCopyrightText: 2026 Andrew White
// SPDX-License-Identifier: GPL-3.0-or-later

//! Increment 2c — the dial side of pin-on-dial, over real loopback TCP:
//! [`TcpDialer::dial_pinned`] is what `LazyLinkClient` (stubs) and the
//! ArcAdded path (lifecycle) call once the neighborhood has learned a
//! neighbour's X25519 static from its signed `Auth.noise_static`.
//!
//! 1. the correct pin completes a full call over an encrypted connection,
//! 2. a wrong pin never resolves — the handshake fails, the handler never
//!    runs, and there is deliberately no plaintext retry,
//! 3. a dialer with no identity (encryption off) ignores the pin and stays
//!    plaintext — the rolling-upgrade shape where an un-switched node keeps
//!    talking to whoever it can.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ntk_proto::v1::response_payload::Value;
use ntk_proto::v1::{Auth, CallerContext, MethodCall, ResponsePayload, TypedValue};
use ntk_rpc::{FnHandler, NoiseIdentity, TcpServer};
use ntkd::node::lifecycle::{Dialer, TcpDialer};
use tokio_util::sync::CancellationToken;

fn identity(seed: u8) -> NoiseIdentity {
    NoiseIdentity::from_seed(&[seed; 32])
}

fn dialer(noise: Option<NoiseIdentity>) -> TcpDialer {
    TcpDialer {
        call_timeout: Duration::from_secs(5),
        noise: noise.map(Arc::new),
        ..TcpDialer::default()
    }
}

fn probe() -> MethodCall {
    MethodCall {
        call: Some(ntk_proto::v1::method_call::Call::NeighborhoodCanYouExport(
            true,
        )),
    }
}

async fn spawn_server(
    noise: Option<NoiseIdentity>,
    ran: Arc<AtomicBool>,
) -> (
    std::net::SocketAddr,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let server = TcpServer::bind("127.0.0.1:0".parse().unwrap(), 1 << 20)
        .await
        .expect("bind");
    let addr = server.local_addr().expect("local_addr");
    let server = match noise {
        Some(identity) => server.with_noise(identity),
        None => server,
    };
    let cancel = CancellationToken::new();
    let handler = Arc::new(FnHandler(
        move |_c: CallerContext, _u: TypedValue, _call: MethodCall, _auth: Option<Auth>| {
            let ran = ran.clone();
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
async fn the_correct_pin_completes_a_call_over_an_encrypted_connection() {
    let server_id = identity(1);
    let client_id = identity(2);
    let ran = Arc::new(AtomicBool::new(false));
    let (addr, cancel, task) = spawn_server(Some(server_id.clone()), ran.clone()).await;

    let client = dialer(Some(client_id))
        .dial_pinned(
            &addr.ip().to_string(),
            addr.port(),
            None,
            server_id.public(),
        )
        .await
        .expect("correct pin resolves");

    let reply = client
        .call(
            ntk_proto::v1::CallerContext::default(),
            TypedValue::new("t", Vec::new()),
            probe(),
        )
        .await
        .expect("call over the pinned connection");
    assert!(
        ran.load(Ordering::SeqCst),
        "the handler must have run for the call to succeed"
    );
    drop(reply);
    cancel.cancel();
    task.await.ok();
}

#[tokio::test]
async fn a_wrong_pin_never_resolves_and_the_handler_never_runs() {
    let server_id = identity(1);
    let client_id = identity(2);
    let ran = Arc::new(AtomicBool::new(false));
    let (addr, cancel, task) = spawn_server(Some(server_id.clone()), ran.clone()).await;

    let result = dialer(Some(client_id))
        .dial_pinned(
            &addr.ip().to_string(),
            addr.port(),
            None,
            identity(9).public(), // not the server's static
        )
        .await;
    assert!(
        result.is_none(),
        "a wrong pin must fail the handshake, with no plaintext fallback"
    );
    assert!(
        !ran.load(Ordering::SeqCst),
        "no dispatch may happen on a connection that never proved its pin"
    );
    cancel.cancel();
    task.await.ok();
}

#[tokio::test]
async fn a_dialer_without_an_identity_ignores_the_pin_and_stays_plaintext() {
    let ran = Arc::new(AtomicBool::new(false));
    let (addr, cancel, task) = spawn_server(None, ran.clone()).await;

    // Rolling upgrade: this node has not been switched on (no identity), so
    // even a learned pin must not force a handshake it cannot complete.
    let client = dialer(None)
        .dial_pinned(
            &addr.ip().to_string(),
            addr.port(),
            None,
            identity(9).public(),
        )
        .await
        .expect("plaintext fallback resolves against a plaintext server");

    let _reply = client
        .call(
            ntk_proto::v1::CallerContext::default(),
            TypedValue::new("t", Vec::new()),
            probe(),
        )
        .await
        .expect("call over the plaintext connection");
    assert!(ran.load(Ordering::SeqCst));
    cancel.cancel();
    task.await.ok();
}

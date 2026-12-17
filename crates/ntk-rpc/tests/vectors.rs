// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: GPL-3.0-or-later

//! Byte-for-byte conformance of our Noise wiring against the official Noise test
//! vectors. The fixture is the `Noise_IK_25519_ChaChaPoly_SHA256` vector from the
//! upstream `snow` package's `tests/vectors/snow.txt` (the official Noise vector set),
//! vendored verbatim so a pattern or feature change cannot silently drift the
//! transcript. Key mapping follows snow's own vector runner: `*_static` are secret
//! keys (`local_private_key`), `*_remote_static` a public pin, `*_ephemeral` fixed
//! for reproducibility (`fixed_ephemeral_key_for_testing_only`).
//!
//! This test exists because increment 1 shipped with the wrong pattern first (NN,
//! which is ephemeral-only under the spec) — vectors are what turn "the handshake
//! returns Ok" into "the handshake is the protocol".

use ntk_rpc::NOISE_PATTERN;

#[derive(serde::Deserialize)]
struct Message {
    payload: String,
    ciphertext: String,
}

#[derive(serde::Deserialize)]
struct Vector {
    protocol_name: String,
    init_prologue: String,
    init_static: String,
    init_remote_static: String,
    init_ephemeral: String,
    resp_prologue: String,
    resp_static: String,
    resp_ephemeral: String,
    messages: Vec<Message>,
}

#[derive(serde::Deserialize)]
struct Fixture {
    vectors: Vec<Vector>,
}

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector hex")
}

#[test]
fn the_official_ik_vector_reproduces_byte_for_byte() {
    let fixture: Fixture =
        serde_json::from_str(include_str!("vectors/ik-25519-chachapoly-sha256.json"))
            .expect("fixture parses");
    assert!(
        !fixture.vectors.is_empty(),
        "fixture must carry at least one vector"
    );

    for vector in fixture.vectors {
        assert_eq!(vector.protocol_name, NOISE_PATTERN, "fixture pattern drift");
        // Exactly the official IK vector shape: two handshake messages, two transport.
        assert_eq!(vector.messages.len(), 4);

        // Bind the decoded bytes first: the builder borrows them for its lifetime.
        let init_static = hex(&vector.init_static);
        let init_remote_static = hex(&vector.init_remote_static);
        let init_ephemeral = hex(&vector.init_ephemeral);
        let init_prologue = hex(&vector.init_prologue);
        let resp_static = hex(&vector.resp_static);
        let resp_ephemeral = hex(&vector.resp_ephemeral);
        let resp_prologue = hex(&vector.resp_prologue);

        let init_builder = snow::Builder::new(vector.protocol_name.parse().unwrap())
            .local_private_key(&init_static)
            .unwrap()
            .remote_public_key(&init_remote_static)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&init_ephemeral)
            .prologue(&init_prologue)
            .unwrap();
        let resp_builder = snow::Builder::new(vector.protocol_name.parse().unwrap())
            .local_private_key(&resp_static)
            .unwrap()
            .fixed_ephemeral_key_for_testing_only(&resp_ephemeral)
            .prologue(&resp_prologue)
            .unwrap();
        let mut init = init_builder.build_initiator().unwrap();
        let mut resp = resp_builder.build_responder().unwrap();

        let mut buf = vec![0u8; 65_536];
        let mut payload = vec![0u8; 65_536];

        // Handshake message 1: initiator -> responder, ciphertext compared exactly.
        let n = init
            .write_message(&hex(&vector.messages[0].payload), &mut buf)
            .unwrap();
        assert_eq!(
            hex(&vector.messages[0].ciphertext),
            &buf[..n],
            "handshake msg 1"
        );
        let m = resp.read_message(&buf[..n], &mut payload).unwrap();
        assert_eq!(
            &payload[..m],
            &hex(&vector.messages[0].payload),
            "msg 1 payload"
        );

        // Handshake message 2: responder -> initiator.
        let n = resp
            .write_message(&hex(&vector.messages[1].payload), &mut buf)
            .unwrap();
        assert_eq!(
            hex(&vector.messages[1].ciphertext),
            &buf[..n],
            "handshake msg 2"
        );
        let m = init.read_message(&buf[..n], &mut payload).unwrap();
        assert_eq!(
            &payload[..m],
            &hex(&vector.messages[1].payload),
            "msg 2 payload"
        );

        // Transport messages 3 and 4: the AEAD transcript, sequence-numbered.
        let mut init_t = init.into_transport_mode().unwrap();
        let mut resp_t = resp.into_transport_mode().unwrap();

        let n = init_t
            .write_message(&hex(&vector.messages[2].payload), &mut buf)
            .unwrap();
        assert_eq!(
            hex(&vector.messages[2].ciphertext),
            &buf[..n],
            "transport msg 3"
        );
        let m = resp_t.read_message(&buf[..n], &mut payload).unwrap();
        assert_eq!(
            &payload[..m],
            &hex(&vector.messages[2].payload),
            "msg 3 payload"
        );

        let n = resp_t
            .write_message(&hex(&vector.messages[3].payload), &mut buf)
            .unwrap();
        assert_eq!(
            hex(&vector.messages[3].ciphertext),
            &buf[..n],
            "transport msg 4"
        );
        let m = init_t.read_message(&buf[..n], &mut payload).unwrap();
        assert_eq!(
            &payload[..m],
            &hex(&vector.messages[3].payload),
            "msg 4 payload"
        );
    }
}

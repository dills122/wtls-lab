use std::collections::HashSet;
use wtls_lab::handshake::{Message, SessionId, SessionIdTooLong};
use wtls_lab::wire::{
    decode_client_hello, decode_handshake, decode_server_hello, encode_handshake,
};

#[test]
fn bounded_ids_preserve_length_binary_bytes_and_trailing_zeros() {
    let bytes = [0x31, 0, 0xff, 0x80, 0, 7, 0, 0];
    let mut ids = HashSet::new();
    for len in 0..=8 {
        let id = SessionId::try_from(&bytes[..len]).unwrap();
        let copy = id;
        assert_eq!(copy.as_bytes(), &bytes[..len]);
        assert_eq!(id.len(), len);
        assert_eq!(id.is_empty(), len == 0);
        assert!(ids.insert(id));
        assert_eq!(id, SessionId::try_from(id.as_bytes()).unwrap());
    }
    assert_eq!(
        SessionId::from(bytes),
        SessionId::try_from(&bytes[..]).unwrap()
    );
    assert_eq!(
        SessionId::try_from(&[0; 9][..]),
        Err(SessionIdTooLong { length: 9 })
    );
    assert_ne!(
        SessionId::try_from(&[0x31][..]).unwrap(),
        SessionId::try_from(&[0, 0x31][..]).unwrap()
    );
}

#[test]
fn both_hellos_round_trip_every_session_id_length() {
    let bytes = [0x31, 0, 0xff, 0x80, 0, 7, 0, 0];
    for len in 0..=8 {
        let id = SessionId::try_from(&bytes[..len]).unwrap();
        let client = Message::ClientHello {
            random: [1; 16],
            resume: (!id.is_empty()).then_some(id),
        };
        let server = Message::ServerHello {
            random: [2; 16],
            session: id,
        };
        for message in [client, server] {
            let encoded = encode_handshake(&message).unwrap();
            assert_eq!(encoded[20] as usize, len);
            assert_eq!(&encoded[21..21 + len], id.as_bytes());
            assert_eq!(decode_handshake(&encoded).unwrap(), message);
            let raw = if encoded[0] == 1 {
                decode_client_hello(&encoded).unwrap().session_id
            } else {
                decode_server_hello(&encoded).unwrap().session_id
            };
            assert_eq!(raw, id.as_bytes());
        }
    }
}

fn resize_body(bytes: &mut [u8]) {
    let length = (bytes.len() - 3) as u16;
    bytes[1..3].copy_from_slice(&length.to_be_bytes());
}

#[test]
fn both_hello_decoders_reject_oversized_truncated_and_extra_bytes() {
    for message in [
        Message::ClientHello {
            random: [1; 16],
            resume: Some([0; 8].into()),
        },
        Message::ServerHello {
            random: [2; 16],
            session: [0; 8].into(),
        },
    ] {
        let encoded = encode_handshake(&message).unwrap();
        let mut oversized = encoded.clone();
        oversized[20] = 9;
        oversized.insert(21, 0);
        resize_body(&mut oversized);
        let mut truncated_id = encoded[..28].to_vec();
        resize_body(&mut truncated_id);
        let mut extra = encoded.clone();
        extra.push(0);
        resize_body(&mut extra);
        let mut truncated_tail = encoded.clone();
        truncated_tail.pop();
        resize_body(&mut truncated_tail);
        for invalid in [
            oversized,
            truncated_id,
            truncated_tail,
            extra,
            encoded[..encoded.len() - 1].to_vec(),
            [encoded.as_slice(), &[0]].concat(),
        ] {
            assert!(decode_handshake(&invalid).is_err());
            if encoded[0] == 1 {
                assert!(decode_client_hello(&invalid).is_err());
            } else {
                assert!(decode_server_hello(&invalid).is_err());
            }
        }
    }
}

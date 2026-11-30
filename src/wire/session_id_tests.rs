use super::alert_tests::{NOW, contexts, send};
use super::*;

// Test-only issuance hook: production server_parameters still issues eight random bytes.
fn issue(peer: &mut WirePeer, bytes: &[u8]) {
    *peer.handshake.idle_server_session().unwrap() = SessionId::try_from(bytes).unwrap();
}

fn offered(bytes: &[u8]) -> Vec<u8> {
    decode_client_hello(crate::decode_record(bytes).unwrap().fragment)
        .unwrap()
        .session_id
        .to_vec()
}

fn selected(bytes: &[u8]) -> Vec<u8> {
    decode_server_hello(crate::decode_datagram(bytes).unwrap()[0].fragment)
        .unwrap()
        .session_id
        .to_vec()
}

fn full(client: &mut WirePeer, server: &mut WirePeer, offer: &[u8], id: &[u8], at: u64) {
    let hello = send(&server.receive(offer, at + 1).unwrap());
    assert_eq!(selected(&hello), id);
    assert_eq!(crate::decode_datagram(&hello).unwrap().len(), 3);
    let commit = send(&client.receive(&hello, at + 2).unwrap());
    let actions = server.receive(&commit, at + 3).unwrap();
    assert!(actions.contains(&WireAction::Established(HandshakeKind::Full)));
    assert_eq!(
        client.receive(&send(&actions), at + 4).unwrap(),
        [WireAction::Established(HandshakeKind::Full)]
    );
}

#[test]
fn every_short_id_establishes_reoffers_exactly_and_resumes() {
    let bytes = [0x31, 0, 0xff, 0x80, 0, 7, 0];
    for len in 1..=7 {
        let id = &bytes[..len];
        let (clients, servers) = contexts();
        let mut client = clients.peer(NOW).unwrap();
        let mut server = servers.peer(NOW).unwrap();
        issue(&mut server, id);
        let offer = send(&client.start(0).unwrap());
        assert!(offered(&offer).is_empty());
        full(&mut client, &mut server, &offer, id, 0);
        assert_eq!(
            client.find_session(None, 5).unwrap().unwrap().id.as_bytes(),
            id
        );
        // Connection close preserves eligibility; Session close below removes it.
        let close = send(&client.close(CloseScope::Connection).unwrap());
        let reply = send(&server.receive(&close, 5).unwrap());
        client.receive(&reply, 6).unwrap();
        let mut client = clients.peer(NOW).unwrap();
        let mut server = servers.peer(NOW).unwrap();
        let offer = send(&client.start(10).unwrap());
        assert_eq!(offered(&offer), id);
        let hello = send(&server.receive(&offer, 11).unwrap());
        assert_eq!(selected(&hello), id);
        let actions = client.receive(&hello, 12).unwrap();
        assert!(actions.contains(&WireAction::Established(HandshakeKind::Resumed)));
        assert!(
            server
                .receive(&send(&actions), 13)
                .unwrap()
                .contains(&WireAction::Established(HandshakeKind::Resumed))
        );
        let close = send(&client.close(CloseScope::Session).unwrap());
        let reply = send(&server.receive(&close, 14).unwrap());
        client.receive(&reply, 15).unwrap();
        assert!(client.find_session(None, 16).unwrap().is_none());
        assert!(server.find_session(None, 16).unwrap().is_none());
    }
}

#[test]
fn empty_server_id_establishes_without_cache_and_next_offer_is_empty() {
    let (clients, servers) = contexts();
    let mut client = clients.peer(NOW).unwrap();
    let mut server = servers.peer(NOW).unwrap();
    issue(&mut server, &[]);
    let offer = send(&client.start(0).unwrap());
    full(&mut client, &mut server, &offer, &[], 0);
    for peer in [&client, &server] {
        assert_eq!(peer.handshake.cached_session(), None);
        assert!(peer.find_session(None, 5).unwrap().is_none());
        assert!(
            peer.find_session(Some(SessionId::try_from(&[][..]).unwrap()), 5)
                .unwrap()
                .is_none()
        );
    }
    let mut next = clients.peer(NOW).unwrap();
    assert!(offered(&send(&next.start(10).unwrap())).is_empty());
}

#[test]
fn different_length_id_falls_back_and_replaces_the_client_cache() {
    let (clients, servers) = contexts();
    let mut client = clients.peer(NOW).unwrap();
    let mut server = servers.peer(NOW).unwrap();
    issue(&mut server, &[0x31]);
    let offer = send(&client.start(0).unwrap());
    full(&mut client, &mut server, &offer, &[0x31], 0);
    let (_, other_servers) = contexts();
    let mut client = clients.peer(NOW).unwrap();
    let mut server = other_servers.peer(NOW).unwrap();
    issue(&mut server, &[0x31, 0]);
    let offer = send(&client.start(10).unwrap());
    assert_eq!(offered(&offer), [0x31]);
    full(&mut client, &mut server, &offer, &[0x31, 0], 10);
    let mut next = clients.peer(NOW).unwrap();
    assert_eq!(offered(&send(&next.start(20).unwrap())), [0x31, 0]);
    assert!(
        server
            .find_session(Some(SessionId::try_from(&[0x31][..]).unwrap()), 20)
            .unwrap()
            .is_none()
    );
}

fn offer(id: &[u8], resume_only: bool) -> Vec<u8> {
    let mut fragment = encode_handshake(&Message::ClientHello {
        random: [1; 16],
        resume: Some(SessionId::try_from(id).unwrap()),
    })
    .unwrap();
    if resume_only {
        let key_offset = 21 + id.len();
        fragment.drain(key_offset + 2..key_offset + 5);
        fragment[key_offset..key_offset + 2].copy_from_slice(&[0, 0]);
        let length = (fragment.len() - 3) as u16;
        fragment[1..3].copy_from_slice(&length.to_be_bytes());
    }
    crate::encode_datagram(&[Record {
        content_type: RecordType::Handshake,
        cipher_spec: CipherSpec::Null,
        sequence: 0,
        length_form: LengthForm::Explicit,
        fragment: &fragment,
    }])
    .unwrap()
}

#[test]
fn short_client_offers_keep_identity_and_miss_with_full_fallback_or_alert() {
    for len in 1..=7 {
        let id = &[0x31, 0, 0xff, 0, 2, 0, 0][..len];
        let (_, servers) = contexts();
        let mut server = servers.peer(NOW).unwrap();
        let bytes = offer(id, false);
        let incoming = server.decode(&bytes, 0).unwrap();
        assert!(
            matches!(&incoming.messages[..], [Message::ClientHello { resume: Some(session), .. }] if session.as_bytes() == id)
        );
        let hello = send(&server.receive(&bytes, 0).unwrap());
        assert_eq!(selected(&hello).len(), 8);
        assert_eq!(crate::decode_datagram(&hello).unwrap().len(), 3);
        let mut server = servers.peer(NOW).unwrap();
        let reply = send(&server.receive(&offer(id, true), 1).unwrap());
        let records = crate::decode_datagram(&reply).unwrap();
        assert_eq!(records[0].content_type, RecordType::Alert);
        assert_eq!(&records[0].fragment[..2], &[2, 52]);
        assert_eq!(server.status(), Status::Idle);
    }
}

#[test]
fn empty_server_id_retires_the_previous_offer_after_verified_full_handshake() {
    let (clients, servers) = contexts();
    let mut client = clients.peer(NOW).unwrap();
    let mut server = servers.peer(NOW).unwrap();
    issue(&mut server, &[0x31]);
    let offer = send(&client.start(0).unwrap());
    full(&mut client, &mut server, &offer, &[0x31], 0);
    let (_, other_servers) = contexts();
    let mut client = clients.peer(NOW).unwrap();
    let mut server = other_servers.peer(NOW).unwrap();
    issue(&mut server, &[]);
    let offer = send(&client.start(10).unwrap());
    assert_eq!(offered(&offer), [0x31]);
    let hello = send(&server.receive(&offer, 11).unwrap());
    let commit = send(&client.receive(&hello, 12).unwrap());
    assert!(client.find_session(None, 12).unwrap().is_some());
    let actions = server.receive(&commit, 13).unwrap();
    assert_eq!(
        client.receive(&send(&actions), 14).unwrap(),
        [WireAction::Established(HandshakeKind::Full)]
    );
    assert!(client.find_session(None, 15).unwrap().is_none());
    let mut next = clients.peer(NOW).unwrap();
    assert!(offered(&send(&next.start(20).unwrap())).is_empty());
}

#[test]
fn delayed_empty_id_full_handshake_preserves_a_newer_cache_entry() {
    let (clients, servers) = contexts();
    let mut client = clients.peer(NOW).unwrap();
    let mut server = servers.peer(NOW).unwrap();
    issue(&mut server, &[0x31]);
    let offer = send(&client.start(0).unwrap());
    full(&mut client, &mut server, &offer, &[0x31], 0);

    let (_, empty_servers) = contexts();
    let mut pending = clients.peer(NOW).unwrap();
    let mut empty_server = empty_servers.peer(NOW).unwrap();
    issue(&mut empty_server, &[]);
    let offer = send(&pending.start(10).unwrap());
    let hello = send(&empty_server.receive(&offer, 11).unwrap());
    let commit = send(&pending.receive(&hello, 12).unwrap());
    let final_flight = send(&empty_server.receive(&commit, 13).unwrap());

    let (_, fresh_servers) = contexts();
    let mut newer = clients.peer(NOW).unwrap();
    let mut fresh_server = fresh_servers.peer(NOW).unwrap();
    issue(&mut fresh_server, &[0x31, 0]);
    let offer = send(&newer.start(20).unwrap());
    full(&mut newer, &mut fresh_server, &offer, &[0x31, 0], 20);
    assert_eq!(
        pending.receive(&final_flight, 30).unwrap(),
        [WireAction::Established(HandshakeKind::Full)]
    );
    let mut next = clients.peer(NOW).unwrap();
    assert_eq!(offered(&send(&next.start(40).unwrap())), [0x31, 0]);
}

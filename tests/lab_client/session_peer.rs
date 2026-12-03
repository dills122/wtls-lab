//! Test-only selected-ID server. Uses public typed handshake APIs and the
//! P_SHA-1 / record-vector approach in tests/protected_echo.rs. No test hook
//! or production protocol change is needed to choose a short ServerHello ID.
use super::*;
use openssl::{
    hash::MessageDigest,
    pkey::PKey,
    rsa::Padding,
    sha::sha1,
    sign::Signer,
    symm::{Cipher, Crypter, Mode},
};
use wtls_lab::handshake::{
    Action, Alert, CloseScope, FinishedData, FinishedProvider, Handshake, HandshakeKind, Message,
    Role, SessionId,
};
use wtls_lab::wire::{decode_handshake, encode_handshake};

fn hmac(key: &[u8], input: &[u8]) -> Vec<u8> {
    let key = PKey::hmac(key).unwrap();
    Signer::new(MessageDigest::sha1(), &key)
        .unwrap()
        .sign_oneshot_to_vec(input)
        .unwrap()
}
fn prf(key: &[u8], label: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let seed = [label, seed].concat();
    let mut a = seed.clone();
    let mut output = Vec::new();
    while output.len() < length {
        a = hmac(key, &a);
        output.extend(hmac(key, &[a.as_slice(), &seed].concat()));
    }
    output.truncate(length);
    output
}
struct Traffic {
    master: Vec<u8>,
    client_random: [u8; 16],
    server_random: [u8; 16],
    hello: Vec<u8>,
}
impl Traffic {
    fn keys(&self, sender: Role, sequence: u16) -> Vec<u8> {
        let epoch = sequence & !7;
        prf(
            &self.master,
            if sender == Role::Client {
                b"client expansion"
            } else {
                b"server expansion"
            },
            &[
                &epoch.to_be_bytes()[..],
                &self.server_random,
                &self.client_random,
            ]
            .concat(),
            52,
        )
    }
    fn mac(keys: &[u8], record: Record<'_>, plaintext: &[u8]) -> Vec<u8> {
        hmac(
            &keys[..20],
            &[
                &record.sequence.to_be_bytes()[..],
                &[record.header_byte()],
                &(plaintext.len() as u16).to_be_bytes(),
                plaintext,
            ]
            .concat(),
        )
    }
    fn crypt(keys: &[u8], sequence: u16, input: &[u8], mode: Mode) -> Vec<u8> {
        let sequence = sequence.to_be_bytes();
        let iv = std::array::from_fn::<_, 8, _>(|i| keys[44 + i] ^ sequence[i % 2]);
        let mut cipher =
            Crypter::new(Cipher::des_ede3_cbc(), mode, &keys[20..44], Some(&iv)).unwrap();
        cipher.pad(false);
        let mut output = vec![0; input.len() + 8];
        let n = cipher.update(input, &mut output).unwrap();
        let tail = cipher.finalize(&mut output[n..]).unwrap();
        output.truncate(n + tail);
        output
    }
    fn open(&self, record: Record<'_>) -> Vec<u8> {
        let keys = self.keys(Role::Client, record.sequence);
        let padded = Self::crypt(&keys, record.sequence, record.fragment, Mode::Decrypt);
        let padding = usize::from(*padded.last().unwrap()) + 1;
        let length = padded.len().checked_sub(padding + 20).unwrap();
        assert!(
            padded[length + 20..]
                .iter()
                .all(|&b| usize::from(b) == padding - 1)
        );
        assert_eq!(
            &padded[length..length + 20],
            &Self::mac(&keys, record, &padded[..length])
        );
        padded[..length].to_vec()
    }
    fn seal(&self, record: Record<'_>) -> Vec<u8> {
        let keys = self.keys(Role::Server, record.sequence);
        let mut padded = [record.fragment, &Self::mac(&keys, record, record.fragment)].concat();
        let padding = 8 - padded.len() % 8;
        padded.resize(padded.len() + padding, (padding - 1) as u8);
        Self::crypt(&keys, record.sequence, &padded, Mode::Encrypt)
    }
}
impl FinishedProvider for Traffic {
    fn create(&self, sender: Role, transcript: &[Message]) -> Option<FinishedData> {
        if self.master.is_empty() {
            return None;
        }
        let bytes: Vec<u8> = transcript
            .iter()
            .flat_map(|message| {
                if matches!(message, Message::ClientHello { .. }) {
                    self.hello.clone()
                } else {
                    encode_handshake(message).unwrap()
                }
            })
            .collect();
        Some(
            prf(
                &self.master,
                if sender == Role::Client {
                    b"client finished"
                } else {
                    b"server finished"
                },
                &sha1(&bytes),
                12,
            )
            .try_into()
            .unwrap(),
        )
    }
    fn verify(&self, sender: Role, transcript: &[Message], value: &FinishedData) -> bool {
        self.create(sender, transcript).as_ref() == Some(value)
    }
}

struct Encoder {
    current: bool,
    sequence: u16,
}
impl Encoder {
    fn datagram(&mut self, messages: &[Message], traffic: &Traffic) -> Vec<u8> {
        let mut output = Vec::new();
        for message in messages {
            let (kind, plaintext) = match message {
                Message::ChangeCipherSpec => (RecordType::ChangeCipherSpec, vec![1]),
                Message::ApplicationData { payload, sequence } => {
                    assert_eq!(self.sequence, *sequence);
                    (RecordType::ApplicationData, payload.clone())
                }
                Message::Alert(_) => {
                    // The typed machine reserves a fresh alert sequence. Model
                    // this optional warning/close reply as dropped on transport.
                    self.sequence += 1;
                    continue;
                }
                _ => (RecordType::Handshake, encode_handshake(message).unwrap()),
            };
            let mut record = Record {
                content_type: kind,
                cipher_spec: if self.current {
                    CipherSpec::Current
                } else {
                    CipherSpec::Null
                },
                sequence: self.sequence,
                length_form: LengthForm::Explicit,
                fragment: &plaintext,
            };
            let protected = self.current.then(|| traffic.seal(record));
            if let Some(protected) = &protected {
                record.fragment = protected;
            }
            output.extend(encode_datagram(&[record]).unwrap());
            self.sequence += 1;
            if kind == RecordType::ChangeCipherSpec {
                self.current = true;
                self.sequence = 0;
            }
        }
        output
    }
}

// Drive one child synchronously: ephemeral ports, no server thread to leak,
// generous per-receive guard, and Process always kills/reaps on any assertion.
fn exercise(id: &[u8], resume: bool) -> (ExitStatus, String, String) {
    let dir = Directory::new();
    identity(&dir, u32::MAX);
    let key = Rsa::private_key_from_pem(&fs::read(dir.path("leaf.pem")).unwrap()).unwrap();
    let leaf = fs::read(dir.path("leaf.wtls")).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mode = if resume {
        vec!["resume"]
    } else {
        vec!["fetch", "1"]
    };
    let mut args = mode;
    let ca_path = dir.path("ca.wtls");
    let gateway = socket.local_addr().unwrap().to_string();
    args.extend([
        "--gateway",
        &gateway,
        "--ca-cert",
        text(&ca_path),
        "--expected-subject",
        SUBJECT,
        "--clock",
        CLOCK,
        "--timeout-ms",
        "5000",
        "--deadline-ms",
        "15000",
    ]);
    let mut client = Process::spawn(CLIENT, &args, &dir, "selected-id");
    let session = SessionId::try_from(id).unwrap();
    let connections = if resume && !id.is_empty() { 2 } else { 1 };
    let mut master = Vec::new();
    let mut acknowledgments = 0;
    for connection in 0..connections {
        let mut server_random = [0x90 + connection as u8; 16];
        server_random[..4].copy_from_slice(&CLOCK.parse::<u32>().unwrap().to_be_bytes());
        let mut machine = Handshake::server(
            session,
            server_random,
            leaf.clone(),
            (connection != 0).then_some(session),
        );
        let mut traffic = Traffic {
            master,
            client_random: [0; 16],
            server_random,
            hello: Vec::new(),
        };
        let mut encoder = Encoder {
            current: false,
            sequence: 0,
        };
        let mut closed = false;
        let mut established = false;
        for at in 0..30 {
            let mut buffer = [0; 65535];
            let (n, remote) = socket.recv_from(&mut buffer).unwrap();
            let mut incoming = Vec::new();
            for record in decode_datagram(&buffer[..n]).unwrap() {
                let plaintext = if record.cipher_spec == CipherSpec::Current {
                    traffic.open(record)
                } else {
                    record.fragment.to_vec()
                };
                let message = match record.content_type {
                    RecordType::Handshake if plaintext.first() == Some(&1) => {
                        let hello = decode_client_hello(&plaintext).unwrap();
                        assert_eq!(
                            hello.session_id,
                            if connection == 0 {
                                &[][..]
                            } else {
                                session.as_bytes()
                            }
                        );
                        traffic.client_random = hello.random;
                        let resume = (!hello.session_id.is_empty())
                            .then(|| SessionId::try_from(hello.session_id).unwrap());
                        traffic.hello = plaintext.clone();
                        Message::ClientHello {
                            random: hello.random,
                            resume,
                        }
                    }
                    RecordType::Handshake => {
                        let message = decode_handshake(&plaintext).unwrap();
                        if let Message::ClientKeyExchange(encrypted) = &message {
                            let mut secret = vec![0; key.size() as usize];
                            let n = key
                                .private_decrypt(encrypted, &mut secret, Padding::PKCS1)
                                .unwrap();
                            assert_eq!(n, 20);
                            assert_eq!(secret[0], 1);
                            secret.truncate(n);
                            for component in [key.e(), key.n()] {
                                let bytes = component.to_vec();
                                secret.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                                secret.extend(bytes);
                            }
                            traffic.master = prf(
                                &secret,
                                b"master secret",
                                &[&traffic.client_random[..], &server_random].concat(),
                                20,
                            );
                        }
                        message
                    }
                    RecordType::ChangeCipherSpec => {
                        assert_eq!(plaintext, [1]);
                        Message::ChangeCipherSpec
                    }
                    RecordType::ApplicationData => Message::ApplicationData {
                        sequence: record.sequence,
                        payload: plaintext,
                    },
                    RecordType::Alert => {
                        assert_eq!(&plaintext[..2], &[2, 0]);
                        Message::Alert(Alert::CloseNotify(CloseScope::Connection))
                    }
                };
                incoming.push(message);
            }
            let actions = machine.receive(&incoming, at, &traffic).unwrap();
            let mut queue = std::collections::VecDeque::from(actions);
            while let Some(action) = queue.pop_front() {
                match action {
                    Action::Send(messages) => {
                        let bytes = encoder.datagram(&messages, &traffic);
                        if !bytes.is_empty() {
                            socket.send_to(&bytes, remote).unwrap();
                        }
                    }
                    Action::Established {
                        kind,
                        session: selected,
                    } => {
                        assert_eq!(
                            kind,
                            if connection == 0 {
                                HandshakeKind::Full
                            } else {
                                HandshakeKind::Resumed
                            }
                        );
                        assert_eq!(selected.as_bytes(), id);
                        established = true;
                        assert_eq!(
                            machine.cached_session(),
                            (!session.is_empty()).then_some(session)
                        );
                    }
                    Action::Deliver(payload) => {
                        assert!(established);
                        if payload[0] == 0x18 {
                            assert_eq!(payload.len(), 3);
                            acknowledgments += 1;
                        } else {
                            assert_eq!(payload[0], 0x0e);
                            let result = [
                                &[0x16, payload[1] | 0x80, payload[2], 4, 0x20, 1, 0x88][..],
                                b"WTLS lab short-ID peer",
                            ]
                            .concat();
                            queue.extend(machine.send_application(result).unwrap());
                        }
                    }
                    Action::Closed(CloseScope::Connection) => closed = true,
                    other => panic!("unexpected test peer action: {other:?}"),
                }
            }
            if closed {
                break;
            }
        }
        assert!(closed && established);
        master = traffic.master;
    }
    assert_eq!(acknowledgments, connections);
    client.finish()
}

#[test]
fn executable_resumes_every_short_id_without_padding_or_truncation() {
    let bytes = [0x31, 0, 0xff, 0x80, 0, 7, 0];
    for len in 1..=7 {
        let result = exercise(&bytes[..len], true);
        assert_ok(&result);
        assert!(result.1.contains("connection=2 handshake=Resumed"));
        assert!(result.1.contains(&format!(
                "session-id={} session-id-len={len}",
                bytes[..len]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )));
    }
}
#[test]
fn executable_empty_id_fetches_without_cache_and_resume_reports_unavailable() {
    let result = exercise(&[], false);
    assert_ok(&result);
    assert!(result.1.contains("handshake=Full"));
    assert!(result.1.contains("session-id= session-id-len=0"));
    assert!(
        result
            .1
            .contains("client=session-cache connection=1 resumable=false")
    );
    let result = exercise(&[], true);
    assert_eq!(result.0.code(), Some(1));
    assert!(
        result
            .2
            .contains("gateway issued an empty session ID; resumption unavailable")
    );
    assert!(!result.1.contains("client=reconnect"));
}

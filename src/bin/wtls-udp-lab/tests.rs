use super::*;

#[test]
fn no_options_preserve_the_manual_trust_lab_defaults() {
    let cli::Action::Serve(config) = cli::parse(Vec::new()).unwrap() else {
        panic!("expected default server");
    };
    assert_eq!(config.listen.to_string(), LISTEN);
    assert!(config.identity.is_none());
    assert!(config.enrollment.is_none());
    assert!(config.duration.is_none());
    assert!(config.stdin);
    assert!(!config.echo);
}

#[test]
fn strict_options_are_all_or_nothing() {
    for args in [
        vec!["--ca-cert", "ca.wtls"],
        vec!["--enroll-listen", "127.0.0.1:0"],
        vec!["--duration-secs", "0"],
        vec!["--listen", "127.0.0.1:0", "--listen", "127.0.0.1:1"],
        vec!["--unknown"],
    ] {
        assert!(cli::parse(args.into_iter().map(Into::into).collect()).is_err());
    }
}

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use wtls_lab::handshake::{HandshakeKind, RetryPolicy};
use wtls_lab::udp::Diagnostic;
use wtls_lab::wire::{ResumableClient, TrustAnchor, WireError};

const WALL: u32 = 1_730_000_000;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "wtls-runner-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn paths(&self) -> cli::IdentityPaths {
        cli::IdentityPaths {
            ca: self.0.join("ca.wtls"),
            leaf: self.0.join("leaf.wtls"),
            key: self.0.join("leaf-key.pem"),
        }
    }
    fn generate(&self) {
        self.generate_with_leaf_bits(2048);
    }
    fn generate_with_leaf_bits(&self, leaf_bits: u32) {
        identity::generate(&cli::Generation {
            leaf_bits,
            ca_bits: 2048,
            directory: self.0.clone(),
            not_before: WALL - 60,
            not_after: WALL + 60,
            issuer: "ca.lab.invalid; WTLS Lab; CA; T=ca".into(),
            subject: SUBJECT.into(),
        })
        .unwrap();
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn generated_native_identity_roundtrips_and_never_overwrites() {
    let dir = Directory::new();
    dir.generate();
    let before = fs::read(dir.paths().ca).unwrap();
    assert!(
        identity::generate(&cli::Generation {
            leaf_bits: 2048,
            ca_bits: 2048,
            directory: dir.0.clone(),
            not_before: WALL - 1,
            not_after: WALL + 1,
            issuer: ISSUER.into(),
            subject: SUBJECT.into(),
        })
        .is_err()
    );
    assert_eq!(fs::read(dir.paths().ca).unwrap(), before);
    let loaded = identity::load(&dir.paths(), WALL).unwrap();
    assert_eq!(loaded.ca, before);
    let root = identity::read_ca(&before).unwrap();
    assert!(root.subject.contains("T=ca"));
    assert_eq!(root.validity, WALL - 60..=WALL + 60);
    let mut corrupt = before.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(identity::read_ca(&corrupt).is_err());
    for n in 0..before.len() {
        assert!(identity::read_ca(&before[..n]).is_err());
    }
    corrupt = before;
    corrupt.push(0);
    assert!(identity::read_ca(&corrupt).is_err());
}

#[test]
#[cfg(unix)]
fn private_key_permissions_are_checked_before_use() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Directory::new();
    dir.generate();
    for name in ["ca-key.pem", "leaf-key.pem"] {
        assert_eq!(
            fs::metadata(dir.0.join(name)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    for mode in [0o640, 0o604, 0o660, 0o644] {
        fs::set_permissions(dir.paths().key, fs::Permissions::from_mode(mode)).unwrap();
        let error = identity::load(&dir.paths(), WALL)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("group or world"), "{error}");
        assert!(!error.contains("PRIVATE KEY"));
    }
    fs::set_permissions(dir.paths().key, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(identity::load(&dir.paths(), WALL).is_ok());
}

#[test]
fn enrollment_serves_exact_public_native_ca_in_both_wsp_transports() {
    let dir = Directory::new();
    dir.generate();
    let ca = fs::read(dir.paths().ca).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut enrollment = enrollment::Responder::new(socket, ca.clone()).unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_nonblocking(true).unwrap();
    let address = enrollment.local_addr().unwrap();
    for (request, header) in [
        (
            vec![0x08, 0x01, 0x02, 0x12, 0x01],
            vec![0x16, 0x81, 0x02, 0x02, 1, 0, 0],
        ),
        (
            vec![0x0a, 0x01, 0x03, 0x02, 0x40, 1, b'/'],
            vec![0x16, 0x81, 0x03, 0x04, 0x20, 0x01, 0x98],
        ),
        (
            vec![0x25, 0x40, 1, b'/'],
            vec![0x25, 0x04, 0x20, 0x01, 0x98],
        ),
    ] {
        client.send_to(&request, address).unwrap();
        let mut bytes = [0; 4096];
        let deadline = Instant::now() + Duration::from_secs(2);
        let (n, peer) = loop {
            enrollment.poll().unwrap();
            match client.recv_from(&mut bytes) {
                Ok(reply) => break reply,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::yield_now()
                }
                Err(error) => panic!("enrollment receive failed: {error}"),
            }
        };
        assert_eq!(peer, address);
        let mut expected = header;
        if request.contains(&0x40) {
            expected.extend_from_slice(&ca);
        }
        assert_eq!(&bytes[..n], expected);
        assert!(!bytes[..n].windows(11).any(|v| v == b"PRIVATE KEY"));
    }
}

fn client_context(ca: &[u8], provisioned: bool) -> ResumableClient {
    let root = identity::read_ca(ca).unwrap();
    let trust = TrustAnchor::new(&root.subject, SUBJECT, root.key).unwrap();
    let retry = RetryPolicy {
        timeout_ms: NonZeroU64::new(100).unwrap(),
        max_retries: 2,
    };
    let ttl = NonZeroU64::new(CACHE_LIFETIME_MS).unwrap();
    if provisioned {
        ResumableClient::provisioned(retry, trust, ttl)
    } else {
        ResumableClient::new(retry, trust, ttl)
    }
}

struct Loopback {
    lab: Lab,
    client: Adapter,
    transport: SocketTransport,
    server_addr: SocketAddr,
    client_addr: SocketAddr,
    at: u64,
}
#[derive(Default)]
struct Observed {
    client_kinds: Vec<HandshakeKind>,
    server_kinds: Vec<HandshakeKind>,
    closed: Vec<CloseScope>,
    payloads: Vec<Vec<u8>>,
}

impl Loopback {
    fn new(identity: ServerIdentity, echo: bool) -> Self {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        for socket in [&server, &client] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let server_addr = server.local_addr().unwrap();
        let client_addr = client.local_addr().unwrap();
        Self {
            lab: Lab::new(server, identity, echo),
            client: Adapter::new(None, DatagramBudget::new(1200), CAPACITY),
            transport: SocketTransport::new(client),
            server_addr,
            client_addr,
            at: 0,
        }
    }
    fn send_client(&self, events: Vec<Event>) {
        for event in events {
            match event {
                Event::Send { remote, bytes } => self.transport.send(remote, &bytes).unwrap(),
                Event::Established { .. } | Event::Closed { .. } => {}
                _ => panic!("unexpected client event"),
            }
        }
    }
    fn server_receive(&mut self, wall: u32) -> Vec<Event> {
        let (remote, bytes) = self.lab.transport.receive().unwrap();
        self.at += 1;
        self.lab.adapter.receive(remote, bytes, wall, self.at)
    }
    fn client_receive(&mut self, wall: u32) -> Vec<Event> {
        let (remote, bytes) = self.transport.receive().unwrap();
        self.at += 1;
        self.client.receive(remote, bytes, wall, self.at)
    }
    fn pump(&mut self, client: Vec<Event>, server: Vec<Event>) -> Observed {
        let mut observed = Observed::default();
        let mut client_events = client;
        let mut server_events = server;
        let mut to_server = 0;
        let mut to_client = 0;
        for _ in 0..100 {
            for event in client_events.drain(..) {
                match event {
                    Event::Send { remote, bytes } => {
                        self.transport.send(remote, &bytes).unwrap();
                        to_server += 1;
                    }
                    Event::Established { kind, .. } => observed.client_kinds.push(kind),
                    Event::Closed { scope, .. } => observed.closed.push(scope),
                    Event::Deliver { payload, .. } => observed.payloads.push(payload),
                    Event::Diagnostic { reason, .. } => panic!("client diagnostic: {reason}"),
                    _ => panic!("unexpected client timeout"),
                }
            }
            to_client += server_events
                .iter()
                .filter(|e| {
                    matches!(e, Event::Send { .. })
                        || (self.lab.echo && matches!(e, Event::Deliver { .. }))
                })
                .count();
            for event in &server_events {
                if let Event::Established { kind, .. } = event {
                    observed.server_kinds.push(*kind);
                }
            }
            self.lab
                .dispatch(std::mem::take(&mut server_events))
                .unwrap();
            if to_server == 0 && to_client == 0 {
                return observed;
            }
            if to_server > 0 {
                to_server -= 1;
                server_events = self.server_receive(WALL);
            }
            if to_client > 0 {
                to_client -= 1;
                client_events = self.client_receive(WALL);
            }
        }
        panic!("datagram pump did not become idle");
    }
    fn handshake(&mut self, context: &ResumableClient, expected: HandshakeKind) {
        self.at += 1;
        let events = self
            .client
            .connect(self.server_addr, context, WALL, self.at);
        let observed = self.pump(events, vec![]);
        assert_eq!(observed.client_kinds, [expected]);
        assert_eq!(observed.server_kinds, [expected]);
    }
    fn echo(&mut self) {
        let payload = b"protected runner echo".to_vec();
        let events = self
            .client
            .send_application(self.server_addr, payload.clone());
        let observed = self.pump(events, vec![]);
        assert_eq!(observed.payloads, [payload]);
    }
    fn close(&mut self, scope: CloseScope) {
        assert_eq!(self.lab.current, Some(self.client_addr));
        let events = self.lab.adapter.close(self.lab.current.unwrap(), scope);
        let observed = self.pump(vec![], events);
        assert_eq!(observed.closed, [scope]);
        assert!(self.lab.current.is_none());
    }
}

#[test]
fn file_loaded_strict_runner_full_resumed_full_and_protected_udp_echo() {
    strict_leaf_lifecycle(2048);
}

#[test]
fn legacy_1024_leaf_full_resumed_full_and_protected_udp_echo() {
    strict_leaf_lifecycle(1024);
}

fn strict_leaf_lifecycle(leaf_bits: u32) {
    let dir = Directory::new();
    dir.generate_with_leaf_bits(leaf_bits);
    let loaded = identity::load(&dir.paths(), WALL).unwrap();
    let context = client_context(&loaded.ca, true);
    let mut link = Loopback::new(loaded.identity, true);
    link.handshake(&context, HandshakeKind::Full);
    link.echo();
    link.close(CloseScope::Connection);
    link.handshake(&context, HandshakeKind::Resumed);
    link.echo();
    link.close(CloseScope::Session);
    link.handshake(&context, HandshakeKind::Full);
    link.echo();
}

#[test]
fn wrong_ca_is_rejected_by_strict_selection_and_by_client_verification() {
    let dir = Directory::new();
    dir.generate();
    let other = Directory::new();
    other.generate();
    let loaded = identity::load(&dir.paths(), WALL).unwrap();
    let ca = fs::read(other.paths().ca).unwrap();
    for advertise in [true, false] {
        let context = client_context(&ca, advertise);
        let mut link = Loopback::new(loaded.identity.clone(), true);
        let events = link.client.connect(link.server_addr, &context, WALL, 0);
        link.send_client(events);
        let events = link.server_receive(WALL);
        link.lab.dispatch(events).unwrap();
        let events = link.client_receive(WALL);
        if advertise {
            assert!(events.iter().any(|e| matches!(e, Event::Diagnostic { reason: Diagnostic::Protocol(WireError::PeerAlert {fields, ..}), .. } if fields.description == 40)));
        } else {
            assert!(events.iter().any(|e| matches!(
                e,
                Event::Diagnostic {
                    reason: Diagnostic::Protocol(WireError::CertificateRejected),
                    ..
                }
            )));
        }
        assert!(link.lab.current.is_none());
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::Established { .. } | Event::Deliver { .. }))
        );
    }
    let paths = cli::IdentityPaths {
        ca: other.paths().ca,
        ..dir.paths()
    };
    let error = identity::load(&paths, WALL).err().unwrap();
    assert_eq!(
        error.downcast_ref::<WireError>(),
        Some(&WireError::CertificateRejected)
    );
}

#[test]
fn expired_leaf_is_rejected_with_existing_typed_error_before_establishment() {
    let dir = Directory::new();
    dir.generate();
    let loaded = identity::load(&dir.paths(), WALL).unwrap();
    let context = client_context(&loaded.ca, true);
    let mut link = Loopback::new(loaded.identity, true);
    // Server is within its certificate interval, client checks a later fixed time.
    let events = link
        .client
        .connect(link.server_addr, &context, WALL + 61, 0);
    link.send_client(events);
    let events = link.server_receive(WALL);
    link.lab.dispatch(events).unwrap();
    let events = link.client_receive(WALL + 61);
    assert!(events.iter().any(|e| matches!(
        e,
        Event::Diagnostic {
            reason: Diagnostic::Protocol(WireError::CertificateRejected),
            ..
        }
    )));
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::Established { .. } | Event::Deliver { .. }))
    );
    assert!(link.lab.current.is_none());
}

#[test]
fn no_option_identity_retains_manual_trust_authority_selection() {
    let dir = Directory::new();
    dir.generate();
    let context = client_context(&fs::read(dir.paths().ca).unwrap(), true);
    let mut link = Loopback::new(lab_identity().unwrap(), false);
    let events = link.client.connect(link.server_addr, &context, WALL, 0);
    link.send_client(events);
    let events = link.server_receive(unix_seconds().unwrap());
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Send { .. }))
            .count(),
        1
    );
    assert!(!events.iter().any(|e| matches!(e, Event::Diagnostic { .. })));
}

#[test]
fn malformed_encrypted_and_mismatched_private_keys_are_rejected_without_disclosure() {
    use openssl::symm::Cipher;
    let dir = Directory::new();
    dir.generate();
    let pem = zeroize::Zeroizing::new(fs::read(dir.paths().key).unwrap());
    let key = Rsa::private_key_from_pem(&pem).unwrap();
    let encrypted = zeroize::Zeroizing::new(
        key.private_key_to_pem_passphrase(Cipher::aes_256_cbc(), b"test-only")
            .unwrap(),
    );
    for bytes in [encrypted.as_slice(), b"invalid-key-test-sentinel"] {
        fs::write(dir.paths().key, bytes).unwrap();
        let error = identity::load(&dir.paths(), WALL)
            .err()
            .unwrap()
            .to_string();
        assert_eq!(error, "invalid unencrypted RSA PEM private key");
    }
    let other_key = Rsa::generate(2048).unwrap();
    fs::write(
        dir.paths().key,
        zeroize::Zeroizing::new(other_key.private_key_to_pem().unwrap()),
    )
    .unwrap();
    let error = identity::load(&dir.paths(), WALL).err().unwrap();
    assert_eq!(
        error.downcast_ref::<WireError>(),
        Some(&WireError::CertificateRejected)
    );
}

#[test]
fn generator_rejects_nonempty_directory_and_invalid_validity() {
    let dir = Directory::new();
    let mut config = cli::Generation {
        leaf_bits: 2048,
        ca_bits: 2048,
        directory: dir.0.clone(),
        not_before: WALL + 1,
        not_after: WALL,
        issuer: ISSUER.into(),
        subject: SUBJECT.into(),
    };
    assert!(identity::generate(&config).is_err());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    config.not_after = WALL + 2;
    fs::write(dir.0.join("keep"), b"do not overwrite").unwrap();
    assert!(identity::generate(&config).is_err());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    assert_eq!(fs::read(dir.0.join("keep")).unwrap(), b"do not overwrite");
}

#[test]
#[cfg(unix)]
fn generator_refuses_symlinked_output_directory() {
    use std::os::unix::fs::symlink;
    let parent = Directory::new();
    let target = Directory::new();
    let link = parent.0.join("output");
    symlink(&target.0, &link).unwrap();
    for path in [
        link.clone(),
        PathBuf::from(format!("{}/", link.display())),
        PathBuf::from(format!("{}/.", link.display())),
    ] {
        assert!(
            identity::generate(&cli::Generation {
                leaf_bits: 2048,
                ca_bits: 2048,
                directory: path.clone(),
                not_before: WALL - 1,
                not_after: WALL + 1,
                issuer: ISSUER.into(),
                subject: SUBJECT.into(),
            })
            .is_err(),
            "accepted symlink path: {}",
            path.display()
        );
    }
    assert_eq!(fs::read_dir(&target.0).unwrap().count(), 0);
}

#[test]
fn strict_cli_preserves_explicit_socket_and_runtime_options() {
    let cli::Action::Serve(config) = cli::parse(
        [
            "--ca-cert",
            "ca.wtls",
            "--leaf-cert",
            "leaf.wtls",
            "--leaf-key",
            "leaf.pem",
            "--listen",
            "127.0.0.1:0",
            "--enroll-listen",
            "127.0.0.1:0",
            "--duration-secs",
            "2",
            "--no-stdin",
            "--echo",
        ]
        .into_iter()
        .map(Into::into)
        .collect(),
    )
    .unwrap() else {
        panic!("expected server");
    };
    assert_eq!(config.listen.port(), 0);
    assert_eq!(config.enrollment.unwrap().port(), 0);
    assert_eq!(config.duration, Some(Duration::from_secs(2)));
    assert!(!config.stdin);
    assert!(config.echo);
    assert_eq!(config.identity.unwrap().key, PathBuf::from("leaf.pem"));
}

#[test]
#[cfg(unix)]
fn output_creation_remains_pinned_after_path_is_replaced_with_symlink() {
    use std::io::Write;
    use std::os::unix::fs::{PermissionsExt, symlink};
    let parent = Directory::new();
    let target = Directory::new();
    let original = parent.0.join("output");
    let moved = parent.0.join("moved");
    let handle = identity::OutputDirectory::open_empty(&original).unwrap();
    let mut first = handle.create("ca.wtls").unwrap();
    fs::rename(&original, &moved).unwrap();
    symlink(&target.0, &original).unwrap();
    first.write_all(b"public CA").unwrap();
    for name in ["leaf.wtls", "ca-key.pem", "leaf-key.pem"] {
        handle
            .create(name)
            .unwrap()
            .write_all(b"test sentinel")
            .unwrap();
        assert_eq!(
            fs::metadata(moved.join(name)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(fs::read(moved.join("ca.wtls")).unwrap(), b"public CA");
    assert_eq!(fs::read_dir(&target.0).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&moved).unwrap().count(), 4);
}

#[test]
#[cfg(unix)]
fn output_handle_refuses_existing_children_and_symlinks_and_parent_escape() {
    use std::os::unix::fs::symlink;
    let directory = Directory::new();
    let target = Directory::new();
    let handle = identity::OutputDirectory::open_empty(&directory.0).unwrap();
    fs::write(directory.0.join("ca.wtls"), b"keep").unwrap();
    assert!(handle.create("ca.wtls").is_err());
    assert_eq!(fs::read(directory.0.join("ca.wtls")).unwrap(), b"keep");
    let target_file = target.0.join("key");
    fs::write(&target_file, b"keep target").unwrap();
    symlink(&target_file, directory.0.join("leaf-key.pem")).unwrap();
    assert!(handle.create("leaf-key.pem").is_err());
    assert_eq!(fs::read(target_file).unwrap(), b"keep target");
    for name in ["", ".", "..", "../escape", "/absolute", "child/file"] {
        assert!(handle.create(name).is_err());
    }
}

#[test]
fn output_directory_rejects_ambiguous_components_and_existing_file() {
    let parent = Directory::new();
    let file = parent.0.join("file");
    fs::write(&file, b"keep").unwrap();
    assert!(identity::OutputDirectory::open_empty(&file).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"keep");
    for path in [
        format!("{}/out/", parent.0.display()),
        format!("{}/out/.", parent.0.display()),
        format!("{}/./out", parent.0.display()),
        format!("{}/out/../out", parent.0.display()),
    ] {
        assert!(identity::OutputDirectory::open_empty(std::path::Path::new(&path)).is_err());
    }
    assert_eq!(fs::read_dir(&parent.0).unwrap().count(), 1);
}

#[test]
fn generator_accepts_explicit_legacy_leaf_size() {
    assert!(
        cli::parse(
            [
                "generate",
                "--out-dir",
                "/tmp/unused-wtls-size-parse",
                "--leaf-bits",
                "1024"
            ]
            .into_iter()
            .map(Into::into)
            .collect()
        )
        .is_ok()
    );
}

#[test]
fn generator_key_size_defaults_and_allowed_values_are_bounded() {
    fn sizes(options: &[&str]) -> Option<(u32, u32)> {
        let args = ["generate", "--out-dir", "/tmp/unused-wtls-size-parse"]
            .into_iter()
            .chain(options.iter().copied())
            .map(Into::into)
            .collect();
        match cli::parse(args) {
            Ok(cli::Action::Generate(config)) => Some((config.leaf_bits, config.ca_bits)),
            _ => None,
        }
    }
    assert_eq!(sizes(&[]), Some((2048, 2048)));
    for leaf in ["1024", "2048"] {
        for ca in ["1024", "2048", "4096"] {
            assert_eq!(
                sizes(&["--leaf-bits", leaf, "--ca-bits", ca]),
                Some((leaf.parse().unwrap(), ca.parse().unwrap()))
            );
        }
    }
    for invalid in [
        "0",
        "512",
        "1023",
        "1536",
        "4096",
        "8192",
        "-1024",
        "nonsense",
        "4294967296",
    ] {
        assert!(sizes(&["--leaf-bits", invalid]).is_none());
    }
    for invalid in [
        "0",
        "512",
        "1023",
        "1536",
        "8192",
        "-1024",
        "nonsense",
        "4294967296",
    ] {
        assert!(sizes(&["--ca-bits", invalid]).is_none());
    }
    let dir = Directory::new();
    let invalid = cli::Generation {
        leaf_bits: 512,
        ca_bits: 2048,
        directory: dir.0.clone(),
        not_before: WALL - 1,
        not_after: WALL + 1,
        issuer: ISSUER.into(),
        subject: SUBJECT.into(),
    };
    assert!(identity::generate(&invalid).is_err());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

//! Exercise the supported executable, including stdin controls and timed exit.
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use openssl::rsa::Rsa;
use openssl::sha::sha256;
use wtls_lab::handshake::{CloseScope, HandshakeKind, RetryPolicy, Status};
use wtls_lab::wire::{ResumableClient, TrustAnchor, WireAction, WirePeer};

const BIN: &str = env!("CARGO_BIN_EXE_wtls-udp-lab");
const WALL: u32 = 1_730_000_000;
const ISSUER: &str = "ca.cli.invalid; WTLS Lab; CA; T=ca";
const SUBJECT: &str = "cli.lab.invalid";

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "wtls-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn send(socket: &UdpSocket, remote: SocketAddr, actions: Vec<WireAction>) -> Vec<WireAction> {
    let mut observations = Vec::new();
    for action in actions {
        match action {
            WireAction::Send(bytes) => {
                socket.send_to(&bytes, remote).unwrap();
            }
            other => observations.push(other),
        }
    }
    observations
}
fn receive(
    socket: &UdpSocket,
    peer: &mut WirePeer,
    start: Instant,
    remote: SocketAddr,
) -> Vec<WireAction> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buffer = [0; 4096];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((n, source)) => {
                assert_eq!(source, remote);
                return peer
                    .receive(&buffer[..n], start.elapsed().as_millis() as u64)
                    .unwrap();
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                assert!(Instant::now() < deadline, "gateway receive timed out");
                let actions = peer.tick(start.elapsed().as_millis() as u64).unwrap();
                let observations = send(socket, remote, actions);
                if !observations.is_empty() {
                    return observations;
                }
            }
            Err(error) => panic!("gateway receive failed: {error}"),
        }
    }
}

fn generate(directory: &Directory, leaf_bits: Option<u32>, ca_bits: Option<u32>) -> Output {
    let mut command = Command::new(BIN);
    command
        .arg("generate")
        .arg("--out-dir")
        .arg(&directory.0)
        .args([
            "--not-before",
            "0",
            "--not-after",
            "4294967295",
            "--issuer",
            ISSUER,
            "--subject",
            SUBJECT,
        ]);
    if let Some(bits) = leaf_bits {
        command.arg("--leaf-bits").arg(bits.to_string());
    }
    if let Some(bits) = ca_bits {
        command.arg("--ca-bits").arg(bits.to_string());
    }
    command.output().unwrap()
}

#[test]
fn strict_cli_enrollment_echo_and_stdin_lifecycle() {
    strict_cli_lifecycle(None);
}

#[test]
fn strict_cli_legacy_1024_leaf_enrollment_echo_and_stdin_lifecycle() {
    strict_cli_lifecycle(Some(1024));
}

fn strict_cli_lifecycle(leaf_bits: Option<u32>) {
    let directory = Directory::new();
    let generated = generate(&directory, leaf_bits, None);
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    assert!(generated.stdout.is_empty());
    let root = fs::read(directory.0.join("ca.wtls")).unwrap();
    let leaf = fs::read(directory.0.join("leaf.wtls")).unwrap();
    let expected_ca = format!("ca sha256={}", hex(&sha256(&root)));
    let expected_leaf = format!("leaf sha256={}", hex(&sha256(&leaf)));
    let generated_log = String::from_utf8(generated.stderr).unwrap();
    let lines: Vec<_> = generated_log.lines().collect();
    if leaf_bits == Some(1024) {
        assert_eq!(
            lines[0],
            "warning: 1024-bit RSA is weak; use only for lab interop with legacy peers."
        );
        assert_eq!(&lines[1..], [expected_ca.as_str(), expected_leaf.as_str()]);
    } else {
        assert_eq!(lines, [expected_ca.as_str(), expected_leaf.as_str()]);
    }
    let leaf_key =
        Rsa::private_key_from_pem(&fs::read(directory.0.join("leaf-key.pem")).unwrap()).unwrap();
    assert_eq!(leaf_key.n().num_bits(), leaf_bits.unwrap_or(2048) as i32);
    drop(leaf_key);
    // Deliberately remove the CA private key before starting the gateway.
    let ca_key =
        Rsa::private_key_from_pem(&fs::read(directory.0.join("ca-key.pem")).unwrap()).unwrap();
    assert_eq!(ca_key.n().num_bits(), 2048);
    let ca_public = Rsa::from_public_components(
        ca_key.n().to_owned().unwrap(),
        ca_key.e().to_owned().unwrap(),
    )
    .unwrap();
    drop(ca_key);
    fs::remove_file(directory.0.join("ca-key.pem")).unwrap();
    let mut process = Process(
        Command::new(BIN)
            .arg("--ca-cert")
            .arg(directory.0.join("ca.wtls"))
            .arg("--leaf-cert")
            .arg(directory.0.join("leaf.wtls"))
            .arg("--leaf-key")
            .arg(directory.0.join("leaf-key.pem"))
            .args([
                "--listen",
                "127.0.0.1:0",
                "--enroll-listen",
                "127.0.0.1:0",
                "--echo",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut log = BufReader::new(process.0.stderr.take().unwrap());
    let mut startup = String::new();
    let mut gateway = None;
    let mut enrollment = None;
    loop {
        let mut line = String::new();
        assert!(
            log.read_line(&mut line).unwrap() > 0,
            "server exited: {startup}"
        );
        if let Some(value) = line.strip_prefix("listening udp=") {
            gateway = Some(
                value
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<SocketAddr>()
                    .unwrap(),
            );
        }
        if let Some(value) = line.strip_prefix("enrollment udp=") {
            enrollment = Some(
                value
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .parse::<SocketAddr>()
                    .unwrap(),
            );
        }
        startup.push_str(&line);
        if line.starts_with("stdin commands:") {
            break;
        }
    }
    assert!(startup.contains(&expected_ca));
    assert!(startup.contains(&expected_leaf));
    assert!(!startup.contains("sha1="));
    let logger = std::thread::spawn(move || {
        let mut remainder = String::new();
        for line in log.lines() {
            let line = line.unwrap();
            eprintln!("CLI gateway: {line}");
            remainder.push_str(&line);
            remainder.push('\n');
        }
        remainder
    });
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .send_to(&[0x42, 0x40, 1, b'/'], enrollment.unwrap())
        .unwrap();
    let mut bytes = [0; 4096];
    let (n, _) = socket.recv_from(&mut bytes).unwrap();
    assert_eq!(&bytes[..5], &[0x42, 0x04, 0x20, 1, 0x98]);
    assert_eq!(&bytes[5..n], root);

    let context = ResumableClient::provisioned(
        RetryPolicy {
            timeout_ms: NonZeroU64::new(500).unwrap(),
            max_retries: 2,
        },
        TrustAnchor::new(ISSUER, SUBJECT, ca_public).unwrap(),
        NonZeroU64::new(60_000).unwrap(),
    );
    let gateway = gateway.unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let start = Instant::now();
    for (expected, close) in [
        (HandshakeKind::Full, Some(CloseScope::Connection)),
        (HandshakeKind::Resumed, Some(CloseScope::Session)),
        (HandshakeKind::Full, None),
    ] {
        eprintln!("CLI stage: {expected:?} handshake");
        let mut peer = context.peer(WALL).unwrap();
        send(
            &socket,
            gateway,
            peer.start(start.elapsed().as_millis() as u64).unwrap(),
        );
        let mut established = Vec::new();
        for _ in 0..10 {
            let actions = receive(&socket, &mut peer, start, gateway);
            established.extend(send(&socket, gateway, actions));
            if established
                .iter()
                .any(|a| matches!(a, WireAction::Established(_)))
            {
                break;
            }
        }
        assert!(matches!(
            peer.status(),
            Status::Open | Status::AwaitingConfirmation
        ));
        assert!(
            established
                .iter()
                .any(|a| matches!(a, WireAction::Established(kind) if *kind == expected))
        );
        eprintln!("CLI stage: {expected:?} echo");
        let payload = b"CLI protected echo".to_vec();
        send(
            &socket,
            gateway,
            peer.send_application(payload.clone()).unwrap(),
        );
        let mut deliveries = Vec::new();
        for _ in 0..10 {
            let actions = receive(&socket, &mut peer, start, gateway);
            deliveries.extend(send(&socket, gateway, actions));
            if deliveries
                .iter()
                .any(|a| matches!(a, WireAction::Deliver(_)))
            {
                break;
            }
        }
        assert!(
            deliveries
                .iter()
                .any(|a| matches!(a, WireAction::Deliver(actual) if *actual == payload))
        );
        if let Some(scope) = close {
            eprintln!("CLI stage: {expected:?} close {scope:?}");
            let command = if scope == CloseScope::Connection {
                "connection-close"
            } else {
                "session-close"
            };
            writeln!(process.0.stdin.as_mut().unwrap(), "{command}").unwrap();
            let mut observations = Vec::new();
            for _ in 0..10 {
                let actions = receive(&socket, &mut peer, start, gateway);
                observations.extend(send(&socket, gateway, actions));
                if observations
                    .iter()
                    .any(|a| matches!(a, WireAction::Closed(_)))
                {
                    break;
                }
            }
            assert!(
                observations
                    .iter()
                    .any(|a| matches!(a, WireAction::Closed(actual) if *actual == scope))
            );
        }
    }
    assert!(
        process.0.try_wait().unwrap().is_none(),
        "lifecycle gateway exited early"
    );
    process.0.kill().unwrap();
    process.0.wait().unwrap();
    let remainder = logger.join().unwrap();
    assert_eq!(remainder.matches("handshake=Full").count(), 2);
    assert_eq!(remainder.matches("handshake=Resumed").count(), 1);
    assert!(!remainder.contains("PRIVATE KEY"));
}

#[test]
fn duration_option_expires_without_client_or_stdin() {
    let start = Instant::now();
    let mut process = Process(
        Command::new(BIN)
            .args([
                "--listen",
                "127.0.0.1:0",
                "--duration-secs",
                "1",
                "--no-stdin",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = start + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "duration-limited gateway did not exit on its own"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut log = String::new();
    std::io::Read::read_to_string(process.0.stderr.as_mut().unwrap(), &mut log).unwrap();
    assert!(status.success(), "{log}");
    assert!(log.contains("listening udp=127.0.0.1:"), "{log}");
    assert!(
        start.elapsed() >= Duration::from_secs(1),
        "gateway exited before its requested duration"
    );
}

#[test]
fn explicit_1024_ca_warns_while_default_leaf_remains_2048() {
    let directory = Directory::new();
    let output = generate(&directory, None, Some(1024));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let log = String::from_utf8(output.stderr).unwrap();
    assert_eq!(log.lines().count(), 3);
    assert_eq!(
        log.lines().next().unwrap(),
        "warning: 1024-bit RSA is weak; use only for lab interop with legacy peers."
    );
    for (name, bits) in [("ca-key.pem", 1024), ("leaf-key.pem", 2048)] {
        let key = Rsa::private_key_from_pem(&fs::read(directory.0.join(name)).unwrap()).unwrap();
        assert_eq!(key.n().num_bits(), bits);
    }
}

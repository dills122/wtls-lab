//! Host-only executable tests; no historical peer or live network is involved.
use openssl::{
    pkey::{Private, Public},
    rsa::Rsa,
};
use std::{
    fs::{self, File},
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use wtls_lab::wire::{decode_client_hello, issue_certificate};
use wtls_lab::{CipherSpec, LengthForm, Record, RecordType, decode_datagram, encode_datagram};

const CLOCK: &str = "1730000000";
const SUBJECT: &str = "client-test.lab.invalid";
const ISSUER: &str = "client-test CA";
const CLIENT: &str = env!("CARGO_BIN_EXE_wtls-udp-client");
const LAB: &str = env!("CARGO_BIN_EXE_wtls-udp-lab");
const BACKEND: &str = env!("CARGO_BIN_EXE_wtls-udp-backend");
const LIMIT: Duration = Duration::from_secs(20);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "wtls-client-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Process {
    child: Child,
    out: PathBuf,
    err: PathBuf,
}
impl Process {
    fn spawn(bin: &str, args: &[&str], dir: &Directory, name: &str) -> Self {
        let out = dir.path(&format!("{name}.out"));
        let err = dir.path(&format!("{name}.err"));
        let child = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(File::create(&out).unwrap())
            .stderr(File::create(&err).unwrap())
            .spawn()
            .unwrap();
        Self { child, out, err }
    }
    fn stdout(&self) -> String {
        fs::read_to_string(&self.out).unwrap()
    }
    fn stderr(&self) -> String {
        fs::read_to_string(&self.err).unwrap()
    }
    fn until(&mut self, predicate: impl Fn(&str, &str) -> bool) {
        let start = Instant::now();
        loop {
            let out = self.stdout();
            let err = self.stderr();
            if predicate(&out, &err) {
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "child ended before readiness:\n{out}\n{err}"
            );
            assert!(start.elapsed() < LIMIT, "readiness timeout:\n{out}\n{err}");
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn finish(&mut self) -> (ExitStatus, String, String) {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return (status, self.stdout(), self.stderr());
            }
            assert!(
                start.elapsed() < LIMIT,
                "child timeout:\n{}\n{}",
                self.stdout(),
                self.stderr()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn key() -> &'static Rsa<Private> {
    static KEY: OnceLock<Rsa<Private>> = OnceLock::new();
    KEY.get_or_init(|| Rsa::generate(1024).unwrap())
}
fn public(key: &Rsa<Private>) -> Rsa<Public> {
    Rsa::from_public_components(key.n().to_owned().unwrap(), key.e().to_owned().unwrap()).unwrap()
}
fn identity(dir: &Directory, leaf_end: u32) {
    let ca = key();
    let leaf = Rsa::generate(1024).unwrap();
    fs::write(
        dir.path("ca.wtls"),
        issue_certificate(ISSUER, ISSUER, 0..=u32::MAX, ca, &public(ca)).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.path("leaf.wtls"),
        issue_certificate(ISSUER, SUBJECT, 0..=leaf_end, ca, &public(&leaf)).unwrap(),
    )
    .unwrap();
    fs::write(dir.path("leaf.pem"), leaf.private_key_to_pem().unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path("leaf.pem"), fs::Permissions::from_mode(0o600)).unwrap();
    }
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}
fn address(output: &str) -> String {
    output
        .split_whitespace()
        .find_map(|v| v.strip_prefix("udp="))
        .unwrap()
        .to_owned()
}
fn server(dir: &Directory) -> (Process, String) {
    let mut child = Process::spawn(
        LAB,
        &[
            "--listen",
            "127.0.0.1:0",
            "--ca-cert",
            text(&dir.path("ca.wtls")),
            "--leaf-cert",
            text(&dir.path("leaf.wtls")),
            "--leaf-key",
            text(&dir.path("leaf.pem")),
            "--no-stdin",
        ],
        dir,
        "server",
    );
    child.until(|_, err| err.contains("listening udp="));
    let addr = address(&child.stderr());
    (child, addr)
}
fn client(
    dir: &Directory,
    gateway: &str,
    mode: &[&str],
    extra: &[&str],
) -> (ExitStatus, String, String) {
    let ca_path = dir.path("ca.wtls");
    let mut args = mode.to_vec();
    args.extend([
        "--gateway",
        gateway,
        "--ca-cert",
        text(&ca_path),
        "--expected-subject",
        SUBJECT,
        "--clock",
        CLOCK,
        "--deadline-ms",
        "10000",
    ]);
    args.extend(extra);
    Process::spawn(CLIENT, &args, dir, "client").finish()
}
fn assert_ok(result: &(ExitStatus, String, String)) {
    assert!(
        result.0.success(),
        "{}\n{}\n{}",
        result.0,
        result.1,
        result.2
    );
}

#[test]
fn full_fetch_and_forty_requests_use_one_connection_and_cross_refresh_boundaries() {
    let dir = Directory::new();
    identity(&dir, u32::MAX);
    let (mut lab, gateway) = server(&dir);
    let trace = dir.path("client.trace");
    let result = client(
        &dir,
        &gateway,
        &["fetch", "40"],
        &["--trace", text(&trace), "--url", "http://lab.invalid/test"],
    );
    assert_ok(&result);
    assert_eq!(result.1.matches("client=established").count(), 1);
    assert_eq!(result.1.matches("wtp=result ").count(), 40);
    assert!(result.1.contains("connections=1 requests=40"));
    assert!(
        result
            .1
            .contains("handshake=Full key-exchange=8 cipher=6 mac=3")
    );
    assert!(
        result
            .1
            .contains("session-id-len=8 server-finished=verified-by-library")
    );
    assert!(result.1.contains("leaf-sha256="));
    assert!(result.1.contains("ca-sha256="));
    for direction in ["sent", "received"] {
        for sequence in [7, 8, 9, 31, 32, 33] {
            assert!(
                result.1.contains(&format!(
                    "direction={direction} sequence={sequence} type=application-data cipher=current"
                )),
                "missing {direction} {sequence}"
            );
        }
    }
    lab.until(|_, err| err.matches("wsp=page-ack ").count() == 40);
    assert_eq!(
        lab.stderr()
            .matches("handshake=Full finished=verified")
            .count(),
        1
    );
    assert!(!lab.stderr().contains("wtls=diagnostic"));
    let inspect = Command::new(env!("CARGO_BIN_EXE_wtls-inspect"))
        .args(["--timeline", text(&trace)])
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    // An existing trace must never be overwritten.
    let before = fs::read(&trace).unwrap();
    let result = client(&dir, &gateway, &["fetch", "1"], &["--trace", text(&trace)]);
    assert_eq!(result.0.code(), Some(1));
    assert_eq!(fs::read(trace).unwrap(), before);
}

#[test]
fn resume_closes_connection_reoffers_session_and_requires_abbreviated_fetch() {
    let dir = Directory::new();
    identity(&dir, u32::MAX);
    let (mut lab, gateway) = server(&dir);
    let result = client(&dir, &gateway, &["resume"], &[]);
    assert_ok(&result);
    assert!(result.1.contains("connection=1 handshake=Full"));
    assert!(result.1.contains("connection=2 handshake=Resumed"));
    assert!(result.1.contains("connections=2 requests=2"));
    lab.until(|_, err| err.matches("wsp=page-ack ").count() == 2);
    let err = lab.stderr();
    assert!(err.contains("handshake=Resumed finished=verified"));
    assert_eq!(err.matches("scope=Connection").count(), 2);
}

#[test]
fn wrong_ca_wrong_subject_and_expired_leaf_exit_nonzero_before_application() {
    let dir = Directory::new();
    identity(&dir, u32::MAX - 1);
    let (mut lab, gateway) = server(&dir);
    let wrong = Rsa::generate(1024).unwrap();
    let wrong_ca =
        issue_certificate(ISSUER, ISSUER, 0..=u32::MAX, &wrong, &public(&wrong)).unwrap();
    fs::write(dir.path("wrong.wtls"), wrong_ca).unwrap();
    // Standalone command to avoid passing duplicate required arguments.
    for (ca_name, subject, clock, expected) in [
        ("wrong.wtls", SUBJECT, CLOCK, "PeerAlert"),
        ("ca.wtls", "wrong.subject", CLOCK, "CertificateRejected"),
        ("ca.wtls", SUBJECT, "4294967295", "CertificateRejected"),
    ] {
        let result = Process::spawn(
            CLIENT,
            &[
                "fetch",
                "1",
                "--gateway",
                &gateway,
                "--ca-cert",
                text(&dir.path(ca_name)),
                "--expected-subject",
                subject,
                "--clock",
                clock,
                "--deadline-ms",
                "10000",
            ],
            &dir,
            "negative",
        )
        .finish();
        assert_eq!(result.0.code(), Some(1), "{}\n{}", result.1, result.2);
        assert!(!result.1.contains("client=established"));
        assert!(!result.1.contains("wtp=result"));
        assert!(result.2.contains(expected), "{}", result.2);
    }
    lab.until(|_, err| err.contains("wtls=diagnostic"));
    assert!(!lab.stderr().contains("wsp=page-sent"));
}

#[test]
fn wrong_suite_offer_gets_alert_only_from_strict_runner() {
    let dir = Directory::new();
    identity(&dir, u32::MAX);
    let (_lab, gateway) = server(&dir);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(gateway).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // Valid WAP-199 offer shape, but cipher/MAC 6/4 instead of 6/3.
    let body = [
        &[1][..],
        &[0x51; 16],
        &[0, 0, 3, 8, 0, 0, 0, 0],
        &[2, 6, 4, 1, 0, 2, 3],
    ]
    .concat();
    let hello = [&[1][..], &(body.len() as u16).to_be_bytes(), &body].concat();
    let bytes = encode_datagram(&[Record {
        content_type: RecordType::Handshake,
        cipher_spec: CipherSpec::Null,
        sequence: 0,
        length_form: LengthForm::Explicit,
        fragment: &hello,
    }])
    .unwrap();
    let parsed = decode_client_hello(&hello).unwrap();
    assert!(parsed.profile_mismatch().is_some());
    socket.send(&bytes).unwrap();
    let mut reply = [0; 1200];
    let n = socket.recv(&mut reply).unwrap();
    let records = decode_datagram(&reply[..n]).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].content_type, RecordType::Alert);
}

#[test]
fn backend_plain_udp_counter_retry_and_matched_ack() {
    let dir = Directory::new();
    let mut backend = Process::spawn(
        BACKEND,
        &["--listen", "127.0.0.1:0", "--deadline-ms", "10000"],
        &dir,
        "backend",
    );
    backend.until(|out, _| out.contains("backend=listening"));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(address(&backend.stdout())).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buffer = [0; 1200];
    for (tid, retry, expected) in [(1u16, false, 1), (1, true, 1), (2, false, 2)] {
        socket
            .send(&[
                if retry { 0x0f } else { 0x0e },
                0,
                tid as u8,
                2,
                0x40,
                1,
                b'/',
            ])
            .unwrap();
        let n = socket.recv(&mut buffer).unwrap();
        assert_eq!(
            &buffer[..7],
            &[
                if retry { 0x17 } else { 0x16 },
                0x80,
                tid as u8,
                4,
                0x20,
                1,
                0x88
            ]
        );
        assert!(
            std::str::from_utf8(&buffer[7..n])
                .unwrap()
                .contains(&format!("<p>request={expected}</p>"))
        );
        socket.send(&[0x18, 0, tid as u8]).unwrap();
        // The duplicate result starts another acknowledgment observation.
        backend.until(|out, _| {
            out.matches("wtp=ack ").count()
                == if tid == 1 && !retry {
                    1
                } else if retry {
                    2
                } else {
                    3
                }
        });
    }
    assert!(backend.stdout().contains("repeat=true"));
}

#[test]
fn backend_duration_is_independent_of_lifecycle() {
    let dir = Directory::new();
    let result = Process::spawn(
        BACKEND,
        &["--listen", "127.0.0.1:0", "--deadline-ms", "50"],
        &dir,
        "duration",
    )
    .finish();
    assert_ok(&result);
    assert!(
        result
            .1
            .contains("backend=deadline results=0 acknowledgments=0")
    );
}

#[test]
fn cli_help_validation_and_client_deadline_exit_codes() {
    let dir = Directory::new();
    identity(&dir, u32::MAX);
    for bin in [CLIENT, BACKEND] {
        assert_eq!(
            Process::spawn(bin, &["--help"], &dir, "help")
                .finish()
                .0
                .code(),
            Some(0)
        );
        assert_eq!(
            Process::spawn(bin, &["--unknown"], &dir, "invalid")
                .finish()
                .0
                .code(),
            Some(2)
        );
    }
    for args in [
        vec!["fetch", "0"],
        vec!["resume", "--timeout-ms", "0"],
        vec!["resume", "--retries", "101"],
    ] {
        assert_eq!(
            Process::spawn(CLIENT, &args, &dir, "invalid")
                .finish()
                .0
                .code(),
            Some(2)
        );
    }
    assert_eq!(
        Process::spawn(BACKEND, &["--listen", "0.0.0.0:0"], &dir, "invalid")
            .finish()
            .0
            .code(),
        Some(2)
    );
    // Keep the blackhole socket alive; no free-port allocation race or ICMP refusal.
    let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let result = Process::spawn(
        CLIENT,
        &[
            "fetch",
            "1",
            "--gateway",
            &blackhole.local_addr().unwrap().to_string(),
            "--ca-cert",
            text(&dir.path("ca.wtls")),
            "--expected-subject",
            SUBJECT,
            "--clock",
            CLOCK,
            "--timeout-ms",
            "1000",
            "--deadline-ms",
            "50",
        ],
        &dir,
        "deadline",
    )
    .finish();
    assert_eq!(result.0.code(), Some(1));
    assert!(
        result.2.contains("whole-run deadline exceeded"),
        "{}",
        result.2
    );
}

#[test]
fn short_session_id_and_unsupported_server_selection_preserve_typed_errors() {
    let dir = Directory::new();
    identity(&dir, u32::MAX);
    for (session, cipher) in [(&[7u8; 4][..], 6), (&[7u8; 8][..], 5)] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut client = Process::spawn(
            CLIENT,
            &[
                "fetch",
                "1",
                "--gateway",
                &socket.local_addr().unwrap().to_string(),
                "--ca-cert",
                text(&dir.path("ca.wtls")),
                "--expected-subject",
                SUBJECT,
                "--clock",
                CLOCK,
                "--deadline-ms",
                "10000",
            ],
            &dir,
            "selection",
        );
        let mut buffer = [0; 1200];
        let (_, remote) = socket.recv_from(&mut buffer).unwrap();
        let body = [
            &[1][..],
            &[0x51; 16],
            &[session.len() as u8],
            session,
            &[1, cipher, 3, 0, 2, 3],
        ]
        .concat();
        let hello = [&[2][..], &(body.len() as u16).to_be_bytes(), &body].concat();
        let reply = encode_datagram(&[Record {
            content_type: RecordType::Handshake,
            cipher_spec: CipherSpec::Null,
            sequence: 0,
            length_form: LengthForm::Explicit,
            fragment: &hello,
        }])
        .unwrap();
        socket.send_to(&reply, remote).unwrap();
        let result = client.finish();
        assert_eq!(result.0.code(), Some(1));
        assert!(
            result.2.contains("typed=UnsupportedProfile"),
            "{}",
            result.2
        );
        if session.len() == 4 {
            assert!(result.1.contains("session-id-len=4 evidence=unverified"));
        }
        assert!(!result.1.contains("client=established"));
    }
}

#[test]
fn response_body_mismatch_fails_instead_of_counting_success() {
    let dir = Directory::new();
    identity(&dir, u32::MAX);
    let (_lab, gateway) = server(&dir);
    let result = client(
        &dir,
        &gateway,
        &["fetch", "1"],
        &["--expect-body", "absent sentinel"],
    );
    assert_eq!(result.0.code(), Some(1));
    assert!(result.2.contains("body expectation mismatch"));
    assert!(!result.1.contains("wtp=result"));
    assert!(!result.1.contains("client=success"));
    let result = client(&dir, &gateway, &["fetch", "1"], &["--expect-counter"]);
    assert_eq!(result.0.code(), Some(1));
    assert!(result.2.contains("backend request counter mismatch"));
    assert!(!result.1.contains("client=success"));
}

#[test]
fn scripted_peer_exercises_invoke_retry_tid_verification_and_duplicate_result_ack() {
    use wtls_lab::handshake::HandshakeKind;
    use wtls_lab::wire::{ServerIdentity, WireAction, WirePeer};
    let dir = Directory::new();
    identity(&dir, u32::MAX);
    let identity = ServerIdentity::provisioned(
        fs::read(dir.path("leaf.wtls")).unwrap(),
        Rsa::private_key_from_pem(&fs::read(dir.path("leaf.pem")).unwrap()).unwrap(),
        ISSUER,
        public(key()),
    )
    .unwrap();
    let mut server = WirePeer::server(identity, CLOCK.parse().unwrap()).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut client = Process::spawn(
        CLIENT,
        &[
            "fetch",
            "1",
            "--gateway",
            &socket.local_addr().unwrap().to_string(),
            "--ca-cert",
            text(&dir.path("ca.wtls")),
            "--expected-subject",
            SUBJECT,
            "--clock",
            CLOCK,
            "--deadline-ms",
            "10000",
            "--hold-ms",
            "20",
            "--expect-counter",
        ],
        &dir,
        "scripted",
    );
    let clock = Instant::now();
    let mut stage = 0;
    let mut verified_finished = false;
    let mut acknowledgments = 0;
    let result = [
        vec![0x16, 0x80, 1, 4, 0x20, 1, 0x88],
        b"WTLS lab<p>request=1</p>".to_vec(),
    ]
    .concat();
    let mut buffer = [0; 65535];
    let mut closed = false;
    for _ in 0..30 {
        let (n, remote) = socket.recv_from(&mut buffer).unwrap();
        let actions = server
            .receive(&buffer[..n], clock.elapsed().as_millis() as u64)
            .unwrap();
        for action in actions {
            match action {
                WireAction::Send(bytes) => {
                    socket.send_to(&bytes, remote).unwrap();
                }
                WireAction::Established(kind) => {
                    assert_eq!(kind, HandshakeKind::Full);
                    verified_finished = true;
                }
                WireAction::Deliver(bytes) => {
                    assert!(verified_finished);
                    match stage {
                        0 => {
                            assert_eq!(&bytes[..6], &[0x0e, 0, 1, 2, 0x40, 1]);
                            stage = 1; /* lose Invoke */
                        }
                        1 => {
                            assert_eq!(&bytes[..6], &[0x0f, 0, 1, 2, 0x40, 1]);
                            stage = 2;
                            for action in server.send_application(vec![0x1c, 0x80, 1]).unwrap() {
                                if let WireAction::Send(bytes) = action {
                                    socket.send_to(&bytes, remote).unwrap();
                                }
                            }
                        }
                        2 => {
                            assert_eq!(bytes, [0x1c, 0, 1]);
                            stage = 3;
                            let mut repeated = result.clone();
                            repeated[0] |= 1;
                            // All authenticated records arrive in one UDP
                            // datagram, so duplicate handling needs no timing race.
                            let mut batch = Vec::new();
                            for payload in [
                                vec![0x18, 0x80, 1],
                                result.clone(),
                                repeated,
                                vec![0x18, 0x80, 1],
                            ] {
                                for action in server.send_application(payload).unwrap() {
                                    if let WireAction::Send(bytes) = action {
                                        batch.extend_from_slice(&bytes);
                                    }
                                }
                            }
                            socket.send_to(&batch, remote).unwrap();
                        }
                        _ => {
                            assert_eq!(bytes, [0x18, 0, 1]);
                            acknowledgments += 1;
                        }
                    }
                }
                WireAction::Closed(_) => closed = true,
                WireAction::TimedOut => panic!("scripted server timed out"),
            }
        }
        if closed {
            break;
        }
    }
    let result = client.finish();
    assert_ok(&result);
    assert!(closed);
    assert_eq!(acknowledgments, 2);
    assert!(
        result
            .1
            .contains("invoke-ack=true tid-verification=true retries=1")
    );
    assert_eq!(result.1.matches("wtp=result ").count(), 1);
    assert!(result.1.contains("wtp=repeat-result"));
}

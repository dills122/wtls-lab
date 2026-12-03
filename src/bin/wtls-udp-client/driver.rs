use super::{
    Result,
    cli::{Config, Mode},
    hex, native_ca, unix_seconds, wtp,
};
use openssl::sha::sha256;
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::{self, Read, Write},
    net::UdpSocket,
    num::NonZeroU64,
    time::{Duration, Instant},
};
use wtls_lab::handshake::{CloseScope, HandshakeKind, Message, RetryPolicy};
use wtls_lab::wire::{
    PeerAuthentication, ResumableClient, TrustAnchor, WireAction, WirePeer, decode_client_hello,
    decode_handshake, decode_server_hello,
};
use wtls_lab::{CipherSpec, RecordType, decode_datagram};

pub fn run(config: Config) -> Result<()> {
    let start = Instant::now();
    let now = config.clock.map_or_else(unix_seconds, Ok)?;
    let mut ca = Vec::new();
    File::open(&config.ca)?.take(4097).read_to_end(&mut ca)?;
    if ca.len() > 4096 {
        return Err("native CA file exceeds 4096 bytes".into());
    }
    let root = native_ca::read_ca(&ca)?;
    if !root.validity.contains(&now) {
        return Err("provisioned CA is outside its validity window".into());
    }
    let trust = TrustAnchor::new(&root.subject, &config.subject, root.key)?;
    let context = ResumableClient::provisioned(
        RetryPolicy {
            timeout_ms: NonZeroU64::new(config.timeout_ms).unwrap(),
            max_retries: config.retries,
        },
        trust,
        NonZeroU64::new(config.deadline_ms).unwrap(),
    );
    let bind = if config.gateway.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)?;
    socket.connect(config.gateway)?;
    let trace = config.trace.as_ref().map(File::create_new).transpose()?;
    println!(
        "client=start local={} gateway={} ca-sha256={} clock={now}",
        socket.local_addr()?,
        config.gateway,
        hex(&sha256(&ca))
    );
    let mut driver = Driver {
        peer: context.peer(now)?,
        socket,
        trace,
        start,
        config,
        connection: 1,
        session: None,
        offered: Vec::new(),
        leaf: None,
        established: None,
        closed: false,
        delivered: VecDeque::new(),
        completed: BTreeMap::new(),
        sent: 0,
        received: 0,
    };
    driver.handshake(HandshakeKind::Full)?;
    match driver.config.mode {
        Mode::Fetch(n) => {
            for tid in 1..=n {
                driver.fetch(tid)?;
            }
        }
        Mode::Resume => {
            driver.fetch(1)?;
            let session = driver
                .session
                .clone()
                .ok_or("missing full handshake session ID")?;
            let leaf = driver
                .leaf
                .ok_or("missing full handshake leaf fingerprint")?;
            driver.close()?;
            if session.is_empty() {
                return Err("gateway issued an empty session ID; resumption unavailable".into());
            }
            // Bind while the old socket is alive, guaranteeing a distinct tuple.
            // Late authenticated close replies belong to the retired peer.
            let socket = UdpSocket::bind(bind)?;
            socket.connect(driver.config.gateway)?;
            driver.socket = socket;
            driver.connection = 2;
            println!(
                "client=reconnect connection=2 local={} gateway={}",
                driver.socket.local_addr()?,
                driver.config.gateway
            );
            let now = driver.config.clock.map_or_else(unix_seconds, Ok)?;
            driver.peer = context.peer(now)?;
            driver.session = None;
            driver.offered.clear();
            driver.leaf = None;
            driver.established = None;
            driver.closed = false;
            driver.handshake(HandshakeKind::Resumed)?;
            if driver.offered != session
                || driver.session.as_ref() != Some(&session)
                || driver.leaf.is_some()
            {
                return Err(
                    "resumption must reoffer/retain the cached ID and omit Certificate".into(),
                );
            }
            println!(
                "client=resumed connection=2 leaf-sha256={} source=verified-session-cache",
                hex(&leaf)
            );
            driver.fetch(2)?;
        }
    }
    let hold_end = driver.ms() + driver.config.hold_ms;
    while driver.ms() < hold_end {
        driver.pump(hold_end)?;
        driver.handle_completed()?;
    }
    driver.close()?;
    println!(
        "client=success connections={} requests={} records-sent={} records-received={}",
        driver.connection,
        driver.completed.len(),
        driver.sent,
        driver.received
    );
    Ok(())
}

struct Driver {
    peer: WirePeer,
    socket: UdpSocket,
    trace: Option<File>,
    start: Instant,
    config: Config,
    connection: u32,
    session: Option<Vec<u8>>,
    offered: Vec<u8>,
    leaf: Option<[u8; 32]>,
    established: Option<HandshakeKind>,
    closed: bool,
    delivered: VecDeque<Vec<u8>>,
    completed: BTreeMap<u16, Vec<u8>>,
    sent: u64,
    received: u64,
}

impl Driver {
    fn ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    fn budget(&self) -> Result<()> {
        if self.ms() >= self.config.deadline_ms {
            return Err("whole-run deadline exceeded".into());
        }
        Ok(())
    }

    fn capture(&mut self, direction: &str, bytes: &[u8]) -> Result<()> {
        if let Some(file) = &mut self.trace {
            write!(
                file,
                "{} {direction} datagram",
                self.start.elapsed().as_micros()
            )?;
            for byte in bytes {
                write!(file, " {byte:02x}")?;
            }
            writeln!(file)?;
            file.flush()?;
        }
        Ok(())
    }

    // This reports the visible envelope, not authentication of an opaque payload.
    fn records(&mut self, direction: &str, bytes: &[u8]) -> Result<()> {
        for record in decode_datagram(bytes)? {
            if direction == "sent" {
                self.sent += 1;
            } else {
                self.received += 1;
            }
            println!(
                "record connection={} direction={direction} sequence={} type={} cipher={} evidence=envelope",
                self.connection, record.sequence, record.content_type, record.cipher_spec
            );
            if record.cipher_spec != CipherSpec::Null
                || record.content_type != RecordType::Handshake
            {
                continue;
            }
            match record.fragment.first() {
                Some(1) if direction == "sent" => {
                    let hello = decode_client_hello(record.fragment)?;
                    if hello.key_exchanges.len() != 1
                        || hello.key_exchanges[0].suite != 8
                        || hello.cipher_suites != [[6, 3]]
                        || hello.compression != [0]
                        || hello.sequence_mode != 2
                        || hello.key_refresh != 3
                    {
                        return Err("strict ClientHello offer mismatch".into());
                    }
                    self.offered = hello.session_id.to_vec();
                    println!(
                        "client=offer connection={} session-id={} session-id-len={} key-exchange=8 cipher=6 mac=3 compression=0 sequence-mode=2 key-refresh={}",
                        self.connection,
                        hex(&self.offered),
                        self.offered.len(),
                        hello.key_refresh
                    );
                }
                Some(2) if direction == "received" => {
                    let hello = decode_server_hello(record.fragment)?;
                    self.session = Some(hello.session_id.to_vec());
                    println!(
                        "client=server-hello connection={} session-id={} session-id-len={} evidence=unverified",
                        self.connection,
                        hex(hello.session_id),
                        hello.session_id.len()
                    );
                }
                Some(11) if direction == "received" => {
                    if let Message::Certificate(leaf) = decode_handshake(record.fragment)? {
                        self.leaf = Some(sha256(&leaf));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.budget()?;
        if self.socket.send(bytes)? != bytes.len() {
            return Err("short UDP send".into());
        }
        self.capture("client", bytes)?;
        self.records("sent", bytes)
    }

    fn actions(&mut self, actions: Vec<WireAction>) -> Result<()> {
        for action in actions {
            match action {
                WireAction::Send(bytes) => self.send(&bytes)?,
                WireAction::Established(kind) => {
                    let info = self
                        .peer
                        .connection_info()
                        .ok_or("Established without connection info")?;
                    let p = info.parameters;
                    if (
                        p.version,
                        p.key_exchange,
                        p.bulk_cipher,
                        p.mac,
                        p.compression,
                        p.sequence_mode,
                    ) != (1, 8, 6, 3, 0, 2)
                        || p.key_refresh > 3
                        || info.peer_authentication != PeerAuthentication::VerifiedServerCertificate
                    {
                        return Err("negotiated profile/authentication mismatch".into());
                    }
                    self.established = Some(kind);
                    let session = self
                        .session
                        .as_ref()
                        .ok_or("Established without ServerHello")?;
                    println!(
                        "client=established connection={} handshake={kind:?} key-exchange={} cipher={} mac={} compression={} sequence-mode={} key-refresh={} session-id={} session-id-len={} server-finished=verified-by-library client-finished=sent remote-client-finished-verification=unobservable",
                        self.connection,
                        p.key_exchange,
                        p.bulk_cipher,
                        p.mac,
                        p.compression,
                        p.sequence_mode,
                        p.key_refresh,
                        hex(session),
                        session.len()
                    );
                    println!(
                        "client=session-cache connection={} resumable={}",
                        self.connection,
                        !session.is_empty()
                    );
                    if let Some(leaf) = self.leaf {
                        println!(
                            "client=certificate connection={} leaf-sha256={} verification=library",
                            self.connection,
                            hex(&leaf)
                        );
                    } else if kind == HandshakeKind::Full {
                        return Err("full handshake missing native leaf".into());
                    }
                }
                WireAction::Deliver(bytes) => self.delivered.push_back(bytes),
                WireAction::Closed(scope) => {
                    self.closed = true;
                    println!(
                        "client=closed connection={} scope={scope:?} source=library",
                        self.connection
                    );
                }
                WireAction::TimedOut => return Err("library handshake retry limit exceeded".into()),
            }
        }
        Ok(())
    }

    /// All socket waits are capped by operation, library retry, and run deadlines.
    fn pump(&mut self, until: u64) -> Result<()> {
        self.budget()?;
        let actions = self.peer.tick(self.ms())?;
        self.actions(actions)?;
        let now = self.ms();
        let wait = self
            .peer
            .deadline()
            .unwrap_or(until)
            .min(until)
            .min(self.config.deadline_ms)
            .saturating_sub(now)
            .clamp(1, 50);
        self.socket
            .set_read_timeout(Some(Duration::from_millis(wait)))?;
        let mut bytes = [0; 65535];
        let n = match self.socket.recv(&mut bytes) {
            Ok(n) => n,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let bytes = &bytes[..n];
        self.capture("server", bytes)?;
        self.records("received", bytes)?;
        let actions = match self.peer.receive_with_reply(bytes, self.ms()) {
            Ok(actions) => actions,
            Err(error) => {
                if let Some(reply) = error.reply {
                    self.send(&reply)?;
                }
                return Err(error.diagnostic.into());
            }
        };
        self.actions(actions)?;
        self.budget()
    }

    fn handshake(&mut self, expected: HandshakeKind) -> Result<()> {
        let actions = self.peer.start(self.ms())?;
        self.actions(actions)?;
        while self.established.is_none() {
            if self.closed {
                return Err("connection closed before handshake completed".into());
            }
            self.pump(self.config.deadline_ms)?;
        }
        if self.established != Some(expected) {
            return Err("full/abbreviated handshake mismatch".into());
        }
        Ok(())
    }

    fn application(&mut self, bytes: Vec<u8>) -> Result<()> {
        if self.closed {
            return Err("unexpected peer close".into());
        }
        let actions = self.peer.send_application(bytes)?;
        self.actions(actions)
    }

    fn completed_result(&mut self, bytes: &[u8]) -> Result<bool> {
        let Some(header) = bytes.get(..3) else {
            return Ok(false);
        };
        let tid = u16::from_be_bytes([header[1] & 0x7f, header[2]]);
        if let Some(previous) = self.completed.get(&tid) {
            match wtp::response(bytes, tid)? {
                wtp::Response::InvokeAck => return Ok(true),
                wtp::Response::VerifyTid => {
                    // No outstanding transaction remains: answer INVALIDTID,
                    // rather than claiming that this completed TID is active.
                    let [high, low] = tid.to_be_bytes();
                    self.application(vec![0x20, high, low, 2])?;
                    return Ok(true);
                }
                wtp::Response::Result { .. } => {}
            }
            // A duplicate Result may differ only in RID. Never deliver it twice.
            if bytes[0] & !1 != previous[0] & !1 || bytes[1..] != previous[1..] {
                return Err("completed WTP transaction changed its Result".into());
            }
            self.application(wtp::ack(tid, false))?;
            println!(
                "wtp=repeat-result connection={} tid={tid:04x} ack=sent",
                self.connection
            );
            return Ok(true);
        }
        Ok(false)
    }

    fn handle_completed(&mut self) -> Result<()> {
        while let Some(bytes) = self.delivered.pop_front() {
            if !self.completed_result(&bytes)? {
                return Err("unexpected protected application payload".into());
            }
        }
        if self.closed {
            return Err("unexpected peer close during hold".into());
        }
        Ok(())
    }

    fn fetch(&mut self, tid: u16) -> Result<()> {
        self.budget()?;
        let before = (self.sent, self.received);
        self.application(wtp::invoke(tid, &self.config.url, false))?;
        let mut next = self.ms() + self.config.timeout_ms;
        let mut retries = 0;
        let mut verification = false;
        let mut invoke_acked = false;
        loop {
            while let Some(bytes) = self.delivered.pop_front() {
                if self.completed_result(&bytes)? {
                    continue;
                }
                match wtp::response(&bytes, tid)? {
                    wtp::Response::VerifyTid => {
                        self.application(wtp::ack(tid, true))?;
                        verification = true;
                        println!(
                            "wtp=tid-verified connection={} tid={tid:04x} ack=sent",
                            self.connection
                        );
                    }
                    wtp::Response::InvokeAck => {
                        invoke_acked = true;
                        println!(
                            "wtp=invoke-ack connection={} tid={tid:04x} validation=matched",
                            self.connection
                        );
                    }
                    wtp::Response::Result { body } => {
                        if !body.contains(&self.config.expected) {
                            return Err("WSP body expectation mismatch".into());
                        }
                        if self.config.counter && !body.contains(&format!("<p>request={tid}</p>")) {
                            return Err("backend request counter mismatch".into());
                        }
                        let body_len = body.len();
                        let body_hash = hex(&sha256(body.as_bytes()));
                        self.application(wtp::ack(tid, false))?;
                        self.completed.insert(tid, bytes);
                        println!(
                            "wtp=result connection={} request={tid} tid={tid:04x} status=0x20 body-bytes={body_len} body-sha256={body_hash} validation=passed ack=sent invoke-ack={invoke_acked} tid-verification={verification} retries={retries} records-sent={} records-received={}",
                            self.connection,
                            self.sent - before.0,
                            self.received - before.1
                        );
                        return Ok(());
                    }
                }
            }
            if self.closed {
                return Err("peer closed before WTP Result".into());
            }
            if self.ms() >= next {
                if retries == self.config.retries {
                    return Err("WTP response retry limit exceeded".into());
                }
                retries += 1;
                if verification {
                    self.application(wtp::ack(tid, true))?;
                } else if !invoke_acked {
                    self.application(wtp::invoke(tid, &self.config.url, true))?;
                }
                next = self.ms() + self.config.timeout_ms;
            }
            self.pump(next)?;
        }
    }

    fn close(&mut self) -> Result<()> {
        self.handle_completed()?;
        let actions = self.peer.close(CloseScope::Connection)?;
        self.actions(actions)?;
        // Connection close is a one-way authenticated library operation. Its
        // Closed event is local completion, not proof of remote UDP delivery.
        if !self.closed {
            return Err("library did not complete Connection close".into());
        }
        Ok(())
    }
}

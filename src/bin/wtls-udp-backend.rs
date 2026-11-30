//! Plain-UDP WTP/WSP backend for an isolated lab gateway.
#[path = "wtls-udp-backend/peer.rs"]
mod peer;
#[allow(dead_code)] // Reuse page construction; enrollment is not served here.
#[path = "wtls-udp-lab/wsp.rs"]
mod wsp;
use std::{
    collections::BTreeMap,
    error::Error,
    io::{self, Write},
    net::{SocketAddr, UdpSocket},
    process::ExitCode,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
const USAGE: &str = "Usage: wtls-udp-backend [--listen IP:PORT] [--deadline-ms N]
Defaults: --listen 127.0.0.1:9201 --deadline-ms 30000 (1..86400000).
Loopback addresses only. Plain UDP WTP class 2 / one-PDU WSP GET, no SAR/TPI.
Static WML with per-peer request=N; duplicate TIDs keep the original counter.
stdout: backend=listening, wtp=result, wtp=ack, backend=deadline. Exit 2 for
invalid arguments, 1 for IO errors, 0 on deadline/help.";

fn parse(args: Vec<String>) -> Result<Option<(SocketAddr, u64)>> {
    if args == ["--help"] {
        return Ok(None);
    }
    let mut options = BTreeMap::new();
    let mut input = args.into_iter();
    while let Some(name) = input.next() {
        if !["--listen", "--deadline-ms"].contains(&name.as_str()) {
            return Err("unknown option".into());
        }
        let value = input.next().ok_or("option requires value")?;
        if options.insert(name, value).is_some() {
            return Err("duplicate option".into());
        }
    }
    let address: SocketAddr = options
        .get("--listen")
        .map_or("127.0.0.1:9201", String::as_str)
        .parse()?;
    let ms: u64 = options
        .get("--deadline-ms")
        .map_or("30000", String::as_str)
        .parse()?;
    if !address.ip().is_loopback() || !(1..=86_400_000).contains(&ms) {
        return Err("require loopback address and deadline-ms in 1..86400000".into());
    }
    Ok(Some((address, ms)))
}

fn run(address: SocketAddr, ms: u64) -> Result<()> {
    let socket = UdpSocket::bind(address)?;
    let start = Instant::now();
    println!(
        "backend=listening udp={} deadline-ms={ms}",
        socket.local_addr()?
    );
    io::stdout().flush()?;
    let mut sessions: BTreeMap<SocketAddr, peer::Peer> = BTreeMap::new();
    let mut buffer = [0; 65535];
    let mut results = 0u64;
    let mut acknowledgments = 0u64;
    while start.elapsed() < Duration::from_millis(ms) {
        let now = start.elapsed().as_millis() as u64;
        for (&remote, peer) in &mut sessions {
            for event in peer.tick(now) {
                dispatch(&socket, remote, event, &mut results, &mut acknowledgments)?;
            }
        }
        let remaining = Duration::from_millis(ms).saturating_sub(start.elapsed());
        socket.set_read_timeout(Some(
            remaining
                .min(Duration::from_millis(50))
                .max(Duration::from_millis(1)),
        ))?;
        let (n, remote) = match socket.recv_from(&mut buffer) {
            Ok(value) => value,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        if !remote.ip().is_loopback() {
            continue;
        }
        if !sessions.contains_key(&remote) && sessions.len() >= 128 {
            println!("backend=ignored remote={remote} reason=peer-capacity");
            continue;
        }
        let event = sessions
            .entry(remote)
            .or_default()
            .receive(&buffer[..n], start.elapsed().as_millis() as u64);
        dispatch(&socket, remote, event, &mut results, &mut acknowledgments)?;
        io::stdout().flush()?;
    }
    println!("backend=deadline results={results} acknowledgments={acknowledgments}");
    Ok(())
}

fn dispatch(
    socket: &UdpSocket,
    remote: SocketAddr,
    event: peer::Event,
    results: &mut u64,
    acknowledgments: &mut u64,
) -> Result<()> {
    match event {
        peer::Event::Result {
            tid,
            bytes,
            counter,
            repeat,
        } => {
            socket.send_to(&bytes, remote)?;
            *results += 1;
            println!(
                "wtp=result remote={remote} tid={tid:04x} request={counter} result={results} repeat={repeat} bytes={}",
                bytes.len()
            );
        }
        peer::Event::Ack(tid) => {
            *acknowledgments += 1;
            println!(
                "wtp=ack remote={remote} tid={tid:04x} acknowledgment={acknowledgments} validation=matched"
            );
        }
        peer::Event::TimedOut(tid) => {
            println!("wtp=timeout remote={remote} tid={tid:04x} reason=unacknowledged-result")
        }
        peer::Event::Ignore => {
            println!("backend=ignored remote={remote} reason=unsupported-or-unmatched")
        }
    }
    io::stdout().flush()?;
    Ok(())
}

fn main() -> ExitCode {
    let (address, ms) = match parse(std::env::args().skip(1).collect()) {
        Ok(Some(config)) => config,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("backend=error stage=arguments reason={error}");
            return ExitCode::from(2);
        }
    };
    match run(address, ms) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("backend=error reason={error}");
            ExitCode::FAILURE
        }
    }
}

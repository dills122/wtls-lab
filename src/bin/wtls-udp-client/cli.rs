use std::{collections::BTreeMap, ffi::OsString, net::SocketAddr, path::PathBuf};

use super::Result;

pub const USAGE: &str = "Usage: wtls-udp-client fetch N [OPTIONS]
       wtls-udp-client resume [OPTIONS]
Required: --gateway IP:PORT --ca-cert PUBLIC_NATIVE_CA --expected-subject SUBJECT
Options:
  --url URL            WSP GET URI, 1..127 UTF-8 bytes (default /)
  --expect-body TEXT   Require this text in every UTF-8 body (default WTLS lab)
  --expect-counter     Require backend request=N in each body
  --clock UNIX         Fixed certificate/hello clock (u32 Unix seconds)
  --timeout-ms N       Handshake retry and WTP response interval (default 1000)
  --retries N          Retransmissions per flight/transaction (default 3, max 100)
  --deadline-ms N      Whole-run deadline including hold/close (default 30000)
  --hold-ms N          Keep final connection open, handling repeats (default 0)
  --trace PATH         Exclusively create a wtls-inspect --timeline trace
fetch N uses ONE connection (1..16000 requests). resume fetches once, sends
Connection close, reconnects on a new UDP socket with the cached session,
requires an abbreviated handshake, then fetches once. No persistent secrets.
Exit: 0 success/help, 1 protocol/IO/deadline failure, 2 invalid arguments.";

#[derive(Debug, Clone, Copy)]
pub enum Mode {
    Fetch(u16),
    Resume,
}

#[derive(Debug)]
pub struct Config {
    pub mode: Mode,
    pub gateway: SocketAddr,
    pub ca: PathBuf,
    pub subject: String,
    pub url: String,
    pub expected: String,
    pub counter: bool,
    pub clock: Option<u32>,
    pub timeout_ms: u64,
    pub retries: u32,
    pub deadline_ms: u64,
    pub hold_ms: u64,
    pub trace: Option<PathBuf>,
}

pub fn parse(args: Vec<OsString>) -> Result<Option<Config>> {
    if args == ["--help"] {
        return Ok(None);
    }
    let mut input = args.into_iter();
    let mode = match input.next().as_deref().and_then(|v| v.to_str()) {
        Some("fetch") => {
            let n: u16 = input
                .next()
                .ok_or("fetch requires N")?
                .to_str()
                .ok_or("N must be UTF-8")?
                .parse()?;
            if !(1..=16000).contains(&n) {
                return Err("N must be 1..16000".into());
            }
            Mode::Fetch(n)
        }
        Some("resume") => Mode::Resume,
        _ => return Err("expected fetch N or resume; use --help".into()),
    };
    let mut options = BTreeMap::new();
    while let Some(flag) = input.next() {
        let name = flag.to_str().ok_or("option names must be UTF-8")?;
        if ![
            "--gateway",
            "--ca-cert",
            "--expected-subject",
            "--url",
            "--expect-body",
            "--expect-counter",
            "--clock",
            "--timeout-ms",
            "--retries",
            "--deadline-ms",
            "--hold-ms",
            "--trace",
        ]
        .contains(&name)
        {
            return Err("unknown option; use --help".into());
        }
        let value = if name == "--expect-counter" {
            OsString::new()
        } else {
            input
                .next()
                .filter(|v| !v.to_string_lossy().starts_with("--"))
                .ok_or("option requires a value")?
        };
        if options.insert(name.to_owned(), value).is_some() {
            return Err("duplicate option".into());
        }
    }
    let text = |name: &str| -> Result<Option<&str>> {
        options
            .get(name)
            .map(|v| v.to_str().ok_or_else(|| "value must be UTF-8".into()))
            .transpose()
    };
    let number = |name, default| -> Result<u64> {
        Ok(text(name)?.map(str::parse).transpose()?.unwrap_or(default))
    };
    let timeout_ms = number("--timeout-ms", 1000)?;
    let deadline_ms = number("--deadline-ms", 30000)?;
    let retries = number("--retries", 3)?;
    let hold_ms = number("--hold-ms", 0)?;
    // Bound durations so arithmetic/Instant additions cannot overflow.
    if timeout_ms == 0
        || deadline_ms == 0
        || retries > 100
        || timeout_ms > 86_400_000
        || deadline_ms > 86_400_000
        || hold_ms > 86_400_000
    {
        return Err(
            "durations must be positive and at most one day; retries must be 0..100".into(),
        );
    }
    let url = text("--url")?.unwrap_or("/").to_owned();
    let expected = text("--expect-body")?.unwrap_or("WTLS lab").to_owned();
    let subject = text("--expected-subject")?
        .ok_or("missing --expected-subject")?
        .to_owned();
    if url.is_empty()
        || url.len() > 127
        || url.chars().any(char::is_control)
        || expected.is_empty()
        || subject.is_empty()
    {
        return Err("invalid URL (1..127 bytes, no controls), expected body, or subject".into());
    }
    Ok(Some(Config {
        mode,
        gateway: text("--gateway")?.ok_or("missing --gateway")?.parse()?,
        ca: options.get("--ca-cert").ok_or("missing --ca-cert")?.into(),
        subject,
        url,
        expected,
        counter: options.contains_key("--expect-counter"),
        clock: text("--clock")?.map(str::parse).transpose()?,
        timeout_ms,
        retries: retries as u32,
        deadline_ms,
        hold_ms,
        trace: options.get("--trace").map(PathBuf::from),
    }))
}

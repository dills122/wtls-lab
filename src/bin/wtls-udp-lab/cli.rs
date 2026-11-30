//! Command parsing kept separate from sockets and secret-bearing objects.
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use super::{LISTEN, unix_seconds};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) const USAGE: &str = "Usage: wtls-udp-lab [OPTIONS]
       wtls-udp-lab generate --out-dir EMPTY_DIR [--not-before UNIX] [--not-after UNIX]

No options: ephemeral manual-trust identity, 127.0.0.1:9203, no enrollment,
no run limit, five-minute handshake review, stdin close controls.

Strict identity (all three required):
  --ca-cert PATH       Self-signed native WTLS RSA CA certificate (public)
  --leaf-cert PATH     Native WTLS RSA leaf signed by that CA
  --leaf-key PATH      Unencrypted RSA PEM private key; Unix permissions 0600 or stricter
  --enroll-listen ADDR Optional clear UDP WTP/WSP CA enrollment listener (e.g. 127.0.0.1:9201)

Server options:
  --listen ADDR        UDP socket address (default 127.0.0.1:9203)
  --duration-secs N    Stop after N seconds (positive integer)
  --no-stdin           Disable stdin controls
  --echo               Protected byte echo instead of the BlackBerry WTP/WSP page
  --help

Stdin: connection-close or session-close targets the latest established peer.
Generator key sizes (both default to 2048):
  --leaf-bits 1024|2048
  --ca-bits 1024|2048|4096
1024-bit RSA is weak; select it explicitly only for lab interop with legacy peers.
Generation writes ca.wtls, leaf.wtls, ca-key.pem, leaf-key.pem without overwrite.
Validity defaults to now minus 60 seconds through now plus 24 hours; timestamps
are inclusive Unix seconds (u32). Generation also accepts --issuer and --subject.
Only public certificate fingerprints are printed. Use an isolated lab network.";

pub(super) enum Action {
    Help,
    Generate(Generation),
    Serve(Config),
}

pub(super) struct IdentityPaths {
    pub ca: PathBuf,
    pub leaf: PathBuf,
    pub key: PathBuf,
}

pub(super) struct Config {
    pub listen: SocketAddr,
    pub identity: Option<IdentityPaths>,
    pub enrollment: Option<SocketAddr>,
    pub duration: Option<Duration>,
    pub stdin: bool,
    pub echo: bool,
}

pub(super) struct Generation {
    pub leaf_bits: u32,
    pub ca_bits: u32,
    pub directory: PathBuf,
    pub not_before: u32,
    pub not_after: u32,
    pub issuer: String,
    pub subject: String,
}

impl Generation {
    pub(super) fn validate_key_sizes(&self) -> Result<()> {
        if ![1024, 2048].contains(&self.leaf_bits) {
            return Err("leaf-bits must be 1024 or 2048".into());
        }
        if ![1024, 2048, 4096].contains(&self.ca_bits) {
            return Err("ca-bits must be 1024, 2048 or 4096".into());
        }
        Ok(())
    }
}

pub(super) fn parse(mut args: Vec<OsString>) -> Result<Action> {
    if args == ["--help"] {
        return Ok(Action::Help);
    }
    let generate = args.first().is_some_and(|arg| arg == "generate");
    if generate {
        args.remove(0);
    }
    let mut options = BTreeMap::new();
    let mut input = args.into_iter();
    while let Some(flag) = input.next() {
        let name = flag.to_str().ok_or("option names must be UTF-8")?;
        let allowed = if generate {
            [
                "--out-dir",
                "--leaf-bits",
                "--ca-bits",
                "--not-before",
                "--not-after",
                "--issuer",
                "--subject",
            ]
            .contains(&name)
        } else {
            [
                "--ca-cert",
                "--leaf-cert",
                "--leaf-key",
                "--enroll-listen",
                "--listen",
                "--duration-secs",
                "--no-stdin",
                "--echo",
            ]
            .contains(&name)
        };
        if !allowed {
            return Err("unknown option; use --help".into());
        }
        let value = if ["--no-stdin", "--echo"].contains(&name) {
            OsString::new()
        } else {
            input
                .next()
                .filter(|v| !v.to_string_lossy().starts_with("--"))
                .ok_or("option requires a value; use --help")?
        };
        if options.insert(name.to_owned(), value).is_some() {
            return Err("duplicate option".into());
        }
    }
    let text = |name: &str| -> Result<Option<&str>> {
        options
            .get(name)
            .map(|v| {
                v.to_str()
                    .ok_or_else(|| "option value must be UTF-8".into())
            })
            .transpose()
    };
    if generate {
        let now = unix_seconds()?;
        let not_before = text("--not-before")?
            .map(str::parse)
            .transpose()?
            .unwrap_or(now.saturating_sub(60));
        let not_after = text("--not-after")?
            .map(str::parse)
            .transpose()?
            .unwrap_or(now.saturating_add(24 * 60 * 60));
        if not_before > not_after {
            return Err("not-before must not exceed not-after".into());
        }
        let config = Generation {
            leaf_bits: text("--leaf-bits")?
                .map(str::parse)
                .transpose()?
                .unwrap_or(2048),
            ca_bits: text("--ca-bits")?
                .map(str::parse)
                .transpose()?
                .unwrap_or(2048),
            directory: options
                .get("--out-dir")
                .ok_or("generate requires --out-dir")?
                .into(),
            not_before,
            not_after,
            issuer: text("--issuer")?
                .unwrap_or("ca.lab.invalid; WTLS Lab; CA; T=ca")
                .to_owned(),
            subject: text("--subject")?.unwrap_or(super::SUBJECT).to_owned(),
        };
        config.validate_key_sizes()?;
        return Ok(Action::Generate(config));
    }
    let identity = match (
        options.get("--ca-cert"),
        options.get("--leaf-cert"),
        options.get("--leaf-key"),
    ) {
        (None, None, None) => None,
        (Some(ca), Some(leaf), Some(key)) => Some(IdentityPaths {
            ca: ca.into(),
            leaf: leaf.into(),
            key: key.into(),
        }),
        _ => {
            return Err(
                "strict mode requires --ca-cert, --leaf-cert and --leaf-key together".into(),
            );
        }
    };
    let enrollment = text("--enroll-listen")?.map(str::parse).transpose()?;
    if enrollment.is_some() && identity.is_none() {
        return Err("enrollment requires a strict identity".into());
    }
    let duration = text("--duration-secs")?
        .map(str::parse::<u64>)
        .transpose()?;
    if duration == Some(0) {
        return Err("duration-secs must be positive".into());
    }
    Ok(Action::Serve(Config {
        listen: text("--listen")?.unwrap_or(LISTEN).parse()?,
        identity,
        enrollment,
        duration: duration.map(Duration::from_secs),
        stdin: !options.contains_key("--no-stdin"),
        echo: options.contains_key("--echo"),
    }))
}

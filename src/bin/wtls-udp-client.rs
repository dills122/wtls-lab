//! Strict provisioned WTLS client for host/lab interoperability evidence.
#[path = "wtls-udp-client/cli.rs"]
mod cli;
#[path = "wtls-udp-client/driver.rs"]
mod driver;
#[path = "lab-common/native_ca.rs"]
mod native_ca;
#[path = "lab-common/wtp.rs"]
mod wtp;

use std::{
    error::Error,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> ExitCode {
    let config = match cli::parse(std::env::args_os().skip(1).collect()) {
        Ok(Some(config)) => config,
        Ok(None) => {
            println!("{}", cli::USAGE);
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("client=error stage=arguments reason={error}");
            return ExitCode::from(2);
        }
    };
    match driver::run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("client=error reason={error} typed={error:?}");
            ExitCode::FAILURE
        }
    }
}

fn unix_seconds() -> Result<u32> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

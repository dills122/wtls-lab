//! File-backed lab identities. No library protocol policy lives here.
use std::error::Error;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use openssl::rsa::Rsa;
use openssl::sha::sha256;
use wtls_lab::wire::{ServerIdentity, WireError, issue_certificate};
use zeroize::Zeroizing;

use super::cli::{Generation, IdentityPaths};

#[path = "output.rs"]
mod output;
pub(super) use output::OutputDirectory;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub(super) struct Loaded {
    pub identity: ServerIdentity,
    pub ca: Vec<u8>,
    pub leaf: Vec<u8>,
}

#[path = "../lab-common/native_ca.rs"]
mod native_ca;
pub(super) use native_ca::read_ca;

pub(super) fn load(paths: &IdentityPaths, now: u32) -> Result<Loaded> {
    let ca = read_public(&paths.ca)?;
    let root = read_ca(&ca)?;
    if !root.validity.contains(&now) {
        return Err(WireError::CertificateRejected.into());
    }
    let leaf = read_public(&paths.leaf)?;
    let mut file = File::open(&paths.key)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err("private key must be a regular file".into());
    }
    check_key_permissions(&metadata)?;
    let mut pem = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file).take(65537).read_to_end(&mut pem)?;
    if pem.len() > 65536 {
        return Err("private key file is too large".into());
    }
    let key = Rsa::private_key_from_pem_callback(&pem, |_| Err(openssl::error::ErrorStack::get()))
        .map_err(|_| "invalid unencrypted RSA PEM private key")?;
    let identity = ServerIdentity::provisioned(leaf.clone(), key, &root.subject, root.key)?;
    Ok(Loaded { identity, ca, leaf })
}

fn read_public(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err("native certificate is too large".into());
    }
    Ok(bytes)
}

#[cfg(unix)]
fn check_key_permissions(metadata: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err("private key must not have group or world permissions (use chmod 600)".into());
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_permissions(_: &fs::Metadata) -> Result<()> {
    Err("private-key permission checks require a Unix host".into())
}

pub(super) fn generate(config: &Generation) -> Result<()> {
    config.validate_key_sizes()?;
    if config.not_before > config.not_after {
        return Err("invalid validity window".into());
    }
    let directory = OutputDirectory::open_empty(&config.directory)?;
    // Reserve every child exclusively through the same pinned directory before
    // generating secrets. Replacing its pathname cannot redirect these opens.
    let mut ca_file = directory.create("ca.wtls")?;
    let mut leaf_file = directory.create("leaf.wtls")?;
    let mut ca_key_file = directory.create("ca-key.pem")?;
    let mut leaf_key_file = directory.create("leaf-key.pem")?;
    if config.leaf_bits == 1024 || config.ca_bits == 1024 {
        eprintln!("warning: 1024-bit RSA is weak; use only for lab interop with legacy peers.");
    }
    let ca = Rsa::generate(config.ca_bits)?;
    let leaf = Rsa::generate(config.leaf_bits)?;
    let public = |key: &Rsa<openssl::pkey::Private>| {
        Rsa::from_public_components(key.n().to_owned()?, key.e().to_owned()?)
    };
    let ca_public = public(&ca)?;
    let leaf_public = public(&leaf)?;
    let validity = config.not_before..=config.not_after;
    let root = issue_certificate(
        &config.issuer,
        &config.issuer,
        validity.clone(),
        &ca,
        &ca_public,
    )?;
    let certificate =
        issue_certificate(&config.issuer, &config.subject, validity, &ca, &leaf_public)?;
    ca_file.write_all(&root)?;
    leaf_file.write_all(&certificate)?;
    ca_key_file.write_all(&Zeroizing::new(ca.private_key_to_pem()?))?;
    leaf_key_file.write_all(&Zeroizing::new(leaf.private_key_to_pem()?))?;
    fingerprints(&root, &certificate);
    Ok(())
}

pub(super) fn fingerprints(ca: &[u8], leaf: &[u8]) {
    eprintln!("ca sha256={}", super::hex(&sha256(ca)));
    eprintln!("leaf sha256={}", super::hex(&sha256(leaf)));
}

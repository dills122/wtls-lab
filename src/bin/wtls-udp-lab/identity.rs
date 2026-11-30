//! File-backed lab identities. No library protocol policy lives here.
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::RangeInclusive;
use std::path::Path;

use openssl::bn::BigNum;
use openssl::pkey::Public;
use openssl::rsa::{Padding, Rsa};
use openssl::sha::{sha1, sha256};
use wtls_lab::wire::{ServerIdentity, TrustAnchor, WireError, issue_certificate};
use zeroize::Zeroizing;

use super::cli::{Generation, IdentityPaths};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub(super) struct Loaded {
    pub identity: ServerIdentity,
    pub ca: Vec<u8>,
    pub leaf: Vec<u8>,
}

pub(super) struct NativeCa {
    pub subject: String,
    pub validity: RangeInclusive<u32>,
    pub key: Rsa<Public>,
}

// The library's native decoder is private. Read only its supported RSA/UTF-8
// representation here, and use the public provisioned API for leaf validation.
pub(super) fn read_ca(bytes: &[u8]) -> Result<NativeCa> {
    struct Input<'a>(&'a [u8]);
    impl<'a> Input<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8]> {
            let value = self.0.get(..n).ok_or("truncated native CA")?;
            self.0 = &self.0[n..];
            Ok(value)
        }
        fn prefix(&mut self, prefix: &[u8]) -> Result<()> {
            if self.take(prefix.len())? != prefix {
                return Err("unsupported native CA format".into());
            }
            Ok(())
        }
        fn name(&mut self) -> Result<String> {
            self.prefix(&[1, 0, 106])?;
            let n = usize::from(self.take(1)?[0]);
            if n == 0 {
                return Err("empty native CA name".into());
            }
            Ok(std::str::from_utf8(self.take(n)?)?.to_owned())
        }
        fn vector(&mut self) -> Result<&'a [u8]> {
            let n = usize::from(u16::from_be_bytes(self.take(2)?.try_into()?));
            self.take(n)
        }
    }
    let mut input = Input(bytes);
    input.prefix(&[1, 2])?;
    let issuer = input.name()?;
    let start = u32::from_be_bytes(input.take(4)?.try_into()?);
    let end = u32::from_be_bytes(input.take(4)?.try_into()?);
    let subject = input.name()?;
    input.prefix(&[2, 0])?;
    let exponent = input.vector()?;
    let modulus = input.vector()?;
    if exponent.is_empty()
        || modulus.is_empty()
        || exponent[0] == 0
        || modulus[0] == 0
        || start > end
        || issuer != subject
    {
        return Err("invalid self-signed native CA".into());
    }
    let key =
        Rsa::from_public_components(BigNum::from_slice(modulus)?, BigNum::from_slice(exponent)?)?;
    TrustAnchor::new(&subject, &subject, key.clone())?;
    let tbs = &bytes[..bytes.len() - input.0.len()];
    let signature = input.vector()?;
    if !input.0.is_empty() || signature.len() != key.size() as usize {
        return Err("invalid native CA signature framing".into());
    }
    let mut digest = vec![0; key.size() as usize];
    let n = key
        .public_decrypt(signature, &mut digest, Padding::PKCS1)
        .map_err(|_| WireError::CertificateRejected)?;
    if n != 20 || !openssl::memcmp::eq(&digest[..n], &sha1(tbs)) {
        return Err(WireError::CertificateRejected.into());
    }
    Ok(NativeCa {
        subject,
        validity: start..=end,
        key,
    })
}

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
    if config.not_before > config.not_after {
        return Err("invalid validity window".into());
    }
    match fs::symlink_metadata(&config.directory) {
        Ok(metadata) if metadata.is_dir() && fs::read_dir(&config.directory)?.next().is_none() => {}
        Ok(_) => return Err("output must be an empty directory, not a symlink".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&config.directory)?;
        }
        Err(error) => return Err(error.into()),
    }
    // Create every destination exclusively before generating any secret. A
    // concurrent writer can cause failure but can never make us overwrite it.
    let mut ca_file = create(&config.directory.join("ca.wtls"))?;
    let mut leaf_file = create(&config.directory.join("leaf.wtls"))?;
    let mut ca_key_file = create(&config.directory.join("ca-key.pem"))?;
    let mut leaf_key_file = create(&config.directory.join("leaf-key.pem"))?;
    let ca = Rsa::generate(2048)?;
    let leaf = Rsa::generate(2048)?;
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

fn create(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    return Err("private-key generation requires a Unix host".into());
    #[cfg(unix)]
    Ok(options.open(path)?)
}

pub(super) fn fingerprints(ca: &[u8], leaf: &[u8]) {
    eprintln!("ca sha256={}", super::hex(&sha256(ca)));
    eprintln!("leaf sha256={}", super::hex(&sha256(leaf)));
}

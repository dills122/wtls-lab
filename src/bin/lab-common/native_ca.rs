//! Shared public native RSA CA decoding for lab binaries.
use openssl::bn::BigNum;
use openssl::pkey::Public;
use openssl::rsa::{Padding, Rsa};
use openssl::sha::sha1;
use std::error::Error;
use std::ops::RangeInclusive;
use wtls_lab::wire::{TrustAnchor, WireError};
type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub(crate) struct NativeCa {
    pub subject: String,
    pub validity: RangeInclusive<u32>,
    pub key: Rsa<Public>,
}

// The library's native decoder is private. Read only its supported RSA/UTF-8
// representation here, and use the public provisioned API for leaf validation.
pub(crate) fn read_ca(bytes: &[u8]) -> Result<NativeCa> {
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

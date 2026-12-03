//! Deliberately bounded one-PDU WTP class 2 / WSP GET lab subset.
use std::error::Error;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub fn invoke(tid: u16, url: &str, retry: bool) -> Vec<u8> {
    let [high, low] = tid.to_be_bytes();
    // Invoke, GTR+TTR (no SAR), RID on retransmission, class 2.
    let mut bytes = vec![0x0e | u8::from(retry), high, low, 2, 0x40, url.len() as u8];
    bytes.extend_from_slice(url.as_bytes());
    bytes
}

pub fn ack(tid: u16, verify: bool) -> Vec<u8> {
    let [high, low] = tid.to_be_bytes();
    vec![if verify { 0x1c } else { 0x18 }, high, low]
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response<'a> {
    InvokeAck,
    VerifyTid,
    Result { body: &'a str },
}

pub fn response<'a>(bytes: &'a [u8], tid: u16) -> Result<Response<'a>> {
    let [kind, high, low, rest @ ..] = bytes else {
        return Err("truncated WTP response".into());
    };
    if u16::from_be_bytes([*high, *low]) != tid | 0x8000 {
        return Err("WTP response TID/direction mismatch".into());
    }
    match *kind & !1 {
        // RID is allowed on retransmission.
        0x18 if rest.is_empty() => Ok(Response::InvokeAck),
        0x1c if rest.is_empty() => Ok(Response::VerifyTid),
        0x12 | 0x16 => {
            let [0x04, 0x20, rest @ ..] = rest else {
                return Err("expected WSP Reply with status 0x20 (OK)".into());
            };
            let (headers, rest) = uintvar(rest)?;
            let headers = usize::try_from(headers)?;
            if headers == 0 || headers >= rest.len() {
                return Err("invalid WSP header/body lengths".into());
            }
            // The lab serves textual WML (short-integer content type 0x08).
            if rest[0] != 0x88 {
                return Err("expected WSP text/vnd.wap.wml content type".into());
            }
            Ok(Response::Result {
                body: std::str::from_utf8(&rest[headers..])?,
            })
        }
        _ => Err("unsupported WTP response (Abort/SAR/TPI/flags)".into()),
    }
}

fn uintvar(bytes: &[u8]) -> Result<(u32, &[u8])> {
    let mut value = 0u32;
    for (i, &byte) in bytes.iter().take(5).enumerate() {
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add(u32::from(byte & 0x7f)))
            .ok_or("WSP uintvar overflow")?;
        if byte & 0x80 == 0 {
            return Ok((value, &bytes[i + 1..]));
        }
    }
    Err("truncated/oversized WSP uintvar".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn class_two_get_ack_and_tid_verification() {
        assert_eq!(
            invoke(0x1234, "/", false),
            [0x0e, 0x12, 0x34, 2, 0x40, 1, b'/']
        );
        assert_eq!(invoke(1, "/", true)[0], 0x0f);
        assert_eq!(ack(0x1234, false), [0x18, 0x12, 0x34]);
        assert_eq!(ack(0x1234, true), [0x1c, 0x12, 0x34]);
        assert_eq!(
            response(&[0x1d, 0x92, 0x34], 0x1234).unwrap(),
            Response::VerifyTid
        );
        assert_eq!(
            response(&[0x18, 0x92, 0x34], 0x1234).unwrap(),
            Response::InvokeAck
        );
        let result = [0x17, 0x92, 0x34, 4, 0x20, 1, 0x88, b'x'];
        assert_eq!(
            response(&result, 0x1234).unwrap(),
            Response::Result { body: "x" }
        );
        for n in 0..result.len() {
            assert!(response(&result[..n], 0x1234).is_err());
        }
        assert!(response(&result, 0x1235).is_err());
        for (index, value) in [
            (0, 0x96),
            (1, 0x12),
            (3, 0x03),
            (4, 0x40),
            (5, 0),
            (5, 127),
            (6, 0x98),
        ] {
            let mut bad = result;
            bad[index] = value;
            assert!(response(&bad, 0x1234).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn bounded_uintvar() {
        assert_eq!(uintvar(&[0x81, 0, 7]).unwrap(), (128, &[7][..]));
        for bad in [&[0x80][..], &[0xff, 0xff, 0xff, 0xff, 0x7f], &[0x80; 5]] {
            assert!(uintvar(bad).is_err());
        }
    }
}

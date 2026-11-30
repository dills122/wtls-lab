//! Single-PDU WTP/WSP smoke responder for the BlackBerry lab.

const PAGE: &str = concat!(
    "<?xml version=\"1.0\"?>\n",
    "<!DOCTYPE wml PUBLIC \"-//WAPFORUM//DTD WML 1.1//EN\" ",
    "\"http://www.wapforum.org/DTD/wml_1.1.xml\">\n",
    "<wml><card id=\"lab\"><p>WTLS lab close and reconnect</p></card></wml>",
);

#[derive(Default)]
pub(super) struct Session {
    pending_page: Option<u16>,
}

pub(super) enum Request {
    Reply {
        bytes: Vec<u8>,
        page_tid: Option<u16>,
    },
    PageAck(u16),
    Ignore,
}

impl Session {
    pub(super) fn receive(&mut self, payload: &[u8]) -> Request {
        match payload {
            [0x18, high, low] => {
                let tid = u16::from_be_bytes([high & 0x7f, *low]);
                if self.pending_page == Some(tid) {
                    self.pending_page = None;
                    Request::PageAck(tid)
                } else {
                    Request::Ignore
                }
            }
            [
                0x08 | 0x09 | 0x0a | 0x0b | 0x0e | 0x0f,
                high,
                low,
                flags,
                pdu,
                ..,
            ] if flags & 0x03 == 2 => {
                let mut bytes = vec![0x16, high | 0x80, *low];
                let page_tid = match pdu {
                    0x01 => {
                        bytes.extend_from_slice(&[0x02, 1, 0, 0]);
                        None
                    }
                    0x40 => {
                        bytes.extend_from_slice(&[0x04, 0x20, 0x01, 0x88]);
                        bytes.extend_from_slice(PAGE.as_bytes());
                        Some(u16::from_be_bytes([high & 0x7f, *low]))
                    }
                    _ => return Request::Ignore,
                };
                Request::Reply { bytes, page_tid }
            }
            _ => Request::Ignore,
        }
    }

    pub(super) fn page_sent(&mut self, tid: u16) {
        self.pending_page = Some(tid);
    }
}

/// WSP's short-integer content type 0x18 is encoded as 0x98. The body is
/// exactly the public native CA certificate, with no envelope or PEM data.
pub(super) fn enrollment_reply(payload: &[u8], ca: &[u8]) -> Option<Vec<u8>> {
    let mut reply = match payload {
        [0x08 | 0x0a, high, low, flags, 0x01, ..] if flags & 0x03 == 2 => {
            return Some(vec![0x16, high | 0x80, *low, 0x02, 1, 0, 0]);
        }
        [0x08 | 0x0a, high, low, flags, 0x40, rest @ ..]
            if flags & 0x03 == 2 && valid_get(rest) =>
        {
            vec![0x16, high | 0x80, *low, 0x04, 0x20, 0x01, 0x98]
        }
        [tid, 0x40, rest @ ..] if valid_get(rest) => vec![*tid, 0x04, 0x20, 0x01, 0x98],
        _ => return None,
    };
    reply.extend_from_slice(ca);
    Some(reply)
}

// This small responder accepts one-octet URI lengths and one-PDU requests,
// matching the lab page responder. Larger WTP SAR transfers are out of scope.
fn valid_get(bytes: &[u8]) -> bool {
    matches!(bytes, [length, rest @ ..] if *length > 0 && *length < 128 && rest.len() >= usize::from(*length))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blackberry_class_two_connect_and_get_return_single_results() {
        // WTLS-207 BlackBerry compatibility: both Invoke octets are seen
        // in class 2, and the Result sets the high bit of the TID.
        let mut wsp = Session::default();
        let Request::Reply { bytes, page_tid } = wsp.receive(&[0x08, 0x01, 0x02, 0x12, 0x01])
        else {
            panic!("expected Connect result");
        };
        assert_eq!(bytes, [0x16, 0x81, 0x02, 0x02, 1, 0, 0]);
        assert_eq!(page_tid, None);

        let Request::Reply { bytes, page_tid } =
            wsp.receive(&[0x0a, 0x23, 0x45, 0x02, 0x40, 0x01, b'/'])
        else {
            panic!("expected GET result");
        };
        assert_eq!(&bytes[..7], &[0x16, 0xa3, 0x45, 0x04, 0x20, 0x01, 0x88]);
        assert!(
            std::str::from_utf8(&bytes[7..])
                .unwrap()
                .contains("WTLS lab close and reconnect")
        );
        assert_eq!(page_tid, Some(0x2345));
        assert!(matches!(
            wsp.receive(&[0x0a, 0x23, 0x45, 0x01, 0x40]),
            Request::Ignore
        ));
    }

    #[test]
    fn single_pdu_no_sar_and_retransmitted_invokes_use_the_same_page() {
        let mut session = Session::default();
        for kind in [0x08, 0x09, 0x0a, 0x0b, 0x0e, 0x0f] {
            let Request::Reply { bytes, page_tid } =
                session.receive(&[kind, 0, 1, 2, 0x40, 1, b'/'])
            else {
                panic!("expected Result for Invoke {kind:02x}");
            };
            assert_eq!(&bytes[..7], &[0x16, 0x80, 1, 4, 0x20, 1, 0x88]);
            assert_eq!(page_tid, Some(1));
        }
    }

    #[test]
    fn only_the_matching_page_ack_is_consumed() {
        let mut wsp = Session::default();
        assert!(matches!(wsp.receive(&[0x18, 0x23, 0x45]), Request::Ignore));
        wsp.page_sent(0x2345);
        for ack in [[0x18, 0x23, 0x46], [0x19, 0x23, 0x45]] {
            assert!(matches!(wsp.receive(&ack), Request::Ignore));
        }
        assert!(matches!(
            wsp.receive(&[0x18, 0xa3, 0x45]),
            Request::PageAck(0x2345)
        ));
        assert!(matches!(wsp.receive(&[0x18, 0x23, 0x45]), Request::Ignore));
    }
}

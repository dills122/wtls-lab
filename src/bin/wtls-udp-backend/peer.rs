//! Bounded sequential lab transactions, with deterministic caller-owned time.
use super::wsp;
use std::collections::BTreeMap;
const RETRY_MS: u64 = 1000;
const RETRIES: u32 = 3;
const CAPACITY: usize = 64;

pub enum Event {
    Result {
        tid: u16,
        bytes: Vec<u8>,
        counter: u64,
        repeat: bool,
    },
    Ack(u16),
    TimedOut(u16),
    Ignore,
}
struct Transaction {
    request: Vec<u8>,
    bytes: Vec<u8>,
    counter: u64,
    pending: bool,
    next_ms: u64,
    retries: u32,
}
#[derive(Default)]
pub struct Peer {
    responder: wsp::Session,
    count: u64,
    highest_tid: Option<u16>,
    transactions: BTreeMap<u16, Transaction>,
}
impl Peer {
    pub fn receive(&mut self, bytes: &[u8], now: u64) -> Event {
        match bytes {
            [0x18 | 0x19, high, low] if high & 0x80 == 0 => {
                let tid = u16::from_be_bytes([*high, *low]);
                if let Some(transaction) = self.transactions.get_mut(&tid)
                    && transaction.pending
                {
                    // Use the original responder's matching acknowledgment path.
                    self.responder.page_sent(tid);
                    if let wsp::Request::PageAck(ack) = self.responder.receive(&[0x18, *high, *low])
                    {
                        transaction.pending = false;
                        return Event::Ack(ack);
                    }
                }
                Event::Ignore
            }
            [
                0x0a | 0x0b | 0x0e | 0x0f,
                high,
                low,
                2,
                0x40,
                length,
                rest @ ..,
            ] if high & 0x80 == 0
                && *length > 0
                && *length < 128
                && rest.len() == usize::from(*length) =>
            {
                let tid = u16::from_be_bytes([*high, *low]);
                let mut request = bytes.to_vec();
                request[0] &= !1; // RID alone can differ in the same Invoke.
                if let Some(transaction) = self.transactions.get_mut(&tid) {
                    if transaction.request != request {
                        return Event::Ignore;
                    }
                    let mut bytes = transaction.bytes.clone();
                    bytes[0] |= 1;
                    // A duplicate Invoke can recover a lost Result, even after
                    // its Ack. It never re-executes or increments the counter.
                    transaction.pending = true;
                    transaction.next_ms = now + RETRY_MS;
                    return Event::Result {
                        tid,
                        bytes,
                        counter: transaction.counter,
                        repeat: true,
                    };
                }
                // No TID wrap in this bounded lab. Evicted old transactions
                // cannot be executed again. Retain outstanding Results.
                if self.highest_tid.is_some_and(|highest| tid <= highest) {
                    return Event::Ignore;
                }
                if self.transactions.len() == CAPACITY {
                    let expired = self
                        .transactions
                        .iter()
                        .find_map(|(tid, t)| (!t.pending).then_some(*tid));
                    if let Some(tid) = expired {
                        self.transactions.remove(&tid);
                    } else {
                        return Event::Ignore;
                    }
                }
                let mut normalized = bytes.to_vec();
                normalized[0] = 0x0a; // Existing runner's one-PDU Invoke shape.
                let wsp::Request::Reply {
                    mut bytes,
                    page_tid: Some(_),
                } = self.responder.receive(&normalized)
                else {
                    return Event::Ignore;
                };
                self.count += 1;
                self.highest_tid = Some(tid);
                let page = std::str::from_utf8(&bytes[7..])
                    .expect("static runner page is UTF-8")
                    .replace("</card>", &format!("<p>request={}</p></card>", self.count));
                bytes.truncate(7);
                bytes.extend_from_slice(page.as_bytes());
                self.transactions.insert(
                    tid,
                    Transaction {
                        request,
                        bytes: bytes.clone(),
                        counter: self.count,
                        pending: true,
                        next_ms: now + RETRY_MS,
                        retries: 0,
                    },
                );
                Event::Result {
                    tid,
                    bytes,
                    counter: self.count,
                    repeat: false,
                }
            }
            _ => Event::Ignore,
        }
    }

    pub fn tick(&mut self, now: u64) -> Vec<Event> {
        let mut events = Vec::new();
        for (&tid, t) in &mut self.transactions {
            if !t.pending || now < t.next_ms {
                continue;
            }
            if t.retries == RETRIES {
                t.pending = false;
                events.push(Event::TimedOut(tid));
            } else {
                t.retries += 1;
                t.next_ms = now + RETRY_MS;
                let mut bytes = t.bytes.clone();
                bytes[0] |= 1;
                events.push(Event::Result {
                    tid,
                    bytes,
                    counter: t.counter,
                    repeat: true,
                });
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn invoke(tid: u16, retry: bool) -> Vec<u8> {
        let [high, low] = tid.to_be_bytes();
        vec![if retry { 0x0f } else { 0x0e }, high, low, 2, 0x40, 1, b'/']
    }

    #[test]
    fn zero_is_a_valid_first_transaction_id() {
        let mut peer = Peer::default();
        assert!(matches!(
            peer.receive(&invoke(0, false), 0),
            Event::Result {
                tid: 0,
                counter: 1,
                ..
            }
        ));
        assert!(matches!(peer.receive(&[0x18, 0, 0], 0), Event::Ack(0)));
    }
    #[test]
    fn lost_result_or_ack_keeps_counter_and_retries_until_matching_ack() {
        let mut peer = Peer::default();
        let Event::Result {
            bytes,
            counter: 1,
            repeat: false,
            ..
        } = peer.receive(&invoke(1, false), 0)
        else {
            panic!()
        };
        assert!(peer.tick(999).is_empty());
        for time in [1000, 2000, 3000] {
            let events = peer.tick(time);
            let [
                Event::Result {
                    bytes: repeated,
                    counter: 1,
                    repeat: true,
                    ..
                },
            ] = events.as_slice()
            else {
                panic!()
            };
            assert_eq!(&repeated[1..], &bytes[1..]);
            assert_eq!(repeated[0], bytes[0] | 1);
        }
        assert!(matches!(peer.tick(4000).as_slice(), [Event::TimedOut(1)]));
        assert!(matches!(
            peer.receive(&invoke(1, true), 5000),
            Event::Result {
                counter: 1,
                repeat: true,
                ..
            }
        ));
        assert!(matches!(peer.receive(&[0x18, 0, 2], 5000), Event::Ignore));
        assert!(matches!(
            peer.receive(&[0x18, 0x80, 1], 5000),
            Event::Ignore
        ));
        assert!(matches!(peer.receive(&[0x19, 0, 1], 5000), Event::Ack(1)));
        assert!(peer.tick(9000).is_empty());
        assert!(matches!(
            peer.receive(&invoke(2, false), 9000),
            Event::Result { counter: 2, .. }
        ));
        let mut changed = invoke(2, true);
        *changed.last_mut().unwrap() = b'x';
        assert!(matches!(peer.receive(&changed, 9000), Event::Ignore));
    }
    #[test]
    fn pending_results_and_replay_cache_are_bounded() {
        let mut peer = Peer::default();
        for tid in 1..=64 {
            assert!(matches!(
                peer.receive(&invoke(tid, false), 0),
                Event::Result { .. }
            ));
        }
        assert!(matches!(peer.receive(&invoke(65, false), 0), Event::Ignore));
        assert!(matches!(peer.receive(&[0x18, 0, 1], 0), Event::Ack(1)));
        assert!(matches!(
            peer.receive(&invoke(65, false), 0),
            Event::Result { counter: 65, .. }
        ));
        assert!(matches!(peer.receive(&invoke(1, true), 0), Event::Ignore));
        assert_eq!(peer.transactions.len(), CAPACITY);
    }
}

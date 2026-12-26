//! Selective receipts for peers that negotiated shoes-sack/1 in their
//! authenticated session. Stock peers use the original v2 TALLY reports.
//!
//! One bit per admitted stream packet, including packets rebuilt from FEC.
//! Each word is tagged with the absolute block number so reusing a slot
//! cannot acknowledge a packet from a later turn of the ring.
use crate::{
    invalid,
    packet::{Reader, uv},
};
use bytes::{BufMut, Bytes, BytesMut};
use std::io;

pub(crate) const FRAME: u8 = 0xe1;
// At most 512 bytes per report, independent of how many stripes have gaps.
// The sender keeps the flight inside that span, including parity and room
// for the final partially filled words.
const WORDS: usize = 64;
pub(crate) const FLIGHT: u64 = (WORDS as u64 - 2) * 64;

pub(crate) struct Window {
    slots: Box<[(u64, u64)]>,
}
impl Window {
    pub fn new() -> Self {
        Self {
            slots: vec![(0, 0); WORDS].into_boxed_slice(),
        }
    }
    pub fn insert(&mut self, pn: u64) {
        let block = pn / 64;
        let slot = &mut self.slots[block as usize % WORDS];
        if slot.0 > block {
            return;
        }
        if slot.0 != block {
            *slot = (block, 0);
        }
        slot.1 |= 1 << (pn % 64);
    }
    pub fn report(&self, largest: u64, next: u64, settled: u64) -> Bytes {
        let mut mask = BytesMut::with_capacity(48);
        mask.put_u8(FRAME);
        uv(&mut mask, largest);
        uv(&mut mask, largest + 1 - next);
        uv(&mut mask, largest + 1 - settled);
        if next <= largest {
            let first = next / 64;
            for block in first..=(largest / 64).min(first + WORDS as u64 - 1) {
                let (id, bits) = self.slots[block as usize % WORDS];
                mask.put_u64_le(if id == block { bits } else { 0 });
            }
        }
        let mut out = BytesMut::with_capacity(mask.len() + 4);
        out.put_u8(0);
        uv(&mut out, mask.len() as u64);
        out.extend_from_slice(&mask);
        out.freeze()
    }
}

pub(crate) struct Report<'a> {
    pub largest: u64,
    pub next: u64,
    pub settled: u64,
    mask: &'a [u8],
}
impl<'a> Report<'a> {
    pub fn parse(r: &mut Reader<'a>) -> io::Result<Self> {
        let largest = r.uv()?;
        if largest == 0 || largest >= 1 << 60 {
            return Err(invalid("bad selective acknowledgement number"));
        }
        let end = largest + 1;
        let next = end
            .checked_sub(r.uv()?)
            .ok_or_else(|| invalid("bad receipt prefix"))?;
        let settled = end
            .checked_sub(r.uv()?)
            .ok_or_else(|| invalid("bad receipt frontier"))?;
        if next == 0 || settled < next {
            return Err(invalid("inconsistent selective acknowledgement"));
        }
        let words = if next == end {
            0
        } else {
            (largest / 64 - next / 64 + 1).min(WORDS as u64) as usize
        };
        let mask = r.take(words * 8)?;
        Ok(Self {
            largest,
            next,
            settled,
            mask,
        })
    }
    pub fn received(&self, pn: u64) -> bool {
        if pn < self.next {
            return true;
        }
        if pn > self.largest {
            return false;
        }
        let pos = pn / 8 - (self.next / 64) * 8;
        pos < self.mask.len() as u64 && self.mask[pos as usize] & (1 << (pn % 8)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_include_prefix_and_holes_without_reusing_old_bits() {
        let mut map = Window::new();
        map.insert(2);
        map.insert(4097);
        map.insert(4160);
        map.insert(4099);
        let b = map.report(4160, 4098, 4159);
        let mut outer = Reader(&b[1..]);
        let mut r = Reader(outer.sized().unwrap());
        assert_eq!(r.byte().unwrap(), FRAME);
        let ack = Report::parse(&mut r).unwrap();
        assert!(r.0.is_empty() && outer.0.is_empty());
        assert!(ack.received(4097));
        assert!(!ack.received(4098));
        assert!(ack.received(4099));
        assert!(ack.received(4160));
        assert!(!ack.received(4161));
        assert!(Report::parse(&mut Reader(&[5, 7, 0])).is_err());
        assert!(Report::parse(&mut Reader(&[5, 3, 4])).is_err());
        assert!(Report::parse(&mut Reader(&[5, 2, 1])).is_err());
    }
}

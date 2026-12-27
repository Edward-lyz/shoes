//! The negotiated 310-series STREAM dialect. Multiple control frames can
//! precede a payload; unnumbered reports are never part of the repair data.
use crate::invalid;
use bytes::{BufMut, Bytes, BytesMut};
use std::io;

pub(crate) const DATA: u8 = 1;
pub(crate) const MAX: u8 = 3;
pub(crate) const RESET: u8 = 4;
pub(crate) const OPEN: u8 = 5;
pub(crate) const PING: u8 = 6;
pub(crate) const REPAIR: u8 = 7;
// The R1 repair covers every byte of a source packet in one symbol.
// The separate type prevents a v2 half-symbol from entering its decoder.
pub(crate) const PACKET_REPAIR: u8 = 0xe2;
pub(crate) const ACK_FREQ: u8 = 9;
pub(crate) const DGRAM: u8 = 10;
pub(crate) const MEMBER: u8 = 11;
pub(crate) const TALLY: u8 = 13;
pub(crate) const WINDOWS: u8 = 14;
pub(crate) const GONE: u8 = 15;
pub(crate) const MAX_STRIPES: usize = 32;
pub(crate) const MAX_K: usize = 256;

pub(crate) fn uv(out: &mut BytesMut, mut v: u64) {
    while v >= 128 {
        out.put_u8(v as u8 | 128);
        v >>= 7;
    }
    out.put_u8(v as u8);
}
pub(crate) struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (b, end) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("short frame"))?;
        self.0 = end;
        Ok(b)
    }
    pub fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn uv(&mut self) -> io::Result<u64> {
        let mut n = 0;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            if shift == 63 && b > 1 {
                return Err(invalid("varint overflow"));
            }
            n |= u64::from(b & 127) << shift;
            if b < 128 {
                return Ok(n);
            }
        }
        Err(invalid("invalid varint"))
    }
    pub fn sized(&mut self) -> io::Result<&'a [u8]> {
        let n = usize::try_from(self.uv()?).map_err(|_| invalid("oversized stream frame"))?;
        self.take(n)
    }
    pub fn id(&mut self) -> io::Result<u64> {
        let id = self.uv()?;
        if id == 0 {
            return Err(invalid("invalid stream id"));
        }
        Ok(id)
    }
}

pub(crate) struct Reports {
    pub largest: u64,
    pub next: u64,
    pub settled: u64,
    pub stripes: Vec<(u64, Option<(usize, usize)>)>,
    pub more: bool,
}

impl Reports {
    pub fn parse(r: &mut Reader<'_>) -> io::Result<Self> {
        let largest = r.uv()?;
        let end = largest
            .checked_add(1)
            .ok_or_else(|| invalid("report overflow"))?;
        let settled = end
            .checked_sub(r.uv()?)
            .ok_or_else(|| invalid("invalid settled count"))?;
        let next = end
            .checked_sub(r.uv()?)
            .ok_or_else(|| invalid("invalid next count"))?;
        let flags = r.uv()?;
        let count = flags >> 1;
        if count > MAX_STRIPES as u64 {
            return Err(invalid("too many reported stripes"));
        }
        let mut stripes = Vec::with_capacity(count as usize);
        let mut first = largest;
        for i in 0..count {
            let gap = r.uv()?;
            if i > 0 && gap == 0 {
                return Err(invalid("duplicate report"));
            }
            first = if i == 0 {
                first.checked_sub(gap)
            } else {
                first.checked_add(gap)
            }
            .filter(|s| *s != 0 && *s <= largest)
            .ok_or_else(|| invalid("invalid stripe number"))?;
            let got = r.uv()?;
            if got == 0 {
                stripes.push((first, None));
                continue;
            }
            let repairs = r.uv()?;
            if got > MAX_K as u64 + 1 || repairs > 4 * MAX_K as u64 {
                return Err(invalid("invalid stripe count"));
            }
            stripes.push((first, Some((got as usize - 1, repairs as usize))));
        }
        Ok(Self {
            largest,
            settled,
            next,
            stripes,
            more: flags & 1 != 0,
        })
    }
    pub fn encode(&self) -> Bytes {
        let mut report = BytesMut::with_capacity(64);
        report.put_u8(TALLY);
        uv(&mut report, self.largest);
        uv(&mut report, self.largest + 1 - self.settled);
        uv(&mut report, self.largest + 1 - self.next);
        uv(
            &mut report,
            (self.stripes.len() as u64) * 2 + u64::from(self.more),
        );
        let mut prev = self.largest;
        for &(s, counts) in &self.stripes {
            uv(&mut report, prev.abs_diff(s));
            prev = s;
            if let Some((packets, repairs)) = counts {
                uv(&mut report, packets as u64 + 1);
                uv(&mut report, repairs as u64);
            } else {
                report.put_u8(0);
            }
        }
        let mut out = BytesMut::with_capacity(4 + report.len());
        out.put_u8(0);
        uv(&mut out, report.len() as u64);
        out.extend_from_slice(&report);
        out.freeze()
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Frame<'a> {
    Data(u64, u64, bool, &'a [u8]),
    Open(u64, &'a str),
    Max(u64, u64),
    Reset(u64, u8),
    Windows(u64, u64),
    AckFreq(u64, u64, u64),
    Datagram(u64, &'a [u8]),
    Member(usize, u64),
    Repair(u64, u64, usize, u32, &'a [u8], bool),
    Ping,
}
impl<'a> Frame<'a> {
    pub(crate) fn parse(r: &mut Reader<'a>) -> io::Result<Self> {
        Ok(match r.byte()? {
            DATA => {
                let flag = r.byte()?;
                let id = r.id()?;
                let off = r.uv()?;
                Self::Data(id, off, flag & 1 != 0, r.sized()?)
            }
            MAX => Self::Max(r.uv()?, r.uv()?),
            RESET => Self::Reset(r.id()?, r.byte()?),
            OPEN => {
                let id = r.id()?;
                let n = r.byte()? as usize;
                let target = std::str::from_utf8(r.take(n)?)
                    .map_err(|_| invalid("bad stream destination"))?;
                if target.is_empty() || target.chars().any(char::is_control) {
                    return Err(invalid("empty or invalid stream destination"));
                }
                Self::Open(id, target)
            }
            PING => Self::Ping,
            DGRAM => Self::Datagram(r.id()?, r.sized()?),
            ACK_FREQ => Self::AckFreq(r.uv()?, r.uv()?, r.uv()?),
            WINDOWS => Self::Windows(r.uv()?, r.uv()?),
            MEMBER => {
                let ix = r.uv()?;
                let back = r.uv()?;
                if !r.0.is_empty() || ix >= MAX_K as u64 || back >= 65536 {
                    return Err(invalid("invalid member"));
                }
                Self::Member(ix as usize, back)
            }
            kind @ (REPAIR | PACKET_REPAIR) => {
                let first = r.uv()?;
                let span = r.uv()?;
                let k = r.uv()?;
                let seed = u32::from_be_bytes(r.take(4)?.try_into().unwrap());
                let symbol = r.sized()?;
                if k == 0
                    || k > MAX_K as u64
                    || span >= 65536
                    || k > span + 1
                    || (kind == PACKET_REPAIR && (k > crate::stripes::WIDE as u64 || span + 1 != k))
                    || first == 0
                    || first.checked_add(span).is_none()
                    || !(2..=1500).contains(&symbol.len())
                {
                    return Err(invalid("invalid repair"));
                }
                Self::Repair(first, span, k as usize, seed, symbol, kind == PACKET_REPAIR)
            }
            _ => return Err(invalid("unknown Tsubasa stream frame")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_roundtrip_and_bad_lengths() {
        let t = Reports {
            largest: 910,
            settled: 907,
            next: 801,
            stripes: vec![(800, None), (839, Some((3, 1)))],
            more: true,
        };
        let out = t.encode();
        let mut r = Reader(&out);
        assert_eq!(r.byte().unwrap(), 0);
        let mut body = Reader(r.sized().unwrap());
        assert_eq!(body.byte().unwrap(), TALLY);
        let decoded = Reports::parse(&mut body).unwrap();
        assert_eq!(
            (decoded.next, decoded.settled, decoded.largest),
            (801, 907, 910)
        );
        assert_eq!(decoded.stripes, t.stripes);
        assert!(decoded.more && body.0.is_empty() && r.0.is_empty());
        for bad in [
            &[5u8, 1, 8, 0][..],
            &[11, 0, 0, 9],
            &[1, 0, 1, 1, 255],
            &[7, 0, 0, 1, 0, 0, 0, 0, 0],
        ] {
            assert!(Frame::parse(&mut Reader(bad)).is_err());
        }
        assert!(Reader(&[255; 11]).uv().is_err());
    }
}

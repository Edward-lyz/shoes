//! Side fields and path telemetry. Only a live, authenticated session
//! generates feedback. Idle sessions never run a sampling loop.
use crate::{invalid, mux::Mux, session::OVERHEAD};
use bytes::BufMut;
use std::{
    io,
    time::{Duration, Instant},
};

pub(crate) struct Link {
    frame_buffer: Vec<u8>,
    pub budget: crate::pacing::Budget,
    epoch: Instant,
    last: Instant,
    high: u64,
    packets: u64,
    bytes: u64,
    useful: Option<u64>,
    last_report: Instant,
    every: Duration,
    due: Option<Instant>,
    want_ack: bool,
    seen: Vec<u8>,
    remote: Option<(u64, u64)>,
    max_plain: usize,
    probes_left: usize,
    quality_base: Option<(u64, u64)>,
    poor_samples: u8,
    probe_epoch: Instant,
}

impl Link {
    pub fn new(max_plain: usize, cfg: &crate::Config) -> Self {
        let now = Instant::now();
        Self {
            frame_buffer: Vec::with_capacity(max_plain),
            budget: crate::pacing::Budget::new(cfg.max_rate, cfg.adaptive_rate),
            epoch: now,
            last: now,
            high: 0,
            packets: 0,
            bytes: 0,
            useful: (!cfg.probe_interval.is_zero()).then_some(0),
            last_report: now,
            every: Duration::from_millis(10),
            due: None,
            want_ack: true,
            seen: vec![],
            remote: None,
            max_plain,
            probes_left: 128,
            quality_base: None,
            poor_samples: 0,
            probe_epoch: now,
        }
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.due
    }
    pub fn update_quality(&mut self, flag: &std::sync::atomic::AtomicBool) {
        use std::sync::atomic::Ordering;
        let (base, delivered) = *self.quality_base.get_or_insert((self.high, self.packets));
        let span = self.high - base;
        if span < 256 {
            return;
        }
        self.quality_base = Some((self.high, self.packets));
        let loss = span
            .saturating_sub(self.packets - delivered)
            .saturating_mul(100)
            / span;
        // The slower home paths lost 30–50% across multiple windows.
        // A single spike, reordering, or a small HTTP request cannot eject
        // a warm transport. Clear the warning after sustained recovery.
        self.poor_samples = if loss >= 23 {
            (self.poor_samples + 1).min(3)
        } else if loss < 15 {
            self.poor_samples.saturating_sub(1)
        } else {
            self.poor_samples
        };
        if self.poor_samples == 3 {
            flag.store(true, Ordering::Relaxed);
        } else if self.poor_samples == 0 {
            flag.store(false, Ordering::Relaxed);
        }
    }
    pub fn frame(
        &mut self,
        token: Option<u32>,
        payload: &[u8],
        keepalive: bool,
        now: Instant,
    ) -> io::Result<&[u8]> {
        let p = &mut self.frame_buffer;
        p.clear();
        if keepalive {
            p.put_u8(0x43);
        } else if !payload.is_empty() {
            p.put_u8(0x0f);
            p.put_u16(payload.len() as u16);
            p.put_u32(token.ok_or_else(|| invalid("missing connection token"))?);
            p.extend_from_slice(payload);
        } else {
            p.put_u8(0);
        }
        if p.len() > self.max_plain {
            return Err(invalid("stream payload exceeds MTU"));
        }
        let body = p.len();
        if self.want_ack && self.max_plain - body >= 10 {
            // Version 1 of the report interval declaration: one per 10 ms.
            p.extend_from_slice(&[0x17, 6, 0, 1]);
            p.put_u32(10_000);
        }
        if !self.seen.is_empty() && self.max_plain - p.len() >= self.seen.len() + 4 {
            p.put_u8(2);
            p.put_u8(self.seen.len() as u8);
            p.extend_from_slice(&self.seen);
            self.seen.clear();
        }
        // A STREAM acknowledgement and the delivery report must travel
        // together, including a repeated tail. A stock sender uses the
        // latter to release its path window, independently of the TALLY.
        let with_receipt = payload.first() == Some(&0) && !self.every.is_zero();
        if (with_receipt || self.due.is_some_and(|d| d <= now))
            && self.packets > 0
            && self.max_plain - p.len() >= 41
        {
            // Link bytes include FEC and repeats. The optional counter
            // measures newly reassembled bytes and distinct UDP messages.
            if let Some(bytes) = self.useful
                && self.max_plain - p.len() >= 51
            {
                p.extend_from_slice(&[0xf3, 8]);
                p.put_u64(bytes);
            }
            p.extend_from_slice(&[1, 37, 0]);
            p.put_u64(self.high);
            p.put_u64(self.packets);
            p.put_u64(self.bytes);
            p.put_u64(self.last.saturating_duration_since(self.epoch).as_micros() as u64);
            p.put_u32(
                now.saturating_duration_since(self.last)
                    .as_micros()
                    .min(u32::MAX as u128) as u32,
            );
            self.due = None;
            self.last_report = now;
        }
        if p.len() != body {
            p[0] |= 0x80;
            p.put_u16((p.len() - body) as u16);
        }
        Ok(p)
    }

    fn fields(&mut self, mut fields: &[u8], mux: &mut Mux, now: Instant) -> io::Result<()> {
        let mut useful = None;
        while !fields.is_empty() {
            let tag = fields[0];
            let n = usize::from(*fields.get(1).ok_or_else(|| invalid("short field"))?);
            let v = fields
                .get(2..2 + n)
                .ok_or_else(|| invalid("short field value"))?;
            fields = &fields[2 + n..];
            match tag {
                0xf3 if n == 8 && self.useful.is_some() => {
                    useful = Some(u64::from_be_bytes(v.try_into().unwrap()));
                }
                1 if n == 37 && v[0] == 0 => {
                    let pn = u64::from_be_bytes(v[1..9].try_into().unwrap());
                    let count = u64::from_be_bytes(v[9..17].try_into().unwrap());
                    self.budget.observe(
                        crate::pacing::Feedback {
                            number: pn,
                            sampled_rtt: mux.tx.sampled_rtt.take(),
                            delivered: count,
                            useful: useful.take(),
                            bytes: u64::from_be_bytes(v[17..25].try_into().unwrap()),
                            micros: u64::from_be_bytes(v[25..33].try_into().unwrap()),
                        },
                        mux.tx.rtt(),
                    );
                    if let Some((prev, got)) = self.remote {
                        if pn <= prev || count < got {
                            continue;
                        }
                        // A small jitter burst should not double the parity
                        // budget. Accumulate at least 128 packets per sample.
                        if pn - prev < 128 {
                            continue;
                        }
                        mux.tx.loss(1. - (count - got) as f64 / (pn - prev) as f64);
                    }
                    self.remote = Some((pn, count));
                }
                2 => {
                    if v.as_chunks::<3>().0.contains(&[0x17, 0, 1]) {
                        self.want_ack = false;
                    }
                }
                0x10..=0x17 if n >= 2 => {
                    if self.seen.len() < 48
                        && !self.seen.as_chunks::<3>().0.iter().any(|f| f[0] == tag)
                    {
                        self.seen.extend_from_slice(&[tag, v[0], v[1]]);
                        self.due = Some(now);
                    }
                    if tag == 0x17 && n >= 6 {
                        let us = u32::from_be_bytes(v[2..6].try_into().unwrap());
                        self.every = if us == 0 {
                            Duration::ZERO
                        } else {
                            Duration::from_micros(u64::from(us.clamp(1000, 1_000_000)))
                        };
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn input(
        &mut self,
        counter: u64,
        p: &[u8],
        mux: &mut Mux,
        now: Instant,
    ) -> io::Result<Vec<Vec<u8>>> {
        let kind = p[0] & 63;
        if (counter >> 56) & 127 == 0 {
            if counter >= self.high {
                self.high = counter;
                self.last = now;
            }
            self.packets += 1;
            self.bytes += (p.len() + OVERHEAD) as u64;
        }
        if self.useful.is_some() && matches!(kind, 60 | 61) {
            return Ok(Vec::new());
        }
        let body = if p[0] & 128 != 0 {
            if p.len() < 3 {
                return Err(invalid("short Tsubasa field trailer"));
            }
            let end = p.len() - 2;
            let size = u16::from_be_bytes(p[end..].try_into().unwrap()) as usize;
            if size >= end {
                return Err(invalid("invalid field length"));
            }
            self.fields(&p[end - size..end], mux, now)?;
            &p[..end - size]
        } else {
            p
        };
        if p[0] & 64 != 0 {
            self.due = Some(now);
        } else if kind != 0 && !self.every.is_zero() {
            self.due
                .get_or_insert((self.last_report + self.every).max(now));
        }
        let mut probes = vec![];
        match kind {
            15 if body.len() >= 7 => {
                let n = u16::from_be_bytes([body[1], body[2]]) as usize;
                let token = u32::from_be_bytes(body[3..7].try_into().unwrap());
                let packet = body
                    .get(7..7 + n)
                    .ok_or_else(|| invalid("truncated STREAM"))?;
                mux.receive(token, packet, now)?;
                if let Some(useful) = &mut self.useful {
                    *useful = mux.useful_bytes;
                }
            }
            4 if body.len() >= 6 => {
                if now.saturating_duration_since(self.probe_epoch) >= Duration::from_secs(1) {
                    self.probes_left = 128;
                    self.probe_epoch = now;
                }
                for s in body[6..].as_chunks::<3>().0.iter().take(body[5] as usize) {
                    let n = (u16::from_be_bytes([s[0], s[1]]) as usize).saturating_sub(OVERHEAD);
                    if !(7..=self.max_plain).contains(&n) {
                        continue;
                    }
                    for _ in 0..usize::from(s[2]).min(self.probes_left) {
                        let mut packet = vec![0; n];
                        packet[0] = 5;
                        packet[1..5].copy_from_slice(&body[1..5]);
                        packet[5..7].copy_from_slice(&s[..2]);
                        probes.push(packet);
                        self.probes_left -= 1;
                    }
                }
            }
            _ => {}
        }
        Ok(probes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn path_reports_accompany_receipts_and_renewal_requires_sustained_loss() {
        let cfg = crate::Config::new(zeroize::Zeroizing::new([5; 32]));
        let mut link = Link::new(1300, &cfg);
        let degraded = AtomicBool::new(false);
        link.high = 1 << 63;
        link.packets = 1;
        link.update_quality(&degraded);
        for i in 1..=3 {
            link.high += 256;
            link.packets += 160;
            link.update_quality(&degraded);
            assert_eq!(degraded.load(Ordering::Relaxed), i == 3);
        }
        for _ in 0..3 {
            link.high += 256;
            link.packets += 255;
            link.update_quality(&degraded);
        }
        assert!(!degraded.load(Ordering::Relaxed));
        for _ in 0..2 {
            let f = link
                .frame(
                    Some(7),
                    &[0, 1, crate::packet::TALLY],
                    false,
                    Instant::now(),
                )
                .unwrap();
            assert!(f.windows(3).any(|x| x == [1, 37, 0]));
        }
    }
}

//! Authenticated, opt-in, one-way capacity sampling. Every endpoint
//! schedules its own train. No request can cause the peer to send a train.
//! The only generated response is a small receipt with receiver timestamps.
use crate::{pacing::Budget, session::OVERHEAD};
use std::time::{Duration, Instant};

const TRAIN: u8 = 60;
const RECEIPT: u8 = 61;
const COUNT: u8 = 128;
const SIZE: usize = 1200;
const FRAME: usize = SIZE - OVERHEAD;
const MIN_RECEIVED: u32 = 16;
const QUIET: Duration = Duration::from_secs(2);
const REORDER: Duration = Duration::from_millis(35);
const TIMEOUT: Duration = Duration::from_secs(3);
const REPLY_BYTES: usize = 14;

struct Sending {
    id: u32,
    rate: u64,
    start: Instant,
    due: Instant,
    sent: u8,
    last: Instant,
}
struct Receiving {
    id: u32,
    mask: u128,
    first: Instant,
    last: Instant,
    due: Instant,
    repeats: u8,
}

pub(crate) struct Survey {
    interval: Duration,
    next: Instant,
    idle_after: Instant,
    serial: u32,
    tx: Option<Sending>,
    rx: Option<Receiving>,
    last_rx: Option<(u32, Instant)>,
    packet: Vec<u8>,
}
impl Survey {
    pub fn new(now: Instant, interval: Duration, server: bool, budget: &Budget) -> Self {
        // Separate download and upload observations. Leave the first
        // seconds to the application and the handshake.
        let stagger = Duration::from_secs(if server { 4 } else { 9 });
        Self {
            interval,
            next: now + budget.probe_delay(interval) + stagger,
            idle_after: now,
            serial: 0,
            tx: None,
            rx: None,
            last_rx: None,
            packet: vec![0; FRAME],
        }
    }
    pub fn deadline(&self) -> Instant {
        let tx = self
            .tx
            .as_ref()
            .map_or(self.next.max(self.idle_after), |s| s.due);
        self.rx.as_ref().map_or(tx, |r| r.due.min(tx))
    }
    pub fn active(&mut self, now: Instant, budget: &mut Budget) {
        self.idle_after = now + QUIET;
        // Give a foreground flow immediate priority. An incomplete train
        // or one interleaved with a user transfer cannot teach a rate.
        if self.tx.take().is_some() {
            budget.reset_window();
        }
    }
    pub fn input(&mut self, data: &[u8], now: Instant, budget: &mut Budget) -> bool {
        if data.len() < 5 || !matches!(data[0], TRAIN | RECEIPT) {
            return false;
        }
        let id = u32::from_be_bytes(data[1..5].try_into().unwrap());
        if data[0] == TRAIN {
            if data.len() != FRAME || data[5] >= COUNT {
                return true;
            }
            if self.rx.as_ref().is_none_or(|r| r.id != id) {
                // One train per minute is the configured maximum. Reject
                // stale ids and rapid replacements even on a valid session.
                if self.last_rx.is_some_and(|(old, t)| {
                    id <= old || now.saturating_duration_since(t) < Duration::from_secs(30)
                }) {
                    return true;
                }
                self.last_rx = Some((id, now));
                self.rx = Some(Receiving {
                    id,
                    mask: 0,
                    first: now,
                    last: now,
                    due: now + REORDER,
                    repeats: 0,
                });
                self.idle_after = now + QUIET;
            }
            if let Some(r) = &mut self.rx {
                let bit = 1u128 << data[5];
                if r.repeats == 0 && r.mask & bit == 0 {
                    r.mask |= bit;
                    r.last = now;
                    r.due = if r.mask == u128::MAX {
                        now
                    } else {
                        now + REORDER
                    };
                }
            }
            return true;
        }
        if data.len() != REPLY_BYTES {
            return true;
        }
        let Some(s) = self.tx.as_ref() else {
            return true;
        };
        if s.id != id || s.sent != COUNT || now > s.due {
            return true;
        }
        let n = u32::from(data[5]);
        let span = Duration::from_micros(u64::from(u32::from_be_bytes(
            data[6..10].try_into().unwrap(),
        )));
        let held = Duration::from_micros(u64::from(u32::from_be_bytes(
            data[10..14].try_into().unwrap(),
        )));
        let elapsed = now.saturating_duration_since(s.start);
        if !(MIN_RECEIVED..=u32::from(COUNT)).contains(&n)
            || span.is_zero()
            || span > held
            || held > elapsed
        {
            return true;
        }
        // Never read ACK compression as extra capacity. Both elapsed
        // intervals are measured on a single host, so clock skew cancels.
        let micros = span
            .max(s.last.saturating_duration_since(s.start))
            .as_micros()
            .max(1);
        let delivered = (u128::from(n - 1) * SIZE as u128 * 8_000_000 / micros) as u64;
        let loss = ((u32::from(COUNT) - n) * 1000 / u32::from(COUNT)) as u16;
        budget.probe_result(s.rate, delivered, loss, elapsed - held);
        self.tx = None;
        true
    }
    pub fn poll(&mut self, now: Instant, budget: &mut Budget) -> Option<&[u8]> {
        if self.rx.as_ref().is_some_and(|r| r.due <= now) {
            let r = self.rx.as_mut().unwrap();
            let n = r.mask.count_ones();
            let buf = &mut self.packet[..REPLY_BYTES];
            buf[0] = RECEIPT;
            buf[1..5].copy_from_slice(&r.id.to_be_bytes());
            buf[5] = n as u8;
            buf[6..10].copy_from_slice(
                &(r.last.saturating_duration_since(r.first).as_micros() as u32).to_be_bytes(),
            );
            buf[10..14].copy_from_slice(
                &(now.saturating_duration_since(r.first).as_micros() as u32).to_be_bytes(),
            );
            // Two small receipts cover reverse-path loss without echoing
            // bulk data. A lone packet cannot trigger a reply.
            r.repeats += 1;
            if r.repeats >= 2 || n < MIN_RECEIVED {
                self.rx = None;
            } else {
                r.due = now + Duration::from_millis(12);
            }
            return (n >= MIN_RECEIVED).then_some(buf);
        }
        if self.tx.is_none() && now >= self.next.max(self.idle_after) {
            self.next = now + self.interval;
            let rate = budget.begin_probe(now, self.interval)?;
            self.serial = self.serial.wrapping_add(1);
            self.tx = Some(Sending {
                id: self.serial,
                rate,
                start: now,
                due: now,
                sent: 0,
                last: now,
            });
        }
        let s = self.tx.as_mut()?;
        if now < s.due {
            return None;
        }
        if s.sent == COUNT || now.saturating_duration_since(s.start) > TIMEOUT {
            tracing::info!("Tsubasa survey expired, keeping the previous rate");
            self.tx = None;
            budget.reset_window();
            return None;
        }
        self.packet[0] = TRAIN;
        self.packet[1..5].copy_from_slice(&s.id.to_be_bytes());
        self.packet[5] = s.sent;
        s.last = now;
        s.sent += 1;
        s.due = if s.sent == COUNT {
            now + TIMEOUT
        } else {
            s.start
                + Duration::from_nanos(
                    (u64::from(s.sent) * SIZE as u64 * 8_000_000_000).div_ceil(s.rate),
                )
        };
        Some(&self.packet)
    }
}

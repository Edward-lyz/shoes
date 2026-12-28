//! Selective stream repair and cumulative acknowledgements. Application
//! datagrams are untracked; cancellation, OPEN and FIN always use a stripe.
use crate::{
    fec::{self, Format},
    invalid,
    packet::{self, Reports, uv},
};
use bytes::{BufMut, Bytes, BytesMut};
use rand::random;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    time::{Duration, Instant},
};

// The v2 receiver tracks at most 2^18 numbers above the sender's watermark.
const MAX_HISTORY: u64 = 1 << 18;
const MAX_SETS: usize = 1024;
const ACK_WAIT: Duration = Duration::from_millis(4);
// Leave room for the oldest stripe even when later ones fill the window.
// Its 256 members each cost at most two half-packet repair symbols.
const HEADROOM: usize = 1 << 20;
pub(crate) const BLOCK: usize = 12;
// Two ready v2 groups share one loss budget on long paths. Twenty-four
// data packets still fit the 32-bit hole mask with room to spare.
pub(crate) const WIDE: usize = BLOCK * 2;
// Bound the amount of ready bulk data a send turn can take from one flow.
pub(crate) const MAX_LANES: usize = 4;
const MAX_WIDE_FLIGHT: usize = 2 * WIDE + 4;
const RETRY_BATCH: usize = 32;

#[derive(Default)]
struct Group {
    source: BTreeMap<usize, Bytes>,
    parity: Vec<(u32, Vec<u8>)>,
    desc: Option<(usize, u64, usize)>,
    done: bool,
    bytes: usize,
}
impl Group {
    fn recover(&mut self, whole: bool) -> Vec<Bytes> {
        let Some((k, _, _)) = self.desc else {
            return Vec::new();
        };
        let missing = k.saturating_sub(self.source.len());
        let required = if whole { missing } else { 2 * missing };
        if self.done || missing == 0 || required > self.parity.len() {
            return Vec::new();
        }
        if whole {
            let sources: Vec<_> = (0..k)
                .map(|i| self.source.get(&i).map(Bytes::as_ref))
                .collect();
            return fec::recover(&sources, &self.parity, Format::Stream)
                .unwrap_or_default()
                .into_iter()
                .map(|(_, b)| Bytes::from(b))
                .collect();
        }
        let mut halves = Vec::with_capacity(k * 2);
        for i in 0..k {
            if let Some(p) = self.source.get(&i) {
                let (a, b) = p.split_at(p.len().div_ceil(2));
                halves.extend([Some(a), Some(b)]);
            } else {
                halves.extend([None, None]);
            }
        }
        let Some(rebuilt) = fec::recover(&halves, &self.parity, Format::Stream) else {
            return Vec::new();
        };
        let mut packets = Vec::with_capacity(missing);
        for pair in rebuilt.as_chunks::<2>().0 {
            let mut b = BytesMut::with_capacity(pair[0].1.len() + pair[1].1.len());
            b.extend_from_slice(&pair[0].1);
            b.extend_from_slice(&pair[1].1);
            packets.push(b.freeze());
        }
        packets
    }
}

pub(crate) struct Receive {
    pub(crate) whole: bool,
    next: u64,
    largest: u64,
    settled: u64,
    base: u64,
    above: BTreeSet<u64>,
    sets: BTreeMap<u64, Group>,
    stored: usize,
    budget: usize,
    due: Option<Instant>,
    last_report: Option<Instant>,
    count: usize,
    repeats: u8,
    ack_every: usize,
    delay: Duration,
    freq: u64,
    pub(crate) recovered: u64,
    receipts: Option<crate::sack::Window>,
}
impl Receive {
    pub fn new(window: usize) -> Self {
        Self {
            whole: false,
            next: 1,
            largest: 0,
            settled: 1,
            base: 1,
            above: BTreeSet::new(),
            sets: BTreeMap::new(),
            stored: 0,
            budget: 2 * window + HEADROOM,
            due: None,
            last_report: None,
            count: 0,
            repeats: 0,
            ack_every: 8,
            delay: ACK_WAIT,
            freq: 0,
            recovered: 0,
            receipts: None,
        }
    }
    pub fn enable_selective(&mut self) {
        self.receipts = Some(crate::sack::Window::new());
    }
    pub fn frequency(&mut self, seq: u64, every: u64, micros: u64) {
        if seq > self.freq {
            self.freq = seq;
            self.ack_every = every.clamp(1, 16) as usize;
            self.delay = Duration::from_micros(micros.min(4000));
        }
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.due
    }

    pub fn record_packet(
        &mut self,
        pn: u64,
        below: u64,
        now: Instant,
        frames: &[u8],
    ) -> io::Result<bool> {
        if pn == 0 || pn >= (1 << 60) || below > pn {
            return Err(invalid("invalid packet number"));
        }
        let watermark = pn - below;
        if watermark > self.base {
            self.base = watermark;
            self.next = self.next.max(self.base);
            while self
                .sets
                .first_key_value()
                .is_some_and(|(k, _)| *k < watermark)
            {
                if let Some((_, s)) = self.sets.pop_first() {
                    self.stored -= s.bytes;
                }
            }
            while self.above.first().is_some_and(|n| *n < watermark) {
                self.above.pop_first();
            }
            while self.above.remove(&self.next) {
                self.next += 1;
            }
        }
        if pn.saturating_sub(self.base) >= MAX_HISTORY {
            return Ok(false);
        }

        // In the normal case parse only once, in the mux. Under pressure
        // admit before recording the packet or delivering any of its frames.
        if (self.stored + 1500 > self.budget - HEADROOM || self.sets.len() >= MAX_SETS - 1)
            && pn >= self.next
            && !self.above.contains(&pn)
        {
            self.trim();
            let mut r = packet::Reader(frames);
            while !r.0.is_empty() {
                let (first, size) = match packet::Frame::parse(&mut r)? {
                    packet::Frame::Member(_, back) if back < pn => (pn - back, frames.len() + 20),
                    packet::Frame::Repair(first, _, _, _, symbol, _) => (first, symbol.len()),
                    _ => continue,
                };
                if first < self.base || self.sets.get(&first).is_some_and(|s| s.done) {
                    continue;
                }
                let oldest = first <= self.next;
                let byte_limit = if oldest {
                    self.budget
                } else {
                    self.budget - HEADROOM
                };
                let set_limit = if oldest { MAX_SETS } else { MAX_SETS - 1 };
                if self.stored + size > byte_limit
                    || (!self.sets.contains_key(&first) && self.sets.len() >= set_limit)
                {
                    return Ok(false);
                }
            }
        }
        // Redundant datagrams reuse the inner packet number. They are
        // disposable, so duplicates need neither delivery nor a fresh ACK.
        if frames.first() == Some(&packet::DGRAM) && (pn < self.next || self.above.contains(&pn)) {
            return Ok(false);
        }
        let hole = pn > self.largest + 1;
        let late = pn <= self.largest;
        self.largest = self.largest.max(pn);
        if self.count == 0 {
            self.due = None;
        }
        self.count += 1;
        // A fresh report supersedes any pending repeat. Two extra chances
        // for a gap or retransmission, one for an otherwise quiet tail.
        self.repeats = self.repeats.max(if hole || late { 2 } else { 1 });
        let due = if self.count >= self.ack_every {
            now
        } else if hole || late {
            // R1 may deliberately reorder a bulk flight. A single SACK
            // covers all its lanes. Bound successive gap reports to half
            // the existing ACK delay, keeping the first one immediate.
            if self.whole
                && let Some(last) = self.last_report
            {
                (last + self.delay.min(ACK_WAIT / 2)).max(now)
            } else {
                now
            }
        } else {
            now + self.delay
        };
        self.due = Some(self.due.map_or(due, |t| t.min(due)));
        if pn < self.next {
            return Ok(false);
        }
        if pn == self.next {
            self.next += 1;
        } else if !self.above.insert(pn) {
            return Ok(false);
        }
        if let Some(s) = &mut self.receipts {
            s.insert(pn);
        }
        while self.above.remove(&self.next) {
            self.next += 1;
        }
        Ok(true)
    }

    fn trim(&mut self) {
        // Without repairs the group size is unknown. The first member of
        // the following stripe bounds it even when their PNs have gaps.
        let through = self
            .sets
            .range(..=self.next)
            .next_back()
            .map_or(0, |(&n, _)| n);
        while self.sets.first_key_value().is_some_and(|(&first, s)| {
            first < through || s.desc.is_some_and(|(_, span, _)| first + span < self.next)
        }) {
            if let Some((_, s)) = self.sets.pop_first() {
                self.stored -= s.bytes;
            }
        }
    }

    fn group(&mut self, first: u64, extra: usize) -> io::Result<&mut Group> {
        if self.stored + extra > self.budget
            || (self.sets.len() >= MAX_SETS && !self.sets.contains_key(&first))
        {
            return Err(invalid("receive stripe budget exceeded"));
        }
        Ok(self.sets.entry(first).or_default())
    }
    pub fn member(
        &mut self,
        first: u64,
        index: usize,
        packet: Bytes,
        now: Instant,
    ) -> io::Result<Vec<Bytes>> {
        if first < self.base {
            return Ok(vec![]);
        }
        if self
            .sets
            .get(&first)
            .is_some_and(|g| g.done || g.source.contains_key(&index))
        {
            return Ok(vec![]);
        }
        let size = packet.len();
        let symbol_bytes = if self.whole { size } else { size.div_ceil(2) };
        let g = self.group(first, size)?;
        if g.desc
            .is_some_and(|(k, _, n)| index >= k || symbol_bytes + 2 > n)
        {
            return Err(invalid("bad stripe member"));
        }
        g.bytes += size;
        g.source.insert(index, packet);
        self.stored += size;
        self.try_finish(first, now)
    }
    pub fn repair(
        &mut self,
        first: u64,
        span: u64,
        k: usize,
        seed: u32,
        symbol: &[u8],
        now: Instant,
    ) -> io::Result<Vec<Bytes>> {
        if first < self.base {
            return Ok(vec![]);
        }
        if self.sets.get(&first).map_or(first < self.next, |g| g.done) {
            // Coalesce the remaining symbols of a burst. A repair after
            // silence is a probe from a sender missing the confirmation.
            if self
                .last_report
                .is_none_or(|last| now.saturating_duration_since(last) >= ACK_WAIT)
            {
                self.due = Some(now);
                self.repeats = 2;
            }
            return Ok(vec![]);
        }
        let max_symbols = if self.whole { k + 8 } else { 2 * k + 8 };
        if self
            .sets
            .get(&first)
            .is_some_and(|g| g.parity.len() >= max_symbols || g.parity.iter().any(|p| p.0 == seed))
        {
            return Ok(vec![]);
        }
        let size = symbol.len();
        let g = self.group(first, size)?;
        if *g.desc.get_or_insert((k, span, size)) != (k, span, size)
            || g.source.last_key_value().is_some_and(|(i, _)| *i >= k)
        {
            return Err(invalid("inconsistent stripe"));
        }
        g.parity.push((seed, symbol.to_vec()));
        g.bytes += size;
        self.stored += size;
        self.try_finish(first, now)
    }
    fn try_finish(&mut self, first: u64, now: Instant) -> io::Result<Vec<Bytes>> {
        let Some(g) = self.sets.get_mut(&first) else {
            return Ok(vec![]);
        };
        let Some((k, span, _)) = g.desc else {
            return Ok(vec![]);
        };
        let rebuilt = g.recover(self.whole);
        if g.source.len() + rebuilt.len() == k {
            let mut holes = (0..k).filter(|i| !g.source.contains_key(i));
            for data in &rebuilt {
                let mut r = packet::Reader(data);
                let n = r.uv()?;
                if n < first
                    || n > first + span
                    || data.len() > 1500
                    || (self.whole && holes.next() != Some((n - first) as usize))
                {
                    return Err(invalid("invalid restored member"));
                }
            }
            self.recovered += rebuilt.len() as u64;
            self.stored -= g.bytes;
            g.bytes = 0;
            g.done = true;
            g.source.clear();
            g.parity = Vec::new();
            self.due = Some(now);
            self.repeats = 2;
        }
        Ok(rebuilt)
    }
    pub fn report(&mut self, now: Instant) -> Option<Bytes> {
        if self.due.is_none_or(|d| d > now) {
            return None;
        }
        self.last_report = Some(now);
        self.due = if self.repeats > 0 {
            self.repeats -= 1;
            Some(now + ACK_WAIT)
        } else {
            None
        };
        // Keep two numbers open for reordering only during a flight. The
        // idle report must settle even its final gap. Never move backwards.
        let settled = if self.count == 0 {
            self.largest + 1
        } else {
            self.largest.saturating_sub(2)
        };
        // A dropped packet may have carried a new watermark beyond the
        // largest admitted number. Only report progress we can encode.
        let next = self.next.min(self.largest + 1);
        self.settled = self.settled.max(next).max(settled);
        self.count = 0;
        self.trim();
        if let Some(s) = &self.receipts {
            return Some(s.report(self.largest, next, self.settled));
        }
        let mut stripes = Vec::with_capacity(self.sets.len().min(packet::MAX_STRIPES));
        let mut more = false;
        for (&first, s) in &self.sets {
            if s.desc.is_some_and(|(_, span, _)| first + span < self.next) {
                continue;
            }
            if stripes.len() == packet::MAX_STRIPES {
                more = true;
                break;
            }
            stripes.push((
                first,
                if s.done {
                    None
                } else {
                    Some((s.source.len(), s.parity.len()))
                },
            ));
        }
        Some(
            Reports {
                largest: self.largest,
                next,
                settled: self.settled,
                stripes,
                more,
            }
            .encode(),
        )
    }
}

struct Sent {
    data: Vec<Bytes>,
    bytes: usize,
    at: Instant,
    due: Instant,
    attempts: u8,
    // Last newly numbered symbol in flight. Replaying originals does not
    // advance their numbers, so an old TALLY cannot trigger a second replay.
    flight: Option<u64>,
    // Highest original in the same send batch, even if lanes are permuted.
    final_source: u64,
    held: (usize, usize),
    // Private selective mode only. Native stripes contain at most WIDE sources.
    missing: u32,
}
impl Sent {
    fn symbols(&self) -> Vec<&[u8]> {
        let mut src = Vec::with_capacity(2 * self.data.len());
        for m in &self.data {
            let (a, b) = m.split_at(m.len().div_ceil(2));
            src.extend([a, b]);
        }
        src
    }
}

// Spread copies across a short burst loss, leaving 30 ms of the v2
// 50 ms lifetime for the local sender and downstream pacing queues.
const COPY_DELAYS_MS: [u64; 3] = [4, 10, 20];
const COPY_QUEUE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Datagram {
    pub expires: Instant,
    number: u64,
    extra: u8,
}

pub(crate) struct Transmit {
    pub(crate) wide: bool,
    pub(crate) whole: bool,
    pn: u64,
    sent: BTreeMap<u64, Sent>,
    bytes: usize,
    window: usize,
    previous: (u64, u64, u64),
    ping: Option<(u64, Instant)>,
    rtt: Duration,
    pub(crate) sampled_rtt: Option<Duration>,
    fec: bool,
    min_repairs: usize,
    pub(crate) loss: f64,
    // Only a settled run of missing originals can arm the bulk scheduler.
    // The deadline expires without a task or an extra control packet.
    pub(crate) burst_until: Option<Instant>,
    pub(crate) interleaved_groups: u64,
    // Only one bulk batch is staged at a time. Track the packet number
    // at the end of its original data, before any parity.
    pub(crate) pending_batch: Option<(u64, u64)>,
    // pn includes staged packets. Only an actually emitted number can
    // have generated an earlier receipt.
    emitted: u64,
    pub out: VecDeque<(Bytes, Option<Datagram>)>,
    // Due times are increasing within each FIFO. Selective repairs can
    // cover older numbers. Bytes clones share the original payload.
    copies: [VecDeque<(Instant, Datagram, Bytes)>; 3],
    // Keep only numbers and deadlines after the last copy leaves the queue.
    // A later reliable packet may reach the receiver before that copy.
    copy_flight: VecDeque<(u64, Instant)>,
    pub repairs: u64,
    pub retries: u64,
    next_retry: Option<Instant>,
    selective: bool,
}
impl Transmit {
    pub fn new(window: usize, fec: bool, min_repairs: usize) -> Self {
        Self {
            wide: false,
            whole: false,
            pn: 0,
            sent: BTreeMap::new(),
            bytes: 0,
            window,
            previous: (0, 0, 0),
            ping: None,
            rtt: Duration::from_millis(250),
            sampled_rtt: None,
            fec,
            min_repairs,
            loss: 0.,
            burst_until: None,
            interleaved_groups: 0,
            pending_batch: None,
            emitted: 0,
            out: VecDeque::new(),
            copies: Default::default(),
            copy_flight: VecDeque::new(),
            repairs: 0,
            retries: 0,
            next_retry: None,
            selective: false,
        }
    }
    pub fn enable_selective(&mut self) {
        self.selective = true;
    }
    pub fn pressure(&self, extra: usize) -> bool {
        // Account for every additional stripe before dequeuing application
        // data. Each full R1 stripe can emit up to k + (k + 4) packets.
        self.bytes + extra * WIDE * 1500 >= self.window
            || self.sent.len() + extra >= MAX_SETS / 2
            || (self.selective
                && self.sent.first_key_value().is_some_and(|(&n, _)| {
                    self.pn - n + (extra * MAX_WIDE_FLIGHT) as u64 >= crate::sack::FLIGHT
                }))
    }
    pub fn loss(&mut self, fraction: f64) {
        self.loss = 0.8 * self.loss + 0.2 * fraction.clamp(0., 0.4);
    }
    fn head(&mut self) -> BytesMut {
        self.pn += 1;
        let mut pkt = BytesMut::with_capacity(1452);
        uv(&mut pkt, self.pn);
        let mut oldest = self.sent.first_key_value().map_or(self.pn, |(&n, _)| n);
        if !self.copy_flight.is_empty() {
            let now = Instant::now();
            while self
                .copy_flight
                .front()
                .is_some_and(|&(_, until)| until <= now)
            {
                self.copy_flight.pop_front();
            }
            if let Some(&(number, _)) = self.copy_flight.front() {
                oldest = oldest.min(number);
            }
        }
        uv(&mut pkt, self.pn - oldest);
        pkt
    }
    pub fn disposable(&mut self, payload: &[u8], opts: Option<(Instant, u8)>) {
        let mut out = self.head();
        out.extend_from_slice(payload);
        let meta = opts.map(|(expires, count)| Datagram {
            expires,
            number: self.pn,
            extra: count.saturating_sub(1),
        });
        if let Some(d) = meta.filter(|d| d.extra > 0) {
            // Reserve the number once per original. Under bursts merge
            // into the newest range rather than dropping a live guard.
            // This shares the queue bound and never retains the payload.
            if self.copy_flight.len() == COPY_QUEUE
                && let Some((_, until)) = self.copy_flight.back_mut()
            {
                *until = (*until).max(d.expires);
            } else {
                self.copy_flight.push_back((d.number, d.expires));
            }
        }
        self.out.push_back((out.freeze(), meta));
    }
    pub fn sent_packet(&mut self, meta: Option<Datagram>, packet: &Bytes, now: Instant) {
        // Measuring from enqueue would teach the rate controller that
        // 20-44 ms spent pacing our own batch is a bottleneck queue.
        if self.whole
            && let Ok(pn) = packet::Reader(packet).uv()
        {
            self.emitted = self.emitted.max(pn);
            if let Some((start, end)) = self.pending_batch
                && pn == end
            {
                for (_, group) in self.sent.range_mut(start..=end) {
                    if group.attempts == 0 {
                        group.at = now;
                    }
                }
                self.pending_batch = None;
            }
        }
        let Some(mut meta) = meta else { return };
        let extra = meta.extra as usize;
        meta.extra = 0;
        for (queue, ms) in self.copies.iter_mut().zip(COPY_DELAYS_MS).take(extra) {
            let due = now + Duration::from_millis(ms);
            if due >= meta.expires {
                break;
            }
            if queue.len() >= COPY_QUEUE {
                queue.pop_front();
            }
            queue.push_back((due, meta, packet.clone()));
        }
    }
    pub fn copy_deadline(&self) -> Option<Instant> {
        self.copies
            .iter()
            .filter_map(|q| q.front().map(|e| e.0))
            .min()
    }
    pub fn ready_copy(&mut self, now: Instant) -> bool {
        for queue in &mut self.copies {
            while queue
                .front()
                .is_some_and(|(_, meta, _)| meta.expires <= now)
            {
                queue.pop_front();
            }
        }
        let Some(queue) = self
            .copies
            .iter_mut()
            .filter(|q| q.front().is_some_and(|e| e.0 <= now))
            .min_by_key(|q| q[0].0)
        else {
            return false;
        };
        let (_, meta, packet) = queue.pop_front().expect("nonempty copy queue");
        // The endpoint admits only one due copy per fresh send turn,
        // never in front of an already queued expiring datagram.
        self.out.push_front((packet, Some(meta)));
        true
    }
    fn append_parity(&mut self, first: u64, count: usize) {
        if count == 0 {
            return;
        }
        let Some(s) = self.sent.get(&first) else {
            return;
        };
        let k = s.data.len();
        let src = if self.whole {
            s.data.iter().map(Bytes::as_ref).collect()
        } else {
            s.symbols()
        };
        let mut coded = Vec::with_capacity(count);
        for _ in 0..count {
            let seed = random::<u32>();
            coded.push((seed, fec::repair(&src, seed, Format::Stream)));
        }
        for (seed, symbol) in coded {
            let mut out = self.head();
            out.put_u8(if self.whole {
                packet::PACKET_REPAIR
            } else {
                packet::REPAIR
            });
            uv(&mut out, first);
            uv(&mut out, (k - 1) as u64);
            uv(&mut out, k as u64);
            out.put_u32(seed);
            uv(&mut out, symbol.len() as u64);
            out.extend_from_slice(&symbol);
            self.out.push_back((out.freeze(), None));
            self.repairs += 1;
        }
        self.sent.get_mut(&first).expect("active stripe").flight = Some(self.pn);
    }
    pub fn stripe(&mut self, payloads: &[Bytes], now: Instant) {
        if payloads.is_empty() {
            return;
        }
        if self.whole && self.wide && payloads.len() > WIDE {
            let lanes = payloads.len() / WIDE;
            let start = self.pn + 1;
            let empty = self.out.is_empty();
            // Keep every R1 group self-contained. Interleave only the emission
            // order, so even a pre-upgrade R1 decoder understands the frame.
            for group in payloads.chunks(WIDE) {
                self.stripe(group, now);
            }
            if empty && payloads.len().is_multiple_of(WIDE) && lanes <= MAX_LANES {
                let span = self.out.len() / lanes;
                self.interleaved_groups += lanes as u64;
                // Transpose lane-major to round-major in place. A compact
                // visited map avoids allocating a second queue per batch.
                let mut seen = [false; MAX_LANES * MAX_WIDE_FLIGHT];
                for origin in 0..self.out.len() {
                    let mut pos = origin;
                    while !seen[pos] {
                        seen[pos] = true;
                        pos = pos % span * lanes + pos / span;
                        if pos != origin {
                            self.out.swap(origin, pos);
                        }
                    }
                }
                // A later lane's first packet can arrive before the earlier
                // lane's last repair. Never treat that jump as a lost batch.
                let end = self.pn - span as u64 + WIDE as u64;
                self.pending_batch = Some((start, end));
                for (_, g) in self.sent.range_mut(start..) {
                    g.flight = Some(self.pn);
                    g.final_source = end;
                }
            }
            return;
        }
        let first = self.pn + 1;
        let k = payloads.len();
        let rto = self.rto();
        self.sent.insert(
            first,
            Sent {
                data: Vec::with_capacity(k),
                bytes: 0,
                at: now,
                due: now + rto,
                attempts: 0,
                flight: Some(first + k as u64 - 1),
                final_source: first + k as u64 - 1,
                held: (0, 0),
                missing: if self.selective {
                    const _: () = assert!(WIDE < 32);
                    debug_assert!(k <= WIDE);
                    (1u32 << k) - 1
                } else {
                    0
                },
            },
        );
        self.next_retry = Some(self.next_retry.map_or(now + rto, |t| t.min(now + rto)));
        for (i, payload) in payloads.iter().enumerate() {
            let mut out = self.head();
            out.extend_from_slice(payload);
            out.put_u8(packet::MEMBER);
            uv(&mut out, i as u64);
            uv(&mut out, i as u64);
            let bytes = out.freeze();
            self.bytes += bytes.len();
            let sent = self.sent.get_mut(&first).expect("active stripe");
            sent.bytes += bytes.len();
            sent.data.push(bytes.clone());
            self.out.push_back((bytes, None));
        }
        if self.fec {
            // A v2 stream packet consumes two repair symbols. Keep short
            // control tails cheap by sending one extra original instead.
            if k == 1 {
                if self.min_repairs > 0 || self.loss > 0.01 {
                    self.out
                        .push_back((self.sent[&first].data[0].clone(), None));
                    self.repairs += 1;
                }
            } else if self.whole && self.wide {
                // With k equal sources, r repairs suffice for the packet count
                // iff the kth delivery arrives within k + r sends. Sum the
                // negative-binomial mass by recurrence, once per ready group.
                // This is a target for independent erasures, not a guarantee
                // about code rank or correlated loss. Respect both old caps.
                let p = self.loss;
                let limit = if p >= 0.23 && k >= 6 {
                    k + 4
                } else {
                    (k + 2).div_ceil(2)
                };
                let mut term = (1.0 - p).powi(k as i32);
                let mut delivered = term;
                let mut count = 0;
                while delivered < 0.99 && count < limit {
                    term *= p * (k + count) as f64 / (count + 1) as f64;
                    delivered += term;
                    count += 1;
                }
                // A four-packet burst shared between two groups can cost
                // two symbols in each. Keep the reserve in the same pacer
                // budget, and never charge it to short tails.
                if k == WIDE && self.burst_until.is_some_and(|end| now < end) {
                    count += 2;
                }
                let count = count.max(self.min_repairs.div_ceil(2)).min(limit);
                self.append_parity(first, count);
            } else if self.wide {
                // At 235–260 ms per round trip a failed stripe is expensive.
                // Start near the measured 9% loss, then let delivery reports
                // move the estimate. Leave a 2.4-sigma margin for short bursts.
                let mean = k as f64 * self.loss;
                let tail = mean + 2.4 * (mean * (1. - self.loss)).sqrt();
                let packets = (tail / (1. - self.loss)).ceil() as usize;
                // fec-min is still expressed in legacy half-packet units.
                // The low-RTT route sometimes loses 45–55% of a flight.
                // Half a group's worth of redundancy cannot cover that.
                // Spend more of the *same* pacer budget on repairs only
                // above the existing path retirement threshold. Keep the
                // v2 decoder's 2*k+8 admission limit, including on R1.
                let limit = if self.loss >= 0.23 && k >= 6 {
                    2 * k + 8
                } else {
                    k + 2
                };
                let half = self.min_repairs.max(packets * 2).min(limit);
                self.append_parity(first, half);
            } else {
                // Include one standard deviation above the mean number of
                // lost sources, plus the expected loss of the repairs. Two
                // independent symbols are needed per missing packet.
                let mean = k as f64 * self.loss;
                let tail = mean + (mean * (1. - self.loss)).sqrt();
                let redundancy = 2 * (tail / (1. - self.loss)).ceil() as usize;
                self.append_parity(first, self.min_repairs.max(redundancy).min(k + 2));
            }
        }
    }
    pub fn rtt(&self) -> Duration {
        self.rtt
    }
    pub fn oldest(&self) -> Option<Instant> {
        self.sent.first_key_value().map(|(_, s)| s.at)
    }
    fn rto(&self) -> Duration {
        (self.rtt * 2 + Duration::from_millis(15))
            .clamp(Duration::from_millis(100), Duration::from_secs(3))
    }
    pub fn selective_ack(&mut self, t: &crate::sack::Report<'_>, now: Instant) -> io::Result<()> {
        if t.largest > self.pn {
            return Err(invalid("selective acknowledgement beyond sent data"));
        }
        if t.largest < self.previous.0 || t.next < self.previous.1 {
            return Ok(());
        }
        let mut sample = None;
        let mut next_retry: Option<Instant> = None;
        // Give reordered parity time to arrive before repairing a real hole.
        // This keeps a short RTT from turning ordinary jitter into a replay.
        let slack = (self.rtt / 12).clamp(Duration::from_millis(6), Duration::from_millis(24));
        self.sent.retain(|&first, g| {
            if first <= t.largest {
                if first + g.data.len() as u64 <= t.next {
                    g.missing = 0;
                } else {
                    let mut bits = g.missing;
                    while bits != 0 {
                        let i = bits.trailing_zeros();
                        if t.received(first + u64::from(i)) {
                            g.missing &= !(1 << i);
                        }
                        bits &= bits - 1;
                    }
                }
                if g.missing == 0 {
                    self.bytes -= g.bytes;
                    if g.attempts == 0
                        && self
                            .pending_batch
                            .is_none_or(|(_, end)| end != g.final_source)
                    {
                        sample = Some(now.saturating_duration_since(g.at));
                    }
                    return false;
                }
                if self.whole
                    && g.attempts == 0
                    && g.flight
                        .is_some_and(|n| self.previous.2 <= n && n < t.settled)
                {
                    // Four adjacent holes are unusual at 9% independent loss.
                    // Only arm after all the scheduled repairs have had a turn.
                    let pairs = g.missing & (g.missing >> 1);
                    if pairs & (pairs >> 2) != 0 {
                        self.burst_until = Some(now + (self.rtt * 4).min(Duration::from_secs(2)));
                    }
                }
                // A repeated quiet-tail ACK can settle the last data packet
                // even when the last repair itself was lost. Preserve the
                // reordering grace and resend just the remaining holes.
                if g.flight.is_some_and(|n| {
                    n < t.settled
                        || (self.wide
                            && g.attempts == 0
                            && t.settled == t.largest + 1
                            && g.final_source < t.settled)
                }) {
                    g.due = g.due.min(now + slack);
                }
            }
            next_retry = Some(next_retry.map_or(g.due, |d| d.min(g.due)));
            true
        });
        if let Some(d) = sample.filter(|_| t.largest > self.previous.0) {
            let d = d.clamp(Duration::from_millis(1), Duration::from_secs(3));
            if self.wide {
                // Only a fresh receipt for an unreplayed flight can inform
                // the base delay. The initial 250 ms estimate is synthetic.
                self.sampled_rtt = Some(self.sampled_rtt.map_or(d, |old| d.min(old)));
            }
            self.rtt = (self.rtt * 7 + d) / 8;
        }
        self.next_retry = next_retry;
        self.previous = (t.largest, t.next, t.settled);
        Ok(())
    }
    pub fn ack(&mut self, t: &Reports, now: Instant) -> io::Result<()> {
        if t.largest > self.pn {
            return Err(invalid("acknowledgement beyond sent data"));
        }
        if t.largest < self.previous.0 || t.next < self.previous.1 || t.settled < self.previous.2 {
            return Ok(());
        }
        let end = t.stripes.last().map_or(0, |x| x.0);
        let mut sample = None;
        let defer = self.rtt / 3;
        let mut next_retry: Option<Instant> = None;
        self.sent.retain(|&first, g| {
            let last = first + g.data.len() as u64 - 1;
            if first > t.largest {
                next_retry = Some(next_retry.map_or(g.due, |t| t.min(g.due)));
                return true;
            }
            let named = t
                .stripes
                .binary_search_by_key(&first, |x| x.0)
                .ok()
                .map(|i| t.stripes[i].1);
            let full = last < t.next
                || matches!(named, Some(None))
                || matches!(named,Some(Some((n,_))) if n>=g.data.len());
            if full {
                self.bytes = self.bytes.saturating_sub(g.bytes);
                if g.attempts == 0 {
                    sample = Some(now.saturating_duration_since(g.at));
                }
                false
            } else {
                if !t.more || first <= end {
                    let (members, repairs) = named.flatten().unwrap_or_default();
                    let prefix = t.next.saturating_sub(first) as usize;
                    g.held = (g.held.0.max(members).max(prefix), g.held.1.max(repairs));
                    if g.flight.is_some_and(|n| n < t.settled) {
                        g.due = g.due.min(now + defer.min(Duration::from_millis(35)));
                    }
                }
                next_retry = Some(next_retry.map_or(g.due, |t| t.min(g.due)));
                true
            }
        });
        if let Some(d) = sample.filter(|_| t.largest > self.previous.0) {
            self.rtt =
                (self.rtt * 7 + d.clamp(Duration::from_millis(1), Duration::from_secs(3))) / 8;
        }
        self.next_retry = next_retry;
        self.previous = (t.largest, t.next, t.settled);
        // A truncated TALLY may spend all its slots on acknowledged
        // stripes. Carry the new watermark even when no data follows.
        if t.more
            && self.out.is_empty()
            && let (Some((named, _)), Some((oldest, _))) =
                (t.stripes.first(), self.sent.first_key_value())
            && named < oldest
            && self
                .ping
                .is_none_or(|(pn, due)| pn <= t.largest || now >= due)
        {
            self.disposable(&[packet::PING], None);
            self.ping = Some((self.pn, now + self.rtt));
        }
        Ok(())
    }
    pub fn deadline(&self, now: Instant) -> Option<Instant> {
        if self.out.len() < RETRY_BATCH {
            return self.next_retry;
        }
        // Large batches must not hide a blocked head behind bulk payloads.
        // Do not admit another batch of retries into a full send queue.
        if self.whole
            && let Some(until) = self.burst_until
            && now < until
            && let Some((_, g)) = self.sent.first_key_value()
            && g.due <= until
        {
            return Some(g.due);
        }
        None
    }
    pub fn retry(&mut self, now: Instant) -> io::Result<()> {
        if self.deadline(now).is_none_or(|t| t > now) {
            return Ok(());
        }
        // Release the event loop between large retry batches. A peer that
        // disappears must not retain queued payloads indefinitely.
        let due: Vec<_> = self
            .sent
            .iter()
            .filter(|(_, g)| g.due <= now)
            .map(|(&s, _)| s)
            .take(if self.out.len() >= RETRY_BATCH { 1 } else { 4 })
            .collect();
        let rto = self.rto();
        let oldest = self.sent.first_key_value().map(|(&pn, _)| pn);
        let quiet = self.sent.len() == 1;
        for first in due {
            let Some(g) = self.sent.get_mut(&first) else {
                continue;
            };
            if g.attempts >= 9 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Tsubasa stream not acknowledged",
                ));
            }
            if self.selective {
                g.attempts += 1;
                // Protect only the head on long paths. Cap early help at
                // two attempts so silence still enters normal RTO backoff.
                let rescue = self.whole
                    && oldest == Some(first)
                    && self.rtt >= Duration::from_millis(80)
                    && g.attempts <= 2
                    && (quiet || g.attempts == 2 || self.burst_until.is_some_and(|end| now < end));
                // A replay reuses the original inner number. Only a SACK
                // that has settled a NEW number sent after this replay can
                // shorten the timer. Duplicates of the previous report,
                // including a quiet-tail report, cannot keep firing it.
                let queued = self.out.len();
                let promote = self.whole
                    && oldest == Some(first)
                    && queued != 0
                    && self.out.iter().all(|(_, d)| d.is_none());
                // With ready bulk, the first never-emitted number behind
                // the replay already solicits fresh feedback. Advancing a
                // new high-numbered ping past it could make the SACK call
                // a whole unsent batch lost. Reuse that existing witness.
                let witness = if promote {
                    self.out
                        .iter()
                        .filter_map(|(p, _)| packet::Reader(p).uv().ok())
                        .find(|&n| n > self.emitted)
                } else {
                    None
                };
                g.flight = self.wide.then_some(witness.unwrap_or(self.pn + 1));
                // Reuse inner packet numbers only. Every emission still gets
                // a fresh authenticated outer packet. Wait at least an RTT
                // for the receipt and back off on sustained silence.
                let shift = g.attempts.saturating_sub(3).min(3);
                g.due = now
                    + ((self.rtt + self.rtt / 2 + Duration::from_millis(24))
                        .max(Duration::from_millis(90))
                        * (1u32 << shift))
                        .min(Duration::from_secs(4));
                let mut bits = g.missing;
                // An isolated final hole cannot count on more application
                // packets to outlast a loss burst. Reuse the three existing
                // copy deadlines only for one or two missing originals.
                let tail = rescue && quiet && g.missing.count_ones() <= 2;
                while bits != 0 {
                    let i = bits.trailing_zeros() as usize;
                    self.out.push_back((g.data[i].clone(), None));
                    self.retries += 1;
                    // On a slow path, losing the first replay can block a
                    // whole stream for several backoff periods. Give just
                    // these missing packets a spaced, expiring second chance.
                    // Never evict queued UDP or bypass the normal pacer.
                    if self.wide
                        && self.rtt >= Duration::from_millis(80)
                        && (g.attempts > 1
                            || self.loss >= 0.16
                            || tail
                            || (rescue && g.data.len() == 1))
                    {
                        let count = if tail {
                            COPY_DELAYS_MS.len()
                        } else if g.attempts > 1 && self.loss >= 0.23 {
                            2
                        } else {
                            1
                        };
                        for (q, ms) in self.copies.iter_mut().zip(COPY_DELAYS_MS).take(count) {
                            if q.len() < COPY_QUEUE {
                                q.push_back((
                                    now + Duration::from_millis(ms),
                                    Datagram {
                                        expires: now + crate::stream::DATAGRAM_AGE,
                                        number: first + i as u64,
                                        extra: 0,
                                    },
                                    g.data[i].clone(),
                                ));
                                self.repairs += 1;
                            }
                        }
                    }
                    bits &= bits - 1;
                }
                // A replay retains its inner number. A fresh repair or ping
                // elicits new feedback if the last original was lost again.
                // Never exceed the selective receipt map.
                if witness.is_none() && rescue && self.pn - first + 2 < crate::sack::FLIGHT {
                    if g.data.len() == 1 {
                        self.disposable(&[packet::PING], None);
                    } else {
                        let equations = if g.attempts == 1 { 1 } else { 2 };
                        self.append_parity(first, equations);
                    }
                } else if witness.is_none()
                    && self.wide
                    && oldest == Some(first)
                    && g.attempts >= 2
                    && self.loss >= 0.16
                    && g.data.len() > 1
                    && self.pn - first + 4 < crate::sack::FLIGHT
                {
                    self.append_parity(first, if self.whole { 2 } else { 4 });
                }
                // Move the complete recovery turn, including its feedback
                // marker, ahead of bulk data. Never displace expiring UDP.
                if promote {
                    self.out.rotate_right(self.out.len() - queued);
                }
                continue;
            }
            g.attempts += 1;
            g.due = now + (rto * (1u32 << g.attempts.min(3))).min(Duration::from_secs(4));
            let (held, parity) = g.held;
            let missing = g.data.len().saturating_sub(held);
            // A packet needs two symbols. Allow for loss during the retry
            // and at least one spare equation in case of rank deficiency.
            let need = (2 * missing).saturating_sub(parity);
            let count = ((need as f64 / (1. - self.loss)).ceil() as usize).max(need + 1);
            if self.fec && g.data.len() > 1 && g.attempts % 2 == 1 && count < 2 * g.data.len() {
                self.append_parity(first, count);
            } else {
                g.flight = None;
                // next identifies the first gap in a contiguous local
                // stripe. With only one missing, its position is exact.
                let next = self.previous.1;
                let start = next.saturating_sub(first).min(g.data.len() as u64) as usize;
                let mut retry = &g.data[start..];
                if next >= first && missing == 1 {
                    retry = &retry[..1];
                }
                self.retries += retry.len() as u64;
                self.out.extend(retry.iter().cloned().map(|p| (p, None)));
            }
        }
        self.next_retry = self.sent.values().map(|s| s.due).min();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selective_receipts_replay_only_two_holes_across_more_than_32_stripes() {
        let mut tx = Transmit::new(2 << 20, false, 0);
        tx.enable_selective();
        let mut rx = Receive::new(2 << 20);
        rx.enable_selective();
        let now = Instant::now();
        let group = vec![Bytes::from_static(&[packet::PING]); BLOCK];
        for _ in 0..48 {
            tx.stripe(&group, now);
        }
        let holes = [3, 41 * BLOCK as u64 + 2];
        let mut missed = Vec::new();
        while let Some((p, _)) = tx.out.pop_front() {
            let mut r = packet::Reader(&p);
            let pn = r.uv().unwrap();
            let below = r.uv().unwrap();
            if holes.contains(&pn) {
                missed.push(p);
                continue;
            }
            assert!(rx.record_packet(pn, below, now, r.0).unwrap());
        }
        let at = now + Duration::from_millis(180);
        let b = rx.report(at).unwrap();
        assert!(b.len() < 128);
        let mut outer = packet::Reader(&b[1..]);
        let mut r = packet::Reader(outer.sized().unwrap());
        assert_eq!(r.byte().unwrap(), crate::sack::FRAME);
        tx.selective_ack(&crate::sack::Report::parse(&mut r).unwrap(), at)
            .unwrap();
        assert_eq!(tx.sent.len(), 2);
        tx.retry(at + Duration::from_millis(40)).unwrap();
        assert_eq!(
            tx.out.into_iter().map(|(p, _)| p).collect::<Vec<_>>(),
            missed
        );
    }

    #[test]
    fn excess_symbols_coalesce_but_a_late_probe_gets_an_immediate_ack() {
        let now = Instant::now();
        let mut rx = Receive::new(1 << 20);
        rx.record_packet(1, 0, now, &[]).unwrap();
        rx.member(1, 0, Bytes::from_static(b"x"), now).unwrap();
        rx.record_packet(2, 1, now, &[]).unwrap();
        rx.repair(1, 0, 1, 200, &[0, 0, 0], now).unwrap();
        assert!(rx.report(now).is_some());
        rx.record_packet(3, 2, now, &[]).unwrap();
        rx.repair(1, 0, 1, 300, &[0, 0, 0], now).unwrap();
        assert!(rx.report(now).is_none());
        assert!(rx.report(now + ACK_WAIT).is_some());
        let later = now + Duration::from_secs(1);
        rx.record_packet(4, 3, later, &[]).unwrap();
        rx.repair(1, 0, 1, 400, &[0, 0, 0], later).unwrap();
        assert!(rx.report(later).is_some());
        assert!(rx.sets.is_empty());
    }

    #[test]
    fn budget_drops_later_data_before_ack_and_reserves_space_for_the_gap() {
        let now = Instant::now();
        let mut rx = Receive::new(50);
        assert!(
            rx.record_packet(2, 1, now, &[packet::MEMBER, 1, 1])
                .unwrap()
        );
        rx.member(1, 1, Bytes::from(vec![0; 100]), now).unwrap();
        assert!(
            !rx.record_packet(3, 2, now, &[packet::MEMBER, 0, 0])
                .unwrap()
        );
        assert_eq!((rx.largest, rx.next, rx.stored), (2, 1, 100));
        assert!(
            rx.record_packet(1, 0, now, &[packet::MEMBER, 0, 0])
                .unwrap()
        );
        rx.member(1, 0, Bytes::from(vec![0; 100]), now).unwrap();
        assert_eq!((rx.largest, rx.next, rx.stored), (2, 3, 200));
        assert!(
            rx.record_packet(3, 0, now, &[packet::MEMBER, 0, 0])
                .unwrap()
        );
        assert_eq!((rx.next, rx.stored), (4, 0));
    }

    #[test]
    fn full_size_stripe_recovers_more_than_twenty_lost_packets() {
        let now = Instant::now();
        let mut rx = Receive::new(1 << 20);
        let mut tx = Transmit::new(1 << 20, false, 0);
        tx.stripe(&vec![Bytes::from_static(b"payload"); packet::MAX_K], now);
        let stripe = &tx.sent[&1];
        let src = stripe.symbols();
        let lost = 26;
        for (index, packet) in stripe.data.iter().enumerate().skip(lost) {
            let pn = index as u64 + 1;
            rx.record_packet(pn, pn - 1, now, &[]).unwrap();
            rx.member(1, index, packet.clone(), now).unwrap();
        }
        let mut rebuilt = Vec::new();
        for i in 0..2 * lost + 2 {
            let seed = (i + 1) as u32 * 12347;
            let coded = fec::repair(&src, seed, Format::Stream);
            let pn = (packet::MAX_K + i + 1) as u64;
            rx.record_packet(pn, pn - 1, now, &[]).unwrap();
            rebuilt = rx
                .repair(
                    1,
                    (packet::MAX_K - 1) as u64,
                    packet::MAX_K,
                    seed,
                    &coded,
                    now,
                )
                .unwrap();
            if !rebuilt.is_empty() {
                break;
            }
        }
        assert_eq!(rebuilt, stripe.data[..lost]);
        assert_eq!(rx.stored, 0);
        assert_eq!(rx.recovered, lost as u64);
    }

    #[test]
    fn cumulative_ack_retires_uncoded_stripes_even_with_old_watermark() {
        let now = Instant::now();
        let mut rx = Receive::new(1 << 20);
        for n in 1..=80 {
            assert!(rx.record_packet(n, n - 1, now, &[]).unwrap());
            rx.member(n, 0, Bytes::from_static(b"x"), now).unwrap();
        }
        // A missing packet followed by a partial group and a quiet sender.
        assert!(rx.record_packet(82, 81, now, &[]).unwrap());
        rx.member(81, 1, Bytes::from_static(b"x"), now).unwrap();
        let wire = rx.report(now).unwrap();
        let mut r = packet::Reader(&wire[1..]);
        let mut body = packet::Reader(&r.sized().unwrap()[1..]);
        let t = Reports::parse(&mut body).unwrap();
        assert_eq!(t.next, 81);
        assert_eq!(t.stripes, vec![(81, Some((1, 0)))]);
        assert!(!t.more);
        assert_eq!(rx.stored, 1);
        rx.repair(1, 0, 1, 400, &[1, 2, 3], now).unwrap();
        assert_eq!(rx.stored, 1);
    }

    #[test]
    fn idle_ack_settles_tail_and_repeats_only_a_bounded_number_of_times() {
        let now = Instant::now();
        let mut rx = Receive::new(1 << 20);
        rx.record_packet(2, 1, now, &[]).unwrap();
        rx.report(now).unwrap(); // lost
        let wire = rx.report(now + Duration::from_millis(20)).unwrap();
        let mut r = packet::Reader(&wire[1..]);
        let mut body = packet::Reader(&r.sized().unwrap()[1..]);
        let t = Reports::parse(&mut body).unwrap();
        assert_eq!((t.next, t.largest, t.settled), (1, 2, 3));
        for i in 1..=3 {
            rx.report(now + Duration::from_secs(i));
        }
        assert!(rx.deadline().is_none());
        let later = now + Duration::from_secs(4);
        assert!(!rx.record_packet(2, 1, later, &[]).unwrap());
        assert_eq!(rx.deadline(), Some(later));
    }

    #[test]
    fn truncated_report_needs_fresh_watermark_without_spurious_fast_retry() {
        let now = Instant::now();
        let mut tx = Transmit::new(1 << 20, false, 0);
        for _ in 0..=packet::MAX_STRIPES {
            tx.stripe(&[Bytes::from_static(b"x")], now);
        }
        tx.out.clear();
        let initial = tx.deadline(now);
        let end = tx.pn;
        tx.ack(
            &Reports {
                largest: end,
                settled: end + 1,
                next: 1,
                stripes: (1..end).map(|i| (i, None)).collect(),
                more: true,
            },
            now,
        )
        .unwrap();
        assert_eq!(tx.deadline(now), initial);
        assert_eq!(tx.sent.len(), 1);
        let (ping, _) = tx.out.pop_front().unwrap();
        let mut r = packet::Reader(&ping);
        assert_eq!(r.uv().unwrap(), end + 1);
        assert_eq!(r.uv().unwrap(), 1);
        assert_eq!(r.byte().unwrap(), packet::PING);
    }

    #[test]
    fn uncoded_single_gap_replays_only_the_missing_member() {
        let now = Instant::now();
        let mut tx = Transmit::new(1 << 20, false, 0);
        tx.stripe(&vec![Bytes::from_static(b"x"); BLOCK], now);
        let missing = tx.out[4].clone();
        tx.out.clear();
        tx.ack(
            &Reports {
                largest: tx.pn,
                settled: tx.pn + 1,
                next: 5,
                stripes: vec![(1, Some((BLOCK - 1, 0)))],
                more: false,
            },
            now,
        )
        .unwrap();
        tx.retry(tx.deadline(now).unwrap()).unwrap();
        assert_eq!(tx.out.len(), 1);
        assert_eq!(tx.out[0], missing);
        assert_eq!(tx.retries, 1);
    }

    #[test]
    fn retry_uses_reported_symbol_deficit_without_waiting_a_second_rto() {
        let now = Instant::now();
        let mut tx = Transmit::new(1 << 20, true, 2);
        tx.stripe(&vec![Bytes::from_static(b"x"); BLOCK], now);
        tx.out.clear();
        tx.ack(
            &Reports {
                largest: tx.pn,
                settled: tx.pn + 1,
                next: 1,
                stripes: vec![(1, Some((BLOCK - 4, 1)))],
                more: false,
            },
            now,
        )
        .unwrap();
        tx.retry(tx.deadline(now).unwrap()).unwrap();
        // Four missing packets require eight independent halves, one held.
        assert!(tx.out.len() >= 7);
        assert!(tx.out.len() < BLOCK);
        for (b, _) in &tx.out {
            let mut r = packet::Reader(b);
            r.uv().unwrap();
            r.uv().unwrap();
            assert_eq!(r.byte().unwrap(), packet::REPAIR);
        }
    }
}

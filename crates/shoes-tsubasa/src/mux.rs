//! Per-peer stream state. All wire ordering lives on the session task.
use crate::{
    Config, Incoming, invalid,
    packet::{self, Frame, Reader, Reports, uv},
    stream::{DATAGRAM_QUEUE, Pipe, Stream},
    stripes::{BLOCK, MAX_LANES, Receive, Transmit},
};
use bytes::{BufMut, Bytes, BytesMut};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Notify, mpsc, oneshot};

pub(crate) struct Open {
    pub target: String,
    pub udp: bool,
    pub reply: oneshot::Sender<io::Result<Stream>>,
}

// A v2 sender is allowed to start at the protocol defaults before the
// receiver's WINDOWS announcement reaches it.
const PEER_STREAM: u64 = 8 << 20;
const PEER_CONN: u64 = 32 << 20;
const MAX_GAPS: usize = 1024;

struct Flow {
    pipe: Option<Arc<Pipe>>,
    send: u64,
    recv: u64,
    high: u64,
    consumed: u64,
    remote_fin: Option<u64>,
    fin: bool,
    // Keep each contiguous run together. A single hole at high bandwidth
    // must not consume a map entry for every packet arriving after it.
    gaps: BTreeMap<u64, BytesMut>,
    peer_credit: u64,
    our_credit: u64,
    created: Instant,
    draining: Option<Instant>,
    pending_udp: VecDeque<Bytes>,
}
impl Flow {
    fn new(credit: u64, window: u64) -> Self {
        Self {
            pipe: None,
            send: 0,
            recv: 0,
            high: 0,
            consumed: 0,
            remote_fin: None,
            fin: false,
            gaps: BTreeMap::new(),
            peer_credit: credit,
            our_credit: window,
            created: Instant::now(),
            draining: None,
            pending_udp: VecDeque::new(),
        }
    }
    fn deliver(&mut self) {
        let Some(pipe) = &self.pipe else { return };
        let mut state = pipe.state.lock();
        if pipe.udp {
            state.datagrams_in.append(&mut self.pending_udp);
        }
        while let Some((&off, _)) = self.gaps.first_key_value() {
            if off > self.recv {
                break;
            }
            let (_, data) = self.gaps.pop_first().unwrap();
            let start = (self.recv - off) as usize;
            if start < data.len() {
                if !state.detached {
                    state.input.extend_from_slice(&data[start..]);
                }
                self.recv = off + data.len() as u64;
            }
        }
        if self.remote_fin == Some(self.recv) {
            state.recv_fin = true;
        }
        let wake = if state.recv_fin || !state.input.is_empty() || !state.datagrams_in.is_empty() {
            state.reader.take()
        } else {
            None
        };
        drop(state);
        if let Some(w) = wake {
            w.wake();
        }
    }
    fn insert_run(&mut self, mut off: u64, mut b: &[u8]) -> io::Result<()> {
        if off < self.recv {
            b = &b[(self.recv - off) as usize..];
            off = self.recv;
        }
        let end = off + b.len() as u64;
        let base = if let Some((&start, prev)) = self.gaps.range_mut(..=off).next_back()
            && start + prev.len() as u64 >= off
        {
            let overlap = (start + prev.len() as u64 - off) as usize;
            if overlap >= b.len() {
                return Ok(());
            }
            prev.extend_from_slice(&b[overlap..]);
            start
        } else {
            if self.gaps.len() >= MAX_GAPS
                && off != self.recv
                && self.gaps.range(off..=end).next().is_none()
            {
                return Err(invalid("too many disjoint Tsubasa byte ranges"));
            }
            self.gaps.insert(off, BytesMut::from(b));
            off
        };
        // A repair may bridge two runs or cover a whole previously queued run.
        while let Some((&start, _)) = self.gaps.range(base + 1..=end).next() {
            let next = self.gaps.remove(&start).expect("queued range");
            let overlap = (end - start) as usize;
            if overlap < next.len() {
                self.gaps
                    .get_mut(&base)
                    .expect("merged range")
                    .extend_from_slice(&next[overlap..]);
                break;
            }
        }
        Ok(())
    }
    fn data(&mut self, off: u64, fin: bool, b: &[u8]) -> io::Result<u64> {
        let end = off
            .checked_add(b.len() as u64)
            .ok_or_else(|| invalid("offset overflow"))?;
        if end > self.our_credit.max(PEER_STREAM)
            || self
                .remote_fin
                .is_some_and(|e| end > e || (fin && e != end))
            || (fin && end < self.high)
        {
            return Err(invalid("bad flow credit or FIN offset"));
        }
        if fin {
            self.remote_fin = Some(end);
        }
        let increment = end.saturating_sub(self.high);
        self.high = self.high.max(end);
        if off == self.recv
            && self.gaps.is_empty()
            && let Some(pipe) = &self.pipe
        {
            // In order, the common path does not allocate a map node or an
            // intermediate copy. Publish the FIN with the last bytes.
            let mut state = pipe.state.lock();
            if !state.detached {
                state.input.extend_from_slice(b);
            }
            self.recv = end;
            if self.remote_fin == Some(end) {
                state.recv_fin = true;
            }
            let wake = state.reader.take();
            drop(state);
            if let Some(w) = wake {
                w.wake();
            }
            return Ok(increment);
        }
        if end > self.recv && !b.is_empty() {
            self.insert_run(off, b)?;
        }
        if off <= self.recv || self.remote_fin == Some(self.recv) {
            self.deliver();
        }
        Ok(increment)
    }
    fn datagram(&mut self, b: &[u8]) -> bool {
        if let Some(pipe) = &self.pipe {
            if !pipe.udp {
                return false;
            }
            let mut state = pipe.state.lock();
            if state.datagrams_in.len() >= DATAGRAM_QUEUE {
                return false;
            }
            state.datagrams_in.push_back(Bytes::copy_from_slice(b));
            let wake = state.reader.take();
            drop(state);
            if let Some(w) = wake {
                w.wake();
            }
        } else if self.pending_udp.len() < DATAGRAM_QUEUE {
            self.pending_udp.push_back(Bytes::copy_from_slice(b));
        } else {
            return false;
        }
        true
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        if let Some(pipe) = &self.pipe {
            pipe.fail(io::ErrorKind::ConnectionReset);
        }
    }
}

pub(crate) struct Mux {
    peer: SocketAddr,
    cfg: Config,
    accept: Option<mpsc::Sender<Incoming>>,
    pub token: Option<u32>,
    next_id: u64,
    streams: BTreeMap<u64, Flow>,
    // Keep just the final receive high-water mark and previously advertised
    // credit. Data already in flight after RESET still consumes peer credit.
    retired: BTreeMap<u64, (u64, u64)>,
    floor: u64,
    conn_sent: u64,
    pub useful_bytes: u64,
    conn_high: u64,
    conn_read: u64,
    conn_credit: u64,
    peer_limit: u64,
    peer_window: u64,
    cursor: u64,
    controls: VecDeque<Bytes>,
    rx: Receive,
    pub tx: Transmit,
    pub notify: Arc<Notify>,
    max_packet: usize,
    started: bool,
    writable: bool,
}

impl Mux {
    pub fn new(
        peer: SocketAddr,
        cfg: &Config,
        accept: Option<mpsc::Sender<Incoming>>,
        max_packet: usize,
    ) -> Self {
        let token = accept.is_none().then(|| rand::random::<u32>().max(1));
        let mut rx = Receive::new(cfg.conn_window);
        let mut tx = Transmit::new(cfg.conn_window.min(8 << 20), cfg.fec, cfg.fec_min);
        if cfg.selective_ack {
            rx.enable_selective();
            tx.enable_selective();
            rx.whole = cfg.packet_fec;
            tx.whole = cfg.packet_fec;
        }
        Self {
            peer,
            cfg: cfg.clone(),
            accept,
            token,
            next_id: 1,
            streams: BTreeMap::new(),
            retired: BTreeMap::new(),
            floor: 0,
            conn_sent: 0,
            useful_bytes: 0,
            conn_high: 0,
            conn_read: 0,
            conn_credit: cfg.conn_window as u64,
            peer_limit: PEER_CONN,
            peer_window: PEER_STREAM,
            cursor: 0,
            controls: VecDeque::new(),
            rx,
            tx,
            notify: Arc::new(Notify::new()),
            max_packet,
            started: false,
            writable: false,
        }
    }
    fn start(&mut self) {
        if self.started {
            return;
        }
        self.started = true;
        let mut frame = BytesMut::new();
        frame.put_u8(packet::WINDOWS);
        uv(&mut frame, self.cfg.stream_window() as u64);
        uv(&mut frame, self.cfg.conn_window as u64);
        self.controls.push_back(frame.freeze());
    }
    pub fn open(&mut self, request: Open) {
        if request.reply.is_closed() {
            return;
        }
        let target = if request.udp {
            format!("udp:{}", request.target)
        } else {
            request.target
        };
        if target.len() > 255
            || target.is_empty()
            || target.chars().any(char::is_control)
            || (!request.udp && target.starts_with("udp:"))
        {
            let _ = request
                .reply
                .send(Err(invalid("invalid Tsubasa destination")));
            return;
        }
        if (request.udp && !self.cfg.udp)
            || self.streams.len() >= self.cfg.max_streams
            || self.next_id >= 1 << 60
        {
            let _ = request.reply.send(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Tsubasa flow disabled or at capacity",
            )));
            return;
        }
        self.start();
        let id = self.next_id;
        self.next_id += 2;
        let mut entry = Flow::new(self.peer_window, self.cfg.stream_window() as u64);
        let (pipe, stream) = Pipe::pair(
            &self.notify,
            self.cfg.send_buffer,
            request.udp,
            self.max_packet,
        );
        if request.reply.send(Ok(stream)).is_err() {
            return;
        }
        entry.pipe = Some(pipe);
        self.streams.insert(id, entry);
        let mut msg = BytesMut::with_capacity(target.len() + 14);
        msg.put_u8(packet::OPEN);
        uv(&mut msg, id);
        msg.put_u8(target.len() as u8);
        msg.extend_from_slice(target.as_bytes());
        self.controls.push_back(msg.freeze());
    }
    fn entry(&mut self, id: u64) -> io::Result<Option<&mut Flow>> {
        if id >= (1 << 60) {
            return Err(invalid("stream id limit"));
        }
        if !self.streams.contains_key(&id) {
            if self.accept.is_none()
                || id.is_multiple_of(2)
                || self.retired.contains_key(&id)
                || id <= self.floor
            {
                return Ok(None);
            }
            if self.streams.len() >= self.cfg.max_streams {
                self.retire(id, true);
                return Ok(None);
            }
            self.streams.insert(
                id,
                Flow::new(self.peer_window, self.cfg.stream_window() as u64),
            );
        }
        Ok(self.streams.get_mut(&id))
    }
    fn retire(&mut self, id: u64, reset: bool) {
        if self.retired.contains_key(&id) {
            return;
        }
        let counters = if let Some(s) = self.streams.remove(&id) {
            self.conn_read += s.high - s.consumed;
            (s.high, s.our_credit.max(PEER_STREAM))
        } else {
            (0, PEER_STREAM)
        };
        self.retired.insert(id, counters);
        self.return_credit();
        if reset {
            let mut msg = BytesMut::with_capacity(12);
            msg.put_u8(packet::RESET);
            uv(&mut msg, id);
            msg.put_u8(1);
            self.controls.push_back(msg.freeze());
        }
        while self.retired.len() > 4096 {
            self.floor = self.floor.max(self.retired.pop_first().unwrap().0);
        }
    }
    fn inbound(&mut self, id: u64, dest: &str) -> io::Result<()> {
        let Some(tx) = self.accept.clone() else {
            return Err(invalid("server initiated an unexpected stream"));
        };
        if id.is_multiple_of(2) {
            return Err(invalid("invalid initiator id"));
        }
        let udp = dest.starts_with("udp:");
        let target = dest.strip_prefix("udp:").unwrap_or(dest);
        if udp && !self.cfg.udp || target.is_empty() {
            self.retire(id, true);
            return Ok(());
        }
        let peer = self.peer;
        let notify = Arc::clone(&self.notify);
        let cap = self.cfg.send_buffer;
        let packet_size = self.max_packet;
        let Some(s) = self.entry(id)? else {
            return Ok(());
        };
        if s.pipe.is_some() {
            return Ok(());
        }
        let (pipe, stream) = Pipe::pair(&notify, cap, udp, packet_size);
        s.pipe = Some(pipe);
        s.deliver();
        if tx
            .try_send(Incoming {
                peer,
                target: target.to_owned(),
                stream,
            })
            .is_err()
        {
            self.retire(id, true);
        }
        Ok(())
    }
    fn frame(&mut self, frame: Frame<'_>) -> io::Result<()> {
        match frame {
            Frame::Open(id, addr) => self.inbound(id, addr)?,
            Frame::Data(id, off, fin, b) => {
                if let Some((high, limit)) = self.retired.get_mut(&id) {
                    let end = off
                        .checked_add(b.len() as u64)
                        .filter(|&n| n <= *limit)
                        .ok_or_else(|| invalid("retired stream credit exceeded"))?;
                    let inc = end.saturating_sub(*high);
                    *high = (*high).max(end);
                    self.conn_high += inc;
                    if self.conn_high > self.conn_credit.max(PEER_CONN) {
                        return Err(invalid("connection window exceeded"));
                    }
                    self.conn_read += inc;
                    self.return_credit();
                } else {
                    let client = self.accept.is_none();
                    if let Some(s) = self.entry(id)? {
                        let old = s.recv;
                        let inc = s.data(off, fin, b)?;
                        let useful = s.recv - old;
                        let cancel = client && s.draining.is_some() && s.high != 0;
                        self.useful_bytes = self.useful_bytes.saturating_add(useful);
                        self.conn_high += inc;
                        if self.conn_high > self.conn_credit.max(PEER_CONN) {
                            return Err(invalid("connection window exceeded"));
                        }
                        if cancel {
                            self.retire(id, true);
                        }
                    }
                }
            }
            Frame::Datagram(id, data) => {
                if let Some(s) = self.entry(id)?
                    && s.datagram(data)
                {
                    self.useful_bytes = self.useful_bytes.saturating_add(data.len() as u64);
                }
            }
            Frame::Reset(id, code) => {
                if let Some(s) = self.streams.get(&id)
                    && let Some(pipe) = &s.pipe
                {
                    pipe.fail(if code == 1 {
                        io::ErrorKind::ConnectionRefused
                    } else {
                        io::ErrorKind::ConnectionReset
                    });
                }
                self.retire(id, false);
            }
            Frame::Windows(stream, conn) => {
                self.writable = true;
                if stream == 0 || conn == 0 {
                    return Err(invalid("zero window"));
                }
                let old = self.peer_window;
                self.peer_window = stream;
                if self.peer_limit == PEER_CONN {
                    self.peer_limit = conn;
                }
                for flow in self.streams.values_mut() {
                    if flow.peer_credit == old {
                        flow.peer_credit = stream;
                    }
                }
            }
            Frame::Max(0, limit) => {
                self.peer_limit = self.peer_limit.max(limit);
                self.writable = true;
            }
            Frame::Max(id, limit) => {
                if let Some(s) = self.streams.get_mut(&id) {
                    s.peer_credit = s.peer_credit.max(limit);
                    self.writable = true;
                }
            }
            Frame::AckFreq(seq, every, delay) => self.rx.frequency(seq, every, delay),
            _ => {}
        }
        Ok(())
    }

    pub fn receive(&mut self, token: u32, b: &[u8], now: Instant) -> io::Result<()> {
        if b.is_empty() {
            return Err(invalid("empty Tsubasa stream packet"));
        }
        if let Some(current) = self.token {
            if current != token {
                return Ok(());
            }
        } else {
            self.token = Some(token);
            self.start();
        }
        let mut r = Reader(b);
        if b[0] == 0 {
            r.byte()?;
            let mut reports = Reader(r.sized()?);
            while !reports.0.is_empty() {
                match reports.byte()? {
                    packet::TALLY if !self.cfg.selective_ack => {
                        self.tx.ack(&Reports::parse(&mut reports)?, now)?;
                    }
                    crate::sack::FRAME if self.cfg.selective_ack => self
                        .tx
                        .selective_ack(&crate::sack::Report::parse(&mut reports)?, now)?,
                    packet::GONE => return Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                    _ => return Err(invalid("unexpected Tsubasa stream report")),
                }
            }
        }
        if !r.0.is_empty() {
            self.own(r.0, now, false)?;
        }
        if self.controls.len() > 2 * self.cfg.max_streams + 128 {
            return Err(invalid("control queue overflow"));
        }
        Ok(())
    }
    fn own(&mut self, body: &[u8], now: Instant, rebuilt: bool) -> io::Result<()> {
        let mut r = Reader(body);
        let pn = r.uv()?;
        let below = r.uv()?;
        // A rebuilt member is already accounted for by its complete stripe.
        if !self
            .rx
            .record_packet(pn, below, now, if rebuilt { &[] } else { r.0 })?
        {
            return Ok(());
        }
        let mut recovered = Vec::new();
        while !r.0.is_empty() {
            match Frame::parse(&mut r)? {
                Frame::Member(ix, back) => {
                    if back >= pn
                        || (self.rx.whole && (ix >= crate::stripes::WIDE || back != ix as u64))
                    {
                        return Err(invalid("bad stripe back-pointer"));
                    }
                    if !rebuilt {
                        recovered =
                            self.rx
                                .member(pn - back, ix, Bytes::copy_from_slice(body), now)?;
                    }
                }
                Frame::Repair(first, span, k, seed, symbol, whole) => {
                    if rebuilt || whole != self.rx.whole || first + span >= pn || !r.0.is_empty() {
                        return Err(invalid("bad repair position"));
                    }
                    recovered = self.rx.repair(first, span, k, seed, symbol, now)?;
                }
                f => self.frame(f)?,
            }
        }
        for previous in recovered {
            self.own(&previous, now, true)?;
        }
        Ok(())
    }

    pub fn maintain(&mut self, now: Instant) {
        self.writable = true;
        let mut retire = Vec::new();
        let step = self.cfg.stream_window() as u64;
        for (&id, s) in &mut self.streams {
            let Some(pipe) = &s.pipe else {
                if now.saturating_duration_since(s.created) > Duration::from_secs(10) {
                    retire.push((id, true));
                }
                continue;
            };
            let state = pipe.state.lock();
            if state.consumed > s.consumed {
                self.conn_read += state.consumed - s.consumed;
                s.consumed = state.consumed;
                if s.consumed + step / 2 >= s.our_credit && s.remote_fin.is_none() {
                    s.our_credit = s.consumed + step;
                    self.controls.push_back(window(id, s.our_credit));
                }
            }
            if state.detached {
                // An application that shut down writes may still read the
                // whole response. Only resetting after Drop preserves that
                // half-close while freeing an abandoned video immediately.
                if !state.recv_fin && (!state.sent_fin || (self.accept.is_none() && s.high > 0)) {
                    retire.push((id, true));
                } else if s.fin && state.recv_fin {
                    retire.push((id, false));
                } else if now.saturating_duration_since(*s.draining.get_or_insert(now))
                    > Duration::from_secs(15)
                {
                    retire.push((id, true));
                }
            }
        }
        for (id, reset) in retire {
            self.retire(id, reset);
        }
        self.return_credit();
    }
    fn return_credit(&mut self) {
        let size = self.cfg.conn_window as u64;
        if self.conn_read + size / 2 >= self.conn_credit {
            self.conn_credit = self.conn_read + size;
            self.controls.push_back(window(0, self.conn_credit));
        }
    }

    fn piece(&mut self, now: Instant) -> Option<(Bytes, Option<(Instant, u8)>)> {
        if let Some(b) = self.controls.pop_front() {
            return Some((b, None));
        }
        let start = self.cursor;
        // Whole-packet coding carries the source header inside the repair.
        // Reserve its header too, including long packet and offset varints.
        let max_data = self
            .max_packet
            .saturating_sub(if self.tx.whole { 80 } else { 60 });
        for (&id, s) in self.streams.range_mut((start + 1)..) {
            let Some(pipe) = &s.pipe else { continue };
            if s.fin {
                continue;
            }
            let mut state = pipe.state.lock();
            if pipe.udp {
                // Match the v2 datagram queue's 50 ms expiry. Reliable
                // byte streams never pass through this expiry path.
                while state.datagrams_out.front().is_some_and(|(at, _)| {
                    now.saturating_duration_since(*at) >= crate::stream::DATAGRAM_AGE
                }) {
                    state.datagrams_out.pop_front();
                }
                if state.datagrams_out.is_empty()
                    && let Some(w) = state.writer.take()
                {
                    w.wake();
                }
            }
            let (msg, expires) = if let Some((at, payload)) = state.datagrams_out.pop_front() {
                let mut b = BytesMut::with_capacity(payload.len() + 18);
                b.put_u8(packet::DGRAM);
                uv(&mut b, id);
                uv(&mut b, payload.len() as u64);
                b.extend_from_slice(&payload);
                let count = if payload.len() <= self.cfg.udp_copy_max {
                    self.cfg.udp_copies
                } else {
                    1
                };
                (b, Some((at + crate::stream::DATAGRAM_AGE, count)))
            } else {
                let room = s
                    .peer_credit
                    .saturating_sub(s.send)
                    .min(self.peer_limit.saturating_sub(self.conn_sent));
                let n = (room.min(max_data as u64) as usize).min(state.output.len());
                let fin = (state.sent_fin || state.detached) && state.output.len() == n;
                if n == 0 && !fin {
                    continue;
                }
                let mut b = BytesMut::with_capacity(n + 32);
                b.put_u8(packet::DATA);
                b.put_u8(u8::from(fin));
                uv(&mut b, id);
                uv(&mut b, s.send);
                uv(&mut b, n as u64);
                b.extend_from_slice(&state.output.split_to(n));
                s.send += n as u64;
                self.conn_sent += n as u64;
                s.fin = fin;
                (b, None)
            };
            let wake = state.writer.take();
            drop(state);
            if let Some(w) = wake {
                w.wake();
            }
            self.cursor = id;
            return Some((msg.freeze(), expires));
        }
        if start != 0 {
            self.cursor = 0;
            return self.piece(now);
        }
        None
    }
    pub fn build(&mut self, now: Instant, bytes_per_sec: usize) {
        if (!self.writable && self.controls.is_empty()) || self.tx.pressure(0) {
            return;
        }
        // Drain only data that is already ready. A short request does not
        // wait for a coding group to fill.
        let mut width = if self.tx.wide {
            crate::stripes::WIDE
        } else {
            BLOCK
        };
        // Never wait for a stripe. Only a single, already backlogged byte
        // stream can borrow extra slots. Reserve the shortest 6 ms
        // reorder grace within the 50 ms datagram lifetime for new work.
        if self.tx.whole
            && self.tx.wide
            && self.tx.rtt() >= Duration::from_millis(80)
            && self.tx.burst_until.is_some_and(|until| now < until)
            && self.controls.is_empty()
            && self.streams.len() == 1
            && self.tx.out.is_empty()
            && self.tx.copy_deadline().is_none()
            && let Some(flow) = self.streams.values().next()
            && let Some(pipe) = &flow.pipe
            && !pipe.udp
            && !flow.fin
        {
            let ready = (flow
                .peer_credit
                .saturating_sub(flow.send)
                .min(self.peer_limit.saturating_sub(self.conn_sent))
                as usize)
                .min(pipe.state.lock().output.len());
            // Seven repairs cover the 99% count target through 10%
            // loss, plus two spares for a burst across two lanes.
            let limit = if self.tx.loss <= 0.10 {
                9
            } else if self.tx.loss < 0.23 {
                13
            } else {
                width + 4
            };
            let by_time = bytes_per_sec / 1000 * 44 / self.cfg.mtu / (width + limit);
            let mut lanes = by_time
                .min(MAX_LANES)
                .min(ready / (width * self.max_packet));
            while lanes > 1 && self.tx.pressure(lanes - 1) {
                lanes -= 1;
            }
            width *= lanes.max(1);
        }
        let mut pieces = Vec::with_capacity(width);
        for _ in 0..width {
            let Some((b, expires)) = self.piece(now) else {
                self.writable = false;
                break;
            };
            if expires.is_some() {
                // Do not let a FIN assembled later overtake the last
                // datagram. Leave subsequent packets in the flow queue.
                self.tx.stripe(&pieces, now);
                self.tx.disposable(&b, expires);
                return;
            }
            pieces.push(b);
        }
        self.tx.stripe(&pieces, now);
    }
    pub fn report(&mut self, now: Instant) -> Option<Bytes> {
        self.rx.report(now)
    }
    pub fn ack_at(&self) -> Option<Instant> {
        self.rx.deadline()
    }
    pub fn recovered(&self) -> u64 {
        self.rx.recovered
    }
    pub fn drained(&self) -> bool {
        self.streams.is_empty()
            && self.controls.is_empty()
            && self.tx.out.is_empty()
            && self.tx.copy_deadline().is_none()
            && self.tx.oldest().is_none()
            && self.rx.deadline().is_none()
    }
}
fn window(id: u64, max: u64) -> Bytes {
    let mut b = BytesMut::with_capacity(24);
    b.put_u8(packet::MAX);
    uv(&mut b, id);
    uv(&mut b, max);
    b.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn late_data_after_cancel_returns_connection_credit_once() {
        let mut cfg = Config::new(zeroize::Zeroizing::new([1; 32]));
        cfg.conn_window = 256 << 10;
        let mut mux = Mux::new("127.0.0.1:1234".parse().unwrap(), &cfg, None, 1368);
        let (reply, mut result) = oneshot::channel();
        mux.open(Open {
            target: "media.example:443".into(),
            udp: false,
            reply,
        });
        let stream = result.try_recv().unwrap().unwrap();
        stream.pipe.state.lock().sent_fin = true;
        mux.frame(Frame::Data(1, 0, false, &[0; 1024])).unwrap();
        mux.maintain(Instant::now());
        assert!(mux.streams.contains_key(&1));
        drop(stream);
        mux.maintain(Instant::now());
        assert!(mux.streams.is_empty());
        for _ in 0..2 {
            mux.frame(Frame::Data(1, 131072, false, &[1; 512])).unwrap();
        }
        assert_eq!(mux.conn_read, 131584);
        assert_eq!(mux.conn_high, mux.conn_read);
        assert_eq!(mux.conn_credit, cfg.conn_window as u64 + 131584);
        assert!(mux.streams.is_empty());
    }
    #[test]
    fn one_missing_packet_should_not_exhaust_reordering_budget() {
        let mut flow = Flow::new(PEER_STREAM, PEER_STREAM);
        let notify = Arc::new(Notify::new());
        let (pipe, _reader) = Pipe::pair(&notify, 65536, false, 1368);
        flow.pipe = Some(Arc::clone(&pipe));
        let src: Vec<_> = (0..2_500_000).map(|n| (n % 251) as u8).collect();
        for start in (1200..src.len()).step_by(1200) {
            let end = (start + 1200).min(src.len());
            flow.data(start as u64, end == src.len(), &src[start..end])
                .unwrap();
        }
        assert_eq!(flow.gaps.len(), 1);
        assert!(pipe.state.lock().input.is_empty());
        flow.data(600, false, &src[600..1700]).unwrap();
        flow.data(0, false, &src[..900]).unwrap();
        let state = pipe.state.lock();
        assert_eq!(state.input.as_ref(), src.as_slice());
        assert!(state.recv_fin && flow.gaps.is_empty());
    }

    #[tokio::test]
    async fn small_reads_on_many_streams_reopen_connection_window() {
        use tokio::io::AsyncReadExt;
        let mut cfg = Config::new(zeroize::Zeroizing::new([9; 32]));
        cfg.conn_window = 256 << 10;
        let mut mux = Mux::new("127.0.0.1:1234".parse().unwrap(), &cfg, None, 1368);
        let mut readers = Vec::new();
        for n in 0..6 {
            let (reply, mut result) = oneshot::channel();
            mux.open(Open {
                target: "read.test:80".into(),
                udp: false,
                reply,
            });
            readers.push(result.try_recv().unwrap().unwrap());
            mux.frame(Frame::Data(n * 2 + 1, 0, false, &vec![1; 25 << 10]))
                .unwrap();
        }
        let mut buf = vec![0; 25 << 10];
        for reader in &mut readers {
            reader.read_exact(&mut buf).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(1), mux.notify.notified())
            .await
            .unwrap();
        mux.maintain(Instant::now());
        assert_eq!(mux.conn_credit, (256 + 150) << 10);
    }
}

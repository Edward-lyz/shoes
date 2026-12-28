//! One Tokio task per live transport, with a single pacing clock shared
//! across all multiplexed flows. Only the listener reads from a shared socket.
use crate::{
    Client, Config, Incoming, Listener,
    exchange::{ClientExchange, ServerExchange},
    invalid,
    link::Link,
    mux::{Mux, Open},
    session::{DATAGRAM, Envelope, Initiator, OVERHEAD, Session},
    wire::Wire,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::mpsc,
    task::JoinSet,
    time::{sleep_until, timeout_at},
};
use tokio_util::task::AbortOnDropHandle;

const HANDSHAKE: Duration = Duration::from_secs(8);
const IDLE: Duration = Duration::from_secs(120);
const MAX_PACKET: usize = 2048;
const REPLAY_LIFETIME: Duration = Duration::from_secs(240);
const RETRY: Duration = Duration::from_millis(250);

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Tsubasa handshake timed out")
}

struct Path {
    wire: Arc<Wire>,
    peer: SocketAddr,
    envelope: Arc<Envelope>,
    degraded: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Path {
    // Reserve the optional outer header before sealing. A session has only
    // one writer, so the scratch buffer can be reused across every await.
    async fn send_frame(
        &self,
        session: &mut Session,
        frame: &[u8],
        wire: &mut Vec<u8>,
    ) -> io::Result<()> {
        wire.clear();
        wire.resize(self.envelope.overhead(), 0);
        session.seal_into(frame, wire)?;
        self.envelope.finish(wire);
        self.wire.send(self.peer, wire).await
    }
    async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        self.wire.send(self.peer, &self.envelope.wrap(bytes)).await
    }
    async fn client_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let (n, from) = self.wire.recv(buf).await?;
            if from != self.peer {
                continue;
            }
            if let Some(payload) = self.envelope.unwrap(&mut buf[..n]) {
                let len = payload.len();
                buf.copy_within(n - len..n, 0);
                return Ok(len);
            }
        }
    }
    async fn emit(&self, session: &mut Session, frames: Vec<Vec<u8>>) -> io::Result<()> {
        for f in frames {
            self.send(&session.seal(&f)?).await?;
        }
        Ok(())
    }
    async fn initiate(&self, config: &Config) -> io::Result<(Session, u32)> {
        let mut outstanding = Vec::new();
        let mut buf = [0u8; MAX_PACKET];
        let mut delay = RETRY;
        let mut session = 'handshake: loop {
            let (i, p) = Initiator::start(
                &config.key,
                config.udp,
                config.selective_ack,
                !config.probe_interval.is_zero(),
                config.packet_fec && config.fec,
            );
            self.send(&p).await?;
            outstanding.push(i);
            let until = tokio::time::Instant::now() + delay;
            delay = (delay * 2).min(Duration::from_secs(2));
            while let Ok(n) = timeout_at(until, self.client_recv(&mut buf)).await {
                let bytes = &buf[..n?];
                if let Some(s) = outstanding
                    .iter()
                    .rev()
                    .find_map(|i| i.finish(&config.key, bytes, config.udp))
                {
                    break 'handshake s;
                }
            }
        };
        drop(outstanding);
        let mut kem = ClientExchange::new();
        // Count only authenticated, non-replayed response fragments. The
        // visible sequence gaps are a short path sample, not a loss oracle.
        let mut arrived = 0u64;
        let mut span = 0u64;
        let mut delay = RETRY;
        loop {
            self.emit(&mut session, kem.flight()).await?;
            let until = tokio::time::Instant::now() + delay;
            delay = (delay * 2).min(Duration::from_secs(1));
            while let Ok(n) = timeout_at(until, self.client_recv(&mut buf)).await {
                let Some((counter, plain)) = session.open(&mut buf[..n?]) else {
                    continue;
                };
                if counter >> 56 == 0 {
                    arrived += 1;
                    span = span.max((counter & crate::session::NUMBER_MASK) + 1);
                }
                if kem.input(&mut session, plain)? {
                    let gaps = span.saturating_sub(arrived) * 100 / span.max(1);
                    return Ok((session, gaps as u32));
                }
            }
        }
    }
}

pub async fn connect(peer: SocketAddr, config: Config) -> io::Result<Client> {
    config.validate()?;
    if config.external_rst_rule {
        return Err(invalid("external-rst-rule is a server option"));
    }
    let bind = SocketAddr::new(
        if peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        },
        0,
    );
    let winner = choose(peer, &config, || Wire::new(&config, bind, Some(peer))).await?;
    activate(winner, config).await
}

/// Reuse the host application's socket protection, routing mark, and bind policy.
pub async fn connect_udp(
    socket: tokio::net::UdpSocket,
    peer: SocketAddr,
    config: Config,
) -> io::Result<Client> {
    if config.handshake_paths != 1 {
        return Err(invalid(
            "provide a socket factory for multiple protected UDP paths",
        ));
    }
    let mut bound = Some(socket);
    connect_udp_with(peer, config, || {
        std::future::ready(bound.take().ok_or_else(|| invalid("missing UDP socket")))
    })
    .await
}

/// Bind each candidate through the application's own protected socket factory.
pub async fn connect_udp_with<F, Fut>(
    peer: SocketAddr,
    config: Config,
    mut bind: F,
) -> io::Result<Client>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<tokio::net::UdpSocket>>,
{
    config.validate()?;
    if config.carrier != crate::Carrier::Udp {
        return Err(invalid("UDP socket requires UDP carrier"));
    }
    let winner = choose(peer, &config, || {
        let bound = bind();
        async move {
            let socket = bound.await?;
            socket.connect(peer).await?;
            Ok(Arc::new(Wire::Udp(socket, Some(peer))))
        }
    })
    .await?;
    activate(winner, config).await
}

struct Candidate {
    path: Path,
    session: Session,
    gaps: u32,
    elapsed: Duration,
}

impl Candidate {
    fn score(&self) -> Duration {
        // A path that lost four of its first thirteen fragments cost
        // several extra RTTs in the home trials. Prefer a modestly slower
        // answer when it shows materially fewer gaps.
        self.elapsed + Duration::from_millis(35 * u64::from(self.gaps))
    }
}

async fn choose<F, Fut>(peer: SocketAddr, config: &Config, mut bind: F) -> io::Result<Candidate>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<Arc<Wire>>>,
{
    let dial = async |future: Fut| -> io::Result<Candidate> {
        let started = Instant::now();
        let wire = future.await?;
        let path = Path {
            wire,
            peer,
            envelope: Arc::new(Envelope::new(&config.key, config.prefix)),
            degraded: None,
        };
        let (session, gaps) = tokio::time::timeout(HANDSHAKE, path.initiate(config))
            .await
            .map_err(|_| timed_out())??;
        Ok(Candidate {
            path,
            session,
            gaps,
            elapsed: started.elapsed(),
        })
    };
    let race = async {
        if config.handshake_paths == 1 {
            return dial(bind()).await;
        }
        // Run both handshakes immediately in this task. Dropping the losing
        // future also releases its socket and port-scoped firewall rule.
        let start = Instant::now();
        let recover = config.carrier == crate::Carrier::FakeTcp
            && config.packet_fec
            && config.fec
            && config.selective_ack
            && config.adaptive_rate;
        let mut renewed = false;
        let mut winner = {
            let a = dial(bind());
            let b = dial(bind());
            tokio::pin!(a, b);
            let (first, second) = loop {
                tokio::select! {
                    // Poll both handshakes before the timer. A ready socket
                    // must not be replaced on the renewal deadline.
                    biased;
                    result=&mut a=>break (result,b),
                    result=&mut b=>break (result,a),
                    // Three normal 250 ms flights plus two margins. Keep
                    // one candidate alive while replacing a stalled socket.
                    _=tokio::time::sleep(Duration::from_millis(1250)), if recover && !renewed => {
                        renewed = true;
                        a.as_mut().set(dial(bind()));
                    }
                }
            };
            if let Ok(first) = first {
                let grace = match first.gaps {
                    0..=12 => 0,
                    13..=29 => 140,
                    _ => 650,
                };
                match tokio::time::timeout(Duration::from_millis(grace), second).await {
                    Ok(Ok(other)) if other.score() < first.score() => other,
                    _ => first,
                }
            } else {
                second.await?
            }
        };
        // A completed path with >=30% gaps can cost seconds on the first
        // object. If the two original sockets leave only a poor candidate,
        // spend the unused replacement once. Reserve one second of Meow's
        // five-second admission deadline for opening the actual stream.
        if recover && !renewed && winner.gaps >= 30 {
            let remaining = Duration::from_secs(4)
                .saturating_sub(start.elapsed())
                .min(Duration::from_millis(1100));
            if remaining >= Duration::from_millis(500) {
                renewed = true;
                if let Ok(Ok(other)) = tokio::time::timeout(remaining, dial(bind())).await
                    && other.gaps < winner.gaps
                    && other.score() < winner.score()
                {
                    winner = other;
                }
            }
        }
        tracing::info!(
            elapsed_ms = start.elapsed().as_millis() as u64,
            renewed,
            handshake_gap_pct = winner.gaps,
            "Tsubasa path selected"
        );
        Ok(winner)
    };
    tokio::select! {
        biased;
        _=config.cancellation.cancelled()=>Err(io::ErrorKind::ConnectionAborted.into()),
        result=race=>result,
    }
}

async fn activate(winner: Candidate, config: Config) -> io::Result<Client> {
    let Candidate {
        mut path,
        mut session,
        ..
    } = winner;
    if config.cancellation.is_cancelled() {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    // Only this candidate advances the listener to the application phase.
    // The other expires under the short provisional handshake deadline.
    path.send(&session.seal(&[0])?).await?;
    let degraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    path.degraded = config.adaptive_rate.then(|| Arc::clone(&degraded));
    let max_datagram = crate::stream::datagram_budget(
        config.wire_size() - path.envelope.overhead() - OVERHEAD - 7,
    );
    let (tx, rx) = mpsc::channel(64);
    let cancel = config.cancellation.child_token();
    let task_cancel = cancel.clone();
    tokio::spawn(async move {
        tokio::select! {
            _=task_cancel.cancelled()=>{},
            result=run(path,session,config,Some(rx),None,None)=>{
                if let Err(error)=result{tracing::debug!(%error,"Tsubasa client disconnected")}
            }
        }
    });
    Ok(Client {
        tx,
        degraded,
        cancel,
        max_datagram,
    })
}

pub async fn listen(addr: SocketAddr, config: Config) -> io::Result<Listener> {
    config.validate()?;
    if config.handshake_paths != 1 {
        return Err(invalid("handshake-paths is a client option"));
    }
    if config.receive_interface.is_some() {
        return Err(invalid("receive-interface is a client option"));
    }
    let socket = Wire::new(&config, addr, None).await?;
    let address = socket.addr()?;
    let (tx, rx) = mpsc::channel(128);
    let task = tokio::spawn(async move {
        if let Err(error) = dispatch(socket, config, tx).await {
            tracing::warn!(%error,"Tsubasa listener stopped");
        }
    });
    Ok(Listener {
        address,
        rx,
        _task: AbortOnDropHandle::new(task),
    })
}

async fn dispatch(wire: Arc<Wire>, cfg: Config, accept: mpsc::Sender<Incoming>) -> io::Result<()> {
    let mut sessions: HashMap<u32, (SocketAddr, mpsc::Sender<Vec<u8>>)> = HashMap::new();
    let mut seen = HashMap::<[u8; 32], Instant>::new();
    let mut tasks = JoinSet::new();
    let envelope = Arc::new(Envelope::new(&cfg.key, cfg.prefix));
    let mut buf = [0u8; MAX_PACKET];
    let mut sweep = Instant::now();
    loop {
        let (n, from) = tokio::select! {
            p=wire.recv(&mut buf)=>p?,
            done=tasks.join_next(),if !tasks.is_empty()=>{
                match done{
                    Some(Ok(sid))=>{sessions.remove(&sid);}
                    Some(Err(_))=>sessions.retain(|_,(_,tx)|!tx.is_closed()),
                    None=>{}
                }
                continue
            }
        };
        let Some(payload) = envelope.unwrap(&mut buf[..n]) else {
            continue;
        };
        let sid = u32::from_be_bytes(payload[..4].try_into().unwrap());
        if sid != 0 {
            if let Some((expected, tx)) = sessions.get(&sid)
                && *expected == from
            {
                // A slow peer must not stall the other sessions.
                if let Ok(permit) = tx.try_reserve() {
                    permit.send(payload.to_vec());
                }
            }
            continue;
        }
        if sessions.len() >= cfg.max_sessions || payload.len() < 128 {
            continue;
        }
        let now = Instant::now();
        if now >= sweep {
            seen.retain(|_, time| *time > now);
            sweep = now + Duration::from_secs(1);
        }
        if seen.len() >= 16384 || seen.contains_key(&payload[4..36]) {
            continue;
        }
        let Some((pubkey, session, reply)) = Session::respond(
            &cfg.key,
            payload,
            cfg.udp,
            cfg.selective_ack,
            !cfg.probe_interval.is_zero(),
            cfg.packet_fec && cfg.fec,
        ) else {
            continue;
        };
        let sid = session.id;
        if sessions.contains_key(&sid) {
            continue;
        }
        seen.insert(pubkey, now + REPLAY_LIFETIME);
        let path = Path {
            wire: Arc::clone(&wire),
            peer: from,
            envelope: Arc::clone(&envelope),
            degraded: None,
        };
        if path.send(&reply).await.is_err() {
            continue;
        }
        // Cover a lost server greeting on the high-loss FakeTCP route.
        // Only a verified, fresh hello reaches here. Repeat its existing
        // reply, never a stream or a new session.
        if cfg.carrier == crate::Carrier::FakeTcp && cfg.packet_fec && cfg.fec && session.selective
        {
            let _ = path.send(&reply).await;
        }
        let (tx, rx) = mpsc::channel(256);
        sessions.insert(sid, (from, tx));
        let config = cfg.clone();
        let out = accept.clone();
        tasks.spawn(async move {
            if let Err(error) = run(path, session, config, None, Some(rx), Some(out)).await {
                tracing::debug!(%error,"Tsubasa server session ended");
            }
            sid
        });
    }
}

async fn receive(
    path: &Path,
    queue: &mut Option<mpsc::Receiver<Vec<u8>>>,
    buf: &mut [u8],
) -> io::Result<usize> {
    match queue {
        Some(rx) => {
            let Some(p) = rx.recv().await else {
                return Err(io::ErrorKind::ConnectionAborted.into());
            };
            buf[..p.len()].copy_from_slice(&p);
            Ok(p.len())
        }
        None => path.client_recv(buf).await,
    }
}

async fn run(
    path: Path,
    mut session: Session,
    mut cfg: Config,
    mut requests: Option<mpsc::Receiver<Open>>,
    mut inbound: Option<mpsc::Receiver<Vec<u8>>>,
    accept: Option<mpsc::Sender<Incoming>>,
) -> io::Result<()> {
    cfg.udp &= session.caps & DATAGRAM != 0;
    cfg.selective_ack = session.selective;
    if !session.survey {
        cfg.probe_interval = Duration::ZERO;
    }
    let server = accept.is_some();
    // An older SACK client can still use larger standard v2 stripes.
    // The new repair frame always requires the authenticated echo.
    let wide = session.packet_fec || (server && cfg.packet_fec && cfg.fec && session.selective);
    cfg.packet_fec = session.packet_fec;
    let mut first_confirmed = true;
    let mut survey: Option<crate::survey::Survey> = None;
    let max_plain = cfg.wire_size() - path.envelope.overhead() - OVERHEAD;
    let mut link = Link::new(max_plain, &cfg);
    let mut wire = Vec::with_capacity(cfg.wire_size());
    let mut exchange = accept.is_some().then(ServerExchange::new);
    let mut mux = Mux::new(path.peer, &cfg, accept, max_plain - 7);
    mux.tx.wide = wide;
    if wide {
        // Start near the home link's observed median until the first
        // authenticated delivery sample arrives.
        mux.tx.loss = 0.09;
    }
    let mut rx = [0; MAX_PACKET];
    let start = Instant::now();
    let mut last_recv = start;
    let mut last_send = start;
    let mut allowance = 0usize;
    let mut refill = start;
    // A short burst amortizes wakeups. Charge repair packets too, and never
    // accumulate more than two milliseconds of credit while the link is idle.
    let mut credit_time = start;
    let mut credit = (link.budget.bytes_per_sec() / 500).clamp(cfg.mtu * 2, cfg.mtu * 128);
    let mut dirty = false;
    let mut maintain_at = start;
    let mut drain_until = None;
    let mut copy_turn = true;
    let mut last_repair = (start, 0u64, 0u64, 0u64);
    loop {
        let now = Instant::now();
        if exchange.is_some() && now >= start + HANDSHAKE {
            return Err(timed_out());
        }
        if now >= last_recv + IDLE {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        let mut deadline = if exchange.is_some() {
            start + HANDSHAKE
        } else {
            last_recv + IDLE
        };
        if exchange.is_none() {
            // Only the winning, confirmed session can sample or touch the
            // cache. The other provisional handshake consumes no disk I/O.
            if first_confirmed {
                first_confirmed = false;
                tracing::info!(
                    server,
                    packet_fec = session.packet_fec,
                    wide,
                    "Tsubasa confirmed transport"
                );
                if cfg.adaptive_rate {
                    let port = if server {
                        path.wire.addr()?.port()
                    } else {
                        path.peer.port()
                    };
                    let history =
                        crate::history::History::open(&cfg, path.peer, port, server).await;
                    if wide && let Some(previous) = history.last() {
                        mux.tx.loss = (f64::from(previous.loss_permille) / 1000.).min(0.25);
                    }
                    link.budget.attach(history);
                    if session.survey {
                        survey = Some(crate::survey::Survey::new(
                            now,
                            cfg.probe_interval,
                            server,
                            &link.budget,
                        ));
                    }
                }
            }
            if wide
                && now.saturating_duration_since(last_repair.0) >= Duration::from_secs(5)
                && (mux.recovered(), mux.tx.repairs, mux.tx.retries)
                    != (last_repair.1, last_repair.2, last_repair.3)
            {
                tracing::info!(
                    recovered = mux.recovered() - last_repair.1,
                    repairs_queued = mux.tx.repairs - last_repair.2,
                    retries_queued = mux.tx.retries - last_repair.3,
                    interleaved_groups = mux.tx.interleaved_groups,
                    rtt_ms = mux.tx.rtt().as_millis() as u64,
                    "Tsubasa repair interval"
                );
                last_repair = (now, mux.recovered(), mux.tx.repairs, mux.tx.retries);
                mux.tx.interleaved_groups = 0;
            }
            if (requests.is_some() || drain_until.is_some())
                && let Some(sent) = mux.tx.oldest()
            {
                // A dead NAT mapping should fail a busy session without
                // shortening the idle lifetime of a healthy pooled client.
                let until = last_recv.max(sent) + Duration::from_secs(10);
                if now >= until {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                deadline = deadline.min(until);
            }
            // The stream writers and credit consumers send a coalescing
            // notification. Receiving packets alone never scans idle flows.
            if dirty || now >= maintain_at || drain_until.is_some() {
                mux.maintain(now);
                maintain_at = now + cfg.keepalive;
                dirty = false;
            }
            if let Some(until) = drain_until {
                if mux.drained() {
                    if cfg.selective_ack && mux.token.is_some() {
                        let gone =
                            link.frame(mux.token, &[0, 1, crate::packet::GONE], false, now)?;
                        let _ = tokio::time::timeout(
                            Duration::from_millis(100),
                            path.send_frame(&mut session, gone, &mut wire),
                        )
                        .await;
                    }
                    break;
                }
                if now >= until {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                deadline = deadline.min(until);
            }
            deadline = deadline.min(maintain_at);
            if let Some(report) = mux.report(now) {
                let f = link.frame(mux.token, &report, false, now)?;
                path.send_frame(&mut session, f, &mut wire).await?;
                last_send = now;
            }
            mux.tx.retry(now)?;
            let rate = link.budget.bytes_per_sec();
            let burst = (rate / 500).clamp(cfg.mtu * 2, cfg.mtu * 128);
            credit = credit.min(burst);
            let elapsed = now.saturating_duration_since(credit_time);
            let more = elapsed.as_nanos() * rate as u128 / 1_000_000_000;
            if more > 0 {
                credit = credit
                    .saturating_add(more.min(burst as u128) as usize)
                    .min(burst);
                credit_time = now;
            }
            if now >= refill {
                // Keep the usual per-turn limit on slow links, but do not
                // impose the old 48-packet/ms ceiling on a fast path.
                allowance = (rate / 1000)
                    .div_ceil(cfg.mtu.saturating_sub(128))
                    .clamp(48, 128);
                refill = now + Duration::from_millis(1);
            }
            loop {
                if mux.tx.out.is_empty() {
                    // Prefer a fresh packet at least every other turn. Each
                    // redundant send pays the normal wire rate and burst cost.
                    if !copy_turn || !mux.tx.ready_copy(now) {
                        mux.build(now, rate);
                        if mux.tx.out.is_empty() {
                            mux.tx.ready_copy(now);
                        }
                        copy_turn = true;
                    } else {
                        copy_turn = false;
                    }
                } else if copy_turn
                    && mux.tx.whole
                    && mux.tx.copy_deadline().is_some_and(|t| t <= now)
                    && mux.tx.out.iter().all(|(_, d)| d.is_none())
                    && mux.tx.ready_copy(now)
                {
                    // A datagram can follow reliable data in the same
                    // batch. Do not jump any queued deadline. Only scan
                    // the batch when a copy is actually due.
                    copy_turn = false;
                }
                let Some((data, expires)) = mux.tx.out.front() else {
                    break;
                };
                // Pacing can keep a datagram queued beyond its original
                // expiry, even if it was fresh when the mux assembled it.
                if expires.is_some_and(|d| d.expires <= Instant::now()) {
                    mux.tx.out.pop_front();
                    continue;
                }
                let charge = data.len() + 7 + OVERHEAD + path.envelope.overhead();
                if charge > credit || allowance == 0 {
                    link.budget.limited();
                    let ns = (charge.saturating_sub(credit) as u64 * 1_000_000_000)
                        .div_ceil(rate as u64);
                    deadline = deadline.min(if allowance == 0 {
                        refill
                    } else {
                        now + Duration::from_nanos(ns)
                    });
                    break;
                }
                let (packet, meta) = mux.tx.out.pop_front().unwrap();
                let f = link.frame(mux.token, &packet, false, now)?;
                path.send_frame(&mut session, f, &mut wire).await?;
                link.budget.sent(charge);
                if let Some(check) = &mut survey {
                    check.active(now, &mut link.budget);
                }
                if meta.is_none() {
                    copy_turn = true;
                }
                if meta.is_some() || mux.tx.whole {
                    mux.tx.sent_packet(meta, &packet, Instant::now());
                }
                last_send = now;
                credit -= charge;
                allowance -= 1;
            }
            if let Some(check) = &mut survey
                && drain_until.is_none()
            {
                if !mux.tx.out.is_empty() || mux.tx.oldest().is_some() {
                    check.active(now, &mut link.budget);
                }
                // Short, paced trains yield to foreground streams and
                // cannot accumulate credit across a stalled event loop.
                if now >= check.deadline() {
                    for _ in 0..16 {
                        let Some(frame) = check.poll(Instant::now(), &mut link.budget) else {
                            break;
                        };
                        path.send_frame(&mut session, frame, &mut wire).await?;
                        last_send = Instant::now();
                    }
                }
                deadline = deadline.min(check.deadline());
            }
            let ka = now >= last_send + cfg.keepalive;
            if ka || link.deadline().is_some_and(|d| d <= now) {
                let f = link.frame(None, &[], ka, now)?;
                path.send_frame(&mut session, f, &mut wire).await?;
                last_send = now;
            }
            deadline = deadline.min(last_send + cfg.keepalive);
            if let Some(t) = mux.tx.copy_deadline()
                && (mux.tx.out.is_empty()
                    || (copy_turn && mux.tx.whole && mux.tx.out.iter().all(|(_, d)| d.is_none())))
            {
                deadline = deadline.min(t);
            }
            if let Some(d) = mux.ack_at() {
                deadline = deadline.min(d);
            }
            if let Some(d) = link.deadline() {
                deadline = deadline.min(d);
            }
            if let Some(d) = mux.tx.deadline(now) {
                deadline = deadline.min(d);
            }
        }

        tokio::select! {
            msg=async {requests.as_mut().unwrap().recv().await},if requests.is_some()=>{
                match msg{
                    Some(open)=>mux.open(open),
                    None=>{
                        // A final poll_shutdown can have just queued FIN.
                        // Keep running loss recovery after the last handle
                        // disappears. Allow the 15 s flow drain plus one RTO.
                        requests=None;
                        drain_until=Some(Instant::now()+Duration::from_secs(20));
                    }
                }
            },
            _=mux.notify.notified()=>{dirty=true},
            _=sleep_until(deadline.into())=>{},
            result=receive(&path,&mut inbound,&mut rx)=>{
                let n=result?;
                let Some((counter,plain))=session.open(&mut rx[..n]) else {continue};
                let received=Instant::now();
                if plain[0]&63==14{
                    if let Some(kem)=&mut exchange{
                        let reply=kem.input(&mut session,plain)?;
                        path.emit(&mut session,reply).await?;
                    }
                    continue
                }
                if exchange.take().is_some(){session.confirm()}
                last_recv=received;
                if let Some(check)=&mut survey {
                    if plain[0]&63==15{check.active(received,&mut link.budget);}
                    check.input(plain,received,&mut link.budget);
                }
                let probes=link.input(counter,plain,&mut mux,received)?;
                if let Some(degraded)=&path.degraded{link.update_quality(degraded);}
                for probe in probes{
                    path.send_frame(&mut session,&probe,&mut wire).await?;
                }
            }
        }
    }
    tracing::debug!(
        repaired = mux.recovered(),
        repair_sent = mux.tx.repairs,
        retries = mux.tx.retries,
        "Tsubasa client closed"
    );
    Ok(())
}

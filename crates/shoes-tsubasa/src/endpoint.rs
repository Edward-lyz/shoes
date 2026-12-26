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
    async fn initiate(&self, config: &Config) -> io::Result<Session> {
        let mut outstanding = Vec::new();
        let mut buf = [0u8; MAX_PACKET];
        let mut delay = RETRY;
        let mut session = 'handshake: loop {
            let (i, p) = Initiator::start(&config.key, config.udp, config.selective_ack);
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
        let mut delay = RETRY;
        loop {
            self.emit(&mut session, kem.flight()).await?;
            let until = tokio::time::Instant::now() + delay;
            delay = (delay * 2).min(Duration::from_secs(1));
            while let Ok(n) = timeout_at(until, self.client_recv(&mut buf)).await {
                let Some((_, plain)) = session.open(&mut buf[..n?]) else {
                    continue;
                };
                if kem.input(&mut session, plain)? {
                    self.send(&session.seal(&[0])?).await?;
                    return Ok(session);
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
    let wire = Wire::new(&config, bind, Some(peer)).await?;
    establish(peer, config, wire).await
}

/// Reuse the host application's socket protection, routing mark, and bind policy.
pub async fn connect_udp(
    socket: tokio::net::UdpSocket,
    peer: SocketAddr,
    config: Config,
) -> io::Result<Client> {
    config.validate()?;
    if config.carrier != crate::Carrier::Udp {
        return Err(invalid("UDP socket requires UDP carrier"));
    }
    socket.connect(peer).await?;
    establish(peer, config, Arc::new(Wire::Udp(socket, Some(peer)))).await
}

async fn establish(peer: SocketAddr, config: Config, wire: Arc<Wire>) -> io::Result<Client> {
    let degraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let path = Path {
        wire,
        peer,
        envelope: Arc::new(Envelope::new(&config.key, config.prefix)),
        degraded: config.adaptive_rate.then(|| Arc::clone(&degraded)),
    };
    let session = tokio::time::timeout(HANDSHAKE, path.initiate(&config))
        .await
        .map_err(|_| timed_out())??;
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
        let Some((pubkey, session, reply)) =
            Session::respond(&cfg.key, payload, cfg.udp, cfg.selective_ack)
        else {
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
    let max_plain = cfg.wire_size() - path.envelope.overhead() - OVERHEAD;
    let mut link = Link::new(max_plain, &cfg);
    let mut wire = Vec::with_capacity(cfg.wire_size());
    let mut exchange = accept.is_some().then(ServerExchange::new);
    let mut mux = Mux::new(path.peer, &cfg, accept, max_plain - 7);
    let mut rx = [0; MAX_PACKET];
    let start = Instant::now();
    let mut last_recv = start;
    let mut last_send = start;
    let mut allowance = 0usize;
    let mut refill = start;
    // A short burst amortizes wakeups. Charge repair packets too, and never
    // accumulate more than two milliseconds of credit while the link is idle.
    let mut credit_time = start;
    let mut credit = (link.budget.bytes_per_sec() / 500).clamp(cfg.mtu * 2, cfg.mtu * 48);
    let mut dirty = false;
    let mut maintain_at = start;
    let mut drain_until = None;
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
            if mux.tx.out.len() < 32 {
                mux.tx.retry(now)?;
            }
            let rate = link.budget.bytes_per_sec();
            let burst = (rate / 500).clamp(cfg.mtu * 2, cfg.mtu * 48);
            let elapsed = now.saturating_duration_since(credit_time);
            let more = elapsed.as_nanos() * rate as u128 / 1_000_000_000;
            if more > 0 {
                credit = credit
                    .saturating_add(more.min(burst as u128) as usize)
                    .min(burst);
                credit_time = now;
            }
            if now >= refill {
                allowance = 48;
                refill = now + Duration::from_millis(1);
            }
            loop {
                if mux.tx.out.is_empty() {
                    mux.build(now);
                }
                let Some((data, expires)) = mux.tx.out.front() else {
                    break;
                };
                // Pacing can keep a datagram queued beyond its original
                // expiry, even if it was fresh when the mux assembled it.
                if expires.is_some_and(|d| d <= Instant::now()) {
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
                let (packet, _) = mux.tx.out.pop_front().unwrap();
                let f = link.frame(mux.token, &packet, false, now)?;
                path.send_frame(&mut session, f, &mut wire).await?;
                last_send = now;
                credit -= charge;
                allowance -= 1;
            }
            let ka = now >= last_send + cfg.keepalive;
            if ka || link.deadline().is_some_and(|d| d <= now) {
                let f = link.frame(None, &[], ka, now)?;
                path.send_frame(&mut session, f, &mut wire).await?;
                last_send = now;
            }
            deadline = deadline.min(last_send + cfg.keepalive);
            if let Some(d) = mux.ack_at() {
                deadline = deadline.min(d);
            }
            if let Some(d) = link.deadline() {
                deadline = deadline.min(d);
            }
            if mux.tx.out.len() < 32
                && let Some(d) = mux.tx.deadline()
            {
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

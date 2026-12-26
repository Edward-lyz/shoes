//! Linux IPv4 Tsubasa carrier. This socket only receives TCP segments sent
//! to its reserved local port. It never takes ownership of a TUN or routes.
use crate::invalid;
use etherparse::{Ipv4HeaderSlice, PacketBuilder, TcpHeader, TcpHeaderSlice, TcpOptionElement};
use parking_lot::Mutex;
use rand::random;
use socket2::{Domain, Protocol, SockFilter, Socket, Type};
use std::{
    collections::HashMap,
    io::{self, Read},
    net::{SocketAddr, SocketAddrV4},
    os::fd::AsRawFd,
    process::Command,
    time::{Duration, Instant},
};
use tokio::io::{Interest, unix::AsyncFd};

struct Rule {
    args: Vec<String>,
    owned: bool,
}
impl Rule {
    fn update(&self, op: &str) -> io::Result<bool> {
        let r = Command::new("iptables")
            .args(["-w", "2", op, "OUTPUT"])
            .args(&self.args)
            .output()?;
        if op == "-I" && !r.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("FakeTCP RST rule: {}", String::from_utf8_lossy(&r.stderr)),
            ));
        }
        Ok(r.status.success())
    }
    fn install(local: SocketAddrV4, peer: Option<SocketAddrV4>) -> io::Result<Self> {
        // Filter only kernel-generated resets matching this socket, never
        // unrelated TCP traffic or an administrator's rule.
        let mut args = vec![
            "-p".into(),
            "tcp".into(),
            "--sport".into(),
            local.port().to_string(),
        ];
        if !local.ip().is_unspecified() {
            args.extend(["-s".into(), local.ip().to_string()]);
        }
        if let Some(p) = peer {
            args.extend([
                "-d".into(),
                p.ip().to_string(),
                "--dport".into(),
                p.port().to_string(),
            ]);
        }
        args.extend(
            [
                "--tcp-flags",
                "RST",
                "RST",
                "-m",
                "comment",
                "--comment",
                "shoes-tsubasa",
                "-j",
                "DROP",
            ]
            .map(String::from),
        );
        let mut rule = Self { args, owned: false };
        if !rule.update("-C")? {
            rule.owned = rule.update("-I")?;
        }
        Ok(rule)
    }
}
impl Drop for Rule {
    fn drop(&mut self) {
        if self.owned
            && !matches!(self.update("-D"), Ok(true))
            && !matches!(self.update("-C"), Ok(false))
            && !matches!(self.update("-D"), Ok(true))
        {
            tracing::warn!("could not remove Tsubasa port-specific RST rule");
        }
    }
}

fn v4(a: SocketAddr) -> io::Result<SocketAddrV4> {
    match a {
        SocketAddr::V4(addr) => Ok(addr),
        _ => Err(invalid("Tsubasa FakeTCP requires IPv4")),
    }
}

// A raw IP socket includes the IPv4 header. Locate the TCP port after
// the variable-length IHL and exclude unrelated sockets before copying.
fn filter(socket: &Socket, port: u16) -> io::Result<()> {
    use libc::{BPF_B, BPF_H, BPF_IND, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_LDX, BPF_MSH, BPF_RET};
    socket.attach_filter(&[
        SockFilter::new((BPF_LDX | BPF_B | BPF_MSH) as u16, 0, 0, 0),
        SockFilter::new((BPF_LD | BPF_H | BPF_IND) as u16, 0, 0, 2),
        SockFilter::new((BPF_JMP | BPF_JEQ | BPF_K) as u16, 0, 1, port.into()),
        SockFilter::new((BPF_RET | BPF_K) as u16, 0, 0, 2048),
        SockFilter::new((BPF_RET | BPF_K) as u16, 0, 0, 0),
    ])
}

// On some PPPoE gateways, bursts observed at the WAN interface never
// reach the raw IP socket. Opt into the link receive queue on the client.
// SOCK_DGRAM omits link headers. Protocol zero receives nothing until
// bind, so the four-tuple filter is installed before the first packet.
fn packet_rx(local: SocketAddrV4, peer: SocketAddrV4, dev: &str) -> io::Result<AsyncFd<Socket>> {
    use libc::{BPF_ABS, BPF_B, BPF_H, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W};
    let ifname = std::ffi::CString::new(dev).map_err(io::Error::other)?;
    // SAFETY: ifname is live, NUL-terminated and read-only.
    let idx = unsafe { libc::if_nametoindex(ifname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error());
    }
    let rx = Socket::new(Domain::PACKET, Type::DGRAM, Some(Protocol::from(0)))?;
    // RFC 791 fixed-length IPv4 header, protocol, addresses and TCP ports.
    // This carrier never sends IP options or fragmented segments.
    let fields = [
        (BPF_B, 0, 0x45),
        (BPF_B, 9, libc::IPPROTO_TCP as u32),
        (BPF_W, 12, u32::from(*peer.ip())),
        (BPF_W, 16, u32::from(*local.ip())),
        (BPF_H, 20, u32::from(peer.port())),
        (BPF_H, 22, u32::from(local.port())),
    ];
    let mut filter = Vec::with_capacity(2 * fields.len() + 2);
    for (i, (width, offset, value)) in fields.into_iter().enumerate() {
        filter.push(SockFilter::new(
            (BPF_LD | BPF_ABS | width) as u16,
            0,
            0,
            offset,
        ));
        let reject = (2 * (fields.len() - i) - 1) as u8;
        filter.push(SockFilter::new(
            (BPF_JMP | BPF_JEQ | BPF_K) as u16,
            0,
            reject,
            value,
        ));
    }
    filter.push(SockFilter::new((BPF_RET | BPF_K) as u16, 0, 0, 2048));
    filter.push(SockFilter::new((BPF_RET | BPF_K) as u16, 0, 0, 0));
    rx.attach_filter(&filter)?;
    // SAFETY: sockaddr_ll is plain integer storage. All unused fields for
    // a protocol and interface bind must be zero. The address lives across
    // bind and has the expected Linux address family and byte length.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    addr.sll_ifindex = idx as i32;
    // SAFETY: the initialized sockaddr_ll matches this AF_PACKET socket.
    let r = unsafe {
        libc::bind(
            rx.as_raw_fd(),
            (&addr as *const libc::sockaddr_ll).cast(),
            std::mem::size_of_val(&addr) as libc::socklen_t,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    rx.set_nonblocking(true)?;
    // Gateway kernels can cap SO_RCVBUF at 224 KiB. A single 100 ms burst
    // at 40 Mbit/s can exceed this with skb overhead. This affects only
    // the filtered socket, and the kernel allocates the queue on demand.
    let limit: i32 = 1 << 20;
    let _ = rx.set_recv_buffer_size(limit as usize);
    if rx.recv_buffer_size().unwrap_or_default() < limit as usize {
        // SAFETY: SO_RCVBUFFORCE consumes a pointer to one initialized int.
        // CAP_NET_ADMIN is optional. Keep the normal limit if unavailable.
        let _ = unsafe {
            libc::setsockopt(
                rx.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&limit as *const i32).cast(),
                std::mem::size_of_val(&limit) as libc::socklen_t,
            )
        };
    }
    // SAFETY: this socket is privately owned for the life of the AsyncFd.
    Ok(unsafe { AsyncFd::register(rx) }?)
}

struct State {
    local: SocketAddrV4,
    seq: u32,
    ack: u32,
    ready: bool,
    last: Instant,
}

pub(crate) struct Fake {
    raw: AsyncFd<Socket>,
    ingress: Option<AsyncFd<Socket>>,
    pub local: SocketAddrV4,
    peer: Option<SocketAddrV4>,
    states: Mutex<HashMap<SocketAddrV4, State>>,
    _rule: Option<Rule>,
    _reserve: Socket,
}

fn packet(
    local: SocketAddrV4,
    peer: SocketAddrV4,
    head: TcpHeader,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    let mut p = Vec::with_capacity(60 + data.len());
    PacketBuilder::ipv4(local.ip().octets(), peer.ip().octets(), 64)
        .tcp_header(head)
        .write_to_vec(&mut p, data)
        .map_err(io::Error::other)?;
    Ok(p)
}

impl Fake {
    pub async fn new(
        bind: SocketAddr,
        peer: Option<SocketAddr>,
        dev: Option<&str>,
        external_rule: bool,
    ) -> io::Result<Self> {
        let peer = peer.map(v4).transpose()?;
        let mut local = v4(bind)?;
        if let Some(dst) = peer {
            let probe = std::net::UdpSocket::bind(local)?;
            probe.connect(dst)?;
            local.set_ip(*v4(probe.local_addr()?)?.ip());
        }
        let reserve = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        reserve.bind(&local.into())?;
        let local = v4(reserve
            .local_addr()?
            .as_socket()
            .ok_or_else(|| invalid("FakeTCP bind"))?)?;
        let ingress = match (peer, dev) {
            (Some(remote), Some(dev)) => Some(packet_rx(local, remote, dev)?),
            (None, Some(_)) => return Err(invalid("receive-interface is a client option")),
            (_, None) => None,
        };
        // IPPROTO_RAW is transmit-only. Do not queue a second copy of each packet.
        let protocol = if ingress.is_some() {
            Protocol::from(libc::IPPROTO_RAW)
        } else {
            Protocol::TCP
        };
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(protocol))?;
        if ingress.is_none() {
            filter(&socket, local.port())?;
        }
        socket.set_header_included_v4(true)?;
        socket.set_nonblocking(true)?;
        if !local.ip().is_unspecified() {
            socket.bind(&SocketAddrV4::new(*local.ip(), 0).into())?;
        }
        if ingress.is_none() {
            let _ = socket.set_recv_buffer_size(4 << 20);
        }
        let rule = if external_rule {
            if peer.is_some() || bind.port() == 0 {
                return Err(invalid("external RST rule requires a fixed listen port"));
            }
            None
        } else {
            Some(tokio::task::spawn_blocking(move || Rule::install(local, peer)).await??)
        };
        // SAFETY: socket2::Socket owns a stable fd. It is moved here and is
        // never replaced, closed manually, or exposed outside the AsyncFd.
        let raw = unsafe { AsyncFd::register(socket) }?;
        let me = Self {
            raw,
            ingress,
            local,
            peer,
            states: Mutex::new(HashMap::new()),
            _rule: rule,
            _reserve: reserve,
        };
        if let Some(dst) = peer {
            me.connect(dst).await?;
        }
        Ok(me)
    }

    async fn transmit(&self, dst: SocketAddrV4, packet: &[u8]) -> io::Result<()> {
        let address = SocketAddrV4::new(*dst.ip(), 0).into();
        let sent = self
            .raw
            .async_io(Interest::WRITABLE, |s| s.send_to(packet, &address))
            .await?;
        if sent != packet.len() {
            return Err(invalid("short FakeTCP send"));
        }
        Ok(())
    }

    async fn read(&self, b: &mut [u8]) -> io::Result<usize> {
        self.ingress
            .as_ref()
            .unwrap_or(&self.raw)
            .async_io(Interest::READABLE, |mut s| s.read(b))
            .await
    }

    fn parse<'a>(
        &self,
        data: &'a [u8],
    ) -> Option<(
        SocketAddrV4,
        SocketAddrV4,
        TcpHeaderSlice<'a>,
        std::ops::Range<usize>,
    )> {
        let ip = Ipv4HeaderSlice::from_slice(data).ok()?;
        if ip.is_fragmenting_payload() {
            return None;
        }
        let seg = data.get(ip.slice().len()..ip.total_len() as usize)?;
        let tcp = TcpHeaderSlice::from_slice(seg).ok()?;
        if tcp.destination_port() != self.local.port() {
            return None;
        }
        let local = SocketAddrV4::new(ip.destination_addr(), tcp.destination_port());
        let peer = SocketAddrV4::new(ip.source_addr(), tcp.source_port());
        if self.peer.is_some_and(|p| p != peer)
            || peer.port() == 0
            || peer.ip().is_unspecified()
            || peer.ip().is_multicast()
        {
            return None;
        }
        let payload = &seg[tcp.slice().len()..];
        // The packet socket runs before the IPv4 stack validates checksums.
        if self.ingress.is_some()
            && (ip.to_header().calc_header_checksum() != ip.header_checksum()
                || tcp.calc_checksum_ipv4(&ip, payload).ok()? != tcp.checksum())
        {
            return None;
        }
        let range = ip.slice().len() + tcp.slice().len()..usize::from(ip.total_len());
        Some((local, peer, tcp, range))
    }

    async fn connect(&self, peer: SocketAddrV4) -> io::Result<()> {
        let seq = random::<u32>();
        let mut syn = TcpHeader::new(self.local.port(), peer.port(), seq, 65535);
        syn.syn = true;
        syn.options = (&[TcpOptionElement::MaximumSegmentSize(1440)][..])
            .try_into()
            .map_err(io::Error::other)?;
        let syn = packet(self.local, peer, syn, &[])?;
        let mut buf = [0u8; 2048];
        for delay in [300, 600, 1200, 1800] {
            self.transmit(peer, &syn).await?;
            let wait = tokio::time::sleep(Duration::from_millis(delay));
            tokio::pin!(wait);
            loop {
                let n = tokio::select! {_=&mut wait=>break,n=self.read(&mut buf)=>n?};
                let Some((local, _, t, _)) = self.parse(&buf[..n]) else {
                    continue;
                };
                if !t.syn()
                    || !t.ack()
                    || t.rst()
                    || t.acknowledgment_number() != seq.wrapping_add(1)
                {
                    continue;
                }
                let ack = t.sequence_number().wrapping_add(1);
                let seq = seq.wrapping_add(1);
                let mut reply = TcpHeader::new(local.port(), peer.port(), seq, 65535);
                reply.ack = true;
                reply.acknowledgment_number = ack;
                self.transmit(peer, &packet(local, peer, reply, &[])?)
                    .await?;
                self.states.lock().insert(
                    peer,
                    State {
                        local,
                        seq,
                        ack,
                        ready: true,
                        last: Instant::now(),
                    },
                );
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Tsubasa FakeTCP connection timed out",
        ))
    }

    pub async fn send(&self, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
        let peer = v4(addr)?;
        let (local, header) = {
            let mut states = self.states.lock();
            let st = states
                .get_mut(&peer)
                .filter(|s| s.ready)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
            let mut h = TcpHeader::new(st.local.port(), peer.port(), st.seq, 65535);
            h.ack = true;
            h.psh = true;
            h.acknowledgment_number = st.ack;
            st.seq = st.seq.wrapping_add(data.len() as u32);
            (st.local, h)
        };
        self.transmit(peer, &packet(local, peer, header, data)?)
            .await
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let n = self.read(buf).await?;
            let Some((local, peer, header, payload)) = self.parse(&buf[..n]) else {
                continue;
            };
            if header.syn() && !header.ack() && !header.rst() && self.peer.is_none() {
                let seq = {
                    let mut states = self.states.lock();
                    if states.len() >= 1024 {
                        states.retain(|_, s| {
                            s.last.elapsed() < Duration::from_secs(if s.ready { 150 } else { 5 })
                        });
                        if states.len() >= 1024 {
                            continue;
                        }
                    }
                    let ack = header.sequence_number().wrapping_add(1);
                    let st = states.entry(peer).or_insert_with(|| State {
                        local,
                        seq: random(),
                        ack,
                        ready: false,
                        last: Instant::now(),
                    });
                    if st.ack != ack {
                        if st.ready && st.last.elapsed() < Duration::from_secs(15) {
                            continue;
                        }
                        *st = State {
                            local,
                            seq: random(),
                            ack,
                            ready: false,
                            last: Instant::now(),
                        };
                    }
                    st.seq
                };
                let mut syn = TcpHeader::new(local.port(), peer.port(), seq, 65535);
                syn.syn = true;
                syn.ack = true;
                syn.acknowledgment_number = header.sequence_number().wrapping_add(1);
                if let Ok(reply) = packet(local, peer, syn, &[]) {
                    let _ = self.transmit(peer, &reply).await;
                }
                continue;
            }
            let mut states = self.states.lock();
            let Some(st) = states.get_mut(&peer) else {
                continue;
            };
            if st.local != local || header.rst() || header.syn() || !header.ack() {
                continue;
            }
            if !st.ready {
                if header.acknowledgment_number() != st.seq.wrapping_add(1) {
                    continue;
                }
                st.seq = st.seq.wrapping_add(1);
                st.ready = true;
            }
            if payload.is_empty() || payload.len() > buf.len() {
                continue;
            }
            let end = header.sequence_number().wrapping_add(payload.len() as u32);
            if end.wrapping_sub(st.ack) as i32 > 0 {
                st.ack = end;
            }
            st.last = Instant::now();
            let len = payload.len();
            drop(states);
            buf.copy_within(payload, 0);
            return Ok((len, peer.into()));
        }
    }
}

//! Linux-only sender policy. No wire changes or system-wide CC/routing rules.
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::mem::{offset_of, size_of_val};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Weak};
use std::time::Duration;

use linux_raw_sys::net::{TCP_RTO_MAX_MS, tcp_info};
use log::{error, info, warn};
use socket2::{SockRef, Socket};
use tokio::net::TcpStream;
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::config::TcpDownlink;

// tcp-brutal v2 UAPI (brutal.h). The group ID is at offset 12, not 16.
const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
const TCP_BRUTAL_VERSION: libc::c_int = 23302;
const CWND_GAIN: u32 = 20; // Module default: two bandwidth-delay products, in tenths.
const KBPS: u64 = 1_000 / 8; // Kernel rate unit is bytes/s.
const TICK: Duration = Duration::from_millis(500);

fn set_target(socket: &Socket, group: u64, rate: u64) -> io::Result<()> {
    let mut params = [0u8; 20];
    params[..8].copy_from_slice(&rate.to_ne_bytes());
    params[8..12].copy_from_slice(&CWND_GAIN.to_ne_bytes());
    params[12..].copy_from_slice(&group.to_ne_bytes());
    // SAFETY: the live socket and the initialized, packed v2 buffer cover this syscall.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            params.as_ptr().cast(),
            params.len() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn require_v2(socket: &Socket) -> io::Result<()> {
    let mut version = 0u32;
    let mut len = size_of_val(&version) as libc::socklen_t;
    // SAFETY: len is the exact size of the writable version word.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_BRUTAL_VERSION,
            (&mut version as *mut u32).cast(),
            &mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if len != 4 || version >> 16 != 2 {
        return Err(io::Error::other("expected tcp-brutal v2 group support"));
    }
    Ok(())
}

fn snapshot(socket: &Socket) -> io::Result<tcp_info> {
    // SAFETY: Linux TCP_INFO consists of integers/bitfields. Older kernels
    // return a shorter prefix, so initialize the rest and check the last field used.
    let mut info: tcp_info = unsafe { std::mem::zeroed() };
    let mut len = size_of_val(&info) as libc::socklen_t;
    // SAFETY: info is writable for len bytes and socket borrows a live descriptor.
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut tcp_info).cast(),
            &mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if (len as usize) < offset_of!(tcp_info, tcpi_bytes_retrans) + size_of::<u64>() {
        return Err(io::Error::other("TCP_INFO missing byte counters"));
    }
    Ok(info)
}

/// One sampler per listener. The kernel schedules each peer's group, including
/// previously idle sockets, without any lock or per-write callback in Rust.
pub(super) struct Controller {
    policy: TcpDownlink,
    groups: RandomState,
    peers: HashMap<IpAddr, Peer>,
    tick: Interval,
    warned: bool,
}

impl Controller {
    pub(super) fn new(policy: TcpDownlink) -> Self {
        // At 150-200 ms RTT a half second typically covers 2-3 feedback rounds.
        // Longer paths accumulate several ticks before deciding.
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Self {
            policy,
            groups: RandomState::new(),
            peers: HashMap::new(),
            tick,
            warned: false,
        }
    }

    pub(super) fn attach(
        &mut self,
        stream: &TcpStream,
        address: IpAddr,
    ) -> io::Result<Option<Arc<Socket>>> {
        let socket = SockRef::from(stream);
        let saved = match socket.tcp_congestion() {
            Ok(saved) => saved,
            Err(error) => {
                self.unavailable(error);
                return Ok(None);
            }
        };
        let original = saved.split(|&b| b == 0).next().unwrap_or_default();
        if original == b"brutal" {
            // Do not take over a socket already assigned by an administrator's rule.
            self.unavailable(io::Error::other("socket already governed by tcp-brutal"));
            return Ok(None);
        }
        match self.configure(&socket, address.to_canonical()) {
            Ok(handle) => Ok(handle),
            Err(error) => {
                // A failed v2 check or group join can leave a socket at the
                // module's initial rate. Never admit a partially configured one.
                if socket.tcp_congestion()? != saved {
                    socket.set_tcp_congestion(original)?;
                }
                self.unavailable(error);
                Ok(None)
            }
        }
    }

    fn unavailable(&mut self, error: io::Error) {
        if !self.warned {
            error!("TCP downlink unavailable, keeping connection: {error}");
            self.warned = true;
        }
    }

    fn configure(&mut self, socket: &Socket, address: IpAddr) -> io::Result<Option<Arc<Socket>>> {
        // The kernel shares groups across sockets of a UID in one netns. A random
        // hash key per listener isolates other ports, instances and draining reloads.
        let id = self.groups.hash_one(address).max(1);
        let (target, monitor) = match self.policy {
            TcpDownlink::Bbr => {
                socket.set_tcp_congestion(b"bbr")?;
                return Ok(None);
            }
            TcpDownlink::Brutal { kbps } => (u64::from(kbps) * KBPS, None),
            TcpDownlink::Adaptive { start_kbps, .. } => {
                // A fast reconnect must start at the same rate as one arriving
                // after the next sweep. Never reuse an empty peer's probe state.
                if self
                    .peers
                    .get(&address)
                    .is_some_and(|p| !p.members.iter().any(|m| m.socket.strong_count() != 0))
                {
                    self.peers.remove(&address);
                }
                let target = self
                    .peers
                    .get(&address)
                    .map_or(u64::from(start_kbps) * KBPS, |p| p.rate);
                (
                    target,
                    Some((Arc::new(socket.try_clone()?), snapshot(socket)?)),
                )
            }
        };
        socket.set_tcp_congestion(b"brutal")?;
        require_v2(socket)?;
        set_target(socket, id, target)?;
        // Backpressure after roughly two TLS records of unsent data. Without
        // this a cancelled download can leave megabytes ahead of the next
        // request in a multiplexed connection. In-flight bytes do not count.
        if let Err(error) = socket.set_tcp_notsent_lowat(32 * 1024) {
            warn!("TCP_NOTSENT_LOWAT unavailable: {error}");
        }
        Ok(monitor.map(|(socket, previous)| {
            // Explicit opt-in only: a shorter maximum retransmission interval
            // can also shorten the retry lifetime derived from tcp_retries2.
            if let TcpDownlink::Adaptive {
                max_rto_ms: Some(ms),
                ..
            } = self.policy
            {
                // SAFETY: TCP_RTO_MAX_MS takes one native 32-bit integer.
                let rc = unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        TCP_RTO_MAX_MS as libc::c_int,
                        (&ms as *const u32).cast(),
                        size_of_val(&ms) as libc::socklen_t,
                    )
                };
                if rc < 0 && !self.warned {
                    error!(
                        "TCP_RTO_MAX_MS unavailable, retaining kernel timeout: {}",
                        io::Error::last_os_error()
                    );
                    self.warned = true;
                }
            }
            self.peers
                .entry(address)
                .or_insert_with(|| Peer {
                    id,
                    rate: target,
                    since: Instant::now(),
                    members: Vec::new(),
                    previous: None,
                    min_window: TICK,
                    cooldown: 0,
                    slow_start: true,
                })
                .members
                .push(Member {
                    socket: Arc::downgrade(&socket),
                    previous: Some((Instant::now(), previous)),
                });
            socket
        }))
    }

    pub(super) async fn sample(&mut self) {
        self.tick.tick().await;
        let TcpDownlink::Adaptive {
            min_kbps, max_kbps, ..
        } = self.policy
        else {
            return;
        };
        let now = Instant::now();
        self.peers.retain(|_, peer| {
            peer.update(now, u64::from(min_kbps) * KBPS, u64::from(max_kbps) * KBPS);
            !peer.members.is_empty()
        });
    }
}

struct Member {
    socket: Weak<Socket>,
    previous: Option<(Instant, tcp_info)>,
}

struct Peer {
    id: u64,
    rate: u64,
    since: Instant,
    members: Vec<Member>,
    previous: Option<Window>,
    min_window: Duration,
    cooldown: u8,
    slow_start: bool,
}

struct Window {
    target: u64,
    delivered: u64,
    retrans_pct: u64,
}

impl Window {
    fn expected(&self) -> u64 {
        // v2.0.1 caps loss compensation at 100/80 (MIN_ACK_RATE_PERCENT).
        // With 50% random loss it can thus deliver about 5/8 of the target.
        // Do not read that gap as congestion. Require at least half of the
        // target before exploring, even on a path with extreme retransmission.
        self.target * 100u64.saturating_sub(self.retrans_pct).clamp(40, 80) / 80
    }

    fn underfilled(&self) -> bool {
        self.delivered < self.expected() * 3 / 4 && self.retrans_pct >= 5
    }
}

impl Peer {
    fn update(&mut self, now: Instant, floor: u64, ceiling: u64) {
        let elapsed = now.duration_since(self.since);
        if elapsed < self.min_window {
            self.members.retain(|m| m.socket.strong_count() > 0);
            return;
        }
        self.since = now;
        let mut delivered_bytes = 0;
        let mut sent = 0;
        let mut repeated = 0;
        let mut backlogged = false;
        let mut can_measure = false;
        let mut base = 0;
        let mut delay = 0;
        let mut queue = false;
        let mut active = None;
        self.members.retain_mut(|member| {
            let Some(socket) = member.socket.upgrade() else {
                return false;
            };
            let Ok(current) = snapshot(&socket) else {
                // Do not charge several intervals to a single window on recovery.
                member.previous = None;
                return true;
            };
            let old = member.previous.replace((now, current));
            let bytes = old.as_ref().map_or(0, |(_, old)| {
                current.tcpi_bytes_sent.saturating_sub(old.tcpi_bytes_sent)
            });
            let waiting = current.tcpi_notsent_bytes > current.tcpi_snd_mss;
            backlogged |= waiting;
            let min_rtt = current.tcpi_min_rtt;
            if (waiting || bytes > 0) && min_rtt > 0 && min_rtt != u32::MAX {
                // Each active socket has its own jitter tolerance. A long
                // route must not hide a queue on a shorter one in the same group.
                let extra = current.tcpi_rtt.saturating_sub(min_rtt);
                queue |= extra > 20_000.max(min_rtt / 8);
                base = base.max(min_rtt);
                delay = delay.max(extra);
            }
            let Some((previous_at, old)) = old else {
                return true;
            };
            if bytes == 0 {
                return true;
            }
            // A fresh receiver may still be growing its advertised window.
            // Require one busy member that spent less than 1/4 of this sample
            // blocked on receive credit before inferring a link bottleneck.
            let blocked_us = current
                .tcpi_rwnd_limited
                .saturating_sub(old.tcpi_rwnd_limited);
            // Connections can join partway through the group's measurement window.
            let member_elapsed = now.duration_since(previous_at);
            can_measure |= waiting && u128::from(blocked_us) * 4 < member_elapsed.as_micros();
            // bytes_acked jumps when a hole in the cumulative ACK finally closes.
            // Linux's delivered counter includes SACKs as they arrive. Convert its
            // packet delta using observed mean data segment size (never over MSS).
            let segments = current
                .tcpi_data_segs_out
                .wrapping_sub(old.tcpi_data_segs_out);
            let mean = (bytes / u64::from(segments.max(1))).min(u64::from(current.tcpi_snd_mss));
            delivered_bytes +=
                u64::from(current.tcpi_delivered.wrapping_sub(old.tcpi_delivered)) * mean;
            sent += bytes;
            repeated += current
                .tcpi_bytes_retrans
                .saturating_sub(old.tcpi_bytes_retrans);
            active = Some(socket);
            true
        });
        let Some(socket) = active.filter(|_| backlogged && (can_measure || queue)) else {
            // Short replies and idle sessions do not measure path capacity.
            self.previous = None;
            return;
        };
        // Wait at least two feedback rounds on a long path before another probe.
        self.min_window = Duration::from_micros(2 * u64::from(base));
        let delivered = (delivered_bytes as f64 / elapsed.as_secs_f64()) as u64;
        let retrans_pct = repeated.saturating_mul(100) / sent.max(1);
        let window = Window {
            target: self.rate,
            delivered,
            retrans_pct,
        };
        let (candidate, reason) = self.next_target(&window, queue);
        self.previous = Some(window);
        let next = candidate.clamp(floor, ceiling);
        if next != self.rate {
            // The v2 kernel group shares one rate. Only one live member needs an update.
            if let Err(error) = set_target(&socket, self.id, next) {
                warn!("TCP downlink update failed: {error}");
                return;
            }
            self.rate = next;
        }
        info!(
            "TCP downlink {reason} sockets={} target_kbps={} delivered_kbps={} queue_us={delay} retrans_pct={retrans_pct}",
            self.members.len(),
            self.rate / KBPS,
            delivered / KBPS
        );
    }

    fn next_target(&mut self, window: &Window, queue: bool) -> (u64, &'static str) {
        if self.cooldown > 0 {
            self.cooldown -= 1;
            return (self.rate, "hold");
        }
        // A high *level* of retransmission is not enough to infer congestion.
        // Roll back a probe only if retransmission rose by five percentage
        // points without even a 3% gain. A shallow policer may show no queue.
        if let Some(prior) = &self.previous
            && !queue
            && self.rate > prior.target
            && window.delivered * 100 < prior.delivered * 103
            && window.retrans_pct >= prior.retrans_pct + 5
        {
            self.slow_start = false;
            self.cooldown = 2;
            return (prior.target, "rollback");
        }
        // A shortfall while delivery is still ramping up is not a plateau.
        // Compare two windows at the same rate and allow 10% sample jitter.
        let plateau = window.underfilled()
            && self.previous.as_ref().is_some_and(|prior| {
                prior.underfilled()
                    && prior.target == window.target
                    && window.delivered * 10 <= prior.delivered * 11
            });
        if queue || plateau {
            // Drain with 5% spare capacity and bound any one cut to 50%.
            // Leave two windows for packets sent at the old rate to clear.
            self.slow_start = false;
            self.cooldown = 2;
            return (
                (window.delivered * 95 / 100).clamp(self.rate / 2, self.rate * 95 / 100),
                "drain",
            );
        }
        if window.delivered >= window.expected() * 4 / 5 {
            // Discover the initial rate quickly (+40%), then probe gently (+5%).
            // Loss compensation is already included in the kernel pacing rate.
            let percent = if self.slow_start { 40 } else { 5 };
            return (self.rate + self.rate * percent / 100, "probe");
        }
        (self.rate, "hold")
    }
}

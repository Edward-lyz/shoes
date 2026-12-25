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
// The pool can outlive a radio handover. Six quiet ticks retire a stale low
// target without treating normal gaps between ACKs as new sessions.
const QUIET_RESET: Duration = Duration::from_secs(3);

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
                .or_insert_with(|| {
                    let now = Instant::now();
                    info!(
                        "TCP downlink start group={id:016x} target_kbps={}",
                        target / KBPS
                    );
                    Peer {
                        id,
                        rate: target,
                        start: target,
                        recover_to: target,
                        since: now,
                        last_busy: now,
                        members: Vec::new(),
                        previous: None,
                        min_window: TICK,
                        cooldown: false,
                    }
                })
                .members
                .push(Member {
                    socket: Arc::downgrade(&socket),
                    rto_recoveries: previous.tcpi_total_rto_recoveries,
                    backoff_count: previous.tcpi_retransmits,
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
    // Preserve the episode baseline even when a missed sample invalidates rates.
    rto_recoveries: u16,
    backoff_count: u8,
    previous: Option<(Instant, tcp_info)>,
}

struct Peer {
    id: u64,
    rate: u64,
    start: u64,
    recover_to: u64,
    since: Instant,
    last_busy: Instant,
    members: Vec<Member>,
    previous: Option<Window>,
    min_window: Duration,
    cooldown: bool,
}

struct Window {
    target: u64,
    delivered: u64,
    retrans_pct: u64,
    queued: bool,
    timeouts: usize,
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
        let mut pending = 0u64;
        let mut can_measure = false;
        let mut base = 0;
        let mut delay = 0;
        let mut loaded_bytes = 0u64;
        let mut queued_bytes = 0u64;
        let mut timeouts = 0;
        let mut stalled = false;
        let mut complete = true;
        let mut active = None;
        self.members.retain_mut(|member| {
            let Some(socket) = member.socket.upgrade() else {
                return false;
            };
            let Ok(current) = snapshot(&socket) else {
                // Do not charge several intervals to a single window on recovery.
                member.previous = None;
                complete = false;
                return true;
            };
            active = Some(socket);
            let old = member.previous.replace((now, current));
            let bytes = old.as_ref().map_or(0, |(_, old)| {
                current.tcpi_bytes_sent.saturating_sub(old.tcpi_bytes_sent)
            });
            let waiting = current.tcpi_notsent_bytes > current.tcpi_snd_mss;
            pending += u64::from(current.tcpi_notsent_bytes);
            // Count recovery episodes, not each retry of a single timeout.
            // Older kernels leave the cumulative recovery counter at zero.
            let retries = current.tcpi_retransmits;
            let episodes = current.tcpi_total_rto_recoveries;
            if episodes != member.rto_recoveries
                || (episodes == 0
                    && retries != 0
                    && (member.backoff_count == 0 || retries < member.backoff_count))
            {
                timeouts += 1;
            }
            member.rto_recoveries = episodes;
            member.backoff_count = retries;
            if retries != 0 {
                // Do not also count the same stalled sender as a queue or plateau.
                stalled = true;
                return true;
            }
            let min_rtt = current.tcpi_min_rtt;
            if (waiting || bytes > 0) && min_rtt > 0 && min_rtt != u32::MAX {
                // One tiny RPC on a noisy radio cannot throttle an entire NAT.
                // Weigh only senders with demand. Allow 40 ms or 1/4 RTT and
                // two deviations of jitter, capped at twice the base tolerance.
                let extra = current.tcpi_rtt.saturating_sub(min_rtt);
                let tolerance = 40_000.max(min_rtt / 4);
                let threshold = current
                    .tcpi_rttvar
                    .saturating_mul(2)
                    .clamp(tolerance, tolerance * 2);
                if waiting {
                    loaded_bytes += bytes;
                    if extra > threshold {
                        queued_bytes += bytes;
                    }
                }
                base = base.max(min_rtt);
                delay = delay.max(extra);
            }
            let Some((previous_at, old)) = old else {
                complete = false;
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
            true
        });
        let Some(socket) = active else { return };
        // Wait at least two feedback rounds on a long path before another probe.
        self.min_window = TICK.max(Duration::from_micros(2 * u64::from(base)));
        let delivered = (delivered_bytes as f64 / elapsed.as_secs_f64()) as u64;
        let retrans_pct = repeated.saturating_mul(100) / sent.max(1);
        let window = Window {
            target: self.rate,
            delivered,
            retrans_pct,
            queued: queued_bytes > 0 && queued_bytes * 2 >= loaded_bytes,
            timeouts,
        };
        let (candidate, reason) = if timeouts != 0 || (complete && (can_measure || window.queued)) {
            self.last_busy = now;
            let decision = self.next_target(&window);
            self.previous = Some(window);
            decision
        } else {
            self.previous = None;
            if !complete || stalled || pending > 0 {
                self.last_busy = now;
                return;
            }
            if self.rate >= self.start || now.duration_since(self.last_busy) < QUIET_RESET {
                return;
            }
            // Re-arm the high starting target even if pooled connections live on.
            self.cooldown = false;
            self.recover_to = self.start;
            (self.start, "idle-reset")
        };
        let old_rate = self.rate;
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
            "TCP downlink {reason} group={:016x} sockets={} from_kbps={} target_kbps={} delivered_kbps={} base_us={base} queue_us={delay} queued_bytes={queued_bytes} loaded_bytes={loaded_bytes} pending={pending} retrans_pct={retrans_pct} rto_sockets={timeouts}",
            self.id,
            self.members.len(),
            old_rate / KBPS,
            self.rate / KBPS,
            delivered / KBPS
        );
    }

    fn next_target(&mut self, window: &Window) -> (u64, &'static str) {
        // A new RTO is a hard error, including during recovery. A timer that
        // remains in backoff does not retrigger a cut on every poll.
        if window.timeouts > 0 {
            self.recover_to = self.start;
            self.cooldown = true;
            return (self.rate / 2, "halve-rto");
        }
        if std::mem::take(&mut self.cooldown) {
            return (self.rate, "settle");
        }
        // Loss alone is ambiguous. A failed upward probe must add at least
        // five points of retransmission without even a 3% delivery gain.
        let failed_probe = self.previous.as_ref().is_some_and(|prior| {
            self.rate > prior.target
                && window.delivered * 100 < prior.delivered * 103
                && window.retrans_pct >= prior.retrans_pct + 5
        });
        // A shortfall while delivery is still ramping up is not a plateau.
        // Compare two windows at the same rate and allow 10% sample jitter.
        let plateau = window.underfilled()
            && self.previous.as_ref().is_some_and(|prior| {
                prior.underfilled()
                    && prior.target == window.target
                    && window.delivered * 10 <= prior.delivered * 11
            });
        // When the bottleneck delivers more than the new target the previous
        // queue is already draining. Do not halve again for that same backlog.
        let persistent_queue = window.queued
            && window.delivered <= window.target
            && self
                .previous
                .as_ref()
                .is_some_and(|p| p.queued && p.target == window.target);
        if failed_probe || plateau || persistent_queue {
            // Bounce back to the observed delivery rate before probing above
            // the bottleneck again. A long-lived queue must not be doubled into.
            self.recover_to = window.delivered.min(self.start);
            self.cooldown = true;
            let reason = if failed_probe {
                "halve-loss"
            } else if plateau {
                "halve-stall"
            } else {
                "halve-queue"
            };
            return (self.rate / 2, reason);
        }
        if window.queued {
            return (self.rate, "watch-queue");
        }
        if window.delivered >= window.expected() * 4 / 5 {
            if self.rate < self.recover_to {
                return ((self.rate * 2).min(self.recover_to), "recover");
            }
            // Beyond a recently delivered rate probe by 25% per good window.
            return (self.rate + self.rate / 4, "probe");
        }
        (self.rate, "hold")
    }
}

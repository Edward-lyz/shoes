//! Native Tsubasa v2 session and multiplexed stream transport.
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;
mod endpoint;
mod exchange;
mod fec;
mod history;
mod link;
mod mux;
mod pacing;
mod packet;
mod sack;
mod session;
mod settings;
mod survey;
pub use settings::Settings;
#[cfg(target_os = "linux")]
mod fake;
mod stream;
mod stripes;
mod wire;
pub use endpoint::{connect, connect_udp, connect_udp_with, listen};
pub use session::{Key, Prefix, derive_psk};
pub use stream::{MAX_DATAGRAM, Stream};
pub use wire::Carrier;
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// One authenticated v2 session. Callers derive the key once per node, not
/// per request. Never serialize or log the derived key.
#[derive(Clone)]
pub struct Config {
    /// A host can cancel active and retiring clients together on a route
    /// or interface reset. Dropping a single stream does not cancel peers.
    pub cancellation: tokio_util::sync::CancellationToken,
    pub key: Key,
    pub carrier: Carrier,
    /// Linux IPv4 FakeTCP client only. Receive this peer's packets on the
    /// specified link, after a kernel four-tuple filter.
    pub receive_interface: Option<String>,
    /// For a fixed server port managed by the supervisor. This lets the
    /// process run with CAP_NET_RAW alone and no firewall write access.
    pub external_rst_rule: bool,
    pub prefix: Prefix,
    pub mtu: usize,
    pub conn_window: usize,
    pub send_buffer: usize,
    pub max_streams: usize,
    pub max_sessions: usize,
    pub max_rate: u64,
    pub adaptive_rate: bool,
    /// Zero disables periodic idle capacity checks. Traffic feedback
    /// remains available independently of this negotiated extension.
    pub probe_interval: Duration,
    /// Number of independent candidate sockets for each new client session.
    pub handshake_paths: u8,
    /// Includes the original. Applies to both directions independently.
    pub udp_copies: u8,
    pub udp_copy_max: usize,
    pub keepalive: Duration,
    pub udp: bool,
    pub fec: bool,
    /// Offer R1 whole-packet repairs to other selective-ACK peers. A v2
    /// peer that does not echo the offer always receives v2 symbols.
    pub packet_fec: bool,
    pub selective_ack: bool,
    pub fec_min: usize,
}
impl Config {
    pub fn new(key: Key) -> Self {
        // Reserve room for PPPoE and both v2 carriers. Windows are credits,
        // not preallocated arenas. Small defaults fit home gateways.
        Self {
            cancellation: Default::default(),
            key,
            carrier: Carrier::Udp,
            receive_interface: None,
            external_rst_rule: false,
            prefix: Prefix::Tls,
            mtu: 1432,
            conn_window: 8 << 20,
            send_buffer: 256 << 10,
            max_streams: 128,
            max_sessions: 32,
            max_rate: 100_000_000,
            adaptive_rate: false,
            probe_interval: Duration::ZERO,
            handshake_paths: 1,
            udp_copies: 1,
            udp_copy_max: 512,
            keepalive: Duration::from_secs(15),
            udp: true,
            fec: true,
            packet_fec: true,
            selective_ack: true,
            fec_min: 2,
        }
    }
    pub fn validate(&self) -> io::Result<()> {
        if !(1320..=1472).contains(&self.mtu)
            || !(256 << 10..=256 << 20).contains(&self.conn_window)
            || !(64 << 10..=8 << 20).contains(&self.send_buffer)
            || !(1..=1024).contains(&self.max_streams)
            || !(1..=256).contains(&self.max_sessions)
            || !(1_000_000..=1_000_000_000).contains(&self.max_rate)
            || !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&self.keepalive)
            || self.fec_min > 16
            || (!self.probe_interval.is_zero()
                && (!self.adaptive_rate || !(60..=86400).contains(&self.probe_interval.as_secs())))
            || !(1..=2).contains(&self.handshake_paths)
            || !(1..=4).contains(&self.udp_copies)
            || !(1..=1024).contains(&self.udp_copy_max)
        {
            return Err(invalid(
                "invalid Tsubasa MTU, resource, rate or FEC setting",
            ));
        }
        if self.carrier == Carrier::FakeTcp && !cfg!(target_os = "linux") {
            return Err(invalid("FakeTCP requires Linux"));
        }
        if self.external_rst_rule && self.carrier != Carrier::FakeTcp {
            return Err(invalid("external-rst-rule requires a FakeTCP listener"));
        }
        if let Some(dev) = &self.receive_interface
            && (self.carrier != Carrier::FakeTcp
                || dev.is_empty()
                || dev.len() >= 16
                || dev.as_bytes().contains(&0)
                || dev.contains('/'))
        {
            return Err(invalid(
                "receive-interface requires a valid Linux FakeTCP device",
            ));
        }
        Ok(())
    }
    fn stream_window(&self) -> usize {
        self.conn_window / 4
    }
    fn wire_size(&self) -> usize {
        self.mtu
            - if self.carrier == Carrier::FakeTcp {
                12
            } else {
                0
            }
    }
}

#[derive(Clone)]
pub struct Client {
    tx: mpsc::Sender<mux::Open>,
    degraded: std::sync::Arc<std::sync::atomic::AtomicBool>,
    max_datagram: usize,
    cancel: tokio_util::sync::CancellationToken,
}
impl Client {
    /// Sustained high inbound loss. Existing streams can continue while the
    /// caller obtains a fresh transport for subsequent requests.
    pub fn is_degraded(&self) -> bool {
        self.degraded.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn max_datagram_size(&self) -> usize {
        self.max_datagram
    }
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed() || self.cancel.is_cancelled()
    }
    pub async fn closed(&self) {
        self.tx.closed().await;
    }
    pub async fn open(&self, target: String, udp: bool) -> io::Result<Stream> {
        if self.is_closed() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let (reply, result) = tokio::sync::oneshot::channel();
        self.tx
            .send(mux::Open { target, udp, reply })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))?;
        let mut stream = result
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionReset))??;
        // Handing the stream to a relay may drop the last Client handle.
        // Keep the session alive until that relay also releases its stream.
        stream.owner = Some(self.clone());
        Ok(stream)
    }
}

pub struct Incoming {
    pub peer: SocketAddr,
    pub target: String,
    pub stream: Stream,
}
pub struct Listener {
    address: SocketAddr,
    rx: mpsc::Receiver<Incoming>,
    _task: AbortOnDropHandle<()>,
}
impl Listener {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    pub async fn accept(&mut self) -> io::Result<Incoming> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

#[cfg(test)]
mod tests;

//! Datagram interface shared by UDP and the Linux v2 FakeTCP carrier.
use crate::invalid;
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::UdpSocket;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Carrier {
    Udp,
    FakeTcp,
}

pub(crate) enum Wire {
    Udp(UdpSocket, Option<SocketAddr>),
    #[cfg(target_os = "linux")]
    Fake(crate::fake::Fake),
}

impl Wire {
    pub(crate) async fn new(
        cfg: &crate::Config,
        local: SocketAddr,
        peer: Option<SocketAddr>,
    ) -> io::Result<Arc<Self>> {
        match cfg.carrier {
            Carrier::Udp => {
                let socket = UdpSocket::bind(local).await?;
                if let Some(peer) = peer {
                    socket.connect(peer).await?;
                }
                // Best effort socket credit. The router's kernel caps it independently.
                let raw = socket2::SockRef::from(&socket);
                let _ = raw.set_recv_buffer_size(4 << 20);
                let _ = raw.set_send_buffer_size(1 << 20);
                Ok(Arc::new(Self::Udp(socket, peer)))
            }
            Carrier::FakeTcp => {
                #[cfg(target_os = "linux")]
                {
                    Ok(Arc::new(Self::Fake(
                        crate::fake::Fake::new(
                            local,
                            peer,
                            cfg.receive_interface.as_deref(),
                            cfg.external_rst_rule,
                        )
                        .await?,
                    )))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Err(invalid("FakeTCP requires Linux"))
                }
            }
        }
    }

    pub(crate) async fn send(&self, peer: SocketAddr, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp(socket, remote) => {
                // Darwin rejects sendto with a destination after connect.
                let n = match remote {
                    Some(remote) if remote == &peer => socket.send(packet).await?,
                    Some(_) => return Err(invalid("connected UDP peer changed")),
                    None => socket.send_to(packet, peer).await?,
                };
                if n != packet.len() {
                    return Err(invalid("short UDP send"));
                }
                Ok(())
            }
            #[cfg(target_os = "linux")]
            Self::Fake(socket) => socket.send(peer, packet).await,
        }
    }
    pub(crate) async fn recv(&self, b: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Udp(socket, Some(peer)) => socket.recv(b).await.map(|n| (n, *peer)),
            Self::Udp(socket, None) => socket.recv_from(b).await,
            #[cfg(target_os = "linux")]
            Self::Fake(socket) => socket.recv(b).await,
        }
    }
    pub(crate) fn addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Udp(socket, _) => socket.local_addr(),
            #[cfg(target_os = "linux")]
            Self::Fake(socket) => Ok(socket.local.into()),
        }
    }
}

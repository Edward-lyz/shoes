//! Tsubasa v2 stream ingress backed by the regular Shoes selectors and relays.
use crate::{
    address::NetLocation,
    async_stream::{AsyncPing, AsyncStream},
    client_proxy_selector::ClientProxySelector,
    config::{BindLocation, ResolvedServerConfig, ResolvedServerProxyConfig},
    copy_bidirectional::copy_bidirectional_with_sizes,
    network_tasks,
    resolver::Resolver,
    resources,
    routing::udp_relay::UdpRelay,
    tcp::{ingress::PreparedTcp, tcp_client_handler_factory::create_tcp_client_proxy_selector},
    util::{shutdown_stream_pair, timeout_stream_setup},
};
pub use shoes_tsubasa::Settings as Config;
use shoes_tsubasa::{Carrier, Incoming, Stream};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    task::{JoinHandle, JoinSet},
};

impl AsyncPing for Stream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncStream for Stream {}

pub(crate) fn listen_address(bind: &BindLocation) -> io::Result<Vec<SocketAddr>> {
    let BindLocation::Address(list) = bind else {
        return Err(io::Error::other("Tsubasa requires an IP address"));
    };
    let mut addrs = Vec::new();
    for addr in list.iter() {
        if !addr.is_literal() {
            return Err(io::Error::other("Tsubasa requires a literal bind IP"));
        }
        addrs.extend(addr.to_socket_addrs()?);
    }
    // Cap socket and listener task fan-out at the original 64-port pool.
    if !(1..=64).contains(&addrs.len()) || addrs.iter().any(|a| a.port() == 0) {
        return Err(io::Error::other(
            "Tsubasa requires 1 to 64 explicit nonzero ports",
        ));
    }
    Ok(addrs)
}

pub(crate) async fn start(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
) -> io::Result<Vec<JoinHandle<()>>> {
    let ResolvedServerProxyConfig::Tsubasa(options) = config.protocol else {
        return Err(io::Error::other("unexpected datagram protocol"));
    };
    let addrs = listen_address(&config.bind_location)?;
    if options.carrier == Carrier::FakeTcp && addrs.iter().any(SocketAddr::is_ipv6) {
        return Err(io::Error::other("Tsubasa FakeTCP requires IPv4"));
    }
    let selector = Arc::new(
        create_tcp_client_proxy_selector(config.rules.into_vec(), resolver.clone())?
            .with_sniff(config.sniff),
    );
    let transport = options.prepare().await?;
    let mut listeners = Vec::new();
    for addr in addrs {
        listeners.push(shoes_tsubasa::listen(addr, transport.clone()).await?);
    }
    let mut tasks = Vec::new();
    for mut listener in listeners {
        log::info!(
            "Tsubasa {:?} listening on {}",
            transport.carrier,
            listener.local_addr()
        );
        let resolver = resolver.clone();
        let selector = selector.clone();
        tasks.push(network_tasks::spawn(async move{
            let mut streams=JoinSet::new();
            loop{
                tokio::select!{
                    Some(res)=streams.join_next(),if !streams.is_empty()=>{
                        if let Err(err)=res{log::warn!("Tsubasa relay task failed: {err}")}
                    }
                    request=listener.accept()=>{
                        let incoming=match request{
                            Ok(request)=>request,
                            Err(err)=>{log::error!("Tsubasa listener stopped: {err}");break}
                        };
                        let Some(permit)=resources::try_connection(Some(incoming.peer.ip())) else{continue};
                        let selector=selector.clone();
                        let resolver=resolver.clone();
                        network_tasks::spawn_in(&mut streams,async move{
                            let _permit=permit;
                            if let Err(err)=relay(incoming,selector,resolver).await{
                                log::debug!("Tsubasa relay ended: {err}");
                            }
                        });
                    }
                }
            }
        }));
    }
    Ok(tasks)
}

async fn relay(
    request: Incoming,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let Incoming {
        peer,
        target,
        mut stream,
    } = request;
    let dest = NetLocation::from_authority(&target, None)?;
    if dest.port() == 0 {
        return Err(io::Error::other("invalid target port"));
    }
    if stream.is_udp() {
        let relay = UdpRelay::new(selector, resolver, Some(peer))?;
        // Match the transport idle timeout, including one-way traffic.
        const IDLE: Duration = Duration::from_secs(120);
        let mut incoming = true;
        loop {
            tokio::select! {
                input=stream.recv_datagram(),if incoming=>match input{
                    Ok(data)=>relay.send_to(data,dest.clone())?,
                    Err(e) if e.kind()==io::ErrorKind::UnexpectedEof=>incoming=false,
                    Err(e)=>return Err(e),
                },
                reply=relay.recv()=>{
                    let (data,_)=reply?;
                    if data.len()<=stream.max_datagram_size(){stream.send_datagram(&data).await?;}
                }
                _=tokio::time::sleep(if incoming{IDLE}else{crate::util::SHUTDOWN_TIMEOUT})=>return Ok(())
            }
        }
    }
    let _permit = resources::try_stream().ok_or_else(resources::exhausted)?;
    let prepared = PreparedTcp::new(&selector, dest, Vec::new())?.with_source(Some(peer));
    let route = timeout_stream_setup(prepared.route(&mut stream, &selector, &resolver)).await?;
    let routed = timeout_stream_setup(route.connect(&resolver)).await?;
    let Some(setup) = routed.setup else {
        return Ok(());
    };
    let mut upstream = setup.client_stream;
    timeout_stream_setup(async {
        if let Some(data) = setup.early_data {
            stream.write_all(&data).await?;
            stream.flush().await?;
        }
        if !routed.prefix.is_empty() {
            upstream.write_all(&routed.prefix).await?;
            upstream.flush().await?;
        }
        Ok(())
    })
    .await?;
    drop(routed.prefix);
    // Use the existing HY2 copy buffer size to keep the relay cost comparable.
    let result =
        copy_bidirectional_with_sizes(&mut stream, &mut upstream, false, false, 32768, 32768).await;
    shutdown_stream_pair(&mut stream, &mut upstream).await;
    result.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config as Entry, create_server_configs};

    #[test]
    fn tsubasa_listener_validates_before_binding_and_redacts_debug() {
        let valid = "- address: '127.0.0.1:19000'\n  protocol:\n    type: tsubasa\n    password: test-credential\n";
        let config = serde_yaml::from_str::<Vec<Entry>>(valid).unwrap();
        assert!(!format!("{config:?}").contains("test-credential"));
        create_server_configs(config).unwrap();
        for bad in [
            valid.replace("127.0.0.1", "localhost"),
            valid.replace("  protocol:", "  transport: tcp\n  protocol:"),
            format!("{valid}    mtu: 800\n"),
            format!("{valid}    receive-interface: eth0\n"),
            format!("{valid}    psk: {}\n", "ab".repeat(32)),
            valid.replace("password: test-credential", "psk: invalid"),
        ] {
            if let Ok(parsed) = serde_yaml::from_str::<Vec<Entry>>(&bad) {
                assert!(create_server_configs(parsed).is_err());
            }
        }
    }
}

//! Shared options for both applications. PSK is an exact substitute for
//! deriving the same key on startup, and must be protected as a password.
use crate::{Carrier, Config, Key, Prefix, derive_psk, invalid};
use serde::{Deserialize, Serialize};
use std::{fmt, io, time::Duration};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Settings {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: Zeroizing<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub psk: Zeroizing<String>,
    #[serde(alias = "transport")]
    pub carrier: Carrier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receive_interface: Option<String>,
    pub external_rst_rule: bool,
    pub prefix: Prefix,
    pub mtu: usize,
    #[serde(alias = "conn_window")]
    pub conn_window: usize,
    #[serde(alias = "send_buffer")]
    pub send_buffer: usize,
    #[serde(alias = "max_streams")]
    pub max_streams: usize,
    #[serde(alias = "max_sessions")]
    pub max_sessions: usize,
    /// Wire budget including parity and retransmissions, in bits/second.
    #[serde(alias = "max_rate")]
    pub max_rate: u64,
    pub adaptive_rate: bool,
    pub probe_interval: u64,
    pub handshake_paths: u8,
    pub udp_copies: u8,
    pub udp_copy_max: usize,
    #[serde(alias = "keepalive")]
    pub keep_alive: u64,
    #[serde(alias = "udp_enabled")]
    pub udp: bool,
    pub fec: bool,
    pub packet_fec: bool,
    pub selective_ack: bool,
    #[serde(alias = "fec_min")]
    pub fec_min: usize,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tsubasa")
            .field("carrier", &self.carrier)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}
impl Default for Settings {
    fn default() -> Self {
        let c = Config::new(Zeroizing::new([0; 32]));
        Self {
            password: Default::default(),
            psk: Default::default(),
            carrier: c.carrier,
            receive_interface: None,
            external_rst_rule: false,
            prefix: c.prefix,
            mtu: c.mtu,
            conn_window: c.conn_window,
            send_buffer: c.send_buffer,
            max_streams: c.max_streams,
            max_sessions: c.max_sessions,
            max_rate: c.max_rate,
            adaptive_rate: c.adaptive_rate,
            probe_interval: c.probe_interval.as_secs(),
            handshake_paths: c.handshake_paths,
            udp_copies: c.udp_copies,
            udp_copy_max: c.udp_copy_max,
            keep_alive: c.keepalive.as_secs(),
            udp: c.udp,
            fec: c.fec,
            packet_fec: c.packet_fec,
            selective_ack: c.selective_ack,
            fec_min: c.fec_min,
        }
    }
}
impl Settings {
    fn decode_key(&self) -> io::Result<Key> {
        if self.psk.len() != 64 || !self.psk.as_bytes().iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid("Tsubasa psk must contain 64 hex digits"));
        }
        let mut key = Zeroizing::new([0; 32]);
        for (i, x) in key.iter_mut().enumerate() {
            *x = u8::from_str_radix(&self.psk[2 * i..2 * i + 2], 16)
                .map_err(|_| invalid("invalid hex in Tsubasa psk"))?;
        }
        Ok(key)
    }
    fn config(&self, key: Key) -> Config {
        Config {
            cancellation: Default::default(),
            key,
            carrier: self.carrier,
            receive_interface: self.receive_interface.clone(),
            external_rst_rule: self.external_rst_rule,
            prefix: self.prefix,
            mtu: self.mtu,
            conn_window: self.conn_window,
            send_buffer: self.send_buffer,
            max_streams: self.max_streams,
            max_sessions: self.max_sessions,
            max_rate: self.max_rate,
            adaptive_rate: self.adaptive_rate,
            probe_interval: Duration::from_secs(self.probe_interval),
            handshake_paths: self.handshake_paths,
            udp_copies: self.udp_copies,
            udp_copy_max: self.udp_copy_max,
            keepalive: Duration::from_secs(self.keep_alive),
            udp: self.udp,
            fec: self.fec,
            packet_fec: self.packet_fec,
            selective_ack: self.selective_ack,
            fec_min: self.fec_min,
        }
    }
    pub fn validate(&self) -> io::Result<()> {
        if self.password.is_empty() == self.psk.is_empty() {
            return Err(invalid("set exactly one Tsubasa password or psk"));
        }
        if !self.psk.is_empty() {
            self.decode_key()?;
        }
        self.config(Zeroizing::new([0; 32])).validate()
    }
    pub async fn prepare(&self) -> io::Result<Config> {
        self.validate()?;
        let key = if self.psk.is_empty() {
            let password = self.password.clone();
            tokio::task::spawn_blocking(move || derive_psk(password.as_bytes()))
                .await
                .map_err(io::Error::other)??
        } else {
            self.decode_key()?
        };
        Ok(self.config(key))
    }
}

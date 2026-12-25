//! Transport-related configuration types.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::address::{NetLocation, NetLocationPortRange};
use crate::option_util::{NoneOrOne, NoneOrSome, OneOrSome};

use super::common::default_true;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum BindLocation {
    #[serde(alias = "addresses")]
    Address(OneOrSome<NetLocationPortRange>),
    Path(PathBuf),
    #[serde(untagged)]
    Unspecified {},
}

impl std::fmt::Display for BindLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BindLocation::Address(addresses) => {
                for (index, address) in addresses.iter().enumerate() {
                    if index > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{address}")?;
                }
                Ok(())
            }
            BindLocation::Path(p) => write!(f, "{}", p.display()),
            BindLocation::Unspecified {} => f.write_str("no listener"),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Tcp,
    Quic,
    Udp,
}

impl Transport {
    /// Returns true if this is the default transport (TCP)
    pub fn is_default(&self) -> bool {
        matches!(self, Transport::Tcp)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpConfig {
    #[serde(default = "default_true")]
    pub no_delay: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downlink: Option<TcpDownlink>,
}

impl Default for TcpConfig {
    fn default() -> Self {
        TcpConfig {
            no_delay: true,
            downlink: None,
        }
    }
}

/// Per-peer target for the accepted TCP sockets of one listener, in decimal kbit/s.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum TcpDownlink {
    Bbr,
    Brutal {
        kbps: u32,
    },
    Adaptive {
        min_kbps: u32,
        start_kbps: u32,
        max_kbps: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rto_ms: Option<u32>,
    },
}

impl TcpDownlink {
    pub(crate) fn validate(self) -> std::io::Result<()> {
        let (min, start, max) = match self {
            Self::Bbr => return Ok(()),
            Self::Brutal { kbps } => (kbps, kbps, kbps),
            Self::Adaptive {
                min_kbps,
                start_kbps,
                max_kbps,
                max_rto_ms,
            } => {
                // Linux do_tcp_setsockopt accepts 1 second to TCP_RTO_MAX_SEC.
                if max_rto_ms.is_some_and(|ms| !(1000..=120_000).contains(&ms)) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "downlink max_rto_ms must be in 1000..=120000",
                    ));
                }
                (min_kbps, start_kbps, max_kbps)
            }
        };
        // tcp-brutal v2's MIN_PACING_RATE and MAX_PACING_RATE, in kbit/s.
        if min < 500 || start < min || max < start || max > 1_000_000_000 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "downlink rates must be in 500..=1000000000 kbps, min <= start <= max",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerQuicConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<super::quic_client::Obfuscation>,
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub bbr: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_source: Option<String>,
    #[serde(skip)]
    pub certificate_binding: Option<std::sync::Arc<crate::certificates::Source>>,
    #[serde(
        default,
        skip_serializing_if = "super::tls::TlsKeyExchangeGroups::is_default"
    )]
    pub key_exchange_groups: super::tls::TlsKeyExchangeGroups,
    #[serde(default)]
    pub cert: String,
    #[serde(default)]
    pub key: String,
    #[serde(alias = "alpn_protocol", default)]
    pub alpn_protocols: NoneOrSome<String>,
    #[serde(alias = "client_ca_cert", default)]
    pub client_ca_certs: NoneOrSome<String>,
    #[serde(alias = "client_fingerprint", default)]
    pub client_fingerprints: NoneOrSome<String>,
    // num_endpoints of 0 will use the number of threads as the default value.
    #[serde(default)]
    pub num_endpoints: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClientQuicConfig {
    #[serde(
        default,
        skip_serializing_if = "super::tls::TlsKeyExchangeGroups::is_default"
    )]
    pub key_exchange_groups: super::tls::TlsKeyExchangeGroups,
    #[serde(default = "default_true")]
    pub verify: bool,
    #[serde(alias = "server_fingerprint", default)]
    pub server_fingerprints: NoneOrSome<String>,
    #[serde(default)]
    pub sni_hostname: NoneOrOne<String>,
    #[serde(alias = "alpn_protocol", default)]
    pub alpn_protocols: NoneOrSome<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub cert: Option<String>,
}

impl Default for ClientQuicConfig {
    fn default() -> Self {
        Self {
            key_exchange_groups: Default::default(),
            verify: true,
            server_fingerprints: NoneOrSome::Unspecified,
            sni_hostname: NoneOrOne::Unspecified,
            alpn_protocols: NoneOrSome::Unspecified,
            key: None,
            cert: None,
        }
    }
}

impl From<NetLocation> for BindLocation {
    fn from(loc: NetLocation) -> Self {
        BindLocation::Address(OneOrSome::One(loc.into()))
    }
}

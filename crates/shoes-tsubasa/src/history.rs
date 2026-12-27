//! Bounded, per-process path history. No disk I/O on a packet-processing
//! thread. A device operator supplies the state directory, never a remote
//! proxy subscription or a packet received from the peer.
use crate::Config;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::OnceCell;

const VERSION: u8 = 1;
const MAX_ROUTES: usize = 32;
const MAX_FILE: u64 = 64 * 1024;
pub(crate) const TTL: u64 = 6 * 3600;
// Limit flash writes to one coalesced snapshot per configured sampling
// period (ten minutes by default and never faster than once a minute).
const WRITE_INTERVAL: Duration = Duration::from_secs(600);
const FILE: &str = "rates-v1.json";
static STORE: OnceCell<Arc<Store>> = OnceCell::const_new();

pub(crate) fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Source {
    Traffic,
    Probe,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub(crate) struct Estimate {
    pub updated_unix: u64,
    pub source: Source,
    pub offered_bps: u64,
    pub delivered_bps: u64,
    pub goodput_bps: Option<u64>,
    pub loss_permille: u16,
    pub rtt_us: u64,
    pub safe_bps: u64,
    pub samples: u32,
}
impl Estimate {
    fn fresh(self, now: u64) -> bool {
        self.updated_unix > 0
            && self.updated_unix <= now
            && now - self.updated_unix < TTL
            && (1_000_000..=1_000_000_000).contains(&self.safe_bps)
            && self.loss_permille <= 1000
            && (1_000..=5_000_000).contains(&self.rtt_us)
            && self.delivered_bps > 0
            && self.samples > 0
    }
}
#[derive(Serialize, Deserialize, Clone)]
struct Snapshot {
    version: u8,
    routes: BTreeMap<String, Estimate>,
}

impl Snapshot {
    fn read(dir: &Path) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let f = options.open(dir.join(FILE))?;
        let md = f.metadata()?;
        if !md.is_file() || md.len() > MAX_FILE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut state: Self =
            serde_json::from_reader(f.take(MAX_FILE)).map_err(|_| io::ErrorKind::InvalidData)?;
        if state.version != VERSION || state.routes.len() > MAX_ROUTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let now = unix_time();
        state.routes.retain(|k, v| k.len() <= 48 && v.fresh(now));
        Ok(state)
    }
    fn write(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".rates-{:016x}.tmp", rand::random::<u64>()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        let result = (|| {
            let data = serde_json::to_vec(self).map_err(io::Error::other)?;
            f.write_all(&data)?;
            f.sync_all()?;
            fs::rename(&tmp, dir.join(FILE))?;
            #[cfg(unix)]
            File::open(dir)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

struct State {
    write_interval: Duration,
    snapshot: Snapshot,
    dirty: bool,
    scheduled: bool,
    last_flush: Option<Instant>,
    probing: BTreeMap<String, Instant>,
}
struct Store {
    dir: Option<PathBuf>,
    state: Mutex<State>,
}
impl Store {
    fn load(dir: Option<PathBuf>) -> Self {
        let snapshot = dir
            .as_deref()
            .and_then(|dir| match Snapshot::read(dir) {
                Ok(data) => Some(data),
                Err(e) => {
                    if e.kind() != io::ErrorKind::NotFound {
                        tracing::warn!(%e,"ignoring unavailable Tsubasa rate history");
                    }
                    None
                }
            })
            .unwrap_or_else(|| Snapshot {
                version: VERSION,
                routes: BTreeMap::new(),
            });
        let at = unix_time();
        let last_flush = snapshot
            .routes
            .values()
            .map(|v| v.updated_unix)
            .max()
            .and_then(|time| {
                Instant::now().checked_sub(Duration::from_secs(at.saturating_sub(time)))
            });
        Self {
            dir,
            state: Mutex::new(State {
                write_interval: WRITE_INTERVAL,
                snapshot,
                dirty: false,
                scheduled: false,
                last_flush,
                probing: BTreeMap::new(),
            }),
        }
    }
    async fn flush(self: Arc<Self>) {
        let Some(dir) = &self.dir else { return };
        loop {
            let wait = {
                let state = self.state.lock();
                state.last_flush.map_or(Duration::from_secs(2), |last| {
                    state.write_interval.saturating_sub(last.elapsed())
                })
            };
            tokio::time::sleep(wait).await;
            let snapshot = {
                let mut state = self.state.lock();
                state.dirty = false;
                state.snapshot.clone()
            };
            let dest = dir.clone();
            match tokio::task::spawn_blocking(move || snapshot.write(&dest)).await {
                Ok(Ok(())) => tracing::debug!("saved Tsubasa rate history"),
                Ok(Err(e)) => tracing::warn!(%e,"cannot save Tsubasa rate history"),
                Err(e) => tracing::warn!(%e,"Tsubasa rate writer stopped"),
            }
            let mut state = self.state.lock();
            state.last_flush = Some(Instant::now());
            if !state.dirty {
                state.scheduled = false;
                break;
            }
        }
    }
}

pub(crate) struct History {
    store: Arc<Store>,
    key: String,
}
impl History {
    pub async fn open(cfg: &Config, peer: SocketAddr, service_port: u16, server: bool) -> Self {
        let store = STORE
            .get_or_init(|| async {
                let dir = std::env::var_os("TSUBASA_RATE_DIR")
                    .map(PathBuf::from)
                    .filter(|d| d.is_absolute());
                Arc::new(
                    tokio::task::spawn_blocking(|| Store::load(dir))
                        .await
                        .unwrap_or_else(|_| Store::load(None)),
                )
            })
            .await;
        // Client source ports rotate on every dial. Recording them would
        // defeat reuse. Neither credentials nor plaintext addresses go to disk.
        let identity = format!(
            "v1|{}|{}|{:?}|{:?}|{}|{}",
            peer.ip(),
            service_port,
            cfg.carrier,
            cfg.prefix,
            cfg.mtu,
            cfg.receive_interface.as_deref().unwrap_or("")
        );
        let digest = Sha256::digest(identity.as_bytes());
        let suffix = u64::from_be_bytes(digest[..8].try_into().expect("fixed digest"));
        let side = if server { "down" } else { "up" };
        if !cfg.probe_interval.is_zero() {
            let mut state = store.state.lock();
            state.write_interval = state
                .write_interval
                .min(cfg.probe_interval.max(Duration::from_secs(60)));
        }
        Self {
            store: Arc::clone(store),
            key: format!("{side}-{suffix:016x}"),
        }
    }
    pub fn last(&self) -> Option<Estimate> {
        self.store
            .state
            .lock()
            .snapshot
            .routes
            .get(&self.key)
            .copied()
            .filter(|v| v.fresh(unix_time()))
    }
    // One elected idle sampler per route even if several sessions overlap.
    pub fn claim(&self, now: Instant, interval: Duration) -> bool {
        let mut s = self.store.state.lock();
        s.probing.retain(|_, until| *until > now);
        if s.probing.contains_key(&self.key) || s.probing.len() >= MAX_ROUTES {
            return false;
        }
        s.probing.insert(self.key.clone(), now + interval);
        true
    }
    pub fn save(&self, estimate: Estimate) {
        let mut state = self.store.state.lock();
        let routes = &mut state.snapshot.routes;
        if routes.len() >= MAX_ROUTES
            && !routes.contains_key(&self.key)
            && let Some(key) = routes
                .iter()
                .min_by_key(|(_, v)| v.updated_unix)
                .map(|(k, _)| k.clone())
        {
            routes.remove(&key);
        }
        routes.insert(self.key.clone(), estimate);
        if self.store.dir.is_none() {
            return;
        }
        state.dirty = true;
        if !state.scheduled {
            state.scheduled = true;
            drop(state);
            tokio::spawn(Arc::clone(&self.store).flush());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Estimate {
        Estimate {
            updated_unix: unix_time(),
            source: Source::Traffic,
            offered_bps: 60_000_000,
            delivered_bps: 40_000_000,
            goodput_bps: Some(31_000_000),
            loss_permille: 40,
            rtt_us: 200_000,
            safe_bps: 42_000_000,
            samples: 2,
        }
    }

    #[test]
    fn persisted_state_survives_reopen_but_rejects_bad_or_stale_records() {
        let dir =
            std::env::temp_dir().join(format!("shoes-rate-test-{:016x}", rand::random::<u64>()));
        let v = sample();
        let mut stale = v;
        stale.updated_unix -= TTL;
        let mut future = v;
        future.updated_unix += 3600;
        let mut bad_rtt = v;
        bad_rtt.rtt_us = u64::MAX;
        let s = Snapshot {
            version: VERSION,
            routes: BTreeMap::from([
                ("down".into(), v),
                ("stale".into(), stale),
                ("future".into(), future),
                ("bad_rtt".into(), bad_rtt),
            ]),
        };
        s.write(&dir).unwrap();
        let loaded = Store::load(Some(dir.clone()));
        assert_eq!(loaded.state.lock().snapshot.routes.len(), 1);
        let path = History {
            store: Arc::new(loaded),
            key: "down".into(),
        };
        let mut b = crate::pacing::Budget::new(800_000_000, true);
        b.attach(path);
        assert_eq!(b.bytes_per_sec(), 42_000_000 / 8);
        let mut b = crate::pacing::Budget::new(30_000_000, true);
        b.attach(History {
            store: Arc::new(Store::load(Some(dir.clone()))),
            key: "down".into(),
        });
        assert_eq!(b.bytes_per_sec(), 30_000_000 / 8);
        fs::write(dir.join(FILE), b"{broken").unwrap();
        assert!(
            Store::load(Some(dir.clone()))
                .state
                .lock()
                .snapshot
                .routes
                .is_empty()
        );
        fs::remove_file(dir.join(FILE)).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn duplicate_sessions_share_probe_cooldown_and_routes_are_bounded() {
        let store = Arc::new(Store::load(None));
        let t = Instant::now();
        for i in 0..MAX_ROUTES + 4 {
            let h = History {
                key: format!("{i}"),
                store: Arc::clone(&store),
            };
            h.save(sample());
        }
        assert_eq!(store.state.lock().snapshot.routes.len(), MAX_ROUTES);
        let a = History {
            key: "up".into(),
            store: Arc::clone(&store),
        };
        let b = History {
            key: "up".into(),
            store,
        };
        assert!(a.claim(t, Duration::from_secs(60)));
        assert!(!b.claim(t, Duration::from_secs(60)));
        assert!(b.claim(t + Duration::from_secs(60), Duration::from_secs(60)));
    }
}

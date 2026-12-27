//! Tsubasa v2 §6: authenticated transport of the standard ML-KEM-768
//! public key and ciphertext. Fragments never carry application traffic.
use crate::{
    fec::{self, Format},
    invalid,
    session::Session,
};
use ml_kem::{
    DecapsulationKey, EncapsulationKey, MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
};
use rand::{Rng, RngCore};
use std::io;

const SYMBOL: usize = 89;
const PUBLIC: usize = 1184;
const CIPHER: usize = 1088;
const KEY: u8 = 1;
const REPLY: u8 = 3;
const REQUEST: u8 = 5;
const EXTRA: usize = 8;

fn frame(tag: u8, n: u8, index: u8, seed: u32, bytes: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(252);
    p.extend_from_slice(&[14, tag, n, index]);
    p.extend_from_slice(&seed.to_be_bytes());
    p.push(bytes.len() as u8);
    p.extend_from_slice(bytes);
    // 128..=280 on the wire, including the authenticated session header.
    p.resize(rand::thread_rng().gen_range(100..=252), 0);
    p
}

pub(crate) struct Flight {
    kind: u8,
    padded: Vec<u8>,
    seq: u32,
}
impl Flight {
    fn new(kind: u8, mut data: Vec<u8>) -> Self {
        data.resize(data.len().div_ceil(SYMBOL) * SYMBOL, 0);
        Self {
            kind,
            padded: data,
            seq: rand::thread_rng().next_u32(),
        }
    }
    fn repairs(&mut self, count: usize) -> Vec<Vec<u8>> {
        let chunks = self
            .padded
            .as_chunks::<SYMBOL>()
            .0
            .iter()
            .map(<[u8; SYMBOL]>::as_slice)
            .collect::<Vec<_>>();
        (0..count)
            .map(|_| {
                // Each repair carries its own seed; draw a fresh one for a retry.
                self.seq = rand::thread_rng().next_u32();
                let coded = fec::repair(&chunks, self.seq, Format::Handshake);
                frame(self.kind + 1, chunks.len() as u8, 0, self.seq, &coded)
            })
            .collect()
    }
    pub(crate) fn initial(&mut self) -> Vec<Vec<u8>> {
        let n = self.padded.len() / SYMBOL;
        let mut frames: Vec<_> = self
            .padded
            .as_chunks::<SYMBOL>()
            .0
            .iter()
            .enumerate()
            .map(|(i, x)| frame(self.kind, n as u8, i as u8, 0, x))
            .collect();
        frames.extend(self.repairs(n));
        frames
    }
}

struct Collector {
    kind: u8,
    size: usize,
    sources: Vec<Option<Vec<u8>>>,
    repairs: Vec<(u32, Vec<u8>)>,
}
impl Collector {
    fn new(kind: u8, size: usize) -> Self {
        Self {
            kind,
            size,
            sources: vec![None; size.div_ceil(SYMBOL)],
            repairs: Vec::new(),
        }
    }
    fn held(&self) -> usize {
        self.sources.iter().flatten().count() + self.repairs.len()
    }
    fn add(&mut self, p: &[u8]) -> Option<Vec<u8>> {
        let n = self.sources.len();
        if p.len() < 9 || p[0] != 14 || p[2] as usize != n {
            return None;
        }
        let b = p.get(9..9 + usize::from(p[8]))?;
        if p[1] == self.kind && b.len() == SYMBOL {
            let slot = self.sources.get_mut(p[3] as usize)?;
            if slot.is_some() {
                return None;
            }
            *slot = Some(b.to_vec());
        } else if p[1] == self.kind + 1 && b.len() == SYMBOL + 2 && self.repairs.len() < n + EXTRA {
            let seed = u32::from_be_bytes(p[4..8].try_into().ok()?);
            if self.repairs.iter().any(|x| x.0 == seed) {
                return None;
            }
            self.repairs.push((seed, b.to_vec()));
        } else {
            return None;
        }
        if self.held() < n {
            return None;
        }
        let have: Vec<_> = self.sources.iter().map(Option::as_deref).collect();
        for (i, data) in fec::recover(&have, &self.repairs, Format::Handshake)? {
            if data.len() != SYMBOL {
                return None;
            }
            self.sources[i] = Some(data);
        }
        let mut result = Vec::with_capacity(n * SYMBOL);
        for b in &self.sources {
            result.extend_from_slice(b.as_ref()?);
        }
        result.truncate(self.size);
        Some(result)
    }
}

pub(crate) struct ClientExchange {
    local: DecapsulationKey<MlKem768>,
    sent: Flight,
    received: Collector,
    attempt: u8,
}
impl ClientExchange {
    pub(crate) fn new() -> Self {
        let (local, ek) = MlKem768::generate_keypair();
        Self {
            local,
            sent: Flight::new(KEY, ek.to_bytes().to_vec()),
            received: Collector::new(REPLY, CIPHER),
            attempt: 0,
        }
    }
    pub(crate) fn flight(&mut self) -> Vec<Vec<u8>> {
        let held = self.received.held();
        let mut packets = if self.attempt == 0 {
            self.sent.initial()
        } else if held == 0 {
            self.sent.repairs(PUBLIC.div_ceil(SYMBOL).div_ceil(2))
        } else {
            vec![]
        };
        if self.attempt > 0 {
            packets.push(frame(REQUEST, held as u8, self.attempt, 0, &[]));
        }
        self.attempt = self.attempt.saturating_add(1);
        packets
    }
    pub(crate) fn input(&mut self, s: &mut Session, p: &[u8]) -> io::Result<bool> {
        let Some(ct) = self.received.add(p) else {
            return Ok(false);
        };
        let c = ml_kem::Ciphertext::<MlKem768>::try_from(ct.as_slice())
            .map_err(|_| invalid("bad ML-KEM ciphertext length"))?;
        let secret = self.local.decapsulate(&c);
        s.upgrade(&secret, &self.sent.padded[..PUBLIC], &ct)?;
        s.confirm();
        Ok(true)
    }
}

pub(crate) struct ServerExchange {
    received: Collector,
    sent: Option<Flight>,
    last_request: u8,
}
impl ServerExchange {
    pub(crate) fn new() -> Self {
        Self {
            received: Collector::new(KEY, PUBLIC),
            sent: None,
            last_request: 0,
        }
    }
    pub(crate) fn input(&mut self, s: &mut Session, p: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        if let Some(out) = &mut self.sent {
            if p.len() >= 9
                && p[0] == 14
                && p[1] == REQUEST
                && p[3] > self.last_request
                && p[8] == 0
            {
                self.last_request = p[3];
                let n = CIPHER.div_ceil(SYMBOL).saturating_sub(p[2] as usize);
                return Ok(out.repairs(n + 2));
            }
            return Ok(vec![]);
        }
        let Some(key) = self.received.add(p) else {
            return Ok(vec![]);
        };
        let enc = EncapsulationKey::<MlKem768>::new_from_slice(&key)
            .map_err(|_| invalid("bad ML-KEM public key"))?;
        let (ct, secret) = enc.encapsulate();
        s.upgrade(&secret, &key, &ct)?;
        let mut out = Flight::new(REPLY, ct.to_vec());
        let packets = out.initial();
        self.sent = Some(out);
        Ok(packets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kem_roundtrip_lost_pieces() {
        let key = zeroize::Zeroizing::new([9; 32]);
        let (c, mut init) = crate::session::Initiator::start(&key, true, true, true, true);
        let (_, mut ss, answer) =
            Session::respond(&key, &mut init, true, false, false, false).unwrap();
        let mut cs = c.finish(&key, &answer, true).unwrap();
        assert!(!cs.selective && !ss.selective);
        assert!(!cs.survey && !ss.survey);
        assert!(!cs.packet_fec && !ss.packet_fec);
        let mut a = ClientExchange::new();
        let mut b = ServerExchange::new();
        let mut response = vec![];
        for msg in a.flight().into_iter().skip(4) {
            let mut wire = cs.seal(&msg).unwrap();
            let (_, p) = ss.open(&mut wire).unwrap();
            response.extend(b.input(&mut ss, p).unwrap());
        }
        assert!(!response.is_empty());
        for p in response.into_iter().skip(4) {
            let mut wire = ss.seal(&p).unwrap();
            let (_, plain) = cs.open(&mut wire).unwrap();
            if a.input(&mut cs, plain).unwrap() {
                break;
            }
        }
        let mut wire = cs.seal(&[3]).unwrap();
        assert_eq!(ss.open(&mut wire).unwrap().1, [3]);
    }
}

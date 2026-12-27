//! Wire v2, sections 2–4 and 7. Only the packet layout and the
//! negotiation live here. All cryptographic primitives come from RustCrypto.
use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInOut};
use ctr::cipher::{InnerIvInit, StreamCipher};
use hkdf::Hkdf;
use rand::{Rng, RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::invalid;

pub type Key = Zeroizing<[u8; 32]>;
const VERSION: u8 = 2;
pub(crate) const PQ: u64 = 1;
pub(crate) const STREAM: u64 = 1 << 3;
pub(crate) const DATAGRAM: u64 = 1 << 4;
const HANDSHAKE: &[u8] = b"tsubasa-handshake-v1|";
const PHASE: u64 = 1 << 63;
pub(crate) const NUMBER_MASK: u64 = (1 << 56) - 1;
pub(crate) const OVERHEAD: usize = 28;

pub fn derive_psk(password: &[u8]) -> io::Result<Key> {
    if password.is_empty() {
        return Err(invalid("empty Tsubasa password"));
    }
    let params = argon2::Params::new(65536, 3, 4, Some(32))
        .map_err(|_| invalid("invalid Argon2 parameters"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password, b"tsubasa-psk-v1\0\0", key.as_mut())
        .map_err(|_| invalid("Tsubasa key derivation failed"))?;
    Ok(key)
}

fn expand(prk: &[u8], labels: &[&[u8]]) -> Key {
    let mut output = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::from_prk(prk)
        .expect("32-byte PRK")
        .expand_multi_info(labels, output.as_mut())
        .expect("32-byte output");
    output
}

fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn fresh_secret() -> StaticSecret {
    let mut secret = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(secret.as_mut());
    StaticSecret::from(*secret)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Prefix {
    #[default]
    Plain,
    Random,
    Tls,
}

pub(crate) struct Envelope {
    cipher: aes::Aes256Enc,
    mode: Prefix,
}

impl Envelope {
    pub(crate) fn new(psk: &Key, mode: Prefix) -> Self {
        let key = Sha256::new()
            .chain_update(b"tsubasa-obfs-v1\0")
            .chain_update(psk.as_slice())
            .finalize();
        let key = Zeroizing::new(<[u8; 32]>::from(key));
        Self {
            cipher: aes::Aes256Enc::new((&*key).into()),
            mode,
        }
    }

    pub(crate) fn overhead(&self) -> usize {
        if self.mode == Prefix::Plain { 0 } else { 17 }
    }

    fn apply(&self, buf: &mut [u8]) {
        let mut iv = [0; 16];
        iv[..12].copy_from_slice(&buf[5..17]);
        // Only the AES key schedule is reusable. Each v2 datagram gets
        // its own IV and a new stream cipher starting at counter zero.
        let core = ctr::CtrCore::inner_iv_init(self.cipher.clone(), &iv.into());
        ctr::Ctr32BE::<aes::Aes256Enc>::from_core(core).apply_keystream(&mut buf[17..]);
    }

    pub(crate) fn wrap(&self, data: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(self.overhead() + data.len());
        packet.resize(self.overhead(), 0);
        packet.extend_from_slice(data);
        self.finish(&mut packet);
        packet
    }
    pub(crate) fn finish(&self, packet: &mut [u8]) {
        if self.mode == Prefix::Plain {
            return;
        }
        let payload = packet.len() - 5;
        let head = &mut packet[..17];
        rand::thread_rng().fill_bytes(head);
        if self.mode == Prefix::Tls {
            head[..3].copy_from_slice(&[0x17, 3, 3]);
            head[3..5].copy_from_slice(&(payload as u16).to_be_bytes());
        }
        self.apply(packet);
    }

    pub(crate) fn unwrap<'a>(&self, data: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let n = self.overhead();
        if data.len() < n + 4 {
            return None;
        }
        if n != 0 {
            self.apply(data);
        }
        Some(&mut data[n..])
    }
}

fn now_caps(udp: bool) -> u64 {
    PQ | STREAM | if udp { DATAGRAM } else { 0 }
}

// Section 3.3 permits optional fields. An explicit, versioned tag avoids
// claiming a standard capability bit. The responder only echoes an offer.
const SELECTIVE: u8 = 0xf1;
const SELECTIVE_ID: &[u8] = b"shoes-sack/1";
// Optional authenticated offer/echo, independent of the v2 key schedule.
const SURVEY: u8 = 0xf2;
const SURVEY_ID: &[u8] = b"shoes-rate/1";
// R1 is a transport extension, offered inside the authenticated v2 header.
// It has no dependency on the idle survey, which is off for game sessions.
const PACKET_FEC: u8 = 0xf4;
const PACKET_FEC_ID: &[u8] = b"shoes-r1";
fn header(
    private: &StaticSecret,
    psk: &Key,
    client_key: Option<&[u8; 32]>,
    sid: u32,
    udp: bool,
    [selective, survey, packet_fec]: [bool; 3],
) -> Vec<u8> {
    let ours = PublicKey::from(private).to_bytes();
    let caps = now_caps(udp);
    let mut pkt = Vec::with_capacity(280);
    let mut iv = [0; 12];
    OsRng.fill_bytes(&mut iv);
    let (key, vers) = if let Some(client) = client_key {
        (expand(&**psk, &[HANDSHAKE, client, &ours]), &[VERSION][..])
    } else {
        pkt.extend_from_slice(&[0; 4]);
        (expand(&**psk, &[HANDSHAKE, &ours]), &[VERSION, VERSION][..])
    };
    pkt.extend_from_slice(&ours);
    pkt.extend_from_slice(&iv);
    let pos = pkt.len();
    pkt.extend_from_slice(&clock().to_be_bytes());
    if client_key.is_some() {
        pkt.extend_from_slice(&sid.to_be_bytes());
    }
    pkt.extend_from_slice(&[1, vers.len() as u8]);
    pkt.extend_from_slice(vers);
    pkt.extend_from_slice(&[2, 8]);
    pkt.extend_from_slice(&caps.to_le_bytes());
    if selective {
        pkt.extend_from_slice(&[SELECTIVE, SELECTIVE_ID.len() as u8]);
        pkt.extend_from_slice(SELECTIVE_ID);
    }
    if survey {
        pkt.extend_from_slice(&[SURVEY, SURVEY_ID.len() as u8]);
        pkt.extend_from_slice(SURVEY_ID);
    }
    if selective && packet_fec {
        pkt.extend_from_slice(&[PACKET_FEC, PACKET_FEC_ID.len() as u8]);
        pkt.extend_from_slice(PACKET_FEC_ID);
    }
    // The padding is encrypted with the rest of the handshake.
    let padded = rand::thread_rng().gen_range(128..=280) - 16;
    pkt.resize(padded.max(pkt.len()), 0);
    let aead = Aes256Gcm::new((&*key).into());
    let tag = aead
        .encrypt_inout_detached((&iv).into(), &ours, (&mut pkt[pos..]).into())
        .expect("bounded handshake");
    pkt.extend_from_slice(&tag);
    pkt
}

fn auth(key: &Key, packet: &mut [u8], response: bool) -> Option<(u32, u64, [bool; 3])> {
    let (head, rest) = packet.split_at_mut_checked(44)?;
    let n = rest.len().checked_sub(16)?;
    let (plain, tag) = rest.split_at_mut(n);
    Aes256Gcm::new((&**key).into())
        .decrypt_inout_detached(
            head[32..].try_into().ok()?,
            &head[..32],
            (&mut *plain).into(),
            (&*tag).try_into().ok()?,
        )
        .ok()?;
    let ts = u64::from_be_bytes(plain.get(..8)?.try_into().ok()?);
    if ts.abs_diff(clock()) > 120 {
        return None;
    }
    let id = if response {
        u32::from_be_bytes(plain.get(8..12)?.try_into().ok()?)
    } else {
        0
    };
    if response && id == 0 {
        return None;
    }
    let mut rest = plain.get(if response { 12.. } else { 8.. })?;
    let mut version = false;
    let mut caps = 0;
    let mut selective = false;
    let mut survey = false;
    let mut packet_fec = false;
    while !rest.is_empty() && rest[0] != 0 {
        let typ = rest[0];
        let n = usize::from(*rest.get(1)?);
        let field = rest.get(2..2 + n)?;
        rest = &rest[2 + n..];
        match typ {
            1 => {
                version = if response {
                    field == [VERSION]
                } else {
                    field.len() == 2 && field[0] <= VERSION && field[1] >= VERSION
                }
            }
            2 => {
                let mut b = [0; 8];
                b[..n.min(8)].copy_from_slice(&field[..n.min(8)]);
                caps = u64::from_le_bytes(b);
            }
            SELECTIVE if field == SELECTIVE_ID => selective = true,
            SURVEY if field == SURVEY_ID => survey = true,
            PACKET_FEC if field == PACKET_FEC_ID => packet_fec = true,
            _ => {}
        }
    }
    // This transport always requires both reliable streams and the v2 PQ upgrade.
    (version && caps & (PQ | STREAM) == (PQ | STREAM)).then_some((
        id,
        caps,
        [selective, survey, packet_fec],
    ))
}

pub(crate) struct Initiator(StaticSecret, bool, bool, bool);
impl Initiator {
    pub(crate) fn start(
        psk: &Key,
        udp: bool,
        selective: bool,
        survey: bool,
        packet_fec: bool,
    ) -> (Self, Vec<u8>) {
        let secret = fresh_secret();
        let hello = header(&secret, psk, None, 0, udp, [selective, survey, packet_fec]);
        (Self(secret, selective, survey, packet_fec), hello)
    }
    pub(crate) fn finish(&self, psk: &Key, received: &[u8], udp: bool) -> Option<Session> {
        if !(128..=280).contains(&received.len()) {
            return None;
        }
        let client = PublicKey::from(&self.0).to_bytes();
        let server: [u8; 32] = received[..32].try_into().ok()?;
        let k = expand(&**psk, &[HANDSHAKE, &client, &server]);
        let (id, caps, [echo, rate, repair]) = auth(&k, &mut received.to_vec(), true)?;
        let mut session = Session::new(id, psk, &self.0, &server, true, now_caps(udp) & caps)?;
        session.selective = self.1 && echo;
        session.survey = self.2 && rate;
        session.packet_fec = self.3 && repair && session.selective;
        Some(session)
    }
}

struct Keys {
    tx: Aes256Gcm,
    rx: Aes256Gcm,
}
impl Keys {
    fn derive(prk: &[u8], context: &[u8], client: bool) -> Self {
        let a = expand(prk, &[b"tsubasa key c2s ", context]);
        let b = expand(prk, &[b"tsubasa key s2c ", context]);
        let (send, recv) = if client { (a, b) } else { (b, a) };
        Self {
            tx: Aes256Gcm::new((&*send).into()),
            rx: Aes256Gcm::new((&*recv).into()),
        }
    }
}

// The replay window is updated only after successful packet authentication.
#[derive(Default)]
struct Replay {
    high: Option<u64>,
    bits: Box<[u64]>,
}
impl Replay {
    fn admit(&mut self, n: u64) -> bool {
        const WORDS: u64 = 128; // 8192 packets of reordering, 1 KiB per active path
        if self.bits.is_empty() {
            self.bits = vec![0; WORDS as usize].into_boxed_slice();
        }
        let hi = self.high.unwrap_or(n);
        // A slot is reused in 64-packet blocks. Never admit packets from a
        // retired word, even if their bit was already cleared for its successor.
        if hi / 64 >= n / 64 + WORDS {
            return false;
        }
        if n > hi {
            if n - hi >= WORDS * 64 {
                self.bits.fill(0);
            } else {
                for word in hi / 64 + 1..=n / 64 {
                    self.bits[(word % WORDS) as usize] = 0;
                }
            }
        }
        self.high = Some(hi.max(n));
        let word = &mut self.bits[((n / 64) % WORDS) as usize];
        let mask = 1u64 << (n % 64);
        if *word & mask != 0 {
            return false;
        }
        *word |= mask;
        true
    }
}

pub(crate) struct Session {
    pub id: u32,
    pub caps: u64,
    pub selective: bool,
    pub survey: bool,
    pub packet_fec: bool,
    client: bool,
    keys: [Option<Keys>; 2],
    chain: Option<Key>,
    next: [u64; 2],
    replay: [[Replay; 8]; 2],
}

impl Session {
    pub(crate) fn respond(
        psk: &Key,
        received: &mut [u8],
        udp: bool,
        selective: bool,
        survey: bool,
        packet_fec: bool,
    ) -> Option<([u8; 32], Self, Vec<u8>)> {
        if !(128..=280).contains(&received.len()) || received[..4] != [0; 4] {
            return None;
        }
        let client: [u8; 32] = received[4..36].try_into().ok()?;
        let k = expand(&**psk, &[HANDSHAKE, &client]);
        let (_, caps, [offer, rate, repair]) = auth(&k, &mut received[4..], false)?;
        let secret = fresh_secret();
        let id = OsRng.gen_range(1..=u32::MAX);
        let mut session = Self::new(id, psk, &secret, &client, false, caps & now_caps(udp))?;
        session.selective = offer && selective;
        session.survey = rate && survey;
        session.packet_fec = repair && packet_fec && session.selective;
        let reply = header(
            &secret,
            psk,
            Some(&client),
            id,
            udp,
            [session.selective, session.survey, session.packet_fec],
        );
        Some((client, session, reply))
    }

    fn new(
        id: u32,
        psk: &Key,
        secret: &StaticSecret,
        peer: &[u8; 32],
        client: bool,
        caps: u64,
    ) -> Option<Self> {
        let shared = secret.diffie_hellman(&PublicKey::from(*peer));
        if !shared.was_contributory() {
            return None;
        }
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&**psk), shared.as_bytes());
        let ours = PublicKey::from(secret).to_bytes();
        let (c, s) = if client { (&ours, peer) } else { (peer, &ours) };
        let mut transcript = [0u8; 65];
        transcript[..32].copy_from_slice(c);
        transcript[32..64].copy_from_slice(s);
        transcript[64] = VERSION;
        let mut label = b"v0|".to_vec();
        label.extend_from_slice(&transcript);
        let keys = Keys::derive(&prk, &label, client);
        let chain = expand(
            &prk,
            &[b"tsubasa chain v1|", &transcript, &caps.to_le_bytes()],
        );
        Some(Self {
            id,
            caps,
            client,
            selective: false,
            survey: false,
            packet_fec: false,
            keys: [Some(keys), None],
            chain: Some(chain),
            next: [0, 0],
            replay: Default::default(),
        })
    }

    pub(crate) fn upgrade(
        &mut self,
        shared: &[u8],
        public: &[u8],
        ciphertext: &[u8],
    ) -> io::Result<()> {
        let key = self
            .chain
            .take()
            .ok_or_else(|| invalid("session already upgraded"))?;
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&*key), shared);
        let mut label = b"pq v1|".to_vec();
        label.extend_from_slice(
            &Sha256::new()
                .chain_update(public)
                .chain_update(ciphertext)
                .finalize(),
        );
        self.keys[1] = Some(Keys::derive(&prk, &label, self.client));
        Ok(())
    }
    pub(crate) fn confirm(&mut self) {
        self.keys[0] = None;
    }
    pub(crate) fn seal(&mut self, frame: &[u8]) -> io::Result<Vec<u8>> {
        let mut wire = Vec::with_capacity(frame.len() + OVERHEAD);
        self.seal_into(frame, &mut wire)?;
        Ok(wire)
    }
    pub(crate) fn seal_into(&mut self, frame: &[u8], wire: &mut Vec<u8>) -> io::Result<()> {
        let phase = usize::from(frame.first().is_some_and(|b| b & 63 != 14));
        let key = self.keys[phase]
            .as_ref()
            .ok_or_else(|| invalid("incorrect Tsubasa send phase"))?;
        let pn = self.next[phase];
        if pn > NUMBER_MASK {
            return Err(invalid("session counter exhausted"));
        }
        self.next[phase] += 1;
        let counter = pn | if phase == 1 { PHASE } else { 0 };
        let start = wire.len();
        wire.extend_from_slice(&self.id.to_be_bytes());
        wire.extend_from_slice(&counter.to_be_bytes());
        wire.extend_from_slice(frame);
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        let (ad, body) = wire[start..].split_at_mut(12);
        let tag = key
            .tx
            .encrypt_inout_detached((&nonce).into(), ad, body.into())
            .map_err(|_| invalid("seal failed"))?;
        wire.extend_from_slice(&tag);
        Ok(())
    }
    pub(crate) fn open<'a>(&mut self, wire: &'a mut [u8]) -> Option<(u64, &'a [u8])> {
        if wire.len() < OVERHEAD + 1 || wire.get(..4)? != self.id.to_be_bytes() {
            return None;
        }
        let (ad, ct) = wire.split_at_mut(12);
        let counter = u64::from_be_bytes(ad[4..].try_into().ok()?);
        let path = (counter >> 56 & 127) as usize;
        let phase = usize::from(counter & PHASE != 0);
        let replay = self.replay[phase].get_mut(path)?;
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&ad[4..]);
        let (body, tag) = ct.split_at_mut(ct.len() - 16);
        self.keys[phase]
            .as_ref()?
            .rx
            .decrypt_inout_detached(
                (&nonce).into(),
                ad,
                (&mut *body).into(),
                (&*tag).try_into().ok()?,
            )
            .ok()?;
        if (body[0] & 63 == 14) != (phase == 0) || !replay.admit(counter & NUMBER_MASK) {
            return None;
        }
        Some((counter, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_handshake_replay_and_phases() {
        let key = Zeroizing::new([1; 32]);
        let (c, mut init) = Initiator::start(&key, true, true, true, true);
        assert!(
            Session::respond(
                &Zeroizing::new([2; 32]),
                &mut init.clone(),
                true,
                true,
                true,
                true
            )
            .is_none()
        );
        let (_, mut server, reply) =
            Session::respond(&key, &mut init, true, true, true, true).unwrap();
        let mut client = c.finish(&key, &reply, true).unwrap();
        assert_eq!(client.id, server.id);
        assert!(client.selective && server.selective);
        assert!(client.survey && server.survey);
        assert!(client.packet_fec && server.packet_fec);
        assert!(client.seal(&[15]).is_err());
        let mut data = client.seal(&[14, 1]).unwrap();
        let mut bad = data.clone();
        bad[20] ^= 1;
        assert!(server.open(&mut bad).is_none());
        assert!(server.open(&mut data.clone()).is_some());
        assert!(server.open(&mut data).is_none());
        for s in [&mut client, &mut server] {
            s.upgrade(&[4; 32], b"public", b"ct").unwrap();
            s.confirm();
        }
        let mut out = server.seal(&[15, 0, 0]).unwrap();
        assert_eq!(client.open(&mut out).unwrap().1, [15, 0, 0]);
        assert!(server.seal(&[14]).is_err());
    }
}

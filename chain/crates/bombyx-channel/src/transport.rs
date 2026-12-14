use bombyx_primitives::{Hash48, TaggedHasher, domain};
use bombyx_tx::ChainId;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Tag};
use ml_kem::array::Array;
use ml_kem::kem::Decapsulate;
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};

pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
pub const LEN_BYTES: usize = 3;
pub const TAG_LEN: usize = 16;
pub const MAX_FRAME: usize = (1 << 24) - 1;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("invalid ML-KEM encapsulation key")]
    BadKey,
    #[error("frame length {got} exceeds limit {limit}")]
    TooLong { got: usize, limit: usize },
    #[error("frame authentication failed")]
    Auth,
    #[error("frame counter exhausted")]
    Exhausted,
}

pub struct CipherState {
    len_key: [u8; 32],
    aead: ChaCha20Poly1305,
    counter: u64,
}

fn nonce(n: u64) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_le_bytes());
    b
}

impl CipherState {
    fn new(len_key: [u8; 32], data_key: [u8; 32]) -> Self {
        Self { len_key, aead: ChaCha20Poly1305::new(&data_key.into()), counter: 0 }
    }

    fn len_mask(&self) -> [u8; LEN_BYTES] {
        let mut m = [0u8; LEN_BYTES];
        ChaCha20::new(&self.len_key.into(), &nonce(self.counter).into()).apply_keystream(&mut m);
        m
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
        if plaintext.len() > MAX_FRAME {
            return Err(TransportError::TooLong { got: plaintext.len(), limit: MAX_FRAME });
        }
        let n = self.counter;
        let next = n.checked_add(1).ok_or(TransportError::Exhausted)?;
        let mut enc_len = [0u8; LEN_BYTES];
        let len = u32::try_from(plaintext.len()).map_err(|_| TransportError::TooLong { got: plaintext.len(), limit: MAX_FRAME })?;
        enc_len.copy_from_slice(&len.to_le_bytes()[..LEN_BYTES]);
        for (b, m) in enc_len.iter_mut().zip(self.len_mask()) {
            *b ^= m;
        }
        let mut out = Vec::with_capacity(LEN_BYTES + plaintext.len() + TAG_LEN);
        out.extend_from_slice(&enc_len);
        out.extend_from_slice(plaintext);
        let tag = self
            .aead
            .encrypt_inout_detached(&nonce(n).into(), &enc_len, (&mut out[LEN_BYTES..]).into())
            .map_err(|_| TransportError::TooLong { got: plaintext.len(), limit: MAX_FRAME })?;
        out.extend_from_slice(&tag);
        self.counter = next;
        Ok(out)
    }

    pub fn frame_len(&self, enc_len: &[u8; LEN_BYTES], limit: usize) -> Result<usize, TransportError> {
        let mut b = [0u8; 4];
        for (i, (e, m)) in enc_len.iter().zip(self.len_mask()).enumerate() {
            b[i] = e ^ m;
        }
        let len = u32::from_le_bytes(b) as usize;
        if len > limit.min(MAX_FRAME) {
            return Err(TransportError::TooLong { got: len, limit });
        }
        Ok(len + TAG_LEN)
    }

    pub fn open(&mut self, enc_len: &[u8; LEN_BYTES], mut body: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        let n = self.counter;
        let next = n.checked_add(1).ok_or(TransportError::Exhausted)?;
        if body.len() < TAG_LEN {
            return Err(TransportError::Auth);
        }
        let split = body.len() - TAG_LEN;
        let tag = Tag::try_from(&body[split..]).map_err(|_| TransportError::Auth)?;
        body.truncate(split);
        self.aead
            .decrypt_inout_detached(&nonce(n).into(), enc_len, (&mut body[..]).into(), &tag)
            .map_err(|_| TransportError::Auth)?;
        self.counter = next;
        Ok(body)
    }
}

pub struct Session {
    pub send: CipherState,
    pub recv: CipherState,
    pub id: Hash48,
}

fn transcript(b: &[u8]) -> Hash48 {
    let mut h = TaggedHasher::new(domain::P2P_TRANSCRIPT);
    h.update(b);
    h.finalize()
}

fn derive(label: &[u8], prk: &Hash48) -> [u8; 32] {
    let mut h = TaggedHasher::new(domain::P2P_KDF);
    h.update(label).update(prk.as_bytes());
    let mut k = [0u8; 32];
    k.copy_from_slice(&h.finalize().as_bytes()[..32]);
    k
}

#[derive(Clone, Copy)]
enum Ctx<'a> {
    P2p(&'a ChainId),
    Service,
}

fn session(ctx: Ctx<'_>, ss: &[u8], ek: &[u8], ct: &[u8], initiator: bool) -> Session {
    let mut h = TaggedHasher::new(domain::P2P_KDF);
    match ctx {
        Ctx::P2p(chain) => h.update(b"prk").update(chain.0.as_bytes()),
        Ctx::Service => h.update(b"svc-prk"),
    };
    h
        .update(ss)
        .update(transcript(ek).as_bytes())
        .update(transcript(ct).as_bytes());
    let prk = h.finalize();
    let i2r = CipherState::new(derive(b"i2r-len", &prk), derive(b"i2r-data", &prk));
    let r2i = CipherState::new(derive(b"r2i-len", &prk), derive(b"r2i-data", &prk));
    let mut h = TaggedHasher::new(domain::P2P_KDF);
    h.update(b"session").update(prk.as_bytes());
    let id = h.finalize();
    if initiator { Session { send: i2r, recv: r2i, id } } else { Session { send: r2i, recv: i2r, id } }
}

pub struct Initiator {
    dk: DecapsulationKey<MlKem768>,
    ek: [u8; EK_LEN],
}

impl Initiator {
    pub fn new(seed: [u8; 64]) -> Self {
        let dk = DecapsulationKey::<MlKem768>::from_seed(Array::from(seed));
        let mut ek = [0u8; EK_LEN];
        ek.copy_from_slice(&ml_kem::KeyExport::to_bytes(dk.encapsulation_key()));
        Self { dk, ek }
    }

    pub fn message(&self) -> &[u8; EK_LEN] {
        &self.ek
    }

    pub fn finish(self, chain: &ChainId, ct: &[u8; CT_LEN]) -> Session {
        self.finish_ctx(Ctx::P2p(chain), ct)
    }

    pub fn finish_service(self, ct: &[u8; CT_LEN]) -> Session {
        self.finish_ctx(Ctx::Service, ct)
    }

    fn finish_ctx(self, ctx: Ctx<'_>, ct: &[u8; CT_LEN]) -> Session {
        let ss = self.dk.decapsulate(&Array::from(*ct));
        session(ctx, &ss, &self.ek, ct, true)
    }
}

pub fn respond(chain: &ChainId, ek: &[u8; EK_LEN], m: [u8; 32]) -> Result<([u8; CT_LEN], Session), TransportError> {
    respond_ctx(Ctx::P2p(chain), ek, m)
}

pub fn respond_service(ek: &[u8; EK_LEN], m: [u8; 32]) -> Result<([u8; CT_LEN], Session), TransportError> {
    respond_ctx(Ctx::Service, ek, m)
}

fn respond_ctx(ctx: Ctx<'_>, ek: &[u8; EK_LEN], m: [u8; 32]) -> Result<([u8; CT_LEN], Session), TransportError> {
    let key = EncapsulationKey::<MlKem768>::new(&Array::from(*ek)).map_err(|_| TransportError::BadKey)?;
    let (ct, ss) = key.encapsulate_deterministic(&Array::from(m));
    let mut ct_b = [0u8; CT_LEN];
    ct_b.copy_from_slice(&ct);
    let s = session(ctx, &ss, ek, &ct_b, false);
    Ok((ct_b, s))
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    if getrandom::fill(&mut b).is_err() {
        std::process::abort();
    }
    b
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn pair(chain_i: &str, chain_r: &str) -> (Session, Session) {
        let i = Initiator::new([7; 64]);
        let (ct, r) = respond(&ChainId::from_network(chain_r), i.message(), [9; 32]).unwrap();
        (i.finish(&ChainId::from_network(chain_i), &ct), r)
    }

    fn roundtrip(tx: &mut CipherState, rx: &mut CipherState, msg: &[u8]) -> Result<Vec<u8>, TransportError> {
        let f = tx.seal(msg)?;
        let enc: [u8; 3] = f[..3].try_into().unwrap();
        let need = rx.frame_len(&enc, 1 << 20)?;
        if need != f.len() - 3 {
            return Err(TransportError::Auth);
        }
        rx.open(&enc, f[3..].to_vec())
    }

    fn rejected(r: Result<Vec<u8>, TransportError>) -> bool {
        matches!(r, Err(TransportError::Auth | TransportError::TooLong { .. }))
    }

    #[test]
    fn both_directions_roundtrip_and_session_id_matches() {
        let (mut i, mut r) = pair("devnet", "devnet");
        assert_eq!(i.id, r.id);
        for k in 0..20u8 {
            let m = vec![k; usize::from(k) * 37];
            assert_eq!(roundtrip(&mut i.send, &mut r.recv, &m).unwrap(), m);
            assert_eq!(roundtrip(&mut r.send, &mut i.recv, &m).unwrap(), m);
        }
        assert_ne!(i.send.seal(b"x").unwrap(), i.send.seal(b"x").unwrap());
    }

    #[test]
    fn tampering_any_byte_fails() {
        let (mut i, r) = pair("devnet", "devnet");
        let f = i.send.seal(b"hello bombyx").unwrap();
        for at in 0..f.len() {
            let mut rx = CipherState { len_key: r.recv.len_key, aead: r.recv.aead.clone(), counter: 0 };
            let mut g = f.clone();
            g[at] ^= 1;
            let enc: [u8; 3] = g[..3].try_into().unwrap();
            let res = rx.frame_len(&enc, 1 << 20).and_then(|need| {
                if need != g.len() - 3 {
                    return Err(TransportError::Auth);
                }
                rx.open(&enc, g[3..].to_vec())
            });
            assert!(res.is_err(), "byte {at}");
        }
    }

    #[test]
    fn wrong_network_replay_reflection_fail() {
        let (mut i, mut r) = pair("bombyx-devnet", "bombyx-devnet-other");
        assert_ne!(i.id, r.id);
        assert!(rejected(roundtrip(&mut i.send, &mut r.recv, b"version")));

        let (mut i, mut r) = pair("devnet", "devnet");
        let f1 = i.send.seal(b"one").unwrap();
        let enc: [u8; 3] = f1[..3].try_into().unwrap();
        r.recv.open(&enc, f1[3..].to_vec()).unwrap();
        assert!(rejected(r.recv.frame_len(&enc, 1 << 20).map(|_| Vec::<u8>::new()).and_then(|_| r.recv.open(&enc, f1[3..].to_vec()))));
        let f2 = i.send.seal(b"two").unwrap();
        let enc2: [u8; 3] = f2[..3].try_into().unwrap();
        assert!(rejected(i.recv.open(&enc2, f2[3..].to_vec())));
    }

    #[test]
    fn length_limit_checked_before_body() {
        let (mut i, r) = pair("devnet", "devnet");
        let f = i.send.seal(&vec![0u8; 5000]).unwrap();
        let enc: [u8; 3] = f[..3].try_into().unwrap();
        assert_eq!(r.recv.frame_len(&enc, 4096).unwrap_err(), TransportError::TooLong { got: 5000, limit: 4096 });
        assert!(i.send.seal(&vec![0u8; MAX_FRAME + 1]).is_err());
    }

    #[test]
    fn malformed_key_and_ciphertext() {
        assert_eq!(respond(&ChainId::from_network("d"), &[0xFF; EK_LEN], [1; 32]).err(), Some(TransportError::BadKey));
        let i = Initiator::new([3; 64]);
        let chain = ChainId::from_network("d");
        let (mut ct, mut r) = respond(&chain, i.message(), [4; 32]).unwrap();
        ct[0] ^= 1;
        let mut s = i.finish(&chain, &ct);
        assert!(rejected(roundtrip(&mut s.send, &mut r.recv, b"v")));
    }

    #[test]
    fn handshake_vector() {
        let (mut i, _) = pair("bombyx-devnet", "bombyx-devnet");
        assert_eq!(i.id.to_string(), "53e18556efde3056489da847f1979f68deea0f1f911a4b21a43f2bfdb2927ed94c86b79b68a42a7408a61ea289bf8c00");
        assert_eq!(hex(&i.send.seal(b"bombyx").unwrap()), "b1cf40a7ebe0bc3ce76390455b6c3e3c9e152b5027cf5b9692");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

use bombyx_crypto::{Address, Keypair};
use bombyx_primitives::{Hash48, TaggedHasher, domain};
use bombyx_tx::codec::Writer;
use bombyx_tx::{Authorization, ChainId, authorize};

use crate::Result;

pub const MAX_CLOCK_SKEW_SECS: u64 = 120;

fn len64(b: &[u8]) -> [u8; 8] {
    (b.len() as u64).to_le_bytes()
}

pub fn manifest_hash(manifest: &[u8]) -> Hash48 {
    let mut h = TaggedHasher::new(domain::MODEL_MANIFEST);
    h.update(manifest);
    h.finalize()
}

pub fn input_commitment(manifest: &Hash48, order: &Hash48, seq: u64, input: &[u8]) -> Hash48 {
    let mut h = TaggedHasher::new(domain::BATCH_INPUT);
    h.update(manifest.as_bytes())
        .update(order.as_bytes())
        .update(&seq.to_le_bytes())
        .update(&len64(input))
        .update(input);
    h.finalize()
}

pub fn result_commitment(order: &Hash48, seq: u64, input_commitment: &Hash48, result: &[u8]) -> Hash48 {
    let mut h = TaggedHasher::new(domain::BATCH_RESULT);
    h.update(order.as_bytes())
        .update(&seq.to_le_bytes())
        .update(input_commitment.as_bytes())
        .update(&len64(result))
        .update(result);
    h.finalize()
}

pub fn body_hash(body: &[u8]) -> Hash48 {
    let mut h = TaggedHasher::new(domain::GATEWAY_BODY);
    h.update(body);
    h.finalize()
}

#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub body: &'a [u8],
    pub time: u64,
    pub nonce: u64,
}

pub fn request_digest(chain: &ChainId, gateway: &Address, r: &Request<'_>) -> Hash48 {
    request_digest_hashed(chain, gateway, r.method, r.path, &body_hash(r.body), r.time, r.nonce)
}

pub fn request_digest_hashed(chain: &ChainId, gateway: &Address, method: &str, path: &str, body_hash: &Hash48, time: u64, nonce: u64) -> Hash48 {
    let mut w = Writer::new();
    w.hash(&chain.0).id(&gateway.0).bytes(method.as_bytes()).bytes(path.as_bytes()).hash(body_hash).u64(time).u64(nonce);
    let mut h = TaggedHasher::new(domain::GATEWAY_REQUEST);
    h.update(&w.into_bytes());
    h.finalize()
}

pub fn sign_request(chain: &ChainId, gateway: &Address, kp: &Keypair, r: &Request<'_>) -> Result<Authorization> {
    authorize(kp, &request_digest(chain, gateway, r)).map_err(|e| e.to_string())
}

pub fn verify_request(
    chain: &ChainId,
    gateway: &Address,
    r: &Request<'_>,
    auth: &Authorization,
    now: u64,
) -> Result<(Address, Hash48)> {
    if r.time.abs_diff(now) > MAX_CLOCK_SKEW_SECS {
        return Err(format!("request time {} outside ±{MAX_CLOCK_SKEW_SECS}s of server time {now}", r.time));
    }
    let d = request_digest(chain, gateway, r);
    match auth.policy.authorizes(&d, &auth.signature) {
        Ok(true) => Ok((auth.policy.address(), d)),
        _ => Err("invalid request signature".into()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    Unauthorized(String),
    Busy(String),
}

struct ReplayState {
    seen: std::collections::HashMap<Hash48, (u64, Address)>,
    by_signer: std::collections::HashMap<Address, usize>,
    in_flight: std::collections::HashSet<Hash48>,
    reserved_by_signer: std::collections::HashMap<Address, usize>,
    reserved_total: usize,
    last_sweep: u64,
}

pub struct PendingReplay {
    pub who: Address,
    digest: Hash48,
    exp: u64,
    state: std::sync::Arc<std::sync::Mutex<ReplayState>>,
    reserved: bool,
    committed: bool,
}

impl Drop for PendingReplay {
    fn drop(&mut self) {
        if !self.committed
            && let Ok(mut st) = self.state.lock()
        {
            st.in_flight.remove(&self.digest);
            if self.reserved {
                st.reserved_total = st.reserved_total.saturating_sub(1);
                if let Some(c) = st.reserved_by_signer.get_mut(&self.who) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        st.reserved_by_signer.remove(&self.who);
                    }
                }
            }
        }
    }
}

pub struct ReplayGuard {
    state: std::sync::Arc<std::sync::Mutex<ReplayState>>,
    cap: usize,
    per_signer_cap: usize,
}

impl ReplayGuard {
    pub fn new(cap: usize) -> Self {
        let per_signer_cap = (cap / 8).clamp(64, 16_384).min(cap.max(1));
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(ReplayState {
                seen: std::collections::HashMap::new(),
                by_signer: std::collections::HashMap::new(),
                in_flight: std::collections::HashSet::new(),
                reserved_by_signer: std::collections::HashMap::new(),
                reserved_total: 0,
                last_sweep: 0,
            })),
            cap,
            per_signer_cap,
        }
    }

    fn sweep(st: &mut ReplayState, now: u64) {
        st.seen.retain(|_, &mut (exp, who)| {
            if exp >= now {
                true
            } else {
                if let Some(c) = st.by_signer.get_mut(&who) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        st.by_signer.remove(&who);
                    }
                }
                false
            }
        });
        st.last_sweep = now;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify<'h>(
        &self,
        chain: &ChainId,
        service: &Address,
        method: &str,
        path: &str,
        body: &[u8],
        header: impl Fn(&str) -> Option<&'h str>,
        now: u64,
    ) -> std::result::Result<PendingReplay, AuthError> {
        use crate::http::{HDR_AUTH, HDR_NONCE, HDR_TIME};
        let unauth = |m: String| AuthError::Unauthorized(m);
        let h = |k: &str| header(k).ok_or_else(|| unauth(format!("missing header {k}")));
        let time: u64 = h(HDR_TIME)?.parse().map_err(|_| unauth("bad time header".into()))?;
        let nonce: u64 = h(HDR_NONCE)?.parse().map_err(|_| unauth("bad nonce header".into()))?;
        let auth_bytes = crate::hex_bytes(h(HDR_AUTH)?).map_err(unauth)?;
        let auth = Authorization::from_bytes(&auth_bytes).map_err(|e| unauth(e.to_string()))?;
        let req = Request { method, path, body, time, nonce };
        let (who, digest) = verify_request(chain, service, &req, &auth, now).map_err(unauth)?;
        {
            let mut st = self.state.lock().map_err(|_| AuthError::Busy("replay cache poisoned".into()))?;
            if st.seen.contains_key(&digest) || !st.in_flight.insert(digest) {
                return Err(unauth("replayed request".into()));
            }
        }
        // Cap expiry window so a caller cannot pin replay entries past now + MAX_CLOCK_SKEW_SECS.
        let exp = time.saturating_add(MAX_CLOCK_SKEW_SECS).min(now.saturating_add(MAX_CLOCK_SKEW_SECS.saturating_mul(2)));
        Ok(PendingReplay { who, digest, exp, state: std::sync::Arc::clone(&self.state), reserved: false, committed: false })
    }

    /// Atomically reserves a slot in the replay cache before running a mutating handler,
    /// guaranteeing `commit()` cannot fail with `Busy` after side effects have been persisted.
    pub fn reserve(&self, p: &mut PendingReplay, now: u64) -> std::result::Result<(), AuthError> {
        if p.reserved {
            return Ok(());
        }
        let mut st = self.state.lock().map_err(|_| AuthError::Busy("replay cache poisoned".into()))?;
        let signer_used = st.by_signer.get(&p.who).copied().unwrap_or(0) + st.reserved_by_signer.get(&p.who).copied().unwrap_or(0);
        let total_used = st.seen.len() + st.reserved_total;
        if (signer_used >= self.per_signer_cap || total_used >= self.cap) && now > st.last_sweep {
            Self::sweep(&mut st, now);
        }
        let signer_used = st.by_signer.get(&p.who).copied().unwrap_or(0) + st.reserved_by_signer.get(&p.who).copied().unwrap_or(0);
        if signer_used >= self.per_signer_cap {
            return Err(AuthError::Busy("too many recent requests from this signer, retry later".into()));
        }
        if st.seen.len() + st.reserved_total >= self.cap {
            return Err(AuthError::Busy("replay cache full, retry later".into()));
        }
        st.reserved_total += 1;
        *st.reserved_by_signer.entry(p.who).or_insert(0) += 1;
        p.reserved = true;
        Ok(())
    }

    pub fn commit(&self, mut p: PendingReplay, now: u64) -> std::result::Result<(), AuthError> {
        let mut st = self.state.lock().map_err(|_| AuthError::Busy("replay cache poisoned".into()))?;
        st.in_flight.remove(&p.digest);
        let was_reserved = p.reserved;
        if was_reserved {
            st.reserved_total = st.reserved_total.saturating_sub(1);
            if let Some(c) = st.reserved_by_signer.get_mut(&p.who) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    st.reserved_by_signer.remove(&p.who);
                }
            }
            p.reserved = false;
        }
        p.committed = true;
        if st.seen.contains_key(&p.digest) {
            return Err(AuthError::Unauthorized("replayed request".into()));
        }
        if !was_reserved {
            let signer_used = st.by_signer.get(&p.who).copied().unwrap_or(0) + st.reserved_by_signer.get(&p.who).copied().unwrap_or(0);
            let total_used = st.seen.len() + st.reserved_total;
            if (signer_used >= self.per_signer_cap || total_used >= self.cap) && now > st.last_sweep {
                Self::sweep(&mut st, now);
            }
            let signer_used = st.by_signer.get(&p.who).copied().unwrap_or(0) + st.reserved_by_signer.get(&p.who).copied().unwrap_or(0);
            if signer_used >= self.per_signer_cap {
                return Err(AuthError::Busy("too many recent requests from this signer, retry later".into()));
            }
            if st.seen.len() + st.reserved_total >= self.cap {
                return Err(AuthError::Busy("replay cache full, retry later".into()));
            }
        }
        st.seen.insert(p.digest, (p.exp, p.who));
        *st.by_signer.entry(p.who).or_insert(0) += 1;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.state.lock().map_or(0, |st| st.seen.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authenticate<'h>(
        &self,
        chain: &ChainId,
        service: &Address,
        method: &str,
        path: &str,
        body: &[u8],
        header: impl Fn(&str) -> Option<&'h str>,
        now: u64,
    ) -> std::result::Result<Address, AuthError> {
        let p = self.verify(chain, service, method, path, body, header, now)?;
        let who = p.who;
        self.commit(p, now)?;
        Ok(who)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use bombyx_crypto::SpendPolicy;

    use super::*;
    use bombyx_primitives::Hash32;

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }

    #[test]
    fn commitment_vectors() {
        let m = manifest_hash(b"qwen3-8b-int7-pouw-mixed\n");
        let order = Hash48([0x10; 48]);
        let input = b"{\"id\":1,\"text\":\"hello\"}\n";
        let ic = input_commitment(&m, &order, 3, input);
        let rc = result_commitment(&order, 3, &ic, b"{\"id\":1,\"out\":\"x\"}\n");
        assert_eq!(m.to_string(), "d1635d2658e4a5a9d4bc32c6af1f884f9cb5c65dd6f38d30a10707514d3ce7a7b33cb59b6f705be0f9bdb61ec8665023");
        assert_eq!(ic.to_string(), "349940411ff9545c335bfb8ea95cb03a315e61d7a61fb7ca1dab2e6d47255b1eb9299b8686edbd53ecc4e2925f1045ad");
        assert_eq!(rc.to_string(), "20a71c5a75c436096126187a227939773a209881d8c6b7ca19d349f9e0bce3a129ec1a75b27109866b3e493b06859f90");
        let chain = ChainId::from_network("devnet");
        let gw = Address(Hash32([0x44; 32]));
        let r = Request { method: "PUT", path: "/v1/orders/x/batches/3/result", body: b"abc", time: 1_800_000_000, nonce: 0x0102_0304_0506_0708 };
        assert_eq!(request_digest(&chain, &gw, &r).to_string(), "bf20d863a4b9389886d70cc321c0acf352ee43cd790ee4f4018583b93f46e0d58d989f363a67d173908353a7a91ba78e");
    }

    #[test]
    fn commitments_bind_every_field() {
        let (m, m2) = (manifest_hash(b"a"), manifest_hash(b"b"));
        let (o, o2) = (Hash48([1; 48]), Hash48([2; 48]));
        let base = input_commitment(&m, &o, 1, b"xy");
        for other in [
            input_commitment(&m2, &o, 1, b"xy"),
            input_commitment(&m, &o2, 1, b"xy"),
            input_commitment(&m, &o, 2, b"xy"),
            input_commitment(&m, &o, 1, b"xz"),
        ] {
            assert_ne!(base, other);
        }
        let r = result_commitment(&o, 1, &base, b"r");
        assert_ne!(r, result_commitment(&o, 1, &input_commitment(&m, &o, 1, b"xz"), b"r"));
        assert_ne!(r, result_commitment(&o2, 1, &base, b"r"));
        assert_ne!(r, result_commitment(&o, 2, &base, b"r"));
        assert_ne!(r, result_commitment(&o, 1, &base, b"s"));
    }

    #[test]
    fn request_signature_binds_and_expires() {
        let chain = ChainId::from_network("devnet");
        let gw = Address(Hash32([0x44; 32]));
        let k = kp(1);
        let r = Request { method: "PUT", path: "/v1/orders/x/batches/3/result", body: b"abc", time: 1_000, nonce: 7 };
        let a = sign_request(&chain, &gw, &k, &r).unwrap();
        let (who, _) = verify_request(&chain, &gw, &r, &a, 1_050).unwrap();
        assert_eq!(who, SpendPolicy::MlDsa65(k.public_key().clone()).address());
        assert!(verify_request(&chain, &gw, &r, &a, 1_000 + MAX_CLOCK_SKEW_SECS).is_ok());
        assert!(verify_request(&chain, &gw, &r, &a, 1_000 + MAX_CLOCK_SKEW_SECS + 1).is_err());
        let other_gw = Address(Hash32([0x45; 32]));
        assert!(verify_request(&chain, &other_gw, &r, &a, 1_000).is_err());
        assert!(verify_request(&ChainId::from_network("other"), &gw, &r, &a, 1_000).is_err());
        for bad in [
            Request { method: "GET", ..r },
            Request { path: "/v1/orders/x/batches/4/result", ..r },
            Request { body: b"abd", ..r },
            Request { time: 1_001, ..r },
            Request { nonce: 8, ..r },
        ] {
            assert!(verify_request(&chain, &gw, &bad, &a, 1_000).is_err());
        }
    }
}

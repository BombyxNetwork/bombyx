use core::fmt;

use sha2::{Digest, Sha256, Sha384};

pub const HASH_LEN: usize = 48;
pub const ID_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash48(pub [u8; HASH_LEN]);

impl Hash48 {
    pub const ZERO: Self = Self([0u8; HASH_LEN]);

    pub fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }
}

impl fmt::Debug for Hash48 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash48({self})")
    }
}

impl fmt::Display for Hash48 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Hash32(pub [u8; ID_LEN]);

impl Hash32 {
    pub const ZERO: Self = Self([0u8; ID_LEN]);

    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }
}

impl From<Hash32> for [u8; ID_LEN] {
    fn from(h: Hash32) -> Self {
        h.0
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash32({self})")
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

pub mod domain {
    pub const TX_ID: &[u8] = b"bombyx/v1/tx-id";
    pub const SIGHASH: &[u8] = b"bombyx/v1/sighash";
    pub const BLOCK_ID: &[u8] = b"bombyx/v1/block-id";
    pub const MERKLE_LEAF: &[u8] = b"bombyx/v1/merkle-leaf";
    pub const MERKLE_NODE: &[u8] = b"bombyx/v1/merkle-node";
    pub const MERKLE_EMPTY: &[u8] = b"bombyx/v1/merkle-empty";
    pub const POUW_CHALLENGE: &[u8] = b"bombyx/v1/pouw-challenge";
    pub const CERTIFICATE: &[u8] = b"bombyx/v1/certificate";
    pub const DEV_WORK: &[u8] = b"bombyx/v1/dev-work";
    pub const CHAIN_ID: &[u8] = b"bombyx/v1/chain-id";
    pub const WTX_ID: &[u8] = b"bombyx/v1/wtx-id";
    pub const ORDER_ID: &[u8] = b"bombyx/v1/order-id";
    pub const ORDER_MSG: &[u8] = b"bombyx/v1/order-msg";
    pub const RECEIPT: &[u8] = b"bombyx/v1/receipt";
    pub const POUW_STATEMENT: &[u8] = b"bombyx/v1/pouw-statement";
    pub const P2P_KDF: &[u8] = b"bombyx/v1/p2p-kdf";
    pub const P2P_TRANSCRIPT: &[u8] = b"bombyx/v1/p2p-transcript";
    pub const SVC_AUTH: &[u8] = b"bombyx/v1/svc-auth";
    pub const MODEL_MANIFEST: &[u8] = b"bombyx/v1/model-manifest";
    pub const BATCH_INPUT: &[u8] = b"bombyx/v1/batch-input";
    pub const BATCH_RESULT: &[u8] = b"bombyx/v1/batch-result";
    pub const GATEWAY_BODY: &[u8] = b"bombyx/v1/gateway-body";
    pub const GATEWAY_REQUEST: &[u8] = b"bombyx/v1/gateway-request";
    pub const WALLET_KEY: &[u8] = b"bombyx/v1/wallet-key";
    pub const ADDRESS: &[u8] = b"bombyx/v1/address32";
    pub const DEV_FUND: &[u8] = b"bombyx/v1/dev-fund32";
    pub const PROGRAM_ID: &[u8] = b"bombyx/v1/program32";
    pub const PROGRAM_SALTED: &[u8] = b"bombyx/v1/program-salted32";
    pub const SYSTEM_PROGRAM: &[u8] = b"bombyx/v1/system-program32";
    pub const PDA: &[u8] = b"bombyx/v1/pda32";
    pub const LOADER: &[u8] = b"bombyx/v1/loader32";
    pub const PROGRAM_META: &[u8] = b"bombyx/v1/program-meta32";
    pub const MULTISIG_COMMIT: &[u8] = b"bombyx/v1/multisig-commit";
    pub const CONTRACT_SIG: &[u8] = b"bombyx/v1/contract-sig";
    pub const CONTRACT_HASH: &[u8] = b"bombyx/v1/contract-hash";
    pub const STATE_ACCOUNT: &[u8] = b"bombyx/v1/state-account";
    pub const STATE_LEAF: &[u8] = b"bombyx/v1/state-leaf";
    pub const STATE_NODE: &[u8] = b"bombyx/v1/state-node";
    pub const STATE_EMPTY: &[u8] = b"bombyx/v1/state-empty";
    pub const VOTE_KEY: &[u8] = b"bombyx/v1/vote-key";
    pub const VOTE: &[u8] = b"bombyx/v1/vote";
    pub const TBLOCK_ID: &[u8] = b"bombyx/v1/tblock-id";
    pub const TBLOCK_AUX: &[u8] = b"bombyx/v1/tblock-aux";
    pub const LEADER: &[u8] = b"bombyx/v1/leader";
    pub const PARTICIPATION_SLOT: &[u8] = b"bombyx/v1/participation-slot";
    pub const SEAT_FEES: &[u8] = b"bombyx/v1/seat-fees";
    pub const VOTE_ID: &[u8] = b"bombyx/v1/vote-id";
    pub const FINAL_PROOF_ID: &[u8] = b"bombyx/v1/final-proof-id";
}

pub struct TaggedHasher(Sha384);

impl TaggedHasher {
    pub fn new(tag: &[u8]) -> Self {
        let len = u8::try_from(tag.len()).expect("domain tag must be < 256 bytes");
        let mut h = Sha384::new();
        h.update([len]);
        h.update(tag);
        Self(h)
    }

    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.update(data);
        self
    }

    pub fn finalize(self) -> Hash48 {
        let out = self.0.finalize();
        let mut a = [0u8; HASH_LEN];
        a.copy_from_slice(&out);
        Hash48(a)
    }
}

pub struct TaggedHasher32(Sha256);

impl TaggedHasher32 {
    pub fn new(tag: &[u8]) -> Self {
        let len = u8::try_from(tag.len()).expect("domain tag must be < 256 bytes");
        let mut h = Sha256::new();
        h.update([len]);
        h.update(tag);
        Self(h)
    }

    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.update(data);
        self
    }

    pub fn finalize(self) -> Hash32 {
        Hash32(self.0.finalize().into())
    }
}

pub fn tagged_hash32(tag: &[u8], data: &[u8]) -> Hash32 {
    let mut h = TaggedHasher32::new(tag);
    h.update(data);
    h.finalize()
}

pub fn tagged_hash(tag: &[u8], data: &[u8]) -> Hash48 {
    let mut h = TaggedHasher::new(tag);
    h.update(data);
    h.finalize()
}

pub fn program_id(txid: &Hash48, index: u16) -> Hash32 {
    let mut h = TaggedHasher32::new(domain::PROGRAM_ID);
    h.update(txid.as_bytes()).update(&index.to_le_bytes());
    h.finalize()
}

pub fn program_id_salted(authority: &Hash32, salt: &Hash32, code: &[u8]) -> Hash32 {
    let mut h = TaggedHasher32::new(domain::PROGRAM_SALTED);
    h.update(authority.as_bytes()).update(salt.as_bytes()).update(code);
    h.finalize()
}

pub fn system_program_id(name: &str) -> Hash32 {
    tagged_hash32(domain::SYSTEM_PROGRAM, name.as_bytes())
}

pub fn state_root_of(accounts: &[(Hash32, Hash48)]) -> Hash48 {
    fn bit(id: &Hash32, i: usize) -> bool {
        (id.0[i / 8] >> (7 - i % 8)) & 1 == 1
    }
    fn go(set: &[(Hash32, Hash48)], depth: usize) -> Hash48 {
        match set {
            [] => state_empty(),
            [(id, v)] => state_leaf(id, v),
            _ => {
                let at = set.partition_point(|(id, _)| !bit(id, depth));
                state_node(&go(&set[..at], depth + 1), &go(&set[at..], depth + 1))
            }
        }
    }
    debug_assert!(accounts.windows(2).all(|w| w[0].0 < w[1].0));
    go(accounts, 0)
}

pub fn state_empty() -> Hash48 {
    tagged_hash(domain::STATE_EMPTY, b"")
}

pub fn state_leaf(id: &Hash32, value_hash: &Hash48) -> Hash48 {
    let mut h = TaggedHasher::new(domain::STATE_LEAF);
    h.update(&id.0).update(&value_hash.0);
    h.finalize()
}

pub fn state_node(left: &Hash48, right: &Hash48) -> Hash48 {
    let mut h = TaggedHasher::new(domain::STATE_NODE);
    h.update(&left.0).update(&right.0);
    h.finalize()
}

pub fn merkle_root(leaves: &[Hash48]) -> Hash48 {
    if leaves.is_empty() {
        return tagged_hash(domain::MERKLE_EMPTY, &[]);
    }
    let mut level: Vec<Hash48> = leaves
        .iter()
        .map(|l| tagged_hash(domain::MERKLE_LEAF, &l.0))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            match pair {
                [l, r] => {
                    let mut h = TaggedHasher::new(domain::MERKLE_NODE);
                    h.update(&l.0).update(&r.0);
                    next.push(h.finalize());
                }
                [single] => next.push(*single),
                _ => unreachable!("chunks(2) yields 1 or 2 items"),
            }
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_hash_is_length_prefixed_sha384() {
        let mut raw = Sha384::new();
        raw.update([3u8]);
        raw.update(b"abc");
        raw.update(b"xyz");
        let expect = raw.finalize();
        assert_eq!(tagged_hash(b"abc", b"xyz").0.as_slice(), expect.as_slice());
    }

    #[test]
    fn tagged_hash32_is_length_prefixed_sha256() {
        let mut raw = Sha256::new();
        raw.update([3u8]);
        raw.update(b"abc");
        raw.update(b"xyz");
        assert_eq!(tagged_hash32(b"abc", b"xyz").0.as_slice(), raw.finalize().as_slice());
    }

    #[test]
    fn domains_separate() {
        assert_ne!(tagged_hash(b"ab", b"cxyz"), tagged_hash(b"abc", b"xyz"));
        assert_ne!(
            tagged_hash(domain::TX_ID, b"x"),
            tagged_hash(domain::BLOCK_ID, b"x")
        );
    }

    #[test]
    fn known_vector_empty() {
        let h = tagged_hash(domain::TX_ID, b"");
        let mut raw = Sha384::new();
        raw.update([domain::TX_ID.len() as u8]);
        raw.update(domain::TX_ID);
        assert_eq!(h.0.as_slice(), raw.finalize().as_slice());
    }

    fn leaf(i: u8) -> Hash48 {
        Hash48([i; HASH_LEN])
    }

    #[test]
    fn merkle_single_and_odd_promotion() {
        let a = leaf(1);
        assert_eq!(merkle_root(&[a]), tagged_hash(domain::MERKLE_LEAF, &a.0));
        let (b, c) = (leaf(2), leaf(3));
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, c]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }

    #[test]
    fn merkle_leaf_cannot_masquerade_as_node() {
        let (a, b) = (leaf(7), leaf(8));
        let two = merkle_root(&[a, b]);
        let la = tagged_hash(domain::MERKLE_LEAF, &a.0);
        let lb = tagged_hash(domain::MERKLE_LEAF, &b.0);
        let mut h = TaggedHasher::new(domain::MERKLE_NODE);
        h.update(&la.0).update(&lb.0);
        assert_eq!(two, h.finalize());
    }
}

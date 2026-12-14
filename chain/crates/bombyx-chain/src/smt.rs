use bombyx_primitives::{HASH_LEN, Hash32, Hash48, ID_LEN, state_empty, state_leaf, state_node};

use crate::chain::ChainError;

pub type NodeKey = [u8; 2 + ID_LEN];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    Internal(Hash48),
    Leaf { id: Hash32, hash: Hash48 },
}

impl Node {
    pub fn hash(&self) -> Hash48 {
        match self {
            Self::Internal(h) | Self::Leaf { hash: h, .. } => *h,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Internal(h) => [&[1u8][..], h.as_bytes()].concat(),
            Self::Leaf { id, hash } => [&[2u8][..], id.as_bytes(), hash.as_bytes()].concat(),
        }
    }

    pub fn decode(b: &[u8]) -> Result<Self, ChainError> {
        let h = |s: &[u8]| -> Result<Hash48, ChainError> {
            Ok(Hash48(s.try_into().map_err(|_| ChainError::Store("smt node hash".into()))?))
        };
        match b.split_first() {
            Some((1, r)) if r.len() == HASH_LEN => Ok(Self::Internal(h(r)?)),
            Some((2, r)) if r.len() == ID_LEN + HASH_LEN => {
                let id = Hash32(r[..ID_LEN].try_into().map_err(|_| ChainError::Store("smt leaf id".into()))?);
                Ok(Self::Leaf { id, hash: h(&r[ID_LEN..])? })
            }
            _ => Err(ChainError::Store("bad smt node".into())),
        }
    }
}

pub trait NodeStore {
    fn get(&mut self, key: &NodeKey) -> Result<Option<Node>, ChainError>;
    fn put(&mut self, key: &NodeKey, node: &Node) -> Result<(), ChainError>;
    fn del(&mut self, key: &NodeKey) -> Result<(), ChainError>;
}

pub fn bit(id: &Hash32, i: usize) -> bool {
    (id.0[i / 8] >> (7 - i % 8)) & 1 == 1
}

fn key(depth: usize, prefix: &Hash32) -> NodeKey {
    let mut k = [0u8; 2 + ID_LEN];
    k[..2].copy_from_slice(&u16::try_from(depth).expect("depth ≤ 256").to_be_bytes());
    k[2..].copy_from_slice(prefix.as_bytes());
    k
}

fn with_bit(prefix: &Hash32, i: usize) -> Hash32 {
    let mut p = *prefix;
    p.0[i / 8] |= 1 << (7 - i % 8);
    p
}

fn opt_hash(n: Option<&Node>) -> Hash48 {
    n.map_or_else(state_empty, Node::hash)
}

pub type Change = (Hash32, Option<Hash48>);

pub fn root(store: &mut impl NodeStore) -> Result<Hash48, ChainError> {
    Ok(opt_hash(store.get(&key(0, &Hash32::ZERO))?.as_ref()))
}

pub fn apply(store: &mut impl NodeStore, changes: &[Change]) -> Result<Hash48, ChainError> {
    if !changes.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(ChainError::Store("smt changes not strictly sorted".into()));
    }
    let n = update(store, 0, &Hash32::ZERO, changes)?;
    Ok(opt_hash(n.as_ref()))
}

fn split(changes: &[Change], depth: usize) -> usize {
    changes.partition_point(|(id, _)| !bit(id, depth))
}

fn update(store: &mut impl NodeStore, depth: usize, prefix: &Hash32, changes: &[Change]) -> Result<Option<Node>, ChainError> {
    let k = key(depth, prefix);
    let cur = store.get(&k)?;
    if changes.is_empty() {
        return Ok(cur);
    }
    match cur {
        Some(Node::Internal(_)) => {
            let at = split(changes, depth);
            let right = with_bit(prefix, depth);
            let l = update(store, depth + 1, prefix, &changes[..at])?;
            let r = update(store, depth + 1, &right, &changes[at..])?;
            match (l, r) {
                (None, None) => {
                    store.del(&k)?;
                    Ok(None)
                }
                (Some(leaf @ Node::Leaf { .. }), None) | (None, Some(leaf @ Node::Leaf { .. })) => {
                    store.del(&key(depth + 1, prefix))?;
                    store.del(&key(depth + 1, &right))?;
                    store.put(&k, &leaf)?;
                    Ok(Some(leaf))
                }
                (l, r) => {
                    let n = Node::Internal(state_node(&opt_hash(l.as_ref()), &opt_hash(r.as_ref())));
                    store.put(&k, &n)?;
                    Ok(Some(n))
                }
            }
        }
        cur => {
            let mut set: Vec<(Hash32, Hash48)> =
                changes.iter().filter_map(|(id, v)| v.map(|v| (*id, state_leaf(id, &v)))).collect();
            if let Some(Node::Leaf { id, hash }) = cur {
                store.del(&k)?;
                if changes.binary_search_by(|(c, _)| c.cmp(&id)).is_err() {
                    let pos = set.partition_point(|(x, _)| *x < id);
                    set.insert(pos, (id, hash));
                }
            }
            build(store, depth, prefix, &set)
        }
    }
}

fn build(store: &mut impl NodeStore, depth: usize, prefix: &Hash32, set: &[(Hash32, Hash48)]) -> Result<Option<Node>, ChainError> {
    let n = match set {
        [] => return Ok(None),
        [(id, hash)] => Node::Leaf { id: *id, hash: *hash },
        _ => {
            if depth >= 8 * ID_LEN {
                return Err(ChainError::Store("smt: duplicate id".into()));
            }
            let at = set.partition_point(|(id, _)| !bit(id, depth));
            let l = build(store, depth + 1, prefix, &set[..at])?;
            let r = build(store, depth + 1, &with_bit(prefix, depth), &set[at..])?;
            Node::Internal(state_node(&opt_hash(l.as_ref()), &opt_hash(r.as_ref())))
        }
    };
    store.put(&key(depth, prefix), &n)?;
    Ok(Some(n))
}

pub fn root_of(accounts: &[(Hash32, Hash48)]) -> Hash48 {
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use bombyx_primitives::tagged_hash;

    #[derive(Default)]
    struct Mem(BTreeMap<NodeKey, Node>);

    impl NodeStore for Mem {
        fn get(&mut self, key: &NodeKey) -> Result<Option<Node>, ChainError> {
            Ok(self.0.get(key).copied())
        }
        fn put(&mut self, key: &NodeKey, node: &Node) -> Result<(), ChainError> {
            self.0.insert(*key, *node);
            Ok(())
        }
        fn del(&mut self, key: &NodeKey) -> Result<(), ChainError> {
            self.0.remove(key);
            Ok(())
        }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn id(rng: &mut Rng, shared: usize) -> Hash32 {
        let mut b = [0u8; 32];
        for x in &mut b {
            *x = rng.next() as u8;
        }
        for i in 0..shared {
            b[i / 8] &= !(1 << (7 - i % 8));
        }
        Hash32(b)
    }

    fn reference(state: &BTreeMap<Hash32, Hash48>) -> Hash48 {
        root_of(&state.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>())
    }

    fn expected_nodes(state: &BTreeMap<Hash32, Hash48>) -> BTreeMap<NodeKey, Node> {
        fn go(set: &[(Hash32, Hash48)], depth: usize, prefix: Hash32, out: &mut BTreeMap<NodeKey, Node>) -> Hash48 {
            let n = match set {
                [] => return state_empty(),
                [(id, v)] => Node::Leaf { id: *id, hash: state_leaf(id, v) },
                _ => {
                    let at = set.partition_point(|(id, _)| !bit(id, depth));
                    let l = go(&set[..at], depth + 1, prefix, out);
                    let r = go(&set[at..], depth + 1, with_bit(&prefix, depth), out);
                    Node::Internal(state_node(&l, &r))
                }
            };
            out.insert(key(depth, &prefix), n);
            n.hash()
        }
        let set: Vec<_> = state.iter().map(|(k, v)| (*k, *v)).collect();
        let mut out = BTreeMap::new();
        go(&set, 0, Hash32::ZERO, &mut out);
        out
    }

    fn changes(m: &BTreeMap<Hash32, Option<Hash48>>) -> Vec<Change> {
        m.iter().map(|(id, v)| (*id, *v)).collect()
    }

    #[test]
    fn empty_and_single() {
        let mut s = Mem::default();
        assert_eq!(root(&mut s).unwrap(), state_empty());
        assert_eq!(apply(&mut s, &[]).unwrap(), state_empty());
        let (a, v) = (Hash32([0x80; 32]), Hash48([1; 48]));
        let r = apply(&mut s, &[(a, Some(v))]).unwrap();
        assert_eq!(r, state_leaf(&a, &v), "single account: root is the leaf");
        assert_eq!(apply(&mut s, &[(a, None)]).unwrap(), state_empty());
        assert!(s.0.is_empty(), "no nodes left after deleting all");
        assert_eq!(apply(&mut s, &[(a, None)]).unwrap(), state_empty());
    }

    #[test]
    fn unsorted_changes_rejected() {
        let (a, b) = (Hash32([1; 32]), Hash32([2; 32]));
        let mut s = Mem::default();
        assert!(apply(&mut s, &[(b, None), (a, None)]).is_err());
        assert!(apply(&mut s, &[(a, None), (a, None)]).is_err());
    }

    #[test]
    fn incremental_matches_reference() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut s = Mem::default();
        let mut state: BTreeMap<Hash32, Hash48> = BTreeMap::new();
        let mut pool: Vec<Hash32> = Vec::new();
        for round in 0..300 {
            let mut batch: BTreeMap<Hash32, Option<Hash48>> = BTreeMap::new();
            for _ in 0..(1 + rng.next() % 6) {
                let r = rng.next() % 10;
                let target = if r < 4 || pool.is_empty() {
                    let shared = [0, 0, 8, 40, 200, 255][(rng.next() % 6) as usize];
                    let n = id(&mut rng, shared);
                    pool.push(n);
                    n
                } else {
                    pool[(rng.next() % pool.len() as u64) as usize]
                };
                let val = if r >= 8 { None } else { Some(tagged_hash(b"v", &rng.next().to_le_bytes())) };
                batch.insert(target, val);
            }
            let got = apply(&mut s, &changes(&batch)).unwrap();
            for (k, v) in &batch {
                match v {
                    Some(v) => state.insert(*k, *v),
                    None => state.remove(k),
                };
            }
            assert_eq!(got, reference(&state), "round {round}");
            assert_eq!(s.0, expected_nodes(&state), "round {round}: stored nodes differ from the full tree");
        }
        assert!(state.len() > 50, "test should cover enough accounts");
        let all: BTreeMap<_, _> = state.keys().map(|k| (*k, None)).collect();
        assert_eq!(apply(&mut s, &changes(&all)).unwrap(), state_empty());
        assert!(s.0.is_empty());
    }

    #[test]
    fn root_is_history_independent() {
        let mut rng = Rng(7);
        let ids: Vec<Hash32> = (0..40).map(|i| id(&mut rng, if i % 3 == 0 { 100 } else { 0 })).collect();
        let val = |i: usize| tagged_hash(b"v", &[i as u8]);
        let mut one = Mem::default();
        let all: BTreeMap<_, _> = ids.iter().enumerate().map(|(i, k)| (*k, Some(val(i)))).collect();
        let r1 = apply(&mut one, &changes(&all)).unwrap();
        let mut two = Mem::default();
        for (i, k) in ids.iter().enumerate().rev() {
            let tmp = id(&mut rng, 0);
            apply(&mut two, &changes(&BTreeMap::from([(*k, Some(val(99)))]))).unwrap();
            apply(&mut two, &changes(&BTreeMap::from([(*k, Some(val(i))), (tmp, Some(val(1)))]))).unwrap();
            apply(&mut two, &changes(&BTreeMap::from([(tmp, None)]))).unwrap();
        }
        assert_eq!(root(&mut two).unwrap(), r1);
        assert_eq!(one.0, two.0, "storage shape is identical too");
    }

    #[test]
    fn node_encoding_roundtrip_and_strict() {
        let n1 = Node::Internal(Hash48([3; 48]));
        let n2 = Node::Leaf { id: Hash32([4; 32]), hash: Hash48([5; 48]) };
        for n in [n1, n2] {
            assert_eq!(Node::decode(&n.encode()).unwrap(), n);
        }
        assert!(Node::decode(&[]).is_err());
        assert!(Node::decode(&[3; 49]).is_err());
        let mut long = n1.encode();
        long.push(0);
        assert!(Node::decode(&long).is_err());
    }
}

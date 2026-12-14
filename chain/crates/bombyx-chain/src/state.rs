use std::collections::BTreeMap;

use bombyx_primitives::{Hash32, Hash48, domain, tagged_hash};
use bombyx_vm::Account;
use redb::{ReadableTable, Table, WriteTransaction};

use crate::chain::ChainError;
use crate::smt::{self, Change, Node, NodeKey, NodeStore};
use crate::store::{ACCOUNTS, SMT, StateUndo};

fn st<E: std::fmt::Display>(e: E) -> ChainError {
    ChainError::Store(e.to_string())
}

pub type StateChanges = BTreeMap<Hash32, Option<Account>>;

struct RedbNodes<'t>(Table<'t, &'static [u8], &'static [u8]>);

impl NodeStore for RedbNodes<'_> {
    fn get(&mut self, key: &NodeKey) -> Result<Option<Node>, ChainError> {
        self.0.get(key.as_slice()).map_err(st)?.map(|g| Node::decode(g.value())).transpose()
    }
    fn put(&mut self, key: &NodeKey, node: &Node) -> Result<(), ChainError> {
        self.0.insert(key.as_slice(), node.encode().as_slice()).map_err(st)?;
        Ok(())
    }
    fn del(&mut self, key: &NodeKey) -> Result<(), ChainError> {
        self.0.remove(key.as_slice()).map_err(st)?;
        Ok(())
    }
}

fn nodes(txn: &WriteTransaction) -> Result<RedbNodes<'_>, ChainError> {
    Ok(RedbNodes(txn.open_table(SMT).map_err(st)?))
}

pub fn root(txn: &WriteTransaction) -> Result<Hash48, ChainError> {
    smt::root(&mut nodes(txn)?)
}

pub fn account(txn: &WriteTransaction, id: &Hash32) -> Result<Option<Account>, ChainError> {
    let t = txn.open_table(ACCOUNTS).map_err(st)?;
    let v = t.get(id.as_bytes().as_slice()).map_err(st)?;
    v.map(|g| Account::decode(g.value()).map_err(st)).transpose()
}

fn write(txn: &WriteTransaction, encoded: &[(Hash32, Option<Vec<u8>>)]) -> Result<(Hash48, StateUndo), ChainError> {
    let mut undo = Vec::with_capacity(encoded.len());
    let mut changes: Vec<Change> = Vec::with_capacity(encoded.len());
    {
        let mut t = txn.open_table(ACCOUNTS).map_err(st)?;
        for (id, new) in encoded {
            let key = id.as_bytes().as_slice();
            let prior = match new {
                Some(b) => t.insert(key, b.as_slice()).map_err(st)?.map(|g| g.value().to_vec()),
                None => t.remove(key).map_err(st)?.map(|g| g.value().to_vec()),
            };
            undo.push((*id, prior));
            changes.push((*id, new.as_ref().map(|b| tagged_hash(domain::STATE_ACCOUNT, b))));
        }
    }
    let root = smt::apply(&mut nodes(txn)?, &changes)?;
    Ok((root, undo))
}

pub fn apply(txn: &WriteTransaction, changes: &StateChanges) -> Result<(Hash48, StateUndo), ChainError> {
    let encoded: Vec<_> = changes.iter().map(|(id, a)| (*id, a.as_ref().map(Account::encode))).collect();
    write(txn, &encoded)
}

pub fn revert(txn: &WriteTransaction, undo: &StateUndo) -> Result<Hash48, ChainError> {
    write(txn, undo).map(|(root, _)| root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{decode_state_undo, encode_state_undo};
    use bombyx_primitives::state_empty;
    use redb::{Database, ReadableTableMetadata};

    fn db() -> Database {
        Database::builder().create_with_backend(redb::backends::InMemoryBackend::new()).unwrap()
    }

    fn acct(owner: u8, balance: u64, data: &[u8]) -> Account {
        Account { owner: Hash32([owner; 32]), balance, data: data.to_vec(), executable: false }
    }

    fn rebuilt_root(txn: &WriteTransaction) -> Hash48 {
        let t = txn.open_table(ACCOUNTS).unwrap();
        let set: Vec<(Hash32, Hash48)> = t
            .iter()
            .unwrap()
            .map(|x| {
                let (k, v) = x.unwrap();
                (Hash32(k.value().try_into().unwrap()), tagged_hash(domain::STATE_ACCOUNT, v.value()))
            })
            .collect();
        smt::root_of(&set)
    }

    #[test]
    fn apply_and_revert_roundtrip() {
        let db = db();
        let txn = db.begin_write().unwrap();
        assert_eq!(root(&txn).unwrap(), state_empty());
        let ids: Vec<Hash32> = (0u8..6).map(|i| bombyx_primitives::tagged_hash32(b"id", &[i])).collect();
        let blocks: Vec<StateChanges> = vec![
            BTreeMap::from([(ids[0], Some(acct(1, 10, b"a"))), (ids[1], Some(acct(1, 20, b""))), (ids[2], Some(acct(2, 5, b"xyz")))]),
            BTreeMap::from([(ids[0], Some(acct(1, 11, b"ab"))), (ids[1], None), (ids[3], Some(acct(3, 7, &[9; 100]))), (ids[5], None)]),
            BTreeMap::from([(ids[2], None), (ids[4], Some(Account { executable: true, ..acct(4, 0, b"\0asm") }))]),
        ];
        let mut roots = vec![state_empty()];
        let mut undos = vec![];
        for b in &blocks {
            let (r, u) = apply(&txn, b).unwrap();
            assert_eq!(r, rebuilt_root(&txn));
            assert_eq!(r, root(&txn).unwrap());
            let u2 = decode_state_undo(&encode_state_undo(&u)).unwrap();
            assert_eq!(u2, u, "undo record encoding round-trips");
            roots.push(r);
            undos.push(u);
        }
        assert_eq!(account(&txn, &ids[0]).unwrap(), Some(acct(1, 11, b"ab")));
        assert_eq!(account(&txn, &ids[1]).unwrap(), None);
        assert_eq!(roots.iter().collect::<std::collections::HashSet<_>>().len(), 4);
        for i in (0..blocks.len()).rev() {
            let r = revert(&txn, &undos[i]).unwrap();
            assert_eq!(r, roots[i], "root restored after disconnecting block {i}");
            assert_eq!(r, rebuilt_root(&txn));
        }
        assert!(txn.open_table(ACCOUNTS).unwrap().len().unwrap() == 0);
        assert!(txn.open_table(SMT).unwrap().len().unwrap() == 0, "state tree leaves no residual nodes");
    }

    #[test]
    fn state_root_vectors() {
        let a = Account { owner: Hash32([0x11; 32]), balance: 123_456_789, data: b"bombyx".to_vec(), executable: false };
        let b = Account { owner: bombyx_vm::loader_id(), balance: 0, data: b"\0asm\x01\0\0\0".to_vec(), executable: true };
        let c = Account { owner: Hash32([0x22; 32]), balance: 1, data: vec![], executable: false };
        assert_eq!(
            hex(&a.encode()),
            "111111111111111111111111111111111111111111111111111111111111111115cd5b07000000000006000000626f6d627978"
        );
        assert_eq!(Account::decode(&a.encode()).unwrap(), a);
        assert_eq!(a.value_hash().to_string(), "0ad83fd30b96d8b54144f5fe5b4121d5193566cbb0ee0764be9a8ac7dad7f63998e636b46ed1f973e16191ea7643d951");
        assert_eq!(state_empty().to_string(), "534a82a8c81be27781c28b4218c1a8600b4e10cd35148aea7d7eaed04d6a517420d52b9245de46d123e2630d45f8949b");
        let id_a = Hash32([0x55; 32]);
        let mut id_b = id_a;
        id_b.0[31] = 0x54;
        let id_c = Hash32([0xAA; 32]);
        let db = db();
        let txn = db.begin_write().unwrap();
        let expect = [
            (vec![(id_a, a.clone())], "81f10f9664ee45bc5a25acf6292818d8441b9cc1529d0cb368b3a637645658dab3a56d15e265ae0bb23271d37ed76d65"),
            (vec![(id_b, b.clone())], "654d6fb766c1bd6dcc758144955ae1d1e901f9f93686a92a1bf0ea7b94d66f2b5b9c28b079da138f3bb9557f24709d60"),
            (vec![(id_c, c.clone())], "05a104542db5a56b5f393cfd66b6887b519760f9581f0976ddcc83733ad1df8615447398ca93dd54551c83404d3bf214"),
        ];
        for (add, want) in expect {
            let ch: StateChanges = add.into_iter().map(|(k, v)| (k, Some(v))).collect();
            let (r, _) = apply(&txn, &ch).unwrap();
            assert_eq!(r.to_string(), want);
            assert_eq!(r, rebuilt_root(&txn));
        }
        let (r, _) = apply(&txn, &BTreeMap::from([(id_a, None)])).unwrap();
        assert_eq!(r, smt::root_of(&[(id_b, b.value_hash()), (id_c, c.value_hash())]));
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn account_decoding_is_strict() {
        let a = acct(1, 5, b"hi");
        let enc = a.encode();
        let mut flags = enc.clone();
        flags[40] = 2;
        assert_eq!(Account::decode(&flags), Err("reserved account flags"));
        let mut rich = enc.clone();
        rich[32..40].copy_from_slice(&(bombyx_primitives::MAX_AMOUNT + 1).to_le_bytes());
        assert!(Account::decode(&rich).is_err());
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(Account::decode(&trailing).is_err());
        assert!(Account::decode(&enc[..enc.len() - 1]).is_err());
        let big = Account { data: vec![0; bombyx_vm::MAX_ACCOUNT_DATA + 1], ..a.clone() };
        assert!(Account::decode(&big.encode()).is_err());
        let prog = Account { executable: true, ..big };
        assert!(Account::decode(&prog.encode()).is_ok());
    }

    #[test]
    fn state_undo_decoding_is_strict() {
        let u: StateUndo = vec![(Hash32([1; 32]), None), (Hash32([2; 32]), Some(acct(1, 1, b"q").encode()))];
        let enc = encode_state_undo(&u);
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(decode_state_undo(&trailing).is_err());
        let unsorted: StateUndo = vec![u[1].clone(), u[0].clone()];
        assert!(decode_state_undo(&encode_state_undo(&unsorted)).is_err(), "IDs must be strictly ascending");
        let mut bad_flag = enc.clone();
        bad_flag[4 + 32] = 2;
        assert!(decode_state_undo(&bad_flag).is_err());
        let mut huge = enc;
        huge[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_state_undo(&huge).is_err(), "entry count is bounds-checked first");
    }
}

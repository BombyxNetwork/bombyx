#![cfg_attr(test, allow(clippy::unwrap_used, clippy::cast_possible_truncation))]

pub mod codec;
pub mod contract;
pub mod lock;
pub mod order;
pub mod sighash;
pub mod tx;

pub use codec::DecodeError;
pub use contract::{AccountMeta, CallBody, Deposit};
pub use lock::{BondLock, Closing, EscrowLock, Lock, OrderTerms, Pending, TimedLock};
pub use order::{Authorization, BatchAuth, OrderAction, Party, Receipt};
pub use sighash::{SighashError, sighash};
pub use tx::{ChainId, OutPoint, Salt, Transaction, TxError, TxIn, TxOut, Witness};

use bombyx_crypto::{Address, Keypair, MlDsaError, Signature, SpendPolicy, Threshold};
use bombyx_primitives::Hash48;

pub fn placeholder_witness(kp: &Keypair) -> Result<Witness, MlDsaError> {
    Ok(Witness::single(SpendPolicy::MlDsa65(kp.public_key().clone()), zero_signature()?))
}

fn zero_signature() -> Result<Signature, MlDsaError> {
    Signature::from_bytes(&[0u8; bombyx_crypto::SIGNATURE_LEN])
}

pub fn placeholder_threshold_witness(t: &Threshold) -> Result<Witness, MlDsaError> {
    let sigs = (0..t.m()).map(|i| Ok((i, zero_signature()?))).collect::<Result<_, MlDsaError>>()?;
    Ok(Witness::inline(SpendPolicy::Threshold(t.clone()), sigs))
}

pub fn authorize(kp: &Keypair, msg: &Hash48) -> Result<Authorization, MlDsaError> {
    Ok(Authorization { policy: SpendPolicy::MlDsa65(kp.public_key().clone()), signature: kp.sign(msg)? })
}

pub fn sign_inputs(
    chain: &ChainId,
    tx: &mut Transaction,
    spent: &[TxOut],
    keys: &[&Keypair],
) -> Result<(), MlDsaError> {
    if keys.len() != tx.signed_inputs().len() {
        return Err(MlDsaError::SigningFailed);
    }
    for (i, kp) in keys.iter().enumerate() {
        sign_input(chain, tx, spent, i, kp)?;
    }
    Ok(())
}

pub fn sign_input(
    chain: &ChainId,
    tx: &mut Transaction,
    spent: &[TxOut],
    index: usize,
    kp: &Keypair,
) -> Result<(), MlDsaError> {
    let m = sighash(chain, tx, spent, index).map_err(|_| MlDsaError::SigningFailed)?;
    let signature = kp.sign(&m)?;
    let inp = tx.signed_inputs_mut().get_mut(index).ok_or(MlDsaError::SigningFailed)?;
    inp.witness = Witness::single(SpendPolicy::MlDsa65(kp.public_key().clone()), signature);
    Ok(())
}

pub fn cosign(
    chain: &ChainId,
    tx: &Transaction,
    spent: &[TxOut],
    index: usize,
    kp: &Keypair,
) -> Result<(u8, Signature), MlDsaError> {
    let inp = tx.signed_inputs().get(index).ok_or(MlDsaError::SigningFailed)?;
    let Some(SpendPolicy::Threshold(t)) = &inp.witness.policy else { return Err(MlDsaError::SigningFailed) };
    let pos = t.keys().iter().position(|k| k == kp.public_key()).ok_or(MlDsaError::SigningFailed)?;
    let pos = u8::try_from(pos).map_err(|_| MlDsaError::SigningFailed)?;
    let m = sighash(chain, tx, spent, index).map_err(|_| MlDsaError::SigningFailed)?;
    Ok((pos, kp.sign(&m)?))
}

pub fn canonicalize<E>(txs: &mut [Transaction], mut registered: impl FnMut(&Address) -> Result<bool, E>) -> Result<(), E> {
    let mut fresh = std::collections::HashSet::new();
    for inp in txs.iter_mut().flat_map(Transaction::signed_inputs_mut) {
        let Some(p) = &inp.witness.policy else { continue };
        let a = p.address();
        if fresh.contains(&a) || registered(&a)? {
            inp.witness = inp.witness.to_reference();
        } else {
            fresh.insert(a);
        }
    }
    Ok(())
}

pub fn build_signed_transfer(
    chain: &ChainId,
    spends: &[(OutPoint, TxOut, &Keypair)],
    outputs: Vec<TxOut>,
) -> Result<Transaction, MlDsaError> {
    let inputs = spends
        .iter()
        .map(|(prev, _, kp)| Ok(TxIn { prev: *prev, witness: placeholder_witness(kp)? }))
        .collect::<Result<Vec<_>, MlDsaError>>()?;
    let mut tx = Transaction::Transfer { inputs, outputs };
    let spent: Vec<TxOut> = spends.iter().map(|(_, o, _)| o.clone()).collect();
    let keys: Vec<&Keypair> = spends.iter().map(|(_, _, k)| *k).collect();
    sign_inputs(chain, &mut tx, &spent, &keys)?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bombyx_crypto::Address;
    use bombyx_primitives::{Amount, Hash32};
    use crate::codec::{DecodeError, Writer};
    use bombyx_crypto::SIGNATURE_LEN;

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }
    fn addr(k: &Keypair) -> Address {
        SpendPolicy::MlDsa65(k.public_key().clone()).address()
    }
    fn amt(a: u64) -> Amount {
        Amount::from_atoms(a).unwrap()
    }
    fn op(b: u8, i: u16) -> OutPoint {
        OutPoint { txid: Hash48([b; 48]), index: i }
    }

    #[test]
    fn canonicalize_references_registered_and_repeated_signers() {
        let chain = ChainId::from_network("devnet");
        let (a, b) = (kp(1), kp(2));
        let spends = [(op(1, 0), TxOut::pay(amt(10), addr(&a)), &a), (op(2, 0), TxOut::pay(amt(10), addr(&a)), &a), (op(3, 0), TxOut::pay(amt(10), addr(&b)), &b)];
        let x = build_signed_transfer(&chain, &spends[..2], vec![TxOut::pay(amt(1), addr(&b))]).unwrap();
        let y = build_signed_transfer(&chain, &spends[2..], vec![TxOut::pay(amt(1), addr(&a))]).unwrap();
        let forms = |txs: &[Transaction]| -> Vec<bool> { txs.iter().flat_map(Transaction::signed_inputs).map(|i| i.witness.is_reference()).collect() };
        let mut txs = [x.clone(), y.clone()];
        canonicalize(&mut txs, |_| Ok::<_, ()>(false)).unwrap();
        assert_eq!(forms(&txs), [false, true, false]);
        let mut txs = [x.clone(), y];
        canonicalize(&mut txs, |c| Ok::<_, ()>(*c == addr(&b))).unwrap();
        assert_eq!(forms(&txs), [false, true, true]);
        assert_eq!(txs[0].txid(), x.txid());
        let mut fresh = [x];
        assert_eq!(canonicalize(&mut fresh, |_| Err("down")), Err("down"));
    }

    fn sample() -> (ChainId, Transaction, Vec<TxOut>, Keypair) {
        let chain = ChainId::from_network("devnet");
        let k = kp(1);
        let spent = TxOut::pay(amt(1_000), addr(&k));
        let tx = build_signed_transfer(
            &chain,
            &[(op(9, 0), spent.clone(), &k)],
            vec![TxOut::pay(amt(900), addr(&kp(2)))],
        )
        .unwrap();
        (chain, tx, vec![spent], k)
    }

    #[test]
    fn reference_witness() {
        let (_, tx, _, _) = sample();
        let mut r = tx.clone();
        r.signed_inputs_mut()[0].witness = tx.signed_inputs()[0].witness.to_reference();
        let enc = r.encode();
        assert_eq!(enc.len(), 5_368 - bombyx_crypto::PUBLIC_KEY_LEN);
        assert_eq!(Transaction::decode(&enc).unwrap(), r);
        assert_eq!(r.txid(), tx.txid());
        assert_ne!(r.wtxid(), tx.wtxid());
        r.check_sanity().unwrap();

        let at = enc.len() - SIGNATURE_LEN - 4 - 2;
        assert_eq!(enc[at - 4..at + 2], [0, 0, 0, 0, 1, 0]);
        for c in [0u8, 8] {
            let mut bad = enc.clone();
            bad[at] = c;
            assert!(matches!(Transaction::decode(&bad), Err(TxError::Witness(_))), "c={c}");
        }

        for n in [0, 8] {
            let mut w = r.clone();
            w.signed_inputs_mut()[0].witness.sigs = vec![(0, zero_signature().unwrap()); n];
            assert!(matches!(w.check_sanity(), Err(TxError::Witness(_))), "n={n}");
        }
    }

    #[test]
    fn roundtrip_and_ids() {
        let (_, tx, _, _) = sample();
        let enc = tx.encode();
        assert_eq!(Transaction::decode(&enc).unwrap(), tx);
        assert_eq!(enc.len(), 5_368);
        assert_ne!(tx.txid(), tx.wtxid());
        tx.check_sanity().unwrap();
    }

    #[test]
    fn signature_verifies_against_sighash() {
        let (chain, tx, spent, _) = sample();
        let w = &tx.signed_inputs()[0].witness;
        let m = sighash(&chain, &tx, &spent, 0).unwrap();
        assert_eq!(w.policy.as_ref().unwrap().authorizes_spend(&m, &w.sigs), Ok(true));
        assert_eq!(w.policy.as_ref().map(SpendPolicy::address), spent[0].lock.signer());
    }

    #[test]
    fn parties_sign_own_inputs_separately() {
        let chain = ChainId::from_network("devnet");
        let (a, b) = (kp(1), kp(2));
        let spent = vec![TxOut::pay(amt(1_000), addr(&a)), TxOut::pay(amt(500), addr(&b))];
        let outputs = vec![TxOut::pay(amt(1_400), addr(&kp(3)))];
        let all = build_signed_transfer(&chain, &[(op(1, 0), spent[0].clone(), &a), (op(2, 0), spent[1].clone(), &b)], outputs.clone())
            .unwrap();
        let mut tx = Transaction::Transfer {
            inputs: vec![
                TxIn { prev: op(1, 0), witness: placeholder_witness(&b).unwrap() },
                TxIn { prev: op(2, 0), witness: placeholder_witness(&b).unwrap() },
            ],
            outputs,
        };
        sign_input(&chain, &mut tx, &spent, 1, &b).unwrap();
        sign_input(&chain, &mut tx, &spent, 0, &a).unwrap();
        assert_eq!(tx.txid(), all.txid());
        for i in 0..2 {
            let w = &tx.signed_inputs()[i].witness;
            assert_eq!(w.policy.as_ref().unwrap().authorizes_spend(&sighash(&chain, &tx, &spent, i).unwrap(), &w.sigs), Ok(true));
            assert_eq!(w.policy.as_ref().map(SpendPolicy::address), spent[i].lock.signer());
        }
        assert!(sign_input(&chain, &mut tx, &spent, 2, &a).is_err());
    }

    #[test]
    fn sighash_binds_chain_amount_address_and_index() {
        let (chain, tx, spent, _) = sample();
        let base = sighash(&chain, &tx, &spent, 0).unwrap();
        assert_ne!(base, sighash(&ChainId::from_network("mainnet"), &tx, &spent, 0).unwrap());
        let mut s2 = spent.clone();
        s2[0].value = amt(1_001);
        assert_ne!(base, sighash(&chain, &tx, &s2, 0).unwrap());
        let mut s3 = spent.clone();
        s3[0].lock = Lock::Pay(Address(Hash32([7; 32])));
        assert_ne!(base, sighash(&chain, &tx, &s3, 0).unwrap());
        assert_eq!(sighash(&chain, &tx, &spent, 1), Err(SighashError::Index(1)));
        assert_eq!(sighash(&chain, &tx, &[], 0), Err(SighashError::SpentCount { got: 0, inputs: 1 }));
    }

    #[test]
    fn txid_ignores_witness_wtxid_does_not() {
        let (_, tx, _, _) = sample();
        let mut t2 = tx.clone();
        if let Transaction::Transfer { inputs, .. } = &mut t2 {
            inputs[0].witness.sigs[0].1 = Signature::from_bytes(&[1u8; bombyx_crypto::SIGNATURE_LEN]).unwrap();
        }
        assert_eq!(tx.txid(), t2.txid());
        assert_ne!(tx.wtxid(), t2.wtxid());
    }

    #[test]
    fn coinbase_ids_differ_by_height() {
        let out = vec![TxOut::pay(amt(10), addr(&kp(1)))];
        let a = Transaction::Coinbase { height: 1, outputs: out.clone() };
        let b = Transaction::Coinbase { height: 2, outputs: out };
        assert_ne!(a.txid(), b.txid());
        assert_eq!(Transaction::decode(&a.encode()).unwrap(), a);
    }

    #[test]
    fn decode_rejects_malformed() {
        let (_, tx, _, _) = sample();
        let enc = tx.encode();
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(matches!(Transaction::decode(&trailing), Err(TxError::Decode(DecodeError::Trailing(1)))));
        assert!(matches!(Transaction::decode(&enc[..enc.len() - 1]), Err(TxError::Decode(DecodeError::Eof))));
        let mut badver = enc.clone();
        badver[0] = 2;
        assert!(Transaction::decode(&badver).is_err());
        let mut badkind = enc.clone();
        badkind[1] = 9;
        assert!(Transaction::decode(&badkind).is_err());
        let mut big = enc.clone();
        big[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(Transaction::decode(&big), Err(TxError::Decode(DecodeError::Invalid("amount")))));
        let mut badlock = enc.clone();
        badlock[64] = 9;
        assert!(Transaction::decode(&badlock).is_err());
        let wit = tx.encode_stripped().len();
        let mut badpol = enc.clone();
        badpol[wit + 4] = 9;
        assert!(matches!(Transaction::decode(&badpol), Err(TxError::Witness(_))));
        let mut shortsig = enc.clone();
        let sig_len_at = wit + 4 + bombyx_crypto::policy::POLICY_V1_LEN;
        shortsig[sig_len_at..sig_len_at + 4].copy_from_slice(&100u32.to_le_bytes());
        assert!(Transaction::decode(&shortsig).is_err());
    }

    fn sample_escrow(full: bool) -> lock::EscrowLock {
        let h = |b: u8| Hash48([b; 48]);
        lock::EscrowLock {
            order_id: h(0x10),
            terms: OrderTerms {
                customer: Address(Hash32([0x11; 32])),
                provider: Address(Hash32([0x12; 32])),
                gateway: Address(Hash32([0x13; 32])),
                arbitrator: Address(Hash32([0x14; 32])),
                budget: amt(500),
                bond_required: amt(200),
                dispute_deposit: amt(100),
                max_penalty: amt(50),
                challenge_blocks: 5,
                review_blocks: 3,
                arb_blocks: 4,
            },
            settled: amt(7),
            seq: 2,
            penalty: amt(1),
            closing: full.then_some(Closing { cumulative: amt(9), seq: 3, deadline: 99 }),
            pending: full.then_some(Pending {
                seq: 4,
                cumulative: amt(12),
                price: amt(3),
                input_commitment: h(0x21),
                result_commitment: h(0x22),
                review_deadline: 101,
                arb_deadline: Some(105),
            }),
        }
    }

    #[test]
    fn escrow_lock_layout_vectors() {
        let enc = |l: &Lock| {
            let mut w = codec::Writer::new();
            l.write(&mut w);
            w.into_bytes()
        };
        let dec = |b: &[u8]| {
            let mut r = codec::Reader::new(b);
            let l = Lock::read(&mut r)?;
            r.finish().map(|()| l)
        };
        let empty = Lock::escrow(sample_escrow(false));
        let e0 = enc(&empty);
        assert_eq!(e0.len(), 1 + 48 + 172 + 24 + 1 + 1);
        assert_eq!(dec(&e0).unwrap(), empty);
        let full = Lock::escrow(sample_escrow(true));
        let e1 = enc(&full);
        assert_eq!(e1.len(), 1 + 48 + 172 + 24 + (1 + 24) + (1 + 137));
        assert_eq!(dec(&e1).unwrap(), full);
        assert_eq!(e1[0], 2);
        assert_eq!(e1[1 + 48 + 128..1 + 48 + 136], 500u64.to_le_bytes());
        assert_eq!(e1[221..229], 7u64.to_le_bytes());
        assert_eq!((e1[245], e1[270]), (1, 1));
        assert_eq!(e1[e1.len() - 9], 1);
        for at in [245usize, 270, e1.len() - 9] {
            let mut bad = e1.clone();
            bad[at] = 2;
            assert_eq!(dec(&bad), Err(DecodeError::Invalid("flag")));
        }
        let mut big = e1.clone();
        big[221..229].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(dec(&big), Err(DecodeError::Invalid("amount")));
    }

    #[test]
    fn order_actions_roundtrip_and_txid_vector() {
        let chain = ChainId::from_network("devnet");
        let oid = Hash48([0x10; 48]);
        let auth = |i: u8, m: &Hash48| {
            let k = kp(i);
            Authorization { policy: SpendPolicy::MlDsa65(k.public_key().clone()), signature: k.sign_deterministic(m).unwrap() }
        };
        let rc = |seq, c| Receipt { seq, cumulative: amt(c), auth: auth(1, &order::receipt_msg(&chain, &oid, seq, amt(c))) };
        let input = Hash48([0x21; 48]);
        let result = Hash48([0x22; 48]);
        let deliver = OrderAction::Deliver {
            batch: BatchAuth {
                seq: 4,
                cumulative: amt(12),
                price: amt(3),
                deliver_by: 100,
                input_commitment: input,
                auth: auth(1, &order::batch_msg(&chain, &oid, 4, amt(12), amt(3), 100, &input)),
            },
            result_commitment: result,
            gateway: auth(4, &order::avail_msg(&chain, &oid, 4, &result)),
            provider: auth(2, &order::deliver_msg(&chain, &oid, 4, amt(12), amt(3), 100, &input, &result, None)),
            receipt: None,
            anchor: 0x0102_0304_0506_0708,
        };
        let deliver_rc = match deliver.clone() {
            OrderAction::Deliver { batch, result_commitment, gateway, anchor, .. } => OrderAction::Deliver {
                batch,
                result_commitment,
                gateway,
                provider: auth(2, &order::deliver_msg(&chain, &oid, 4, amt(12), amt(3), 100, &input, &result, Some((3, amt(9))))),
                receipt: Some(rc(3, 9)),
                anchor,
            },
            _ => unreachable!(),
        };
        let actions = vec![
            OrderAction::Checkpoint {
                receipt: rc(1, 5),
                provider: auth(2, &order::checkpoint_msg(&chain, &oid, 1, amt(5))),
            },
            OrderAction::CoopClose { cumulative: amt(6), customer: auth(1, &oid), provider: auth(2, &oid) },
            OrderAction::StartClose {
                initiator: Party::Provider,
                auth: auth(2, &order::start_msg(&chain, &oid, Some((2, amt(7))))),
                receipt: Some(rc(2, 7)),
                anchor: 0x0102_0304_0506_0708,
            },
            OrderAction::StartClose {
                initiator: Party::Customer,
                auth: auth(1, &order::start_msg(&chain, &oid, None)),
                receipt: None,
                anchor: 0x0102_0304_0506_0708,
            },
            OrderAction::Challenge {
                receipt: rc(3, 8),
                provider: auth(2, &order::challenge_msg(&chain, &oid, 3, amt(8))),
            },
            OrderAction::Finalize,
            deliver.clone(),
            deliver_rc.clone(),
            OrderAction::Dispute { auth: auth(1, &order::dispute_msg(&chain, &oid, 4)), anchor: 0x0102_0304_0506_0708 },
            OrderAction::Ruling { for_provider: false, penalty: amt(5), auth: auth(5, &oid) },
            OrderAction::Expire,
        ];
        let mk = |a: OrderAction| Transaction::Order {
            escrow_in: op(9, 0),
            bond_in: None,
            action: a,
            funding: vec![],
            outputs: vec![TxOut { value: amt(497), lock: Lock::escrow(sample_escrow(true)) }],
        };
        for a in actions {
            if matches!(a, OrderAction::StartClose { .. } | OrderAction::Deliver { .. } | OrderAction::Dispute { .. }) {
                let mut w = Writer::new();
                a.write(&mut w);
                let b = w.into_bytes();
                assert_eq!(b[b.len() - 8..], 0x0102_0304_0506_0708u64.to_le_bytes(), "{a:?}");
                let mut r = codec::Reader::new(&b[..b.len() - 8]);
                assert!(OrderAction::read(&mut r).is_err());
            }
            let tx = mk(a);
            assert_eq!(Transaction::decode(&tx.encode()).unwrap(), tx);
        }
        assert_eq!(mk(deliver_rc).txid().to_string(), "ef3e381390bd9c619845c9cb006e438f5c23daf23f5893b0003af37c19ac9edb3b0e96a813f6deaa6e15fba42af678fd");
        let tx = mk(deliver);
        assert_eq!(tx.txid().to_string(), "1a839c6dd7e935f317d96920a3bf9a5e88ed7b5d1109dd2fe9fd7500fa1bc091a93cde564962ce48efa9c0e83f8488b9");
    }

    fn contract_samples() -> (Transaction, Transaction, Transaction) {
        let w = placeholder_witness(&kp(1)).unwrap();
        let fin = |b: u8, i: u16| TxIn { prev: op(b, i), witness: w.clone() };
        let funding = vec![fin(0x31, 2), fin(0x32, 0)];
        let deploy = Transaction::Deploy {
            funding: funding.clone(),
            code: b"\0asm\x01\0\0\0".to_vec(),
            salt: Some(crate::Salt { authority: Address(Hash32([0x45; 32])), salt: Hash32([0x46; 32]) }),
            outputs: vec![TxOut::pay(amt(500), Address(Hash32([0x41; 32])))],
        };
        let call = Transaction::Call {
            funding: funding.clone(),
            call: CallBody {
                program: Hash32([0x50; 32]),
                accounts: vec![
                    AccountMeta { id: Hash32([0x51; 32]), writable: true },
                    AccountMeta { id: Hash32([0x52; 32]), writable: false },
                ],
                data: b"hello".to_vec(),
                deposit: Some(Deposit { account: 0, amount: amt(136_000) }),
                gas_limit: 1_000_000,
                gas_price: 3,
            },
            outputs: vec![TxOut::pay(amt(700), Address(Hash32([0x42; 32])))],
        };
        let call_min = Transaction::Call {
            funding: funding[..1].to_vec(),
            call: CallBody { program: Hash32([0x50; 32]), accounts: vec![], data: vec![], deposit: None, gas_limit: 14_000, gas_price: 1 },
            outputs: vec![],
        };
        (deploy, call, call_min)
    }

    #[test]
    fn contract_tx_vectors() {
        let (deploy, call, call_min) = contract_samples();
        for (tx, len, txid) in [
            (&deploy, 224, "e003e634edb44176e52b30739fa9929eabad2268a183e9473cded3c428d18abe1511c2b66499f3d1ac61d54f109af89a"),
            (&call, 282, "f1da7cfd09f59d52ea7b2344cbeaf7219960ad55568e17810e3959b1b744793998b86f3d586794f5b18c43020a469b2d"),
            (&call_min, 111, "fc9d72867178968d85414d0cc1d9db61e64b5ae296778dba1d8e40b3a4f78c38210496e876b5f0747581eca71dc97ab8"),
        ] {
            assert_eq!(tx.encode_stripped().len(), len);
            assert_eq!(tx.txid().to_string(), txid);
            assert_eq!(Transaction::decode(&tx.encode()).unwrap(), *tx);
            tx.check_sanity().unwrap();
            assert_eq!(tx.spent_outpoints().len(), tx.signed_inputs().len());
        }
        assert_eq!((call.block_gas(), deploy.block_gas()), (1_000_000, 28 * 8 + 120_000 + 10 * 53 + 120_000 + 10 * 78));
        assert_eq!([crate::contract::deploy_gas(0), crate::contract::deploy_gas(100), crate::contract::deploy_gas(4096)], [241_230, 245_030, 396_878]);
    }

    #[test]
    fn contract_tx_rules() {
        let (deploy, call, _) = contract_samples();
        let with_call = |f: &dyn Fn(&mut CallBody)| {
            let mut t = call.clone();
            if let Transaction::Call { call, .. } = &mut t {
                f(call);
            }
            t
        };
        let call_err = |t: Transaction| match t.check_sanity() {
            Err(TxError::Call(e)) => e,
            other => panic!("{other:?}"),
        };
        assert_eq!(call_err(with_call(&|c| c.gas_price = 0)), "gas_price below minimum");
        assert_eq!(call_err(with_call(&|c| c.gas_limit = 21_999)), "gas_limit below the call's fixed cost");
        assert!(with_call(&|c| c.gas_limit = 22_000).check_sanity().is_ok());
        assert!(call_err(with_call(&|c| c.accounts[1].id = c.accounts[0].id)).starts_with("duplicate"));
        assert!(call_err(with_call(&|c| c.accounts[1].id = c.program)).starts_with("duplicate"));
        assert_eq!(call_err(with_call(&|c| c.deposit = Some(Deposit { account: 1, amount: amt(1) }))), "deposit target is not a writable declared account");
        assert_eq!(call_err(with_call(&|c| c.deposit = Some(Deposit { account: 2, amount: amt(1) }))), "deposit target is not a writable declared account");
        assert_eq!(call_err(with_call(&|c| c.deposit = Some(Deposit { account: 0, amount: Amount::ZERO }))), "zero deposit");
        let mut nofund = call.clone();
        if let Transaction::Call { funding, .. } = &mut nofund {
            funding.clear();
        }
        assert_eq!(nofund.check_sanity(), Err(TxError::NoInputs));
        let mut bond = deploy.clone();
        if let Transaction::Deploy { outputs, .. } = &mut bond {
            outputs[0].lock = Lock::Bond(BondLock { provider: Address(Hash32([1; 32])), order: None });
        }
        assert_eq!(bond.check_sanity(), Err(TxError::ContractLock));
        let mut empty = deploy.clone();
        if let Transaction::Deploy { code, .. } = &mut empty {
            code.clear();
        }
        assert_eq!(empty.check_sanity(), Err(TxError::EmptyCode));
        let rich = with_call(&|c| c.deposit = Some(Deposit { account: 0, amount: Amount::from_atoms(bombyx_primitives::MAX_AMOUNT).unwrap() }));
        assert!(matches!(rich.check_sanity(), Err(TxError::Amount(_))));

        let enc = call.encode();
        let acc0 = 2 + 2 + 2 * 50 + 32 + 2;
        let mut bad = enc.clone();
        bad[acc0 + 32] = 2;
        assert!(Transaction::decode(&bad).is_err());
        let mut many = enc.clone();
        many[acc0 - 2..acc0].copy_from_slice(&32u16.to_le_bytes());
        assert!(matches!(Transaction::decode(&many), Err(TxError::Decode(DecodeError::TooLong { what: "accounts", .. }))));
        let data_at = acc0 + 2 * 33;
        let mut big = enc.clone();
        big[data_at..data_at + 4].copy_from_slice(&(16 * 1024 + 1u32).to_le_bytes());
        assert!(matches!(Transaction::decode(&big), Err(TxError::Decode(DecodeError::TooLong { what: "call data", .. }))));
        let dep_at = data_at + 4 + 5;
        let mut badflag = enc.clone();
        badflag[dep_at] = 2;
        assert!(Transaction::decode(&badflag).is_err());
        let mut trailing = enc;
        trailing.push(0);
        assert!(Transaction::decode(&trailing).is_err());
        let denc = deploy.encode();
        let mut bigcode = denc.clone();
        let code_at = 2 + 2 + 2 * 50;
        bigcode[code_at..code_at + 4].copy_from_slice(&(512 * 1024 + 1u32).to_le_bytes());
        assert!(matches!(Transaction::decode(&bigcode), Err(TxError::Decode(DecodeError::TooLong { what: "code", .. }))));
    }

    #[test]
    fn sanity_rules() {
        let k = kp(1);
        let o = TxOut::pay(amt(5), addr(&k));
        let chain = ChainId::from_network("devnet");
        let dup = build_signed_transfer(&chain, &[(op(1, 0), o.clone(), &k), (op(1, 0), o.clone(), &k)], vec![o.clone()]).unwrap();
        assert!(matches!(dup.check_sanity(), Err(TxError::DuplicateInput(_))));
        let zero = Transaction::Coinbase {
            height: 1,
            outputs: vec![TxOut::pay(Amount::ZERO, addr(&k))],
        };
        assert_eq!(zero.check_sanity(), Err(TxError::ZeroOutput(0)));
        let none = Transaction::Transfer { inputs: vec![], outputs: vec![o] };
        assert_eq!(none.check_sanity(), Err(TxError::NoInputs));
    }
}

#[cfg(test)]
mod multisig_tests {
    use super::*;
    use bombyx_crypto::{SEED_LEN, Threshold};
    use bombyx_primitives::Amount;

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; SEED_LEN])
    }

    #[test]
    fn threshold_witness_roundtrip_and_layout() {
        let ks = [kp(11), kp(12), kp(13)];
        let t = Threshold::new(2, ks.iter().map(|k| k.public_key().clone()).collect()).unwrap();
        let ms = SpendPolicy::Threshold(t.clone());
        let chain = ChainId::from_network("devnet");
        let prev = OutPoint { txid: Hash48([7; 48]), index: 1 };
        let spent = [TxOut::pay(Amount::from_atoms(1_000).unwrap(), ms.address())];
        let mut tx = Transaction::Transfer {
            inputs: vec![TxIn { prev, witness: placeholder_threshold_witness(&t).unwrap() }],
            outputs: vec![TxOut::pay(Amount::from_atoms(900).unwrap(), ms.address())],
        };
        let mut sigs: Vec<_> = [&ks[2], &ks[0]].iter().map(|k| cosign(&chain, &tx, &spent, 0, k).unwrap()).collect();
        sigs.sort_by_key(|s| s.0);
        tx.signed_inputs_mut()[0].witness.sigs = sigs.clone();
        let m = sighash(&chain, &tx, &spent, 0).unwrap();
        assert_eq!(ms.authorizes_spend(&m, &sigs), Ok(true));
        let bytes = tx.encode();
        assert_eq!(Transaction::decode(&bytes).unwrap(), tx);
        let stripped = tx.encode_stripped().len();
        let pol = ms.to_bytes().len();
        assert!(bytes.len() > stripped + pol + 2 * (1 + bombyx_crypto::SIGNATURE_LEN));
        assert!(Transaction::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.extend_from_slice(&bytes[bytes.len() - (1 + 2 + bombyx_crypto::SIGNATURE_LEN)..]);
        assert!(Transaction::decode(&long).is_err());
        assert!(cosign(&chain, &tx, &spent, 0, &kp(14)).is_err());
        let mut single = tx.clone();
        single.signed_inputs_mut()[0].witness = placeholder_witness(&kp(11)).unwrap();
        assert!(cosign(&chain, &single, &spent, 0, &kp(11)).is_err());
    }
}

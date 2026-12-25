use bombyx_consensus::{ConsensusParams, LedgerParams, SignedTBlock};
use bombyx_crypto::{Address, Keypair, SpendPolicy};
use bombyx_primitives::{Amount, Hash32, Hash48};
use bombyx_tx::contract::deploy_gas;
use bombyx_tx::{AccountMeta, CallBody, Deposit, OutPoint, Transaction, TxIn, TxOut, placeholder_witness, sign_inputs};
use bombyx_vm::{Account, encode_seeds, loader_id, min_balance, pda, program_id};

use crate::{AcceptOutcome, Chain, ChainError};

const NOW: u64 = 4_000_000_000;

const PIGGY: &str = r#"(module
 (import "bombyx" "input_len" (func $input_len (result i32)))
 (import "bombyx" "input_read" (func $input_read (param i32)))
 (import "bombyx" "account_read" (func $account_read (param i32 i32 i32 i32)))
 (import "bombyx" "account_write" (func $account_write (param i32 i32 i32 i32)))
 (import "bombyx" "withdraw" (func $withdraw (param i32 i32 i64)))
 (import "bombyx" "pda_create" (func $pda_create (param i32 i32 i32 i32)))
 (memory (export "memory") 1)
 (func $bump
   (call $account_read (i32.const 0) (i32.const 0) (i32.const 1024) (i32.const 8))
   (i64.store (i32.const 1024) (i64.add (i64.load (i32.const 1024)) (i64.const 1)))
   (call $account_write (i32.const 0) (i32.const 0) (i32.const 1024) (i32.const 8)))
 (func (export "entrypoint") (result i32) (local $op i32)
   (call $input_read (i32.const 0))
   (local.set $op (i32.load8_u (i32.const 0)))
   (if (i32.eq (local.get $op) (i32.const 1)) (then
     (call $pda_create (i32.const 0) (i32.const 1) (i32.sub (call $input_len) (i32.const 1)) (i32.const 8))))
   (if (i32.eq (local.get $op) (i32.const 2)) (then (call $bump)))
   (if (i32.eq (local.get $op) (i32.const 3)) (then
     (call $withdraw (i32.const 0) (i32.const 1) (i64.load (i32.const 33)))))
   (if (i32.eq (local.get $op) (i32.const 4)) (then (call $bump) (unreachable)))
   (i32.const 0)))"#;

fn kp(i: u8) -> Keypair {
    Keypair::from_seed(&[i; 32])
}
fn addr(k: &Keypair) -> Address {
    SpendPolicy::MlDsa65(k.public_key().clone()).address()
}
fn amt(v: u64) -> Amount {
    Amount::from_atoms(v).unwrap()
}

struct Env {
    c: Chain,
    alice: Keypair,
    miner: Keypair,
    coin: (OutPoint, TxOut),
}

impl Env {
    fn new() -> Self {
        Self::with(crate::testkit::params())
    }

    fn with(params: ConsensusParams) -> Self {
        let c = crate::testkit::chain_with(params);
        let (alice, miner) = (kp(1), kp(3));
        let mut env = Self { c, alice, miner, coin: (OutPoint { txid: Hash48::ZERO, index: 0 }, TxOut::pay(amt(1), Address(Hash32::ZERO))) };
        env.block(&addr(&env.alice), vec![]).unwrap();
        for _ in 0..100 {
            env.mine(vec![]);
        }
        env.coin = env.c.utxos_for(&addr(&env.alice)).unwrap().into_iter().map(|(op, e)| (op, e.out)).next().unwrap();
        env
    }

    fn height(&self) -> u64 {
        self.c.tip().unwrap().1.mining_height
    }

    fn block(&self, payee: &Address, txs: Vec<Transaction>) -> Result<SignedTBlock, ChainError> {
        let m = crate::testkit::mine_m(&self.c, payee);
        let b = crate::testkit::next_t(&self.c, vec![m], txs)?;
        assert!(matches!(self.c.accept_tblock(&b, NOW)?, AcceptOutcome::NewTip { .. }));
        Ok(b)
    }

    fn mine(&self, txs: Vec<Transaction>) -> SignedTBlock {
        self.block(&addr(&self.miner), txs).unwrap()
    }

    fn contract_tx(&mut self, make: impl FnOnce(Vec<TxIn>, Vec<TxOut>) -> Transaction, locked: u64, fee: u64) -> Transaction {
        let (op, out) = self.coin.clone();
        let change = out.value.atoms() - locked - fee;
        let funding = vec![TxIn { prev: op, witness: placeholder_witness(&self.alice).unwrap() }];
        let mut tx = make(funding, vec![TxOut::pay(amt(change), addr(&self.alice))]);
        sign_inputs(&self.c.params().chain_id, &mut tx, &[out], &[&self.alice]).unwrap();
        self.coin = (OutPoint { txid: tx.txid(), index: 0 }, tx.outputs()[0].clone());
        tx
    }

    fn deploy(&mut self, code: Vec<u8>, fee: u64) -> Transaction {
        let locked = bombyx_vm::deploy_deposit(code.len());
        self.contract_tx(|funding, outputs| Transaction::Deploy { funding, code, salt: None, outputs }, locked, fee)
    }

    fn call(&mut self, body: CallBody, fee: u64) -> Transaction {
        let locked = body.deposit_amount().atoms();
        self.contract_tx(|funding, outputs| Transaction::Call { funding, call: body, outputs }, locked, fee)
    }
}

fn body(program: Hash32, accounts: Vec<AccountMeta>, data: Vec<u8>, deposit: Option<u64>) -> CallBody {
    CallBody {
        program,
        accounts,
        data,
        deposit: deposit.map(|a| Deposit { account: 0, amount: amt(a) }),
        gas_limit: 1_000_000,
        gas_price: 1,
    }
}

fn unused(rc: &crate::store::ContractReceipt) -> u64 {
    1_000_000 - rc.gas_used
}

fn w(id: Hash32) -> AccountMeta {
    AccountMeta { id, writable: true }
}

fn take_input(to: &Address, x: u64) -> Vec<u8> {
    let mut v = vec![3];
    v.extend_from_slice(to.0.as_bytes());
    v.extend_from_slice(&x.to_le_bytes());
    v
}

fn counter(c: &Chain, id: &Hash32) -> u64 {
    u64::from_le_bytes(c.account(id).unwrap().unwrap().data[..8].try_into().unwrap())
}

fn piggy() -> Vec<u8> {
    wat::parse_str(PIGGY).unwrap()
}

#[test]
fn deploy_call_withdraw_refund_and_reorg() {
    let mut e = Env::new();
    let bob = addr(&kp(2));
    let code = piggy();

    let dfee = deploy_gas(code.len()) + 50_000;
    let dtx = e.deploy(code.clone(), dfee);
    let pid = program_id(&dtx.txid(), 0);
    let b = e.mine(vec![dtx]);
    assert_eq!(e.c.tindex(&b.id()).unwrap().unwrap().fees, dfee);
    let prog = e.c.account(&pid).unwrap().unwrap();
    assert_eq!(prog, Account { owner: loader_id(), balance: min_balance(code.len()), data: code.clone(), executable: true });
    let meta = e.c.account(&bombyx_vm::program_meta_id(&pid)).unwrap().unwrap();
    assert_eq!(meta, bombyx_vm::Meta { authority: Some(addr(&e.alice)), idl: vec![] }.account());
    assert_eq!(meta.balance, bombyx_vm::deploy_deposit(code.len()) - min_balance(code.len()));
    assert_eq!(b.header.state_root, e.c.state_root().unwrap());
    assert_eq!(e.c.receipts(&b.id()).unwrap().unwrap().len(), 1);

    let seeds = encode_seeds(&[b"piggy"]).unwrap();
    let vault = pda(&pid, &seeds).unwrap();
    let mut open = vec![1];
    open.extend_from_slice(&seeds);
    let t = e.call(body(pid, vec![w(vault)], open, Some(800_000)), 1_000_000);
    let b = e.mine(vec![t]);
    let r = e.c.receipts(&b.id()).unwrap().unwrap();
    assert!(r[0].ok, "{r:?}");
    assert!(r[0].gas_used > 0 && r[0].gas_used <= 1_000_000);
    let v = e.c.account(&vault).unwrap().unwrap();
    assert_eq!((v.owner, v.balance, v.data.clone()), (pid, 800_000, vec![0; 8]));
    assert_eq!(b.header.state_root, e.c.state_root().unwrap());

    let t1 = e.call(body(pid, vec![w(vault)], vec![2], None), 1_000_000);
    let t2 = e.call(body(pid, vec![w(vault)], vec![2], None), 1_000_000);
    let b = e.mine(vec![t1, t2]);
    assert_eq!(counter(&e.c, &vault), 2);
    let rc = e.c.receipts(&b.id()).unwrap().unwrap();
    for r in &rc {
        assert_eq!(r.appended, vec![TxOut::pay(amt(unused(r)), addr(&e.alice))]);
    }
    let used = rc[0].gas_used + rc[1].gas_used;
    assert_eq!(e.c.tindex(&b.id()).unwrap().unwrap().fees, used);
    assert_eq!(e.c.tindex(&b.id()).unwrap().unwrap().gas, used);
    let fork = b.clone();
    let fork_root = e.c.state_root().unwrap();
    let vault_at_fork = e.c.account(&vault).unwrap();

    let t = e.call(body(pid, vec![w(vault)], take_input(&bob, 300_000), None), 1_000_000);
    let take_op = OutPoint { txid: t.txid(), index: 1 };
    let main1 = e.mine(vec![t]);
    let got = e.c.utxo(&take_op).unwrap().unwrap();
    assert_eq!((got.out, got.coinbase), (TxOut::pay(amt(300_000), bob), false));
    assert_eq!(e.c.account(&vault).unwrap().unwrap().balance, 500_000);
    let rc = &e.c.receipts(&main1.id()).unwrap().unwrap()[0];
    assert_eq!(rc.appended, vec![TxOut::pay(amt(300_000), bob), TxOut::pay(amt(unused(rc)), addr(&e.alice))]);
    let bob_hist = e.c.addr_txs(&bob, None, 10).unwrap();
    assert_eq!(bob_hist.iter().map(|h| h.txid).collect::<Vec<_>>(), vec![take_op.txid]);

    let t = e.call(body(pid, vec![w(vault)], take_input(&bob, 500_000 - min_balance(8) + 1), None), 1_000_000);
    let bad_op = OutPoint { txid: t.txid(), index: 1 };
    let main2 = e.mine(vec![t]);
    let rc = e.c.receipts(&main2.id()).unwrap().unwrap();
    assert!(!rc[0].ok && rc[0].appended == vec![TxOut::pay(amt(unused(&rc[0])), addr(&e.alice))]);
    assert_eq!(e.c.utxo(&bad_op).unwrap().unwrap().out, rc[0].appended[0]);
    assert_eq!(e.c.tindex(&main2.id()).unwrap().unwrap().fees, rc[0].gas_used);

    let t = e.call(body(pid, vec![w(vault)], vec![4], Some(70_000)), 1_000_000);
    let refund_op = OutPoint { txid: t.txid(), index: 1 };
    let main3 = e.mine(vec![t]);
    let rc = e.c.receipts(&main3.id()).unwrap().unwrap();
    let back = TxOut::pay(amt(70_000 + unused(&rc[0])), addr(&e.alice));
    assert!(!rc[0].ok && rc[0].appended == vec![back.clone()]);
    assert_eq!(e.c.utxo(&refund_op).unwrap().unwrap().out, back);
    assert_eq!(counter(&e.c, &vault), 2);
    assert_eq!(e.c.account(&vault).unwrap().unwrap().balance, 500_000);

    let mut last = None;
    let mut parent = fork.id();
    for blk in crate::testkit::side_branch(&e.c, &fork.id(), 4, &addr(&kp(4))) {
        assert_eq!(blk.header.state_root, fork_root);
        last = Some(e.c.accept_tblock(&blk, NOW).unwrap());
        parent = blk.id();
    }
    assert_eq!(last, Some(AcceptOutcome::NewTip { disconnected: 3 }));
    assert_eq!(e.c.state_root().unwrap(), fork_root);
    assert_eq!(e.c.account(&vault).unwrap(), vault_at_fork);
    for op in [take_op, bad_op, refund_op] {
        assert!(e.c.utxo(&op).unwrap().is_none(), "appended outputs are removed on reorg");
    }
    assert!(e.c.receipts(&main1.id()).unwrap().is_none(), "disconnected block has no receipts");
    assert_eq!(e.c.receipts(&parent).unwrap(), Some(vec![]), "best-chain block without contract txs: empty list");
    assert!(e.c.addr_txs(&bob, None, 10).unwrap().is_empty(), "history of appended outputs is removed on reorg");
    assert_eq!(e.c.index_snapshot(false), e.c.index_snapshot(true));
}

#[test]
fn contract_validity_rules() {
    let mut e = Env::new();
    let saved = e.coin.clone();
    let t = e.deploy(piggy(), deploy_gas(piggy().len()) - 1);
    assert_eq!(e.block(&addr(&e.miner), vec![t]).unwrap_err(), ChainError::FeeTooLow { tx: 1 });
    e.coin = saved;
    let dtx = e.deploy(piggy(), deploy_gas(piggy().len()));
    let pid = program_id(&dtx.txid(), 0);
    e.mine(vec![dtx]);

    let saved = e.coin.clone();
    let t = e.call(body(pid, vec![], vec![0], None), 999_999);
    assert_eq!(e.block(&addr(&e.miner), vec![t]).unwrap_err(), ChainError::FeeTooLow { tx: 1 });
    e.coin = saved.clone();
    let mut huge = body(pid, vec![], vec![0], None);
    huge.gas_price = u64::MAX;
    let t = e.call(huge, 0);
    assert_eq!(e.block(&addr(&e.miner), vec![t]).unwrap_err(), ChainError::FeeTooLow { tx: 1 });
    e.coin = saved.clone();
    let balance = saved.1.value.atoms();
    let t = e.call(body(pid, vec![w(Hash32([7; 32]))], vec![0], Some(1)), 0);
    let Transaction::Call { funding, mut call, outputs } = t else { unreachable!() };
    call.deposit = Some(Deposit { account: 0, amount: amt(balance) });
    let mut t = Transaction::Call { funding, call, outputs };
    sign_inputs(&e.c.params().chain_id, &mut t, std::slice::from_ref(&saved.1), &[&e.alice]).unwrap();
    assert_eq!(e.block(&addr(&e.miner), vec![t]).unwrap_err(), ChainError::InsufficientInputs { tx: 1 });
    e.coin = saved.clone();
    let t = e.deploy(b"\0asm\x01\0\0\0".to_vec(), deploy_gas(8));
    assert!(matches!(e.block(&addr(&e.miner), vec![t]).unwrap_err(), ChainError::BadCode { tx: 1, .. }));
    e.coin = saved;

    let nowhere = Hash32([9; 32]);
    let t1 = e.call(body(nowhere, vec![w(Hash32([8; 32]))], vec![0], Some(5_000)), 1_000_000);
    let dust = Hash32([6; 32]);
    let t2 = e.call(body(pid, vec![w(dust)], vec![0], Some(1)), 1_000_000);
    let parked = Hash32([5; 32]);
    let t3 = e.call(body(pid, vec![w(parked)], vec![0], Some(min_balance(0))), 1_000_000);
    let b = e.mine(vec![t1, t2, t3]);
    let rc = e.c.receipts(&b.id()).unwrap().unwrap();
    let r: Vec<(bool, usize)> = rc.iter().map(|r| (r.ok, r.appended.len())).collect();
    assert_eq!(r, vec![(false, 1), (false, 1), (true, 1)]);
    assert_eq!(rc[0].appended, vec![TxOut::pay(amt(5_000 + unused(&rc[0])), addr(&e.alice))]);
    assert_eq!(rc[2].appended, vec![TxOut::pay(amt(unused(&rc[2])), addr(&e.alice))]);
    assert!(e.c.account(&Hash32([8; 32])).unwrap().is_none());
    assert!(e.c.account(&dust).unwrap().is_none());
    assert_eq!(e.c.account(&parked).unwrap(), Some(Account::unowned(min_balance(0))));
    assert_eq!(b.header.state_root, e.c.state_root().unwrap());

}

#[test]
fn block_gas_counts_calls_and_deploys() {
    let base = crate::testkit::params();
    let mut e = Env::with(ConsensusParams { max_block_gas: 2_000_000, ledger: LedgerParams { window_blocks: 1, ..base.ledger }, ..base });
    let dtx = e.deploy(piggy(), deploy_gas(piggy().len()));
    let pid = program_id(&dtx.txid(), 0);
    e.mine(vec![dtx]);
    let t1 = e.call(body(pid, vec![], vec![0], None), 1_000_000);
    let t2 = e.call(body(pid, vec![], vec![0], None), 1_000_000);
    e.mine(vec![t1, t2]);
    let t1 = e.call(body(pid, vec![], vec![0], None), 1_000_000);
    let t2 = e.call(body(pid, vec![], vec![0], None), 1_000_000);
    let t3 = e.deploy(piggy(), deploy_gas(piggy().len()));
    let b = e.mine(vec![t1, t2, t3]);
    let rc = e.c.receipts(&b.id()).unwrap().unwrap();
    assert_eq!(e.c.tindex(&b.id()).unwrap().unwrap().gas, rc[0].gas_used + rc[1].gas_used + deploy_gas(piggy().len()));

    let t1 = e.call(body(pid, vec![], vec![0], None), 1_000_000);
    let t2 = e.call(CallBody { gas_limit: 2_000_000, ..body(pid, vec![], vec![0], None) }, 2_000_000);
    let m = crate::testkit::mine_m(&e.c, &addr(&e.miner));
    assert_eq!(crate::testkit::next_t(&e.c, vec![m.clone()], vec![t1.clone(), t2.clone()]).unwrap_err(), ChainError::Window);
    let mut both = vec![t1.clone(), t2];
    e.c.canonicalize(&mut both).unwrap();
    let mut blk = crate::testkit::next_t(&e.c, vec![m], vec![t1]).unwrap();
    blk.txs.push(both.pop().unwrap());
    let blk = crate::testkit::resign(blk);
    assert_eq!(e.c.accept_tblock(&blk, NOW), Err(ChainError::Window));
}

#[test]
fn limits_match_executor() {
    assert_eq!(bombyx_tx::contract::MAX_CODE_BYTES, bombyx_vm::MAX_CODE_BYTES);
    assert_eq!(bombyx_tx::contract::MAX_CALL_DATA, bombyx_vm::MAX_INPUT);
    assert_eq!(bombyx_tx::contract::MAX_CALL_ACCOUNTS + 1, bombyx_vm::MAX_ACCOUNTS);
    use bombyx_tx::contract as tc;
    use bombyx_vm::gas as vf;
    assert_eq!((tc::CALL_BASE_GAS, tc::ACCOUNT_LOAD_GAS, tc::LOAD_PER_BYTE_GAS), (vf::CALL_BASE, vf::ACCOUNT_LOAD, vf::LOAD_PER_BYTE));
    assert_eq!((tc::ACCOUNT_WRITE_BASE_GAS, tc::ACCOUNT_WRITE_PER_BYTE_GAS), (vf::ACCOUNT_WRITE_BASE, vf::ACCOUNT_WRITE_PER_BYTE));
    assert_eq!(tc::ACCOUNT_FIXED_LEN, bombyx_vm::ACCOUNT_FIXED_LEN as u64);
    assert_eq!(tc::PROGRAM_META_HEADER, bombyx_vm::META_HEADER as u64);
    assert_eq!(
        tc::deploy_gas(100),
        vf::LOAD_PER_BYTE * 100
            + vf::account_write(bombyx_vm::ACCOUNT_FIXED_LEN + 100)
            + vf::account_write(bombyx_vm::ACCOUNT_FIXED_LEN + bombyx_vm::META_HEADER)
    );
}

#[test]
#[ignore = "timing; run in release"]
fn worst_block_connect_time() {
    let mut e = Env::new();
    let dtx = e.deploy(piggy(), deploy_gas(piggy().len()));
    let pid = program_id(&dtx.txid(), 0);
    e.mine(vec![dtx]);
    let open = |i: u32| {
        let seeds = encode_seeds(&[&i.to_le_bytes()]).unwrap();
        let mut v = vec![1];
        v.extend_from_slice(&seeds);
        (pda(&pid, &seeds).unwrap(), v)
    };
    let (id0, ix0) = open(0);
    let t = e.call(body(pid, vec![w(id0)], ix0, Some(min_balance(8))), 1_000_000);
    let b = e.mine(vec![t]);
    let per = e.c.receipts(&b.id()).unwrap().unwrap()[0].gas_used;
    let n = 500u32;
    let connect = |e: &mut Env, txs: Vec<Transaction>| {
        let m = crate::testkit::mine_m(&e.c, &addr(&e.miner));
        let blk = crate::testkit::next_t(&e.c, vec![m], txs).unwrap();
        let t = std::time::Instant::now();
        assert!(matches!(e.c.accept_tblock(&blk, NOW).unwrap(), AcceptOutcome::NewTip { .. }));
        (t.elapsed().as_nanos(), e.c.receipts(&blk.id()).unwrap().unwrap())
    };
    let nowhere = Hash32([9; 32]);
    let base: Vec<_> = (0..n)
        .map(|i| {
            let mut bd = body(nowhere, vec![w(Hash32([10; 32]))], i.to_le_bytes().to_vec(), None);
            bd.gas_limit = bd.min_gas_limit();
            let f = bd.gas_limit;
            e.call(bd, f + 2_000)
        })
        .collect();
    let (t_base, r) = connect(&mut e, base);
    assert!(r.iter().all(|x| !x.ok));
    let worst: Vec<_> = (1..=n)
        .map(|i| {
            let (id, ix) = open(i);
            let mut bd = body(pid, vec![w(id)], ix, Some(min_balance(8)));
            bd.gas_limit = per;
            e.call(bd, per + 2_000)
        })
        .collect();
    let (t_worst, r) = connect(&mut e, worst);
    assert!(r.iter().all(|x| x.ok));
    let gas = u128::from(per) * u128::from(n);
    let ns = t_worst.saturating_sub(t_base);
    println!(
        "{n} calls × {per} gas = {gas} gas; connect {} ms, signature-only baseline {} ms; contract part {} ps/gas",
        t_worst / 1_000_000,
        t_base / 1_000_000,
        ns * 1_000 / gas
    );
    assert!(ns <= gas, "contract part {ns} ns > 1 ns/gas × {gas}");
}

#[test]
fn receipts_record_exit_code_error_and_return_data() {
    const RET: &str = r#"(module
 (import "bombyx" "input_read" (func $input_read (param i32)))
 (import "bombyx" "set_return" (func $set_return (param i32 i32)))
 (import "bombyx" "abort" (func $abort (param i32)))
 (memory (export "memory") 1)
 (data (i32.const 16) "hello")
 (func (export "entrypoint") (result i32)
   (call $input_read (i32.const 0))
   (call $set_return (i32.const 16) (i32.const 5))
   (if (i32.eq (i32.load8_u (i32.const 0)) (i32.const 1)) (then (return (i32.const 7))))
   (if (i32.eq (i32.load8_u (i32.const 0)) (i32.const 2)) (then (call $abort (i32.const -3))))
   (if (i32.eq (i32.load8_u (i32.const 0)) (i32.const 3)) (then (unreachable)))
   (i32.const 0)))"#;
    let mut e = Env::new();
    let code = wat::parse_str(RET).unwrap();
    let dtx = e.deploy(code.clone(), deploy_gas(code.len()) + 50_000);
    let pid = program_id(&dtx.txid(), 0);
    let b = e.mine(vec![dtx]);
    let d = &e.c.receipts(&b.id()).unwrap().unwrap()[0];
    assert_eq!((d.ok, d.exit_code, d.error.clone(), d.return_data.clone()), (true, 0, None, vec![]));

    let txs: Vec<Transaction> = (0..4u8).map(|op| e.call(body(pid, vec![], vec![op], None), 1_000_000)).collect();
    let b = e.mine(txs);
    let rs = e.c.receipts(&b.id()).unwrap().unwrap();
    let got: Vec<(bool, i32, Option<&str>, &[u8])> =
        rs.iter().map(|r| (r.ok, r.exit_code, r.error.as_deref(), r.return_data.as_slice())).collect();
    assert_eq!(got[0], (true, 0, None, &b"hello"[..]));
    assert_eq!(got[1], (false, 7, Some("exit"), &b""[..]));
    assert!(!got[2].0);
    assert_eq!((got[2].1, got[2].2), (-3, Some("abort")));
    assert!(!got[3].0 && got[3].1 == 0 && got[3].2.is_some_and(|s| s.starts_with("trap")), "{:?}", got[3]);
    assert_eq!(crate::store::decode_receipts(&crate::store::encode_receipts(&rs)).unwrap(), rs);
}

#[test]
fn receipt_codec_rejects_inconsistent_status() {
    use crate::store::{ContractReceipt, MAX_RECEIPT_ERROR, decode_receipts, encode_receipts, receipt_error};
    let ok = ContractReceipt { tx: 0, ok: true, gas_used: 1, exit_code: 0, error: None, return_data: vec![], appended: vec![], logs: vec![] };
    let bad = [
        ContractReceipt { error: Some("x".into()), ..ok.clone() },
        ContractReceipt { exit_code: 1, ..ok.clone() },
        ContractReceipt { ok: false, ..ok.clone() },
    ];
    assert!(decode_receipts(&encode_receipts(std::slice::from_ref(&ok))).is_ok());
    for r in bad {
        assert!(decode_receipts(&encode_receipts(std::slice::from_ref(&r))).is_err(), "{r:?}");
    }
    let long = receipt_error(&bombyx_vm::Failure::Trap("é".repeat(400)));
    assert!(long.len() <= MAX_RECEIPT_ERROR && long.starts_with("trap: é"));
    let r = ContractReceipt { ok: false, error: Some(long), ..ok };
    assert_eq!(decode_receipts(&encode_receipts(std::slice::from_ref(&r))).unwrap(), vec![r]);
}

#[test]
fn receipt_codec_pins_log_programs() {
    use crate::store::{ContractReceipt, decode_receipts, encode_receipts};
    let (a, b) = (Hash32([0xaa; 32]), Hash32([0xbb; 32]));
    let log = |program, data: &[u8]| bombyx_vm::Log { program, data: data.to_vec() };
    let r = ContractReceipt {
        tx: 2,
        ok: true,
        gas_used: 5,
        exit_code: 0,
        error: None,
        return_data: vec![],
        appended: vec![],
        logs: vec![log(a, b"hi"), log(b, b"")],
    };
    let enc = encode_receipts(std::slice::from_ref(&r));
    let mut want = vec![1, 0, 0, 0, 2, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0, 0, 0];
    want.extend([0; 14]);
    want.extend([2, 0]);
    want.extend([0xaa; 32]);
    want.extend([2, 0, 0, 0, b'h', b'i']);
    want.extend([0xbb; 32]);
    want.extend([0; 4]);
    assert_eq!(enc, want);
    assert_eq!(decode_receipts(&enc).unwrap(), vec![r]);
    assert!(decode_receipts(&enc[..enc.len() - 1]).is_err());
}

#[test]
fn simulate_matches_block_execution() {
    let mut e = Env::new();
    let alice = addr(&e.alice);
    let bob = addr(&kp(2));
    let code = piggy();
    let dtx = e.deploy(code.clone(), deploy_gas(code.len()) + 50_000);
    let pid = program_id(&dtx.txid(), 0);
    e.mine(vec![dtx]);
    let seeds = encode_seeds(&[b"piggy"]).unwrap();
    let vault = pda(&pid, &seeds).unwrap();
    let mut open = vec![1];
    open.extend_from_slice(&seeds);

    let steps = [
        (body(pid, vec![w(vault)], open, Some(800_000)), true),
        (body(pid, vec![w(vault)], vec![2], None), true),
        (body(pid, vec![w(vault)], take_input(&bob, 300_000), None), true),
        (body(pid, vec![w(vault)], take_input(&bob, 500_000 - min_balance(8) + 1), None), false),
        (body(pid, vec![w(vault)], vec![4], Some(70_000)), false),
    ];
    for (i, (b, ok)) in steps.into_iter().enumerate() {
        let root = e.c.state_root().unwrap();
        let (tip, _) = e.c.tip().unwrap();
        let sim = e.c.simulate_call(&b, &[alice]).unwrap();
        assert_eq!(e.c.state_root().unwrap(), root, "step {i}: simulation must not change state");
        assert_eq!((sim.tip, sim.height), (tip, e.height() + 1));
        assert_eq!(sim.failure.is_none(), ok, "step {i}: {:?}", sim.failure);
        assert_eq!(sim.changed.is_empty(), !ok, "step {i}");
        let t = e.call(b, 1_000_000);
        let blk = e.mine(vec![t]);
        let rc = &e.c.receipts(&blk.id()).unwrap().unwrap()[0];
        assert_eq!((rc.ok, rc.gas_used, &rc.logs, &rc.return_data, &rc.appended), (ok, sim.gas_used, &sim.logs, &sim.return_data, &sim.appended), "step {i}");
        for (id, a) in &sim.changed {
            assert_eq!(&e.c.account(id).unwrap(), a, "step {i}");
        }
    }
    assert_eq!(counter(&e.c, &vault), 1);

    let mut big = body(pid, vec![w(vault)], vec![2], None);
    big.gas_limit = e.c.params().max_block_gas + 1;
    let dep = body(pid, vec![w(vault)], vec![2], Some(1));
    let mut free = body(pid, vec![w(vault)], vec![2], None);
    free.gas_price = 0;
    let long = body(pid, vec![w(vault)], vec![2; bombyx_tx::contract::MAX_CALL_DATA + 1], None);
    let many = body(pid, (0..=bombyx_tx::contract::MAX_CALL_ACCOUNTS as u8).map(|i| AccountMeta { id: Hash32([i; 32]), writable: false }).collect(), vec![2], None);
    for (b, signers) in [(big, vec![alice]), (dep, vec![]), (free, vec![alice]), (long, vec![alice]), (many, vec![alice])] {
        assert!(matches!(e.c.simulate_call(&b, &signers), Err(ChainError::BadSimulation(_))));
    }
    let edge = body(pid, vec![w(vault)], vec![2; bombyx_tx::contract::MAX_CALL_DATA], None);
    assert!(e.c.simulate_call(&edge, &[alice]).is_ok());
    let sim = e.c.simulate_call(&body(Hash32([9; 32]), vec![], vec![], None), &[]).unwrap();
    assert!(sim.failure.is_some() && sim.changed.is_empty());
}

#[test]
fn loader_registers_idl_on_chain() {
    use bombyx_vm::{LoaderIx, Meta, deploy_deposit, program_meta_id};
    let mut e = Env::new();
    let saved = e.coin.clone();
    let code = piggy();
    let old = {
        let locked = min_balance(code.len());
        e.contract_tx(|funding, outputs| Transaction::Deploy { funding, code: code.clone(), salt: None, outputs }, locked, deploy_gas(code.len()))
    };
    assert_eq!(e.block(&addr(&e.miner), vec![old]).unwrap_err(), ChainError::InsufficientInputs { tx: 1 });
    e.coin = saved;

    let dtx = e.deploy(code.clone(), deploy_gas(code.len()));
    let pid = program_id(&dtx.txid(), 0);
    let mid = program_meta_id(&pid);
    e.mine(vec![dtx]);
    let alice = addr(&e.alice);
    let loader_call = |ix: LoaderIx, deposit: Option<u64>| CallBody {
        program: loader_id(),
        accounts: vec![w(mid)],
        data: ix.encode(),
        deposit: deposit.map(|a| Deposit { account: 0, amount: amt(a) }),
        gas_limit: 1_000_000,
        gas_price: 1,
    };

    let idl = br#"{"name":"piggy"}"#.to_vec();
    let t = e.call(loader_call(LoaderIx::SetIdl { program: pid, idl: idl.clone() }, Some(idl.len() as u64 * 1000 + 5)), 1_000_000);
    let b = e.mine(vec![t]);
    let rc = &e.c.receipts(&b.id()).unwrap().unwrap()[0];
    assert!(rc.ok, "{rc:?}");
    assert_eq!(rc.appended, vec![TxOut::pay(amt(5), alice), TxOut::pay(amt(unused(rc)), alice)]);
    assert_eq!(b.header.state_root, e.c.state_root().unwrap());
    let acc = e.c.account(&mid).unwrap().unwrap();
    assert_eq!(acc, Meta { authority: Some(alice), idl: idl.clone() }.account());
    assert_eq!(e.c.account(&pid).unwrap().unwrap().balance, deploy_deposit(code.len()) - min_balance(33));

    let bob = addr(&kp(2));
    let t = e.call(loader_call(LoaderIx::SetAuthority { program: pid, authority: Some(bob) }, None), 1_000_000);
    let b = e.mine(vec![t]);
    assert!(e.c.receipts(&b.id()).unwrap().unwrap()[0].ok);
    let t = e.call(loader_call(LoaderIx::SetIdl { program: pid, idl: vec![] }, None), 1_000_000);
    let b = e.mine(vec![t]);
    let rc = &e.c.receipts(&b.id()).unwrap().unwrap()[0];
    assert!(!rc.ok && rc.appended == vec![TxOut::pay(amt(unused(rc)), alice)], "old authority can no longer edit");
    assert_eq!(e.c.account(&mid).unwrap().unwrap(), Meta { authority: Some(bob), idl }.account());
}

#[test]
fn deploy_onto_occupied_id_fails_and_refunds_deposit() {
    use crate::contract::{DEPLOY_OCCUPIED, Overlay, run};
    use crate::state::{self, StateChanges};
    use crate::store::UtxoEntry;
    let code = piggy();
    let payer = addr(&kp(1));
    let tx = Transaction::Deploy {
        funding: vec![TxIn { prev: OutPoint { txid: Hash48([0x31; 48]), index: 0 }, witness: placeholder_witness(&kp(1)).unwrap() }],
        code: code.clone(),
        salt: None,
        outputs: vec![],
    };
    let spent = vec![UtxoEntry { out: TxOut::pay(amt(10_000_000), payer), height: 1, coinbase: false }];
    let pid = program_id(&tx.txid(), 0);
    let squatter = Account { owner: Hash32([0x44; 32]), balance: min_balance(0), data: vec![], executable: false };
    for occupied in [pid, bombyx_vm::program_meta_id(&pid)] {
        let db = redb::Database::builder().create_with_backend(redb::backends::InMemoryBackend::new()).unwrap();
        let txn = db.begin_write().unwrap();
        state::apply(&txn, &StateChanges::from([(occupied, Some(squatter.clone()))])).unwrap();
        let mut ov = Overlay::new(&txn);
        let r = run(&mut ov, 1, &tx, &spent, bombyx_vm::Env::default()).unwrap().0;
        assert!(!r.ok);
        assert_eq!(r.error.as_deref(), Some(DEPLOY_OCCUPIED));
        assert_eq!(r.appended, vec![TxOut::pay(amt(bombyx_vm::deploy_deposit(code.len())), payer)]);
        assert!(ov.into_changes().is_empty(), "no account may change");
        let rc = crate::store::decode_receipts(&crate::store::encode_receipts(std::slice::from_ref(&r))).unwrap();
        assert_eq!(rc, vec![r]);
    }
    let unowned = Account::unowned(7);
    let db = redb::Database::builder().create_with_backend(redb::backends::InMemoryBackend::new()).unwrap();
    let txn = db.begin_write().unwrap();
    state::apply(&txn, &StateChanges::from([(pid, Some(unowned))])).unwrap();
    let mut ov = Overlay::new(&txn);
    let r = run(&mut ov, 1, &tx, &spent, bombyx_vm::Env::default()).unwrap().0;
    assert!(r.ok && r.appended.is_empty());
    assert_eq!(ov.into_changes()[&pid].as_ref().unwrap().balance, min_balance(code.len()) + 7);
}

#[test]
fn gas_refund_vectors() {
    let mut e = Env::new();
    let dtx = e.deploy(piggy(), deploy_gas(piggy().len()));
    let pid = program_id(&dtx.txid(), 0);
    e.mine(vec![dtx]);
    let seeds = encode_seeds(&[b"piggy"]).unwrap();
    let vault = pda(&pid, &seeds).unwrap();
    let mut open = vec![1];
    open.extend_from_slice(&seeds);
    let t = e.call(body(pid, vec![w(vault)], open, Some(800_000)), 1_000_000);
    e.mine(vec![t]);
    let alice = addr(&e.alice);
    let priced = |data: Vec<u8>, deposit: Option<u64>, limit: u64| CallBody { gas_limit: limit, gas_price: 3, ..body(pid, vec![w(vault)], data, deposit) };
    let ok = e.call(priced(vec![2], None, 1_000_000), 3_000_000);
    let failed = e.call(priced(vec![4], Some(70_000), 1_000_000), 3_000_000);
    let starved = e.call(priced(vec![2], None, 20_000), 60_000);
    let b = e.mine(vec![ok, failed, starved]);
    let rc = e.c.receipts(&b.id()).unwrap().unwrap();
    let got: Vec<(bool, u64, Vec<TxOut>)> = rc.iter().map(|r| (r.ok, r.gas_used, r.appended.clone())).collect();
    assert_eq!(
        got,
        vec![
            (true, 171_626, vec![TxOut::pay(amt(2_485_122), alice)]),
            (false, 51_096, vec![TxOut::pay(amt(2_916_712), alice)]),
            (false, 20_000, vec![]),
        ]
    );
    let entry = e.c.tindex(&b.id()).unwrap().unwrap();
    assert_eq!((entry.fees, entry.gas), (728_166, 242_722));
}

#[test]
fn salted_deploy_has_a_portable_id_and_checks_its_authority() {
    use bombyx_tx::Salt;
    let mut e = Env::new();
    let code = piggy();
    let me = addr(&e.alice);
    let salt = Salt { authority: me, salt: Hash32([9; 32]) };
    let deploy = |e: &mut Env, salt: Salt| {
        let locked = bombyx_vm::deploy_deposit(code.len());
        e.contract_tx(|funding, outputs| Transaction::Deploy { funding, code: code.clone(), salt: Some(salt), outputs }, locked, deploy_gas(code.len()) + 50_000)
    };
    let pid = bombyx_vm::program_id_salted(&me.0, &salt.salt, &code);
    let first = deploy(&mut e, salt);
    assert_eq!(first.deployed_program(), Some(pid));
    let b = e.mine(vec![first]);
    let acc = e.c.account(&pid).unwrap().unwrap();
    assert!(acc.executable && acc.data == code);
    assert_eq!(bombyx_vm::Meta::decode(&e.c.account(&bombyx_vm::program_meta_id(&pid)).unwrap().unwrap().data).unwrap().authority, Some(me));
    assert!(e.c.receipts(&b.id()).unwrap().unwrap().iter().all(|r| r.ok));

    let again = deploy(&mut e, salt);
    let b = e.mine(vec![again]);
    let r = &e.c.receipts(&b.id()).unwrap().unwrap()[0];
    assert!(!r.ok);
    assert_eq!(r.error.as_deref(), Some(crate::contract::DEPLOY_OCCUPIED));
    assert_eq!(r.appended, vec![TxOut::pay(amt(bombyx_vm::deploy_deposit(code.len())), me)]);

    let saved = e.coin.clone();
    let forged = deploy(&mut e, Salt { authority: addr(&kp(7)), salt: Hash32([9; 32]) });
    assert_eq!(e.block(&addr(&e.miner), vec![forged]).unwrap_err(), ChainError::SaltAuthority { tx: 1 });
    e.coin = saved;
    let other = deploy(&mut e, Salt { authority: me, salt: Hash32([10; 32]) });
    assert_ne!(other.deployed_program(), Some(pid));
    e.mine(vec![other.clone()]);
    assert!(e.c.account(&other.deployed_program().unwrap()).unwrap().is_some());
}

#[test]
fn system_programs_exist_from_genesis() {
    let mut e = Env::new();
    assert_eq!(bombyx_consensus::genesis_tblock(e.c.params()).state_root, bombyx_vm::system::genesis_state_root());
    let fresh = crate::testkit::chain();
    assert_eq!(fresh.state_root().unwrap(), bombyx_vm::system::genesis_state_root());
    for (name, code) in bombyx_vm::system::PROGRAMS {
        let id = bombyx_vm::system_program_id(name);
        let acc = e.c.account(&id).unwrap().unwrap();
        assert!(acc.executable && acc.data == code && acc.balance == 0 && acc.owner == loader_id(), "{name}");
        let meta = e.c.account(&bombyx_vm::program_meta_id(&id)).unwrap().unwrap();
        assert_eq!(bombyx_vm::Meta::decode(&meta.data).unwrap().authority, None);
    }
    let brc1 = bombyx_vm::system_program_id("brc1");
    let me = addr(&e.alice);
    let mint = pda(&brc1, &encode_seeds(&[b"mint", me.0.as_bytes(), b"USD"]).unwrap()).unwrap();
    let mut data = vec![0, 3];
    data.extend_from_slice(b"USD");
    data.extend_from_slice(me.0.as_bytes());
    data.push(6);
    let tx = e.call(body(brc1, vec![w(mint)], data, Some(min_balance(42))), 2_000_000);
    let b = e.mine(vec![tx]);
    assert!(e.c.receipts(&b.id()).unwrap().unwrap()[0].ok);
    assert_eq!(e.c.account(&mint).unwrap().unwrap().owner, brc1);
    let idl = vec![1, 2, 3];
    let mut set = vec![0];
    set.extend_from_slice(brc1.as_bytes());
    set.extend_from_slice(&idl);
    let mut b2 = body(loader_id(), vec![w(bombyx_vm::program_meta_id(&brc1))], set, None);
    b2.gas_limit = 1_000_000;
    let tx = e.call(b2, 2_000_000);
    let b = e.mine(vec![tx]);
    assert!(!e.c.receipts(&b.id()).unwrap().unwrap()[0].ok, "system program IDL is frozen");
}

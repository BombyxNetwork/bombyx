#![allow(clippy::unwrap_used)]

use bombyx_crypto::Address;
use bombyx_primitives::{Hash32, tagged_hash32};
use bombyx_vm::gas::{self, per_bytes};
use bombyx_vm::{
    ACCOUNT_FIXED_LEN, Account, Call, Env, Failure, LoaderIx, Meta, Outcome, Slot, deploy_deposit, execute, loader_id, min_balance,
    program_meta_id,
};

fn h(b: u8) -> Hash32 {
    Hash32([b; 32])
}

fn prog() -> Hash32 {
    h(0x11)
}

fn alice() -> Address {
    Address(h(0x22))
}

fn bob() -> Address {
    Address(h(0x33))
}

fn slots_intrinsic(slots: &[Slot]) -> u64 {
    slots.iter().map(|s| gas::ACCOUNT_LOAD + per_bytes(s.account.as_ref().map_or(0, |a| a.data.len()))).sum::<u64>() + gas::CALL_BASE
}

fn loader_slot() -> Slot {
    Slot { id: loader_id(), account: None, writable: false }
}

fn meta_slot(m: &Meta, extra: u64) -> Slot {
    let mut a = m.account();
    a.balance += extra;
    Slot { id: program_meta_id(&prog()), account: Some(a), writable: true }
}

fn fresh() -> Meta {
    Meta { authority: Some(alice()), idl: vec![] }
}

fn run(slots: Vec<Slot>, ix: &LoaderIx, signers: &[Address], deposit: Option<u64>, gas_limit: u64) -> Outcome {
    execute(Call {
        slots,
        program: 0,
        input: ix.encode(),
        signers: signers.iter().map(|a| a.0).collect(),
        deposit: deposit.map(|d| (1, d)),
        gas_limit,
        env: Env::default(),
    })
}

fn set_idl(idl: &[u8]) -> LoaderIx {
    LoaderIx::SetIdl { program: prog(), idl: idl.to_vec() }
}

fn meta_of(o: &Outcome) -> Meta {
    Meta::decode(&o.slots[1].account.as_ref().unwrap().data).unwrap()
}

fn intrinsic(meta_len: usize) -> u64 {
    gas::CALL_BASE + 2 * gas::ACCOUNT_LOAD + per_bytes(meta_len)
}

#[test]
fn vectors_match_python() {
    assert_eq!(
        program_meta_id(&prog()).to_string(),
        "eae4bc4bff6e2c0a950e58f6012cf1358f1d1254db81ce20360eca02277ed8df"
    );
    let hex = |b: Vec<u8>| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(hex(Meta { authority: Some(alice()), idl: b"{}".to_vec() }.encode()), format!("01{}7b7d", "22".repeat(32)));
    assert_eq!(hex(Meta { authority: None, idl: vec![] }.encode()), "00".repeat(33));
    assert_eq!(hex(set_idl(b"{}").encode()), format!("00{}7b7d", "11".repeat(32)));
    assert_eq!(
        hex(LoaderIx::SetAuthority { program: prog(), authority: Some(alice()) }.encode()),
        format!("01{}01{}", "11".repeat(32), "22".repeat(32))
    );
    assert_eq!(hex(LoaderIx::SetAuthority { program: prog(), authority: None }.encode()), format!("01{}00", "11".repeat(32)));
    assert_eq!([deploy_deposit(0), deploy_deposit(100), deploy_deposit(4096)], [833_000, 933_000, 4_929_000]);
}

#[test]
fn strict_decoding() {
    let p = prog().0;
    let cat = |parts: &[&[u8]]| parts.concat();
    for bad in [
        vec![],
        vec![0],
        cat(&[&[0], &p[..31]]),
        cat(&[&[2], &p]),
        cat(&[&[1], &p]),
        cat(&[&[1], &p, &[2]]),
        cat(&[&[1], &p, &[0, 0]]),
        cat(&[&[1], &p, &[1], &[0x22; 31]]),
        cat(&[&[1], &p, &[1], &[0x22; 33]]),
    ] {
        assert!(LoaderIx::decode(&bad).is_err(), "{bad:?}");
    }
    for ix in [set_idl(b""), set_idl(b"x"), LoaderIx::SetAuthority { program: prog(), authority: None }] {
        assert_eq!(LoaderIx::decode(&ix.encode()).unwrap(), ix);
    }
    let mut nonzero = vec![0u8; 33];
    nonzero[5] = 1;
    for bad in [vec![0u8; 32], vec![2; 33], nonzero, vec![0u8; bombyx_vm::MAX_ACCOUNT_DATA + 1]] {
        assert!(Meta::decode(&bad).is_err());
    }
    let m = Meta { authority: Some(alice()), idl: b"abc".to_vec() };
    assert_eq!(Meta::decode(&m.encode()).unwrap(), m);
}

#[test]
fn set_and_clear_idl_with_deposit_and_refund() {
    let idl = br#"{"name":"t"}"#;
    let need = min_balance(33 + idl.len()) - min_balance(33);
    let o = run(vec![loader_slot(), meta_slot(&fresh(), 0)], &set_idl(idl), &[alice()], Some(need + 7), 10_000_000);
    o.result.clone().unwrap();
    assert_eq!(meta_of(&o), Meta { authority: Some(alice()), idl: idl.to_vec() });
    let acc = o.slots[1].account.clone().unwrap();
    assert_eq!((acc.owner, acc.balance, acc.executable), (loader_id(), min_balance(33 + idl.len()), false));
    assert_eq!(o.withdrawals, vec![(alice(), 7)]);
    assert_eq!(o.gas_used, intrinsic(33) + gas::account_write(ACCOUNT_FIXED_LEN + 33 + idl.len()));
    assert_eq!(o.slots[0], loader_slot());

    let cur = Meta { authority: Some(alice()), idl: idl.to_vec() };
    let o = run(vec![loader_slot(), meta_slot(&cur, 0)], &set_idl(b""), &[alice()], None, 10_000_000);
    o.result.clone().unwrap();
    assert_eq!(meta_of(&o), fresh());
    assert_eq!(o.slots[1].account.as_ref().unwrap().balance, min_balance(33));
    assert_eq!(o.withdrawals, vec![(alice(), need)]);
}

#[test]
fn insufficient_deposit_fails_without_changes() {
    let idl = b"0123456789";
    let slots = vec![loader_slot(), meta_slot(&fresh(), 0)];
    let o = run(slots.clone(), &set_idl(idl), &[alice()], Some(idl.len() as u64 * 1000 - 1), 10_000_000);
    assert_eq!(o.result, Err(Failure::BelowMinBalance(1)));
    assert_eq!((o.slots, o.withdrawals, o.gas_used), (slots.clone(), vec![], intrinsic(33)));
    let o = run(slots, &set_idl(idl), &[alice()], None, 10_000_000);
    assert_eq!(o.result, Err(Failure::BelowMinBalance(1)));
}

#[test]
fn authority_rules() {
    let slots = vec![loader_slot(), meta_slot(&fresh(), 0)];
    let o = run(slots.clone(), &set_idl(b""), &[bob()], None, 10_000_000);
    assert!(matches!(o.result, Err(Failure::Access(_))));
    assert_eq!(o.slots, slots);
    run(slots.clone(), &set_idl(b""), &[bob(), alice()], None, 10_000_000).result.unwrap();

    let to_bob = LoaderIx::SetAuthority { program: prog(), authority: Some(bob()) };
    let o = run(slots.clone(), &to_bob, &[alice()], None, 10_000_000);
    o.result.clone().unwrap();
    assert_eq!(meta_of(&o).authority, Some(bob()));
    assert!(o.withdrawals.is_empty());
    let moved = o.slots;
    assert!(matches!(run(moved.clone(), &set_idl(b""), &[alice()], None, 10_000_000).result, Err(Failure::Access(_))));
    run(moved, &set_idl(b""), &[bob()], None, 10_000_000).result.unwrap();

    let renounce = LoaderIx::SetAuthority { program: prog(), authority: None };
    let o = run(slots, &renounce, &[alice()], None, 10_000_000);
    o.result.clone().unwrap();
    assert_eq!(meta_of(&o).authority, None);
    let frozen = o.slots;
    for ix in [set_idl(b""), LoaderIx::SetAuthority { program: prog(), authority: Some(alice()) }] {
        let o = run(frozen.clone(), &ix, &[alice()], None, 10_000_000);
        assert_eq!(o.result, Err(Failure::Access("program metadata authority renounced")));
    }
}

#[test]
fn wrong_accounts_are_rejected() {
    let good = meta_slot(&fresh(), 0);
    let ro = Slot { writable: false, ..good.clone() };
    let other = Slot { id: program_meta_id(&h(0x44)), ..good.clone() };
    for slots in [vec![loader_slot(), ro], vec![loader_slot(), other], vec![loader_slot()], vec![loader_slot(), good.clone(), meta_slot(&fresh(), 1)]] {
        let expected = slots_intrinsic(&slots);
        let o = run(slots, &set_idl(b""), &[alice()], None, 10_000_000);
        assert!(matches!(o.result, Err(Failure::BadCall(_))), "{:?}", o.result);
        assert_eq!(o.gas_used, expected);
    }
    let missing = Slot { account: None, ..good.clone() };
    let o = run(vec![loader_slot(), missing.clone()], &set_idl(b""), &[alice()], Some(min_balance(33)), 10_000_000);
    assert_eq!(o.result, Err(Failure::Access("program metadata account does not exist")));
    assert_eq!(o.slots[1], missing);

    let mut wasm_owned = good.clone();
    wasm_owned.account.as_mut().unwrap().owner = h(0x55);
    let mut exe = good.clone();
    exe.account.as_mut().unwrap().executable = true;
    let unowned = Slot { account: Some(Account::unowned(min_balance(33))), ..good.clone() };
    for s in [wasm_owned, exe, unowned] {
        let o = run(vec![loader_slot(), s], &set_idl(b""), &[alice()], None, 10_000_000);
        assert_eq!(o.result, Err(Failure::Access("account is not a program metadata account")));
    }

    let o = execute(Call {
        slots: vec![good.clone(), loader_slot()],
        program: 1,
        input: set_idl(b"").encode(),
        signers: vec![alice().0],
        deposit: Some((1, 5)),
        gas_limit: 10_000_000,
        env: Env::default(),
    });
    assert!(matches!(o.result, Err(Failure::BadCall(_))));
    let o = execute(Call {
        slots: vec![good.clone(), loader_slot()],
        program: 1,
        input: set_idl(b"").encode(),
        signers: vec![alice().0],
        deposit: Some((0, 5)),
        gas_limit: 10_000_000,
        env: Env::default(),
    });
    o.result.unwrap();
    assert_eq!(o.withdrawals, vec![(alice(), 5)]);
}

#[test]
fn malformed_and_oversized_instructions() {
    let slots = vec![loader_slot(), meta_slot(&fresh(), 0)];
    let mut input = LoaderIx::SetAuthority { program: prog(), authority: None }.encode();
    input.push(0);
    let call = |input: Vec<u8>| Call { slots: slots.clone(), program: 0, input, signers: vec![alice().0], deposit: None, gas_limit: 10_000_000, env: Env::default() };
    for bad in [input, vec![], vec![7; 33]] {
        let o = execute(call(bad));
        assert!(matches!(o.result, Err(Failure::BadCall(_))));
        assert_eq!(o.gas_used, slots_intrinsic(&slots));
    }
    let big = set_idl(&vec![b'x'; bombyx_vm::MAX_INPUT]).encode();
    assert_eq!(execute(call(big)).result, Err(Failure::BadCall("input too large")));
    let max = vec![b'x'; bombyx_vm::MAX_INPUT - 33];
    let o = run(slots, &set_idl(&max), &[alice()], Some(max.len() as u64 * 1000), 10_000_000);
    o.result.clone().unwrap();
    assert_eq!(meta_of(&o).idl.len(), 16_351);
}

#[test]
fn gas_limits() {
    let idl = b"abcd";
    let slots = vec![loader_slot(), meta_slot(&fresh(), 0)];
    let write = gas::account_write(ACCOUNT_FIXED_LEN + 33 + idl.len());
    let base = intrinsic(33);
    let dep = Some(4_000);
    let o = run(slots.clone(), &set_idl(idl), &[alice()], dep, base - 1);
    assert_eq!((o.result, o.gas_used), (Err(Failure::OutOfGas), base - 1));
    let o = run(slots.clone(), &set_idl(idl), &[alice()], dep, base + write - 1);
    assert_eq!((o.result, o.gas_used, o.slots), (Err(Failure::OutOfGas), base + write - 1, slots.clone()));
    let o = run(slots, &set_idl(idl), &[alice()], dep, base + write);
    assert_eq!((o.result, o.gas_used), (Ok(()), base + write));
}

const CPI: &str = r#"
 (import "bombyx" "invoke" (func $invoke (param i32 i32 i32 i32 i32 i32 i32)))
 (memory (export "memory") 1)
 (func (export "entrypoint") (result i32)
   (i32.store8 (i32.const 100) (i32.const 1))
   (i32.store8 (i32.const 101) (i32.const 1))
   (call $invoke (i32.const 0) (i32.const 100) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
   (i32.const 0))
"#;

#[test]
fn cpi_into_loader_fails() {
    let code = wat::parse_str(format!("(module {CPI})")).unwrap();
    let caller = Slot {
        id: tagged_hash32(b"test", b"caller"),
        account: Some(Account { owner: loader_id(), balance: 0, data: code, executable: true }),
        writable: false,
    };
    let slots = vec![caller, loader_slot(), meta_slot(&fresh(), 0)];
    let o = execute(Call { slots: slots.clone(), program: 0, input: vec![], signers: vec![alice().0], deposit: None, gas_limit: 10_000_000, env: Env::default() });
    assert_eq!(o.result, Err(Failure::Access("program is not an executable account")));
    assert_eq!(o.slots, slots);
}

#[test]
fn deploy_deposit_covers_both_accounts() {
    let m = fresh().account();
    assert_eq!(m.balance + min_balance(100), deploy_deposit(100));
    assert_eq!(m.data.len(), bombyx_vm::META_HEADER);
}

#[test]
fn one_atom_excess_is_refunded() {
    let o = run(vec![loader_slot(), meta_slot(&fresh(), 1)], &set_idl(b""), &[alice()], None, 10_000_000);
    o.result.clone().unwrap();
    assert_eq!(o.withdrawals, vec![(alice(), 1)]);
    assert_eq!(o.slots[1].account.as_ref().unwrap().balance, min_balance(33));
}

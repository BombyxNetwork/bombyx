#![allow(clippy::unwrap_used)]

use bombyx_crypto::{Keypair, SEED_LEN};
use bombyx_primitives::{Hash32, Hash48, TaggedHasher, domain, tagged_hash, tagged_hash32};
use bombyx_vm::{Account, Call, Env, Failure, Log, Outcome, Slot, encode_seeds, execute, min_balance, pda, validate_code};

const IMPORTS: &str = r#"
 (import "bombyx" "input_len" (func $input_len (result i32)))
 (import "bombyx" "input_read" (func $input_read (param i32)))
 (import "bombyx" "account_count" (func $account_count (result i32)))
 (import "bombyx" "account_read" (func $account_read (param i32 i32 i32 i32)))
 (import "bombyx" "account_write" (func $account_write (param i32 i32 i32 i32)))
 (import "bombyx" "account_resize" (func $account_resize (param i32 i32)))
 (import "bombyx" "transfer" (func $transfer (param i32 i32 i64)))
 (import "bombyx" "withdraw" (func $withdraw (param i32 i32 i64)))
 (import "bombyx" "pda_create" (func $pda_create (param i32 i32 i32 i32)))
 (import "bombyx" "signer_count" (func $signer_count (result i32)))
 (import "bombyx" "signer" (func $signer (param i32 i32)))
 (import "bombyx" "sha384" (func $sha384 (param i32 i32 i32 i32 i32)))
 (import "bombyx" "verify_mldsa" (func $verify_mldsa (param i32 i32 i32) (result i32)))
 (import "bombyx" "abort" (func $abort (param i32)))
 (import "bombyx" "invoke" (func $invoke (param i32 i32 i32 i32 i32 i32 i32)))
 (import "bombyx" "log" (func $log (param i32 i32)))
 (memory (export "memory") 2)
"#;

fn wasm(body: &str) -> Vec<u8> {
    wat::parse_str(format!("(module {IMPORTS} {body})")).unwrap()
}

const COUNTER: &str = r#"
 (func (export "entrypoint") (result i32)
   (call $account_read (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 8))
   (i64.store (i32.const 0) (i64.add (i64.load (i32.const 0)) (i64.const 1)))
   (call $account_write (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 8))
   (i32.const 0))
"#;

fn id(tag: &str) -> Hash32 {
    tagged_hash32(b"test", tag.as_bytes())
}

fn program(tag: &str, code: Vec<u8>) -> Slot {
    Slot { id: id(tag), account: Some(Account { owner: bombyx_vm::loader_id(), balance: 0, data: code, executable: true }), writable: false }
}

fn data_account(tag: &str, owner: Hash32, data: Vec<u8>, extra: u64, writable: bool) -> Slot {
    let balance = min_balance(data.len()) + extra;
    Slot { id: id(tag), account: Some(Account { owner, balance, data, executable: false }), writable }
}

fn call(slots: Vec<Slot>, input: Vec<u8>, signers: Vec<Hash32>) -> Outcome {
    execute(Call { slots, program: 0, input, signers, deposit: None, gas_limit: 10_000_000, env: Env { height: 7, mining_height: 7, time: 1_700_000_000 } })
}

fn data(o: &Outcome, i: usize) -> &[u8] {
    &o.slots[i].account.as_ref().unwrap().data
}

fn balance(o: &Outcome, i: usize) -> u64 {
    o.slots[i].account.as_ref().unwrap().balance
}

#[test]
fn counter_runs_and_is_deterministic() {
    let p = program("counter", wasm(COUNTER));
    let slots = vec![p.clone(), data_account("c", p.id, vec![0; 8], 0, true)];
    let o = call(slots.clone(), vec![], vec![]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(data(&o, 1), &1u64.to_le_bytes());
    for _ in 0..3 {
        assert_eq!(call(slots.clone(), vec![], vec![]), o);
    }
    let code_len = slots[0].account.as_ref().unwrap().data.len() as u64;
    let fixed = 10_000 + 2 * 4_000 + code_len.div_ceil(4) + 2 + 20_000 + code_len.div_ceil(4) + 28 * code_len + 2 * bombyx_vm::gas::MEM_PAGE + (120_000 + 10 * (45 + 8));
    assert_eq!(o.gas_used - fixed, COUNTER_EXEC_GAS, "gas used {}", o.gas_used);
}

const COUNTER_EXEC_GAS: u64 = 130;

#[test]
fn permissions_and_rollback() {
    let p = program("counter", wasm(COUNTER));
    let o = call(vec![p.clone(), data_account("c", p.id, vec![0; 8], 0, false)], vec![], vec![]);
    assert_eq!(o.result, Err(Failure::Access("account is not writable")));
    let o = call(vec![p.clone(), data_account("c", id("other"), vec![0; 8], 0, true)], vec![], vec![]);
    assert_eq!(o.result, Err(Failure::Access("account is not owned by this program")));
    assert_eq!(data(&o, 1), &[0; 8]);
    let o = call(vec![p.clone(), data_account("c", p.id, vec![0; 4], 0, true)], vec![], vec![]);
    assert!(o.result.is_err());
    let o = call(vec![data_account("x", p.id, vec![], 0, true)], vec![], vec![]);
    assert!(matches!(o.result, Err(Failure::BadCall(_))));
    let o = call(vec![p.clone(), p.clone()], vec![], vec![]);
    assert_eq!(o.result, Err(Failure::BadCall("duplicate account")));
}

#[test]
fn out_of_gas() {
    let p = program("loop", wasm(r#"(func (export "entrypoint") (result i32) (loop $l (br $l)) (i32.const 0))"#));
    let o = execute(Call { slots: vec![p], program: 0, input: vec![], signers: vec![], deposit: None, gas_limit: 50_000, env: Env::default() });
    assert_eq!(o.result, Err(Failure::OutOfGas));
    assert_eq!(o.gas_used, 50_000);
}

#[test]
fn module_rules() {
    let ok = wasm(COUNTER);
    assert_eq!(validate_code(&ok), Ok(()));
    let raw = |s: &str| wat::parse_str(s).unwrap();
    assert!(validate_code(&raw(r#"(module (memory (export "memory") 1) (func (export "entrypoint") (result i32) (drop (f64.add (f64.const 1) (f64.const 2))) (i32.const 0)))"#)).is_err());
    assert!(validate_code(&raw(r#"(module (import "env" "x" (func)) (memory (export "memory") 1) (func (export "entrypoint") (result i32) (i32.const 0)))"#)).is_err());
    assert!(validate_code(&raw(r#"(module (import "bombyx" "abort" (func (param i64))) (memory (export "memory") 1) (func (export "entrypoint") (result i32) (i32.const 0)))"#)).is_err());
    assert!(validate_code(&raw(r#"(module (memory (export "memory") 1))"#)).is_err());
    assert!(validate_code(&raw(r#"(module (memory (export "memory") 1) (func (export "entrypoint") (param i32) (result i32) (i32.const 0)))"#)).is_err());
    assert!(validate_code(&raw(r#"(module (func (export "entrypoint") (result i32) (i32.const 0)))"#)).is_err());
    assert!(validate_code(&raw(r#"(module (memory (export "memory") 1) (func $s) (start $s) (func (export "entrypoint") (result i32) (i32.const 0)))"#)).is_err());
    assert!(validate_code(&raw(r#"(module (memory (export "memory") 65) (func (export "entrypoint") (result i32) (i32.const 0)))"#)).is_err());
    assert_eq!(validate_code(&raw(r#"(module (memory (export "memory") 64) (func (export "entrypoint") (result i32) (i32.const 0)))"#)), Ok(()));
    let grow = raw(r#"(module (memory (export "memory") 64) (func (export "entrypoint") (result i32) (i32.add (memory.grow (i32.const 1)) (i32.const 1))))"#);
    let o = call(vec![program("g", grow)], vec![], vec![]);
    assert_eq!(o.result, Ok(()));
    assert!(validate_code(&vec![0u8; bombyx_vm::MAX_CODE_BYTES + 1]).is_err());
}

const VAULT: &str = r#"
 (func (export "entrypoint") (result i32)
   (call $input_read (i32.const 0))
   (call $withdraw (i32.const 0) (i32.const 0) (i64.load (i32.const 32)))
   (if (i32.load8_u (i32.const 40)) (then (call $account_resize (i32.const 0) (i32.const 0))))
   (i32.const 0))
"#;

fn vault_input(to: Hash32, amount: u64, close: bool) -> Vec<u8> {
    let mut v = to.as_bytes().to_vec();
    v.extend_from_slice(&amount.to_le_bytes());
    v.push(u8::from(close));
    v
}

#[test]
fn withdraw_min_balance_and_close() {
    let p = program("vault", wasm(VAULT));
    let acc = data_account("v", p.id, vec![9; 10], 5_000, true);
    let total = acc.account.as_ref().unwrap().balance;
    let to = id("alice");
    let o = call(vec![p.clone(), acc.clone()], vault_input(to, 5_000, false), vec![]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(o.withdrawals, vec![(bombyx_crypto::Address(to), 5_000)]);
    assert_eq!(balance(&o, 1), min_balance(10));
    let o = call(vec![p.clone(), acc.clone()], vault_input(to, 5_001, false), vec![]);
    assert_eq!(o.result, Err(Failure::BelowMinBalance(1)));
    assert!(o.withdrawals.is_empty());
    assert_eq!(o.slots[1], acc);
    let o = call(vec![p.clone(), acc.clone()], vault_input(to, total + 1, false), vec![]);
    assert_eq!(o.result, Err(Failure::Access("insufficient balance")));
    let o = call(vec![p.clone(), acc.clone()], vault_input(to, total, true), vec![]);
    assert_eq!(o.result, Ok(()));
    assert!(o.slots[1].account.is_none());
    let o = call(vec![p, acc], vault_input(to, 0, false), vec![]);
    assert!(matches!(o.result, Err(Failure::Access(_))));
}

const MAKER: &str = r#"
 (func (export "entrypoint") (result i32)
   (call $input_read (i32.const 0))
   (call $pda_create (i32.const 1) (i32.const 0) (call $input_len) (i32.const 8))
   (call $transfer (i32.const 0) (i32.const 1) (i64.const 408000))
   (i32.const 0))
"#;

#[test]
fn pda_create_and_fund() {
    let p = program("maker", wasm(MAKER));
    assert_eq!(min_balance(8), 408_000);
    let seeds = encode_seeds(&[b"token", &[7u8; 32]]).unwrap();
    let target = pda(&p.id, &seeds).unwrap();
    let vault = data_account("vault", p.id, vec![], 500_000, true);
    let empty = |id| Slot { id, account: None, writable: true };
    let wrong = encode_seeds(&[b"token"]).unwrap();
    let o = call(vec![p.clone(), vault.clone(), empty(target)], wrong, vec![]);
    assert!(matches!(o.result, Err(Failure::Access(_))));
    let o = call(vec![p.clone(), vault.clone(), empty(target)], seeds.clone(), vec![]);
    assert_eq!(o.result, Ok(()));
    let a = o.slots[2].account.as_ref().unwrap();
    assert_eq!((a.owner, a.balance, a.data.len()), (p.id, 408_000, 8));
    let o2 = call(vec![p.clone(), o.slots[1].clone(), o.slots[2].clone()], seeds.clone(), vec![]);
    assert_eq!(o2.result, Err(Failure::Access("account already exists")));
    assert!(pda(&p.id, &[1, 33]).is_err());
    let mut trailing = seeds;
    trailing.push(0);
    assert!(pda(&p.id, &trailing).is_err());
}

const CLAIMER: &str = r#"
 (func (export "entrypoint") (result i32)
   (call $input_read (i32.const 0))
   (call $pda_create (i32.const 0) (i32.const 0) (call $input_len) (i32.const 8))
   (i32.const 0))
"#;

const TAKER: &str = r#"
 (func (export "entrypoint") (result i32)
   (call $transfer (i32.const 0) (i32.const 1) (i64.const 1))
   (i32.const 0))
"#;

#[test]
fn pda_claims_unowned_account() {
    let p = program("claimer", wasm(CLAIMER));
    let seeds = encode_seeds(&[b"vault"]).unwrap();
    let target = pda(&p.id, &seeds).unwrap();
    let unowned = |bal| Slot { id: target, account: Some(Account::unowned(bal)), writable: true };
    let o = call(vec![p.clone(), unowned(408_000)], seeds.clone(), vec![]);
    assert_eq!(o.result, Ok(()));
    let a = o.slots[1].account.as_ref().unwrap();
    assert_eq!((a.owner, a.balance, a.data.len()), (p.id, 408_000, 8));
    let o = call(vec![p.clone(), unowned(407_999)], seeds.clone(), vec![]);
    assert_eq!(o.result, Err(Failure::BelowMinBalance(1)));
    assert_eq!(o.slots[1].account, Some(Account::unowned(407_999)));
    let owned = Slot { id: target, account: Some(Account { owner: id("other"), ..Account::unowned(408_000) }), writable: true };
    assert_eq!(call(vec![p.clone(), owned], seeds, vec![]).result, Err(Failure::Access("account already exists")));
    let t = program("taker", wasm(TAKER));
    let sink = data_account("sink", t.id, vec![], 0, true);
    let o = call(vec![t, Slot { id: id("u"), account: Some(Account::unowned(500_000)), writable: true }, sink], vec![], vec![]);
    assert!(matches!(o.result, Err(Failure::Access(_))), "{:?}", o.result);
}

#[test]
fn id_vectors() {
    let prog = Hash32([0x11; 32]);
    let seeds = encode_seeds(&[b"vault", &[0x22; 4]]).unwrap();
    assert_eq!(seeds, [2, 5, b'v', b'a', b'u', b'l', b't', 4, 0x22, 0x22, 0x22, 0x22]);
    assert_eq!(pda(&prog, &seeds).unwrap().to_string(), PDA_VECTOR);
    assert_eq!(bombyx_vm::program_id(&Hash48([0x33; 48]), 2).to_string(), PROGRAM_ID_VECTOR);
    assert_eq!(
        bombyx_vm::program_id_salted(&Hash32([0x45; 32]), &Hash32([0x46; 32]), b"\0asm\x01\0\0\0").to_string(),
        "7c843ac7873b56fede9eecb3edccf8dc7b5cef2f37ec83a009ececde184cc128"
    );
    for (name, id) in [
        ("brc1", "219e270215571df4e34537b6ac6dbe878d0089864d55dc039de92e6790c89a1b"),
        ("multisig", "b0ba78821855e2a0bab52c550de94bc008cf8ba60c4ec098c69d7205ae42c333"),
        ("escrow", "f13698677daa5b3b9c68d2b0974677648981bbe5a9eb396134d6dea8e3bcae67"),
        ("airdrop", "67eb3bd7f4df4c895801b80e972a850ec65c657372bb7092dffc14bfba77c8c1"),
        ("wbomx", "35a45e1d124b4799269eb8bada34c0251756758c2158856a4554c85d64ce258d"),
    ] {
        assert_eq!(bombyx_vm::system_program_id(name).to_string(), id, "{name}");
    }
    assert_eq!(bombyx_vm::loader_id().to_string(), LOADER_VECTOR);
}

const PDA_VECTOR: &str = "974494bbe943e53541b7d0e1b9171b465c9b05244e912b30912ae3aa9e6ab8bd";
const PROGRAM_ID_VECTOR: &str = "e3bc89410f7f1a3efd51969583b24be9223295d334f7a67b4ac4d6811fdfdd80";
const LOADER_VECTOR: &str = "78f104f28948dcb76612f60d898631ea395977e0b8e041f72e5d8122d9f7434c";

const FORWARD: &str = r#"
 (func (export "entrypoint") (result i32) (local $n i32) (local $i i32)
   (local.set $n (call $account_count))
   (if (i32.eqz (local.get $n)) (then (return (i32.const 0))))
   (local.set $i (i32.const 1))
   (block $done (loop $l
     (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
     (i32.store8 (i32.add (i32.const 100) (i32.mul (i32.sub (local.get $i) (i32.const 1)) (i32.const 2))) (local.get $i))
     (i32.store8 (i32.add (i32.const 101) (i32.mul (i32.sub (local.get $i) (i32.const 1)) (i32.const 2))) (i32.const 0))
     (local.set $i (i32.add (local.get $i) (i32.const 1)))
     (br $l)))
   (call $invoke (i32.const 0) (i32.const 100) (i32.sub (local.get $n) (i32.const 1)) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
   (i32.const 0))
"#;

const REPEAT: &str = r#"
 (func (export "entrypoint") (result i32) (local $n i32) (local $i i32)
   (local.set $n (call $account_count))
   (if (i32.eqz (local.get $n)) (then (return (i32.const 0))))
   (block $done (loop $l
     (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
     (i32.store8 (i32.add (i32.const 100) (i32.mul (local.get $i) (i32.const 2))) (local.get $i))
     (i32.store8 (i32.add (i32.const 101) (i32.mul (local.get $i) (i32.const 2))) (i32.const 0))
     (local.set $i (i32.add (local.get $i) (i32.const 1)))
     (br $l)))
   (call $invoke (i32.const 0) (i32.const 100) (local.get $n) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
   (i32.const 0))
"#;

#[test]
fn cpi_depth_and_reentrancy() {
    let chain = |n: usize| (0..n).map(|k| program(&format!("f{k}"), wasm(FORWARD))).collect::<Vec<_>>();
    assert_eq!(call(chain(5), vec![], vec![]).result, Ok(()));
    assert_eq!(call(chain(6), vec![], vec![]).result, Err(Failure::Limit("CPI depth exceeded")));
    let t = program("T", wasm(REPEAT));
    let b = program("B", wasm(REPEAT));
    assert_eq!(call(vec![t, b], vec![], vec![]).result, Err(Failure::Reentrancy));
}

const CALLER: &str = r#"
 (func (export "entrypoint") (result i32) (local $len i32)
   (local.set $len (call $input_len))
   (call $input_read (i32.const 0))
   (i32.store8 (i32.const 300) (i32.const 170))
   (call $account_write (i32.const 0) (i32.const 0) (i32.const 300) (i32.const 1))
   (i32.store8 (i32.const 100) (i32.const 2))
   (i32.store8 (i32.const 101) (i32.load8_u (i32.const 0)))
   (if (i32.gt_s (local.get $len) (i32.const 1))
     (then
       (i32.store8 (i32.const 199) (i32.const 1))
       (call $invoke (i32.const 1) (i32.const 100) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 199) (local.get $len)))
     (else
       (call $invoke (i32.const 1) (i32.const 100) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))))
   (i32.const 0))
"#;

const RECORDER: &str = r#"
 (func (export "entrypoint") (result i32)
   (i32.store (i32.const 0) (call $signer_count))
   (if (call $signer_count) (then (call $signer (i32.const 0) (i32.const 4))))
   (call $account_write (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 36))
   (i32.const 0))
"#;

const FAILER: &str = r#"(func (export "entrypoint") (result i32) (call $abort (i32.const 9)) (i32.const 0))"#;

#[test]
fn cpi_permissions_signers_and_failure() {
    let caller = CALLER.replace(
        "(call $input_read (i32.const 0))",
        "(call $input_read (i32.const 0))
         (block $done (loop $c
           (br_if $done (i32.ge_s (global.get $k) (local.get $len)))
           (i32.store8 (i32.add (i32.const 199) (global.get $k)) (i32.load8_u (i32.add (i32.const 0) (global.get $k))))
           (global.set $k (i32.add (global.get $k) (i32.const 1)))
           (br $c)))
         (i32.store8 (i32.const 199) (i32.const 1))",
    );
    let a = program("A", wasm(&format!("(global $k (mut i32) (i32.const 1)) {caller}")));
    let b = program("B", wasm(RECORDER));
    let a_acc = data_account("a1", a.id, vec![0], 0, true);
    let b_acc = |w| data_account("b1", b.id, vec![0; 36], 0, w);
    let signer = id("user");

    let o = call(vec![a.clone(), a_acc.clone(), b.clone(), b_acc(true)], vec![1], vec![signer]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(data(&o, 1), &[0xAA]);
    assert_eq!(&data(&o, 3)[..4], &1u32.to_le_bytes());
    assert_eq!(&data(&o, 3)[4..], signer.as_bytes());

    let o = call(vec![a.clone(), a_acc.clone(), b.clone(), b_acc(false)], vec![1], vec![]);
    assert_eq!(o.result, Err(Failure::Access("CPI cannot make an account writable")));
    assert_eq!(data(&o, 1), &[0]);

    let o = call(vec![a.clone(), a_acc.clone(), b.clone(), b_acc(true)], vec![0], vec![]);
    assert_eq!(o.result, Err(Failure::Access("account is not writable")));
    assert_eq!(data(&o, 1), &[0]);

    let seeds = encode_seeds(&[b"auth"]).unwrap();
    let mut input = vec![1];
    input.extend_from_slice(&seeds);
    let o = call(vec![a.clone(), a_acc.clone(), b.clone(), b_acc(true)], input, vec![]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(&data(&o, 3)[..4], &1u32.to_le_bytes());
    assert_eq!(&data(&o, 3)[4..], pda(&a.id, &seeds).unwrap().as_bytes());

    let f = program("F", wasm(FAILER));
    let o = call(vec![a.clone(), a_acc.clone(), f, b_acc(true)], vec![1], vec![]);
    assert_eq!(o.result, Err(Failure::Abort(9)));
    assert_eq!(data(&o, 1), &[0]);
}

const VERIFIER: &str = r#"
 (func (export "entrypoint") (result i32)
   (call $input_read (i32.const 0))
   (i32.sub (i32.const 1) (call $verify_mldsa (i32.const 0) (i32.const 1952) (i32.const 2000))))
"#;

#[test]
fn contract_signatures_are_domain_separated() {
    let p = program("verifier", wasm(VERIFIER));
    let k = Keypair::from_seed(&[5; SEED_LEN]);
    let msg = tagged_hash(b"test", b"message");
    let run = |sig: &bombyx_crypto::Signature| {
        let mut input = k.public_key().as_bytes().to_vec();
        input.extend_from_slice(msg.as_bytes());
        input.extend_from_slice(sig.as_bytes());
        call(vec![p.clone()], input, vec![]).result
    };
    let mut h = TaggedHasher::new(domain::CONTRACT_SIG);
    h.update(p.id.as_bytes()).update(msg.as_bytes());
    assert_eq!(run(&k.sign(&h.finalize()).unwrap()), Ok(()));
    assert_eq!(run(&k.sign(&msg).unwrap()), Err(Failure::Exit(1)));
    let mut h2 = TaggedHasher::new(domain::CONTRACT_SIG);
    h2.update(id("other").as_bytes()).update(msg.as_bytes());
    assert_eq!(run(&k.sign(&h2.finalize()).unwrap()), Err(Failure::Exit(1)));
}

#[test]
fn contract_hash_vector() {
    let p = program(
        "hasher",
        wasm(r#"(data (i32.const 0) "domabc")
             (func (export "entrypoint") (result i32)
               (call $sha384 (i32.const 0) (i32.const 3) (i32.const 3) (i32.const 3) (i32.const 100))
               (call $account_write (i32.const 0) (i32.const 0) (i32.const 100) (i32.const 48))
               (i32.const 0))"#),
    );
    let o = call(vec![p.clone(), data_account("h", p.id, vec![0; 48], 0, true)], vec![], vec![]);
    assert_eq!(o.result, Ok(()));
    assert_eq!(Hash48(data(&o, 1).try_into().unwrap()).to_string(), CONTRACT_HASH_VECTOR);
}

const CONTRACT_HASH_VECTOR: &str = "ca4d9e452a32ed7e4db7347366666fa59f8caac9e929adf55cf5e5cf36cda98663055eaff5b4e648fc8da39ac841f9b3";

const LOGGER: &str = r#"
 (func (export "entrypoint") (result i32) (local $i i32) (local $n i32)
   (call $input_read (i32.const 0))
   (local.set $n (i32.load8_u (i32.const 0)))
   (block $done (loop $l
     (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
     (call $log (i32.const 0) (i32.const 0))
     (local.set $i (i32.add (local.get $i) (i32.const 1)))
     (br $l)))
   (i32.const 0))
"#;

#[test]
fn log_count_is_capped() {
    let p = program("logger", wasm(LOGGER));
    let o = call(vec![p.clone()], vec![255], vec![]);
    assert_eq!((o.result, o.logs.len()), (Ok(()), 255));
    let big = format!("(module {IMPORTS} {})", LOGGER.replace("(i32.load8_u (i32.const 0))", "(i32.const 257)"));
    let o = call(vec![program("logger2", wat::parse_str(big).unwrap())], vec![0], vec![]);
    assert_eq!(o.result, Err(Failure::Limit("too many logs")));
    let ok256 = format!("(module {IMPORTS} {})", LOGGER.replace("(i32.load8_u (i32.const 0))", "(i32.const 256)"));
    let o = call(vec![program("logger3", wat::parse_str(ok256).unwrap())], vec![0], vec![]);
    assert_eq!((o.result, o.logs.len()), (Ok(()), 256));
}

fn exec(slots: Vec<Slot>, input: Vec<u8>, deposit: Option<(usize, u64)>, gas_limit: u64) -> Outcome {
    execute(Call { slots, program: 0, input, signers: vec![], deposit, gas_limit, env: Env::default() })
}

#[test]
fn intrinsic_fee_covers_account_loading() {
    let p = program("counter", wasm(COUNTER));
    let mut slots = vec![p.clone()];
    for i in 0..31 {
        slots.push(data_account(&format!("big{i}"), p.id, vec![0; 65_536], 0, false));
    }
    let code_len = p.account.as_ref().unwrap().data.len() as u64;
    let intrinsic = 10_000 + 32 * 4_000 + code_len.div_ceil(4) + 31 * 16_384;
    let o = exec(slots.clone(), vec![], None, intrinsic - 1);
    assert_eq!((o.result, o.gas_used), (Err(Failure::OutOfGas), intrinsic - 1));
    assert_eq!(o.slots, slots);
    let o = exec(slots, vec![], None, intrinsic);
    assert_eq!((o.result, o.gas_used), (Err(Failure::OutOfGas), intrinsic));
}

#[test]
fn write_back_fee_scales_with_account_size() {
    let p = program("counter", wasm(COUNTER));
    let run = |len: usize| {
        let o = call(vec![p.clone(), data_account("c", p.id, vec![0; len], 0, true)], vec![], vec![]);
        assert_eq!(o.result, Ok(()));
        o.gas_used
    };
    let grow = 65_536 - 8;
    assert_eq!(run(65_536) - run(8), 10 * grow + (65_536u64.div_ceil(4) - 2));
    let small = run(8);
    let o = exec(vec![p.clone(), data_account("c", p.id, vec![0; 8], 0, true)], vec![], None, small - 1);
    assert_eq!(o.result, Err(Failure::OutOfGas));
    assert_eq!(o.slots[1].account.as_ref().unwrap().data, vec![0; 8]);
}

const REPEAT_INVOKE: &str = r#"
 (func (export "entrypoint") (result i32) (local $n i32)
   (call $input_read (i32.const 0))
   (local.set $n (i32.load8_u (i32.const 0)))
   (block $done (loop $l
     (br_if $done (i32.eqz (local.get $n)))
     (call $invoke (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
     (local.set $n (i32.sub (local.get $n) (i32.const 1)))
     (br $l)))
   (i32.const 0))
"#;

#[test]
fn cpi_reuses_compiled_module_and_charges_frames() {
    let caller = program("caller", wasm(REPEAT_INVOKE));
    let pad = "a".repeat(100_000);
    let callee = program("callee", wasm(&format!(r#"(data (i32.const 0) "{pad}") (func (export "entrypoint") (result i32) (i32.const 0))"#)));
    let callee_len = callee.account.as_ref().unwrap().data.len() as u64;
    let run = |n: u8| {
        let o = call(vec![caller.clone(), callee.clone()], vec![n], vec![]);
        assert_eq!(o.result, Ok(()));
        o.gas_used
    };
    let (f0, f1, f2, f3) = (run(0), run(1), run(2), run(3));
    let first = f1 - f0;
    let again = f2 - f1;
    assert_eq!(f3 - f2, again, "every re-entry costs the same");
    assert!(first >= 28 * callee_len, "first entry pays the load fee");
    let frame = 20_000 + callee_len.div_ceil(4) + 2 * bombyx_vm::gas::MEM_PAGE;
    assert!(again >= frame && again < frame + 200, "again = {again}, frame = {frame}");
    assert_eq!(first - again, 28 * callee_len);
}

#[test]
fn logs_carry_the_emitting_program() {
    let emit = |text: &str| format!(r#"(data (i32.const 0) "{text}") (func (export "entrypoint") (result i32)
       (call $log (i32.const 0) (i32.const {n}))"#, n = text.len());
    let callee = program("callee", wasm(&format!("{} (i32.const 0))", emit("in"))));
    let caller = program("caller", wasm(&format!(
        "{} (call $invoke (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)) (call $log (i32.const 0) (i32.const 3)) (i32.const 0))",
        emit("out")
    )));
    let o = call(vec![caller.clone(), callee.clone()], vec![], vec![]);
    assert_eq!(o.result, Ok(()));
    let log = |p: &Slot, d: &[u8]| Log { program: p.id, data: d.to_vec() };
    assert_eq!(o.logs, vec![log(&caller, b"out"), log(&callee, b"in"), log(&caller, b"out")]);
    let failing = program("failing", wasm(&format!("{} (call $abort (i32.const 9)) (i32.const 0))", emit("in"))));
    let o = call(vec![caller.clone(), failing.clone()], vec![], vec![]);
    assert_eq!((o.result, o.logs), (Err(Failure::Abort(9)), vec![log(&caller, b"out"), log(&failing, b"in")]));
}

#[test]
fn deposits_are_checked_by_the_executor() {
    let p = program("noop", wasm(r#"(func (export "entrypoint") (result i32) (i32.const 0))"#));
    let other = Slot { writable: true, ..program("other", wasm(r#"(func (export "entrypoint") (result i32) (i32.const 0))"#)) };
    let o = exec(vec![p.clone(), other.clone()], vec![], Some((1, 5)), 10_000_000);
    assert_eq!(o.result, Err(Failure::Access("cannot deposit into a program account")));
    assert_eq!(o.slots[1], other);
    let fresh = Slot { id: id("fresh"), account: None, writable: true };
    let o = exec(vec![p.clone(), fresh.clone()], vec![], Some((1, 1)), 10_000_000);
    assert_eq!(o.result, Err(Failure::BelowMinBalance(1)));
    assert_eq!(o.slots[1], fresh);
    let o = exec(vec![p.clone(), fresh.clone()], vec![], Some((1, min_balance(0))), 10_000_000);
    assert_eq!(o.result, Ok(()));
    assert_eq!(o.slots[1].account, Some(Account::unowned(min_balance(0))));
    for bad in [(0, 5), (2, 5)] {
        let ro = Slot { id: id("ro"), account: None, writable: false };
        let r = exec(vec![p.clone(), fresh.clone(), ro], vec![], Some(bad), 10_000_000).result;
        assert_eq!(r, Err(Failure::BadCall("deposit target is not a writable declared account")));
    }
}

#[test]
fn block_env_is_readable() {
    let code = wat::parse_str(
        r#"(module
 (import "bombyx" "block_height" (func $h (result i64)))
 (import "bombyx" "mining_height" (func $m (result i64)))
 (import "bombyx" "block_time" (func $t (result i64)))
 (import "bombyx" "account_write" (func $w (param i32 i32 i32 i32)))
 (memory (export "memory") 1)
 (func (export "entrypoint") (result i32)
   (i64.store (i32.const 0) (call $h))
   (i64.store (i32.const 8) (call $m))
   (i64.store (i32.const 16) (call $t))
   (call $w (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 24))
   (i32.const 0)))"#,
    )
    .unwrap();
    let p = program("env", code);
    let slots = vec![p.clone(), data_account("e", p.id, vec![0; 24], 0, true)];
    let o = execute(Call { slots, program: 0, input: vec![], signers: vec![], deposit: None, gas_limit: 10_000_000, env: Env { height: 9, mining_height: 4, time: 1_800_000_000 } });
    assert_eq!(o.result, Ok(()));
    let d = data(&o, 1);
    assert_eq!(u64::from_le_bytes(d[..8].try_into().unwrap()), 9);
    assert_eq!(u64::from_le_bytes(d[8..16].try_into().unwrap()), 4);
    assert_eq!(u64::from_le_bytes(d[16..].try_into().unwrap()), 1_800_000_000);
}

#[test]
fn cpi_does_not_reforward_parent_pda_signers() {
    let prog_a = program(
        "A2",
        wasm(r#"
          (data (i32.const 200) "\01\01\04auth")
          (func (export "entrypoint") (result i32)
            ;; accounts for B: [b_acc(w), prog_c(r), c_acc(w)] -> local indices [1, 2, 3]
            (i32.store8 (i32.const 100) (i32.const 1))
            (i32.store8 (i32.const 101) (i32.const 1))
            (i32.store8 (i32.const 102) (i32.const 2))
            (i32.store8 (i32.const 103) (i32.const 0))
            (i32.store8 (i32.const 104) (i32.const 3))
            (i32.store8 (i32.const 105) (i32.const 1))
            (call $invoke (i32.const 0) (i32.const 100) (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 200) (i32.const 7))
            (i32.const 0))
        "#),
    );
    let prog_b = program(
        "B2",
        wasm(r#"
          (func (export "entrypoint") (result i32)
            (i32.store (i32.const 0) (call $signer_count))
            (if (call $signer_count) (then (call $signer (i32.const 0) (i32.const 4))))
            (call $account_write (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 36))
            (i32.store8 (i32.const 100) (i32.const 2))
            (i32.store8 (i32.const 101) (i32.const 1))
            (call $invoke (i32.const 1) (i32.const 100) (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
            (i32.const 0))
        "#),
    );
    let prog_c = program("C2", wasm(RECORDER));
    let b_acc = data_account("b_acc2", prog_b.id, vec![0; 36], 0, true);
    let c_acc = data_account("c_acc2", prog_c.id, vec![0; 36], 0, true);
    let o = call(vec![prog_a.clone(), prog_b, b_acc, prog_c, c_acc], vec![], vec![]);
    assert_eq!(o.result, Ok(()));
    let want_pda = pda(&prog_a.id, &encode_seeds(&[b"auth"]).unwrap()).unwrap();
    assert_eq!(&data(&o, 2)[..4], &1u32.to_le_bytes());
    assert_eq!(&data(&o, 2)[4..], want_pda.as_bytes());
    assert_eq!(&data(&o, 4)[..4], &0u32.to_le_bytes());
}

#[test]
fn memory_grow_and_table_allocation_are_metered() {
    let base = program("noop_m", wasm(r#"(func (export "entrypoint") (result i32) (i32.const 0))"#));
    let grower = program(
        "grow_m",
        wasm(r#"(func (export "entrypoint") (result i32) (drop (memory.grow (i32.const 10))) (i32.const 0))"#),
    );
    let o_base = call(vec![base], vec![], vec![]);
    let o_grow = call(vec![grower.clone()], vec![], vec![]);
    assert_eq!(o_base.result, Ok(()));
    assert_eq!(o_grow.result, Ok(()));
    assert!(
        o_grow.gas_used >= o_base.gas_used + 10 * bombyx_vm::gas::MEM_PAGE,
        "grow gas {} vs base {}",
        o_grow.gas_used,
        o_base.gas_used
    );
    let tight = exec(vec![grower], vec![], None, o_base.gas_used + 5 * bombyx_vm::gas::MEM_PAGE);
    assert_eq!(tight.result, Err(Failure::OutOfGas));

    let tabled = program(
        "tab_m",
        wasm(r#"(table 512 funcref) (func (export "entrypoint") (result i32) (i32.const 0))"#),
    );
    let o_tab = call(vec![tabled], vec![], vec![]);
    assert_eq!(o_tab.result, Ok(()));
    assert!(
        o_tab.gas_used >= o_base.gas_used + 512 * bombyx_vm::gas::TABLE_ELEM,
        "table gas {} vs base {}",
        o_tab.gas_used,
        o_base.gas_used
    );
    let huge_tab = wasm(r#"(table 1025 funcref) (func (export "entrypoint") (result i32) (i32.const 0))"#);
    assert!(bombyx_vm::validate_code(&huge_tab).is_err());
}

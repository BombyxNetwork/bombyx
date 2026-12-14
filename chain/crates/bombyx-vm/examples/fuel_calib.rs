#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::cast_precision_loss, clippy::float_arithmetic, clippy::type_complexity)]

use std::time::{Duration, Instant};

use bombyx_crypto::{Keypair, SEED_LEN};
use bombyx_primitives::{Hash32, TaggedHasher, domain, tagged_hash, tagged_hash32};
use bombyx_vm::{Account, Call, Env, Outcome, Slot, execute, loader_id, min_balance, validate_code};

const IMPORTS: &str = r#"
 (import "bombyx" "input_read" (func $input_read (param i32)))
 (import "bombyx" "account_flags" (func $account_flags (param i32) (result i32)))
 (import "bombyx" "account_read" (func $account_read (param i32 i32 i32 i32)))
 (import "bombyx" "account_write" (func $account_write (param i32 i32 i32 i32)))
 (import "bombyx" "account_resize" (func $account_resize (param i32 i32)))
 (import "bombyx" "transfer" (func $transfer (param i32 i32 i64)))
 (import "bombyx" "pda_derive" (func $pda_derive (param i32 i32 i32 i32)))
 (import "bombyx" "sha384" (func $sha384 (param i32 i32 i32 i32 i32)))
 (import "bombyx" "verify_mldsa" (func $verify_mldsa (param i32 i32 i32) (result i32)))
 (import "bombyx" "set_return" (func $set_return (param i32 i32)))
 (import "bombyx" "log" (func $log (param i32 i32)))
 (import "bombyx" "invoke" (func $invoke (param i32 i32 i32 i32 i32 i32 i32)))
"#;

fn module(mem_pages: u32, body: &str) -> Vec<u8> {
    wat::parse_str(format!("(module {IMPORTS} (memory (export \"memory\") {mem_pages} 64) {body})")).unwrap()
}

fn looped(locals: &str, setup: &str, step: &str) -> String {
    format!(
        r#"(func (export "entrypoint") (result i32) (local $i i32) {locals}
             {setup}
             (loop $l {step} (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $l))
             (i32.const 0))"#
    )
}

fn id(tag: &str) -> Hash32 {
    tagged_hash32(b"calib", tag.as_bytes())
}

fn program(tag: &str, code: Vec<u8>) -> Slot {
    Slot { id: id(tag), account: Some(Account { owner: loader_id(), balance: 0, data: code, executable: true }), writable: false }
}

fn owned(tag: &str, owner: Hash32, len: usize) -> Slot {
    Slot { id: id(tag), account: Some(Account { owner, balance: min_balance(len) + 1_000_000, data: vec![7; len], executable: false }), writable: true }
}

fn call(slots: &[Slot], input: &[u8], fuel: u64) -> Outcome {
    execute(Call { slots: slots.to_vec(), program: 0, input: input.to_vec(), signers: vec![], deposit: None, fuel_limit: fuel, env: Env { height: 1, mining_height: 1, time: 1 } })
}

fn bench(name: &str, slots: &[Slot], input: &[u8], fuel: u64) {
    let reps = 3;
    let mut best = Duration::MAX;
    let mut used = 0;
    let mut res = None;
    for _ in 0..reps {
        let t = Instant::now();
        let o = call(slots, input, fuel);
        best = best.min(t.elapsed());
        used = o.fuel_used;
        res = Some(o.result);
    }
    let ns = best.as_nanos() as f64;
    println!("{name:<34} fuel {used:>11}  {:>9.2} ms  {:>7.3} ns/fuel  {:?}", ns / 1e6, ns / used.max(1) as f64, res.unwrap());
}

fn fixed(name: &str, n: u32, mut f: impl FnMut()) {
    let t = Instant::now();
    for _ in 0..n {
        f();
    }
    let per = t.elapsed().as_nanos() as f64 / f64::from(n);
    println!("{name:<34} {:>12.1} µs/op", per / 1e3);
}

fn big_module(target: usize, nfuncs: usize, body: &str) -> Vec<u8> {
    let one = module(1, &format!("(func (export \"entrypoint\") (result i32) (i32.const 0)) (func {body})"));
    let probe = module(1, &format!("(func (export \"entrypoint\") (result i32) (i32.const 0)) (func {body}) (func {body})"));
    let fbytes = probe.len() - one.len();
    let reps = (target / fbytes.max(1)).clamp(1, nfuncs);
    let mut s = String::from("(func (export \"entrypoint\") (result i32) (i32.const 0))");
    for _ in 0..reps {
        s.push_str(&format!("(func {body})"));
    }
    module(1, &s)
}

fn main() {
    let filter = std::env::args().nth(1).unwrap_or_default();
    let on = |name: &str| filter.is_empty() || name.contains(&filter);
    let f = 200_000_000;

    println!("== instructions (each row runs {f} fuel)");
    let cases: Vec<(&str, String)> = vec![
        ("alu i64 mul/add/xor", looped("(local $a i64) (local $b i64)", "(local.set $b (i64.const 3))",
            "(local.set $a (i64.add (i64.mul (local.get $a) (local.get $b)) (i64.const 7))) (local.set $b (i64.xor (local.get $b) (local.get $a)))")),
        ("div/rem i64", looped("(local $a i64) (local $b i64)", "(local.set $a (i64.const -1)) (local.set $b (i64.const 3))",
            "(local.set $a (i64.add (i64.div_u (local.get $a) (i64.or (local.get $b) (i64.const 1))) (i64.const -1))) (local.set $b (i64.rem_u (local.get $a) (i64.const 1000003)))")),
        ("load/store scattered 4MiB", looped("(local $p i32)", "",
            "(local.set $p (i32.and (i32.mul (local.get $i) (i32.const 0x9E3779B1)) (i32.const 0x3FFFF8))) (i64.store (local.get $p) (i64.add (i64.load (local.get $p)) (i64.const 1)))")),
        ("call tiny", format!("(func $f (param i32) (result i32) (i32.add (local.get 0) (i32.const 1))) {}",
            looped("", "", "(local.set $i (call $f (local.get $i)))"))),
        ("call_indirect", format!("(type $t (func (param i32) (result i32))) (table 1 funcref) (elem (i32.const 0) $f) (func $f (param i32) (result i32) (i32.add (local.get 0) (i32.const 1))) {}",
            looped("", "", "(local.set $i (call_indirect (type $t) (local.get $i) (i32.const 0)))"))),
        ("recursion depth 1000", format!("(func $r (param i32) (result i32) (if (result i32) (local.get 0) (then (call $r (i32.sub (local.get 0) (i32.const 1)))) (else (i32.const 0)))) {}",
            looped("", "", "(drop (call $r (i32.const 1000)))"))),
        ("memory.grow (fails after max)", looped("", "", "(drop (memory.grow (i32.const 1)))")),
        ("br_table 64", {
            let targets = "$l ".repeat(64);
            looped("", "", &format!("(block $x (br_table {targets} $x (i32.and (local.get $i) (i32.const 127))))"))
        }),
    ];
    for (name, body) in &cases {
        if on(name) {
            bench(name, &[program(name, module(64, body))], &[], f);
        }
    }
    for n in [1_000usize, 10_000, 50_000] {
        let name = format!("call fn with {n} i64 locals");
        if on(&name) {
            let locals = "(local i64)".repeat(n);
            let body = format!("(func $f (result i64) {locals} (local.get {})) {}", n - 1, looped("", "", "(drop (call $f))"));
            match wat::parse_str(format!("(module {IMPORTS} (memory (export \"memory\") 1) {body})")) {
                Ok(code) => match validate_code(&code) {
                    Ok(()) => bench(&name, &[program(&name, code)], &[], f),
                    Err(e) => println!("{name:<34} rejected: {e}"),
                },
                Err(e) => println!("{name:<34} wat error: {e}"),
            }
        }
    }

    println!("== host functions");
    let p = id("host");
    let acc = |t: &str, len| owned(t, p, len);
    let k = Keypair::from_seed(&[5; SEED_LEN]);
    let msg = tagged_hash(b"calib", b"message");
    let mut h = TaggedHasher::new(domain::CONTRACT_SIG);
    h.update(p.as_bytes()).update(msg.as_bytes());
    let mut sig_input = k.public_key().as_bytes().to_vec();
    sig_input.extend_from_slice(msg.as_bytes());
    sig_input.extend_from_slice(k.sign(&h.finalize()).unwrap().as_bytes());
    let mut seeds = vec![16u8];
    for s in 0..16u8 {
        seeds.push(32);
        seeds.extend_from_slice(&[s; 32]);
    }
    let host: Vec<(&str, &str, &str, Vec<Slot>, Vec<u8>)> = vec![
        ("account_flags (base)", "", "(drop (call $account_flags (i32.const 0)))", vec![acc("a", 8)], vec![]),
        ("account_read 0 B", "", "(call $account_read (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))", vec![acc("a", 8)], vec![]),
        ("account_read 64 KiB", "", "(call $account_read (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 65536))", vec![acc("a", 65536)], vec![]),
        ("account_write 64 KiB", "", "(call $account_write (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 65536))", vec![acc("a", 65536)], vec![]),
        ("account_resize 0↔64 KiB", "", "(call $account_resize (i32.const 0) (i32.const 0)) (call $account_resize (i32.const 0) (i32.const 65536))", vec![acc("a", 65536)], vec![]),
        ("transfer ping-pong", "", "(call $transfer (i32.const 0) (i32.const 1) (i64.const 1)) (call $transfer (i32.const 1) (i32.const 0) (i64.const 1))", vec![acc("a", 0), acc("b", 0)], vec![]),
        ("sha384 0 B", "", "(call $sha384 (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))", vec![], vec![]),
        ("sha384 4 MiB", "", "(call $sha384 (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 4194304) (i32.const 0))", vec![], vec![]),
        ("pda_derive 16×32 seeds", "(call $input_read (i32.const 1024))", "(call $pda_derive (i32.const 0) (i32.const 1024) (i32.const 529) (i32.const 0))", vec![], seeds.clone()),
        ("verify_mldsa valid", "(call $input_read (i32.const 0))", "(drop (call $verify_mldsa (i32.const 0) (i32.const 2592) (i32.const 2640)))", vec![], sig_input.clone()),
        ("set_return 1 KiB", "", "(call $set_return (i32.const 0) (i32.const 1024))", vec![], vec![]),
        ("input_read 16 KiB", "", "(call $input_read (i32.const 0))", vec![], vec![1; 16 * 1024]),
    ];
    for (name, setup, step, accts, input) in host {
        if on(name) {
            let mut slots = vec![Slot { id: p, ..program(name, module(64, &looped("", setup, step))) }];
            slots.extend(accts);
            bench(name, &slots, &input, f);
        }
    }

    println!("== CPI (callee declares 64 memory pages)");
    let callee_small = module(64, r#"(func (export "entrypoint") (result i32) (i32.const 0))"#);
    let callee_big = big_module(500 * 1024, 10_000, "(drop (i32.add (i32.const 1) (i32.const 2)))".repeat(40).as_str());
    println!("  (big callee {} B)", callee_big.len());
    let callee_1p = module(1, r#"(func (export "entrypoint") (result i32) (i32.const 0))"#);
    let callee_touch = module(64, r#"(func (export "entrypoint") (result i32) (local $p i32)
        (loop $l (i32.store (local.get $p) (i32.const 1)) (local.set $p (i32.add (local.get $p) (i32.const 65536)))
          (br_if $l (i32.lt_u (local.get $p) (i32.const 4194304)))) (i32.const 0))"#);
    for (name, callee) in [("invoke tiny callee", callee_small), ("invoke tiny callee 1 page", callee_1p), ("invoke callee touching 64 pages", callee_touch), ("invoke ~500 KiB callee", callee_big.clone())] {
        if on(name) {
            let caller = module(1, &looped("", "", "(call $invoke (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"));
            let slots = vec![Slot { id: p, ..program("caller", caller) }, program(name, callee)];
            bench(name, &slots, &[], f);
        }
    }

    println!("== fixed overhead not charged in fuel");
    let tiny = program("tiny", module(1, r#"(func (export "entrypoint") (result i32) (i32.const 0))"#));
    if on("floor") {
        let o = call(std::slice::from_ref(&tiny), &[], 1_000_000);
        println!("  (tiny call uses {} fuel)", o.fuel_used);
        fixed("floor: tiny program, ok", 2_000, || {
            call(std::slice::from_ref(&tiny), &[], 1_000_000);
        });
        fixed("floor: validate tiny", 2_000, || {
            let _ = validate_code(&tiny.account.as_ref().unwrap().data);
        });
        fixed("floor: tiny program, fuel_limit 1", 2_000, || {
            call(std::slice::from_ref(&tiny), &[], 1);
        });
    }
    if on("grow") {
        let g = program("grow", module(1, r#"(func (export "entrypoint") (result i32) (drop (memory.grow (i32.const 63))) (i32.const 0))"#));
        let g1 = program("grow1", module(1, r#"(func (export "entrypoint") (result i32) (i32.const 0))"#));
        let o = call(std::slice::from_ref(&g), &[], 10_000_000);
        let o1 = call(std::slice::from_ref(&g1), &[], 10_000_000);
        println!("  (grow 63 pages: {} fuel vs {} without, {:?})", o.fuel_used, o1.fuel_used, o.result);
        fixed("grow: 1→64 pages", 2_000, || {
            call(std::slice::from_ref(&g), &[], 10_000_000);
        });
        fixed("grow: baseline 1 page", 2_000, || {
            call(std::slice::from_ref(&g1), &[], 10_000_000);
        });
    }
    if on("heavy") {
        let mut heavy = vec![program("big", callee_big.clone())];
        for i in 0..31 {
            heavy.push(owned(&format!("h{i}"), id("big"), 65536));
        }
        let o = call(&heavy, &[], u64::MAX / 2);
        println!("  (heavy ok call uses {} fuel: {:?})", o.fuel_used, o.result);
        fixed("heavy: 512KiB prog+31×64KiB, limit 1", 50, || {
            call(&heavy, &[], 1);
        });
        fixed("heavy: 512KiB prog+31×64KiB, ok", 20, || {
            call(&heavy, &[], u64::MAX / 2);
        });
    }
    if on("validate") {
        let bombs: Vec<(&str, Vec<u8>)> = vec![
            ("validate: 500KiB straight-line", callee_big.clone()),
            ("validate: 500KiB nested blocks", big_module(500 * 1024, 10_000, &format!("{}{}", "(block ".repeat(200), ")".repeat(200)))),
            ("validate: 500KiB br_table", big_module(500 * 1024, 10_000, &format!("(block $b (br_table {} (i32.const 0)))", "$b ".repeat(2000)))),
            ("validate: 10k tiny funcs", big_module(500 * 1024, 9_000, "(nop)")),
            ("validate: 9k funcs × 10k locals", big_module(500 * 1024, 9_000, &format!("{} (nop)", "(local i64)".repeat(10_000)))),
        ];
        for (name, code) in bombs {
            println!("  ({name}: {} B, {:?})", code.len(), validate_code(&code).err());
            fixed(name, 5, || {
                let _ = validate_code(&code);
            });
            let len = code.len() as u64;
            println!("{:<34} {:>12} fuel at LOAD_PER_BYTE", "  load fee", len * bombyx_vm::fuel::LOAD_PER_BYTE);
        }
    }
}

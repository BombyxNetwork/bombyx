#![allow(clippy::unwrap_used)]

use bombyx_chain::sandbox::{Report, Sandbox};
use bombyx_contract_tests::{Ix, call, example, pda_of, r, user, w};
use bombyx_crypto::Address;
use bombyx_primitives::Hash32;
use bombyx_vm::{Failure, min_balance};

fn u64_at(sb: &Sandbox, id: &Hash32, off: usize) -> u64 {
    let d = &sb.account(id).unwrap().data;
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}

fn ok(rep: &Report) {
    assert!(rep.ok(), "call failed: {:?}", rep.failure);
}

fn exit(rep: &Report, code: i32) {
    assert_eq!(rep.failure, Some(Failure::Exit(code)), "logs {:?}", rep.logs);
}

#[test]
fn all_examples_pass_code_validation_and_are_small() {
    for name in ["token", "vault", "auction", "sdk_check"] {
        let code = example(name);
        bombyx_vm::validate_code(&code).unwrap();
        assert!(code.len() < 16 * 1024, "{name}: {} bytes", code.len());
    }
}

const MINT_LEN: usize = 42;
const ACCT_LEN: usize = 73;

struct Token {
    sb: Sandbox,
    p: Hash32,
    mint: Hash32,
    auth: Address,
}

impl Token {
    fn mint_id(p: &Hash32, auth: &Address, tag: &[u8]) -> Hash32 {
        let a = auth.0.as_bytes();
        pda_of(p, &[b"mint", a, tag])
    }

    fn acct_id(&self, owner: &Address) -> Hash32 {
        self.acct_of(&self.mint, owner)
    }

    fn acct_of(&self, mint: &Hash32, owner: &Address) -> Hash32 {
        let m1 = mint.as_bytes();
        let o1 = owner.0.as_bytes();
        pda_of(&self.p, &[b"acct", m1, o1])
    }

    fn new() -> Self {
        let mut sb = Sandbox::new();
        let p = sb.deploy(&example("token")).unwrap();
        let auth = user(1);
        let mint = Self::mint_id(&p, &auth, b"SILK");
        let mut t = Self { sb, p, mint, auth };
        t.init_mint(b"SILK", 8);
        t
    }

    fn init_mint(&mut self, tag: &[u8], decimals: u8) -> Hash32 {
        let mint = Self::mint_id(&self.p, &self.auth, tag);
        let ix = Ix::op(0).short(tag).id(&self.auth.0).u8(decimals);
        ok(&self.sb.call(&call(self.p, vec![w(mint)], ix.0, Some((0, min_balance(MINT_LEN)))), &[self.auth]));
        mint
    }

    fn open(&mut self, mint: Hash32, owner: &Address) -> Hash32 {
        let id = self.acct_of(&mint, owner);
        let rep = self.sb.call(&call(self.p, vec![r(mint), w(id)], Ix::op(1).id(&owner.0).0, Some((1, min_balance(ACCT_LEN)))), &[user(9)]);
        ok(&rep);
        id
    }

    fn amount(&self, acct: &Hash32) -> u64 {
        u64_at(&self.sb, acct, 65)
    }

    fn supply(&self) -> u64 {
        u64_at(&self.sb, &self.mint, 33)
    }
}

#[test]
fn token_mint_transfer_burn() {
    let mut t = Token::new();
    let m = t.sb.account(&t.mint).unwrap();
    assert_eq!((m.owner, m.balance, m.data[0], m.data[41]), (t.p, min_balance(MINT_LEN), b'M', 8));
    assert_eq!(&m.data[1..33], t.auth.0.as_bytes());

    let (alice, bob) = (user(2), user(3));
    let (a, b) = (t.open(t.mint, &alice), t.open(t.mint, &bob));
    let rep = t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(2).u64(1_000).0, None), &[t.auth]);
    ok(&rep);
    assert!(rep.fuel_used > 0);
    assert_eq!((t.supply(), t.amount(&a)), (1_000, 1_000));

    ok(&t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(3).u64(400).0, None), &[alice]));
    assert_eq!((t.amount(&a), t.amount(&b)), (600, 400));

    let burn = t.sb.call(&call(t.p, vec![w(t.mint), w(b)], Ix::op(4).u64(150).0, None), &[bob]);
    ok(&burn);
    assert_eq!((t.supply(), t.amount(&b)), (850, 250));

    let ev = |topic: &[u8; 8], x: &Hash32, y: &Hash32, n: u64| {
        let mut v = b"EVT".to_vec();
        v.extend_from_slice(topic);
        v.extend_from_slice(x.as_bytes());
        v.extend_from_slice(y.as_bytes());
        v.extend_from_slice(&n.to_le_bytes());
        bombyx_vm::Log { program: t.p, data: v }
    };
    assert_eq!(rep.logs, vec![ev(b"mint\0\0\0\0", &t.mint, &a, 1_000)]);
    assert_eq!(burn.logs, vec![ev(b"burn\0\0\0\0", &t.mint, &b, 150)]);
    let tr = t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(3).u64(1).0, None), &[alice]);
    assert_eq!(tr.logs, vec![ev(b"transfer", &a, &b, 1)]);
    let bad = t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(3).u64(10_000).0, None), &[alice]);
    exit(&bad, 5);
    assert!(bad.logs.is_empty());
}

#[test]
fn token_attacks_are_rejected_without_state_change() {
    let mut t = Token::new();
    let (alice, bob, eve) = (user(2), user(3), user(4));
    let (a, b) = (t.open(t.mint, &alice), t.open(t.mint, &bob));
    ok(&t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(2).u64(100).0, None), &[t.auth]));
    let snapshot = |t: &Token| (t.sb.account(&t.mint).cloned(), t.sb.account(&a).cloned(), t.sb.account(&b).cloned());
    let before = snapshot(&t);

    exit(&t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(2).u64(1).0, None), &[eve]), 2);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(3).u64(1).0, None), &[eve, bob]), 2);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(3).u64(101).0, None), &[alice]), 5);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(3).u64(0).0, None), &[alice]), 9);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(3).u64(1).u8(0).0, None), &[alice]), 1);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(7).0, None), &[alice]), 1);
    exit(&t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(4).u64(101).0, None), &[alice]), 5);
    exit(&t.sb.call(&call(t.p, vec![w(a), r(b)], Ix::op(3).u64(1).0, None), &[alice]), 7);
    exit(&t.sb.call(&call(t.p, vec![w(a)], Ix::op(3).u64(1).0, None), &[alice]), 1);
    assert_eq!(snapshot(&t), before);

    let gold = t.init_mint(b"GOLD", 0);
    let g = t.open(gold, &bob);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(g)], Ix::op(3).u64(1).0, None), &[alice]), 3);

    let p2 = t.sb.deploy(&example("token")).unwrap();
    let fake_mint = Token::mint_id(&p2, &eve, b"SILK");
    ok(&t.sb.call(&call(p2, vec![w(fake_mint)], Ix::op(0).short(b"SILK").id(&eve.0).u8(8).0, Some((0, min_balance(MINT_LEN)))), &[eve]));
    exit(&t.sb.call(&call(t.p, vec![w(fake_mint), w(a)], Ix::op(2).u64(1).0, None), &[eve]), 3);
    assert_eq!(snapshot(&t), before);

    let rep = t.sb.call(&call(t.p, vec![w(t.mint)], Ix::op(0).short(b"SILK").id(&t.auth.0).u8(8).0, None), &[t.auth]);
    assert!(matches!(rep.failure, Some(Failure::Access(_))), "{:?}", rep.failure);
    let wrong = t.acct_id(&eve);
    let rep = t.sb.call(&call(t.p, vec![r(t.mint), w(wrong)], Ix::op(1).id(&alice.0).0, Some((1, min_balance(ACCT_LEN)))), &[eve]);
    assert!(matches!(rep.failure, Some(Failure::Access(_))), "{:?}", rep.failure);
    assert_eq!(rep.appended, vec![(eve, min_balance(ACCT_LEN))], "deposit refunded to first signer");
    assert!(t.sb.account(&wrong).is_none());
    let rep = t.sb.call(&call(t.p, vec![r(t.mint), w(wrong)], Ix::op(1).id(&eve.0).0, Some((1, min_balance(ACCT_LEN) - 1))), &[eve]);
    assert_eq!(rep.failure, Some(Failure::BelowMinBalance(2)));
    assert!(t.sb.account(&wrong).is_none());
    assert_eq!(snapshot(&t), before);
}

fn vault_setup() -> (Sandbox, Hash32, Hash32, [Address; 3]) {
    let mut sb = Sandbox::new();
    let p = sb.deploy(&example("vault")).unwrap();
    let m = [user(1), user(2), user(3)];
    let c1 = m[0].0.as_bytes();
    let v = pda_of(&p, &[b"vault", c1, b"ops"]);
    let ix = Ix::op(0).short(b"ops").u8(2).u8(3).id(&m[0].0).id(&m[1].0).id(&m[2].0);
    let len = 3 + 32 * 3;
    ok(&sb.call(&call(p, vec![w(v)], ix.0, Some((0, min_balance(len) + 5_000))), &[m[0]]));
    (sb, p, v, m)
}

#[test]
fn vault_two_of_three() {
    let (mut sb, p, v, m) = vault_setup();
    let base = min_balance(3 + 32 * 3);
    assert_eq!(sb.account(&v).unwrap().balance, base + 5_000);
    ok(&sb.call(&call(p, vec![w(v)], Ix::op(2).0, Some((0, 10_000))), &[user(7)]));
    assert_eq!(sb.account(&v).unwrap().balance, base + 15_000);

    let to = user(8);
    let wd = |amt: u64| Ix::op(1).id(&to.0).u64(amt).0;
    exit(&sb.call(&call(p, vec![w(v)], wd(1_000), None), &[m[0], user(9)]), 2);
    let rep = sb.call(&call(p, vec![w(v)], wd(1_000), None), &[m[2], m[1]]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(to, 1_000)]);
    assert_eq!(sb.account(&v).unwrap().balance, base + 14_000);
    let rep = sb.call(&call(p, vec![w(v)], wd(14_001), None), &[m[0], m[1]]);
    assert!(matches!(rep.failure, Some(Failure::BelowMinBalance(_))), "{:?}", rep.failure);
    ok(&sb.call(&call(p, vec![w(v)], wd(14_000), None), &[m[0], m[1]]));
    assert_eq!(sb.account(&v).unwrap().balance, base);
}

#[test]
fn vault_create_rules() {
    let mut sb = Sandbox::new();
    let p = sb.deploy(&example("vault")).unwrap();
    let (a, b) = (user(1), user(2));
    let c1 = a.0.as_bytes();
    let v = pda_of(&p, &[b"vault", c1, b"x"]);
    let dep = Some((0, min_balance(3 + 64)));
    exit(&sb.call(&call(p, vec![w(v)], Ix::op(0).short(b"x").u8(1).u8(2).id(&a.0).id(&a.0).0, dep), &[a]), 9);
    exit(&sb.call(&call(p, vec![w(v)], Ix::op(0).short(b"x").u8(0).u8(2).id(&a.0).id(&b.0).0, dep), &[a]), 9);
    exit(&sb.call(&call(p, vec![w(v)], Ix::op(0).short(b"x").u8(3).u8(2).id(&a.0).id(&b.0).0, dep), &[a]), 9);
    exit(&sb.call(&call(p, vec![w(v)], Ix::op(0).short(b"x").u8(1).u8(2).id(&a.0).id(&b.0).0, dep), &[b]), 2);
    assert!(sb.account(&v).is_none());
    let stray = pda_of(&p, &[b"stray"]);
    let rep = sb.call(&call(p, vec![w(stray)], Ix::op(2).0, Some((0, 50_000_000))), &[b]);
    exit(&rep, 3);
    assert_eq!(rep.appended, vec![(b, 50_000_000)]);
    assert!(sb.account(&stray).is_none());
}

const AUCTION_LEN: usize = 98;

#[test]
fn auction_bid_outbid_settle_close() {
    let mut sb = Sandbox::new();
    sb.env.height = 10;
    let p = sb.deploy(&example("auction")).unwrap();
    let (seller, alice, bob) = (user(1), user(2), user(3));
    let s1 = seller.0.as_bytes();
    let au = pda_of(&p, &[b"auction", s1, b"lot1"]);
    let deposit = min_balance(AUCTION_LEN);
    exit(&sb.call(&call(p, vec![w(au)], Ix::op(0).short(b"lot1").id(&seller.0).u64(10).u64(1_000).0, Some((0, deposit))), &[seller]), 8);
    ok(&sb.call(&call(p, vec![w(au)], Ix::op(0).short(b"lot1").id(&seller.0).u64(20).u64(1_000).0, Some((0, deposit))), &[seller]));

    let bid = |who: &Address| Ix::op(1).id(&who.0).0;
    let rep = sb.call(&call(p, vec![w(au)], bid(&alice), Some((0, 999))), &[alice]);
    exit(&rep, 5);
    assert_eq!(rep.appended, vec![(alice, 999)]);
    exit(&sb.call(&call(p, vec![w(au)], bid(&bob), Some((0, 2_000))), &[alice]), 2);

    ok(&sb.call(&call(p, vec![w(au)], bid(&alice), Some((0, 1_500))), &[alice]));
    assert_eq!(sb.account(&au).unwrap().balance, deposit + 1_500);
    exit(&sb.call(&call(p, vec![w(au)], bid(&bob), Some((0, 1_500))), &[bob]), 5);
    let rep = sb.call(&call(p, vec![w(au)], bid(&bob), Some((0, 2_500))), &[bob]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(alice, 1_500)]);
    assert_eq!(sb.account(&au).unwrap().balance, deposit + 2_500);
    assert_eq!(u64_at(&sb, &au, 81), 2_500);

    exit(&sb.call(&call(p, vec![w(au)], Ix::op(2).0, None), &[alice]), 8);
    sb.env.height = 20;
    exit(&sb.call(&call(p, vec![w(au)], bid(&alice), Some((0, 9_000))), &[alice]), 8);
    let rep = sb.call(&call(p, vec![w(au)], Ix::op(2).0, Some((0, 7))), &[alice]);
    exit(&rep, 9);
    assert_eq!(rep.appended, vec![(alice, 7)]);
    let rep = sb.call(&call(p, vec![w(au)], Ix::op(2).0, None), &[user(9)]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(seller, 2_500)]);
    exit(&sb.call(&call(p, vec![w(au)], Ix::op(2).0, None), &[user(9)]), 8);
    exit(&sb.call(&call(p, vec![w(au)], Ix::op(3).0, None), &[bob]), 2);
    let rep = sb.call(&call(p, vec![w(au)], Ix::op(3).0, None), &[seller]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(seller, deposit)]);
    assert!(sb.account(&au).is_none());
}

#[test]
fn execution_is_deterministic() {
    let run = || {
        let mut t = Token::new();
        let a = t.open(t.mint, &user(2));
        let rep = t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(2).u64(5).0, None), &[t.auth]);
        (rep.fuel_used, t.sb.account(&a).cloned(), t.sb.account(&t.mint).cloned())
    };
    assert_eq!(run(), run());
}

#[test]
fn stress_contract_worst_shapes() {
    let code = example("stress");
    assert!(code.len() > 448 * 1024 && code.len() <= bombyx_vm::MAX_CODE_BYTES, "{} bytes", code.len());
    let mut sb = Sandbox::new();
    let ps: Vec<Hash32> = (0..5).map(|_| sb.deploy(&code).unwrap()).collect();
    let payer = user(1);
    const BIG: u32 = 64 * 1024;
    let big = pda_of(&ps[0], &[b"big", &7u32.to_le_bytes()]);
    let ix = Ix::op(0).0.into_iter().chain(7u32.to_le_bytes()).chain(BIG.to_le_bytes()).collect();
    let mut c = call(ps[0], vec![w(big)], ix, Some((0, min_balance(BIG as usize))));
    c.fuel_limit = 50_000_000;
    ok(&sb.call(&c, &[payer]));
    assert_eq!(sb.account(&big).unwrap().data.len(), BIG as usize);

    let hammer = |sb: &mut Sandbox, n: u64, hops: u8| {
        let id = pda_of(&ps[0], &[b"p", &n.to_le_bytes()]);
        let mut accts = vec![w(id), r(big)];
        accts.extend(ps[1..=usize::from(hops)].iter().map(|p| r(*p)));
        let ix = Ix::op(1).u64(n).0.into_iter().chain(1024u16.to_le_bytes()).chain([hops]).collect();
        let mut c = call(ps[0], accts, ix, Some((0, min_balance(1024))));
        c.fuel_limit = 200_000_000;
        (id, sb.call(&c, &[payer]))
    };
    let (id, rep) = hammer(&mut sb, 1, 0);
    ok(&rep);
    assert_eq!(sb.account(&id).unwrap().data.len(), 1024);
    let one = rep.fuel_used;
    let (_, rep) = hammer(&mut sb, 2, 4);
    ok(&rep);
    let deep = rep.fuel_used;
    assert!(deep > one + 4 * 28 * 448 * 1024, "one {one} deep {deep}");
    assert!(deep < 100_000_000, "deep {deep}");
    println!("stress fuel: hammer hops=0 {one}, hops=4 {deep}");
    let (_, rep) = hammer(&mut sb, 2, 0);
    assert!(!rep.ok());

    let c = call(ps[0], vec![r(ps[1]), r(ps[0])], vec![2, 0], None);
    assert!(matches!(sb.call(&c, &[payer]).failure, Some(Failure::BadCall(_))));
}

#[test]
fn sdk_check_alloc_writer_emit() {
    let mut sb = Sandbox::new();
    let p = sb.deploy(&example("sdk_check")).unwrap();
    let go = |sb: &mut Sandbox, ix: Ix| sb.call(&call(p, vec![], ix.0, None), &[user(1)]);

    for n in [0u32, 1, 1_000, 10_000] {
        let rep = go(&mut sb, Ix::op(0).u32(n));
        ok(&rep);
        let sum: u64 = (0..u64::from(n)).sum();
        let mut want = n.to_le_bytes().to_vec();
        want.extend_from_slice(&sum.to_le_bytes());
        assert_eq!(rep.return_data, want, "n = {n}");
    }
    ok(&go(&mut sb, Ix::op(3).u32(200_000)));
    let rep = go(&mut sb, Ix::op(3).u32(5 << 20));
    assert!(matches!(rep.failure, Some(Failure::Abort(_))), "{:?}", rep.failure);

    let rep = go(&mut sb, Ix::op(1).u32(1024));
    ok(&rep);
    assert_eq!(rep.logs.len(), 1);
    let log = &rep.logs[0].data;
    assert_eq!(&log[..11], b"EVTsdkcheck");
    assert_eq!(log.len(), 11 + 1024);
    assert!(log[11..].iter().enumerate().all(|(i, b)| *b == u8::try_from(i % 256).unwrap()));
    exit(&go(&mut sb, Ix::op(1).u32(1025)), 10);

    exit(&go(&mut sb, Ix::op(2).u32(0)), 9);
    ok(&go(&mut sb, Ix::op(2).u32(1)));
}

#[test]
fn sdk_close_account() {
    let mut sb = Sandbox::new();
    let p = sb.deploy(&example("sdk_check")).unwrap();
    let other = sb.deploy(&example("token")).unwrap();
    let pa = pda_of(&p, &[b"close"]);
    let deposit = min_balance(16);
    let (alice, bob) = (user(1), user(2));
    let to = Hash32([7u8; 32]);
    sb.set_account(to, bombyx_vm::Account::unowned(1));
    let create = |sb: &mut Sandbox| ok(&sb.call(&call(p, vec![w(pa)], Ix::op(4).u32(16).0, Some((0, deposit))), &[alice]));
    let close = |sb: &mut Sandbox, accts, m| sb.call(&call(p, accts, Ix::op(5).u32(m).0, None), &[bob]);

    create(&mut sb);
    assert_eq!(sb.account(&pa).unwrap().balance, deposit);
    ok(&close(&mut sb, vec![w(pa), w(to)], 0));
    assert!(sb.account(&pa).is_none());
    assert_eq!(sb.account(&to).unwrap().balance, 1 + deposit);

    create(&mut sb);
    let rep = close(&mut sb, vec![w(pa)], 1);
    ok(&rep);
    assert_eq!(rep.appended, vec![(bob, deposit)]);
    assert!(sb.account(&pa).is_none());

    create(&mut sb);
    let foreign = Hash32([8u8; 32]);
    sb.set_account(foreign, bombyx_vm::Account { owner: other, balance: deposit, data: vec![0; 16], executable: false });
    let snap = |sb: &Sandbox| [pa, to, foreign].map(|id| sb.account(&id).cloned());
    let before = snap(&sb);
    const NOT_OWNED: &str = "account is not owned by this program";
    for (accts, m, why) in [
        (vec![w(to), w(pa)], 0, NOT_OWNED),
        (vec![w(foreign), w(to)], 0, NOT_OWNED),
        (vec![w(foreign)], 1, NOT_OWNED),
        (vec![w(pa), w(other)], 0, "cannot fund a program account"),
        (vec![w(pa), r(to)], 0, "destination is not writable"),
        (vec![r(pa), w(to)], 0, "account is not writable"),
        (vec![r(pa)], 1, "account is not writable"),
    ] {
        let rep = close(&mut sb, accts, m);
        assert_eq!(rep.failure, Some(Failure::Access(why)), "m={m}");
        assert_eq!(snap(&sb), before);
    }
    exit(&close(&mut sb, vec![w(pa)], 2), 3);
    assert_eq!(snap(&sb), before);
}

#[test]
fn token_idl_section_matches_vector_and_strips() {
    let code = example("token");
    let vector = include_str!("../../../contracts/examples/token/token.idl.json");
    let sec = bombyx_wallet::idl::section(&code).unwrap().expect("token has a bombyx.idl section");
    assert_eq!(sec, vector.as_bytes(), "wasm section = test vector (canonical JSON generated by the macro)");
    bombyx_wallet::idl::Idl::parse(vector).unwrap();
    let stripped = bombyx_wallet::idl::strip(&code).unwrap();
    assert_eq!(code.len() - stripped.len(), sec.len() + 1 + 1 + bombyx_wallet::idl::SECTION.len() + 2);
    bombyx_vm::validate_code(&stripped).unwrap();
    let mut sb = Sandbox::new();
    let p = sb.deploy(&stripped).unwrap();
    let auth = user(1);
    let mint = Token::mint_id(&p, &auth, b"SILK");
    ok(&sb.call(&call(p, vec![w(mint)], Ix::op(0).short(b"SILK").id(&auth.0).u8(8).0, Some((0, min_balance(MINT_LEN)))), &[auth]));
    assert_eq!(bombyx_wallet::idl::section(&example("vault")).unwrap(), None);
}

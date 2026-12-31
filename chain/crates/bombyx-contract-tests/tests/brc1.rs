#![allow(clippy::unwrap_used)]

use bombyx_contract_tests::{Address, Failure, Hash32, Ix, Report, Sandbox, call, events, min_balance, pda_of, r, standard, user, w};

const MINT_LEN: usize = 42;
const ACCT_LEN: usize = 77;
const META_LEN: usize = 310;
const ALLOW_LEN: usize = 105;
const NONE: Hash32 = Hash32([0; 32]);

fn ok(rep: &Report) {
    assert!(rep.ok(), "call failed: {:?} logs {:?}", rep.failure, rep.logs);
}

fn exit(rep: &Report, code: i32) {
    assert_eq!(rep.failure, Some(Failure::Exit(code)), "logs {:?}", rep.logs);
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

pub struct T {
    pub sb: Sandbox,
    pub p: Hash32,
    pub mint: Hash32,
    pub auth: Address,
}

impl T {
    fn new() -> Self {
        let mut sb = Sandbox::new();
        let p = sb.deploy(&standard("brc1")).unwrap();
        let mut t = Self { sb, p, mint: NONE, auth: user(1) };
        t.mint = t.init_mint(b"SILK", 8);
        t
    }

    fn mint_of(&self, auth: &Address, tag: &[u8]) -> Hash32 {
        let a = auth.0.as_bytes();
        pda_of(&self.p, &[b"mint", a, tag])
    }

    fn init_mint(&mut self, tag: &[u8], decimals: u8) -> Hash32 {
        let mint = self.mint_of(&self.auth, tag);
        let ix = Ix::op(0).short(tag).id(&self.auth.0).u8(decimals);
        ok(&self.sb.call(&call(self.p, vec![w(mint)], ix.0, Some((0, min_balance(MINT_LEN)))), &[self.auth]));
        mint
    }

    fn acct_of(&self, mint: &Hash32, owner: &Hash32) -> Hash32 {
        let m1 = mint.as_bytes();
        let o1 = owner.as_bytes();
        pda_of(&self.p, &[b"acct", m1, o1])
    }

    fn open_in(&mut self, mint: Hash32, owner: &Hash32) -> Hash32 {
        let id = self.acct_of(&mint, owner);
        ok(&self.sb.call(&call(self.p, vec![r(mint), w(id)], Ix::op(1).id(owner).0, Some((1, min_balance(ACCT_LEN)))), &[user(9)]));
        id
    }

    fn open(&mut self, owner: &Address) -> Hash32 {
        self.open_in(self.mint, &owner.0)
    }

    fn mint_to(&mut self, to: Hash32, n: u64) -> Report {
        self.sb.call(&call(self.p, vec![w(self.mint), w(to)], Ix::op(2).u64(n).0, None), &[self.auth])
    }

    fn transfer(&mut self, from: Hash32, to: Hash32, n: u64, signer: &Address) -> Report {
        self.sb.call(&call(self.p, vec![w(from), w(to)], Ix::op(3).u64(n).0, None), &[*signer])
    }

    fn allow_of(&self, acct: &Hash32, spender: &Hash32) -> Hash32 {
        let a1 = acct.as_bytes();
        let s1 = spender.as_bytes();
        pda_of(&self.p, &[b"allow", a1, s1])
    }

    fn approve(&mut self, owner: &Address, acct: Hash32, spender: &Hash32, expected: u64, amount: u64) -> Report {
        let al = self.allow_of(&acct, spender);
        let dep = self.sb.account(&al).is_none().then_some((1, min_balance(ALLOW_LEN)));
        self.sb.call(&call(self.p, vec![w(acct), w(al)], Ix::op(9).id(spender).u64(expected).u64(amount).0, dep), &[*owner])
    }

    fn u64_at(&self, id: &Hash32, off: usize) -> u64 {
        let d = &self.sb.account(id).unwrap().data;
        u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
    }

    fn amount(&self, acct: &Hash32) -> u64 {
        self.u64_at(acct, 65)
    }

    fn supply(&self) -> u64 {
        self.u64_at(&self.mint, 33)
    }
}

#[test]
fn brc1_is_valid_and_small() {
    let code = standard("brc1");
    bombyx_vm::validate_code(&code).unwrap();
    assert!(code.len() < 24 * 1024, "{} bytes", code.len());
}

#[test]
fn brc1_mint_transfer_burn_and_authority() {
    let mut t = T::new();
    let m = t.sb.account(&t.mint).unwrap();
    assert_eq!((m.owner, m.balance, m.data.len(), m.data[0], m.data[41]), (t.p, min_balance(MINT_LEN), MINT_LEN, b'M', 8));
    assert_eq!(&m.data[1..33], t.auth.0.as_bytes());

    let (alice, bob) = (user(2), user(3));
    let (a, b) = (t.open(&alice), t.open(&bob));
    let acc = t.sb.account(&a).unwrap();
    assert_eq!((acc.data[0], &acc.data[1..33], &acc.data[33..65]), (b'A', &t.mint.as_bytes()[..], &alice.0.as_bytes()[..]));

    let rep = t.mint_to(a, 1_000);
    ok(&rep);
    assert_eq!(events(&rep, "mint"), vec![cat(&[t.mint.as_bytes(), a.as_bytes(), &1_000u64.to_le_bytes()]).as_slice()]);
    let rep = t.transfer(a, b, 400, &alice);
    ok(&rep);
    assert_eq!(events(&rep, "transfer"), vec![cat(&[a.as_bytes(), b.as_bytes(), &400u64.to_le_bytes()]).as_slice()]);
    let rep = t.sb.call(&call(t.p, vec![w(t.mint), w(b)], Ix::op(4).u64(150).0, None), &[bob]);
    ok(&rep);
    assert_eq!(events(&rep, "burn"), vec![cat(&[t.mint.as_bytes(), b.as_bytes(), &150u64.to_le_bytes()]).as_slice()]);
    assert_eq!((t.amount(&a), t.amount(&b), t.supply()), (600, 250, 850));

    let carol = user(4);
    exit(&t.sb.call(&call(t.p, vec![w(t.mint)], Ix::op(5).id(&carol.0).0, None), &[carol]), 2);
    let rep = t.sb.call(&call(t.p, vec![w(t.mint)], Ix::op(5).id(&carol.0).0, None), &[t.auth]);
    ok(&rep);
    assert_eq!(events(&rep, "set_auth"), vec![cat(&[t.mint.as_bytes(), carol.0.as_bytes()]).as_slice()]);
    exit(&t.mint_to(a, 1), 2);
    ok(&t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(2).u64(1).0, None), &[carol]));
    ok(&t.sb.call(&call(t.p, vec![w(t.mint)], Ix::op(5).id(&NONE).0, None), &[carol]));
    exit(&t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(2).u64(1).0, None), &[carol]), 100);
    exit(&t.sb.call(&call(t.p, vec![w(t.mint)], Ix::op(5).id(&carol.0).0, None), &[carol]), 100);
    exit(&t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(2).u64(1).0, None), &[t.auth, carol]), 100);
    assert_eq!(t.supply(), t.amount(&a) + t.amount(&b));
    ok(&t.transfer(a, b, 1, &alice));
}

#[test]
fn brc1_init_mint_rules() {
    let mut t = T::new();
    let eve = user(5);
    let m = t.mint_of(&t.auth, b"X");
    let dep = Some((0, min_balance(MINT_LEN)));
    exit(&t.sb.call(&call(t.p, vec![w(m)], Ix::op(0).short(b"X").id(&t.auth.0).u8(19).0, dep), &[t.auth]), 9);
    exit(&t.sb.call(&call(t.p, vec![w(m)], Ix::op(0).short(b"X").id(&NONE).u8(8).0, dep), &[t.auth]), 9);
    exit(&t.sb.call(&call(t.p, vec![w(m)], Ix::op(0).short(b"X").id(&t.auth.0).u8(8).0, dep), &[eve]), 2);
    assert!(t.sb.account(&m).is_none());
    exit(&t.sb.call(&call(t.p, vec![w(m)], Ix::op(0).short(&[7; 33]).id(&t.auth.0).u8(8).0, dep), &[t.auth]), 1);
}

#[test]
fn brc1_metadata() {
    let mut t = T::new();
    let m1 = t.mint.as_bytes();
    let meta = pda_of(&t.p, &[b"meta", m1]);
    let eve = user(5);
    let init = |name: &[u8], sym: &[u8], uri: &[u8]| Ix::op(6).short(name).short(sym).short(uri).0;
    let dep = Some((1, min_balance(META_LEN)));
    exit(&t.sb.call(&call(t.p, vec![r(t.mint), w(meta)], init(b"Silk", b"SLK", b"ipfs://x"), dep), &[eve]), 2);
    exit(&t.sb.call(&call(t.p, vec![r(t.mint), w(meta)], init(b"Silk", &[b'S'; 11], b""), dep), &[t.auth]), 1);
    exit(&t.sb.call(&call(t.p, vec![r(t.mint), w(meta)], init(b"Silk", b"SLK", &[b'u'; 201]), dep), &[t.auth]), 1);
    let rep = t.sb.call(&call(t.p, vec![r(t.mint), w(meta)], init(b"Silk", b"SLK", &[b'u'; 200]), dep), &[t.auth]);
    ok(&rep);
    assert_eq!(events(&rep, "metadata"), vec![t.mint.as_bytes().as_slice()]);
    let d = t.sb.account(&meta).unwrap().data.clone();
    assert_eq!(d.len(), META_LEN);
    assert_eq!((d[0], &d[1..33], &d[33..65]), (b'D', &t.mint.as_bytes()[..], &t.auth.0.as_bytes()[..]));
    assert_eq!((d[65], &d[66..70], d[70..98].iter().all(|b| *b == 0)), (4, b"Silk".as_slice(), true));
    assert_eq!((d[98], &d[99..102], d[102..109].iter().all(|b| *b == 0)), (3, b"SLK".as_slice(), true));
    assert_eq!((d[109], d[110..310].iter().all(|b| *b == b'u')), (200, true));

    let upd = |name: &[u8]| Ix::op(7).short(name).short(b"S").short(b"").0;
    exit(&t.sb.call(&call(t.p, vec![w(meta)], upd(b"Evil"), None), &[eve]), 2);
    ok(&t.sb.call(&call(t.p, vec![w(meta)], upd(b"Silk Token"), None), &[t.auth]));
    let d = &t.sb.account(&meta).unwrap().data;
    assert_eq!((d[65], &d[66..76], d[98], d[99], d[100]), (10, b"Silk Token".as_slice(), 1, b'S', 0));
    assert_eq!(d[109], 0);
    assert!(d[110..].iter().all(|b| *b == 0));

    exit(&t.sb.call(&call(t.p, vec![w(meta)], Ix::op(8).id(&NONE).0, None), &[eve]), 2);
    let rep = t.sb.call(&call(t.p, vec![w(meta)], Ix::op(8).id(&NONE).0, None), &[t.auth]);
    ok(&rep);
    assert_eq!(events(&rep, "set_auth"), vec![cat(&[meta.as_bytes(), NONE.as_bytes()]).as_slice()]);
    exit(&t.sb.call(&call(t.p, vec![w(meta)], upd(b"X"), None), &[t.auth]), 100);
    exit(&t.sb.call(&call(t.p, vec![w(meta)], Ix::op(8).id(&t.auth.0).0, None), &[t.auth]), 100);
    let a = t.open(&eve);
    ok(&t.mint_to(a, 1));

    let gold = t.init_mint(b"GOLD", 0);
    ok(&t.sb.call(&call(t.p, vec![w(gold)], Ix::op(5).id(&NONE).0, None), &[t.auth]));
    let g1 = gold.as_bytes();
    let gmeta = pda_of(&t.p, &[b"meta", g1]);
    exit(&t.sb.call(&call(t.p, vec![r(gold), w(gmeta)], init(b"G", b"G", b""), dep), &[t.auth]), 100);
    let rep = t.sb.call(&call(t.p, vec![r(t.mint), w(gmeta)], init(b"G", b"G", b""), dep), &[t.auth]);
    assert!(matches!(rep.failure, Some(Failure::Access(_))), "{:?}", rep.failure);
}

#[test]
fn brc1_allowance() {
    let mut t = T::new();
    let (alice, bob, carol, eve) = (user(2), user(3), user(4), user(5));
    let (a, b, c) = (t.open(&alice), t.open(&bob), t.open(&carol));
    ok(&t.mint_to(a, 1_000));
    let al = t.allow_of(&a, &bob.0);

    exit(&t.approve(&alice, a, &bob.0, 1, 100), 101);
    exit(&t.approve(&eve, a, &bob.0, 0, 100), 2);
    assert!(t.sb.account(&al).is_none());
    let rep = t.approve(&alice, a, &bob.0, 0, 100);
    ok(&rep);
    assert_eq!(events(&rep, "approve"), vec![cat(&[a.as_bytes(), bob.0.as_bytes(), &100u64.to_le_bytes()]).as_slice()]);
    let d = t.sb.account(&al).unwrap();
    assert_eq!((d.owner, d.balance, d.data[0]), (t.p, min_balance(ALLOW_LEN), b'L'));
    assert_eq!((&d.data[1..33], &d.data[33..65], &d.data[65..97]), (&a.as_bytes()[..], &alice.0.as_bytes()[..], &bob.0.as_bytes()[..]));

    let tf = |t: &mut T, from: Hash32, to: Hash32, n: u64, s: &Address| {
        let al = t.allow_of(&from, &s.0);
        t.sb.call(&call(t.p, vec![w(al), w(from), w(to)], Ix::op(11).u64(n).0, None), &[*s])
    };
    let rep = tf(&mut t, a, c, 30, &bob);
    ok(&rep);
    assert_eq!(events(&rep, "approve"), vec![cat(&[a.as_bytes(), bob.0.as_bytes(), &70u64.to_le_bytes()]).as_slice()]);
    assert_eq!(events(&rep, "transfer").len(), 1);
    assert_eq!((t.amount(&a), t.amount(&c), t.u64_at(&al, 97)), (970, 30, 70));
    exit(&tf(&mut t, a, c, 71, &bob), 5);
    exit(&t.sb.call(&call(t.p, vec![w(al), w(a), w(c)], Ix::op(11).u64(1).0, None), &[alice]), 2);
    exit(&t.sb.call(&call(t.p, vec![w(al), w(b), w(c)], Ix::op(11).u64(1).0, None), &[bob]), 3);

    exit(&t.approve(&alice, a, &bob.0, 100, 10), 101);
    ok(&t.approve(&alice, a, &bob.0, 70, 10));
    assert_eq!(t.u64_at(&al, 97), 10);
    let al_c = t.allow_of(&a, &carol.0);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(al)], Ix::op(9).id(&carol.0).u64(10).u64(1).0, None), &[alice]), 3);
    assert!(t.sb.account(&al_c).is_none());

    let gold = t.init_mint(b"GOLD", 0);
    exit(&t.sb.call(&call(t.p, vec![w(al), w(gold), w(a)], Ix::op(12).u64(1).0, None), &[bob]), 3);
    let rep = t.sb.call(&call(t.p, vec![w(al), w(t.mint), w(a)], Ix::op(12).u64(4).0, None), &[bob]);
    ok(&rep);
    assert_eq!(events(&rep, "burn").len(), 1);
    assert_eq!((t.amount(&a), t.supply(), t.u64_at(&al, 97)), (966, 996, 6));

    let refund = user(8);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(al)], Ix::op(10).id(&refund.0).0, None), &[bob]), 2);
    exit(&t.sb.call(&call(t.p, vec![w(b), w(al)], Ix::op(10).id(&refund.0).0, None), &[alice]), 3);
    let rep = t.sb.call(&call(t.p, vec![w(a), w(al)], Ix::op(10).id(&refund.0).0, None), &[alice]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(refund, min_balance(ALLOW_LEN))]);
    assert_eq!(events(&rep, "approve"), vec![cat(&[a.as_bytes(), bob.0.as_bytes(), &0u64.to_le_bytes()]).as_slice()]);
    assert!(t.sb.account(&al).is_none());
    exit(&tf(&mut t, a, c, 1, &bob), 3);
    ok(&t.approve(&alice, a, &bob.0, 0, 5));
    assert_eq!(t.u64_at(&al, 97), 5);
}

#[test]
fn brc1_close_account_requires_revoking_active_allowances() {
    let mut t = T::new();
    let (alice, bob) = (user(2), user(3));
    let a = t.open(&alice);
    ok(&t.approve(&alice, a, &bob.0, 0, 5));
    let al = t.allow_of(&a, &bob.0);
    // Closing while an allowance exists is rejected (ActiveAllowances = 103), preventing stale allowance resurrection.
    exit(&t.sb.call(&call(t.p, vec![w(a)], Ix::op(13).id(&alice.0).0, None), &[alice]), 103);
    assert!(t.sb.account(&a).is_some());
    // Revoking decrements the counter and refunds the allowance rent.
    let rep = t.sb.call(&call(t.p, vec![w(a), w(al)], Ix::op(10).id(&alice.0).0, None), &[alice]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(alice, min_balance(ALLOW_LEN))]);
    // Now the account can close cleanly.
    let rep = t.sb.call(&call(t.p, vec![w(a)], Ix::op(13).id(&alice.0).0, None), &[alice]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(alice, min_balance(ACCT_LEN))]);
    assert!(t.sb.account(&a).is_none());
}

#[test]
fn brc1_close_account() {
    let mut t = T::new();
    let (alice, bob) = (user(2), user(3));
    let (a, b) = (t.open(&alice), t.open(&bob));
    ok(&t.mint_to(a, 10));
    let close = |t: &mut T, acct: Hash32, s: &Address| t.sb.call(&call(t.p, vec![w(acct)], Ix::op(13).id(&s.0).0, None), &[*s]);
    exit(&close(&mut t, a, &alice), 102);
    exit(&close(&mut t, a, &bob), 2);
    ok(&t.transfer(a, b, 10, &alice));
    let rep = close(&mut t, a, &alice);
    ok(&rep);
    assert_eq!(rep.appended, vec![(alice, min_balance(ACCT_LEN))]);
    assert_eq!(events(&rep, "close"), vec![a.as_bytes().as_slice()]);
    assert!(t.sb.account(&a).is_none());
    exit(&t.transfer(b, a, 1, &bob), 3);
    assert_eq!(t.open(&alice), a);
    ok(&t.transfer(b, a, 1, &bob));
}

#[test]
fn brc1_attacks_are_rejected_without_state_change() {
    let mut t = T::new();
    let (alice, bob, eve) = (user(2), user(3), user(5));
    let (a, b) = (t.open(&alice), t.open(&bob));
    ok(&t.mint_to(a, 100));
    let snapshot = |t: &T| (t.sb.account(&t.mint).cloned(), t.sb.account(&a).cloned(), t.sb.account(&b).cloned());
    let before = snapshot(&t);

    exit(&t.transfer(a, b, 1, &eve), 2);
    exit(&t.transfer(a, b, 101, &alice), 5);
    exit(&t.transfer(a, b, 0, &alice), 9);
    exit(&t.sb.call(&call(t.p, vec![w(t.mint), w(a)], Ix::op(4).u64(1).0, None), &[eve]), 2);
    exit(&t.sb.call(&call(t.p, vec![w(a), r(b)], Ix::op(3).u64(1).0, None), &[alice]), 7);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(14).0, None), &[alice]), 1);
    exit(&t.transfer(t.mint, b, 1, &t.auth.clone()), 3);
    exit(&t.sb.call(&call(t.p, vec![w(a), w(b)], Ix::op(2).u64(1).0, None), &[t.auth]), 3);
    assert_eq!(snapshot(&t), before);

    let gold = t.init_mint(b"GOLD", 0);
    let g = t.open_in(gold, &bob.0);
    exit(&t.transfer(a, g, 1, &alice), 3);
    exit(&t.sb.call(&call(t.p, vec![w(gold), w(a)], Ix::op(4).u64(1).0, None), &[alice]), 3);

    let p2 = t.sb.deploy(&standard("brc1")).unwrap();
    let e1 = eve.0.as_bytes();
    let fake_mint = pda_of(&p2, &[b"mint", e1, b"SILK"]);
    ok(&t.sb.call(&call(p2, vec![w(fake_mint)], Ix::op(0).short(b"SILK").id(&eve.0).u8(8).0, Some((0, min_balance(MINT_LEN)))), &[eve]));
    let m1 = fake_mint.as_bytes();
    let o1 = eve.0.as_bytes();
    let fake = pda_of(&p2, &[b"acct", m1, o1]);
    ok(&t.sb.call(&call(p2, vec![r(fake_mint), w(fake)], Ix::op(1).id(&eve.0).0, Some((1, min_balance(ACCT_LEN)))), &[eve]));
    ok(&t.sb.call(&call(p2, vec![w(fake_mint), w(fake)], Ix::op(2).u64(1_000_000).0, None), &[eve]));
    exit(&t.transfer(fake, b, 1, &eve), 3);
    exit(&t.sb.call(&call(t.p, vec![w(fake_mint), w(a)], Ix::op(2).u64(1).0, None), &[eve]), 3);
    assert_eq!(snapshot(&t), before);

    ok(&t.mint_to(b, u64::MAX - 100));
    exit(&t.mint_to(a, 1), 6);
    assert_eq!(t.supply(), u64::MAX);
}

#[test]
fn brc1_deposit_on_unowned_account_is_claimed() {
    let mut t = T::new();
    let (alice, bob) = (user(2), user(3));
    let a = t.open(&alice);
    let al = t.allow_of(&a, &bob.0);
    t.sb.airdrop(al, 7);
    let rep = t.sb.call(&call(t.p, vec![w(a), w(al)], Ix::op(9).id(&bob.0).u64(0).u64(3).0, Some((1, min_balance(ALLOW_LEN)))), &[alice]);
    ok(&rep);
    let acc = t.sb.account(&al).unwrap();
    assert_eq!((acc.owner, acc.balance), (t.p, min_balance(ALLOW_LEN) + 7));
}

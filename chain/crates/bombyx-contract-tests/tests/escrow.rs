#![allow(clippy::unwrap_used)]

use bombyx_contract_tests::{AccountMeta, Address, Failure, Hash32, Ix, Report, Sandbox, call, events, min_balance, pda_of, r, standard, user, w};

const OFFER_LEN: usize = 219;
const ACCT_LEN: usize = 77;
const NONE: Hash32 = Hash32([0; 32]);

fn ok(rep: &Report) {
    assert!(rep.ok(), "call failed: {:?} logs {:?}", rep.failure, rep.logs);
}

fn exit(rep: &Report, code: i32) {
    assert_eq!(rep.failure, Some(Failure::Exit(code)), "logs {:?}", rep.logs);
}

fn offer_min() -> u64 {
    min_balance(OFFER_LEN)
}

fn holder_min() -> u64 {
    min_balance(ACCT_LEN)
}

struct E {
    sb: Sandbox,
    t: Hash32,
    e: Hash32,
    a: Hash32,
    b: Hash32,
    maker: Address,
    taker: Address,
}

struct Offer {
    id: Hash32,
    holder: Hash32,
    give: u64,
    want: u64,
}

impl E {
    fn new() -> Self {
        let mut sb = Sandbox::new();
        sb.env.height = 10;
        let t = sb.deploy(&standard("brc1")).unwrap();
        let e = sb.deploy(&standard("escrow")).unwrap();
        let mut s = Self { sb, t, e, a: NONE, b: NONE, maker: user(2), taker: user(3) };
        s.a = s.init_mint(b"A");
        s.b = s.init_mint(b"B");
        let (mk, tk) = (s.maker.0, s.taker.0);
        let (ma, tb) = (s.open(s.a, &mk), s.open(s.b, &tk));
        s.mint(s.a, ma, 1_000);
        s.mint(s.b, tb, 500);
        s
    }

    fn init_mint(&mut self, tag: &[u8]) -> Hash32 {
        let auth = user(1);
        let a1 = auth.0.as_bytes();
        let m = pda_of(&self.t, &[b"mint", a1, tag]);
        ok(&self.sb.call(&call(self.t, vec![w(m)], Ix::op(0).short(tag).id(&auth.0).u8(0).0, Some((0, min_balance(58)))), &[auth]));
        m
    }

    fn acct(&self, mint: &Hash32, owner: &Hash32) -> Hash32 {
        let m1 = mint.as_bytes();
        let o1 = owner.as_bytes();
        pda_of(&self.t, &[b"acct", m1, o1])
    }

    fn open(&mut self, mint: Hash32, owner: &Hash32) -> Hash32 {
        let id = self.acct(&mint, owner);
        if self.sb.account(&id).is_none_or(|a| a.owner != self.t) {
            ok(&self.sb.call(&call(self.t, vec![r(mint), w(id)], Ix::op(1).id(owner).0, Some((1, holder_min()))), &[user(9)]));
        }
        id
    }

    fn mint(&mut self, mint: Hash32, to: Hash32, n: u64) {
        ok(&self.sb.call(&call(self.t, vec![w(mint), w(to)], Ix::op(2).u64(n).0, None), &[user(1)]));
    }

    fn amount(&self, id: &Hash32) -> u64 {
        u64::from_le_bytes(self.sb.account(id).unwrap().data[65..73].try_into().unwrap())
    }

    fn offer_of(&self, tag: &[u8]) -> Offer {
        let k1 = self.maker.0.as_bytes();
        let id = pda_of(&self.e, &[b"offer", k1, tag]);
        Offer { id, holder: self.acct(&self.a, &id), give: 0, want: 0 }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_with_refund(&mut self, tag: &[u8], refund_to: &Hash32, give: u64, kind: u8, want_mint: &Hash32, want: u64, expiry: u64, signer: &Address) -> (Offer, Report) {
        let mut o = self.offer_of(tag);
        (o.give, o.want) = (give, want);
        let src = self.acct(&self.a, &self.maker.0);
        let ix = Ix::op(0).short(tag).id(&self.maker.0).id(refund_to).u64(give).u8(kind).id(want_mint).u64(want).u64(expiry);
        let accs = vec![w(o.id), r(self.t), r(self.a), w(o.holder), w(src)];
        let rep = self.sb.call(&call(self.e, accs, ix.0, Some((0, offer_min() + holder_min()))), &[*signer]);
        (o, rep)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_raw(&mut self, tag: &[u8], give: u64, kind: u8, want_mint: &Hash32, want: u64, expiry: u64, signer: &Address) -> (Offer, Report) {
        let refund_to = self.maker.0;
        self.create_with_refund(tag, &refund_to, give, kind, want_mint, want, expiry, signer)
    }

    fn create(&mut self, tag: &[u8], give: u64, kind: u8, want: u64, expiry: u64) -> Offer {
        let want_mint = if kind == 1 { self.b } else { NONE };
        let maker = self.maker;
        let (o, rep) = self.create_raw(tag, give, kind, &want_mint, want, expiry, &maker);
        ok(&rep);
        o
    }

    fn take(&mut self, o: &Offer, taker_dst: Hash32, extra: Vec<AccountMeta>, pay: Option<u64>) -> Report {
        let mut accs = vec![w(o.id), r(self.t), w(o.holder), w(taker_dst)];
        accs.extend(extra);
        self.sb.call(&call(self.e, accs, Ix::op(1).u64(o.give).u64(o.want).0, pay.map(|x| (0, x))), &[self.taker])
    }

    fn cancel(&mut self, o: &Offer, dst: Hash32, signer: &Address) -> Report {
        self.sb.call(&call(self.e, vec![w(o.id), r(self.t), w(o.holder), w(dst)], Ix::op(2).0, None), &[*signer])
    }
}

#[test]
fn escrow_is_valid_and_small() {
    let code = standard("escrow");
    bombyx_vm::validate_code(&code).unwrap();
    assert!(code.len() < 24 * 1024, "{} bytes", code.len());
}

#[test]
fn escrow_token_for_token() {
    let mut s = E::new();
    let o = s.create(b"x", 300, 1, 200, 0);
    let ma = s.acct(&s.a, &s.maker.0);
    assert_eq!((s.amount(&ma), s.amount(&o.holder)), (700, 300));
    let od = s.sb.account(&o.id).unwrap();
    assert_eq!((od.owner, od.balance, od.data[0], &od.data[1..33]), (s.e, offer_min(), b'O', &s.maker.0.as_bytes()[..]));
    let h = s.sb.account(&o.holder).unwrap();
    assert_eq!((h.owner, h.balance, &h.data[33..65]), (s.t, holder_min(), &o.id.as_bytes()[..]));

    let (taker, maker) = (s.taker.0, s.maker.0);
    let (ta, tb, mb) = (s.open(s.a, &taker), s.acct(&s.b, &taker), s.open(s.b, &maker));
    let rep = s.take(&o, ta, vec![w(tb), w(mb)], None);
    ok(&rep);
    assert_eq!((s.amount(&ta), s.amount(&tb), s.amount(&mb)), (300, 300, 200));
    assert!(s.sb.account(&o.id).is_none() && s.sb.account(&o.holder).is_none());
    assert_eq!(rep.appended, vec![(s.maker, holder_min()), (s.maker, offer_min())]);
    let mut want = o.id.as_bytes().to_vec();
    want.extend_from_slice(ta.as_bytes());
    want.extend_from_slice(&300u64.to_le_bytes());
    assert_eq!(events(&rep, "taken"), vec![want.as_slice()]);
    let from = |topic: &[u8]| rep.logs.iter().filter(|l| l.data[3..].starts_with(topic)).map(|l| l.program).collect::<Vec<_>>();
    assert_eq!(from(b"taken"), vec![s.e]);
    assert_eq!(from(b"transfer"), vec![s.t; 2]);
    exit(&s.take(&o, ta, vec![w(tb), w(mb)], None), 3);
    s.create(b"x", 1, 1, 1, 0);
}

#[test]
fn escrow_token_for_bomx() {
    let mut s = E::new();
    let o = s.create(b"x", 300, 0, 50_000, 0);
    let taker = s.taker.0;
    let ta = s.open(s.a, &taker);
    let rep = s.take(&o, ta, vec![], Some(49_999));
    exit(&rep, 5);
    assert_eq!(rep.appended, vec![(s.taker, 49_999)]);
    exit(&s.take(&o, ta, vec![], None), 5);
    let noop = s.sb.deploy(&bombyx_contract_tests::example("noop")).unwrap();
    let rep = s.sb.call(&call(s.e, vec![w(o.id), r(noop), w(o.holder), w(ta)], Ix::op(1).u64(o.give).u64(o.want).0, Some((0, 50_000))), &[s.taker]);
    exit(&rep, 3);
    assert!(s.sb.account(&o.id).is_some());
    let rep = s.take(&o, ta, vec![], Some(60_000));
    ok(&rep);
    assert_eq!(s.amount(&ta), 300);
    assert_eq!(rep.appended, vec![(s.maker, holder_min()), (s.maker, offer_min() + 60_000)]);
}

#[test]
fn escrow_cancel_and_expiry() {
    let mut s = E::new();
    let o = s.create(b"x", 300, 1, 200, 20);
    let (maker, taker, eve) = (s.maker, s.taker, user(5));
    let ma = s.acct(&s.a, &maker.0);
    let ta = s.open(s.a, &taker.0);
    exit(&s.cancel(&o, ma, &eve), 2);
    exit(&s.cancel(&o, ta, &maker), 3);
    let mb = s.open(s.b, &maker.0);
    exit(&s.cancel(&o, mb, &maker), 3);
    s.sb.env.height = 21;
    let tb = s.acct(&s.b, &taker.0);
    exit(&s.take(&o, ta, vec![w(tb), w(mb)], None), 8);
    let rep = s.cancel(&o, ma, &eve);
    ok(&rep);
    assert_eq!(s.amount(&ma), 1_000);
    assert_eq!(rep.appended, vec![(maker, holder_min()), (maker, offer_min())]);
    assert!(s.sb.account(&o.id).is_none() && s.sb.account(&o.holder).is_none());
    s.sb.env.height = 10;
    let o = s.create(b"y", 10, 1, 1, 20);
    s.sb.env.height = 20;
    ok(&s.take(&o, ta, vec![w(tb), w(mb)], None));
    let o = s.create(b"z", 10, 1, 1, 0);
    ok(&s.cancel(&o, ma, &maker));
}

#[test]
fn escrow_create_rules() {
    let mut s = E::new();
    let (maker, b) = (s.maker, s.b);
    exit(&s.create_raw(b"x", 300, 1, &b, 200, 0, &user(5)).1, 2);
    exit(&s.create_raw(b"x", 0, 1, &b, 200, 0, &maker).1, 9);
    exit(&s.create_raw(b"x", 300, 1, &b, 0, 0, &maker).1, 9);
    exit(&s.create_raw(b"x", 300, 0, &b, 200, 0, &maker).1, 9);
    exit(&s.create_raw(b"x", 300, 1, &NONE, 200, 0, &maker).1, 9);
    exit(&s.create_raw(b"x", 300, 2, &NONE, 200, 0, &maker).1, 9);
    exit(&s.create_raw(b"x", 300, 1, &b, 200, 10, &maker).1, 9);
    exit(&s.create_raw(b"x", 1_001, 1, &b, 200, 0, &maker).1, 5);
    let o = s.offer_of(b"x");
    assert!(s.sb.account(&o.id).is_none() && s.sb.account(&o.holder).is_none());
}

#[test]
fn escrow_precreated_or_funded_holder() {
    let mut s = E::new();
    let o = s.offer_of(b"x");
    let a = s.a;
    s.open(a, &o.id);
    let maker = s.maker;
    let (o, rep) = s.create_raw(b"x", 300, 0, &NONE, 50_000, 0, &maker);
    ok(&rep);
    assert_eq!(rep.appended, vec![(maker, holder_min())]);
    assert_eq!(s.sb.account(&o.id).unwrap().balance, offer_min());
    let ta = s.open(a, &s.taker.0.clone());
    exit(&s.take(&o, ta, vec![], Some(49_999)), 5);

    let mut s = E::new();
    let o = s.offer_of(b"x");
    s.sb.airdrop(o.holder, 3);
    let o2 = s.create(b"x", 300, 1, 200, 0);
    assert_eq!(o2.holder, o.holder);
    let h = s.sb.account(&o.holder).unwrap();
    assert_eq!((h.owner, h.balance), (s.t, holder_min() + 3));
}

#[test]
fn escrow_extra_tokens_in_holder_do_not_lock_it() {
    let mut s = E::new();
    let o = s.create(b"x", 300, 1, 200, 0);
    let (a, eve) = (s.a, user(5));
    let ea = s.open(a, &eve.0);
    s.mint(a, ea, 7);
    ok(&s.sb.call(&call(s.t, vec![w(ea), w(o.holder)], Ix::op(3).u64(7).0, None), &[eve]));
    let (taker, maker) = (s.taker.0, s.maker.0);
    let (ta, tb, mb) = (s.open(a, &taker), s.acct(&s.b, &taker), s.open(s.b, &maker));
    let rep = s.take(&o, ta, vec![w(tb), w(mb)], None);
    ok(&rep);
    assert_eq!(s.amount(&ta), 307);
    assert!(s.sb.account(&o.holder).is_none());
}

#[test]
fn escrow_attacks() {
    let mut s = E::new();
    let o = s.create(b"x", 300, 1, 200, 0);
    let (taker, maker) = (s.taker.0, s.maker.0);
    let (a, b) = (s.a, s.b);
    let (ta, tb, mb) = (s.open(a, &taker), s.acct(&b, &taker), s.open(b, &maker));
    let snap = |s: &E| (s.sb.account(&o.id).cloned(), s.sb.account(&o.holder).cloned(), s.sb.account(&tb).cloned());
    let before = snap(&s);
    let tb2 = s.open(b, &user(6).0);
    exit(&s.take(&o, ta, vec![w(tb), w(tb2)], None), 3);
    let ma = s.acct(&a, &maker);
    exit(&s.take(&o, ta, vec![w(tb), w(ma)], None), 3);
    let bad = Offer { id: o.id, holder: ma, give: o.give, want: o.want };
    exit(&s.take(&bad, ta, vec![w(tb), w(mb)], None), 3);
    let t2 = s.sb.deploy(&standard("brc1")).unwrap();
    let rep = s.sb.call(&call(s.e, vec![w(o.id), r(t2), w(o.holder), w(ta), w(tb), w(mb)], Ix::op(1).u64(o.give).u64(o.want).0, None), &[s.taker]);
    exit(&rep, 3);
    let noop = s.sb.deploy(&bombyx_contract_tests::example("noop")).unwrap();
    let rep = s.sb.call(&call(s.e, vec![w(o.id), r(noop), w(o.holder), w(ta), w(tb), w(mb)], Ix::op(1).u64(o.give).u64(o.want).0, None), &[s.taker]);
    exit(&rep, 3);
    let rep = s.sb.call(&call(s.e, vec![w(o.id), r(noop), w(o.holder), w(ma)], Ix::op(2).0, None), &[s.maker]);
    exit(&rep, 3);
    exit(&s.take(&o, tb2, vec![w(tb), w(mb)], None), 3);
    exit(&s.take(&o, ta, vec![w(tb)], None), 1);
    let rep = s.sb.call(&call(s.e, vec![w(o.id), r(s.t), w(o.holder), w(ta), w(tb), w(mb)], Ix::op(1).u64(o.give).u64(o.want).0, None), &[user(5)]);
    exit(&rep, 2);
    assert_eq!(snap(&s), before);
    let poor = user(6);
    let pb = s.open(b, &poor.0);
    let rep = s.sb.call(&call(s.e, vec![w(o.id), r(s.t), w(o.holder), w(ta), w(pb), w(mb)], Ix::op(1).u64(o.give).u64(o.want).0, None), &[poor]);
    exit(&rep, 5);
    assert_eq!(snap(&s), before);
}

#[test]
fn take_fails_when_the_maker_swaps_terms_under_the_same_id() {
    let mut s = E::new();
    let old = s.create(b"swap", 300, 0, 50_000, 0);
    let maker = s.maker.0;
    let ma = s.acct(&s.a.clone(), &maker);
    let m = s.maker;
    ok(&s.cancel(&old, ma, &m));
    let new = s.create(b"swap", 1, 0, 50_000, 0);
    assert_eq!((new.id, new.holder), (old.id, old.holder));
    let taker = s.taker.0;
    let ta = s.open(s.a, &taker);
    let rep = s.take(&old, ta, vec![], Some(50_000));
    exit(&rep, 100);
    assert_eq!(rep.appended, vec![(s.taker, 50_000)]);
    let mut dearer = new;
    dearer.want = 40_000;
    exit(&s.take(&dearer, ta, vec![], Some(50_000)), 100);
    let fair = Offer { want: 50_000, ..dearer };
    ok(&s.take(&fair, ta, vec![], Some(50_000)));
}

#[test]
fn escrow_refund_to_routes_bomx_and_rent_away_from_maker() {
    let mut s = E::new();
    let (maker, refund_addr) = (s.maker, user(8));
    // Zero refund_to is rejected.
    exit(&s.create_with_refund(b"bad", &NONE, 100, 0, &NONE, 50_000, 0, &maker).1, 9);

    // Pre-create holder so create() refunds excess holder_min() to refund_to (not maker).
    let pre = s.offer_of(b"pda");
    let a = s.a;
    s.open(a, &pre.id);
    let (o, rep) = s.create_with_refund(b"pda", &refund_addr.0, 200, 0, &NONE, 50_000, 0, &maker);
    ok(&rep);
    assert_eq!(rep.appended, vec![(refund_addr, holder_min())]);

    // Take routes both holder rent and offer rent + BOMX payment to refund_to.
    let ta = s.open(a, &s.taker.0.clone());
    let rep = s.take(&o, ta, vec![], Some(50_000));
    ok(&rep);
    assert_eq!(rep.appended, vec![(refund_addr, holder_min()), (refund_addr, offer_min() + 50_000)]);

    // Cancel also routes both rents to refund_to.
    let (o2, rep) = s.create_with_refund(b"pda2", &refund_addr.0, 100, 0, &NONE, 50_000, 0, &maker);
    ok(&rep);
    let ma = s.acct(&a, &maker.0);
    let rep = s.cancel(&o2, ma, &maker);
    ok(&rep);
    assert_eq!(rep.appended, vec![(refund_addr, holder_min()), (refund_addr, offer_min())]);
}

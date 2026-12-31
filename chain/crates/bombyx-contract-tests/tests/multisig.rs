#![allow(clippy::unwrap_used)]

use bombyx_contract_tests::{Address, Failure, Hash32, Ix, Report, Sandbox, call, events, min_balance, pda_of, r, standard, user, w};

const PROP_LEN: usize = 219;
const NONE: Hash32 = Hash32([0; 32]);

fn ok(rep: &Report) {
    assert!(rep.ok(), "call failed: {:?} logs {:?}", rep.failure, rep.logs);
}

fn exit(rep: &Report, code: i32) {
    assert_eq!(rep.failure, Some(Failure::Exit(code)), "logs {:?}", rep.logs);
}

fn vault_len(n: usize) -> usize {
    84 + 32 * n
}

fn members_raw(m: &[Address]) -> [u8; 256] {
    let mut b = [0u8; 256];
    for (i, a) in m.iter().enumerate() {
        b[32 * i..32 * i + 32].copy_from_slice(a.0.as_bytes());
    }
    b
}

struct M {
    sb: Sandbox,
    p: Hash32,
    v: Hash32,
    m: Vec<Address>,
}

impl M {
    fn new(threshold: u8, n: u8) -> Self {
        let mut sb = Sandbox::new();
        sb.env.height = 10;
        let p = sb.deploy(&standard("multisig")).unwrap();
        let m: Vec<Address> = (1..=n).map(user).collect();
        let mut s = Self { sb, p, v: NONE, m };
        s.v = s.create(b"ops", threshold).unwrap();
        ok(&s.sb.call(&call(s.p, vec![w(s.v)], Ix::op(1).0, Some((0, 1_000_000))), &[user(9)]));
        s
    }

    fn vault_id(&self, creator: &Address, tag: &[u8]) -> Hash32 {
        let a = creator.0.as_bytes();
        pda_of(&self.p, &[b"msig", a, tag])
    }

    fn create(&mut self, tag: &[u8], threshold: u8) -> Result<Hash32, Report> {
        let v = self.vault_id(&self.m[0], tag);
        let n = self.m.len();
        let ix = Ix::op(0).short(tag).u8(threshold).u8(u8::try_from(n).unwrap()).raw(&members_raw(&self.m));
        let rep = self.sb.call(&call(self.p, vec![w(v)], ix.0, Some((0, min_balance(vault_len(n))))), &[self.m[0]]);
        if rep.ok() { Ok(v) } else { Err(rep) }
    }

    fn seq(&self, v: &Hash32) -> u64 {
        let d = &self.sb.account(v).unwrap().data;
        u64::from_le_bytes(d[3..11].try_into().unwrap())
    }

    fn prop_id(&self, v: &Hash32, seq: u64) -> Hash32 {
        let a = v.as_bytes();
        pda_of(&self.p, &[b"prop", a, &seq.to_le_bytes()])
    }

    #[allow(clippy::too_many_arguments)]
    fn propose_with_refund(&mut self, v: Hash32, who: &Address, refund_to: &Hash32, action: u8, program: &Hash32, from: &Hash32, to: &Hash32, amount: u64, expiry: u64) -> (Hash32, Report) {
        let prop = self.prop_id(&v, self.seq(&v));
        let ix = Ix::op(2).id(&who.0).id(refund_to).u8(action).id(program).id(from).id(to).u64(amount).u64(expiry);
        let rep = self.sb.call(&call(self.p, vec![w(v), w(prop)], ix.0, Some((1, min_balance(PROP_LEN)))), &[*who]);
        (prop, rep)
    }

    #[allow(clippy::too_many_arguments)]
    fn propose_full(&mut self, v: Hash32, who: &Address, action: u8, program: &Hash32, from: &Hash32, to: &Hash32, amount: u64, expiry: u64) -> (Hash32, Report) {
        self.propose_with_refund(v, who, &who.0, action, program, from, to, amount, expiry)
    }

    fn propose_withdraw(&mut self, amount: u64) -> Hash32 {
        let (prop, rep) = self.propose_full(self.v, &self.m[0].clone(), 0, &NONE, &NONE, &user(7).0, amount, 100);
        ok(&rep);
        prop
    }

    fn vote(&mut self, op: u8, prop: Hash32, who: &Address) -> Report {
        self.sb.call(&call(self.p, vec![r(self.v), w(prop)], Ix::op(op).id(&who.0).0, None), &[*who])
    }

    fn execute(&mut self, prop: Hash32, extra: Vec<bombyx_contract_tests::AccountMeta>) -> Report {
        let mut accs = vec![w(self.v), w(prop)];
        accs.extend(extra);
        self.sb.call(&call(self.p, accs, Ix::op(5).0, None), &[user(9)])
    }

    fn cancel(&mut self, prop: Hash32, who: &Address) -> Report {
        self.sb.call(&call(self.p, vec![r(self.v), w(prop)], Ix::op(6).0, None), &[*who])
    }

    fn config(&mut self, who: &Address, from: &Hash32, to: &Hash32, threshold: u64) -> (Hash32, Report) {
        self.propose_full(self.v, who, 2, &NONE, from, to, threshold, 100)
    }

    fn members(&self) -> (u8, Vec<Hash32>) {
        let d = &self.sb.account(&self.v).unwrap().data;
        let n = usize::from(d[2]);
        assert_eq!(d.len(), vault_len(n));
        (d[1], (0..n).map(|i| Hash32(d[84 + 32 * i..116 + 32 * i].try_into().unwrap())).collect())
    }

    fn balance(&self, id: &Hash32) -> u64 {
        self.sb.account(id).unwrap().balance
    }
}

#[test]
fn multisig_is_valid_and_small() {
    let code = standard("multisig");
    bombyx_vm::validate_code(&code).unwrap();
    assert!(code.len() < 24 * 1024, "{} bytes", code.len());
}

#[test]
fn multisig_withdraw_flow_2_of_3() {
    let mut s = M::new(2, 3);
    let d = s.sb.account(&s.v).unwrap().data.clone();
    assert_eq!((d.len(), d[0], d[1], d[2], d[11], &d[12..15]), (vault_len(3), b'V', 2, 3, 3, b"ops".as_slice()));
    let vb = s.balance(&s.v);
    assert_eq!(vb, min_balance(vault_len(3)) + 1_000_000);

    let prop = s.propose_withdraw(300_000);
    assert_eq!(s.seq(&s.v), 1);
    let pd = s.sb.account(&prop).unwrap().data.clone();
    assert_eq!((pd[0], pd[113], pd[114]), (b'P', 0b001, 0));
    exit(&s.execute(prop, vec![]), 103);
    let m1 = s.m[1];
    let rep = s.vote(3, prop, &m1);
    ok(&rep);
    let mut want = s.v.as_bytes().to_vec();
    want.extend_from_slice(&0u64.to_le_bytes());
    want.extend_from_slice(m1.0.as_bytes());
    want.push(2);
    assert_eq!(events(&rep, "approved"), vec![want.as_slice()]);

    let rep = s.execute(prop, vec![]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(user(7), 300_000), (s.m[0], min_balance(PROP_LEN))]);
    assert_eq!(events(&rep, "executed").len(), 1);
    assert!(s.sb.account(&prop).is_none());
    assert_eq!(s.balance(&s.v), vb - 300_000);
    exit(&s.execute(prop, vec![]), 3);
    assert_ne!(s.propose_withdraw(1), prop);
}

#[test]
fn multisig_votes_and_timing() {
    let mut s = M::new(2, 3);
    let (m0, m1, m2, eve) = (s.m[0], s.m[1], s.m[2], user(5));
    let prop = s.propose_withdraw(1_000);
    exit(&s.vote(3, prop, &eve), 100);
    exit(&s.vote(3, prop, &m0), 101);
    exit(&s.vote(4, prop, &m1), 102);
    exit(&s.sb.call(&call(s.p, vec![r(s.v), w(prop)], Ix::op(3).id(&m1.0).0, None), &[eve]), 2);
    ok(&s.vote(3, prop, &m1));
    let rep = s.vote(4, prop, &m1);
    ok(&rep);
    assert_eq!(*events(&rep, "unapprov")[0].last().unwrap(), 1);
    exit(&s.execute(prop, vec![]), 103);
    ok(&s.vote(3, prop, &m2));
    assert_eq!(s.sb.account(&prop).unwrap().data[113], 0b101);

    s.sb.env.height = 101;
    exit(&s.vote(3, prop, &m1), 8);
    exit(&s.execute(prop, vec![]), 8);
    s.sb.env.height = 100;
    let snap = s.sb.account(&prop).cloned();
    exit(&s.cancel(prop, &m1), 2);
    assert_eq!(s.sb.account(&prop).cloned(), snap);
    s.sb.env.height = 101;
    let rep = s.cancel(prop, &eve);
    ok(&rep);
    assert_eq!(rep.appended, vec![(m0, min_balance(PROP_LEN))]);
    assert!(s.sb.account(&prop).is_none());
    s.sb.env.height = 10;
    let p2 = s.propose_withdraw(1);
    ok(&s.cancel(p2, &m0));
}

#[test]
fn multisig_propose_rules() {
    let mut s = M::new(2, 3);
    let (m0, eve, to) = (s.m[0], user(5), user(7).0);
    let v = s.v;
    let p = Hash32([3; 32]);
    let bad = |s: &mut M, who: &Address, action, prog: &Hash32, from: &Hash32, to: &Hash32, amount, expiry| {
        s.propose_full(v, who, action, prog, from, to, amount, expiry).1
    };
    exit(&bad(&mut s, &eve, 0, &NONE, &NONE, &to, 1, 100), 100);
    exit(&bad(&mut s, &m0, 3, &NONE, &NONE, &to, 1, 100), 9);
    exit(&bad(&mut s, &m0, 0, &p, &NONE, &to, 1, 100), 9);
    exit(&bad(&mut s, &m0, 1, &NONE, &p, &to, 1, 100), 9);
    exit(&bad(&mut s, &m0, 0, &NONE, &NONE, &NONE, 1, 100), 9);
    exit(&bad(&mut s, &m0, 0, &NONE, &NONE, &to, 0, 100), 9);
    exit(&bad(&mut s, &m0, 0, &NONE, &NONE, &to, 1, 10), 9);
    exit(&s.propose_with_refund(v, &m0, &NONE, 0, &NONE, &NONE, &to, 1, 100).1, 9);
    assert_eq!(s.seq(&v), 0);
    let wrong = s.prop_id(&v, 5);
    let ix = Ix::op(2).id(&m0.0).id(&m0.0).u8(0).id(&NONE).id(&NONE).id(&to).u64(1).u64(100);
    let rep = s.sb.call(&call(s.p, vec![w(v), w(wrong)], ix.0, Some((1, min_balance(PROP_LEN)))), &[m0]);
    assert!(matches!(rep.failure, Some(Failure::Access(_))), "{:?}", rep.failure);
    assert_eq!(s.seq(&v), 0);
}

#[test]
fn multisig_create_rules() {
    let mut s = M::new(1, 3);
    let m = s.m.clone();
    let try_create = |s: &mut M, members: &[u8; 256], n: u8, t: u8, signer: &Address| {
        let v = s.vault_id(&m[0], b"x");
        let ix = Ix::op(0).short(b"x").u8(t).u8(n).raw(members);
        s.sb.call(&call(s.p, vec![w(v)], ix.0, Some((0, min_balance(vault_len(usize::from(n.min(8))))))), &[*signer])
    };
    let raw = members_raw(&m);
    exit(&try_create(&mut s, &raw, 3, 0, &m[0]), 9);
    exit(&try_create(&mut s, &raw, 3, 4, &m[0]), 9);
    exit(&try_create(&mut s, &raw, 0, 0, &m[0]), 9);
    exit(&try_create(&mut s, &raw, 9, 1, &m[0]), 9);
    exit(&try_create(&mut s, &raw, 2, 1, &m[0]), 9);
    exit(&try_create(&mut s, &members_raw(&[m[0], m[1], m[0]]), 3, 1, &m[0]), 9);
    exit(&try_create(&mut s, &members_raw(&[m[0], Address(NONE), m[1]]), 3, 1, &m[0]), 9);
    exit(&try_create(&mut s, &raw, 3, 2, &m[1]), 2);
    ok(&try_create(&mut s, &raw, 3, 3, &m[0]));
    let eight: Vec<Address> = (1..=8).map(user).collect();
    let mut s8 = M { sb: Sandbox::new(), p: NONE, v: NONE, m: eight };
    s8.sb.env.height = 10;
    s8.p = s8.sb.deploy(&standard("multisig")).unwrap();
    s8.v = s8.create(b"big", 8).unwrap();
    ok(&s8.sb.call(&call(s8.p, vec![w(s8.v)], Ix::op(1).0, Some((0, 10_000))), &[user(9)]));
    let prop = s8.propose_withdraw(5_000);
    for i in 1..7 {
        let mi = s8.m[i];
        ok(&s8.vote(3, prop, &mi));
    }
    exit(&s8.execute(prop, vec![]), 103);
    let m7 = s8.m[7];
    ok(&s8.vote(3, prop, &m7));
    assert_eq!(s8.sb.account(&prop).unwrap().data[113], 0xff);
    ok(&s8.execute(prop, vec![]));
}

#[test]
fn multisig_threshold_1_and_reserve() {
    let mut s = M::new(1, 2);
    let prop = s.propose_withdraw(10);
    ok(&s.execute(prop, vec![]));
    let all = s.balance(&s.v) - min_balance(vault_len(2)) + 1;
    let prop = s.propose_withdraw(all);
    let before = s.sb.account(&s.v).cloned();
    let rep = s.execute(prop, vec![]);
    assert!(matches!(rep.failure, Some(Failure::BelowMinBalance(_))), "{:?}", rep.failure);
    assert_eq!(s.sb.account(&s.v).cloned(), before);
    assert!(s.sb.account(&prop).is_some());
}

#[test]
fn multisig_cross_vault_proposal_is_rejected() {
    let mut s = M::new(1, 2);
    let other = s.create(b"other", 1).unwrap();
    let m0 = s.m[0];
    let (p2, rep) = s.propose_full(other, &m0, 0, &NONE, &NONE, &user(7).0, 1, 100);
    ok(&rep);
    exit(&s.execute(p2, vec![]), 3);
    exit(&s.vote(4, p2, &m0), 3);
    exit(&s.cancel(p2, &m0), 3);
}

#[test]
fn multisig_brc1_transfer_action() {
    let mut s = M::new(2, 2);
    let (m0, m1) = (s.m[0], s.m[1]);
    let t = s.sb.deploy(&standard("brc1")).unwrap();
    let auth = user(1);
    let a1 = auth.0.as_bytes();
    let mint = pda_of(&t, &[b"mint", a1, b"SILK"]);
    ok(&s.sb.call(&call(t, vec![w(mint)], Ix::op(0).short(b"SILK").id(&auth.0).u8(0).0, Some((0, min_balance(58)))), &[auth]));
    let acct = |owner: &Hash32| {
        let x1 = mint.as_bytes();
        let o1 = owner.as_bytes();
        pda_of(&t, &[b"acct", x1, o1])
    };
    let open = |s: &mut M, owner: &Hash32| {
        let id = acct(owner);
        ok(&s.sb.call(&call(t, vec![r(mint), w(id)], Ix::op(1).id(owner).0, Some((1, min_balance(105)))), &[user(9)]));
        id
    };
    let new = user(3);
    let (cfg, rep) = s.config(&m0, &m0.0, &new.0, 2);
    ok(&rep);
    ok(&s.vote(3, cfg, &m1));
    ok(&s.execute(cfg, vec![]));
    assert_eq!(s.members().1, vec![new.0, m1.0]);
    let m0 = new;
    let v = s.v;
    let (vt, dst, alt) = (open(&mut s, &v), open(&mut s, &user(7).0), open(&mut s, &user(8).0));
    ok(&s.sb.call(&call(t, vec![w(mint), w(vt)], Ix::op(2).u64(500).0, None), &[auth]));
    let amt = |s: &M, id: &Hash32| u64::from_le_bytes(s.sb.account(id).unwrap().data[65..73].try_into().unwrap());

    exit(&s.sb.call(&call(t, vec![w(vt), w(dst)], Ix::op(3).u64(1).0, None), &[m0, m1]), 2);

    let (prop, rep) = s.propose_full(v, &m0, 1, &t, &vt, &dst, 200, 100);
    ok(&rep);
    ok(&s.vote(3, prop, &m1));
    exit(&s.execute(prop, vec![r(t), w(vt), w(alt)]), 3);
    exit(&s.execute(prop, vec![r(t), w(alt), w(dst)]), 3);
    let t2 = s.sb.deploy(&standard("brc1")).unwrap();
    exit(&s.execute(prop, vec![r(t2), w(vt), w(dst)]), 3);
    exit(&s.execute(prop, vec![r(t), w(vt)]), 1);
    assert_eq!((amt(&s, &vt), amt(&s, &dst)), (500, 0));
    let rep = s.execute(prop, vec![r(t), w(vt), w(dst)]);
    ok(&rep);
    assert_eq!((amt(&s, &vt), amt(&s, &dst)), (300, 200));
    assert_eq!(events(&rep, "transfer").len(), 1);
    assert_eq!(rep.appended, vec![(m0, min_balance(PROP_LEN))]);
}

#[test]
fn multisig_config_changes_members_and_voids_pending() {
    let mut s = M::new(2, 3);
    let (m0, m1, m2, eve, newer) = (s.m[0], s.m[1], s.m[2], user(5), user(4));
    let pending = s.propose_withdraw(1_000);
    ok(&s.vote(3, pending, &m1));

    let (cfg, rep) = s.config(&m0, &m2.0, &newer.0, 2);
    ok(&rep);
    ok(&s.vote(3, cfg, &m1));
    let rep = s.execute(cfg, vec![]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(m0, min_balance(PROP_LEN))]);
    assert_eq!(s.members(), (2, vec![m0.0, m1.0, newer.0]));

    exit(&s.vote(3, pending, &newer), 104);
    exit(&s.vote(4, pending, &m1), 104);
    exit(&s.execute(pending, vec![]), 104);
    ok(&s.cancel(pending, &eve));

    let p = s.propose_withdraw(1_000);
    exit(&s.vote(3, p, &m2), 100);
    ok(&s.vote(3, p, &newer));
    ok(&s.execute(p, vec![]));

    let (cfg, rep) = s.config(&m1, &NONE, &eve.0, 3);
    ok(&rep);
    ok(&s.vote(3, cfg, &newer));
    ok(&s.execute(cfg, vec![]));
    assert_eq!(s.members(), (3, vec![m0.0, m1.0, newer.0, eve.0]));

    let (cfg, rep) = s.config(&eve, &m0.0, &NONE, 2);
    ok(&rep);
    ok(&s.vote(3, cfg, &m1));
    ok(&s.vote(3, cfg, &newer));
    ok(&s.execute(cfg, vec![]));
    assert_eq!(s.members(), (2, vec![eve.0, m1.0, newer.0]));
    let (p, rep) = s.propose_full(s.v, &eve, 0, &NONE, &NONE, &user(7).0, 5, 100);
    ok(&rep);
    ok(&s.vote(3, p, &m1));
    assert_eq!(s.execute(p, vec![]).appended[0], (user(7), 5));
}

#[test]
fn multisig_config_rules() {
    let mut s = M::new(1, 2);
    let (m0, m1, x) = (s.m[0], s.m[1], user(5));
    let v = s.v;
    exit(&s.config(&m0, &NONE, &NONE, 1).1, 9);
    exit(&s.config(&m0, &x.0, &NONE, 1).1, 100);
    exit(&s.config(&m0, &NONE, &m1.0, 1).1, 9);
    exit(&s.config(&m0, &NONE, &x.0, 0).1, 9);
    exit(&s.config(&m0, &NONE, &x.0, 4).1, 9);
    exit(&s.config(&m0, &m1.0, &NONE, 2).1, 9);
    exit(&s.propose_full(v, &m0, 2, &Hash32([3; 32]), &NONE, &x.0, 1, 100).1, 9);
    assert_eq!(s.seq(&v), 0);

    let (cfg, rep) = s.config(&m0, &m1.0, &NONE, 1);
    ok(&rep);
    ok(&s.execute(cfg, vec![]));
    assert_eq!(s.members(), (1, vec![m0.0]));
    exit(&s.config(&m0, &m0.0, &NONE, 1).1, 9);

    let mut s8 = M::new(1, 8);
    let m = s8.m[0];
    exit(&s8.config(&m, &NONE, &user(20).0, 1).1, 9);
}

#[test]
fn multisig_refund_to_routes_proposal_rent() {
    let mut s = M::new(1, 2);
    let (m0, refund) = (s.m[0], user(8));
    let v = s.v;
    let (p1, rep) = s.propose_with_refund(v, &m0, &refund.0, 0, &NONE, &NONE, &user(7).0, 100, 100);
    ok(&rep);
    let rep = s.execute(p1, vec![]);
    ok(&rep);
    assert_eq!(rep.appended, vec![(user(7), 100), (refund, min_balance(PROP_LEN))]);

    let (p2, rep) = s.propose_with_refund(v, &m0, &refund.0, 0, &NONE, &NONE, &user(7).0, 100, 100);
    ok(&rep);
    let rep = s.cancel(p2, &m0);
    ok(&rep);
    assert_eq!(rep.appended, vec![(refund, min_balance(PROP_LEN))]);
}

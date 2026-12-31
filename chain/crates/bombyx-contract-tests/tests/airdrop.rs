#![allow(clippy::unwrap_used)]

use bombyx_contract_tests::{Address, Failure, Hash32, Ix, Report, Sandbox, call, events, min_balance, pda_of, r, standard, user, w};
use bombyx_primitives::{TaggedHasher, domain};

const DROP_LEN: usize = 134;
const PAGE: usize = 512;

fn ok(rep: &Report) {
    assert!(rep.ok(), "call failed: {:?} logs {:?}", rep.failure, rep.logs);
}

fn h(dom: &[u8], data: &[u8]) -> [u8; 48] {
    let mut t = TaggedHasher::new(domain::CONTRACT_HASH);
    t.update(&[u8::try_from(dom.len()).unwrap()]).update(dom).update(data);
    *t.finalize().as_bytes()
}

fn leaf(i: u32, a: &Address, amount: u64) -> [u8; 48] {
    h(b"bombyx/airdrop/leaf", &[&i.to_le_bytes()[..], a.0.as_bytes(), &amount.to_le_bytes()].concat())
}

struct Tree {
    levels: Vec<Vec<[u8; 48]>>,
}

impl Tree {
    fn new(leaves: Vec<[u8; 48]>) -> Self {
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let cur = levels.last().unwrap();
            let next = cur.chunks(2).map(|p| h(b"bombyx/airdrop/node", &[p[0], *p.get(1).unwrap_or(&[0; 48])].concat())).collect();
            levels.push(next);
        }
        Self { levels }
    }

    fn root(&self) -> [u8; 48] {
        self.levels.last().unwrap()[0]
    }

    fn proof(&self, i: usize) -> Vec<u8> {
        let mut p = vec![0u8; 48 * 24];
        for (d, level) in self.levels[..self.levels.len() - 1].iter().enumerate() {
            let sib = level.get((i >> d) ^ 1).copied().unwrap_or([0; 48]);
            p[48 * d..48 * d + 48].copy_from_slice(&sib);
        }
        p
    }
}

struct D {
    sb: Sandbox,
    p: Hash32,
    drop: Hash32,
    auth: Address,
    claims: Vec<(Address, u64)>,
    tree: Tree,
}

impl D {
    fn new(n: u32, expiry: u64) -> Self {
        Self::funded(n, expiry, 0)
    }

    fn funded(n: u32, expiry: u64, short: u64) -> Self {
        let mut sb = Sandbox::new();
        sb.env.mining_height = 10;
        let p = sb.deploy(&standard("airdrop")).unwrap();
        let auth = user(1);
        let claims: Vec<(Address, u64)> = (0..n).map(|i| (user(u8::try_from(20 + i).unwrap()), 1_000 * u64::from(i + 1))).collect();
        let tree = Tree::new(claims.iter().enumerate().map(|(i, (a, v))| leaf(u32::try_from(i).unwrap(), a, *v)).collect());
        let drop = pda_of(&p, &[b"drop", auth.0.as_bytes(), b"genesis"]);
        let total: u64 = claims.iter().map(|c| c.1).sum();
        let ix = Ix::op(0).short(b"genesis").id(&auth.0).raw(&tree.root()).u32(n).u64(expiry);
        let mut d = Self { sb, p, drop, auth, claims, tree };
        ok(&d.sb.call(&call(p, vec![w(drop)], ix.0, Some((0, min_balance(DROP_LEN) + total - short))), &[auth]));
        d
    }

    fn bits(&self, page: u32) -> Hash32 {
        pda_of(&self.p, &[b"bits", self.drop.as_bytes(), &self.tree.root()[..32], &page.to_le_bytes()])
    }

    fn claim_as(&mut self, i: usize, a: Address, amount: u64, deposit: bool) -> Report {
        let ix = Ix::op(2).u32(u32::try_from(i).unwrap()).id(&a.0).u64(amount).raw(&self.tree.proof(i));
        let dep = deposit.then_some((1, min_balance(PAGE)));
        self.sb.call(&call(self.p, vec![w(self.drop), w(self.bits(0))], ix.0, dep), &[user(99)])
    }

    fn claim(&mut self, i: usize, deposit: bool) -> Report {
        let (a, v) = self.claims[i];
        self.claim_as(i, a, v, deposit)
    }
}

#[test]
fn claims_pay_once_against_the_root() {
    let mut d = D::new(5, 50);
    let rep = d.claim(2, true);
    ok(&rep);
    assert_eq!(rep.appended, vec![d.claims[2]]);
    assert_eq!(d.claim(2, false).failure, Some(Failure::Exit(101)));
    let (a, v) = d.claims[3];
    assert_eq!(d.claim_as(3, a, v + 1, false).failure, Some(Failure::Exit(100)));
    assert_eq!(d.claim_as(3, user(77), v, false).failure, Some(Failure::Exit(100)));
    assert_eq!(d.claim_as(1, a, v, false).failure, Some(Failure::Exit(100)));
    ok(&d.claim(3, false));
    ok(&d.claim(4, false));
    ok(&d.claim(0, false));
    let bits = d.sb.account(&d.bits(0)).unwrap();
    assert_eq!((bits.data.len(), bits.data[0]), (PAGE, 0b11101));
    assert!(!d.claim_as(5, a, v, false).ok());
}

#[test]
fn single_leaf_and_unfunded_claims() {
    let mut d = D::new(1, 50);
    ok(&d.claim(0, true));
    let mut d = D::new(3, 50);
    assert!(!d.claim(0, false).ok(), "first claim in a page must fund the page");
    let mut d = D::funded(3, 50, 1);
    ok(&d.claim(0, true));
    ok(&d.claim(1, false));
    assert!(!d.claim(2, false).ok(), "drop may not dip into its storage deposit");
}

#[test]
fn authority_closes_only_after_expiry() {
    let mut d = D::new(4, 50);
    ok(&d.claim(1, true));
    let close = |d: &mut D, who: Address| d.sb.call(&call(d.p, vec![w(d.drop)], Ix::op(3).id(&user(8).0).0, None), &[who]);
    let auth = d.auth;
    assert!(!close(&mut d, auth).ok());
    d.sb.env.mining_height = 51;
    assert!(!close(&mut d, user(2)).ok());
    let left = d.sb.account(&d.drop).unwrap().balance;
    let rep = close(&mut d, auth);
    ok(&rep);
    assert_eq!(rep.appended, vec![(user(8), left)]);
    assert!(d.sb.account(&d.drop).is_none());
}

#[test]
fn close_bits_reclaims_page_rent_after_expiry() {
    let mut d = D::new(4, 50);
    ok(&d.claim(1, true));
    let auth = d.auth;
    let bits = d.bits(0);
    let close_bits = |d: &mut D, page: u32, to: Hash32, who: Address| {
        d.sb.call(&call(d.p, vec![r(d.drop), w(bits)], Ix::op(4).u32(page).id(&to).0, None), &[who])
    };
    // Rejected before expiry.
    assert_eq!(close_bits(&mut d, 0, user(8).0, auth).failure, Some(Failure::Exit(8)));
    d.sb.env.mining_height = 51;
    // Non-authority and zero recipient rejected.
    assert_eq!(close_bits(&mut d, 0, user(8).0, user(2)).failure, Some(Failure::Exit(2)));
    assert_eq!(close_bits(&mut d, 0, Hash32([0; 32]), auth).failure, Some(Failure::Exit(9)));
    assert_eq!(d.sb.call(&call(d.p, vec![w(d.drop)], Ix::op(3).id(&Hash32([0; 32])).0, None), &[auth]).failure, Some(Failure::Exit(9)));
    // Authority reclaims bitmap page rent and deletes the bits PDA.
    let rep = close_bits(&mut d, 0, user(8).0, auth);
    ok(&rep);
    assert_eq!(rep.appended, vec![(user(8), min_balance(PAGE))]);
    assert!(d.sb.account(&bits).is_none());
    assert_eq!(events(&rep, "reclaim").len(), 1);
    // Reclaiming an already-closed page fails.
    assert_eq!(close_bits(&mut d, 0, user(8).0, auth).failure, Some(Failure::Exit(3)));
}

#[test]
fn claim_rejected_after_expiry_and_after_close_bits() {
    let mut d = D::new(4, 50);
    let auth = d.auth;
    let bits = d.bits(0);
    ok(&d.claim(3, true)); // paid 4000
    d.sb.env.mining_height = 51;
    // Post-expiry claim must fail with BAD_TIMING (8), both before and after close_bits.
    assert_eq!(d.claim(3, false).failure, Some(Failure::Exit(8)));
    assert_eq!(d.claim(2, false).failure, Some(Failure::Exit(8)));
    ok(&d.sb.call(&call(d.p, vec![r(d.drop), w(bits)], Ix::op(4).u32(0).id(&user(8).0).0, None), &[auth]));
    assert_eq!(d.claim(3, true).failure, Some(Failure::Exit(8)));
    assert_eq!(d.claim(2, true).failure, Some(Failure::Exit(8)));
}

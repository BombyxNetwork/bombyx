#![allow(clippy::unwrap_used)]

use bombyx_contract_tests::{Address, Hash32, Ix, Report, Sandbox, call, min_balance, pda_of, r, standard, user, w};

const VAULT_LEN: usize = 17;
const MINT_LEN: usize = 42;
const ACCT_LEN: usize = 77;
const META_LEN: usize = 310;

fn ok(rep: &Report) {
    assert!(rep.ok(), "call failed: {:?} logs {:?}", rep.failure, rep.logs);
}

struct W {
    sb: Sandbox,
    brc1: Hash32,
    p: Hash32,
    vault: Hash32,
    mint: Hash32,
}

impl W {
    fn new() -> Self {
        let mut sb = Sandbox::new();
        let brc1 = sb.deploy_at(bombyx_vm::system_program_id("brc1"), &standard("brc1"), None).unwrap();
        let p = sb.deploy(&standard("wbomx")).unwrap();
        let vault = pda_of(&p, &[b"vault"]);
        let auth = pda_of(&p, &[b"auth"]);
        let mint = pda_of(&brc1, &[b"mint", auth.as_bytes(), b"wbomx"]);
        let meta = pda_of(&brc1, &[b"meta", mint.as_bytes()]);
        let mut t = Self { sb, brc1, p, vault, mint };
        let dep = min_balance(VAULT_LEN) + min_balance(MINT_LEN) + min_balance(META_LEN);
        ok(&t.sb.call(&call(p, vec![w(vault), w(mint), w(meta), r(brc1)], vec![0], Some((0, dep))), &[user(9)]));
        assert!(!t.sb.call(&call(p, vec![w(vault), w(mint), w(meta), r(brc1)], vec![0], Some((0, dep))), &[user(9)]).ok());
        let m = t.sb.account(&meta).unwrap();
        assert!(m.data.windows(12).any(|x| x == b"Wrapped BOMX"));
        t
    }

    fn open(&mut self, owner: &Address) -> Hash32 {
        let id = pda_of(&self.brc1, &[b"acct", self.mint.as_bytes(), owner.0.as_bytes()]);
        ok(&self.sb.call(&call(self.brc1, vec![r(self.mint), w(id)], Ix::op(1).id(&owner.0).0, Some((1, min_balance(ACCT_LEN)))), &[user(9)]));
        id
    }

    fn wrap(&mut self, to: Hash32, amount: u64, brc1: Hash32) -> Report {
        self.wrap_with_deposit(to, amount, (amount > 0).then_some(amount), brc1)
    }

    fn wrap_with_deposit(&mut self, to: Hash32, amount: u64, deposit: Option<u64>, brc1: Hash32) -> Report {
        self.sb.call(&call(self.p, vec![w(self.vault), w(self.mint), w(to), r(brc1)], Ix::op(1).u64(amount).0, deposit.map(|d| (0, d))), &[user(9)])
    }

    fn unwrap(&mut self, from: Hash32, amount: u64, to: &Address, signer: Address) -> Report {
        let ix = Ix::op(2).u64(amount).id(&to.0);
        self.sb.call(&call(self.p, vec![w(self.vault), w(self.mint), w(from), r(self.brc1)], ix.0, None), &[signer])
    }

    fn amount(&self, acct: &Hash32) -> u64 {
        u64::from_le_bytes(self.sb.account(acct).unwrap().data[65..73].try_into().unwrap())
    }

    fn supply(&self) -> u64 {
        u64::from_le_bytes(self.sb.account(&self.mint).unwrap().data[33..41].try_into().unwrap())
    }

    fn backing(&self) -> u64 {
        let d = &self.sb.account(&self.vault).unwrap().data;
        let (backing, base) = (u64::from_le_bytes(d[1..9].try_into().unwrap()), u64::from_le_bytes(d[9..17].try_into().unwrap()));
        assert!(self.sb.account(&self.vault).unwrap().balance - base >= backing);
        assert!(backing >= self.supply());
        backing
    }
}

#[test]
fn wrap_and_unwrap_one_to_one() {
    let mut t = W::new();
    let (alice, bob) = (user(5), user(6));
    let a = t.open(&alice);
    let brc1 = t.brc1;
    ok(&t.wrap(a, 5_000, brc1));
    assert_eq!((t.amount(&a), t.supply(), t.backing()), (5_000, 5_000, 5_000));
    assert!(!t.wrap(a, 0, brc1).ok(), "nothing new to wrap");

    let rep = t.unwrap(a, 2_000, &bob, alice);
    ok(&rep);
    assert_eq!(rep.appended, vec![(bob, 2_000)]);
    assert_eq!((t.amount(&a), t.supply(), t.backing()), (3_000, 3_000, 3_000));
    assert!(!t.unwrap(a, 1_000, &bob, bob).ok(), "only the token owner can unwrap");
    assert!(!t.unwrap(a, 3_001, &bob, alice).ok());

    ok(&t.sb.call(&call(t.brc1, vec![w(t.mint), w(a)], Ix::op(4).u64(1_000).0, None), &[alice]));
    assert_eq!((t.supply(), t.backing()), (2_000, 3_000));
    ok(&t.unwrap(a, 2_000, &alice, alice));
    assert_eq!((t.amount(&a), t.supply(), t.backing()), (0, 0, 1_000));
}

#[test]
fn rejects_a_fake_token_program_and_foreign_mints() {
    let mut t = W::new();
    let a = t.open(&user(5));
    let fake = t.sb.deploy(&standard("brc1")).unwrap();
    assert!(!t.wrap(a, 5_000, fake).ok());

    let other_mint = pda_of(&t.brc1, &[b"mint", user(1).0.as_bytes(), b"wbomx"]);
    ok(&t.sb.call(&call(t.brc1, vec![w(other_mint)], Ix::op(0).short(b"wbomx").id(&user(1).0).u8(8).0, Some((0, min_balance(MINT_LEN)))), &[user(1)]));
    let other = pda_of(&t.brc1, &[b"acct", other_mint.as_bytes(), user(1).0.as_bytes()]);
    ok(&t.sb.call(&call(t.brc1, vec![r(other_mint), w(other)], Ix::op(1).id(&user(1).0).0, Some((1, min_balance(ACCT_LEN)))), &[user(9)]));
    ok(&t.sb.call(&call(t.brc1, vec![w(other_mint), w(other)], Ix::op(2).u64(9_999).0, None), &[user(1)]));
    let brc1 = t.brc1;
    ok(&t.wrap(a, 100, brc1));
    assert!(!t.unwrap(other, 100, &user(1), user(1)).ok(), "tokens of another mint cannot be unwrapped");
    let ix = Ix::op(2).u64(100).id(&user(1).0);
    assert!(!t.sb.call(&call(t.p, vec![w(t.vault), w(other_mint), w(other), r(t.brc1)], ix.0, None), &[user(1)]).ok());
    assert_eq!(t.backing(), 100);
}

#[test]
fn wrap_mints_explicit_amount_and_ignores_unrelated_surplus() {
    let mut t = W::new();
    let alice = user(5);
    let a = t.open(&alice);
    let brc1 = t.brc1;
    // Simulate stray BOMX sent directly to the vault.
    t.sb.airdrop(t.vault, 500);
    // Wrapping an explicit 1_000 mints only 1_000, not 1_500.
    ok(&t.wrap(a, 1_000, brc1));
    assert_eq!((t.amount(&a), t.supply(), t.backing()), (1_000, 1_000, 1_000));
    // Requesting more than available surplus (500 stray + 100 deposit = 600 < 1_000) fails cleanly.
    assert!(!t.wrap_with_deposit(a, 1_000, Some(100), brc1).ok());
    // Zero amount is rejected even when stray surplus exists.
    assert!(!t.wrap_with_deposit(a, 0, None, brc1).ok());
    assert_eq!((t.amount(&a), t.supply(), t.backing()), (1_000, 1_000, 1_000));
}

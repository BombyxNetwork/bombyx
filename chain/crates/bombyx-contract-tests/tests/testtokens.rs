#![allow(clippy::unwrap_used)]

use bombyx_contract_tests::{Hash32, Ix, Report, Sandbox, call, example, min_balance, pda_of, r, standard, user, w};

const MINT_LEN: usize = 42;
const ACCT_LEN: usize = 77;
const META_LEN: usize = 310;

fn ok(rep: &Report) {
    assert!(rep.ok(), "call failed: {:?} logs {:?}", rep.failure, rep.logs);
}

struct T {
    sb: Sandbox,
    brc1: Hash32,
    p: Hash32,
}

impl T {
    fn new() -> Self {
        let mut sb = Sandbox::new();
        let brc1 = sb.deploy_at(bombyx_vm::system_program_id("brc1"), &standard("brc1"), None).unwrap();
        let p = sb.deploy(&example("testtokens")).unwrap();
        Self { sb, brc1, p }
    }

    fn mint(&self, tag: &[u8]) -> Hash32 {
        pda_of(&self.brc1, &[b"mint", pda_of(&self.p, &[b"auth"]).as_bytes(), tag])
    }

    fn init(&mut self, tag: &[u8]) -> Report {
        let mint = self.mint(tag);
        let ix = Ix::op(0).short(tag).u8(6);
        self.sb.call(&call(self.p, vec![w(mint), r(self.brc1)], ix.0, Some((0, min_balance(MINT_LEN)))), &[user(9)])
    }

    fn describe(&mut self, tag: &[u8]) -> Report {
        let mint = self.mint(tag);
        let meta = pda_of(&self.brc1, &[b"meta", mint.as_bytes()]);
        let ix = Ix::op(1).short(tag);
        self.sb.call(&call(self.p, vec![r(mint), w(meta), r(self.brc1)], ix.0, Some((1, min_balance(META_LEN)))), &[user(9)])
    }

    fn acct(&self, tag: &[u8], owner: &Hash32) -> Hash32 {
        pda_of(&self.brc1, &[b"acct", self.mint(tag).as_bytes(), owner.as_bytes()])
    }

    fn drip(&mut self, tag: &[u8], owner: &Hash32, amount: u64) -> Report {
        let (mint, acct) = (self.mint(tag), self.acct(tag, owner));
        let dep = self.sb.account(&acct).is_none().then_some((1, min_balance(ACCT_LEN)));
        let ix = Ix::op(2).short(tag).id(owner).u64(amount);
        self.sb.call(&call(self.p, vec![w(mint), w(acct), r(self.brc1)], ix.0, dep), &[user(9)])
    }

    fn amount(&self, acct: &Hash32) -> u64 {
        u64::from_le_bytes(self.sb.account(acct).unwrap().data[65..73].try_into().unwrap())
    }
}

#[test]
fn drips_test_stablecoins() {
    let mut t = T::new();
    for tag in [&b"tUSDC"[..], b"tUSDT"] {
        ok(&t.init(tag));
        assert!(!t.init(tag).ok());
        ok(&t.describe(tag));
    }
    let meta = pda_of(&t.brc1, &[b"meta", t.mint(b"tUSDC").as_bytes()]);
    assert!(t.sb.account(&meta).unwrap().data.windows(5).any(|x| x == b"tUSDC"));

    let alice = user(5).0;
    ok(&t.drip(b"tUSDC", &alice, 1_000_000_000));
    ok(&t.drip(b"tUSDC", &alice, 10_000_000_000));
    ok(&t.drip(b"tUSDT", &alice, 7));
    assert_eq!(t.amount(&t.acct(b"tUSDC", &alice)), 11_000_000_000);
    assert_eq!(t.amount(&t.acct(b"tUSDT", &alice)), 7);

    assert!(!t.drip(b"tUSDC", &alice, 0).ok());
    assert!(!t.drip(b"tUSDC", &alice, 10_000_000_001).ok());
    assert!(!t.drip(b"tDAI", &alice, 1).ok(), "disallowed tag rejected");

    // Front-running non-6 decimals or spoofing unauthorized tags (e.g. BOMX) must fail.
    let fake_mint = t.mint(b"BOMX");
    let ix_spoof = Ix::op(0).short(b"BOMX").u8(6);
    assert!(!t.sb.call(&call(t.p, vec![w(fake_mint), r(t.brc1)], ix_spoof.0, Some((0, min_balance(MINT_LEN)))), &[user(9)]).ok());
    // Drip with mismatched account PDA (wrong owner) must fail even when account is already BRC-1 initialized.
    let bob = user(6).0;
    let ix_mismatch = Ix::op(2).short(b"tUSDC").id(&bob).u64(1);
    assert!(!t.sb.call(&call(t.p, vec![w(t.mint(b"tUSDC")), w(t.acct(b"tUSDC", &alice)), r(t.brc1)], ix_mismatch.0, None), &[user(9)]).ok());
}

#[test]
fn rejects_a_fake_token_program() {
    let mut t = T::new();
    ok(&t.init(b"tUSDC"));
    let fake = t.sb.deploy(&standard("brc1")).unwrap();
    let mint = t.mint(b"tUSDC");
    let ix = Ix::op(2).short(b"tUSDC").id(&user(5).0).u64(1);
    assert!(!t.sb.call(&call(t.p, vec![w(mint), w(t.acct(b"tUSDC", &user(5).0)), r(fake)], ix.0, None), &[user(9)]).ok());
}

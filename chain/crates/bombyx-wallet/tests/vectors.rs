#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use std::path::PathBuf;

use bombyx_crypto::{Address, Keypair, NetClass, SpendPolicy};
use bombyx_primitives::{Amount, Hash32, Hash48, domain, tagged_hash, tagged_hash32};
use bombyx_tx::order::{
    self, avail_msg, batch_msg, challenge_msg, checkpoint_msg, close_msg, deliver_msg, dispute_msg, receipt_msg,
    ruling_msg, start_msg,
};
use bombyx_tx::{
    AccountMeta, Authorization, BatchAuth, BondLock, CallBody, ChainId, Closing, Deposit, EscrowLock, Lock, OrderAction,
    OrderTerms, OutPoint, Party, Pending, Receipt, TimedLock, Transaction, TxIn, TxOut, Witness, sighash,
};
use bombyx_wallet::auth::{self, AuthFile, AuthRequest};
use bombyx_wallet::idl::Idl;
use serde_json::{Value, json};

const FORMAT: &str = "bombyx-vectors/1";
const NETWORKS: [&str; 3] = ["bombyx-mainnet", "bombyx-testnet", "bombyx-devnet"];
const TOKEN_IDL: &str = include_str!("../../../contracts/examples/token/token.idl.json");

fn kp(i: u8) -> Keypair {
    Keypair::from_seed(&[i; 32])
}
fn policy(k: &Keypair) -> SpendPolicy {
    SpendPolicy::MlDsa65(k.public_key().clone())
}
fn addr(k: &Keypair) -> Address {
    policy(k).address()
}
fn h(b: u8) -> Hash48 {
    Hash48([b; 48])
}
fn h32(b: u8) -> Hash32 {
    Hash32([b; 32])
}
fn amt(a: u64) -> Amount {
    Amount::from_atoms(a).unwrap()
}
fn op(b: u8, index: u16) -> OutPoint {
    OutPoint { txid: h(b), index }
}
fn devnet() -> ChainId {
    ChainId::from_network("bombyx-devnet")
}
fn det_auth(k: &Keypair, msg: &Hash48) -> Authorization {
    Authorization { policy: policy(k), signature: k.sign_deterministic(msg).unwrap() }
}
fn placeholder(k: &Keypair) -> Witness {
    bombyx_tx::placeholder_witness(k).unwrap()
}
fn sign_all(chain: &ChainId, tx: &mut Transaction, spent: &[TxOut], keys: &[&Keypair]) {
    for (i, k) in keys.iter().enumerate() {
        let m = sighash(chain, tx, spent, i).unwrap();
        tx.signed_inputs_mut()[i].witness = Witness::single(policy(k), k.sign_deterministic(&m).unwrap());
    }
}

fn hx(b: &[u8]) -> Value {
    Value::String(hex::encode(b))
}
fn hs(x: &impl std::fmt::Display) -> Value {
    Value::String(x.to_string())
}
fn n64(v: u64) -> Value {
    Value::String(v.to_string())
}
fn am(a: Amount) -> Value {
    n64(a.atoms())
}
fn prev_json(p: &OutPoint) -> Value {
    json!({"txid": hs(&p.txid), "index": p.index})
}
fn terms_json(t: &OrderTerms) -> Value {
    json!({
        "customer": hs(&t.customer.0), "provider": hs(&t.provider.0),
        "gateway": hs(&t.gateway.0), "arbitrator": hs(&t.arbitrator.0),
        "budget": am(t.budget), "bond_required": am(t.bond_required),
        "dispute_deposit": am(t.dispute_deposit), "max_penalty": am(t.max_penalty),
        "challenge_blocks": t.challenge_blocks, "review_blocks": t.review_blocks, "arb_blocks": t.arb_blocks,
    })
}
fn lock_json(l: &Lock) -> Value {
    match l {
        Lock::Pay(a) => json!({"type": "pay", "address": hs(&a.0)}),
        Lock::Timed(t) => json!({"type": "timed", "address": hs(&t.address.0), "unlock": n64(t.unlock)}),
        Lock::Bond(b) => json!({"type": "bond", "provider": hs(&b.provider.0), "order": b.order.as_ref().map(hs)}),
        Lock::Escrow(e) => json!({
            "type": "escrow",
            "order_id": hs(&e.order_id),
            "terms": terms_json(&e.terms),
            "settled": am(e.settled), "seq": n64(e.seq), "penalty": am(e.penalty),
            "closing": e.closing.map(|c| json!({"cumulative": am(c.cumulative), "seq": n64(c.seq), "deadline": n64(c.deadline)})),
            "pending": e.pending.map(|p| json!({
                "seq": n64(p.seq), "cumulative": am(p.cumulative), "price": am(p.price),
                "input_commitment": hs(&p.input_commitment), "result_commitment": hs(&p.result_commitment),
                "review_deadline": n64(p.review_deadline), "arb_deadline": p.arb_deadline.map(n64),
            })),
        }),
    }
}
fn out_json(o: &TxOut) -> Value {
    json!({"value": am(o.value), "lock": lock_json(&o.lock)})
}
fn outs_json(v: &[TxOut]) -> Value {
    Value::Array(v.iter().map(out_json).collect())
}
fn auth_json(a: &Authorization) -> Value {
    json!({"policy": hx(&a.policy.to_bytes()), "signature": hx(a.signature.as_bytes())})
}
fn receipt_json(r: &Receipt) -> Value {
    json!({"seq": n64(r.seq), "cumulative": am(r.cumulative), "auth": auth_json(&r.auth)})
}
fn party(p: Party) -> &'static str {
    match p {
        Party::Customer => "customer",
        Party::Provider => "provider",
    }
}
fn action_json(a: &OrderAction) -> Value {
    match a {
        OrderAction::Checkpoint { receipt, provider } => {
            json!({"type": "checkpoint", "receipt": receipt_json(receipt), "provider": auth_json(provider)})
        }
        OrderAction::CoopClose { cumulative, customer, provider } => json!({
            "type": "coop_close", "cumulative": am(*cumulative), "customer": auth_json(customer), "provider": auth_json(provider),
        }),
        OrderAction::StartClose { initiator, auth, receipt, anchor } => json!({
            "type": "start_close", "initiator": party(*initiator), "auth": auth_json(auth),
            "receipt": receipt.as_ref().map(receipt_json), "anchor": n64(*anchor),
        }),
        OrderAction::Challenge { receipt, provider } => {
            json!({"type": "challenge", "receipt": receipt_json(receipt), "provider": auth_json(provider)})
        }
        OrderAction::Finalize => json!({"type": "finalize"}),
        OrderAction::Deliver { batch, result_commitment, gateway, provider, receipt, anchor } => json!({
            "type": "deliver",
            "batch": {
                "seq": n64(batch.seq), "cumulative": am(batch.cumulative), "price": am(batch.price),
                "deliver_by": n64(batch.deliver_by), "input_commitment": hs(&batch.input_commitment), "auth": auth_json(&batch.auth),
            },
            "result_commitment": hs(result_commitment), "gateway": auth_json(gateway), "provider": auth_json(provider),
            "receipt": receipt.as_ref().map(receipt_json), "anchor": n64(*anchor),
        }),
        OrderAction::Dispute { auth, anchor } => json!({"type": "dispute", "auth": auth_json(auth), "anchor": n64(*anchor)}),
        OrderAction::Ruling { for_provider, penalty, auth } => json!({
            "type": "ruling", "for_provider": for_provider, "penalty": am(*penalty), "auth": auth_json(auth),
        }),
        OrderAction::Expire => json!({"type": "expire"}),
    }
}
fn inputs_json(v: &[TxIn]) -> Value {
    Value::Array(
        v.iter()
            .map(|i| match &i.witness.policy {
                Some(p) => json!({
                    "txid": hs(&i.prev.txid), "index": i.prev.index,
                    "policy": hx(&p.to_bytes()), "signature": hx(i.witness.sigs[0].1.as_bytes()),
                }),
                None => json!({
                    "txid": hs(&i.prev.txid), "index": i.prev.index,
                    "sigs": i.witness.sigs.iter().map(|(k, s)| json!({"key_index": k, "signature": hx(s.as_bytes())})).collect::<Vec<_>>(),
                }),
            })
            .collect(),
    )
}
fn tx_json(tx: &Transaction) -> Value {
    match tx {
        Transaction::Coinbase { height, outputs } => json!({"kind": "coinbase", "height": n64(*height), "outputs": outs_json(outputs)}),
        Transaction::Transfer { inputs, outputs } => json!({"kind": "transfer", "inputs": inputs_json(inputs), "outputs": outs_json(outputs)}),
        Transaction::Order { escrow_in, bond_in, action, funding, outputs } => json!({
            "kind": "order", "escrow_in": prev_json(escrow_in), "bond_in": bond_in.as_ref().map(prev_json),
            "action": action_json(action), "funding": inputs_json(funding), "outputs": outs_json(outputs),
        }),
        Transaction::Deploy { funding, code, salt, outputs } => json!({
            "kind": "deploy", "funding": inputs_json(funding), "code": hx(code), "salt": salt.as_ref().map(|s| json!({"authority": hs(&s.authority.0), "salt": hs(&s.salt)})), "outputs": outs_json(outputs),
        }),
        Transaction::Call { funding, call, outputs } => json!({
            "kind": "call", "funding": inputs_json(funding),
            "call": {
                "program": hs(&call.program),
                "accounts": call.accounts.iter().map(|a| json!({"id": hs(&a.id), "writable": a.writable})).collect::<Vec<_>>(),
                "data": hx(&call.data),
                "deposit": call.deposit.map(|d| json!({"account": d.account, "amount": am(d.amount)})),
                "gas_limit": n64(call.gas_limit), "gas_price": n64(call.gas_price),
            },
            "outputs": outs_json(outputs),
        }),
    }
}

struct Keys {
    alice: Keypair,
    bob: Keypair,
    gateway: Keypair,
    arbitrator: Keypair,
}

fn keys() -> Keys {
    Keys { alice: kp(1), bob: kp(2), gateway: kp(3), arbitrator: kp(4) }
}

fn terms(k: &Keys) -> OrderTerms {
    OrderTerms {
        customer: addr(&k.alice),
        provider: addr(&k.bob),
        gateway: addr(&k.gateway),
        arbitrator: addr(&k.arbitrator),
        budget: amt(1_000_000_000),
        bond_required: amt(200_000_000),
        dispute_deposit: amt(10_000_000),
        max_penalty: amt(150_000_000),
        challenge_blocks: 144,
        review_blocks: 72,
        arb_blocks: 288,
    }
}

fn order_of(k: &Keys) -> Hash48 {
    order::order_id(&terms(k), &op(0x51, 3))
}

fn escrow(k: &Keys, full: bool) -> EscrowLock {
    EscrowLock {
        order_id: order_of(k),
        terms: terms(k),
        settled: amt(250_000_000),
        seq: 4,
        penalty: if full { amt(20_000_000) } else { Amount::ZERO },
        closing: full.then_some(Closing { cumulative: amt(300_000_000), seq: 5, deadline: 10_144 }),
        pending: full.then_some(Pending {
            seq: 6,
            cumulative: amt(400_000_000),
            price: amt(100_000_000),
            input_commitment: h(0x61),
            result_commitment: h(0x62),
            review_deadline: 10_072,
            arb_deadline: Some(10_360),
        }),
    }
}

type Case = (&'static str, &'static str, Transaction, Vec<TxOut>);

fn tx_cases(k: &Keys) -> Vec<Case> {
    let chain = devnet();
    let (a, b) = (&k.alice, &k.bob);
    let oid = order_of(k);
    let pay_a = TxOut::pay(amt(5_000_000_000), addr(a));
    let pay_b = TxOut::pay(amt(700_000_000), addr(b));
    let bond_b = TxOut { value: amt(300_000_000), lock: Lock::Bond(BondLock { provider: addr(b), order: None }) };
    let mut cases: Vec<Case> = Vec::new();

    let cb = Transaction::Coinbase {
        height: 1_234_567,
        outputs: vec![TxOut::pay(amt(4_950_000_000), addr(a)), TxOut::pay(amt(50_000_000), Address(h32(0xd0)))],
    };
    cases.push(("coinbase", "coinbase at height 1234567, two Pay outputs", cb, vec![]));

    let mut t = Transaction::Transfer {
        inputs: vec![
            TxIn { prev: op(0x11, 0), witness: placeholder(a) },
            TxIn { prev: op(0x12, 7), witness: placeholder(b) },
        ],
        outputs: vec![
            TxOut::pay(amt(1_500_000_000), addr(b)),
            TxOut { value: amt(250_000_000), lock: Lock::Bond(BondLock { provider: addr(b), order: None }) },
            TxOut::pay(amt(3_549_990_000), addr(a)),
        ],
    };
    let spent_t = vec![pay_a.clone(), bond_b.clone()];
    sign_all(&chain, &mut t, &spent_t, &[a, b]);
    let mut r = t.clone();
    r.signed_inputs_mut()[1].witness = r.signed_inputs()[1].witness.to_reference();
    cases.push(("transfer", "two inputs (Pay by alice, unbound Bond by bob), three outputs", t, spent_t.clone()));
    cases.push(("transfer_reference", "the transfer above with bob's policy already registered: his witness references it (same txid)", r, spent_t));

    let timed_b = TxOut { value: amt(2_000_000_000), lock: Lock::Timed(TimedLock { address: addr(b), unlock: 262_800 + 21_900 }) };
    let genesis = Transaction::Coinbase { height: 0, outputs: vec![TxOut::pay(amt(1_000_000_000), addr(a)), timed_b.clone()] };
    cases.push(("genesis_allocation", "genesis coinbase (height 0): a Pay output and a Timed output for bob", genesis, vec![]));
    let mut tt = Transaction::Transfer {
        inputs: vec![TxIn { prev: op(0x13, 1), witness: placeholder(b) }],
        outputs: vec![
            TxOut { value: amt(1_000_000_000), lock: Lock::Timed(TimedLock { address: addr(a), unlock: 500_000 }) },
            TxOut::pay(amt(999_990_000), addr(b)),
        ],
    };
    let spent_tt = vec![timed_b];
    sign_all(&chain, &mut tt, &spent_tt, &[b]);
    cases.push(("transfer_timed", "bob spends his unlocked Timed output and locks part of it for alice", tt, spent_tt));

    let opening = EscrowLock {
        order_id: oid,
        terms: terms(k),
        settled: Amount::ZERO,
        seq: 0,
        penalty: Amount::ZERO,
        closing: None,
        pending: None,
    };
    let mut o = Transaction::Transfer {
        inputs: vec![
            TxIn { prev: op(0x51, 3), witness: placeholder(a) },
            TxIn { prev: op(0x52, 1), witness: placeholder(b) },
        ],
        outputs: vec![
            TxOut { value: amt(1_000_000_000), lock: Lock::escrow(opening) },
            TxOut { value: amt(200_000_000), lock: Lock::Bond(BondLock { provider: addr(b), order: Some(oid) }) },
            TxOut::pay(amt(3_999_990_000), addr(a)),
            TxOut::pay(amt(499_990_000), addr(b)),
        ],
    };
    let spent_o = vec![pay_a.clone(), pay_b.clone()];
    sign_all(&chain, &mut o, &spent_o, &[a, b]);
    cases.push(("open_order", "order opening: Escrow (initial state) + bound Bond, signed by customer and provider", o, spent_o));

    let full = TxOut { value: amt(750_000_000), lock: Lock::escrow(escrow(k, true)) };
    let rc = |seq: u64, c: u64| Receipt { seq, cumulative: amt(c), auth: det_auth(a, &receipt_msg(&chain, &oid, seq, amt(c))) };
    let batch = BatchAuth {
        seq: 6,
        cumulative: amt(400_000_000),
        price: amt(100_000_000),
        deliver_by: 10_050,
        input_commitment: h(0x61),
        auth: det_auth(a, &batch_msg(&chain, &oid, 6, amt(400_000_000), amt(100_000_000), 10_050, &h(0x61))),
    };
    let actions: Vec<(&'static str, &'static str, OrderAction)> = vec![
        (
            "order_checkpoint",
            "Checkpoint with a customer receipt and provider authorization, one funding input",
            OrderAction::Checkpoint {
                receipt: rc(5, 300_000_000),
                provider: det_auth(b, &checkpoint_msg(&chain, &oid, 5, amt(300_000_000))),
            },
        ),
        (
            "order_coop_close",
            "CoopClose signed by both parties",
            OrderAction::CoopClose {
                cumulative: amt(320_000_000),
                customer: det_auth(a, &close_msg(&chain, &oid, amt(320_000_000))),
                provider: det_auth(b, &close_msg(&chain, &oid, amt(320_000_000))),
            },
        ),
        (
            "order_start_close",
            "StartClose by the provider with its latest receipt",
            OrderAction::StartClose {
                initiator: Party::Provider,
                auth: det_auth(b, &start_msg(&chain, &oid, Some((5, amt(300_000_000))))),
                receipt: Some(rc(5, 300_000_000)),
                anchor: 10_000,
            },
        ),
        (
            "order_start_close_no_receipt",
            "StartClose by the customer without a receipt",
            OrderAction::StartClose {
                initiator: Party::Customer,
                auth: det_auth(a, &start_msg(&chain, &oid, None)),
                receipt: None,
                anchor: 10_001,
            },
        ),
        (
            "order_challenge",
            "Challenge with a higher receipt and provider authorization",
            OrderAction::Challenge {
                receipt: rc(7, 350_000_000),
                provider: det_auth(b, &challenge_msg(&chain, &oid, 7, amt(350_000_000))),
            },
        ),
        ("order_finalize", "Finalize after the challenge period", OrderAction::Finalize),
        (
            "order_deliver",
            "Deliver: batch pre-authorization + gateway availability + attached receipt",
            OrderAction::Deliver {
                batch: batch.clone(),
                result_commitment: h(0x62),
                gateway: det_auth(&k.gateway, &avail_msg(&chain, &oid, 6, &h(0x62))),
                provider: det_auth(
                    b,
                    &deliver_msg(&chain, &oid, 6, amt(400_000_000), amt(100_000_000), 10_050, &h(0x61), &h(0x62), Some((5, amt(300_000_000)))),
                ),
                receipt: Some(rc(5, 300_000_000)),
                anchor: 10_000,
            },
        ),
        ("order_dispute", "Dispute by the customer", OrderAction::Dispute { auth: det_auth(a, &dispute_msg(&chain, &oid, 6)), anchor: 10_010 }),
        (
            "order_ruling",
            "Ruling for the customer with a penalty",
            OrderAction::Ruling {
                for_provider: false,
                penalty: amt(50_000_000),
                auth: det_auth(&k.arbitrator, &ruling_msg(&chain, &oid, 6, false, amt(50_000_000))),
            },
        ),
        ("order_expire", "Expire after the review window", OrderAction::Expire),
    ];
    for (i, (name, about, action)) in actions.into_iter().enumerate() {
        let with_funding = i == 0;
        let mut tx = Transaction::Order {
            escrow_in: op(0x71, 0),
            bond_in: (i % 2 == 0).then_some(op(0x71, 1)),
            action,
            funding: if with_funding { vec![TxIn { prev: op(0x72, 2), witness: placeholder(a) }] } else { vec![] },
            outputs: vec![full.clone(), TxOut::pay(amt(29_100_000), addr(b))],
        };
        let spent = if with_funding { vec![pay_a.clone()] } else { vec![] };
        if with_funding {
            sign_all(&chain, &mut tx, &spent, &[a]);
        }
        cases.push((name, about, tx, spent));
    }

    let mut d = Transaction::Deploy {
        funding: vec![TxIn { prev: op(0x31, 2), witness: placeholder(a) }],
        code: b"\0asm\x01\0\0\0".to_vec(),
        salt: None,
        outputs: vec![TxOut::pay(amt(4_000_000_000), addr(a))],
    };
    let spent_d = vec![pay_a.clone()];
    sign_all(&chain, &mut d, &spent_d, &[a]);
    cases.push(("deploy", "Deploy of a minimal wasm module, one funding input", d, spent_d));

    let mut c = Transaction::Call {
        funding: vec![TxIn { prev: op(0x41, 0), witness: placeholder(a) }],
        call: CallBody {
            program: h32(0x81),
            accounts: vec![AccountMeta { id: h32(0x82), writable: true }, AccountMeta { id: h32(0x83), writable: false }],
            data: vec![3, 2, 1, 0, 0, 0, 0, 0, 0],
            deposit: Some(Deposit { account: 0, amount: amt(12_345) }),
            gas_limit: 200_000,
            gas_price: 2,
        },
        outputs: vec![TxOut::pay(amt(4_999_000_000), addr(a))],
    };
    let spent_c = vec![pay_a];
    sign_all(&chain, &mut c, &spent_c, &[a]);
    cases.push(("call", "Call with two declared accounts, a deposit and IDL-encoded data", c, spent_c));

    let mut c2 = Transaction::Call {
        funding: vec![TxIn { prev: op(0x42, 1), witness: placeholder(b) }],
        call: CallBody { program: h32(0x81), accounts: vec![], data: vec![], deposit: None, gas_limit: 14_000, gas_price: 1 },
        outputs: vec![],
    };
    let spent_c2 = vec![pay_b];
    sign_all(&chain, &mut c2, &spent_c2, &[b]);
    cases.push(("call_minimal", "Call without accounts, data, deposit or outputs", c2, spent_c2));
    cases
}

fn header(about: &str) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("format".into(), json!(FORMAT));
    m.insert("about".into(), json!(about));
    m
}

fn address_file(k: &Keys) -> Value {
    let mut m = header("Spend policies, addresses (H32(ADDRESS, policy)) and Bech32m address text; chain ids per network");
    m.insert(
        "chain_ids".into(),
        Value::Array(NETWORKS.iter().map(|n| json!({"network": n, "chain_id": hs(&ChainId::from_network(n).0)})).collect()),
    );
    m.insert(
        "tagged_hash".into(),
        Value::Array(
            [(domain::TX_ID, &b""[..]), (domain::MULTISIG_COMMIT, b"abc"), (domain::ORDER_MSG, &[0u8; 300][..])]
                .iter()
                .map(|(t, d)| json!({"tag": String::from_utf8(t.to_vec()).unwrap(), "data": hx(d), "hash": hs(&tagged_hash(t, d))}))
                .collect(),
        ),
    );
    m.insert(
        "tagged_hash32".into(),
        Value::Array(
            [(domain::LOADER, &b""[..]), (domain::ADDRESS, b"abc"), (domain::PDA, &[0u8; 300][..])]
                .iter()
                .map(|(t, d)| json!({"tag": String::from_utf8(t.to_vec()).unwrap(), "data": hx(d), "hash": hs(&tagged_hash32(t, d))}))
                .collect(),
        ),
    );
    let text = |a: &Address| json!({"main": a.to_text(NetClass::Main), "test": a.to_text(NetClass::Test), "dev": a.to_text(NetClass::Dev)});
    m.insert(
        "policies".into(),
        Value::Array(
            [("alice", &k.alice), ("bob", &k.bob)]
                .iter()
                .map(|(n, key)| {
                    let a = addr(key);
                    json!({"name": n, "policy": hx(&policy(key).to_bytes()), "address": hs(&a.0), "text": text(&a)})
                })
                .collect(),
        ),
    );
    let mut seq = [0u8; 32];
    for (i, b) in seq.iter_mut().enumerate() {
        *b = i as u8;
    }
    m.insert(
        "addresses".into(),
        Value::Array(
            [("zero", Address(Hash32([0; 32]))), ("ff", Address(Hash32([0xff; 32]))), ("seq", Address(Hash32(seq)))]
                .iter()
                .map(|(n, a)| json!({"name": n, "address": hs(&a.0), "text": text(a)}))
                .collect(),
        ),
    );

    let good = addr(&k.alice).to_text(NetClass::Dev);
    let flip_last = {
        let mut s = good.clone();
        let c = s.pop().unwrap();
        s.push(if c == 'q' { 'p' } else { 'q' });
        s
    };
    let mixed = format!("D{}", &good[1..]);
    let invalid = vec![
        ("bad checksum", flip_last),
        ("mixed case", mixed),
        ("unknown prefix", with_hrp(&good, "xbx")),
        ("truncated", good[..good.len() - 1].to_string()),
        ("empty", String::new()),
        ("bech32 (not m) checksum", bech32_variant(&good, 1)),
        ("text version 1", reencode_dev(1, &[0u8; 32], false)),
        ("non-zero padding", reencode_dev(0, &[0u8; 32], true)),
        ("31-byte payload", reencode_payload(&[0u8; 31])),
        ("48-byte payload", reencode_payload(&[0u8; 48])),
    ];
    for (why, s) in &invalid {
        assert!(Address::from_text(s).is_err(), "{why}: {s}");
    }
    m.insert("invalid_text".into(), Value::Array(invalid.iter().map(|(w, s)| json!({"why": w, "text": s})).collect()));
    assert_eq!(Address::from_text(&good.to_uppercase()).unwrap().1, addr(&k.alice));
    m.insert("uppercase_valid".into(), json!(good.to_uppercase()));
    Value::Object(m)
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk = 1u32;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(*v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn checksummed(hrp: &str, data: &[u8], constant: u32) -> String {
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v.extend_from_slice(data);
    v.extend_from_slice(&[0; 6]);
    let pm = polymod(&v) ^ constant;
    let mut out = format!("{hrp}1");
    out.extend(data.iter().map(|d| CHARSET[usize::from(*d)] as char));
    out.extend((0..6).map(|i| CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char));
    out
}

fn to5(bytes: &[u8], pad_one: bool) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for b in bytes {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push((((acc << (5 - bits)) & 31) as u8) | u8::from(pad_one));
    }
    out
}

fn reencode_dev(version: u8, payload: &[u8], pad_one: bool) -> String {
    let mut d = vec![version];
    d.extend(to5(payload, pad_one));
    checksummed("dbx", &d, 0x2bc8_30a3)
}

fn reencode_payload(payload: &[u8]) -> String {
    reencode_dev(0, payload, false)
}

fn data5(good: &str) -> (&str, Vec<u8>) {
    let (hrp, rest) = good.split_once('1').unwrap();
    (hrp, rest[..rest.len() - 6].bytes().map(|c| CHARSET.iter().position(|x| *x == c).unwrap() as u8).collect())
}

fn bech32_variant(good: &str, constant: u32) -> String {
    let (hrp, data) = data5(good);
    checksummed(hrp, &data, constant)
}

fn with_hrp(good: &str, hrp: &str) -> String {
    checksummed(hrp, &data5(good).1, 0x2bc8_30a3)
}

fn tx_file(cases: &[Case]) -> Value {
    let mut m = header("Canonical transaction encoding: full hex, stripped length (stripped = hex prefix), txid = H(TX_ID, stripped), wtxid = H(WTX_ID, full), lossless decoded form");
    m.insert(
        "txs".into(),
        Value::Array(
            cases
                .iter()
                .map(|(name, about, tx, _)| {
                    let back = Transaction::decode(&tx.encode()).unwrap();
                    assert_eq!(&back, tx, "{name} round-trip");
                    tx.check_sanity().unwrap_or_else(|e| panic!("{name}: {e}"));
                    json!({
                        "name": name, "about": about,
                        "hex": hx(&tx.encode()), "stripped_len": tx.encode_stripped().len(),
                        "txid": hs(&tx.txid()), "wtxid": hs(&tx.wtxid()),
                        "decoded": tx_json(tx),
                    })
                })
                .collect(),
        ),
    );
    Value::Object(m)
}

fn sighash_file(cases: &[Case]) -> Value {
    let chain = devnet();
    let mut m = header("Signature digests on bombyx-devnet: H(SIGHASH, chain_id ‖ stripped ‖ count ‖ spent outputs ‖ input_index:u16)");
    m.insert("network".into(), json!("bombyx-devnet"));
    m.insert("chain_id".into(), hs(&chain.0));
    let mut out = Vec::new();
    for (name, _, tx, spent) in cases.iter().filter(|c| c.2.signed_inputs().iter().all(|i| !i.witness.is_reference())) {
        for i in 0..tx.signed_inputs().len() {
            let digest = sighash(&chain, tx, spent, i).unwrap();
            let inp = &tx.signed_inputs()[i];
            assert_eq!(inp.witness.policy.as_ref().unwrap().authorizes_spend(&digest, &inp.witness.sigs), Ok(true), "{name}#{i}");
            assert_eq!(inp.witness.policy.as_ref().unwrap().address(), spent[i].lock.signer().unwrap(), "{name}#{i} signer");
            let enc = |o: &TxOut| {
                let mut w = bombyx_tx::codec::Writer::new();
                o.write(&mut w);
                w.into_bytes()
            };
            out.push(json!({
                "tx": name,
                "input_index": i,
                "spent": spent.iter().map(out_json).collect::<Vec<_>>(),
                "spent_hex": spent.iter().map(|o| hx(&enc(o))).collect::<Vec<_>>(),
                "sighash": hs(&digest),
            }));
        }
    }
    m.insert("cases".into(), Value::Array(out));
    Value::Object(m)
}

fn auth_file(k: &Keys) -> Value {
    let chain = devnet();
    let t = terms(k);
    let first = op(0x51, 3);
    let oid = order_of(k);
    let mut m = header("Order ids and off-chain order authorization messages on bombyx-devnet; bombyx-auth v1 file text");
    m.insert("network".into(), json!("bombyx-devnet"));
    m.insert("chain_id".into(), hs(&chain.0));
    m.insert(
        "order_id".into(),
        json!({"terms": terms_json(&t), "terms_hex": hx(&t.encode()), "first_input": prev_json(&first), "order_id": hs(&oid)}),
    );
    m.insert("escrow_hex".into(), {
        let mut w = bombyx_tx::codec::Writer::new();
        Lock::escrow(escrow(k, true)).write(&mut w);
        hx(&w.into_bytes())
    });
    let reqs = vec![
        AuthRequest::Receipt { seq: 5, cumulative: amt(300_000_000) },
        AuthRequest::Receipt { seq: u64::MAX, cumulative: amt(1_000_000_000) },
        AuthRequest::Checkpoint { seq: 5, cumulative: amt(300_000_000) },
        AuthRequest::Challenge { seq: 7, cumulative: amt(350_000_000) },
        AuthRequest::Batch { seq: 6, cumulative: amt(400_000_000), price: amt(100_000_000), deliver_by: 10_050, input: h(0x61) },
        AuthRequest::Close { cumulative: amt(320_000_000) },
        AuthRequest::Start { party: Party::Customer, receipt: None },
        AuthRequest::Start { party: Party::Provider, receipt: None },
        AuthRequest::Start { party: Party::Provider, receipt: Some((5, amt(300_000_000))) },
        AuthRequest::Avail { seq: 6, result: h(0x62) },
        AuthRequest::Deliver { seq: 6, cumulative: amt(400_000_000), price: amt(100_000_000), deliver_by: 10_050, input: h(0x61), result: h(0x62), receipt: None },
        AuthRequest::Deliver { seq: 6, cumulative: amt(400_000_000), price: amt(100_000_000), deliver_by: 10_050, input: h(0x61), result: h(0x62), receipt: Some((5, amt(300_000_000))) },
        AuthRequest::Dispute { seq: 6 },
        AuthRequest::Ruling { seq: 6, for_provider: false, penalty: amt(50_000_000) },
        AuthRequest::Ruling { seq: 6, for_provider: true, penalty: Amount::ZERO },
    ];
    let mut msgs = Vec::new();
    for r in reqs {
        let (kind, fields, msg) = auth::message(&chain, oid, r);
        msgs.push(json!({"kind": kind, "fields": fields, "message": hs(&msg)}));
    }
    m.insert("messages".into(), Value::Array(msgs));

    let req = AuthRequest::Receipt { seq: 5, cumulative: amt(300_000_000) };
    let (kind, fields, msg) = auth::message(&chain, oid, req.clone());
    let f = AuthFile { kind: kind.into(), order: oid, fields, auth: det_auth(&k.alice, &msg) };
    let text = f.encode();
    AuthFile::decode(&text).unwrap().verify(&chain, &addr(&k.alice), oid, req).unwrap();
    m.insert(
        "file".into(),
        json!({"signer": hs(&addr(&k.alice).0), "message": hs(&msg), "auth_hex": hx(&f.auth.to_bytes()), "text": text}),
    );
    Value::Object(m)
}

fn idl_file() -> Value {
    let idl = Idl::parse(TOKEN_IDL).unwrap();
    let id = |s: &str| -> Result<[u8; 32], String> { hex::decode(s).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| "bad id".into()) };
    let args = |kv: &[(&str, &str)]| kv.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
    let mut m = header("Contract IDL (token example): instruction data encoding, invalid argument values, event log and account data decoding, program/PDA ids");
    m.insert("idl".into(), json!(TOKEN_IDL));
    let ab_s = "ab".repeat(32);
    let ab: &str = &ab_s;
    let ok: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("transfer", vec![("amount", "258")]),
        ("transfer", vec![("amount", "18446744073709551615")]),
        ("mint_to", vec![("amount", "0")]),
        ("init_mint", vec![("tag", "text:SILK"), ("authority", ab), ("decimals", "8")]),
        ("init_mint", vec![("tag", "hex:"), ("authority", ab), ("decimals", "255")]),
        ("init_account", vec![("owner", ab)]),
    ];
    m.insert(
        "encode".into(),
        Value::Array(
            ok.iter()
                .map(|(ix, kv)| {
                    let data = idl.encode(ix, &args(kv), &id).unwrap();
                    json!({"instruction": ix, "args": kv.iter().map(|(a, b)| (a.to_string(), json!(b))).collect::<serde_json::Map<_, _>>(), "data": hx(&data)})
                })
                .collect(),
        ),
    );
    type Bad<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
    let bad: Vec<Bad> = vec![
        ("transfer", vec![], "missing argument"),
        ("transfer", vec![("amount", "1"), ("x", "1")], "unknown argument"),
        ("transfer", vec![("amount", "-1")], "sign"),
        ("transfer", vec![("amount", "+1")], "sign"),
        ("transfer", vec![("amount", "01")], "leading zero"),
        ("transfer", vec![("amount", "")], "empty"),
        ("transfer", vec![("amount", "18446744073709551616")], "u64 overflow"),
        ("transfer", vec![("amount", "0x10")], "not decimal"),
        ("init_mint", vec![("tag", "SILK"), ("authority", ab), ("decimals", "1")], "bytes without hex:/text: prefix"),
        ("init_mint", vec![("tag", "text:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), ("authority", ab), ("decimals", "1")], "bytes(32) too long"),
        ("init_mint", vec![("tag", "text:a"), ("authority", ab), ("decimals", "256")], "u8 overflow"),
        ("nope", vec![], "unknown instruction"),
    ];
    for (ix, kv, why) in &bad {
        assert!(idl.encode(ix, &args(kv), &id).is_err(), "{why}");
    }
    m.insert(
        "invalid".into(),
        Value::Array(
            bad.iter()
                .map(|(ix, kv, why)| json!({"instruction": ix, "args": kv.iter().map(|(a, b)| (a.to_string(), json!(b))).collect::<serde_json::Map<_, _>>(), "why": why}))
                .collect(),
        ),
    );
    let types: Vec<(&str, Option<usize>)> = vec![
        ("array(1)", Some(1)),
        ("array(4627)", Some(4627)),
        ("array(8192)", Some(8192)),
        ("array(0)", None),
        ("array(8193)", None),
        ("array(01)", None),
        ("bytes(255)", Some(256)),
        ("bytes(256)", None),
    ];
    for (t, size) in &types {
        let parsed = Idl::parse(&TOKEN_IDL.replace("\"type\":\"bytes(32)\"", &format!("\"type\":\"{t}\"")));
        assert_eq!(parsed.is_ok(), size.is_some(), "{t}");
    }
    m.insert(
        "types".into(),
        Value::Array(types.iter().map(|(t, size)| match size {
            Some(n) => json!({"type": t, "valid": true, "size": n}),
            None => json!({"type": t, "valid": false}),
        }).collect()),
    );
    let mut log = b"EVTtransfer".to_vec();
    log.extend_from_slice(&[1; 32]);
    log.extend_from_slice(&[2; 32]);
    log.extend_from_slice(&7u64.to_le_bytes());
    let mut mint = b"EVTmint\0\0\0\0".to_vec();
    mint.extend_from_slice(&[3; 32]);
    mint.extend_from_slice(&[4; 32]);
    mint.extend_from_slice(&u64::MAX.to_le_bytes());
    let events: Vec<Value> = [&log[..], &mint[..], &log[..log.len() - 1], b"EVTnope\0\0\0\0", b"LOGtransfer"]
        .iter()
        .map(|l| {
            let dec = idl.decode_event(l).map(|(n, f)| {
                json!({"name": n, "fields": f.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>()})
            });
            json!({"log": hx(l), "event": dec})
        })
        .collect();
    m.insert("events".into(), Value::Array(events));
    let mut holder = vec![b'A'];
    holder.extend_from_slice(&[5; 32]);
    holder.extend_from_slice(&[6; 32]);
    holder.extend_from_slice(&600u64.to_le_bytes());
    let mut mint_acc = vec![b'M'];
    mint_acc.extend_from_slice(&[7; 32]);
    mint_acc.extend_from_slice(&1000u64.to_le_bytes());
    mint_acc.push(8);
    let mut wrong_tag = holder.clone();
    wrong_tag[0] = b'Z';
    let accounts: Vec<Value> = [&holder[..], &mint_acc[..], &holder[..72], &wrong_tag[..], &[][..]]
        .iter()
        .map(|d| {
            let dec = idl.decode_account(d).map(|(n, f)| {
                json!({"name": n, "fields": f.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>()})
            });
            json!({"data": hx(d), "account": dec})
        })
        .collect();
    m.insert("accounts".into(), Value::Array(accounts));
    let seeds = bombyx_vm::account::encode_seeds(&[b"vault", &[0x22; 4]]).unwrap();
    m.insert(
        "ids".into(),
        json!({
            "loader": hs(&bombyx_vm::account::loader_id()),
            "program_id": [{"txid": hs(&h(0x33)), "index": 0, "id": hs(&bombyx_vm::account::program_id(&h(0x33), 0))},
                           {"txid": hs(&h(0x33)), "index": 2, "id": hs(&bombyx_vm::account::program_id(&h(0x33), 2))}],
            "program_meta": [{"program": hs(&h32(0x11)), "id": hs(&bombyx_vm::program_meta_id(&h32(0x11)))}],
            "pda": [{"program": hs(&h32(0x11)), "seeds": [hx(b"vault"), hx(&[0x22; 4])], "seeds_hex": hx(&seeds),
                     "id": hs(&bombyx_vm::account::pda(&h32(0x11), &seeds).unwrap())}],
        }),
    );
    let account = [0, 42, 4096].map(|n| json!({"data_len": n, "atoms": bombyx_vm::min_balance(n).to_string()}));
    let deploy = [0, 100, 4096].map(|n| json!({"code_len": n, "atoms": bombyx_vm::deploy_deposit(n).to_string()}));
    m.insert("deposits".into(), json!({"account": account, "deploy": deploy}));
    Value::Object(m)
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

#[test]
fn canonical_vectors_match_files() {
    let k = keys();
    let cases = tx_cases(&k);
    let files = [
        ("address.json", address_file(&k)),
        ("tx.json", tx_file(&cases)),
        ("sighash.json", sighash_file(&cases)),
        ("auth.json", auth_file(&k)),
        ("idl.json", idl_file()),
    ];
    let update = std::env::var_os("BOMBYX_UPDATE_VECTORS").is_some();
    let mut stale = Vec::new();
    for (name, v) in files {
        let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
        let path = dir().join(name);
        if update {
            std::fs::write(&path, &text).unwrap();
        } else if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
            stale.push(name);
        }
    }
    assert!(stale.is_empty(), "vectors out of date: {stale:?}; rerun with BOMBYX_UPDATE_VECTORS=1 and re-check with scripts/vectors/sdk_vectors.py");
}

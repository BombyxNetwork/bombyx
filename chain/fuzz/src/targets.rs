use std::sync::{Arc, OnceLock};

use bombyx_chain::Chain;
use bombyx_consensus::{
    Block, CompactTBlock, ConsensusParams, DevHashWork, Evidence, FinalProof, MEntry, SignedTBlock, Vote,
};
use bombyx_net::addrbook::AddrBook;
use bombyx_net::message::Message;
use bombyx_pouw::PublicData;
use bombyx_pouw::plain::PlainShare;
use bombyx_primitives::Hash32;
use bombyx_tx::codec::Reader;
use bombyx_tx::{OrderAction, Transaction};
use bombyx_vm::{Account, Call, Env, LoaderIx, Meta, Slot, execute, loader_id, validate_code};
use bombyxd::Service;

#[derive(Default)]
pub struct Stats {
    pub decoded_ok: u64,
}

pub fn fuzz_tx(data: &[u8], stats: &mut Stats) {
    if let Ok(tx) = Transaction::decode(data) {
        stats.decoded_ok += 1;
        assert_eq!(tx.encode(), data);
        let _ = tx.txid();
        let _ = tx.wtxid();
        let _ = tx.encode_stripped();
    }
    let mut r = Reader::new(data);
    if let Ok(_act) = OrderAction::read(&mut r)
        && r.finish().is_ok()
    {
        stats.decoded_ok += 1;
    }
    if let Ok(pd) = PublicData::parse(data) {
        stats.decoded_ok += 1;
        let _ = bombyx_pouw::check_profile(&pd);
    }
    if let Ok(ps) = PlainShare::decode(data) {
        stats.decoded_ok += 1;
        assert_eq!(ps.encode(), data);
    }
}

pub fn fuzz_block(data: &[u8], stats: &mut Stats) {
    let params = ConsensusParams::devnet();
    if let Ok(b) = Block::decode(data, params.max_block_bytes) {
        stats.decoded_ok += 1;
        assert_eq!(b.encode(), data);
        let _ = b.header.id();
        let _ = b.header.challenge();
        let _ = b.check_stateless(&params, &DevHashWork);
    }
    if let Ok(tb) = SignedTBlock::decode(data) {
        stats.decoded_ok += 1;
        assert_eq!(tb.encode(), data);
        let _ = tb.id();
        let _ = tb.check_stateless(&params.chain_id);
    }
    if let Ok(cb) = CompactTBlock::decode(data) {
        stats.decoded_ok += 1;
        assert_eq!(cb.encode(), data);
    }
    if let Ok((m, c)) = MEntry::decode_mined(data) {
        stats.decoded_ok += 1;
        assert_eq!(m.encode_mined(&c), data);
    }
    let mut r = Reader::new(data);
    if let Ok(v) = Vote::read(&mut r)
        && r.finish().is_ok()
    {
        stats.decoded_ok += 1;
        assert_eq!(v.encode(), data);
    }
    let mut r = Reader::new(data);
    if let Ok(fp) = FinalProof::read(&mut r)
        && r.finish().is_ok()
    {
        stats.decoded_ok += 1;
        assert_eq!(fp.encode(), data);
    }
    let mut r = Reader::new(data);
    if let Ok(ev) = Evidence::read(&mut r)
        && r.finish().is_ok()
    {
        stats.decoded_ok += 1;
        assert_eq!(ev.encode(), data);
    }
}

pub fn fuzz_p2p(data: &[u8], stats: &mut Stats) {
    if let Ok(msg) = Message::decode(data) {
        stats.decoded_ok += 1;
        assert_eq!(msg.encode(), data);
    }
    if let Ok(_book) = AddrBook::decode(data, false, 1_800_000_000) {
        stats.decoded_ok += 1;
    }
}

pub fn fuzz_vm(data: &[u8], stats: &mut Stats) {
    if validate_code(data).is_ok() {
        stats.decoded_ok += 1;
        let prog_id = Hash32([0x11; 32]);
        let data_id = Hash32([0x22; 32]);
        let prog = Account { owner: loader_id(), balance: 1_000_000_000, data: data.to_vec(), executable: true };
        let acct = Account { owner: prog_id, balance: 1_000_000_000, data: vec![0u8; 64], executable: false };
        let call = Call {
            slots: vec![
                Slot { id: prog_id, account: Some(prog), writable: false },
                Slot { id: data_id, account: Some(acct), writable: true },
            ],
            program: 0,
            input: vec![0u8; 16],
            signers: vec![Hash32([0x33; 32])],
            deposit: None,
            gas_limit: 200_000,
            env: Env { height: 1, mining_height: 1, time: 1_800_000_000 },
        };
        let out = execute(call);
        assert!(out.gas_used <= 200_000);
    }
    if let Ok(a) = Account::decode(data) {
        stats.decoded_ok += 1;
        assert_eq!(a.encode(), data);
    }
    if let Ok(m) = Meta::decode(data) {
        stats.decoded_ok += 1;
        assert_eq!(m.encode(), data);
    }
    if let Ok(ix) = LoaderIx::decode(data) {
        stats.decoded_ok += 1;
        assert_eq!(ix.encode(), data);
    }
}

fn rpc_service() -> &'static Service {
    static SVC: OnceLock<Service> = OnceLock::new();
    SVC.get_or_init(|| {
        let chain = Chain::open_in_memory(ConsensusParams::devnet(), Box::new(DevHashWork)).expect("chain");
        let node = Arc::new(bombyx_net::start(chain, bombyx_net::Config::default()).expect("node"));
        Service::new(node)
    })
}

pub fn fuzz_rpc(data: &[u8], stats: &mut Stats) {
    if data.windows(4).any(|w| w == b"stop") {
        let _ = serde_json::from_slice::<serde_json::Value>(data);
        return;
    }
    let resp = bombyxd::rpc::handle_http_payload(rpc_service(), data, 50);
    if let Some(v) = resp
        && v.get("result").is_some()
    {
        stats.decoded_ok += 1;
    }
}

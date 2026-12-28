use bombyx_consensus::ledger::{Aux, Link};
use bombyx_consensus::{CompactTBlock, ConsensusParams, MEntry, SignedTBlock, Vote, genesis_block, genesis_tblock};
use bombyx_crypto::{Address, Keypair, SpendPolicy, VoteKeypair};
use bombyx_net::message::{InvItem, InvKind, Message, Version};
use bombyx_primitives::{Amount, Hash32, Hash48};
use bombyx_tx::{Lock, OutPoint, TimedLock, Transaction, TxOut, build_signed_transfer};
use bombyx_vm::{Account, Meta, loader_id};

pub fn tx_seeds() -> Vec<Vec<u8>> {
    let params = ConsensusParams::devnet();
    let kp = Keypair::from_seed(&[0x42; 32]);
    let addr = SpendPolicy::MlDsa65(kp.public_key().clone()).address();
    let cb = Transaction::Coinbase {
        height: 1,
        outputs: vec![TxOut::pay(Amount::from_atoms(1_000_000).unwrap(), addr)],
    };
    let op = OutPoint { txid: cb.txid(), index: 0 };
    let utxo = TxOut::pay(Amount::from_atoms(1_000_000).unwrap(), addr);
    let transfer = build_signed_transfer(
        &params.chain_id,
        &[(op, utxo, &kp)],
        vec![
            TxOut::pay(Amount::from_atoms(500_000).unwrap(), addr),
            TxOut {
                value: Amount::from_atoms(400_000).unwrap(),
                lock: Lock::Timed(TimedLock { address: addr, unlock: 100 }),
            },
        ],
    )
    .unwrap();
    vec![cb.encode(), transfer.encode(), vec![0u8; 164], vec![0u8; 22]]
}

pub fn block_seeds() -> Vec<Vec<u8>> {
    let params = ConsensusParams::devnet();
    let g = genesis_block(&params);
    let vkp = VoteKeypair::from_seed(&[0x55; 32]);
    let link = Link {
        epoch: 1,
        committee: g.header.id(),
        source: g.header.id(),
        source_slot: 0,
        target: g.header.id(),
        target_slot: 1,
    };
    let vote = Vote {
        link,
        key: vkp.public_key().key_id(),
        sig: vkp.sign_deterministic(&link.vote_msg(&params.chain_id)),
    };
    let mut mh = g.header;
    mh.vote_key = vkp.public_key().key_id();
    let mentry = MEntry {
        header: mh,
        coinbase: g.txs[0].clone(),
        vote_pk: vkp.public_key().clone(),
    };
    let th = genesis_tblock(&params);
    let sig = vkp.sign_deterministic(&th.id());
    let tb = SignedTBlock {
        header: th,
        leader_sig: sig,
        mined: vec![mentry.clone()],
        txs: Vec::new(),
        aux: Aux { votes: vec![vote.clone()], final_proof: None, evidence: Vec::new() },
    };
    let cb = CompactTBlock::of(&tb);
    vec![g.encode(), tb.encode(), cb.encode(), mentry.encode_mined(&g.certificate), vote.encode()]
}

pub fn p2p_seeds() -> Vec<Vec<u8>> {
    let msgs = vec![
        Message::Version(Version {
            protocol: 1,
            genesis: Hash48::ZERO,
            best_height: 10,
            nonce: 12345,
            listen_port: 18444,
        }),
        Message::Verack,
        Message::Ping(42),
        Message::Pong(42),
        Message::GetBlocks(vec![Hash48::ZERO]),
        Message::Inv(vec![InvItem { kind: InvKind::Block, id: Hash48::ZERO }]),
        Message::GetData(vec![InvItem { kind: InvKind::Tx, id: Hash48::ZERO }]),
        Message::Block(vec![1, 2, 3]),
        Message::Tx(vec![4, 5, 6]),
        Message::GetAddr,
        Message::GetMined,
        Message::GetBlockTxn { id: Hash48::ZERO, txs: vec![0, 1], votes: vec![0] },
        Message::BlockTxn { id: Hash48::ZERO, txs: vec![vec![1]], votes: vec![vec![2; bombyx_consensus::ledger::VOTE_LEN]] },
        Message::GetJustified { epoch: 1, block: Hash48::ZERO, slot: 2 },
    ];
    msgs.into_iter().map(|m| m.encode()).collect()
}

pub fn vm_seeds() -> Vec<Vec<u8>> {
    let minimal_wasm: Vec<u8> = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00,
        0x05, 0x03, 0x01, 0x00, 0x01,
        0x07, 0x14, 0x02,
        0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
        0x07, 0x70, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x00, 0x00,
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b,
    ];
    let acct = Account { owner: loader_id(), balance: 1_000_000, data: vec![1, 2, 3, 4], executable: false };
    let meta = Meta { authority: Some(Address(Hash32([1; 32]))), idl: vec![b'{', b'}'] };
    vec![minimal_wasm, acct.encode(), meta.encode()]
}

pub fn rpc_seeds() -> Vec<Vec<u8>> {
    let reqs = [
        r#"{"jsonrpc":"2.0","id":1,"method":"getinfo"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"getpeers"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"getblockhash","params":[0]}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"getblock","params":[0,1]}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"getblockheader","params":[0]}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"gettx","params":["000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"]}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"txstatus","params":["000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"]}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"getutxos","params":["dbx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z0q4g",true]}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"getpolicy","params":["dbx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z0q4g"]}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"validateaddress","params":["dbx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z0q4g"]}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"sendrawtx","params":["00"]}"#,
        r#"{"jsonrpc":"2.0","id":12,"method":"testtx","params":["00"]}"#,
        r#"{"jsonrpc":"2.0","id":13,"method":"estimatefee","params":[6]}"#,
        r#"{"jsonrpc":"2.0","id":14,"method":"getmempool"}"#,
        r#"{"jsonrpc":"2.0","id":15,"method":"getorder","params":["000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"]}"#,
        r#"{"jsonrpc":"2.0","id":16,"method":"getaccount","params":["0000000000000000000000000000000000000000000000000000000000000000"]}"#,
        r#"{"jsonrpc":"2.0","id":17,"method":"getreceipts","params":[0]}"#,
        r#"{"jsonrpc":"2.0","id":18,"method":"simulatecall","params":[{"program":"0000000000000000000000000000000000000000000000000000000000000000","accounts":[],"data_hex":"","gas":100000}]}"#,
        r#"{"jsonrpc":"2.0","id":19,"method":"listbanned"}"#,
        r#"[{"jsonrpc":"2.0","id":1,"method":"getinfo"},{"jsonrpc":"2.0","id":2,"method":"getmempool"}]"#,
    ];
    reqs.into_iter().map(|s| s.as_bytes().to_vec()).collect()
}

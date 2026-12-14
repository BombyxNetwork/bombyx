use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use bombyx_consensus::ledger::{LINK_LEN, MAX_PROOF_SIGS, MAX_TBLOCK_BYTES, TBLOCK_HEADER_LEN, VOTE_LEN};
use bombyx_consensus::{MAX_COMPACT_TXS, MAX_COMPACT_VOTES};
use bombyx_crypto::VOTE_SIGNATURE_LEN;
use bombyx_primitives::Hash48;
use bombyx_tx::codec::{DecodeError, Reader, Writer};

pub const PROTOCOL_VERSION: u32 = 4;
pub const MAX_LOCATOR: usize = bombyx_chain::LOCATOR_MAX;
pub const MAX_INV: usize = 500;
pub const MAX_GETDATA: usize = 128;
pub const MAX_ADDR: usize = 1000;
pub const MAX_TX_BYTES: usize = 1024 * 1024;
pub const MAX_HANDSHAKE_FRAME: usize = 256;
pub const MAX_FINAL_PROOF_BYTES: usize = LINK_LEN + 2 + MAX_PROOF_SIGS * (48 + VOTE_SIGNATURE_LEN);
pub const MAX_EVIDENCE_BYTES: usize = 1 + 2 * (TBLOCK_HEADER_LEN + VOTE_SIGNATURE_LEN);
pub const MAX_FRAME: usize = MAX_TBLOCK_BYTES + 128 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum InvKind {
    Block = 0,
    Tx = 1,
    Mined = 2,
    Vote = 3,
    FinalProof = 4,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct InvItem {
    pub kind: InvKind,
    pub id: Hash48,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NetAddr {
    pub addr: SocketAddr,
    pub seen: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Version {
    pub protocol: u32,
    pub genesis: Hash48,
    pub best_height: u64,
    pub nonce: u64,
    pub listen_port: u16,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Message {
    Version(Version),
    Verack,
    Ping(u64),
    Pong(u64),
    GetBlocks(Vec<Hash48>),
    Inv(Vec<InvItem>),
    GetData(Vec<InvItem>),
    Block(Vec<u8>),
    Tx(Vec<u8>),
    NotFound(Vec<InvItem>),
    GetAddr,
    Addr(Vec<NetAddr>),
    GetMined,
    Mined(Vec<u8>),
    Compact(Vec<u8>),
    GetBlockTxn { id: Hash48, txs: Vec<u16>, votes: Vec<u16> },
    BlockTxn { id: Hash48, txs: Vec<Vec<u8>>, votes: Vec<Vec<u8>> },
    Vote(Vec<u8>),
    FinalProof(Vec<u8>),
    Evidence(Vec<u8>),
    GetJustified { epoch: u64, block: Hash48, slot: u64 },
    Justified(Vec<u8>),
}

const T_VERSION: u8 = 0;
const T_VERACK: u8 = 1;
const T_PING: u8 = 2;
const T_PONG: u8 = 3;
const T_GETBLOCKS: u8 = 4;
const T_INV: u8 = 5;
const T_GETDATA: u8 = 6;
const T_BLOCK: u8 = 7;
const T_TX: u8 = 8;
const T_NOTFOUND: u8 = 9;
const T_GETADDR: u8 = 10;
const T_ADDR: u8 = 11;
const T_GETMINED: u8 = 12;
const T_MINED: u8 = 13;
const T_COMPACT: u8 = 14;
const T_GETBLOCKTXN: u8 = 15;
const T_BLOCKTXN: u8 = 16;
const T_VOTE: u8 = 17;
const T_FINALPROOF: u8 = 18;
const T_EVIDENCE: u8 = 19;
const T_GETJUSTIFIED: u8 = 20;
const T_JUSTIFIED: u8 = 21;

fn write_items(w: &mut Writer, items: &[InvItem]) {
    w.count(items.len());
    for it in items {
        w.u8(it.kind as u8).hash(&it.id);
    }
}

fn read_items(r: &mut Reader<'_>, max: usize) -> Result<Vec<InvItem>, DecodeError> {
    let n = r.count("inventory", max)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let kind = match r.u8()? {
            0 => InvKind::Block,
            1 => InvKind::Tx,
            2 => InvKind::Mined,
            3 => InvKind::Vote,
            4 => InvKind::FinalProof,
            _ => return Err(DecodeError::Invalid("inventory kind")),
        };
        v.push(InvItem { kind, id: r.hash()? });
    }
    Ok(v)
}

fn write_hashes(w: &mut Writer, v: &[Hash48]) {
    w.count(v.len());
    for h in v {
        w.hash(h);
    }
}

fn read_hashes(r: &mut Reader<'_>, what: &'static str, max: usize) -> Result<Vec<Hash48>, DecodeError> {
    let n = r.count(what, max)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(r.hash()?);
    }
    Ok(v)
}

fn write_indexes(w: &mut Writer, v: &[u16]) {
    w.count(v.len());
    for i in v {
        w.u16(*i);
    }
}

fn read_indexes(r: &mut Reader<'_>, what: &'static str, max: usize) -> Result<Vec<u16>, DecodeError> {
    let n = r.count(what, max)?;
    let mut v: Vec<u16> = Vec::with_capacity(n);
    for _ in 0..n {
        let i = r.u16()?;
        if usize::from(i) >= max || v.last().is_some_and(|p| *p >= i) {
            return Err(DecodeError::Invalid("index list"));
        }
        v.push(i);
    }
    Ok(v)
}

fn read_block_txn(r: &mut Reader<'_>) -> Result<Message, DecodeError> {
    let id = r.hash()?;
    let mut total = 0usize;
    let n = r.count("block txs", MAX_COMPACT_TXS)?;
    let mut txs = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        let b = r.bytes("tx", MAX_TBLOCK_BYTES)?;
        total += b.len();
        if total > MAX_TBLOCK_BYTES {
            return Err(DecodeError::Invalid("block txn size"));
        }
        txs.push(b.to_vec());
    }
    let n = r.count("block votes", MAX_COMPACT_VOTES)?;
    let mut votes = Vec::with_capacity(n);
    for _ in 0..n {
        total += VOTE_LEN;
        if total > MAX_TBLOCK_BYTES {
            return Err(DecodeError::Invalid("block txn size"));
        }
        votes.push(r.fixed::<VOTE_LEN>()?.to_vec());
    }
    Ok(Message::BlockTxn { id, txs, votes })
}

pub(crate) fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn read_addrs(r: &mut Reader<'_>) -> Result<Vec<NetAddr>, DecodeError> {
    let n = r.count("addr", MAX_ADDR)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let ip = Ipv6Addr::from(r.fixed::<16>()?).to_canonical();
        let port = r.u16()?;
        v.push(NetAddr { addr: SocketAddr::new(ip, port), seen: r.u64()? });
    }
    Ok(v)
}

impl Message {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Version(_) => "version",
            Self::Verack => "verack",
            Self::Ping(_) => "ping",
            Self::Pong(_) => "pong",
            Self::GetBlocks(_) => "getblocks",
            Self::Inv(_) => "inv",
            Self::GetData(_) => "getdata",
            Self::Block(_) => "block",
            Self::Tx(_) => "tx",
            Self::NotFound(_) => "notfound",
            Self::GetAddr => "getaddr",
            Self::Addr(_) => "addr",
            Self::GetMined => "getmined",
            Self::Mined(_) => "mined",
            Self::Compact(_) => "compact",
            Self::GetBlockTxn { .. } => "getblocktxn",
            Self::BlockTxn { .. } => "blocktxn",
            Self::Vote(_) => "vote",
            Self::FinalProof(_) => "finalproof",
            Self::Evidence(_) => "evidence",
            Self::GetJustified { .. } => "getjustified",
            Self::Justified(_) => "justified",
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Self::Version(v) => {
                w.u8(T_VERSION).u32(v.protocol).hash(&v.genesis).u64(v.best_height).u64(v.nonce).u16(v.listen_port);
            }
            Self::Verack => {
                w.u8(T_VERACK);
            }
            Self::Ping(n) => {
                w.u8(T_PING).u64(*n);
            }
            Self::Pong(n) => {
                w.u8(T_PONG).u64(*n);
            }
            Self::GetBlocks(loc) => {
                w.u8(T_GETBLOCKS);
                write_hashes(&mut w, loc);
            }
            Self::GetMined => {
                w.u8(T_GETMINED);
            }
            Self::Mined(b) => {
                w.u8(T_MINED).bytes(b);
            }
            Self::Compact(b) => {
                w.u8(T_COMPACT).bytes(b);
            }
            Self::GetBlockTxn { id, txs, votes } => {
                w.u8(T_GETBLOCKTXN).hash(id);
                write_indexes(&mut w, txs);
                write_indexes(&mut w, votes);
            }
            Self::BlockTxn { id, txs, votes } => {
                w.u8(T_BLOCKTXN).hash(id).count(txs.len());
                for t in txs {
                    w.bytes(t);
                }
                w.count(votes.len());
                for v in votes {
                    w.raw(v);
                }
            }
            Self::Vote(b) => {
                w.u8(T_VOTE).raw(b);
            }
            Self::FinalProof(b) => {
                w.u8(T_FINALPROOF).bytes(b);
            }
            Self::Evidence(b) => {
                w.u8(T_EVIDENCE).bytes(b);
            }
            Self::GetJustified { epoch, block, slot } => {
                w.u8(T_GETJUSTIFIED).u64(*epoch).hash(block).u64(*slot);
            }
            Self::Justified(b) => {
                w.u8(T_JUSTIFIED).bytes(b);
            }
            Self::Inv(items) => {
                w.u8(T_INV);
                write_items(&mut w, items);
            }
            Self::GetData(items) => {
                w.u8(T_GETDATA);
                write_items(&mut w, items);
            }
            Self::Block(b) => {
                w.u8(T_BLOCK).bytes(b);
            }
            Self::Tx(b) => {
                w.u8(T_TX).bytes(b);
            }
            Self::NotFound(items) => {
                w.u8(T_NOTFOUND);
                write_items(&mut w, items);
            }
            Self::GetAddr => {
                w.u8(T_GETADDR);
            }
            Self::Addr(v) => {
                w.u8(T_ADDR).count(v.len());
                for a in v {
                    w.raw(&ip16(a.addr.ip())).u16(a.addr.port()).u64(a.seen);
                }
            }
        }
        w.into_bytes()
    }

    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(buf);
        let m = match r.u8()? {
            T_VERSION => Self::Version(Version {
                protocol: r.u32()?,
                genesis: r.hash()?,
                best_height: r.u64()?,
                nonce: r.u64()?,
                listen_port: r.u16()?,
            }),
            T_VERACK => Self::Verack,
            T_PING => Self::Ping(r.u64()?),
            T_PONG => Self::Pong(r.u64()?),
            T_GETBLOCKS => Self::GetBlocks(read_hashes(&mut r, "locator", MAX_LOCATOR)?),
            T_INV => Self::Inv(read_items(&mut r, MAX_INV)?),
            T_GETDATA => Self::GetData(read_items(&mut r, MAX_GETDATA)?),
            T_BLOCK => Self::Block(r.bytes("block", MAX_TBLOCK_BYTES)?.to_vec()),
            T_TX => Self::Tx(r.bytes("tx", MAX_TX_BYTES)?.to_vec()),
            T_NOTFOUND => Self::NotFound(read_items(&mut r, MAX_GETDATA)?),
            T_GETADDR => Self::GetAddr,
            T_ADDR => Self::Addr(read_addrs(&mut r)?),
            T_GETMINED => Self::GetMined,
            T_MINED => Self::Mined(r.bytes("mined block", MAX_TBLOCK_BYTES)?.to_vec()),
            T_COMPACT => Self::Compact(r.bytes("compact block", MAX_TBLOCK_BYTES)?.to_vec()),
            T_GETBLOCKTXN => Self::GetBlockTxn {
                id: r.hash()?,
                txs: read_indexes(&mut r, "tx indexes", MAX_COMPACT_TXS)?,
                votes: read_indexes(&mut r, "vote indexes", MAX_COMPACT_VOTES)?,
            },
            T_BLOCKTXN => read_block_txn(&mut r)?,
            T_VOTE => Self::Vote(r.fixed::<VOTE_LEN>()?.to_vec()),
            T_FINALPROOF => Self::FinalProof(r.bytes("final proof", MAX_FINAL_PROOF_BYTES)?.to_vec()),
            T_EVIDENCE => Self::Evidence(r.bytes("evidence", MAX_EVIDENCE_BYTES)?.to_vec()),
            T_GETJUSTIFIED => Self::GetJustified { epoch: r.u64()?, block: r.hash()?, slot: r.u64()? },
            T_JUSTIFIED => Self::Justified(r.bytes("justification", MAX_FINAL_PROOF_BYTES)?.to_vec()),
            _ => return Err(DecodeError::Invalid("message type")),
        };
        r.finish()?;
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use bombyx_consensus::ledger::VOTE_LEN;

    fn h(b: u8) -> Hash48 {
        Hash48([b; 48])
    }

    fn samples() -> Vec<Message> {
        let items = vec![InvItem { kind: InvKind::Block, id: h(1) }, InvItem { kind: InvKind::Tx, id: h(2) }];
        vec![
            Message::Version(Version { protocol: 1, genesis: h(9), best_height: 77, nonce: 0xDEAD, listen_port: 18_444 }),
            Message::Verack,
            Message::Ping(5),
            Message::Pong(6),
            Message::GetBlocks(vec![h(3), h(4)]),
            Message::Inv(items.clone()),
            Message::GetData(items.clone()),
            Message::Block(vec![1, 2, 3]),
            Message::Tx(vec![4; 10]),
            Message::NotFound(items),
            Message::GetAddr,
            Message::Addr(vec![
                NetAddr { addr: "203.0.113.7:18444".parse().unwrap(), seen: 9 },
                NetAddr { addr: "[2001:db8::1]:1".parse().unwrap(), seen: u64::MAX },
            ]),
            Message::GetMined,
            Message::Mined(vec![7; 9]),
            Message::Compact(vec![8; 9]),
            Message::GetBlockTxn { id: h(6), txs: vec![0, 3, 9], votes: vec![1] },
            Message::BlockTxn { id: h(6), txs: vec![vec![1, 2], vec![3]], votes: vec![vec![4; VOTE_LEN]] },
            Message::Vote(vec![5; VOTE_LEN]),
            Message::FinalProof(vec![6; 3]),
            Message::Evidence(vec![7; 3]),
            Message::GetJustified { epoch: 9, block: h(4), slot: 11 },
            Message::Justified(vec![8; 3]),
            Message::Inv(vec![
                InvItem { kind: InvKind::Mined, id: h(1) },
                InvItem { kind: InvKind::Vote, id: h(2) },
                InvItem { kind: InvKind::FinalProof, id: h(3) },
            ]),
        ]
    }

    #[test]
    fn roundtrip_all() {
        for m in samples() {
            assert_eq!(Message::decode(&m.encode()).unwrap(), m, "{}", m.name());
        }
    }

    #[test]
    fn layout_vectors() {
        let v = Message::Version(Version { protocol: 1, genesis: h(0xAB), best_height: 2, nonce: 3, listen_port: 0x1234 });
        let e = v.encode();
        assert_eq!(e.len(), 1 + 4 + 48 + 8 + 8 + 2);
        assert!(e.len() <= MAX_HANDSHAKE_FRAME);
        assert_eq!(&e[..5], &[0, 1, 0, 0, 0]);
        assert_eq!(&e[e.len() - 2..], &[0x34, 0x12]);
        let inv = Message::Inv(vec![InvItem { kind: InvKind::Tx, id: h(7) }]).encode();
        assert_eq!(inv[..4], [5, 1, 0, 1]);
        assert_eq!(inv.len(), 1 + 2 + 49);
        let a = Message::Addr(vec![NetAddr { addr: "1.2.3.4:258".parse().unwrap(), seen: 0x0102 }]).encode();
        assert_eq!(
            hex(&a),
            "0b0100".to_string() + "00000000000000000000ffff01020304" + "0201" + "0201000000000000"
        );
        assert_eq!(Message::GetAddr.encode(), vec![10]);
        let gj = Message::GetJustified { epoch: 0x0102, block: h(0xCD), slot: 3 }.encode();
        assert_eq!(hex(&gj[..9]), "140201000000000000");
        assert_eq!(gj.len(), 1 + 64);
        assert_eq!(hex(&gj[57..]), "0300000000000000");
        let full = Message::Addr(vec![NetAddr { addr: "1.2.3.4:1".parse().unwrap(), seen: 0 }; MAX_ADDR]).encode();
        assert_eq!(full.len(), 1 + 2 + 26 * MAX_ADDR);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn addr_limits_and_canonical_ip() {
        let mut e = vec![T_ADDR];
        e.extend_from_slice(&((MAX_ADDR + 1) as u16).to_le_bytes());
        assert!(Message::decode(&e).is_err());
        let ok = Message::Addr(vec![NetAddr { addr: "1.2.3.4:1".parse().unwrap(), seen: 0 }; MAX_ADDR]);
        assert_eq!(Message::decode(&ok.encode()).unwrap(), ok);
        let m = Message::Addr(vec![NetAddr { addr: "[::ffff:1.2.3.4]:5".parse().unwrap(), seen: 1 }]);
        let Message::Addr(v) = Message::decode(&m.encode()).unwrap() else { panic!() };
        assert_eq!(v[0].addr, "1.2.3.4:5".parse().unwrap());
        assert!(Message::decode(&[T_GETADDR, 0]).is_err());
    }

    #[test]
    fn rejects_malformed() {
        for m in samples() {
            let mut e = m.encode();
            e.push(0);
            assert!(Message::decode(&e).is_err(), "trailing {}", m.name());
            let e = m.encode();
            if e.len() > 1 {
                assert!(Message::decode(&e[..e.len() - 1]).is_err(), "truncated {}", m.name());
            }
        }
        assert!(Message::decode(&[99]).is_err());
        assert!(Message::decode(&[]).is_err());
        let mut e = Message::Inv(vec![InvItem { kind: InvKind::Tx, id: h(7) }]).encode();
        e[3] = 5;
        assert!(Message::decode(&e).is_err());
    }

    #[test]
    fn counts_and_lengths_capped_before_allocation() {
        assert!(Message::decode(&[T_INV, 0xFF, 0xFF]).is_err());
        assert!(Message::decode(&[T_GETBLOCKS, 65, 0]).is_err());
        let mut e = vec![T_GETDATA];
        e.extend_from_slice(&((MAX_GETDATA + 1) as u16).to_le_bytes());
        assert!(Message::decode(&e).is_err());
        assert!(Message::decode(&[T_BLOCK, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(Message::decode(&Message::Block(vec![0; MAX_TBLOCK_BYTES + 1]).encode()).is_err());
        assert!(Message::decode(&Message::Tx(vec![0; MAX_TX_BYTES + 1]).encode()).is_err());
        assert!(Message::decode(&Message::Inv(vec![InvItem { kind: InvKind::Block, id: h(1) }; MAX_INV]).encode()).is_ok());
        assert!(Message::Block(vec![0; MAX_TBLOCK_BYTES]).encode().len() <= MAX_FRAME);
        assert!(Message::decode(&Message::Vote(vec![0; VOTE_LEN - 1]).encode()).is_err());
        assert!(Message::decode(&Message::FinalProof(vec![0; MAX_FINAL_PROOF_BYTES + 1]).encode()).is_err());
        assert!(Message::decode(&Message::Evidence(vec![0; MAX_EVIDENCE_BYTES + 1]).encode()).is_err());
        for bad in [vec![2u16, 1], vec![1, 1], vec![u16::try_from(MAX_COMPACT_VOTES).unwrap()]] {
            let m = Message::GetBlockTxn { id: h(1), txs: vec![], votes: bad };
            assert!(Message::decode(&m.encode()).is_err());
        }
        let big = Message::BlockTxn { id: h(1), txs: vec![vec![0; MAX_TBLOCK_BYTES / 2]; 2], votes: vec![vec![0; VOTE_LEN]] };
        assert!(Message::decode(&big.encode()).is_err());
        let full = Message::BlockTxn { id: h(1), txs: vec![vec![0; MAX_TBLOCK_BYTES / 2]; 2], votes: vec![] };
        assert!(full.encode().len() <= MAX_FRAME && Message::decode(&full.encode()).is_ok());
    }

    #[test]
    fn v3_layout_vectors() {
        let g = Message::GetBlockTxn { id: h(0xAA), txs: vec![1, 0x0203], votes: vec![4] }.encode();
        assert_eq!(g[0], 15);
        assert_eq!(hex(&g[49..]), "0200".to_string() + "0100" + "0302" + "0100" + "0400");
        let b = Message::BlockTxn { id: h(0xAA), txs: vec![vec![9, 8]], votes: vec![] }.encode();
        assert_eq!(hex(&b[49..]), "0100".to_string() + "02000000" + "0908" + "0000");
        assert_eq!(Message::Vote(vec![1; VOTE_LEN]).encode().len(), 1 + VOTE_LEN);
        assert_eq!(Message::Mined(vec![1, 2]).encode(), vec![13, 2, 0, 0, 0, 1, 2]);
        assert_eq!(Message::Compact(vec![3]).encode(), vec![14, 1, 0, 0, 0, 3]);
        assert_eq!(Message::FinalProof(vec![3]).encode()[0], 18);
        assert_eq!(Message::Evidence(vec![3]).encode()[0], 19);
        assert_eq!(Message::GetMined.encode(), vec![12]);
        assert_eq!(Message::Inv(vec![InvItem { kind: InvKind::FinalProof, id: h(1) }]).encode()[3], 4);
    }
}

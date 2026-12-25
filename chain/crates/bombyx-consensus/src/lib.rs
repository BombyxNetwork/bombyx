#![cfg_attr(test, allow(clippy::unwrap_used, clippy::cast_possible_truncation))]

#[cfg(all(feature = "dev-work", feature = "mainnet"))]
compile_error!("feature `dev-work` (hash-lottery placeholder) must not be enabled together with `mainnet`");

pub mod block;
pub mod compact;
pub mod header;
pub mod ledger;
pub mod params;
pub mod work;

#[cfg(test)]
mod vectors;

pub use block::{Block, BlockError, tx_root};
pub use compact::{CompactTBlock, MAX_COMPACT_TXS, MAX_COMPACT_VOTES, Missing, Rebuilt, block_vote};
pub use header::{HEADER_LEN, HEADER_V3, Header};
pub use ledger::{Aux, Evidence, FinalProof, LedgerError, Link, MEntry, SignedTBlock, TBLOCK_V1, TBlockHeader, Vote, genesis_tblock, leader_seat, mined_root, participation_slot, seat_fees_txid};
pub use params::{VESTING_MONTH, vesting, ConsensusParams, LedgerParams, KERNEL_DEV_HASH, KERNEL_POUW_V2_DEVNET, KERNEL_POUW_V2_PQ_DEVNET, KERNEL_POUW_V2_PQ_M21, KERNEL_POUW_V2_PQ_M3B};
pub use work::{Certificate, MAX_CERTIFICATE_BYTES, WorkError, WorkVerifier, check_share_target};

#[cfg(feature = "dev-work")]
pub use work::DevHashWork;

use bombyx_primitives::{Hash48, state_empty};
use bombyx_tx::Transaction;

pub fn genesis_block(params: &ConsensusParams) -> Block {
    let txs = vec![Transaction::Coinbase { height: 0, outputs: params.genesis_allocation.clone() }];
    let header = Header {
        version: HEADER_V3,
        chain_id: params.chain_id,
        height: 0,
        parent: Hash48::ZERO,
        anchor: Hash48::ZERO,
        tx_root: tx_root(&txs),
        state_root: state_empty(),
        vote_key: Hash48::ZERO,
        timestamp: params.genesis_timestamp,
        target: params.genesis_target,
        kernel_profile_id: params.kernel_profile_id,
        statement_commitment: Hash48::ZERO,
    };
    Block { header, certificate: Certificate { version: 0, proof: vec![] }, txs }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bombyx_crypto::{Keypair, SpendPolicy};
    use bombyx_primitives::{Amount, U256, block_reward};
    use bombyx_tx::{OutPoint, TxOut, build_signed_transfer};

    fn params() -> ConsensusParams {
        ConsensusParams::devnet()
    }

    fn coinbase_to(seed: u8, height: u64) -> Transaction {
        let k = Keypair::from_seed(&[seed; 32]);
        Transaction::Coinbase {
            height,
            outputs: vec![TxOut::pay(block_reward(height), SpendPolicy::MlDsa65(k.public_key().clone()).address())],
        }
    }

    fn mined(txs: Vec<Transaction>, height: u64) -> Block {
        let p = params();
        let g = genesis_block(&p);
        let mut header = Header {
            height,
            parent: g.id(),
            tx_root: tx_root(&txs),
            timestamp: p.genesis_timestamp + 120 * height,
            statement_commitment: Hash48::ZERO,
            ..g.header
        };
        let cert = DevHashWork::mine(&mut header, 0, 10_000_000).expect("found");
        Block { header, certificate: cert, txs }
    }

    #[test]
    fn network_params_are_valid_and_distinct() {
        let (a, b) = (ConsensusParams::devnet(), ConsensusParams::devnet_pouw());
        assert!(a.asert.validate() && b.asert.validate(), "pow_limit must be < 2^239 and exactly representable in compact form");
        assert_eq!(a.genesis_target, a.asert.pow_limit);
        assert_ne!(a.chain_id, b.chain_id);
        assert_ne!(genesis_block(&a).id(), genesis_block(&b).id());
        assert_eq!((a.kernel_profile_id, b.kernel_profile_id), (KERNEL_DEV_HASH, KERNEL_POUW_V2_PQ_DEVNET));
        assert_eq!((KERNEL_POUW_V2_DEVNET, KERNEL_POUW_V2_PQ_M3B, KERNEL_POUW_V2_PQ_M21, KERNEL_POUW_V2_PQ_DEVNET), (1, 2, 3, 4), "numbers are frozen; retired numbers are never reused");
        assert_eq!(b.network, "bombyx-devnet-pouw");
    }

    #[test]
    fn testnet_params_and_genesis_vector() {
        let (t, pq) = (ConsensusParams::testnet(), ConsensusParams::devnet_pouw());
        assert!(t.asert.validate());
        assert_eq!(t.network, "bombyx-testnet");
        assert_eq!(t.kernel_profile_id, KERNEL_POUW_V2_PQ_DEVNET);
        assert_eq!((t.asert.spacing_secs, t.asert.half_life_secs), (120, 3_600));
        assert_eq!(bombyx_primitives::target_to_compact(t.genesis_target), 0x1e7f_ffff);
        assert_eq!(t.genesis_target, t.asert.pow_limit);
        assert_eq!((t.genesis_timestamp, t.coinbase_maturity, t.max_block_bytes), (1_796_659_200, 500, 4 * 1024 * 1024));
        assert_eq!((t.mtp_window, t.max_future_secs), (11, 7_200));
        assert_ne!(t.chain_id, pq.chain_id);
        assert_ne!(t.dev_fund, pq.dev_fund);
        assert_eq!(genesis_block(&t).id().to_string(), "49027e1c42c29dc8da87c2ca409cff4f6d7a7cc5cd1c6ee8bd261c4670bcaec658f4cbf1eceef9ba5f89eb3fba4e6c1a");
        assert_eq!(genesis_block(&pq).id().to_string(), "00a532c28c5d776d4a8314a98fbd862de8594ccede558ce7b81a4aef36aee16a01fdce0e84787062a8be3f112c7b5de3");
        assert_eq!(genesis_block(&ConsensusParams::devnet()).id().to_string(), "8f13b306698f27d0f4253f2fce2e6f78c24aa27d1440fc22f700f8af647bbd97fab275d33d3c450da6483e3e70e9f2b7");
        assert_eq!(genesis_block(&t).header.state_root, state_empty());
    }

    #[test]
    fn header_layout() {
        let h = genesis_block(&params()).header;
        assert_eq!(h.encode_base().len(), header::BASE_HEADER_LEN);
        assert_eq!(h.encode().len(), HEADER_LEN);
        assert_eq!((header::BASE_HEADER_LEN, HEADER_LEN), (344, 392));
        let enc = h.encode();
        let mut r = bombyx_tx::codec::Reader::new(&enc);
        assert_eq!(Header::read(&mut r).unwrap(), h);
    }

    #[test]
    fn genesis_is_deterministic() {
        assert_eq!(genesis_block(&params()).id(), genesis_block(&params()).id());
        let mut other = params();
        other.chain_id = bombyx_tx::ChainId::from_network("x");
        assert_ne!(genesis_block(&params()).id(), genesis_block(&other).id());
    }

    #[test]
    fn mined_block_passes_and_roundtrips() {
        let b = mined(vec![coinbase_to(1, 1)], 1);
        let total = b.check_stateless(&params(), &DevHashWork).unwrap();
        assert_eq!(total, block_reward(1));
        let enc = b.encode();
        assert_eq!(Block::decode(&enc, params().max_block_bytes).unwrap(), b);
    }

    #[test]
    fn challenge_binds_coinbase_payee() {
        let b = mined(vec![coinbase_to(1, 1)], 1);
        let mut stolen = b.clone();
        stolen.txs = vec![coinbase_to(2, 1)];
        stolen.header.tx_root = tx_root(&stolen.txs);
        assert_eq!(
            stolen.check_stateless(&params(), &DevHashWork),
            Err(BlockError::Work(WorkError::Statement))
        );
        let mut swapped = b.clone();
        swapped.txs = vec![coinbase_to(2, 1)];
        assert_eq!(swapped.check_stateless(&params(), &DevHashWork), Err(BlockError::TxRoot));
    }

    #[test]
    fn old_work_on_new_parent_rejected() {
        let b = mined(vec![coinbase_to(1, 1)], 1);
        let mut moved = b.clone();
        moved.header.parent = Hash48([5; 48]);
        assert_eq!(
            moved.check_stateless(&params(), &DevHashWork),
            Err(BlockError::Work(WorkError::Statement))
        );
    }

    #[test]
    fn block_id_excludes_proof_and_cert_errors_are_flagged() {
        let b = mined(vec![coinbase_to(1, 1)], 1);
        let mut bad = b.clone();
        bad.certificate.proof[0] ^= 1;
        assert_eq!(bad.id(), b.id());
        assert_ne!(bad.certificate.hash(), b.certificate.hash());
        let err = bad.check_stateless(&params(), &DevHashWork).unwrap_err();
        assert!(err.is_certificate_only(), "{err:?}");
        let mut hdr = b.clone();
        hdr.header.chain_id = bombyx_tx::ChainId::from_network("other");
        assert!(!hdr.check_stateless(&params(), &DevHashWork).unwrap_err().is_certificate_only());
    }

    #[test]
    fn target_enforced() {
        let mut b = mined(vec![coinbase_to(1, 1)], 1);
        b.header.target = U256::one();
        let err = b.check_stateless(&params(), &DevHashWork).unwrap_err();
        assert!(matches!(err, BlockError::Work(WorkError::Statement | WorkError::Target)));
    }

    #[test]
    fn coinbase_rules() {
        let p = params();
        let b = mined(vec![coinbase_to(1, 2)], 1);
        assert_eq!(b.check_stateless(&p, &DevHashWork), Err(BlockError::CoinbaseHeight { got: 2, expected: 1 }));
        let k = Keypair::from_seed(&[1; 32]);
        let o = TxOut::pay(Amount::from_atoms(5).unwrap(), SpendPolicy::MlDsa65(k.public_key().clone()).address());
        let t = build_signed_transfer(&p.chain_id, &[(OutPoint { txid: Hash48::ZERO, index: 0 }, o.clone(), &k)], vec![o]).unwrap();
        let no_cb = mined(vec![t.clone()], 1);
        assert_eq!(no_cb.check_stateless(&p, &DevHashWork), Err(BlockError::CoinbasePlacement));
        let two_cb = mined(vec![coinbase_to(1, 1), coinbase_to(2, 1)], 1);
        assert_eq!(two_cb.check_stateless(&p, &DevHashWork), Err(BlockError::CoinbasePlacement));
        let dup = mined(vec![coinbase_to(1, 1), t.clone(), t], 1);
        assert_eq!(dup.check_stateless(&p, &DevHashWork), Err(BlockError::DuplicateTx));
    }

    #[test]
    fn decode_limits() {
        let b = mined(vec![coinbase_to(1, 1)], 1);
        let enc = b.encode();
        assert!(matches!(Block::decode(&enc, enc.len() - 1), Err(BlockError::TooLarge(_))));
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(matches!(Block::decode(&trailing, 1 << 22), Err(BlockError::Decode(DecodeError::Trailing(1)))));
        assert_eq!(MAX_CERTIFICATE_BYTES, 237_568);
        let declare = |len: usize| {
            let mut v = enc[..HEADER_LEN + 2].to_vec();
            v.extend_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
            Block::decode(&v, 1 << 22)
        };
        assert!(matches!(declare(MAX_CERTIFICATE_BYTES + 1), Err(BlockError::Decode(DecodeError::TooLong { .. }))));
        assert!(!matches!(declare(MAX_CERTIFICATE_BYTES), Err(BlockError::Decode(DecodeError::TooLong { .. }))));
    }

    #[test]
    fn dev_share_verification() {
        use bombyx_primitives::{meets_target, round_to_compact};
        let g = genesis_block(&params());
        let mut header = Header { target: round_to_compact(U256::one() << 220), ..g.header };
        let share = round_to_compact(header.target << 12);
        let mut start = 0;
        let cert = loop {
            let c = DevHashWork::mine_bound(&mut header, share, start, u64::MAX).expect("found");
            let mut v = [0u8; 32];
            v.copy_from_slice(&header.statement_commitment.as_bytes()[..32]);
            if !meets_target(&v, header.target) {
                break c;
            }
            start = u64::from_le_bytes(c.proof.as_slice().try_into().unwrap()) + 1;
        };
        assert_eq!(DevHashWork.verify_share(&header, &cert, share), Ok(()));
        assert_eq!(DevHashWork.verify(&header, &cert), Err(WorkError::Target), "a share is not a block");
        assert_eq!(DevHashWork.verify_share(&header, &cert, header.target), Err(WorkError::Target));
        assert_eq!(DevHashWork.verify_share(&header, &cert, header.target >> 1), Err(WorkError::ShareTarget));
        assert_eq!(DevHashWork.verify_share(&header, &cert, share + U256::one()), Err(WorkError::ShareTarget));
        assert_eq!(DevHashWork.verify_share(&header, &cert, U256::zero()), Err(WorkError::ShareTarget));
        let mut h2 = header;
        h2.timestamp += 1;
        assert_eq!(DevHashWork.verify_share(&h2, &cert, share), Err(WorkError::Statement));
    }

    use bombyx_tx::codec::DecodeError;
}

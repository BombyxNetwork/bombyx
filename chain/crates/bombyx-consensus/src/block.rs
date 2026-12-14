use std::collections::HashSet;

use bombyx_primitives::{Amount, Hash48, merkle_root};
use bombyx_tx::codec::{DecodeError, Reader, Writer};
use bombyx_tx::{Transaction, TxError};

use crate::header::{HEADER_V3, Header};
use crate::params::ConsensusParams;
use crate::work::{Certificate, MAX_CERTIFICATE_BYTES, WorkError, WorkVerifier};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Block {
    pub header: Header,
    pub certificate: Certificate,
    pub txs: Vec<Transaction>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockError {
    #[error("decode: {0}")]
    Decode(#[from] DecodeError),
    #[error("tx {index}: {err}")]
    Tx { index: usize, err: TxError },
    #[error("block too large: {0} bytes")]
    TooLarge(usize),
    #[error("unsupported header version {0}")]
    Version(u32),
    #[error("wrong chain id")]
    ChainId,
    #[error("unsupported kernel profile {0}")]
    KernelProfile(u32),
    #[error("first transaction must be the only coinbase")]
    CoinbasePlacement,
    #[error("coinbase height {got} != header height {expected}")]
    CoinbaseHeight { got: u64, expected: u64 },
    #[error("tx root mismatch")]
    TxRoot,
    #[error("duplicate txid in block")]
    DuplicateTx,
    #[error("contract fuel limits exceed block maximum")]
    TooMuchFuel,
    #[error("work: {0}")]
    Work(#[from] WorkError),
}

impl BlockError {
    pub fn is_certificate_only(&self) -> bool {
        matches!(self, Self::Work(e) if e.is_certificate_only())
    }
}

pub fn tx_root(txs: &[Transaction]) -> Hash48 {
    let leaves: Vec<Hash48> = txs.iter().map(Transaction::wtxid).collect();
    merkle_root(&leaves)
}

impl Block {
    pub fn id(&self) -> Hash48 {
        self.header.id()
    }

    pub fn coinbase(&self) -> Option<&Transaction> {
        self.txs.first().filter(|t| t.is_coinbase())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.header.encode())
            .u16(self.certificate.version)
            .bytes(&self.certificate.proof)
            .count(self.txs.len());
        for tx in &self.txs {
            w.raw(&tx.encode());
        }
        w.into_bytes()
    }

    pub fn decode(buf: &[u8], max_block_bytes: usize) -> Result<Self, BlockError> {
        if buf.len() > max_block_bytes {
            return Err(BlockError::TooLarge(buf.len()));
        }
        let mut r = Reader::new(buf);
        let header = Header::read(&mut r)?;
        let version = r.u16()?;
        let proof = r.bytes("certificate", MAX_CERTIFICATE_BYTES)?.to_vec();
        let n = r.count("txs", max_block_bytes / 64)?;
        let mut txs = Vec::with_capacity(n.min(1024));
        for index in 0..n {
            txs.push(Transaction::read(&mut r).map_err(|err| BlockError::Tx { index, err })?);
        }
        r.finish()?;
        Ok(Self { header, certificate: Certificate { version, proof }, txs })
    }

    pub fn check_stateless(
        &self,
        params: &ConsensusParams,
        work: &dyn WorkVerifier,
    ) -> Result<Amount, BlockError> {
        let size = self.encode().len();
        if size > params.max_block_bytes {
            return Err(BlockError::TooLarge(size));
        }
        let h = &self.header;
        if h.version != HEADER_V3 {
            return Err(BlockError::Version(h.version));
        }
        if h.chain_id != params.chain_id {
            return Err(BlockError::ChainId);
        }
        if h.kernel_profile_id != params.kernel_profile_id {
            return Err(BlockError::KernelProfile(h.kernel_profile_id));
        }
        let coinbase_total = match self.txs.split_first() {
            Some((Transaction::Coinbase { height, .. }, rest))
                if rest.iter().all(|t| !t.is_coinbase()) =>
            {
                if *height != h.height {
                    return Err(BlockError::CoinbaseHeight { got: *height, expected: h.height });
                }
                self.txs[0].check_sanity().map_err(|err| BlockError::Tx { index: 0, err })?
            }
            _ => return Err(BlockError::CoinbasePlacement),
        };
        let mut seen = HashSet::with_capacity(self.txs.len());
        seen.insert(self.txs[0].txid());
        for (index, tx) in self.txs.iter().enumerate().skip(1) {
            tx.check_sanity().map_err(|err| BlockError::Tx { index, err })?;
            if !seen.insert(tx.txid()) {
                return Err(BlockError::DuplicateTx);
            }
        }
        let fuel = self.txs.iter().try_fold(0u64, |acc, t| acc.checked_add(t.block_fuel()));
        if fuel.is_none_or(|f| f > params.max_block_fuel) {
            return Err(BlockError::TooMuchFuel);
        }
        if tx_root(&self.txs) != h.tx_root {
            return Err(BlockError::TxRoot);
        }
        work.verify(h, &self.certificate)?;
        Ok(coinbase_total)
    }
}

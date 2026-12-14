use bombyx_primitives::{Hash48, TaggedHasher, domain};

use crate::codec::Writer;
use crate::tx::{ChainId, Transaction, TxOut};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SighashError {
    #[error("coinbase has no sighash")]
    Coinbase,
    #[error("spent outputs: got {got}, inputs {inputs}")]
    SpentCount { got: usize, inputs: usize },
    #[error("input index {0} out of range")]
    Index(usize),
}

pub fn sighash(
    chain: &ChainId,
    tx: &Transaction,
    spent: &[TxOut],
    input_index: usize,
) -> Result<Hash48, SighashError> {
    if tx.is_coinbase() {
        return Err(SighashError::Coinbase);
    }
    let inputs = tx.signed_inputs();
    if spent.len() != inputs.len() {
        return Err(SighashError::SpentCount { got: spent.len(), inputs: inputs.len() });
    }
    let idx = u16::try_from(input_index)
        .ok()
        .filter(|_| input_index < inputs.len())
        .ok_or(SighashError::Index(input_index))?;

    let mut w = Writer::new();
    w.hash(&chain.0).raw(&tx.encode_stripped()).count(spent.len());
    for o in spent {
        o.write(&mut w);
    }
    w.u16(idx);
    let mut h = TaggedHasher::new(domain::SIGHASH);
    h.update(&w.into_bytes());
    Ok(h.finalize())
}

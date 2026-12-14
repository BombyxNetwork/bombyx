use bombyx_primitives::{Hash48, Target, U256, domain, tagged_hash};
use bombyx_tx::ChainId;
use bombyx_tx::codec::{DecodeError, Reader, Writer};

pub const HEADER_V3: u32 = 3;
pub const BASE_HEADER_LEN: usize = 4 + 48 + 8 + 48 + 48 + 48 + 48 + 48 + 8 + 32 + 4;
pub const HEADER_LEN: usize = BASE_HEADER_LEN + 48;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub version: u32,
    pub chain_id: ChainId,
    pub height: u64,
    pub parent: Hash48,
    pub anchor: Hash48,
    pub tx_root: Hash48,
    pub state_root: Hash48,
    pub vote_key: Hash48,
    pub timestamp: u64,
    pub target: Target,
    pub kernel_profile_id: u32,
    pub statement_commitment: Hash48,
}

impl Header {
    fn write_base(&self, w: &mut Writer) {
        w.u32(self.version)
            .hash(&self.chain_id.0)
            .u64(self.height)
            .hash(&self.parent)
            .hash(&self.anchor)
            .hash(&self.tx_root)
            .hash(&self.state_root)
            .hash(&self.vote_key)
            .u64(self.timestamp)
            .raw(&self.target.to_big_endian())
            .u32(self.kernel_profile_id);
    }

    pub fn encode_base(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write_base(&mut w);
        w.into_bytes()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write_base(&mut w);
        w.hash(&self.statement_commitment);
        w.into_bytes()
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u32()?;
        let chain_id = ChainId(r.hash()?);
        let height = r.u64()?;
        let parent = r.hash()?;
        let anchor = r.hash()?;
        let tx_root = r.hash()?;
        let state_root = r.hash()?;
        let vote_key = r.hash()?;
        let timestamp = r.u64()?;
        let mut t = [0u8; 32];
        for b in &mut t {
            *b = r.u8()?;
        }
        let target = U256::from_big_endian(&t);
        let kernel_profile_id = r.u32()?;
        let statement_commitment = r.hash()?;
        Ok(Self {
            version,
            chain_id,
            height,
            parent,
            anchor,
            tx_root,
            state_root,
            vote_key,
            timestamp,
            target,
            kernel_profile_id,
            statement_commitment,
        })
    }

    pub fn challenge(&self) -> Hash48 {
        tagged_hash(domain::POUW_CHALLENGE, &self.encode_base())
    }

    pub fn id(&self) -> Hash48 {
        tagged_hash(domain::BLOCK_ID, &self.encode())
    }
}

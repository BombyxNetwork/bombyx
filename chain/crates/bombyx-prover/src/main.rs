use bombyx_consensus::{Certificate, DevHashWork, Header};
use bombyx_primitives::Target;
use bombyx_prover::{Result, Sealer};

struct DevSealer;

impl Sealer for DevSealer {
    fn seal(&self, header: &mut Header, bound: Target) -> Result<Certificate> {
        let mut s = [0u8; 8];
        getrandom::fill(&mut s).map_err(|e| e.to_string())?;
        DevHashWork::mine_bound(header, bound, u64::from_le_bytes(s), u64::MAX).ok_or_else(|| "nonce space exhausted".to_string())
    }
}

fn main() {
    bombyx_prover::main_with(&DevSealer);
}

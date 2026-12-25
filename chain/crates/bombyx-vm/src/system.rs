use bombyx_primitives::{Hash32, Hash48, state_root_of, system_program_id};

use crate::{Account, Meta, loader_id, program_meta_id};

pub const PROGRAMS: [(&str, &[u8]); 5] = [
    ("brc1", include_bytes!("../system/brc1.wasm")),
    ("multisig", include_bytes!("../system/multisig.wasm")),
    ("escrow", include_bytes!("../system/escrow.wasm")),
    ("airdrop", include_bytes!("../system/airdrop.wasm")),
    ("wbomx", include_bytes!("../system/wbomx.wasm")),
];

pub fn genesis_accounts() -> Vec<(Hash32, Account)> {
    let mut v: Vec<(Hash32, Account)> = PROGRAMS
        .iter()
        .flat_map(|(name, code)| {
            let id = system_program_id(name);
            let program = Account { owner: loader_id(), balance: 0, data: code.to_vec(), executable: true };
            let mut meta = Meta { authority: None, idl: Vec::new() }.account();
            meta.balance = 0;
            [(id, program), (program_meta_id(&id), meta)]
        })
        .collect();
    v.sort_by_key(|a| a.0);
    v
}

pub fn genesis_state_root() -> Hash48 {
    let leaves: Vec<_> = genesis_accounts().iter().map(|(id, a)| (*id, a.value_hash())).collect();
    state_root_of(&leaves)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_vectors() {
        let want = [
            ("brc1", "219e270215571df4e34537b6ac6dbe878d0089864d55dc039de92e6790c89a1b"),
            ("multisig", "b0ba78821855e2a0bab52c550de94bc008cf8ba60c4ec098c69d7205ae42c333"),
            ("escrow", "f13698677daa5b3b9c68d2b0974677648981bbe5a9eb396134d6dea8e3bcae67"),
            ("airdrop", "67eb3bd7f4df4c895801b80e972a850ec65c657372bb7092dffc14bfba77c8c1"),
            ("wbomx", "35a45e1d124b4799269eb8bada34c0251756758c2158856a4554c85d64ce258d"),
        ];
        for ((name, _), (n, id)) in PROGRAMS.iter().zip(want) {
            assert_eq!((*name, system_program_id(name).to_string()), (n, id.to_string()));
        }
        assert_eq!(genesis_accounts().len(), 10);
        assert_eq!(
            genesis_state_root().to_string(),
            "ce9f42978a18b0ed822b4a079fb01610791c15c148afb03e415486d742afd4b9a9da4cc04f5e44c72b6cd018344ad6e0"
        );
    }
}

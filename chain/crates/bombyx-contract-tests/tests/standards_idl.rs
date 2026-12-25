#![allow(clippy::unwrap_used)]

use bombyx_contract_tests::standard;
use bombyx_wallet::idl::{Idl, section};

fn check(name: &str, instructions: usize, events: usize, errors: usize) {
    let wasm = standard(name);
    let idl = std::str::from_utf8(section(&wasm).unwrap().unwrap()).unwrap().to_string();
    let path = format!("{}/../../contracts/standards/{name}/{name}.idl.json", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("BOMBYX_BLESS_IDL").is_some() {
        std::fs::write(&path, &idl).unwrap();
    }
    assert_eq!(idl, std::fs::read_to_string(&path).unwrap(), "{name}: IDL does not match the frozen file");
    let p = Idl::parse(&idl).unwrap();
    assert_eq!((p.name.as_str(), p.instructions.len(), p.events.len(), p.errors.len()), (format!("bombyx-std-{name}").as_str(), instructions, events, errors));
}

#[test]
fn brc1_idl_frozen() {
    check("brc1", 14, 7, 3);
}

#[test]
fn multisig_idl_frozen() {
    check("multisig", 7, 5, 5);
}

#[test]
fn escrow_idl_frozen() {
    check("escrow", 3, 3, 1);
}

#[test]
fn airdrop_idl_frozen() {
    check("airdrop", 4, 4, 2);
}

#[test]
fn wbomx_idl_frozen() {
    check("wbomx", 3, 3, 0);
}

#[test]
fn genesis_system_programs_are_reproducible() {
    for (name, code) in bombyx_vm::system::PROGRAMS {
        assert!(standard(name) == code, "{name}: crates/bombyx-vm/system/{name}.wasm differs from a fresh build; run scripts/build-system-programs.sh");
    }
}

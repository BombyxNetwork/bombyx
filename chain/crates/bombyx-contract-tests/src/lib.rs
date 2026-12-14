pub use bombyx_contract_test::*;

pub fn example(name: &str) -> Vec<u8> {
    build_wasm(concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts"), &format!("bombyx-example-{name}"))
}

pub fn standard(name: &str) -> Vec<u8> {
    build_wasm(concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts"), &format!("bombyx-std-{name}"))
}

#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut stats = bombyx_fuzz::targets::Stats::default();
    bombyx_fuzz::targets::fuzz_block(data, &mut stats);
});

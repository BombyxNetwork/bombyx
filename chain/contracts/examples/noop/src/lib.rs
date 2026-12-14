#![no_std]

use bombyx_contract::{Ctx, Result, entrypoint};

entrypoint!(process);

fn process(_: &Ctx, _: &[u8]) -> Result {
    Ok(())
}

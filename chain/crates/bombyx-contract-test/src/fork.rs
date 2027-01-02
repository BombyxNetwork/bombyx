//! Live remote-state forking for [`Sandbox`] (Foundry `vm.createFork` equivalent).
//!
//! Creates a [`Sandbox`] initialized with the remote node's tip environment (`height`, `mining_height`, `time`)
//! and a lazy account loader backed by JSON-RPC `getaccount`. Every remote program, PDA, or token account is
//! pulled on demand on first read and cached locally without touching the remote chain.

use bombyx_chain::sandbox::Sandbox;
use bombyx_primitives::Hash32;
use bombyx_vm::{Account, Env};
use bombyx_wallet::rpc::{self, Rpc};

/// Creates a forked [`Sandbox`] against a public HTTP(S) RPC endpoint (e.g. `https://rpc.bombyx.network`).
pub fn fork(rpc_url: &str) -> Result<Sandbox, String> {
    let client = Rpc::public(rpc_url)?;
    fork_rpc(client)
}

/// Creates a forked [`Sandbox`] backed by an already-configured [`Rpc`] client (public or authenticated local node).
pub fn fork_rpc(client: Rpc) -> Result<Sandbox, String> {
    let info = rpc::info(&client)?;
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut sb = Sandbox::new();
    sb.env = Env {
        height: info.height,
        mining_height: info.mining_height,
        time,
    };
    for (name, _) in bombyx_vm::system::PROGRAMS {
        sb.label(bombyx_vm::system_program_id(name), name);
    }
    sb.set_loader(move |id: &Hash32| -> Option<Account> {
        let info = rpc::account(&client, *id).ok()??;
        Some(Account {
            owner: info.owner,
            balance: info.balance,
            data: info.data,
            executable: info.executable,
        })
    });
    Ok(sb)
}

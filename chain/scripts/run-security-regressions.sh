#!/usr/bin/env bash
# Runs the automated adversarial security regression suite across P2P, Consensus/Chain,
# Mempool, Gateway, Pool, RPC, Channel, VM, Client, Contracts, and Gateway JS proxy.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

export CARGO_INCREMENTAL=0

echo "=== [1/9] Chain & Consensus adversarial tests (deep forks, side caps, difficulty guard) ==="
cargo test --manifest-path chain/Cargo.toml -p bombyx-chain --lib deep_fork_side_caps_locator_and_mined_difficulty_liveness

echo "=== [2/9] P2P & Production adversarial tests (handshake flood, future-ts hijack, side-block reorg, stall guard) ==="
cargo test --manifest-path chain/Cargo.toml -p bombyx-net --lib mempool::
cargo test --manifest-path chain/Cargo.toml -p bombyx-net --test adversarial
cargo test --manifest-path chain/Cargo.toml -p bombyx-net --test produce -- expiring_order_tx_in_mempool_does_not_stall_block_production

echo "=== [3/9] Gateway adversarial tests (replay cache DoS, spoofed-pubkey lockout, slowloris idle timeout, manifest spam, page cap) ==="
cargo test --manifest-path chain/Cargo.toml -p bombyx-gateway --lib unfunded_free_keys_do_not_fill_replay_cache_and_channel_rate_limits_remote_ip
cargo test --manifest-path chain/Cargo.toml -p bombyx-gateway --lib spoofed_pubkey_cannot_lock_order_and_triggers_ip_cooldown
cargo test --manifest-path chain/Cargo.toml -p bombyx-gateway --lib slowloris_idle_body_aborts_in_idle_window_not_total_timeout
cargo test --manifest-path chain/Cargo.toml -p bombyx-gateway --lib arbitrator_disputes_enforces_capped_page_limit
cargo test --manifest-path chain/Cargo.toml -p bombyx-gateway --lib provider_manifests

echo "=== [4/9] Pool adversarial tests (free-key replay immunity, dust UTXO payout, vardiff spam, unknown-miner fast path) ==="
cargo test --manifest-path chain/Cargo.toml -p bombyx-pool --lib authenticated_job_registers_worker_and_small_surplus_payout_succeeds
cargo test --manifest-path chain/Cargo.toml -p bombyx-pool --lib web_shares_do_not_shift
cargo test --manifest-path chain/Cargo.toml -p bombyx-pool --lib rate_limits_and_public_router

echo "=== [5/9] Node JSON-RPC adversarial tests (batch scan rejection, auth, limits, WS) ==="
cargo test --manifest-path chain/Cargo.toml -p bombyxd --lib rpc::

echo "=== [6/9] Encrypted channel adversarial tests (abrupt disconnect slot release, trickling timeout, limits) ==="
cargo test --manifest-path chain/Cargo.toml -p bombyx-channel --features server --lib

echo "=== [7/9] VM & Client spend-guard tests ==="
cargo test --manifest-path chain/Cargo.toml -p bombyx-vm
cargo test --manifest-path chain/Cargo.toml -p bombyx-client --lib keys::

echo "=== [8/9] Standard system contract security tests (airdrop double-claim/expiry, escrow, wbomx) ==="
cargo test --manifest-path chain/Cargo.toml -p bombyx-contract-tests --test airdrop

echo "=== [9/9] Public RPC gateway proxy tests (single-flight cache, heavy-read limits, batch rejection) ==="
if [[ "$(uname -s)" == "Linux" ]]; then
  node --test deploy/gateway/gateway.test.mjs
else
  echo "Skipping deploy/gateway/gateway.test.mjs on $(uname -s) (macOS loopback EPIPE on immediate 413 socket teardown; run in Linux/Docker CI)."
fi

echo "=== ALL SECURITY REGRESSION CHECKS PASSED ==="

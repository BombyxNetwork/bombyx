use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use bombyx_consensus::ConsensusParams;
use bombyx_crypto::{Address, Keypair};
use bombyx_primitives::{Amount, Hash32, Hash48};
use bombyx_tx::Transaction;
use bombyx_vm::{Meta, program_meta_id};
use bombyx_wallet::contract as wc;
use bombyx_wallet::rpc::{self, Rpc};
use serde_json::{Value, json};

use crate::contract::{Call, DecodedEvent, Idl, decode_event};
use crate::error::net;
use crate::{Error, Network, Result, keys};

pub use bombyx_wallet::rpc::{AccountInfo as Account, Info as NodeInfo};

const POLL: Duration = Duration::from_millis(250);

/// A connection to a Bombyx node that signs for one [`Network`].
///
/// Methods that send a transaction wait until it is in a block, so the next transaction from the same key
/// can spend its change.
#[derive(Clone, Debug)]
pub struct Client {
    rpc: Rpc,
    network: Network,
    params: ConsensusParams,
    timeout: Duration,
}

/// Where a transaction was confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirmation {
    /// Transaction ID.
    pub txid: Hash48,
    /// Block that contains the transaction.
    pub block: Hash48,
    /// Ledger height of that block.
    pub height: u64,
}

/// State of a transaction as seen by the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    /// Waiting in the mempool.
    Pending,
    /// In a block on the best chain. `finalized` becomes `true` once the block is final.
    Confirmed {
        /// Block that contains the transaction.
        block: Hash48,
        /// Ledger height of that block.
        height: u64,
        /// Whether the block is final.
        finalized: bool,
    },
    /// Neither in the mempool nor on the best chain.
    Unknown,
}

/// A deployed program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deployment {
    /// Program ID.
    pub program: Hash32,
    /// Deployment transaction.
    pub deploy: Confirmation,
    /// IDL registration transaction, when the module carried an IDL.
    pub idl: Option<Confirmation>,
}

/// A log entry written by a program during a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    /// Program that wrote the entry.
    pub program: Hash32,
    /// Entry bytes.
    pub data: Vec<u8>,
}

/// The result of a confirmed contract call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// Where the call was confirmed.
    pub confirmation: Confirmation,
    /// Program the transaction called.
    pub program: Option<Hash32>,
    /// Whether the call succeeded. A failed call is still included and still pays its fee.
    pub ok: bool,
    /// Exit code. `0` on success.
    pub exit_code: i32,
    /// Why the call failed.
    pub error: Option<String>,
    /// Gas used.
    pub gas_used: u64,
    /// Data returned by the program.
    pub return_data: Vec<u8>,
    /// Logs, in order, including those written by programs it called.
    pub logs: Vec<Log>,
}

impl Receipt {
    /// Events written by the called program, decoded with its IDL.
    pub fn events(&self, idl: &Idl) -> Vec<DecodedEvent> {
        self.logs.iter().filter(|l| Some(l.program) == self.program).filter_map(|l| decode_event(idl, &l.data)).collect()
    }
}

/// The result of a simulated call. Nothing is sent and no state changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Simulation {
    /// Whether the call would succeed.
    pub ok: bool,
    /// Gas the call used.
    pub gas_used: u64,
    /// Exit code. `0` on success.
    pub exit_code: i32,
    /// Why the call would fail.
    pub error: Option<String>,
    /// Data the program returned.
    pub return_data: Vec<u8>,
    /// Logs the call wrote.
    pub logs: Vec<Log>,
}

impl Client {
    /// Connects to a node at an HTTP(S) URL, such as [`PUBLIC_DEVNET_RPC`](crate::PUBLIC_DEVNET_RPC).
    ///
    /// Fails with [`Error::WrongChain`] if the node is not on `network`.
    pub fn connect(url: &str, network: Network) -> Result<Self> {
        Self::new(Rpc::public(url)?, network)
    }

    /// Connects to the public devnet.
    pub fn public_devnet() -> Result<Self> {
        Self::connect(crate::PUBLIC_DEVNET_RPC, Network::DevnetPouw)
    }

    /// Connects to a node's authenticated RPC at `addr`, such as `127.0.0.1:18545`, using its cookie file.
    ///
    /// `reel node` keeps its cookie under the Reel cache directory; `bombyxd run` writes `<data file>.cookie`.
    pub fn local(addr: &str, cookie: impl AsRef<Path>, network: Network) -> Result<Self> {
        let addr: SocketAddr = addr.parse().map_err(|_| Error::Invalid(format!("{addr:?}: expected IP:PORT")))?;
        Self::new(Rpc::with_cookie(addr, cookie.as_ref())?, network)
    }

    fn new(rpc: Rpc, network: Network) -> Result<Self> {
        let params = network.params();
        let info = rpc::info(&rpc).map_err(net)?;
        if info.raw["chain_id"].as_str() != Some(params.chain_id.0.to_string().as_str()) {
            return Err(Error::WrongChain { node: info.network, expected: network.node_name() });
        }
        Ok(Self { rpc, network, params, timeout: Duration::from_secs(180) })
    }

    /// Sets how long methods wait for a transaction to be confirmed. The default is three minutes.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The network this client signs for.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Sends a raw JSON-RPC request. See the node RPC reference for methods and parameters.
    pub fn request(&self, method: &str, params: Value) -> Result<Value> {
        self.rpc.call(method, params).map_err(net)
    }

    /// Chain height, tip and peer count.
    pub fn info(&self) -> Result<NodeInfo> {
        rpc::info(&self.rpc).map_err(net)
    }

    /// Spendable BOMX held by `address`.
    pub fn balance(&self, address: &Address) -> Result<Amount> {
        let coins = rpc::spendable(&self.rpc, *address).map_err(net)?;
        Amount::sum(coins.iter().map(|(_, o)| o.value)).map_err(|e| Error::Invalid(e.to_string()))
    }

    /// A contract account, or `None` if it does not exist.
    pub fn account(&self, id: &Hash32) -> Result<Option<Account>> {
        rpc::account(&self.rpc, *id).map_err(net)
    }

    /// The IDL registered for `program`, or `None` if it has none.
    pub fn idl(&self, program: &Hash32) -> Result<Option<Idl>> {
        let Some(a) = self.account(&program_meta_id(program))? else { return Ok(None) };
        let account = bombyx_vm::Account { owner: a.owner, balance: a.balance, data: a.data, executable: a.executable };
        let Some(meta) = Meta::of(&account).filter(|m| !m.idl.is_empty()) else { return Ok(None) };
        let json = std::str::from_utf8(&meta.idl).map_err(|_| Error::Invalid("registered IDL is not UTF-8".into()))?;
        Idl::parse(json).map(Some).map_err(Error::Invalid)
    }

    /// Whether a transaction is pending, confirmed or unknown to the node.
    pub fn status(&self, txid: &Hash48) -> Result<TxStatus> {
        let v = self.request("txstatus", json!([txid.to_string()]))?;
        Ok(match v["status"].as_str() {
            Some("mempool") => TxStatus::Pending,
            Some("unknown") => TxStatus::Unknown,
            Some("confirmed") => TxStatus::Confirmed {
                block: bombyx_wallet::parse_hash(v["block"].as_str().unwrap_or_default()).map_err(net)?,
                height: v["height"].as_u64().ok_or_else(|| net("txstatus: missing height".into()))?,
                finalized: v["final"].as_bool().unwrap_or(false),
            },
            s => return Err(net(format!("txstatus: unexpected status {s:?}"))),
        })
    }

    /// Waits until a transaction is in a block on the best chain.
    pub fn wait(&self, txid: &Hash48) -> Result<Confirmation> {
        let end = Instant::now() + self.timeout;
        loop {
            if let TxStatus::Confirmed { block, height, .. } = self.status(txid)? {
                return Ok(Confirmation { txid: *txid, block, height });
            }
            if Instant::now() >= end {
                return Err(Error::Timeout(*txid));
            }
            std::thread::sleep(POLL);
        }
    }

    fn submit(&self, tx: &Transaction) -> Result<Confirmation> {
        let txid = rpc::submit_tx(&self.rpc, tx).map_err(net)?;
        let end = Instant::now() + self.timeout;
        loop {
            match rpc::tx_check(&self.rpc, tx).map_err(net)? {
                rpc::TxCheck::Confirmed { .. } => return self.wait(&txid),
                rpc::TxCheck::Conflicted => return Err(Error::Conflicted(txid)),
                rpc::TxCheck::Mempool | rpc::TxCheck::Missing => {}
            }
            if Instant::now() >= end {
                return Err(Error::Timeout(txid));
            }
            std::thread::sleep(POLL);
        }
    }

    /// Pays `amount` from `from` to `to` and waits for confirmation. The fee is set from the transaction size.
    pub fn send(&self, from: &Keypair, to: &Address, amount: Amount) -> Result<Confirmation> {
        if amount == Amount::ZERO {
            return Err(Error::Invalid("amount must be above zero".into()));
        }
        let payer = keys::address(from);
        let coins: Vec<_> = rpc::spendable(&self.rpc, payer).map_err(net)?.into_iter().map(|(op, o)| (op, o, from)).collect();
        let reg = rpc::registered(&self.rpc, [payer]).map_err(net)?;
        let (tx, _) = bombyx_wallet::account::build_payment(&self.params.chain_id, &coins, &reg, *to, amount, None, payer)?;
        self.submit(&tx)
    }

    /// Deploys a WebAssembly module and, if it carries an IDL, registers the IDL. Waits for both.
    ///
    /// Programs cannot be upgraded. `payer` becomes the IDL authority and pays the deposit for the code.
    pub fn deploy(&self, payer: &Keypair, wasm: &[u8]) -> Result<Deployment> {
        let idl = bombyx_wallet::idl::section(wasm)?.map(<[u8]>::to_vec);
        let code = if idl.is_some() { bombyx_wallet::idl::strip(wasm)? } else { wasm.to_vec() };
        let (tx, _) = wc::deploy_tx(&self.rpc, &self.params.chain_id, payer, code, None, None).map_err(net)?;
        let deploy = self.submit(&tx)?;
        let program = tx.deployed_program().ok_or_else(|| net("not a deploy".to_string()))?;
        let idl = idl.map(|json| self.set_idl(payer, &program, &json)).transpose()?;
        Ok(Deployment { program, deploy, idl })
    }

    /// Registers or replaces the IDL of `program`. `authority` must hold the program's IDL authority.
    pub fn set_idl(&self, authority: &Keypair, program: &Hash32, idl_json: &[u8]) -> Result<Confirmation> {
        let json = std::str::from_utf8(idl_json).map_err(|_| Error::Invalid("IDL is not UTF-8".into()))?;
        Idl::parse(json)?;
        let meta = self.account(&program_meta_id(program))?.ok_or_else(|| Error::Invalid(format!("program {program} has no metadata account")))?;
        let deposit = bombyx_vm::min_balance(bombyx_vm::META_HEADER + idl_json.len()).saturating_sub(meta.balance);
        let mut body = wc::loader_body(&bombyx_vm::LoaderIx::SetIdl { program: *program, idl: idl_json.to_vec() }, deposit)?;
        let sim = wc::fit_gas(&self.rpc, &mut body, &[keys::address(authority)], self.params.max_block_gas).map_err(net)?;
        let sim = simulation(&sim)?;
        if !sim.ok {
            return Err(Error::Rejected { exit_code: sim.exit_code, name: None, message: sim.error });
        }
        let (tx, _) = wc::call_tx(&self.rpc, &self.params.chain_id, authority, &[], body, None).map_err(net)?;
        self.submit(&tx)
    }

    /// Runs `call` against the current chain state without sending it. `signers` are treated as having signed.
    pub fn simulate(&self, call: &Call, signers: &[Address]) -> Result<Simulation> {
        let mut body = call.body.clone();
        body.gas_limit = call.gas.unwrap_or(self.params.max_block_gas);
        simulation(&wc::simulate(&self.rpc, &body, signers).map_err(net)?)
    }

    /// Sends a contract call signed by `payer` and waits for its receipt.
    ///
    /// Unless the call has a fixed gas limit, it is simulated first: a call that would fail returns
    /// [`Error::Rejected`] and nothing is sent. A call that fails on chain returns [`Error::Failed`].
    pub fn call(&self, payer: &Keypair, call: &Call) -> Result<Receipt> {
        self.call_with(payer, &[], call)
    }

    /// Like [`Client::call`], with additional keys that also sign the transaction.
    pub fn call_with(&self, payer: &Keypair, cosigners: &[&Keypair], call: &Call) -> Result<Receipt> {
        let mut body = call.body.clone();
        let signers: Vec<Address> = std::iter::once(payer).chain(cosigners.iter().copied()).map(keys::address).collect();
        match call.gas {
            Some(limit) => body.gas_limit = limit,
            None => {
                let sim = simulation(&wc::fit_gas(&self.rpc, &mut body, &signers, self.params.max_block_gas).map_err(net)?)?;
                if !sim.ok {
                    return Err(Error::Rejected { exit_code: sim.exit_code, name: call.error_name(sim.exit_code), message: sim.error });
                }
            }
        }
        body.check().map_err(|e| Error::Invalid(e.to_string()))?;
        let (tx, _) = wc::call_tx(&self.rpc, &self.params.chain_id, payer, cosigners, body, None).map_err(net)?;
        let confirmation = self.submit(&tx)?;
        let receipt = self.receipt(&confirmation.txid)?.ok_or_else(|| net(format!("no receipt for {}", confirmation.txid)))?;
        if receipt.ok {
            Ok(receipt)
        } else {
            let name = call.error_name(receipt.exit_code);
            Err(Error::Failed { receipt: Box::new(receipt), name })
        }
    }

    /// The receipt of a confirmed contract call, or `None` if the transaction is not on the best chain.
    pub fn receipt(&self, txid: &Hash48) -> Result<Option<Receipt>> {
        let t = self.request("gettx", json!([txid.to_string()]))?;
        if t.is_null() {
            return Ok(None);
        }
        let logs = wc::logs(&self.rpc, txid).map_err(net)?;
        let height = logs.height.as_u64().ok_or_else(|| net("gettx: missing height".into()))?;
        let r = logs.receipt;
        Ok(Some(Receipt {
            confirmation: Confirmation { txid: *txid, block: logs.block, height },
            program: logs.called,
            ok: r.ok,
            exit_code: r.exit_code,
            error: r.error,
            gas_used: r.gas_used,
            return_data: r.return_data,
            logs: r.logs.into_iter().map(|l| Log { program: l.program, data: l.data }).collect(),
        }))
    }
}

fn simulation(v: &Value) -> Result<Simulation> {
    let hexes = |k: &str| -> Result<Vec<Vec<u8>>> {
        v[k].as_array().ok_or_else(|| net(format!("simulatecall: missing {k}")))?.iter()
            .map(|h| bombyx_wallet::hex_bytes(h.as_str().unwrap_or_default()).map_err(net)).collect()
    };
    let programs = v["log_programs"].as_array().ok_or_else(|| net("simulatecall: missing log_programs".into()))?;
    let logs = programs.iter().zip(hexes("logs_hex")?)
        .map(|(p, data)| Ok(Log { program: bombyx_wallet::parse_id(p.as_str().unwrap_or_default()).map_err(net)?, data }))
        .collect::<Result<Vec<_>>>()?;
    Ok(Simulation {
        ok: v["ok"].as_bool().ok_or_else(|| net("simulatecall: missing ok".into()))?,
        gas_used: v["gas_used"].as_u64().unwrap_or(0),
        exit_code: v["exit_code"].as_i64().and_then(|c| i32::try_from(c).ok()).unwrap_or(0),
        error: v["error"].as_str().map(str::to_string),
        return_data: bombyx_wallet::hex_bytes(v["return_hex"].as_str().unwrap_or_default()).map_err(net)?,
        logs,
    })
}

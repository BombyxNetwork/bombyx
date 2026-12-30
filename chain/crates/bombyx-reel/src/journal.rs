use crate::{
    client::{Client, receipt},
    config::Settings,
    node,
};
use bombyx_primitives::{Hash32, tagged_hash32};
use bombyx_tx::Transaction;
use bombyx_wallet::{Result, idl::Idl, parse_id, rpc};
use bombyxd::contract;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::PathBuf,
    time::{Duration, Instant},
};

pub fn digest(bytes: &[u8]) -> String {
    tagged_hash32(b"bombyx/reel/v1/input", bytes).to_string()
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Signed,
    Confirmed,
    Final,
    Failed,
}

#[derive(Serialize, Deserialize)]
struct Step {
    input: Value,
    digest: String,
    txid: String,
    raw: String,
    program: Option<String>,
    fee: u64,
    status: Status,
}

#[derive(Serialize, Deserialize)]
struct State {
    chain_id: String,
    genesis: String,
    instance: Option<String>,
    steps: BTreeMap<String, Step>,
}

pub struct Journal {
    _lock: Option<File>,
    path: Option<PathBuf>,
    state: State,
    restart: Option<String>,
    wait_final: bool,
    pub repeat: bool,
}

fn lock(s: &Settings) -> Result<(File, PathBuf)> {
    let dir = s.root.join(".reel").join(&s.network);
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let f = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join("lock"))
        .map_err(|e| e.to_string())?;
    f.try_lock().map_err(|e| {
        format!(
            "{} is locked: {e}. Wait for the other reel process.",
            dir.display()
        )
    })?;
    Ok((f, dir.join("state.json")))
}

pub fn reset(s: &Settings) -> Result<Value> {
    let (_lock, path) = lock(s)?;
    if path.try_exists().map_err(|e| e.to_string())? {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(json!({"reset":s.network}))
}

impl Journal {
    pub fn open(c: &Client, restart: Option<String>, wait_final: bool) -> Result<Self> {
        let (_lock, path) = lock(c.s)?;
        let chain_id = c.params.chain_id.0.to_string();
        let info = c.rpc.call("getinfo", json!([]))?;
        if info["chain_id"] != chain_id {
            return Err(format!(
                "RPC chain_id does not match {}. Check reel.toml and --network.",
                c.s.chain
            ));
        }
        let genesis = rpc::block_hash(&c.rpc, 0)?
            .ok_or("Missing genesis ID. Check the RPC endpoint.")?
            .to_string();
        let instance = node::instance_id(&c.s.rpc)?;
        let state = match fs::read(&path) {
            Ok(bytes) => {
                let data: State = serde_json::from_slice(&bytes).map_err(|e| {
                    format!(
                        "{}: {e}. Restore the record before retrying.",
                        path.display()
                    )
                })?;
                if data.chain_id != chain_id || data.genesis != genesis || data.instance != instance
                {
                    return Err(format!(
                        "Network identity changed. The local chain may have been rebuilt. Check the RPC before using reel --network {} --reset.",
                        c.s.network
                    ));
                }
                data
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State {
                chain_id,
                genesis,
                instance,
                steps: BTreeMap::new(),
            },
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        if let Some(id) = &restart
            && !state.steps.contains_key(id)
        {
            return Err(format!(
                "No recorded step {id} to restart. Check the step name."
            ));
        }
        Ok(Self {
            _lock: Some(_lock),
            path: Some(path),
            state,
            restart,
            wait_final,
            repeat: false,
        })
    }

    pub fn read_only(c: &Client) -> Result<Self> {
        let chain_id = c.params.chain_id.0.to_string();
        let empty = || State {
            chain_id: chain_id.clone(),
            genesis: String::new(),
            instance: None,
            steps: BTreeMap::new(),
        };
        if !c.s.has_project {
            return Ok(Self {
                _lock: None,
                path: None,
                state: empty(),
                restart: None,
                wait_final: false,
                repeat: false,
            });
        }
        let path = c.s.root.join(".reel").join(&c.s.network).join("state.json");
        let state = match fs::read(&path) {
            Ok(bytes) => {
                let data: State = serde_json::from_slice(&bytes).map_err(|e| {
                    format!(
                        "{}: {e}. Restore the record before retrying.",
                        path.display()
                    )
                })?;
                let instance = node::instance_id(&c.s.rpc).ok().flatten();
                if data.chain_id != chain_id
                    || (instance.is_some() && data.instance != instance)
                {
                    empty()
                } else {
                    data
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => empty(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self {
            _lock: None,
            path: Some(path),
            state,
            restart: None,
            wait_final: false,
            repeat: false,
        })
    }

    pub fn status_json(&self, network: &str, rpc: &str) -> Value {
        let steps: Vec<_> = self
            .state
            .steps
            .iter()
            .map(|(id, s)| {
                let mut row = json!({
                    "id": id,
                    "status": s.status,
                    "txid": s.txid,
                    "fee_atoms": s.fee.to_string(),
                });
                if let Some(p) = &s.program {
                    row["program"] = json!(p);
                }
                row
            })
            .collect();
        json!({
            "network": network,
            "rpc": rpc,
            "chain_id": self.state.chain_id,
            "genesis": self.state.genesis,
            "steps": steps,
        })
    }

    pub fn programs(&self) -> Result<BTreeMap<String, Hash32>> {
        let mut out = BTreeMap::new();
        for (id, step) in &self.state.steps {
            if let Some(p) = &step.program
                && matches!(step.status, Status::Confirmed | Status::Final)
            {
                out.insert(id.clone(), parse_id(p)?);
            }
        }
        Ok(out)
    }

    pub fn artifact(&self, p: Hash32) -> Option<&str> {
        let key = p.to_string();
        self.state
            .steps
            .values()
            .find(|s| s.program.as_ref() == Some(&key))?
            .input["artifact"]
            .as_str()
    }

    pub fn check_restart(&self, ids: &[String]) -> Result<()> {
        if let Some(id) = &self.restart
            && !ids.contains(id)
        {
            return Err(format!(
                "Step {id} is not part of this command. Choose one of {}.",
                ids.join(", ")
            ));
        }
        Ok(())
    }

    fn reuses(&self, id: &str, step: &Step, input: &Value) -> bool {
        if self.restart.as_deref() == Some(id) {
            return false;
        }
        match step.status {
            Status::Signed => true,
            Status::Confirmed => !self.repeat || (self.wait_final && step.input == *input),
            Status::Final | Status::Failed => !self.repeat,
        }
    }

    fn save(&self) -> Result<()> {
        let path = self.path.as_ref().ok_or("journal is read-only")?;
        let dir = path.parent().ok_or("missing state directory")?;
        let mut f = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
        serde_json::to_writer(&mut f, &self.state).map_err(|e| e.to_string())?;
        f.as_file().sync_all().map_err(|e| e.to_string())?;
        f.persist(path).map_err(|e| e.to_string())?;
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| e.to_string())
    }

    pub fn transact(
        &mut self,
        c: &Client,
        id: &str,
        input: Value,
        idl: Option<&Idl>,
        sign: impl FnOnce() -> Result<(Transaction, u64)>,
    ) -> Result<Value> {
        let hash = digest(input.to_string().as_bytes());
        let tx = if let Some(step) = self.state.steps.get(id)
            && self.reuses(id, step, &input)
        {
            if step.digest != hash || step.input != input {
                let keys = input
                    .as_object()
                    .ok_or("invalid step input")?
                    .keys()
                    .filter(|k| step.input[*k] != input[*k])
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "Step {id} input changed ({keys}). Review {} before using --restart {id}.",
                    step.txid
                ));
            }
            let bytes = hex::decode(&step.raw).map_err(|e| e.to_string())?;
            let tx = Transaction::decode(&bytes).map_err(|e| e.to_string())?;
            if tx.txid().to_string() != step.txid
                || tx.encode() != bytes
                || deployed(&tx) != step.program
            {
                return Err(format!(
                    "Corrupt record for {id}. Restore the original state.json."
                ));
            }
            eprintln!("resuming {id} {}", step.txid);
            tx
        } else {
            let (tx, fee) = sign()?;
            let program = deployed(&tx);
            if program.is_some() {
                self.state.steps.remove(&format!("{id}.idl"));
            }
            self.state.steps.insert(
                id.into(),
                Step {
                    input,
                    digest: hash,
                    raw: hex::encode(tx.encode()),
                    txid: tx.txid().to_string(),
                    program,
                    fee,
                    status: Status::Signed,
                },
            );
            self.save()?;
            eprintln!("signed {id} {}", tx.txid());
            tx
        };
        self.settle(c, id, &tx, idl)
            .map_err(|e| format!("{id} {}: {e}", tx.txid()))
    }

    fn settle(
        &mut self,
        c: &Client,
        id: &str,
        tx: &Transaction,
        idl: Option<&Idl>,
    ) -> Result<Value> {
        let txid = tx.txid();
        let interval = if node::loopback(&c.s.rpc).is_some() {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(2)
        };
        let start = Instant::now();
        let timeout = Duration::from_secs(if self.wait_final { 1800 } else { 180 });
        let mut sent = false;
        let mut missing_after_send: u32 = 0;
        let mut checked = None;
        loop {
            let v = c
                .rpc
                .call("txstatus", json!([txid.to_string()]))
                .map_err(|e| format!("{e}. Rerun the same command to check confirmation."))?;
            match v["status"].as_str() {
                Some("unknown") if !sent => {
                    rpc::submit_tx(&c.rpc,tx).map_err(|e|format!("{e}. Rerun to reconcile the same transaction. Only use --restart {id} after checking its status."))?;
                    sent = true;
                    missing_after_send = 0;
                    eprintln!("submitted {id} {txid}");
                }
                Some("mempool") => {
                    missing_after_send = 0;
                }
                Some("unknown") => {
                    let check = c
                        .rpc
                        .call("txstatus", json!([txid.to_string(), hex::encode(tx.encode())]))
                        .ok();
                    if let Some(st) = check.as_ref().and_then(|x| x["status"].as_str()) {
                        if st == "conflicted" {
                            return Err(format!(
                                "Transaction conflicted (an input was spent by another transaction). Check status before using --restart {id}."
                            ));
                        }
                        if st == "missing" {
                            missing_after_send += 1;
                            if missing_after_send >= 3 {
                                return Err(format!(
                                    "Transaction dropped from mempool before confirmation. Rerun to resubmit or use --restart {id}."
                                ));
                            }
                        }
                    }
                }
                Some("confirmed") => {
                    let finalized = v["final"].as_bool().ok_or("txstatus: missing final")?;
                    let is_contract =
                        matches!(tx, Transaction::Deploy { .. } | Transaction::Call { .. });
                    if is_contract
                        && checked
                            .as_ref()
                            .is_none_or(|(block, _)| *block != v["block"])
                    {
                        let logs = contract::logs(&c.rpc, &txid)?;
                        if !logs.receipt.ok {
                            self.state.steps.get_mut(id).expect("recorded step").status =
                                Status::Failed;
                            self.save()?;
                            return Err(crate::client::execution_error(&logs.receipt, idl));
                        }
                        let cpi = c.cpi_idls(self, &logs);
                        checked = Some((json!(logs.block.to_string()), receipt(&logs, idl, &cpi, c.net)));
                    }
                    let status = if finalized {
                        Status::Final
                    } else {
                        Status::Confirmed
                    };
                    let step = self.state.steps.get_mut(id).expect("recorded step");
                    if step.status != status {
                        step.status = status;
                        self.save()?;
                        eprintln!("confirmed {id} {txid}");
                    }
                    if finalized || !self.wait_final {
                        let step = &self.state.steps[id];
                        let mut out = json!({"step":id,"txid":step.txid,"fee_atoms":step.fee.to_string(),"status":step.status,"height":v["height"]});
                        if let Some(p) = &step.program {
                            out["program"] = json!(p)
                        }
                        if let Some((_, r)) = checked {
                            out["receipt"] = r
                        }
                        if let Some(base) = &c.s.explorer {
                            out["explorer"] =
                                json!(format!("{}/tx/{txid}", base.trim_end_matches('/')))
                        }
                        return Ok(out);
                    }
                }
                _ => return Err(format!("Unexpected txstatus {v}. Check the RPC endpoint.")),
            }
            if start.elapsed() >= timeout {
                return Err("Confirmation timeout. Rerun the same command to continue.".into());
            }
            std::thread::sleep(interval);
        }
    }
}

fn deployed(tx: &Transaction) -> Option<String> {
    tx.deployed_program().map(|p| p.to_string())
}

use std::path::PathBuf;

use bombyx_crypto::Address;
use bombyx_orders::ANCHOR_WINDOW_BLOCKS;
use bombyx_primitives::Hash48;
use bombyx_tx::{ChainId, Lock, OrderAction, OrderTerms, Party};
use bombyx_wallet::action::{anchored, build_action};
use bombyx_wallet::auth::{AuthFile, AuthRequest, sign};
use bombyx_wallet::open::{Draft, accept, describe_terms, finish_open, propose};
use bombyx_wallet::rpc::{Rpc, RpcArgs, State, state, submit_tx};
use bombyx_wallet::{Result, address_of, load_key, parse_bomx, parse_hash, parse_user_address, read_file, write_new};
use clap::{Subcommand, ValueEnum};


#[derive(Subcommand)]
pub enum OrderCmd {
    /// Customer: propose an order draft (select the customer's inputs; output escrow and change)
    Propose {
        #[command(flatten)]
        rpc: RpcArgs,
        /// Customer key
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        arbitrator: String,
        /// Budget (BOMX)
        #[arg(long)]
        budget: String,
        /// Bond the provider must lock (BOMX)
        #[arg(long)]
        bond: String,
        /// Dispute deposit (BOMX)
        #[arg(long)]
        deposit: String,
        /// Maximum slash for the whole order (BOMX, at most the bond)
        #[arg(long)]
        max_penalty: String,
        /// Unilateral close challenge window (blocks)
        #[arg(long, default_value_t = 720)]
        challenge_blocks: u32,
        /// Review window after delivery (blocks)
        #[arg(long, default_value_t = 360)]
        review_blocks: u32,
        /// Arbitration window after a dispute (blocks)
        #[arg(long, default_value_t = 720)]
        arb_blocks: u32,
        #[arg(long)]
        out: PathBuf,
    },
    /// Provider: review a draft, add the bond and your inputs, pay the opening fee, and sign
    Accept {
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Customer: check the provider-signed draft, sign it, and submit it
    Open {
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        draft: PathBuf,
    },
    /// Show an order's on-chain state
    Show {
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        order: String,
    },
    /// Sign an off-chain authorization and write it to a file for the submitting party
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        order: String,
        #[arg(long)]
        out: PathBuf,
        #[command(subcommand)]
        what: SignCmd,
    },
    /// Submit an order action
    Act {
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        order: String,
        /// Wait until the action is in a block; if it is evicted (for example, its deadline height passed), rebuild it at the new height and resubmit
        #[arg(long)]
        wait: bool,
        #[command(subcommand)]
        action: ActCmd,
    },
}

#[derive(Subcommand, Clone)]
pub enum SignCmd {
    /// Customer: cumulative receipt
    Receipt {
        #[arg(long)]
        seq: u64,
        /// Cumulative amount (BOMX)
        #[arg(long)]
        cumulative: String,
    },
    /// Provider: authorize a checkpoint at a receipt's (seq, cumulative)
    Checkpoint {
        #[arg(long)]
        seq: u64,
        /// Cumulative amount (BOMX)
        #[arg(long)]
        cumulative: String,
    },
    /// Provider: authorize a challenge at a receipt's (seq, cumulative)
    Challenge {
        #[arg(long)]
        seq: u64,
        /// Cumulative amount (BOMX)
        #[arg(long)]
        cumulative: String,
    },
    /// Customer: micro-batch pre-authorization (conditional receipt)
    Batch {
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        cumulative: String,
        #[arg(long)]
        price: String,
        /// Delivery deadline height
        #[arg(long)]
        deliver_by: u64,
        /// Input commitment (96 hex digits)
        #[arg(long)]
        input: String,
    },
    /// Customer or provider: cooperative close at a cumulative amount
    Close {
        #[arg(long)]
        cumulative: String,
    },
    /// Customer or provider: start a unilateral close
    Start {
        #[arg(long, value_enum)]
        party: PartyArg,
        /// Provider only: receipt sequence bound into start-close (requires --cumulative)
        #[arg(long)]
        seq: Option<u64>,
        /// Provider only: receipt cumulative amount (BOMX) bound into start-close (requires --seq)
        #[arg(long)]
        cumulative: Option<String>,
    },
    /// Gateway: result is available
    Avail {
        #[arg(long)]
        seq: u64,
        /// Result commitment (96 hex digits)
        #[arg(long)]
        result: String,
    },
    /// Provider: authorize delivering a micro-batch on chain
    Deliver {
        #[arg(long)]
        seq: u64,
        /// Batch cumulative amount (BOMX)
        #[arg(long)]
        cumulative: String,
        /// Batch price (BOMX)
        #[arg(long)]
        price: String,
        /// Batch delivery deadline (block height)
        #[arg(long)]
        deliver_by: u64,
        /// Input commitment (96 hex digits)
        #[arg(long)]
        input: String,
        /// Result commitment (96 hex digits)
        #[arg(long)]
        result: String,
        /// Optional attached receipt sequence (requires --receipt-cumulative)
        #[arg(long)]
        receipt_seq: Option<u64>,
        /// Optional attached receipt cumulative amount (BOMX, requires --receipt-seq)
        #[arg(long)]
        receipt_cumulative: Option<String>,
    },
    /// Customer: dispute the pending micro-batch
    Dispute {
        #[arg(long)]
        seq: u64,
    },
    /// Arbitrator: rule on the pending micro-batch
    Ruling {
        #[arg(long)]
        seq: u64,
        /// Rule for the provider (otherwise for the customer)
        #[arg(long)]
        for_provider: bool,
        /// Amount taken from the bond for the customer when ruling for the customer (BOMX)
        #[arg(long, default_value = "0")]
        penalty: String,
    },
}

impl SignCmd {
    fn request(self) -> Result<AuthRequest> {
        Ok(match self {
            SignCmd::Receipt { seq, cumulative } => AuthRequest::Receipt { seq, cumulative: parse_bomx(&cumulative)? },
            SignCmd::Checkpoint { seq, cumulative } => AuthRequest::Checkpoint { seq, cumulative: parse_bomx(&cumulative)? },
            SignCmd::Challenge { seq, cumulative } => AuthRequest::Challenge { seq, cumulative: parse_bomx(&cumulative)? },
            SignCmd::Batch { seq, cumulative, price, deliver_by, input } => AuthRequest::Batch {
                seq,
                cumulative: parse_bomx(&cumulative)?,
                price: parse_bomx(&price)?,
                deliver_by,
                input: parse_hash(&input)?,
            },
            SignCmd::Close { cumulative } => AuthRequest::Close { cumulative: parse_bomx(&cumulative)? },
            SignCmd::Start { party, seq, cumulative } => {
                let party = match party {
                    PartyArg::Customer => Party::Customer,
                    PartyArg::Provider => Party::Provider,
                };
                let receipt = match (seq, cumulative) {
                    (None, None) => None,
                    (Some(s), Some(c)) => {
                        if party != Party::Provider {
                            return Err("only the provider may bind a receipt into start-close".into());
                        }
                        Some((s, parse_bomx(&c)?))
                    }
                    _ => return Err("start-close receipt requires both --seq and --cumulative".into()),
                };
                AuthRequest::Start { party, receipt }
            }
            SignCmd::Avail { seq, result } => AuthRequest::Avail { seq, result: parse_hash(&result)? },
            SignCmd::Deliver { seq, cumulative, price, deliver_by, input, result, receipt_seq, receipt_cumulative } => {
                let receipt = match (receipt_seq, receipt_cumulative) {
                    (None, None) => None,
                    (Some(rs), Some(rc)) => Some((rs, parse_bomx(&rc)?)),
                    _ => return Err("deliver receipt requires both --receipt-seq and --receipt-cumulative".into()),
                };
                AuthRequest::Deliver {
                    seq,
                    cumulative: parse_bomx(&cumulative)?,
                    price: parse_bomx(&price)?,
                    deliver_by,
                    input: parse_hash(&input)?,
                    result: parse_hash(&result)?,
                    receipt,
                }
            }
            SignCmd::Dispute { seq } => AuthRequest::Dispute { seq },
            SignCmd::Ruling { seq, for_provider, penalty } => {
                AuthRequest::Ruling { seq, for_provider, penalty: parse_bomx(&penalty)? }
            }
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum PartyArg {
    Customer,
    Provider,
}

#[derive(Subcommand, Clone)]
pub enum ActCmd {
    /// Settle the accepted part using a customer receipt and provider authorization; the order continues
    Checkpoint {
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        provider: PathBuf,
    },
    /// Close at a cumulative amount authorized by both parties
    CoopClose {
        #[arg(long)]
        customer: PathBuf,
        #[arg(long)]
        provider: PathBuf,
    },
    /// Start a unilateral close (provider may attach the latest receipt bound in --auth)
    StartClose {
        #[arg(long)]
        auth: PathBuf,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    /// Submit a receipt with a higher sequence and cumulative amount during the challenge window (with provider authorization)
    Challenge {
        #[arg(long)]
        receipt: PathBuf,
        #[arg(long)]
        provider: PathBuf,
    },
    /// Settle after the challenge window ends
    Finalize,
    /// Deliver a micro-batch: customer pre-authorization, gateway availability confirmation, and provider authorization (optionally with the previous receipt, to checkpoint and deliver in one transaction)
    Deliver {
        #[arg(long)]
        batch: PathBuf,
        #[arg(long)]
        avail: PathBuf,
        #[arg(long)]
        provider: PathBuf,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    /// Dispute: the key must fund the deposit
    Dispute {
        #[arg(long)]
        auth: PathBuf,
        /// Key that funds the deposit (usually the customer)
        #[arg(long)]
        key: PathBuf,
    },
    /// Submit an arbitration ruling
    Ruling {
        #[arg(long)]
        auth: PathBuf,
    },
    /// Settle the pending micro-batch after its window ends
    Expire,
}

pub fn run(cmd: OrderCmd, chain: &ChainId, dev_fund: Address) -> Result<()> {
    match cmd {
        OrderCmd::Propose {
            rpc,
            key,
            provider,
            gateway,
            arbitrator,
            budget,
            bond,
            deposit,
            max_penalty,
            challenge_blocks,
            review_blocks,
            arb_blocks,
            out,
        } => {
            let rpc = &rpc.require()?;
            let cust = load_key(&key)?;
            let net = bombyx_wallet::rpc::node_net(rpc)?;
            let terms = OrderTerms {
                customer: address_of(&cust),
                provider: parse_user_address(&provider, net)?,
                gateway: parse_user_address(&gateway, net)?,
                arbitrator: parse_user_address(&arbitrator, net)?,
                budget: parse_bomx(&budget)?,
                bond_required: parse_bomx(&bond)?,
                dispute_deposit: parse_bomx(&deposit)?,
                max_penalty: parse_bomx(&max_penalty)?,
                challenge_blocks,
                review_blocks,
                arb_blocks,
            };
            let d = propose(rpc, &cust, terms)?;
            write_new(&out, &d.encode())?;
            println!("order {}", d.order_id()?);
        }
        OrderCmd::Accept { rpc, key, draft, out } => {
            let prov = load_key(&key)?;
            let d = accept(&rpc.require()?, chain, &prov, Draft::decode(&read_file(&draft)?)?)?;
            write_new(&out, &d.encode())?;
            println!("order {}", d.order_id()?);
        }
        OrderCmd::Open { rpc, key, draft } => {
            let cust = load_key(&key)?;
            let d = Draft::decode(&read_file(&draft)?)?;
            let oid = d.order_id()?;
            let tx = finish_open(chain, &cust, d)?;
            println!("txid {}\norder {oid}", submit_tx(&rpc.require()?, &tx)?);
        }
        OrderCmd::Show { rpc, order } => show(&rpc.require()?, parse_hash(&order)?)?,
        OrderCmd::Sign { key, order, out, what } => {
            let kp = load_key(&key)?;
            let f = sign(chain, &kp, parse_hash(&order)?, what.request()?)?;
            write_new(&out, &f.encode())?;
        }
        OrderCmd::Act { rpc, order, wait, action } => act(&rpc.require()?, chain, dev_fund, parse_hash(&order)?, &action, wait)?,
    }
    Ok(())
}

fn show(rpc: &Rpc, order: Hash48) -> Result<()> {
    let s = state(rpc, &order)?;
    println!("order  {order}\nmining height {}", s.mining_height);
    match &s.escrow {
        None => println!("escrow none (order closed or unknown)"),
        Some((op, o)) => {
            let Lock::Escrow(e) = &o.lock else { return Err("escrow output has wrong lock".into()) };
            println!("escrow {} {} value {}", op.txid, op.index, o.value);
            println!("{}", describe_terms(e));
            println!("settled {} seq {} penalty {}", e.settled, e.seq, e.penalty);
            if let Some(c) = e.closing {
                println!("closing cumulative {} seq {} deadline {}", c.cumulative, c.seq, c.deadline);
            }
            if let Some(p) = e.pending {
                println!(
                    "pending seq {} cumulative {} price {} review_deadline {} arb_deadline {}",
                    p.seq,
                    p.cumulative,
                    p.price,
                    p.review_deadline,
                    p.arb_deadline.map_or("-".into(), |d| d.to_string())
                );
            }
            if s.pending_in_mempool {
                println!("an action spending this escrow is in the mempool");
            }
        }
    }
    match &s.bond {
        None => println!("bond   none"),
        Some((op, o)) => println!("bond   {} {} value {}", op.txid, op.index, o.value),
    }
    Ok(())
}

fn action_of(cmd: &ActCmd, order: &Hash48) -> Result<OrderAction> {
    Ok(match cmd {
        ActCmd::Checkpoint { receipt, provider } => {
            let r = AuthFile::load(receipt, "receipt", order)?.receipt()?;
            let p = AuthFile::load(provider, "checkpoint", order)?;
            if p.u64("seq")? != r.seq || p.amount("cumulative")? != r.cumulative {
                return Err("provider checkpoint authorization does not match receipt seq/cumulative".into());
            }
            OrderAction::Checkpoint { receipt: r, provider: p.auth }
        }
        ActCmd::CoopClose { customer, provider } => {
            let (c, p) = (AuthFile::load(customer, "close", order)?, AuthFile::load(provider, "close", order)?);
            let cumulative = c.amount("cumulative")?;
            if p.amount("cumulative")? != cumulative {
                return Err("customer and provider signed different cumulative amounts".into());
            }
            OrderAction::CoopClose { cumulative, customer: c.auth, provider: p.auth }
        }
        ActCmd::StartClose { auth, receipt } => {
            let a = AuthFile::load(auth, "start", order)?;
            let initiator = a.party()?;
            let bound = a.opt_receipt_meta()?;
            let receipt = match receipt {
                Some(r) => Some(AuthFile::load(r, "receipt", order)?.receipt()?),
                None => None,
            };
            if initiator == Party::Customer && (receipt.is_some() || bound.is_some()) {
                return Err("customer start-close cannot attach a receipt".into());
            }
            if receipt.as_ref().map(|r| (r.seq, r.cumulative)) != bound {
                return Err("start-close receipt does not match the receipt bound in --auth".into());
            }
            OrderAction::StartClose { initiator, auth: a.auth, receipt, anchor: 0 }
        }
        ActCmd::Challenge { receipt, provider } => {
            let r = AuthFile::load(receipt, "receipt", order)?.receipt()?;
            let p = AuthFile::load(provider, "challenge", order)?;
            if p.u64("seq")? != r.seq || p.amount("cumulative")? != r.cumulative {
                return Err("provider challenge authorization does not match receipt seq/cumulative".into());
            }
            OrderAction::Challenge { receipt: r, provider: p.auth }
        }
        ActCmd::Finalize => OrderAction::Finalize,
        ActCmd::Deliver { batch, avail, provider, receipt } => {
            let (b, a, p) = (
                AuthFile::load(batch, "batch", order)?,
                AuthFile::load(avail, "avail", order)?,
                AuthFile::load(provider, "deliver", order)?,
            );
            let batch_val = b.batch()?;
            let result_commitment = a.hash("result")?;
            if a.u64("seq")? != batch_val.seq {
                return Err("batch and availability confirmation are for different sequence numbers".into());
            }
            let receipt = match receipt {
                Some(r) => Some(AuthFile::load(r, "receipt", order)?.receipt()?),
                None => None,
            };
            let bound = receipt.as_ref().map(|r| (r.seq, r.cumulative));
            if p.u64("seq")? != batch_val.seq
                || p.amount("cumulative")? != batch_val.cumulative
                || p.amount("price")? != batch_val.price
                || p.u64("deliver_by")? != batch_val.deliver_by
                || p.hash("input")? != batch_val.input_commitment
                || p.hash("result")? != result_commitment
                || p.opt_deliver_receipt_meta()? != bound
            {
                return Err("provider deliver authorization does not match batch, result, or receipt".into());
            }
            OrderAction::Deliver {
                batch: batch_val,
                result_commitment,
                gateway: a.auth,
                provider: p.auth,
                receipt,
                anchor: 0,
            }
        }
        ActCmd::Dispute { auth, .. } => OrderAction::Dispute { auth: AuthFile::load(auth, "dispute", order)?.auth, anchor: 0 },
        ActCmd::Ruling { auth } => {
            let a = AuthFile::load(auth, "ruling", order)?;
            OrderAction::Ruling { for_provider: a.bool("for_provider")?, penalty: a.amount("penalty")?, auth: a.auth }
        }
        ActCmd::Expire => OrderAction::Expire,
    })
}

fn landed(rpc: &Rpc, s: &State, txid: Hash48) -> Result<bool> {
    if rpc.is_url() {
        let v = rpc.call("txstatus", serde_json::json!([txid.to_string()]))?;
        return match v["status"].as_str() {
            Some("confirmed") => Ok(true),
            Some("mempool" | "unknown") => Ok(false),
            _ => Err("unexpected txstatus reply".into()),
        };
    }
    if s.escrow.as_ref().is_some_and(|(op, _)| op.txid == txid) {
        return Ok(true);
    }
    Ok(!rpc.call("gettx", serde_json::json!([txid.to_string()]))?.is_null())
}

fn act(rpc: &Rpc, chain: &ChainId, dev_fund: Address, order: Hash48, cmd: &ActCmd, wait: bool) -> Result<()> {
    let action = action_of(cmd, &order)?;
    let funder = match cmd {
        ActCmd::Dispute { key, .. } => Some(load_key(key)?),
        _ => None,
    };
    let (_, has_anchor) = anchored(&action, 0);
    let (mut tx, mut at, miner) = build_action(rpc, chain, dev_fund, &order, &action, funder.as_ref())?;
    println!("txid {}", submit_tx(rpc, &tx)?);
    let note = if has_anchor { format!(" (anchor {at}, valid through mining height {})", at + ANCHOR_WINDOW_BLOCKS) } else { String::new() };
    println!("fee {miner} (miner share) mining height {at}{note}");
    if !wait {
        return Ok(());
    }
    const MAX_REBUILDS: u32 = 20;
    let mut rebuilds = 0;
    loop {
        std::thread::sleep(std::time::Duration::from_millis(if rpc.is_url() { 2000 } else { 500 }));
        let s = state(rpc, &order)?;
        let txid = tx.txid();
        if landed(rpc, &s, txid)? {
            println!("confirmed {txid} at or before mining height {}", s.mining_height);
            return Ok(());
        }
        if !s.pending_in_mempool && s.mining_height >= at {
            rebuilds += 1;
            if rebuilds > MAX_REBUILDS {
                return Err(format!("not mined after {MAX_REBUILDS} rebuilds"));
            }
            let (t, h, _) = build_action(rpc, chain, dev_fund, &order, &action, funder.as_ref())?;
            (tx, at) = (t, h);
            println!("rebuilt for mining height {at}: txid {}", submit_tx(rpc, &tx)?);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use bombyx_consensus::ConsensusParams;
    use bombyx_crypto::SpendPolicy;
    use bombyx_net::NodeHandle;
    use bombyx_crypto::Keypair;
    use bombyx_orders::fee_split;
    use bombyx_primitives::Amount;
    use bombyx_tx::{EscrowLock, Transaction};
    use bombyx_wallet::rpc::spendable;
    use bombyx_wallet::write_new;

    use super::*;

    const CHALLENGE: u32 = 3;
    const REVIEW: u32 = 3;
    const ARB: u32 = 3;

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }
    fn addr(k: &Keypair) -> Address {
        SpendPolicy::MlDsa65(k.public_key().clone()).address()
    }
    fn bomx(milli: u64) -> Amount {
        Amount::from_atoms(milli * 100_000).unwrap()
    }

    struct Net {
        node: crate::testnode::TestNode,
        n: Arc<NodeHandle>,
        rpc: Rpc,
        p: ConsensusParams,
        cust: Keypair,
        prov: Keypair,
        gw: Keypair,
        arb: Keypair,
        miner: Keypair,
        dir: PathBuf,
    }

    impl Net {
        fn new(tag: &str) -> Self {
            let node = crate::testnode::TestNode::new(&format!("order-{tag}"), &[]);
            let (n, rpc, p, dir) = (node.n.clone(), node.rpc.clone(), node.n.params().clone(), node.dir.clone());
            let net = Self { node, n, rpc, p, cust: kp(1), prov: kp(2), gw: kp(4), arb: kp(5), miner: kp(3), dir };
            net.node.fund(addr(&net.cust));
            net.node.fund(addr(&net.prov));
            net
        }

        fn mine(&self) -> u64 {
            self.node.mine_m(addr(&self.miner)).header.height
        }

        fn bal(&self, a: Address) -> u64 {
            spendable(&self.rpc, a).unwrap().iter().map(|(_, o)| o.value.atoms()).sum()
        }

        fn mining_height(&self) -> u64 {
            self.n.info().unwrap().mining_height
        }

        fn terms(&self) -> OrderTerms {
            OrderTerms {
                customer: addr(&self.cust),
                provider: addr(&self.prov),
                gateway: addr(&self.gw),
                arbitrator: addr(&self.arb),
                budget: bomx(5_000),
                bond_required: bomx(2_000),
                dispute_deposit: bomx(1_000),
                max_penalty: bomx(1_000),
                challenge_blocks: CHALLENGE,
                review_blocks: REVIEW,
                arb_blocks: ARB,
            }
        }

        fn open(&self) -> (Hash48, u64) {
            let chain = &self.p.chain_id;
            let d = propose(&self.rpc, &self.cust, self.terms()).unwrap();
            let d = accept(&self.rpc, chain, &self.prov, Draft::decode(&d.encode()).unwrap()).unwrap();
            let d = Draft::decode(&d.encode()).unwrap();
            let fee = d.spent.iter().map(|o| o.value.atoms()).sum::<u64>() - d.tx.outputs().iter().map(|o| o.value.atoms()).sum::<u64>();
            let oid = d.order_id().unwrap();
            let tx = finish_open(chain, &self.cust, d).unwrap();
            submit_tx(&self.rpc, &tx).unwrap();
            self.mine();
            (oid, fee)
        }

        fn sign(&self, k: &Keypair, oid: Hash48, name: &str, what: SignCmd) -> PathBuf {
            let p = self.dir.join(name);
            write_new(&p, &sign(&self.p.chain_id, k, oid, what.request().unwrap()).unwrap().encode()).unwrap();
            p
        }

        fn act(&self, oid: Hash48, cmd: ActCmd) -> Result<()> {
            act(&self.rpc, &self.p.chain_id, self.p.dev_fund, oid, &cmd, false)
        }

        fn escrow(&self, oid: &Hash48) -> Option<EscrowLock> {
            state(&self.rpc, oid).unwrap().escrow.map(|(_, o)| match o.lock {
                Lock::Escrow(e) => *e,
                _ => panic!("not escrow"),
            })
        }
    }

    use bombyx_gateway::pricing::dev;

    const P_IN: u64 = 5_000_000_000;
    const P_OUT: u64 = 1_250_000_000;

    fn manifest() -> Vec<u8> {
        dev::manifest(P_IN, P_OUT, 16).encode().into_bytes()
    }

    fn input() -> String {
        format!("{}\n{}\n", dev::request("1", "toy-1", "a", Some(4)), dev::request("2", "toy-1", "b", Some(4)))
    }

    fn run_echo(prov: &bombyx_gateway::cli::Conn) -> u64 {
        use bombyx_gateway::cli::{fetch_input, poll, submit_result};
        let mut after = 0;
        for (o, s) in poll(prov).unwrap() {
            let r = dev::echo(&fetch_input(prov, &o, s).unwrap()).unwrap();
            after = submit_result(prov, &o, s, &r).unwrap();
        }
        after
    }

    struct Gw {
        addr: std::net::SocketAddr,
        cust: bombyx_gateway::cli::Conn,
        prov: bombyx_gateway::cli::Conn,
        _rt: tokio::runtime::Runtime,
    }

    impl Net {
        fn gateway(&self) -> Gw {
            use bombyx_gateway::{api, rules, store};
            let model = rules::Model::new(manifest(), dev::TOY_TOKENIZER.as_bytes().to_vec()).unwrap();
            let gw = rules::Gateway::new(self.p.chain_id, kp(4), vec![model], rules::Limits::default()).unwrap();
            let st = store::Store::open(&self.dir.join("gw"), gw).unwrap();
            let app = api::App::new(st, Box::new(api::RpcChain(self.rpc.clone())));
            let rt = tokio::runtime::Runtime::new().unwrap();
            let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
            let addr = l.local_addr().unwrap();
            rt.spawn(api::serve(l, app));
            let conn = |i: u8, name: &str| {
                let d = self.dir.join(name);
                std::fs::create_dir_all(&d).unwrap();
                let key = d.join("key");
                std::fs::write(&key, hex::encode([i; 32])).unwrap();
                bombyx_gateway::cli::conn(addr, &key, &d)
            };
            Gw { addr, cust: conn(1, "c"), prov: conn(2, "p"), _rt: rt }
        }
    }

    #[test]
    fn gateway_receipt_path_then_deliver_with_receipt() {
        use bombyx_gateway::cli::{fetch_result, poll, submit_batch};
        let t = Net::new("gw-ok");
        let p = addr(&t.prov);
        let (oid, _) = t.open();
        let g = t.gateway();
        let p0 = t.bal(p);
        let (m, inp) = (manifest(), input());

        assert!(submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, Some(bomx(999)), 30, false).unwrap_err().contains("max-price"));
        assert_eq!(submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, Some(bomx(1_000)), 30, false).unwrap(), (1, bomx(1_000), bomx(1_000)));
        assert!(submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, None, 30, false).unwrap_err().contains("still open"));
        assert_eq!(poll(&g.prov).unwrap(), vec![(oid, 1)]);
        run_echo(&g.prov);
        assert!(poll(&g.prov).unwrap().is_empty());
        let r = fetch_result(&g.cust, &t.rpc, &oid, 1, true).unwrap();
        assert_eq!(r, dev::echo(inp.as_bytes()).unwrap());
        let rf = bombyx_wallet::auth::AuthFile::decode(&std::fs::read_to_string(g.cust.dir.join(format!("{oid}-1.receipt"))).unwrap()).unwrap();
        assert_eq!(rf.receipt().unwrap().cumulative, bomx(925));

        assert_eq!(submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, None, 60, false).unwrap(), (2, bomx(1_925), bomx(1_000)));

        run_echo(&g.prov);
        assert!(bombyx_gateway::cli::fetch_avail(&g.prov, &oid, 2).unwrap_err().contains("availability is released"));
        for _ in 0..bombyx_gateway::rules::AVAIL_GRACE_BLOCKS {
            t.mine();
        }
        bombyx_gateway::cli::fetch_avail(&g.prov, &oid, 2).unwrap();
        let f = |ext: &str| g.prov.dir.join(format!("{oid}-2.{ext}"));
        let avail_res = AuthFile::load(&f("avail"), "avail", &oid).unwrap().hash("result").unwrap().to_string();
        let batch_meta = AuthFile::load(&f("batch"), "batch", &oid).unwrap().batch().unwrap();
        let deliver = |receipt: Option<PathBuf>, tag: &str| {
            let (receipt_seq, receipt_cumulative) = match &receipt {
                Some(p) => {
                    let rc = AuthFile::load(p, "receipt", &oid).unwrap().receipt().unwrap();
                    (Some(rc.seq), Some(format!("{:.8}", rc.cumulative.atoms() as f64 / 1e8)))
                }
                None => (None, None),
            };
            let pd = t.sign(
                &t.prov,
                oid,
                tag,
                SignCmd::Deliver {
                    seq: 2,
                    cumulative: "1.925".into(),
                    price: format!("{:.8}", batch_meta.price.atoms() as f64 / 1e8),
                    deliver_by: batch_meta.deliver_by,
                    input: batch_meta.input_commitment.to_string(),
                    result: avail_res.clone(),
                    receipt_seq,
                    receipt_cumulative,
                },
            );
            t.act(oid, ActCmd::Deliver { batch: f("batch"), avail: f("avail"), provider: pd, receipt })
        };
        assert!(deliver(None, "dlv2-none").unwrap_err().contains("cumulative"));
        let rp = bombyx_gateway::cli::fetch_receipt(&g.prov, &oid, 1).unwrap();
        deliver(Some(rp), "dlv2-rc").unwrap();
        t.mine();
        let e = t.escrow(&oid).unwrap();
        assert_eq!((e.settled, e.seq), (bomx(925), 1));
        assert_eq!(e.pending.unwrap().cumulative, bomx(1_925));
        assert_eq!(t.bal(p), p0 + fee_split(Amount::ZERO, bomx(925)).unwrap().provider.atoms());
        let c = bombyx_gateway::client::Client { addr: g.addr.into(), chain: t.p.chain_id, service: addr(&t.gw), signer: kp(2).into() };

        let v = c.call("GET", &format!("/v1/orders/{oid}"), b"").unwrap().json().unwrap();
        let kinds: Vec<&str> = v["batches"][0]["events"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["BatchAccepted", "InputFetched", "ResultAvailable", "ResultFetched", "ReceiptAccepted"]);
    }

    #[test]
    fn gateway_refusal_path_deliver_then_review_expiry() {
        use bombyx_gateway::cli::submit_batch;
        let t = Net::new("gw-refuse");
        let p = addr(&t.prov);
        let (oid, _) = t.open();
        let g = t.gateway();
        let (m, inp) = (manifest(), input());

        submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, None, 120, false).unwrap();
        let after = run_echo(&g.prov);
        assert_eq!(after, t.mining_height() + 30);
        assert!(bombyx_gateway::cli::fetch_avail(&g.prov, &oid, 1).unwrap_err().contains("released"));
        while t.mining_height() < after {
            t.mine();
        }
        bombyx_gateway::cli::fetch_avail(&g.prov, &oid, 1).unwrap();
        let f = |ext: &str| g.prov.dir.join(format!("{oid}-1.{ext}"));
        let avail_res = AuthFile::load(&f("avail"), "avail", &oid).unwrap().hash("result").unwrap().to_string();
        let batch_meta = AuthFile::load(&f("batch"), "batch", &oid).unwrap().batch().unwrap();
        let pd = t.sign(
            &t.prov,
            oid,
            "dlv1",
            SignCmd::Deliver {
                seq: 1,
                cumulative: "1".into(),
                price: format!("{:.8}", batch_meta.price.atoms() as f64 / 1e8),
                deliver_by: batch_meta.deliver_by,
                input: batch_meta.input_commitment.to_string(),
                result: avail_res,
                receipt_seq: None,
                receipt_cumulative: None,
            },
        );
        t.act(oid, ActCmd::Deliver { batch: f("batch"), avail: f("avail"), provider: pd, receipt: None }).unwrap();
        assert!(submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, None, 30, false).unwrap_err().contains("mempool"));
        t.mine();
        let pend = t.escrow(&oid).unwrap().pending.unwrap();
        assert_eq!(pend.seq, 1);
        assert!(submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, None, 30, false).unwrap_err().contains("pending"));
        assert!(!g.cust.dir.join(format!("{oid}-2.batch")).exists());
        while t.mining_height() < pend.review_deadline {
            t.mine();
        }
        let p0 = t.bal(p);
        t.act(oid, ActCmd::Expire).unwrap();
        t.mine();
        let e = t.escrow(&oid).unwrap();
        assert_eq!((e.settled, e.seq, e.pending), (bomx(1_000), 1, None));
        assert_eq!(t.bal(p), p0 + fee_split(Amount::ZERO, bomx(1_000)).unwrap().provider.atoms());
        assert_eq!(submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, None, 30, false).unwrap(), (2, bomx(2_000), bomx(1_000)));

        run_echo(&g.prov);
        bombyx_gateway::cli::fetch_result(&g.cust, &t.rpc, &oid, 2, true).unwrap();
        std::fs::write(g.cust.dir.join(format!("{oid}-3.batch")), "signed but never accepted").unwrap();
        assert_eq!(submit_batch(&g.cust, &t.rpc, &oid, &m, &inp, None, 30, false).unwrap(), (4, bomx(2_925), bomx(1_000)));
    }

    #[test]
    fn lifecycle_checkpoint_dispute_ruling_coop_close() {
        let t = Net::new("life");
        let (c, p, dev) = (addr(&t.cust), addr(&t.prov), t.p.dev_fund);
        let (c0, p0, d0) = (t.bal(c), t.bal(p), t.bal(dev));

        let (oid, open_fee) = t.open();
        let s = state(&t.rpc, &oid).unwrap();
        assert_eq!(s.escrow.as_ref().unwrap().1.value, bomx(5_000));
        assert_eq!(s.bond.as_ref().unwrap().1.value, bomx(2_000));
        assert_eq!(t.bal(c), c0 - bomx(5_000).atoms());
        assert_eq!(t.bal(p), p0 - bomx(2_000).atoms() - open_fee);

        let r = t.sign(&t.cust, oid, "r1", SignCmd::Receipt { seq: 1, cumulative: "1".into() });
        let p_cp = t.sign(&t.prov, oid, "cp1", SignCmd::Checkpoint { seq: 1, cumulative: "1".into() });
        t.act(oid, ActCmd::Checkpoint { receipt: r, provider: p_cp }).unwrap();
        t.mine();
        assert_eq!(t.escrow(&oid).unwrap().settled, bomx(1_000));
        let s1 = fee_split(Amount::ZERO, bomx(1_000)).unwrap();
        assert_eq!(t.bal(p), p0 - bomx(2_000).atoms() - open_fee + s1.provider.atoms());

        let input = Hash48([7; 48]).to_string();
        let deliver_by = t.mining_height() + 5;
        let b = t.sign(&t.cust, oid, "b2", SignCmd::Batch { seq: 2, cumulative: "2".into(), price: "1".into(), deliver_by, input: input.clone() });
        let res = Hash48([8; 48]).to_string();
        let a = t.sign(&t.gw, oid, "a2", SignCmd::Avail { seq: 2, result: res.clone() });
        let pd = t.sign(
            &t.prov,
            oid,
            "dlv2",
            SignCmd::Deliver {
                seq: 2,
                cumulative: "2".into(),
                price: "1".into(),
                deliver_by,
                input,
                result: res,
                receipt_seq: None,
                receipt_cumulative: None,
            },
        );
        t.act(oid, ActCmd::Deliver { batch: b, avail: a, provider: pd, receipt: None }).unwrap();
        t.mine();
        assert_eq!(t.escrow(&oid).unwrap().pending.unwrap().seq, 2);

        let d = t.sign(&t.cust, oid, "d2", SignCmd::Dispute { seq: 2 });
        let key = t.dir.join("cust.key");
        std::fs::write(&key, hex::encode([1u8; 32])).unwrap();
        let before = t.bal(c);
        assert!(build_action(&t.rpc, &t.p.chain_id, dev, &oid, &action_of(&ActCmd::Dispute { auth: d.clone(), key: key.clone() }, &oid).unwrap(), None)
            .unwrap_err()
            .contains("funding"));
        t.act(oid, ActCmd::Dispute { auth: d, key }).unwrap();
        t.mine();
        assert_eq!(t.bal(c), before - bomx(1_000).atoms(), "deposit locked, change returned");

        let rl = t.sign(&t.arb, oid, "rl2", SignCmd::Ruling { seq: 2, for_provider: false, penalty: "0.5".into() });
        t.act(oid, ActCmd::Ruling { auth: rl }).unwrap();
        t.mine();
        let e = t.escrow(&oid).unwrap();
        assert_eq!((e.settled, e.seq, e.penalty, e.pending), (bomx(1_000), 2, bomx(500), None));
        assert_eq!(t.bal(c), before, "deposit refunded to the winning customer");

        let cc = t.sign(&t.cust, oid, "cc", SignCmd::Close { cumulative: "1.5".into() });
        let pc = t.sign(&t.prov, oid, "pc", SignCmd::Close { cumulative: "1.5".into() });
        let bad = t.sign(&t.prov, oid, "pc-bad", SignCmd::Close { cumulative: "1.6".into() });
        assert!(t.act(oid, ActCmd::CoopClose { customer: cc.clone(), provider: bad }).unwrap_err().contains("different"));
        t.act(oid, ActCmd::CoopClose { customer: cc, provider: pc }).unwrap();
        t.mine();
        let s = state(&t.rpc, &oid).unwrap();
        assert!(s.escrow.is_none() && s.bond.is_none());

        let total = fee_split(Amount::ZERO, bomx(1_500)).unwrap();
        assert_eq!(t.bal(c), c0 - bomx(1_000).atoms());
        assert_eq!(t.bal(p), p0 - bomx(500).atoms() - open_fee + total.provider.atoms());
        assert_eq!(t.bal(dev), d0 + total.dev.atoms());
    }

    #[test]
    #[ignore = "needs ledger blocks that leave out mempool transactions; rewritten with order anchors in F4g"]
    fn anchored_start_close_survives_missed_blocks_then_finalize() {
        let t = Net::new("close");
        let (c, p) = (addr(&t.cust), addr(&t.prov));
        let (oid, _) = t.open();
        let (c0, p0) = (t.bal(c), t.bal(p));

        let st = t.sign(&t.cust, oid, "start", SignCmd::Start { party: PartyArg::Customer, seq: None, cumulative: None });
        let action = action_of(&ActCmd::StartClose { auth: st.clone(), receipt: None }, &oid).unwrap();
        let (tx, at, miner) = build_action(&t.rpc, &t.p.chain_id, t.p.dev_fund, &oid, &action, None).unwrap();
        assert_eq!((at, miner), (t.mining_height() + 1, Amount::ZERO));
        assert!(matches!(&tx, Transaction::Order { action: OrderAction::StartClose { anchor, .. }, .. } if *anchor == at));
        submit_tx(&t.rpc, &tx).unwrap();
        assert!(t.act(oid, ActCmd::StartClose { auth: st.clone(), receipt: None }).unwrap_err().contains("mempool"));

        for _ in 0..ANCHOR_WINDOW_BLOCKS {
            t.mine();
            assert!(state(&t.rpc, &oid).unwrap().pending_in_mempool);
        }
        assert_eq!(t.mining_height(), at + ANCHOR_WINDOW_BLOCKS - 1);
        let h = t.mine();
        assert_eq!(h, at + ANCHOR_WINDOW_BLOCKS);
        let deadline = t.escrow(&oid).unwrap().closing.unwrap().deadline;
        assert_eq!(deadline, at + ANCHOR_WINDOW_BLOCKS + u64::from(CHALLENGE));
        assert!(deadline >= h + u64::from(CHALLENGE), "window never shorter than agreed");

        assert!(t.act(oid, ActCmd::Finalize).unwrap_err().contains("not ended"));
        while t.mining_height() < deadline {
            t.mine();
        }
        t.act(oid, ActCmd::Finalize).unwrap();
        t.mine();
        assert!(state(&t.rpc, &oid).unwrap().escrow.is_none());
        assert_eq!(t.bal(c), c0 + bomx(5_000).atoms(), "no receipt: full refund");
        assert_eq!(t.bal(p), p0 + bomx(2_000).atoms(), "bond released");
    }

    #[test]
    #[ignore = "needs ledger blocks that leave out mempool transactions; rewritten with order anchors in F4g"]
    fn anchor_expiry_evicts_then_rebuild_succeeds() {
        let t = Net::new("expire");
        let (oid, _) = t.open();
        let st = t.sign(&t.prov, oid, "start", SignCmd::Start { party: PartyArg::Provider, seq: None, cumulative: None });
        t.act(oid, ActCmd::StartClose { auth: st.clone(), receipt: None }).unwrap();
        let at = t.mining_height() + 1;
        for _ in 0..=ANCHOR_WINDOW_BLOCKS {
            t.mine();
        }
        let s = state(&t.rpc, &oid).unwrap();
        assert!(!s.pending_in_mempool && s.mining_height == at + ANCHOR_WINDOW_BLOCKS);
        assert!(t.escrow(&oid).unwrap().closing.is_none());
        t.act(oid, ActCmd::StartClose { auth: st, receipt: None }).unwrap();
        let h = t.mine();
        assert_eq!(t.escrow(&oid).unwrap().closing.unwrap().deadline, h + ANCHOR_WINDOW_BLOCKS + u64::from(CHALLENGE));
    }

    #[test]
    fn wait_sees_action_spent_by_next_action() {
        let t = Net::new("landed");
        let (oid, _) = t.open();
        let st = t.sign(&t.prov, oid, "start", SignCmd::Start { party: PartyArg::Provider, seq: None, cumulative: None });
        let action = action_of(&ActCmd::StartClose { auth: st, receipt: None }, &oid).unwrap();
        let (tx, _, _) = build_action(&t.rpc, &t.p.chain_id, t.p.dev_fund, &oid, &action, None).unwrap();
        submit_tx(&t.rpc, &tx).unwrap();
        let s = state(&t.rpc, &oid).unwrap();
        assert!(!landed(&t.rpc, &s, tx.txid()).unwrap(), "still in the mempool");
        t.mine();
        let r = t.sign(&t.cust, oid, "r1", SignCmd::Receipt { seq: 1, cumulative: "1".into() });
        let p_ch = t.sign(&t.prov, oid, "ch1", SignCmd::Challenge { seq: 1, cumulative: "1".into() });
        t.act(oid, ActCmd::Challenge { receipt: r, provider: p_ch }).unwrap();
        t.mine();
        let s = state(&t.rpc, &oid).unwrap();
        assert!(s.escrow.as_ref().unwrap().0.txid != tx.txid());
        assert!(landed(&t.rpc, &s, tx.txid()).unwrap());
        assert!(!landed(&t.rpc, &s, Hash48([7; 48])).unwrap());
    }

    #[test]
    fn open_draft_checks() {
        let t = Net::new("draft");
        let chain = &t.p.chain_id;
        let d = propose(&t.rpc, &t.cust, t.terms()).unwrap();
        assert!(accept(&t.rpc, chain, &t.gw, Draft::decode(&d.encode()).unwrap()).unwrap_err().contains("provider"));
        let d = accept(&t.rpc, chain, &t.prov, d).unwrap();
        assert!(finish_open(chain, &t.gw, Draft::decode(&d.encode()).unwrap()).unwrap_err().contains("customer"));
        let mut bad = Draft::decode(&d.encode()).unwrap();
        let me = addr(&t.cust);
        let o = bad.outputs_mut().iter_mut().find(|o| o.lock == Lock::Pay(me)).unwrap();
        o.value = Amount::from_atoms(o.value.atoms() - 1).unwrap();
        assert!(finish_open(chain, &t.cust, bad).unwrap_err().contains("budget"));
        let tx = finish_open(chain, &t.cust, d).unwrap();
        submit_tx(&t.rpc, &tx).unwrap();
        assert!(submit_tx(&t.rpc, &tx).is_err());
        assert!(Draft::decode(&Draft { tx: tx.clone(), spent: vec![] }.encode()).is_err());
        let f = t.sign(&t.cust, Hash48([1; 48]), "x", SignCmd::Dispute { seq: 1 });
        assert!(AuthFile::load(&f, "receipt", &Hash48([1; 48])).unwrap_err().contains("expected"));
        assert!(AuthFile::load(&f, "dispute", &Hash48([2; 48])).unwrap_err().contains("order"));
    }
}

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use bombyx_consensus::ConsensusParams;
use bombyx_primitives::Amount;
use bombyx_wallet::account::{DEFAULT_GAP, Scan, build_payment, new_password, password, scan, slot};
use bombyx_wallet::hd::{MNEMONIC_WORDS, MasterSeed, NetClass, mnemonic_of, new_entropy, parse_mnemonic};
use bombyx_wallet::keystore::{KDF_DEFAULT, KdfParams, Keystore};
use bombyx_wallet::vote_keystore::VoteKeystore;
use bombyx_wallet::rpc::{RpcArgs, submit_tx};
use bombyx_wallet::multisig::{Draft, Policy, parse_commitment, parse_public_key, reveal};
use bombyx_wallet::rpc::spendable;
use bombyx_wallet::{Result, load_key, parse_bomx, parse_user_address, read_file, write_new};
use clap::Subcommand;
use zeroize::Zeroizing;

pub const ENV_MNEMONIC: &str = "BOMBYX_WALLET_MNEMONIC";
pub const ENV_BIP39_PASSPHRASE: &str = "BOMBYX_WALLET_BIP39_PASSPHRASE";

#[derive(Subcommand)]
pub enum WalletCmd {
    /// Create a wallet: generate a 24-word mnemonic, shown once, and write an encrypted keystore
    Create {
        #[arg(long)]
        file: PathBuf,
        /// Also set a BIP39 passphrase (the "25th word"); if you lose it, the mnemonic cannot recover your funds
        #[arg(long)]
        bip39_passphrase: bool,
        /// Argon2id memory in MiB, 64–4096
        #[arg(long, default_value_t = KDF_DEFAULT.m_kib / 1024)]
        kdf_mem_mib: u32,
        /// Skip the mnemonic backup check (non-interactive use)
        #[arg(long)]
        yes: bool,
    },
    /// Restore a wallet from its mnemonic; with --rpc, scan on-chain balances to recover used indexes
    Restore {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        bip39_passphrase: bool,
        #[arg(long, default_value_t = KDF_DEFAULT.m_kib / 1024)]
        kdf_mem_mib: u32,
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long, default_value_t = DEFAULT_GAP)]
        gap: u32,
    },
    /// Show a receiving address: index 0 by default; --next allocates a new index
    Address {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, conflicts_with = "next")]
        index: Option<u32>,
        #[arg(long)]
        next: bool,
    },
    /// List all allocated addresses
    List {
        #[arg(long)]
        file: PathBuf,
    },
    /// Scan the spendable balance of each address
    Balance {
        #[arg(long)]
        file: PathBuf,
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long, default_value_t = DEFAULT_GAP)]
        gap: u32,
    },
    /// Pay from all wallet addresses with change to a new address; submitted over RPC
    Send {
        #[arg(long)]
        file: PathBuf,
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        to: String,
        /// Amount in BOMX
        #[arg(long)]
        amount: String,
        /// Fee in atoms; default is 2 atoms per byte
        #[arg(long)]
        fee: Option<u64>,
        #[arg(long, default_value_t = DEFAULT_GAP)]
        gap: u32,
    },
    /// Write a watch file (first N addresses, `bombyx-watch/1`) to stdout for read-only use with `wallet serve --watch`
    ExportAddresses {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value_t = 20)]
        count: u32,
    },
    /// Local web wallet: listens on 127.0.0.1 only and prints a URL with a session token; private keys stay in this process
    Serve {
        /// Keystore (use either this or --watch)
        #[arg(long, required_unless_present = "watch", conflicts_with = "watch")]
        file: Option<PathBuf>,
        /// Watch file from `wallet export-addresses`: read only, cannot sign
        #[arg(long)]
        watch: Option<PathBuf>,
        /// Lock automatically after this many idle minutes; 0 = never
        #[arg(long, default_value_t = 15)]
        idle_lock_mins: u64,
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long, default_value = "127.0.0.1:8091")]
        listen: std::net::SocketAddr,
        /// Explorer index service (loopback address), used for transaction history
        #[arg(long)]
        explorer: Option<std::net::SocketAddr>,
    },
    /// Show the mnemonic again (requires the password)
    ShowMnemonic {
        #[arg(long)]
        file: PathBuf,
    },
    /// Change the keystore password, and optionally the Argon2id memory
    Passwd {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value_t = KDF_DEFAULT.m_kib / 1024)]
        kdf_mem_mib: u32,
    },
    /// Show a key's public key in hex (for a new multisig, use `multisig commit` and `multisig reveal`)
    Pubkey {
        /// Key spec `<keystore>[:index]` (default index 0)
        #[arg(long)]
        key: PathBuf,
    },
    /// Write a vote keystore for block production and voting, and print its vote key
    VoteKey {
        /// Wallet keystore to derive from (not needed with --random)
        #[arg(long, required_unless_present = "random", conflicts_with = "random")]
        file: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        account: u32,
        #[arg(long, default_value_t = 0)]
        index: u32,
        /// Generate a random vote key instead; it cannot be recovered from a mnemonic
        #[arg(long)]
        random: bool,
        /// Vote keystore to write (existing files are not overwritten)
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = KDF_DEFAULT.m_kib / 1024)]
        kdf_mem_mib: u32,
    },
    /// PQ threshold multisig (m-of-n): create addresses, show balances, and co-sign payments
    Multisig {
        #[command(subcommand)]
        cmd: MultisigCmd,
    },
}

#[derive(Subcommand)]
pub enum MultisigCmd {
    /// Step 1: show the commitment to a key's public key, to send to the other parties. Use a key that has never been used
    Commit {
        /// Key spec `<keystore>[:index]` (default index 0)
        #[arg(long)]
        key: PathBuf,
    },
    /// Step 2: after every party's commitment has arrived, check the list and show this key's public key
    Reveal {
        /// Key spec `<keystore>[:index]` (default index 0)
        #[arg(long)]
        key: PathBuf,
        /// Commitment as hex, or a file containing the hex; repeat for each party, including your own
        #[arg(long = "commitment", required = true)]
        commitments: Vec<String>,
    },
    /// Step 3: check every public key against the commitments, then show the address and write a policy file. Every party runs this with the list it checked in step 2 (order does not matter)
    Create {
        #[arg(short, long)]
        m: u8,
        /// Commitment as hex, or a file containing the hex; repeat for each party
        #[arg(long = "commitment", required = true)]
        commitments: Vec<String>,
        /// Public key as hex, or a file containing the hex; repeat for each party
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        /// Policy file (existing files are not overwritten)
        #[arg(long)]
        out: PathBuf,
    },
    /// Show the spendable balance of a multisig address
    Balance {
        #[arg(long)]
        policy: PathBuf,
        #[command(flatten)]
        rpc: RpcArgs,
    },
    /// Pay from a multisig address: write an unsigned draft, with change back to the multisig address
    Spend {
        #[arg(long)]
        policy: PathBuf,
        #[command(flatten)]
        rpc: RpcArgs,
        #[arg(long)]
        to: String,
        /// Amount in BOMX
        #[arg(long)]
        amount: String,
        /// Fee in atoms; default is 2 atoms per byte
        #[arg(long)]
        fee: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Show a draft's amounts and recipients, add your signature after confirmation, and write a new draft
    Sign {
        /// Key spec `<keystore>[:index]`
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Sign without asking (for scripts); without --yes, signing is refused when not on a terminal
        #[arg(long)]
        yes: bool,
    },
    /// Merge the parties' drafts and broadcast once there are m valid signatures
    Combine {
        #[arg(long = "draft", required = true)]
        drafts: Vec<PathBuf>,
        #[command(flatten)]
        rpc: RpcArgs,
    },
}

fn fresh_password() -> Result<Zeroizing<String>> {
    if let Ok(v) = std::env::var("BOMBYX_WALLET_NEW_PASSWORD") {
        return Ok(Zeroizing::new(v));
    }
    let a = Zeroizing::new(rpassword::prompt_password("new password: ").map_err(|e| e.to_string())?);
    let b = Zeroizing::new(rpassword::prompt_password("repeat new password: ").map_err(|e| e.to_string())?);
    if *a != *b {
        return Err("passwords do not match".into());
    }
    Ok(a)
}

fn kdf(mem_mib: u32) -> KdfParams {
    KdfParams { m_kib: mem_mib.saturating_mul(1024), ..KDF_DEFAULT }
}

fn bip39_passphrase(wanted: bool) -> Result<Zeroizing<String>> {
    if !wanted {
        return Ok(Zeroizing::new(String::new()));
    }
    if let Ok(v) = std::env::var(ENV_BIP39_PASSPHRASE) {
        return Ok(Zeroizing::new(v));
    }
    let a = Zeroizing::new(rpassword::prompt_password("BIP39 passphrase: ").map_err(|e| e.to_string())?);
    let b = Zeroizing::new(rpassword::prompt_password("repeat BIP39 passphrase: ").map_err(|e| e.to_string())?);
    if *a != *b {
        return Err("BIP39 passphrases do not match".into());
    }
    Ok(a)
}

fn open(file: &Path, p: &ConsensusParams) -> Result<Keystore> {
    let ks = Keystore::load(file)?;
    let net = NetClass::of(p.network)?;
    if ks.net != net {
        return Err(format!("keystore is for the {} network class, this node is {}", ks.net.name(), net.name()));
    }
    Ok(ks)
}

fn unlock(file: &Path, ks: &Keystore) -> Result<MasterSeed> {
    let pw = password(&format!("password for {}: ", file.display()))?;
    Ok(ks.unlock(&pw)?.seed)
}

fn confirm_backup(words: &str) -> Result<()> {
    let list: Vec<&str> = words.split(' ').collect();
    let mut r = [0u8; 2];
    getrandom::fill(&mut r).map_err(|e| e.to_string())?;
    let n = MNEMONIC_WORDS;
    let a = usize::from(r[0]) % n;
    let b = (a + 1 + usize::from(r[1]) % (n - 1)) % n;
    for i in [a.min(b), a.max(b)] {
        eprint!("type word #{}: ", i + 1);
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
        if line.trim().to_lowercase() != list[i] {
            return Err("backup check failed; keystore not written — run create again".into());
        }
    }
    Ok(())
}

fn read_mnemonic() -> Result<Zeroizing<String>> {
    if let Ok(v) = std::env::var(ENV_MNEMONIC) {
        return Ok(Zeroizing::new(v));
    }
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(format!("mnemonic ({MNEMONIC_WORDS} words): ")).map(Zeroizing::new).map_err(|e| e.to_string());
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line)
}

fn print_scan(s: &Scan, net: NetClass) -> Result<()> {
    for (k, sl) in s.slots.iter().enumerate() {
        let mut sum = Amount::ZERO;
        let mut n = 0;
        for (_, _, o) in s.coins.iter().filter(|(i, _, _)| *i == k) {
            sum = sum.checked_add(o.value).map_err(|e| e.to_string())?;
            n += 1;
        }
        if n > 0 {
            println!("{:>4} {} {sum} ({n} coins)", sl.index, sl.address.to_text(net));
        }
    }
    println!("total {}", s.total()?);
    println!("next_index {}", s.next_index);
    Ok(())
}

fn persist_next(file: &Path, ks: &mut Keystore, next: u32) -> Result<()> {
    if next > ks.next_index {
        ks.next_index = next;
        ks.save_replace(file)?;
    }
    Ok(())
}

fn hex_or_file<T>(args: &[String], parse: impl Fn(&str) -> Result<T>) -> Result<Vec<T>> {
    args.iter()
        .map(|a| {
            let path = Path::new(a);
            if path.is_file() { parse(read_file(path)?.trim()) } else { parse(a) }
        })
        .collect()
}

fn run_multisig(cmd: MultisigCmd, p: &ConsensusParams) -> Result<()> {
    let net = NetClass::of(p.network)?;
    let policy_at = |f: &Path| Policy::from_json(&read_file(f)?, net);
    let draft_at = |f: &Path| Draft::from_json(&read_file(f)?, &p.chain_id, net);
    match cmd {
        MultisigCmd::Commit { key } => println!("{}", bombyx_crypto::multisig_commitment(load_key(&key)?.public_key())),
        MultisigCmd::Reveal { key, commitments } => {
            let commitments = hex_or_file(&commitments, parse_commitment)?;
            println!("{}", reveal(load_key(&key)?.public_key(), &commitments)?);
        }
        MultisigCmd::Create { m, commitments, keys, out } => {
            let commitments = hex_or_file(&commitments, parse_commitment)?;
            let policy = Policy::create(m, &commitments, hex_or_file(&keys, parse_public_key)?, net)?;
            write_new(&out, &policy.to_json())?;
            println!("address {}", policy.address().to_text(net));
            eprintln!("{}-of-{} policy written to {}", m, policy.threshold.keys().len(), out.display());
        }
        MultisigCmd::Balance { policy, rpc } => {
            let policy = policy_at(&policy)?;
            let coins = spendable(&rpc.require()?, policy.address())?;
            let total = coins.iter().try_fold(Amount::ZERO, |a, (_, o)| a.checked_add(o.value)).map_err(|e| e.to_string())?;
            println!("{} spendable {total} in {} coins", policy.address().to_text(net), coins.len());
        }
        MultisigCmd::Spend { policy, rpc, to, amount, fee, out } => {
            let policy = policy_at(&policy)?;
            let to = parse_user_address(&to, net)?;
            let fee = fee.map(Amount::from_atoms).transpose().map_err(|e| e.to_string())?;
            let coins = spendable(&rpc.require()?, policy.address())?;
            let (draft, fee) = Draft::payment(&policy, &coins, &[(to, parse_bomx(&amount)?)], fee)?;
            write_new(&out, &draft.to_json(&p.chain_id))?;
            for line in draft.summary()? {
                println!("{line}");
            }
            eprintln!("unsigned draft written to {} (fee {fee}); each signer runs `wallet multisig sign`", out.display());
        }
        MultisigCmd::Sign { key, draft, out, yes } => {
            let mut d = draft_at(&draft)?;
            for line in d.summary()? {
                eprintln!("{line}");
            }
            if !yes {
                if !std::io::stdin().is_terminal() {
                    return Err("refusing to sign without confirmation: run in a terminal or pass --yes".into());
                }
                eprint!("sign exactly this spend? type yes: ");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
                if line.trim() != "yes" {
                    return Err("not signed".into());
                }
            }
            let idx = d.sign(&p.chain_id, &load_key(&key)?)?;
            write_new(&out, &d.to_json(&p.chain_id))?;
            let have = d.sigs.iter().map(Vec::len).min().unwrap_or(0);
            eprintln!("signed as key #{idx}; {have} of {} signatures collected; written to {}", d.policy.threshold.m(), out.display());
        }
        MultisigCmd::Combine { drafts, rpc } => {
            let (first, rest) = drafts.split_first().ok_or("give at least one --draft")?;
            let mut d = draft_at(first)?;
            for f in rest {
                d.merge(&draft_at(f)?)?;
            }
            let tx = d.finalize(&p.chain_id)?;
            println!("txid {}", submit_tx(&rpc.require()?, &tx)?);
            println!("fee {} size {}", d.fee()?, tx.encode().len());
        }
    }
    Ok(())
}

pub fn run(cmd: WalletCmd, p: &ConsensusParams) -> Result<()> {
    match cmd {
        WalletCmd::Pubkey { key } => println!("{}", hex::encode(load_key(&key)?.public_key().as_bytes())),
        WalletCmd::Multisig { cmd } => run_multisig(cmd, p)?,
        WalletCmd::Create { file, bip39_passphrase: bp, kdf_mem_mib, yes } => {
            if file.exists() {
                return Err(format!("{} already exists; refusing to overwrite", file.display()));
            }
            let net = NetClass::of(p.network)?;
            let kdf = kdf(kdf_mem_mib);
            let entropy = new_entropy()?;
            let words = mnemonic_of(&entropy);
            let bp = bip39_passphrase(bp)?;
            let pw = new_password("new keystore password: ")?;
            println!("{}", words.as_str());
            eprintln!("^ write these {MNEMONIC_WORDS} words down in order and keep them offline; they are shown only once.");
            if !yes && std::io::stdin().is_terminal() {
                confirm_backup(&words)?;
            }
            let ks = Keystore::create(net, &entropy, &bp, &pw, kdf)?;
            ks.save_new(&file)?;
            let first = slot(&ks.unlock(&pw)?.seed, net, 0);
            eprintln!("keystore written to {} (net {})", file.display(), net.name());
            println!("address {}", first.address.to_text(net));
        }
        WalletCmd::Restore { file, bip39_passphrase: bp, kdf_mem_mib, rpc, gap } => {
            if file.exists() {
                return Err(format!("{} already exists; refusing to overwrite", file.display()));
            }
            let net = NetClass::of(p.network)?;
            let entropy = parse_mnemonic(&read_mnemonic()?)?;
            let bp = bip39_passphrase(bp)?;
            let pw = new_password("new keystore password: ")?;
            let mut ks = Keystore::create(net, &entropy, &bp, &pw, kdf(kdf_mem_mib))?;
            if let Some(rpc) = rpc.connect()? {
                let s = scan(&rpc, &MasterSeed::from_entropy(&entropy, &bp), net, 0, gap)?;
                print_scan(&s, net)?;
                ks.next_index = s.next_index;
            }
            ks.save_new(&file)?;
            eprintln!("keystore written to {} (net {})", file.display(), net.name());
        }
        WalletCmd::Address { file, index, next } => {
            let mut ks = open(&file, p)?;
            let seed = unlock(&file, &ks)?;
            let i = if next {
                let i = ks.next_index;
                ks.next_index = i.checked_add(1).ok_or("index overflow")?;
                ks.save_replace(&file)?;
                i
            } else {
                index.unwrap_or(0)
            };
            println!("{} {}", i, slot(&seed, ks.net, i).address.to_text(ks.net));
        }
        WalletCmd::List { file } => {
            let ks = open(&file, p)?;
            let seed = unlock(&file, &ks)?;
            for i in 0..ks.next_index.max(1) {
                println!("{} {}", i, slot(&seed, ks.net, i).address.to_text(ks.net));
            }
        }
        WalletCmd::Balance { file, rpc, gap } => {
            let mut ks = open(&file, p)?;
            let seed = unlock(&file, &ks)?;
            let s = scan(&rpc.require()?, &seed, ks.net, ks.next_index, gap)?;
            print_scan(&s, ks.net)?;
            persist_next(&file, &mut ks, s.next_index)?;
        }
        WalletCmd::Send { file, rpc, to, amount, fee, gap } => {
            let mut ks = open(&file, p)?;
            let seed = unlock(&file, &ks)?;
            let to = parse_user_address(&to, ks.net)?;
            let amount = parse_bomx(&amount)?;
            let fee = fee.map(Amount::from_atoms).transpose().map_err(|e| e.to_string())?;
            let rpc = rpc.require()?;
            bombyx_wallet::rpc::check_payee(&rpc, to)?;
            let s = scan(&rpc, &seed, ks.net, ks.next_index, gap)?;
            let change_index = s.next_index;
            let change = slot(&seed, ks.net, change_index).address;
            let coins: Vec<_> = s.coins.iter().map(|(k, op, o)| (*op, o.clone(), &s.slots[*k].key)).collect();
            let reg = bombyx_wallet::rpc::registered(&rpc, coins.iter().filter_map(|(_, o, _)| o.lock.signer()))?;
            let (tx, fee) = build_payment(&p.chain_id, &coins, &reg, to, amount, fee, change)?;
            persist_next(&file, &mut ks, change_index.checked_add(1).ok_or("index overflow")?)?;
            println!("txid {}", submit_tx(&rpc, &tx)?);
            println!("fee {fee} size {} change_index {change_index}", tx.encode().len());
        }
        WalletCmd::ExportAddresses { file, count } => {
            if count == 0 || count > 1_000 {
                return Err("--count must be in 1..=1000".into());
            }
            let ks = open(&file, p)?;
            let seed = unlock(&file, &ks)?;
            let addrs: Vec<String> = (0..count).map(|i| slot(&seed, ks.net, i).address.to_text(ks.net)).collect();
            let v = serde_json::json!({ "format": crate::wallet_serve::WATCH_FORMAT, "network": p.network, "addresses": addrs });
            println!("{v}");
        }
        WalletCmd::Serve { file, watch, idle_lock_mins, rpc, listen, explorer } => {
            if !listen.ip().is_loopback() || explorer.is_some_and(|e| !e.ip().is_loopback()) {
                return Err("wallet serve and its explorer must use loopback addresses".into());
            }
            let l = std::net::TcpListener::bind(listen).map_err(|e| format!("bind {listen}: {e}"))?;
            let port = l.local_addr().map_err(|e| e.to_string())?.port();
            let mut srv = match (&file, &watch) {
                (_, Some(w)) => crate::wallet_serve::WalletServer::new_watch(w, p.clone(), rpc.require()?, explorer, port)?,
                (Some(f), None) => crate::wallet_serve::WalletServer::new(f, p.clone(), rpc.require()?, explorer, port, open(f, p)?)?,
                (None, None) => return Err("give --file or --watch".into()),
            };
            let idle = idle_lock_mins.checked_mul(60).map(std::time::Duration::from_secs).ok_or("--idle-lock-mins too large")?;
            srv.set_idle((idle_lock_mins > 0).then_some(idle));
            if watch.is_none() && (std::env::var("BOMBYX_WALLET_PASSWORD").is_ok() || std::env::var("BOMBYX_WALLET_PASSWORD_FILE").is_ok()) {
                srv.unlock(&password("")?)?;
            }
            println!("{}", srv.url());
            eprintln!("open the URL above in a browser on this machine; anyone with it can use the unlocked wallet");
            crate::wallet_serve::serve(l, std::sync::Arc::new(srv));
        }
        WalletCmd::ShowMnemonic { file } => {
            let ks = Keystore::load(&file)?;
            let pw = password(&format!("password for {}: ", file.display()))?;
            println!("{}", mnemonic_of(&ks.unlock(&pw)?.entropy).as_str());
        }
        WalletCmd::Passwd { file, kdf_mem_mib } => {
            let ks = Keystore::load(&file)?;
            let old = password(&format!("current password for {}: ", file.display()))?;
            ks.rekey(&old, &fresh_password()?, kdf(kdf_mem_mib))?.save_replace(&file)?;
            eprintln!("password changed");
        }
        WalletCmd::VoteKey { file, account, index, random: _, out, kdf_mem_mib } => {
            if out.exists() {
                return Err(format!("{} already exists; refusing to overwrite", out.display()));
            }
            let net = NetClass::of(p.network)?;
            let vote_seed = match file {
                Some(f) => {
                    let ks = open(&f, p)?;
                    unlock(&f, &ks)?.vote_seed(net, account, index)
                }
                None => {
                    let mut s = Zeroizing::new([0u8; bombyx_crypto::SEED_LEN]);
                    getrandom::fill(&mut *s).map_err(|e| e.to_string())?;
                    s
                }
            };
            let vk = VoteKeystore::create(net, &vote_seed, &fresh_password()?, kdf(kdf_mem_mib))?;
            vk.save_new(&out)?;
            eprintln!("vote keystore written to {}", out.display());
            println!("{}", vk.vote_key);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use bombyx_crypto::Address;
    use bombyx_wallet::account::load_key_with;
    use bombyx_wallet::keystore::KDF_MIN;
    use bombyx_wallet::rpc::spendable;

    use super::*;
    use crate::testnode::TestNode;

    fn bal(t: &TestNode, a: Address) -> u64 {
        spendable(&t.rpc, a).unwrap().iter().map(|(_, o)| o.value.atoms()).sum()
    }

    #[test]
    fn spends_due_timed_outputs() {
        use bombyx_tx::{Lock, TimedLock, TxOut};
        let t = TestNode::new("wallet-timed", &[]);
        let k = bombyx_crypto::Keypair::from_seed(&[7; 32]);
        let a = bombyx_wallet::address_of(&k);
        let x = 3 * bombyx_primitives::ATOMS_PER_BOMX;
        let timed = |unlock| TxOut { value: Amount::from_atoms(x).unwrap(), lock: Lock::Timed(TimedLock { address: a, unlock }) };
        let fund = t.send_from_faucet(vec![timed(1), timed(u64::MAX)]);
        t.confirm(&fund);
        let fid = fund.txid().to_string();
        let addr = a.0.to_string();
        assert_eq!(t.rpc.call("getutxos", serde_json::json!([addr])).unwrap(), serde_json::json!([]));
        let due = t.rpc.call("getutxos", serde_json::json!({"address": addr, "timed": true})).unwrap();
        let mh = due[0]["mining_height"].clone();
        let want = serde_json::json!([{"txid": fid, "index": 0, "amount": x.to_string(), "mining_height": mh, "coinbase": false, "unlock": 1}]);
        assert_eq!(due, want);
        assert!(t.rpc.call("getutxos", serde_json::json!([addr, 1])).is_err());

        let coins = spendable(&t.rpc, a).unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].1, timed(1));
        let to = Address(bombyx_primitives::Hash32([0x66; 32]));
        let amount = Amount::from_atoms(x / 2).unwrap();
        let signed: Vec<_> = coins.iter().map(|(op, o)| (*op, o.clone(), &k)).collect();
        let (tx, fee) = build_payment(&t.n.params().chain_id, &signed, &Default::default(), to, amount, None, a).unwrap();
        submit_tx(&t.rpc, &tx).unwrap();
        assert_eq!(t.rpc.call("getutxos", serde_json::json!([addr, true])).unwrap(), serde_json::json!([]));
        t.confirm(&tx);
        assert_eq!(bal(&t, to), amount.atoms());
        assert_eq!(bal(&t, a), x - amount.atoms() - fee.atoms());
        let left = t.rpc.call("getutxos", serde_json::json!([addr, true])).unwrap();
        assert!(left.as_array().unwrap().iter().all(|u| u.get("unlock").is_none()));
    }

    #[test]
    fn keystore_receive_send_restore() {
        let t = TestNode::new("wallet", &[]);
        let p = t.n.params().clone();
        let net = NetClass::of(p.network).unwrap();
        let dir = t.dir.clone();
        let file = dir.join("w.json");

        let entropy = new_entropy().unwrap();
        let words = mnemonic_of(&entropy);
        Keystore::create(net, &entropy, "", "pw", KDF_MIN).unwrap().save_new(&file).unwrap();
        let mut ks = open(&file, &p).unwrap();
        let seed = ks.unlock("pw").unwrap().seed;

        let reward = 10 * bombyx_primitives::ATOMS_PER_BOMX;
        let r = Amount::from_atoms(reward).unwrap();
        let fund = t.pay_from_faucet(&[(slot(&seed, net, 0).address, r), (slot(&seed, net, 3).address, r)]);
        t.confirm(&fund);
        let s = scan(&t.rpc, &seed, net, ks.next_index, DEFAULT_GAP).unwrap();
        assert_eq!(bal(&t, slot(&seed, net, 0).address), reward);
        assert_eq!(s.total().unwrap().atoms(), 2 * reward);
        assert_eq!(s.next_index, 4);
        persist_next(&file, &mut ks, s.next_index).unwrap();

        let to = Address(bombyx_primitives::Hash32([0x55; 32]));
        let amount = Amount::from_atoms(reward + reward / 2).unwrap();
        let coins: Vec<_> = s.coins.iter().map(|(k, op, o)| (*op, o.clone(), &s.slots[*k].key)).collect();
        let change = slot(&seed, net, s.next_index).address;
        let (tx, fee) = build_payment(&p.chain_id, &coins, &std::collections::HashSet::new(), to, amount, None, change).unwrap();
        let bombyx_tx::Transaction::Transfer { inputs, .. } = &tx else { panic!() };
        assert_eq!(inputs.len(), 2);
        submit_tx(&t.rpc, &tx).unwrap();
        t.confirm(&tx);
        assert_eq!(bal(&t, to), amount.atoms());
        assert_eq!(bal(&t, change), 2 * reward - amount.atoms() - fee.atoms());
        persist_next(&file, &mut ks, 5).unwrap();
        assert_eq!(Keystore::load(&file).unwrap().next_index, 5);


        std::fs::remove_file(&file).unwrap();
        let e2 = parse_mnemonic(&words).unwrap();
        let ks2 = Keystore::create(net, &e2, "", "pw2", KDF_MIN).unwrap();
        let seed2 = ks2.unlock("pw2").unwrap().seed;
        let s2 = scan(&t.rpc, &seed2, net, 0, DEFAULT_GAP).unwrap();
        assert_eq!(s2.total().unwrap().atoms(), 2 * reward - amount.atoms() - fee.atoms());
        assert_eq!(s2.next_index, 5);
        assert_eq!(s2.slots[s2.coins[0].0].index, 4);

        ks2.save_new(&file).unwrap();
        let k4 = load_key_with(std::path::Path::new(&format!("{}:4", file.display())), |_| Ok(Zeroizing::new("pw2".into()))).unwrap();
        assert_eq!(bombyx_wallet::address_of(&k4), change);

        let main = dir.join("main.json");
        Keystore::create(NetClass::Main, &e2, "", "pw", KDF_MIN).unwrap().save_new(&main).unwrap();
        assert!(open(&main, &p).unwrap_err().contains("network class"));

        let a0 = slot(&seed, net, 0);
        let reg = bombyx_wallet::rpc::registered(&t.rpc, [a0.address, slot(&seed, net, 3).address, change]).unwrap();
        assert_eq!(reg, [a0.address, slot(&seed, net, 3).address].into());
        let again = t.pay_from_faucet(&[(a0.address, r)]);
        t.confirm(&again);
        let coins = vec![(bombyx_tx::OutPoint { txid: again.txid(), index: 0 }, again.outputs()[0].clone(), &a0.key)];
        let unit = Amount::from_atoms(1).unwrap();
        let (tx, fee) = build_payment(&p.chain_id, &coins, &reg, to, unit, None, change).unwrap();
        let (inline, _) = build_payment(&p.chain_id, &coins, &std::collections::HashSet::new(), to, unit, Some(fee), change).unwrap();
        assert!(tx.signed_inputs()[0].witness.is_reference());
        assert_eq!(tx.txid(), inline.txid());
        assert_eq!(inline.encode().len() - tx.encode().len(), bombyx_crypto::PUBLIC_KEY_LEN);
        assert_eq!(fee.atoms(), 2 * tx.encode().len() as u64);
        submit_tx(&t.rpc, &tx).unwrap();
        t.confirm(&tx);
        assert_eq!(bal(&t, to), amount.atoms() + 1);
    }
}

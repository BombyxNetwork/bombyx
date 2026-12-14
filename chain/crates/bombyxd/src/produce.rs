use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bombyx_chain::Chain;
use bombyx_chain::guard::VoteGuard;
use bombyx_chain::votes::current_slot;
use bombyx_consensus::{Aux, MEntry, SignedTBlock};
use bombyx_crypto::{Address, NetClass, VoteKeypair};
use bombyx_net::Voter;
use bombyx_tx::Transaction;
use bombyx_wallet::vote_keystore::VoteKeystore;
use zeroize::Zeroizing;

use crate::{Engine, Result, now};

pub const BACKFILL_SPACING: u64 = 120;

#[derive(clap::Args, Debug, Clone, Default)]
pub struct VoteArgs {
    /// Vote keystore from `wallet vote-key` (repeatable). Without one the node does not produce blocks, vote, or serve mining templates
    #[arg(long)]
    pub vote_keystore: Vec<PathBuf>,
    /// File whose first line is the password of every vote keystore; without it the password is read from the terminal
    #[arg(long, requires = "vote_keystore")]
    pub vote_password_file: Option<PathBuf>,
    /// Signing guard file (default `<data file>.vote-guard.redb`); move it together with the vote keystores
    #[arg(long, requires = "vote_keystore")]
    pub vote_guard: Option<PathBuf>,
}

impl VoteArgs {
    pub fn load(&self, data: &Path, chain: &Chain) -> Result<Option<Voter>> {
        if self.vote_keystore.is_empty() {
            return Ok(None);
        }
        let net = NetClass::of(chain.params().network)?;
        let pw = self.password()?;
        let mut keys: Vec<VoteKeypair> = Vec::new();
        for f in &self.vote_keystore {
            let ks = VoteKeystore::load(f)?;
            if ks.net != net {
                return Err(format!("{}: vote keystore is for the {} network class, this node is {}", f.display(), ks.net.name(), net.name()));
            }
            if keys.iter().any(|k| k.public_key().key_id() == ks.vote_key) {
                return Err(format!("{}: vote key {} is loaded twice", f.display(), ks.vote_key));
            }
            keys.push(ks.unlock(&pw).map_err(|e| format!("{}: {e}", f.display()))?);
        }
        let path = self.vote_guard.clone().unwrap_or_else(|| data.with_extension("vote-guard.redb"));
        let guard = VoteGuard::open(&path, chain).map_err(|e| format!("vote guard {}: {e}", path.display()))?;
        Ok(Some(Voter { keys, guard }))
    }

    pub fn require(&self, data: &Path, chain: &Chain) -> Result<Voter> {
        self.load(data, chain)?.ok_or_else(|| "give --vote-keystore (create one with `bombyxd wallet vote-key`)".to_string())
    }

    fn password(&self) -> Result<Zeroizing<String>> {
        match &self.vote_password_file {
            Some(f) => {
                let s = Zeroizing::new(bombyx_wallet::read_file(f)?);
                Ok(Zeroizing::new(s.lines().next().unwrap_or("").to_string()))
            }
            None if std::io::stdin().is_terminal() => {
                rpassword::prompt_password("vote keystore password: ").map(Zeroizing::new).map_err(|e| format!("read password: {e}"))
            }
            None => Err("--vote-password-file is required when not on a terminal".into()),
        }
    }
}

pub struct Offline<'a> {
    pub chain: &'a Chain,
    pub eng: &'a dyn Engine,
    pub voter: Voter,
}

impl Offline<'_> {
    pub fn mine(&self, payee: Address) -> Result<SignedTBlock> {
        let c = self.chain;
        let kp = self.voter.keys.first().ok_or("no vote key loaded")?;
        let (tip, te) = c.tip().map_err(|e| e.to_string())?;
        let parent = c.mindex(&te.last_mined).map_err(|e| e.to_string())?.ok_or("missing last mined block")?;
        let ts = parent.timestamp.saturating_add(BACKFILL_SPACING).min(now());
        let (mut header, coinbase) = c.mined_template(&tip, &te.last_mined, payee, kp.public_key().key_id(), ts).map_err(|e| e.to_string())?;
        let cert = self.eng.seal(&mut header)?;
        let m = MEntry { header, coinbase, vote_pk: kp.public_key().clone() };
        c.accept_mined(&m, &cert, now()).map_err(|e| e.to_string())?;
        self.ledger(vec![m], vec![])
    }

    pub fn ledger(&self, mined: Vec<MEntry>, txs: Vec<Transaction>) -> Result<SignedTBlock> {
        let c = self.chain;
        let (p, lp) = (c.params(), c.params().ledger);
        let (tip, te) = c.tip().map_err(|e| e.to_string())?;
        let mut slot = te.slot + 1;
        if let Some(m) = mined.last() {
            let lead = m.header.timestamp.saturating_sub(lp.max_mined_ahead_secs).saturating_sub(p.genesis_timestamp);
            slot = slot.max(lead.div_ceil(lp.slot_secs));
        }
        let mut kp = self.leader(&tip, slot, &mined)?;
        if kp.is_none() && te.slot + lp.backup_after_slots > slot {
            slot = te.slot + lp.backup_after_slots;
            kp = self.leader(&tip, slot, &mined)?;
        }
        let kp = kp.ok_or_else(|| format!("none of the loaded vote keys may lead slot {slot}"))?;
        while current_slot(c, now()) < slot {
            std::thread::sleep(Duration::from_millis(200));
        }
        let tpl = c.tblock_template(kp.public_key().key_id(), slot, mined, txs, Aux::default()).map_err(|e| e.to_string())?;
        let sig = self.voter.guard.sign_tblock(kp, &tpl.header).map_err(|e| e.to_string())?;
        let b = tpl.sign(sig.ok_or_else(|| format!("signing guard refused slot {slot}: this vote key already signed another block at or after it"))?);
        c.accept_tblock(&b, now()).map_err(|e| e.to_string())?;
        Ok(b)
    }

    fn leader(&self, tip: &bombyx_primitives::Hash48, slot: u64, mined: &[MEntry]) -> Result<Option<&VoteKeypair>> {
        let keys = self.chain.leader_keys(tip, slot, mined).map_err(|e| e.to_string())?;
        Ok(keys.iter().find_map(|k| self.voter.keys.iter().find(|kp| kp.public_key().key_id() == *k)))
    }
}

use bombyx_crypto::{Address, Keypair, SpendPolicy};
use bombyx_primitives::{Amount, Hash48};
use bombyx_tx::order::{batch_msg, receipt_msg, ruling_msg};
use bombyx_tx::{Authorization, BatchAuth, ChainId, EscrowLock, Lock, OutPoint, Receipt, TxOut};
use bombyx_wallet::open::Draft;
use bombyx_wallet::Result;
use bombyx_wallet::auth::{AuthFile, AuthRequest, sign};
use bombyx_wallet::service::{input_commitment, result_commitment};

use crate::pricing::{
    EmbeddingManifest, EmbeddingMeter, Meter, Pricer, RerankManifest, RerankMeter, ToolMeter,
    Usage, is_embedding_manifest, is_rerank_manifest,
};

pub const PLAIN_ALLOW: &str = "allow";
pub const PLAIN_FORBID: &str = "forbid";
pub const MAX_COMMUNITY_MANIFESTS: usize = 256;
pub const MAX_MANIFESTS_PER_PROVIDER: usize = 8;
pub const MAX_TOKENIZER_BYTES: usize = 16 << 20;
pub const MAX_COMMUNITY_TOKENIZER_BYTES_PER_PROVIDER: usize = 32 << 20;
pub const MAX_PROPOSAL_INPUTS: usize = 8;
/// Minimum spendable on-chain balance (10 BOMX) required to register a community manifest without prior order history.
pub const MIN_MANIFEST_BALANCE_ATOMS: u64 = 1_000_000_000;
/// Unused community manifests without settled batches expire after 72 hours.
pub const COMMUNITY_MANIFEST_TTL_SECS: u64 = 3 * 86_400;

pub fn parse_plain_shares(v: Option<&serde_json::Value>) -> Result<bool> {
    match v.map(serde_json::Value::as_str) {
        None => Ok(false),
        Some(Some(PLAIN_ALLOW)) => Ok(false),
        Some(Some(PLAIN_FORBID)) => Ok(true),
        Some(_) => Err(format!("plain_shares must be \"{PLAIN_ALLOW}\" or \"{PLAIN_FORBID}\"")),
    }
}

pub fn plain_shares_str(forbid: bool) -> &'static str {
    if forbid { PLAIN_FORBID } else { PLAIN_ALLOW }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_result_bytes: usize,
    pub max_lines: usize,
    pub max_line_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_input_bytes: 8 << 20, max_result_bytes: 8 << 20, max_lines: 1024, max_line_bytes: 8 << 20 }
    }
}

pub struct Model {
    pub manifest: Vec<u8>,
    pub file: Vec<u8>,
    pub meter: Pricer,
}

impl Model {
    pub fn new(manifest: Vec<u8>, tokenizer: Vec<u8>) -> Result<Self> {
        let meter = if is_embedding_manifest(&manifest) {
            Pricer::Embedding(Box::new(EmbeddingMeter::new(&manifest, &tokenizer)?))
        } else if is_rerank_manifest(&manifest) {
            Pricer::Rerank(Box::new(RerankMeter::new(&manifest, &tokenizer)?))
        } else {
            Pricer::Chat(Box::new(Meter::new(&manifest, &tokenizer)?))
        };
        Ok(Self { manifest, file: tokenizer, meter })
    }

    pub fn tool(manifest: Vec<u8>, weights: Vec<u8>, fallback: &Model) -> Result<Self> {
        let Pricer::Chat(_) = fallback.meter else { return Err("a tool's fallback must be a chat model".into()) };
        let fb = Meter::new(&fallback.manifest, &fallback.file)?;
        let meter = Pricer::Tool(Box::new(ToolMeter::new(&manifest, &weights, fb)?));
        Ok(Self { manifest, file: weights, meter })
    }

    pub fn tokenizer(&self) -> Option<&[u8]> {
        matches!(self.meter, Pricer::Chat(_) | Pricer::Embedding(_) | Pricer::Rerank(_)).then_some(self.file.as_slice())
    }

    pub fn tokenizer_sha256(&self) -> Option<&str> {
        match &self.meter {
            Pricer::Chat(c) => Some(c.manifest.tokenizer_sha256.as_str()),
            Pricer::Embedding(e) => Some(e.manifest.tokenizer_sha256.as_str()),
            Pricer::Rerank(r) => Some(r.manifest.tokenizer_sha256.as_str()),
            Pricer::Tool(_) => None,
        }
    }

    pub fn weights(&self) -> Option<&[u8]> {
        matches!(self.meter, Pricer::Tool(_)).then_some(self.file.as_slice())
    }
}

#[derive(Clone)]
pub struct CommunityModel {
    pub model: std::sync::Arc<Model>,
    pub owner: Address,
    pub registered_at: u64,
}

pub struct Gateway {
    pub chain: ChainId,
    pub key: std::sync::Arc<Keypair>,
    pub address: Address,
    pub models: Vec<std::sync::Arc<Model>>,
    community: std::sync::RwLock<std::collections::BTreeMap<Hash48, CommunityModel>>,
    pub allow_provider_manifests: bool,
    pub limits: Limits,
}

impl Gateway {
    pub fn new(chain: ChainId, key: Keypair, models: Vec<Model>, limits: Limits) -> Result<Self> {
        let mut seen = std::collections::HashSet::new();
        if let Some(m) = models.iter().find(|m| !seen.insert(m.meter.hash())) {
            return Err(format!("manifest {} listed twice", m.meter.hash()));
        }
        for m in &models {
            if let Pricer::Tool(t) = &m.meter
                && !seen.contains(&t.fallback.hash)
            {
                return Err(format!("tool {}: fallback model {} is not served by this gateway", t.manifest.name, t.fallback.hash));
            }
        }
        let address = SpendPolicy::MlDsa65(key.public_key().clone()).address();
        let models = models.into_iter().map(std::sync::Arc::new).collect();
        Ok(Self {
            chain,
            key: std::sync::Arc::new(key),
            address,
            models,
            community: std::sync::RwLock::default(),
            allow_provider_manifests: false,
            limits,
        })
    }

    pub fn with_provider_manifests(mut self, allow: bool) -> Self {
        self.allow_provider_manifests = allow;
        self
    }

    pub fn model(&self, manifest: &Hash48) -> Result<std::sync::Arc<Model>> {
        if let Some(m) = self.models.iter().find(|m| m.meter.hash() == *manifest) {
            return Ok(std::sync::Arc::clone(m));
        }
        let c = self.community.read().unwrap_or_else(|e| e.into_inner());
        c.get(manifest)
            .map(|e| std::sync::Arc::clone(&e.model))
            .ok_or_else(|| format!("model manifest {manifest} is not served by this gateway"))
    }

    pub fn model_count(&self) -> usize {
        self.models.len() + self.community.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn all_models(&self) -> Vec<(std::sync::Arc<Model>, Option<Address>)> {
        let mut out: Vec<_> = self.models.iter().map(|m| (std::sync::Arc::clone(m), None)).collect();
        let c = self.community.read().unwrap_or_else(|e| e.into_inner());
        out.extend(c.values().map(|e| (std::sync::Arc::clone(&e.model), Some(e.owner))));
        out
    }

    pub fn tokenizer_by_sha256(&self, sha256: &str) -> Option<Vec<u8>> {
        for m in &self.models {
            if m.tokenizer_sha256() == Some(sha256) {
                return Some(m.file.clone());
            }
        }
        let c = self.community.read().unwrap_or_else(|e| e.into_inner());
        for e in c.values() {
            if e.model.tokenizer_sha256() == Some(sha256) {
                return Some(e.model.file.clone());
            }
        }
        None
    }

    pub fn admit_community_manifest(&self, owner: Address, manifest_bytes: &[u8], tokenizer: Option<&[u8]>) -> Result<(std::sync::Arc<Model>, Vec<u8>, bool)> {
        if !self.allow_provider_manifests {
            return Err("provider manifest registration is disabled on this gateway".into());
        }
        if crate::pricing::is_tool_manifest(manifest_bytes) {
            return Err("tool manifests cannot be registered by providers".into());
        }
        let hash = bombyx_wallet::service::manifest_hash(manifest_bytes);
        if self.models.iter().any(|m| m.meter.hash() == hash) {
            return Err("manifest is already an official model on this gateway".into());
        }
        let tok_sha = if is_embedding_manifest(manifest_bytes) {
            let parsed = EmbeddingManifest::parse(manifest_bytes)?;
            for om in &self.models {
                if om.meter.name() == parsed.name {
                    let Pricer::Embedding(e) = &om.meter else {
                        return Err(format!("official model {:?} cannot be re-registered with a different kind", parsed.name));
                    };
                    let o = &e.manifest;
                    let same = o.model_weights_hash == parsed.model_weights_hash
                        && o.tokenizer_sha256 == parsed.tokenizer_sha256
                        && o.quantization == parsed.quantization
                        && o.kernel_profile == parsed.kernel_profile
                        && o.eval_suite_hash == parsed.eval_suite_hash
                        && o.dimensions == parsed.dimensions
                        && o.pooling == parsed.pooling
                        && o.normalize == parsed.normalize
                        && o.encoding_format == parsed.encoding_format;
                    if !same {
                        return Err(format!(
                            "official embedding model {:?} cannot be registered with different weights, tokenizer, quantization, kernel_profile, eval_suite_hash, or output parameters",
                            parsed.name
                        ));
                    }
                }
            }
            parsed.tokenizer_sha256
        } else if is_rerank_manifest(manifest_bytes) {
            let parsed = RerankManifest::parse(manifest_bytes)?;
            for om in &self.models {
                if om.meter.name() == parsed.name {
                    let Pricer::Rerank(r) = &om.meter else {
                        return Err(format!("official model {:?} cannot be re-registered with a different kind", parsed.name));
                    };
                    let o = &r.manifest;
                    let same = o.model_weights_hash == parsed.model_weights_hash
                        && o.tokenizer_sha256 == parsed.tokenizer_sha256
                        && o.quantization == parsed.quantization
                        && o.kernel_profile == parsed.kernel_profile
                        && o.eval_suite_hash == parsed.eval_suite_hash
                        && o.scoring == parsed.scoring;
                    if !same {
                        return Err(format!(
                            "official rerank model {:?} cannot be registered with different weights, tokenizer, quantization, kernel_profile, eval_suite_hash, or scoring",
                            parsed.name
                        ));
                    }
                }
            }
            parsed.tokenizer_sha256
        } else {
            let parsed = crate::pricing::Manifest::parse(manifest_bytes)?;
            for om in &self.models {
                if om.meter.name() == parsed.name {
                    let Pricer::Chat(c) = &om.meter else {
                        return Err(format!("official model {:?} cannot be re-registered with a different kind", parsed.name));
                    };
                    let o = &c.manifest;
                    let same = o.model_weights_hash == parsed.model_weights_hash
                        && o.tokenizer_sha256 == parsed.tokenizer_sha256
                        && o.quantization == parsed.quantization
                        && o.kernel_profile == parsed.kernel_profile
                        && o.decoding == parsed.decoding
                        && o.eval_suite_hash == parsed.eval_suite_hash;
                    if !same {
                        return Err(format!(
                            "official model {:?} cannot be registered with different weights, tokenizer, quantization, kernel_profile, decoding, or eval_suite_hash",
                            parsed.name
                        ));
                    }
                }
            }
            parsed.tokenizer_sha256
        };
        {
            let c = self.community.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = c.get(&hash) {
                return if existing.owner == owner {
                    Ok((std::sync::Arc::clone(&existing.model), existing.model.file.clone(), false))
                } else {
                    Err(format!("manifest {hash} is already registered by another provider"))
                };
            }
            if c.len() >= MAX_COMMUNITY_MANIFESTS {
                return Err(format!("gateway reached the limit of {MAX_COMMUNITY_MANIFESTS} community manifests"));
            }
            if c.values().filter(|e| e.owner == owner).count() >= MAX_MANIFESTS_PER_PROVIDER {
                return Err(format!("provider reached the limit of {MAX_MANIFESTS_PER_PROVIDER} registered manifests"));
            }
            // Deduplicate tokenizer byte accounting by tokenizer_sha256 and bound per-provider unique tokenizer bytes.
            let mut seen_toks = std::collections::HashSet::new();
            let mut total_tok_bytes = 0usize;
            let mut prov_toks = std::collections::HashSet::new();
            let mut prov_tok_bytes = 0usize;
            for e in c.values() {
                if let Some(sha) = e.model.tokenizer_sha256() {
                    if seen_toks.insert(sha) {
                        total_tok_bytes = total_tok_bytes.saturating_add(e.model.file.len());
                    }
                    if e.owner == owner && prov_toks.insert(sha) {
                        prov_tok_bytes = prov_tok_bytes.saturating_add(e.model.file.len());
                    }
                }
            }
            let add_total = if seen_toks.contains(tok_sha.as_str()) { 0 } else { tokenizer.map_or(0, <[u8]>::len) };
            let add_prov = if prov_toks.contains(tok_sha.as_str()) { 0 } else { tokenizer.map_or(0, <[u8]>::len) };
            if prov_tok_bytes.saturating_add(add_prov) > MAX_COMMUNITY_TOKENIZER_BYTES_PER_PROVIDER {
                return Err("provider reached the community tokenizer byte limit".into());
            }
            if total_tok_bytes.saturating_add(add_total) > 256 * 1024 * 1024 {
                return Err("gateway reached the total community tokenizer size limit".into());
            }
        }
        let tok = match tokenizer {
            Some(b) => {
                if b.len() > MAX_TOKENIZER_BYTES {
                    return Err(format!("tokenizer exceeds {MAX_TOKENIZER_BYTES} bytes"));
                }
                b.to_vec()
            }
            None => self
                .tokenizer_by_sha256(&tok_sha)
                .ok_or_else(|| "tokenizer is required when tokenizer_sha256 is not already known to this gateway".to_string())?,
        };
        let model = std::sync::Arc::new(Model::new(manifest_bytes.to_vec(), tok.clone())?);
        Ok((model, tok, true))
    }

    pub fn insert_community(&self, owner: Address, model: std::sync::Arc<Model>, registered_at: u64) -> Result<bool> {
        let hash = model.meter.hash();
        let mut c = self.community.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = c.get_mut(&hash) {
            return if existing.owner == owner {
                existing.registered_at = existing.registered_at.max(registered_at);
                Ok(false)
            } else {
                Err(format!("manifest {hash} is already registered by another provider"))
            };
        }
        if c.len() >= MAX_COMMUNITY_MANIFESTS {
            return Err(format!("gateway reached the limit of {MAX_COMMUNITY_MANIFESTS} community manifests"));
        }
        if c.values().filter(|e| e.owner == owner).count() >= MAX_MANIFESTS_PER_PROVIDER {
            return Err(format!("provider reached the limit of {MAX_MANIFESTS_PER_PROVIDER} registered manifests"));
        }
        // Enforce deduplicated tokenizer byte accounting and per-provider byte cap under the write lock
        // so shared-tokenizer models are not falsely rejected and concurrent calls cannot bypass caps.
        let mut seen_toks = std::collections::HashSet::new();
        let mut total_tok_bytes = 0usize;
        let mut prov_toks = std::collections::HashSet::new();
        let mut prov_tok_bytes = 0usize;
        for e in c.values() {
            if let Some(sha) = e.model.tokenizer_sha256() {
                if seen_toks.insert(sha) {
                    total_tok_bytes = total_tok_bytes.saturating_add(e.model.file.len());
                }
                if e.owner == owner && prov_toks.insert(sha) {
                    prov_tok_bytes = prov_tok_bytes.saturating_add(e.model.file.len());
                }
            }
        }
        let tok_sha = model.tokenizer_sha256();
        let add_total = if tok_sha.is_some_and(|s| seen_toks.contains(s)) { 0 } else { model.file.len() };
        let add_prov = if tok_sha.is_some_and(|s| prov_toks.contains(s)) { 0 } else { model.file.len() };
        if prov_tok_bytes.saturating_add(add_prov) > MAX_COMMUNITY_TOKENIZER_BYTES_PER_PROVIDER {
            return Err("provider reached the community tokenizer byte limit".into());
        }
        if total_tok_bytes.saturating_add(add_total) > 256 * 1024 * 1024 {
            return Err("gateway reached the total community tokenizer size limit".into());
        }
        c.insert(hash, CommunityModel { model, owner, registered_at });
        Ok(true)
    }

    pub fn load_community(&self, owner: Address, manifest_bytes: Vec<u8>, tokenizer: Vec<u8>, registered_at: u64) -> Result<()> {
        let hash = bombyx_wallet::service::manifest_hash(&manifest_bytes);
        if self.models.iter().any(|m| m.meter.hash() == hash) {
            return Ok(());
        }
        let model = std::sync::Arc::new(Model::new(manifest_bytes, tokenizer)?);
        self.community.write().unwrap_or_else(|e| e.into_inner()).insert(hash, CommunityModel { model, owner, registered_at });
        Ok(())
    }

    pub fn remove_community(&self, hash: &Hash48) -> bool {
        self.community.write().unwrap_or_else(|e| e.into_inner()).remove(hash).is_some()
    }

    pub fn expired_community(&self, now: u64, ttl_secs: u64) -> Vec<Hash48> {
        let cutoff = now.saturating_sub(ttl_secs);
        let c = self.community.read().unwrap_or_else(|e| e.into_inner());
        c.iter().filter(|(_, e)| e.registered_at <= cutoff).map(|(h, _)| *h).collect()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub last_seq: u64,
    pub receipted: Amount,
    pub open_batch: Option<u64>,
}

pub fn chain_view(e: &EscrowLock) -> (u64, Amount) {
    let mut seq = e.seq;
    let mut base = e.settled;
    if let Some(c) = e.closing {
        seq = seq.max(c.seq);
        base = c.cumulative;
    }
    if let Some(p) = e.pending {
        seq = seq.max(p.seq);
    }
    (seq, base)
}

fn signed_by(auth: &Authorization, who: Address, msg: &Hash48) -> Result<()> {
    if auth.policy.address() != who {
        return Err("authorization is not from the expected party".into());
    }
    match auth.policy.authorizes(msg, &auth.signature) {
        Ok(true) => Ok(()),
        _ => Err("invalid signature".into()),
    }
}

fn jsonl_lines(data: &[u8], limits: &Limits, max_bytes: usize, what: &str) -> Result<usize> {
    if data.is_empty() || data.len() > max_bytes {
        return Err(format!("{what}: size {} outside 1..={max_bytes} bytes", data.len()));
    }
    if data.last() != Some(&b'\n') {
        return Err(format!("{what}: must end with a newline"));
    }
    let mut n = 0usize;
    for (i, line) in data[..data.len() - 1].split(|&b| b == b'\n').enumerate() {
        n += 1;
        if n > limits.max_lines {
            return Err(format!("{what}: more than {} lines", limits.max_lines));
        }
        if line.len() > limits.max_line_bytes {
            return Err(format!("{what}: line {} longer than {} bytes", i + 1, limits.max_line_bytes));
        }
        match serde_json::from_slice::<serde_json::Value>(line) {
            Ok(serde_json::Value::Object(_)) => {}
            _ => return Err(format!("{what}: line {} is not a JSON object", i + 1)),
        }
    }
    Ok(n)
}

pub fn admit_batch(
    gw: &Gateway,
    escrow: &EscrowLock,
    tip_height: u64,
    progress: &Progress,
    batch: &AuthFile,
    manifest: &Hash48,
    input: &[u8],
) -> Result<BatchAuth> {
    let t = &escrow.terms;
    if batch.kind != "batch" || batch.order != escrow.order_id {
        return Err("not a batch authorization for this order".into());
    }
    if t.gateway != gw.address {
        return Err("this gateway is not the order's gateway".into());
    }
    if escrow.closing.is_some() {
        return Err("order is closing; new batches are not accepted".into());
    }
    if let Some(p) = escrow.pending {
        return Err(format!("batch {} is pending on chain", p.seq));
    }
    let b = batch.batch()?;
    let msg = batch_msg(&gw.chain, &escrow.order_id, b.seq, b.cumulative, b.price, b.deliver_by, &b.input_commitment);
    signed_by(&b.auth, t.customer, &msg)?;
    let (chain_seq, chain_base) = chain_view(escrow);
    if let Some(s) = progress.open_batch.filter(|&s| s > chain_seq) {
        return Err(format!("batch {s} is still open (no receipt and not resolved on chain)"));
    }
    if b.seq <= chain_seq.max(progress.last_seq) {
        return Err(format!("sequence {} already used", b.seq));
    }
    let base = chain_base.max(progress.receipted);
    if b.price == Amount::ZERO || b.cumulative != base.checked_add(b.price).map_err(|e| e.to_string())? {
        return Err(format!("cumulative {} must equal base {base} + price {}", b.cumulative, b.price));
    }
    if b.cumulative >= t.budget {
        return Err("cumulative must stay strictly below the order budget".into());
    }
    if b.deliver_by < tip_height.saturating_add(MIN_DELIVER_IN) {
        return Err(format!(
            "deliver_by {} must be at least {MIN_DELIVER_IN} blocks after the chain tip {tip_height}",
            b.deliver_by
        ));
    }
    let model = gw.model(manifest)?;
    jsonl_lines(input, &gw.limits, gw.limits.max_input_bytes, "input")?;
    if input_commitment(manifest, &escrow.order_id, b.seq, input) != b.input_commitment {
        return Err("input does not match the authorized input commitment".into());
    }
    let q = model.meter.quote(input)?;
    if b.price != q.max_price {
        return Err(format!("price {} must equal the quote {} for this input", b.price, q.max_price));
    }
    Ok(b)
}

pub fn check_result(gw: &Gateway, manifest: &Hash48, input: &[u8], result: &[u8]) -> Result<Usage> {
    jsonl_lines(input, &gw.limits, gw.limits.max_input_bytes, "input")?;
    jsonl_lines(result, &gw.limits, gw.limits.max_result_bytes, "result")?;
    gw.model(manifest)?.meter.metered(input, result)
}

pub fn avail(gw: &Gateway, order: &Hash48, batch: &BatchAuth, manifest: &Hash48, input: &[u8], result: &[u8]) -> Result<(Hash48, AuthFile)> {
    check_result(gw, manifest, input, result)?;
    avail_unchecked(gw, order, batch, result)
}

pub fn avail_unchecked(gw: &Gateway, order: &Hash48, batch: &BatchAuth, result: &[u8]) -> Result<(Hash48, AuthFile)> {
    let rc = result_commitment(order, batch.seq, &batch.input_commitment, result);
    let f = sign(&gw.chain, &gw.key, *order, AuthRequest::Avail { seq: batch.seq, result: rc })?;
    Ok((rc, f))
}

pub const AVAIL_GRACE_BLOCKS: u64 = 30;
pub const MIN_ONCHAIN_DELIVER_BLOCKS: u64 = 10;
pub const MIN_DELIVER_IN: u64 = 60;

pub fn avail_release(batch: &BatchAuth, h_r: u64) -> u64 {
    h_r.saturating_add(AVAIL_GRACE_BLOCKS)
        .min(batch.deliver_by.saturating_sub(MIN_ONCHAIN_DELIVER_BLOCKS))
}

pub fn provider_avail(release_at: u64, receipted: bool, tip: u64) -> Result<()> {
    if receipted {
        return Err("the customer receipted this batch; settle with the receipt instead".into());
    }
    if tip < release_at {
        return Err(format!("availability is released to the provider at height {release_at} (tip {tip})"));
    }
    Ok(())
}

pub fn settled_cumulative(batch: &BatchAuth, usage: &Usage) -> Result<Amount> {
    if usage.cost > batch.price {
        return Err(format!("metered cost {} exceeds the authorized price {}", usage.cost, batch.price));
    }
    let base = batch.cumulative.checked_sub(batch.price).map_err(|e| e.to_string())?;
    base.checked_add(usage.cost).map_err(|e| e.to_string())
}

pub fn admit_receipt(gw: &Gateway, escrow: &EscrowLock, batch: &BatchAuth, usage: &Usage, f: &AuthFile) -> Result<Receipt> {
    if f.kind != "receipt" || f.order != escrow.order_id {
        return Err("not a receipt for this order".into());
    }
    let r = f.receipt()?;
    signed_by(&r.auth, escrow.terms.customer, &receipt_msg(&gw.chain, &escrow.order_id, r.seq, r.cumulative))?;
    let want = settled_cumulative(batch, usage)?;
    if r.seq != batch.seq || r.cumulative != want {
        return Err(format!("receipt must have seq {} and metered cumulative {want}", batch.seq));
    }
    Ok(r)
}

pub fn admit_ruling(gw: &Gateway, escrow: &EscrowLock, seq: u64, tip: u64, f: &AuthFile) -> Result<()> {
    if f.kind != "ruling" || f.order != escrow.order_id || f.u64("seq")? != seq {
        return Err(format!("not a ruling for batch {seq} of this order"));
    }
    let p = escrow.pending.filter(|p| p.seq == seq).ok_or_else(|| format!("batch {seq} is not pending on chain"))?;
    let d = p.arb_deadline.ok_or_else(|| format!("batch {seq} is not disputed"))?;
    if tip.saturating_add(1) >= d {
        return Err(format!("arbitration window ended at height {d}"));
    }
    let (for_provider, penalty) = (f.bool("for_provider")?, f.amount("penalty")?);
    let t = &escrow.terms;
    signed_by(&f.auth, t.arbitrator, &ruling_msg(&gw.chain, &escrow.order_id, seq, for_provider, penalty))?;
    let room = t.max_penalty.checked_sub(escrow.penalty).map_err(|e| e.to_string())?;
    if (for_provider && penalty != Amount::ZERO) || penalty > room {
        return Err(format!("penalty {penalty} not allowed (max {room}, zero when ruling for the provider)"));
    }
    Ok(())
}

pub fn admit_proposal(gw: &Gateway, d: &Draft, caller: &Address, coins: &[(OutPoint, TxOut)]) -> Result<EscrowLock> {
    let e = d.escrow()?;
    let t = &e.terms;
    if t.gateway != gw.address {
        return Err("this gateway is not the proposal's gateway".into());
    }
    if t.customer != *caller {
        return Err("only the proposal's customer may submit it".into());
    }
    if t.budget == Amount::ZERO
        || e.settled != Amount::ZERO
        || e.seq != 0
        || e.penalty != Amount::ZERO
        || e.closing.is_some()
        || e.pending.is_some()
    {
        return Err("proposal escrow must be fresh with a positive budget".into());
    }
    if t.challenge_blocks == 0 || t.review_blocks == 0 || t.arb_blocks == 0 {
        return Err("proposal window lengths (challenge, review, arbitration) must be positive".into());
    }
    if t.max_penalty > t.bond_required {
        return Err("proposal max_penalty exceeds bond_required".into());
    }
    let inputs = d.tx.signed_inputs();
    let first = inputs.first().ok_or("proposal has no inputs")?;
    if inputs.len() != d.spent.len() {
        return Err("proposal inputs and spent outputs differ in length".into());
    }
    if bombyx_tx::order::order_id(t, &first.prev) != e.order_id {
        return Err("order id does not match the terms and first input".into());
    }
    let outs = d.tx.outputs();
    if outs.len() > 2 || outs.iter().any(|o| matches!(o.lock, Lock::Bond(_))) {
        return Err("proposal must hold only the escrow and optional customer change".into());
    }
    let mut escrow_count = 0usize;
    let mut out_total = Amount::ZERO;
    for o in outs {
        out_total = out_total.checked_add(o.value).map_err(|e| e.to_string())?;
        match &o.lock {
            Lock::Escrow(x) if **x == e && o.value == t.budget => escrow_count += 1,
            Lock::Pay(to) if to == caller => {}
            _ => return Err("proposal outputs must be the budget escrow and optional customer change".into()),
        }
    }
    if escrow_count != 1 {
        return Err("proposal must hold exactly the budget in escrow and no bond".into());
    }
    if inputs.len() > MAX_PROPOSAL_INPUTS {
        return Err(format!("proposal has {} inputs, exceeding max {MAX_PROPOSAL_INPUTS}", inputs.len()));
    }
    let mut seen = std::collections::HashSet::with_capacity(inputs.len());
    let mut in_total = Amount::ZERO;
    for (i, o) in inputs.iter().zip(&d.spent) {
        if !seen.insert(i.prev) {
            return Err("proposal contains duplicate inputs".into());
        }
        if !coins.iter().any(|(op, c)| *op == i.prev && c == o) {
            return Err(format!("input {}:{} is not a spendable coin of the customer", i.prev.txid, i.prev.index));
        }
        in_total = in_total.checked_add(o.value).map_err(|e| e.to_string())?;
    }
    if in_total < out_total {
        return Err("proposal inputs do not cover outputs".into());
    }
    Ok(e)
}

pub fn admit_accepted(order: &Hash48, d: &Draft, caller: &Address) -> Result<()> {
    let e = d.escrow()?;
    if e.order_id != *order {
        return Err("accepted draft is for a different order".into());
    }
    if e.terms.provider != *caller {
        return Err("only the proposal's provider may accept it".into());
    }
    bombyx_orders::check_open(&d.tx, &d.spent).map_err(|e| e.to_string())
}

pub fn after_receipt(p: &Progress, r: &Receipt) -> Progress {
    Progress { last_seq: p.last_seq.max(r.seq), receipted: p.receipted.max(r.cumulative), open_batch: None }
}

pub fn after_batch(p: &Progress, b: &BatchAuth) -> Progress {
    Progress { last_seq: p.last_seq.max(b.seq), open_batch: Some(b.seq), ..*p }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    #[test]
    fn plain_shares_field() {
        use serde_json::json;
        assert_eq!(parse_plain_shares(None), Ok(false));
        assert_eq!(parse_plain_shares(Some(&json!("allow"))), Ok(false));
        assert_eq!(parse_plain_shares(Some(&json!("forbid"))), Ok(true));
        for bad in [json!(null), json!(true), json!("Forbid"), json!("")] {
            assert!(parse_plain_shares(Some(&bad)).is_err(), "{bad}");
        }
        assert_eq!((plain_shares_str(false), plain_shares_str(true)), ("allow", "forbid"));
    }

    use bombyx_tx::order::avail_msg;
    use bombyx_tx::{Closing, OrderTerms, Pending};

    use super::*;
    use crate::pricing::tests::{TOY_TOKENIZER, ok_line, req, toy_manifest};

    fn kp(i: u8) -> Keypair {
        Keypair::from_seed(&[i; 32])
    }
    fn addr(k: &Keypair) -> Address {
        SpendPolicy::MlDsa65(k.public_key().clone()).address()
    }
    fn amt(v: u64) -> Amount {
        Amount::from_atoms(v).unwrap()
    }

    pub(crate) fn toy_model() -> Model {
        Model::new(toy_manifest(1_000, 2_000, 16).encode().into_bytes(), TOY_TOKENIZER.as_bytes().to_vec()).unwrap()
    }

    pub(crate) fn toy_model_2() -> Model {
        let mut f = toy_manifest(2_500, 5_000, 16);
        f.name = "toy-2".into();
        Model::new(f.encode().into_bytes(), TOY_TOKENIZER.as_bytes().to_vec()).unwrap()
    }

    pub(crate) fn input() -> Vec<u8> {
        format!("{}\n{}\n", req("1", "a", Some(4)), req("2", "b", Some(4))).into_bytes()
    }
    pub(crate) fn result() -> Vec<u8> {
        format!("{}\n{}\n", ok_line("1", "A"), ok_line("2", "B")).into_bytes()
    }
    pub(crate) const Q: u64 = 34;
    pub(crate) const M: u64 = 22;

    struct T {
        gw: Gateway,
        cust: Keypair,
        prov: Keypair,
        e: EscrowLock,
        m: Hash48,
    }

    fn setup() -> T {
        let (cust, prov, gk) = (kp(1), kp(2), kp(4));
        let chain = ChainId::from_network("devnet");
        let gw = Gateway::new(chain, gk, vec![toy_model()], Limits::default()).unwrap();
        let m = gw.models[0].meter.hash();
        let terms = OrderTerms {
            customer: addr(&cust),
            provider: addr(&prov),
            gateway: gw.address,
            arbitrator: addr(&kp(5)),
            budget: amt(1_000),
            bond_required: amt(200),
            dispute_deposit: amt(100),
            max_penalty: amt(100),
            challenge_blocks: 5,
            review_blocks: 5,
            arb_blocks: 5,
        };
        let e = EscrowLock {
            order_id: Hash48([0x10; 48]),
            terms,
            settled: Amount::ZERO,
            seq: 0,
            penalty: Amount::ZERO,
            closing: None,
            pending: None,
        };
        T { gw, cust, prov, e, m }
    }

    impl T {
        fn batch(&self, k: &Keypair, seq: u64, cum: u64, price: u64, deliver_by: u64, input: &[u8]) -> AuthFile {
            let ic = input_commitment(&self.m, &self.e.order_id, seq, input);
            let req = AuthRequest::Batch { seq, cumulative: amt(cum), price: amt(price), deliver_by, input: ic };
            sign(&self.gw.chain, k, self.e.order_id, req).unwrap()
        }
        fn admit(&self, p: &Progress, f: &AuthFile, input: &[u8]) -> Result<BatchAuth> {
            admit_batch(&self.gw, &self.e, 10, p, f, &self.m, input)
        }
        fn receipt(&self, k: &Keypair, seq: u64, cum: u64) -> AuthFile {
            sign(&self.gw.chain, k, self.e.order_id, AuthRequest::Receipt { seq, cumulative: amt(cum) }).unwrap()
        }
        fn usage(&self) -> Usage {
            check_result(&self.gw, &self.m, &input(), &result()).unwrap()
        }
    }

    #[test]
    fn duplicate_models_rejected() {
        assert!(Gateway::new(ChainId::from_network("devnet"), kp(4), vec![toy_model(), toy_model()], Limits::default()).is_err());
    }

    #[test]
    fn happy_path_batch_avail_metered_receipt_next_batch() {
        let t = setup();
        let (inp, res) = (input(), result());
        let p0 = Progress::default();
        let b1 = t.admit(&p0, &t.batch(&t.cust, 1, Q, Q, 100, &inp), &inp).unwrap();
        let p1 = after_batch(&p0, &b1);
        assert_eq!(p1.open_batch, Some(1));

        let (rc, f) = avail(&t.gw, &t.e.order_id, &b1, &t.m, &inp, &res).unwrap();
        assert_eq!(rc, result_commitment(&t.e.order_id, 1, &b1.input_commitment, &res));
        assert_eq!((f.kind.as_str(), f.u64("seq").unwrap(), f.hash("result").unwrap()), ("avail", 1, rc));
        let m = avail_msg(&t.gw.chain, &t.e.order_id, 1, &rc);
        assert_eq!(f.auth.policy.address(), t.gw.address);
        assert_eq!(f.auth.policy.authorizes(&m, &f.auth.signature), Ok(true));

        let b2f = t.batch(&t.cust, 2, M + Q, Q, 100, &inp);
        assert!(t.admit(&p1, &b2f, &inp).unwrap_err().contains("still open"));
        let u = t.usage();
        assert_eq!((u.cost, settled_cumulative(&b1, &u).unwrap()), (amt(M), amt(M)));
        assert!(admit_receipt(&t.gw, &t.e, &b1, &u, &t.receipt(&t.cust, 1, Q)).unwrap_err().contains("metered"));
        let r = admit_receipt(&t.gw, &t.e, &b1, &u, &t.receipt(&t.cust, 1, M)).unwrap();
        let p2 = after_receipt(&p1, &r);
        assert_eq!(p2, Progress { last_seq: 1, receipted: amt(M), open_batch: None });
        assert_eq!(t.admit(&p2, &b2f, &inp).unwrap().cumulative, amt(M + Q));
        assert!(t.admit(&p2, &t.batch(&t.cust, 2, Q + Q, Q, 100, &inp), &inp).unwrap_err().contains("base"));
    }

    #[test]
    fn batch_rejections() {
        let t = setup();
        let inp = input();
        let p = Progress::default();
        let ok = |f: &AuthFile| t.admit(&p, f, &inp);
        assert!(ok(&t.batch(&t.prov, 1, Q, Q, 100, &inp)).unwrap_err().contains("expected party"));
        assert!(ok(&t.batch(&t.cust, 1, 0, 0, 100, &inp)).is_err());
        assert!(ok(&t.batch(&t.cust, 1, Q - 1, Q, 100, &inp)).unwrap_err().contains("base"));
        assert!(ok(&t.batch(&t.cust, 1, 1_001, 1_001, 100, &inp)).unwrap_err().contains("budget"));
        assert!(ok(&t.batch(&t.cust, 1, Q - 1, Q - 1, 100, &inp)).unwrap_err().contains("quote"));
        assert!(ok(&t.batch(&t.cust, 1, Q + 1, Q + 1, 100, &inp)).unwrap_err().contains("quote"));
        assert!(ok(&t.batch(&t.cust, 1, Q, Q, 10 + MIN_DELIVER_IN - 1, &inp)).unwrap_err().contains("deliver_by"));
        assert!(ok(&t.batch(&t.cust, 1, Q, Q, 10 + MIN_DELIVER_IN, &inp)).is_ok());
        let mut exact_budget = t.e;
        exact_budget.terms.budget = amt(Q);
        assert!(admit_batch(&t.gw, &exact_budget, 10, &p, &t.batch(&t.cust, 1, Q, Q, 100, &inp), &t.m, &inp).unwrap_err().contains("strictly below"));
        let f = t.batch(&t.cust, 1, Q, Q, 100, &inp);
        let other = format!("{}\n{}\n", req("1", "z", Some(4)), req("2", "b", Some(4)));
        assert!(t.admit(&p, &f, other.as_bytes()).unwrap_err().contains("commitment"));
        let other_m = bombyx_wallet::service::manifest_hash(b"other");
        assert!(admit_batch(&t.gw, &t.e, 10, &p, &f, &other_m, &inp).unwrap_err().contains("manifest"));
        let mut e = t.e;
        e.seq = 3;
        assert!(admit_batch(&t.gw, &e, 10, &p, &t.batch(&t.cust, 3, Q, Q, 100, &inp), &t.m, &inp).unwrap_err().contains("already used"));
        let mut e = t.e;
        e.terms.gateway = addr(&kp(9));
        assert!(admit_batch(&t.gw, &e, 10, &p, &f, &t.m, &inp).unwrap_err().contains("gateway"));
        let mut e = t.e;
        e.order_id = Hash48([0x11; 48]);
        assert!(admit_batch(&t.gw, &e, 10, &p, &f, &t.m, &inp).unwrap_err().contains("this order"));
        for bad in [&b"{\"id\":1}"[..], b"[1,2]\n", b"{\"id\":1}\nnot json\n", b"", b"{\"id\":1}\n"] {
            let f = t.batch(&t.cust, 1, Q, Q, 100, bad);
            assert!(t.admit(&p, &f, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn open_batch_resolved_on_chain_unblocks_next() {
        let t = setup();
        let inp = input();
        let p = after_batch(&Progress::default(), &t.admit(&Progress::default(), &t.batch(&t.cust, 1, Q, Q, 100, &inp), &inp).unwrap());
        let mut e = t.e;
        e.settled = amt(Q);
        e.seq = 1;
        let f = t.batch(&t.cust, 2, 2 * Q, Q, 100, &inp);
        assert_eq!(admit_batch(&t.gw, &e, 10, &p, &f, &t.m, &inp).unwrap().seq, 2);
        let mut e = t.e;
        e.pending = Some(Pending {
            seq: 1,
            cumulative: amt(Q),
            price: amt(Q),
            input_commitment: Hash48::ZERO,
            result_commitment: Hash48::ZERO,
            review_deadline: 50,
            arb_deadline: None,
        });
        let f0 = t.batch(&t.cust, 2, Q, Q, 100, &inp);
        assert!(admit_batch(&t.gw, &e, 10, &p, &f0, &t.m, &inp).unwrap_err().contains("pending on chain"));
        let mut e = t.e;
        e.seq = 1;
        e.closing = Some(Closing { cumulative: amt(Q), seq: 1, deadline: 60 });
        assert!(admit_batch(&t.gw, &e, 10, &p, &f, &t.m, &inp).unwrap_err().contains("closing"));
    }

    #[test]
    fn ruling_checks() {
        let t = setup();
        let arb = kp(5);
        let rule = |k: &Keypair, seq, fp, pen| sign(&t.gw.chain, k, t.e.order_id, AuthRequest::Ruling { seq, for_provider: fp, penalty: amt(pen) }).unwrap();
        let pend = |arb_deadline| Pending {
            seq: 1,
            cumulative: amt(Q),
            price: amt(Q),
            input_commitment: Hash48::ZERO,
            result_commitment: Hash48::ZERO,
            review_deadline: 30,
            arb_deadline,
        };
        let disputed = EscrowLock { pending: Some(pend(Some(50))), ..t.e };
        assert!(admit_ruling(&t.gw, &disputed, 1, 48, &rule(&arb, 1, false, 100)).is_ok());
        assert!(admit_ruling(&t.gw, &disputed, 1, 48, &rule(&arb, 1, true, 0)).is_ok());
        assert!(admit_ruling(&t.gw, &disputed, 1, 49, &rule(&arb, 1, true, 0)).unwrap_err().contains("ended"));
        assert!(admit_ruling(&t.gw, &EscrowLock { pending: Some(pend(None)), ..t.e }, 1, 10, &rule(&arb, 1, true, 0)).unwrap_err().contains("not disputed"));
        assert!(admit_ruling(&t.gw, &t.e, 1, 10, &rule(&arb, 1, true, 0)).unwrap_err().contains("not pending"));
        assert!(admit_ruling(&t.gw, &disputed, 2, 10, &rule(&arb, 2, true, 0)).is_err());
        assert!(admit_ruling(&t.gw, &disputed, 2, 10, &rule(&arb, 1, true, 0)).unwrap_err().contains("batch 2"));
        assert!(admit_ruling(&t.gw, &disputed, 1, 10, &rule(&t.cust, 1, true, 0)).unwrap_err().contains("expected party"));
        assert!(admit_ruling(&t.gw, &disputed, 1, 10, &rule(&arb, 1, true, 1)).unwrap_err().contains("penalty"));
        assert!(admit_ruling(&t.gw, &disputed, 1, 10, &rule(&arb, 1, false, 101)).unwrap_err().contains("penalty"));
        let penalized = EscrowLock { penalty: amt(60), ..disputed };
        assert!(admit_ruling(&t.gw, &penalized, 1, 10, &rule(&arb, 1, false, 41)).unwrap_err().contains("penalty"));
        assert!(admit_ruling(&t.gw, &penalized, 1, 10, &rule(&arb, 1, false, 40)).is_ok());
    }

    #[test]
    fn avail_grace_window() {
        let t = setup();
        let inp = input();
        let b = |deliver_by| t.admit(&Progress::default(), &t.batch(&t.cust, 1, Q, Q, deliver_by, &inp), &inp).unwrap();
        assert_eq!(avail_release(&b(200), 100), 130);
        assert_eq!(avail_release(&b(175), 100), 130);
        assert_eq!(avail_release(&b(140), 100), 130);
        assert_eq!(avail_release(&b(135), 100), 125);
        assert_eq!(avail_release(&b(120), 100), 110);
        assert_eq!(avail_release(&b(70), 100), 60);
        assert!(provider_avail(130, false, 129).unwrap_err().contains("130"));
        assert!(provider_avail(130, false, 130).is_ok());
        assert!(provider_avail(130, true, 500).unwrap_err().contains("receipted"));
    }

    #[test]
    fn result_and_receipt_checks() {
        let t = setup();
        let (inp, res) = (input(), result());
        let b1 = t.admit(&Progress::default(), &t.batch(&t.cust, 1, Q, Q, 100, &inp), &inp).unwrap();
        assert!(check_result(&t.gw, &t.m, &inp, format!("{}\n", ok_line("1", "A")).as_bytes()).unwrap_err().contains("lines"));
        assert!(avail(&t.gw, &t.e.order_id, &b1, &t.m, &inp, b"{\"id\":1}\nxx\n").is_err());
        assert!(check_result(&t.gw, &t.m, &inp, b"{\"id\":1,\"out\":\"A\"}\n{\"id\":2,\"out\":\"B\"}\n").is_err());
        let small = Gateway { limits: Limits { max_lines: 1, ..Limits::default() }, ..setup().gw };
        assert!(check_result(&small, &t.m, &inp, &res).is_err());
        let u = t.usage();
        assert!(admit_receipt(&t.gw, &t.e, &b1, &u, &t.receipt(&t.cust, 1, M - 1)).is_err());
        assert!(admit_receipt(&t.gw, &t.e, &b1, &u, &t.receipt(&t.cust, 0, M)).is_err());
        assert!(admit_receipt(&t.gw, &t.e, &b1, &u, &t.receipt(&t.prov, 1, M)).unwrap_err().contains("expected party"));
        let start = sign(&t.gw.chain, &t.cust, t.e.order_id, AuthRequest::Dispute { seq: 1 }).unwrap();
        assert!(admit_receipt(&t.gw, &t.e, &b1, &u, &start).is_err());
        assert!(admit_receipt(&t.gw, &t.e, &b1, &u, &t.receipt(&t.cust, 2, M)).is_err());
        assert!(admit_receipt(&t.gw, &t.e, &b1, &u, &t.receipt(&t.cust, u64::MAX, M)).is_err());
        let over = Usage { cost: amt(Q + 1), ..u };
        assert!(settled_cumulative(&b1, &over).unwrap_err().contains("exceeds"));
    }
}

//! Deterministic fuzzing and stateful invariant testing engine for Bombyx contracts
//! (Foundry `forge test` fuzz & invariant equivalent).

use std::fmt::Debug;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use bombyx_crypto::Address;
use bombyx_primitives::Hash32;

/// Fast, deterministic PRNG (SplitMix64) for reproducible fuzz and invariant runs.
#[derive(Clone, Debug)]
pub struct FuzzRng {
    state: u64,
}

impl FuzzRng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn u8(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    pub fn u16(&mut self) -> u16 {
        let b = self.next_u64().to_le_bytes();
        u16::from_le_bytes([b[0], b[1]])
    }

    pub fn u32(&mut self) -> u32 {
        let b = self.next_u64().to_le_bytes();
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    pub fn u64(&mut self) -> u64 {
        self.next_u64()
    }

    pub fn i64(&mut self) -> i64 {
        i64::from_le_bytes(self.next_u64().to_le_bytes())
    }

    pub fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    /// Generates a value uniformly in `range` (`start..end`).
    pub fn range(&mut self, range: Range<u64>) -> u64 {
        assert!(range.start < range.end, "FuzzRng::range requires non-empty range");
        let span = range.end - range.start;
        range.start + (self.next_u64() % span)
    }

    /// Generates an edge-biased u64 (frequently hits 0, 1, max, powers of two, and random values).
    pub fn interesting_u64(&mut self, max: u64) -> u64 {
        if max == 0 {
            return 0;
        }
        match self.u8() % 16 {
            0 => 0,
            1 => 1,
            2 => max,
            3 => max.saturating_sub(1),
            4 => (1u64 << (self.u8() % 63)).min(max),
            _ => self.next_u64() % (max.saturating_add(1)),
        }
    }

    pub fn usize(&mut self, upper_exclusive: usize) -> usize {
        assert!(upper_exclusive > 0, "FuzzRng::usize requires upper_exclusive > 0");
        usize::try_from(self.next_u64() % (upper_exclusive as u64)).unwrap_or(0)
    }

    pub fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = if max_len == 0 { 0 } else { self.usize(max_len + 1) };
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        out
    }

    pub fn fixed_bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        out
    }

    pub fn hash32(&mut self) -> Hash32 {
        Hash32(self.fixed_bytes::<32>())
    }

    pub fn address(&mut self) -> Address {
        Address(self.hash32())
    }

    pub fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        assert!(!items.is_empty(), "FuzzRng::choose requires non-empty slice");
        &items[self.usize(items.len())]
    }
}

fn name_seed(name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn env_u64(key: &str) -> Option<u64> {
    std::env::var(key).ok().and_then(|s| {
        let t = s.trim();
        t.strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .map_or_else(|| t.parse::<u64>().ok(), |hex| u64::from_str_radix(hex, 16).ok())
    })
}

fn env_usize(key: &str) -> Option<usize> {
    std::env::var(key).ok().and_then(|s| s.trim().parse::<usize>().ok())
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

fn corpus_file(name: &str) -> Option<PathBuf> {
    if std::env::var_os("REEL_NO_CORPUS").is_some() {
        return None;
    }
    let dir = std::env::var_os("REEL_FUZZ_CORPUS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".reel/fuzz-failures"));
    Some(dir.join(format!("{}.seed", sanitize(name))))
}

fn load_saved_seed(name: &str) -> Option<u64> {
    let p = corpus_file(name)?;
    let text = std::fs::read_to_string(p).ok()?;
    text.trim().parse::<u64>().ok()
}

fn save_failing_seed(name: &str, seed: u64) {
    let Some(p) = corpus_file(name) else { return };
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(p, format!("{seed}\n"));
}

fn clear_saved_seed(name: &str) {
    let Some(p) = corpus_file(name) else { return };
    let _ = std::fs::remove_file(p);
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".to_string()
    }
}

/// Configuration for stateless [`fuzz_with`].
#[derive(Clone, Copy, Debug)]
pub struct FuzzConfig {
    pub runs: usize,
    pub seed: u64,
}

impl FuzzConfig {
    /// Builds defaults for test `name`, respecting `REEL_FUZZ_RUNS` and `REEL_FUZZ_SEED`.
    pub fn from_env(name: &str) -> Self {
        Self {
            runs: env_usize("REEL_FUZZ_RUNS").unwrap_or(256).max(1),
            seed: env_u64("REEL_FUZZ_SEED").unwrap_or_else(|| name_seed(name)),
        }
    }
}

/// Runs a stateless fuzz test for `FuzzConfig::from_env(name).runs` deterministic iterations.
///
/// If a previous failing seed exists in `.reel/fuzz-failures/<name>.seed`, it is replayed first.
pub fn fuzz<F>(name: &str, f: F)
where
    F: FnMut(&mut FuzzRng),
{
    fuzz_with(name, FuzzConfig::from_env(name), f);
}

/// Runs a stateless fuzz test with an explicit [`FuzzConfig`].
pub fn fuzz_with<F>(name: &str, cfg: FuzzConfig, mut f: F)
where
    F: FnMut(&mut FuzzRng),
{
    let mut seeds = Vec::with_capacity(cfg.runs + 1);
    if let Some(saved) = load_saved_seed(name) {
        seeds.push((true, saved));
    }
    let mut master = FuzzRng::new(cfg.seed);
    for _ in 0..cfg.runs {
        seeds.push((false, master.next_u64()));
    }
    for (idx, (from_corpus, iter_seed)) in seeds.into_iter().enumerate() {
        let mut rng = FuzzRng::new(iter_seed);
        let res = catch_unwind(AssertUnwindSafe(|| f(&mut rng)));
        if let Err(payload) = res {
            save_failing_seed(name, iter_seed);
            let msg = panic_message(payload);
            let tag = if from_corpus { "replayed corpus seed" } else { "iteration" };
            panic!(
                "fuzz test `{name}` failed at {tag} #{idx} (seed={iter_seed}): {msg}\n\
                 Reproduce with: REEL_FUZZ_SEED={iter_seed} REEL_FUZZ_RUNS=1"
            );
        }
    }
    clear_saved_seed(name);
}

/// Configuration for stateful [`invariant_with`].
#[derive(Clone, Copy, Debug)]
pub struct InvariantConfig {
    pub runs: usize,
    pub depth: usize,
    pub seed: u64,
}

impl InvariantConfig {
    /// Builds defaults for invariant test `name`, respecting `REEL_INVARIANT_RUNS`, `REEL_INVARIANT_DEPTH`, and `REEL_FUZZ_SEED`.
    pub fn from_env(name: &str) -> Self {
        Self {
            runs: env_usize("REEL_INVARIANT_RUNS").unwrap_or(32).max(1),
            depth: env_usize("REEL_INVARIANT_DEPTH").unwrap_or(24).max(1),
            seed: env_u64("REEL_FUZZ_SEED").unwrap_or_else(|| name_seed(name)),
        }
    }
}

/// Runs a Foundry-style stateful invariant test:
/// - For each run, builds a fresh state via `setup()`.
/// - Executes `depth` randomly generated actions `A`.
/// - Verifies `check(&state)` after **every** step.
/// - On failure, delta-debugs (shrinks) the action sequence to a minimal counterexample.
pub fn invariant<S, A, Setup, Gen, Apply, Check>(
    name: &str,
    setup: Setup,
    gen_action: Gen,
    apply: Apply,
    check: Check,
) where
    A: Clone + Debug,
    Setup: FnMut() -> S,
    Gen: FnMut(&mut FuzzRng, &S) -> A,
    Apply: FnMut(&mut S, &A),
    Check: FnMut(&S) -> Result<(), String>,
{
    invariant_with(name, InvariantConfig::from_env(name), setup, gen_action, apply, check);
}

fn eval_sequence<S, A, Setup, Apply, Check>(
    seq: &[A],
    setup: &mut Setup,
    apply: &mut Apply,
    check: &mut Check,
) -> Option<(usize, String)>
where
    Setup: FnMut() -> S,
    Apply: FnMut(&mut S, &A),
    Check: FnMut(&S) -> Result<(), String>,
{
    let mut state = setup();
    for (step, action) in seq.iter().enumerate() {
        let step_res = catch_unwind(AssertUnwindSafe(|| {
            apply(&mut state, action);
            check(&state)
        }));
        match step_res {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => return Some((step, reason)),
            Err(payload) => return Some((step, format!("panic: {}", panic_message(payload)))),
        }
    }
    None
}

fn shrink_sequence<S, A, Setup, Apply, Check>(
    mut seq: Vec<A>,
    setup: &mut Setup,
    apply: &mut Apply,
    check: &mut Check,
) -> (Vec<A>, String)
where
    A: Clone,
    Setup: FnMut() -> S,
    Apply: FnMut(&mut S, &A),
    Check: FnMut(&S) -> Result<(), String>,
{
    let mut last_err = eval_sequence(&seq, setup, apply, check)
        .map_or_else(|| "invariant violated".to_string(), |(_, e)| e);
    // 1. Truncate trailing steps after the failing step.
    if let Some((fail_idx, err)) = eval_sequence(&seq, setup, apply, check) {
        seq.truncate(fail_idx + 1);
        last_err = err;
    }
    // 2. Iteratively delete unnecessary earlier steps (delta-debugging).
    let mut changed = true;
    while changed && seq.len() > 1 {
        changed = false;
        let mut i = 0;
        while i < seq.len() && seq.len() > 1 {
            let mut cand = Vec::with_capacity(seq.len() - 1);
            cand.extend_from_slice(&seq[..i]);
            cand.extend_from_slice(&seq[i + 1..]);
            if let Some((fail_idx, err)) = eval_sequence(&cand, setup, apply, check) {
                cand.truncate(fail_idx + 1);
                seq = cand;
                last_err = err;
                changed = true;
            } else {
                i += 1;
            }
        }
    }
    (seq, last_err)
}

/// Runs a stateful invariant test with explicit [`InvariantConfig`].
pub fn invariant_with<S, A, Setup, Gen, Apply, Check>(
    name: &str,
    cfg: InvariantConfig,
    mut setup: Setup,
    mut gen_action: Gen,
    mut apply: Apply,
    mut check: Check,
) where
    A: Clone + Debug,
    Setup: FnMut() -> S,
    Gen: FnMut(&mut FuzzRng, &S) -> A,
    Apply: FnMut(&mut S, &A),
    Check: FnMut(&S) -> Result<(), String>,
{
    let mut master = FuzzRng::new(cfg.seed);
    for run in 0..cfg.runs {
        let run_seed = master.next_u64();
        let mut rng = FuzzRng::new(run_seed);
        let mut state = setup();
        let mut history: Vec<A> = Vec::with_capacity(cfg.depth);
        for step in 0..cfg.depth {
            let action = gen_action(&mut rng, &state);
            history.push(action.clone());
            let res = catch_unwind(AssertUnwindSafe(|| {
                apply(&mut state, &action);
                check(&state)
            }));
            let failed = match res {
                Ok(Ok(())) => false,
                Ok(Err(_)) | Err(_) => true,
            };
            if failed {
                let (minimal, err) = shrink_sequence(history, &mut setup, &mut apply, &mut check);
                let mut trace = String::new();
                for (i, a) in minimal.iter().enumerate() {
                    trace.push_str(&format!("  [{i}] {a:?}\n"));
                }
                panic!(
                    "invariant `{name}` violated on run #{run} step #{step} (seed={run_seed}): {err}\n\
                     Minimal sequence ({} steps):\n{trace}",
                    minimal.len()
                );
            }
        }
    }
}

use std::sync::Arc;

use bombyx_crypto::{Address, PublicKey, Signature, mldsa};
use bombyx_primitives::{Hash32, Hash48, ID_LEN, MAX_AMOUNT, TaggedHasher, domain};
use wasmi::{
    Caller, CompilationMode, Config, Engine, EnforcedLimits, Error, Extern, Linker, Memory, Module, ResourceLimiter, Store,
    TrapCode,
};
use wasmi_core::LimiterError;

use crate::account::{min_balance, pda};
use crate::gas::{self, per_bytes};
use crate::trace::{ExecutionTrace, FrameTrace, compute_diffs};
use crate::{
    Slot, MAX_ACCOUNTS, MAX_ACCOUNT_DATA, MAX_CODE_BYTES, MAX_CPI_DEPTH, MAX_HASH_DOMAIN, MAX_INPUT, MAX_LOG_BYTES,
    MAX_MEMORY_BYTES, MAX_PDA_SIGNERS, MAX_RECURSION_DEPTH, MAX_RETURN, MAX_SIGNERS, MAX_WITHDRAWALS,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Env {
    pub height: u64,
    pub mining_height: u64,
    pub time: u64,
}

#[derive(Clone, Debug)]
pub struct Call {
    pub slots: Vec<Slot>,
    pub program: usize,
    pub input: Vec<u8>,
    pub signers: Vec<Hash32>,
    pub deposit: Option<(usize, u64)>,
    pub gas_limit: u64,
    pub env: Env,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    OutOfGas,
    BadCall(&'static str),
    BadModule(String),
    Trap(String),
    Abort(i32),
    Exit(i32),
    Access(&'static str),
    Limit(&'static str),
    BelowMinBalance(usize),
    Reentrancy,
    Internal(&'static str),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl wasmi::errors::HostError for Failure {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub result: Result<(), Failure>,
    pub gas_used: u64,
    pub slots: Vec<Slot>,
    pub withdrawals: Vec<(Address, u64)>,
    pub logs: Vec<Log>,
    pub return_data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub program: Hash32,
    pub data: Vec<u8>,
}

fn config() -> Config {
    let mut c = Config::default();
    c.consume_fuel(true)
        .floats(false)
        .wasm_saturating_float_to_int(false)
        .wasm_reference_types(false)
        .wasm_tail_call(false)
        .wasm_multi_memory(false)
        .wasm_bulk_memory(false)
        .wasm_extended_const(false)
        .wasm_wide_arithmetic(false)
        .wasm_custom_page_sizes(false)
        .allow_start_fn(false)
        .ignore_custom_sections(true)
        .compilation_mode(CompilationMode::Eager)
        .enforced_limits(EnforcedLimits::strict())
        .set_max_recursion_depth(MAX_RECURSION_DEPTH)
        .operator_cost(gas::operator_costs())
        .fuel_cost(gas::dynamic_costs());
    c
}

struct Runtime {
    engine: Engine,
    linker: Linker<Frame>,
}

struct Shared {
    slots: Vec<Slot>,
    modules: Vec<Option<(Arc<Runtime>, Module)>>,
    tx_signers: Vec<Hash32>,
    withdrawals: Vec<(Address, u64)>,
    logs: Vec<Log>,
    log_bytes: usize,
    ret: Vec<u8>,
    stack: Vec<Hash32>,
    env: Env,
    trace_stack: Option<Vec<FrameTrace>>,
}

const MAX_TABLE_ELEMENTS: usize = 1_024;
const WASM_PAGE_BYTES: usize = 65_536;

struct MeteredLimits {
    max_gas: u64,
    alloc_gas: u64,
    charged_gas: u64,
    instantiating: bool,
    out_of_gas: bool,
}

impl MeteredLimits {
    fn new(max_gas: u64) -> Self {
        Self { max_gas, alloc_gas: 0, charged_gas: 0, instantiating: true, out_of_gas: false }
    }

    fn take_uncharged(&mut self) -> u64 {
        let delta = self.alloc_gas.saturating_sub(self.charged_gas);
        self.charged_gas = self.alloc_gas;
        delta
    }
}

impl ResourceLimiter for MeteredLimits {
    fn memory_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> Result<bool, LimiterError> {
        if desired > MAX_MEMORY_BYTES || maximum.is_some_and(|m| desired > m) {
            return Ok(false);
        }
        // Dynamic memory.grow after instantiation is charged synchronously by wasmi via bytes_copied_per_fuel = 4
        // (65_536 / 4 == gas::MEM_PAGE) before this limiter runs. Only initial instantiation allocation
        // needs deferred charging (using `instantiating` avoids double-charging `(memory 0)` modules on grow).
        if self.instantiating {
            let delta_pages = desired.saturating_sub(current).div_ceil(WASM_PAGE_BYTES) as u64;
            let cost = delta_pages.saturating_mul(gas::MEM_PAGE);
            let next = self.alloc_gas.saturating_add(cost);
            if next > self.max_gas {
                self.out_of_gas = true;
                return Err(LimiterError::ResourceLimiterDeniedAllocation);
            }
            self.alloc_gas = next;
        }
        Ok(true)
    }

    fn table_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> Result<bool, LimiterError> {
        if desired > MAX_TABLE_ELEMENTS || maximum.is_some_and(|m| desired > m) {
            return Ok(false);
        }
        let delta_elems = desired.saturating_sub(current) as u64;
        let cost = delta_elems.saturating_mul(gas::TABLE_ELEM);
        let next = self.alloc_gas.saturating_add(cost);
        if next > self.max_gas {
            self.out_of_gas = true;
            return Err(LimiterError::ResourceLimiterDeniedAllocation);
        }
        self.alloc_gas = next;
        Ok(true)
    }

    fn instances(&self) -> usize {
        1
    }

    fn tables(&self) -> usize {
        1
    }

    fn memories(&self) -> usize {
        1
    }
}

struct Frame {
    sh: Option<Box<Shared>>,
    program: Hash32,
    map: Vec<usize>,
    writable: Vec<bool>,
    signers: Vec<Hash32>,
    input: Vec<u8>,
    depth: usize,
    limits: MeteredLimits,
}

fn fail(f: Failure) -> Error {
    Error::host(f)
}

fn classify(e: &Error) -> Failure {
    if let Some(f) = e.downcast_ref::<Failure>() {
        return f.clone();
    }
    if e.as_trap_code() == Some(TrapCode::OutOfFuel) {
        return Failure::OutOfGas;
    }
    Failure::Trap(e.to_string())
}

const MAX_CACHED_MODULES: usize = 128;
const MAX_COMPILED_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENGINE_COMPILATIONS: usize = 256;

struct ModuleCache {
    rt: Arc<Runtime>,
    entries: std::collections::HashMap<Hash48, Module>,
    compiled_bytes: usize,
    compilations: usize,
}

fn compile_cached(code: &[u8]) -> Result<(Arc<Runtime>, Module), Failure> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<ModuleCache>> = std::sync::OnceLock::new();
    let hash = bombyx_primitives::tagged_hash(b"bombyx/vm/module-cache/v1", code);
    let cache = CACHE.get_or_init(|| {
        std::sync::Mutex::new(ModuleCache {
            rt: Arc::new(runtime()),
            entries: std::collections::HashMap::new(),
            compiled_bytes: 0,
            compilations: 0,
        })
    });
    let rt = {
        let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = c.entries.get(&hash) {
            return Ok((Arc::clone(&c.rt), m.clone()));
        }
        // Rotate the underlying wasmi::Engine periodically so its append-only CodeMap
        // memory is reclaimed and lifetime function allocations never hit MAX_FUNCS.
        if c.entries.len() >= MAX_CACHED_MODULES
            || c.compilations >= MAX_ENGINE_COMPILATIONS
            || c.compiled_bytes.saturating_add(code.len()) > MAX_COMPILED_BYTES
        {
            c.rt = Arc::new(runtime());
            c.entries.clear();
            c.compiled_bytes = 0;
            c.compilations = 0;
        }
        c.compilations = c.compilations.saturating_add(1);
        c.compiled_bytes = c.compiled_bytes.saturating_add(code.len());
        Arc::clone(&c.rt)
    };
    let module = Module::new(&rt.engine, code).map_err(|e| Failure::BadModule(e.to_string()))?;
    {
        let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
        if Arc::ptr_eq(&c.rt, &rt) {
            c.entries.insert(hash, module.clone());
        }
    }
    Ok((rt, module))
}

pub fn validate_code(code: &[u8]) -> Result<(), Failure> {
    if code.len() > MAX_CODE_BYTES {
        return Err(Failure::Limit("code too large"));
    }
    // Always validate in an ephemeral Engine so rejected or one-off deploys never leak CodeMap memory.
    let rt = runtime();
    let module = Module::new(&rt.engine, code).map_err(|e| Failure::BadModule(e.to_string()))?;
    let mem = module
        .get_export("memory")
        .and_then(|e| e.memory().cloned())
        .ok_or_else(|| Failure::BadModule("missing memory export".into()))?;
    if mem.minimum().saturating_mul(65_536) > MAX_MEMORY_BYTES as u64 {
        return Err(Failure::BadModule("memory exceeds limit".into()));
    }
    let entry = module
        .get_export("entrypoint")
        .and_then(|e| e.func().cloned())
        .ok_or_else(|| Failure::BadModule("missing entrypoint: () -> i32".into()))?;
    if !entry.params().is_empty() || entry.results() != [wasmi::ValType::I32] {
        return Err(Failure::BadModule("missing entrypoint: () -> i32".into()));
    }
    let mut store = Store::new(&rt.engine, Frame::scratch());
    let _ = store.set_fuel(u64::MAX);
    store.limiter(|f| &mut f.limits);
    let inst = rt.linker.instantiate_and_start(&mut store, &module).map_err(|e| Failure::BadModule(e.to_string()))?;
    inst.get_memory(&store, "memory").ok_or_else(|| Failure::BadModule("missing memory export".into()))?;
    inst.get_typed_func::<(), i32>(&store, "entrypoint").map_err(|_| Failure::BadModule("missing entrypoint: () -> i32".into()))?;
    Ok(())
}

impl Frame {
    fn scratch() -> Self {
        Frame {
            sh: None,
            program: Hash32::ZERO,
            map: Vec::new(),
            writable: Vec::new(),
            signers: Vec::new(),
            input: Vec::new(),
            depth: 0,
            limits: MeteredLimits::new(u64::MAX),
        }
    }
}

pub fn execute(call: Call) -> Outcome {
    execute_inner(call, false).0
}

/// Executes `call` identically to [`execute`], additionally returning a structured [`ExecutionTrace`]
/// (nested CPI call tree, per-frame gas, logs, return data, and account state diffs).
///
/// Tracing never alters VM execution semantics or gas accounting.
pub fn execute_traced(call: Call) -> (Outcome, ExecutionTrace) {
    let (outcome, trace) = execute_inner(call, true);
    (
        outcome,
        trace.unwrap_or_else(|| ExecutionTrace {
            root: None,
            diffs: Vec::new(),
            gas_used: 0,
            result: Err(Failure::Internal("missing trace")),
        }),
    )
}

fn execute_inner(mut call: Call, capture_trace: bool) -> (Outcome, Option<ExecutionTrace>) {
    call.signers.sort_unstable();
    call.signers.dedup();
    if call.slots.get(call.program).is_some_and(|s| s.id == crate::loader_id()) {
        let before = capture_trace.then(|| call.slots.clone());
        let input = if capture_trace { call.input.clone() } else { Vec::new() };
        let signers = if capture_trace { call.signers.clone() } else { Vec::new() };
        let gas_limit = call.gas_limit;
        let outcome = crate::loader::run(call);
        let trace = before.map(|b| {
            let diffs = if outcome.result.is_ok() { compute_diffs(&b, &outcome.slots) } else { Vec::new() };
            ExecutionTrace {
                root: Some(FrameTrace {
                    program: crate::loader_id(),
                    depth: 0,
                    input,
                    signers,
                    gas_limit,
                    gas_used: outcome.gas_used,
                    result: outcome.result.clone(),
                    return_data: outcome.return_data.clone(),
                    logs: outcome.logs.clone(),
                    children: Vec::new(),
                }),
                diffs,
                gas_used: outcome.gas_used,
                result: outcome.result.clone(),
            }
        });
        return (outcome, trace);
    }
    let fail_with = |slots: Vec<Slot>, f: Failure, gas_used: u64, root: Option<FrameTrace>| {
        let trace = capture_trace.then(|| ExecutionTrace { root, diffs: Vec::new(), gas_used, result: Err(f.clone()) });
        (
            Outcome {
                result: Err(f),
                gas_used,
                slots,
                withdrawals: Vec::new(),
                logs: Vec::new(),
                return_data: Vec::new(),
            },
            trace,
        )
    };
    let intrinsic = intrinsic(&call);
    if let Err(f) = check_call(&call) {
        return fail_with(call.slots, f, intrinsic.min(call.gas_limit), None);
    }
    if call.gas_limit < intrinsic {
        return fail_with(call.slots, Failure::OutOfGas, call.gas_limit, None);
    }
    let before = call.slots;
    let mut slots = before.clone();
    let deposited = match call.deposit {
        None => 0,
        Some((i, amt)) => match apply_deposit(&mut slots[i], amt) {
            Ok(()) => amt,
            Err(f) => return fail_with(before, f, intrinsic, None),
        },
    };
    let n = slots.len();
    let signers = call.signers;
    let sh = Box::new(Shared {
        slots,
        modules: vec![None; n],
        tx_signers: signers.clone(),
        withdrawals: Vec::new(),
        logs: Vec::new(),
        log_bytes: 0,
        ret: Vec::new(),
        stack: Vec::new(),
        env: call.env,
        trace_stack: capture_trace.then(Vec::new),
    });
    let map: Vec<usize> = (0..n).filter(|i| *i != call.program).collect();
    let writable = map.iter().map(|i| sh.slots[*i].writable).collect();
    let budget = call.gas_limit - intrinsic;
    let (sh, left, r) = run_frame(sh, call.program, map, writable, signers, call.input, budget, 0);
    let Some(mut sh) = sh else {
        return fail_with(before, Failure::Internal("state lost"), call.gas_limit.saturating_sub(left), None);
    };
    let root = sh.trace_stack.as_mut().and_then(Vec::pop);
    let r = r.map_err(|f| (f, left)).and_then(|()| finalize(&before, deposited, &mut sh, left));
    match r {
        Ok(left) => {
            let gas_used = call.gas_limit - left;
            let trace = capture_trace.then(|| {
                let diffs = compute_diffs(&before, &sh.slots);
                ExecutionTrace { root, diffs, gas_used, result: Ok(()) }
            });
            (
                Outcome {
                    result: Ok(()),
                    gas_used,
                    slots: sh.slots,
                    withdrawals: sh.withdrawals,
                    logs: sh.logs,
                    return_data: sh.ret,
                },
                trace,
            )
        }
        Err((f, left)) => {
            let gas_used = call.gas_limit - left;
            let (mut outcome, trace) = fail_with(before, f, gas_used, root);
            outcome.logs = sh.logs;
            (outcome, trace)
        }
    }
}

pub(crate) fn intrinsic(call: &Call) -> u64 {
    call.slots.iter().fold(gas::CALL_BASE, |acc, s| {
        acc.saturating_add(gas::ACCOUNT_LOAD).saturating_add(per_bytes(s.account.as_ref().map_or(0, |a| a.data.len())))
    })
}

fn check_call(call: &Call) -> Result<(), Failure> {
    if call.slots.len() > MAX_ACCOUNTS {
        return Err(Failure::BadCall("too many accounts"));
    }
    if call.input.len() > MAX_INPUT {
        return Err(Failure::BadCall("input too large"));
    }
    if call.signers.len() > MAX_SIGNERS {
        return Err(Failure::BadCall("too many signers"));
    }
    let mut ids: Vec<Hash32> = call.slots.iter().map(|s| s.id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err(Failure::BadCall("duplicate account"));
    }
    if call.slots.get(call.program).and_then(|s| s.account.as_ref()).is_none_or(|a| !a.executable) {
        return Err(Failure::BadCall("program is not an executable account"));
    }
    if let Some((i, amt)) = call.deposit {
        if i == call.program || !call.slots.get(i).is_some_and(|s| s.writable) {
            return Err(Failure::BadCall("deposit target is not a writable declared account"));
        }
        if amt == 0 || amt > MAX_AMOUNT {
            return Err(Failure::BadCall("deposit amount out of range"));
        }
    }
    Ok(())
}

fn apply_deposit(slot: &mut Slot, amt: u64) -> Result<(), Failure> {
    match &mut slot.account {
        None => slot.account = Some(crate::Account::unowned(amt)),
        Some(a) if a.executable => return Err(Failure::Access("cannot deposit into a program account")),
        Some(a) => a.balance = a.balance.checked_add(amt).filter(|b| *b <= MAX_AMOUNT).ok_or(Failure::Limit("balance overflow"))?,
    }
    Ok(())
}

fn finalize(before: &[Slot], deposited: u64, sh: &mut Shared, mut left: u64) -> Result<u64, (Failure, u64)> {
    let mut sum_before = u128::from(deposited);
    let mut sum_after: u128 = 0;
    for (i, (b, a)) in before.iter().zip(sh.slots.iter_mut()).enumerate() {
        sum_before += b.account.as_ref().map_or(0, |x| u128::from(x.balance));
        if b == a {
            sum_after += a.account.as_ref().map_or(0, |x| u128::from(x.balance));
            continue;
        }
        if !b.writable {
            return Err((Failure::Internal("read-only account changed"), left));
        }
        if let Some(acc) = &a.account {
            if acc.data.is_empty() && acc.balance == 0 && !acc.executable {
                a.account = None;
            } else if acc.balance < min_balance(acc.data.len()) {
                return Err((Failure::BelowMinBalance(i), left));
            }
        }
        sum_after += a.account.as_ref().map_or(0, |x| u128::from(x.balance));
        if *b != *a {
            let cost = gas::account_write(a.account.as_ref().map_or(0, |x| crate::ACCOUNT_FIXED_LEN + x.data.len()));
            left = left.checked_sub(cost).ok_or((Failure::OutOfGas, 0))?;
        }
    }
    let out: u128 = sh.withdrawals.iter().map(|(_, x)| u128::from(*x)).sum();
    if sum_before != sum_after + out {
        return Err((Failure::Internal("balance not conserved"), left));
    }
    Ok(left)
}

#[allow(clippy::too_many_arguments)]
fn run_frame(
    mut sh: Box<Shared>,
    program: usize,
    map: Vec<usize>,
    writable: Vec<bool>,
    signers: Vec<Hash32>,
    input: Vec<u8>,
    gas: u64,
    depth: usize,
) -> (Option<Box<Shared>>, u64, Result<(), Failure>) {
    let Some(slot) = sh.slots.get(program) else { return (Some(sh), gas, Err(Failure::Internal("program index"))) };
    let id = slot.id;
    let initial_gas = gas;
    let tracing = sh.trace_stack.is_some();
    if let Some(stack) = sh.trace_stack.as_mut() {
        stack.push(FrameTrace {
            program: id,
            depth,
            input: input.clone(),
            signers: signers.clone(),
            gas_limit: initial_gas,
            gas_used: 0,
            result: Ok(()),
            return_data: Vec::new(),
            logs: Vec::new(),
            children: Vec::new(),
        });
    }
    let finish_trace = |sh: &mut Option<Box<Shared>>, left: u64, r: &Result<(), Failure>| {
        if !tracing {
            return;
        }
        let Some(s) = sh.as_mut() else { return };
        let ret = s.ret.clone();
        let Some(stack) = s.trace_stack.as_mut() else { return };
        let Some(mut frame) = stack.pop() else { return };
        frame.gas_used = initial_gas.saturating_sub(left);
        frame.result = r.clone();
        if r.is_ok() {
            frame.return_data = ret;
        }
        if let Some(parent) = stack.last_mut() {
            parent.children.push(frame);
        } else {
            stack.push(frame);
        }
    };
    let code_len = match &sh.slots[program].account {
        Some(a) if a.executable => a.data.len(),
        _ => {
            let r = Err(Failure::Access("program is not an executable account"));
            let mut sh = Some(sh);
            finish_trace(&mut sh, gas, &r);
            return (sh, gas, r);
        }
    };
    if sh.stack.contains(&id) {
        let r = Err(Failure::Reentrancy);
        let mut sh = Some(sh);
        finish_trace(&mut sh, gas, &r);
        return (sh, gas, r);
    }
    let take = |gas: u64, n: u64| gas.checked_sub(n).ok_or(Failure::OutOfGas);
    let Ok(mut gas) = take(gas, gas::FRAME_BASE.saturating_add(per_bytes(code_len))) else {
        let r = Err(Failure::OutOfGas);
        let mut sh = Some(sh);
        finish_trace(&mut sh, 0, &r);
        return (sh, 0, r);
    };
    let (rt, module) = match sh.modules.get(program).cloned().flatten() {
        Some(pair) => pair,
        None => {
            let Ok(f) = take(gas, gas::LOAD_PER_BYTE.saturating_mul(code_len as u64)) else {
                let r = Err(Failure::OutOfGas);
                let mut sh = Some(sh);
                finish_trace(&mut sh, 0, &r);
                return (sh, 0, r);
            };
            gas = f;
            let code = sh.slots[program].account.as_ref().map(|a| a.data.as_slice()).unwrap_or_default();
            let pair = match compile_cached(code) {
                Ok(pair) => pair,
                Err(f) => {
                    let r = Err(f);
                    let mut sh = Some(sh);
                    finish_trace(&mut sh, gas, &r);
                    return (sh, gas, r);
                }
            };
            sh.modules[program] = Some(pair.clone());
            pair
        }
    };
    if module.get_export("memory").is_none_or(|t| t.memory().is_none()) {
        let r = Err(Failure::BadModule("missing memory export".into()));
        let mut sh = Some(sh);
        finish_trace(&mut sh, gas, &r);
        return (sh, gas, r);
    }
    sh.stack.push(id);
    let frame = Frame { sh: Some(sh), program: id, map, writable, signers, input, depth, limits: MeteredLimits::new(gas) };
    let mut store = Store::new(&rt.engine, frame);
    store.limiter(|f| &mut f.limits);
    let r = (|| -> Result<(), Failure> {
        store.set_fuel(gas).map_err(|e| Failure::Trap(e.to_string()))?;
        let inst = rt.linker.instantiate_and_start(&mut store, &module).map_err(|e| {
            if store.data().limits.out_of_gas {
                return Failure::OutOfGas;
            }
            match classify(&e) {
                Failure::Trap(m) => Failure::BadModule(m),
                f => f,
            }
        })?;
        // Deduct initial memory-page and table-element allocation gas immediately after instantiation.
        store.data_mut().limits.instantiating = false;
        let init_alloc = store.data_mut().limits.take_uncharged();
        let rem = store.get_fuel().unwrap_or(0);
        if rem < init_alloc {
            let _ = store.set_fuel(0);
            return Err(Failure::OutOfGas);
        }
        store.set_fuel(rem - init_alloc).map_err(|e| Failure::Trap(e.to_string()))?;
        inst.get_memory(&store, "memory").ok_or_else(|| Failure::BadModule("missing memory export".into()))?;
        let entry =
            inst.get_typed_func::<(), i32>(&store, "entrypoint").map_err(|_| Failure::BadModule("missing entrypoint: () -> i32".into()))?;
        let call_res = match entry.call(&mut store, ()) {
            Ok(0) => Ok(()),
            Ok(code) => Err(Failure::Exit(code)),
            Err(e) => {
                if store.data().limits.out_of_gas {
                    Err(Failure::OutOfGas)
                } else {
                    Err(classify(&e))
                }
            }
        };
        let extra_alloc = store.data_mut().limits.take_uncharged();
        let rem = store.get_fuel().unwrap_or(0);
        if rem < extra_alloc {
            let _ = store.set_fuel(0);
            return Err(Failure::OutOfGas);
        }
        store.set_fuel(rem - extra_alloc).map_err(|e| Failure::Trap(e.to_string()))?;
        call_res
    })();
    let left = if store.data().limits.out_of_gas || matches!(r, Err(Failure::OutOfGas)) {
        0
    } else {
        store.get_fuel().unwrap_or(0)
    };
    let mut sh = store.into_data().sh;
    if let Some(s) = sh.as_mut() {
        s.stack.pop();
    }
    finish_trace(&mut sh, left, &r);
    (sh, left, r)
}

type C<'a> = Caller<'a, Frame>;

fn charge(c: &mut C<'_>, n: u64) -> Result<(), Error> {
    let extra = c.data_mut().limits.take_uncharged();
    let total = n.saturating_add(extra);
    let f = c.get_fuel()?;
    if f < total {
        c.set_fuel(0)?;
        return Err(fail(Failure::OutOfGas));
    }
    let rem = f - total;
    c.set_fuel(rem)?;
    let lim = &mut c.data_mut().limits;
    lim.max_gas = lim.charged_gas.saturating_add(rem);
    Ok(())
}

fn memory(c: &C<'_>) -> Result<Memory, Error> {
    c.get_export("memory").and_then(Extern::into_memory).ok_or_else(|| fail(Failure::BadModule("missing memory export".into())))
}

fn uz(x: i32) -> usize {
    x as u32 as usize
}

fn read(c: &C<'_>, ptr: i32, len: usize) -> Result<Vec<u8>, Error> {
    let mut buf = vec![0u8; len];
    memory(c)?.read(c, uz(ptr), &mut buf).map_err(|_| fail(Failure::Trap("memory read out of bounds".into())))?;
    Ok(buf)
}

fn write(c: &mut C<'_>, ptr: i32, bytes: &[u8]) -> Result<(), Error> {
    let m = memory(c)?;
    m.write(c, uz(ptr), bytes).map_err(|_| fail(Failure::Trap("memory write out of bounds".into())))
}

fn sh<'a>(c: &'a C<'_>) -> Result<&'a Shared, Error> {
    c.data().sh.as_deref().ok_or_else(|| fail(Failure::Internal("state lost")))
}

fn sh_mut<'a>(c: &'a mut C<'_>) -> Result<&'a mut Shared, Error> {
    c.data_mut().sh.as_deref_mut().ok_or_else(|| fail(Failure::Internal("state lost")))
}

fn global(c: &C<'_>, i: i32) -> Result<usize, Error> {
    c.data().map.get(uz(i)).copied().ok_or_else(|| fail(Failure::Access("account index out of range")))
}

fn slot<'a>(c: &'a C<'_>, i: i32) -> Result<&'a Slot, Error> {
    let g = global(c, i)?;
    sh(c)?.slots.get(g).ok_or_else(|| fail(Failure::Internal("slot")))
}

fn existing<'a>(c: &'a C<'_>, i: i32) -> Result<&'a crate::Account, Error> {
    slot(c, i)?.account.as_ref().ok_or_else(|| fail(Failure::Access("account does not exist")))
}

fn mutable(c: &C<'_>, i: i32) -> Result<usize, Error> {
    if !c.data().writable.get(uz(i)).copied().unwrap_or(false) {
        return Err(fail(Failure::Access("account is not writable")));
    }
    let a = existing(c, i)?;
    if a.executable || a.owner != c.data().program {
        return Err(fail(Failure::Access("account is not owned by this program")));
    }
    global(c, i)
}

fn account_mut<'a>(c: &'a mut C<'_>, g: usize) -> Result<&'a mut crate::Account, Error> {
    sh_mut(c)?.slots.get_mut(g).and_then(|s| s.account.as_mut()).ok_or_else(|| fail(Failure::Internal("slot")))
}

fn amount(x: i64) -> Result<u64, Error> {
    match u64::try_from(x) {
        Ok(v) if v > 0 && v <= MAX_AMOUNT => Ok(v),
        _ => Err(fail(Failure::Access("amount must be in 1..=MAX_AMOUNT"))),
    }
}

fn len_ok(n: i32, max: usize, what: &'static str) -> Result<usize, Error> {
    let n = uz(n);
    if n > max {
        return Err(fail(Failure::Limit(what)));
    }
    Ok(n)
}

fn id_from(b: &[u8]) -> Hash32 {
    let mut a = [0u8; ID_LEN];
    a.copy_from_slice(b);
    Hash32(a)
}

#[allow(clippy::too_many_lines)]
fn runtime() -> Runtime {
    let engine = Engine::new(&config());
    let mut l: Linker<Frame> = Linker::new(&engine);
    let m = "bombyx";
    let r = (|| -> Result<(), wasmi::errors::LinkerError> {
        l.func_wrap(m, "input_len", |c: C<'_>| -> Result<i32, Error> {
            i32::try_from(c.data().input.len()).map_err(|_| fail(Failure::Internal("input len")))
        })?;
        l.func_wrap(m, "input_read", |mut c: C<'_>, dst: i32| -> Result<(), Error> {
            let input = c.data().input.clone();
            charge(&mut c, gas::HOST_BASE + per_bytes(input.len()))?;
            write(&mut c, dst, &input)
        })?;
        l.func_wrap(m, "program_id", |mut c: C<'_>, dst: i32| -> Result<(), Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let id = c.data().program;
            write(&mut c, dst, id.as_bytes())
        })?;
        l.func_wrap(m, "account_count", |c: C<'_>| -> Result<i32, Error> {
            i32::try_from(c.data().map.len()).map_err(|_| fail(Failure::Internal("count")))
        })?;
        l.func_wrap(m, "account_id", |mut c: C<'_>, i: i32, dst: i32| -> Result<(), Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let id = slot(&c, i)?.id;
            write(&mut c, dst, id.as_bytes())
        })?;
        l.func_wrap(m, "account_owner", |mut c: C<'_>, i: i32, dst: i32| -> Result<(), Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let o = existing(&c, i)?.owner;
            write(&mut c, dst, o.as_bytes())
        })?;
        l.func_wrap(m, "account_flags", |mut c: C<'_>, i: i32| -> Result<i32, Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let s = slot(&c, i)?;
            let w = c.data().writable.get(uz(i)).copied().unwrap_or(false);
            let signer = c.data().signers.binary_search(&s.id).is_ok();
            Ok(i32::from(s.account.is_some())
                | (i32::from(w) << 1)
                | (i32::from(s.account.as_ref().is_some_and(|a| a.executable)) << 2)
                | (i32::from(signer) << 3))
        })?;
        l.func_wrap(m, "account_balance", |mut c: C<'_>, i: i32| -> Result<i64, Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let b = slot(&c, i)?.account.as_ref().map_or(0, |a| a.balance);
            i64::try_from(b).map_err(|_| fail(Failure::Internal("balance")))
        })?;
        l.func_wrap(m, "account_len", |mut c: C<'_>, i: i32| -> Result<i32, Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let n = slot(&c, i)?.account.as_ref().map_or(0, |a| a.data.len());
            i32::try_from(n).map_err(|_| fail(Failure::Internal("len")))
        })?;
        l.func_wrap(m, "account_read", |mut c: C<'_>, i: i32, off: i32, dst: i32, len: i32| -> Result<(), Error> {
            let len = len_ok(len, MAX_ACCOUNT_DATA, "read too large")?;
            charge(&mut c, gas::HOST_BASE + per_bytes(len))?;
            let a = existing(&c, i)?;
            let off = uz(off);
            let bytes = a.data.get(off..off.saturating_add(len)).ok_or_else(|| fail(Failure::Access("read past end of account data")))?.to_vec();
            write(&mut c, dst, &bytes)
        })?;
        l.func_wrap(m, "account_write", |mut c: C<'_>, i: i32, off: i32, src: i32, len: i32| -> Result<(), Error> {
            let len = len_ok(len, MAX_ACCOUNT_DATA, "write too large")?;
            charge(&mut c, gas::HOST_BASE + per_bytes(len))?;
            let g = mutable(&c, i)?;
            let bytes = read(&c, src, len)?;
            let off = uz(off);
            let a = account_mut(&mut c, g)?;
            let dst = a.data.get_mut(off..off.saturating_add(len)).ok_or_else(|| fail(Failure::Access("write past end of account data")))?;
            dst.copy_from_slice(&bytes);
            Ok(())
        })?;
        l.func_wrap(m, "account_resize", |mut c: C<'_>, i: i32, new_len: i32| -> Result<(), Error> {
            let n = len_ok(new_len, MAX_ACCOUNT_DATA, "account data too large")?;
            let g = mutable(&c, i)?;
            let grow = n.saturating_sub(existing(&c, i)?.data.len());
            charge(&mut c, gas::HOST_BASE + per_bytes(grow))?;
            account_mut(&mut c, g)?.data.resize(n, 0);
            Ok(())
        })?;
        l.func_wrap(m, "transfer", |mut c: C<'_>, from: i32, to: i32, x: i64| -> Result<(), Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let x = amount(x)?;
            let gf = mutable(&c, from)?;
            if !c.data().writable.get(uz(to)).copied().unwrap_or(false) {
                return Err(fail(Failure::Access("destination is not writable")));
            }
            if existing(&c, to)?.executable {
                return Err(fail(Failure::Access("cannot fund a program account")));
            }
            let gt = global(&c, to)?;
            let fb = account_mut(&mut c, gf)?.balance.checked_sub(x).ok_or_else(|| fail(Failure::Access("insufficient balance")))?;
            if gf == gt {
                return Ok(());
            }
            let tb = existing(&c, to)?.balance.checked_add(x).filter(|v| *v <= MAX_AMOUNT).ok_or_else(|| fail(Failure::Limit("balance overflow")))?;
            account_mut(&mut c, gf)?.balance = fb;
            account_mut(&mut c, gt)?.balance = tb;
            Ok(())
        })?;
        l.func_wrap(m, "withdraw", |mut c: C<'_>, from: i32, addr: i32, x: i64| -> Result<(), Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let x = amount(x)?;
            let g = mutable(&c, from)?;
            let to = Address(id_from(&read(&c, addr, ID_LEN)?));
            if sh(&c)?.withdrawals.len() >= MAX_WITHDRAWALS {
                return Err(fail(Failure::Limit("too many withdrawals")));
            }
            let a = account_mut(&mut c, g)?;
            a.balance = a.balance.checked_sub(x).ok_or_else(|| fail(Failure::Access("insufficient balance")))?;
            sh_mut(&mut c)?.withdrawals.push((to, x));
            Ok(())
        })?;
        l.func_wrap(m, "pda_create", |mut c: C<'_>, i: i32, seeds: i32, seeds_len: i32, space: i32| -> Result<(), Error> {
            let sl = len_ok(seeds_len, 1 + crate::MAX_SEEDS * (1 + crate::MAX_SEED_LEN), "seeds too long")?;
            let space = len_ok(space, MAX_ACCOUNT_DATA, "account data too large")?;
            charge(&mut c, gas::PDA_CREATE + per_bytes(space) + gas::hash_bytes(sl))?;
            if !c.data().writable.get(uz(i)).copied().unwrap_or(false) {
                return Err(fail(Failure::Access("account is not writable")));
            }
            let s = slot(&c, i)?;
            let claimed = match &s.account {
                None => 0,
                Some(a) if a.is_unowned() => a.balance,
                Some(_) => return Err(fail(Failure::Access("account already exists"))),
            };
            let id = s.id;
            let program = c.data().program;
            let enc = read(&c, seeds, sl)?;
            if pda(&program, &enc).map_err(|e| fail(Failure::Access(e)))? != id {
                return Err(fail(Failure::Access("account is not this program's PDA for these seeds")));
            }
            let g = global(&c, i)?;
            let sh = sh_mut(&mut c)?;
            sh.slots[g].account = Some(crate::Account { owner: program, balance: claimed, data: vec![0; space], executable: false });
            Ok(())
        })?;
        l.func_wrap(m, "pda_derive", |mut c: C<'_>, prog: i32, seeds: i32, seeds_len: i32, dst: i32| -> Result<(), Error> {
            let sl = len_ok(seeds_len, 1 + crate::MAX_SEEDS * (1 + crate::MAX_SEED_LEN), "seeds too long")?;
            charge(&mut c, gas::HASH_BASE + gas::hash_bytes(sl))?;
            let p = id_from(&read(&c, prog, ID_LEN)?);
            let id = pda(&p, &read(&c, seeds, sl)?).map_err(|e| fail(Failure::Access(e)))?;
            write(&mut c, dst, id.as_bytes())
        })?;
        l.func_wrap(m, "signer_count", |c: C<'_>| -> Result<i32, Error> {
            i32::try_from(c.data().signers.len()).map_err(|_| fail(Failure::Internal("signers")))
        })?;
        l.func_wrap(m, "signer", |mut c: C<'_>, k: i32, dst: i32| -> Result<(), Error> {
            charge(&mut c, gas::HOST_BASE)?;
            let s = *c.data().signers.get(uz(k)).ok_or_else(|| fail(Failure::Access("signer index out of range")))?;
            write(&mut c, dst, s.as_bytes())
        })?;
        l.func_wrap(m, "block_height", |c: C<'_>| -> Result<i64, Error> {
            i64::try_from(sh(&c)?.env.height).map_err(|_| fail(Failure::Internal("height")))
        })?;
        l.func_wrap(m, "mining_height", |c: C<'_>| -> Result<i64, Error> {
            i64::try_from(sh(&c)?.env.mining_height).map_err(|_| fail(Failure::Internal("mining height")))
        })?;
        l.func_wrap(m, "block_time", |c: C<'_>| -> Result<i64, Error> {
            i64::try_from(sh(&c)?.env.time).map_err(|_| fail(Failure::Internal("time")))
        })?;
        l.func_wrap(m, "sha384", |mut c: C<'_>, dom: i32, dom_len: i32, src: i32, len: i32, dst: i32| -> Result<(), Error> {
            let dl = len_ok(dom_len, MAX_HASH_DOMAIN, "hash domain too long")?;
            let n = len_ok(len, MAX_MEMORY_BYTES, "hash input too large")?;
            charge(&mut c, gas::HASH_BASE + gas::hash_bytes(dl + n))?;
            let d = read(&c, dom, dl)?;
            let data = read(&c, src, n)?;
            let mut h = TaggedHasher::new(domain::CONTRACT_HASH);
            h.update(&[u8::try_from(dl).map_err(|_| fail(Failure::Internal("dl")))?]).update(&d).update(&data);
            write(&mut c, dst, h.finalize().as_bytes())
        })?;
        l.func_wrap(m, "verify_mldsa", |mut c: C<'_>, pk: i32, msg: i32, sig: i32| -> Result<i32, Error> {
            charge(&mut c, gas::MLDSA_VERIFY)?;
            let pk = read(&c, pk, bombyx_crypto::PUBLIC_KEY_LEN)?;
            let msg = read(&c, msg, 48)?;
            let sig = read(&c, sig, bombyx_crypto::SIGNATURE_LEN)?;
            let (Ok(pk), Ok(sig)) = (PublicKey::from_bytes(&pk), Signature::from_bytes(&sig)) else { return Ok(0) };
            let mut h = TaggedHasher::new(domain::CONTRACT_SIG);
            h.update(c.data().program.as_bytes()).update(&msg);
            Ok(i32::from(mldsa::verify(&pk, &h.finalize(), &sig) == Ok(true)))
        })?;
        l.func_wrap(m, "log", |mut c: C<'_>, src: i32, len: i32| -> Result<(), Error> {
            let n = len_ok(len, MAX_LOG_BYTES, "log too large")?;
            charge(&mut c, gas::HOST_BASE + per_bytes(n))?;
            if sh(&c)?.log_bytes + n > MAX_LOG_BYTES {
                return Err(fail(Failure::Limit("log bytes exceeded")));
            }
            if sh(&c)?.logs.len() >= crate::MAX_LOGS {
                return Err(fail(Failure::Limit("too many logs")));
            }
            let data = read(&c, src, n)?;
            let program = c.data().program;
            let s = sh_mut(&mut c)?;
            s.log_bytes += n;
            let entry = Log { program, data };
            if let Some(frame) = s.trace_stack.as_mut().and_then(|st| st.last_mut()) {
                frame.logs.push(entry.clone());
            }
            s.logs.push(entry);
            Ok(())
        })?;
        l.func_wrap(m, "set_return", |mut c: C<'_>, src: i32, len: i32| -> Result<(), Error> {
            let n = len_ok(len, MAX_RETURN, "return data too large")?;
            charge(&mut c, gas::HOST_BASE + per_bytes(n))?;
            let b = read(&c, src, n)?;
            sh_mut(&mut c)?.ret = b;
            Ok(())
        })?;
        l.func_wrap(m, "return_len", |c: C<'_>| -> Result<i32, Error> {
            i32::try_from(sh(&c)?.ret.len()).map_err(|_| fail(Failure::Internal("ret")))
        })?;
        l.func_wrap(m, "return_read", |mut c: C<'_>, dst: i32| -> Result<(), Error> {
            let b = sh(&c)?.ret.clone();
            charge(&mut c, gas::HOST_BASE + per_bytes(b.len()))?;
            write(&mut c, dst, &b)
        })?;
        l.func_wrap(m, "abort", |_c: C<'_>, code: i32| -> Result<(), Error> { Err(fail(Failure::Abort(code))) })?;
        l.func_wrap(m, "invoke", invoke)?;
        Ok(())
    })();
    if let Err(e) = r {
        unreachable!("host function table: {e}");
    }
    Runtime { engine, linker: l }
}

#[allow(clippy::too_many_arguments)]
fn invoke(mut c: C<'_>, prog: i32, metas: i32, n: i32, data: i32, data_len: i32, seeds: i32, seeds_len: i32) -> Result<(), Error> {
    let depth = c.data().depth + 1;
    if depth > MAX_CPI_DEPTH {
        return Err(fail(Failure::Limit("CPI depth exceeded")));
    }
    let gp = global(&c, prog)?;
    let n = len_ok(n, MAX_ACCOUNTS, "too many accounts")?;
    let dl = len_ok(data_len, MAX_INPUT, "input too large")?;
    let sl = len_ok(seeds_len, 1 + MAX_PDA_SIGNERS * (1 + crate::MAX_SEEDS * (1 + crate::MAX_SEED_LEN)), "seeds too long")?;
    let metas = read(&c, metas, 2 * n)?;
    let input = read(&c, data, dl)?;
    let seeds = read(&c, seeds, sl)?;
    charge(&mut c, per_bytes(dl) + gas::hash_bytes(sl))?;
    let mut map = Vec::with_capacity(n);
    let mut writable = Vec::with_capacity(n);
    for p in metas.chunks_exact(2) {
        let local = usize::from(p[0]);
        let g = *c.data().map.get(local).ok_or_else(|| fail(Failure::Access("account index out of range")))?;
        if map.contains(&g) {
            return Err(fail(Failure::Access("duplicate account in CPI")));
        }
        let w = match p[1] {
            0 => false,
            1 => true,
            _ => return Err(fail(Failure::Access("bad writable flag"))),
        };
        if w && !c.data().writable.get(local).copied().unwrap_or(false) {
            return Err(fail(Failure::Access("CPI cannot make an account writable")));
        }
        map.push(g);
        writable.push(w);
    }
    // Charge any dynamic memory/table growth accrued in this frame before transferring remaining fuel to the child frame.
    let pending_alloc = c.data_mut().limits.take_uncharged();
    if pending_alloc > 0 {
        charge(&mut c, pending_alloc)?;
    }
    // Never re-forward parent-derived PDA signers across a second CPI hop: start from top-level tx_signers only.
    let mut signers = sh(&c)?.tx_signers.clone();
    if sl > 0 {
        let m = usize::from(seeds[0]);
        if m > MAX_PDA_SIGNERS {
            return Err(fail(Failure::Limit("too many PDA signers")));
        }
        let mut at = 1;
        for _ in 0..m {
            let rest = seeds.get(at..).unwrap_or(&[]);
            let l = crate::account::seeds_len(rest).map_err(|e| fail(Failure::Access(e)))?;
            charge(&mut c, gas::HASH_BASE)?;
            signers.push(pda(&c.data().program, &rest[..l]).map_err(|e| fail(Failure::Access(e)))?);
            at += l;
        }
        if at != seeds.len() {
            return Err(fail(Failure::Access("trailing bytes after PDA seeds")));
        }
    }
    signers.sort_unstable();
    signers.dedup();
    if signers.len() > MAX_SIGNERS {
        return Err(fail(Failure::Limit("too many signers")));
    }
    let gas = c.get_fuel()?;
    let mut shared = c.data_mut().sh.take().ok_or_else(|| fail(Failure::Internal("state lost")))?;
    shared.ret.clear();
    let (back, left, r) = run_frame(shared, gp, map, writable, signers, input, gas, depth);
    c.data_mut().sh = back;
    c.set_fuel(left)?;
    let lim = &mut c.data_mut().limits;
    lim.max_gas = lim.charged_gas.saturating_add(left);
    if c.data().sh.is_none() {
        return Err(fail(Failure::Internal("state lost")));
    }
    r.map_err(fail)
}

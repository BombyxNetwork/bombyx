//! Bombyx contract SDK.
//!
//! A contract is a `no_std` `cdylib` built for `wasm32v1-none`. Write it with the macros in [`prelude`]:
//!
//! ```ignore
//! #![cfg_attr(target_arch = "wasm32", no_std)]
//! use bombyx_contract::prelude::*;
//!
//! #[program]
//! pub mod counter {
//!     use super::*;
//!
//!     pub fn bump(_ctx: &Ctx, accounts: &mut Bump, by: u64) -> Result {
//!         let c = &mut accounts.counter;
//!         c.value = c.value.checked_add(by).ok_or(Error::OVERFLOW)?;
//!         Ok(())
//!     }
//! }
//!
//! #[state(tag = b'C')]
//! pub struct Counter { pub owner: Id, pub value: u64 }
//!
//! #[derive(Accounts)]
//! pub struct Bump {
//!     #[account(mut, signed_by = owner)]
//!     pub counter: Account<Counter>,
//! }
//! ```
//!
//! - Every `pub fn` in the `#[program]` module is an instruction; other functions are private.
//! - Outside wasm, `#[program]` also generates the module `ix` with one [`client::Instruction`] builder per instruction,
//!   for tests and clients: `ix::bump(counter, 5)` takes the accounts in order, then the arguments. Declare the
//!   `#[derive(Accounts)]` structs inside the module to get one parameter per account; otherwise the builder takes `[Id; N]`.
//! - The lower-level [`instructions!`] macro and [`entrypoint!`] produce the same instruction encoding and IDL.
//! - Host functions fail the whole call (trap) on permission violations, out-of-bounds access or insufficient
//!   balance. Program logic errors return a nonzero code via [`Error`], which also fails the call and discards all changes.
//! - No heap allocator by default. If you need `alloc` (`Vec` etc.), enable the `alloc` feature ([`bump`]).
//! - Only trust data in accounts owned by this program: [`Account`] checks it; with a raw [`Acc`], call [`Acc::expect_owned`].
//! - Encode return data and CPI input with [`Writer`], the counterpart of [`Reader`].
//! - Events are one log entry `EVT ‖ topic:8 ‖ data` ([`EVENT_PREFIX`]), which indexers recognize by prefix.

#![no_std]

#[cfg(not(target_arch = "wasm32"))]
extern crate alloc;

#[cfg(feature = "alloc")]
pub mod bump;
#[cfg(not(target_arch = "wasm32"))]
pub mod client;
pub mod idl;
pub mod sys;
mod typed;
mod anchor;
pub mod math;
pub mod std_cpi;

extern crate self as bombyx_contract;

pub use bombyx_contract_macros::{Accounts, error_code, event, program, state};
pub use typed::*;
pub use anchor::{FinalizeAccounts, MaybeAccount, Program, Signer, TrailingSlice};

/// Everything a contract usually needs.
pub mod prelude {
    pub use crate::{
        Acc, Account, Accounts, Bytes, Ctx, Error, Event, Id, MaybeAccount, Program, Result, Signer, State,
        TrailingSlice, Uninit, Writer, emit, error_code, event, program, require, state,
    };
    pub use crate::ext::{MAX_AMOUNT, min_balance};
}

use core::fmt;

/// Account / program / address identifier (32 bytes, a domain-separated SHA-256 hash).
pub type Id = [u8; 32];
/// SHA-384 digest: the output of [`Ctx::sha384`] and the message of [`Ctx::verify_mldsa`] (48 bytes).
pub type Hash = [u8; 48];

/// Maximum instruction data size (= the executor's `MAX_INPUT`).
pub const MAX_INPUT: usize = 16 * 1024;
/// Maximum return data size.
pub const MAX_RETURN: usize = 1024;
/// PDA seeds: maximum count and maximum length of each seed.
pub const MAX_SEEDS: usize = 16;
pub const MAX_SEED_LEN: usize = 32;
/// Maximum number of PDA signers one CPI can prove.
pub const MAX_PDA_SIGNERS: usize = 8;
/// Event log prefix and maximum data size per event (full log entry = 3 + 8 + data).
pub const EVENT_PREFIX: &[u8; 3] = b"EVT";
pub const MAX_EVENT_DATA: usize = 1024;
/// ML-DSA-65 public key and signature lengths.
pub const MLDSA_PK_LEN: usize = 1952;
pub const MLDSA_SIG_LEN: usize = 3309;

/// Program error code (nonzero). Returning it from `entrypoint` fails the call.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Error(core::num::NonZeroI32);

impl Error {
    /// The instruction cannot be parsed (unknown tag, wrong length, trailing bytes).
    pub const BAD_INSTRUCTION: Error = Error::new(1);
    /// A required signer is missing.
    pub const MISSING_SIGNER: Error = Error::new(2);
    /// The account is not owned by this program, or is not the expected account (ID / type mismatch).
    pub const WRONG_ACCOUNT: Error = Error::new(3);
    /// The account is already initialized.
    pub const ALREADY_INITIALIZED: Error = Error::new(4);
    /// Insufficient balance or quantity.
    pub const INSUFFICIENT: Error = Error::new(5);
    /// Arithmetic overflow.
    pub const OVERFLOW: Error = Error::new(6);
    /// The account is not writable.
    pub const NOT_WRITABLE: Error = Error::new(7);
    /// Wrong timing (e.g. before or after a deadline height).
    pub const BAD_TIMING: Error = Error::new(8);
    /// Invalid argument value.
    pub const BAD_ARGUMENT: Error = Error::new(9);
    /// The [`Writer`] buffer is full, or event data exceeds [`MAX_EVENT_DATA`].
    pub const BUFFER_FULL: Error = Error::new(10);
    /// Program-defined error codes start here.
    pub const CUSTOM_BASE: i32 = 100;

    /// Custom error: `CUSTOM_BASE + n`.
    pub const fn custom(n: u16) -> Error {
        Error::new(Self::CUSTOM_BASE + n as i32)
    }

    /// An error with code `code`, which must not be 0.
    pub const fn new(code: i32) -> Error {
        match core::num::NonZeroI32::new(code) {
            Some(c) => Error(c),
            None => panic!("error code 0 means success"),
        }
    }

    pub const fn code(self) -> i32 {
        self.0.get()
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Error({})", self.code())
    }
}

pub type Result<T = ()> = core::result::Result<T, Error>;

/// Returns `err` if `cond` is false.
pub fn require(cond: bool, err: Error) -> Result {
    if cond { Ok(()) } else { Err(err) }
}

/// `require!(cond, err)`: `return Err(err.into())` if the condition is false (like [`require`], but without `?`).
/// `err` is an [`Error`] or an `#[error_code]` variant.
#[macro_export]
macro_rules! require {
    ($cond:expr, $err:expr $(,)?) => {
        if !$cond {
            return ::core::result::Result::Err(::core::convert::Into::into($err));
        }
    };
}

/// Declares the entry point: `entrypoint!(f)`, where `f: fn(&Ctx, &[u8]) -> Result`.
/// Generates the exported function `entrypoint() -> i32`: reads the instruction data, calls `f`, and returns 0 on success or the error code on failure.
#[macro_export]
macro_rules! entrypoint {
    ($f:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn entrypoint() -> i32 {
            let mut buf = [0u8; $crate::MAX_INPUT];
            let input = $crate::read_input(&mut buf);
            match $f(&$crate::Ctx::new(), input) {
                Ok(()) => 0,
                Err(e) => e.code(),
            }
        }
    };
}

/// Declares instructions, events and error codes (specification: `docs/specs/contract-idl.md`), generating:
/// - a dispatch function and `entrypoint` (wasm32 only; the contract no longer writes [`entrypoint!`]): read tag → decode args →
///   reject trailing bytes → take accounts and check `mut`/`signer` annotations → call the handler of the same name;
/// - `events::name(ctx, fields…)` and `pub const ERROR_NAME: Error`;
/// - `pub const IDL: &str` (canonical JSON), also written to the custom section [`idl::SECTION`] on wasm.
///
/// ```ignore
/// instructions! {
///     instructions {
///         3 => transfer(from: mut, to: mut; amount: u64);
///     }
///     events { transfer(from: id, to: id, amount: u64); }
///     errors { NOT_AUTHORITY = 0; }
/// }
/// fn transfer(ctx: &Ctx, from: Acc, to: Acc, amount: u64) -> Result { … }
/// ```
#[macro_export]
macro_rules! instructions {
    (
        instructions {
            $( $tag:literal => $name:ident (
                $( $acc:ident $( : $( $flag:ident )+ )? ),*
                $( ; $( $arg:ident : $aty:ident $( ( $an:literal ) )? ),* )?
            ) ; )*
        }
        $( events {
            $( $ev:ident ( $( $ef:ident : $efty:ident $( ( $efn:literal ) )? ),* ) ; )*
        } )?
        $( errors {
            $( $err:ident = $code:literal ; )*
        } )?
    ) => {
        #[allow(dead_code, unused_mut, unused_assignments, unused_variables, clippy::let_unit_value)]
        fn __bombyx_dispatch(__ctx: &$crate::Ctx, __input: &[u8]) -> $crate::Result {
            let mut __r = $crate::Reader::new(__input);
            match __r.u8()? {
                $( $tag => {
                    $( $( let $arg = $crate::__bx_read!(__r, $aty $( ( $an ) )?); )* )?
                    __r.finish()?;
                    {
                        const REQ: &[u8] = &[ $( $crate::idl::AccountSpec::new(
                            ::core::stringify!($acc),
                            &[ $( $( ::core::stringify!($flag) ),+ )? ],
                        ).bits() ),* ];
                        $crate::idl::check_accounts(__ctx, REQ)?;
                    }
                    let mut __i: u8 = 0;
                    $(
                        let $acc = $crate::Acc(__i);
                        __i += 1;
                    )*
                    $name(__ctx, $( $acc, )* $( $( $arg ),* )?)
                } )*
                _ => ::core::result::Result::Err($crate::Error::BAD_INSTRUCTION),
            }
        }

        #[cfg(target_arch = "wasm32")]
        $crate::entrypoint!(__bombyx_dispatch);

        $( $( pub const $err: $crate::Error = $crate::Error::custom($code); )* )?

        $( pub mod events {
            $(
                /// Emits the event.
                pub fn $ev(__ctx: &$crate::Ctx $( , $ef: $crate::__bx_ev_ty!($efty $( ( $efn ) )?) )*) -> $crate::Result {
                    const TOPIC: [u8; $crate::idl::TOPIC_LEN] = $crate::idl::topic(::core::stringify!($ev));
                    __ctx.emit(&TOPIC, &[ $( $crate::__bx_ev_enc!($efty $( ( $efn ) )?, $ef) ),* ])
                }
            )*
        } )?

        const __BOMBYX_IDL_DESC: $crate::idl::Idl = $crate::idl::Idl {
            name: ::core::env!("CARGO_PKG_NAME"),
            version: ::core::env!("CARGO_PKG_VERSION"),
            instructions: &[ $( $crate::idl::InstructionSpec {
                tag: $tag,
                name: ::core::stringify!($name),
                accounts: &[ $( $crate::idl::AccountSpec::new(
                    ::core::stringify!($acc),
                    &[ $( $( ::core::stringify!($flag) ),+ )? ],
                ) ),* ],
                args: &[ $( $( $crate::idl::Field {
                    name: ::core::stringify!($arg),
                    ty: $crate::__bx_ty!($aty $( ( $an ) )?),
                } ),* )? ],
            } ),* ],
            states: &[],
            events: &[ $( $( $crate::idl::EventSpec {
                name: ::core::stringify!($ev),
                fields: &[ $( $crate::idl::Field {
                    name: ::core::stringify!($ef),
                    ty: $crate::__bx_ty!($efty $( ( $efn ) )?),
                } ),* ],
            } ),* )? ],
            errors: &[ $( $( $crate::idl::ErrorSpec {
                name: ::core::stringify!($err),
                code: $crate::Error::custom($code).code(),
            } ),* )? ],
        };
        const __BOMBYX_IDL_LEN: usize = $crate::idl::checked_len(&__BOMBYX_IDL_DESC);
        const __BOMBYX_IDL_BYTES: [u8; __BOMBYX_IDL_LEN] = $crate::idl::json(&__BOMBYX_IDL_DESC);

        /// This contract's IDL (canonical JSON).
        pub const IDL: &str = match ::core::str::from_utf8(&__BOMBYX_IDL_BYTES) {
            ::core::result::Result::Ok(s) => s,
            ::core::result::Result::Err(_) => ::core::panic!("IDL is not UTF-8"),
        };

        #[cfg(target_arch = "wasm32")]
        #[unsafe(link_section = "bombyx.idl")]
        static __BOMBYX_IDL_SECTION: [u8; __BOMBYX_IDL_LEN] = __BOMBYX_IDL_BYTES;
    };
}

/// Reads the instruction data into `buf` and returns the filled part (the host guarantees length ≤ [`MAX_INPUT`]).
pub fn read_input(buf: &mut [u8; MAX_INPUT]) -> &[u8] {
    // SAFETY: input_len ≤ MAX_INPUT (executor limit), and input_read writes exactly input_len bytes.
    unsafe {
        let n = (sys::input_len() as usize).min(MAX_INPUT);
        sys::input_read(buf.as_mut_ptr());
        &buf[..n]
    }
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    abort(-1)
}

/// Fails the call immediately.
pub fn abort(code: i32) -> ! {
    // SAFETY: the host function abort always traps and never returns.
    unsafe { sys::abort(code) }
}

/// Context of the current call: program ID, signers, block environment.
pub struct Ctx {
    program: Id,
}

impl Ctx {
    #[doc(hidden)]
    pub fn new() -> Self {
        let mut program = [0u8; 32];
        // SAFETY: writes 32 bytes into a 32-byte buffer.
        unsafe { sys::program_id(program.as_mut_ptr()) };
        Self { program }
    }

    /// The current program ID.
    pub fn program_id(&self) -> &Id {
        &self.program
    }

    /// Number of accounts visible to this program (declared accounts, excluding the called program itself).
    pub fn account_count(&self) -> u8 {
        // SAFETY: no arguments.
        unsafe { sys::account_count() as u8 }
    }

    /// The `i`-th account; returns [`Error::BAD_INSTRUCTION`] if out of range (the caller passed too few accounts).
    pub fn account(&self, i: u8) -> Result<Acc> {
        require(i < self.account_count(), Error::BAD_INSTRUCTION)?;
        Ok(Acc(i))
    }

    pub fn signer_count(&self) -> usize {
        // SAFETY: no arguments.
        unsafe { sys::signer_count() as usize }
    }

    /// The `k`-th signer (sorted and deduplicated).
    pub fn signer(&self, k: usize) -> Id {
        let mut id = [0u8; 32];
        // SAFETY: the host traps if k is out of range; writes 32 bytes.
        unsafe { sys::signer(k as i32, id.as_mut_ptr()) };
        id
    }

    /// Whether `id` is a signer (an address funding the transaction's inputs, or a PDA proven by the caller in a CPI).
    pub fn is_signer(&self, id: &Id) -> bool {
        (0..self.signer_count()).any(|k| self.signer(k) == *id)
    }

    /// Requires `id` to have signed.
    pub fn require_signer(&self, id: &Id) -> Result {
        require(self.is_signer(id), Error::MISSING_SIGNER)
    }

    /// Ledger height of the current block.
    pub fn height(&self) -> u64 {
        // SAFETY: no arguments.
        unsafe { sys::block_height() as u64 }
    }

    /// Mining height of the current block: the height of the last mined block recorded in the ledger. Issuance, reward maturity and order deadlines are all measured in it.
    pub fn mining_height(&self) -> u64 {
        // SAFETY: no arguments.
        unsafe { sys::mining_height() as u64 }
    }

    /// Timestamp of the current block (seconds).
    pub fn time(&self) -> u64 {
        // SAFETY: no arguments.
        unsafe { sys::block_time() as u64 }
    }

    /// The PDA of `program` under `seeds`.
    pub fn pda(&self, program: &Id, seeds: &[&[u8]]) -> Result<Id> {
        let mut enc = Seeds::new();
        enc.push_group(seeds)?;
        let mut id = [0u8; 32];
        // SAFETY: the seed encoding is valid and length-bounded; writes 32 bytes.
        unsafe { sys::pda_derive(program.as_ptr(), enc.ptr(), enc.len() as i32, id.as_mut_ptr()) };
        Ok(id)
    }

    /// Writes a log entry (not part of the consensus commitment).
    pub fn log(&self, msg: &[u8]) {
        // SAFETY: reads msg.len() bytes; the host traps if limits are exceeded.
        unsafe { sys::log(msg.as_ptr(), msg.len() as i32) }
    }

    /// Emits an event: one log entry `EVT ‖ topic ‖ parts[0] ‖ parts[1] ‖ …`. Returns [`Error::BUFFER_FULL`] if the
    /// total data length exceeds [`MAX_EVENT_DATA`]; the host traps if the log count or total size limit is exceeded (as with [`Ctx::log`]).
    /// Data is passed in parts and concatenated here once, so callers need no buffer of their own (minimal code per call site).
    #[inline(never)]
    pub fn emit(&self, topic: &[u8; 8], parts: &[&[u8]]) -> Result {
        let mut buf = core::mem::MaybeUninit::<[u8; 11 + MAX_EVENT_DATA]>::uninit();
        let p = buf.as_mut_ptr().cast::<u8>();
        let mut n = 11;
        // SAFETY: n + len ≤ buffer length is checked before each write; only the first n written bytes are read afterwards.
        unsafe {
            copy_bytes(p, EVENT_PREFIX);
            copy_bytes(p.add(3), topic);
            for part in parts {
                require(part.len() <= 11 + MAX_EVENT_DATA - n, Error::BUFFER_FULL)?;
                copy_bytes(p.add(n), part);
                n += part.len();
            }
            sys::log(p, n as i32);
        }
        Ok(())
    }

    /// Sets the return data (≤ [`MAX_RETURN`]).
    pub fn set_return(&self, data: &[u8]) {
        // SAFETY: same as above.
        unsafe { sys::set_return(data.as_ptr(), data.len() as i32) }
    }

    /// Reads the return data of the most recent CPI into `buf` and returns the filled part.
    pub fn return_data<'b>(&self, buf: &'b mut [u8; MAX_RETURN]) -> &'b [u8] {
        // SAFETY: return_len ≤ MAX_RETURN.
        unsafe {
            let n = (sys::return_len() as usize).min(MAX_RETURN);
            sys::return_read(buf.as_mut_ptr());
            &buf[..n]
        }
    }

    /// Domain-separated SHA-384: `H(CONTRACT_HASH, len(domain):u8 ‖ domain ‖ data)`, with domain ≤ 64 bytes.
    pub fn sha384(&self, domain: &[u8], data: &[u8]) -> Hash {
        let mut out = [0u8; 48];
        // SAFETY: the host traps if lengths exceed limits; writes 48 bytes.
        unsafe {
            sys::sha384(domain.as_ptr(), domain.len() as i32, data.as_ptr(), data.len() as i32, out.as_mut_ptr())
        };
        out
    }

    /// ML-DSA-65 signature verification. The signed message is `H(CONTRACT_SIG, program ID ‖ msg)`, so transaction signatures are never accepted by a contract.
    pub fn verify_mldsa(&self, pk: &[u8; MLDSA_PK_LEN], msg: &Hash, sig: &[u8; MLDSA_SIG_LEN]) -> bool {
        // SAFETY: fixed-size buffers.
        unsafe { sys::verify_mldsa(pk.as_ptr(), msg.as_ptr(), sig.as_ptr()) == 1 }
    }

    /// Cross-program invocation. `program` must be a declared program account; `accounts` lists the accounts passed to
    /// the callee with their writability (which can only be downgraded); each entry of `pda_signers` is a seed group proving one of this program's PDAs as a signer.
    pub fn invoke(&self, program: Acc, accounts: &[(Acc, bool)], data: &[u8], pda_signers: &[&[&[u8]]]) -> Result {
        require(accounts.len() <= 32 && pda_signers.len() <= MAX_PDA_SIGNERS, Error::BAD_ARGUMENT)?;
        let mut metas = [0u8; 64];
        for (k, (a, w)) in accounts.iter().enumerate() {
            metas[2 * k] = a.0;
            metas[2 * k + 1] = u8::from(*w);
        }
        let mut seeds = SeedBuf::<{ 1 + MAX_PDA_SIGNERS * (1 + MAX_SEEDS * (1 + MAX_SEED_LEN)) }>::new();
        if !pda_signers.is_empty() {
            seeds.byte(pda_signers.len() as u8)?;
            for g in pda_signers {
                seeds.group(g)?;
            }
        }
        // SAFETY: each buffer matches its passed length; if the callee fails, the host fails the whole call.
        unsafe {
            sys::invoke(
                i32::from(program.0),
                metas.as_ptr(),
                accounts.len() as i32,
                data.as_ptr(),
                data.len() as i32,
                seeds.ptr(),
                seeds.len() as i32,
            )
        };
        Ok(())
    }
}

impl Default for Ctx {
    fn default() -> Self {
        Self::new()
    }
}

/// Account handle: the account's index as seen by this program.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Acc(pub u8);

const FLAG_EXISTS: i32 = 1;
const FLAG_WRITABLE: i32 = 2;
const FLAG_PROGRAM: i32 = 4;
const FLAG_SIGNER: i32 = 8;

impl Acc {
    fn i(self) -> i32 {
        i32::from(self.0)
    }

    fn flags(self) -> i32 {
        // SAFETY: the host traps if the index is out of range.
        unsafe { sys::account_flags(self.i()) }
    }

    pub fn id(self) -> Id {
        let mut id = [0u8; 32];
        // SAFETY: writes 32 bytes.
        unsafe { sys::account_id(self.i(), id.as_mut_ptr()) };
        id
    }

    pub fn exists(self) -> bool {
        self.flags() & FLAG_EXISTS != 0
    }

    pub fn is_writable(self) -> bool {
        self.flags() & FLAG_WRITABLE != 0
    }

    pub fn is_program(self) -> bool {
        self.flags() & FLAG_PROGRAM != 0
    }

    /// The account ID itself is a signer.
    pub fn is_signer(self) -> bool {
        self.flags() & FLAG_SIGNER != 0
    }

    /// The owner program (`None` if the account does not exist).
    pub fn owner(self) -> Option<Id> {
        if !self.exists() {
            return None;
        }
        let mut id = [0u8; 32];
        // SAFETY: the account exists; writes 32 bytes.
        unsafe { sys::account_owner(self.i(), id.as_mut_ptr()) };
        Some(id)
    }

    /// Requires the account to exist and be owned by this program. Always do this before reading its data.
    pub fn expect_owned(self, ctx: &Ctx) -> Result<Self> {
        require(self.owner().as_ref() == Some(ctx.program_id()), Error::WRONG_ACCOUNT)?;
        Ok(self)
    }

    /// Requires the account to be writable in the current frame.
    pub fn expect_writable(self) -> Result<Self> {
        require(self.is_writable(), Error::NOT_WRITABLE)?;
        Ok(self)
    }

    /// Requires the account ID to equal `id` (e.g. to check a PDA).
    pub fn expect_id(self, id: &Id) -> Result<Self> {
        require(self.id() == *id, Error::WRONG_ACCOUNT)?;
        Ok(self)
    }

    /// Balance in atoms (0 if the account does not exist).
    pub fn balance(self) -> u64 {
        // SAFETY: the host traps if the index is out of range.
        unsafe { sys::account_balance(self.i()) as u64 }
    }

    /// Data length (0 if the account does not exist).
    pub fn len(self) -> usize {
        // SAFETY: same as above.
        unsafe { sys::account_len(self.i()) as usize }
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Reads data `[off, off + buf.len())`; the call fails if out of bounds.
    #[doc(hidden)]
    /// # Safety
    /// `p` points to `len` writable bytes.
    pub unsafe fn read_raw(self, off: usize, p: *mut u8, len: usize) {
        // SAFETY: the host checks bounds; the caller guarantees the destination.
        unsafe { sys::account_read(self.i(), off as i32, p, len as i32) }
    }

    pub fn read(self, off: usize, buf: &mut [u8]) {
        // SAFETY: the host checks bounds; writes buf.len() bytes.
        unsafe { sys::account_read(self.i(), off as i32, buf.as_mut_ptr(), buf.len() as i32) }
    }

    /// Writes data; the account must be writable and owned by this program, and the call fails if out of bounds.
    pub fn write(self, off: usize, data: &[u8]) {
        // SAFETY: the host checks permissions and bounds.
        unsafe { sys::account_write(self.i(), off as i32, data.as_ptr(), data.len() as i32) }
    }

    pub fn read_u8(self, off: usize) -> u8 {
        let mut b = [0u8; 1];
        self.read(off, &mut b);
        b[0]
    }

    pub fn read_u64(self, off: usize) -> u64 {
        let mut b = [0u8; 8];
        self.read(off, &mut b);
        u64::from_le_bytes(b)
    }

    pub fn read_id(self, off: usize) -> Id {
        let mut b = [0u8; 32];
        self.read(off, &mut b);
        b
    }

    pub fn write_u8(self, off: usize, v: u8) {
        self.write(off, &[v]);
    }

    pub fn write_u64(self, off: usize, v: u64) {
        self.write(off, &v.to_le_bytes());
    }

    /// Changes the data length (new bytes are zero). An account with empty data and zero balance is deleted at the end of the call.
    pub fn resize(self, len: usize) {
        // SAFETY: the host checks permissions and limits.
        unsafe { sys::account_resize(self.i(), len as i32) }
    }

    /// Transfers `amount` atoms from this account to `to` (this account must be owned by this program and writable; `to` must be writable, existing and not a program).
    pub fn transfer(self, to: Acc, amount: u64) -> Result {
        require(amount > 0 && amount <= i64::MAX as u64, Error::BAD_ARGUMENT)?;
        // SAFETY: the host checks permissions and balance.
        unsafe { sys::transfer(self.i(), to.i(), amount as i64) };
        Ok(())
    }

    /// Withdraws `amount` atoms to address `to`, as an extra payment output appended to this transaction.
    pub fn withdraw(self, to: &Id, amount: u64) -> Result {
        require(amount > 0 && amount <= i64::MAX as u64, Error::BAD_ARGUMENT)?;
        // SAFETY: reads 32 bytes; the host checks permissions and balance.
        unsafe { sys::withdraw(self.i(), to.as_ptr(), amount as i64) };
        Ok(())
    }

    /// Closes the account: transfers the whole balance to `to` and clears the data; the account is deleted at the end of the call.
    /// This account must be owned by this program and writable, and `to` must be writable, existing, not a program and not this
    /// account (as with [`Acc::transfer`]; otherwise the call fails).
    /// The same ID can be recreated after closing, so logic that depends on a "closed" state must record it itself.
    pub fn close(self, to: Acc) -> Result {
        require(to != self, Error::WRONG_ACCOUNT)?;
        let b = self.balance();
        if b > 0 {
            self.transfer(to, b)?;
        }
        self.resize(0);
        Ok(())
    }

    /// Closes the account, withdrawing the whole balance to address `to` (an appended payment output); otherwise like [`Acc::close`].
    pub fn close_withdraw(self, to: &Id) -> Result {
        let b = self.balance();
        if b > 0 {
            self.withdraw(to, b)?;
        }
        self.resize(0);
        Ok(())
    }

    /// Creates this program's PDA at this account (`space` zeroed bytes). The account must not exist, or must be an ownerless
    /// account created by a deposit (its balance is kept); at the end of the call the balance must be ≥ the storage deposit, usually funded by a deposit in the same transaction.
    pub fn create_pda(self, seeds: &[&[u8]], space: usize) -> Result {
        let mut enc = Seeds::new();
        enc.push_group(seeds)?;
        // SAFETY: the seed encoding is valid and length-bounded.
        unsafe { sys::pda_create(self.i(), enc.ptr(), enc.len() as i32, space as i32) };
        Ok(())
    }
}

struct SeedBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> SeedBuf<N> {
    fn new() -> Self {
        Self { buf: [0; N], len: 0 }
    }

    fn byte(&mut self, b: u8) -> Result {
        require(self.len < N, Error::BAD_ARGUMENT)?;
        self.buf[self.len] = b;
        self.len += 1;
        Ok(())
    }

    fn group(&mut self, seeds: &[&[u8]]) -> Result {
        require(seeds.len() <= MAX_SEEDS, Error::BAD_ARGUMENT)?;
        self.byte(seeds.len() as u8)?;
        for s in seeds {
            require(s.len() <= MAX_SEED_LEN && self.len + 1 + s.len() <= N, Error::BAD_ARGUMENT)?;
            self.byte(s.len() as u8)?;
            self.buf[self.len..self.len + s.len()].copy_from_slice(s);
            self.len += s.len();
        }
        Ok(())
    }

    fn ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }

    fn len(&self) -> usize {
        self.len
    }
}

/// Encoding buffer for one seed group.
struct Seeds(SeedBuf<{ 1 + MAX_SEEDS * (1 + MAX_SEED_LEN) }>);

impl Seeds {
    fn new() -> Self {
        Self(SeedBuf::new())
    }
    fn push_group(&mut self, seeds: &[&[u8]]) -> Result {
        self.0.group(seeds)
    }
    fn ptr(&self) -> *const u8 {
        self.0.ptr()
    }
    fn len(&self) -> usize {
        self.0.len()
    }
}

/// Little-endian decoder. Any out-of-bounds read returns [`Error::BAD_INSTRUCTION`]; call [`Reader::finish`] after parsing to reject trailing bytes.
pub struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b }
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        require(n <= self.b.len(), Error::BAD_INSTRUCTION)?;
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.bytes(N)?);
        Ok(a)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    /// One byte, 0 or 1; any other value returns [`Error::BAD_INSTRUCTION`] (without advancing).
    pub fn bool(&mut self) -> Result<bool> {
        match self.b.first() {
            Some(&v @ (0 | 1)) => {
                self.b = &self.b[1..];
                Ok(v == 1)
            }
            _ => Err(Error::BAD_INSTRUCTION),
        }
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub fn id(&mut self) -> Result<Id> {
        self.array()
    }

    /// `len:u8 ‖ bytes`, with length ≤ `max`.
    pub fn short_bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = usize::from(self.u8()?);
        require(n <= max, Error::BAD_INSTRUCTION)?;
        self.bytes(n)
    }

    pub fn remaining(&self) -> usize {
        self.b.len()
    }

    /// Requires all input to have been consumed.
    pub fn finish(self) -> Result {
        require(self.b.is_empty(), Error::BAD_INSTRUCTION)
    }
}

/// Copies byte by byte into `dst`. Volatile writes stop LLVM from turning the loop into `memcpy`: wasm 1.0 has no bulk-memory,
/// so `memcpy` would link a ~1 KiB software implementation, and code bytes count toward load gas and the deployment deposit.
///
/// # Safety
/// The `src.len()` bytes starting at `dst` must be writable.
pub(crate) unsafe fn copy_bytes(dst: *mut u8, src: &[u8]) {
    for (k, x) in src.iter().enumerate() {
        // SAFETY: the caller guarantees the range is writable.
        unsafe { dst.add(k).write_volatile(*x) }
    }
}

/// Little-endian encoder writing into a caller-provided buffer (the counterpart of [`Reader`]). Returns [`Error::BUFFER_FULL`]
/// when out of space, leaving what was already written unchanged (each write is all or nothing).
pub struct Writer<'a> {
    buf: &'a mut [u8],
    n: usize,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, n: 0 }
    }

    pub fn bytes(&mut self, b: &[u8]) -> Result<&mut Self> {
        let end = self.n.checked_add(b.len()).filter(|e| *e <= self.buf.len()).ok_or(Error::BUFFER_FULL)?;
        // SAFETY: [n, end) lies within the buffer.
        unsafe { copy_bytes(self.buf.as_mut_ptr().add(self.n), b) };
        self.n = end;
        Ok(self)
    }

    pub fn u8(&mut self, v: u8) -> Result<&mut Self> {
        self.bytes(&[v])
    }

    pub fn bool(&mut self, v: bool) -> Result<&mut Self> {
        self.bytes(&[u8::from(v)])
    }

    pub fn u16(&mut self, v: u16) -> Result<&mut Self> {
        self.bytes(&v.to_le_bytes())
    }

    pub fn u32(&mut self, v: u32) -> Result<&mut Self> {
        self.bytes(&v.to_le_bytes())
    }

    pub fn u64(&mut self, v: u64) -> Result<&mut Self> {
        self.bytes(&v.to_le_bytes())
    }

    pub fn id(&mut self, v: &Id) -> Result<&mut Self> {
        self.bytes(v)
    }

    /// `len:u8 ‖ bytes` (the inverse of [`Reader::short_bytes`]), with length ≤ 255.
    pub fn short_bytes(&mut self, b: &[u8]) -> Result<&mut Self> {
        let n = u8::try_from(b.len()).map_err(|_| Error::BAD_ARGUMENT)?;
        require(self.n + 1 + b.len() <= self.buf.len(), Error::BUFFER_FULL)?;
        self.u8(n)?.bytes(b)
    }

    /// Number of bytes written.
    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The written part.
    pub fn finish(self) -> &'a [u8] {
        &self.buf[..self.n]
    }
}

pub mod ext;
pub use ext::{MAX_AMOUNT, min_balance};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_reader_roundtrip() {
        let mut buf = [0u8; 80];
        let mut w = Writer::new(&mut buf);
        w.u8(7).unwrap().u16(0x0102).unwrap().u32(u32::MAX).unwrap().u64(1 << 40).unwrap();
        w.short_bytes(b"silk").unwrap().id(&[9; 32]).unwrap();
        assert_eq!(w.len(), 1 + 2 + 4 + 8 + 5 + 32);
        let out = w.finish();
        assert_eq!(&out[..3], &[7, 2, 1]);
        let mut r = Reader::new(out);
        assert_eq!((r.u8(), r.u16(), r.u32(), r.u64()), (Ok(7), Ok(0x0102), Ok(u32::MAX), Ok(1 << 40)));
        assert_eq!(r.short_bytes(4), Ok(&b"silk"[..]));
        assert_eq!(r.id(), Ok([9; 32]));
        assert_eq!(r.finish(), Ok(()));
    }

    #[test]
    fn writer_boundaries() {
        let mut buf = [0u8; 8];
        let mut w = Writer::new(&mut buf);
        w.u64(u64::MAX).unwrap();
        assert_eq!(w.u8(1).err(), Some(Error::BUFFER_FULL));
        assert_eq!(w.finish(), &[0xff; 8]);
        let mut buf = [0u8; 5];
        let mut w = Writer::new(&mut buf);
        w.u8(1).unwrap();
        assert_eq!(w.u64(2).err(), Some(Error::BUFFER_FULL));
        assert_eq!(w.u32(3).map(|w| w.len()), Ok(5));
        let mut buf = [0u8; 4];
        let mut w = Writer::new(&mut buf);
        assert_eq!(w.short_bytes(b"abcd").err(), Some(Error::BUFFER_FULL));
        assert!(w.is_empty());
        assert_eq!(w.short_bytes(&[0; 256]).err(), Some(Error::BAD_ARGUMENT));
        assert_eq!(w.short_bytes(b"abc").map(|w| w.len()), Ok(4));
        let mut w = Writer::new(&mut []);
        assert_eq!(w.bytes(&[]).map(|w| w.len()), Ok(0));
        assert_eq!(w.u8(0).err(), Some(Error::BUFFER_FULL));
    }

    #[test]
    fn reader_boundaries() {
        let mut r = Reader::new(&[3, b'a', b'b']);
        assert_eq!(r.short_bytes(3).err(), Some(Error::BAD_INSTRUCTION), "declared length exceeds the remainder");
        let mut r = Reader::new(&[3, b'a', b'b', b'c']);
        assert_eq!(r.short_bytes(2).err(), Some(Error::BAD_INSTRUCTION), "exceeds max");
        let mut r = Reader::new(&[1, 2]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.u16().err(), Some(Error::BAD_INSTRUCTION));
        assert_eq!(r.remaining(), 1, "a failed read does not advance");
        assert_eq!(r.finish(), Err(Error::BAD_INSTRUCTION), "trailing bytes");
    }

    mod idl_demo {
        #![allow(dead_code)]
        use crate::{Acc, Ctx, Id, Result};

        crate::instructions! {
            instructions {
                7 => init(state: mut signer, cfg; label: bytes(32), owner: id, on: bool);
                0 => poke();
                1 => tick(; n: u16, salt: array(4));
                2 => peek(state);
            }
            events {
                moved(from: id, amount: u64, ok: bool, tag: array(2));
                empty();
            }
            errors {
                NOT_OWNER = 0;
                TOO_LATE = 7;
            }
        }

        fn init(_: &Ctx, _: Acc, _: Acc, _: &[u8], _: Id, _: bool) -> Result {
            Ok(())
        }
        fn poke(_: &Ctx) -> Result {
            Ok(())
        }
        fn tick(_: &Ctx, _: u16, _: [u8; 4]) -> Result {
            Ok(())
        }
        fn peek(_: &Ctx, _: Acc) -> Result {
            Ok(())
        }
    }

    #[test]
    fn instructions_macro_idl() {
        let expect = concat!(
            r#"{"bombyx_idl":2,"name":"bombyx-contract","version":""#,
            env!("CARGO_PKG_VERSION"),
            r#"","instructions":["#,
            r#"{"tag":7,"name":"init","accounts":[{"name":"state","writable":true,"signer":true},{"name":"cfg","writable":false,"signer":false}],"#,
            r#""args":[{"name":"label","type":"bytes(32)"},{"name":"owner","type":"id"},{"name":"on","type":"bool"}]},"#,
            r#"{"tag":0,"name":"poke","accounts":[],"args":[]},"#,
            r#"{"tag":1,"name":"tick","accounts":[],"args":[{"name":"n","type":"u16"},{"name":"salt","type":"array(4)"}]},"#,
            r#"{"tag":2,"name":"peek","accounts":[{"name":"state","writable":false,"signer":false}],"args":[]}],"#,
            r#""accounts":[],"events":[{"name":"moved","topic":"6d6f766564000000","fields":[{"name":"from","type":"id"},{"name":"amount","type":"u64"},{"name":"ok","type":"bool"},{"name":"tag","type":"array(2)"}]},"#,
            r#"{"name":"empty","topic":"656d707479000000","fields":[]}],"#,
            r#""errors":[{"name":"NOT_OWNER","code":100},{"name":"TOO_LATE","code":107}]}"#,
        );
        assert_eq!(idl_demo::IDL, expect);
        assert_eq!((idl_demo::NOT_OWNER, idl_demo::TOO_LATE), (Error::new(100), Error::new(107)));
    }

    mod program_demo {
        #![allow(dead_code)]
        use crate::prelude::*;

        #[crate::program]
        pub mod demo {
            use super::*;

            #[ix(7)]
            pub fn init(_: &Ctx, _: &mut Init, label: Bytes<32>, owner: Id, on: bool) -> Result {
                let _ = (label, owner, on);
                Ok(())
            }

            #[ix(0)]
            pub fn poke(_: &Ctx) -> Result {
                Ok(())
            }

            #[ix(1)]
            pub fn tick(_: &Ctx, n: u16, salt: [u8; 4]) -> Result {
                let _ = (n, salt);
                Ok(())
            }

            #[ix(2)]
            pub fn peek(_: &Ctx, _: &mut Peek) -> Result {
                helper()
            }

            fn helper() -> Result {
                Ok(())
            }

            #[event]
            pub struct MovedEvent {
                pub from: Id,
                pub amount: u64,
                pub ok: bool,
                pub tag: [u8; 2],
            }

            #[event(name = "empty")]
            pub struct Nothing {}

            #[error_code]
            pub enum DemoError {
                NotOwner = 0,
                TooLate = 7,
            }
        }

        #[derive(Accounts)]
        pub struct Init {
            #[account(mut, signer)]
            pub state: Acc,
            pub cfg: Acc,
        }

        #[derive(Accounts)]
        pub struct Peek {
            pub state: Acc,
        }

        #[state(tag = b'S')]
        pub struct Sample {
            pub owner: Id,
            pub amount: u64,
            pub flag: bool,
            pub note: Bytes<3>,
            pub small: u16,
        }
    }

    mod state_demo {
        #![allow(dead_code)]
        use crate::prelude::*;

        #[crate::program]
        pub mod vault {
            use super::*;

            pub fn open(_: &Ctx, _: &mut Open) -> Result {
                Ok(())
            }

            pub fn bump(_: &Ctx, _: &mut Bump) -> Result {
                Ok(())
            }

            #[state]
            pub struct Note {
                pub text: Bytes<4>,
            }
        }

        #[state(tag = b'V', trailing)]
        pub struct Vault {
            pub owner: Id,
            pub count: u64,
        }

        #[derive(Accounts)]
        pub struct Open {
            pub vault: Uninit<Vault>,
            pub payer: Acc,
        }

        #[derive(Accounts)]
        pub struct Bump {
            #[account(mut, signed_by = owner)]
            pub vault: Account<Vault>,
        }
    }

    mod ix_demo {
        #![allow(dead_code)]
        use crate::prelude::*;

        #[crate::program]
        pub mod pay {
            use super::*;

            pub fn send(_: &Ctx, _: &mut Send, to: Id, amount: u64, memo: Bytes<8>) -> Result {
                let _ = (to, amount, memo);
                Ok(())
            }

            #[derive(Accounts)]
            pub struct Send {
                #[account(mut)]
                pub from: Acc,
                pub owner: Acc,
            }
        }
    }

    #[test]
    fn ix_builders_encode_accounts_and_args() {
        use client::Instruction;
        let ix = ix_demo::ix::send([1; 32], [2; 32], [3; 32], 500, Bytes::new(b"hi").unwrap());
        let mut data = [0u8].to_vec();
        data.extend_from_slice(&[3; 32]);
        data.extend_from_slice(&500u64.to_le_bytes());
        data.extend_from_slice(&[2, b'h', b'i']);
        assert_eq!(ix, Instruction { data, accounts: [([1; 32], true), ([2; 32], false)].to_vec(), deposit: None });

        let ix = program_demo::demo::ix::init([[4; 32], [5; 32]], Bytes::new(b"x").unwrap(), [6; 32], true);
        let mut data = [7u8, 1, b'x'].to_vec();
        data.extend_from_slice(&[6; 32]);
        data.push(1);
        assert_eq!(ix.data, data);
        assert_eq!(ix.accounts, [([4; 32], true), ([5; 32], false)]);
        assert_eq!(ix.deposit([4; 32], 10).deposit, Some((0, 10)));

        let ix = program_demo::demo::ix::tick(0x0102, [9; 4]);
        assert_eq!((ix.data, ix.accounts), ([1, 2, 1, 9, 9, 9, 9].to_vec(), [].to_vec()));
    }

    #[test]
    #[should_panic(expected = "writable account")]
    fn ix_deposit_needs_a_writable_account() {
        let _ = ix_demo::ix::send([1; 32], [2; 32], [3; 32], 1, Bytes::default()).deposit([2; 32], 1);
    }

    #[test]
    fn state_and_event_decode() {
        use program_demo::demo::MovedEvent;
        use state_demo::Vault;
        let mut data = [b'V'].to_vec();
        data.extend_from_slice(&[7; 32]);
        data.extend_from_slice(&9u64.to_le_bytes());
        let vault = Vault { owner: [7; 32], count: 9 };
        assert_eq!(Vault::decode(&data), Ok(vault));
        assert_eq!(Vault::decode(&[data.as_slice(), &[0]].concat()), Ok(vault), "trailing bytes");
        assert_eq!(Vault::decode(&data[..40]), Err(Error::WRONG_ACCOUNT));
        data[0] = b'W';
        assert_eq!(Vault::decode(&data), Err(Error::WRONG_ACCOUNT));

        let s = program_demo::Sample { owner: [1; 32], amount: 2, flag: true, note: Bytes::new(b"n").unwrap(), small: 3 };
        let mut data = [[b'S'].as_slice(), bytes_of(&s)].concat();
        assert_eq!(program_demo::Sample::decode(&data), Ok(s));
        assert_eq!(program_demo::Sample::decode(&[data.as_slice(), &[0]].concat()), Err(Error::WRONG_ACCOUNT));
        data[41] = 2;
        assert_eq!(program_demo::Sample::decode(&data), Err(Error::WRONG_ACCOUNT));

        let ev = MovedEvent { from: [5; 32], amount: 6, ok: true, tag: [1, 2] };
        let log = [b"EVTmoved\0\0\0".as_slice(), bytes_of(&ev)].concat();
        assert_eq!(MovedEvent::decode(&log), Some(ev));
        assert_eq!(MovedEvent::decode(&log[..log.len() - 1]), None);
        assert_eq!(MovedEvent::decode(&[b"EVTother\0\0\0".as_slice(), bytes_of(&ev)].concat()), None);
        let mut bad = log.clone();
        bad[11 + 32 + 8] = 2;
        assert_eq!(MovedEvent::decode(&bad), None);
    }

    #[test]
    fn program_macro_lists_states() {
        let idl = state_demo::vault::IDL;
        let i = idl.find(r#""accounts":[{"name":"Vault""#).unwrap();
        let j = idl.find(r#","events":"#).unwrap();
        assert_eq!(
            &idl[i..j],
            concat!(
                r#""accounts":[{"name":"Vault","tag":86,"trailing":true,"fields":[{"name":"owner","type":"id"},{"name":"count","type":"u64"}]},"#,
                r#"{"name":"Note","tag":null,"trailing":false,"fields":[{"name":"text","type":"bytes(4)"}]}]"#,
            )
        );
        assert!(idl.starts_with(r#"{"bombyx_idl":2,"#));
    }

    #[test]
    fn program_macro_matches_instructions_macro() {
        assert_eq!(program_demo::demo::IDL, idl_demo::IDL);
        let e: Error = program_demo::demo::DemoError::TooLate.into();
        assert_eq!(e, Error::new(107));
        assert_eq!(<program_demo::demo::MovedEvent as Event>::TOPIC, *b"moved\0\0\0");
    }

    #[test]
    fn state_layout() {
        use program_demo::Sample;
        assert_eq!(Sample::LEN, 1 + 32 + 8 + 1 + 4 + 2);
        let s = Sample { owner: [7; 32], amount: 0x0102, flag: true, note: Bytes::new(b"ab").unwrap(), small: 0x0304 };
        let mut want = [7u8; 32].to_vec();
        want.extend_from_slice(&0x0102u64.to_le_bytes());
        want.extend_from_slice(&[1, 2, b'a', b'b', 0, 4, 3]);
        assert_eq!(bytes_of(&s), &want[..]);
        let ok = |b: &[u8]| unsafe { Sample::check(b.as_ptr()) };
        assert_eq!(ok(&want), Ok(()));
        let mut bad = want.clone();
        bad[40] = 2;
        assert_eq!(ok(&bad), Err(Error::WRONG_ACCOUNT), "bool must be 0 or 1");
        let mut bad = want.clone();
        bad[41] = 4;
        assert_eq!(ok(&bad), Err(Error::WRONG_ACCOUNT), "Bytes length above N");
        assert_eq!(Bytes::<3>::new(b"abcd").err(), Some(Error::BAD_ARGUMENT));
        let mut r = Reader::new(&[2, b'x', b'y']);
        let b = <Bytes<3> as Field>::decode(&mut r).unwrap();
        assert_eq!((&*b, bytes_of(&b)), (&b"xy"[..], &[2, b'x', b'y', 0][..]));
    }

    #[test]
    fn idl_topic_and_flags() {
        assert_eq!(&idl::topic("transfer"), b"transfer");
        assert_eq!(&idl::topic("mint"), b"mint\0\0\0\0");
        let a = idl::AccountSpec::new("x", &["signer", "mut"]);
        assert!(a.writable && a.signer);
        assert_eq!(idl::Ty::Array(5).fixed_len(), Some(5));
        assert_eq!(idl::Ty::Bytes(5).fixed_len(), None);
    }

    #[test]
    fn bool_codec() {
        let mut buf = [0u8; 2];
        let mut w = Writer::new(&mut buf);
        w.bool(true).unwrap().bool(false).unwrap();
        let mut r = Reader::new(w.finish());
        assert_eq!((r.bool(), r.bool()), (Ok(true), Ok(false)));
        let mut r = Reader::new(&[2]);
        assert_eq!(r.bool(), Err(Error::BAD_INSTRUCTION));
        assert_eq!(r.remaining(), 1, "a failed read does not advance");
    }

    #[test]
    fn require_macro_returns_error() {
        fn f(x: u8) -> Result<u8> {
            require!(x < 10, Error::BAD_ARGUMENT);
            Ok(x)
        }
        assert_eq!((f(3), f(10)), (Ok(3), Err(Error::BAD_ARGUMENT)));
    }

    #[allow(dead_code)]
    mod constraints_demo {
        use crate::prelude::*;

        #[state(tag = b'D')]
        pub struct Data {
            pub authority: crate::Id,
            pub vault: Id,
        }

        #[program]
        pub mod demo {
            use super::*;

            #[error_code]
            pub enum DemoErr {
                Unauthorized = 0,
                WrongVault = 1,
                InvalidPda = 2,
            }

            #[derive(Accounts)]
            pub struct Check {
                #[account(mut, signed_by = authority @ DemoErr::Unauthorized, has_one = vault @ DemoErr::WrongVault, seeds = [b"data", vault.id()] @ DemoErr::InvalidPda)]
                pub data: Account<Data>,
                #[account(owner = *ctx.program_id())]
                pub vault: Acc,
                #[account(executable)]
                pub callee: Acc,
            }

            pub fn ping(_ctx: &Ctx, _accounts: &mut Check, amount: u64) -> Result {
                let _ = amount;
                Ok(())
            }
        }
    }

    #[test]
    fn new_constraints_cpi_and_min_balance() {
        type PingCpi = fn(&Ctx, Acc, Acc, Acc, Acc, u64, &[&[&[u8]]]) -> Result;
        assert_eq!(min_balance(0), 400_000);
        assert_eq!(min_balance(40), 440_000);
        let _: PingCpi = constraints_demo::demo::cpi::ping;
        assert!(constraints_demo::demo::IDL.contains(r#""name":"authority","type":"id""#));
    }
}

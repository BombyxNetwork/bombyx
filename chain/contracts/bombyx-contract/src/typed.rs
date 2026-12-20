use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use crate::idl::{AccountSpec, Ty};
use crate::{Acc, Ctx, Error, Id, Reader, Result, require};

#[cfg(not(target_endian = "little"))]
compile_error!("bombyx-contract requires a little-endian target");

/// A value that can be an instruction argument, a field of an account state, or an event field. In `#[state]` and
/// `#[event]` structs it is stored as its little-endian bytes, with no padding.
///
/// # Safety
/// The type has no padding and its in-memory bytes are its encoding; any bytes accepted by [`Field::check`] are a valid value.
pub unsafe trait Field: Copy {
    /// IDL type.
    const TY: Ty;
    /// Decodes an instruction argument.
    fn decode(r: &mut Reader<'_>) -> Result<Self>;
    /// Decodes an instruction argument into `dst`.
    ///
    /// # Safety
    /// `dst` is valid for writes. It is initialized when this returns `Ok`.
    #[doc(hidden)]
    #[inline(always)]
    unsafe fn decode_into(r: &mut Reader<'_>, dst: *mut Self) -> Result {
        // SAFETY: guaranteed by the caller.
        unsafe { dst.write(Self::decode(r)?) };
        Ok(())
    }
    /// Validates stored bytes before they are used as a value.
    ///
    /// # Safety
    /// `p` points to `size_of::<Self>()` readable bytes.
    #[inline(always)]
    unsafe fn check(_p: *const u8) -> Result {
        Ok(())
    }
    /// The instruction-argument encoding of the value, the inverse of [`Field::decode`].
    fn encoded(&self) -> &[u8] {
        bytes_of(self)
    }
}

macro_rules! int_field {
    ($($t:ident => $ty:ident),*) => {$(
        // SAFETY: integers have no padding and every bit pattern is valid; the target is little-endian.
        unsafe impl Field for $t {
            const TY: Ty = Ty::$ty;
            fn decode(r: &mut Reader<'_>) -> Result<Self> {
                r.$t()
            }
        }
    )*};
}

int_field!(u8 => U8, u16 => U16, u32 => U32, u64 => U64);

// SAFETY: one byte; `check` rejects anything but 0 and 1.
unsafe impl Field for bool {
    const TY: Ty = Ty::Bool;
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.bool()
    }
    unsafe fn check(p: *const u8) -> Result {
        // SAFETY: forwarded from the caller.
        require!(unsafe { p.read() } <= 1, Error::WRONG_ACCOUNT);
        Ok(())
    }
}

/// `[u8; N]` is `array(N)` in the IDL. The `Id` alias is written as `id` by the macros; the encoding is the same.
// SAFETY: a byte array.
unsafe impl<const N: usize> Field for [u8; N] {
    const TY: Ty = Ty::Array(N);
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.array()
    }
}

/// Up to `N` bytes (`N` ≤ 255). As an argument it is `bytes(N)`: `len:u8 ‖ bytes`. In an account it takes a fixed
/// `1 + N` bytes: the length, then the bytes padded with zeros.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bytes<const N: usize> {
    len: u8,
    buf: [u8; N],
}

impl<const N: usize> Bytes<N> {
    const OK: () = assert!(N <= 255, "Bytes<N> requires N <= 255");

    /// Fails with [`Error::BAD_ARGUMENT`] if `b` is longer than `N`.
    pub fn new(b: &[u8]) -> Result<Self> {
        let () = Self::OK;
        require!(b.len() <= N, Error::BAD_ARGUMENT);
        let mut v = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: `fill` writes all 1 + N bytes of the repr(C) struct.
        unsafe {
            fill(b, v.as_mut_ptr().cast(), N);
            Ok(v.assume_init())
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
}

impl<const N: usize> Default for Bytes<N> {
    fn default() -> Self {
        Self { len: 0, buf: [0; N] }
    }
}

impl<const N: usize> Deref for Bytes<N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

// SAFETY: repr(C) of u8 and [u8; N] has no padding; `check` rejects a length above N.
unsafe impl<const N: usize> Field for Bytes<N> {
    const TY: Ty = Ty::Bytes(N);
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut v = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: `fill` writes all 1 + N bytes of the repr(C) struct.
        unsafe {
            fill(r.short_bytes(N)?, v.as_mut_ptr().cast(), N);
            Ok(v.assume_init())
        }
    }
    unsafe fn decode_into(r: &mut Reader<'_>, dst: *mut Self) -> Result {
        // SAFETY: `fill` writes all 1 + N bytes of the repr(C) struct; the caller guarantees `dst`.
        unsafe { fill(r.short_bytes(N)?, dst.cast(), N) };
        Ok(())
    }
    unsafe fn check(p: *const u8) -> Result {
        // SAFETY: forwarded from the caller.
        require!(usize::from(unsafe { p.read() }) <= N, Error::WRONG_ACCOUNT);
        Ok(())
    }
    fn encoded(&self) -> &[u8] {
        &bytes_of(self)[..1 + usize::from(self.len)]
    }
}

impl<const N: usize> core::fmt::Debug for Bytes<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self.as_slice(), f)
    }
}

/// Writes `len:u8 ‖ src ‖ zeros` to `dst` (1 + `n` bytes), with `src.len()` ≤ `n` ≤ 255.
///
/// # Safety
/// `dst` points to 1 + `n` writable bytes.
#[inline(never)]
unsafe fn fill(src: &[u8], dst: *mut u8, n: usize) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        dst.write(src.len() as u8);
        for k in 0..n {
            dst.add(1 + k).write_volatile(if k < src.len() { src[k] } else { 0 });
        }
    }
}

#[doc(hidden)]
pub fn bytes_of<T: Copy>(v: &T) -> &[u8] {
    // SAFETY: only called on `Field` types and on `#[state]` / `#[event]` structs, which are packed `Field`s (no padding).
    unsafe { core::slice::from_raw_parts((v as *const T).cast::<u8>(), core::mem::size_of::<T>()) }
}

/// Typed account data, generated by `#[state]`: an optional type byte, then the fields in declaration order.
///
/// # Safety
/// The type is a packed struct of [`Field`]s, and [`State::check`] checks every field.
pub unsafe trait State: Copy {
    /// Type byte, written when the account is created and checked when it is loaded.
    const TAG: Option<u8>;
    /// The account may hold extra bytes after the state.
    const TRAILING: bool;
    /// Data length, including the type byte.
    const LEN: usize = Self::TAG.is_some() as usize + core::mem::size_of::<Self>();
    /// Layout in the IDL.
    const SPEC: crate::idl::StateSpec;

    #[doc(hidden)]
    /// # Safety
    /// `p` points to `size_of::<Self>()` readable bytes.
    unsafe fn check(p: *const u8) -> Result;

    /// Decodes account data. Fails with [`Error::WRONG_ACCOUNT`] if the length, type byte or a field does not match.
    fn decode(data: &[u8]) -> Result<Self> {
        let n = data.len();
        require!(n == Self::LEN || (Self::TRAILING && n > Self::LEN), Error::WRONG_ACCOUNT);
        if let Some(t) = Self::TAG {
            require!(data[0] == t, Error::WRONG_ACCOUNT);
        }
        let body = &data[Self::LEN - core::mem::size_of::<Self>()..Self::LEN];
        // SAFETY: `body` holds size_of::<Self>() bytes, and `check` accepts them as a valid `Self`.
        unsafe {
            Self::check(body.as_ptr())?;
            Ok(body.as_ptr().cast::<Self>().read_unaligned())
        }
    }

    /// Reads the data of `acc` into `dst`. Fails with [`Error::WRONG_ACCOUNT`] if the length or type byte does not match.
    ///
    /// # Safety
    /// `dst` is valid for writes.
    #[doc(hidden)]
    unsafe fn read_into(acc: Acc, dst: *mut Self) -> Result {
        let n = acc.len();
        require!(n == Self::LEN || (Self::TRAILING && n > Self::LEN), Error::WRONG_ACCOUNT);
        if let Some(t) = Self::TAG {
            require!(acc.read_u8(0) == t, Error::WRONG_ACCOUNT);
        }
        let p = dst.cast::<u8>();
        // SAFETY: the account holds size_of::<Self>() bytes after the type byte; the caller guarantees `dst`.
        unsafe {
            acc.read_raw(Self::LEN - core::mem::size_of::<Self>(), p, core::mem::size_of::<Self>());
            Self::check(p)
        }
    }

    /// Reads the data of `acc`. Fails with [`Error::WRONG_ACCOUNT`] if the length or type byte does not match.
    /// Does not check the owner; [`Account::load`] does.
    fn read(acc: Acc) -> Result<Self> {
        let mut v = core::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: `read_into` initializes `v` when it succeeds.
        unsafe {
            Self::read_into(acc, v.as_mut_ptr())?;
            Ok(v.assume_init())
        }
    }

    /// Writes the fields (not the type byte).
    fn write(&self, acc: Acc) {
        acc.write(Self::LEN - core::mem::size_of::<Self>(), bytes_of(self));
    }
}

/// An account owned by this program, holding a `T`. Changes are written back when it goes out of scope; nothing is
/// written if it was only read or was closed. A failed call discards every change anyway. Call [`Account::save`] before a
/// cross-program call that reads this account.
pub struct Account<T: State> {
    acc: Acc,
    data: T,
    dirty: bool,
    closed: bool,
}

impl<T: State> Account<T> {
    /// Requires `acc` to be owned by this program and to hold a `T`.
    pub fn load(ctx: &Ctx, acc: Acc) -> Result<Self> {
        acc.expect_owned(ctx)?;
        Ok(Self { acc, data: T::read(acc)?, dirty: false, closed: false })
    }

    /// Loads `acc` if it holds a `T` owned by this program, or returns `None` if this program does not own it
    /// (for example, it does not exist yet).
    pub fn try_load(ctx: &Ctx, acc: Acc) -> Result<Option<Self>> {
        if acc.owner().as_ref() == Some(ctx.program_id()) { Self::load(ctx, acc).map(Some) } else { Ok(None) }
    }

    /// Creates the PDA `seeds` at `acc` with `data`, sized `T::LEN`.
    pub fn create(acc: Acc, seeds: &[&[u8]], data: T) -> Result<Self> {
        Self::create_sized(acc, seeds, data, T::LEN)
    }

    /// Like [`Account::create`] with `len` ≥ `T::LEN` bytes; the bytes after the state are zero.
    pub fn create_sized(acc: Acc, seeds: &[&[u8]], data: T, len: usize) -> Result<Self> {
        require!(len >= T::LEN, Error::BAD_ARGUMENT);
        acc.create_pda(seeds, len)?;
        if let Some(t) = T::TAG {
            acc.write_u8(0, t);
        }
        Ok(Self { acc, data, dirty: true, closed: false })
    }

    pub fn acc(&self) -> Acc {
        self.acc
    }

    pub fn id(&self) -> Id {
        self.acc.id()
    }

    pub fn balance(&self) -> u64 {
        self.acc.balance()
    }

    /// Writes the data now.
    pub fn save(&mut self) {
        self.data.write(self.acc);
        self.dirty = false;
    }

    /// Closes the account, moving its balance to `to` (see [`Acc::close`]).
    pub fn close(&mut self, to: Acc) -> Result {
        self.closed = true;
        self.acc.close(to)
    }

    /// Closes the account, withdrawing its balance to address `to` (see [`Acc::close_withdraw`]).
    pub fn close_withdraw(&mut self, to: &Id) -> Result {
        self.closed = true;
        self.acc.close_withdraw(to)
    }
}

impl<T: State> Deref for Account<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.data
    }
}

impl<T: State> DerefMut for Account<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.dirty = true;
        &mut self.data
    }
}

impl<T: State> Drop for Account<T> {
    fn drop(&mut self) {
        if self.dirty && !self.closed {
            self.data.write(self.acc);
        }
    }
}

/// An account this instruction creates. Call [`Uninit::init`] in the handler.
pub struct Uninit<T: State> {
    acc: Acc,
    _t: PhantomData<T>,
}

impl<T: State> Uninit<T> {
    pub fn new(acc: Acc) -> Self {
        Self { acc, _t: PhantomData }
    }

    /// Creates the PDA `seeds` holding `data`.
    pub fn init(&self, seeds: &[&[u8]], data: T) -> Result<Account<T>> {
        Account::create(self.acc, seeds, data)
    }

    /// Like [`Uninit::init`] with `len` ≥ `T::LEN` bytes, for a `#[state(trailing)]` type.
    pub fn init_sized(&self, seeds: &[&[u8]], data: T, len: usize) -> Result<Account<T>> {
        Account::create_sized(self.acc, seeds, data, len)
    }

    pub fn acc(&self) -> Acc {
        self.acc
    }

    pub fn id(&self) -> Id {
        self.acc.id()
    }
}

/// A field type of a `#[derive(Accounts)]` struct.
pub trait FromAcc: Sized {
    /// Always writable, without `#[account(mut)]`.
    const WRITABLE: bool = false;
    /// Data layout in the IDL.
    const STATE: Option<crate::idl::StateSpec> = None;
    /// # Safety
    /// `dst` is valid for writes.
    #[doc(hidden)]
    unsafe fn load_into(ctx: &Ctx, acc: Acc, dst: *mut Self) -> Result;
    fn acc(&self) -> Acc;
}

impl FromAcc for Acc {
    unsafe fn load_into(_: &Ctx, acc: Acc, dst: *mut Self) -> Result {
        // SAFETY: guaranteed by the caller.
        unsafe { dst.write(acc) };
        Ok(())
    }
    fn acc(&self) -> Acc {
        *self
    }
}

impl<T: State> FromAcc for Account<T> {
    const STATE: Option<crate::idl::StateSpec> = Some(T::SPEC);
    unsafe fn load_into(ctx: &Ctx, acc: Acc, dst: *mut Self) -> Result {
        acc.expect_owned(ctx)?;
        // SAFETY: guaranteed by the caller; every field is written before returning Ok.
        unsafe {
            T::read_into(acc, &raw mut (*dst).data)?;
            (&raw mut (*dst).acc).write(acc);
            (&raw mut (*dst).dirty).write(false);
            (&raw mut (*dst).closed).write(false);
        }
        Ok(())
    }
    fn acc(&self) -> Acc {
        self.acc
    }
}

impl<T: State> FromAcc for Uninit<T> {
    const WRITABLE: bool = true;
    const STATE: Option<crate::idl::StateSpec> = Some(T::SPEC);
    unsafe fn load_into(_: &Ctx, acc: Acc, dst: *mut Self) -> Result {
        // SAFETY: guaranteed by the caller.
        unsafe { dst.write(Self::new(acc)) };
        Ok(())
    }
    fn acc(&self) -> Acc {
        self.acc
    }
}

/// The accounts of one instruction, generated by `#[derive(Accounts)]`.
pub trait Accounts: Sized {
    const SPECS: &'static [AccountSpec];
    /// Data layouts of the accounts, in order.
    const STATES: &'static [Option<crate::idl::StateSpec>];
    /// Checks and loads the accounts into `dst`.
    ///
    /// # Safety
    /// `dst` is valid for writes. On error it may be partly written and must not be dropped.
    #[doc(hidden)]
    unsafe fn load_into(ctx: &Ctx, dst: *mut Self) -> Result;
}

impl Accounts for () {
    const SPECS: &'static [AccountSpec] = &[];
    const STATES: &'static [Option<crate::idl::StateSpec>] = &[];
    unsafe fn load_into(_: &Ctx, _: *mut Self) -> Result {
        Ok(())
    }
}

/// An event, generated by `#[event]`: a packed struct of fixed-size [`Field`]s. Emit it with [`emit!`](crate::emit).
pub trait Event: Copy {
    const TOPIC: [u8; crate::idl::TOPIC_LEN];
    fn emit(&self, ctx: &Ctx) -> Result {
        ctx.emit(&Self::TOPIC, &[bytes_of(self)])
    }

    #[doc(hidden)]
    /// # Safety
    /// `p` points to `size_of::<Self>()` readable bytes.
    unsafe fn check(_p: *const u8) -> Result {
        Ok(())
    }

    /// Decodes a log entry `EVT ‖ topic ‖ data` as this event; `None` if the prefix, topic, length or a field does not match.
    fn decode(log: &[u8]) -> Option<Self> {
        let data = log.strip_prefix(crate::EVENT_PREFIX.as_slice())?.strip_prefix(Self::TOPIC.as_slice())?;
        if data.len() != core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: `data` holds size_of::<Self>() bytes, and `check` accepts them as a valid `Self`.
        unsafe {
            Self::check(data.as_ptr()).ok()?;
            Some(data.as_ptr().cast::<Self>().read_unaligned())
        }
    }
}

/// `emit!(ctx, Transferred { from, to, amount })`.
#[macro_export]
macro_rules! emit {
    ($ctx:expr, $ev:expr $(,)?) => {
        $crate::Event::emit(&$ev, &$ctx)
    };
}

//! Anchor-style account wrappers, zero-copy trailing slices, and lifecycle traits.

use core::marker::PhantomData;

use crate::{Acc, Account, Ctx, Error, Field, FromAcc, Id, Result, State, bytes_of, require};

/// Post-handler lifecycle hook implemented automatically for `#[derive(Accounts)]` structs
/// that declare `#[account(close = ...)]` or `#[account(close_withdraw = ...)]`.
#[doc(hidden)]
pub trait FinalizeAccounts {
    fn finalize(&mut self, ctx: &Ctx) -> Result;
}

impl<T: State> Account<T> {
    /// Resizes a `#[state(trailing)]` account's total byte length (must be `>= T::LEN`).
    pub fn realloc(&mut self, new_len: usize) -> Result {
        require!(T::TRAILING && new_len >= T::LEN, Error::BAD_ARGUMENT);
        self.save();
        self.acc().resize(new_len);
        Ok(())
    }

    /// Returns a zero-copy view over fixed-size `E` elements stored in the trailing bytes after `T`.
    pub fn trailing_slice<E: Field>(&self) -> TrailingSlice<E> {
        TrailingSlice::new(self.acc(), T::LEN)
    }

    /// Used by `#[account(init, seeds = [...])]`: creates the PDA with `T::default()` and writes into `dst`.
    ///
    /// # Safety
    /// `dst` is valid for writes.
    #[doc(hidden)]
    pub unsafe fn init_into(acc: Acc, seeds: &[&[u8]], space: Option<usize>, dst: *mut Self) -> Result
    where
        T: Default,
    {
        let len = space.unwrap_or(T::LEN);
        require!(len == T::LEN || (T::TRAILING && len > T::LEN), Error::BAD_ARGUMENT);
        let a = Self::create_sized(acc, seeds, T::default(), len)?;
        // SAFETY: guaranteed by caller.
        unsafe { dst.write(a) };
        Ok(())
    }

    /// Used by `#[account(init_if_needed, seeds = [...])]`: loads if already owned by this program (verifying PDA seeds),
    /// otherwise creates the PDA with `T::default()`.
    ///
    /// # Safety
    /// `dst` is valid for writes.
    #[doc(hidden)]
    pub unsafe fn init_if_needed_into(ctx: &Ctx, acc: Acc, seeds: &[&[u8]], space: Option<usize>, dst: *mut Self) -> Result
    where
        T: Default,
    {
        if acc.owner().as_ref() == Some(ctx.program_id()) {
            let expected = ctx.pda(ctx.program_id(), seeds)?;
            require!(acc.id() == expected, Error::WRONG_ACCOUNT);
            // SAFETY: guaranteed by caller.
            unsafe { <Self as FromAcc>::load_into(ctx, acc, dst) }
        } else {
            // SAFETY: guaranteed by caller.
            unsafe { Self::init_into(acc, seeds, space, dst) }
        }
    }
}

/// Zero-copy O(1)-gas accessor for fixed-size [`Field`] elements packed in the trailing bytes of an account
/// (for orderbooks, tick arrays, allowlists, or Merkle leaves without loading the full account into Wasm memory).
#[derive(Clone, Copy)]
pub struct TrailingSlice<E: Field> {
    acc: Acc,
    base: usize,
    _e: PhantomData<E>,
}

impl<E: Field> TrailingSlice<E> {
    pub fn new(acc: Acc, base: usize) -> Self {
        Self { acc, base, _e: PhantomData }
    }

    /// Number of complete `E` elements currently stored after `base`.
    pub fn len(&self) -> usize {
        let size = core::mem::size_of::<E>();
        if size == 0 {
            return 0;
        }
        self.acc.len().saturating_sub(self.base) / size
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads element `index` directly from host account storage (O(1) bytes read).
    pub fn get(&self, index: usize) -> Result<E> {
        let size = core::mem::size_of::<E>();
        require!(size > 0 && index < self.len(), Error::BAD_ARGUMENT);
        let off = self.base.checked_add(index.checked_mul(size).ok_or(Error::OVERFLOW)?).ok_or(Error::OVERFLOW)?;
        let mut v = core::mem::MaybeUninit::<E>::uninit();
        // SAFETY: `off + size <= self.acc.len()` verified by `index < self.len()`.
        unsafe {
            self.acc.read_raw(off, v.as_mut_ptr().cast::<u8>(), size);
            E::check(v.as_ptr().cast::<u8>())?;
            Ok(v.assume_init())
        }
    }

    /// Writes `value` into element `index` directly in host account storage (O(1) bytes written).
    pub fn set(&self, index: usize, value: &E) -> Result {
        let size = core::mem::size_of::<E>();
        require!(size > 0 && index < self.len(), Error::BAD_ARGUMENT);
        let off = self.base.checked_add(index.checked_mul(size).ok_or(Error::OVERFLOW)?).ok_or(Error::OVERFLOW)?;
        self.acc.write(off, bytes_of(value));
        Ok(())
    }

    /// Grows the underlying account by `size_of::<E>()` bytes and appends `value`, returning its index.
    pub fn push(&self, value: &E) -> Result<usize> {
        let size = core::mem::size_of::<E>();
        require!(size > 0, Error::BAD_ARGUMENT);
        let idx = self.len();
        let off = self.base.checked_add(idx.checked_mul(size).ok_or(Error::OVERFLOW)?).ok_or(Error::OVERFLOW)?;
        let new_len = off.checked_add(size).ok_or(Error::OVERFLOW)?;
        self.acc.resize(new_len);
        self.acc.write(off, bytes_of(value));
        Ok(idx)
    }
}

/// An account that MUST have signed this transaction (Anchor `Signer` equivalent).
/// Automatically sets `signer = true` in the IDL and rejects unsigned calls with [`Error::MISSING_SIGNER`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signer(pub Acc);

impl Signer {
    pub fn acc(self) -> Acc {
        self.0
    }

    pub fn id(self) -> Id {
        self.0.id()
    }
}

/// An executable program account (Anchor `Program` equivalent).
/// Automatically checks `acc.is_program()` on load.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Program(pub Acc);

impl Program {
    pub fn acc(self) -> Acc {
        self.0
    }

    pub fn id(self) -> Id {
        self.0.id()
    }
}

/// An optional typed account owned by this program: loads `Some(Account<T>)` if already initialized and owned
/// by this program, or `None` if uninitialized / unowned.
pub struct MaybeAccount<T: State> {
    acc: Acc,
    inner: Option<Account<T>>,
}

impl<T: State> MaybeAccount<T> {
    pub fn acc(&self) -> Acc {
        self.acc
    }

    pub fn id(&self) -> Id {
        self.acc.id()
    }

    pub fn is_initialized(&self) -> bool {
        self.inner.is_some()
    }

    pub fn as_ref(&self) -> Option<&Account<T>> {
        self.inner.as_ref()
    }

    pub fn as_mut(&mut self) -> Option<&mut Account<T>> {
        self.inner.as_mut()
    }

    /// Initializes the account as a PDA if not already initialized, returning a mutable reference to it.
    pub fn init(&mut self, seeds: &[&[u8]], data: T) -> Result<&mut Account<T>> {
        require!(self.inner.is_none(), Error::ALREADY_INITIALIZED);
        let a = Account::create(self.acc, seeds, data)?;
        self.inner = Some(a);
        Ok(self.inner.as_mut().unwrap())
    }
}

impl FromAcc for Signer {
    unsafe fn load_into(_: &Ctx, acc: Acc, dst: *mut Self) -> Result {
        require!(acc.is_signer(), Error::MISSING_SIGNER);
        // SAFETY: guaranteed by the caller.
        unsafe { dst.write(Signer(acc)) };
        Ok(())
    }
    fn acc(&self) -> Acc {
        self.0
    }
}

impl FromAcc for Program {
    unsafe fn load_into(_: &Ctx, acc: Acc, dst: *mut Self) -> Result {
        require!(acc.is_program(), Error::WRONG_ACCOUNT);
        // SAFETY: guaranteed by the caller.
        unsafe { dst.write(Program(acc)) };
        Ok(())
    }
    fn acc(&self) -> Acc {
        self.0
    }
}

impl<T: State> FromAcc for MaybeAccount<T> {
    const STATE: Option<crate::idl::StateSpec> = Some(T::SPEC);
    unsafe fn load_into(ctx: &Ctx, acc: Acc, dst: *mut Self) -> Result {
        let inner = Account::try_load(ctx, acc)?;
        // SAFETY: guaranteed by the caller.
        unsafe { dst.write(MaybeAccount { acc, inner }) };
        Ok(())
    }
    fn acc(&self) -> Acc {
        self.acc
    }
}

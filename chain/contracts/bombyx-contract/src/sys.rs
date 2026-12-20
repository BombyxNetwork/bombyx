//! Host function imports (module `bombyx`; signatures match the host function table of the executor `bombyx-vm` one to one).
//!
//! Pointers are linear memory offsets (i32 on wasm32). Out-of-bounds access, permission violations and exceeded limits make the host trap, failing the whole call.
//! Normally used through [`crate::Ctx`] and [`crate::Acc`] rather than called directly.

macro_rules! host_fns {
    ($( $(#[$m:meta])* pub fn $name:ident($($a:ident: $t:ty),*) $(-> $r:ty)?; )*) => {
        #[cfg(target_arch = "wasm32")]
        #[link(wasm_import_module = "bombyx")]
        unsafe extern "C" {
            $( $(#[$m])* pub fn $name($($a: $t),*) $(-> $r)?; )*
        }

        $(
            /// Outside the VM there is no host: calling this panics.
            ///
            /// # Safety
            /// Never sound to call outside the VM.
            $(#[$m])*
            #[cfg(not(target_arch = "wasm32"))]
            #[allow(unused_variables)]
            pub unsafe fn $name($($a: $t),*) $(-> $r)? {
                panic!(concat!("`", stringify!($name), "` is a host function and only runs inside the Bombyx VM"))
            }
        )*
    };
}

host_fns! {
    pub fn input_len() -> i32;
    pub fn input_read(dst: *mut u8);
    pub fn program_id(dst: *mut u8);
    pub fn account_count() -> i32;
    pub fn account_id(i: i32, dst: *mut u8);
    pub fn account_owner(i: i32, dst: *mut u8);
    /// bit0 exists, bit1 writable in this frame, bit2 program account, bit3 signer.
    pub fn account_flags(i: i32) -> i32;
    pub fn account_balance(i: i32) -> i64;
    pub fn account_len(i: i32) -> i32;
    pub fn account_read(i: i32, off: i32, dst: *mut u8, len: i32);
    pub fn account_write(i: i32, off: i32, src: *const u8, len: i32);
    pub fn account_resize(i: i32, new_len: i32);
    pub fn transfer(from: i32, to: i32, amount: i64);
    pub fn withdraw(from: i32, addr: *const u8, amount: i64);
    pub fn pda_create(i: i32, seeds: *const u8, seeds_len: i32, space: i32);
    pub fn pda_derive(program: *const u8, seeds: *const u8, seeds_len: i32, dst: *mut u8);
    pub fn signer_count() -> i32;
    pub fn signer(k: i32, dst: *mut u8);
    pub fn block_height() -> i64;
    pub fn mining_height() -> i64;
    pub fn block_time() -> i64;
    pub fn sha384(domain: *const u8, domain_len: i32, src: *const u8, len: i32, dst: *mut u8);
    pub fn verify_mldsa(pk: *const u8, msg: *const u8, sig: *const u8) -> i32;
    pub fn log(src: *const u8, len: i32);
    pub fn set_return(src: *const u8, len: i32);
    pub fn return_len() -> i32;
    pub fn return_read(dst: *mut u8);
    pub fn abort(code: i32) -> !;
    pub fn invoke(program: i32, metas: *const u8, n: i32, data: *const u8, data_len: i32, seeds: *const u8, seeds_len: i32);
}

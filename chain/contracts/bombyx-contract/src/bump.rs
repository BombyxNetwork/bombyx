//! Grow-only bump allocator (feature `alloc`).
//!
//! Each call runs in a fresh instance whose memory is discarded when the call ends, so nothing is reclaimed: `dealloc` is a no-op
//! and `realloc` uses the default "allocate a new block + copy". The heap starts at the end of linear memory at instantiation and
//! grows with `memory.grow` on demand, never overlapping the data segments or stack; once the memory limit (4 MiB in the executor) is exhausted, allocation fails → `handle_alloc_error` → panic → abort.
//! `memory.grow` consumes fuel, so heavy allocation is charged in fuel as usual.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

const PAGE: usize = 65_536;

pub struct Bump {
    /// (next free address, end of owned memory); 0 means not yet initialized.
    st: UnsafeCell<(usize, usize)>,
}

// SAFETY: contract execution is single-threaded (wasm32v1-none has no threads).
unsafe impl Sync for Bump {}

impl Bump {
    pub const fn new() -> Self {
        Self { st: UnsafeCell::new((0, 0)) }
    }
}

impl Default for Bump {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_arch = "wasm32")]
fn grow(pages: usize) -> Option<()> {
    (core::arch::wasm32::memory_grow(0, pages) != usize::MAX).then_some(())
}

#[cfg(target_arch = "wasm32")]
fn memory_end() -> usize {
    core::arch::wasm32::memory_size(0) * PAGE
}

#[cfg(not(target_arch = "wasm32"))]
static mut HOST_HEAP: [u8; 4 * PAGE] = [0; 4 * PAGE];
#[cfg(not(target_arch = "wasm32"))]
static mut HOST_USED: usize = 0;

#[cfg(not(target_arch = "wasm32"))]
fn grow(pages: usize) -> Option<()> {
    // SAFETY: used single-threaded in tests.
    unsafe {
        let n = HOST_USED.checked_add(pages)?;
        (n <= 4).then(|| HOST_USED = n)
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn memory_end() -> usize {
    // SAFETY: only takes the address.
    unsafe { core::ptr::addr_of!(HOST_HEAP) as usize + HOST_USED * PAGE }
}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: single-threaded; `st` is only read and written here.
        let st = unsafe { &mut *self.st.get() };
        if st.1 == 0 {
            let end = memory_end();
            *st = (end, end);
        }
        let Some(start) = st.0.checked_add(l.align() - 1).map(|x| x & !(l.align() - 1)) else { return core::ptr::null_mut() };
        let Some(end) = start.checked_add(l.size()) else { return core::ptr::null_mut() };
        if end > st.1 {
            let pages = (end - st.1).div_ceil(PAGE);
            if grow(pages).is_none() {
                return core::ptr::null_mut();
            }
            st.1 += pages * PAGE;
        }
        st.0 = end;
        start as *mut u8
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOC: Bump = Bump::new();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bump_aligns_grows_and_fails_cleanly() {
        let b = Bump::new();
        // SAFETY: the test only compares the returned pointers as addresses.
        unsafe {
            let a = b.alloc(Layout::from_size_align(3, 1).unwrap()) as usize;
            let c = b.alloc(Layout::from_size_align(8, 8).unwrap()) as usize;
            assert!(a != 0 && c.is_multiple_of(8) && c >= a + 3 && c < a + 3 + 8);
            let big = b.alloc(Layout::from_size_align(PAGE + 1, 16).unwrap()) as usize;
            assert!(big != 0 && big.is_multiple_of(16) && big >= c + 8);
            assert!(b.alloc(Layout::from_size_align(8 * PAGE, 1).unwrap()).is_null());
            let d = b.alloc(Layout::from_size_align(1, 1).unwrap()) as usize;
            assert_eq!(d, big + PAGE + 1);
        }
    }
}

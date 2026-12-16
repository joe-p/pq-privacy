//! Minimal C runtime for the C libraries linked into the SGX enclave.
//!
//! ProveKit decodes `.pkv` / `.np` files with `zstd` and `xz2`, which wrap the C
//! libraries zstd and liblzma. Fortanix EDP has no libc: its `std` only exports
//! `__rust_c_alloc` / `__rust_c_dealloc`, so linking the enclave fails with
//! undefined `malloc`, `free`, `pthread_*`, ... symbols. This module provides
//! exactly the symbols those libraries reference (found by linking the enclave
//! with `rust-lld`), and nothing more.
//!
//! * The allocator functions are real implementations on top of Rust's global
//!   allocator.
//! * Everything else is only referenced from code the enclave never runs:
//!   liblzma's multi-threaded *encoder* (`mythread.h`) and zstd's dictionary
//!   builder (`clock`). The enclave only decompresses. These stubs therefore
//!   implement a single-threaded world: `pthread_create` always fails, so no
//!   second C thread can exist, mutexes have nothing to exclude and condition
//!   variables have nobody to wait for. A wait would block forever, so it
//!   aborts instead.
//!
//! The allocator logic is compiled on every target so it can be unit tested on
//! the host; the `#[no_mangle]` exports only exist in the SGX build, where they
//! cannot clash with the platform libc.

#![cfg_attr(not(target_env = "sgx"), allow(dead_code))]

use std::alloc::{self, Layout};
use std::ffi::c_void;
use std::ptr;

/// `alignof(max_align_t)` on x86_64: every `malloc` result must satisfy it.
const ALIGN: usize = 16;
/// Bytes reserved before each allocation to remember its total size, which
/// `free` and `realloc` need to rebuild the `Layout`. A full `ALIGN` keeps the
/// returned pointer aligned.
const HEADER: usize = ALIGN;

fn layout_for(size: usize) -> Option<Layout> {
    let total = size.checked_add(HEADER)?;
    Layout::from_size_align(total, ALIGN).ok()
}

/// # Safety
/// The result must only be released with [`c_free`] or resized with [`c_realloc`].
unsafe fn allocate(size: usize, zeroed: bool) -> *mut c_void {
    let Some(layout) = layout_for(size) else {
        return ptr::null_mut();
    };
    let base = if zeroed {
        alloc::alloc_zeroed(layout)
    } else {
        alloc::alloc(layout)
    };
    if base.is_null() {
        return ptr::null_mut();
    }
    base.cast::<usize>().write(layout.size());
    base.add(HEADER).cast()
}

/// Recovers the base pointer and layout of a live allocation from [`allocate`].
unsafe fn allocation(ptr: *mut c_void) -> (*mut u8, Layout) {
    let base = ptr.cast::<u8>().sub(HEADER);
    let total = base.cast::<usize>().read();
    (base, Layout::from_size_align_unchecked(total, ALIGN))
}

pub unsafe fn c_malloc(size: usize) -> *mut c_void {
    allocate(size, false)
}

pub unsafe fn c_calloc(count: usize, size: usize) -> *mut c_void {
    match count.checked_mul(size) {
        Some(total) => allocate(total, true),
        None => ptr::null_mut(),
    }
}

pub unsafe fn c_free(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    let (base, layout) = allocation(ptr);
    alloc::dealloc(base, layout);
}

/// Follows glibc: a null pointer behaves like `malloc`, and size zero frees the
/// block and returns null. On failure the original block is left untouched.
pub unsafe fn c_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    if ptr.is_null() {
        return c_malloc(size);
    }
    if size == 0 {
        c_free(ptr);
        return ptr::null_mut();
    }
    let Some(new_layout) = layout_for(size) else {
        return ptr::null_mut();
    };
    let (base, layout) = allocation(ptr);
    let base = alloc::realloc(base, layout, new_layout.size());
    if base.is_null() {
        return ptr::null_mut();
    }
    base.cast::<usize>().write(new_layout.size());
    base.add(HEADER).cast()
}

#[cfg(target_env = "sgx")]
mod exports {
    use super::*;
    use std::ffi::{c_int, c_long};
    use std::time::{SystemTime, UNIX_EPOCH};

    // errno values of x86_64 Linux: the C code is compiled against glibc headers.
    const ESRCH: c_int = 3;
    const EAGAIN: c_int = 11;

    #[no_mangle]
    pub unsafe extern "C" fn malloc(size: usize) -> *mut c_void {
        c_malloc(size)
    }

    #[no_mangle]
    pub unsafe extern "C" fn calloc(count: usize, size: usize) -> *mut c_void {
        c_calloc(count, size)
    }

    #[no_mangle]
    pub unsafe extern "C" fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
        c_realloc(ptr, size)
    }

    #[no_mangle]
    pub unsafe extern "C" fn free(ptr: *mut c_void) {
        c_free(ptr)
    }

    // ---- Threads: never available to C code (see the module docs) ----

    #[no_mangle]
    pub extern "C" fn pthread_create(
        _thread: *mut c_void,
        _attr: *const c_void,
        _start: *const c_void,
        _arg: *mut c_void,
    ) -> c_int {
        EAGAIN
    }

    /// No thread was ever created, so there is nothing to join.
    #[no_mangle]
    pub extern "C" fn pthread_join(_thread: usize, _retval: *mut *mut c_void) -> c_int {
        ESRCH
    }

    #[no_mangle]
    pub extern "C" fn pthread_mutex_init(_mutex: *mut c_void, _attr: *const c_void) -> c_int {
        0
    }

    #[no_mangle]
    pub extern "C" fn pthread_mutex_destroy(_mutex: *mut c_void) -> c_int {
        0
    }

    #[no_mangle]
    pub extern "C" fn pthread_mutex_lock(_mutex: *mut c_void) -> c_int {
        0
    }

    #[no_mangle]
    pub extern "C" fn pthread_mutex_unlock(_mutex: *mut c_void) -> c_int {
        0
    }

    #[no_mangle]
    pub extern "C" fn pthread_cond_init(_cond: *mut c_void, _attr: *const c_void) -> c_int {
        0
    }

    #[no_mangle]
    pub extern "C" fn pthread_cond_destroy(_cond: *mut c_void) -> c_int {
        0
    }

    #[no_mangle]
    pub extern "C" fn pthread_cond_signal(_cond: *mut c_void) -> c_int {
        0
    }

    /// With no other C thread nothing can signal, so waiting would hang forever.
    #[no_mangle]
    pub extern "C" fn pthread_cond_wait(_cond: *mut c_void, _mutex: *mut c_void) -> c_int {
        std::process::abort()
    }

    #[no_mangle]
    pub extern "C" fn pthread_cond_timedwait(
        _cond: *mut c_void,
        _mutex: *mut c_void,
        _abstime: *const c_void,
    ) -> c_int {
        std::process::abort()
    }

    /// There are no signals inside an enclave.
    #[no_mangle]
    pub extern "C" fn pthread_sigmask(_how: c_int, _set: *const c_void, _old: *mut c_void) -> c_int {
        0
    }

    #[no_mangle]
    pub extern "C" fn sigfillset(_set: *mut c_void) -> c_int {
        0
    }

    // ---- Time ----

    /// `struct timeval` on x86_64 Linux.
    #[repr(C)]
    pub struct Timeval {
        tv_sec: i64,
        tv_usec: i64,
    }

    /// Host-provided (untrusted) wall-clock time. liblzma only uses it to build
    /// `pthread_cond_timedwait` deadlines, which are unreachable here.
    #[no_mangle]
    pub unsafe extern "C" fn gettimeofday(tv: *mut Timeval, _tz: *mut c_void) -> c_int {
        if !tv.is_null() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            tv.write(Timeval {
                tv_sec: now.as_secs() as i64,
                tv_usec: now.subsec_micros() as i64,
            });
        }
        0
    }

    /// `(clock_t)-1`: processor time is unavailable. Only zstd's dictionary
    /// builder calls this, for progress output.
    #[no_mangle]
    pub extern "C" fn clock() -> c_long {
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malloc_is_aligned_and_usable() {
        unsafe {
            for size in [0, 1, 15, 16, 17, 4096, 1 << 20] {
                let p = c_malloc(size).cast::<u8>();
                assert!(!p.is_null());
                assert_eq!(p as usize % ALIGN, 0, "size {size} misaligned");
                ptr::write_bytes(p, 0xA5, size);
                c_free(p.cast());
            }
        }
    }

    #[test]
    fn calloc_zeroes_and_rejects_overflow() {
        unsafe {
            let p = c_calloc(100, 8).cast::<u8>();
            assert!(std::slice::from_raw_parts(p, 800).iter().all(|&b| b == 0));
            c_free(p.cast());

            assert!(c_calloc(usize::MAX, 2).is_null());
            assert!(c_malloc(usize::MAX).is_null());
        }
    }

    #[test]
    fn realloc_preserves_contents_and_follows_glibc_edge_cases() {
        unsafe {
            let p = c_realloc(ptr::null_mut(), 16).cast::<u8>();
            assert!(!p.is_null(), "realloc(NULL, n) acts like malloc");
            for i in 0..16 {
                p.add(i).write(i as u8);
            }

            let grown = c_realloc(p.cast(), 1 << 16).cast::<u8>();
            assert_eq!(grown as usize % ALIGN, 0);
            let kept: Vec<u8> = (0..16).map(|i| grown.add(i).read()).collect();
            assert_eq!(kept, (0..16).collect::<Vec<u8>>());

            let shrunk = c_realloc(grown.cast(), 8).cast::<u8>();
            assert_eq!(shrunk.add(7).read(), 7);

            assert!(
                c_realloc(shrunk.cast(), usize::MAX).is_null(),
                "an impossible size fails and keeps the block"
            );
            assert_eq!(shrunk.add(7).read(), 7);

            assert!(c_realloc(shrunk.cast(), 0).is_null(), "realloc(p, 0) frees");
            c_free(ptr::null_mut());
        }
    }
}

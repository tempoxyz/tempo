//! Binary entrypoint for the Tempo node.

/// Non-inlined wrapper around mailloc: inlining its fast paths into the tempo binary
/// crashes rustc 1.100's LLVM (InstCombine SIGSEGV) under the profiling profile.
use core::alloc::GlobalAlloc as _;

struct NoInlineMailloc(commonware_allocator::mailloc::Mailloc);

unsafe impl core::alloc::GlobalAlloc for NoInlineMailloc {
    #[inline(never)]
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        unsafe { self.0.alloc(layout) }
    }
    #[inline(never)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        unsafe { self.0.dealloc(ptr, layout) }
    }
    #[inline(never)]
    unsafe fn alloc_zeroed(&self, layout: core::alloc::Layout) -> *mut u8 {
        unsafe { self.0.alloc_zeroed(layout) }
    }
    #[inline(never)]
    unsafe fn realloc(&self, ptr: *mut u8, layout: core::alloc::Layout, new_size: usize) -> *mut u8 {
        unsafe { self.0.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: NoInlineMailloc = NoInlineMailloc(commonware_allocator::mailloc::Mailloc::new());

/// Compile-time jemalloc configuration for heap profiling.
///
/// tikv-jemallocator uses prefixed symbols, so the runtime `MALLOC_CONF` env var is ignored.
/// This exported symbol is read by jemalloc at init time to enable profiling unconditionally
/// when the `jemalloc-prof` feature is active.
///
/// See <https://github.com/jemalloc/jemalloc/wiki/Getting-Started>
#[cfg(all(feature = "jemalloc-prof", unix))]
#[unsafe(export_name = "_rjem_malloc_conf")]
static MALLOC_CONF: &[u8] = b"prof:true,prof_active:true,lg_prof_sample:19\0";

fn main() -> eyre::Result<()> {
    eprintln!("allocator benchmark: commonware mailloc c3b128b5 (defaults, non-inlined wrapper)");
    tempo::tempo_main()
}

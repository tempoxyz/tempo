//! Binary entrypoint for the Tempo node.

#[global_allocator]
static ALLOC: commonware_allocator::mailloc::Mailloc = commonware_allocator::mailloc::Mailloc::new();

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
    eprintln!("allocator benchmark: commonware mailloc c3b128b5 (defaults)");
    tempo::tempo_main()
}

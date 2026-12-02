//! Tempo Zone L2 Node.
#![cfg_attr(not(test), warn(unused_crate_dependencies))]

// Links Antithesis's coverage runtime shim into binaries built with its sancov flags.
#[cfg(all(target_os = "linux", feature = "antithesis-coverage"))]
use antithesis_instrumentation as _;

#[path = "../../tempo/src/cpu.rs"]
#[allow(unreachable_pub)]
mod cpu;
mod defaults;

use zone_node::cli::ZoneCli;

#[global_allocator]
static ALLOC: reth_cli_util::allocator::Allocator = reth_cli_util::allocator::new_allocator();

fn main() {
    cpu::ensure_cpu_features();

    #[cfg(feature = "fuzz")]
    antithesis_sdk::antithesis_init();
    reth_cli_util::sigsegv_handler::install();

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install rustls CryptoProvider");

    if std::env::var_os("RUST_BACKTRACE").is_none() {
        unsafe { std::env::set_var("RUST_BACKTRACE", "1") };
    }

    zone_node::init_version_metadata(zone_node::zone_version_metadata!());
    defaults::init_defaults();

    if let Err(err) = ZoneCli::parse().run() {
        eprintln!("Error: {err:?}");
        std::process::exit(1);
    }
}

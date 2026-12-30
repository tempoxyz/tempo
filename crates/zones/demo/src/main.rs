//! `tempo-zone-demo`: the local demo of TIP-1126.

use std::process::ExitCode;

use clap::Parser as _;
use eyre::Result;
use zone_demo::app::{Options, run};

#[tokio::main]
async fn main() -> Result<ExitCode> {
    run(Options::parse()).await
}

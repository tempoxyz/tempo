//! `tempo corpus`: capture an archive range into an object-store corpus and replay it.

use alloy_consensus::BlockHeader as _;
use clap::{Parser, Subcommand};
use eyre::WrapErr as _;
use reth_cli::chainspec::ChainSpecParser;
use reth_cli_commands::common::{AccessRights, Environment, EnvironmentArgs};
use reth_cli_util::cancellation::CancellationToken;
use reth_ethereum::tasks::Runtime;
use reth_primitives_traits::RecoveredBlock;
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tempo_chainspec::{
    hardfork::TempoHardfork,
    spec::{TempoChainSpec, TempoChainSpecParser},
};
use tempo_corpus::{
    cli::{FillOptions, GcCommand, ReplayOptions},
    exec::{
        block::Executed,
        fill, replay,
        shadow::{ReplayOutcome, ShadowReplayer},
        widen, workers,
    },
    store::Store,
    types::Input,
};
use tempo_evm::{TempoEvmConfig, consensus::TempoConsensus};
use tempo_node::node::TempoNode;
use tempo_primitives::Block;
use tracing::{info, warn};

/// Historical execution corpus commands.
#[derive(Debug, Subcommand)]
pub enum CorpusCommand {
    /// Capture archive blocks into `--corpus s3://bucket/prefix`, appending to an existing corpus.
    Fill(Box<FillCommand>),
    /// Replay a corpus range without opening a database.
    Replay(ReplayCommand),
    /// Delete the superseded checkpoints and unreferenced files of a complete corpus.
    Gc(GcCommand),
    /// Read the extra pre-state inputs derived from corpus blocks need from an archive datadir.
    Widen(Box<WidenCommand>),
}

impl CorpusCommand {
    pub(crate) async fn execute(self, runtime: Runtime) -> eyre::Result<()> {
        match self {
            Self::Fill(cmd) => cmd.execute(runtime).await,
            Self::Replay(cmd) => cmd.execute().await,
            Self::Gc(cmd) => cmd.execute().await,
            Self::Widen(cmd) => cmd.execute(runtime).await,
        }
    }
}

fn components(chain: Arc<TempoChainSpec>) -> (TempoEvmConfig, TempoConsensus) {
    (
        TempoEvmConfig::new(chain.clone()),
        TempoConsensus::new(chain),
    )
}

/// Capture archive blocks from an archive datadir up to a pinned exclusive end, appending
/// after the blocks a corpus already published.
#[derive(Debug, Parser)]
pub struct FillCommand {
    #[command(flatten)]
    env: EnvironmentArgs<TempoChainSpecParser>,
    #[command(flatten)]
    options: FillOptions,
}

impl FillCommand {
    async fn execute(self, runtime: Runtime) -> eyre::Result<()> {
        let store = self.options.store().await?;
        let Environment {
            provider_factory, ..
        } = self.env.init::<TempoNode>(AccessRights::RO, runtime)?;
        let (config, consensus) = components(self.env.chain.clone());
        let args = self.options.args();
        let cancellation = CancellationToken::new();
        let _guard = cancellation.drop_guard();
        let handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            fill::fill(
                provider_factory,
                store,
                &config,
                &consensus,
                args,
                &cancellation,
                handle,
            )
        })
        .await?
    }
}

/// Run inputs derived from corpus blocks on each block's pre-state and store the archive's values
/// of the keys they read that it does not hold, next to the corpus.
#[derive(Debug, Parser)]
pub struct WidenCommand {
    #[command(flatten)]
    env: EnvironmentArgs<TempoChainSpecParser>,
    /// Corpus s3://bucket/prefix or file:///directory.
    #[arg(long)]
    corpus: String,
    /// Optional S3-compatible endpoint. Credentials come from AWS env vars, web identity, ECS or IMDS.
    #[arg(long)]
    s3_endpoint: Option<String>,
    /// Directory of harness inputs, `<block>/<name>.bin`, each derived from that corpus block.
    #[arg(long)]
    inputs: PathBuf,
    /// Most rounds of running a block's inputs and reading the keys they missed.
    #[arg(long, default_value = "16")]
    rounds: usize,
    /// Worker threads; defaults to the available parallelism.
    #[arg(long)]
    workers: Option<usize>,
}

impl WidenCommand {
    async fn execute(self, runtime: Runtime) -> eyre::Result<()> {
        let store = Store::open(&self.corpus, self.s3_endpoint.as_deref()).await?;
        let Environment {
            provider_factory, ..
        } = self.env.init::<TempoNode>(AccessRights::RO, runtime)?;
        let args = widen::WidenArgs {
            inputs: self.inputs,
            rounds: self.rounds,
            workers: workers(self.workers),
        };
        tokio::task::spawn_blocking(move || widen::widen(provider_factory, store, args)).await?
    }
}

/// Replay a published corpus range.
#[derive(Debug, Parser)]
pub struct ReplayCommand {
    /// The chain the corpus was captured from.
    #[arg(long, value_name = "CHAIN_OR_PATH", default_value = "mainnet", value_parser = TempoChainSpecParser::parser())]
    chain: Arc<TempoChainSpec>,
    #[command(flatten)]
    options: ReplayOptions,
    /// Also replay each verified block under this candidate hardfork and compare the results.
    #[arg(long, value_name = "HARDFORK", conflicts_with = "tx_from")]
    shadow: Option<TempoHardfork>,
    /// Exit unsuccessfully on unexplained shadow findings or inconclusive comparisons.
    #[arg(long, requires = "shadow")]
    fail_on_findings: bool,
}

impl ReplayCommand {
    async fn execute(self) -> eyre::Result<()> {
        let (store, catalog) = self.options.open().await?;
        let request = self.options.request();
        let (config, consensus) = components(self.chain);
        let shadow = self
            .shadow
            .map(|hardfork| {
                eyre::Ok(Shadow {
                    replayer: ShadowReplayer::new(config.clone(), hardfork)?,
                    counts: Default::default(),
                })
            })
            .transpose()?;
        let cancellation = CancellationToken::new();
        let _guard = cancellation.drop_guard();
        tokio::task::spawn_blocking(move || {
            let on_block =
                |input: &Arc<Input>, block: &RecoveredBlock<Block>, executed: &Executed| {
                    shadow
                        .as_ref()
                        .map_or(Ok(()), |shadow| shadow.replay(input, block, executed))
                };
            replay::run_request(
                store,
                catalog,
                config,
                consensus,
                request,
                cancellation,
                on_block,
            )?;
            shadow.map_or(Ok(()), |shadow| shadow.finish(self.fail_on_findings))
        })
        .await?
    }
}

/// Shadow replays verified corpus blocks under a candidate hardfork and counts their outcomes.
struct Shadow {
    replayer: ShadowReplayer,
    /// Blocks matched, expected, inconclusive, with findings and skipped.
    counts: [AtomicU64; 5],
}

impl Shadow {
    fn replay(
        &self,
        input: &Arc<Input>,
        block: &RecoveredBlock<Block>,
        executed: &Executed,
    ) -> eyre::Result<()> {
        let outcome = self
            .replayer
            .replay(input, block, executed)
            .wrap_err_with(|| format!("shadow replay failed at block {}", block.number()))?;
        let index = match outcome {
            Some(ReplayOutcome::Match) => 0,
            Some(ReplayOutcome::Expected) => 1,
            Some(ReplayOutcome::Inconclusive) => 2,
            Some(ReplayOutcome::Findings) => 3,
            None => 4,
        };
        self.counts[index].fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn finish(self, fail_on_findings: bool) -> eyre::Result<()> {
        let [matched, expected, inconclusive, findings, skipped] =
            self.counts.map(AtomicU64::into_inner);
        info!(
            blocks = matched + expected + inconclusive + findings + skipped,
            hardfork = %self.replayer.shadow_hardfork(),
            matched,
            expected,
            inconclusive,
            findings,
            skipped,
            "Corpus shadow replay completed"
        );
        if skipped > 0 {
            warn!(
                skipped,
                "Skipped blocks where the candidate hardfork was already canonical"
            );
        }
        if fail_on_findings && (findings > 0 || inconclusive > 0) {
            eyre::bail!(
                "corpus shadow replay needs review: {findings} blocks with unexplained differences, {inconclusive} inconclusive blocks"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn shadow_replay_requires_block_replay() {
        let parse = |args: &[&str]| {
            ReplayCommand::try_parse_from([&["replay", "--corpus", "s3://corpus"], args].concat())
        };
        let cmd = parse(&["--shadow", "T14", "--fail-on-findings"]).unwrap();
        assert_eq!(
            (cmd.shadow, cmd.fail_on_findings),
            (Some(TempoHardfork::T14), true)
        );
        assert_eq!(
            parse(&["--fail-on-findings"]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            parse(&["--shadow", "T14", "--tx-from", "0", "--tx-to", "1"])
                .unwrap_err()
                .kind(),
            ErrorKind::ArgumentConflict
        );
    }
}

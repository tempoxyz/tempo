//! `tempo corpus`: capture an archive range into an object-store corpus and replay it.

use alloy_consensus::BlockHeader as _;
use clap::{Parser, Subcommand};
use eyre::WrapErr as _;
use reth_cli::chainspec::ChainSpecParser;
use reth_cli_commands::common::{AccessRights, Environment, EnvironmentArgs};
use reth_cli_util::cancellation::CancellationToken;
use reth_ethereum::tasks::Runtime;
use reth_primitives_traits::RecoveredBlock;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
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
    },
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
}

impl CorpusCommand {
    pub(crate) async fn execute(self, runtime: Runtime) -> eyre::Result<()> {
        match self {
            Self::Fill(cmd) => cmd.execute(runtime).await,
            Self::Replay(cmd) => cmd.execute().await,
            Self::Gc(cmd) => cmd.execute().await,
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
    #[cfg(feature = "custom-pcrs")]
    #[command(flatten)]
    custom_pcrs: crate::cli::CustomPcrsArgs,
}

impl FillCommand {
    async fn execute(self, runtime: Runtime) -> eyre::Result<()> {
        #[cfg(feature = "custom-pcrs")]
        self.custom_pcrs
            .install(reth_ethereum::chainspec::EthChainSpec::chain_id(
                &*self.env.chain,
            ))?;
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
    #[cfg(feature = "custom-pcrs")]
    #[command(flatten)]
    custom_pcrs: crate::cli::CustomPcrsArgs,
}

impl ReplayCommand {
    async fn execute(self) -> eyre::Result<()> {
        #[cfg(feature = "custom-pcrs")]
        self.custom_pcrs
            .install(reth_ethereum::chainspec::EthChainSpec::chain_id(
                &*self.chain,
            ))?;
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

    #[cfg(feature = "custom-pcrs")]
    #[test]
    fn corpus_commands_accept_custom_pcrs() {
        let pcrs = ["11".repeat(48), "22".repeat(48), "33".repeat(48)].join(",");
        let flag = ["--zone-verifier.custom-pcrs", pcrs.as_str()];
        let replay = ReplayCommand::try_parse_from(
            [&["replay", "--corpus", "s3://corpus"], flag.as_slice()].concat(),
        )
        .unwrap();
        let expected = Some(pcrs.parse().unwrap());
        assert_eq!(replay.custom_pcrs.custom_pcrs, expected);
        let fill = FillCommand::try_parse_from(
            [&["fill", "--corpus", "s3://corpus"], flag.as_slice()].concat(),
        )
        .unwrap();
        assert_eq!(fill.custom_pcrs.custom_pcrs, expected);

        // Validation runs before the policy is installed, so this leaves the process-wide
        // policy unset.
        assert_eq!(
            replay
                .custom_pcrs
                .install(reth_ethereum::chainspec::EthChainSpec::chain_id(
                    &*tempo_chainspec::spec::PRESTO
                ))
                .unwrap_err()
                .downcast_ref::<tempo_precompiles::zone_verifier::PolicyError>(),
            Some(
                &tempo_precompiles::zone_verifier::PolicyError::CustomPolicyNotAllowed(
                    reth_ethereum::chainspec::EthChainSpec::chain_id(
                        &*tempo_chainspec::spec::PRESTO
                    )
                )
            )
        );
    }
}

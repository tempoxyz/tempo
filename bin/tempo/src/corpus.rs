//! `tempo corpus`: capture an archive range into an object-store corpus and replay it.

use alloy_consensus::BlockHeader as _;
use alloy_primitives::Address;
use clap::{Parser, Subcommand};
use eyre::{OptionExt as _, WrapErr as _};
use reth_cli::chainspec::ChainSpecParser;
use reth_cli_commands::common::{AccessRights, Environment, EnvironmentArgs};
use reth_cli_util::cancellation::CancellationToken;
use reth_ethereum::tasks::Runtime;
use reth_primitives_traits::RecoveredBlock;
use std::{
    collections::BTreeMap,
    num::NonZeroU64,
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
    },
    types::{Info, Input},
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
    /// Scan the most recent N published blocks, or the whole corpus if it is shorter.
    #[arg(long, requires = "shadow", conflicts_with_all = ["blocks", "from", "to"])]
    shadow_last: Option<NonZeroU64>,
    /// Only shadow blocks whose canonical account witness includes one of these addresses.
    #[arg(long, requires = "shadow", value_delimiter = ',')]
    shadow_contract: Vec<Address>,
    /// Write aggregate and per-contract shadow counts to this JSON file after replay.
    #[arg(long, requires = "shadow")]
    shadow_report: Option<PathBuf>,
    /// Exit unsuccessfully on unexplained shadow findings or inconclusive comparisons.
    #[arg(long, requires = "shadow")]
    fail_on_findings: bool,
}

impl ReplayCommand {
    fn request(&self, start: u64, end: u64) -> eyre::Result<replay::Request> {
        let mut request = self.options.request();
        if let Some(last) = self.shadow_last {
            let available = end.checked_sub(start).ok_or_eyre("invalid corpus range")?;
            let first = end
                .checked_sub(last.get().min(available))
                .ok_or_eyre("invalid shadow range")?;
            request.selection = replay::Selection::Range {
                from: Some(first),
                to: Some(end),
            };
        }
        Ok(request)
    }

    async fn execute(self) -> eyre::Result<()> {
        let (store, catalog) = self.options.open().await?;
        let request = self.request(catalog.context.start, catalog.cursor.next)?;
        let (config, consensus) = components(self.chain);
        let shadow = self
            .shadow
            .map(|hardfork| {
                eyre::Ok(Shadow {
                    replayer: ShadowReplayer::new(config.clone(), hardfork)?,
                    counts: Default::default(),
                    contracts: self
                        .shadow_contract
                        .into_iter()
                        .map(|address| (address, Counts::default()))
                        .collect(),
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
            shadow.map_or(Ok(()), |shadow| {
                shadow.finish(self.fail_on_findings, self.shadow_report)
            })
        })
        .await?
    }
}

/// Shadow replays verified corpus blocks under a candidate hardfork and counts their outcomes.
#[derive(serde::Serialize)]
struct Shadow {
    #[serde(skip)]
    replayer: ShadowReplayer,
    #[serde(rename = "blocks")]
    counts: Counts,
    contracts: BTreeMap<Address, Counts>,
}

#[derive(Default, serde::Serialize)]
struct Counts {
    matched: AtomicU64,
    expected: AtomicU64,
    inconclusive: AtomicU64,
    findings: AtomicU64,
    skipped: AtomicU64,
}

impl Counts {
    fn record(&self, outcome: Option<ReplayOutcome>) {
        let count = match outcome {
            Some(ReplayOutcome::Match) => &self.matched,
            Some(ReplayOutcome::Expected) => &self.expected,
            Some(ReplayOutcome::Inconclusive) => &self.inconclusive,
            Some(ReplayOutcome::Findings) => &self.findings,
            None => &self.skipped,
        };
        count.fetch_add(1, Ordering::Relaxed);
    }
}

impl Shadow {
    fn replay(
        &self,
        input: &Arc<Input>,
        block: &RecoveredBlock<Block>,
        executed: &Executed,
    ) -> eyre::Result<()> {
        let Some(touched) = self.select(&input.accounts) else {
            return Ok(());
        };
        let outcome = self
            .replayer
            .replay(input, block, executed)
            .wrap_err_with(|| format!("shadow replay failed at block {}", block.number()))?;
        self.record(block.number(), touched, outcome);
        Ok(())
    }

    fn select<'a>(
        &'a self,
        accounts: &'a BTreeMap<[u8; 20], Option<Info>>,
    ) -> Option<impl Iterator<Item = (&'a Address, &'a Counts)>> {
        let mut touched = self
            .contracts
            .iter()
            .filter(|(address, _)| accounts.contains_key(&address.into_array()))
            .peekable();
        (self.contracts.is_empty() || touched.peek().is_some()).then_some(touched)
    }

    fn record<'a>(
        &self,
        number: u64,
        touched: impl Iterator<Item = (&'a Address, &'a Counts)>,
        outcome: Option<ReplayOutcome>,
    ) {
        self.counts.record(outcome);
        for (address, counts) in touched {
            counts.record(outcome);
            if matches!(
                outcome,
                Some(ReplayOutcome::Findings | ReplayOutcome::Inconclusive)
            ) {
                warn!(target: "shadow_replay", block_number = number, %address, ?outcome, "Shadow block touched watched contract");
            }
        }
    }

    fn finish(self, fail_on_findings: bool, report: Option<PathBuf>) -> eyre::Result<()> {
        if let Some(path) = report {
            let json = serde_json::to_vec(&self).wrap_err("failed encoding shadow report")?;
            std::fs::write(&path, json)
                .wrap_err_with(|| format!("failed writing shadow report to {}", path.display()))?;
        }
        let matched = self.counts.matched.into_inner();
        let expected = self.counts.expected.into_inner();
        let inconclusive = self.counts.inconclusive.into_inner();
        let findings = self.counts.findings.into_inner();
        let skipped = self.counts.skipped.into_inner();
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
    use tempfile::NamedTempFile;
    use tempo_chainspec::spec::DEV;

    #[test]
    fn shadow_counts_a_shared_block_once_and_reports_each_contract() {
        let mut shadow = Shadow {
            replayer: ShadowReplayer::new(TempoEvmConfig::new(DEV.clone()), TempoHardfork::T14)
                .unwrap(),
            counts: Counts::default(),
            contracts: BTreeMap::new(),
        };
        let empty = BTreeMap::new();
        assert_eq!(shadow.select(&empty).unwrap().count(), 0);
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        shadow.contracts.insert(a, Counts::default());
        shadow.contracts.insert(b, Counts::default());
        assert!(shadow.select(&empty).is_none());
        let mut accounts = BTreeMap::from([(a.into_array(), None)]);
        shadow.record(
            1,
            shadow.select(&accounts).unwrap(),
            Some(ReplayOutcome::Inconclusive),
        );
        accounts.insert(b.into_array(), None);
        shadow.record(
            2,
            shadow.select(&accounts).unwrap(),
            Some(ReplayOutcome::Findings),
        );
        let report = NamedTempFile::new().unwrap();
        let err = shadow
            .finish(true, Some(report.path().to_owned()))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "corpus shadow replay needs review: 1 blocks with unexplained differences, 1 inconclusive blocks"
        );
        let json: serde_json::Value = serde_json::from_reader(report).unwrap();
        assert_eq!(json["blocks"]["findings"], 1);
        assert_eq!(json["contracts"][format!("{a:#x}")], json["blocks"]);
        assert_eq!(json["contracts"][format!("{b:#x}")]["inconclusive"], 0);
        assert_eq!(json["contracts"][format!("{b:#x}")]["findings"], 1);
    }

    #[test]
    fn shadow_replay_requires_block_replay() {
        let parse = |args: &[&str]| {
            ReplayCommand::try_parse_from([&["replay", "--corpus", "s3://corpus"], args].concat())
        };
        assert_eq!(
            parse(&["--shadow-report", "out"]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            parse(&["--shadow", "T14", "--shadow-contract", "bad"])
                .unwrap_err()
                .kind(),
            ErrorKind::ValueValidation
        );
        let cmd = parse(&[
            "--shadow",
            "T14",
            "--shadow-last",
            "20",
            "--fail-on-findings",
        ])
        .unwrap();
        assert_eq!(
            cmd.request(1, 100).unwrap().selection,
            replay::Selection::Range {
                from: Some(80),
                to: Some(100)
            }
        );
        assert_eq!(
            cmd.request(95, 100).unwrap().selection,
            replay::Selection::Range {
                from: Some(95),
                to: Some(100)
            }
        );
        assert_eq!(
            cmd.request(100, 95).unwrap_err().to_string(),
            "invalid corpus range"
        );
        assert_eq!(
            parse(&["--shadow", "T14", "--shadow-last", "0"])
                .unwrap_err()
                .kind(),
            ErrorKind::ValueValidation
        );
        assert_eq!(
            parse(&["--shadow", "T14", "--shadow-last", "50", "--from", "1"])
                .unwrap_err()
                .kind(),
            ErrorKind::ArgumentConflict
        );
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

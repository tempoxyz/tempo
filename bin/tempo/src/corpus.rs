//! `tempo corpus`: capture an archive range into an object-store corpus and replay it.

use alloy_consensus::BlockHeader as _;
use alloy_primitives::Address;
use clap::{Parser, Subcommand};
use eyre::WrapErr as _;
use reth_cli::chainspec::ChainSpecParser;
use reth_cli_commands::common::{AccessRights, Environment, EnvironmentArgs};
use reth_cli_util::cancellation::CancellationToken;
use reth_ethereum::tasks::Runtime;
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
        fill, replay,
        shadow::{ReplayOutcome, ShadowReplayer},
    },
    types::Info,
};
use tempo_evm::{TempoEvmConfig, consensus::TempoConsensus};
use tempo_node::node::TempoNode;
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
    fn apply_shadow_window(&mut self, start: u64, end: u64) {
        if let Some(last) = self.shadow_last {
            // The catalog is validated on open. Omitted bounds use the published range.
            self.options.from = end.checked_sub(last.get()).filter(|&from| from >= start);
        }
    }

    async fn execute(mut self) -> eyre::Result<()> {
        let (store, catalog) = self.options.open().await?;
        self.apply_shadow_window(catalog.context.start, catalog.cursor.next);
        let request = self.options.request();
        let (config, consensus) = components(self.chain);
        let replayer = self
            .shadow
            .map(|fork| ShadowReplayer::new(config.clone(), fork))
            .transpose()?;
        let report = ShadowReport::new(self.shadow_contract);
        let cancellation = CancellationToken::new();
        let _guard = cancellation.drop_guard();
        tokio::task::spawn_blocking(move || {
            replay::run_request(
                store,
                catalog,
                config,
                consensus,
                request,
                cancellation,
                |input, block, executed| {
                    let Some(replayer) = &replayer else {
                        return Ok(());
                    };
                    report.replay(block.number(), &input.accounts, |watched| {
                        replayer.replay_watched(input, block, executed, watched)
                    })
                },
            )?;
            replayer.map_or(Ok(()), |replayer| {
                let fork = replayer.shadow_hardfork();
                report.finish(fork, self.fail_on_findings, self.shadow_report)
            })
        })
        .await?
    }
}

#[derive(Default, serde::Serialize)]
struct ShadowReport {
    blocks: Counts,
    contracts: BTreeMap<Address, Counts>,
}

impl ShadowReport {
    fn new(contracts: impl IntoIterator<Item = Address>) -> Self {
        let mut report = Self::default();
        for address in contracts {
            report.contracts.entry(address).or_default();
        }
        report
    }

    fn replay(
        &self,
        number: u64,
        accounts: &BTreeMap<[u8; 20], Option<Info>>,
        replay: impl FnOnce(
            &mut BTreeMap<Address, ReplayOutcome>,
        ) -> eyre::Result<Option<ReplayOutcome>>,
    ) -> eyre::Result<()> {
        let mut watched = BTreeMap::new();
        if accounts.len() < self.contracts.len() {
            for key in accounts.keys() {
                if self.contracts.contains_key(key) {
                    watched.insert(Address::from(*key), ReplayOutcome::Match);
                }
            }
        } else {
            for address in self.contracts.keys() {
                if accounts.contains_key(&address.into_array()) {
                    watched.insert(*address, ReplayOutcome::Match);
                }
            }
        }
        if !self.contracts.is_empty() && watched.is_empty() {
            return Ok(());
        }
        let outcome = replay(&mut watched)
            .wrap_err_with(|| format!("shadow replay failed at block {number}"))?;
        self.blocks.record(outcome);
        for (address, verdict) in watched {
            self.contracts[&address].record(outcome.map(|_| verdict));
        }
        Ok(())
    }

    fn finish(
        self,
        hardfork: TempoHardfork,
        fail_on_findings: bool,
        path: Option<PathBuf>,
    ) -> eyre::Result<()> {
        if let Some(path) = path {
            let json = serde_json::to_vec(&self).wrap_err("failed encoding shadow report")?;
            std::fs::write(&path, json)
                .wrap_err_with(|| format!("failed writing shadow report to {}", path.display()))?;
        }
        let matched = self.blocks.matched.into_inner();
        let expected = self.blocks.expected.into_inner();
        let inconclusive = self.blocks.inconclusive.into_inner();
        let findings = self.blocks.findings.into_inner();
        let skipped = self.blocks.skipped.into_inner();
        info!(
            blocks = matched + expected + inconclusive + findings + skipped,
            %hardfork,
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
        match outcome {
            Some(ReplayOutcome::Match) => &self.matched,
            Some(ReplayOutcome::Expected) => &self.expected,
            Some(ReplayOutcome::Inconclusive) => &self.inconclusive,
            Some(ReplayOutcome::Findings) => &self.findings,
            None => &self.skipped,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;
    use tempfile::NamedTempFile;
    use test_case::test_case;

    fn parse(args: &[&str]) -> Result<ReplayCommand, clap::Error> {
        ReplayCommand::try_parse_from(["replay", "--corpus", "s3://corpus"].iter().chain(args))
    }

    #[test]
    fn shadow_counts_a_shared_block_once_and_reports_each_contract() -> eyre::Result<()> {
        let mut accounts = BTreeMap::new();
        let unfiltered = ShadowReport::default();
        unfiltered.replay(1, &accounts, |_| Ok(None))?;
        assert_eq!(unfiltered.blocks.skipped.into_inner(), 1);

        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let c = Address::repeat_byte(3);
        let report = ShadowReport::new([a, b, a, c]);
        report.replay(0, &accounts, |_| unreachable!())?;
        accounts.insert(a.into_array(), None);
        report.replay(1, &accounts, |watched| {
            assert_eq!(watched.len(), 1);
            watched.insert(a, ReplayOutcome::Inconclusive);
            Ok(Some(ReplayOutcome::Inconclusive))
        })?;
        accounts.insert(b.into_array(), None);
        accounts.insert(c.into_array(), None);
        report.replay(2, &accounts, |watched| {
            watched.insert(a, ReplayOutcome::Findings);
            watched.insert(b, ReplayOutcome::Findings);
            Ok(Some(ReplayOutcome::Findings))
        })?;

        let file = NamedTempFile::new()?;
        let err = report
            .finish(TempoHardfork::T14, true, Some(file.path().to_owned()))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "corpus shadow replay needs review: 1 blocks with unexplained differences, 1 inconclusive blocks"
        );
        let json: serde_json::Value = serde_json::from_reader(file)?;
        assert_eq!(json["blocks"]["findings"], 1);
        assert_eq!(json["contracts"][format!("{a:#x}")], json["blocks"]);
        let b_counts = &json["contracts"][format!("{b:#x}")];
        assert_eq!(b_counts["inconclusive"], 0);
        assert_eq!(b_counts["findings"], 1);
        let c_counts = &json["contracts"][format!("{c:#x}")];
        assert_eq!(c_counts["matched"], 1);
        assert_eq!(c_counts["findings"], 0);
        Ok(())
    }

    #[test_case(&["--shadow-report", "out"] => ErrorKind::MissingRequiredArgument)]
    #[test_case(&["--shadow-contract", "bad", "--shadow", "T14"] => ErrorKind::ValueValidation)]
    #[test_case(&["--shadow-last", "0", "--shadow", "T14"] => ErrorKind::ValueValidation)]
    #[test_case(&["--shadow-last", "1", "--shadow", "T14", "--from", "1"] => ErrorKind::ArgumentConflict)]
    #[test_case(&["--fail-on-findings"] => ErrorKind::MissingRequiredArgument)]
    #[test_case(&["--shadow", "T14", "--tx-from", "0", "--tx-to", "1"] => ErrorKind::ArgumentConflict)]
    fn invalid_shadow_options(args: &[&str]) -> ErrorKind {
        parse(args).unwrap_err().kind()
    }

    #[test_case(1, 100 => Some(80))]
    #[test_case(95, 100 => None)]
    #[test_case(1, 10 => None)]
    fn shadow_window(start: u64, end: u64) -> Option<u64> {
        let mut cmd = parse(&["--shadow", "T14", "--shadow-last", "20"]).unwrap();
        cmd.apply_shadow_window(start, end);
        cmd.options.from
    }

    #[test]
    fn shadow_replay_accepts_strict_mode() {
        let cmd = parse(&["--shadow", "T14", "--fail-on-findings"]).unwrap();
        assert_eq!(
            (cmd.shadow, cmd.fail_on_findings),
            (Some(TempoHardfork::T14), true)
        );
    }
}

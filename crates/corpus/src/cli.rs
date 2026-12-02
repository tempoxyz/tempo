//! The arguments every node binary's `corpus` subcommands share, which each binary flattens into
//! its `fill` and `replay` commands beside its chain-specific ones (such as `--shadow` or `--l1.*`),
//! and the `gc` command, which needs nothing chain-specific.

use crate::{
    exec::{
        fill,
        replay::{Request, Selection},
        workers,
    },
    gc,
    store::{Catalog, Store},
};
use clap::{Args, Parser};
use std::path::PathBuf;

/// What `corpus fill` captures, and where to.
#[derive(Debug, Args)]
pub struct FillOptions {
    /// First block of a new corpus (genesis is context, not a captured block); an existing
    /// corpus must start here, unless `--overwrite` is set.
    #[arg(long, default_value = "1")]
    pub from: u64,
    /// Exclusive end, clamped to the available head; defaults to the head.
    #[arg(long)]
    pub to: Option<u64>,
    /// Recapture an existing corpus from `--from` on, overwriting the blocks it already
    /// published from there. `--from` must be within the published range, and the fill must
    /// reach the published tip.
    #[arg(long)]
    pub overwrite: bool,
    /// Destination s3://bucket/prefix. Existing incompatible data is rejected.
    #[arg(long)]
    pub corpus: String,
    /// Optional S3-compatible endpoint. Credentials come from AWS env vars, web identity, ECS or IMDS.
    #[arg(long)]
    pub s3_endpoint: Option<String>,
    /// Re-read and fully replay published records instead of checking metadata only.
    #[arg(long)]
    pub verify_existing: bool,
    /// Capture worker threads; defaults to the available parallelism.
    #[arg(long)]
    pub workers: Option<usize>,
}

impl FillOptions {
    /// Opens the corpus to fill.
    pub async fn store(&self) -> eyre::Result<Store> {
        Store::open(&self.corpus, self.s3_endpoint.as_deref()).await
    }

    /// The range and checks the fill runs with.
    pub fn args(&self) -> fill::FillArgs {
        fill::FillArgs {
            from: self.from,
            to: self.to,
            overwrite: self.overwrite,
            verify_existing: self.verify_existing,
            workers: workers(self.workers),
        }
    }
}

/// What `corpus replay` replays, and from where.
#[derive(Debug, Args)]
pub struct ReplayOptions {
    /// Source s3://bucket/prefix.
    #[arg(long)]
    pub corpus: String,
    /// Optional S3-compatible endpoint. Credentials come from AWS env vars, web identity, ECS or IMDS.
    #[arg(long)]
    pub s3_endpoint: Option<String>,
    /// First block; defaults to the corpus start.
    #[arg(long)]
    pub from: Option<u64>,
    /// Exclusive end; defaults to the end of the published blocks.
    #[arg(long)]
    pub to: Option<u64>,
    /// Replay only transactions with ordinal in [tx-from, tx-to), each independently.
    #[arg(long, requires = "tx_to", conflicts_with_all = ["from", "to"])]
    pub tx_from: Option<u64>,
    /// Exclusive end of the standalone transaction ordinal range.
    #[arg(long, requires = "tx_from")]
    pub tx_to: Option<u64>,
    /// Execution worker threads; defaults to the available parallelism.
    #[arg(long)]
    pub workers: Option<usize>,
    /// Replay only the blocks a block list file names, such as a fuzz corpus minimizer's.
    #[arg(long, conflicts_with_all = ["from", "to", "tx_from"])]
    pub blocks: Option<PathBuf>,
}

impl ReplayOptions {
    /// Opens the corpus and reads its published catalog.
    pub async fn open(&self) -> eyre::Result<(Store, Catalog)> {
        let store = Store::open(&self.corpus, self.s3_endpoint.as_deref()).await?;
        let (catalog, _) = store
            .catalog()
            .await?
            .ok_or_else(|| eyre::eyre!("no corpus catalog at {}", self.corpus))?;
        Ok((store, catalog))
    }

    /// What to replay.
    pub fn request(&self) -> Request {
        let selection = match (&self.blocks, self.tx_from.zip(self.tx_to)) {
            (Some(path), _) => Selection::Blocks(path.clone()),
            (None, Some((from, to))) => Selection::Transactions { from, to },
            (None, None) => Selection::Range {
                from: self.from,
                to: self.to,
            },
        };
        Request {
            selection,
            workers: workers(self.workers),
        }
    }
}

/// Shrink a complete corpus to its published checkpoint.
#[derive(Debug, Parser)]
pub struct GcCommand {
    /// Corpus s3://bucket/prefix or file:///directory; must be complete.
    #[arg(long)]
    pub corpus: String,
    /// Optional S3-compatible endpoint. Credentials come from AWS env vars, web identity, ECS or IMDS.
    #[arg(long)]
    pub s3_endpoint: Option<String>,
    /// Take over a corpus an interrupted gc left marked as collecting. Only when no gc is
    /// still running on it.
    #[arg(long)]
    pub force: bool,
}

impl GcCommand {
    /// Collects the corpus.
    pub async fn execute(self) -> eyre::Result<()> {
        let store = Store::open(&self.corpus, self.s3_endpoint.as_deref()).await?;
        gc::gc(&store, self.force).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Parser)]
    struct Replay {
        #[command(flatten)]
        options: ReplayOptions,
    }

    fn selection(args: &[&str]) -> Result<Selection, clap::Error> {
        let replay = Replay::try_parse_from(["replay", "--corpus", "s3://c"].iter().chain(args))?;
        Ok(replay.options.request().selection)
    }

    #[test]
    fn replay_options_select_one_kind_of_replay() {
        assert_eq!(
            selection(&[]).unwrap(),
            Selection::Range {
                from: None,
                to: None
            }
        );
        assert_eq!(
            selection(&["--from", "3", "--to", "9"]).unwrap(),
            Selection::Range {
                from: Some(3),
                to: Some(9)
            }
        );
        assert_eq!(
            selection(&["--tx-from", "1", "--tx-to", "4"]).unwrap(),
            Selection::Transactions { from: 1, to: 4 }
        );
        assert_eq!(
            selection(&["--blocks", "kept.txt"]).unwrap(),
            Selection::Blocks("kept.txt".into())
        );
        // Each kind excludes the others, so none is silently dropped.
        for args in [
            &["--blocks", "kept.txt", "--from", "3"][..],
            &["--blocks", "kept.txt", "--tx-from", "1", "--tx-to", "4"],
            &["--tx-from", "1", "--tx-to", "4", "--to", "9"],
            &["--tx-from", "1"],
        ] {
            assert!(selection(args).is_err(), "{args:?}");
        }
    }
}

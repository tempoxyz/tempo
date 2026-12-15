//! Seeds and repairs the expiring nonce set snapshots from the canonical chain.
//!
//! Block execution derives each block's set from its parent's. This task stores the set of every
//! canonical block whose set is still unknown (after a restart, or when a block was executed before
//! its parent's set existed), rebuilding it from the blocks inside the expiry window when needed.

use alloy::consensus::BlockHeader as _;
use alloy_primitives::{B256, BlockNumber};
use metrics::Counter;
use reth_ethereum::tasks::TaskExecutor;
use reth_primitives_traits::RecoveredBlock;
use reth_provider::{
    BlockIdReader, BlockNumReader, BlockReader, CanonStateSubscriptions, ChainSpecProvider,
    HeaderProvider, ProviderResult,
};
use reth_tracing::tracing::{debug, error, info};
use tempo_chainspec::spec::TempoHardforks;
use tempo_evm::expiring_nonces::{ExpiringNonce, ExpiringNonceSet, ExpiringNonceSets};
use tempo_primitives::{Block, TempoHeader, TempoPrimitives};
use tokio::sync::broadcast::error::RecvError;

/// Keeps the expiring nonce set of every canonical block known.
#[derive(Debug)]
pub struct ExpiringNonceTracker<P> {
    provider: P,
    sets: ExpiringNonceSets,
    rebuilds: Counter,
}

impl<P> ExpiringNonceTracker<P>
where
    P: BlockReader<Block = Block>
        + HeaderProvider<Header = TempoHeader>
        + BlockNumReader
        + ChainSpecProvider<ChainSpec: TempoHardforks>
        + Clone
        + Send
        + Sync
        + 'static,
{
    /// Creates a tracker that maintains `sets`, the snapshots the node's EVM config uses, and
    /// installs `sets`' rebuild hook: a missing canonical block's set is rebuilt from `provider`.
    pub fn new(provider: P, sets: ExpiringNonceSets) -> Self {
        let rebuild_provider = provider.clone();
        let empty = sets.empty();
        sets.set_rebuilder(move |block_hash| {
            // Only a canonical block's set can be rebuilt from the provider. Every unfinalized
            // block this node executed or built keeps its set until finality.
            let number = rebuild_provider.block_number(block_hash).ok()??;
            rebuild_at(&rebuild_provider, empty.clone(), number, Some(block_hash))
                .ok()?
                .map(|(_, set)| (number, set))
        });
        Self {
            provider,
            sets,
            rebuilds: metrics::counter!("tempo_expiring_nonce_set_rebuilds_total"),
        }
    }
}

impl<P> ExpiringNonceTracker<P>
where
    P: BlockReader<Block = Block>
        + HeaderProvider<Header = TempoHeader>
        + BlockNumReader
        + ChainSpecProvider<ChainSpec: TempoHardforks>
        + BlockIdReader
        + CanonStateSubscriptions<Primitives = TempoPrimitives>
        + 'static,
{
    /// Seeds the set at the canonical tip. From T16 (TIP-1173) the set is authoritative, so the
    /// node calls this before it executes new blocks.
    pub fn seed(&self) {
        let started = std::time::Instant::now();
        match self
            .provider
            .best_block_number()
            .and_then(|tip| self.rebuild(tip))
        {
            Ok(true) => info!(
                target: "expiring_nonces",
                elapsed = ?started.elapsed(),
                "Seeded expiring nonce set"
            ),
            Ok(false) => error!(
                target: "expiring_nonces",
                elapsed = ?started.elapsed(),
                "No verified expiring nonce set at the canonical tip"
            ),
            Err(err) => {
                error!(target: "expiring_nonces", %err, "Failed to seed expiring nonce set")
            }
        }
    }

    /// Spawns the task: seeds the set at the canonical tip unless [`Self::seed`] already did, then
    /// follows canonical notifications.
    pub fn spawn(self, executor: TaskExecutor) {
        let mut notifs = self.provider.subscribe_to_canonical_state();
        executor.spawn_blocking_task(async move {
            if let Ok(tip) = self.provider.best_block_number()
                && !self
                    .provider
                    .block_hash(tip)
                    .ok()
                    .flatten()
                    .is_some_and(|hash| self.sets.contains(hash))
            {
                self.seed();
            }
            loop {
                let notif = match notifs.recv().await {
                    Ok(notif) => notif,
                    // Missed blocks are rebuilt when the next notification finds no parent set.
                    Err(RecvError::Lagged(skipped)) => {
                        debug!(target: "expiring_nonces", skipped, "Expiring nonce tracker lagged");
                        continue;
                    }
                    Err(RecvError::Closed) => return,
                };
                for block in notif.committed().blocks().values() {
                    if let Err(err) = self.track(block) {
                        error!(
                            target: "expiring_nonces",
                            number = block.number(),
                            %err,
                            "Failed to rebuild expiring nonce set"
                        );
                    }
                }
                // Consensus never builds below the finalized block, so drop the sets it made
                // unreachable.
                if let Ok(Some(finalized)) = self.provider.finalized_block_num_hash() {
                    self.sets.prune_finalized(finalized.number, finalized.hash);
                }
            }
        });
    }

    /// Stores `block`'s set unless it is known, deriving it from the parent's set, or rebuilding
    /// it from the provider when the parent's set is unknown too.
    fn track(&self, block: &RecoveredBlock<Block>) -> ProviderResult<()> {
        if self.sets.contains(block.hash()) {
            return Ok(());
        }
        let entries = self.entries(block);
        let authoritative = self
            .provider
            .chain_spec()
            .is_t16_active_at_timestamp(block.timestamp());
        match self.sets.derive(
            block.parent_hash(),
            block.timestamp(),
            &entries,
            authoritative,
        ) {
            Some(set) => self.sets.insert(block.hash(), block.number(), set),
            None => {
                if !self.rebuild(block.number())? {
                    error!(target: "expiring_nonces", number = block.number(), "No verified expiring nonce set");
                }
            }
        }
        Ok(())
    }

    /// Rebuilds and stores the set at canonical block `tip`.
    fn rebuild(&self, tip: BlockNumber) -> ProviderResult<bool> {
        let Some((hash, set)) = rebuild_at(&self.provider, self.sets.empty(), tip, None)? else {
            return Ok(false);
        };
        self.rebuilds.increment(1);
        self.sets.insert(hash, tip, set);
        Ok(true)
    }

    fn entries(&self, block: &RecoveredBlock<Block>) -> Vec<ExpiringNonce> {
        let spec = self
            .provider
            .chain_spec()
            .tempo_hardfork_at(block.timestamp());
        ExpiringNonce::from_block(block, spec)
    }
}

/// Rebuilds the set at canonical block `tip` from the blocks that can still hold unexpired
/// entries. Returns `tip`'s hash and set, or `None` when `tip` is unknown or the rebuilt set
/// disagrees with `tip`'s header root. When `expected_hash` is set, only rebuild that block,
/// even if canonicality changed after the caller looked up its height.
fn rebuild_at<P>(
    provider: &P,
    empty: ExpiringNonceSet,
    tip: BlockNumber,
    expected_hash: Option<B256>,
) -> ProviderResult<Option<(B256, ExpiringNonceSet)>>
where
    P: BlockReader<Block = Block>
        + HeaderProvider<Header = TempoHeader>
        + ChainSpecProvider<ChainSpec: TempoHardforks>,
{
    let Some(tip_header) = provider.sealed_header(tip)? else {
        return Ok(None);
    };
    let tip_hash = tip_header.hash();
    if expected_hash.is_some_and(|expected| tip_hash != expected) {
        return Ok(None);
    }
    let tip_timestamp = tip_header.timestamp();
    // Forks only ever widen the window, so the tip's window covers every earlier block. A
    // block at `timestamp` only holds entries with `valid_before <= timestamp + window`.
    let window = provider
        .chain_spec()
        .tempo_hardfork_at(tip_timestamp)
        .expiring_nonce_max_expiry_secs();
    let mut first = tip;
    while first > 0 {
        let Some(header) = provider.sealed_header(first - 1)? else {
            break;
        };
        if header.timestamp().saturating_add(window) <= tip_timestamp {
            break;
        }
        first -= 1;
    }

    let mut set = empty;
    for block in provider.recovered_block_range(first..=tip)? {
        // TIP-1173: the first T16 block starts from an empty set.
        let spec = provider.chain_spec().tempo_hardfork_at(block.timestamp());
        set = set.for_block(spec.is_t16());
        let replays = match set.apply(block.timestamp(), &ExpiringNonce::from_block(&block, spec)) {
            Ok(replays) => replays,
            Err(err) => {
                error!(target: "expiring_nonces", number = block.number(), %err, "Failed to apply block to expiring nonce set");
                return Ok(None);
            }
        };
        if !replays.is_empty() {
            error!(
                target: "expiring_nonces",
                number = block.number(),
                replays = replays.len(),
                "Canonical block repeats unexpired expiring nonce hashes"
            );
        }
    }
    // From T16 the header commits to the set: a rebuilt set that disagrees is not used.
    if let Some(expected) = tip_header.expiring_nonce_root
        && expected != set.root()
    {
        error!(
            target: "expiring_nonces",
            tip,
            %expected,
            computed = %set.root(),
            "Rebuilt expiring nonce set does not match the header root"
        );
        return Ok(None);
    }
    debug!(target: "expiring_nonces", tip, first, root = %set.root(), "Rebuilt expiring nonce set");
    Ok(Some((tip_hash, set)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::consensus::Sealable;
    use reth_provider::test_utils::MockEthProvider;
    use tempo_chainspec::spec::DEV;

    #[test]
    fn rebuild_requires_the_requested_canonical_hash() -> ProviderResult<()> {
        let provider =
            MockEthProvider::<TempoPrimitives>::new().with_chain_spec(DEV.as_ref().clone());
        let height = 42;
        let empty = ExpiringNonceSet::default();
        let original = TempoHeader {
            inner: alloy::consensus::Header {
                number: height,
                ..Default::default()
            },
            expiring_nonce_root: Some(empty.root()),
            ..Default::default()
        };
        let original_hash = original.hash_slow();
        let mut replacement = original;
        replacement.inner.timestamp += 1;
        let replacement_hash = replacement.hash_slow();
        provider.add_header(replacement_hash, replacement);

        assert!(rebuild_at(&provider, empty.clone(), height, Some(original_hash))?.is_none());
        let (hash, set) = rebuild_at(&provider, empty.clone(), height, Some(replacement_hash))?
            .expect("rebuild the current canonical block");
        assert_eq!((hash, set.root()), (replacement_hash, empty.root()));
        Ok(())
    }
}

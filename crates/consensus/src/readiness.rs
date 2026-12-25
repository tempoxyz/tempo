//! Readiness of a node to serve traffic, exposed as `/readyz` by [`crate::metrics::install`].

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_consensus::BlockHeader as _;
use reth_network_api::NetworkInfo as _;
use tempo_node::TempoFullNode;

use crate::feed::{FeedStateHandle, FinalizedHeights};

/// Blocks a validator must finalize and execute past the first finalized tip it saw after startup.
const MIN_FINALIZED_PROGRESS: u64 = 10;

/// Blocks the execution layer may trail the finalized tip by.
const MAX_FINALIZED_LAG: u64 = 10;

/// How long a follower waits after startup for a new block to confirm its stored finalized tip.
///
/// Followers learn the network's tip only from new finalizations, so the wait has to end for them
/// to become ready while the chain is halted.
const FIRST_BLOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Decides whether a node is ready.
///
/// A halted chain does not make a ready node unready: progress is measured once from startup, and
/// the lag stops growing with the finalized tip.
#[derive(Clone)]
pub struct Readiness {
    /// Source of the execution layer's sync status, head, and finalized height.
    pub execution_node: Arc<TempoFullNode>,
    /// Source of the finalized tip known to consensus.
    pub feed_state: FeedStateHandle,
    /// Whether the node must finalize new blocks after startup. Set for validators. Unset for
    /// followers, so that a follower restarted while the chain is halted becomes ready.
    pub requires_progress: bool,
    /// When consensus started.
    pub started_at: Instant,
}

impl Readiness {
    /// Returns why the node is not ready, or `Ok` if it is.
    pub fn check(&self) -> Result<(), NotReady> {
        // Read the tip before the execution layer, which can then only be further ahead.
        let finalized = self.feed_state.finalized_heights();
        let state = self.execution_node.provider.canonical_in_memory_state();
        Status {
            // Reth reports a sync from startup until the first new canonical block.
            awaiting_first_block: self.execution_node.network.is_syncing()
                && self.started_at.elapsed() < FIRST_BLOCK_TIMEOUT,
            head: state.get_canonical_head().number(),
            executed: state
                .get_finalized_num_hash()
                .map_or(0, |finalized| finalized.number),
            finalized,
        }
        .check(self.requires_progress)
    }
}

/// Why a node is not ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotReady {
    /// Consensus has not reported a finalized block since startup.
    #[error("no finalized tip known yet")]
    NoFinalizedTip,
    /// The execution layer trails the finalized tip by too many blocks.
    #[error("execution layer finalized height {executed} is behind finalized tip {tip}")]
    Behind {
        /// Height finalized by the execution layer.
        executed: u64,
        /// Latest finalized height known to consensus.
        tip: u64,
    },
    /// The follower has not received a new block since startup, and can still expect one.
    #[error("no new block since startup")]
    NoNewBlock,
    /// The validator has not finalized enough new blocks since startup.
    #[error("finalized height {executed} has not reached {target} since startup")]
    NoProgress {
        /// Height finalized by the execution layer.
        executed: u64,
        /// Height the execution layer must finalize.
        target: u64,
    },
}

/// The node state that readiness depends on.
#[derive(Clone, Copy)]
struct Status {
    /// Whether no new block arrived since startup and the wait for one has not timed out.
    awaiting_first_block: bool,
    /// Canonical head of the execution layer.
    head: u64,
    /// Height finalized by the execution layer.
    executed: u64,
    /// `None` until consensus reports a finalized block.
    finalized: Option<FinalizedHeights>,
}

impl Status {
    fn check(self, requires_progress: bool) -> Result<(), NotReady> {
        let Some(FinalizedHeights { first, latest }) = self.finalized else {
            // The validators of a new network cannot finalize until enough of them run, so
            // waiting for progress would block a sequential rollout on the first one.
            return if requires_progress && self.head == 0 {
                Ok(())
            } else {
                Err(NotReady::NoFinalizedTip)
            };
        };
        if latest.saturating_sub(self.executed) > MAX_FINALIZED_LAG {
            return Err(NotReady::Behind {
                executed: self.executed,
                tip: latest,
            });
        }
        if !requires_progress {
            return if self.awaiting_first_block {
                Err(NotReady::NoNewBlock)
            } else {
                Ok(())
            };
        }
        let target = first.saturating_add(MIN_FINALIZED_PROGRESS);
        if self.executed < target {
            return Err(NotReady::NoProgress {
                executed: self.executed,
                target,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;

    const VALIDATOR: bool = true;
    const FOLLOWER: bool = false;

    #[test_case(VALIDATOR, 0, 0, None => Ok(()))]
    #[test_case(FOLLOWER, 0, 0, None => Err(NotReady::NoFinalizedTip))]
    #[test_case(VALIDATOR, 100, 100, None => Err(NotReady::NoFinalizedTip))]
    #[test_case(VALIDATOR, 100, 0, None => Err(NotReady::NoFinalizedTip))]
    #[test_case(VALIDATOR, 109, 109, Some((100, 109)) => Err(NotReady::NoProgress { executed: 109, target: 110 }))]
    #[test_case(VALIDATOR, 110, 110, Some((100, 110)) => Ok(()))]
    #[test_case(VALIDATOR, 110, 110, Some((100, 120)) => Ok(()))]
    #[test_case(VALIDATOR, 110, 110, Some((100, 121)) => Err(NotReady::Behind { executed: 110, tip: 121 }))]
    #[test_case(FOLLOWER, 100, 100, Some((100, 100)) => Ok(()))]
    #[test_case(FOLLOWER, 100, 100, Some((100, 111)) => Err(NotReady::Behind { executed: 100, tip: 111 }))]
    fn readiness(
        requires_progress: bool,
        head: u64,
        executed: u64,
        finalized: Option<(u64, u64)>,
    ) -> Result<(), NotReady> {
        Status {
            awaiting_first_block: false,
            head,
            executed,
            finalized: finalized.map(|(first, latest)| FinalizedHeights { first, latest }),
        }
        .check(requires_progress)
    }

    #[test_case(VALIDATOR => Ok(()))]
    #[test_case(FOLLOWER => Err(NotReady::NoNewBlock))]
    fn only_followers_wait_for_first_block(requires_progress: bool) -> Result<(), NotReady> {
        Status {
            awaiting_first_block: true,
            head: 110,
            executed: 110,
            finalized: Some(FinalizedHeights {
                first: 100,
                latest: 110,
            }),
        }
        .check(requires_progress)
    }
}

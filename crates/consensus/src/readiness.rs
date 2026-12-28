//! Readiness of a node to serve traffic, exposed as `/readyz` by [`crate::metrics::install`].

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use alloy_consensus::BlockHeader as _;
use commonware_runtime::Clock;
use commonware_utils::SystemTimeExt as _;
use tempo_node::TempoFullNode;

use crate::feed::{FeedStateHandle, ObservedTip};

/// Blocks a validator must finalize and execute past the first finalized tip it saw after startup.
const MIN_FINALIZED_PROGRESS: u64 = 10;

/// Blocks the execution layer may trail the finalized tip by.
const MAX_FINALIZED_LAG: u64 = 10;

/// Maximum age of the block a validator must have finalized. A validator that is epochs behind knows
/// only the end of the epoch it is catching up on as the finalized tip, so it looks caught up there.
const MAX_BLOCK_AGE: Duration = Duration::from_secs(60);

/// How long a follower stays ready without hearing the finalized tip from the network.
const NETWORK_TIP_TIMEOUT: Duration = Duration::from_secs(60);

/// Decides whether a node is ready.
///
/// Every node must have executed close to the finalized tip. On top of that:
///
/// - A validator must once since startup have finalized new, recent blocks and seen votes from a
///   majority of the current committee, its own included. This deliberately has no timeout: a
///   validator that cannot finalize looks the same whether the chain is halted or the validator is
///   broken, and reporting it ready would let a rolling update continue to the next one. Recovering
///   a halted chain therefore needs a rollout that does not wait for readiness.
/// - A follower must keep hearing the finalized tip from the network, which also works while the
///   chain is halted.
pub struct Readiness {
    execution_node: Arc<TempoFullNode>,
    feed_state: FeedStateHandle,
    is_validator: bool,
    /// Whether a validator has passed the checks that apply only once since startup.
    has_joined: AtomicBool,
}

impl Readiness {
    /// Creates the check for a node that has just started.
    pub fn new(
        execution_node: Arc<TempoFullNode>,
        feed_state: FeedStateHandle,
        is_validator: bool,
    ) -> Self {
        Self {
            execution_node,
            feed_state,
            is_validator,
            has_joined: AtomicBool::new(false),
        }
    }

    /// Returns why the node is not ready, or `Ok` if it is.
    pub fn check(&self, clock: &impl Clock) -> Result<(), NotReady> {
        // Read the tip before the execution layer, which can then only be further ahead.
        let tip = self
            .feed_state
            .observed_tip()
            .ok_or(NotReady::NoFinalizedTip)?;
        let executed = self
            .execution_node
            .provider
            .canonical_in_memory_state()
            .get_finalized_header();
        let height = executed.as_ref().map_or(0, |header| header.number());

        check_lag(height, tip)?;
        if !self.is_validator {
            return check_network_tip(tip.heard_at.map(|heard_at| heard_at.elapsed()));
        }
        if self.has_joined.load(Ordering::Relaxed) {
            return Ok(());
        }
        check_progress(height, tip)?;
        let executed = executed.ok_or(NotReady::NoFinalizedTip)?;
        check_age(clock.current().epoch_millis(), executed.timestamp_millis())?;

        let (seen, committee) = self
            .feed_state
            .seen_voters()
            .map_or((0, 0), |seen| (seen.voters.len(), seen.committee));
        check_voters(seen, committee)?;

        self.has_joined.store(true, Ordering::Relaxed);
        Ok(())
    }
}

/// Why a node is not ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotReady {
    /// The node has not observed a finalized block since startup.
    #[error("no finalized tip known yet")]
    NoFinalizedTip,
    /// The execution layer trails the finalized tip by too many blocks.
    #[error("execution layer finalized height {executed} is behind finalized tip {tip}")]
    Behind {
        /// Height finalized by the execution layer.
        executed: u64,
        /// Latest known finalized height.
        tip: u64,
    },
    /// The follower knows only the finalized tip it stored before the restart.
    #[error("finalized tip not confirmed by the network since startup")]
    UnconfirmedTip,
    /// The follower has not heard the finalized tip from the network for too long.
    #[error("finalized tip not confirmed by the network for {}s", .0.as_secs())]
    StaleTip(Duration),
    /// The validator has not finalized enough new blocks since startup.
    #[error("finalized height {executed} has not reached {target} since startup")]
    NoProgress {
        /// Height finalized by the execution layer.
        executed: u64,
        /// Height the execution layer must finalize.
        target: u64,
    },
    /// The latest block the validator finalized is too old for it to have caught up.
    #[error("latest finalized block is {}s old", .0.as_secs())]
    OldBlock(Duration),
    /// The validator has not seen votes from a majority of the current committee.
    #[error("seen votes from {seen} validators, need {required}")]
    NotEnoughVoters {
        /// Validators whose votes this node has seen, including its own.
        seen: usize,
        /// Validators whose votes this node must have seen.
        required: usize,
    },
}

fn check_lag(executed: u64, tip: ObservedTip) -> Result<(), NotReady> {
    if tip.latest.saturating_sub(executed) > MAX_FINALIZED_LAG {
        return Err(NotReady::Behind {
            executed,
            tip: tip.latest,
        });
    }
    Ok(())
}

fn check_network_tip(since_heard: Option<Duration>) -> Result<(), NotReady> {
    match since_heard {
        None => Err(NotReady::UnconfirmedTip),
        Some(elapsed) if elapsed > NETWORK_TIP_TIMEOUT => Err(NotReady::StaleTip(elapsed)),
        Some(_) => Ok(()),
    }
}

fn check_progress(executed: u64, tip: ObservedTip) -> Result<(), NotReady> {
    let target = tip.first.saturating_add(MIN_FINALIZED_PROGRESS);
    if executed < target {
        return Err(NotReady::NoProgress { executed, target });
    }
    Ok(())
}

fn check_age(now_millis: u64, block_millis: u64) -> Result<(), NotReady> {
    let age = Duration::from_millis(now_millis.saturating_sub(block_millis));
    if age > MAX_BLOCK_AGE {
        return Err(NotReady::OldBlock(age));
    }
    Ok(())
}

/// Requires votes from more than half of the committee. Finalizing takes at least as many, so an
/// outage that consensus tolerates does not block readiness.
fn check_voters(seen: usize, committee: usize) -> Result<(), NotReady> {
    let required = committee / 2 + 1;
    if seen < required {
        return Err(NotReady::NotEnoughVoters { seen, required });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;

    fn tip(first: u64, latest: u64) -> ObservedTip {
        ObservedTip {
            first,
            latest,
            heard_at: None,
        }
    }

    #[test_case(100, 110 => Ok(()))]
    #[test_case(100, 111 => Err(NotReady::Behind { executed: 100, tip: 111 }))]
    #[test_case(111, 100 => Ok(()))]
    fn lag(executed: u64, latest: u64) -> Result<(), NotReady> {
        check_lag(executed, tip(0, latest))
    }

    #[test_case(None => Err(NotReady::UnconfirmedTip))]
    #[test_case(Some(60) => Ok(()))]
    #[test_case(Some(61) => Err(NotReady::StaleTip(Duration::from_secs(61))))]
    fn network_tip(secs: Option<u64>) -> Result<(), NotReady> {
        check_network_tip(secs.map(Duration::from_secs))
    }

    #[test_case(109 => Err(NotReady::NoProgress { executed: 109, target: 110 }))]
    #[test_case(110 => Ok(()))]
    fn progress(executed: u64) -> Result<(), NotReady> {
        check_progress(executed, tip(100, 110))
    }

    #[test_case(160_000 => Ok(()))]
    #[test_case(160_001 => Err(NotReady::OldBlock(Duration::from_millis(60_001))))]
    #[test_case(99_000 => Ok(()); "block ahead of the local clock")]
    fn age(now_millis: u64) -> Result<(), NotReady> {
        check_age(now_millis, 100_000)
    }

    #[test_case(0, 0 => Err(NotReady::NotEnoughVoters { seen: 0, required: 1 }); "no votes yet")]
    #[test_case(1, 1 => Ok(()))]
    #[test_case(2, 4 => Err(NotReady::NotEnoughVoters { seen: 2, required: 3 }))]
    #[test_case(3, 4 => Ok(()))]
    #[test_case(10, 20 => Err(NotReady::NotEnoughVoters { seen: 10, required: 11 }))]
    #[test_case(11, 20 => Ok(()))]
    fn voters(seen: usize, committee: usize) -> Result<(), NotReady> {
        check_voters(seen, committee)
    }
}

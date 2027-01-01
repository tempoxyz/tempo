//! Readiness of a node to serve traffic, exposed as `/readyz` by [`crate::metrics::install`].

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use alloy_consensus::BlockHeader as _;
use commonware_runtime::{Clock, Metrics};
use commonware_utils::SystemTimeExt as _;
use tempo_node::TempoFullNode;
use tempo_precompiles::validator_config_v2::ValidatorConfigV2;

use crate::{
    feed::{FeedStateHandle, ObservedTip},
    validators::{read_active_peers, read_validator_config_at_block_hash},
};

/// Blocks a validator must finalize and execute past the first finalized tip it saw after startup.
const MIN_FINALIZED_PROGRESS: u64 = 10;

/// Blocks the execution layer may trail the finalized tip by.
const MAX_FINALIZED_LAG: u64 = 10;

/// Maximum age of the block a validator must have finalized. A validator that is epochs behind knows
/// only the end of the epoch it is catching up on as the finalized tip, so it looks caught up there.
const MAX_BLOCK_AGE: Duration = Duration::from_secs(60);

/// How long a follower stays ready without hearing the finalized tip from the network.
const NETWORK_TIP_TIMEOUT: Duration = Duration::from_secs(60);

/// Suffix of the p2p metric with one series per connected peer.
const CONNECTED_PEERS_METRIC: &str = "_network_tracker_directory_connected";

/// Suffix of the consensus metric that counts the messages this node sent, with one series per
/// epoch and message type.
const SENT_MESSAGES_METRIC: &str = "_simplex_voter_outbound_messages_total";

/// Label of the series of [`SENT_MESSAGES_METRIC`] that counts the votes to finalize a block.
const FINALIZE_VOTE_LABEL: &str = "message=\"Finalize\"";

/// Decides whether a node is ready.
///
/// Every node must have executed close to the finalized tip. On top of that:
///
/// - A validator must once since startup have finalized new, recent blocks, voted to finalize one
///   and been connected to a majority of the active validators. A validator without a share
///   passes the other checks on the votes of its peers, so it is not ready before it has a share.
///   This deliberately has no timeout: a validator that cannot finalize looks the same whether
///   the chain is halted or the validator is broken, and reporting it ready would let a rolling
///   update continue to the next one. Recovering a halted chain therefore needs a rollout that
///   does not wait for readiness.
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
    ///
    /// `context` must include the metrics of the consensus engine and of its p2p network, the only
    /// places that expose the votes this node sent and its connected peers.
    pub fn check(&self, context: &(impl Clock + Metrics)) -> Result<(), NotReady> {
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
        check_age(
            context.current().epoch_millis(),
            executed.timestamp_millis(),
        )?;
        let metrics = context.encode();
        check_votes(&metrics)?;

        let (_, _, active) = read_validator_config_at_block_hash(
            &*self.execution_node,
            executed.hash(),
            |config: &ValidatorConfigV2| read_active_peers(config),
        )
        .map_err(|_| NotReady::NoValidatorSet)?;
        let active = active
            .keys()
            .iter()
            .map(ToString::to_string)
            .collect::<HashSet<_>>();
        check_peers(&metrics, &active)?;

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
    /// The validator has not voted to finalize a block since startup.
    #[error("no vote to finalize a block sent since startup")]
    NoFinalizeVote,
    /// The active validators could not be read from the validator config contract.
    #[error("active validator set is unavailable")]
    NoValidatorSet,
    /// The validator is not connected to a majority of the active validators.
    #[error("connected to {connected} active validators, need {required}")]
    NotEnoughPeers {
        /// Active validators this node is connected to.
        connected: usize,
        /// Active validators this node must be connected to.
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

/// Requires a vote of this node to finalize a block, in any epoch. The counts start at zero with
/// the process, so they hold no vote from before the restart.
fn check_votes(metrics: &str) -> Result<(), NotReady> {
    let votes = metrics
        .lines()
        .filter_map(|line| {
            let (name, series) = line.split_once('{')?;
            if !name.ends_with(SENT_MESSAGES_METRIC) {
                return None;
            }
            let (labels, count) = series.split_once("} ")?;
            if !labels.contains(FINALIZE_VOTE_LABEL) {
                return None;
            }
            count.parse::<u64>().ok()
        })
        .sum::<u64>();
    if votes == 0 {
        return Err(NotReady::NoFinalizeVote);
    }
    Ok(())
}

/// Requires connections to more than half of the `active` validators, but never to more than
/// consensus needs besides this node, so that a tolerated outage does not block readiness.
fn check_peers(metrics: &str, active: &HashSet<String>) -> Result<(), NotReady> {
    // Consensus tolerates less than a third of the validators being down.
    let others = active.len().saturating_sub(1);
    let required = (active.len() / 2 + 1).min(others - others / 3);
    let connected = metrics
        .lines()
        .filter_map(|line| {
            let (name, labels) = line.split_once('{')?;
            if !name.ends_with(CONNECTED_PEERS_METRIC) {
                return None;
            }
            let (peer, _) = labels.split_once("peer=\"")?.1.split_once('"')?;
            Some(peer)
        })
        .filter(|peer| active.contains(*peer))
        .count();
    if connected < required {
        return Err(NotReady::NotEnoughPeers {
            connected,
            required,
        });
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

    // The node sent `count` messages of each `message` type in one epoch.
    #[test_case(&[] => Err(NotReady::NoFinalizeVote))]
    #[test_case(&[("Finalize", 0)] => Err(NotReady::NoFinalizeVote))]
    #[test_case(&[("Notarize", 5), ("Finalization", 5)] => Err(NotReady::NoFinalizeVote); "other messages only")]
    #[test_case(&[("Notarize", 5), ("Finalize", 1)] => Ok(()))]
    fn votes(sent: &[(&str, u64)]) -> Result<(), NotReady> {
        let mut metrics = String::from(
            "# TYPE consensus_engine_epoch_manager_simplex_voter_outbound_messages counter\n\
             consensus_engine_epoch_manager_simplex_batcher_inbound_messages_total{epoch=\"7\",message=\"Finalize\",peer=\"3\"} 9\n",
        );
        for (message, count) in sent {
            metrics.push_str(&format!(
                "consensus_engine_epoch_manager_simplex_voter_outbound_messages_total{{epoch=\"7\",message=\"{message}\"}} {count}\n"
            ));
        }
        check_votes(&metrics)
    }

    // The active validators are named `0..active`; the node connects to `connected`.
    #[test_case(1, &[] => Ok(()))]
    #[test_case(2, &[] => Err(NotReady::NotEnoughPeers { connected: 0, required: 1 }))]
    #[test_case(2, &[1] => Ok(()))]
    #[test_case(3, &[1] => Err(NotReady::NotEnoughPeers { connected: 1, required: 2 }))]
    #[test_case(4, &[1] => Err(NotReady::NotEnoughPeers { connected: 1, required: 2 }))]
    #[test_case(4, &[1, 9] => Err(NotReady::NotEnoughPeers { connected: 1, required: 2 }))]
    #[test_case(4, &[1, 2] => Ok(()); "one of four down")]
    #[test_case(7, &[1, 2, 3] => Err(NotReady::NotEnoughPeers { connected: 3, required: 4 }))]
    #[test_case(7, &[1, 2, 3, 4] => Ok(()); "two of seven down")]
    #[test_case(20, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10] => Err(NotReady::NotEnoughPeers { connected: 10, required: 11 }))]
    fn peers(active: usize, connected: &[usize]) -> Result<(), NotReady> {
        let mut metrics = String::from(
            "# TYPE network_tracker_directory_connected gauge\n\
             consensus_network_tracker_directory_updates{peer=\"3\"} 1\n",
        );
        for peer in connected {
            metrics.push_str(&format!(
                "consensus_network_tracker_directory_connected{{peer=\"{peer}\"}} 1766700000000\n"
            ));
        }
        check_peers(&metrics, &(0..active).map(|id| id.to_string()).collect())
    }
}

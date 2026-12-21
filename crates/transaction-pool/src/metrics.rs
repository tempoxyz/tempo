//! Transaction pool metrics for the AA2D pool.

use reth_metrics::{
    Metrics,
    metrics::{Counter, Gauge, Histogram},
};

/// AA2D pool metrics
#[derive(Metrics, Clone)]
#[metrics(scope = "transaction_pool.aa_2d")]
pub struct AA2dPoolMetrics {
    /// Total number of transactions in the AA2D pool
    pub total_transactions: Gauge,

    /// Number of pending (executable) transactions in the AA2D pool
    pub pending_transactions: Gauge,

    /// Number of queued (non-executable) transactions in the AA2D pool
    pub queued_transactions: Gauge,

    /// Total number of tracked (address, nonce_key) pairs
    pub tracked_nonce_keys: Gauge,

    /// Number of transactions inserted into the AA2D pool
    pub inserted_transactions: Counter,

    /// Number of transactions removed from the AA2D pool
    pub removed_transactions: Counter,

    /// Number of transactions promoted from queued to pending
    pub promoted_transactions: Counter,

    /// Number of transactions demoted from pending to queued
    pub demoted_transactions: Counter,
}

impl AA2dPoolMetrics {
    /// Update the transaction count metrics
    #[inline]
    pub fn set_transaction_counts(&self, total: usize, pending: usize, queued: usize) {
        self.total_transactions.set(total as f64);
        self.pending_transactions.set(pending as f64);
        self.queued_transactions.set(queued as f64);
    }

    /// Update the nonce key tracking metrics
    #[inline]
    pub fn inc_nonce_key_count(&self, nonce_keys: usize) {
        self.tracked_nonce_keys.increment(nonce_keys as f64);
    }

    /// Increment the inserted transactions counter
    #[inline]
    pub fn inc_inserted(&self) {
        self.inserted_transactions.increment(1);
    }

    /// Increment the removed transactions counter
    #[inline]
    pub fn inc_removed(&self, count: usize) {
        self.removed_transactions.increment(count as u64);
    }

    /// Increment the promoted transactions counter
    #[inline]
    pub fn inc_promoted(&self, count: usize) {
        self.promoted_transactions.increment(count as u64);
    }

    /// Increment the demoted transactions counter
    #[inline]
    pub fn inc_demoted(&self, count: usize) {
        self.demoted_transactions.increment(count as u64);
    }
}

/// Metrics for the Tempo pool maintenance task.
#[derive(Metrics, Clone)]
#[metrics(scope = "transaction_pool.maintenance")]
pub struct TempoPoolMaintenanceMetrics {
    /// Number of transactions whose recorded validation reads are tracked.
    pub footprint_tracked: Gauge,

    /// Number of transactions whose recorded validation reads a block changed.
    pub footprint_stale: Counter,

    /// Number of tracked transactions the invalidation scan evicted although none of their
    /// recorded validation reads changed.
    pub footprint_unflagged_evictions: Counter,

    /// Time spent updating the footprint tracker in seconds.
    pub footprint_update_duration_seconds: Histogram,

    /// Total time spent processing a block update in seconds.
    pub block_update_duration_seconds: Histogram,

    /// Time spent evicting expired AA transactions in seconds.
    pub expired_eviction_duration_seconds: Histogram,

    /// Time spent evicting invalidated transactions (revoked keys, validator tokens, blacklist) in seconds.
    pub invalidation_eviction_duration_seconds: Histogram,

    /// Time spent updating the AMM liquidity cache in seconds.
    pub amm_cache_update_duration_seconds: Histogram,

    /// Time spent updating the 2D nonce pool in seconds.
    pub nonce_pool_update_duration_seconds: Histogram,

    /// Number of transactions evicted due to invalidation events.
    pub transactions_invalidated: Counter,

    /// Number of transactions re-validated due to transfer policy updates.
    pub transfer_policy_revalidated: Counter,

    /// Number of transactions re-validated due to quote token updates.
    pub quote_token_revalidated: Counter,

    /// Number of removed transactions waiting to be revalidated and re-added.
    pub revalidation_queue_size: Gauge,

    /// Number of removed transactions dropped instead of revalidated because the revalidation
    /// queue was full.
    pub revalidation_dropped: Counter,
}

/// Transaction pool admission metrics.
#[derive(Metrics, Clone)]
#[metrics(scope = "transaction_pool.admission")]
pub(crate) struct AdmissionMetrics {
    /// Transactions validated again before insertion because a canonical update landed while
    /// they validated.
    pub(crate) revalidated: Counter,

    /// Valid transactions rejected because a canonical update landed during every validation
    /// attempt.
    pub(crate) rejected: Counter,

    /// Transactions in one admission batch.
    pub(crate) batch_size: Histogram,

    /// Time one validation of an admission batch takes in seconds, from handing it to the
    /// validation tasks to inserting its last outcome. Includes the wait for a free task, which
    /// [`ValidationMetrics::batch_duration_seconds`] leaves out.
    pub(crate) validation_duration_seconds: Histogram,
}

/// Transaction validator metrics.
#[derive(Metrics, Clone)]
#[metrics(scope = "transaction_pool.validation")]
pub(crate) struct ValidationMetrics {
    /// Time a validation task spends on one batch in seconds: opening the tip's state, again
    /// whenever the admission epoch advances, and validating every transaction in the batch.
    pub(crate) batch_duration_seconds: Histogram,
}

/// Delayed sub-pool metrics.
#[derive(Metrics, Clone)]
#[metrics(scope = "transaction_pool.delayed")]
pub struct DelayedPoolMetrics {
    /// Number of delayed transactions.
    pub transactions: Gauge,

    /// Total size of delayed transactions in bytes.
    pub size_bytes: Gauge,

    /// Number of delayed transactions taken out to be revalidated and added to the live
    /// sub-pools.
    pub released_transactions: Counter,
}

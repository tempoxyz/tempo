//! L1 batch submitter for the zone sequencer.
//!
//! This module handles **Tempo L1** interactions — all transactions go to the
//! [`ZonePortal`] contract deployed on L1. The sequencer
//! signing key is used for every L1 transaction.
//!
//! [`PreparedBatch`] is produced by the zone monitor and passed to the submitter.
//!
//! # POC limitations
//!
//! Proof validation is **skipped** by the pre-T13 stub verifier. When a settlement prover is
//! configured, submissions normally carry its Nitro NSM attestation, but may use `NoProof` when
//! proving fails, the verifier rejects a proof, or its simulation fails. Without a prover,
//! submissions use `NoProof` with an empty proof.
//!
//! # Anchor modes
//!
//! | Gap | Mode | Description |
//! |-----|------|-------------|
//! | < configured effective window | Direct | Portal reads hash from EIP-2935. |
//! | ≥ configured effective window | Ancestry | Use a recent anchor and collect ancestry headers for the batch. |
//!
//! [`BatchAnchor`] handles submissions whose `tempoBlockNumber` is outside the
//! configured direct window by falling back to ancestry mode — a recent anchor
//! block plus a locally validated parent-hash header chain.

use std::{
    collections::BTreeMap,
    fmt,
    num::NonZeroU64,
    sync::{Arc, OnceLock},
    time::Duration,
};

use crate::{
    ZoneSequencerProvider,
    abi::{
        self, BatchSubmitted, BlockTransition, DepositQueueTransition, IZoneOutbox,
        LegacyBatchSubmitted, LegacyTempoAdvanced, TempoAdvanced, TokenEnablementTransition,
        ZonePortal,
    },
    attestation::{
        AttestationDomain, SettlementAttestation, SettlementCertificate,
        SignedSettlementAttestation,
    },
    nonce_keys::SUBMIT_BATCH_NONCE_KEY,
    prover::SettlementProof,
    prover_config::active_l1_hardfork,
    withdrawals::{
        PRE_T15_WITHDRAWAL_BOUNCEBACK_RESERVE, build_withdrawal_batches, process_withdrawals_input,
        withdrawal_deposit_headroom,
    },
};
use alloy_consensus::{Transaction, TxReceipt as _, transaction::TxHashRef as _};
use alloy_eips::{BlockHashOrNumber, BlockId, eip2935::HISTORY_SERVE_WINDOW};
use alloy_network::{ReceiptResponse, TransactionBuilder as _};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_provider::{DynProvider, Provider};
use alloy_rlp::Encodable;
use alloy_rpc_types_eth::Filter;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use eyre::{OptionExt as _, Result, WrapErr as _, ensure};
use futures::{StreamExt, TryStreamExt, stream};
use parking_lot::RwLock;
use reth_storage_api::BlockNumReader;
use schnellru::{ByLength, LruMap};
use tempo_alloy::{
    TempoNetwork,
    provider::ext::TempoProviderExt,
    rpc::{TempoCallBuilderExt, TempoTransactionRequest},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::{ITIP20, PATH_USD_ADDRESS};
use tempo_primitives::{
    Block, TempoReceipt,
    transaction::{Call, calc_gas_balance_spending},
};
use tokio::time::{Instant, sleep};
use tracing::{info, instrument, warn};
use zone_chainspec::ZoneChainSpec;
use zone_prover::{ProofBundle, VerifierMode};

#[derive(Debug)]
pub enum BatchSubmitError {
    PortalAdvanced,
    PreparedAnchorInvalid(eyre::Report),
    /// The attestation was generated using a prover selected under a different L1 policy.
    ProverHardforkChanged {
        proved: TempoHardfork,
        current: TempoHardfork,
    },
    Other(eyre::Report),
}

impl From<eyre::Report> for BatchSubmitError {
    fn from(error: eyre::Report) -> Self {
        Self::Other(error)
    }
}

impl fmt::Display for BatchSubmitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortalAdvanced => {
                formatter.write_str("portal already committed the batch height")
            }
            Self::PreparedAnchorInvalid(error) => error.fmt(formatter),
            Self::ProverHardforkChanged { proved, current } => write!(
                formatter,
                "prover hardfork changed from {proved} to {current}; regenerate the proof"
            ),
            Self::Other(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for BatchSubmitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PreparedAnchorInvalid(error) | Self::Other(error) => Some(error.as_ref()),
            Self::PortalAdvanced | Self::ProverHardforkChanged { .. } => None,
        }
    }
}

/// Safety margin (~3 min at 500ms block time) to avoid race conditions where
/// the block falls out of the window between our check and on-chain execution.
const DEFAULT_EIP2935_SAFETY_MARGIN: u64 = 360;

/// How often a quorum wait rechecks whether another leader has advanced the portal.
/// Maximum number of encoded L1 headers retained between ancestry submissions.
///
/// At roughly 600 bytes per header, this caps payload storage near 150 MiB plus
/// map overhead while covering more than the current Zone E recovery gap.
const DEFAULT_ANCESTRY_HEADER_CACHE_CAPACITY: u32 = 262_144;

/// Bounded gas for one `submitBatch` call when gas estimation is unavailable.
///
/// Estimation against state N cannot see hash(N) in EIP-2935, but a transaction submitted after
/// observing N can only execute in N+1 or later, where that hash is available. Eight certificate
/// signatures still fit comfortably within this limit.
///
/// A combined settlement transaction gives `processWithdrawals` exactly its planner gas on top of
/// this limit, so `submitBatch` and the shared intrinsic gas must fit within it. Otherwise
/// withdrawal callbacks would receive less than their gas limit and bounce back while the
/// transaction still succeeds. When settlement can be estimated, the combined path checks
/// `submitBatch` alone against this limit; tip-anchored settlement relies on it as is.
const SUBMIT_BATCH_GAS_LIMIT: u64 = 2_000_000;

/// Withdrawal gas a settlement transaction may reserve on top of [`SUBMIT_BATCH_GAS_LIMIT`].
///
/// The settlement budget is the smaller of the planner budget and this ceiling, so a combined
/// transaction is never larger than a `processWithdrawals` the standalone processor could
/// already submit: settlement plus withdrawals fill at most
/// [`MAX_WITHDRAWAL_BATCH_GAS`](crate::withdrawals::MAX_WITHDRAWAL_BATCH_GAS). A slot that does
/// not fit leaves its rest queued for the standalone processor. Settlement liveness does not rest
/// on this size: a combined transaction expires after [`ATOMIC_SETTLEMENT_VALIDITY_SECS`], and
/// retries then submit the batch alone.
const MAX_ATOMIC_WITHDRAWAL_GAS: u64 =
    crate::withdrawals::MAX_WITHDRAWAL_BATCH_GAS - SUBMIT_BATCH_GAS_LIMIT;
const _: () = assert!(
    MAX_ATOMIC_WITHDRAWAL_GAS + SUBMIT_BATCH_GAS_LIMIT
        <= crate::withdrawals::MAX_WITHDRAWAL_BATCH_GAS
);

/// Seconds of L1 time a combined settlement transaction stays valid (`valid_before`).
///
/// A combined transaction declares more gas than settlement alone and can wait in the L1 pool
/// while blocks fill. Retries reuse its nonce at the same fees, so they could not replace it.
/// Once this window passes, no block can include it and the pool evicts it, so the next attempt
/// can settle alone on that nonce. The window stays well above the pool's admission buffer and
/// below the receipt timeout.
const ATOMIC_SETTLEMENT_VALIDITY_SECS: u64 = 15;

/// Longest a failed combined submission waits for L1 time to pass its `valid_before`.
const ATOMIC_SETTLEMENT_EXPIRY_WAIT: Duration =
    Duration::from_secs(ATOMIC_SETTLEMENT_VALIDITY_SECS + 15);

/// Receipt timeout for one batch submission.
const SUBMIT_BATCH_RECEIPT_TIMEOUT: Duration = Duration::from_secs(30);
const _: () = assert!(ATOMIC_SETTLEMENT_VALIDITY_SECS < SUBMIT_BATCH_RECEIPT_TIMEOUT.as_secs());

/// Maximum number of pending withdrawal slots reconstructed in one recovery page.
/// Bounds L1 topic filters and temporary withdrawal data without limiting the on-chain FIFO.
pub(crate) const WITHDRAWAL_RECOVERY_PAGE_SIZE: u64 = 100;

/// Maximum block span for one bounded log query.
///
/// Native Zone reads no longer use this limit; it remains the bound for L1 portal log recovery.
pub(crate) const LOG_QUERY_BLOCK_CHUNK: u64 = 5_000;

/// Longest wait for the L1 RPC to serve a block the Zone already imported from its L1 subscription.
const L1_CATCH_UP_TIMEOUT: Duration = Duration::from_secs(2);

/// Interval between L1 tip reads while waiting for the RPC to catch up.
const L1_CATCH_UP_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Canonical local identity of the Zone block most recently accepted by the L1 portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalZoneAnchor {
    pub block_hash: B256,
    pub block_number: u64,
}

/// Read the L1 portal tip and resolve it against the local canonical Zone chain.
///
/// A zero portal hash denotes genesis only when the portal's Zone height is also zero. A non-zero
/// hash must be present locally at exactly the portal's Zone height; silently treating an inconsistent checkpoint or a missing hash as
/// genesis could replay already-submitted history and construct an invalid transition from state
/// that the portal has superseded.
pub async fn resolve_portal_zone_anchor<P>(
    zone_provider: &P,
    portal_address: Address,
    l1_provider: &DynProvider<TempoNetwork>,
) -> Result<PortalZoneAnchor>
where
    P: BlockNumReader,
{
    let portal = ZonePortal::new(portal_address, l1_provider);
    // Read both fields from the same L1 state so a concurrent submission cannot mix checkpoints.
    let (block_hash, zone_height) = l1_provider
        .multicall()
        .add(portal.blockHash())
        .add(portal.zoneHeight())
        .aggregate()
        .await
        .wrap_err("failed to read ZonePortal checkpoint")?;

    let block_number = if block_hash.is_zero() {
        eyre::ensure!(
            zone_height.is_zero(),
            "inconsistent ZonePortal checkpoint: zero block hash at nonzero Zone height {zone_height}"
        );
        0
    } else {
        let block_number = zone_provider.block_number(block_hash)?.ok_or_eyre(format!(
            "portal block hash {block_hash} is not canonical in the Zone node"
        ))?;
        eyre::ensure!(
            U256::from(block_number) == zone_height,
            "inconsistent ZonePortal checkpoint: block hash {block_hash} is local Zone block {block_number}, but portal Zone height is {zone_height}"
        );
        block_number
    };

    Ok(PortalZoneAnchor {
        block_hash,
        block_number,
    })
}

/// EIP-2935 anchor limits used by the batch submitter.
///
/// Production uses the real 8191-block EIP-2935 history window with a safety
/// margin. This type exists primarily so tests can shrink that otherwise large
/// window and exercise ancestry behavior without mining thousands of L1 blocks.
/// Production code should normally use [`Default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchAnchorConfig {
    /// Total L1 block-hash history window to treat as available for EIP-2935
    /// anchoring.
    history_window: u64,
    /// Number of most-recent L1 blocks to avoid when choosing an anchor, reducing
    /// the chance that an anchor ages out before the on-chain transaction lands.
    safety_margin: u64,
}

impl BatchAnchorConfig {
    /// Build an anchor config with explicit limits.
    pub fn new(history_window: u64, safety_margin: u64) -> Result<Self> {
        if history_window == 0 {
            return Err(eyre::eyre!("EIP-2935 history window must be non-zero"));
        }

        if safety_margin >= history_window {
            return Err(eyre::eyre!(
                "EIP-2935 safety margin ({safety_margin}) must be smaller than history window ({history_window})"
            ));
        }

        Ok(Self {
            history_window,
            safety_margin,
        })
    }

    /// Configured history window in L1 blocks.
    pub const fn history_window(self) -> u64 {
        self.history_window
    }

    /// Configured safety margin in L1 blocks.
    pub const fn safety_margin(self) -> u64 {
        self.safety_margin
    }

    /// Effective direct-submission window after subtracting the safety margin.
    pub const fn effective_window(self) -> u64 {
        self.history_window - self.safety_margin
    }
}

impl Default for BatchAnchorConfig {
    fn default() -> Self {
        Self {
            history_window: HISTORY_SERVE_WINDOW as u64,
            safety_margin: DEFAULT_EIP2935_SAFETY_MARGIN,
        }
    }
}

/// Submits zone batches to the ZonePortal contract on Tempo L1.
///
/// Holds a contract instance pointing at the portal, backed by a shared
/// [`DynProvider`] with the sequencer's signing wallet.
pub struct BatchSubmitter {
    /// ZonePortal contract address on Tempo L1 (used in tracing spans).
    portal_address: Address,
    /// Shared L1 provider (HTTP or WS) for querying the current block number
    /// (EIP-2935 window check). The same provider backs the `portal` contract
    /// instance.
    l1_provider: DynProvider<TempoNetwork>,
    /// Canonical Tempo fork activations inherited by this Zone.
    chain_spec: Arc<ZoneChainSpec>,
    /// ZonePortal contract instance for calling `submitBatch` and reading
    /// on-chain state such as `blockHash()`.
    portal: ZonePortal::ZonePortalInstance<DynProvider<TempoNetwork>, TempoNetwork>,
    /// Immutable portal and chain identifiers, populated by the first metadata multicall.
    stable_portal_metadata: OnceLock<StablePortalMetadata>,
    /// Local sequencer key used to produce a 1-of-1 TIP-1091 settlement certificate.
    signer: Option<PrivateKeySigner>,
    /// Concurrency for pipelined L1 header fetching in ancestry mode.
    l1_fetch_concurrency: usize,
    /// EIP-2935 history and safety-margin limits used for anchor decisions.
    anchor_config: BatchAnchorConfig,
    /// Validated, RLP-encoded L1 headers retained across overlapping ancestry
    /// requests. Settlement batches are submitted in order, so later requests
    /// can reuse almost the entire preceding range.
    ancestry_header_cache: RwLock<LruMap<u64, CachedAncestryHeader>>,
}
impl BatchSubmitter {
    /// Shared Tempo L1 provider backing portal reads and submissions.
    pub(crate) const fn l1_provider(&self) -> &DynProvider<TempoNetwork> {
        &self.l1_provider
    }

    /// Create a batch submitter without a certificate signer.
    ///
    /// This is useful for read-only operations and tests. Batch submission returns an error.
    pub fn new(
        portal_address: Address,
        l1_provider: DynProvider<TempoNetwork>,
        chain_spec: Arc<ZoneChainSpec>,
    ) -> Self {
        Self::with_anchor_config(
            portal_address,
            l1_provider,
            chain_spec,
            BatchAnchorConfig::default(),
        )
    }

    /// Create a new batch submitter with custom EIP-2935 anchor limits.
    pub fn with_anchor_config(
        portal_address: Address,
        l1_provider: DynProvider<TempoNetwork>,
        chain_spec: Arc<ZoneChainSpec>,
        anchor_config: BatchAnchorConfig,
    ) -> Self {
        Self::with_optional_signer_and_anchor_config(
            portal_address,
            l1_provider,
            chain_spec,
            None,
            anchor_config,
        )
    }

    /// Create a batch submitter that signs TIP-1091 settlement certificates locally.
    pub fn with_signer_and_anchor_config(
        portal_address: Address,
        l1_provider: DynProvider<TempoNetwork>,
        chain_spec: Arc<ZoneChainSpec>,
        signer: PrivateKeySigner,
        anchor_config: BatchAnchorConfig,
    ) -> Self {
        Self::with_optional_signer_and_anchor_config(
            portal_address,
            l1_provider,
            chain_spec,
            Some(signer),
            anchor_config,
        )
    }

    pub(crate) fn with_optional_signer_and_anchor_config(
        portal_address: Address,
        l1_provider: DynProvider<TempoNetwork>,
        chain_spec: Arc<ZoneChainSpec>,
        signer: Option<PrivateKeySigner>,
        anchor_config: BatchAnchorConfig,
    ) -> Self {
        let portal = ZonePortal::new(portal_address, l1_provider.clone());
        Self {
            portal_address,
            l1_provider,
            chain_spec,
            portal,
            stable_portal_metadata: OnceLock::new(),
            signer,
            l1_fetch_concurrency: 16,
            anchor_config,
            ancestry_header_cache: RwLock::new(LruMap::new(ByLength::new(
                DEFAULT_ANCESTRY_HEADER_CACHE_CAPACITY,
            ))),
        }
    }

    /// Resolve the single immutable anchor shared by proving, quorum, and submission.
    pub async fn prepare_batch(&self, batch: BatchData) -> Result<PreparedBatch> {
        let anchor = self.resolve_batch_anchor(batch.tempo_block_number).await?;
        Ok(PreparedBatch { batch, anchor })
    }

    /// Submit a batch to the ZonePortal on Tempo L1.
    ///
    /// Uses the anchor already selected by the zone monitor:
    ///
    /// - **Direct** — `tempo_block_number` is within the configured effective window,
    ///   the portal reads its hash directly from EIP-2935.
    /// - **Ancestry** — `tempo_block_number` is outside the effective window. A
    ///   recent anchor block is used and ancestry headers are collected (for
    ///   future prover integration).
    ///
    /// `verifier_mode` sets `verifierConfig`, which the certificate must commit to. A supplied
    /// proof must match the mode's shape; without one, an empty proof is left to the verifier.
    ///
    /// An eligible prefix of the `atomic_slot` withdrawals is processed in the same transaction as
    /// settlement. The rest of the slot, or an ineligible slot, remains queued for the standalone
    /// processor. Returns the confirmed event and how many withdrawals the transaction processed.
    #[instrument(skip_all, fields(
        portal = %self.portal_address,
        tempo_block = prepared.batch.tempo_block_number,
        anchor_block = prepared.anchor_block_number(),
        prev_block_hash = %prepared.batch.prev_block_hash,
        next_block_hash = %prepared.batch.next_block_hash,
        withdrawal_queue_hash = %prepared.batch.withdrawal_queue_hash,
        withdrawal_batch_index = prepared.batch.withdrawal_batch_index,
        prover_hardfork = ?proof_bundle.map(|proof| proof.hardfork),
    ))]
    pub async fn submit_batch(
        &self,
        prepared: &PreparedBatch,
        proof_bundle: Option<&SettlementProof>,
        certificate: Option<&SettlementCertificate>,
        verifier_mode: VerifierMode,
        atomic_slot: Option<AtomicWithdrawalSlot<'_>>,
    ) -> std::result::Result<BatchSubmission, BatchSubmitError> {
        let active = active_l1_hardfork(&self.l1_provider, self.chain_spec.as_ref()).await?;
        if let Some(proved) = proof_bundle.map(|proof| proof.hardfork)
            && proved != active
        {
            return Err(BatchSubmitError::ProverHardforkChanged {
                proved,
                current: active,
            });
        }
        let settlement_abi = SettlementAbi::from_hardfork(active);
        let batch = &prepared.batch;
        let (verifier_config, proof) =
            settlement_proof(verifier_mode, proof_bundle.map(|proof| &proof.bundle))?;
        let block_transition = BlockTransition {
            prevBlockHash: batch.prev_block_hash,
            nextBlockHash: batch.next_block_hash,
        };
        let deposit_transition = DepositQueueTransition {
            prevProcessedHash: batch.prev_processed_deposit_hash,
            nextProcessedHash: batch.next_processed_deposit_hash,
            prevDepositNumber: batch.prev_deposit_number,
            nextDepositNumber: batch.next_deposit_number,
        };
        let token_transition = TokenEnablementTransition {
            prevProcessedTokenCount: batch.prev_processed_token_count,
            nextProcessedTokenCount: batch.next_processed_token_count,
        };

        let signer = self.signer.as_ref();
        let metadata = self
            .read_submission_metadata(signer.map_or(Address::ZERO, PrivateKeySigner::address))
            .await?;
        self.validate_submission_metadata(batch, metadata, certificate.is_some())?;
        if let Some(certificate) = certificate {
            self.validate_certificate(
                prepared,
                settlement_abi,
                batch.zone_height,
                metadata,
                verifier_mode,
                certificate,
            )?;
        }
        let current_l1_block = self.validate_prepared_anchor(prepared).await?;
        let recent_tempo_block_number = prepared.anchor.recent_block_number();
        // EIP-2935 exposes hash(N) starting in N+1. A transaction built after observing head N
        // cannot land before N+1, so anchoring to the current tip is valid at execution time.
        let anchor_block_number = prepared.anchor_block_number();
        let anchor_block_hash = prepared.anchor.block_hash();
        let anchors_to_current_tip = anchor_block_number == current_l1_block;

        let signatures = if let Some(certificate) = certificate {
            certificate.signatures.clone()
        } else {
            // Legacy mode, where the 1-of-1 sequencer will self-sign the attestation
            let signer = signer
                .ok_or_eyre("TIP-1091 batch submission requires the local sequencer signer")?;
            if !metadata.signer_is_sequencer {
                return Err(eyre::eyre!(
                    "local sequencer signer {} is not active in the portal sequencer set",
                    signer.address()
                )
                .into());
            }
            vec![self.sign_settlement_attestation(
                signer,
                metadata,
                SettlementAttestationInput {
                    batch,
                    settlement_abi,
                    anchor_block_number,
                    anchor_block_hash,
                    block_transition: &block_transition,
                    deposit_transition: &deposit_transition,
                    verifier_config: &verifier_config,
                },
            )?]
        };

        // Refetch the committed lane nonce for every submission attempt. The provider's
        // process-local nonce cache advances before a send is known to have succeeded, so
        // relying on it after a failed send can create an unfillable 2D-nonce gap.
        let submission_address = signer
            .ok_or_eyre("batch submission requires the local sequencer signer")?
            .address();
        let nonce = self
            .l1_provider
            .get_transaction_count_with_nonce_key(submission_address, SUBMIT_BATCH_NONCE_KEY)
            .await
            .map_err(|error| BatchSubmitError::Other(error.into()))?;

        info!(
            anchor_mode = prepared.anchor.mode_name(),
            anchor_block_number,
            anchor_block_hash = %anchor_block_hash,
            recent_tempo_block_number,
            current_l1_block,
            anchors_to_current_tip,
            ?verifier_mode,
            batch_prev_block_hash = %batch.prev_block_hash,
            nonce_key = ?SUBMIT_BATCH_NONCE_KEY,
            nonce,
            "Submitting batch to ZonePortal on L1"
        );

        let request = match settlement_abi {
            SettlementAbi::Legacy => {
                let mut submission = self
                    .portal
                    .submitBatch_0(
                        batch.tempo_block_number,
                        recent_tempo_block_number,
                        block_transition,
                        deposit_transition,
                        batch.withdrawal_queue_hash,
                        verifier_config,
                        proof,
                        U256::from(batch.zone_height),
                        signatures,
                    )
                    .nonce_key(SUBMIT_BATCH_NONCE_KEY)
                    .nonce(nonce)
                    .max_fee_per_gas(crate::TEMPO_L1_MAX_FEE_PER_GAS)
                    .max_priority_fee_per_gas(0);
                if anchors_to_current_tip {
                    submission = submission.gas(SUBMIT_BATCH_GAS_LIMIT);
                }
                submission.into_transaction_request()
            }
            SettlementAbi::T13 => {
                let mut submission = self
                    .portal
                    .submitBatch_1(
                        batch.tempo_block_number,
                        recent_tempo_block_number,
                        block_transition,
                        deposit_transition,
                        token_transition,
                        batch.withdrawal_queue_hash,
                        verifier_config,
                        proof,
                        U256::from(batch.zone_height),
                        signatures,
                    )
                    .nonce_key(SUBMIT_BATCH_NONCE_KEY)
                    .nonce(nonce)
                    .max_fee_per_gas(crate::TEMPO_L1_MAX_FEE_PER_GAS)
                    .max_priority_fee_per_gas(0);
                if anchors_to_current_tip {
                    submission = submission.gas(SUBMIT_BATCH_GAS_LIMIT);
                }
                submission.into_transaction_request()
            }
        };
        let request = request.with_from(submission_address);
        let combined = match atomic_slot {
            Some(slot) => {
                self.try_build_combined_submission_request(
                    request.clone(),
                    batch.withdrawal_queue_hash,
                    slot,
                    CombinedSubmissionContext {
                        anchors_to_current_tip,
                        legacy_withdrawal_abi: active < TempoHardfork::T15,
                    },
                )
                .await
            }
            None => None,
        };
        let (request, withdrawals_processed, combined_valid_before) = match combined {
            Some(combined) => (
                combined.request,
                combined.processed,
                Some(combined.valid_before),
            ),
            None => (request, 0, None),
        };
        let sent = tokio::time::timeout(
            SUBMIT_BATCH_RECEIPT_TIMEOUT,
            self.l1_provider.send_transaction_sync(request),
        )
        .await;
        let receipt = match sent {
            Ok(Ok(receipt)) => receipt,
            failed => {
                // A combined transaction the pool accepted would block a submit-only retry on
                // the same nonce until it expires, so let it expire before reporting the failure.
                if let Some(valid_before) = combined_valid_before {
                    self.wait_for_l1_timestamp(valid_before).await;
                }
                return Err(match failed {
                    Err(_) => eyre::eyre!(
                        "submitBatch sync submission timed out after {} seconds",
                        SUBMIT_BATCH_RECEIPT_TIMEOUT.as_secs()
                    )
                    .into(),
                    Ok(Err(error)) => BatchSubmitError::Other(error.into()),
                    Ok(Ok(_)) => unreachable!("successful submissions are handled above"),
                });
            }
        };

        let tx_hash = receipt.transaction_hash();
        if !receipt.status() {
            return Err(
                eyre::eyre!("submitBatch tx {tx_hash} was included but reverted on L1").into(),
            );
        }

        let event = self.decode_batch_submitted(receipt.logs())?;

        info!(
            %tx_hash,
            withdrawal_batch_index = event.withdrawalBatchIndex,
            withdrawal_queue_index = %event.withdrawalQueueIndex,
            withdrawals_processed,
            "Batch submitted to L1"
        );

        Ok(BatchSubmission {
            event,
            withdrawals_processed,
        })
    }

    /// Build the two-call transaction that settles the batch and processes the longest FIFO prefix
    /// of its withdrawal slot that fits the atomic gas budget, together with that prefix's length.
    /// Returns `None` to submit the batch alone and leave the whole slot to the standalone
    /// processor. A partly processed slot keeps its remaining withdrawals queued on the portal, and
    /// the standalone processor trims the consumed prefix against the slot's on-chain hash.
    ///
    /// Tip-anchored submissions cannot be estimated (EIP-2935 stores the tip's hash only in its
    /// successor block), so they rely on the portal-state checks alone. `submitBatch` must stay
    /// the first call so the second call observes the slot it drains.
    ///
    /// The combined transaction is only valid for [`ATOMIC_SETTLEMENT_VALIDITY_SECS`] of L1 time,
    /// so one that stays unmined cannot hold the settlement nonce past that window.
    async fn try_build_combined_submission_request(
        &self,
        mut request: TempoTransactionRequest,
        withdrawal_queue_hash: B256,
        slot: AtomicWithdrawalSlot<'_>,
        context: CombinedSubmissionContext,
    ) -> Option<CombinedSubmission> {
        let settle_only = request.clone();
        let CombinedSubmissionContext {
            anchors_to_current_tip,
            legacy_withdrawal_abi,
        } = context;
        let AtomicWithdrawalSlot {
            withdrawals,
            max_batch_gas,
        } = slot;
        if withdrawals.is_empty() {
            return None;
        }
        if abi::Withdrawal::queue_hash(withdrawals) != withdrawal_queue_hash {
            warn!(
                withdrawal_count = withdrawals.len(),
                withdrawal_queue_hash = %withdrawal_queue_hash,
                "Withdrawal slot does not match the batch's withdrawal queue hash; submitting batch alone"
            );
            return None;
        }
        let budget = max_batch_gas.min(MAX_ATOMIC_WITHDRAWAL_GAS);
        // The first planner batch is the longest prefix within the budget. An oversized head
        // singleton exceeds it and leaves the slot to the standalone path, which deliberately
        // submits such withdrawals on their own.
        let prefix = build_withdrawal_batches(withdrawals, budget, !legacy_withdrawal_abi)
            .first()
            .copied()
            .filter(|batch| batch.gas_limit() <= budget)?;

        let state = match tokio::time::timeout(
            Duration::from_secs(10),
            self.read_atomic_slot_state(request.inner.from?),
        )
        .await
        {
            Ok(Ok(state)) => state,
            Ok(Err(error)) => {
                info!(%error, "Failed reading atomic withdrawal state; submitting batch alone");
                return None;
            }
            Err(_) => {
                warn!("Atomic withdrawal state read timed out; submitting batch alone");
                return None;
            }
        };
        if state.queue_head != state.queue_tail {
            info!(
                withdrawal_count = withdrawals.len(),
                queue_head = %state.queue_head,
                queue_tail = %state.queue_tail,
                "Portal withdrawal queue has a backlog; submitting batch alone"
            );
            return None;
        }
        if state.paused {
            info!(
                withdrawal_count = withdrawals.len(),
                "Portal is paused; submitting batch alone"
            );
            return None;
        }
        // TODO: remove after T15
        // Same bound as the standalone processor: pre-T15 portals cap unprocessed deposits,
        // including bounce-backs, so public deposits landing after this read cannot consume the
        // bounce-back reserve.
        let mut processed = prefix.len();
        let mut gas_limit = prefix.gas_limit();
        if legacy_withdrawal_abi {
            let admitted = processed
                .min(state.deposit_headroom)
                .min(PRE_T15_WITHDRAWAL_BOUNCEBACK_RESERVE);
            if admitted == 0 {
                info!(
                    withdrawal_count = withdrawals.len(),
                    deposit_headroom = state.deposit_headroom,
                    "Portal deposit backlog leaves no bounce-back capacity; submitting batch alone"
                );
                return None;
            }
            if admitted < processed {
                let batch = build_withdrawal_batches(&withdrawals[..admitted], budget, false)[0];
                processed = batch.len();
                gas_limit = batch.gas_limit();
            }
        }
        let gas_limit = gas_limit + SUBMIT_BATCH_GAS_LIMIT;
        let max_fee_cost = calc_gas_balance_spending(gas_limit, crate::TEMPO_L1_MAX_FEE_PER_GAS);
        if state.fee_token_balance < max_fee_cost {
            warn!(
                withdrawal_count = withdrawals.len(),
                gas_limit,
                %max_fee_cost,
                fee_token_balance = %state.fee_token_balance,
                "Sequencer cannot fund the combined settlement transaction; submitting batch alone"
            );
            return None;
        }

        // Contract call builders keep their single call in `inner`; Tempo appends it after
        // `calls` when encoding. Move it first so withdrawal processing follows settlement.
        if let Some(to) = request.inner.to.take() {
            request.calls.push(Call {
                to,
                value: request.inner.value.take().unwrap_or_default(),
                input: std::mem::take(&mut request.inner.input)
                    .into_input()
                    .unwrap_or_default(),
            });
        }
        request.calls.push(Call {
            to: self.portal_address.into(),
            value: U256::ZERO,
            input: process_withdrawals_input(
                &withdrawals[..processed],
                abi::Withdrawal::queue_hash(&withdrawals[processed..]),
                legacy_withdrawal_abi,
            ),
        });
        request.set_gas_limit(gas_limit);
        let valid_before = state
            .l1_timestamp
            .saturating_add(ATOMIC_SETTLEMENT_VALIDITY_SECS);
        request.valid_before = NonZeroU64::new(valid_before);
        let combined = CombinedSubmission {
            request,
            processed,
            valid_before,
        };

        // Estimation against state N cannot see hash(N), although execution in N+1 can, so
        // optimistically use the computed gas limit; a revert rolls the whole transaction back
        // into the retry loop, which submits the batch alone.
        if anchors_to_current_tip {
            return Some(combined);
        }

        // Callbacks only get their full gas limit if settlement itself fits its reserve.
        let estimate = self
            .l1_provider
            .estimate_gas(settle_only)
            .block(BlockId::latest());
        match tokio::time::timeout(Duration::from_secs(10), async { estimate.await }).await {
            Ok(Ok(estimated)) if estimated <= SUBMIT_BATCH_GAS_LIMIT => {}
            Ok(Ok(estimated)) => {
                warn!(
                    withdrawal_count = withdrawals.len(),
                    estimated,
                    reserved = SUBMIT_BATCH_GAS_LIMIT,
                    "Settlement estimate exceeds its reserved gas; submitting batch alone"
                );
                return None;
            }
            Ok(Err(error)) => {
                info!(%error, "Settlement preflight failed; submitting batch alone");
                return None;
            }
            Err(_) => {
                warn!("Settlement estimate timed out; submitting batch alone");
                return None;
            }
        }

        // The estimate is only a go/no-go preflight against canonical state; `latest` is pinned
        // so unmined lane-2 transactions in a pending view cannot mask a backlog. The planner
        // limit remains the transaction's gas limit because callbacks may burn their full
        // reserve on-chain even when simulation is cheap.
        let estimate = self
            .l1_provider
            .estimate_gas(combined.request.clone())
            .block(BlockId::latest());
        match tokio::time::timeout(Duration::from_secs(10), async { estimate.await }).await {
            Ok(Ok(estimated)) if estimated <= gas_limit => Some(combined),
            Ok(Ok(estimated)) => {
                warn!(
                    withdrawal_count = withdrawals.len(),
                    gas_limit,
                    estimated,
                    "Combined settlement estimate exceeds its budget; submitting batch alone"
                );
                None
            }
            Ok(Err(error)) => {
                info!(
                    withdrawal_count = withdrawals.len(),
                    %error,
                    "Combined settlement preflight failed; submitting batch alone"
                );
                None
            }
            Err(_) => {
                warn!("Combined settlement estimate timed out; submitting batch alone");
                None
            }
        }
    }

    /// Wait, up to [`ATOMIC_SETTLEMENT_EXPIRY_WAIT`], until the latest L1 block's timestamp reaches
    /// `valid_before`. From then on no block can include a transaction with that `valid_before`,
    /// and the pool evicts it.
    async fn wait_for_l1_timestamp(&self, valid_before: u64) {
        use alloy_consensus::BlockHeader as _;

        let wait = async {
            loop {
                match self
                    .l1_provider
                    .get_header_by_number(alloy_eips::BlockNumberOrTag::Latest)
                    .await
                {
                    Ok(Some(header)) if header.timestamp() >= valid_before => return,
                    Ok(_) => {}
                    Err(error) => info!(%error, "Failed reading the latest L1 header"),
                }
                sleep(Duration::from_millis(250)).await;
            }
        };
        if tokio::time::timeout(ATOMIC_SETTLEMENT_EXPIRY_WAIT, wait)
            .await
            .is_err()
        {
            warn!(
                valid_before,
                "L1 did not pass the combined settlement transaction's expiry"
            );
        }
    }

    /// Read the portal state that gates atomic withdrawal processing in one `latest` multicall.
    /// Deposit headroom, which only gates pre-T15 portals, predates this batch's deposit
    /// processing, so it can only understate capacity. The balance assumes PathUSD fees; another fee token fails safe to submit-only
    /// or to pool admission.
    async fn read_atomic_slot_state(&self, sequencer: Address) -> Result<AtomicSlotState> {
        let fee_token = ITIP20::new(PATH_USD_ADDRESS, self.l1_provider.clone());
        let (
            queue_head,
            queue_tail,
            paused,
            fee_token_balance,
            deposit_count,
            last_processed_deposit_number,
            l1_timestamp,
        ): (U256, U256, bool, U256, u64, u64, U256) = self
            .l1_provider
            .multicall()
            .add(self.portal.withdrawalQueueHead())
            .add(self.portal.withdrawalQueueTail())
            .add(self.portal.paused())
            .add(fee_token.balanceOf(sequencer))
            .add(self.portal.depositCount())
            .add(self.portal.lastProcessedDepositNumber())
            .get_current_block_timestamp()
            .aggregate()
            .await?;
        Ok(AtomicSlotState {
            queue_head,
            queue_tail,
            paused,
            fee_token_balance,
            l1_timestamp: l1_timestamp.saturating_to(),
            deposit_headroom: withdrawal_deposit_headroom(
                deposit_count,
                last_processed_deposit_number,
            )?,
        })
    }

    fn sign_settlement_attestation(
        &self,
        signer: &PrivateKeySigner,
        metadata: PortalSubmissionMetadata,
        attestation: SettlementAttestationInput<'_>,
    ) -> Result<Bytes> {
        let SettlementAttestationInput {
            batch,
            settlement_abi,
            anchor_block_number,
            anchor_block_hash,
            block_transition,
            deposit_transition,
            verifier_config,
        } = attestation;
        let domain = AttestationDomain {
            l1_chain_id: metadata.stable.chain_id,
            portal_address: self.portal_address,
            zone_id: metadata.stable.zone_id,
        };
        let message = SettlementAttestation {
            zoneId: metadata.stable.zone_id,
            sequencerSetVersion: metadata.sequencer_set_version,
            zoneHeight: U256::from(batch.zone_height),
            withdrawalBatchIndex: U256::from(batch.withdrawal_batch_index),
            verifier: metadata.verifier,
            tempoBlockNumber: batch.tempo_block_number,
            anchorBlockNumber: anchor_block_number,
            anchorBlockHash: anchor_block_hash,
            blockTransitionHash: keccak256(block_transition.abi_encode()),
            depositQueueTransitionHash: keccak256(deposit_transition.abi_encode()),
            tokenEnablementTransitionHash: settlement_abi.token_transition_hash(
                batch.prev_processed_token_count,
                batch.next_processed_token_count,
            ),
            withdrawalQueueHash: batch.withdrawal_queue_hash,
            verifierConfigHash: keccak256(verifier_config),
        };
        Ok(SignedSettlementAttestation::sign(message, domain, signer)?.signature)
    }

    /// Read all mutable portal state needed for one submission at a single L1 block.
    ///
    /// The portal and chain identifiers are immutable, so the first call includes and caches them.
    /// Sequencer membership and verifier configuration are deliberately refreshed on every submission.
    async fn read_submission_metadata(&self, signer: Address) -> Result<PortalSubmissionMetadata> {
        if let Some(stable) = self.stable_portal_metadata.get().copied() {
            let (
                withdrawal_batch_index,
                sequencer_set_version,
                sequencer_threshold,
                signer_is_sequencer,
                verifier,
            ) = self
                .l1_provider
                .multicall()
                .add(self.portal.withdrawalBatchIndex())
                .add(self.portal.sequencerSetVersion())
                .add(self.portal.sequencerThreshold())
                .add(self.portal.isSequencer(signer))
                .add(self.portal.verifier())
                .aggregate()
                .await?;
            return Ok(Self::build_submission_metadata(
                RawPortalSubmissionMetadata {
                    withdrawal_batch_index,
                    sequencer_set_version,
                    sequencer_threshold,
                    signer_is_sequencer,
                    verifier,
                },
                stable,
            ));
        }

        let (
            withdrawal_batch_index,
            sequencer_set_version,
            sequencer_threshold,
            signer_is_sequencer,
            verifier,
            zone_id,
            chain_id,
        ) = self
            .l1_provider
            .multicall()
            .add(self.portal.withdrawalBatchIndex())
            .add(self.portal.sequencerSetVersion())
            .add(self.portal.sequencerThreshold())
            .add(self.portal.isSequencer(signer))
            .add(self.portal.verifier())
            .add(self.portal.zoneId())
            .get_chain_id()
            .aggregate()
            .await?;
        let stable = StablePortalMetadata {
            zone_id,
            chain_id: chain_id
                .try_into()
                .map_err(|_| eyre::eyre!("Tempo L1 chain ID overflow"))?,
        };
        let _ = self.stable_portal_metadata.set(stable);
        Ok(Self::build_submission_metadata(
            RawPortalSubmissionMetadata {
                withdrawal_batch_index,
                sequencer_set_version,
                sequencer_threshold,
                signer_is_sequencer,
                verifier,
            },
            stable,
        ))
    }

    fn build_submission_metadata(
        raw: RawPortalSubmissionMetadata,
        stable: StablePortalMetadata,
    ) -> PortalSubmissionMetadata {
        PortalSubmissionMetadata {
            withdrawal_batch_index: raw.withdrawal_batch_index,
            stable,
            sequencer_set_version: raw.sequencer_set_version,
            sequencer_threshold: raw.sequencer_threshold,
            signer_is_sequencer: raw.signer_is_sequencer,
            verifier: raw.verifier,
        }
    }

    fn validate_submission_metadata(
        &self,
        batch: &BatchData,
        metadata: PortalSubmissionMetadata,
        has_certificate: bool,
    ) -> Result<()> {
        let expected_l2_index = metadata
            .withdrawal_batch_index
            .checked_add(1)
            .ok_or_else(|| eyre::eyre!("portal withdrawal batch index overflow"))?;
        eyre::ensure!(
            batch.withdrawal_batch_index == expected_l2_index,
            "withdrawal batch index mismatch for zone block {}: L2 finalized index {}, expected portal index + 1 ({expected_l2_index})",
            batch.zone_height,
            batch.withdrawal_batch_index,
        );
        eyre::ensure!(
            metadata.sequencer_threshold > 0,
            "portal sequencer threshold is zero"
        );
        if !has_certificate {
            eyre::ensure!(
                metadata.sequencer_threshold == 1,
                "minimal TIP-1091 compatibility supports only a 1-of-1 sequencer set; portal threshold is {}",
                metadata.sequencer_threshold
            );
        }
        Ok(())
    }

    /// Decode the `BatchSubmitted` event from a confirmed `submitBatch` receipt's logs.
    fn decode_batch_submitted(&self, logs: &[alloy_rpc_types_eth::Log]) -> Result<BatchSubmitted> {
        logs.iter()
            .filter(|log| log.address() == self.portal_address)
            .find_map(|log| decode_batch_submitted_log(&log.inner))
            .transpose()?
            .ok_or_else(|| {
                eyre::eyre!("confirmed submitBatch receipt is missing the BatchSubmitted event")
            })
    }

    /// Validate that a collected certificate commits to the exact calldata this submitter will
    /// send, and derive the anchor mode from the signed statement instead of recomputing it.
    fn validate_certificate(
        &self,
        prepared: &PreparedBatch,
        settlement_abi: SettlementAbi,
        zone_height: u64,
        metadata: PortalSubmissionMetadata,
        verifier_mode: VerifierMode,
        certificate: &SettlementCertificate,
    ) -> Result<()> {
        let batch = &prepared.batch;
        if certificate.height != zone_height {
            return Err(eyre::eyre!(
                "settlement certificate height {} does not match batch height {zone_height}",
                certificate.height
            ));
        }
        let attestation = &certificate.attestation;

        let expected_block_transition_hash = alloy_primitives::keccak256(
            (batch.prev_block_hash, batch.next_block_hash).abi_encode(),
        );
        let expected_deposit_transition_hash = alloy_primitives::keccak256(
            (
                batch.prev_processed_deposit_hash,
                batch.next_processed_deposit_hash,
                batch.prev_deposit_number,
                batch.next_deposit_number,
            )
                .abi_encode(),
        );
        let expected_token_transition_hash = settlement_abi.token_transition_hash(
            batch.prev_processed_token_count,
            batch.next_processed_token_count,
        );

        // Run a bunch of checks to verify that whats in the attestation certificate is exactly what
        // we expect. `submitBatch` will revert if any of these are wrong, so we should catch it early.
        eyre::ensure!(
            attestation.zoneId == metadata.stable.zone_id,
            "certificate zone ID changed"
        );
        eyre::ensure!(
            attestation.sequencerSetVersion == metadata.sequencer_set_version,
            "certificate signer-set version changed"
        );
        eyre::ensure!(
            attestation.zoneHeight == U256::from(zone_height),
            "certificate zone height changed"
        );
        eyre::ensure!(
            attestation.withdrawalBatchIndex == U256::from(batch.withdrawal_batch_index),
            "certificate withdrawal batch index changed"
        );
        eyre::ensure!(
            attestation.verifier == metadata.verifier,
            "certificate verifier changed"
        );
        eyre::ensure!(
            attestation.tempoBlockNumber == batch.tempo_block_number,
            "certificate Tempo block changed"
        );
        eyre::ensure!(
            attestation.blockTransitionHash == expected_block_transition_hash,
            "certificate block transition changed"
        );
        eyre::ensure!(
            attestation.depositQueueTransitionHash == expected_deposit_transition_hash,
            "certificate deposit transition changed"
        );
        eyre::ensure!(
            attestation.tokenEnablementTransitionHash == expected_token_transition_hash,
            "certificate token transition changed"
        );
        eyre::ensure!(
            attestation.withdrawalQueueHash == batch.withdrawal_queue_hash,
            "certificate withdrawal queue hash changed"
        );
        eyre::ensure!(
            VerifierMode::try_from(attestation.verifierConfigHash)? == verifier_mode,
            "certificate verifier config changed"
        );
        eyre::ensure!(
            attestation.anchorBlockNumber == prepared.anchor_block_number(),
            "certificate anchor block changed"
        );
        eyre::ensure!(
            attestation.anchorBlockHash == prepared.anchor.block_hash(),
            "certificate anchor hash changed"
        );

        Ok(())
    }

    /// Resolve the anchor mode for the given `tempo_block_number`.
    ///
    /// - **Direct** (gap < configured effective window): the portal reads the
    ///   hash directly from EIP-2935.
    /// - **Ancestry** (gap ≥ configured effective window): a recent L1 block
    ///   behind the configured safety margin is used as anchor. Ancestry headers
    ///   are collected and validated for future prover integration.
    async fn resolve_batch_anchor(&self, tempo_block_number: u64) -> Result<BatchAnchor> {
        let current_l1_block = wait_for_l1_block(&self.l1_provider, tempo_block_number).await?;

        let gap = current_l1_block.saturating_sub(tempo_block_number);

        if gap < self.anchor_config.effective_window() {
            // The cache is only useful during ancestry recovery. Replace it
            // instead of clearing it so the hash table's allocation is freed.
            let has_cached_headers = !self.ancestry_header_cache.read().is_empty();
            if has_cached_headers {
                *self.ancestry_header_cache.write() =
                    LruMap::new(ByLength::new(DEFAULT_ANCESTRY_HEADER_CACHE_CAPACITY));
            }
            let block_hash = self
                .l1_provider
                .get_header_by_number(tempo_block_number.into())
                .await?
                .ok_or_eyre(format!("L1 anchor block {tempo_block_number} not found"))?
                .inner
                .hash;
            return Ok(BatchAnchor::Direct { block_hash });
        }

        let anchor_block = current_l1_block.saturating_sub(self.anchor_config.safety_margin());
        let ancestry_headers = self
            .fetch_ancestry_headers(tempo_block_number, anchor_block)
            .await?;

        warn!(
            tempo_block_number,
            current_l1_block,
            anchor_block,
            gap,
            header_count = ancestry_headers.len(),
            total_bytes = ancestry_headers.iter().map(|h| h.len()).sum::<usize>(),
            "tempo_block_number outside EIP-2935 effective window, using ancestry mode"
        );

        let block_hash = self
            .l1_provider
            .get_header_by_number(anchor_block.into())
            .await?
            .ok_or_eyre(format!("L1 anchor block {anchor_block} not found"))?
            .inner
            .hash;
        Ok(BatchAnchor::Ancestry {
            block_number: anchor_block,
            block_hash,
            ancestry_headers,
        })
    }

    async fn validate_prepared_anchor(
        &self,
        prepared: &PreparedBatch,
    ) -> std::result::Result<u64, BatchSubmitError> {
        let anchor = &prepared.anchor;
        let anchor_block_number = prepared.anchor_block_number();
        if anchor_block_number < prepared.batch.tempo_block_number {
            return Err(BatchSubmitError::PreparedAnchorInvalid(eyre::eyre!(
                "prepared L1 anchor predates the batch Tempo block"
            )));
        }

        let current_l1_block = wait_for_l1_block(&self.l1_provider, anchor_block_number).await?;
        if current_l1_block.saturating_sub(anchor_block_number)
            >= self.anchor_config.history_window()
        {
            return Err(BatchSubmitError::PreparedAnchorInvalid(eyre::eyre!(
                "prepared L1 anchor block fell outside the EIP-2935 history window"
            )));
        }

        let canonical = self
            .l1_provider
            .get_header_by_number(anchor_block_number.into())
            .await
            .map_err(|error| BatchSubmitError::Other(error.into()))?
            .ok_or_else(|| {
                BatchSubmitError::Other(eyre::eyre!(
                    "prepared L1 anchor block {} not found",
                    anchor_block_number
                ))
            })?;
        if canonical.inner.hash != anchor.block_hash() {
            return Err(BatchSubmitError::PreparedAnchorInvalid(eyre::eyre!(
                "prepared L1 anchor hash is no longer canonical"
            )));
        }
        Ok(current_l1_block)
    }

    /// Fetch and RLP-encode L1 block headers from `from + 1` to `to` (inclusive),
    /// validating the parent-hash chain and reusing cached overlapping headers.
    ///
    /// Returns headers in ascending block-number order. The first header's
    /// `parent_hash` is validated against the hash of block `from`, ensuring the
    /// chain is rooted at the expected block.
    async fn fetch_ancestry_headers(&self, from: u64, to: u64) -> Result<Vec<Bytes>> {
        if to <= from {
            return Ok(Vec::new());
        }

        // Snapshot the cache without changing its LRU order. Network requests
        // and validation happen after the read lock is released.
        let (cached, missing) = {
            let cache = self.ancestry_header_cache.read();
            let mut cached = Vec::new();
            let mut missing = Vec::new();
            for block_number in from..=to {
                if let Some(header) = cache.peek(&block_number) {
                    cached.push((block_number, header.clone()));
                } else {
                    missing.push(block_number);
                }
            }
            (cached, missing)
        };
        let cache_hits = cached.len();

        // Fetch and encode only the cache misses.
        let fetched = stream::iter(missing.iter().copied())
            .map(|block_number| {
                let provider = &self.l1_provider;
                async move {
                    let header = provider
                        .get_header_by_number(block_number.into())
                        .await?
                        .ok_or_else(|| {
                            eyre::eyre!("L1 header not found for block {block_number}")
                        })?;
                    let header = header.inner.inner;
                    let mut encoded = Vec::with_capacity(600);
                    header.encode(&mut encoded);
                    let cached_header = CachedAncestryHeader {
                        parent_hash: header.inner.parent_hash,
                        hash: alloy_primitives::keccak256(&encoded),
                        encoded: Bytes::from(encoded),
                    };
                    Ok::<_, eyre::Report>((block_number, cached_header))
                }
            })
            .buffer_unordered(self.l1_fetch_concurrency)
            .try_collect::<Vec<_>>()
            .await?;

        // Pure resolution owns merging, ordering, completeness, duplicate, and
        // parent-hash validation. Do not mutate the cache unless it succeeds.
        let ResolvedAncestry {
            headers,
            fetched_headers,
        } = resolve_ancestry_headers(from, to, cached, fetched)?;
        let fetched_count = fetched_headers.len();

        // Commit only entries fetched from the snapshot's misses. Another task
        // may have filled one while the network requests were in flight.
        let mut cache = self.ancestry_header_cache.write();
        for (block_number, header) in fetched_headers {
            if let Some(existing) = cache.peek(&block_number) {
                if existing.hash != header.hash {
                    return Err(eyre::eyre!(
                        "conflicting L1 header at cached block {block_number}: \
                         cached={}, fetched={}",
                        existing.hash,
                        header.hash
                    ));
                }
                continue;
            }
            if !cache.insert(block_number, header) {
                return Err(eyre::eyre!(
                    "failed to cache L1 header for block {block_number}"
                ));
            }
        }

        info!(
            from,
            to,
            cache_hits,
            fetched = fetched_count,
            "resolved ancestry headers"
        );

        Ok(headers)
    }

    /// Read the current `blockHash` from the ZonePortal on L1.
    ///
    /// Used to reject a prepared batch whose predecessor no longer matches the
    /// portal before submitting it.
    pub async fn read_portal_block_hash(&self) -> Result<B256> {
        let hash = self.portal.blockHash().call().await?;
        Ok(hash)
    }

    /// Read the current withdrawal queue bounds in one Multicall3 request.
    async fn read_portal_withdrawal_queue_bounds(&self) -> Result<(u64, u64)> {
        let (head, tail) = self
            .l1_provider
            .multicall()
            .add(self.portal.withdrawalQueueHead())
            .add(self.portal.withdrawalQueueTail())
            .aggregate()
            .await?;
        Ok((
            head.try_into()
                .map_err(|_| eyre::eyre!("withdrawal queue head overflow"))?,
            tail.try_into()
                .map_err(|_| eyre::eyre!("withdrawal queue tail overflow"))?,
        ))
    }

    /// Re-populate one page of the in-memory [`WithdrawalStore`](crate::withdrawals::WithdrawalStore)
    /// after a sequencer restart or page refill.
    ///
    /// The L1 portal stores only hash chains, not the actual [`Withdrawal`](abi::Withdrawal)
    /// structs. This method reconstructs them by:
    ///
    /// 1. Reading `withdrawalQueueHead` / `withdrawalQueueTail` from the **L1 portal**
    ///    to determine which bounded page starts at the current head.
    /// 2. Querying the `BatchSubmitted` event for each slot in that page via the
    ///    indexed `withdrawalQueueIndex` topic.
    /// 3. Resolving each event's `nextBlockHash` to a **zone L2** block number.
    /// 4. Fetching `WithdrawalRequested` events from the **zone L2** outbox in
    ///    that block. A non-empty withdrawal batch is finalized in the same
    ///    zone block as its requests.
    /// 5. Reading the head slot's current on-chain hash for partial processing
    ///    detection.
    /// 6. Verifying the hash chain and trimming already-processed withdrawals.
    ///
    /// Returns one bounded page of verified withdrawals starting at the portal head.
    #[instrument(skip_all, fields(portal = %self.portal_address))]
    pub async fn fetch_pending_withdrawals<P: ZoneSequencerProvider>(
        &self,
        zone_provider: &P,
        outbox_address: Address,
    ) -> Result<WithdrawalPage> {
        // Step 1: read pending slot range from the L1 portal and bound this recovery page.
        let (head, tail) = self.read_portal_withdrawal_queue_bounds().await?;
        let page_tail = tail.min(head.saturating_add(WITHDRAWAL_RECOVERY_PAGE_SIZE));

        if head >= tail {
            return Ok(WithdrawalPage {
                head,
                tail: head,
                batches: BTreeMap::new(),
            });
        }

        // Step 2: query BatchSubmitted events for this page [head, page_tail)
        // by their indexed withdrawalQueueIndex.
        let events = self.find_batch_events_by_index(head, page_tail).await?;

        // Step 3: resolve each L1 event's nextBlockHash to a zone L2 block number.
        let mut zone_block_by_slot: BTreeMap<u64, u64> = BTreeMap::new();
        for (&portal_slot, event) in &events {
            let block_number = zone_provider
                .block_number(event.nextBlockHash)?
                .ok_or_else(|| {
                    eyre::eyre!(
                        "zone block not found for hash {} (portal slot {portal_slot})",
                        event.nextBlockHash
                    )
                })?;
            zone_block_by_slot.insert(portal_slot, block_number);
        }

        // Step 4: fetch WithdrawalRequested events from zone L2 for each pending slot.
        let mut slot_withdrawals: BTreeMap<u64, Vec<abi::Withdrawal>> = BTreeMap::new();
        for portal_slot in head..page_tail {
            let Some(&zone_block) = zone_block_by_slot.get(&portal_slot) else {
                continue;
            };
            let withdrawals =
                fetch_slot_withdrawals(zone_provider, outbox_address, zone_block).await?;
            slot_withdrawals.insert(portal_slot, withdrawals);
        }

        // Step 5: read the head slot's current on-chain hash (for partial processing detection).
        let head_slot_hash = self
            .portal
            .withdrawalQueueSlot(U256::from(head))
            .call()
            .await?;

        // Guard: verify the queue didn't change during the multi-RPC replay.
        let (head2, tail2) = self.read_portal_withdrawal_queue_bounds().await?;

        if head2 != head || tail2 < page_tail {
            eyre::bail!(
                "withdrawal queue changed during page restore ({}..{} -> {}..{}), retry from the current head",
                head,
                tail,
                head2,
                tail2
            );
        }

        // Step 6: resolve all fetched data into verified withdrawal sets.
        resolve_pending_slots(head, page_tail, &events, &slot_withdrawals, head_slot_hash).map(
            |batches| WithdrawalPage {
                head,
                tail: tail2,
                batches,
            },
        )
    }

    /// Fetch `BatchSubmitted` events for logical queue indices `[first_index, tail)`
    /// by walking L1 backwards in chunks while filtering by the indexed
    /// `withdrawalQueueIndex` topic. Logical queue indices never repeat
    /// (head/tail are non-wrapping counters), so the topic filter identifies
    /// each batch exactly without positional counting.
    async fn find_batch_events_by_index(
        &self,
        first_index: u64,
        tail: u64,
    ) -> Result<BTreeMap<u64, BatchSubmitted>> {
        if first_index >= tail {
            return Ok(BTreeMap::new());
        }

        let index_topics: Vec<B256> = (first_index..tail)
            .map(|index| B256::from(U256::from(index)))
            .collect();
        let needed = index_topics.len();

        let mut found = BTreeMap::new();
        let mut hi = self.l1_provider.get_block_number().await?;

        while found.len() < needed {
            let lo = backward_log_query_start(hi, 0);

            let filter = Filter::new()
                .address(self.portal_address)
                .event_signature(vec![
                    BatchSubmitted::SIGNATURE_HASH,
                    LegacyBatchSubmitted::SIGNATURE_HASH,
                ])
                .topic2(index_topics.clone())
                .select(lo..=hi);
            let events = self.l1_provider.get_logs(&filter).await?;

            for log in events {
                let event = decode_batch_submitted_log(&log.inner)
                    .transpose()?
                    .ok_or_else(|| eyre::eyre!("unexpected event in BatchSubmitted query"))?;
                let index: u64 = event.withdrawalQueueIndex.try_into().map_err(|_| {
                    eyre::eyre!("withdrawal queue index overflow in BatchSubmitted")
                })?;
                if found.insert(index, event).is_some() {
                    eyre::bail!("duplicate BatchSubmitted event for portal queue index {index}");
                }
            }

            if lo == 0 {
                break;
            }
            hi = lo - 1;
        }

        Ok(found)
    }
}

/// Returns the L1 RPC tip once it reaches `block_number`.
///
/// The Zone builds on L1 blocks from its own subscription, so `eth_blockNumber` can trail the
/// block a batch anchors to for a few hundred milliseconds. Errors if the RPC fails or has not
/// reached `block_number` within `L1_CATCH_UP_TIMEOUT`.
pub(crate) async fn wait_for_l1_block(
    l1_provider: &DynProvider<TempoNetwork>,
    block_number: u64,
) -> Result<u64> {
    let deadline = Instant::now() + L1_CATCH_UP_TIMEOUT;
    loop {
        let tip = l1_provider.get_block_number().await?;
        if tip >= block_number {
            return Ok(tip);
        }
        ensure!(
            Instant::now() < deadline,
            "L1 block {block_number} is not yet confirmed on L1 (tip={tip})"
        );
        sleep(L1_CATCH_UP_POLL_INTERVAL).await;
    }
}

fn decode_batch_submitted_log(log: &alloy_primitives::Log) -> Option<Result<BatchSubmitted>> {
    match log.topics().first() {
        Some(topic) if topic == &BatchSubmitted::SIGNATURE_HASH => Some(
            BatchSubmitted::decode_log(log)
                .map(|event| event.data)
                .map_err(Into::into),
        ),
        Some(topic) if topic == &LegacyBatchSubmitted::SIGNATURE_HASH => Some(
            LegacyBatchSubmitted::decode_log(log)
                .map(|event| BatchSubmitted {
                    withdrawalBatchIndex: event.withdrawalBatchIndex,
                    withdrawalQueueIndex: event.withdrawalQueueIndex,
                    nextProcessedDepositQueueHash: event.nextProcessedDepositQueueHash,
                    nextBlockHash: event.nextBlockHash,
                    withdrawalQueueHash: event.withdrawalQueueHash,
                    lastProcessedDepositNumber: event.lastProcessedDepositNumber,
                    lastProcessedEnabledTokenCount: 0,
                })
                .map_err(Into::into),
        ),
        _ => None,
    }
}

/// Verified bounded window of the portal withdrawal queue reconstructed from chain history.
#[derive(Debug)]
pub struct WithdrawalPage {
    /// Portal head observed before reconstructing the page.
    pub head: u64,
    /// Portal tail observed after reconstruction was validated.
    pub tail: u64,
    /// Verified payloads keyed by logical portal queue index.
    pub batches: BTreeMap<u64, Vec<abi::Withdrawal>>,
}

/// Settlement ABI selected by the live L1 hardfork at submission time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementAbi {
    /// Pre-T13 selector and EIP-712 statement.
    Legacy,
    /// T13 selector and token-enablement-bound EIP-712 statement.
    T13,
}

impl SettlementAbi {
    /// Resolve the settlement selector and attestation format from the live Tempo L1 hardfork.
    pub async fn from_l1(
        provider: &DynProvider<TempoNetwork>,
        chain_spec: &ZoneChainSpec,
    ) -> Result<Self> {
        Ok(Self::from_hardfork(
            active_l1_hardfork(provider, chain_spec).await?,
        ))
    }

    fn from_hardfork(hardfork: TempoHardfork) -> Self {
        if hardfork >= TempoHardfork::T13 {
            Self::T13
        } else {
            Self::Legacy
        }
    }

    /// Hash the token transition exactly as the selected settlement statement expects.
    pub fn token_transition_hash(self, previous: u64, next: u64) -> B256 {
        match self {
            Self::Legacy => B256::ZERO,
            Self::T13 => keccak256((previous, next).abi_encode()),
        }
    }
}

/// Data required to submit a single batch to the ZonePortal on L1.
///
/// Produced by the zone monitor and combined with one [`BatchAnchor`] in [`PreparedBatch`].
#[derive(Debug, Clone)]
pub struct BatchData {
    /// Zone L2 height committed by this batch.
    pub zone_height: u64,
    /// Tempo L1 block number for EIP-2935 verification.
    pub tempo_block_number: u64,
    /// Previous zone block hash (must match portal's current `blockHash`).
    pub prev_block_hash: B256,
    /// New zone block hash after this batch.
    pub next_block_hash: B256,
    /// Deposit queue: where the zone started processing.
    pub prev_processed_deposit_hash: B256,
    /// Deposit queue: where the zone processed up to.
    pub next_processed_deposit_hash: B256,
    /// Deposit counter at the start of processing.
    pub prev_deposit_number: u64,
    /// Deposit counter after processing.
    pub next_deposit_number: u64,
    /// Enabled-token prefix at the start of the batch.
    pub prev_processed_token_count: u64,
    /// Enabled-token prefix after the batch.
    pub next_processed_token_count: u64,
    /// Withdrawal queue hash for this batch (`B256::ZERO` if no withdrawals).
    pub withdrawal_queue_hash: B256,
    /// L2 withdrawal batch index validated against the portal before submission.
    pub withdrawal_batch_index: u64,
}

/// Immutable Tempo anchor selected for one settlement attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchAnchor {
    /// The batch's Tempo block remains directly available through EIP-2935.
    Direct {
        /// Canonical hash of `BatchData::tempo_block_number` at preparation time.
        block_hash: B256,
    },
    /// A recent L1 block anchors a parent-linked header chain from the batch's Tempo block.
    Ancestry {
        /// Recent L1 block number whose hash the portal passes to the verifier.
        block_number: u64,
        /// Canonical hash of `block_number` at preparation time.
        block_hash: B256,
        /// Headers from `BatchData::tempo_block_number + 1` through `block_number`.
        ancestry_headers: Vec<Bytes>,
    },
}

impl BatchAnchor {
    /// Returns the L1 block whose hash the portal passes to the verifier.
    pub const fn block_number(&self, tempo_block_number: u64) -> u64 {
        match self {
            Self::Direct { .. } => tempo_block_number,
            Self::Ancestry { block_number, .. } => *block_number,
        }
    }

    /// Returns the canonical hash of the selected anchor block.
    pub const fn block_hash(&self) -> B256 {
        match self {
            Self::Direct { block_hash } | Self::Ancestry { block_hash, .. } => *block_hash,
        }
    }

    /// Returns the prepared ancestry headers, empty in direct mode.
    pub fn ancestry_headers(&self) -> &[Bytes] {
        match self {
            Self::Direct { .. } => &[],
            Self::Ancestry {
                ancestry_headers, ..
            } => ancestry_headers,
        }
    }

    /// Returns the `recentTempoBlockNumber` argument for `submitBatch`.
    pub const fn recent_block_number(&self) -> u64 {
        match self {
            Self::Direct { .. } => 0,
            Self::Ancestry { block_number, .. } => *block_number,
        }
    }

    const fn mode_name(&self) -> &'static str {
        match self {
            Self::Direct { .. } => "direct",
            Self::Ancestry { .. } => "ancestry",
        }
    }
}

/// Batch commitments and their single authoritative Tempo anchor.
#[derive(Debug, Clone)]
pub struct PreparedBatch {
    pub batch: BatchData,
    pub anchor: BatchAnchor,
}

impl PreparedBatch {
    /// Returns the L1 block whose hash the portal passes to the verifier.
    pub const fn anchor_block_number(&self) -> u64 {
        self.anchor.block_number(self.batch.tempo_block_number)
    }
}

/// Withdrawal slot a batch submission may drain in the same L1 transaction as `submitBatch`.
#[derive(Debug, Clone, Copy)]
pub struct AtomicWithdrawalSlot<'a> {
    /// Withdrawals enqueued by the batch, in FIFO order.
    pub withdrawals: &'a [abi::Withdrawal],
    /// Planner gas budget for `processWithdrawals`, capped at `MAX_ATOMIC_WITHDRAWAL_GAS`. Only
    /// the FIFO prefix that fits it is processed with settlement.
    pub max_batch_gas: u64,
}

/// Canonical portal state that decides whether a withdrawal slot may be drained atomically.
#[derive(Debug, Clone, Copy)]
struct AtomicSlotState {
    queue_head: U256,
    queue_tail: U256,
    paused: bool,
    fee_token_balance: U256,
    /// Timestamp of the L1 block the state was read at, which anchors `valid_before`.
    l1_timestamp: u64,
    /// Withdrawals that can each bounce back without exceeding a pre-T15 portal's unprocessed
    /// deposit cap.
    deposit_headroom: usize,
}

/// How a combined settlement transaction is built.
#[derive(Debug, Clone, Copy)]
struct CombinedSubmissionContext {
    /// Whether settlement anchors to the current L1 tip, which cannot be estimated.
    anchors_to_current_tip: bool,
    /// Whether the portal still takes withdrawals without `senderOrg` (before T15).
    legacy_withdrawal_abi: bool,
}

/// A settlement transaction that also processes a prefix of its withdrawal slot.
#[derive(Debug)]
struct CombinedSubmission {
    request: TempoTransactionRequest,
    /// Withdrawals from the front of the slot the transaction processes.
    processed: usize,
    /// L1 timestamp from which no block can include the transaction.
    valid_before: u64,
}

/// A confirmed L1 batch submission.
#[derive(Debug, Clone)]
pub struct BatchSubmission {
    /// `BatchSubmitted` event decoded from the confirmed receipt.
    pub event: BatchSubmitted,
    /// Number of withdrawals from the front of the batch's slot processed in the same
    /// transaction. The rest of the slot stays queued for the standalone processor.
    pub withdrawals_processed: usize,
}

/// One L2 withdrawal batch finalized by `ZoneOutbox`.
#[derive(Debug, Clone)]
pub(crate) struct FinalizedBatch {
    /// Authoritative hash emitted by `BatchFinalized` and stored in `lastBatch()`.
    pub finalized_hash: B256,
    /// Authoritative L2 withdrawal batch index emitted by `BatchFinalized`.
    pub finalized_index: u64,
    /// Reconstructed withdrawal payloads for the off-chain processor store.
    pub withdrawals: Vec<abi::Withdrawal>,
}

#[derive(Debug, Clone)]
pub(crate) struct FinalizedBatchLog {
    pub(crate) block_number: u64,
    tx_index: u64,
    log_index: u64,
    tx_hash: B256,
    withdrawal_queue_hash: B256,
    withdrawal_batch_index: u64,
}

/// Zone L2 state read at a specific block, used to populate [`BatchData`].
pub(crate) struct ZoneBlockSnapshot {
    /// Latest Tempo L1 block number as seen by the zone.
    pub tempo_block_number: u64,
    /// Cumulative hash of all deposits processed by the zone up to this block.
    pub processed_deposit_hash: B256,
    /// Total number of deposits processed by the zone up to this block.
    pub processed_deposit_number: u64,
    /// Number of portal token enablements processed by the zone.
    pub processed_token_count: u64,
    /// Zone L2 block hash.
    pub block_hash: B256,
}

struct SettlementAttestationInput<'a> {
    batch: &'a BatchData,
    settlement_abi: SettlementAbi,
    anchor_block_number: u64,
    anchor_block_hash: B256,
    block_transition: &'a BlockTransition,
    deposit_transition: &'a DepositQueueTransition,
    verifier_config: &'a Bytes,
}

fn settlement_proof(
    verifier_mode: VerifierMode,
    proof_bundle: Option<&ProofBundle>,
) -> Result<(Bytes, Bytes)> {
    let config = Bytes::from_static(verifier_mode.config());
    let Some(bundle) = proof_bundle else {
        return Ok((config, Bytes::new()));
    };
    eyre::ensure!(
        VerifierMode::try_from(bundle.verifier_config.as_ref())? == verifier_mode,
        "proof bundle verifier mode does not match requested mode"
    );
    verifier_mode.validate_proof_shape(&bundle.proof)?;
    Ok((config, bundle.proof.clone()))
}

#[derive(Debug, Clone, Copy)]
struct StablePortalMetadata {
    zone_id: u32,
    chain_id: u64,
}

struct RawPortalSubmissionMetadata {
    withdrawal_batch_index: u64,
    sequencer_set_version: u64,
    sequencer_threshold: u8,
    signer_is_sequencer: bool,
    verifier: Address,
}

#[derive(Debug, Clone, Copy)]
struct PortalSubmissionMetadata {
    withdrawal_batch_index: u64,
    stable: StablePortalMetadata,
    sequencer_set_version: u64,
    sequencer_threshold: u8,
    signer_is_sequencer: bool,
    verifier: Address,
}
/// One validated L1 header retained for ancestry proof construction.
#[derive(Debug, Clone)]
struct CachedAncestryHeader {
    parent_hash: B256,
    hash: B256,
    encoded: Bytes,
}

/// A complete, ordered, parent-linked ancestry range.
///
/// `headers` excludes the base block at `from`; `fetched_headers` contains only
/// entries that the caller should commit to the cache after resolution succeeds.
#[derive(Debug)]
struct ResolvedAncestry {
    headers: Vec<Bytes>,
    fetched_headers: Vec<(u64, CachedAncestryHeader)>,
}

/// Merge cached and fetched headers into one validated ancestry range.
fn resolve_ancestry_headers(
    from: u64,
    to: u64,
    cached: Vec<(u64, CachedAncestryHeader)>,
    fetched: Vec<(u64, CachedAncestryHeader)>,
) -> Result<ResolvedAncestry> {
    debug_assert!(from < to, "caller skips empty ancestry ranges");

    let range_len = (to - from + 1) as usize;
    let fetched_count = fetched.len();
    let mut merged = vec![None; range_len];

    let mut insert = |block_number, header, was_fetched| -> Result<()> {
        if !(from..=to).contains(&block_number) {
            return Err(eyre::eyre!(
                "received out-of-range L1 header for block {block_number}; expected {from}..={to}"
            ));
        }
        let index = (block_number - from) as usize;
        if merged[index].replace((header, was_fetched)).is_some() {
            return Err(eyre::eyre!(
                "received duplicate L1 header for block {block_number}"
            ));
        }
        Ok(())
    };
    for (block_number, header) in cached {
        insert(block_number, header, false)?;
    }
    for (block_number, header) in fetched {
        insert(block_number, header, true)?;
    }

    let mut merged = merged.into_iter();
    let (base, base_was_fetched) = merged
        .next()
        .flatten()
        .ok_or_else(|| eyre::eyre!("L1 header not found for base block {from}"))?;
    let mut parent_hash = base.hash;
    let mut headers = Vec::with_capacity(range_len - 1);
    let mut fetched_headers = Vec::with_capacity(fetched_count);
    if base_was_fetched {
        fetched_headers.push((from, base));
    }

    for (block_number, entry) in ((from + 1)..=to).zip(merged) {
        let (header, was_fetched) =
            entry.ok_or_else(|| eyre::eyre!("L1 header not found for block {block_number}"))?;
        if header.parent_hash != parent_hash {
            return Err(eyre::eyre!(
                "parent-hash chain broken at block {block_number}: \
                 expected parent_hash={parent_hash}, got={}",
                header.parent_hash
            ));
        }
        parent_hash = header.hash;
        headers.push(header.encoded.clone());
        if was_fetched {
            fetched_headers.push((block_number, header));
        }
    }

    Ok(ResolvedAncestry {
        headers,
        fetched_headers,
    })
}

/// Pure function that resolves pre-fetched data into verified withdrawal sets
/// ready to be stored.
///
/// For each pending portal slot in `[head, tail)`:
/// 1. Skips slots with no `BatchSubmitted` event or no fetched withdrawals.
/// 2. Verifies the hash chain of fetched withdrawals matches the L1 event's
///    `withdrawalQueueHash`.
/// 3. For the head slot, trims already-processed withdrawals using
///    `head_slot_hash` (the current on-chain slot hash). The L1 portal
///    processes withdrawals one-by-one, updating the slot hash after each.
///    If the sequencer crashed mid-slot, some are already consumed but `head`
///    hasn't advanced yet.
/// 4. Non-head slots are always fully unprocessed.
///
/// Returns a map of portal_slot → verified withdrawals to store.
fn resolve_pending_slots(
    head: u64,
    tail: u64,
    events: &BTreeMap<u64, BatchSubmitted>,
    slot_withdrawals: &BTreeMap<u64, Vec<abi::Withdrawal>>,
    head_slot_hash: B256,
) -> Result<BTreeMap<u64, Vec<abi::Withdrawal>>> {
    if head < tail && head_slot_hash.is_zero() {
        eyre::bail!("pending withdrawal head slot {head} is zero for queue range {head}..{tail}");
    }

    let mut result: BTreeMap<u64, Vec<abi::Withdrawal>> = BTreeMap::new();

    for portal_slot in head..tail {
        let Some(event) = events.get(&portal_slot) else {
            eyre::bail!("no BatchSubmitted event found for pending portal slot {portal_slot}");
        };

        let Some(withdrawals) = slot_withdrawals.get(&portal_slot) else {
            eyre::bail!("no withdrawal data fetched for pending portal slot {portal_slot}");
        };

        if withdrawals.is_empty()
            || abi::Withdrawal::queue_hash(withdrawals) != event.withdrawalQueueHash
        {
            eyre::bail!("withdrawal hash mismatch or empty for portal slot {portal_slot}");
        }

        if portal_slot == head {
            match find_processed_offset(withdrawals, head_slot_hash) {
                Some(offset) => {
                    let remaining = withdrawals[offset..].to_vec();
                    if !remaining.is_empty() {
                        result.insert(portal_slot, remaining);
                    }
                }
                None => {
                    eyre::bail!("cannot determine processed offset for head slot {portal_slot}");
                }
            }
        } else {
            result.insert(portal_slot, withdrawals.clone());
        }
    }

    Ok(result)
}

/// Find the offset into `withdrawals` where the remaining hash chain matches
/// `current_slot_hash`. Returns `Some(0)` if no withdrawals have been processed,
/// `Some(n)` if n have been processed, or `None` if no match is found.
pub(crate) fn find_processed_offset(
    withdrawals: &[abi::Withdrawal],
    current_slot_hash: B256,
) -> Option<usize> {
    if current_slot_hash.is_zero() {
        return Some(withdrawals.len());
    }

    let mut hash = B256::ZERO;
    for (offset, withdrawal) in withdrawals.iter().enumerate().rev() {
        hash = withdrawal.hash_with_tail(hash);
        if hash == current_slot_hash {
            return Some(offset);
        }
    }
    None
}

fn block_with_receipts<P: ZoneSequencerProvider>(
    provider: &P,
    number: u64,
) -> Result<(Block, Vec<TempoReceipt>)> {
    let block = provider
        .block_by_number(number)?
        .ok_or_else(|| eyre::eyre!("canonical zone block {number} not found"))?;
    let receipts = provider
        .receipts_by_block(BlockHashOrNumber::Number(number))?
        .ok_or_else(|| eyre::eyre!("receipts for canonical zone block {number} not found"))?;
    if block.body.transactions.len() != receipts.len() {
        return Err(eyre::eyre!(
            "zone block {number} has {} transactions but {} receipts",
            block.body.transactions.len(),
            receipts.len()
        ));
    }
    Ok((block, receipts))
}

/// Read the settlement commitments emitted by the deterministic system transaction in a zone
/// block.
pub(crate) fn read_zone_block_snapshot<P: ZoneSequencerProvider>(
    provider: &P,
    inbox_address: Address,
    number: u64,
) -> Result<ZoneBlockSnapshot> {
    let (_, receipts) = block_with_receipts(provider, number)?;
    let block_hash = provider
        .block_hash(number)?
        .ok_or_else(|| eyre::eyre!("canonical zone block {number} is missing its hash"))?;
    let mut tempo_block_number = None;
    let mut processed_deposit_hash = None;
    let mut processed_deposit_number = None;
    let mut processed_token_count = None;

    for receipt in receipts {
        for log in receipt.logs() {
            if log.address != inbox_address {
                continue;
            }
            let Some(topic) = log.topics().first() else {
                continue;
            };
            let (block_number, deposit_hash, deposit_number, token_count) = match *topic {
                TempoAdvanced::SIGNATURE_HASH => {
                    let event = TempoAdvanced::decode_log(log).map_err(|err| {
                        eyre::eyre!("invalid post-T13 TempoAdvanced log in block {number}: {err}")
                    })?;
                    (
                        event.tempoBlockNumber,
                        event.newProcessedDepositQueueHash,
                        event.lastProcessedDepositNumber,
                        event.lastProcessedEnabledTokenCount,
                    )
                }
                LegacyTempoAdvanced::SIGNATURE_HASH => {
                    let event = LegacyTempoAdvanced::decode_log(log).map_err(|err| {
                        eyre::eyre!("invalid legacy TempoAdvanced log in block {number}: {err}")
                    })?;
                    (
                        event.tempoBlockNumber,
                        event.newProcessedDepositQueueHash,
                        event.lastProcessedDepositNumber,
                        0,
                    )
                }
                _ => {
                    continue;
                }
            };
            if tempo_block_number.replace(block_number).is_some() {
                return Err(eyre::eyre!(
                    "zone block {number} contains more than one TempoAdvanced event"
                ));
            }
            processed_deposit_hash = Some(deposit_hash);
            processed_deposit_number = Some(deposit_number);
            processed_token_count = Some(token_count);
        }
    }

    Ok(ZoneBlockSnapshot {
        tempo_block_number: tempo_block_number
            .ok_or_else(|| eyre::eyre!("zone block {number} is missing TempoAdvanced"))?,
        processed_deposit_hash: processed_deposit_hash
            .ok_or_else(|| eyre::eyre!("zone block {number} is missing its deposit commitment"))?,
        processed_deposit_number: processed_deposit_number
            .ok_or_else(|| eyre::eyre!("zone block {number} is missing its deposit number"))?,
        processed_token_count: processed_token_count
            .ok_or_else(|| eyre::eyre!("zone block {number} is missing its token cursor"))?,
        block_hash,
    })
}

/// Fetch all zone block numbers in `[from, to]` that finalized a withdrawal batch.
///
/// This includes zero-withdrawal batches because they still advance the L2
/// withdrawal batch index and therefore require a matching L1 `submitBatch`.
pub(crate) async fn fetch_finalized_batch_boundaries<P: ZoneSequencerProvider>(
    provider: &P,
    outbox_address: Address,
    from: u64,
    to: u64,
) -> Result<Vec<FinalizedBatchLog>> {
    if from > to {
        return Ok(Vec::new());
    }

    let boundaries = fetch_finalized_batch_logs(provider, outbox_address, from, to)?;
    if let Some(duplicate) = boundaries
        .windows(2)
        .find(|pair| pair[0].block_number == pair[1].block_number)
    {
        return Err(eyre::eyre!(
            "zone block {} contains more than one BatchFinalized event",
            duplicate[0].block_number
        ));
    }
    Ok(boundaries)
}

/// Fetch one finalized L2 withdrawal batch.
///
/// The submitted hash and index come from the supplied `BatchFinalized` event.
/// Withdrawal structs are reconstructed from `WithdrawalRequested` logs in the
/// same block: every non-empty withdrawal batch is finalized in the block that
/// contains its requests.
pub(crate) async fn fetch_finalized_batch<P: ZoneSequencerProvider>(
    zone_provider: &P,
    outbox_address: Address,
    target: &FinalizedBatchLog,
) -> Result<FinalizedBatch> {
    let (block, receipts) = block_with_receipts(zone_provider, target.block_number)?;
    let mut requests = Vec::new();
    let mut sender_orgs = std::collections::HashMap::new();
    for (tx, receipt) in block.body.transactions.iter().zip(&receipts) {
        for log in receipt.logs() {
            if log.address != outbox_address {
                continue;
            }
            if log.topics().first() == Some(&IZoneOutbox::WithdrawalSenderOrg::SIGNATURE_HASH) {
                let event = IZoneOutbox::WithdrawalSenderOrg::decode_log(log)
                    .map_err(|err| {
                        eyre::eyre!(
                            "invalid WithdrawalSenderOrg log in zone block {}: {err}",
                            target.block_number
                        )
                    })?
                    .data;
                sender_orgs.insert(event.withdrawalIndex, event.senderOrg);
                continue;
            }
            if log.topics().first() != Some(&IZoneOutbox::WithdrawalRequested::SIGNATURE_HASH) {
                continue;
            }
            let event = IZoneOutbox::WithdrawalRequested::decode_log(log)
                .map_err(|err| {
                    eyre::eyre!(
                        "invalid WithdrawalRequested log in zone block {}: {err}",
                        target.block_number
                    )
                })?
                .data;
            requests.push((*tx.tx_hash(), event));
        }
    }

    let finalize_tx = block
        .body
        .transactions
        .iter()
        .find(|tx| *tx.tx_hash() == target.tx_hash)
        .ok_or_else(|| {
            eyre::eyre!(
                "missing finalizeWithdrawalBatch tx {} for zone block {}",
                target.tx_hash,
                target.block_number
            )
        })?;
    let encrypted_senders =
        abi::IZoneOutbox::finalizeWithdrawalBatchCall::abi_decode(finalize_tx.input().as_ref())
            .map_err(|err| {
                eyre::eyre!(
                    "failed to decode finalizeWithdrawalBatch calldata for {}: {err}",
                    target.tx_hash
                )
            })?
            .encryptedSenders;

    if encrypted_senders.len() != requests.len() {
        return Err(eyre::eyre!(
            "encrypted sender count mismatch for batch ending at zone block {}: {} encrypted senders for {} requests",
            target.block_number,
            encrypted_senders.len(),
            requests.len()
        ));
    }

    let withdrawals = requests
        .into_iter()
        .zip(encrypted_senders)
        .map(|((tx_hash, event), encrypted_sender)| {
            let sender_org = sender_orgs
                .remove(&event.withdrawalIndex)
                .unwrap_or_default();
            abi::Withdrawal::from_requested_event(&event, tx_hash, encrypted_sender, sender_org)
        })
        .collect::<Vec<_>>();

    if !sender_orgs.is_empty() {
        return Err(eyre::eyre!(
            "WithdrawalSenderOrg without a matching WithdrawalRequested in zone block {}",
            target.block_number
        ));
    }

    let recomputed_hash = abi::Withdrawal::queue_hash(&withdrawals);
    if recomputed_hash != target.withdrawal_queue_hash {
        return Err(eyre::eyre!(
            "withdrawal hash mismatch for batch ending at zone block {}: event hash {}, reconstructed hash {}",
            target.block_number,
            target.withdrawal_queue_hash,
            recomputed_hash
        ));
    }

    Ok(FinalizedBatch {
        finalized_hash: target.withdrawal_queue_hash,
        finalized_index: target.withdrawal_batch_index,
        withdrawals,
    })
}

/// Fetch `WithdrawalRequested` events for one portal queue slot.
///
/// A portal queue slot is created only for a non-empty withdrawal batch. The
/// outbox finalizes pending withdrawals in the same zone block as their
/// requests, so recovery needs to inspect only the block referenced by the
/// slot's `BatchSubmitted.nextBlockHash`.
pub(crate) async fn fetch_slot_withdrawals(
    zone_provider: &impl ZoneSequencerProvider,
    outbox_address: Address,
    block_number: u64,
) -> Result<Vec<abi::Withdrawal>> {
    let boundaries =
        fetch_finalized_batch_boundaries(zone_provider, outbox_address, block_number, block_number)
            .await?;
    let target = boundaries.into_iter().next().ok_or_else(|| {
        eyre::eyre!("zone block {block_number} does not contain a BatchFinalized boundary")
    })?;
    Ok(
        fetch_finalized_batch(zone_provider, outbox_address, &target)
            .await?
            .withdrawals,
    )
}

fn fetch_finalized_batch_logs<P: ZoneSequencerProvider>(
    provider: &P,
    outbox_address: Address,
    from: u64,
    to: u64,
) -> Result<Vec<FinalizedBatchLog>> {
    let mut finalized_batches = Vec::new();
    for block_number in from..=to {
        let (block, receipts) = block_with_receipts(provider, block_number)?;
        for (tx_index, (tx, receipt)) in block
            .body
            .transactions
            .iter()
            .zip(receipts.iter())
            .enumerate()
        {
            for (log_index, log) in receipt.logs().iter().enumerate() {
                if log.address != outbox_address
                    || log.topics().first() != Some(&IZoneOutbox::BatchFinalized::SIGNATURE_HASH)
                {
                    continue;
                }
                let event = IZoneOutbox::BatchFinalized::decode_log(log).map_err(|err| {
                    eyre::eyre!("invalid BatchFinalized log in zone block {block_number}: {err}")
                })?;
                finalized_batches.push(FinalizedBatchLog {
                    block_number,
                    tx_index: tx_index as u64,
                    log_index: log_index as u64,
                    tx_hash: *tx.tx_hash(),
                    withdrawal_queue_hash: event.withdrawalQueueHash,
                    withdrawal_batch_index: event.withdrawalBatchIndex,
                });
            }
        }
    }
    finalized_batches.sort_by_key(|batch| (batch.block_number, batch.tx_index, batch.log_index));
    Ok(finalized_batches)
}

fn backward_log_query_start(hi: u64, floor: u64) -> u64 {
    hi.saturating_sub(LOG_QUERY_BLOCK_CHUNK - 1).max(floor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        abi::{self, LegacyZonePortal, legacySubmitBatchCall, submitBatchCall},
        withdrawals::{MAX_WITHDRAWAL_BATCH_GAS, PRE_T15_MAX_UNPROCESSED_DEPOSITS},
    };
    use alloy_consensus::{Header as ConsensusHeader, Sealable as _};
    use alloy_primitives::{B256, address};
    use alloy_provider::ProviderBuilder;
    use alloy_rpc_types_eth::Header as RpcHeader;
    use alloy_sol_types::SolValue;
    use alloy_transport::mock::Asserter;
    use proptest::prelude::*;
    use reth_provider::test_utils::MockEthProvider;
    use tempo_alloy::rpc::TempoHeaderResponse;
    use tempo_primitives::{Block, TempoHeader, TempoPrimitives};
    use zone_chainspec::test_utils::set_tempo_fork;

    fn mock_l1(asserter: Asserter) -> DynProvider<TempoNetwork> {
        ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter)
            .erased()
    }

    fn test_chain_spec() -> Arc<ZoneChainSpec> {
        Arc::new(ZoneChainSpec {
            inner: tempo_chainspec::spec::DEV.clone(),
        })
    }

    fn chain_spec_with_t13(activation: u64) -> Arc<ZoneChainSpec> {
        let mut genesis = tempo_chainspec::spec::DEV.inner.genesis.clone();
        set_tempo_fork(&mut genesis, TempoHardfork::T13, activation);
        Arc::new(ZoneChainSpec {
            inner: Arc::new(tempo_chainspec::TempoChainSpec::from_genesis(genesis)),
        })
    }

    fn mock_fork_header(timestamp: u64) -> serde_json::Value {
        let header = TempoHeaderResponse {
            inner: RpcHeader {
                hash: B256::ZERO,
                inner: TempoHeader {
                    inner: ConsensusHeader {
                        timestamp,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                total_difficulty: None,
                size: None,
            },
            timestamp_millis: 0,
        };
        serde_json::to_value(header).unwrap()
    }

    #[test]
    fn settlement_bindings_keep_legacy_and_t13_selectors_distinct() {
        let legacy: [u8; 4] = keccak256(
            "submitBatch(uint64,uint64,(bytes32,bytes32),(bytes32,bytes32,uint64,uint64),bytes32,bytes,bytes,uint256,bytes[])"
        )[..4]
            .try_into()
            .unwrap();
        assert_eq!(legacySubmitBatchCall::SELECTOR, legacy);
        assert_ne!(legacySubmitBatchCall::SELECTOR, submitBatchCall::SELECTOR);
    }

    #[tokio::test]
    async fn settlement_abi_follows_live_l1_hardfork() {
        let chain_spec = chain_spec_with_t13(1_000);
        let legacy = Asserter::new();
        legacy.push_success(&mock_fork_header(999));
        assert_eq!(
            SettlementAbi::from_l1(&mock_l1(legacy), &chain_spec)
                .await
                .unwrap(),
            SettlementAbi::Legacy
        );

        let t13 = Asserter::new();
        t13.push_success(&mock_fork_header(1_000));
        assert_eq!(
            SettlementAbi::from_l1(&mock_l1(t13), &chain_spec)
                .await
                .unwrap(),
            SettlementAbi::T13
        );
    }

    #[tokio::test]
    async fn stale_prover_policy_is_rejected_before_submission() {
        // This also covers reorgs: a T13 proof cannot be sent while T12 is active again.
        for (proved, timestamp) in [(TempoHardfork::T12, 1_000), (TempoHardfork::T13, 999)] {
            let l1 = Asserter::new();
            l1.push_success(&mock_fork_header(timestamp));
            let proof = SettlementProof {
                bundle: ProofBundle {
                    verifier_config: Bytes::from_static(VerifierMode::NitroV1.config()),
                    proof: Bytes::new(),
                },
                hardfork: proved,
            };
            let submitter = BatchSubmitter::new(
                Address::repeat_byte(0x11),
                mock_l1(l1.clone()),
                chain_spec_with_t13(1_000),
            );
            let error = submitter
                .submit_batch(
                    &test_prepared_batch(120, 100),
                    Some(&proof),
                    None,
                    VerifierMode::NitroV1,
                    None,
                )
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                BatchSubmitError::ProverHardforkChanged { .. }
            ));
            assert!(l1.read_q().is_empty());
        }
    }

    #[test]
    fn t13_uses_token_transition_for_legacy_boundary() {
        assert_eq!(
            SettlementAbi::Legacy.token_transition_hash(0, 0),
            B256::ZERO
        );
        assert_eq!(
            SettlementAbi::T13.token_transition_hash(0, 0),
            keccak256((0_u64, 0_u64).abi_encode())
        );
        assert_ne!(SettlementAbi::T13.token_transition_hash(0, 0), B256::ZERO);
    }

    fn test_prepared_batch(zone_height: u64, tempo_block_number: u64) -> PreparedBatch {
        PreparedBatch {
            batch: BatchData {
                zone_height,
                tempo_block_number,
                prev_block_hash: B256::repeat_byte(0x24),
                next_block_hash: B256::repeat_byte(0x25),
                prev_processed_deposit_hash: B256::ZERO,
                next_processed_deposit_hash: B256::ZERO,
                prev_deposit_number: 0,
                next_deposit_number: 0,
                prev_processed_token_count: 0,
                next_processed_token_count: 0,
                withdrawal_queue_hash: B256::ZERO,
                withdrawal_batch_index: 1,
            },
            anchor: BatchAnchor::Direct {
                block_hash: B256::repeat_byte(0x26),
            },
        }
    }

    #[tokio::test]
    async fn resolves_portal_hash_to_local_zone_height() {
        let portal_hash = B256::repeat_byte(0x42);
        let portal_height = 15_552_000;
        let zone = MockEthProvider::<TempoPrimitives>::new();
        let mut header = TempoHeader::default();
        header.inner.number = portal_height;
        zone.add_block(
            portal_hash,
            Block {
                header,
                body: Default::default(),
            },
        );

        let l1 = Asserter::new();
        l1.push_success(&abi_encode_multicall(vec![
            abi_word(portal_hash),
            abi_word(U256::from(portal_height)),
        ]));

        let anchor =
            resolve_portal_zone_anchor(&zone, Address::repeat_byte(0x11), &mock_l1(l1.clone()))
                .await
                .unwrap();

        assert_eq!(anchor.block_hash, portal_hash);
        assert_eq!(anchor.block_number, portal_height);
        assert!(l1.read_q().is_empty());
    }

    #[tokio::test]
    async fn zero_portal_hash_resolves_to_genesis() {
        let l1 = Asserter::new();
        l1.push_success(&abi_encode_multicall(vec![
            abi_word(B256::ZERO),
            abi_word(U256::ZERO),
        ]));

        let anchor = resolve_portal_zone_anchor(
            &MockEthProvider::<TempoPrimitives>::new(),
            Address::repeat_byte(0x11),
            &mock_l1(l1),
        )
        .await
        .unwrap();

        assert_eq!(anchor.block_hash, B256::ZERO);
        assert_eq!(anchor.block_number, 0);
    }

    #[tokio::test]
    async fn rejects_zero_portal_hash_at_nonzero_height() {
        for zone_height in [U256::ONE, U256::from(15_552_000), U256::MAX] {
            let l1 = Asserter::new();
            l1.push_success(&abi_encode_multicall(vec![
                abi_word(B256::ZERO),
                abi_word(zone_height),
            ]));

            let error = resolve_portal_zone_anchor(
                &MockEthProvider::<TempoPrimitives>::new(),
                Address::repeat_byte(0x11),
                &mock_l1(l1.clone()),
            )
            .await
            .unwrap_err();

            assert_eq!(
                error.to_string(),
                format!(
                    "inconsistent ZonePortal checkpoint: zero block hash at nonzero Zone height {zone_height}"
                )
            );
            assert!(l1.read_q().is_empty());
        }
    }

    #[tokio::test]
    async fn rejects_portal_hash_at_mismatched_height() {
        let portal_hash = B256::repeat_byte(0x42);
        let zone = MockEthProvider::<TempoPrimitives>::new();
        let mut header = TempoHeader::default();
        header.inner.number = 42;
        zone.add_block(
            portal_hash,
            Block {
                header,
                body: Default::default(),
            },
        );

        for zone_height in [U256::ZERO, U256::from(41), U256::from(43), U256::MAX] {
            let l1 = Asserter::new();
            l1.push_success(&abi_encode_multicall(vec![
                abi_word(portal_hash),
                abi_word(zone_height),
            ]));

            let error =
                resolve_portal_zone_anchor(&zone, Address::repeat_byte(0x11), &mock_l1(l1.clone()))
                    .await
                    .unwrap_err();

            assert_eq!(
                error.to_string(),
                format!(
                    "inconsistent ZonePortal checkpoint: block hash {portal_hash} is local Zone block 42, but portal Zone height is {zone_height}"
                )
            );
            assert!(l1.read_q().is_empty());
        }
    }

    #[tokio::test]
    async fn rejects_noncanonical_portal_hash() {
        let portal_hash = B256::repeat_byte(0x42);
        let l1 = Asserter::new();
        l1.push_success(&abi_encode_multicall(vec![
            abi_word(portal_hash),
            abi_word(U256::from(42)),
        ]));

        let err = resolve_portal_zone_anchor(
            &MockEthProvider::<TempoPrimitives>::new(),
            Address::repeat_byte(0x11),
            &mock_l1(l1),
        )
        .await
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("is not canonical in the Zone node")
        );
    }

    fn abi_word(value: impl SolValue) -> Bytes {
        value.abi_encode().into()
    }

    fn abi_encode_multicall(values: Vec<Bytes>) -> Bytes {
        (U256::ZERO, values).abi_encode_params().into()
    }

    fn mock_l1_header(number: u64, parent_hash: B256) -> (TempoHeaderResponse, B256) {
        let header = TempoHeader {
            inner: ConsensusHeader {
                number,
                parent_hash,
                ..Default::default()
            },
            ..Default::default()
        };
        let hash = header.hash_slow();
        (
            TempoHeaderResponse {
                inner: RpcHeader {
                    hash,
                    inner: header,
                    total_difficulty: None,
                    size: None,
                },
                timestamp_millis: 0,
            },
            hash,
        )
    }

    fn synthetic_ancestry(from: u64, payloads: &[Vec<u8>]) -> Vec<(u64, CachedAncestryHeader)> {
        let mut parent_hash = B256::ZERO;
        payloads
            .iter()
            .enumerate()
            .map(|(index, payload)| {
                let block_number = from + u64::try_from(index).unwrap();
                let mut encoded = Vec::with_capacity(size_of::<u64>() + payload.len());
                encoded.extend_from_slice(&block_number.to_be_bytes());
                encoded.extend_from_slice(payload);
                let encoded = Bytes::from(encoded);
                let hash = alloy_primitives::keccak256(&encoded);
                let header = CachedAncestryHeader {
                    parent_hash,
                    hash,
                    encoded,
                };
                parent_hash = hash;
                (block_number, header)
            })
            .collect()
    }

    fn ancestry_case() -> impl Strategy<Value = (u64, Vec<Vec<u8>>, Vec<u64>)> {
        (0_u64..10_000, 2_usize..33).prop_flat_map(|(from, len)| {
            (
                Just(from),
                proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), len),
                proptest::collection::vec(any::<u64>(), len),
            )
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn ancestry_resolution_is_independent_of_fetched_order(
            (from, payloads, order_keys) in ancestry_case(),
        ) {
            let chain = synthetic_ancestry(from, &payloads);
            let to = chain.last().unwrap().0;
            let expected = resolve_ancestry_headers(from, to, Vec::new(), chain.clone())
                .unwrap()
                .headers;

            let mut permuted = chain
                .into_iter()
                .zip(order_keys)
                .collect::<Vec<_>>();
            permuted.sort_by_key(|(_, key)| *key);
            let permuted = permuted
                .into_iter()
                .map(|(header, _)| header)
                .collect();

            let actual = resolve_ancestry_headers(from, to, Vec::new(), permuted)
                .unwrap()
                .headers;
            prop_assert_eq!(actual, expected);
        }

        #[test]
        fn ancestry_resolution_is_independent_of_cache_partition(
            (from, payloads, order_keys) in ancestry_case(),
            cache_mask in any::<u128>(),
        ) {
            let chain = synthetic_ancestry(from, &payloads);
            let to = chain.last().unwrap().0;
            let cold = resolve_ancestry_headers(from, to, Vec::new(), chain.clone())
                .unwrap()
                .headers;
            let (cached, fetched): (Vec<_>, Vec<_>) = chain
                .into_iter()
                .enumerate()
                .partition(|(index, _)| cache_mask & (1_u128 << index) != 0);
            let cached = cached.into_iter().map(|(_, header)| header).collect();
            let mut fetched = fetched
                .into_iter()
                .map(|(index, header)| (order_keys[index], header))
                .collect::<Vec<_>>();
            fetched.sort_by_key(|(order_key, _)| *order_key);
            let fetched = fetched
                .into_iter()
                .map(|(_, header)| header)
                .collect::<Vec<_>>();
            let mut expected_fetched = fetched
                .iter()
                .map(|(block_number, header)| (*block_number, header.hash))
                .collect::<Vec<_>>();
            expected_fetched.sort_by_key(|(block_number, _)| *block_number);

            let partitioned = resolve_ancestry_headers(from, to, cached, fetched)
                .unwrap();
            let actual_fetched = partitioned
                .fetched_headers
                .iter()
                .map(|(block_number, header)| (*block_number, header.hash))
                .collect::<Vec<_>>();
            prop_assert_eq!(partitioned.headers, cold);
            prop_assert_eq!(actual_fetched, expected_fetched);
        }

        #[test]
        fn ancestry_resolution_rejects_parent_hash_corruption(
            (from, payloads, _) in ancestry_case(),
            corrupt_index in any::<usize>(),
        ) {
            let mut chain = synthetic_ancestry(from, &payloads);
            let to = chain.last().unwrap().0;
            let corrupt_index = 1 + corrupt_index % (chain.len() - 1);
            chain[corrupt_index].1.parent_hash[0] ^= 1;

            prop_assert!(resolve_ancestry_headers(from, to, Vec::new(), chain).is_err());
        }

        #[test]
        fn ancestry_resolution_rejects_malformed_header_sets(
            (from, payloads, _) in ancestry_case(),
            malformed_index in any::<usize>(),
        ) {
            let chain = synthetic_ancestry(from, &payloads);
            let to = chain.last().unwrap().0;
            let malformed_index = malformed_index % chain.len();

            let mut missing = chain.clone();
            missing.remove(malformed_index);
            prop_assert!(
                resolve_ancestry_headers(from, to, Vec::new(), missing).is_err(),
                "missing header was accepted"
            );

            let mut duplicate = chain.clone();
            duplicate.push(chain[malformed_index].clone());
            prop_assert!(
                resolve_ancestry_headers(from, to, Vec::new(), duplicate).is_err(),
                "duplicate header was accepted"
            );

            let mut out_of_range = chain.clone();
            out_of_range.push((to + 1, chain[malformed_index].1.clone()));
            prop_assert!(
                resolve_ancestry_headers(from, to, Vec::new(), out_of_range).is_err(),
                "out-of-range header was accepted"
            );
        }

        #[test]
        fn ancestry_resolution_returns_exact_range_without_base(
            (from, payloads, _) in ancestry_case(),
        ) {
            let chain = synthetic_ancestry(from, &payloads);
            let to = chain.last().unwrap().0;
            let expected = chain[1..]
                .iter()
                .map(|(_, header)| header.encoded.clone())
                .collect::<Vec<_>>();

            let resolved = resolve_ancestry_headers(from, to, Vec::new(), chain).unwrap();
            prop_assert_eq!(resolved.headers.len(), usize::try_from(to - from).unwrap());
            prop_assert_eq!(resolved.headers, expected);
        }
    }

    fn test_withdrawal(to: Address, amount: u128) -> abi::Withdrawal {
        abi::Withdrawal {
            token: address!("0x0000000000000000000000000000000000001000"),
            senderTag: B256::repeat_byte(0x11),
            to,
            amount,
            memo: B256::ZERO,
            gasLimit: 0,
            fallbackNonce: 1,
            callbackData: Default::default(),
            encryptedSender: Default::default(),
            senderOrg: 0,
        }
    }

    #[test]
    fn batch_anchor_config_validates_effective_window() {
        let config = BatchAnchorConfig::new(10, 4).unwrap();
        assert_eq!(config.history_window(), 10);
        assert_eq!(config.safety_margin(), 4);
        assert_eq!(config.effective_window(), 6);

        assert!(BatchAnchorConfig::new(0, 0).is_err());
        assert!(BatchAnchorConfig::new(10, 10).is_err());
        assert!(BatchAnchorConfig::new(10, 11).is_err());
    }

    /// `try_build_combined_submission_request` only embeds this call's encoding, so only the
    /// withdrawal queue hash it commits to matters for fast-path eligibility.
    fn test_submit_batch_call(withdrawals: &[abi::Withdrawal]) -> legacySubmitBatchCall {
        legacySubmitBatchCall {
            tempoBlockNumber: 0,
            recentTempoBlockNumber: 0,
            blockTransition: BlockTransition {
                prevBlockHash: B256::ZERO,
                nextBlockHash: B256::ZERO,
            },
            depositQueueTransition: DepositQueueTransition {
                prevProcessedHash: B256::ZERO,
                nextProcessedHash: B256::ZERO,
                prevDepositNumber: 0,
                nextDepositNumber: 0,
            },
            withdrawalQueueHash: abi::Withdrawal::queue_hash(withdrawals),
            verifierConfig: Bytes::new(),
            proof: Bytes::new(),
            nextZoneHeight: U256::ZERO,
            signatures: vec![],
        }
    }

    fn simple_withdrawals(count: usize) -> Vec<abi::Withdrawal> {
        (0..count)
            .map(|i| test_withdrawal(Address::with_last_byte((i + 1) as u8), (i + 1) as u128))
            .collect()
    }

    /// L1 timestamp `atomic_slot_state` reports.
    const TEST_L1_TIMESTAMP: u64 = 1_000;

    /// Multicall response for `read_atomic_slot_state`.
    fn atomic_slot_state(
        head: u64,
        tail: u64,
        paused: bool,
        fee_token_balance: U256,
        outstanding_deposits: u64,
    ) -> Bytes {
        abi_encode_multicall(vec![
            abi_word(U256::from(head)),
            abi_word(U256::from(tail)),
            abi_word(paused),
            abi_word(fee_token_balance),
            abi_word(outstanding_deposits),
            abi_word(0u64),
            abi_word(U256::from(TEST_L1_TIMESTAMP)),
        ])
    }

    /// Gas limit of a combined transaction processing `withdrawals` in one call.
    fn combined_gas_limit(withdrawals: &[abi::Withdrawal]) -> u64 {
        let batches = build_withdrawal_batches(withdrawals, u64::MAX, true);
        assert_eq!(batches.len(), 1);
        batches[0].gas_limit() + SUBMIT_BATCH_GAS_LIMIT
    }

    const T15_PORTAL: CombinedSubmissionContext = CombinedSubmissionContext {
        anchors_to_current_tip: false,
        legacy_withdrawal_abi: false,
    };

    const PRE_T15_PORTAL: CombinedSubmissionContext = CombinedSubmissionContext {
        anchors_to_current_tip: false,
        legacy_withdrawal_abi: true,
    };

    fn atomic_slot(
        withdrawals: &[abi::Withdrawal],
        max_batch_gas: u64,
    ) -> AtomicWithdrawalSlot<'_> {
        AtomicWithdrawalSlot {
            withdrawals,
            max_batch_gas,
        }
    }

    #[test]
    fn atomic_withdrawal_budget_holds_sixteen_simple_withdrawals() {
        assert_eq!(
            build_withdrawal_batches(&simple_withdrawals(17), MAX_ATOMIC_WITHDRAWAL_GAS, false)[0]
                .len(),
            16
        );
        assert_eq!(
            build_withdrawal_batches(
                &simple_withdrawals(9),
                crate::withdrawals::DEFAULT_MAX_WITHDRAWAL_BATCH_GAS,
                false,
            )[0]
            .len(),
            8
        );
    }

    #[tokio::test]
    async fn combined_submission_drains_whole_slot_on_settlement_nonce_lane() {
        let asserter = Asserter::new();
        let portal_address = address!("0x7069DeC4E64Fd07334A0933eDe836C17259c9B23");
        let submitter =
            BatchSubmitter::new(portal_address, mock_l1(asserter.clone()), test_chain_spec());
        let withdrawals = simple_withdrawals(2);
        let submit_call = test_submit_batch_call(&withdrawals);
        let sender = Address::repeat_byte(0x22);
        let slot = atomic_slot(&withdrawals, MAX_WITHDRAWAL_BATCH_GAS);
        let gas_limit = combined_gas_limit(&withdrawals);
        // A balance covering exactly the combined gas limit at the fixed max fee is sufficient.
        let exact_fee_balance =
            calc_gas_balance_spending(gas_limit, crate::TEMPO_L1_MAX_FEE_PER_GAS);

        // Empty unpaused queue and an affordable balance, then the settlement-only and combined
        // eth_estimateGas preflights.
        asserter.push_success(&atomic_slot_state(5, 5, false, exact_fee_balance, 0));
        asserter.push_success(&alloy_primitives::U64::from(SUBMIT_BATCH_GAS_LIMIT));
        asserter.push_success(&alloy_primitives::U64::from(1_000_000u64));
        let CombinedSubmission {
            request,
            processed,
            valid_before,
        } = submitter
            .try_build_combined_submission_request(
                test_submission_request(portal_address, &submit_call, sender, 9),
                submit_call.withdrawalQueueHash,
                slot,
                T15_PORTAL,
            )
            .await
            .expect("a whole slot within the settlement ceiling is eligible");

        assert_eq!(processed, withdrawals.len());
        assert_eq!(request.calls.len(), 2);
        assert_eq!(request.inner.to, None);
        assert!(request.inner.input.input().is_none());
        assert_eq!(request.calls[0].to, portal_address.into());
        assert_eq!(
            request.calls[0].input,
            Bytes::from(submit_call.abi_encode())
        );
        assert_eq!(request.calls[1].to, portal_address.into());
        let process =
            ZonePortal::processWithdrawalsCall::abi_decode(&request.calls[1].input).unwrap();
        assert_eq!(process.withdrawals, withdrawals);
        assert_eq!(process.remainingQueue, B256::ZERO);
        assert_eq!(request.nonce_key, Some(SUBMIT_BATCH_NONCE_KEY));
        assert_eq!(request.inner.gas, Some(gas_limit));
        // The combined transaction expires a fixed window after the L1 block it was gated on.
        assert_eq!(
            valid_before,
            TEST_L1_TIMESTAMP + ATOMIC_SETTLEMENT_VALIDITY_SECS
        );
        assert_eq!(request.valid_before, NonZeroU64::new(valid_before));
        assert!(
            asserter.read_q().is_empty(),
            "portal state read and preflight estimates consumed"
        );

        // A tip-anchored submission cannot be estimated, so it relies on the canonical portal
        // state gate alone and sends optimistically.
        let tip_anchored = async |context: CombinedSubmissionContext| {
            submitter
                .try_build_combined_submission_request(
                    test_submission_request(portal_address, &submit_call, sender, 9),
                    submit_call.withdrawalQueueHash,
                    slot,
                    CombinedSubmissionContext {
                        anchors_to_current_tip: true,
                        ..context
                    },
                )
                .await
                .map(|combined| combined.processed)
        };
        asserter.push_success(&atomic_slot_state(5, 5, false, exact_fee_balance, 0));
        assert_eq!(tip_anchored(T15_PORTAL).await, Some(withdrawals.len()));
        // A T15 portal has no deposit cap, so a large deposit backlog does not gate the slot.
        let full_backlog = PRE_T15_MAX_UNPROCESSED_DEPOSITS;
        asserter.push_success(&atomic_slot_state(5, 5, false, U256::MAX, full_backlog));
        assert_eq!(tip_anchored(T15_PORTAL).await, Some(withdrawals.len()));
        // A pre-T15 portal with a full deposit backlog leaves no bounce-back capacity.
        asserter.push_success(&atomic_slot_state(5, 5, false, U256::MAX, full_backlog));
        assert_eq!(tip_anchored(PRE_T15_PORTAL).await, None);
        // A pre-T15 portal with headroom for one bounce-back processes only the head.
        asserter.push_success(&atomic_slot_state(5, 5, false, U256::MAX, full_backlog - 1));
        assert_eq!(tip_anchored(PRE_T15_PORTAL).await, Some(1));
        assert!(
            asserter.read_q().is_empty(),
            "tip-anchored path must not estimate"
        );
    }

    #[tokio::test]
    async fn combined_submission_encodes_pre_t15_withdrawals_without_sender_org() {
        let asserter = Asserter::new();
        let portal_address = address!("0x7069DeC4E64Fd07334A0933eDe836C17259c9B23");
        let submitter =
            BatchSubmitter::new(portal_address, mock_l1(asserter.clone()), test_chain_spec());
        let withdrawals = simple_withdrawals(1);
        let submit_call = test_submit_batch_call(&withdrawals);

        asserter.push_success(&atomic_slot_state(0, 0, false, U256::MAX, 0));
        asserter.push_success(&alloy_primitives::U64::from(500_000u64));
        asserter.push_success(&alloy_primitives::U64::from(1_000_000u64));
        let CombinedSubmission {
            request, processed, ..
        } = submitter
            .try_build_combined_submission_request(
                test_submission_request(
                    portal_address,
                    &submit_call,
                    Address::repeat_byte(0x22),
                    0,
                ),
                submit_call.withdrawalQueueHash,
                atomic_slot(&withdrawals, MAX_WITHDRAWAL_BATCH_GAS),
                PRE_T15_PORTAL,
            )
            .await
            .expect("pre-T15 slot with headroom is eligible");

        assert_eq!(processed, 1);
        let process =
            LegacyZonePortal::processWithdrawalsCall::abi_decode(&request.calls[1].input).unwrap();
        assert_eq!(process.withdrawals, vec![withdrawals[0].to_legacy()]);
        assert_eq!(process.remainingQueue, B256::ZERO);
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn combined_submission_processes_budget_prefix_and_leaves_rest_queued() {
        let asserter = Asserter::new();
        let submitter =
            BatchSubmitter::new(Address::ZERO, mock_l1(asserter.clone()), test_chain_spec());
        let withdrawals = simple_withdrawals(17);
        let submit_call = test_submit_batch_call(&withdrawals);
        let build = async |budget: u64| {
            submitter
                .try_build_combined_submission_request(
                    test_submission_request(
                        Address::ZERO,
                        &submit_call,
                        Address::repeat_byte(0x22),
                        0,
                    ),
                    submit_call.withdrawalQueueHash,
                    atomic_slot(&withdrawals, budget),
                    CombinedSubmissionContext {
                        anchors_to_current_tip: true,
                        legacy_withdrawal_abi: false,
                    },
                )
                .await
        };

        // The settlement ceiling bounds even the largest planner budget: only the prefix that
        // fits is processed, and the rest of the slot stays committed as the remaining queue.
        asserter.push_success(&atomic_slot_state(0, 0, false, U256::MAX, 0));
        let CombinedSubmission {
            request, processed, ..
        } = build(MAX_WITHDRAWAL_BATCH_GAS).await.unwrap();
        let prefix = build_withdrawal_batches(&withdrawals, MAX_ATOMIC_WITHDRAWAL_GAS, true)[0];
        assert_eq!(processed, prefix.len());
        assert!(processed < withdrawals.len());
        assert_eq!(
            request.inner.gas,
            Some(prefix.gas_limit() + SUBMIT_BATCH_GAS_LIMIT)
        );
        assert!(request.inner.gas.unwrap() <= MAX_ATOMIC_WITHDRAWAL_GAS + SUBMIT_BATCH_GAS_LIMIT);
        let process =
            ZonePortal::processWithdrawalsCall::abi_decode(&request.calls[1].input).unwrap();
        assert_eq!(process.withdrawals, withdrawals[..processed]);
        assert_eq!(
            process.remainingQueue,
            abi::Withdrawal::queue_hash(&withdrawals[processed..])
        );

        // A smaller planner budget shrinks the prefix to one withdrawal.
        let one_item_budget =
            build_withdrawal_batches(&withdrawals[..1], u64::MAX, true)[0].gas_limit();
        asserter.push_success(&atomic_slot_state(0, 0, false, U256::MAX, 0));
        let processed = build(one_item_budget).await.unwrap().processed;
        assert_eq!(processed, 1);
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn combined_submission_falls_back_to_submit_only() {
        let asserter = Asserter::new();
        let submitter =
            BatchSubmitter::new(Address::ZERO, mock_l1(asserter.clone()), test_chain_spec());
        let withdrawals = simple_withdrawals(2);
        let submit_call = test_submit_batch_call(&withdrawals);
        let eligible =
            async |submit_call: &legacySubmitBatchCall, slot: &[abi::Withdrawal], budget: u64| {
                submitter
                    .try_build_combined_submission_request(
                        test_submission_request(
                            Address::ZERO,
                            submit_call,
                            Address::repeat_byte(0x22),
                            0,
                        ),
                        submit_call.withdrawalQueueHash,
                        atomic_slot(slot, budget),
                        T15_PORTAL,
                    )
                    .await
                    .is_some()
            };
        let ready = atomic_slot_state(5, 5, false, U256::MAX, 0);

        // No withdrawals to process.
        assert!(!eligible(&test_submit_batch_call(&[]), &[], MAX_WITHDRAWAL_BATCH_GAS).await);
        // The slot does not hash to the withdrawal queue the batch commits to.
        assert!(
            !eligible(
                &test_submit_batch_call(&withdrawals[..1]),
                &withdrawals,
                MAX_WITHDRAWAL_BATCH_GAS
            )
            .await
        );
        // An oversized head singleton exceeds the budget.
        assert!(
            !eligible(
                &test_submit_batch_call(&withdrawals[..1]),
                &withdrawals[..1],
                1
            )
            .await
        );
        // A callback reserve that fits the planner budget still exceeds the settlement ceiling.
        let mut callback = test_withdrawal(Address::repeat_byte(0x33), 7);
        callback.gasLimit = MAX_ATOMIC_WITHDRAWAL_GAS;
        let callback_slot = vec![callback, withdrawals[0].clone()];
        assert!(
            !eligible(
                &test_submit_batch_call(&callback_slot),
                &callback_slot,
                MAX_WITHDRAWAL_BATCH_GAS
            )
            .await
        );
        assert!(
            asserter.read_q().is_empty(),
            "local eligibility checks must not touch L1"
        );

        // The portal queue still has a pending head slot.
        asserter.push_success(&atomic_slot_state(4, 5, false, U256::MAX, 0));
        assert!(!eligible(&submit_call, &withdrawals, MAX_WITHDRAWAL_BATCH_GAS).await);
        // The portal is paused.
        asserter.push_success(&atomic_slot_state(5, 5, true, U256::MAX, 0));
        assert!(!eligible(&submit_call, &withdrawals, MAX_WITHDRAWAL_BATCH_GAS).await);
        // The sequencer cannot fund the combined gas limit at the max fee.
        let short_balance = calc_gas_balance_spending(
            combined_gas_limit(&withdrawals),
            crate::TEMPO_L1_MAX_FEE_PER_GAS,
        ) - U256::from(1);
        asserter.push_success(&atomic_slot_state(5, 5, false, short_balance, 0));
        assert!(!eligible(&submit_call, &withdrawals, MAX_WITHDRAWAL_BATCH_GAS).await);
        // The portal state read fails.
        asserter.push_failure_msg("portal state read failed");
        assert!(!eligible(&submit_call, &withdrawals, MAX_WITHDRAWAL_BATCH_GAS).await);
        assert!(
            asserter.read_q().is_empty(),
            "a failed portal state gate must not estimate"
        );

        // Settlement alone needs more than its reserve, so callbacks could be short of gas.
        asserter.push_success(&ready);
        asserter.push_success(&alloy_primitives::U64::from(SUBMIT_BATCH_GAS_LIMIT + 1));
        assert!(!eligible(&submit_call, &withdrawals, MAX_WITHDRAWAL_BATCH_GAS).await);
        assert!(
            asserter.read_q().is_empty(),
            "an oversized settlement must not estimate the combined transaction"
        );
        // The settlement-only estimate fails.
        asserter.push_success(&ready);
        asserter.push_failure_msg("settlement estimate failed");
        assert!(!eligible(&submit_call, &withdrawals, MAX_WITHDRAWAL_BATCH_GAS).await);
        // The combined estimate exceeds the reserved combined budget.
        let settle_estimate = alloy_primitives::U64::from(SUBMIT_BATCH_GAS_LIMIT);
        asserter.push_success(&ready);
        asserter.push_success(&settle_estimate);
        asserter.push_success(&alloy_primitives::U64::from(u64::MAX));
        assert!(!eligible(&submit_call, &withdrawals, MAX_WITHDRAWAL_BATCH_GAS).await);
        // The combined estimate call itself fails (empty mock queue).
        asserter.push_success(&ready);
        asserter.push_success(&settle_estimate);
        assert!(!eligible(&submit_call, &withdrawals, MAX_WITHDRAWAL_BATCH_GAS).await);
        assert!(asserter.read_q().is_empty());
    }

    fn test_submission_request(
        portal: Address,
        call: &impl SolCall,
        from: Address,
        nonce: u64,
    ) -> TempoTransactionRequest {
        TempoTransactionRequest::default()
            .with_to(portal)
            .with_input(call.abi_encode())
            .with_from(from)
            .with_nonce(nonce)
            .with_nonce_key(SUBMIT_BATCH_NONCE_KEY)
            .with_max_fee_per_gas(crate::TEMPO_L1_MAX_FEE_PER_GAS)
            .with_max_priority_fee_per_gas(0)
    }

    #[tokio::test]
    async fn ancestry_header_cache_fetches_only_new_suffix() {
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();
        let submitter = BatchSubmitter::new(Address::ZERO, provider, test_chain_spec());
        *submitter.ancestry_header_cache.write() = LruMap::new(ByLength::new(4));

        let mut parent_hash = B256::ZERO;
        let mut headers = Vec::new();
        for number in 10..=15 {
            let (header, hash) = mock_l1_header(number, parent_hash);
            headers.push(header);
            parent_hash = hash;
        }

        // The initial range fetches its base plus all ancestry headers.
        for header in &headers[..5] {
            asserter.push_success(header);
        }
        let first = submitter.fetch_ancestry_headers(10, 14).await.unwrap();
        let expected_first = headers[1..5]
            .iter()
            .map(|header| Bytes::from(alloy_rlp::encode(&header.inner.inner)))
            .collect::<Vec<_>>();
        assert_eq!(first, expected_first);
        assert_eq!(submitter.ancestry_header_cache.read().len(), 4);

        // The overlapping range reuses blocks 11..=14 and fetches only block 15.
        // If the implementation repeats any cached RPC call, the mock has no
        // additional response queued and the test fails.
        asserter.push_success(&headers[5]);
        let second = submitter.fetch_ancestry_headers(11, 15).await.unwrap();
        let expected_second = headers[2..6]
            .iter()
            .map(|header| Bytes::from(alloy_rlp::encode(&header.inner.inner)))
            .collect::<Vec<_>>();
        assert_eq!(second, expected_second);

        let cache = submitter.ancestry_header_cache.read();
        assert!(cache.peek(&11).is_none());
        for block_number in 12..=15 {
            assert!(cache.peek(&block_number).is_some());
        }
    }

    #[tokio::test]
    async fn ancestry_header_cache_hits_do_not_rewrite_entries() {
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();
        let submitter = BatchSubmitter::new(Address::ZERO, provider, test_chain_spec());
        *submitter.ancestry_header_cache.write() = LruMap::new(ByLength::new(4));

        let mut parent_hash = B256::ZERO;
        for number in 10..=13 {
            let (header, hash) = mock_l1_header(number, parent_hash);
            asserter.push_success(&header);
            parent_hash = hash;
        }

        submitter.fetch_ancestry_headers(10, 13).await.unwrap();
        assert_eq!(
            submitter
                .ancestry_header_cache
                .read()
                .peek_oldest()
                .map(|(block_number, _)| *block_number),
            Some(10)
        );

        // Resolving a fully cached range must not promote or replace every hit.
        submitter.fetch_ancestry_headers(10, 12).await.unwrap();
        assert_eq!(
            submitter
                .ancestry_header_cache
                .read()
                .peek_oldest()
                .map(|(block_number, _)| *block_number),
            Some(10)
        );
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn anchor_resolution_accepts_observed_l1_tip() {
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();
        let submitter = BatchSubmitter::new(Address::ZERO, provider, test_chain_spec());

        let (header, hash) = mock_l1_header(100, B256::ZERO);
        asserter.push_success(&100_u64);
        asserter.push_success(&header);
        let anchor = submitter.resolve_batch_anchor(100).await.unwrap();

        assert_eq!(anchor.block_number(100), 100);
        assert_eq!(anchor.block_hash(), hash);
        assert!(anchor.ancestry_headers().is_empty());
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn anchor_resolution_waits_for_lagging_l1_tip() {
        let asserter = Asserter::new();
        let submitter =
            BatchSubmitter::new(Address::ZERO, mock_l1(asserter.clone()), test_chain_spec());

        let (header, hash) = mock_l1_header(101, B256::ZERO);
        asserter.push_success(&100_u64);
        asserter.push_success(&101_u64);
        asserter.push_success(&header);
        let started = Instant::now();
        let anchor = submitter.resolve_batch_anchor(101).await.unwrap();

        assert_eq!(anchor.block_hash(), hash);
        assert_eq!(started.elapsed(), L1_CATCH_UP_POLL_INTERVAL);
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn anchor_resolution_rejects_l1_block_after_catch_up_timeout() {
        let asserter = Asserter::new();
        let submitter =
            BatchSubmitter::new(Address::ZERO, mock_l1(asserter.clone()), test_chain_spec());

        let polls = L1_CATCH_UP_TIMEOUT.as_millis() / L1_CATCH_UP_POLL_INTERVAL.as_millis() + 1;
        for _ in 0..polls {
            asserter.push_success(&100_u64);
        }
        let err = match submitter.resolve_batch_anchor(101).await {
            Ok(_) => panic!("future L1 anchor was accepted"),
            Err(err) => err,
        };
        assert_eq!(
            err.to_string(),
            "L1 block 101 is not yet confirmed on L1 (tip=100)"
        );
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn prepared_anchor_survives_forward_head_drift() {
        let asserter = Asserter::new();
        let provider = mock_l1(asserter.clone());
        let submitter = BatchSubmitter::new(Address::ZERO, provider, test_chain_spec());
        let (header, hash) = mock_l1_header(162_196, B256::ZERO);
        let mut prepared = test_prepared_batch(120, 160_000);
        prepared.anchor = BatchAnchor::Ancestry {
            block_number: 162_196,
            block_hash: hash,
            ancestry_headers: vec![Bytes::from_static(&[1])],
        };

        asserter.push_success(&162_208_u64);
        asserter.push_success(&header);
        let observed_head = submitter.validate_prepared_anchor(&prepared).await.unwrap();

        assert_eq!(observed_head, 162_208);
        assert_eq!(prepared.anchor_block_number(), 162_196);
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn prepared_anchor_hard_expiry_requires_a_new_attempt() {
        let asserter = Asserter::new();
        let provider = mock_l1(asserter.clone());
        let submitter = BatchSubmitter::with_anchor_config(
            Address::ZERO,
            provider,
            test_chain_spec(),
            BatchAnchorConfig::new(10, 4).unwrap(),
        );
        let mut prepared = test_prepared_batch(120, 90);
        prepared.anchor = BatchAnchor::Ancestry {
            block_number: 100,
            block_hash: B256::repeat_byte(0x26),
            ancestry_headers: vec![Bytes::from_static(&[1])],
        };

        asserter.push_success(&110_u64);
        let error = submitter
            .validate_prepared_anchor(&prepared)
            .await
            .unwrap_err();

        assert!(matches!(error, BatchSubmitError::PreparedAnchorInvalid(_)));
        assert!(
            error
                .to_string()
                .contains("outside the EIP-2935 history window")
        );
        assert!(asserter.read_q().is_empty());
    }

    #[test]
    fn certificate_must_commit_the_prepared_anchor_exactly() {
        let submitter =
            BatchSubmitter::new(Address::ZERO, mock_l1(Asserter::new()), test_chain_spec());
        let prepared = test_prepared_batch(120, 100);
        let batch = &prepared.batch;
        let metadata = PortalSubmissionMetadata {
            withdrawal_batch_index: 0,
            stable: StablePortalMetadata {
                zone_id: 7,
                chain_id: 1,
            },
            sequencer_set_version: 3,
            sequencer_threshold: 1,
            signer_is_sequencer: true,
            verifier: Address::repeat_byte(2),
        };
        let attestation = SettlementAttestation {
            zoneId: 7,
            sequencerSetVersion: 3,
            zoneHeight: U256::from(batch.zone_height),
            withdrawalBatchIndex: U256::from(batch.withdrawal_batch_index),
            verifier: metadata.verifier,
            tempoBlockNumber: batch.tempo_block_number,
            anchorBlockNumber: prepared.anchor_block_number() + 12,
            anchorBlockHash: B256::repeat_byte(0x99),
            blockTransitionHash: keccak256(
                (batch.prev_block_hash, batch.next_block_hash).abi_encode(),
            ),
            depositQueueTransitionHash: keccak256(
                (
                    batch.prev_processed_deposit_hash,
                    batch.next_processed_deposit_hash,
                    batch.prev_deposit_number,
                    batch.next_deposit_number,
                )
                    .abi_encode(),
            ),
            tokenEnablementTransitionHash: B256::ZERO,
            withdrawalQueueHash: batch.withdrawal_queue_hash,
            verifierConfigHash: VerifierMode::NitroV1.config_hash(),
        };
        let certificate = SettlementCertificate {
            height: batch.zone_height,
            digest: B256::ZERO,
            attestation,
            signatures: Vec::new(),
        };

        let error = submitter
            .validate_certificate(
                &prepared,
                SettlementAbi::Legacy,
                batch.zone_height,
                metadata,
                VerifierMode::NitroV1,
                &certificate,
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("certificate anchor block changed")
        );
    }

    #[test]
    fn settlement_proof_enforces_verifier_mode_shape() {
        let (verifier_config, proof) = settlement_proof(VerifierMode::NoProof, None).unwrap();
        assert_eq!(verifier_config.as_ref(), &[2]);
        assert!(proof.is_empty());

        let empty_nitro = ProofBundle {
            verifier_config: Bytes::from_static(VerifierMode::NitroV1.config()),
            proof: Bytes::new(),
        };
        assert!(settlement_proof(VerifierMode::NitroV1, Some(&empty_nitro)).is_err());

        let mismatched = ProofBundle {
            verifier_config: Bytes::from_static(VerifierMode::NoProof.config()),
            proof: Bytes::new(),
        };
        assert!(settlement_proof(VerifierMode::NitroV1, Some(&mismatched)).is_err());
        assert!(settlement_proof(VerifierMode::NoProof, Some(&mismatched)).is_ok());

        let nonempty_no_proof = ProofBundle {
            verifier_config: Bytes::from_static(VerifierMode::NoProof.config()),
            proof: Bytes::from_static(&[0xaa]),
        };
        assert!(settlement_proof(VerifierMode::NoProof, Some(&nonempty_no_proof)).is_err());

        let bundle = ProofBundle {
            verifier_config: Bytes::from_static(VerifierMode::NitroV1.config()),
            proof: Bytes::from_static(&[0xaa, 0xbb]),
        };

        let (verifier_config, proof) =
            settlement_proof(VerifierMode::NitroV1, Some(&bundle)).unwrap();

        assert_eq!(verifier_config.as_ref(), VerifierMode::NitroV1.config());
        assert_eq!(proof.as_ref(), [0xaa, 0xbb]);
    }

    #[tokio::test]
    async fn submission_metadata_multicalls_mutable_values_and_caches_stable_values() {
        let asserter = Asserter::new();
        let portal_address = Address::repeat_byte(0x22);
        let signer = Address::repeat_byte(0x33);
        let verifier = Address::repeat_byte(0x44);
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();
        let submitter = BatchSubmitter::new(portal_address, provider, test_chain_spec());

        asserter.push_success(&abi_encode_multicall(vec![
            abi_word(7_u64),
            abi_word(11_u64),
            abi_word(U256::ONE),
            abi_word(true),
            abi_word(verifier),
            abi_word(42_u32),
            abi_word(U256::from(42431)),
        ]));
        let first = submitter.read_submission_metadata(signer).await.unwrap();
        assert_eq!(first.withdrawal_batch_index, 7);
        assert_eq!(first.sequencer_set_version, 11);
        assert!(first.signer_is_sequencer);
        assert_eq!(first.verifier, verifier);
        assert_eq!(first.stable.zone_id, 42);
        assert_eq!(first.stable.chain_id, 42431);

        let next_verifier = Address::repeat_byte(0x55);
        asserter.push_success(&abi_encode_multicall(vec![
            abi_word(8_u64),
            abi_word(12_u64),
            abi_word(U256::ONE),
            abi_word(false),
            abi_word(next_verifier),
        ]));
        let second = submitter.read_submission_metadata(signer).await.unwrap();
        assert_eq!(second.withdrawal_batch_index, 8);
        assert_eq!(second.sequencer_set_version, 12);
        assert!(!second.signer_is_sequencer);
        assert_eq!(second.verifier, next_verifier);
        assert_eq!(second.stable.zone_id, 42);
        assert_eq!(second.stable.chain_id, 42431);
        assert!(asserter.read_q().is_empty());
    }

    #[test]
    fn submission_metadata_requires_one_of_one_without_certificate() {
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(Asserter::new())
            .erased();
        let submitter = BatchSubmitter::new(Address::ZERO, provider, test_chain_spec());
        let batch = BatchData {
            zone_height: 1,
            tempo_block_number: 1,
            prev_block_hash: B256::ZERO,
            next_block_hash: B256::repeat_byte(0x11),
            prev_processed_deposit_hash: B256::ZERO,
            next_processed_deposit_hash: B256::ZERO,
            prev_deposit_number: 0,
            next_deposit_number: 0,
            prev_processed_token_count: 0,
            next_processed_token_count: 0,
            withdrawal_queue_hash: B256::ZERO,
            withdrawal_batch_index: 1,
        };
        let metadata = PortalSubmissionMetadata {
            withdrawal_batch_index: 0,
            stable: StablePortalMetadata {
                zone_id: 1,
                chain_id: 1,
            },
            sequencer_set_version: 1,
            sequencer_threshold: 2,
            signer_is_sequencer: true,
            verifier: Address::ZERO,
        };

        let err = submitter
            .validate_submission_metadata(&batch, metadata, false)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("supports only a 1-of-1 sequencer set")
        );

        submitter
            .validate_submission_metadata(&batch, metadata, true)
            .unwrap();
    }

    #[tokio::test]
    async fn direct_anchor_resolution_drops_ancestry_cache() {
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();
        let submitter = BatchSubmitter::new(Address::ZERO, provider, test_chain_spec());

        let cached_header = CachedAncestryHeader {
            parent_hash: B256::ZERO,
            hash: B256::repeat_byte(0x11),
            encoded: Bytes::from_static(&[0x01]),
        };
        assert!(
            submitter
                .ancestry_header_cache
                .write()
                .insert(98, cached_header)
        );

        let (header, hash) = mock_l1_header(99, B256::ZERO);
        asserter.push_success(&100_u64);
        asserter.push_success(&header);
        let anchor = submitter.resolve_batch_anchor(99).await.unwrap();

        assert_eq!(anchor.block_hash(), hash);
        assert!(submitter.ancestry_header_cache.read().is_empty());
        assert!(asserter.read_q().is_empty());
    }

    #[test]
    fn finds_processed_withdrawal_offset() {
        let withdrawals = vec![
            test_withdrawal(Address::with_last_byte(1), 100),
            test_withdrawal(Address::with_last_byte(2), 200),
            test_withdrawal(Address::with_last_byte(3), 300),
        ];
        let cases = [
            (
                "full queue",
                abi::Withdrawal::queue_hash(&withdrawals),
                Some(0),
            ),
            (
                "partial queue",
                abi::Withdrawal::queue_hash(&withdrawals[1..]),
                Some(1),
            ),
            (
                "partial queue suffix",
                abi::Withdrawal::queue_hash(&withdrawals[2..]),
                Some(2),
            ),
            ("fully consumed", B256::ZERO, Some(withdrawals.len())),
            ("corrupted hash", B256::repeat_byte(0xde), None),
        ];

        for (case, current_slot_hash, expected) in cases {
            assert_eq!(
                find_processed_offset(&withdrawals, current_slot_hash),
                expected,
                "{case}"
            );
        }
    }

    #[test]
    fn finds_processed_offset_for_empty_queue() {
        assert_eq!(find_processed_offset(&[], B256::ZERO), Some(0));
        assert_eq!(find_processed_offset(&[], B256::random()), None);
    }

    #[test]
    fn backward_log_query_window_is_bounded() {
        let hi = 10_000;
        let lo = backward_log_query_start(hi, 0);
        assert_eq!(lo, hi - LOG_QUERY_BLOCK_CHUNK + 1);
        assert_eq!(hi - lo + 1, LOG_QUERY_BLOCK_CHUNK);
        assert_eq!(backward_log_query_start(100, 50), 50);
    }

    fn test_batch_event(withdrawal_queue_hash: B256) -> BatchSubmitted {
        BatchSubmitted {
            withdrawalBatchIndex: 0,
            withdrawalQueueIndex: U256::ZERO,
            nextProcessedDepositQueueHash: B256::ZERO,
            nextBlockHash: B256::ZERO,
            withdrawalQueueHash: withdrawal_queue_hash,
            lastProcessedDepositNumber: 0,
            lastProcessedEnabledTokenCount: 0,
        }
    }

    #[test]
    fn decode_batch_submitted_from_receipt_logs() {
        let portal_address = address!("0x7069DeC4E64Fd07334A0933eDe836C17259c9B23");
        let provider = ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(Asserter::new())
            .erased();
        let submitter = BatchSubmitter::new(portal_address, provider, test_chain_spec());

        let event = BatchSubmitted {
            withdrawalBatchIndex: 7,
            withdrawalQueueIndex: U256::from(3),
            nextProcessedDepositQueueHash: B256::repeat_byte(0x11),
            nextBlockHash: B256::repeat_byte(0x22),
            withdrawalQueueHash: B256::repeat_byte(0x33),
            lastProcessedDepositNumber: 9,
            lastProcessedEnabledTokenCount: 5,
        };
        let log = alloy_rpc_types_eth::Log {
            inner: alloy_primitives::Log {
                address: portal_address,
                data: event.encode_log_data(),
            },
            ..Default::default()
        };
        let unrelated = alloy_rpc_types_eth::Log {
            inner: alloy_primitives::Log {
                address: Address::repeat_byte(0x99),
                data: event.encode_log_data(),
            },
            ..Default::default()
        };

        let decoded = submitter
            .decode_batch_submitted(&[unrelated.clone(), log])
            .unwrap();
        assert_eq!(decoded.withdrawalBatchIndex, 7);
        assert_eq!(decoded.withdrawalQueueIndex, U256::from(3));
        assert_eq!(decoded.nextBlockHash, B256::repeat_byte(0x22));
        assert_eq!(decoded.lastProcessedEnabledTokenCount, 5);

        let legacy = abi::LegacyBatchSubmitted {
            withdrawalBatchIndex: 6,
            withdrawalQueueIndex: U256::from(2),
            nextProcessedDepositQueueHash: B256::repeat_byte(0x44),
            nextBlockHash: B256::repeat_byte(0x55),
            withdrawalQueueHash: B256::repeat_byte(0x66),
            lastProcessedDepositNumber: 8,
        };
        let legacy_log = alloy_rpc_types_eth::Log {
            inner: alloy_primitives::Log {
                address: portal_address,
                data: legacy.encode_log_data(),
            },
            ..Default::default()
        };
        let decoded = submitter.decode_batch_submitted(&[legacy_log]).unwrap();
        assert_eq!(decoded.withdrawalBatchIndex, 6);
        assert_eq!(decoded.lastProcessedEnabledTokenCount, 0);

        assert!(submitter.decode_batch_submitted(&[unrelated]).is_err());
    }

    #[tokio::test]
    async fn finds_batch_events_by_logical_index_beyond_legacy_capacity() {
        let portal_address = address!("0x7069DeC4E64Fd07334A0933eDe836C17259c9B23");
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();
        let submitter = BatchSubmitter::new(portal_address, provider, test_chain_spec());

        asserter.push_success(&10_000_u64);
        let logs: Vec<_> = [99_u64, 100, 101]
            .into_iter()
            .map(|index| {
                let event = BatchSubmitted {
                    withdrawalBatchIndex: index + 20,
                    withdrawalQueueIndex: U256::from(index),
                    nextProcessedDepositQueueHash: B256::ZERO,
                    nextBlockHash: B256::from(U256::from(index + 1)),
                    withdrawalQueueHash: B256::from(U256::from(index + 2)),
                    lastProcessedDepositNumber: 0,
                    lastProcessedEnabledTokenCount: 0,
                };
                alloy_rpc_types_eth::Log {
                    inner: alloy_primitives::Log {
                        address: portal_address,
                        data: event.encode_log_data(),
                    },
                    block_number: Some(9_900 + index),
                    ..Default::default()
                }
            })
            .collect();
        asserter.push_success(&logs);

        let events = submitter.find_batch_events_by_index(99, 102).await.unwrap();

        assert_eq!(
            events.keys().copied().collect::<Vec<_>>(),
            vec![99, 100, 101]
        );
        assert_eq!(events[&99].withdrawalBatchIndex, 119);
        assert_eq!(events[&100].withdrawalQueueIndex, U256::from(100));
        assert_eq!(events[&101].withdrawalQueueIndex, U256::from(101));
        assert!(asserter.read_q().is_empty());
    }

    #[test]
    fn resolve_empty_range() {
        let result =
            resolve_pending_slots(5, 5, &BTreeMap::new(), &BTreeMap::new(), B256::ZERO).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn resolve_single_slot_unprocessed() {
        let w0 = test_withdrawal(Address::with_last_byte(1), 100);
        let w1 = test_withdrawal(Address::with_last_byte(2), 200);
        let withdrawals = vec![w0, w1];
        let full_hash = abi::Withdrawal::queue_hash(&withdrawals);

        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(full_hash));
        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, withdrawals);

        let result = resolve_pending_slots(5, 6, &events, &slot_withdrawals, full_hash).unwrap();
        let returned = result.get(&5).unwrap();
        assert_eq!(returned.len(), 2);
        assert_eq!(abi::Withdrawal::queue_hash(returned), full_hash);
    }

    #[test]
    fn resolve_single_slot_partially_processed() {
        let w0 = test_withdrawal(Address::with_last_byte(1), 100);
        let w1 = test_withdrawal(Address::with_last_byte(2), 200);
        let w2 = test_withdrawal(Address::with_last_byte(3), 300);
        let withdrawals = vec![w0, w1, w2];
        let full_hash = abi::Withdrawal::queue_hash(&withdrawals);
        // head_slot_hash reflects that w0 has been processed (hash of remaining [w1, w2])
        let head_slot_hash = abi::Withdrawal::queue_hash(&withdrawals[1..]);

        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(full_hash));
        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, withdrawals);

        let result =
            resolve_pending_slots(5, 6, &events, &slot_withdrawals, head_slot_hash).unwrap();
        let returned = result.get(&5).unwrap();
        assert_eq!(returned.len(), 2);
        assert_eq!(abi::Withdrawal::queue_hash(returned), head_slot_hash);
    }

    #[test]
    fn resolve_single_pending_slot_rejects_zero_hash() {
        let w0 = test_withdrawal(Address::with_last_byte(1), 100);
        let withdrawals = vec![w0];
        let full_hash = abi::Withdrawal::queue_hash(&withdrawals);

        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(full_hash));
        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, withdrawals);

        let error =
            resolve_pending_slots(5, 6, &events, &slot_withdrawals, B256::ZERO).unwrap_err();
        assert!(error.to_string().contains("head slot 5 is zero"));
    }

    #[test]
    fn resolve_multiple_slots() {
        let w0 = test_withdrawal(Address::with_last_byte(1), 100);
        let w1 = test_withdrawal(Address::with_last_byte(2), 200);
        let w2 = test_withdrawal(Address::with_last_byte(3), 300);

        let head_withdrawals = vec![w0];
        let tail_withdrawals = vec![w1, w2];

        let head_hash = abi::Withdrawal::queue_hash(&head_withdrawals);
        let tail_hash = abi::Withdrawal::queue_hash(&tail_withdrawals);

        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(head_hash));
        events.insert(6, test_batch_event(tail_hash));

        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, head_withdrawals);
        slot_withdrawals.insert(6, tail_withdrawals);

        // head slot fully unprocessed (head_slot_hash == full hash of slot 5)
        let result = resolve_pending_slots(5, 7, &events, &slot_withdrawals, head_hash).unwrap();
        let slot5 = result.get(&5).unwrap();
        let slot6 = result.get(&6).unwrap();
        assert_eq!(slot5.len(), 1);
        assert_eq!(slot6.len(), 2);
        assert_eq!(abi::Withdrawal::queue_hash(slot5), head_hash);
        assert_eq!(abi::Withdrawal::queue_hash(slot6), tail_hash);
    }

    #[test]
    fn resolve_hash_mismatch_skipped() {
        let w0 = test_withdrawal(Address::with_last_byte(1), 100);
        let withdrawals = vec![w0];
        let wrong_hash = B256::repeat_byte(0xab);

        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(wrong_hash));
        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, withdrawals);

        let result = resolve_pending_slots(5, 6, &events, &slot_withdrawals, B256::ZERO);
        assert!(result.is_err());
    }

    #[test]
    fn resolve_missing_event_skipped() {
        let w0 = test_withdrawal(Address::with_last_byte(1), 100);
        let withdrawals = vec![w0];

        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, withdrawals);

        // No event for slot 5
        let result = resolve_pending_slots(5, 6, &BTreeMap::new(), &slot_withdrawals, B256::ZERO);
        assert!(result.is_err());
    }

    #[test]
    fn resolve_head_partial_with_non_head_slot() {
        let w0 = test_withdrawal(Address::with_last_byte(1), 100);
        let w1 = test_withdrawal(Address::with_last_byte(2), 200);
        let w2 = test_withdrawal(Address::with_last_byte(3), 300);

        let head_withdrawals = vec![w0, w1];
        let non_head_withdrawals = vec![w2];

        let head_hash = abi::Withdrawal::queue_hash(&head_withdrawals);
        let non_head_hash = abi::Withdrawal::queue_hash(&non_head_withdrawals);
        // w0 already processed, head_slot_hash = hash of [w1] only
        let head_slot_hash = abi::Withdrawal::queue_hash(&head_withdrawals[1..]);

        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(head_hash));
        events.insert(6, test_batch_event(non_head_hash));

        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, head_withdrawals);
        slot_withdrawals.insert(6, non_head_withdrawals);

        let result =
            resolve_pending_slots(5, 7, &events, &slot_withdrawals, head_slot_hash).unwrap();
        // Head slot trimmed to 1 remaining withdrawal
        assert_eq!(result.get(&5).unwrap().len(), 1);
        assert_eq!(
            abi::Withdrawal::queue_hash(result.get(&5).unwrap()),
            head_slot_hash
        );
        // Non-head slot fully present
        assert_eq!(result.get(&6).unwrap().len(), 1);
        assert_eq!(
            abi::Withdrawal::queue_hash(result.get(&6).unwrap()),
            non_head_hash
        );
    }

    #[test]
    fn resolve_empty_withdrawals_vec_skipped() {
        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(B256::repeat_byte(0x11)));

        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, vec![]);

        let result = resolve_pending_slots(5, 6, &events, &slot_withdrawals, B256::ZERO);
        assert!(result.is_err());
    }

    #[test]
    fn resolve_missing_withdrawals_data_skipped() {
        let w = test_withdrawal(Address::with_last_byte(1), 100);
        let hash = abi::Withdrawal::queue_hash(std::slice::from_ref(&w));

        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(hash));
        // slot_withdrawals has no entry for slot 5
        let slot_withdrawals = BTreeMap::new();

        let result = resolve_pending_slots(5, 6, &events, &slot_withdrawals, hash);
        assert!(result.is_err());
    }

    #[test]
    fn resolve_head_slot_corrupted_hash_skipped() {
        let w = test_withdrawal(Address::with_last_byte(1), 100);
        let withdrawals = vec![w];
        let full_hash = abi::Withdrawal::queue_hash(&withdrawals);
        // head_slot_hash doesn't match any tail of the withdrawal list
        let corrupted_hash = B256::repeat_byte(0xde);

        let mut events = BTreeMap::new();
        events.insert(5, test_batch_event(full_hash));
        let mut slot_withdrawals = BTreeMap::new();
        slot_withdrawals.insert(5, withdrawals);

        let result = resolve_pending_slots(5, 6, &events, &slot_withdrawals, corrupted_hash);
        assert!(result.is_err());
    }
}

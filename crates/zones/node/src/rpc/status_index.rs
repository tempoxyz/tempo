//! Follows the Zone and its portal to feed the [`StatusIndex`] served by `zone_getDepositStatus`
//! and `zone_getWithdrawalStatus`.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use alloy_consensus::{BlockHeader as _, Sealable as _, transaction::TxHashRef as _};
use alloy_primitives::{Address, B256};
use alloy_provider::{DynProvider, Provider as _};
use alloy_rpc_types_eth::{Filter, Log};
use alloy_sol_types::SolEvent as _;
use eyre::{OptionExt as _, WrapErr as _};
use futures::StreamExt as _;
use reth_provider::{BlockReader, CanonStateSubscriptions, ProviderError, PruneCheckpointReader};
use reth_prune_types::{MINIMUM_UNWIND_SAFE_DISTANCE, PruneCheckpoint, PruneSegment};
use reth_storage_api::StateProviderFactory;
use tempo_alloy::TempoNetwork;
use tempo_contracts::zones::{LegacyTempoAdvanced, TempoAdvanced, ZONE_INBOX_ADDRESS};
use tempo_primitives::{Block, TempoReceipt};
use tracing::{error, instrument, warn};
use zone_l1::{TempoStateExt as _, rpc::TIMEOUT};
use zone_rpc::status::{IndexedBlock, StatusIndex};

/// Directory of the status index in the node's data directory.
pub(crate) const STATUS_INDEX_DIR_NAME: &str = "zone-status";
/// Most Tempo blocks one portal log query spans.
const PORTAL_LOG_BLOCK_CHUNK: u64 = 5_000;
/// Delay before retrying after a failed local or Tempo read.
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// Portal log queries that succeed in a row before the range a query spans doubles again.
const PORTAL_LOG_GROW_AFTER: u32 = 16;

/// Applies every canonical Zone block after the index's head to `index`, from Zone genesis
/// when it is empty, with the portal logs of the Tempo blocks each one imports. Runs until the
/// canonical state stream closes, or until the task executor drops it, with any retry sleep, on
/// shutdown.
///
/// Blocks the Zone reorged out are unwound first, and the index is rebuilt from genesis when it
/// cannot unwind far enough. Failed reads are retried. If the node pruned Zone state or receipts
/// the index still needs, it logs an error, clears the index, whose IDs then all return `None`,
/// and returns.
pub async fn follow_status_index<P>(
    provider: P,
    l1_provider: DynProvider<TempoNetwork>,
    portal: Address,
    index: Arc<StatusIndex>,
) where
    P: BlockReader<Block = Block, Receipt = TempoReceipt>
        + StateProviderFactory
        + PruneCheckpointReader
        + CanonStateSubscriptions,
{
    let mut portal_logs = PortalLogs::default();
    let mut notifications = provider.canonical_state_stream();
    loop {
        match apply_through_head(&provider, &l1_provider, portal, &index, &mut portal_logs).await {
            Ok(()) => {
                // Each notification only wakes the loop; blocks are read from the provider, so a
                // lagging stream skips none.
                if notifications.next().await.is_none() {
                    return;
                }
            }
            Err(error) if error.downcast_ref::<Pruned>().is_some() => {
                error!(target: "zone::rpc::status", %error, "status index cannot be built from Zone genesis; deposit and withdrawal statuses are unavailable");
                if let Err(error) = index.clear() {
                    error!(target: "zone::rpc::status", %error, "failed to clear the status index");
                }
                return;
            }
            Err(error) => {
                warn!(target: "zone::rpc::status", %error, "status index cannot advance; retrying");
                tokio::time::sleep(RETRY_DELAY).await;
            }
        }
    }
}

/// Applies every canonical Zone block after the index's head, through the current head.
///
/// Returns a [`Pruned`] error if the node no longer has the state or receipts of a Zone block the
/// index has not applied.
#[instrument(skip_all)]
async fn apply_through_head<P>(
    provider: &P,
    l1_provider: &DynProvider<TempoNetwork>,
    portal: Address,
    index: &StatusIndex,
    portal_logs: &mut PortalLogs,
) -> eyre::Result<()>
where
    P: BlockReader<Block = Block, Receipt = TempoReceipt>
        + StateProviderFactory
        + PruneCheckpointReader,
{
    loop {
        let Some(head) = canonical_head(provider, index)? else {
            let hash = provider
                .block_hash(0)?
                .ok_or_eyre("missing Zone genesis block hash")?;
            let tempo_block_number = match provider
                .state_by_block_hash(hash)
                .and_then(|state| state.tempo_block_number())
            {
                Err(ProviderError::StateAtBlockPruned(_)) => {
                    return Err(Pruned {
                        number: 0,
                        data: "state",
                    }
                    .into());
                }
                result => result?,
            };
            let genesis = IndexedBlock {
                number: 0,
                hash,
                tempo_block_number,
            };
            index.apply_block(genesis, B256::ZERO, &[], [])?;
            continue;
        };
        let number = head.number + 1;
        let Some(block) = provider.block_by_number(number)? else {
            return Ok(());
        };
        // Receipts are read by the hash of the body just read, so a reorg between the two reads
        // cannot pair the body with another block's receipts.
        let hash = block.header.hash_slow();
        let receipts = match provider.receipts_by_block(hash.into())? {
            Some(receipts) if receipts.len() == block.body.transactions.len() => receipts,
            _ if receipts_pruned(provider, number)? => {
                return Err(Pruned {
                    number,
                    data: "receipts",
                }
                .into());
            }
            _ => eyre::bail!(
                "missing receipts of Zone block {number}, which was likely reorged out while it was read"
            ),
        };

        let mut tempo_block_number = head.tempo_block_number;
        let mut logs = Vec::new();
        if let Some(anchor) = tempo_anchor(&receipts)
            && anchor > tempo_block_number
        {
            logs = portal_logs
                .take(
                    provider,
                    l1_provider,
                    portal,
                    tempo_block_number + 1,
                    anchor,
                )
                .await?;
            tempo_block_number = anchor;
        }
        index.apply_block(
            IndexedBlock {
                number,
                hash,
                tempo_block_number,
            },
            block.header.parent_hash(),
            &logs,
            block
                .body
                .transactions
                .iter()
                .zip(&receipts)
                .map(|(transaction, receipt)| (*transaction.tx_hash(), receipt.logs.as_slice())),
        )?;
        // Backfilling from genesis applies blocks without awaiting anything else.
        tokio::task::yield_now().await;
    }
}

/// Whether the node pruned the receipts of Zone block `number`. A block that is reorged out and back
/// while it is read also misses its receipts, and a retry reads them, so only the node's pruning
/// proves it.
fn receipts_pruned(
    provider: &(impl PruneCheckpointReader + BlockReader),
    number: u64,
) -> eyre::Result<bool> {
    Ok(pruned(
        provider.get_prune_checkpoint(PruneSegment::Receipts)?,
        provider.get_prune_checkpoint(PruneSegment::ContractLogs)?,
        number,
        provider.best_block_number()?,
    ))
}

/// Whether a node with these `Receipts` and `ContractLogs` prune checkpoints and head `best` pruned
/// receipts of block `number`. Receipt pruning removes every receipt through its checkpoint.
/// Contract log filtering removes the receipts of other contracts through
/// [`MINIMUM_UNWIND_SAFE_DISTANCE`] blocks below the head, past its own checkpoint.
fn pruned(
    receipts: Option<PruneCheckpoint>,
    contract_logs: Option<PruneCheckpoint>,
    number: u64,
    best: u64,
) -> bool {
    receipts
        .and_then(|checkpoint| checkpoint.block_number)
        .is_some_and(|pruned| pruned >= number)
        || (contract_logs.is_some() && number.saturating_add(MINIMUM_UNWIND_SAFE_DISTANCE) <= best)
}

/// The node pruned the state or receipts of a Zone block the index has not applied, so the index
/// cannot be built from genesis.
#[derive(Debug, thiserror::Error)]
#[error("the node pruned the {data} of Zone block {number}")]
struct Pruned {
    number: u64,
    data: &'static str,
}

/// Portal logs fetched ahead of the Zone blocks that import their Tempo blocks, so a follower that
/// is catching up queries many Tempo blocks at once instead of once per Zone block.
#[derive(Debug)]
struct PortalLogs {
    /// First Tempo block whose logs [`Self::logs`] holds.
    from: u64,
    /// First Tempo block not fetched yet.
    end: u64,
    /// Every portal log in Tempo blocks `from..end`, in chain order.
    logs: VecDeque<Log>,
    /// Most Tempo blocks a query spans. A failed query halves it, so an endpoint that caps query
    /// ranges or times out on large ones is still served, and [`PORTAL_LOG_GROW_AFTER`] queries
    /// in a row that succeed double it, up to [`PORTAL_LOG_BLOCK_CHUNK`], so a passing failure
    /// does not slow the rest of a backfill.
    limit: u64,
    /// Queries that succeeded since [`Self::limit`] last changed.
    successes: u32,
}

impl Default for PortalLogs {
    fn default() -> Self {
        Self {
            from: 0,
            end: 0,
            logs: VecDeque::new(),
            limit: PORTAL_LOG_BLOCK_CHUNK,
            successes: 0,
        }
    }
}

impl PortalLogs {
    /// Takes the portal logs in Tempo blocks `from..=to`, fetching them if needed. A fetch also
    /// covers the Tempo blocks after `to` that the Zone's latest state imported, for the Zone blocks
    /// after this one. The Zone imports Tempo blocks only once they are finalized, so their logs
    /// never change.
    async fn take(
        &mut self,
        provider: &impl StateProviderFactory,
        l1_provider: &DynProvider<TempoNetwork>,
        portal: Address,
        from: u64,
        to: u64,
    ) -> eyre::Result<Vec<Log>> {
        if self.from != from {
            self.from = from;
            self.end = from;
            self.logs.clear();
        }
        if self.end <= to {
            let imported = provider.latest()?.tempo_block_number()?.max(to);
            while self.end <= to {
                let start = self.end;
                let last = imported.min(start.saturating_add(self.limit - 1));
                let filter = Filter::new()
                    .address(portal)
                    .from_block(start)
                    .to_block(last);
                let failed =
                    || format!("failed to fetch portal logs in Tempo blocks {start}..={last}");
                let result =
                    match tokio::time::timeout(TIMEOUT, l1_provider.get_logs(&filter)).await {
                        Ok(result) => result.map_err(eyre::Report::new),
                        Err(_) => Err(eyre::eyre!("timed out after {TIMEOUT:?}")),
                    };
                let logs = match result {
                    Ok(logs) => logs,
                    Err(error) => {
                        // The endpoint may cap the range or time out on it, so the retry spans
                        // half of it.
                        self.limit = (last - start).div_ceil(2).max(1);
                        self.successes = 0;
                        return Err(error).wrap_err_with(failed);
                    }
                };
                self.successes += 1;
                if self.successes >= PORTAL_LOG_GROW_AFTER {
                    self.limit = self.limit.saturating_mul(2).min(PORTAL_LOG_BLOCK_CHUNK);
                    self.successes = 0;
                }
                for log in &logs {
                    log.block_number
                        .ok_or_eyre("portal log without a block number")?;
                }
                self.logs.extend(logs);
                self.end = last + 1;
            }
        }
        let count = self
            .logs
            .partition_point(|log| log.block_number.is_some_and(|number| number <= to));
        self.from = to + 1;
        Ok(self.logs.drain(..count).collect())
    }
}

/// The index's head once it is canonical, or `None` if the index is empty. Unwinds blocks the
/// Zone reorged out, and clears the index if it cannot unwind to a canonical block.
fn canonical_head<P: BlockReader>(
    provider: &P,
    index: &StatusIndex,
) -> eyre::Result<Option<IndexedBlock>> {
    let mut head = index.head()?;
    while let Some(block) = head {
        if provider.block_hash(block.number)? == Some(block.hash) {
            break;
        }
        warn!(target: "zone::rpc::status", number = block.number, "Zone reorg; unwinding the status index");
        head = index.unwind_head()?;
        if head.is_none() {
            warn!(target: "zone::rpc::status", "Zone reorg deeper than the status index can unwind; rebuilding it from genesis");
            index.clear()?;
        }
    }
    Ok(head)
}

/// The Tempo block a Zone block's `advanceTempo` imported, or `None` for a block that imports
/// none or only advances its checkpoint, whose Tempo blocks the next full import covers.
fn tempo_anchor(receipts: &[TempoReceipt]) -> Option<u64> {
    receipts
        .iter()
        .flat_map(|receipt| &receipt.logs)
        .filter(|log| log.address == ZONE_INBOX_ADDRESS)
        .find_map(|log| {
            let topic0 = log.topics().first()?;
            if *topic0 == TempoAdvanced::SIGNATURE_HASH {
                TempoAdvanced::decode_log(log)
                    .ok()
                    .map(|event| event.tempoBlockNumber)
            } else if *topic0 == LegacyTempoAdvanced::SIGNATURE_HASH {
                LegacyTempoAdvanced::decode_log(log)
                    .ok()
                    .map(|event| event.tempoBlockNumber)
            } else {
                None
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{BlockBody, Header, SignableTransaction as _, TxLegacy};
    use alloy_primitives::{Bytes, Signature, U256};
    use alloy_provider::ProviderBuilder;
    use alloy_sol_types::SolEvent;
    use alloy_transport::mock::Asserter;
    use reth_provider::{
        BlockHashReader as _, BlockNumReader as _,
        test_utils::{ExtendedAccount, MockEthProvider},
    };
    use tempo_contracts::zones::{
        BatchSubmitted, IZoneInbox, IZoneOutbox, Withdrawal, ZONE_OUTBOX_ADDRESS, ZonePortal,
    };
    use tempo_primitives::{TempoHeader, TempoPrimitives, TempoTxEnvelope, TempoTxType};
    use zone_precompiles::tempo_state::TEMPO_BLOCK_NUMBER_SLOT;
    use zone_primitives::constants::TEMPO_STATE_ADDRESS;
    use zone_rpc::types::{DepositState, DepositStatus, WithdrawalState, WithdrawalStatus};

    const PORTAL: Address = Address::repeat_byte(0xaa);
    const TOKEN: Address = Address::repeat_byte(0x20);
    const USER: Address = Address::repeat_byte(0x22);
    const RECIPIENT: Address = Address::repeat_byte(0x33);
    const REFUND_TO: Address = Address::repeat_byte(0x11);
    const CREDITED: B256 = B256::repeat_byte(1);
    const FAILED: B256 = B256::repeat_byte(2);

    /// One Zone block: a salt that tells forks apart, and each transaction's receipt logs, with the
    /// portal logs of the Tempo blocks it imports.
    struct TestBlock {
        salt: u64,
        transactions: Vec<Vec<alloy_primitives::Log>>,
        portal_logs: Vec<Log>,
    }

    fn receipt(logs: Vec<alloy_primitives::Log>) -> TempoReceipt {
        TempoReceipt {
            tx_type: TempoTxType::Legacy,
            success: true,
            cumulative_gas_used: 0,
            logs,
        }
    }

    fn zone_log(address: Address, event: impl SolEvent) -> alloy_primitives::Log {
        alloy_primitives::Log {
            address,
            data: event.encode_log_data(),
        }
    }

    fn portal_log(event: impl SolEvent) -> Log {
        Log {
            inner: alloy_primitives::Log {
                address: PORTAL,
                data: event.encode_log_data(),
            },
            transaction_hash: Some(B256::repeat_byte(0xee)),
            ..Default::default()
        }
    }

    fn advanced(tempo_block_number: u64, last: u64, count: u64) -> alloy_primitives::Log {
        zone_log(
            ZONE_INBOX_ADDRESS,
            TempoAdvanced {
                tempoBlockHash: B256::ZERO,
                tempoBlockNumber: tempo_block_number,
                depositsProcessed: U256::from(count),
                newProcessedDepositQueueHash: B256::ZERO,
                lastProcessedDepositNumber: last,
                lastProcessedEnabledTokenCount: 1,
            },
        )
    }

    fn requested(index: u64, sender: Address, to: Address, nonce: u64) -> alloy_primitives::Log {
        zone_log(
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::WithdrawalRequested {
                withdrawalIndex: index,
                sender,
                token: TOKEN,
                to,
                amount: 100,
                fee: 0,
                memo: B256::ZERO,
                gasLimit: 0,
                fallbackNonce: nonce,
                data: Bytes::new(),
                revealTo: Bytes::new(),
            },
        )
    }

    fn deposit_made(deposit_hash: B256, number: u64) -> Log {
        portal_log(ZonePortal::DepositMade {
            newCurrentDepositQueueHash: deposit_hash,
            sender: USER,
            token: TOKEN,
            netAmount: 100,
            fee: 0,
            keyIndex: U256::ZERO,
            ephemeralPubkeyX: B256::ZERO,
            ephemeralPubkeyYParity: 2,
            ciphertext: Bytes::new(),
            nonce: Default::default(),
            tag: Default::default(),
            tempoRefundRecipient: REFUND_TO,
            depositNumber: number,
        })
    }

    fn genesis(salt: u64) -> TestBlock {
        TestBlock {
            salt,
            transactions: Vec::new(),
            portal_logs: Vec::new(),
        }
    }

    /// Blocks 1 and 2: a user withdrawal and deposit 1 are seen before the `advanceTempo` that
    /// sees deposit 2 processes both, crediting deposit 1 and refunding deposit 2.
    fn deposits() -> [TestBlock; 2] {
        [
            TestBlock {
                salt: 0,
                transactions: vec![vec![advanced(5, 0, 0), requested(0, USER, RECIPIENT, 1)]],
                portal_logs: vec![deposit_made(CREDITED, 1)],
            },
            TestBlock {
                salt: 0,
                transactions: vec![vec![
                    zone_log(
                        ZONE_INBOX_ADDRESS,
                        IZoneInbox::DepositProcessed {
                            depositHash: CREDITED,
                            sender: USER,
                            to: RECIPIENT,
                            token: TOKEN,
                            amount: 100,
                            memo: B256::ZERO,
                        },
                    ),
                    requested(1, Address::ZERO, REFUND_TO, 0),
                    advanced(10, 2, 2),
                ]],
                portal_logs: vec![deposit_made(FAILED, 2)],
            },
        ]
    }

    /// Blocks 3 and 4: the two withdrawals are batched, accepted and paid.
    fn payouts() -> [TestBlock; 2] {
        [
            TestBlock {
                salt: 0,
                transactions: vec![vec![zone_log(
                    ZONE_OUTBOX_ADDRESS,
                    IZoneOutbox::BatchFinalized {
                        withdrawalQueueHash: B256::ZERO,
                        withdrawalBatchIndex: 1,
                    },
                )]],
                portal_logs: Vec::new(),
            },
            TestBlock {
                salt: 0,
                transactions: vec![vec![advanced(20, 2, 0)]],
                portal_logs: vec![
                    portal_log(BatchSubmitted {
                        withdrawalBatchIndex: 1,
                        withdrawalQueueIndex: U256::from(1),
                        nextProcessedDepositQueueHash: B256::ZERO,
                        nextBlockHash: B256::ZERO,
                        withdrawalQueueHash: B256::ZERO,
                        lastProcessedDepositNumber: 2,
                        lastProcessedEnabledTokenCount: 1,
                    }),
                    portal_log(ZonePortal::WithdrawalProcessed {
                        to: RECIPIENT,
                        senderTag: user_sender_tag(0),
                        token: TOKEN,
                        amount: 100,
                        callbackSuccess: true,
                    }),
                    portal_log(ZonePortal::DepositBounceBack_0 {
                        tempoRefundRecipient: REFUND_TO,
                        token: TOKEN,
                        amount: 97,
                        bouncebackFee: 3,
                    }),
                ],
            },
        ]
    }

    /// Transaction `index` of Zone block `number` on fork `salt`.
    fn transaction(number: u64, index: u64, salt: u64) -> TempoTxEnvelope {
        TempoTxEnvelope::Legacy(
            TxLegacy {
                nonce: number * 1_000 + index,
                gas_limit: salt,
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        )
    }

    /// The `senderTag` of the user withdrawal [`deposits`] requests on fork `salt`.
    fn user_sender_tag(salt: u64) -> B256 {
        Withdrawal::sender_tag(USER, *transaction(1, 0, salt).tx_hash(), 1)
    }

    /// The portal logs of the Tempo blocks `block` imports, all in its anchor, or `None` if it
    /// imports none.
    fn imported_logs(block: &TestBlock) -> Option<Vec<Log>> {
        let receipts: Vec<_> = block.transactions.iter().cloned().map(receipt).collect();
        let anchor = tempo_anchor(&receipts)?;
        Some(
            block
                .portal_logs
                .iter()
                .map(|log| Log {
                    block_number: Some(anchor),
                    ..log.clone()
                })
                .collect(),
        )
    }

    /// The `(fromBlock, toBlock)` of each `eth_getLogs` sent to `asserter`, taking them.
    fn queried_ranges(asserter: &Asserter) -> Vec<(u64, u64)> {
        asserter
            .take_requests()
            .iter()
            .map(|request| {
                assert_eq!(request.method(), "eth_getLogs");
                let params: [Filter; 1] =
                    serde_json::from_str(request.params().unwrap().get()).unwrap();
                let [filter] = params;
                (
                    filter.get_from_block().unwrap(),
                    filter.get_to_block().unwrap(),
                )
            })
            .collect()
    }

    /// Sets the Tempo block the latest state of `provider` imported.
    fn set_imported(provider: &MockEthProvider<TempoPrimitives>, tempo_block_number: u64) {
        provider.add_account(
            TEMPO_STATE_ADDRESS,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                TEMPO_BLOCK_NUMBER_SLOT.into(),
                U256::from(tempo_block_number),
            )]),
        );
    }

    /// Appends `blocks` to the canonical chain of `provider`, the first being genesis when it has
    /// none, and queues each block's portal logs on `asserter` if it imports a Tempo block.
    fn extend(
        provider: &MockEthProvider<TempoPrimitives>,
        asserter: &Asserter,
        blocks: &[TestBlock],
    ) {
        for block in blocks {
            let (number, parent_hash) = match provider.best_block_number() {
                Ok(best) => (best + 1, provider.block_hash(best).unwrap().unwrap()),
                Err(_) => (0, B256::ZERO),
            };
            let header = TempoHeader {
                inner: Header {
                    number,
                    parent_hash,
                    timestamp: block.salt,
                    ..Default::default()
                },
                ..Default::default()
            };
            let transactions = (0..)
                .zip(&block.transactions)
                .map(|(index, _)| transaction(number, index, block.salt))
                .collect();
            let receipts: Vec<_> = block.transactions.iter().cloned().map(receipt).collect();
            if let Some(logs) = imported_logs(block) {
                asserter.push_success(&logs);
            }
            provider.add_block(
                header.hash_slow(),
                Block {
                    header,
                    body: BlockBody {
                        transactions,
                        ommers: Vec::new(),
                        withdrawals: None,
                    },
                },
            );
            provider.add_receipts(number, receipts);
        }
    }

    fn l1(asserter: &Asserter) -> DynProvider<TempoNetwork> {
        ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased()
    }

    /// The index opened in `dir` after following `blocks` from genesis in one pass.
    async fn backfilled(dir: &tempfile::TempDir, blocks: &[TestBlock]) -> StatusIndex {
        let (provider, asserter) = (MockEthProvider::<TempoPrimitives>::new(), Asserter::new());
        extend(&provider, &asserter, blocks);
        let index = StatusIndex::open(dir.path(), PORTAL).unwrap();
        apply_through_head(
            &provider,
            &l1(&asserter),
            PORTAL,
            &index,
            &mut PortalLogs::default(),
        )
        .await
        .unwrap();
        index
    }

    type Statuses = (
        Option<IndexedBlock>,
        Vec<Option<DepositStatus>>,
        Vec<Option<WithdrawalStatus>>,
    );

    fn statuses(index: &StatusIndex, sender_tags: &[B256]) -> Statuses {
        (
            index.head().unwrap(),
            [CREDITED, FAILED]
                .iter()
                .map(|deposit_hash| index.deposit_status(*deposit_hash).unwrap())
                .collect(),
            sender_tags
                .iter()
                .map(|sender_tag| index.withdrawal_status(*sender_tag).unwrap())
                .collect(),
        )
    }

    fn chain_a() -> Vec<TestBlock> {
        let mut blocks = vec![genesis(0)];
        blocks.extend(deposits());
        blocks.extend(payouts());
        blocks
    }

    #[tokio::test]
    async fn backfill_from_genesis_matches_live_following_across_restarts() {
        let backfill_dir = tempfile::tempdir().unwrap();
        let backfill = statuses(
            &backfilled(&backfill_dir, &chain_a()).await,
            &[user_sender_tag(0)],
        );
        let (_, deposits, withdrawals) = &backfill;
        let refund = deposits[1].as_ref().unwrap().refund.as_deref().unwrap();
        assert!(deposits.iter().flatten().all(|deposit| deposit.settled));
        assert_eq!(
            deposits[0].as_ref().unwrap().status,
            DepositState::Processed
        );
        assert_eq!(deposits[1].as_ref().unwrap().status, DepositState::Failed);
        assert_eq!(
            (refund.id, refund.status),
            (FAILED, WithdrawalState::Processed)
        );
        assert_eq!(
            withdrawals[0].as_ref().unwrap().status,
            WithdrawalState::Processed
        );

        // Following block by block, restarting after each one, splits the second block's
        // `advanceTempo` range across a restart.
        let dir = tempfile::tempdir().unwrap();
        let (provider, asserter) = (MockEthProvider::<TempoPrimitives>::new(), Asserter::new());
        let l1_provider = l1(&asserter);
        for block in chain_a() {
            extend(&provider, &asserter, &[block]);
            let index = StatusIndex::open(dir.path(), PORTAL).unwrap();
            apply_through_head(
                &provider,
                &l1_provider,
                PORTAL,
                &index,
                &mut PortalLogs::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                index.head().unwrap().map(|head| head.number),
                Some(provider.best_block_number().unwrap())
            );
        }
        let index = StatusIndex::open(dir.path(), PORTAL).unwrap();
        assert_eq!(statuses(&index, &[user_sender_tag(0)]), backfill);
    }

    #[tokio::test]
    async fn reorg_unwinds_to_the_fork_point() {
        let dir = tempfile::tempdir().unwrap();
        let index = backfilled(&dir, &chain_a()).await;

        // Fork 1 replaces blocks 3 and 4 with a user withdrawal and an import of no portal logs.
        let mut chain_b = vec![genesis(0)];
        chain_b.extend(deposits());
        chain_b.extend([
            TestBlock {
                salt: 1,
                transactions: vec![vec![requested(2, USER, RECIPIENT, 2)]],
                portal_logs: Vec::new(),
            },
            TestBlock {
                salt: 1,
                transactions: vec![vec![advanced(20, 2, 0)]],
                portal_logs: Vec::new(),
            },
        ]);
        // Only the fork's blocks get portal logs, so following it from genesis again would fail.
        let (provider, asserter) = (MockEthProvider::<TempoPrimitives>::new(), Asserter::new());
        extend(&provider, &Asserter::new(), &chain_b[..3]);
        extend(&provider, &asserter, &chain_b[3..]);
        apply_through_head(
            &provider,
            &l1(&asserter),
            PORTAL,
            &index,
            &mut PortalLogs::default(),
        )
        .await
        .unwrap();

        let fork_tag = Withdrawal::sender_tag(USER, *transaction(3, 0, 1).tx_hash(), 2);
        let sender_tags = [user_sender_tag(0), fork_tag];
        let reorged = statuses(&index, &sender_tags);
        let fresh_dir = tempfile::tempdir().unwrap();
        assert_eq!(
            reorged,
            statuses(&backfilled(&fresh_dir, &chain_b).await, &sender_tags)
        );
        let (_, deposits, withdrawals) = &reorged;
        assert!(deposits.iter().flatten().all(|deposit| !deposit.settled));
        assert_eq!(
            deposits[1]
                .as_ref()
                .unwrap()
                .refund
                .as_deref()
                .unwrap()
                .status,
            WithdrawalState::Pending
        );
        assert!(
            withdrawals
                .iter()
                .all(|withdrawal| withdrawal.as_ref().unwrap().status == WithdrawalState::Pending)
        );
    }

    #[tokio::test]
    async fn reorg_past_genesis_rebuilds_the_index() {
        let dir = tempfile::tempdir().unwrap();
        let index = backfilled(&dir, &chain_a()).await;

        let mut chain_c = vec![genesis(2)];
        chain_c.extend(deposits());
        let (provider, asserter) = (MockEthProvider::<TempoPrimitives>::new(), Asserter::new());
        extend(&provider, &asserter, &chain_c);
        apply_through_head(
            &provider,
            &l1(&asserter),
            PORTAL,
            &index,
            &mut PortalLogs::default(),
        )
        .await
        .unwrap();

        let fresh_dir = tempfile::tempdir().unwrap();
        let rebuilt = statuses(&index, &[user_sender_tag(0)]);
        assert_eq!(
            rebuilt.0.unwrap().hash,
            provider.block_hash(2).unwrap().unwrap()
        );
        assert_eq!(
            rebuilt,
            statuses(
                &backfilled(&fresh_dir, &chain_c).await,
                &[user_sender_tag(0)]
            )
        );
    }

    #[tokio::test]
    async fn backfill_fetches_portal_logs_ahead_in_one_query() {
        let blocks = chain_a();
        let (provider, asserter) = (MockEthProvider::<TempoPrimitives>::new(), Asserter::new());
        let l1_provider = l1(&asserter);
        let dir = tempfile::tempdir().unwrap();
        let index = StatusIndex::open(dir.path(), PORTAL).unwrap();
        let mut portal_logs = PortalLogs::default();
        // Genesis imports Tempo block 0, and the Zone's latest state then imports Tempo block 20.
        extend(&provider, &asserter, &blocks[..1]);
        apply_through_head(&provider, &l1_provider, PORTAL, &index, &mut portal_logs)
            .await
            .unwrap();
        set_imported(&provider, 20);
        extend(&provider, &Asserter::new(), &blocks[1..]);
        let logs: Vec<_> = blocks[1..]
            .iter()
            .filter_map(imported_logs)
            .flatten()
            .collect();
        asserter.push_success(&logs);
        apply_through_head(&provider, &l1_provider, PORTAL, &index, &mut portal_logs)
            .await
            .unwrap();

        assert_eq!(queried_ranges(&asserter), vec![(1, 20)]);
        let fresh_dir = tempfile::tempdir().unwrap();
        assert_eq!(
            statuses(&index, &[user_sender_tag(0)]),
            statuses(
                &backfilled(&fresh_dir, &blocks).await,
                &[user_sender_tag(0)]
            )
        );
    }

    #[tokio::test]
    async fn failed_portal_log_query_halves_the_range_until_queries_succeed_in_a_row() {
        let (provider, asserter) = (MockEthProvider::<TempoPrimitives>::new(), Asserter::new());
        let l1_provider = l1(&asserter);
        set_imported(&provider, 100_000);
        let mut portal_logs = PortalLogs::default();
        asserter.push_failure_msg("block range too large");
        let error = portal_logs
            .take(&provider, &l1_provider, PORTAL, 1, 1)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "failed to fetch portal logs in Tempo blocks 1..=5000"
        );
        assert_eq!(queried_ranges(&asserter), vec![(1, 5_000)]);

        let grow_after = u64::from(PORTAL_LOG_GROW_AFTER);
        for _ in 0..=grow_after {
            asserter.push_success(&Vec::<Log>::new());
        }
        portal_logs
            .take(&provider, &l1_provider, PORTAL, 1, 2_500 * grow_after + 1)
            .await
            .unwrap();
        let mut expected: Vec<_> = (0..grow_after)
            .map(|query| (query * 2_500 + 1, (query + 1) * 2_500))
            .collect();
        expected.push((2_500 * grow_after + 1, 2_500 * grow_after + 5_000));
        assert_eq!(queried_ranges(&asserter), expected);
        assert_eq!(portal_logs.limit, PORTAL_LOG_BLOCK_CHUNK);
    }

    #[tokio::test]
    async fn rejected_single_block_portal_log_query_fails() {
        let (provider, asserter) = (MockEthProvider::<TempoPrimitives>::new(), Asserter::new());
        set_imported(&provider, 1);
        asserter.push_failure_msg("internal error");
        let error = PortalLogs::default()
            .take(&provider, &l1(&asserter), PORTAL, 1, 1)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "failed to fetch portal logs in Tempo blocks 1..=1"
        );
    }

    #[tokio::test]
    async fn hung_portal_log_query_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        // Accepts connections and never answers.
        tokio::spawn(async move {
            let mut connections = Vec::new();
            loop {
                connections.push(listener.accept().await.unwrap());
            }
        });
        let l1_provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_http(url.parse().unwrap())
            .erased();

        let provider = MockEthProvider::<TempoPrimitives>::new();
        set_imported(&provider, 10);
        let mut portal_logs = PortalLogs::default();
        let error = portal_logs
            .take(&provider, &l1_provider, PORTAL, 1, 1)
            .await
            .unwrap_err();
        assert_eq!(
            error.root_cause().to_string(),
            format!("timed out after {TIMEOUT:?}")
        );
        assert_eq!(portal_logs.limit, 5);
    }

    #[tokio::test]
    async fn missing_receipts_without_a_prune_checkpoint_are_retried() {
        let (provider, asserter) = (MockEthProvider::<TempoPrimitives>::new(), Asserter::new());
        extend(&provider, &asserter, &chain_a()[..3]);
        provider.add_receipts(2, Vec::new());
        let dir = tempfile::tempdir().unwrap();
        let index = StatusIndex::open(dir.path(), PORTAL).unwrap();

        let error = apply_through_head(
            &provider,
            &l1(&asserter),
            PORTAL,
            &index,
            &mut PortalLogs::default(),
        )
        .await
        .unwrap_err();
        assert!(error.downcast_ref::<Pruned>().is_none());
        assert_eq!(index.head().unwrap().map(|head| head.number), Some(1));
    }

    #[test]
    fn receipts_are_pruned_through_the_checkpoint_or_by_contract_log_filtering() {
        let checkpoint = |block_number| {
            Some(PruneCheckpoint {
                block_number,
                tx_number: None,
                prune_mode: reth_prune_types::PruneMode::Full,
            })
        };
        let best = 2 + MINIMUM_UNWIND_SAFE_DISTANCE;
        assert!(!pruned(None, None, 2, best));
        assert!(!pruned(checkpoint(None), None, 2, best));
        assert!(!pruned(checkpoint(Some(1)), None, 2, best));
        assert!(pruned(checkpoint(Some(2)), None, 2, best));
        // Contract log filtering prunes past its checkpoint, but not near the head.
        assert!(pruned(None, checkpoint(Some(0)), 2, best));
        assert!(!pruned(None, checkpoint(Some(0)), 3, best));
    }

    #[test]
    fn tempo_anchor_reads_the_inbox_tempo_advanced() {
        let event = TempoAdvanced {
            tempoBlockHash: B256::ZERO,
            tempoBlockNumber: 42,
            depositsProcessed: U256::ZERO,
            newProcessedDepositQueueHash: B256::ZERO,
            lastProcessedDepositNumber: 0,
            lastProcessedEnabledTokenCount: 0,
        };
        let log = |address| alloy_primitives::Log {
            address,
            data: event.encode_log_data(),
        };

        assert_eq!(
            tempo_anchor(&[receipt(Vec::new()), receipt(vec![log(ZONE_INBOX_ADDRESS)])]),
            Some(42)
        );
        assert_eq!(
            tempo_anchor(&[receipt(vec![log(Address::repeat_byte(1))])]),
            None
        );
    }
}

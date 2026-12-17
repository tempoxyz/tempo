//! Follows the Zone and its portal to feed the [`StatusIndex`] served by `zone_getDepositStatus`
//! and `zone_getWithdrawalStatus`.

use std::{sync::Arc, time::Duration};

use alloy_consensus::{BlockHeader as _, Sealable as _, transaction::TxHashRef as _};
use alloy_primitives::{Address, B256};
use alloy_provider::{DynProvider, Provider as _};
use alloy_rpc_types_eth::{Filter, Log};
use alloy_sol_types::SolEvent as _;
use eyre::{OptionExt as _, WrapErr as _};
use futures::StreamExt as _;
use reth_provider::{BlockReader, CanonStateSubscriptions};
use reth_storage_api::StateProviderFactory;
use tempo_alloy::TempoNetwork;
use tempo_contracts::zones::{LegacyTempoAdvanced, TempoAdvanced, ZONE_INBOX_ADDRESS};
use tempo_primitives::{Block, TempoReceipt};
use tracing::{instrument, warn};
use zone_l1::TempoStateExt as _;
use zone_rpc::status::{IndexedBlock, StatusIndex};

/// Directory of the status index in the node's data directory.
pub(crate) const STATUS_INDEX_DIR_NAME: &str = "zone-status";
/// Most Tempo blocks one portal log query spans.
const PORTAL_LOG_BLOCK_CHUNK: u64 = 5_000;
/// Delay before retrying after a failed local or Tempo read.
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// Applies every canonical Zone block after the index's head to `index`, from Zone genesis
/// when it is empty, with the portal logs of the Tempo blocks each one imports. Runs until the
/// canonical state stream closes.
///
/// Blocks the Zone reorged out are unwound first, and the index is rebuilt from genesis when it
/// cannot unwind far enough.
pub(crate) async fn follow_status_index<P>(
    provider: P,
    l1_provider: DynProvider<TempoNetwork>,
    portal: Address,
    index: Arc<StatusIndex>,
) where
    P: BlockReader<Block = Block, Receipt = TempoReceipt>
        + StateProviderFactory
        + CanonStateSubscriptions,
{
    let mut notifications = provider.canonical_state_stream();
    loop {
        match apply_through_head(&provider, &l1_provider, portal, &index).await {
            Ok(()) => {
                // Each notification only wakes the loop; blocks are read from the provider, so a
                // lagging stream skips none.
                if notifications.next().await.is_none() {
                    return;
                }
            }
            Err(error) => {
                warn!(target: "zone::rpc::status", %error, "status index cannot advance; retrying");
                tokio::time::sleep(RETRY_DELAY).await;
            }
        }
    }
}

/// Applies every canonical Zone block after the index's head, through the current head.
#[instrument(skip_all)]
async fn apply_through_head<P>(
    provider: &P,
    l1_provider: &DynProvider<TempoNetwork>,
    portal: Address,
    index: &StatusIndex,
) -> eyre::Result<()>
where
    P: BlockReader<Block = Block, Receipt = TempoReceipt> + StateProviderFactory,
{
    loop {
        let Some(head) = canonical_head(provider, index)? else {
            let hash = provider
                .block_hash(0)?
                .ok_or_eyre("missing Zone genesis block hash")?;
            let tempo_block_number = provider.state_by_block_hash(hash)?.tempo_block_number()?;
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
        let receipts = provider
            .receipts_by_block(number.into())?
            .ok_or_eyre("missing Zone block receipts")?;

        let mut tempo_block_number = head.tempo_block_number;
        let mut portal_logs = Vec::new();
        if let Some(anchor) = tempo_anchor(&receipts)
            && anchor > tempo_block_number
        {
            portal_logs =
                fetch_portal_logs(l1_provider, portal, tempo_block_number + 1, anchor).await?;
            tempo_block_number = anchor;
        }
        index.apply_block(
            IndexedBlock {
                number,
                hash: block.header.hash_slow(),
                tempo_block_number,
            },
            block.header.parent_hash(),
            &portal_logs,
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

/// Fetches the portal's logs in Tempo blocks `from..=to`, which the Zone imported only once they
/// were finalized.
async fn fetch_portal_logs(
    l1_provider: &DynProvider<TempoNetwork>,
    portal: Address,
    from: u64,
    to: u64,
) -> eyre::Result<Vec<Log>> {
    let mut logs = Vec::new();
    let mut start = from;
    while start <= to {
        let end = to.min(start.saturating_add(PORTAL_LOG_BLOCK_CHUNK - 1));
        let filter = Filter::new()
            .address(portal)
            .from_block(start)
            .to_block(end);
        logs.extend(l1_provider.get_logs(&filter).await.wrap_err_with(|| {
            format!("failed to fetch portal logs in Tempo blocks {start}..={end}")
        })?);
        start = end + 1;
    }
    Ok(logs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{BlockBody, Header, SignableTransaction as _, TxLegacy};
    use alloy_primitives::{Bytes, Signature, U256};
    use alloy_provider::ProviderBuilder;
    use alloy_sol_types::SolEvent;
    use alloy_transport::mock::Asserter;
    use reth_provider::{BlockHashReader as _, BlockNumReader as _, test_utils::MockEthProvider};
    use tempo_contracts::zones::{
        BatchSubmitted, IZoneInbox, IZoneOutbox, Withdrawal, ZONE_OUTBOX_ADDRESS, ZonePortal,
    };
    use tempo_primitives::{TempoHeader, TempoPrimitives, TempoTxEnvelope, TempoTxType};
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
            if tempo_anchor(&receipts).is_some() {
                asserter.push_success(&block.portal_logs);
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
        apply_through_head(&provider, &l1(&asserter), PORTAL, &index)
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
            apply_through_head(&provider, &l1_provider, PORTAL, &index)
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
        apply_through_head(&provider, &l1(&asserter), PORTAL, &index)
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
        apply_through_head(&provider, &l1(&asserter), PORTAL, &index)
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

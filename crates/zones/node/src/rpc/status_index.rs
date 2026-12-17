//! Follows the Zone and its portal to feed the [`StatusIndex`] served by `zone_getDepositStatus`
//! and `zone_getWithdrawalStatus`.

use std::{sync::Arc, time::Duration};

use alloy_consensus::{BlockHeader as _, Sealable as _, transaction::TxHashRef as _};
use alloy_eips::NumHash;
use alloy_primitives::Address;
use alloy_provider::{DynProvider, Provider as _};
use alloy_rpc_types_eth::{Filter, Log};
use alloy_sol_types::SolEvent as _;
use eyre::{OptionExt as _, WrapErr as _};
use futures::StreamExt as _;
use parking_lot::RwLock;
use reth_provider::{BlockReader, CanonStateSubscriptions};
use reth_storage_api::StateProviderFactory;
use tempo_alloy::TempoNetwork;
use tempo_contracts::zones::{LegacyTempoAdvanced, TempoAdvanced, ZONE_INBOX_ADDRESS};
use tempo_primitives::{Block, TempoReceipt};
use tracing::{instrument, warn};
use zone_l1::TempoStateExt as _;
use zone_rpc::status::StatusIndex;

/// Most Tempo blocks one portal log query spans.
const PORTAL_LOG_BLOCK_CHUNK: u64 = 5_000;
/// Delay before retrying after a failed local or Tempo read.
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// Applies every canonical Zone block from the current head on to `index`, with the portal logs of
/// the Tempo blocks each one imports. Runs until the canonical state stream closes.
///
/// A Zone block whose parent is not the last applied block resets the index, so it never mixes
/// two forks.
pub(crate) async fn follow_status_index<P>(
    provider: P,
    l1_provider: DynProvider<TempoNetwork>,
    portal: Address,
    index: Arc<RwLock<StatusIndex>>,
) where
    P: BlockReader<Block = Block, Receipt = TempoReceipt>
        + StateProviderFactory
        + CanonStateSubscriptions,
{
    let mut notifications = provider.canonical_state_stream();
    let mut cursor = loop {
        match Cursor::at(&provider, None) {
            Ok(cursor) => break cursor,
            Err(error) => {
                warn!(target: "zone::rpc::status", %error, "cannot read the Zone head; retrying");
                tokio::time::sleep(RETRY_DELAY).await;
            }
        }
    };
    loop {
        match apply_through_head(&provider, &l1_provider, portal, &index, &mut cursor).await {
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

/// The last Zone block applied to the index and the Tempo block its state had imported.
#[derive(Debug, Clone, Copy)]
struct Cursor {
    zone: NumHash,
    tempo_block_number: u64,
}

impl Cursor {
    /// The cursor at Zone block `number`, or at the canonical head when `None`.
    fn at<P>(provider: &P, number: Option<u64>) -> eyre::Result<Self>
    where
        P: BlockReader + StateProviderFactory,
    {
        let number = match number {
            Some(number) => number,
            None => provider.best_block_number()?,
        };
        let hash = provider
            .block_hash(number)?
            .ok_or_eyre("missing canonical Zone block hash")?;
        let tempo_block_number = provider.state_by_block_hash(hash)?.tempo_block_number()?;
        Ok(Self {
            zone: NumHash { number, hash },
            tempo_block_number,
        })
    }
}

/// Applies every canonical Zone block after `cursor`, advancing it past each applied block.
#[instrument(skip_all)]
async fn apply_through_head<P>(
    provider: &P,
    l1_provider: &DynProvider<TempoNetwork>,
    portal: Address,
    index: &RwLock<StatusIndex>,
    cursor: &mut Cursor,
) -> eyre::Result<()>
where
    P: BlockReader<Block = Block, Receipt = TempoReceipt> + StateProviderFactory,
{
    let head = provider.best_block_number()?;
    while cursor.zone.number < head {
        let number = cursor.zone.number + 1;
        let block = provider
            .block_by_number(number)?
            .ok_or_eyre("missing canonical Zone block")?;
        if block.header.parent_hash() != cursor.zone.hash {
            warn!(target: "zone::rpc::status", number, "Zone reorg; resetting the status index");
            *index.write() = StatusIndex::new(portal);
            *cursor = Cursor::at(provider, Some(number - 1))?;
        }
        let receipts = provider
            .receipts_by_block(number.into())?
            .ok_or_eyre("missing Zone block receipts")?;

        if let Some(anchor) = tempo_anchor(&receipts)
            && anchor > cursor.tempo_block_number
        {
            let logs =
                fetch_portal_logs(l1_provider, portal, cursor.tempo_block_number + 1, anchor)
                    .await?;
            index.write().apply_portal_logs(&logs);
            cursor.tempo_block_number = anchor;
        }
        let mut status = index.write();
        for (transaction, receipt) in block.body.transactions.iter().zip(&receipts) {
            status.apply_zone_receipt(*transaction.tx_hash(), &receipt.logs);
        }
        drop(status);
        cursor.zone = NumHash {
            number,
            hash: block.header.hash_slow(),
        };
    }
    Ok(())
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
    use alloy_primitives::{B256, U256};
    use tempo_primitives::TempoTxType;

    fn receipt(logs: Vec<alloy_primitives::Log>) -> TempoReceipt {
        TempoReceipt {
            tx_type: TempoTxType::Legacy,
            success: true,
            cumulative_gas_used: 0,
            logs,
        }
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

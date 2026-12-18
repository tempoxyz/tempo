//! Deposit and withdrawal outcomes served by `zone_getDepositStatus` and
//! `zone_getWithdrawalStatus`.
//!
//! [`StatusIndex`] follows the Zone and its portal in chain order: for each imported Zone block,
//! the node applies the portal logs of the Tempo blocks that block imports, then the block's
//! receipts ([`StatusIndex::apply_block`]). Tempo accepts a batch only after the Zone block that
//! finalized it, and pays it only after accepting it, so this order sees every withdrawal before
//! its portal events.
//!
//! The portal's `DepositMade`, `VirtualDepositMade` and `WithdrawalBounceBack` name each deposit
//! queue entry's `depositHash` and `depositNumber`, and the inbox's `TempoAdvanced` reports the
//! numbers it processed. An entry is processed when the inbox credits it, which a withdrawal
//! bounce-back always is, and failed otherwise. The inbox enqueues one deposit bounce-back per
//! failed entry. From T16 the outbox's `DepositBounceBackRequested` names the `depositHash` of each
//! bounce-back's deposit, which links the two directly. Earlier bounce-backs name none, and are
//! enqueued in queue order, so the k-th of them requested in an `advanceTempo` is the refund of its
//! k-th failed entry not linked by `depositHash`.
//!
//! The portal pays accepted batches in order, and each `processWithdrawals` entry ends in exactly
//! one of `WithdrawalProcessed`, `DepositBounceBack`, `DepositBounceBackPending` and
//! `WithdrawalQueued`, so each such event pays the oldest unpaid withdrawal. From T16, a refund's
//! events carry its deposit's nonzero `depositHash`, which names the withdrawal they pay directly;
//! refunds enqueued before T16 carry zero, or no `depositHash` before the portal's T16 events, and
//! are matched by that order. A token-queue payment emits the same events immediately followed by
//! `QueuedWithdrawalPaid`, which names its record by `(token, queueIndex)`. A user withdrawal's
//! return to the Zone is linked by the `fallbackNonce` the portal's `WithdrawalBounceBack` carries.
//!
//! The outbox numbers withdrawals consecutively and `finalizeWithdrawalBatch` takes every pending
//! one, so each batch is the `withdrawalIndex` range after the previous batch's, and the portal pays
//! withdrawals in `withdrawalIndex` order.
//!
//! The index is an MDBX database. Each applied block journals the previous value of every row it
//! writes, so the index can unwind to any of its last 256 applied blocks after a Zone reorg.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    ops::RangeInclusive,
    path::Path,
};

use alloy_primitives::{Address, B256, Log, U64, U128, U256};
use alloy_sol_types::SolEvent;
use bincode::Options as _;
use reth_codecs::DecompressError;
use reth_db::{
    Database, DatabaseEnv, DatabaseError, TableSet,
    cursor::DbCursorRO,
    mdbx::{DatabaseArguments, SyncMode, init_db_for},
    table::{Compress, Decode, Decompress, Encode, Table, TableInfo},
    transaction::{DbTx, DbTxMut},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tempo_contracts::zones::{
    BatchSubmitted, DepositBounceBackRequested, IZoneInbox, IZoneOutbox, LegacyBatchSubmitted,
    LegacyTempoAdvanced, TempoAdvanced, Withdrawal, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS,
    ZonePortal,
};
use tracing::warn;

use crate::types::{
    DepositState, DepositStatus, MAX_STATUS_TEMPO_TRANSACTIONS, WithdrawalState, WithdrawalStatus,
};

alloy_sol_types::sol! {
    /// TIP-1196 (T15): a deposit with a symmetric encrypted payload was queued. The Zone inbox
    /// reports its outcome with `DepositProcessed` or `DepositFailed`, as for `DepositMade`.
    #[derive(Debug)]
    event SymmetricDepositMade(
        bytes32 indexed newCurrentDepositQueueHash,
        address indexed sender,
        address token,
        uint128 netAmount,
        uint128 fee,
        bytes32 c0,
        bytes32 c1,
        bytes32 tag,
        address tempoRefundRecipient,
        uint64 depositNumber
    );
}

/// Applied blocks whose journal the index keeps. A Zone reorg deeper than this is not expected; the
/// follower rebuilds the index from genesis if one happens.
const UNDO_DEPTH: u64 = 256;
/// Upper bound of the database's memory map, which reserves address space and not disk.
const MAX_DATABASE_SIZE: usize = 1 << 40;
/// Version of the stored rows' layout. Bump it whenever a map's key, value or meaning changes, so
/// that [`StatusIndex::open`] clears an index written in another layout.
const SCHEMA_VERSION: u64 = 3;

type RwTx = <DatabaseEnv as Database>::TXMut;

/// Outcomes of the deposit queue entries and withdrawals of the Zone blocks applied to the index,
/// stored in an MDBX database.
///
/// IDs that no applied block has seen return `None`. Reads see the index as of its head, the last
/// applied block.
#[derive(Debug)]
pub struct StatusIndex {
    /// The Zone's portal on Tempo; portal logs from other addresses are skipped.
    portal: Address,
    db: DatabaseEnv,
}

impl StatusIndex {
    /// Opens the index stored in directory `path`, creating an empty one if there is none, for the
    /// Zone whose portal is `portal`. An index stored in another schema version is cleared, so
    /// the caller rebuilds it from genesis.
    ///
    /// Commits are not flushed to disk one by one, so after a system crash the index can reopen at
    /// an earlier head, from which the caller applies the blocks again.
    pub fn open(path: &Path, portal: Address) -> Result<Self, Error> {
        let arguments = DatabaseArguments::default()
            .with_geometry_max_size(Some(MAX_DATABASE_SIZE))
            .with_sync_mode(Some(SyncMode::SafeNoSync));
        let db = init_db_for::<_, Tables>(path, arguments).map_err(Error::Open)?;
        let index = Self { portal, db };
        if get::<SchemaVersion>(&index.db.tx()?, &())? != Some(SCHEMA_VERSION) {
            index.clear()?;
        }
        Ok(index)
    }

    /// The outcome of the deposit queue entry with `deposit_hash`, or `None` if it is unknown.
    pub fn deposit_status(&self, deposit_hash: B256) -> Result<Option<DepositStatus>, Error> {
        let tx = self.db.tx()?;
        get::<Deposits>(&tx, &deposit_hash)?
            .map(|deposit| deposit_response(&tx, deposit_hash, &deposit))
            .transpose()
    }

    /// The outcome of the user withdrawal with `sender_tag`, or `None` if it is unknown. A deposit
    /// bounce-back is served only as its deposit's refund.
    pub fn withdrawal_status(&self, sender_tag: B256) -> Result<Option<WithdrawalStatus>, Error> {
        let tx = self.db.tx()?;
        let Some(index) = get::<SenderTags>(&tx, &sender_tag)? else {
            return Ok(None);
        };
        get::<Withdrawals>(&tx, &index)?
            .map(|withdrawal| withdrawal_response(&tx, sender_tag, &withdrawal))
            .transpose()
    }

    /// The last applied Zone block, or `None` if the index is empty.
    pub fn head(&self) -> Result<Option<IndexedBlock>, Error> {
        last_block(&self.db.tx()?)
    }

    /// Applies Zone block `block` in one database transaction: first `portal_logs`, then each of
    /// its transactions' hash and receipt logs, in block order. `portal_logs` must hold every log of
    /// the portal in the Tempo blocks after the head's `tempo_block_number` through
    /// `block.tempo_block_number`, in chain order; logs of other addresses are skipped.
    ///
    /// Returns [`Error::NotChild`] and applies nothing unless the index is empty or `block` is the
    /// child of its head, whose hash must be `parent_hash`.
    pub fn apply_block<'a>(
        &self,
        block: IndexedBlock,
        parent_hash: B256,
        portal_logs: &[alloy_rpc_types_eth::Log],
        receipts: impl IntoIterator<Item = (B256, &'a [Log])>,
    ) -> Result<(), Error> {
        let tx = self.db.tx_mut()?;
        if let Some(head) = last_block(&tx)?
            && (head.hash != parent_hash || head.number.checked_add(1) != Some(block.number))
        {
            return Err(Error::NotChild {
                number: block.number,
            });
        }
        let mut writer = BlockWriter {
            tx: &tx,
            portal: self.portal,
            block: block.number,
            writes: 0,
        };
        writer.apply_portal_logs(portal_logs)?;
        for (transaction_hash, logs) in receipts {
            writer.apply_zone_receipt(transaction_hash, logs)?;
        }
        tx.put::<Blocks>(block.number, Raw(encode_row(&block)?))?;
        if let Some(expired) = block.number.checked_sub(UNDO_DEPTH) {
            forget_block(&tx, expired)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reverts the head block and returns the new head.
    ///
    /// Returns `None` and leaves the index unchanged if it is empty or the head's parent is older
    /// than the blocks it can unwind to; the caller then clears it.
    pub fn unwind_head(&self) -> Result<Option<IndexedBlock>, Error> {
        let tx = self.db.tx_mut()?;
        let Some(head) = last_block(&tx)? else {
            return Ok(None);
        };
        let Some(parent_number) = head.number.checked_sub(1) else {
            return Ok(None);
        };
        let Some(Raw(parent)) = tx.get::<Blocks>(parent_number)? else {
            return Ok(None);
        };
        let parent = decode_row(&parent)?;
        let journal = tx
            .cursor_read::<Journal>()?
            .walk_range(journal_of(head.number))?
            .collect::<Result<Vec<_>, _>>()?;
        for (_, Raw(entry)) in journal.into_iter().rev() {
            let entry: JournalEntry = decode_row(&entry)?;
            match entry.previous {
                Some(previous) => tx.put::<Rows>(entry.key, Raw(previous))?,
                None => {
                    tx.delete::<Rows>(entry.key, None)?;
                }
            }
        }
        forget_block(&tx, head.number)?;
        tx.commit()?;
        Ok(Some(parent))
    }

    /// Removes every row, leaving the index empty.
    pub fn clear(&self) -> Result<(), Error> {
        let tx = self.db.tx_mut()?;
        tx.clear::<Rows>()?;
        tx.clear::<Journal>()?;
        tx.clear::<Blocks>()?;
        tx.put::<Rows>(
            row_key::<SchemaVersion>(&())?,
            Raw(encode_row(&SCHEMA_VERSION)?),
        )?;
        tx.commit()?;
        Ok(())
    }
}

/// A Zone block applied to a [`StatusIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedBlock {
    /// The block's number.
    pub number: u64,
    /// The block's hash.
    pub hash: B256,
    /// The last Tempo block whose portal logs the index applied through this block.
    pub tempo_block_number: u64,
}

/// Errors of a [`StatusIndex`].
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The database could not be opened or created.
    #[error("failed to open the status index: {0}")]
    Open(eyre::Report),
    /// A database operation failed.
    #[error(transparent)]
    Database(#[from] DatabaseError),
    /// A row does not encode, or a stored row does not decode.
    #[error("malformed status index row")]
    Codec(#[from] bincode::Error),
    /// [`StatusIndex::apply_block`] was given a block that is not the child of the head.
    #[error("Zone block {number} is not the child of the status index head")]
    NotChild {
        /// The rejected block's number.
        number: u64,
    },
}

/// Applies one Zone block's changes in a database transaction, journaling the previous value of
/// every row it writes.
struct BlockWriter<'a> {
    tx: &'a RwTx,
    /// The Zone's portal on Tempo; portal logs from other addresses are skipped.
    portal: Address,
    /// The block's number.
    block: u64,
    /// Rows journaled so far in the block.
    writes: u64,
}

impl BlockWriter<'_> {
    /// Applies the logs of finalized Tempo blocks, in chain order. `logs` must hold every log of
    /// the portal in those blocks; logs of other addresses are skipped.
    fn apply_portal_logs(&mut self, logs: &[alloy_rpc_types_eth::Log]) -> Result<(), Error> {
        let portal = self.portal;
        let mut logs = logs.iter().filter(|log| log.address() == portal).peekable();
        // Deposits queued in a transaction since its last payout. A callback withdrawal's receiver
        // deposits into the portal before the portal emits the withdrawal's `WithdrawalProcessed`,
        // and only the sequencer's `processWithdrawals` delivers callbacks, so these are the
        // returns of the next successful withdrawal in the same transaction.
        let mut returns = Returns::default();
        while let Some(log) = logs.next() {
            let Some(topic0) = log.topic0() else {
                continue;
            };
            let deposit = if *topic0 == ZonePortal::DepositMade::SIGNATURE_HASH {
                decode::<ZonePortal::DepositMade>(&log.inner).map(|event| {
                    (
                        event.newCurrentDepositQueueHash,
                        event.depositNumber,
                        EntryKind::Deposit,
                    )
                })
            } else if *topic0 == SymmetricDepositMade::SIGNATURE_HASH {
                decode::<SymmetricDepositMade>(&log.inner).map(|event| {
                    (
                        event.newCurrentDepositQueueHash,
                        event.depositNumber,
                        EntryKind::Deposit,
                    )
                })
            } else if *topic0 == ZonePortal::VirtualDepositMade::SIGNATURE_HASH {
                decode::<ZonePortal::VirtualDepositMade>(&log.inner).map(|event| {
                    (
                        event.newCurrentDepositQueueHash,
                        event.depositNumber,
                        EntryKind::Virtual,
                    )
                })
            } else {
                None
            };
            if let Some((deposit_hash, number, kind)) = deposit {
                self.observe_entry(deposit_hash, number, kind)?;
                returns.push(log.transaction_hash, deposit_hash);
                continue;
            }
            if *topic0 == ZonePortal::CallbackReturn::SIGNATURE_HASH {
                // From T16 the portal names the withdrawal each callback return belongs to.
                if let Some(event) = decode::<ZonePortal::CallbackReturn>(&log.inner) {
                    returns.remove(event.depositHash);
                    if let Some(index) = self.get::<SenderTags>(&event.senderTag)?
                        && let Some(mut withdrawal) = self.get::<Withdrawals>(&index)?
                    {
                        withdrawal.returns.push(event.depositHash);
                        self.put::<Withdrawals>(&index, &withdrawal)?;
                    }
                }
                continue;
            }
            if *topic0 == ZonePortal::WithdrawalBounceBack::SIGNATURE_HASH {
                if let Some(event) = decode::<ZonePortal::WithdrawalBounceBack>(&log.inner) {
                    self.observe_entry(
                        event.newCurrentDepositQueueHash,
                        event.depositNumber,
                        EntryKind::WithdrawalBounceBack,
                    )?;
                    if let Some(index) = self.get::<FallbackNonces>(&event.fallbackNonce)? {
                        self.delete::<FallbackNonces>(&event.fallbackNonce)?;
                        if let Some(mut withdrawal) = self.get::<Withdrawals>(&index)? {
                            withdrawal.bounce_back = Some(event.newCurrentDepositQueueHash);
                            self.put::<Withdrawals>(&index, &withdrawal)?;
                        }
                    }
                }
            } else if *topic0 == BatchSubmitted::SIGNATURE_HASH {
                if let Some(event) = decode::<BatchSubmitted>(&log.inner) {
                    self.accept_batch(
                        event.withdrawalBatchIndex,
                        event.lastProcessedDepositNumber,
                    )?;
                }
            } else if *topic0 == LegacyBatchSubmitted::SIGNATURE_HASH {
                if let Some(event) = decode::<LegacyBatchSubmitted>(&log.inner) {
                    self.accept_batch(
                        event.withdrawalBatchIndex,
                        event.lastProcessedDepositNumber,
                    )?;
                }
            } else if *topic0 == ZonePortal::RefundClaimed::SIGNATURE_HASH {
                if let Some(event) = decode::<ZonePortal::RefundClaimed>(&log.inner) {
                    self.claim(&event, log.transaction_hash)?;
                }
            } else if let Some(payout) = Payout::decode(&log.inner) {
                let transaction = log.transaction_hash;
                let returned = returns.take(transaction);
                if let Payout::Parked {
                    recipient,
                    token,
                    amount,
                    ..
                } = payout
                {
                    // Every parking credits the balance, whether or not the index links it, so
                    // a claim empties the balance only when the portal's is empty too.
                    let mut parked = self
                        .get::<ParkedRefunds>(&(token, recipient))?
                        .unwrap_or_default();
                    parked.balance = parked.balance.saturating_add(amount);
                    self.put::<ParkedRefunds>(&(token, recipient), &parked)?;
                }
                let queue_payment = logs
                    .next_if(|next| {
                        next.topic0() == Some(&ZonePortal::QueuedWithdrawalPaid::SIGNATURE_HASH)
                    })
                    .and_then(|next| decode::<ZonePortal::QueuedWithdrawalPaid>(&next.inner));
                match queue_payment {
                    // A token queue pays plain withdrawals and refunds, which return nothing.
                    Some(paid) => self.pay_queued(&paid, payout, transaction)?,
                    None => self.pay_entry(payout, transaction, returned)?,
                }
            }
        }
        Ok(())
    }

    /// Applies the logs of one Zone transaction receipt. Receipts must be applied in block order.
    fn apply_zone_receipt(&mut self, transaction_hash: B256, logs: &[Log]) -> Result<(), Error> {
        let mut credited = HashSet::new();
        let mut bounce_backs = Vec::new();
        let mut deposit_hashes = HashMap::new();
        let mut advanced = None;
        for log in logs {
            let Some(topic0) = log.topics().first() else {
                continue;
            };
            if log.address == ZONE_INBOX_ADDRESS {
                if *topic0 == IZoneInbox::DepositProcessed::SIGNATURE_HASH {
                    credited.extend(
                        decode::<IZoneInbox::DepositProcessed>(log).map(|event| event.depositHash),
                    );
                } else if *topic0 == IZoneInbox::VirtualDepositProcessed::SIGNATURE_HASH {
                    credited.extend(
                        decode::<IZoneInbox::VirtualDepositProcessed>(log)
                            .map(|event| event.depositHash),
                    );
                } else if *topic0 == TempoAdvanced::SIGNATURE_HASH {
                    advanced = decode::<TempoAdvanced>(log)
                        .map(|event| (event.lastProcessedDepositNumber, event.depositsProcessed));
                } else if *topic0 == LegacyTempoAdvanced::SIGNATURE_HASH {
                    advanced = decode::<LegacyTempoAdvanced>(log)
                        .map(|event| (event.lastProcessedDepositNumber, event.depositsProcessed));
                }
            } else if log.address == ZONE_OUTBOX_ADDRESS {
                if *topic0 == IZoneOutbox::WithdrawalRequested::SIGNATURE_HASH {
                    if let Some(event) = decode::<IZoneOutbox::WithdrawalRequested>(log) {
                        if event.fallbackNonce == 0 {
                            bounce_backs.push(event.withdrawalIndex);
                        }
                        self.request_withdrawal(transaction_hash, &event)?;
                    }
                } else if *topic0 == DepositBounceBackRequested::SIGNATURE_HASH {
                    if let Some(event) = decode::<DepositBounceBackRequested>(log)
                        && !event.depositHash.is_zero()
                    {
                        deposit_hashes.insert(event.withdrawalIndex, event.depositHash);
                    }
                } else if *topic0 == IZoneOutbox::BatchFinalized::SIGNATURE_HASH
                    && let Some(event) = decode::<IZoneOutbox::BatchFinalized>(log)
                {
                    let end = self.get::<NextWithdrawal>(&())?.unwrap_or_default();
                    self.put::<BatchEnds>(&event.withdrawalBatchIndex, &end)?;
                }
            }
        }
        if let Some((last, count)) = advanced {
            self.process_entries(last, count, &credited, &bounce_backs, &deposit_hashes)?;
        }
        Ok(())
    }

    fn observe_entry(
        &mut self,
        deposit_hash: B256,
        number: u64,
        kind: EntryKind,
    ) -> Result<(), Error> {
        self.put::<Deposits>(
            &deposit_hash,
            &DepositRecord {
                number,
                kind,
                outcome: DepositOutcome::Pending,
            },
        )?;
        self.put::<Unprocessed>(&number, &deposit_hash)
    }

    fn request_withdrawal(
        &mut self,
        transaction_hash: B256,
        event: &IZoneOutbox::WithdrawalRequested,
    ) -> Result<(), Error> {
        let index = event.withdrawalIndex;
        // Deposit bounce-backs have `fallbackNonce == 0` and get their ID once linked to a deposit.
        let id = (event.fallbackNonce != 0)
            .then(|| Withdrawal::sender_tag(event.sender, transaction_hash, event.fallbackNonce));
        if let Some(sender_tag) = id {
            self.put::<SenderTags>(&sender_tag, &index)?;
            self.put::<FallbackNonces>(&event.fallbackNonce, &index)?;
        }
        self.put::<Withdrawals>(
            &index,
            &WithdrawalRecord {
                id,
                token: event.token,
                to: event.to,
                amount: event.amount,
                fallback_nonce: event.fallbackNonce,
                state: WithdrawalState::Pending,
                fee: None,
                paid: 0,
                transactions: VecDeque::new(),
                transaction_count: 0,
                bounce_back: None,
                returns: Vec::new(),
            },
        )?;
        // The outbox numbers withdrawals consecutively, so this cannot overflow.
        self.put::<NextWithdrawal>(&(), &index.saturating_add(1))
    }

    /// Records the outcomes of the `count` entries an `advanceTempo` processed through `last`, and
    /// links each failed one to the deposit bounce-back it enqueued, by `withdrawalIndex` in
    /// `bounce_backs`: by the `depositHash` that `deposit_hashes` gives the bounce-back from T16,
    /// and otherwise in queue order among the bounce-backs and failed entries no `depositHash`
    /// names.
    fn process_entries(
        &mut self,
        last: u64,
        count: U256,
        credited: &HashSet<B256>,
        bounce_backs: &[u64],
        deposit_hashes: &HashMap<u64, B256>,
    ) -> Result<(), Error> {
        let Some(first) = u64::try_from(count)
            .ok()
            .and_then(|count| last.checked_add(1)?.checked_sub(count))
        else {
            warn!(target: "zone::rpc::status", last, %count, "invalid TempoAdvanced range");
            return Ok(());
        };
        let mut failed = Vec::new();
        let mut complete = true;
        for number in first..=last {
            let Some(deposit_hash) = self.get::<Unprocessed>(&number)? else {
                complete = false;
                continue;
            };
            self.delete::<Unprocessed>(&number)?;
            let Some(mut deposit) = self.get::<Deposits>(&deposit_hash)? else {
                complete = false;
                continue;
            };
            let processed = match deposit.kind {
                EntryKind::WithdrawalBounceBack => true,
                EntryKind::Deposit | EntryKind::Virtual => credited.contains(&deposit_hash),
            };
            if processed {
                deposit.outcome = DepositOutcome::Processed;
            } else {
                deposit.outcome = DepositOutcome::Failed { refund: None };
                failed.push(deposit_hash);
            }
            self.put::<Deposits>(&deposit_hash, &deposit)?;
        }
        let mut unlinked = Vec::new();
        for &index in bounce_backs {
            match deposit_hashes.get(&index) {
                Some(&deposit_hash) => self.link_refund(deposit_hash, index)?,
                None => unlinked.push(index),
            }
        }
        // Without every entry of the range, the k-th bounce-back cannot be tied to a deposit.
        if !complete {
            return Ok(());
        }
        failed.retain(|deposit_hash| !deposit_hashes.values().any(|hash| hash == deposit_hash));
        if failed.len() != unlinked.len() {
            warn!(
                target: "zone::rpc::status",
                failed = failed.len(),
                bounce_backs = unlinked.len(),
                "deposit bounce-backs do not match failed deposits"
            );
            return Ok(());
        }
        for (deposit_hash, index) in failed.into_iter().zip(unlinked) {
            self.link_refund(deposit_hash, index)?;
        }
        Ok(())
    }

    /// Records deposit bounce-back `index` as the refund of the deposit with `deposit_hash`, if
    /// the index knows both and the deposit was not credited. `index` must be a deposit
    /// bounce-back's.
    fn link_refund(&mut self, deposit_hash: B256, index: u64) -> Result<(), Error> {
        let (Some(mut withdrawal), Some(mut deposit)) = (
            self.get::<Withdrawals>(&index)?,
            self.get::<Deposits>(&deposit_hash)?,
        ) else {
            return Ok(());
        };
        if matches!(deposit.outcome, DepositOutcome::Processed) {
            warn!(
                target: "zone::rpc::status",
                %deposit_hash,
                index,
                "deposit bounce-back names a credited deposit"
            );
            return Ok(());
        }
        withdrawal.id = Some(deposit_hash);
        deposit.outcome = DepositOutcome::Failed {
            refund: Some(index),
        };
        self.put::<Withdrawals>(&index, &withdrawal)?;
        self.put::<Deposits>(&deposit_hash, &deposit)
    }

    fn accept_batch(&mut self, batch_index: u64, last_deposit_number: u64) -> Result<(), Error> {
        let settled = self
            .get::<SettledThrough>(&())?
            .map_or(last_deposit_number, |settled| {
                settled.max(last_deposit_number)
            });
        self.put::<SettledThrough>(&(), &settled)?;
        let Some(end) = self.get::<BatchEnds>(&batch_index)? else {
            warn!(target: "zone::rpc::status", batch_index, "accepted batch was never finalized in the Zone");
            return Ok(());
        };
        self.delete::<BatchEnds>(&batch_index)?;
        let mut unpaid = self.get::<Unpaid>(&())?.unwrap_or_default();
        for index in unpaid.end..end {
            if let Some(mut withdrawal) = self.get::<Withdrawals>(&index)? {
                withdrawal.state = WithdrawalState::Batched;
                self.put::<Withdrawals>(&index, &withdrawal)?;
            }
        }
        unpaid.end = unpaid.end.max(end);
        self.put::<Unpaid>(&(), &unpaid)
    }

    /// Applies a `processWithdrawals` entry's outcome to the unpaid withdrawal it pays: the refund
    /// of the deposit its `depositHash` names, or else the oldest unpaid withdrawal.
    fn pay_entry(
        &mut self,
        payout: Payout,
        transaction: Option<B256>,
        returns: Vec<B256>,
    ) -> Result<(), Error> {
        let linked = match payout.deposit_hash() {
            Some(deposit_hash) => match self.get::<Deposits>(&deposit_hash)? {
                Some(DepositRecord {
                    outcome: DepositOutcome::Failed { refund },
                    ..
                }) => refund,
                _ => None,
            },
            None => None,
        };
        let mut unpaid = self.get::<Unpaid>(&())?.unwrap_or_default();
        // The portal pays in order, so the linked refund is the oldest unpaid withdrawal unless the
        // index missed earlier payouts. Those are dropped from the payout order with it, so later
        // payouts keep matching by order.
        let index = linked.unwrap_or(unpaid.first);
        let withdrawal = if (unpaid.first..unpaid.end).contains(&index) {
            let Some(withdrawal) = self.get::<Withdrawals>(&index)? else {
                // A withdrawal whose request did not decode still takes its place in payout order.
                warn!(target: "zone::rpc::status", index, "payout of a withdrawal the index has no record of");
                unpaid.first = index + 1;
                return self.put::<Unpaid>(&(), &unpaid);
            };
            Some(withdrawal)
        } else {
            None
        };
        // The index sees every withdrawal from genesis, so a payout that does not match the
        // withdrawal it pays means the index and the portal disagree.
        let Some(mut withdrawal) =
            withdrawal.filter(|withdrawal| withdrawal.matches_entry(&payout))
        else {
            warn!(
                target: "zone::rpc::status",
                index,
                linked = linked.is_some(),
                ?payout,
                "payout matches no unpaid withdrawal"
            );
            metrics::counter!("zone_status_unmatched_payouts_total").increment(1);
            return Ok(());
        };
        if index != unpaid.first {
            warn!(
                target: "zone::rpc::status",
                skipped = index - unpaid.first,
                "refund event pays a withdrawal behind unpaid ones"
            );
        }
        unpaid.first = index + 1;
        self.put::<Unpaid>(&(), &unpaid)?;
        match payout {
            Payout::Withdrawn { success, .. } => {
                if success {
                    withdrawal.state = WithdrawalState::Processed;
                    withdrawal.paid = withdrawal.amount;
                    withdrawal.returns.extend(returns);
                } else {
                    withdrawal.state = WithdrawalState::Failed;
                }
                withdrawal.record(transaction);
            }
            Payout::Refunded { amount, fee, .. } => {
                withdrawal.state = WithdrawalState::Processed;
                withdrawal.fee = Some(fee);
                withdrawal.paid = amount;
                withdrawal.record(transaction);
            }
            Payout::Parked {
                recipient,
                token,
                fee,
                ..
            } => {
                withdrawal.state = WithdrawalState::Parked;
                withdrawal.fee = Some(fee);
                withdrawal.record(transaction);
                self.park(token, recipient, index)?;
            }
            Payout::Queued {
                token, queue_index, ..
            } => {
                withdrawal.state = WithdrawalState::Queued;
                self.put::<TokenQueues>(&(token, queue_index), &index)?;
            }
        }
        self.finish(index, &withdrawal)
    }

    /// Applies one payment of a token queue record.
    fn pay_queued(
        &mut self,
        paid: &ZonePortal::QueuedWithdrawalPaid,
        payout: Payout,
        transaction: Option<B256>,
    ) -> Result<(), Error> {
        let key = (paid.token, paid.queueIndex);
        let Some(index) = self.get::<TokenQueues>(&key)? else {
            return Ok(());
        };
        let Some(mut withdrawal) = self.get::<Withdrawals>(&index)? else {
            return Ok(());
        };
        if !withdrawal.matches_queued(&payout) {
            warn!(
                target: "zone::rpc::status",
                token = %paid.token,
                queue_index = %paid.queueIndex,
                "token queue payment does not match its queued withdrawal"
            );
            return Ok(());
        }
        match payout {
            // `paid` never exceeds `amount`, a `u128`, so the sums below cannot saturate.
            Payout::Withdrawn {
                success, amount, ..
            } => {
                if success {
                    withdrawal.paid = withdrawal.paid.saturating_add(amount);
                } else {
                    withdrawal.state = WithdrawalState::Failed;
                }
            }
            Payout::Refunded { amount, fee, .. } => {
                withdrawal.fee = Some(withdrawal.fee.unwrap_or_default().saturating_add(fee));
                withdrawal.paid = withdrawal.paid.saturating_add(amount);
            }
            Payout::Parked {
                recipient,
                token,
                fee,
                ..
            } => {
                withdrawal.fee = Some(withdrawal.fee.unwrap_or_default().saturating_add(fee));
                withdrawal.state = WithdrawalState::Parked;
                self.park(token, recipient, index)?;
            }
            Payout::Queued { .. } => return Ok(()),
        }
        withdrawal.record(transaction);
        if paid.remaining == 0 {
            self.delete::<TokenQueues>(&key)?;
            if withdrawal.state == WithdrawalState::Queued {
                withdrawal.state = WithdrawalState::Processed;
            }
        }
        self.finish(index, &withdrawal)
    }

    /// Adds refund `index` to the refunds parked in `recipient`'s balance of `token`.
    fn park(&mut self, token: Address, recipient: Address, index: u64) -> Result<(), Error> {
        let mut parked = self
            .get::<ParkedRefunds>(&(token, recipient))?
            .unwrap_or_default();
        parked.refunds.push(index);
        self.put::<ParkedRefunds>(&(token, recipient), &parked)
    }

    /// Applies a `claimRefund`. A claim that empties the recipient's balance of the token claims
    /// every refund parked into it; a partial claim, which a token's outflow limit can cap, leaves
    /// them `parked`, since the balance does not say which of them it paid.
    fn claim(
        &mut self,
        event: &ZonePortal::RefundClaimed,
        transaction: Option<B256>,
    ) -> Result<(), Error> {
        let key = (event.token, event.recipient);
        let Some(mut parked) = self.get::<ParkedRefunds>(&key)? else {
            return Ok(());
        };
        parked.balance = parked.balance.saturating_sub(event.amount);
        if parked.balance != 0 {
            return self.put::<ParkedRefunds>(&key, &parked);
        }
        for index in parked.refunds {
            if let Some(mut withdrawal) = self.get::<Withdrawals>(&index)?
                && withdrawal.state == WithdrawalState::Parked
            {
                withdrawal.state = WithdrawalState::Claimed;
                withdrawal.record(transaction);
                self.put::<Withdrawals>(&index, &withdrawal)?;
            }
        }
        self.delete::<ParkedRefunds>(&key)
    }

    /// Stores a withdrawal a payout changed, dropping what one that reached a terminal status no
    /// longer needs.
    fn finish(&mut self, index: u64, withdrawal: &WithdrawalRecord) -> Result<(), Error> {
        if !matches!(
            withdrawal.state,
            WithdrawalState::Pending | WithdrawalState::Batched | WithdrawalState::Queued
        ) {
            if withdrawal.state == WithdrawalState::Processed {
                self.delete::<FallbackNonces>(&withdrawal.fallback_nonce)?;
            }
            // A bounce-back that was never linked to its deposit cannot be queried.
            if withdrawal.id.is_none() {
                return self.delete::<Withdrawals>(&index);
            }
        }
        self.put::<Withdrawals>(&index, withdrawal)
    }

    fn get<M: Map>(&self, key: &M::Key) -> Result<Option<M::Value>, Error> {
        get::<M>(self.tx, key)
    }

    fn put<M: Map>(&mut self, key: &M::Key, value: &M::Value) -> Result<(), Error> {
        let key = row_key::<M>(key)?;
        self.write(key, Some(encode_row(value)?))
    }

    fn delete<M: Map>(&mut self, key: &M::Key) -> Result<(), Error> {
        self.write(row_key::<M>(key)?, None)
    }

    /// Sets row `key` to `value`, or removes it for `None`, journaling its previous value.
    fn write(&mut self, key: Vec<u8>, value: Option<Vec<u8>>) -> Result<(), Error> {
        let previous = self
            .tx
            .get::<Rows>(key.clone())?
            .map(|Raw(previous)| previous);
        if previous == value {
            return Ok(());
        }
        let entry = encode_row(&JournalEntry {
            key: key.clone(),
            previous,
        })?;
        self.tx.put::<Journal>(
            JournalKey {
                block: self.block,
                write: self.writes,
            },
            Raw(entry),
        )?;
        self.writes += 1;
        match value {
            Some(value) => self.tx.put::<Rows>(key, Raw(value))?,
            None => {
                self.tx.delete::<Rows>(key, None)?;
            }
        }
        Ok(())
    }
}

/// One map of the index, stored in [`Rows`] under keys that start with `TAG`.
trait Map {
    /// Distinguishes this map's rows from other maps'.
    const TAG: u8;
    type Key: Serialize;
    type Value: Serialize + DeserializeOwned;
}

macro_rules! maps {
    ($($(#[$doc:meta])* $name:ident = $tag:literal: $key:ty => $value:ty;)+) => {$(
        $(#[$doc])*
        #[derive(Debug)]
        struct $name;

        impl Map for $name {
            const TAG: u8 = $tag;
            type Key = $key;
            type Value = $value;
        }
    )+};
}

maps! {
    /// Deposit queue entries by `depositHash`.
    Deposits = 0: B256 => DepositRecord;
    /// `depositHash`es of entries seen on Tempo and not yet processed, by `depositNumber`.
    Unprocessed = 1: u64 => B256;
    /// User withdrawals and deposit bounce-backs by outbox `withdrawalIndex`.
    Withdrawals = 2: u64 => WithdrawalRecord;
    /// User withdrawals' `withdrawalIndex` by `senderTag`.
    SenderTags = 3: B256 => u64;
    /// Unpaid user withdrawals' `withdrawalIndex` by `fallbackNonce`.
    FallbackNonces = 4: u64 => u64;
    /// The `withdrawalIndex` the outbox assigns next.
    NextWithdrawal = 5: () => u64;
    /// The `withdrawalIndex` after the last withdrawal of each batch finalized in the Zone and not
    /// yet accepted on Tempo, by `withdrawalBatchIndex`.
    BatchEnds = 6: u64 => u64;
    /// The `withdrawalIndex`es of accepted batches that `processWithdrawals` has not paid yet.
    Unpaid = 7: () => Positions;
    /// Queued withdrawals by their token queue record.
    TokenQueues = 8: (Address, U256) => u64;
    /// Highest `lastProcessedDepositNumber` of an accepted batch.
    SettledThrough = 9: () => u64;
    /// The index's [`SCHEMA_VERSION`], written only by [`StatusIndex::clear`].
    SchemaVersion = 10: () => u64;
    /// A recipient's balance in the portal's refund registry for a token, and the refunds parked
    /// into it since it was last emptied, by `(token, recipient)`.
    ParkedRefunds = 11: (Address, Address) => Parked;
}

/// What a recipient's parked balance of a token holds.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Parked {
    /// The portal's `refunds[token][recipient]`, from its parking and claim events.
    balance: u128,
    /// The `withdrawalIndex`es of the refunds parked into it since it was last emptied.
    refunds: Vec<u64>,
}

/// The `withdrawalIndex`es `first..end`. Each is one withdrawal, so they cannot overflow.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
struct Positions {
    first: u64,
    end: u64,
}

/// Previous value of a row an applied block wrote.
#[derive(Debug, Serialize, Deserialize)]
struct JournalEntry {
    key: Vec<u8>,
    /// `None` if the row did not exist.
    previous: Option<Vec<u8>>,
}

/// A row write's place in the journal: its block, then its order in the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct JournalKey {
    block: u64,
    write: u64,
}

impl Encode for JournalKey {
    type Encoded = [u8; 16];

    fn encode(self) -> Self::Encoded {
        let mut encoded = [0; 16];
        encoded[..8].copy_from_slice(&self.block.to_be_bytes());
        encoded[8..].copy_from_slice(&self.write.to_be_bytes());
        encoded
    }
}

impl Decode for JournalKey {
    fn decode(value: &[u8]) -> Result<Self, DatabaseError> {
        let (block, write) = value
            .split_first_chunk::<8>()
            .ok_or(DatabaseError::Decode)?;
        let write = <[u8; 8]>::try_from(write).map_err(|_| DatabaseError::Decode)?;
        Ok(Self {
            block: u64::from_be_bytes(*block),
            write: u64::from_be_bytes(write),
        })
    }
}

/// Bytes stored as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Raw(Vec<u8>);

impl Compress for Raw {
    type Compressed = Vec<u8>;

    fn uncompressable_ref(&self) -> Option<&[u8]> {
        Some(&self.0)
    }

    fn compress_to_buf<B: bytes::BufMut + AsMut<[u8]>>(&self, buf: &mut B) {
        buf.put_slice(&self.0);
    }
}

impl Decompress for Raw {
    fn decompress(value: &[u8]) -> Result<Self, DecompressError> {
        Ok(Self(value.to_vec()))
    }
}

macro_rules! table {
    ($(#[$doc:meta])* $name:ident, $key:ty, $db:literal) => {
        $(#[$doc])*
        #[derive(Debug)]
        struct $name;

        impl Table for $name {
            const NAME: &'static str = $db;
            const DUPSORT: bool = false;
            type Key = $key;
            type Value = Raw;
        }

        impl TableInfo for $name {
            fn name(&self) -> &'static str {
                Self::NAME
            }

            fn is_dupsort(&self) -> bool {
                false
            }
        }
    };
}

table!(
    /// Rows of every [`Map`], keyed by the map's tag and the bincode-encoded key.
    Rows,
    Vec<u8>,
    "ZoneStatusRows"
);
table!(
    /// The [`JournalEntry`] of each row write of the blocks the index can unwind.
    Journal,
    JournalKey,
    "ZoneStatusJournal"
);
table!(
    /// The [`IndexedBlock`]s the index can unwind to, by number. The last is the head.
    Blocks,
    u64,
    "ZoneStatusBlocks"
);

/// The tables of a [`StatusIndex`] database.
struct Tables;

impl TableSet for Tables {
    fn tables() -> Box<dyn Iterator<Item = Box<dyn TableInfo>>> {
        Box::new(
            vec![
                Box::new(Rows) as Box<dyn TableInfo>,
                Box::new(Journal),
                Box::new(Blocks),
            ]
            .into_iter(),
        )
    }
}

/// A deposit queue entry.
#[derive(Debug, Serialize, Deserialize)]
struct DepositRecord {
    number: u64,
    kind: EntryKind,
    outcome: DepositOutcome,
}

/// Which deposit queue entry type a record is.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum EntryKind {
    Deposit,
    Virtual,
    WithdrawalBounceBack,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum DepositOutcome {
    Pending,
    Processed,
    /// `refund` is the bounce-back's `withdrawalIndex`, or `None` if it could not be linked.
    Failed {
        refund: Option<u64>,
    },
}

/// A user withdrawal or deposit bounce-back.
#[derive(Debug, Serialize, Deserialize)]
struct WithdrawalRecord {
    /// `senderTag` of a user withdrawal, or `depositHash` of a linked deposit bounce-back.
    id: Option<B256>,
    token: Address,
    /// Tempo recipient, matched against portal events and never served.
    to: Address,
    amount: u128,
    /// Zero for deposit bounce-backs.
    fallback_nonce: u64,
    state: WithdrawalState,
    fee: Option<u128>,
    paid: u128,
    /// Newest first, at most [`MAX_STATUS_TEMPO_TRANSACTIONS`].
    transactions: VecDeque<B256>,
    transaction_count: u64,
    /// `depositHash` of a failed user withdrawal's return to the Zone.
    bounce_back: Option<B256>,
    /// `depositHash`es of the deposits a successful callback made back into the portal, in
    /// order.
    returns: Vec<B256>,
}

/// The deposits queued in one Tempo transaction since its last payout.
#[derive(Debug, Default)]
struct Returns {
    transaction: Option<B256>,
    deposit_hashes: Vec<B256>,
}

impl Returns {
    fn push(&mut self, transaction: Option<B256>, deposit_hash: B256) {
        if transaction.is_none() || self.transaction != transaction {
            self.transaction = transaction;
            self.deposit_hashes.clear();
        }
        self.deposit_hashes.push(deposit_hash);
    }

    /// Drops a deposit that a `CallbackReturn` already linked.
    fn remove(&mut self, deposit_hash: B256) {
        self.deposit_hashes.retain(|hash| *hash != deposit_hash);
    }

    /// Takes the deposits queued in `transaction` before the payout it emitted.
    fn take(&mut self, transaction: Option<B256>) -> Vec<B256> {
        let deposit_hashes = std::mem::take(&mut self.deposit_hashes);
        if transaction.is_some() && self.transaction == transaction {
            deposit_hashes
        } else {
            Vec::new()
        }
    }
}

impl WithdrawalRecord {
    /// Whether `payout` is this withdrawal's outcome as a `processWithdrawals` entry.
    fn matches_entry(&self, payout: &Payout) -> bool {
        match *payout {
            Payout::Withdrawn {
                sender_tag,
                token,
                amount,
                ..
            } => self.is_user(sender_tag) && token == self.token && amount == self.amount,
            // A whole entry refunds or parks its amount less the fee.
            Payout::Refunded {
                recipient,
                token,
                amount,
                fee,
                ..
            }
            | Payout::Parked {
                recipient,
                token,
                amount,
                fee,
                ..
            } => {
                self.is_refund_to(recipient, payout.deposit_hash())
                    && token == self.token
                    && amount.checked_add(fee) == Some(self.amount)
            }
            Payout::Queued {
                token,
                to,
                amount,
                sender_tag,
                fallback_nonce,
                ..
            } => {
                let owner = if fallback_nonce == 0 {
                    self.is_refund_to(to, payout.deposit_hash())
                } else {
                    self.is_user(sender_tag)
                };
                owner
                    && fallback_nonce == self.fallback_nonce
                    && token == self.token
                    && to == self.to
                    && amount == self.amount
            }
        }
    }

    /// Whether `payout` can be a payment of this withdrawal's token queue record.
    fn matches_queued(&self, payout: &Payout) -> bool {
        match *payout {
            Payout::Withdrawn {
                sender_tag, token, ..
            } => self.is_user(sender_tag) && token == self.token,
            Payout::Refunded {
                recipient, token, ..
            }
            | Payout::Parked {
                recipient, token, ..
            } => self.is_refund_to(recipient, payout.deposit_hash()) && token == self.token,
            Payout::Queued { .. } => false,
        }
    }

    fn is_user(&self, sender_tag: B256) -> bool {
        self.fallback_nonce != 0 && self.id == Some(sender_tag)
    }

    /// Whether this is a deposit bounce-back to `recipient` that a payout naming `deposit_hash`
    /// can pay: one linked to that deposit, or one linked to none. A payout naming no deposit can
    /// pay any.
    fn is_refund_to(&self, recipient: Address, deposit_hash: Option<B256>) -> bool {
        self.fallback_nonce == 0
            && self.to == recipient
            && deposit_hash.is_none_or(|deposit_hash| self.id.is_none_or(|id| id == deposit_hash))
    }

    /// Records a Tempo transaction that paid, parked or failed this withdrawal.
    fn record(&mut self, transaction: Option<B256>) {
        let Some(transaction) = transaction else {
            return;
        };
        if self.transactions.front() == Some(&transaction) {
            return;
        }
        self.transactions.push_front(transaction);
        self.transactions.truncate(MAX_STATUS_TEMPO_TRANSACTIONS);
        self.transaction_count += 1;
    }
}

/// A portal event that ends a `processWithdrawals` entry or pays a token queue record.
#[derive(Debug, Clone, Copy)]
enum Payout {
    /// `WithdrawalProcessed`: a user withdrawal delivered, or failed and bounced back.
    Withdrawn {
        sender_tag: B256,
        token: Address,
        amount: u128,
        success: bool,
    },
    /// `DepositBounceBack`: a refund of `amount`, after `fee`, of the deposit with
    /// `deposit_hash`, or `None` if the event names none.
    Refunded {
        recipient: Address,
        token: Address,
        amount: u128,
        fee: u128,
        deposit_hash: Option<B256>,
    },
    /// `DepositBounceBackPending`: `amount` of a refund parked, after `fee`, of the deposit with
    /// `deposit_hash`, or `None` if the event names none.
    Parked {
        recipient: Address,
        token: Address,
        amount: u128,
        fee: u128,
        deposit_hash: Option<B256>,
    },
    /// `WithdrawalQueued`: an entry appended to a token queue. A deposit bounce-back's
    /// `sender_tag` is its deposit's `depositHash` from T16, and zero when it names none.
    Queued {
        token: Address,
        queue_index: U256,
        to: Address,
        amount: u128,
        sender_tag: B256,
        fallback_nonce: u64,
    },
}

impl Payout {
    /// Decodes `log` if it is one of the payout events, in any version.
    fn decode(log: &Log) -> Option<Self> {
        let topic0 = log.topics().first()?;
        // From T16 a refund event names its deposit, or zero for a refund enqueued before T16.
        let named = |deposit_hash: B256| (!deposit_hash.is_zero()).then_some(deposit_hash);
        if *topic0 == ZonePortal::WithdrawalProcessed::SIGNATURE_HASH {
            let event = decode::<ZonePortal::WithdrawalProcessed>(log)?;
            Some(Self::Withdrawn {
                sender_tag: event.senderTag,
                token: event.token,
                amount: event.amount,
                success: event.callbackSuccess,
            })
        } else if *topic0 == ZonePortal::DepositBounceBack_0::SIGNATURE_HASH {
            let event = decode::<ZonePortal::DepositBounceBack_0>(log)?;
            Some(Self::Refunded {
                recipient: event.tempoRefundRecipient,
                token: event.token,
                amount: event.amount,
                fee: event.bouncebackFee,
                deposit_hash: None,
            })
        } else if *topic0 == ZonePortal::DepositBounceBack_1::SIGNATURE_HASH {
            let event = decode::<ZonePortal::DepositBounceBack_1>(log)?;
            Some(Self::Refunded {
                recipient: event.tempoRefundRecipient,
                token: event.token,
                amount: event.amount,
                fee: event.bouncebackFee,
                deposit_hash: named(event.depositHash),
            })
        } else if *topic0 == ZonePortal::DepositBounceBackPending_0::SIGNATURE_HASH {
            let event = decode::<ZonePortal::DepositBounceBackPending_0>(log)?;
            Some(Self::Parked {
                recipient: event.tempoRefundRecipient,
                token: event.token,
                amount: event.amount,
                fee: event.bouncebackFee,
                deposit_hash: None,
            })
        } else if *topic0 == ZonePortal::DepositBounceBackPending_1::SIGNATURE_HASH {
            let event = decode::<ZonePortal::DepositBounceBackPending_1>(log)?;
            Some(Self::Parked {
                recipient: event.tempoRefundRecipient,
                token: event.token,
                amount: event.amount,
                fee: event.bouncebackFee,
                deposit_hash: named(event.depositHash),
            })
        } else if *topic0 == ZonePortal::WithdrawalQueued::SIGNATURE_HASH {
            let event = decode::<ZonePortal::WithdrawalQueued>(log)?;
            Some(Self::Queued {
                token: event.token,
                queue_index: event.queueIndex,
                to: event.to,
                amount: event.amount,
                sender_tag: event.senderTag,
                fallback_nonce: event.fallbackNonce,
            })
        } else {
            None
        }
    }

    /// The `depositHash` of the deposit whose refund this payout pays, if it names one.
    fn deposit_hash(&self) -> Option<B256> {
        match *self {
            Self::Refunded { deposit_hash, .. } | Self::Parked { deposit_hash, .. } => deposit_hash,
            Self::Queued {
                sender_tag,
                fallback_nonce: 0,
                ..
            } if !sender_tag.is_zero() => Some(sender_tag),
            Self::Withdrawn { .. } | Self::Queued { .. } => None,
        }
    }
}

/// Decodes a log whose topic0 is `E`'s, warning when its data does not decode.
fn decode<E: SolEvent>(log: &Log) -> Option<E> {
    match E::decode_log(log) {
        Ok(event) => Some(event.data),
        Err(error) => {
            warn!(target: "zone::rpc::status", event = E::SIGNATURE, %error, "undecodable log");
            None
        }
    }
}

fn deposit_response(
    tx: &impl DbTx,
    id: B256,
    deposit: &DepositRecord,
) -> Result<DepositStatus, Error> {
    let (status, refund) = match deposit.outcome {
        DepositOutcome::Pending => (DepositState::Pending, None),
        DepositOutcome::Processed => (DepositState::Processed, None),
        DepositOutcome::Failed { refund } => (DepositState::Failed, refund),
    };
    let refund = match refund {
        Some(index) => get::<Withdrawals>(tx, &index)?
            .map(|withdrawal| withdrawal_response(tx, id, &withdrawal).map(Box::new))
            .transpose()?,
        None => None,
    };
    Ok(DepositStatus {
        id,
        deposit_number: U64::from(deposit.number),
        status,
        settled: get::<SettledThrough>(tx, &())?.is_some_and(|settled| settled >= deposit.number),
        refund,
    })
}

fn withdrawal_response(
    tx: &impl DbTx,
    id: B256,
    withdrawal: &WithdrawalRecord,
) -> Result<WithdrawalStatus, Error> {
    let fee = if withdrawal.fallback_nonce == 0 {
        withdrawal.fee.map(U128::from)
    } else {
        Some(U128::ZERO)
    };
    let bounce_back = match withdrawal.bounce_back {
        Some(deposit_hash) => get::<Deposits>(tx, &deposit_hash)?
            .map(|deposit| deposit_response(tx, deposit_hash, &deposit).map(Box::new))
            .transpose()?,
        None => None,
    };
    let mut returns = Vec::with_capacity(withdrawal.returns.len());
    for &deposit_hash in &withdrawal.returns {
        if let Some(deposit) = get::<Deposits>(tx, &deposit_hash)? {
            returns.push(deposit_response(tx, deposit_hash, &deposit)?);
        }
    }
    Ok(WithdrawalStatus {
        id,
        status: withdrawal.state,
        token: withdrawal.token,
        amount: U128::from(withdrawal.amount),
        fee,
        paid: U128::from(withdrawal.paid),
        tempo_transactions: withdrawal.transactions.iter().copied().collect(),
        tempo_transaction_count: U64::from(withdrawal.transaction_count),
        bounce_back,
        returns,
    })
}

/// Reads `key` of map `M`.
fn get<M: Map>(tx: &impl DbTx, key: &M::Key) -> Result<Option<M::Value>, Error> {
    tx.get::<Rows>(row_key::<M>(key)?)?
        .map(|Raw(value)| decode_row(&value))
        .transpose()
}

/// The [`Rows`] key of `key` in map `M`.
fn row_key<M: Map>(key: &M::Key) -> Result<Vec<u8>, Error> {
    let mut row = vec![M::TAG];
    codec().serialize_into(&mut row, key)?;
    Ok(row)
}

fn encode_row<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    Ok(codec().serialize(value)?)
}

fn decode_row<T: DeserializeOwned>(value: &[u8]) -> Result<T, Error> {
    Ok(codec().deserialize(value)?)
}

/// The encoding of stored keys and values, which rejects trailing bytes.
fn codec() -> impl bincode::Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

/// The head of the index as of `tx`.
fn last_block(tx: &impl DbTx) -> Result<Option<IndexedBlock>, Error> {
    tx.cursor_read::<Blocks>()?
        .last()?
        .map(|(_, Raw(block))| decode_row(&block))
        .transpose()
}

/// The journal positions of block `number`.
fn journal_of(number: u64) -> RangeInclusive<JournalKey> {
    JournalKey {
        block: number,
        write: 0,
    }..=JournalKey {
        block: number,
        write: u64::MAX,
    }
}

/// Drops block `number` and its journal, so the index can no longer unwind it.
fn forget_block(tx: &RwTx, number: u64) -> Result<(), Error> {
    tx.delete::<Blocks>(number, None)?;
    let mut cursor = tx.cursor_write::<Journal>()?;
    let mut journal = cursor.walk_range(journal_of(number))?;
    while journal.next().transpose()?.is_some() {
        journal.delete_current()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, address};
    use serde_json::json;
    use tempo_contracts::zones::{
        DepositFailed, DepositFailureReason, LegacyDepositFailed, WithdrawalBounceBackPending,
    };

    const PORTAL: Address = address!("0x0000000000000000000000000000000000000a11");
    const TOKEN: Address = address!("0x20c0000000000000000000000000000000000001");
    const REFUND_TO: Address = Address::with_last_byte(0x11);
    const USER: Address = Address::with_last_byte(0x22);
    const RECIPIENT: Address = Address::with_last_byte(0x33);

    /// A [`StatusIndex`] in a temporary directory that applies each call as its own Zone block.
    struct TestIndex {
        index: StatusIndex,
        dir: tempfile::TempDir,
    }

    impl TestIndex {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self {
                index: StatusIndex::open(dir.path(), PORTAL).unwrap(),
                dir,
            }
        }

        /// Closes the index and opens it again from its directory, as a node restart does.
        fn reopen(self) -> Self {
            let Self { index, dir } = self;
            drop(index);
            Self {
                index: StatusIndex::open(dir.path(), PORTAL).unwrap(),
                dir,
            }
        }

        /// Applies the head's child on fork `fork`.
        fn apply_on_fork(
            &mut self,
            fork: u8,
            portal_logs: &[alloy_rpc_types_eth::Log],
            receipts: &[(B256, &[Log])],
        ) {
            let head = self.index.head().unwrap();
            let number = head.map_or(0, |head| head.number + 1);
            self.index
                .apply_block(
                    block(fork, number),
                    head.map_or(B256::ZERO, |head| head.hash),
                    portal_logs,
                    receipts.iter().copied(),
                )
                .unwrap();
        }

        fn apply_portal_logs(&mut self, logs: &[alloy_rpc_types_eth::Log]) {
            self.apply_on_fork(0, logs, &[]);
        }

        fn apply_zone_receipt(&mut self, transaction_hash: B256, logs: &[Log]) {
            self.apply_on_fork(0, &[], &[(transaction_hash, logs)]);
        }

        fn deposit_status(&self, deposit_hash: B256) -> Option<DepositStatus> {
            self.index.deposit_status(deposit_hash).unwrap()
        }

        fn withdrawal_status(&self, sender_tag: B256) -> Option<WithdrawalStatus> {
            self.index.withdrawal_status(sender_tag).unwrap()
        }

        /// Every row of every map.
        fn rows(&self) -> Vec<(Vec<u8>, Raw)> {
            let tx = self.index.db.tx().unwrap();
            tx.cursor_read::<Rows>()
                .unwrap()
                .walk(None)
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        }
    }

    /// Zone block `number` of fork `fork`, which imports Tempo block `number`.
    fn block(fork: u8, number: u64) -> IndexedBlock {
        let mut hash = B256::from(U256::from(number));
        hash[0] = fork;
        IndexedBlock {
            number,
            hash,
            tempo_block_number: number,
        }
    }

    fn tx(n: u8) -> B256 {
        B256::with_last_byte(n)
    }

    fn portal_log(event: impl SolEvent, transaction: B256) -> alloy_rpc_types_eth::Log {
        alloy_rpc_types_eth::Log {
            inner: Log {
                address: PORTAL,
                data: event.encode_log_data(),
            },
            block_hash: None,
            block_number: None,
            block_timestamp: None,
            transaction_hash: Some(transaction),
            transaction_index: None,
            log_index: None,
            removed: false,
        }
    }

    fn zone_log(address: Address, event: impl SolEvent) -> Log {
        Log {
            address,
            data: event.encode_log_data(),
        }
    }

    fn deposit_made(deposit_hash: B256, number: u64) -> alloy_rpc_types_eth::Log {
        portal_log(
            ZonePortal::DepositMade {
                newCurrentDepositQueueHash: deposit_hash,
                sender: USER,
                token: TOKEN,
                netAmount: 100,
                fee: 1,
                keyIndex: U256::ZERO,
                ephemeralPubkeyX: B256::ZERO,
                ephemeralPubkeyYParity: 2,
                ciphertext: Bytes::new(),
                nonce: Default::default(),
                tag: Default::default(),
                tempoRefundRecipient: REFUND_TO,
                depositNumber: number,
            },
            tx(0xd0),
        )
    }

    fn symmetric_deposit_made(
        deposit_hash: B256,
        number: u64,
        transaction: B256,
    ) -> alloy_rpc_types_eth::Log {
        portal_log(
            SymmetricDepositMade {
                newCurrentDepositQueueHash: deposit_hash,
                sender: USER,
                token: TOKEN,
                netAmount: 100,
                fee: 1,
                c0: B256::ZERO,
                c1: B256::ZERO,
                tag: B256::ZERO,
                tempoRefundRecipient: REFUND_TO,
                depositNumber: number,
            },
            transaction,
        )
    }

    fn virtual_deposit_made(deposit_hash: B256, number: u64) -> alloy_rpc_types_eth::Log {
        portal_log(
            ZonePortal::VirtualDepositMade {
                newCurrentDepositQueueHash: deposit_hash,
                originator: USER,
                token: TOKEN,
                destination: Address::with_last_byte(0x44),
                netAmount: 100,
                fee: 1,
                depositNumber: number,
                hasMemo: false,
                memo: B256::ZERO,
            },
            tx(0xd1),
        )
    }

    fn batch_submitted(batch: u64, last_deposit: u64) -> alloy_rpc_types_eth::Log {
        portal_log(
            BatchSubmitted {
                withdrawalBatchIndex: batch,
                withdrawalQueueIndex: U256::from(batch),
                nextProcessedDepositQueueHash: B256::ZERO,
                nextBlockHash: B256::ZERO,
                withdrawalQueueHash: B256::ZERO,
                lastProcessedDepositNumber: last_deposit,
                lastProcessedEnabledTokenCount: 1,
            },
            tx(0xb0),
        )
    }

    fn withdrawal_processed(
        sender_tag: B256,
        amount: u128,
        success: bool,
    ) -> ZonePortal::WithdrawalProcessed {
        ZonePortal::WithdrawalProcessed {
            to: RECIPIENT,
            senderTag: sender_tag,
            token: TOKEN,
            amount,
            callbackSuccess: success,
        }
    }

    /// A refund event of a portal before T16, which names no deposit.
    fn refunded(recipient: Address, amount: u128, fee: u128) -> ZonePortal::DepositBounceBack_0 {
        ZonePortal::DepositBounceBack_0 {
            tempoRefundRecipient: recipient,
            token: TOKEN,
            amount,
            bouncebackFee: fee,
        }
    }

    /// A parked-refund event of a portal before T16, which names no deposit.
    fn parked(
        recipient: Address,
        amount: u128,
        fee: u128,
    ) -> ZonePortal::DepositBounceBackPending_0 {
        ZonePortal::DepositBounceBackPending_0 {
            tempoRefundRecipient: recipient,
            token: TOKEN,
            amount,
            bouncebackFee: fee,
        }
    }

    /// A T16 refund event naming `deposit_hash`, zero for a refund enqueued before T16.
    fn refunded_for(
        deposit_hash: B256,
        recipient: Address,
        amount: u128,
        fee: u128,
    ) -> ZonePortal::DepositBounceBack_1 {
        ZonePortal::DepositBounceBack_1 {
            depositHash: deposit_hash,
            tempoRefundRecipient: recipient,
            token: TOKEN,
            amount,
            bouncebackFee: fee,
        }
    }

    /// A T16 parked-refund event naming `deposit_hash`, zero for a refund enqueued before T16.
    fn parked_for(
        deposit_hash: B256,
        recipient: Address,
        amount: u128,
        fee: u128,
    ) -> ZonePortal::DepositBounceBackPending_1 {
        ZonePortal::DepositBounceBackPending_1 {
            depositHash: deposit_hash,
            tempoRefundRecipient: recipient,
            token: TOKEN,
            amount,
            bouncebackFee: fee,
        }
    }

    fn queued(
        queue_index: u64,
        to: Address,
        amount: u128,
        sender_tag: B256,
        fallback_nonce: u64,
    ) -> ZonePortal::WithdrawalQueued {
        ZonePortal::WithdrawalQueued {
            token: TOKEN,
            queueIndex: U256::from(queue_index),
            to,
            amount,
            senderTag: sender_tag,
            fallbackNonce: fallback_nonce,
        }
    }

    fn queue_paid(
        queue_index: u64,
        paid: u128,
        remaining: u128,
    ) -> ZonePortal::QueuedWithdrawalPaid {
        ZonePortal::QueuedWithdrawalPaid {
            token: TOKEN,
            queueIndex: U256::from(queue_index),
            paid,
            remaining,
        }
    }

    fn advanced(last: u64, count: u64) -> Log {
        zone_log(
            ZONE_INBOX_ADDRESS,
            TempoAdvanced {
                tempoBlockHash: B256::ZERO,
                tempoBlockNumber: 1,
                depositsProcessed: U256::from(count),
                newProcessedDepositQueueHash: B256::ZERO,
                lastProcessedDepositNumber: last,
                lastProcessedEnabledTokenCount: 1,
            },
        )
    }

    fn deposit_processed(deposit_hash: B256) -> Log {
        zone_log(
            ZONE_INBOX_ADDRESS,
            IZoneInbox::DepositProcessed {
                depositHash: deposit_hash,
                sender: USER,
                to: RECIPIENT,
                token: TOKEN,
                amount: 100,
                memo: B256::ZERO,
            },
        )
    }

    fn deposit_failed(deposit_hash: B256) -> Log {
        zone_log(
            ZONE_INBOX_ADDRESS,
            LegacyDepositFailed {
                depositHash: deposit_hash,
                sender: USER,
                token: TOKEN,
                amount: 100,
            },
        )
    }

    /// A T16 `DepositFailed`, which names the recipient and reason.
    fn deposit_failed_t16(deposit_hash: B256) -> Log {
        zone_log(
            ZONE_INBOX_ADDRESS,
            DepositFailed {
                depositHash: deposit_hash,
                sender: USER,
                to: RECIPIENT,
                token: TOKEN,
                amount: 100,
                reason: DepositFailureReason::MintFailed,
            },
        )
    }

    /// The T16 outbox event naming the deposit that bounce-back `index` refunds.
    fn bounce_back_requested(index: u64, deposit_hash: B256) -> Log {
        zone_log(
            ZONE_OUTBOX_ADDRESS,
            DepositBounceBackRequested {
                withdrawalIndex: index,
                depositHash: deposit_hash,
            },
        )
    }

    fn requested(
        index: u64,
        sender: Address,
        to: Address,
        amount: u128,
        fallback_nonce: u64,
    ) -> Log {
        zone_log(
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::WithdrawalRequested {
                withdrawalIndex: index,
                sender,
                token: TOKEN,
                to,
                amount,
                fee: 0,
                memo: B256::repeat_byte(0x77),
                gasLimit: 0,
                fallbackNonce: fallback_nonce,
                data: Bytes::new(),
                revealTo: Bytes::new(),
            },
        )
    }

    fn batch_finalized(batch: u64) -> Log {
        zone_log(
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::BatchFinalized {
                withdrawalQueueHash: B256::ZERO,
                withdrawalBatchIndex: batch,
            },
        )
    }

    /// An index with one failed deposit, `depositHash` 0x01..01, whose 100-unit refund to
    /// [`REFUND_TO`] is in batch 1, accepted on Tempo.
    fn index_with_batched_refund() -> (TestIndex, B256) {
        let deposit_hash = B256::repeat_byte(1);
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[deposit_made(deposit_hash, 1)]);
        index.apply_zone_receipt(
            tx(1),
            &[
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                deposit_failed(deposit_hash),
                advanced(1, 1),
            ],
        );
        index.apply_zone_receipt(tx(2), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 1)]);
        (index, deposit_hash)
    }

    /// An index with one 100-unit user withdrawal, nonce 1, in batch 1, accepted on Tempo.
    fn index_with_batched_withdrawal() -> (TestIndex, B256) {
        let mut index = TestIndex::new();
        index.apply_zone_receipt(tx(7), &[requested(0, USER, RECIPIENT, 100, 1)]);
        index.apply_zone_receipt(tx(8), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 0)]);
        (index, Withdrawal::sender_tag(USER, tx(7), 1))
    }

    fn refund(index: &TestIndex, deposit_hash: B256) -> WithdrawalStatus {
        *index.deposit_status(deposit_hash).unwrap().refund.unwrap()
    }

    #[test]
    fn deposit_is_pending_until_processed_and_settled_by_a_batch() {
        let deposit_hash = B256::repeat_byte(1);
        let mut index = TestIndex::new();
        assert_eq!(index.deposit_status(deposit_hash), None);

        index.apply_portal_logs(&[deposit_made(deposit_hash, 1)]);
        let mut expected = DepositStatus {
            id: deposit_hash,
            deposit_number: U64::from(1),
            status: DepositState::Pending,
            settled: false,
            refund: None,
        };
        assert_eq!(index.deposit_status(deposit_hash), Some(expected.clone()));

        index.apply_zone_receipt(tx(1), &[deposit_processed(deposit_hash), advanced(1, 1)]);
        expected.status = DepositState::Processed;
        assert_eq!(index.deposit_status(deposit_hash), Some(expected.clone()));

        index.apply_portal_logs(&[batch_submitted(1, 1)]);
        expected.settled = true;
        assert_eq!(index.deposit_status(deposit_hash), Some(expected));
    }

    #[test]
    fn legacy_events_process_and_settle_deposits() {
        let deposit_hash = B256::repeat_byte(1);
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[deposit_made(deposit_hash, 1)]);
        index.apply_zone_receipt(
            tx(1),
            &[
                deposit_processed(deposit_hash),
                zone_log(
                    ZONE_INBOX_ADDRESS,
                    LegacyTempoAdvanced {
                        tempoBlockHash: B256::ZERO,
                        tempoBlockNumber: 1,
                        depositsProcessed: U256::from(1),
                        newProcessedDepositQueueHash: B256::ZERO,
                        lastProcessedDepositNumber: 1,
                    },
                ),
            ],
        );
        index.apply_portal_logs(&[portal_log(
            LegacyBatchSubmitted {
                withdrawalBatchIndex: 1,
                withdrawalQueueIndex: U256::from(1),
                nextProcessedDepositQueueHash: B256::ZERO,
                nextBlockHash: B256::ZERO,
                withdrawalQueueHash: B256::ZERO,
                lastProcessedDepositNumber: 1,
            },
            tx(0xb0),
        )]);

        let status = index.deposit_status(deposit_hash).unwrap();
        assert_eq!(status.status, DepositState::Processed);
        assert!(status.settled);
    }

    #[test]
    fn failed_deposits_link_their_refunds_in_queue_order() {
        let (credited, failed, unresolved) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[
            deposit_made(credited, 1),
            deposit_made(failed, 2),
            virtual_deposit_made(unresolved, 3),
        ]);
        // A deposit address that does not resolve fails without an inbox event.
        index.apply_zone_receipt(
            tx(1),
            &[
                deposit_processed(credited),
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                deposit_failed(failed),
                requested(1, Address::ZERO, USER, 100, 0),
                advanced(3, 3),
            ],
        );
        index.apply_zone_receipt(tx(2), &[batch_finalized(1)]);

        assert_eq!(index.deposit_status(credited).unwrap().refund, None);
        let pending_refund = WithdrawalStatus {
            id: failed,
            status: WithdrawalState::Pending,
            token: TOKEN,
            amount: U128::from(100),
            fee: None,
            paid: U128::ZERO,
            tempo_transactions: Vec::new(),
            tempo_transaction_count: U64::ZERO,
            bounce_back: None,
            returns: Vec::new(),
        };
        let status = index.deposit_status(failed).unwrap();
        assert_eq!(status.status, DepositState::Failed);
        assert_eq!(status.refund.as_deref(), Some(&pending_refund));
        assert_eq!(
            index.deposit_status(unresolved).unwrap().status,
            DepositState::Failed
        );
        assert_eq!(refund(&index, unresolved).id, unresolved);
        assert_eq!(index.withdrawal_status(failed), None);

        index.apply_portal_logs(&[batch_submitted(1, 3)]);
        assert!(index.deposit_status(failed).unwrap().settled);
        assert_eq!(refund(&index, failed).status, WithdrawalState::Batched);

        index.apply_portal_logs(&[
            portal_log(refunded(REFUND_TO, 97, 3), tx(5)),
            portal_log(parked(USER, 97, 3), tx(5)),
        ]);
        assert_eq!(
            refund(&index, failed),
            WithdrawalStatus {
                status: WithdrawalState::Processed,
                fee: Some(U128::from(3)),
                paid: U128::from(97),
                tempo_transactions: vec![tx(5)],
                tempo_transaction_count: U64::from(1),
                ..pending_refund
            }
        );
        let parked_refund = refund(&index, unresolved);
        assert_eq!(parked_refund.status, WithdrawalState::Parked);
        assert_eq!(parked_refund.fee, Some(U128::from(3)));
        assert_eq!(parked_refund.paid, U128::ZERO);
    }

    /// An index with one deposit that failed from T16, `depositHash` 0x01..01, whose 100-unit
    /// refund to [`REFUND_TO`] names it and is in batch 1, accepted on Tempo.
    fn index_with_batched_t16_refund() -> (TestIndex, B256) {
        let deposit_hash = B256::repeat_byte(1);
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[deposit_made(deposit_hash, 1)]);
        index.apply_zone_receipt(
            tx(1),
            &[
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                bounce_back_requested(0, deposit_hash),
                deposit_failed_t16(deposit_hash),
                advanced(1, 1),
            ],
        );
        index.apply_zone_receipt(tx(2), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 1)]);
        (index, deposit_hash)
    }

    #[test]
    fn t16_refunds_link_by_deposit_hash() {
        let (credited, failed, unresolved) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[
            deposit_made(credited, 1),
            deposit_made(failed, 2),
            virtual_deposit_made(unresolved, 3),
        ]);
        // Each bounce-back names its deposit, so they link out of queue order, where matching by
        // order would swap them.
        index.apply_zone_receipt(
            tx(1),
            &[
                deposit_processed(credited),
                requested(0, Address::ZERO, USER, 100, 0),
                bounce_back_requested(0, unresolved),
                requested(1, Address::ZERO, REFUND_TO, 100, 0),
                bounce_back_requested(1, failed),
                deposit_failed_t16(failed),
                advanced(3, 3),
            ],
        );
        assert_eq!(index.deposit_status(credited).unwrap().refund, None);
        assert_eq!(refund(&index, failed).id, failed);
        assert_eq!(refund(&index, unresolved).id, unresolved);
        assert_eq!(index.withdrawal_status(failed), None);

        index.apply_zone_receipt(tx(2), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 3)]);
        index.apply_portal_logs(&[
            portal_log(parked_for(unresolved, USER, 97, 3), tx(5)),
            portal_log(refunded_for(failed, REFUND_TO, 97, 3), tx(5)),
        ]);
        let paid = refund(&index, failed);
        assert_eq!(
            (paid.status, paid.fee, paid.paid),
            (
                WithdrawalState::Processed,
                Some(U128::from(3)),
                U128::from(97)
            )
        );
        assert_eq!(paid.tempo_transactions, vec![tx(5)]);
        let parked = refund(&index, unresolved);
        assert_eq!(
            (parked.status, parked.fee, parked.paid),
            (WithdrawalState::Parked, Some(U128::from(3)), U128::ZERO)
        );
        assert_eq!(parked.tempo_transactions, vec![tx(5)]);
    }

    #[test]
    fn t16_refund_links_by_deposit_hash_when_its_range_is_incomplete() {
        let deposit_hash = B256::repeat_byte(2);
        let mut index = TestIndex::new();
        // The index never saw deposit 1.
        index.apply_portal_logs(&[deposit_made(deposit_hash, 2)]);
        index.apply_zone_receipt(
            tx(1),
            &[
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                bounce_back_requested(0, B256::repeat_byte(1)),
                requested(1, Address::ZERO, REFUND_TO, 100, 0),
                bounce_back_requested(1, deposit_hash),
                deposit_failed_t16(deposit_hash),
                advanced(2, 2),
            ],
        );
        assert_eq!(refund(&index, deposit_hash).id, deposit_hash);

        index.apply_zone_receipt(tx(2), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 2)]);
        // The refund of the unknown deposit pays its bounce-back, which no deposit is linked to.
        index.apply_portal_logs(&[portal_log(
            refunded_for(B256::repeat_byte(1), REFUND_TO, 97, 3),
            tx(5),
        )]);
        assert_eq!(
            refund(&index, deposit_hash).status,
            WithdrawalState::Batched
        );
        index.apply_portal_logs(&[portal_log(
            refunded_for(deposit_hash, REFUND_TO, 97, 3),
            tx(6),
        )]);
        let status = refund(&index, deposit_hash);
        assert_eq!(status.status, WithdrawalState::Processed);
        assert_eq!(status.tempo_transactions, vec![tx(6)]);
    }

    #[test]
    fn t16_queued_refund_is_processed_after_its_last_installment() {
        let (mut index, deposit_hash) = index_with_batched_t16_refund();
        index.apply_portal_logs(&[portal_log(
            queued(0, REFUND_TO, 100, deposit_hash, 0),
            tx(5),
        )]);
        let status = refund(&index, deposit_hash);
        assert_eq!((status.status, status.fee), (WithdrawalState::Queued, None));

        index.apply_portal_logs(&[
            portal_log(refunded_for(deposit_hash, REFUND_TO, 37, 3), tx(6)),
            portal_log(queue_paid(0, 40, 60), tx(6)),
        ]);
        // A payment of its record that names another deposit is not its payment.
        index.apply_portal_logs(&[
            portal_log(refunded_for(B256::repeat_byte(9), REFUND_TO, 60, 0), tx(7)),
            portal_log(queue_paid(0, 60, 0), tx(7)),
        ]);
        let status = refund(&index, deposit_hash);
        assert_eq!(
            (status.status, status.fee, status.paid),
            (WithdrawalState::Queued, Some(U128::from(3)), U128::from(37))
        );

        index.apply_portal_logs(&[
            portal_log(refunded_for(deposit_hash, REFUND_TO, 60, 0), tx(8)),
            portal_log(queue_paid(0, 60, 0), tx(8)),
        ]);
        let status = refund(&index, deposit_hash);
        assert_eq!(
            (status.status, status.fee, status.paid),
            (
                WithdrawalState::Processed,
                Some(U128::from(3)),
                U128::from(97)
            )
        );
        assert_eq!(status.tempo_transactions, vec![tx(8), tx(6)]);
    }

    #[test]
    fn t16_queued_refund_returned_without_payout_is_parked() {
        let (mut index, deposit_hash) = index_with_batched_t16_refund();
        index.apply_portal_logs(&[
            portal_log(queued(0, REFUND_TO, 100, deposit_hash, 0), tx(5)),
            portal_log(parked_for(deposit_hash, REFUND_TO, 100, 0), tx(6)),
            portal_log(queue_paid(0, 0, 0), tx(6)),
        ]);
        let status = refund(&index, deposit_hash);
        assert_eq!(status.status, WithdrawalState::Parked);
        assert_eq!((status.fee, status.paid), (Some(U128::ZERO), U128::ZERO));
        assert_eq!(status.tempo_transactions, vec![tx(6)]);
    }

    #[test]
    fn refunds_link_exactly_once_across_t16_activation() {
        let (before, paid_after, tagged) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[
            deposit_made(before, 1),
            deposit_made(paid_after, 2),
            deposit_made(tagged, 3),
        ]);
        // Bounce-backs enqueued before T16 name no deposit and link by queue order.
        index.apply_zone_receipt(
            tx(1),
            &[
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                deposit_failed(before),
                requested(1, Address::ZERO, REFUND_TO, 100, 0),
                deposit_failed(paid_after),
                advanced(2, 2),
            ],
        );
        // From T16 they name their deposit.
        index.apply_zone_receipt(
            tx(2),
            &[
                requested(2, Address::ZERO, REFUND_TO, 100, 0),
                bounce_back_requested(2, tagged),
                deposit_failed_t16(tagged),
                advanced(3, 1),
            ],
        );
        index.apply_zone_receipt(tx(3), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 3)]);

        // The portal pays the first refund before T16 and the others after it, where a refund
        // enqueued before T16 names zero. All have the same recipient and amounts.
        index.apply_portal_logs(&[
            // A refund naming a deposit the index does not know never pays one linked to another
            // deposit.
            portal_log(refunded_for(B256::repeat_byte(9), REFUND_TO, 97, 3), tx(4)),
            portal_log(refunded(REFUND_TO, 97, 3), tx(5)),
            portal_log(refunded_for(B256::ZERO, REFUND_TO, 97, 3), tx(6)),
            portal_log(refunded_for(tagged, REFUND_TO, 97, 3), tx(7)),
            // A second refund naming the paid deposit pays nothing.
            portal_log(refunded_for(tagged, REFUND_TO, 97, 3), tx(8)),
        ]);
        for (deposit_hash, transaction) in [(before, tx(5)), (paid_after, tx(6)), (tagged, tx(7))] {
            let status = refund(&index, deposit_hash);
            assert_eq!(status.id, deposit_hash);
            assert_eq!(status.status, WithdrawalState::Processed);
            assert_eq!(status.tempo_transactions, vec![transaction]);
            assert_eq!(status.tempo_transaction_count, U64::from(1));
        }
    }

    #[test]
    fn t16_refund_paid_ahead_of_unpaid_withdrawals_drops_them_from_payout_order() {
        let deposit_hash = B256::repeat_byte(1);
        let sender_tag = Withdrawal::sender_tag(USER, tx(1), 1);
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[deposit_made(deposit_hash, 1)]);
        index.apply_zone_receipt(
            tx(1),
            &[
                requested(0, USER, RECIPIENT, 100, 1),
                requested(1, Address::ZERO, REFUND_TO, 100, 0),
                bounce_back_requested(1, deposit_hash),
                deposit_failed_t16(deposit_hash),
                advanced(1, 1),
            ],
        );
        index.apply_zone_receipt(tx(2), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 1)]);

        // The index missed the user withdrawal's payout, so the refund's event pays past it.
        index.apply_portal_logs(&[
            portal_log(refunded_for(deposit_hash, REFUND_TO, 97, 3), tx(5)),
            portal_log(withdrawal_processed(sender_tag, 100, true), tx(6)),
        ]);
        assert_eq!(
            refund(&index, deposit_hash).status,
            WithdrawalState::Processed
        );
        assert_eq!(
            index.withdrawal_status(sender_tag).unwrap().status,
            WithdrawalState::Batched
        );
    }

    #[test]
    fn bounce_backs_without_deposit_hash_skip_deposits_linked_by_hash() {
        let (tagged, untagged) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[deposit_made(tagged, 1), deposit_made(untagged, 2)]);
        // Queue order alone would give the first bounce-back to deposit 1.
        index.apply_zone_receipt(
            tx(1),
            &[
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                requested(1, Address::ZERO, USER, 100, 0),
                bounce_back_requested(1, tagged),
                advanced(2, 2),
            ],
        );
        index.apply_zone_receipt(tx(2), &[batch_finalized(1)]);
        index.apply_portal_logs(&[
            batch_submitted(1, 2),
            portal_log(refunded(REFUND_TO, 97, 3), tx(5)),
            portal_log(parked_for(tagged, USER, 97, 3), tx(6)),
        ]);
        assert_eq!(refund(&index, untagged).status, WithdrawalState::Processed);
        assert_eq!(refund(&index, tagged).status, WithdrawalState::Parked);
    }

    #[test]
    fn t16_held_withdrawal_return_links_by_fallback_nonce() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        let bounce_back = B256::repeat_byte(0xbb);
        index.apply_portal_logs(&[
            portal_log(
                ZonePortal::WithdrawalBounceBack {
                    newCurrentDepositQueueHash: bounce_back,
                    fallbackNonce: 1,
                    token: TOKEN,
                    amount: 100,
                    depositNumber: 4,
                },
                tx(9),
            ),
            portal_log(withdrawal_processed(sender_tag, 100, false), tx(9)),
        ]);
        index.apply_zone_receipt(
            tx(10),
            &[
                zone_log(
                    ZONE_INBOX_ADDRESS,
                    WithdrawalBounceBackPending {
                        zoneFallbackRecipient: USER,
                        fallbackNonce: 1,
                        token: TOKEN,
                        amount: 100,
                    },
                ),
                advanced(4, 1),
            ],
        );
        let expected = DepositStatus {
            id: bounce_back,
            deposit_number: U64::from(4),
            status: DepositState::Processed,
            settled: false,
            refund: None,
        };
        let status = index.withdrawal_status(sender_tag).unwrap();
        assert_eq!(status.status, WithdrawalState::Failed);
        assert_eq!(status.bounce_back.as_deref(), Some(&expected));
        assert_eq!(index.deposit_status(bounce_back), Some(expected));
    }

    #[test]
    fn user_withdrawal_is_processed_by_its_sender_tag() {
        let mut index = TestIndex::new();
        index.apply_zone_receipt(tx(7), &[requested(0, USER, RECIPIENT, 100, 1)]);
        let sender_tag = Withdrawal::sender_tag(USER, tx(7), 1);
        let mut expected = WithdrawalStatus {
            id: sender_tag,
            status: WithdrawalState::Pending,
            token: TOKEN,
            amount: U128::from(100),
            fee: Some(U128::ZERO),
            paid: U128::ZERO,
            tempo_transactions: Vec::new(),
            tempo_transaction_count: U64::ZERO,
            bounce_back: None,
            returns: Vec::new(),
        };
        assert_eq!(index.withdrawal_status(sender_tag), Some(expected.clone()));

        index.apply_zone_receipt(tx(8), &[batch_finalized(1)]);
        assert_eq!(index.withdrawal_status(sender_tag), Some(expected.clone()));

        index.apply_portal_logs(&[batch_submitted(1, 0)]);
        expected.status = WithdrawalState::Batched;
        assert_eq!(index.withdrawal_status(sender_tag), Some(expected.clone()));

        index.apply_portal_logs(&[portal_log(
            withdrawal_processed(sender_tag, 100, true),
            tx(9),
        )]);
        expected.status = WithdrawalState::Processed;
        expected.paid = U128::from(100);
        expected.tempo_transactions = vec![tx(9)];
        expected.tempo_transaction_count = U64::from(1);
        assert_eq!(index.withdrawal_status(sender_tag), Some(expected));
    }

    #[test]
    fn failed_user_withdrawal_returns_to_the_zone_as_its_bounce_back() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        let bounce_back = B256::repeat_byte(0xbb);
        index.apply_portal_logs(&[
            portal_log(
                ZonePortal::WithdrawalBounceBack {
                    newCurrentDepositQueueHash: bounce_back,
                    fallbackNonce: 1,
                    token: TOKEN,
                    amount: 100,
                    depositNumber: 4,
                },
                tx(9),
            ),
            portal_log(withdrawal_processed(sender_tag, 100, false), tx(9)),
        ]);
        let mut expected = DepositStatus {
            id: bounce_back,
            deposit_number: U64::from(4),
            status: DepositState::Pending,
            settled: false,
            refund: None,
        };
        let status = index.withdrawal_status(sender_tag).unwrap();
        assert_eq!(status.status, WithdrawalState::Failed);
        assert_eq!(status.tempo_transactions, vec![tx(9)]);
        assert_eq!(status.bounce_back.as_deref(), Some(&expected));

        // Held in the inbox, it emits no event naming its depositHash and is still processed.
        index.apply_zone_receipt(tx(10), &[advanced(4, 1)]);
        expected.status = DepositState::Processed;
        assert_eq!(
            index
                .withdrawal_status(sender_tag)
                .unwrap()
                .bounce_back
                .as_deref(),
            Some(&expected)
        );
        assert_eq!(index.deposit_status(bounce_back), Some(expected));
    }

    #[test]
    fn queued_refund_is_processed_after_its_last_installment() {
        let (mut index, deposit_hash) = index_with_batched_refund();
        index.apply_portal_logs(&[portal_log(queued(0, REFUND_TO, 100, B256::ZERO, 0), tx(5))]);
        let status = refund(&index, deposit_hash);
        assert_eq!(status.status, WithdrawalState::Queued);
        assert_eq!(status.fee, None);
        assert_eq!(status.tempo_transaction_count, U64::ZERO);

        index.apply_portal_logs(&[
            portal_log(refunded(REFUND_TO, 37, 3), tx(6)),
            portal_log(queue_paid(0, 40, 60), tx(6)),
        ]);
        let status = refund(&index, deposit_hash);
        assert_eq!(status.status, WithdrawalState::Queued);
        assert_eq!(
            (status.fee, status.paid),
            (Some(U128::from(3)), U128::from(37))
        );

        index.apply_portal_logs(&[
            portal_log(refunded(REFUND_TO, 60, 0), tx(7)),
            portal_log(queue_paid(0, 60, 0), tx(7)),
        ]);
        let status = refund(&index, deposit_hash);
        assert_eq!(status.status, WithdrawalState::Processed);
        assert_eq!(
            (status.fee, status.paid),
            (Some(U128::from(3)), U128::from(97))
        );
        assert_eq!(status.tempo_transactions, vec![tx(7), tx(6)]);
        assert_eq!(status.tempo_transaction_count, U64::from(2));
    }

    #[test]
    fn refund_parked_before_any_payout_has_zero_fee() {
        let (mut index, deposit_hash) = index_with_batched_refund();
        index.apply_portal_logs(&[
            portal_log(queued(0, REFUND_TO, 100, B256::ZERO, 0), tx(5)),
            portal_log(parked(REFUND_TO, 100, 0), tx(6)),
            portal_log(queue_paid(0, 0, 0), tx(6)),
        ]);
        let status = refund(&index, deposit_hash);
        assert_eq!(status.status, WithdrawalState::Parked);
        assert_eq!((status.fee, status.paid), (Some(U128::ZERO), U128::ZERO));
        assert_eq!(status.tempo_transactions, vec![tx(6)]);
    }

    fn claimed(recipient: Address, amount: u128) -> ZonePortal::RefundClaimed {
        ZonePortal::RefundClaimed {
            recipient,
            token: TOKEN,
            amount,
        }
    }

    #[test]
    fn claim_that_empties_the_balance_claims_its_parked_refunds() {
        let (mut index, deposit_hash) = index_with_batched_refund();
        index.apply_portal_logs(&[portal_log(parked(REFUND_TO, 97, 3), tx(5))]);
        assert_eq!(refund(&index, deposit_hash).status, WithdrawalState::Parked);

        // A claim capped by the outflow limit does not say which refunds it paid.
        index.apply_portal_logs(&[portal_log(claimed(REFUND_TO, 40), tx(6))]);
        assert_eq!(refund(&index, deposit_hash).status, WithdrawalState::Parked);

        index.apply_portal_logs(&[portal_log(claimed(REFUND_TO, 57), tx(7))]);
        let status = refund(&index, deposit_hash);
        assert_eq!(status.status, WithdrawalState::Claimed);
        assert_eq!(status.tempo_transactions, vec![tx(7), tx(5)]);
    }

    #[test]
    fn claim_leaves_refunds_parked_while_an_unlinked_parking_remains() {
        let (mut index, deposit_hash) = index_with_batched_refund();
        index.apply_portal_logs(&[
            portal_log(parked(REFUND_TO, 97, 3), tx(5)),
            // A parking of a refund the index has no record of still credits the balance.
            portal_log(parked(REFUND_TO, 50, 0), tx(6)),
            portal_log(claimed(REFUND_TO, 97), tx(7)),
        ]);
        assert_eq!(refund(&index, deposit_hash).status, WithdrawalState::Parked);
    }

    #[test]
    fn queued_user_withdrawal_stays_queued_until_paid_in_full() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        index.apply_portal_logs(&[portal_log(queued(3, RECIPIENT, 100, sender_tag, 1), tx(9))]);
        assert_eq!(
            index.withdrawal_status(sender_tag).unwrap().status,
            WithdrawalState::Queued
        );

        index.apply_portal_logs(&[
            portal_log(withdrawal_processed(sender_tag, 30, true), tx(10)),
            portal_log(queue_paid(3, 30, 70), tx(10)),
        ]);
        let status = index.withdrawal_status(sender_tag).unwrap();
        assert_eq!(
            (status.status, status.paid),
            (WithdrawalState::Queued, U128::from(30))
        );

        index.apply_portal_logs(&[
            portal_log(withdrawal_processed(sender_tag, 70, true), tx(11)),
            portal_log(queue_paid(3, 70, 0), tx(11)),
        ]);
        let status = index.withdrawal_status(sender_tag).unwrap();
        assert_eq!(
            (status.status, status.paid),
            (WithdrawalState::Processed, U128::from(100))
        );
    }

    #[test]
    fn queued_user_withdrawal_that_bounces_fails() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        index.apply_portal_logs(&[
            portal_log(queued(3, RECIPIENT, 100, sender_tag, 1), tx(9)),
            portal_log(withdrawal_processed(sender_tag, 100, false), tx(10)),
            portal_log(queue_paid(3, 0, 0), tx(10)),
        ]);
        let status = index.withdrawal_status(sender_tag).unwrap();
        assert_eq!(status.status, WithdrawalState::Failed);
        assert_eq!(status.tempo_transactions, vec![tx(10)]);
    }

    #[test]
    fn queued_user_withdrawal_paid_in_part_then_bounced_keeps_what_it_paid() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        let bounce_back = B256::repeat_byte(0xbb);
        index.apply_portal_logs(&[
            portal_log(queued(3, RECIPIENT, 100, sender_tag, 1), tx(9)),
            portal_log(withdrawal_processed(sender_tag, 30, true), tx(10)),
            portal_log(queue_paid(3, 30, 70), tx(10)),
            portal_log(
                ZonePortal::WithdrawalBounceBack {
                    newCurrentDepositQueueHash: bounce_back,
                    fallbackNonce: 1,
                    token: TOKEN,
                    amount: 70,
                    depositNumber: 4,
                },
                tx(11),
            ),
            portal_log(withdrawal_processed(sender_tag, 70, false), tx(11)),
            portal_log(queue_paid(3, 0, 0), tx(11)),
        ]);
        let status = index.withdrawal_status(sender_tag).unwrap();
        assert_eq!(
            (status.status, status.paid),
            (WithdrawalState::Failed, U128::from(30))
        );
        assert_eq!(status.tempo_transactions, vec![tx(11), tx(10)]);
        assert_eq!(status.bounce_back.map(|entry| entry.id), Some(bounce_back));
    }

    #[test]
    fn symmetric_deposits_are_tracked_like_encrypted_deposits() {
        let deposit_hash = B256::repeat_byte(5);
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[symmetric_deposit_made(deposit_hash, 1, tx(0xd2))]);
        assert_eq!(
            index.deposit_status(deposit_hash).unwrap().status,
            DepositState::Pending
        );
        index.apply_zone_receipt(tx(1), &[deposit_processed(deposit_hash), advanced(1, 1)]);
        assert_eq!(
            index.deposit_status(deposit_hash).unwrap().status,
            DepositState::Processed
        );
    }

    #[test]
    fn deposits_a_callback_makes_are_its_returns() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        let (earlier, first, second) = (
            B256::repeat_byte(0xe0),
            B256::repeat_byte(0xe1),
            B256::repeat_byte(0xe2),
        );
        index.apply_portal_logs(&[
            // Queued by a user in another transaction of the same Tempo block.
            symmetric_deposit_made(earlier, 1, tx(0xd2)),
            symmetric_deposit_made(first, 2, tx(12)),
            symmetric_deposit_made(second, 3, tx(12)),
            portal_log(withdrawal_processed(sender_tag, 100, true), tx(12)),
        ]);
        let returns: Vec<_> = index
            .withdrawal_status(sender_tag)
            .unwrap()
            .returns
            .into_iter()
            .map(|entry| (entry.id, entry.status))
            .collect();
        assert_eq!(
            returns,
            vec![
                (first, DepositState::Pending),
                (second, DepositState::Pending)
            ]
        );

        index.apply_zone_receipt(
            tx(1),
            &[
                deposit_processed(earlier),
                deposit_processed(first),
                deposit_processed(second),
                advanced(3, 3),
            ],
        );
        let status = index.withdrawal_status(sender_tag).unwrap();
        assert!(
            status
                .returns
                .iter()
                .all(|entry| entry.status == DepositState::Processed)
        );
    }

    #[test]
    fn t16_callback_return_events_link_each_return_once() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        let (first, second) = (B256::repeat_byte(0xe1), B256::repeat_byte(0xe2));
        let callback_return = |deposit_hash| ZonePortal::CallbackReturn {
            senderTag: sender_tag,
            depositHash: deposit_hash,
        };
        index.apply_portal_logs(&[
            symmetric_deposit_made(first, 1, tx(12)),
            portal_log(callback_return(first), tx(12)),
            symmetric_deposit_made(second, 2, tx(12)),
            portal_log(callback_return(second), tx(12)),
            portal_log(withdrawal_processed(sender_tag, 100, true), tx(12)),
        ]);
        let returns: Vec<_> = index
            .withdrawal_status(sender_tag)
            .unwrap()
            .returns
            .into_iter()
            .map(|entry| entry.id)
            .collect();
        assert_eq!(returns, vec![first, second]);
    }

    #[test]
    fn deposits_before_a_failed_or_queued_payout_are_no_returns() {
        let mut index = TestIndex::new();
        index.apply_zone_receipt(
            tx(7),
            &[
                requested(0, USER, RECIPIENT, 100, 1),
                requested(1, USER, RECIPIENT, 100, 2),
                requested(2, USER, RECIPIENT, 100, 3),
            ],
        );
        index.apply_zone_receipt(tx(8), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 0)]);
        let tags = [1, 2, 3].map(|nonce| Withdrawal::sender_tag(USER, tx(7), nonce));
        index.apply_portal_logs(&[
            symmetric_deposit_made(B256::repeat_byte(0xe0), 1, tx(12)),
            portal_log(withdrawal_processed(tags[0], 100, false), tx(12)),
            portal_log(withdrawal_processed(tags[1], 100, true), tx(12)),
            symmetric_deposit_made(B256::repeat_byte(0xe1), 2, tx(12)),
            portal_log(queued(0, RECIPIENT, 100, tags[2], 3), tx(12)),
        ]);
        for tag in tags {
            assert_eq!(index.withdrawal_status(tag).unwrap().returns, Vec::new());
        }
    }

    #[test]
    fn payouts_of_unknown_withdrawals_are_skipped() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        // Payouts that do not match the oldest unpaid withdrawal are skipped.
        index.apply_portal_logs(&[
            portal_log(
                withdrawal_processed(B256::repeat_byte(0xee), 100, true),
                tx(9),
            ),
            portal_log(refunded(REFUND_TO, 97, 3), tx(9)),
        ]);
        assert_eq!(
            index.withdrawal_status(sender_tag).unwrap().status,
            WithdrawalState::Batched
        );

        index.apply_portal_logs(&[portal_log(
            withdrawal_processed(sender_tag, 100, true),
            tx(10),
        )]);
        assert_eq!(
            index.withdrawal_status(sender_tag).unwrap().status,
            WithdrawalState::Processed
        );
    }

    #[test]
    fn unlinked_bounce_back_keeps_its_place_in_payout_order() {
        let deposit_hash = B256::repeat_byte(2);
        let mut index = TestIndex::new();
        // The index never saw deposit 1, so its bounce-back cannot be linked.
        index.apply_portal_logs(&[deposit_made(deposit_hash, 2)]);
        index.apply_zone_receipt(
            tx(1),
            &[
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                advanced(1, 1),
            ],
        );
        index.apply_zone_receipt(
            tx(2),
            &[
                requested(1, Address::ZERO, REFUND_TO, 100, 0),
                deposit_failed(deposit_hash),
                advanced(2, 1),
            ],
        );
        index.apply_zone_receipt(tx(3), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 2)]);

        index.apply_portal_logs(&[portal_log(refunded(REFUND_TO, 97, 3), tx(5))]);
        assert_eq!(
            refund(&index, deposit_hash).status,
            WithdrawalState::Batched
        );

        index.apply_portal_logs(&[portal_log(parked(REFUND_TO, 97, 3), tx(6))]);
        let status = refund(&index, deposit_hash);
        assert_eq!(status.status, WithdrawalState::Parked);
        assert_eq!(status.tempo_transactions, vec![tx(6)]);
    }

    #[test]
    fn deposits_of_an_incomplete_range_have_no_refund() {
        let deposit_hash = B256::repeat_byte(2);
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[deposit_made(deposit_hash, 2)]);
        index.apply_zone_receipt(
            tx(1),
            &[
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                requested(1, Address::ZERO, REFUND_TO, 100, 0),
                deposit_failed(deposit_hash),
                advanced(2, 2),
            ],
        );
        let status = index.deposit_status(deposit_hash).unwrap();
        assert_eq!((status.status, status.refund), (DepositState::Failed, None));
    }

    #[test]
    fn tempo_transactions_keep_the_newest_hundred() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        index.apply_portal_logs(&[portal_log(queued(0, RECIPIENT, 100, sender_tag, 1), tx(9))]);
        let payment = |n: u64| B256::from(U256::from(1_000 + n));
        for n in 1..=99u64 {
            index.apply_portal_logs(&[
                portal_log(withdrawal_processed(sender_tag, 1, true), payment(n)),
                portal_log(queue_paid(0, 1, u128::from(100 - n)), payment(n)),
            ]);
        }
        index.apply_portal_logs(&[
            portal_log(withdrawal_processed(sender_tag, 1, true), payment(100)),
            portal_log(queue_paid(0, 1, 1), payment(100)),
        ]);
        index.apply_portal_logs(&[
            portal_log(withdrawal_processed(sender_tag, 1, true), payment(101)),
            portal_log(queue_paid(0, 1, 0), payment(101)),
        ]);

        let status = index.withdrawal_status(sender_tag).unwrap();
        assert_eq!(status.tempo_transaction_count, U64::from(101));
        assert_eq!(
            status.tempo_transactions.len(),
            MAX_STATUS_TEMPO_TRANSACTIONS
        );
        assert_eq!(status.tempo_transactions.first(), Some(&payment(101)));
        assert_eq!(status.tempo_transactions.last(), Some(&payment(2)));
    }

    #[test]
    fn status_serializes_with_quantities_and_nulls() {
        let (index, deposit_hash) = index_with_batched_refund();
        assert_eq!(
            serde_json::to_value(index.deposit_status(deposit_hash).unwrap()).unwrap(),
            json!({
                "id": deposit_hash,
                "depositNumber": "0x1",
                "status": "failed",
                "settled": true,
                "refund": {
                    "id": deposit_hash,
                    "status": "batched",
                    "token": TOKEN,
                    "amount": "0x64",
                    "fee": null,
                    "paid": "0x0",
                    "tempoTransactions": [],
                    "tempoTransactionCount": "0x0",
                    "bounceBack": null,
                    "returns": [],
                },
            })
        );
    }

    #[test]
    fn reopened_index_resumes_without_loss() {
        let (deposit, failed) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let sender_tag = Withdrawal::sender_tag(USER, tx(7), 1);
        let steps = |index: &mut TestIndex, step: usize| match step {
            0 => index.apply_portal_logs(&[deposit_made(deposit, 1), deposit_made(failed, 2)]),
            1 => index.apply_zone_receipt(tx(7), &[requested(0, USER, RECIPIENT, 100, 1)]),
            2 => index.apply_zone_receipt(
                tx(1),
                &[
                    deposit_processed(deposit),
                    requested(1, Address::ZERO, REFUND_TO, 100, 0),
                    deposit_failed(failed),
                    advanced(2, 2),
                ],
            ),
            3 => index.apply_zone_receipt(tx(2), &[batch_finalized(1)]),
            4 => index.apply_portal_logs(&[batch_submitted(1, 2)]),
            _ => index.apply_portal_logs(&[
                portal_log(withdrawal_processed(sender_tag, 100, true), tx(9)),
                portal_log(refunded(REFUND_TO, 97, 3), tx(9)),
            ]),
        };
        let mut uninterrupted = TestIndex::new();
        for step in 0..6 {
            steps(&mut uninterrupted, step);
        }
        for restart in 1..6 {
            let mut index = TestIndex::new();
            for step in 0..restart {
                steps(&mut index, step);
            }
            let (head, rows) = (index.index.head().unwrap(), index.rows());
            index = index.reopen();
            assert_eq!(index.index.head().unwrap(), head);
            assert_eq!(index.rows(), rows);
            for step in restart..6 {
                steps(&mut index, step);
            }
            assert_eq!(index.rows(), uninterrupted.rows());
        }
        assert_eq!(
            uninterrupted.withdrawal_status(sender_tag).unwrap().status,
            WithdrawalState::Processed
        );
        assert_eq!(
            refund(&uninterrupted, failed).status,
            WithdrawalState::Processed
        );
    }

    #[test]
    fn refund_links_when_its_advance_range_spans_a_reopen() {
        let (first, failed) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[deposit_made(first, 1)]);
        index = index.reopen();
        index.apply_portal_logs(&[deposit_made(failed, 2)]);
        index = index.reopen();
        index.apply_zone_receipt(
            tx(1),
            &[
                deposit_processed(first),
                requested(0, Address::ZERO, REFUND_TO, 100, 0),
                deposit_failed(failed),
                advanced(2, 2),
            ],
        );

        assert_eq!(
            index.deposit_status(first).unwrap().status,
            DepositState::Processed
        );
        assert_eq!(refund(&index, failed).id, failed);
    }

    #[test]
    fn unwind_restores_the_parent_exactly() {
        let (mut index, sender_tag) = index_with_batched_withdrawal();
        let parent = index.index.head().unwrap().unwrap();
        let rows = index.rows();
        // Overwrites, creates and deletes rows, then drops the withdrawal's fallback nonce.
        index.apply_portal_logs(&[
            deposit_made(B256::repeat_byte(5), 1),
            portal_log(queued(3, RECIPIENT, 100, sender_tag, 1), tx(9)),
            portal_log(withdrawal_processed(sender_tag, 100, true), tx(10)),
            portal_log(queue_paid(3, 100, 0), tx(10)),
        ]);
        let child_rows = index.rows();
        assert_ne!(child_rows, rows);

        assert_eq!(index.index.unwind_head().unwrap(), Some(parent));
        assert_eq!(index.index.head().unwrap(), Some(parent));
        assert_eq!(index.rows(), rows);
        assert_eq!(
            index.withdrawal_status(sender_tag).unwrap().status,
            WithdrawalState::Batched
        );
        assert_eq!(index.deposit_status(B256::repeat_byte(5)), None);

        // The journal of the unwound block is gone, so applying it again journals it afresh.
        index.apply_on_fork(
            1,
            &[
                deposit_made(B256::repeat_byte(5), 1),
                portal_log(queued(3, RECIPIENT, 100, sender_tag, 1), tx(9)),
                portal_log(withdrawal_processed(sender_tag, 100, true), tx(10)),
                portal_log(queue_paid(3, 100, 0), tx(10)),
            ],
            &[],
        );
        assert_eq!(index.rows(), child_rows);
        assert_eq!(index.index.unwind_head().unwrap(), Some(parent));
        assert_eq!(index.rows(), rows);
    }

    #[test]
    fn unwind_stops_at_the_oldest_journaled_block() {
        let mut index = TestIndex::new();
        for _ in 0..=UNDO_DEPTH + 1 {
            index.apply_portal_logs(&[]);
        }
        let oldest = block(0, 2);
        for number in (oldest.number..=UNDO_DEPTH).rev() {
            assert_eq!(index.index.unwind_head().unwrap(), Some(block(0, number)));
        }
        assert_eq!(index.index.unwind_head().unwrap(), None);
        assert_eq!(index.index.head().unwrap(), Some(oldest));

        index.index.clear().unwrap();
        assert_eq!(index.index.head().unwrap(), None);
        assert_eq!(index.index.unwind_head().unwrap(), None);
    }

    #[test]
    fn payout_of_an_unrecorded_withdrawal_keeps_payout_order() {
        let sender_tag = Withdrawal::sender_tag(USER, tx(7), 1);
        let undecodable = Log::new_unchecked(
            ZONE_OUTBOX_ADDRESS,
            vec![IZoneOutbox::WithdrawalRequested::SIGNATURE_HASH],
            Bytes::new(),
        );
        let mut index = TestIndex::new();
        index.apply_zone_receipt(tx(6), &[undecodable]);
        index.apply_zone_receipt(tx(7), &[requested(1, USER, RECIPIENT, 100, 1)]);
        index.apply_zone_receipt(tx(8), &[batch_finalized(1)]);
        index.apply_portal_logs(&[batch_submitted(1, 0)]);

        index.apply_portal_logs(&[portal_log(refunded(REFUND_TO, 97, 3), tx(9))]);
        assert_eq!(
            index.withdrawal_status(sender_tag).unwrap().status,
            WithdrawalState::Batched
        );
        index.apply_portal_logs(&[portal_log(
            withdrawal_processed(sender_tag, 100, true),
            tx(10),
        )]);
        assert_eq!(
            index.withdrawal_status(sender_tag).unwrap().status,
            WithdrawalState::Processed
        );
    }

    #[test]
    fn reopen_in_another_schema_version_clears_the_index() {
        let (index, sender_tag) = index_with_batched_withdrawal();
        let index = index.reopen();
        assert!(index.withdrawal_status(sender_tag).is_some());

        let tx = index.index.db.tx_mut().unwrap();
        tx.put::<Rows>(
            row_key::<SchemaVersion>(&()).unwrap(),
            Raw(encode_row(&(SCHEMA_VERSION + 1)).unwrap()),
        )
        .unwrap();
        tx.commit().unwrap();
        let index = index.reopen();
        assert_eq!(index.index.head().unwrap(), None);
        assert_eq!(index.withdrawal_status(sender_tag), None);
        assert_eq!(
            index.rows(),
            vec![(
                row_key::<SchemaVersion>(&()).unwrap(),
                Raw(encode_row(&SCHEMA_VERSION).unwrap())
            )]
        );
    }

    #[test]
    fn apply_block_rejects_a_block_that_is_not_the_child_of_the_head() {
        let mut index = TestIndex::new();
        index.apply_portal_logs(&[]);
        let head = index.index.head().unwrap().unwrap();
        let apply = |block, parent_hash| {
            index
                .index
                .apply_block(block, parent_hash, &[deposit_made(B256::ZERO, 1)], [])
        };

        assert!(matches!(
            apply(block(0, 2), head.hash),
            Err(Error::NotChild { number: 2 })
        ));
        assert!(matches!(
            apply(block(0, 1), B256::repeat_byte(9)),
            Err(Error::NotChild { number: 1 })
        ));
        assert_eq!(index.index.head().unwrap(), Some(head));
        assert_eq!(index.deposit_status(B256::ZERO), None);
    }

    #[test]
    fn journal_keys_decode_only_their_encoding() {
        let key = JournalKey {
            block: 7,
            write: u64::MAX,
        };
        assert_eq!(JournalKey::decode(&key.encode()).unwrap(), key);
        assert!(matches!(
            JournalKey::decode(&[0; 15]),
            Err(DatabaseError::Decode)
        ));
        assert!(matches!(
            JournalKey::decode(&[0; 17]),
            Err(DatabaseError::Decode)
        ));
    }
}

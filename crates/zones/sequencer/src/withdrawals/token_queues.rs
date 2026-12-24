//! Sequencer drain of TIP-1150 token queues through `processQueuedWithdrawals`.
//!
//! `processWithdrawals` appends a plain withdrawal or deposit bounce-back to its token's queue
//! when the token's withdrawal limit lacks capacity or the token already has unpaid records. The
//! portal stores each record's payout data, so anyone can pay a token queue by naming the token.
//! The [`WithdrawalProcessor`] calls `processQueuedWithdrawals` for each token whose head record
//! capacity now covers, without waiting for someone else to do so. Every decision is made from the
//! portal's current state, so a restart loses nothing.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use alloy_eips::BlockId;
use alloy_network::ReceiptResponse as _;
use alloy_primitives::{Address, U256};
use alloy_provider::Provider;
use alloy_sol_types::SolEvent as _;
use eyre::WrapErr as _;
use tempo_alloy::{provider::ext::TempoProviderExt, rpc::TempoCallBuilderExt};
use tokio::task::{self, JoinSet};
use tokio_util::sync;
use tracing::{Instrument as _, debug, error, info, instrument, warn};

use super::{
    PROCESS_WITHDRAWAL_CONFIRM_TIMEOUT, PROCESS_WITHDRAWAL_TX_OVERHEAD_GAS, WithdrawalProcessor,
    bound_l1_fees,
};
use tempo_contracts::precompiles::{
    ADDRESS_REGISTRY_ADDRESS, IAddressRegistry, ITIP20, ITIP403Registry,
    RECEIVE_POLICY_GUARD_ADDRESS, TIP403_REGISTRY_ADDRESS,
};

use crate::{
    abi::ZonePortal, metrics::QueuedWithdrawalDrainMetrics,
    nonce_keys::process_queued_withdrawals_nonce_key, prover_config::active_l1_hardfork,
};

/// Planner-only gas reserved per record a drain may complete, on top of
/// [`PROCESS_WITHDRAWAL_TX_OVERHEAD_GAS`].
///
/// Foundry traces of the T15 portal, with cold accounts, no TIP-1060 storage credits and whitelist
/// transfer and receive policies for its recipient policy checks to read, used at most 1,127,709
/// gas for a drain of one record (a plain withdrawal bounced back to the zone whose deposit-queue
/// append creates the first deposit checkpoint, four slots), 1,692,762 for two (that bounce-back,
/// then a deposit bounce-back whose fee creates the admin's token balance and whose refund creates
/// its recipient's), and at most 298,641 for each later record paid to a recipient whose token
/// balance was zero. `test_gas_drainsFitQueuedEntryReservation` in
/// `crates/zones/contracts` checks drains against this allowance. Records are created in TIP-1060
/// `Refund` mode, so storage the drain creates is charged upfront whatever credits the portal
/// holds. A token's first drain also pays the one-off 250,000 `NewAccountCost` for nonce 0 of its
/// nonce key, which the traces above exclude and which the planned limit still covers.
const QUEUED_ENTRY_GAS: u64 = 400_000;

/// Deadline for each of a drain pass's reads: the hardfork check, pause flag and enabled tokens
/// together, then each chunk's queue bounds, and each chunk's limits and head records.
const QUEUE_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Deadline for one token's whole drain: its nonce and fee reads, the send and the confirmation,
/// which alone may take [`PROCESS_WITHDRAWAL_CONFIRM_TIMEOUT`].
const DRAIN_TIMEOUT: Duration =
    Duration::from_secs(PROCESS_WITHDRAWAL_CONFIRM_TIMEOUT.as_secs() + 15);

/// Most tokens read in one Multicall3 call, so the request stays small however many tokens the
/// portal enables, and a failed read skips only its own tokens.
const QUEUE_READ_CHUNK: usize = 16;

/// Most drains in flight at once, so the sequencer never has more than this many
/// `processQueuedWithdrawals` transactions waiting on confirmation however many tokens the portal
/// enables. A whole read chunk fits, so a pass waits on drains only when more tokens are ready to
/// drain than this.
const MAX_IN_FLIGHT_DRAINS: usize = QUEUE_READ_CHUNK;

/// A token queue with unpaid records, as read at the start of a drain pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TokenQueue {
    token: Address,
    head: u64,
    tail: u64,
    max_amount: u128,
    available: u128,
    /// What the head record still waits for.
    head_remaining: u128,
    /// Whether the head record still exists. A drain that lands between reading the bounds and
    /// reading the head deletes it, and its read then returns all zeros.
    head_exists: bool,
    /// Whether the token is paused or its transfer policy does not authorize the portal as
    /// sender. The portal then returns its records without capacity.
    blocked: bool,
    /// Whether the head is a plain withdrawal to a reserved address or a recipient that fails
    /// role or policy checks. The portal returns it to the zone without spending capacity.
    head_undeliverable: bool,
}

impl WithdrawalProcessor {
    /// Runs one drain pass at start, each time `drain_notify` fires and after each
    /// `fallback_poll_interval` without one, until `shutdown` fires.
    ///
    /// [`Self::run`] spawns this, so a slow or failing drain never delays `processWithdrawals`,
    /// and a slow `processWithdrawals` never delays a drain. At most one pass runs at a time:
    /// wakes while a pass runs coalesce into one more pass after it. A pass only reads the portal
    /// and starts drains. Each drain runs in a task of its own, at most one per token, so a slow
    /// token delays neither another token's drain nor later passes. A pass skips a token whose
    /// drain is still in flight. A drain that completed a full batch is followed at once by another
    /// pass, since its token may still have records capacity covers, and so is a successful drain
    /// whose token a pass skipped. A failed drain is followed at once by another pass only if a
    /// pass that a wake or the timer started skipped its token, so that wake still retries the
    /// token once. Otherwise it waits for the next wake or timer, as a failed pass does, so failing
    /// tokens never retrigger each other. A pass's reads and each token's drain have their own
    /// deadlines. Passes and drains in progress are abandoned at shutdown, and this returns only
    /// once every drain's task has ended, so no drain signs or sends after it. A transaction
    /// already broadcast may still land, and the next pass reads the portal again.
    #[instrument(skip_all)]
    pub(super) async fn drain_token_queues(self: &Arc<Self>, shutdown: &sync::CancellationToken) {
        let mut drains = InFlightDrains::new(self.drain_metrics.clone());
        // Whether a wake or the timer, rather than a finished drain, called for the next pass.
        let mut woken = false;
        'passes: loop {
            let mut rescan = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                result = self.drain_token_queues_once(&mut drains, woken) => result,
            }
            .unwrap_or_else(|error| {
                warn!(%error, "Token queue drain failed; retrying on the next wake");
                false
            });
            woken = false;
            let fallback = tokio::time::sleep(self.config.fallback_poll_interval);
            tokio::pin!(fallback);
            while !(rescan || woken) {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break 'passes,
                    Some(finished) = drains.join_next() => rescan = finished,
                    () = self.drain_notify.notified() => woken = true,
                    () = &mut fallback => woken = true,
                }
            }
        }
        drains.shutdown().await;
    }

    /// Reads every enabled token's queue and, unless the portal is paused, starts one
    /// `processQueuedWithdrawals` for each token [`should_drain`] selects, except a token whose
    /// earlier drain is still in flight. Queues are read [`QUEUE_READ_CHUNK`] tokens at a time,
    /// each read within [`QUEUE_READ_TIMEOUT`], and each chunk's selected tokens start draining in
    /// `drains`, each within [`DRAIN_TIMEOUT`], without the pass waiting for them. A chunk's
    /// drains start once they fit within [`MAX_IN_FLIGHT_DRAINS`]. A failed or timed-out read or
    /// drain skips only its own tokens. `woken` is whether a wake or the timer, rather than a
    /// finished drain, started the pass.
    ///
    /// Returns whether a drain that finished while the pass waited calls for another pass.
    async fn drain_token_queues_once(
        self: &Arc<Self>,
        drains: &mut InFlightDrains,
        woken: bool,
    ) -> eyre::Result<bool> {
        let Some((paused, tokens)) = within(QUEUE_READ_TIMEOUT, self.read_portal_state()).await?
        else {
            return Ok(false);
        };
        let mut backlogs = Vec::new();
        let mut complete = true;
        for chunk in tokens.chunks(QUEUE_READ_CHUNK) {
            match within(QUEUE_READ_TIMEOUT, self.read_token_queue_backlogs(chunk)).await {
                Ok(found) => backlogs.extend(found),
                Err(error) => {
                    complete = false;
                    self.drain_metrics.queue_reads_failed_total.increment(1);
                    warn!(%error, tokens = ?chunk, "Failed to read token queue bounds");
                }
            }
        }
        let pending = backlogs.iter().fold(0u64, |total, (_, head, tail)| {
            total.saturating_add(tail - head)
        });
        let last = self.pending_entries.load(Ordering::Relaxed);
        let reported = reported_pending_entries(last, pending, complete);
        self.pending_entries.store(reported, Ordering::Relaxed);
        self.drain_metrics.pending_entries.set(reported as f64);
        if paused {
            debug!(pending, "Portal is paused; token queues are not drained");
            return Ok(false);
        }

        // A token never has two drains in flight: both would send its lane's committed nonce.
        backlogs.retain(|(token, ..)| !drains.skip(*token, woken));
        let mut rescan = false;
        for chunk in backlogs.chunks(QUEUE_READ_CHUNK) {
            let queues = match within(QUEUE_READ_TIMEOUT, self.read_token_queue_heads(chunk)).await
            {
                Ok(queues) => queues,
                Err(error) => {
                    self.drain_metrics.queue_reads_failed_total.increment(1);
                    let tokens: Vec<_> = chunk.iter().map(|(token, ..)| *token).collect();
                    warn!(%error, ?tokens, "Failed to read token queue heads");
                    continue;
                }
            };
            let selected: Vec<_> = queues.into_iter().filter(should_drain).collect();
            rescan |= drains.make_room(selected.len()).await;
            for queue in selected {
                let processor = Arc::clone(self);
                drains.spawn(
                    queue,
                    async move { processor.drain_token_queue(&queue).await },
                );
            }
        }
        Ok(rescan)
    }

    /// Reads whether the portal is paused and its enabled tokens, or none before T15.
    async fn read_portal_state(&self) -> eyre::Result<Option<(bool, Vec<Address>)>> {
        // TODO: remove after T15
        // Portals before T15 do not have token queues.
        if !active_l1_hardfork(&self.provider, self.config.chain_spec.as_ref())
            .await?
            .is_t15()
        {
            return Ok(None);
        }
        let state = tokio::try_join!(
            async { eyre::Ok(self.portal.paused().call().await?) },
            async {
                self.portal
                    .enabled_tokens()
                    .await
                    .wrap_err("failed to read enabled tokens")
            },
        )?;
        Ok(Some(state))
    }

    /// Reads the bounds of each of `tokens`' queues in one call and returns `(token, head, tail)`
    /// for those with unpaid records.
    async fn read_token_queue_backlogs(
        &self,
        tokens: &[Address],
    ) -> eyre::Result<Vec<(Address, u64, u64)>> {
        let mut bounds = self
            .provider
            .multicall()
            .dynamic::<ZonePortal::queuedWithdrawalsCall>();
        for token in tokens {
            bounds = bounds.add_dynamic(self.portal.queuedWithdrawals(*token));
        }
        let bounds = bounds.aggregate().await?;
        Ok(tokens
            .iter()
            .zip(bounds)
            .filter(|(_, bounds)| bounds.head < bounds.tail)
            .map(|(token, bounds)| (*token, bounds.head, bounds.tail))
            .collect())
    }

    /// Reads the limit, head record, pause flag, sender authorization and head recipient checks
    /// of each queue in `backlogs`.
    async fn read_token_queue_heads(
        &self,
        backlogs: &[(Address, u64, u64)],
    ) -> eyre::Result<Vec<TokenQueue>> {
        // Pin every read to one block so a drain decision never mixes state from before and after
        // a policy or role change that lands between batches.
        let block = BlockId::number(self.provider.get_block_number().await?);
        let mut limits = self
            .provider
            .multicall()
            .dynamic::<ZonePortal::withdrawalLimitCall>()
            .block(block);
        let mut heads = self
            .provider
            .multicall()
            .dynamic::<ZonePortal::queuedWithdrawalAtCall>()
            .block(block);
        let mut paused = self
            .provider
            .multicall()
            .dynamic::<ITIP20::pausedCall>()
            .block(block);
        let mut policies = self
            .provider
            .multicall()
            .dynamic::<ITIP20::transferPolicyIdCall>()
            .block(block);
        for &(token, head, _) in backlogs {
            let tip20 = ITIP20::new(token, &self.provider);
            limits = limits.add_dynamic(self.portal.withdrawalLimit(token));
            heads = heads.add_dynamic(self.portal.queuedWithdrawalAt(token, U256::from(head)));
            paused = paused.add_dynamic(tip20.paused());
            policies = policies.add_dynamic(tip20.transferPolicyId());
        }
        let (limits, heads, paused, policies, access_enforced, gateway_open) = tokio::try_join!(
            async { eyre::Ok(limits.aggregate().await?) },
            async { eyre::Ok(heads.aggregate().await?) },
            async { eyre::Ok(paused.aggregate().await?) },
            async { eyre::Ok(policies.aggregate().await?) },
            async { eyre::Ok(self.portal.isAccessEnforced().block(block).call().await?) },
            async { eyre::Ok(self.portal.isGatewayOpen().block(block).call().await?) },
        )?;
        let registry = ITIP403Registry::new(TIP403_REGISTRY_ADDRESS, &self.provider);
        let mut senders = self
            .provider
            .multicall()
            .dynamic::<ITIP403Registry::isAuthorizedSenderCall>()
            .block(block);
        for &policy in &policies {
            senders =
                senders.add_dynamic(registry.isAuthorizedSender(policy, *self.portal.address()));
        }
        // Each head recipient's roles, for the portal's recipient role checks on plain withdrawals.
        let mut accounts = self
            .provider
            .multicall()
            .dynamic::<ZonePortal::hasRoleCall>()
            .block(block);
        let mut gateways = self
            .provider
            .multicall()
            .dynamic::<ZonePortal::hasRoleCall>()
            .block(block);
        // Each head recipient resolved from a virtual address, as the policy lookups below take it.
        let address_registry = IAddressRegistry::new(ADDRESS_REGISTRY_ADDRESS, &self.provider);
        let mut resolved = self
            .provider
            .multicall()
            .dynamic::<IAddressRegistry::resolveRecipientCall>()
            .block(block);
        for record in &heads {
            accounts =
                accounts.add_dynamic(self.portal.hasRole(record.to, ZonePortal::Role::Account));
            gateways = gateways.add_dynamic(
                self.portal
                    .hasRole(record.to, ZonePortal::Role::CallbackGateway),
            );
            resolved = resolved.add_dynamic(address_registry.resolveRecipient(record.to));
        }
        let (authorized, accounts, gateways, resolved) = tokio::try_join!(
            async { eyre::Ok(senders.try_aggregate(false).await?) },
            async { eyre::Ok(accounts.aggregate().await?) },
            async { eyre::Ok(gateways.aggregate().await?) },
            async { eyre::Ok(resolved.try_aggregate(false).await?) },
        )?;
        // Each head recipient's receive policy and its authorization under the token's transfer
        // policy.
        let mut receivers = self
            .provider
            .multicall()
            .dynamic::<ITIP403Registry::validateReceivePolicyCall>()
            .block(block);
        let mut recipients = self
            .provider
            .multicall()
            .dynamic::<ITIP403Registry::isAuthorizedRecipientCall>()
            .block(block);
        for ((&(token, ..), &policy), resolved) in backlogs.iter().zip(&policies).zip(&resolved) {
            let receiver = resolved.as_ref().copied().unwrap_or_default();
            receivers = receivers.add_dynamic(registry.validateReceivePolicy(
                token,
                *self.portal.address(),
                receiver,
            ));
            recipients = recipients.add_dynamic(registry.isAuthorizedRecipient(policy, receiver));
        }
        let (receivable, recipients) = tokio::try_join!(
            async { eyre::Ok(receivers.try_aggregate(false).await?) },
            async { eyre::Ok(recipients.try_aggregate(false).await?) },
        )?;
        // A lookup that reverts, such as for a policy type the registry no longer decodes, counts
        // as unauthorized, as it does in the portal, so it never fails the whole chunk's read.
        let authorized = authorized
            .into_iter()
            .map(|authorized| authorized.unwrap_or(false));
        let receivable = resolved
            .iter()
            .zip(receivable.into_iter().zip(recipients))
            .map(|(resolved, (receivable, recipient))| {
                resolved.is_ok()
                    && recipient.unwrap_or(false)
                    && receivable.is_ok_and(|receivable| receivable.authorized)
            });
        Ok(backlogs
            .iter()
            .zip(limits.into_iter().zip(heads))
            .zip(paused.into_iter().zip(authorized))
            .zip(accounts.into_iter().zip(gateways).zip(receivable))
            .map(
                |(
                    ((&(token, head, tail), (limit, record)), (paused, authorized)),
                    ((is_account, is_gateway), receivable),
                )| TokenQueue {
                    token,
                    head,
                    tail,
                    max_amount: limit.maxAmount,
                    available: limit.available,
                    head_remaining: record.remaining,
                    head_exists: record.to != Address::ZERO || record.remaining != 0,
                    blocked: paused || !authorized,
                    head_undeliverable: record.fallbackNonce != 0
                        && !(receivable
                            && can_receive_plain_withdrawal(
                                record.to,
                                access_enforced,
                                gateway_open,
                                is_account,
                                is_gateway,
                            )),
                },
            )
            .collect())
    }

    /// Sends one `processQueuedWithdrawals` for `queue` and waits for its receipt.
    ///
    /// Returns whether the receipt shows the call completed `maxEntries` records, the most it
    /// could, so capacity may still cover the records after them.
    #[instrument(skip_all, fields(token = %queue.token, head = queue.head, tail = queue.tail))]
    async fn drain_token_queue(&self, queue: &TokenQueue) -> eyre::Result<bool> {
        let sequencer = self.config.sequencer_address;
        // Each token drains on its own lane, and each send reads that lane's committed nonce, so a
        // send that failed or timed out never leaves later drains behind a skipped nonce, and one
        // still pending never blocks another token's drain.
        let nonce_key = process_queued_withdrawals_nonce_key(queue.token);
        let nonce = self
            .provider
            .get_transaction_count_with_nonce_key(sequencer, nonce_key)
            .await?;
        let (max_entries, gas_limit) = plan_drain(queue, self.config.batch_limits.max_batch_gas);
        let fees = bound_l1_fees(self.provider.estimate_eip1559_fees().await?);
        info!(
            max_entries,
            nonce, gas_limit, "📤 Broadcasting processQueuedWithdrawals to L1"
        );

        let receipt = self
            .portal
            .processQueuedWithdrawals(queue.token, U256::from(max_entries))
            .from(sequencer)
            .nonce_key(nonce_key)
            .nonce(nonce)
            .max_fee_per_gas(fees.max_fee_per_gas)
            .max_priority_fee_per_gas(fees.max_priority_fee_per_gas)
            .gas(gas_limit)
            .send_sync()
            .timeout(PROCESS_WITHDRAWAL_CONFIRM_TIMEOUT)
            .await
            .map_err(|_| {
                eyre::eyre!(
                    "processQueuedWithdrawals sync submission timed out after {} seconds",
                    PROCESS_WITHDRAWAL_CONFIRM_TIMEOUT.as_secs()
                )
            })??;

        let tx_hash = receipt.transaction_hash;
        if !receipt.status() {
            eyre::bail!("processQueuedWithdrawals transaction {tx_hash} reverted");
        }
        self.drain_metrics.drains_confirmed_total.increment(1);
        let completed = completed_records(receipt.logs(), *self.portal.address(), queue.token);
        info!(
            %tx_hash,
            gas_used = receipt.gas_used,
            completed,
            "✅ processQueuedWithdrawals confirmed on L1"
        );
        Ok(completed == max_entries)
    }
}

/// Runs `future` within `timeout`, turning a timeout into an error.
async fn within<T>(
    timeout: Duration,
    future: impl Future<Output = eyre::Result<T>>,
) -> eyre::Result<T> {
    tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| eyre::eyre!("timed out after {} seconds", timeout.as_secs()))?
}

/// Token drains in flight, each in a task of its own and at most one per token. Dropping this
/// aborts them without waiting for their tasks to end, which [`Self::shutdown`] does.
struct InFlightDrains {
    /// Each task returns whether its drain completed a full batch, or `None` if the drain failed.
    tasks: JoinSet<Option<bool>>,
    tokens: HashMap<task::Id, InFlightDrain>,
    metrics: QueuedWithdrawalDrainMetrics,
}

impl InFlightDrains {
    fn new(metrics: QueuedWithdrawalDrainMetrics) -> Self {
        Self {
            tasks: JoinSet::new(),
            tokens: HashMap::new(),
            metrics,
        }
    }

    /// Returns whether `token` has a drain in flight, which a pass must then skip. `woken` is
    /// whether a wake or the timer, rather than a finished drain, started the pass. The skip is
    /// counted and remembered, so the portal is read again as soon as that drain succeeds, or as
    /// soon as it fails if the pass was `woken`: the wake would otherwise be lost on the token.
    fn skip(&mut self, token: Address, woken: bool) -> bool {
        let Some(drain) = self.tokens.values_mut().find(|drain| drain.token == token) else {
            return false;
        };
        drain.skipped = true;
        drain.woken |= woken;
        self.metrics.drains_skipped_total.increment(1);
        true
    }

    /// Runs `drain` for `queue` in a task of its own, within [`DRAIN_TIMEOUT`]. Each token sends
    /// on its own nonce lane, so drains of different tokens don't contend for nonces. A drain
    /// that fails or times out is counted and logged.
    fn spawn(
        &mut self,
        queue: TokenQueue,
        drain: impl Future<Output = eyre::Result<bool>> + Send + 'static,
    ) {
        let metrics = self.metrics.clone();
        let task = self.tasks.spawn(
            async move {
                let error = match tokio::time::timeout(DRAIN_TIMEOUT, drain).await {
                    Ok(Ok(full)) => return Some(full),
                    Ok(Err(error)) => error,
                    Err(_) => {
                        eyre::eyre!("drain timed out after {} seconds", DRAIN_TIMEOUT.as_secs())
                    }
                };
                metrics.drains_failed_total.increment(1);
                warn!(token = %queue.token, head = queue.head, tail = queue.tail, %error, "Failed to drain token queue");
                None
            }
            .in_current_span(),
        );
        let drain = InFlightDrain {
            token: queue.token,
            skipped: false,
            woken: false,
        };
        self.tokens.insert(task.id(), drain);
    }

    /// Waits for the next drain to finish and frees its token, or returns `None` when none is in
    /// flight.
    ///
    /// Returns whether to read the portal again at once. A drain that succeeded does if it
    /// completed a full batch or a pass skipped its token while it ran. A drain that failed does
    /// only if one of those passes was started by a wake or the timer, which retries the token
    /// once per wake. Passes that finished drains call for never count, so failed drains cannot
    /// keep calling for passes that skip each other's tokens.
    async fn join_next(&mut self) -> Option<bool> {
        let (task, full) = match self.tasks.join_next_with_id().await? {
            Ok(finished) => finished,
            Err(error) => {
                self.metrics.drains_failed_total.increment(1);
                error!(%error, "Token queue drain task failed");
                (error.id(), None)
            }
        };
        let drain = self.tokens.remove(&task);
        Some(match full {
            Some(full) => full || drain.is_some_and(|drain| drain.skipped),
            None => drain.is_some_and(|drain| drain.woken),
        })
    }

    /// Aborts every drain in flight and waits for its task to end. A task ends at its next await
    /// at the latest, so a drain that was running when it was aborted has stopped once this
    /// returns.
    async fn shutdown(&mut self) {
        self.tasks.shutdown().await;
        self.tokens.clear();
    }

    /// Waits until `drains` more drains fit within [`MAX_IN_FLIGHT_DRAINS`].
    ///
    /// Returns whether a drain that finished meanwhile calls for another pass, as
    /// [`Self::join_next`] does.
    async fn make_room(&mut self, drains: usize) -> bool {
        let mut rescan = false;
        while self.tasks.len() + drains > MAX_IN_FLIGHT_DRAINS {
            let Some(finished) = self.join_next().await else {
                break;
            };
            rescan |= finished;
        }
        rescan
    }
}

/// A drain in flight, as [`InFlightDrains`] tracks it.
#[derive(Debug)]
struct InFlightDrain {
    token: Address,
    /// Whether a pass has skipped the token since the drain started.
    skipped: bool,
    /// Whether a wake or the timer started one of those passes, rather than a finished drain.
    woken: bool,
}

/// Counts the records of `token` that a drain's receipt shows completed: `QueuedWithdrawalPaid`
/// logs `portal` emitted with nothing remaining. A record that was paid in full, bounced back to
/// the zone or parked as a refund each emits one.
fn completed_records(logs: &[alloy_rpc_types_eth::Log], portal: Address, token: Address) -> u64 {
    logs.iter()
        .filter(|log| {
            log.address() == portal
                && log.topics().first() == Some(&ZonePortal::QueuedWithdrawalPaid::SIGNATURE_HASH)
        })
        .filter_map(|log| ZonePortal::QueuedWithdrawalPaid::decode_log(&log.inner).ok())
        .filter(|event| event.token == token && event.remaining == 0)
        .count() as u64
}

/// Returns whether to send `processQueuedWithdrawals` for `queue`.
///
/// Matches the portal's payment rule: a token with no limit pays every record, and a limited
/// token pays its head record once capacity covers the record's remainder or `max_amount`,
/// whichever is smaller. A deposit bounce-back's fee is capped at that payment. A token that is
/// paused, or whose transfer policy does not authorize the portal as sender, is drained at once,
/// since the portal then returns its records to the zone or to refunds without capacity. So is a
/// plain withdrawal head whose recipient fails the recipient role checks, the token's transfer
/// policy or the recipient's receive policy, which the portal returns to the zone without
/// capacity. A head deleted since the bounds were read is skipped.
fn should_drain(queue: &TokenQueue) -> bool {
    queue.head < queue.tail
        && queue.head_exists
        && (queue.blocked
            || queue.head_undeliverable
            || queue.max_amount == 0
            || queue.available >= queue.head_remaining.min(queue.max_amount))
}

/// Mirrors `ZonePortal._canReceivePlainWithdrawal`: reject reserved addresses before role checks.
/// Gateway enforcement excludes callback gateways; access enforcement requires `Role.Account`.
fn can_receive_plain_withdrawal(
    to: Address,
    access_enforced: bool,
    gateway_open: bool,
    is_account: bool,
    is_gateway: bool,
) -> bool {
    !to.is_zero()
        && to != RECEIVE_POLICY_GUARD_ADDRESS
        && !tempo_primitives::is_tip20_prefix(to)
        && (gateway_open || !is_gateway)
        && (!access_enforced || is_account)
}

/// Returns the `maxEntries` to pass for `queue`, and the transaction's gas limit. At least one
/// record is always sent, so a small `max_batch_gas` still makes progress. A head larger than
/// `max_amount` of a limited, unblocked token completes no record in this call: the portal pays
/// one installment and stops, so only that one record is planned. An undeliverable head is
/// returned whole, so the records behind it are planned too.
fn plan_drain(queue: &TokenQueue, max_batch_gas: u64) -> (u64, u64) {
    let unpaid = if !queue.blocked
        && !queue.head_undeliverable
        && queue.max_amount != 0
        && queue.head_remaining > queue.max_amount
    {
        1
    } else {
        queue.tail - queue.head
    };
    let fit = max_batch_gas.saturating_sub(PROCESS_WITHDRAWAL_TX_OVERHEAD_GAS) / QUEUED_ENTRY_GAS;
    let entries = unpaid.min(fit).max(1);
    (
        entries,
        PROCESS_WITHDRAWAL_TX_OVERHEAD_GAS + entries * QUEUED_ENTRY_GAS,
    )
}

/// The `pending_entries` value to report after a scan that summed `pending` entries. A scan where
/// some chunk's read failed misses that chunk's tokens, so its sum is only a lower bound and never
/// lowers the `last` value reported.
fn reported_pending_entries(last: u64, pending: u64, complete: bool) -> u64 {
    if complete { pending } else { last.max(pending) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::withdrawals::{
        DEFAULT_MAX_WITHDRAWAL_BATCH_GAS, MAX_WITHDRAWAL_BATCH_GAS, SharedWithdrawalStore,
        tests::{abi_encode_multicall, test_processor},
    };
    use alloy_primitives::{B256, Bytes, U64, address};

    use alloy_sol_types::{SolEvent, SolValue};
    use alloy_transport::mock::Asserter;
    use tokio::sync::Notify;

    const TOKEN: Address = address!("0x20c0000000000000000000000000000000000001");
    const OTHER_TOKEN: Address = address!("0x20c0000000000000000000000000000000000002");
    const PORTAL: Address = address!("0x5ad0000000000000000000000000000000000001");
    const OTHER_PORTAL: Address = address!("0x5ad0000000000000000000000000000000000002");

    fn paid_log(
        portal: Address,
        token: Address,
        queue_index: u64,
        remaining: u128,
    ) -> alloy_rpc_types_eth::Log {
        alloy_rpc_types_eth::Log {
            inner: alloy_primitives::Log {
                address: portal,
                data: ZonePortal::QueuedWithdrawalPaid {
                    token,
                    queueIndex: U256::from(queue_index),
                    paid: 100,
                    remaining,
                }
                .encode_log_data(),
            },
            ..Default::default()
        }
    }

    /// An unlimited token's queue holding `unpaid` records.
    fn backlog(unpaid: u64) -> TokenQueue {
        TokenQueue {
            tail: 3 + unpaid,
            ..queue(0, 0, 1)
        }
    }

    /// A head larger than `max_amount` completes no record, so the drain plans only that one,
    /// whatever the backlog behind it. A blocked token's records all complete at once.
    #[test]
    fn oversized_head_plans_one_entry() {
        let oversized = TokenQueue {
            tail: 1_000,
            ..queue(100, 100, 101)
        };
        assert_eq!(
            plan_drain(&oversized, DEFAULT_MAX_WITHDRAWAL_BATCH_GAS),
            (1, PROCESS_WITHDRAWAL_TX_OVERHEAD_GAS + QUEUED_ENTRY_GAS)
        );
        let fits = TokenQueue {
            tail: 1_000,
            ..queue(100, 100, 100)
        };
        assert_eq!(plan_drain(&fits, DEFAULT_MAX_WITHDRAWAL_BATCH_GAS).0, 21);
        let blocked = TokenQueue {
            blocked: true,
            ..oversized
        };
        assert_eq!(plan_drain(&blocked, DEFAULT_MAX_WITHDRAWAL_BATCH_GAS).0, 21);
        let undeliverable = TokenQueue {
            head_undeliverable: true,
            ..oversized
        };
        assert_eq!(
            plan_drain(&undeliverable, DEFAULT_MAX_WITHDRAWAL_BATCH_GAS).0,
            21
        );
    }

    #[test]
    fn drain_nonce_keys_differ_per_token() {
        use crate::nonce_keys::{
            PROCESS_QUEUED_WITHDRAWALS_NONCE_KEY, process_queued_withdrawals_nonce_key,
        };
        let key = process_queued_withdrawals_nonce_key(TOKEN);
        assert_ne!(key, process_queued_withdrawals_nonce_key(OTHER_TOKEN));
        assert_eq!(key >> 160, PROCESS_QUEUED_WITHDRAWALS_NONCE_KEY);
    }

    fn queue(max_amount: u128, available: u128, head_remaining: u128) -> TokenQueue {
        TokenQueue {
            token: TOKEN,
            head: 3,
            tail: 5,
            max_amount,
            available,
            head_remaining,
            head_exists: true,
            blocked: false,
            head_undeliverable: false,
        }
    }

    #[test]
    fn undeliverable_heads_drain_at_once() {
        assert!(should_drain(&TokenQueue {
            head_undeliverable: true,
            ..queue(1_000, 0, 1_500)
        }));
        assert!(!should_drain(&TokenQueue {
            head_undeliverable: true,
            head_exists: false,
            ..queue(1_000, 0, 1_500)
        }));
    }

    #[test]
    fn recipient_role_checks_match_the_portal() {
        // Even an open portal cannot pay a reserved address.
        for to in [Address::ZERO, TOKEN, RECEIVE_POLICY_GUARD_ADDRESS] {
            assert!(!can_receive_plain_withdrawal(to, false, true, false, false));
        }
        let to = Address::repeat_byte(0xaa);
        assert!(can_receive_plain_withdrawal(to, false, true, false, false));
        // Access enforcement needs Role.Account.
        assert!(!can_receive_plain_withdrawal(to, true, true, false, false));
        assert!(can_receive_plain_withdrawal(to, true, true, true, false));
        // Gateway enforcement rejects callback gateways.
        assert!(!can_receive_plain_withdrawal(to, false, false, false, true));
        assert!(can_receive_plain_withdrawal(to, false, true, false, true));
    }

    /// The head read mirrors `ZonePortal._isAuthorizedRecipient`: a plain withdrawal head is
    /// undeliverable once its recipient fails to resolve, the token's transfer policy rejects the
    /// resolved recipient, or the recipient's receive policy rejects the token from the portal.
    /// `None` is a policy lookup that reverted, which counts as a rejection.
    #[test_case::test_case(true, Some(true), Some(true), false; "authorized recipient")]
    #[test_case::test_case(false, Some(true), Some(true), true; "recipient that fails to resolve")]
    #[test_case::test_case(true, Some(false), Some(true), true; "transfer policy rejects")]
    #[test_case::test_case(true, None, Some(true), true; "transfer policy lookup reverts")]
    #[test_case::test_case(true, Some(true), Some(false), true; "receive policy rejects")]
    #[test_case::test_case(true, Some(true), None, true; "receive policy lookup reverts")]
    #[tokio::test]
    async fn head_read_mirrors_the_portal_recipient_policy_checks(
        resolves: bool,
        recipient: Option<bool>,
        receivable: Option<bool>,
        head_undeliverable: bool,
    ) {
        let one = |value: Vec<u8>| abi_encode_multicall(vec![value.into()]);
        let lookup = |value: Option<Vec<u8>>| -> Bytes {
            vec![(value.is_some(), Bytes::from(value.unwrap_or_default()))]
                .abi_encode()
                .into()
        };
        let l1 = Asserter::new();
        l1.push_success(&U64::from(7));
        // The limit, head record, pause flag and transfer policy, then the portal's enforcement
        // flags: an open portal with no capacity left for the head.
        l1.push_success(&one((1_000u128, 1_000u64, 0u128).abi_encode()));
        l1.push_success(&one(ZonePortal::QueuedWithdrawal {
            to: Address::repeat_byte(0xaa),
            fallbackNonce: 1,
            partlyPaid: false,
            senderTag: B256::ZERO,
            remaining: 1_500,
            memo: B256::ZERO,
        }
        .abi_encode()));
        l1.push_success(&one(false.abi_encode()));
        l1.push_success(&one(2u64.abi_encode()));
        l1.push_success(&Bytes::from(false.abi_encode()));
        l1.push_success(&Bytes::from(true.abi_encode()));
        // The portal's sender authorization, the recipient's two roles and its resolution.
        l1.push_success(&lookup(Some(true.abi_encode())));
        l1.push_success(&one(false.abi_encode()));
        l1.push_success(&one(false.abi_encode()));
        l1.push_success(&lookup(
            resolves.then(|| Address::repeat_byte(0xbb).abi_encode()),
        ));
        // The recipient's receive policy, then the transfer policy's recipient authorization.
        l1.push_success(&lookup(
            receivable.map(|authorized| (authorized, U256::ZERO).abi_encode()),
        ));
        l1.push_success(&lookup(recipient.map(|authorized| authorized.abi_encode())));
        let processor = test_processor(
            l1.clone(),
            SharedWithdrawalStore::new(),
            Arc::new(Notify::new()),
        );

        let queues = processor
            .read_token_queue_heads(&[(TOKEN, 3, 5)])
            .await
            .unwrap();

        assert_eq!(
            queues,
            [TokenQueue {
                head_undeliverable,
                ..queue(1_000, 0, 1_500)
            }]
        );
        assert!(l1.read_q().is_empty());
    }

    #[test]
    fn empty_queues_never_drain() {
        let empty = TokenQueue {
            tail: 3,
            ..queue(0, 0, 0)
        };
        assert!(!should_drain(&empty));
        assert!(!should_drain(&TokenQueue {
            tail: 3,
            ..queue(1_000, 1_000, 0)
        }));
    }

    #[test]
    fn unlimited_tokens_always_drain() {
        assert!(should_drain(&queue(0, 0, 5_000)));
    }

    #[test]
    fn deleted_heads_never_drain() {
        assert!(!should_drain(&TokenQueue {
            head_exists: false,
            ..queue(1_000, 0, 0)
        }));
        assert!(!should_drain(&TokenQueue {
            head_exists: false,
            ..queue(0, 0, 0)
        }));
    }

    #[test]
    fn blocked_tokens_drain_at_once() {
        assert!(should_drain(&TokenQueue {
            blocked: true,
            ..queue(1_000, 0, 1_500)
        }));
        assert!(!should_drain(&TokenQueue {
            blocked: true,
            head_exists: false,
            ..queue(1_000, 0, 1_500)
        }));
    }

    #[test]
    fn limited_tokens_wait_for_one_whole_payment() {
        // A record at or below max_amount waits until capacity covers all of it.
        assert!(!should_drain(&queue(1_000, 299, 300)));
        assert!(should_drain(&queue(1_000, 300, 300)));
        // A larger record is paid max_amount at a time, each once capacity is full.
        assert!(!should_drain(&queue(1_000, 999, 1_500)));
        assert!(should_drain(&queue(1_000, 1_000, 1_500)));
    }

    #[test]
    fn plans_entries_within_the_gas_budget() {
        let (entries, gas) = plan_drain(&backlog(1_000), DEFAULT_MAX_WITHDRAWAL_BATCH_GAS);
        assert_eq!(entries, 21);
        assert_eq!(
            gas,
            PROCESS_WITHDRAWAL_TX_OVERHEAD_GAS + 21 * QUEUED_ENTRY_GAS
        );
        assert!(gas <= DEFAULT_MAX_WITHDRAWAL_BATCH_GAS);

        let (entries, gas) = plan_drain(&backlog(1_000), MAX_WITHDRAWAL_BATCH_GAS);
        assert_eq!(entries, 46);
        assert!(gas <= MAX_WITHDRAWAL_BATCH_GAS);
    }

    #[test]
    fn plans_no_more_entries_than_are_unpaid() {
        assert_eq!(
            plan_drain(&backlog(2), DEFAULT_MAX_WITHDRAWAL_BATCH_GAS),
            (2, PROCESS_WITHDRAWAL_TX_OVERHEAD_GAS + 2 * QUEUED_ENTRY_GAS)
        );
    }

    #[test]
    fn plans_one_entry_under_a_tiny_budget() {
        assert_eq!(
            plan_drain(&backlog(10), 1),
            (1, PROCESS_WITHDRAWAL_TX_OVERHEAD_GAS + QUEUED_ENTRY_GAS)
        );
    }

    /// Every drain fits the gas it is sent with, using the worst case measured on the T15 portal
    /// with no storage credits and recipients whose token balance is zero.
    #[test]
    fn drains_fit_worst_case_records() {
        const ONE_RECORD: u64 = 1_114_430;
        const TWO_RECORDS: u64 = 1_667_482;
        const NEXT_RECORD: u64 = 284_162;
        // Intrinsic gas, calldata, and the first use of the token's nonce key: since T1 a nonce-0
        // transaction pays `NewAccountCost`, 250,000 on T15 (`crates/hardfork/src/gas_params.rs`).
        const NEW_ACCOUNT_COST: u64 = 250_000;
        const INTRINSIC_AND_CALLDATA: u64 = 21_000 + 400 + NEW_ACCOUNT_COST;

        for max_batch_gas in [DEFAULT_MAX_WITHDRAWAL_BATCH_GAS, MAX_WITHDRAWAL_BATCH_GAS] {
            for unpaid in 1..=200 {
                let (entries, gas_limit) = plan_drain(&backlog(unpaid), max_batch_gas);
                let worst = INTRINSIC_AND_CALLDATA
                    + match entries {
                        1 => ONE_RECORD,
                        _ => TWO_RECORDS + (entries - 2) * NEXT_RECORD,
                    };
                assert!(
                    worst <= gas_limit,
                    "{entries} records need {worst} gas, sent {gas_limit}"
                );
            }
        }
    }

    /// A complete scan reports its sum; an incomplete one never lowers the last value, but raises
    /// it, including from the initial zero.
    #[test]
    fn reports_pending_entries_as_lower_bound_after_failed_read() {
        assert_eq!(reported_pending_entries(10, 3, true), 3);
        assert_eq!(reported_pending_entries(10, 3, false), 10);
        assert_eq!(reported_pending_entries(0, 3, false), 3);
        assert_eq!(reported_pending_entries(3, 10, false), 10);
    }

    /// The drain rescans only when its receipt shows `maxEntries` records completed.
    #[test]
    fn rescans_after_completing_max_entries() {
        let max_entries = 2;
        let fewer = [paid_log(PORTAL, TOKEN, 3, 0)];
        assert!(completed_records(&fewer, PORTAL, TOKEN) < max_entries);

        // A partial payment of the next record does not complete it.
        let partial = [
            paid_log(PORTAL, TOKEN, 3, 0),
            paid_log(PORTAL, TOKEN, 4, 500),
        ];
        assert!(completed_records(&partial, PORTAL, TOKEN) < max_entries);

        let full = [paid_log(PORTAL, TOKEN, 3, 0), paid_log(PORTAL, TOKEN, 4, 0)];
        assert_eq!(completed_records(&full, PORTAL, TOKEN), max_entries);
    }

    #[test]
    fn completed_records_ignore_other_tokens_and_addresses() {
        let mut unrelated = paid_log(PORTAL, TOKEN, 4, 0);
        unrelated.inner.data = alloy_primitives::LogData::new_unchecked(
            vec![alloy_primitives::B256::repeat_byte(1)],
            unrelated.inner.data.data.clone(),
        );
        let logs = [
            paid_log(PORTAL, TOKEN, 3, 0),
            paid_log(PORTAL, OTHER_TOKEN, 3, 0),
            paid_log(OTHER_PORTAL, TOKEN, 4, 0),
            unrelated,
        ];
        assert_eq!(completed_records(&logs, PORTAL, TOKEN), 1);
        assert_eq!(completed_records(&logs, PORTAL, OTHER_TOKEN), 1);
        assert_eq!(completed_records(&[], PORTAL, TOKEN), 0);
    }

    fn other_queue() -> TokenQueue {
        TokenQueue {
            token: OTHER_TOKEN,
            ..queue(0, 0, 1)
        }
    }

    /// While one token's drain is stuck, another token's full batch calls for a pass at once, and
    /// that token drains again without waiting for the stuck one.
    #[tokio::test(start_paused = true)]
    async fn stuck_drain_never_delays_another_tokens_next_batch() {
        let mut drains = InFlightDrains::new(QueuedWithdrawalDrainMetrics::default());
        let start = tokio::time::Instant::now();
        drains.spawn(queue(0, 0, 1), std::future::pending());
        drains.spawn(other_queue(), async { Ok(true) });

        assert_eq!(drains.join_next().await, Some(true));
        assert!(!drains.skip(OTHER_TOKEN, false));
        drains.spawn(other_queue(), async { Ok(false) });
        assert_eq!(drains.join_next().await, Some(false));
        assert_eq!(start.elapsed(), Duration::ZERO);

        // The stuck drain is abandoned at its deadline, and its token is then free again.
        assert_eq!(drains.join_next().await, Some(false));
        assert_eq!(start.elapsed(), DRAIN_TIMEOUT);
        assert!(!drains.skip(TOKEN, false));
        assert_eq!(drains.join_next().await, None);
    }

    /// A pass skips a token whose drain is in flight, and that drain then calls for another pass
    /// when it finishes, even though it completed no full batch.
    #[tokio::test(start_paused = true)]
    async fn skipped_token_is_read_again_when_its_drain_finishes() {
        let mut drains = InFlightDrains::new(QueuedWithdrawalDrainMetrics::default());
        drains.spawn(queue(0, 0, 1), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(false)
        });
        drains.spawn(other_queue(), async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok(false)
        });

        assert!(drains.skip(TOKEN, false));
        assert_eq!(drains.join_next().await, Some(true));
        assert!(!drains.skip(TOKEN, false));
        assert_eq!(drains.join_next().await, Some(false));
    }

    /// Drains that fail or time out call for no pass when the passes that skipped their tokens
    /// were themselves called for by finished drains, so failing tokens wait for the next wake or
    /// timer instead of retriggering each other.
    #[tokio::test(start_paused = true)]
    async fn drain_skipped_after_a_drain_finished_that_fails_calls_for_no_pass() {
        let mut drains = InFlightDrains::new(QueuedWithdrawalDrainMetrics::default());
        drains.spawn(queue(0, 0, 1), async { eyre::bail!("send failed") });
        drains.spawn(other_queue(), std::future::pending());

        assert!(drains.skip(TOKEN, false));
        assert!(drains.skip(OTHER_TOKEN, false));
        assert_eq!(drains.join_next().await, Some(false));
        assert!(!drains.skip(TOKEN, false));

        // The retried drain fails again while the other is still in flight and skipped again.
        drains.spawn(queue(0, 0, 1), async { eyre::bail!("send failed") });
        assert!(drains.skip(OTHER_TOKEN, false));
        assert_eq!(drains.join_next().await, Some(false));
        assert_eq!(drains.join_next().await, Some(false));
        assert!(!drains.skip(OTHER_TOKEN, false));
        assert_eq!(drains.join_next().await, None);
    }

    /// A wake that arrives while drains are in flight is not lost on a token whose drain then
    /// fails: that drain calls for one pass. The retry that pass starts calls for none, though
    /// the pass skipped the other failing token again, so each token is retried once per wake.
    #[tokio::test(start_paused = true)]
    async fn drain_skipped_on_a_wake_that_fails_calls_for_one_pass() {
        let mut drains = InFlightDrains::new(QueuedWithdrawalDrainMetrics::default());
        drains.spawn(queue(0, 0, 1), async { eyre::bail!("send failed") });
        drains.spawn(other_queue(), std::future::pending());

        // A pass started by a wake skips both tokens.
        assert!(drains.skip(TOKEN, true));
        assert!(drains.skip(OTHER_TOKEN, true));
        assert_eq!(drains.join_next().await, Some(true));

        // The pass the failed drain called for retries its token and skips the other one.
        drains.spawn(queue(0, 0, 1), async { eyre::bail!("send failed") });
        assert!(drains.skip(OTHER_TOKEN, false));
        assert_eq!(drains.join_next().await, Some(false));

        // The other token's drain times out and gets its one retry for the wake too. The pass
        // for it finds the first token idle, so nothing calls for a pass after the retry fails.
        assert_eq!(drains.join_next().await, Some(true));
        assert!(!drains.skip(TOKEN, false));
        drains.spawn(other_queue(), async { eyre::bail!("send failed") });
        assert_eq!(drains.join_next().await, Some(false));
        assert_eq!(drains.join_next().await, None);
    }

    #[tokio::test]
    async fn panicked_drain_frees_its_token_and_calls_for_no_pass() {
        let mut drains = InFlightDrains::new(QueuedWithdrawalDrainMetrics::default());
        drains.spawn(queue(0, 0, 1), async { panic!("drain panicked") });

        assert!(drains.skip(TOKEN, false));
        assert_eq!(drains.join_next().await, Some(false));
        assert!(!drains.skip(TOKEN, false));
    }

    /// Shutting down returns only once every drain in flight has ended, so none is left running.
    #[tokio::test]
    async fn shutdown_waits_for_every_drain_to_end() {
        let mut drains = InFlightDrains::new(QueuedWithdrawalDrainMetrics::default());
        // Each drain holds a clone for as long as its task lives.
        let running = Arc::new(());
        for queue in [queue(0, 0, 1), other_queue()] {
            let running = Arc::clone(&running);
            drains.spawn(queue, async move {
                let _running = running;
                std::future::pending().await
            });
        }
        // Lets both drains start, so each is waiting mid-drain.
        task::yield_now().await;
        assert_eq!(Arc::strong_count(&running), 3);

        drains.shutdown().await;
        assert_eq!(Arc::strong_count(&running), 1);
        assert!(!drains.skip(TOKEN, false));
        assert_eq!(drains.join_next().await, None);
    }

    /// At [`MAX_IN_FLIGHT_DRAINS`], room for one more drain takes one drain finishing, not all.
    #[tokio::test(start_paused = true)]
    async fn makes_room_as_soon_as_enough_drains_finish() {
        let mut drains = InFlightDrains::new(QueuedWithdrawalDrainMetrics::default());
        let start = tokio::time::Instant::now();
        drains.spawn(other_queue(), async { Ok(true) });
        for _ in 1..MAX_IN_FLIGHT_DRAINS {
            drains.spawn(queue(0, 0, 1), std::future::pending());
        }

        // A chunk with nothing to drain waits for no drain.
        assert!(!drains.make_room(0).await);
        assert_eq!(drains.tasks.len(), MAX_IN_FLIGHT_DRAINS);
        assert!(drains.make_room(1).await);
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(!drains.make_room(1).await);
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(!drains.make_room(2).await);
        assert_eq!(start.elapsed(), DRAIN_TIMEOUT);
    }
}

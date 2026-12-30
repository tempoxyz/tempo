//! Sequencer drain of TIP-1150 token queues through `processQueuedWithdrawals`.
//!
//! `processWithdrawals` appends a plain withdrawal, deposit bounce-back or issuer payout to its
//! token's queue when the token's withdrawal limit lacks capacity or the token already has unpaid
//! records. The portal stores each record's payout data, so anyone can pay a token queue by naming
//! the token. The [`WithdrawalProcessor`] calls `processQueuedWithdrawals` for each token whose head
//! record capacity now covers, without waiting for someone else to do so. Every decision is made
//! from the portal's current state, so a restart loses nothing.

use std::{future::Future, sync::atomic::Ordering, time::Duration};

use alloy_eips::BlockId;
use alloy_network::ReceiptResponse as _;
use alloy_primitives::{Address, U256};
use alloy_provider::Provider;
use alloy_sol_types::SolEvent as _;
use eyre::WrapErr as _;
use tempo_alloy::{provider::ext::TempoProviderExt, rpc::TempoCallBuilderExt};
use tokio_util::sync;
use tracing::{debug, info, instrument, warn};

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
    /// wakes while a pass runs coalesce into one more pass after it. A pass in which some token's drain completed a full batch is followed at once by
    /// another, since that token may still have records capacity covers. A pass's reads and each
    /// token's drain have their own deadlines, so one stuck call delays neither the other tokens
    /// nor later passes. A pass in progress is abandoned at shutdown; a transaction it already
    /// broadcast may still land, and the next pass reads the portal again.
    #[instrument(skip_all)]
    pub(super) async fn drain_token_queues(&self, shutdown: &sync::CancellationToken) {
        loop {
            loop {
                let rescan = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return,
                    result = self.drain_token_queues_once() => result.unwrap_or_else(|error| {
                        warn!(%error, "Token queue drain failed; retrying on the next wake");
                        false
                    }),
                };
                if !rescan {
                    break;
                }
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return,
                () = self.drain_notify.notified() => {}
                () = tokio::time::sleep(self.config.fallback_poll_interval) => {}
            }
        }
    }

    /// Reads every enabled token's queue and, unless the portal is paused, sends one
    /// `processQueuedWithdrawals` for each token [`should_drain`] selects. Queues are read
    /// [`QUEUE_READ_CHUNK`] tokens at a time, each read within [`QUEUE_READ_TIMEOUT`], and each
    /// chunk's selected tokens are drained concurrently, each within [`DRAIN_TIMEOUT`], before the
    /// next chunk is read. A failed or timed-out read or drain skips only its own tokens.
    ///
    /// Returns whether some token's drain completed a full batch.
    async fn drain_token_queues_once(&self) -> eyre::Result<bool> {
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
            rescan |= drain_each(&selected, &self.drain_metrics, |queue| {
                self.drain_token_queue(queue)
            })
            .await;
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

/// Runs `drain` for all of `queues` concurrently, each within [`DRAIN_TIMEOUT`], so a slow token
/// never delays another token's drain. Each token sends on its own nonce lane, so the drains don't
/// contend for nonces. A drain that fails or times out is counted and logged.
///
/// Returns whether some drain completed a full batch.
async fn drain_each<'a, F, Fut>(
    queues: &'a [TokenQueue],
    metrics: &QueuedWithdrawalDrainMetrics,
    drain: F,
) -> bool
where
    F: Fn(&'a TokenQueue) -> Fut,
    Fut: Future<Output = eyre::Result<bool>>,
{
    let drain = &drain;
    let drains = queues.iter().map(|queue| async move {
        let error = match tokio::time::timeout(DRAIN_TIMEOUT, drain(queue)).await {
            Ok(Ok(full)) => return full,
            Ok(Err(error)) => error,
            Err(_) => eyre::eyre!("drain timed out after {} seconds", DRAIN_TIMEOUT.as_secs()),
        };
        metrics.drains_failed_total.increment(1);
        warn!(token = %queue.token, head = queue.head, tail = queue.tail, %error, "Failed to drain token queue");
        false
    });
    futures::future::join_all(drains).await.contains(&true)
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
    use std::{cell::RefCell, sync::Arc};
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

    /// A drain that never finishes is abandoned at [`DRAIN_TIMEOUT`], and the next token drains
    /// without waiting for it.
    #[tokio::test(start_paused = true)]
    async fn timed_out_drain_lets_the_next_token_run() {
        let queues = [
            queue(0, 0, 1),
            TokenQueue {
                token: OTHER_TOKEN,
                ..queue(0, 0, 1)
            },
        ];
        let drained = RefCell::new(Vec::new());
        let start = tokio::time::Instant::now();

        let rescan = drain_each(&queues, &QueuedWithdrawalDrainMetrics::default(), |queue| {
            let drained = &drained;
            async move {
                if queue.token == TOKEN {
                    std::future::pending::<()>().await;
                }
                drained.borrow_mut().push((queue.token, start.elapsed()));
                Ok(true)
            }
        })
        .await;

        assert!(rescan);
        assert_eq!(drained.into_inner(), vec![(OTHER_TOKEN, Duration::ZERO)]);
        assert_eq!(start.elapsed(), DRAIN_TIMEOUT);
    }

    #[tokio::test]
    async fn failed_drain_lets_the_next_token_run() {
        let queues = [
            queue(0, 0, 1),
            TokenQueue {
                token: OTHER_TOKEN,
                ..queue(0, 0, 1)
            },
        ];
        let drained = RefCell::new(Vec::new());

        let rescan = drain_each(&queues, &QueuedWithdrawalDrainMetrics::default(), |queue| {
            let drained = &drained;
            async move {
                drained.borrow_mut().push(queue.token);
                if queue.token == TOKEN {
                    eyre::bail!("send failed");
                }
                Ok(false)
            }
        })
        .await;

        assert!(!rescan);
        assert_eq!(drained.into_inner(), vec![TOKEN, OTHER_TOKEN]);
    }
}

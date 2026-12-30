//! Verifies the token-backing invariant for a ZonePortal, including queued flows.

use std::collections::HashSet;

use alloy::{
    primitives::{Address, U256},
    providers::{Provider, ProviderBuilder},
    rpc::types::BlockId,
};
use eyre::{WrapErr as _, ensure};
use tempo_alloy::TempoNetwork;
use tempo_contracts::{
    precompiles::ITIP20 as TIP20Token,
    zones::{
        IZoneInbox, IZoneIssuerActions, IZoneOutbox, ZONE_FACTORY_ADDRESS, ZONE_INBOX_ADDRESS,
        ZONE_ISSUER_ACTIONS_ADDRESS, ZONE_OUTBOX_ADDRESS, ZoneFactory, ZonePortal,
    },
};
use zone_primitives::constants::zone_chain_id;

use crate::zone_utils::{LOG_QUERY_BLOCK_CHUNK, normalize_http_rpc};

#[derive(Clone, Copy)]
struct EventRanges {
    l1_from: u64,
    l1_to: u64,
    zone_from: u64,
    zone_to: u64,
}

#[derive(Debug, clap::Parser)]
pub(crate) struct VerifyPortalBacking {
    /// Tempo L1 HTTP RPC URL.
    #[arg(long, env = "L1_RPC_URL")]
    l1_rpc_url: String,

    /// Zone HTTP RPC URL.
    #[arg(long, env = "ZONE_RPC_URL")]
    zone_rpc_url: String,

    /// ZonePortal address on Tempo L1.
    #[arg(long)]
    portal: Address,

    /// TIP-20 token address, shared by Tempo L1 and the Zone.
    #[arg(long)]
    token: Address,

    /// First L1 block to scan. Must include the Portal's complete event history.
    #[arg(long, default_value_t = 0)]
    l1_from_block: u64,

    /// First Zone block to scan. Must include the ZoneInbox's complete event history.
    #[arg(long, default_value_t = 0)]
    zone_from_block: u64,
}

impl VerifyPortalBacking {
    pub(crate) async fn run(self) -> eyre::Result<()> {
        let l1_rpc_url = normalize_http_rpc(&self.l1_rpc_url);
        let zone_rpc_url = normalize_http_rpc(&self.zone_rpc_url);
        let l1 = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect(&l1_rpc_url)
            .await
            .wrap_err("failed connecting to Tempo L1")?;
        let zone = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect(&zone_rpc_url)
            .await
            .wrap_err("failed connecting to Zone RPC")?;

        let (l1_snapshot, zone_snapshot, l1_chain_id, actual_zone_chain_id) = tokio::try_join!(
            l1.get_block_number(),
            zone.get_block_number(),
            l1.get_chain_id(),
            zone.get_chain_id(),
        )
        .wrap_err("failed reading snapshot blocks and chain IDs")?;
        ensure!(
            self.l1_from_block <= l1_snapshot,
            "L1 scan start {} is after snapshot block {l1_snapshot}",
            self.l1_from_block
        );
        ensure!(
            self.zone_from_block <= zone_snapshot,
            "Zone scan start {} is after snapshot block {zone_snapshot}",
            self.zone_from_block
        );
        let l1_block = BlockId::number(l1_snapshot);
        let zone_block = BlockId::number(zone_snapshot);
        let portal = ZonePortal::new(self.portal, &l1);
        let factory = ZoneFactory::new(ZONE_FACTORY_ADDRESS, &l1);
        let l1_token = TIP20Token::new(self.token, &l1);
        let zone_token = TIP20Token::new(self.token, &zone);
        let inbox = IZoneInbox::new(ZONE_INBOX_ADDRESS, &zone);

        let l1_reads = l1
            .multicall()
            .block(l1_block)
            .add(l1_token.balanceOf(self.portal))
            .add(portal.withdrawalQueueHead())
            .add(portal.withdrawalQueueTail())
            .add(portal.depositCount())
            .add(portal.lastProcessedDepositNumber())
            .add(portal.zoneId())
            .add(portal.isTokenEnabled(self.token))
            .add(factory.isZonePortal(self.portal));
        // Zones have no Multicall3 from T15, so zone-side reads are separate calls.
        let supply_call = zone_token.totalSupply().block(zone_block);
        let processed_deposits_call = inbox.processedDepositNumber().block(zone_block);
        let inbox_portal_call = inbox.tempoPortal().block(zone_block);
        let zone_reads = async {
            eyre::Ok(tokio::try_join!(
                supply_call.call(),
                processed_deposits_call.call(),
                inbox_portal_call.call(),
            )?)
        };
        let (
            (
                portal_balance,
                withdrawal_head,
                withdrawal_tail,
                deposit_count,
                l1_processed_deposits,
                portal_zone_id,
                token_enabled,
                portal_registered,
            ),
            (zone_supply, zone_processed_deposits, inbox_portal),
        ) = tokio::try_join!(async { eyre::Ok(l1_reads.aggregate().await?) }, zone_reads)
            .wrap_err("failed reading backing state")?;

        let factory_zone = factory
            .zones(portal_zone_id)
            .block(l1_block)
            .call()
            .await
            .wrap_err("failed reading ZoneFactory registration")?;
        let expected_zone_chain_id =
            zone_chain_id(l1_chain_id, portal_zone_id).wrap_err("failed deriving Zone chain ID")?;

        ensure!(portal_registered, "Portal is not registered in ZoneFactory");
        ensure!(
            factory_zone.portal == self.portal && factory_zone.zoneId == portal_zone_id,
            "Portal does not match ZoneFactory registration for zone {portal_zone_id}"
        );
        ensure!(
            inbox_portal == self.portal,
            "ZoneInbox Portal mismatch: expected {}, got {inbox_portal}",
            self.portal
        );
        ensure!(
            actual_zone_chain_id == expected_zone_chain_id,
            "Zone chain ID mismatch: expected {expected_zone_chain_id} for L1 chain {l1_chain_id} and zone {portal_zone_id}, got {actual_zone_chain_id}"
        );
        ensure!(token_enabled, "Token is not enabled on the Portal");

        ensure!(
            zone_processed_deposits <= deposit_count,
            "Zone processed more deposits than the Portal has recorded: ZoneInbox={zone_processed_deposits}, \
             ZonePortal={deposit_count}"
        );

        let portal_refunds = portal_refund_liability(
            &l1,
            self.portal,
            self.token,
            self.l1_from_block,
            l1_snapshot,
        )
        .await?;
        let inbox_refunds =
            inbox_refund_liability(&zone, self.token, self.zone_from_block, zone_snapshot).await?;
        let pending_deposits = pending_deposit_liability(
            &l1,
            self.portal,
            self.token,
            zone_processed_deposits,
            self.l1_from_block,
            l1_snapshot,
        )
        .await?;
        let pending_withdrawals = withdrawal_liability(
            &l1,
            &zone,
            self.portal,
            self.token,
            EventRanges {
                l1_from: self.l1_from_block,
                l1_to: l1_snapshot,
                zone_from: self.zone_from_block,
                zone_to: zone_snapshot,
            },
        )
        .await?;

        let required_backing = zone_supply
            .checked_add(portal_refunds)
            .and_then(|total| total.checked_add(inbox_refunds))
            .and_then(|total| total.checked_add(pending_deposits))
            .and_then(|total| total.checked_add(pending_withdrawals))
            .ok_or_else(|| eyre::eyre!("required backing overflow"))?;

        println!("Portal backing audit");
        println!("  L1 snapshot block:       {l1_snapshot}");
        println!("  Zone snapshot block:     {zone_snapshot}");
        println!(
            "  L1 refund scan:          {}..={l1_snapshot}",
            self.l1_from_block
        );
        println!(
            "  Zone refund scan:        {}..={zone_snapshot}",
            self.zone_from_block
        );
        println!("  Portal:                  {}", self.portal);
        println!("  Token:                   {}", self.token);
        println!("  Portal balance:          {portal_balance}");
        println!("  Zone total supply:       {zone_supply}");
        println!(
            "  Deposit queue:           portal={deposit_count}, l1-settled={l1_processed_deposits}, zone={zone_processed_deposits}"
        );
        println!("  Withdrawal queue:        head={withdrawal_head}, tail={withdrawal_tail}");
        println!("  Pending deposit liability: {pending_deposits}");
        println!("  Pending withdrawal liability: {pending_withdrawals}");
        println!("  Portal refund liability: {portal_refunds}");
        println!("  Inbox refund liability:  {inbox_refunds}");
        println!("  Required backing:        {required_backing}");

        if portal_balance >= required_backing {
            println!(
                "  PASS: backing surplus    {}",
                portal_balance - required_backing
            );
            Ok(())
        } else {
            let deficit = required_backing - portal_balance;
            println!("  FAIL: backing deficit    {deficit}");
            Err(eyre::eyre!("Portal is underbacked by {deficit} base units"))
        }
    }
}

/// Deposits and the funding of distributions after the Zone snapshot's processed-deposit watermark
/// have reached the Portal but have not yet been minted on the Zone. `WithdrawalBounceBack` entries
/// are intentionally not counted here: they remain represented by their original outstanding
/// withdrawal until the Inbox either re-mints them or turns them into an Inbox refund.
async fn pending_deposit_liability<P: Provider<TempoNetwork>>(
    provider: &P,
    portal_address: Address,
    token: Address,
    zone_processed_deposits: u64,
    from_block: u64,
    to_block: u64,
) -> eyre::Result<U256> {
    let portal = ZonePortal::new(portal_address, provider);
    let deposits = portal
        .DepositMade_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZonePortal DepositMade events")?;
    let distributions = portal
        .DistributionQueued_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZonePortal DistributionQueued events")?;

    let deposits = deposits
        .into_iter()
        .filter(|(event, _)| event.token == token && event.depositNumber > zone_processed_deposits)
        .map(|(event, _)| U256::from(event.netAmount));
    let funding = distributions
        .into_iter()
        .filter(|(event, _)| {
            event.payoutToken == token && event.id > U256::from(zone_processed_deposits)
        })
        .map(|(event, _)| event.funding);
    checked_total("pending deposit", deposits.chain(funding))
}

/// Adds up `amounts`. `what` names them in the overflow error.
fn checked_total(what: &str, amounts: impl IntoIterator<Item = U256>) -> eyre::Result<U256> {
    amounts.into_iter().try_fold(U256::ZERO, |total, amount| {
        total
            .checked_add(amount)
            .ok_or_else(|| eyre::eyre!("{what} total overflow"))
    })
}

/// Tracks every burned withdrawal until it is paid on L1, re-minted on the Zone, or moved into a
/// Portal or Inbox refund registry. This covers both finalized Portal queue entries and
/// withdrawals still waiting in the Zone outbox.
async fn withdrawal_liability<P: Provider<TempoNetwork>>(
    l1: &P,
    zone: &P,
    portal_address: Address,
    token: Address,
    ranges: EventRanges,
) -> eyre::Result<U256> {
    let portal = ZonePortal::new(portal_address, l1);
    let inbox = IZoneInbox::new(ZONE_INBOX_ADDRESS, zone);
    let outbox = IZoneOutbox::new(ZONE_OUTBOX_ADDRESS, zone);

    let requested_filter = outbox
        .WithdrawalRequested_filter()
        .select(ranges.zone_from..=ranges.zone_to)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK);
    let paid_filter = portal
        .WithdrawalProcessed_filter()
        .select(ranges.l1_from..=ranges.l1_to)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK);
    let legacy_reminted_filter = inbox
        .WithdrawalBounceBackProcessed_0_filter()
        .select(ranges.zone_from..=ranges.zone_to)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK);
    let reminted_filter = inbox
        .WithdrawalBounceBackProcessed_1_filter()
        .select(ranges.zone_from..=ranges.zone_to)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK);
    let refunded_filter = inbox
        .WithdrawalBounceBackPending_filter()
        .select(ranges.zone_from..=ranges.zone_to)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK);
    let deposit_bounce_back_filter = portal
        .DepositBounceBack_filter()
        .select(ranges.l1_from..=ranges.l1_to)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK);
    let portal_refund_filter = portal
        .DepositBounceBackPending_filter()
        .select(ranges.l1_from..=ranges.l1_to)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK);
    let issuer_payout_filter = portal
        .IssuerPayout_filter()
        .select(ranges.l1_from..=ranges.l1_to)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK);
    let (
        requested,
        paid,
        deposit_bounce_backs,
        portal_refunds,
        issuer_payouts,
        legacy_reminted,
        reminted,
        refunded,
    ) = tokio::try_join!(
        requested_filter.query(),
        paid_filter.query(),
        deposit_bounce_back_filter.query(),
        portal_refund_filter.query(),
        issuer_payout_filter.query(),
        legacy_reminted_filter.query(),
        reminted_filter.query(),
        refunded_filter.query(),
    )
    .wrap_err("failed scanning withdrawal lifecycle events")?;

    let requested = requested
        .into_iter()
        .filter(|(event, _)| event.token == token)
        .try_fold(U256::ZERO, |total, (event, _)| {
            total
                .checked_add(U256::from(event.amount))
                .ok_or_else(|| eyre::eyre!("requested withdrawal total overflow"))
        })?;
    let paid = paid
        .into_iter()
        .filter(|(event, _)| event.token == token && event.callbackSuccess)
        .try_fold(U256::ZERO, |total, (event, _)| {
            total
                .checked_add(U256::from(event.amount))
                .ok_or_else(|| eyre::eyre!("paid withdrawal total overflow"))
        })?;
    let deposit_bounce_backs = deposit_bounce_backs
        .into_iter()
        .filter(|(event, _)| event.token == token)
        .try_fold(U256::ZERO, |total, (event, _)| {
            total
                .checked_add(deposit_bounce_back_retired_amount(
                    event.amount,
                    event.bouncebackFee,
                ))
                .ok_or_else(|| eyre::eyre!("paid deposit bounce-back total overflow"))
        })?;
    // A parked payout left the queue as well. The Portal refund liability covers it.
    let issuer_payouts = checked_total(
        "issuer payout",
        issuer_payouts
            .into_iter()
            .filter(|(event, _)| event.token == token)
            .map(|(event, _)| U256::from(event.amount)),
    )?;
    let paid = checked_total(
        "paid withdrawal",
        [paid, deposit_bounce_backs, issuer_payouts],
    )?;
    let reminted = legacy_reminted
        .into_iter()
        .map(|(event, _)| (event.token, event.amount))
        .chain(
            reminted
                .into_iter()
                .map(|(event, _)| (event.token, event.amount)),
        )
        .filter(|(event_token, _)| *event_token == token)
        .try_fold(U256::ZERO, |total, (_, amount)| {
            total
                .checked_add(U256::from(amount))
                .ok_or_else(|| eyre::eyre!("re-minted withdrawal bounce-back total overflow"))
        })?;
    let portal_refunds = portal_refunds
        .into_iter()
        .filter(|(event, _)| event.token == token)
        .try_fold(U256::ZERO, |total, (event, _)| {
            total
                .checked_add(deposit_bounce_back_retired_amount(
                    event.amount,
                    event.bouncebackFee,
                ))
                .ok_or_else(|| eyre::eyre!("Portal refund transition total overflow"))
        })?;
    let refunded = refunded
        .into_iter()
        .filter(|(event, _)| event.token == token)
        .try_fold(U256::ZERO, |total, (event, _)| {
            total
                .checked_add(U256::from(event.amount))
                .ok_or_else(|| eyre::eyre!("refunded withdrawal bounce-back total overflow"))
        })?
        .checked_add(portal_refunds)
        .ok_or_else(|| eyre::eyre!("refunded withdrawal total overflow"))?;

    outstanding_withdrawals(requested, paid, reminted, refunded)
}

fn deposit_bounce_back_retired_amount(amount: u128, bounceback_fee: u128) -> U256 {
    U256::from(amount) + U256::from(bounceback_fee)
}

fn outstanding_withdrawals(
    requested: U256,
    paid: U256,
    reminted: U256,
    refunded: U256,
) -> eyre::Result<U256> {
    requested
        .checked_sub(paid)
        .and_then(|total| total.checked_sub(reminted))
        .and_then(|total| total.checked_sub(refunded))
        .ok_or_else(|| {
            eyre::eyre!(
                "withdrawal event history is incomplete: requested={requested}, paid={paid}, \
                 reminted={reminted}, refunded={refunded}"
            )
        })
}

/// Refunds of failed deposits and payouts of issuer actions that the Portal could not pay and holds
/// until their recipient claims them.
async fn portal_refund_liability<P: Provider<TempoNetwork>>(
    provider: &P,
    portal: Address,
    token: Address,
    from_block: u64,
    to_block: u64,
) -> eyre::Result<U256> {
    let portal = ZonePortal::new(portal, provider);
    let pending = portal
        .DepositBounceBackPending_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZonePortal DepositBounceBackPending events")?;
    let claimed = portal
        .RefundClaimed_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZonePortal RefundClaimed events")?;
    let issuer_payouts = portal
        .IssuerPayout_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZonePortal IssuerPayout events")?;
    let claimed_payouts = portal
        .IssuerPayoutClaimed_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZonePortal IssuerPayoutClaimed events")?;

    let pending = pending
        .into_iter()
        .map(|(event, _)| (event.token, event.amount))
        .chain(
            issuer_payouts
                .into_iter()
                .filter(|(event, _)| !event.paid)
                .map(|(event, _)| (event.token, event.amount)),
        );
    let claimed = claimed
        .into_iter()
        .map(|(event, _)| (event.token, event.amount))
        .chain(
            claimed_payouts
                .into_iter()
                .map(|(event, _)| (event.token, event.amount)),
        );
    outstanding_refunds(
        "Portal",
        checked_total("Portal pending refund", amounts_of(token, pending))?,
        checked_total("Portal claimed refund", amounts_of(token, claimed))?,
    )
}

/// Returns the amounts that are in `token`.
fn amounts_of(
    token: Address,
    amounts: impl Iterator<Item = (Address, u128)>,
) -> impl Iterator<Item = U256> {
    amounts
        .filter(move |(amount_token, _)| *amount_token == token)
        .map(|(_, amount)| U256::from(amount))
}

/// Bounced withdrawals that could not be minted on the Zone and that nobody took from the Inbox yet:
/// neither their recipient with a claim nor the token's issuer with a forced withdrawal.
async fn inbox_refund_liability<P: Provider<TempoNetwork>>(
    provider: &P,
    token: Address,
    from_block: u64,
    to_block: u64,
) -> eyre::Result<U256> {
    let inbox = IZoneInbox::new(ZONE_INBOX_ADDRESS, provider);
    let pending = inbox
        .WithdrawalBounceBackPending_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZoneInbox WithdrawalBounceBackPending events")?;
    let claimed = inbox
        .RefundClaimed_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZoneInbox RefundClaimed events")?;
    let forced_withdrawals = IZoneIssuerActions::new(ZONE_ISSUER_ACTIONS_ADDRESS, provider)
        .ForcedWithdrawalApplied_filter()
        .topic2(token)
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning ZoneIssuerActions ForcedWithdrawalApplied events")?;
    let burns = TIP20Token::new(token, provider)
        .Burn_filter()
        .select(from_block..=to_block)
        .chunked()
        .chunk_size(LOG_QUERY_BLOCK_CHUNK)
        .query()
        .await
        .wrap_err("failed scanning Zone token Burn events")?;

    let pending = pending
        .into_iter()
        .map(|(event, _)| (event.token, event.amount));
    let claimed = claimed
        .into_iter()
        .map(|(event, _)| (event.token, event.amount));
    // Forced withdrawals are the only burns of the transactions that import Tempo blocks.
    let imports = forced_withdrawals
        .iter()
        .map(|(_, log)| log.transaction_hash)
        .collect::<HashSet<_>>();
    let burned = burns
        .into_iter()
        .filter(|(_, log)| imports.contains(&log.transaction_hash))
        .map(|(event, _)| event.amount);
    let debited = forced_withdrawals
        .into_iter()
        .map(|(event, _)| event.debited);
    // What a forced withdrawal did not burn was a refund of the account.
    let forced = outstanding_refunds(
        "Forced withdrawal",
        checked_total("forced withdrawal", debited)?,
        checked_total("forced burn", burned)?,
    )?;
    outstanding_refunds(
        "Inbox",
        checked_total("Inbox pending refund", amounts_of(token, pending))?,
        checked_total(
            "Inbox claimed refund",
            amounts_of(token, claimed).chain([forced]),
        )?,
    )
}

fn outstanding_refunds(scope: &str, pending: U256, claimed: U256) -> eyre::Result<U256> {
    pending.checked_sub(claimed).ok_or_else(|| {
        eyre::eyre!(
            "{scope} refund event history is incomplete: claimed {claimed}, pending {pending}"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::{
        primitives::{B256, Log as LogContents, LogData},
        rpc::types::Log,
        sol_types::SolEvent as _,
        transports::mock::Asserter,
    };

    const TOKEN: Address = Address::repeat_byte(1);
    const OTHER_TOKEN: Address = Address::repeat_byte(2);
    const ACCOUNT: Address = Address::repeat_byte(3);

    /// Provider that answers the log queries of one function, in the order it makes them. Logs at the
    /// same position of two answers are from the same transaction.
    fn provider_with(
        responses: impl IntoIterator<Item = Vec<LogData>>,
    ) -> impl Provider<TempoNetwork> {
        let asserter = Asserter::new();
        for logs in responses {
            let logs = logs.into_iter().enumerate().map(|(index, data)| Log {
                inner: LogContents {
                    address: Address::ZERO,
                    data,
                },
                transaction_hash: Some(B256::from(U256::from(index))),
                ..Default::default()
            });
            asserter.push_success(&logs.collect::<Vec<_>>());
        }
        ProviderBuilder::new_with_network::<TempoNetwork>().connect_mocked_client(asserter)
    }

    fn issuer_payout(token: Address, amount: u128, paid: bool) -> LogData {
        ZonePortal::IssuerPayout {
            id: U256::from(1),
            token,
            to: ACCOUNT,
            amount,
            paid,
        }
        .encode_log_data()
    }

    #[tokio::test]
    async fn queued_deposits_and_funding_need_backing() -> eyre::Result<()> {
        let deposit = |number, amount| {
            ZonePortal::DepositMade {
                token: TOKEN,
                netAmount: amount,
                depositNumber: number,
                newCurrentDepositQueueHash: B256::ZERO,
                sender: ACCOUNT,
                fee: 0,
                keyIndex: U256::ZERO,
                ephemeralPubkeyX: B256::ZERO,
                ephemeralPubkeyYParity: 0,
                ciphertext: Default::default(),
                nonce: Default::default(),
                tag: Default::default(),
                tempoRefundRecipient: ACCOUNT,
            }
            .encode_log_data()
        };
        let distribution = |id, payout_token, funding| {
            ZonePortal::DistributionQueued {
                id: U256::from(id),
                asset: OTHER_TOKEN,
                payoutToken: payout_token,
                distributor: ACCOUNT,
                rate: U256::from(1),
                funding: U256::from(funding),
                cancelAsset: false,
                refundRecipient: ACCOUNT,
            }
            .encode_log_data()
        };
        let l1 = provider_with([
            vec![deposit(3, 1), deposit(5, 2)],
            vec![
                distribution(4, TOKEN, 4),
                distribution(6, TOKEN, 8),
                distribution(7, OTHER_TOKEN, 16),
            ],
        ]);

        let pending = pending_deposit_liability(&l1, Address::ZERO, TOKEN, 4, 0, 9).await?;
        assert_eq!(pending, U256::from(2 + 8));
        Ok(())
    }

    #[tokio::test]
    async fn issuer_payout_needs_backing_until_it_leaves_the_portal() -> eyre::Result<()> {
        let requested = IZoneOutbox::WithdrawalRequested {
            withdrawalIndex: 0,
            sender: Address::ZERO,
            token: TOKEN,
            to: ACCOUNT,
            amount: 100,
            fee: 0,
            memo: B256::with_last_byte(1),
            gasLimit: 0,
            fallbackNonce: 0,
            data: Default::default(),
            revealTo: Default::default(),
        }
        .encode_log_data();
        // Tempo paid 60 of it and parked 30.
        let payouts = vec![
            issuer_payout(TOKEN, 60, true),
            issuer_payout(TOKEN, 30, false),
            issuer_payout(OTHER_TOKEN, 5, false),
        ];
        let (none, claims) = (Vec::new(), |token, amount| {
            vec![
                ZonePortal::IssuerPayoutClaimed {
                    token,
                    to: ACCOUNT,
                    amount,
                }
                .encode_log_data(),
            ]
        });

        let l1 = provider_with([none.clone(), none.clone(), none.clone(), payouts.clone()]);
        let zone = provider_with([vec![requested], none.clone(), none.clone(), none.clone()]);
        let ranges = EventRanges {
            l1_from: 0,
            l1_to: 9,
            zone_from: 0,
            zone_to: 9,
        };
        let queued = withdrawal_liability(&l1, &zone, Address::ZERO, TOKEN, ranges).await?;
        assert_eq!(queued, U256::from(10));

        for (claimed, parked) in [(claims(TOKEN, 12), 18), (claims(OTHER_TOKEN, 12), 30)] {
            let l1 = provider_with([none.clone(), none.clone(), payouts.clone(), claimed]);
            let refunds = portal_refund_liability(&l1, Address::ZERO, TOKEN, 0, 9).await?;
            assert_eq!(refunds, U256::from(parked));
        }
        Ok(())
    }

    #[tokio::test]
    async fn forced_withdrawal_takes_refunds_from_the_inbox() -> eyre::Result<()> {
        let refund = IZoneInbox::WithdrawalBounceBackPending {
            zoneFallbackRecipient: ACCOUNT,
            token: TOKEN,
            amount: 50,
        }
        .encode_log_data();
        let burn = |from, amount| {
            TIP20Token::Burn {
                from,
                amount: U256::from(amount),
            }
            .encode_log_data()
        };
        // Somebody can send tokens to the outbox by mistake, which the issuer then takes back.
        for account in [ACCOUNT, ZONE_OUTBOX_ADDRESS] {
            let forced = IZoneIssuerActions::ForcedWithdrawalApplied {
                account,
                asset: TOKEN,
                id: U256::from(1),
                debited: U256::from(70),
            }
            .encode_log_data();
            let zone = provider_with([
                vec![refund.clone()],
                Vec::new(),
                vec![forced],
                // The withdrawal of a user burns too.
                vec![burn(account, 40), burn(ZONE_OUTBOX_ADDRESS, 1000)],
            ]);

            let refunds = inbox_refund_liability(&zone, TOKEN, 0, 9).await?;
            assert_eq!(refunds, U256::from(50 - (70 - 40)));
        }
        Ok(())
    }

    #[test]
    fn outstanding_refunds_subtracts_claims() {
        assert_eq!(
            outstanding_refunds("test", U256::from(100), U256::from(35)).unwrap(),
            U256::from(65)
        );
    }

    #[test]
    fn outstanding_refunds_rejects_incomplete_history() {
        assert!(outstanding_refunds("test", U256::from(10), U256::from(11)).is_err());
    }

    #[test]
    fn outstanding_withdrawals_tracks_all_terminal_paths() {
        assert_eq!(
            outstanding_withdrawals(
                U256::from(100),
                U256::from(25),
                U256::from(30),
                U256::from(20),
            )
            .unwrap(),
            U256::from(25)
        );
    }

    #[test]
    fn outstanding_withdrawals_rejects_incomplete_history() {
        assert!(
            outstanding_withdrawals(U256::from(10), U256::from(11), U256::ZERO, U256::ZERO,)
                .is_err()
        );
    }

    #[test]
    fn successful_deposit_bounce_back_retires_refund_and_fee() {
        let retired = deposit_bounce_back_retired_amount(990, 10);

        assert_eq!(
            outstanding_withdrawals(U256::from(1_000), retired, U256::ZERO, U256::ZERO).unwrap(),
            U256::ZERO
        );
    }

    #[test]
    fn pending_deposit_bounce_back_retires_fee_and_tracks_refund() {
        let retired = deposit_bounce_back_retired_amount(990, 10);

        assert_eq!(
            outstanding_withdrawals(U256::from(1_000), U256::ZERO, U256::ZERO, retired).unwrap(),
            U256::ZERO
        );
        assert_eq!(
            outstanding_refunds("Portal", U256::from(990), U256::ZERO).unwrap(),
            U256::from(990)
        );
    }
}

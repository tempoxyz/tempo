//! Zero-downtime leadership handoff e2e tests.
//!
//! A three-node cluster runs the real role controller on every node: the leader generation
//! (engine with the per-anchor production permit, broadcast, settlement, sequencer tasks)
//! and the follower generation (anchor-gated import, transaction forwarding). Tests publish
//! finalized leadership transitions directly into each node's `LeadershipSchedule`, standing
//! in for the receipt-authenticated `LeaderUpdated` observations of a real L1 subscriber,
//! and drive L1 consumption through deposit-queue injection.

use std::time::Duration;

use alloy::primitives::{U256, address};
use alloy_consensus::BlockHeader;
use alloy_network::ReceiptResponse;
use alloy_provider::Provider;
use tempo_chainspec::spec::TEMPO_T0_BASE_FEE;
use tempo_contracts::precompiles::ITIP20;
use tempo_precompiles::PATH_USD_ADDRESS;
use zone_p2p::LeadershipState;

use crate::utils::{
    DEFAULT_POLL, DEFAULT_TIMEOUT, L1Fixture, TIP20_TX_GAS, assert_same_block,
    local_dev_zone_account, poll_until, start_local_p2p_cluster, wait_all_at,
};

/// Ceiling for one leadership switch: covers the Commonware handshake, the promotion
/// barrier's tip-evidence round trip, and the generation swap.
const HANDOFF_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a fenced or demoted node is watched to confirm it produces nothing.
const QUIESCENCE: Duration = Duration::from_secs(1);
/// Live-propagation ceiling during the observation→activation window: well below the
/// follower's 30-second inactivity backfill probe, so a routing regression that degrades
/// the window to backfill-paced replication fails fast instead of passing slowly.
const LIVE_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(15);

/// A crashes after producing a tip shared by every follower. Three L1 anchors pass with no zone
/// blocks, then an operator selects B and the shared tip for forced recovery. B optimistically
/// fills the missing anchor range with a checkpoint block plus a full import before the next
/// transition finalizes. That transition selects C, which takes over at its exact anchor without
/// replacing any block preceding the crash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_forced_recovery_resumes_after_leader_crash() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut cluster = start_local_p2p_cluster(24).await?;
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Consume each anchor before injecting the next so checkpoint catch-up cannot batch
    // multiple anchors into one Zone block and break the 1:1 mapping asserted below.
    for height in 1..=3 {
        cluster.inject_block(vec![])?;
        wait_all_at(&cluster.nodes, height, HANDOFF_TIMEOUT).await?;
    }

    let recovery_tip_height = 3;
    let mut original_hashes = Vec::new();
    for height in 1..=recovery_tip_height {
        original_hashes.push(assert_same_block(&cluster.nodes, height).await?.hash);
    }
    let recovery_block_hash = original_hashes[(recovery_tip_height - 1) as usize];
    let recovery_start_tempo_block = cluster.next_anchor_number();
    assert_eq!(recovery_start_tempo_block, 4);

    // Node 0 is A. Removing it leaves B and C running with their original manifest identities.
    let crashed_leader = cluster.nodes.remove(0);
    crashed_leader.crash();

    // These are the three missed boundaries used by the operator's failure detector. B and C
    // observe and queue them, but cannot build while finalized portal authority still names A.
    for _ in 0..3 {
        cluster.inject_block(vec![])?;
    }
    tokio::time::sleep(QUIESCENCE).await;
    for node in &cluster.nodes {
        assert_eq!(
            node.provider().get_block_number().await?,
            recovery_tip_height,
            "a follower produced while the crashed leader still held authority"
        );
    }

    // The operator pushes the same directive to each surviving node, as `zone_forceRecovery` does.
    // The runtime override immediately lets B consume the queued anchors.
    let recovery_epoch = 1;
    let replacement_index = 1;
    let replacement = cluster.p2p_public_keys[replacement_index].clone();
    for node in &cluster.nodes {
        assert!(node.leadership().install_forced_recovery(
            recovery_epoch,
            replacement.clone(),
            recovery_block_hash,
            recovery_start_tempo_block,
        ));
        assert_eq!(
            node.leadership()
                .leader_for(recovery_start_tempo_block)
                .expect("optimistic recovery must govern immediately")
                .leader,
            replacement,
        );
        assert!(!node.leadership().forced_recovery().unwrap().is_bounded());
    }

    let optimistic_zone_tip = recovery_tip_height + 2;
    for node in &cluster.nodes {
        node.wait_for_tempo_block_number(recovery_start_tempo_block + 2, HANDOFF_TIMEOUT)
            .await?;
    }
    wait_all_at(&cluster.nodes, optimistic_zone_tip, HANDOFF_TIMEOUT).await?;
    let b_producer = cluster.sequencer_signers[replacement_index].address();
    for height in recovery_tip_height + 1..=optimistic_zone_tip {
        assert_eq!(
            assert_same_block(&cluster.nodes, height)
                .await?
                .beneficiary(),
            b_producer,
            "replacement leader B did not optimistically produce recovery block {height}"
        );
    }

    // A finalized transition to C at anchor 7 closes the optimistic override even though it does
    // not select B. Subscriber ordering publishes this transition before anchor 7 can be built.
    let portal_activation_tempo_block = cluster.next_anchor_number();
    assert_eq!(portal_activation_tempo_block, 7);
    let portal_leader_index = 2;
    let c_producer = cluster.sequencer_signers[portal_leader_index].address();
    cluster.publish_transition(
        recovery_epoch,
        portal_leader_index,
        portal_activation_tempo_block,
    )?;
    cluster.inject_block(vec![])?;
    let portal_activation_zone_height = optimistic_zone_tip + 1;
    wait_all_at(
        &cluster.nodes,
        portal_activation_zone_height,
        HANDOFF_TIMEOUT,
    )
    .await?;

    // The pre-crash prefix is unchanged on both survivors.
    for (offset, expected_hash) in original_hashes.into_iter().enumerate() {
        let height = offset as u64 + 1;
        assert_eq!(
            assert_same_block(&cluster.nodes, height).await?.hash,
            expected_hash,
            "forced recovery replaced pre-crash block {height}"
        );
    }

    // C, rather than B, produces the portal-activation block. Once it is applied, the temporary
    // recovery state is removed.
    assert_eq!(
        assert_same_block(&cluster.nodes, portal_activation_zone_height)
            .await?
            .beneficiary(),
        c_producer,
        "portal-selected leader C did not produce the transition block"
    );
    for node in &cluster.nodes {
        assert!(
            node.leadership().forced_recovery().is_none(),
            "recovery state remained after portal activation was applied"
        );
    }

    // Production remains live under ordinary portal authority after the recovery window.
    cluster.inject_block(vec![])?;
    let next_height = portal_activation_zone_height + 1;
    wait_all_at(&cluster.nodes, next_height, HANDOFF_TIMEOUT).await?;
    assert_eq!(
        assert_same_block(&cluster.nodes, next_height)
            .await?
            .beneficiary(),
        c_producer
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_forced_recovery_zero_blocks() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut cluster = start_local_p2p_cluster(24).await?;
    tokio::time::sleep(Duration::from_secs(1)).await;

    for height in 1..=3 {
        cluster.inject_block(vec![])?;
        wait_all_at(&cluster.nodes, height, HANDOFF_TIMEOUT).await?;
    }

    let recovery_tip_height = 3;
    let mut original_hashes = Vec::new();
    for height in 1..=recovery_tip_height {
        original_hashes.push(assert_same_block(&cluster.nodes, height).await?.hash);
    }
    let recovery_block_hash = original_hashes[(recovery_tip_height - 1) as usize];
    let recovery_start_tempo_block = cluster.next_anchor_number();
    assert_eq!(recovery_start_tempo_block, 4);

    let crashed_leader = cluster.nodes.remove(1);
    crashed_leader.crash();
    cluster.publish_transition(1, 1, recovery_start_tempo_block)?;

    for _ in 0..3 {
        cluster.inject_block(vec![])?;
    }
    tokio::time::sleep(QUIESCENCE).await;
    for node in &cluster.nodes {
        assert_eq!(
            node.provider().get_block_number().await?,
            recovery_tip_height,
            "a follower produced while the crashed leader still held authority"
        );
    }

    let recovery_epoch = 2;
    cluster.publish_transition(2, 2, 7)?;
    let replacement_index = 2;
    let replacement = cluster.p2p_public_keys[replacement_index].clone();
    for node in &cluster.nodes {
        assert!(node.leadership().install_forced_recovery(
            recovery_epoch,
            replacement.clone(),
            recovery_block_hash,
            recovery_start_tempo_block,
        ));
        assert_eq!(
            node.leadership()
                .leader_for(recovery_start_tempo_block)
                .expect("optimistic recovery must govern immediately")
                .leader,
            replacement,
        );
        assert!(node.leadership().forced_recovery().unwrap().is_bounded());
    }

    let optimistic_zone_tip = recovery_tip_height + 2;
    for node in &cluster.nodes {
        node.wait_for_tempo_block_number(recovery_start_tempo_block + 2, HANDOFF_TIMEOUT)
            .await?;
    }
    wait_all_at(&cluster.nodes, optimistic_zone_tip, HANDOFF_TIMEOUT).await?;
    let replacement_producer = cluster.sequencer_signers[replacement_index].address();
    for height in recovery_tip_height + 1..=optimistic_zone_tip {
        assert_eq!(
            assert_same_block(&cluster.nodes, height)
                .await?
                .beneficiary(),
            replacement_producer,
            "replacement leader C did not optimistically produce recovery block {height}"
        );
    }

    let portal_activation_tempo_block = cluster.next_anchor_number();
    assert_eq!(portal_activation_tempo_block, 7);
    let portal_leader_index = 2;
    let c_producer = cluster.sequencer_signers[portal_leader_index].address();
    cluster.inject_block(vec![])?;
    let portal_activation_zone_height = optimistic_zone_tip + 1;
    wait_all_at(
        &cluster.nodes,
        portal_activation_zone_height,
        HANDOFF_TIMEOUT,
    )
    .await?;

    for (offset, expected_hash) in original_hashes.into_iter().enumerate() {
        let height = offset as u64 + 1;
        assert_eq!(
            assert_same_block(&cluster.nodes, height).await?.hash,
            expected_hash,
            "forced recovery replaced pre-crash block {height}"
        );
    }

    assert_eq!(
        assert_same_block(&cluster.nodes, portal_activation_zone_height)
            .await?
            .beneficiary(),
        c_producer,
        "portal-selected leader C did not produce the transition block"
    );
    for node in &cluster.nodes {
        assert!(
            node.leadership().forced_recovery().is_none(),
            "recovery state remained after portal activation was applied"
        );
    }

    cluster.inject_block(vec![])?;
    let next_height = portal_activation_zone_height + 1;
    wait_all_at(&cluster.nodes, next_height, HANDOFF_TIMEOUT).await?;
    assert_eq!(
        assert_same_block(&cluster.nodes, next_height)
            .await?
            .beneficiary(),
        c_producer
    );
    Ok(())
}

/// Planned A→B handoff at an exact activation boundary.
///
/// Asserts the plan's v1 success criterion: no missing or duplicate zone height, no
/// canonical rollback, the boundary block and everything after it produced by B and
/// everything before it by A, a pending transaction surviving the handoff, and all nodes
/// converging on identical block hashes — with A continuing as a follower of B.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_planned_handoff_moves_production_at_exact_activation_boundary() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut cluster = start_local_p2p_cluster(24).await?;
    // Commonware drops messages for offline peers; the bootstrap leader also needs tip
    // evidence from both followers before its first promotion.
    tokio::time::sleep(Duration::from_secs(1)).await;

    // --- Blocks 1..=3 are produced by A (the manifest bootstrap leader). ---
    // Consume each anchor before injecting the next so checkpoint catch-up cannot batch
    // multiple anchors into one Zone block and break the 1:1 mapping asserted below.
    for height in 1..=3 {
        cluster.inject_block(vec![])?;
        wait_all_at(&cluster.nodes, height, HANDOFF_TIMEOUT).await?;
    }

    // --- Block 4 funds a sender so a pending transaction can ride through the handoff. ---
    let (sender_wallet, sender) = local_dev_zone_account(&cluster.nodes[2])?;
    let amount = 1_000_000_u128;
    cluster.inject_block(vec![L1Fixture::make_deposit_for_block(
        PATH_USD_ADDRESS,
        sender,
        sender,
        amount,
    )])?;
    wait_all_at(&cluster.nodes, 4, DEFAULT_TIMEOUT).await?;
    cluster.nodes[2]
        .wait_for_balance(
            PATH_USD_ADDRESS,
            sender,
            U256::from(amount),
            DEFAULT_TIMEOUT,
        )
        .await?;

    // Submit an approval to follower C. C admits it locally and forwards it to every quorum peer,
    // including active leader A and incoming leader B. Nobody includes it before the handoff
    // because no further anchor is injected under A's authorization.
    let spender = address!("0x00000000000000000000000000000000000ffff1");
    let approval_amount = 123_456_u128;
    let pending = ITIP20::new(PATH_USD_ADDRESS, sender_wallet)
        .approve(spender, U256::from(approval_amount))
        .gas_price(u128::from(TEMPO_T0_BASE_FEE))
        .gas(TIP20_TX_GAS)
        .send()
        .await?;
    let transaction_hash = *pending.tx_hash();
    let leader_provider = cluster.nodes[0].provider();
    poll_until(
        DEFAULT_TIMEOUT,
        DEFAULT_POLL,
        "forwarded transaction in the outgoing leader's pool",
        || {
            let leader_provider = &leader_provider;
            async move {
                Ok(leader_provider
                    .get_transaction_by_hash(transaction_hash)
                    .await?)
            }
        },
    )
    .await?;
    let incoming_leader_provider = cluster.nodes[1].provider();
    poll_until(
        DEFAULT_TIMEOUT,
        DEFAULT_POLL,
        "forwarded transaction in the incoming leader's pool",
        || {
            let incoming_leader_provider = &incoming_leader_provider;
            async move {
                Ok(incoming_leader_provider
                    .get_transaction_by_hash(transaction_hash)
                    .await?)
            }
        },
    )
    .await?;

    // --- The handoff: leadership of every anchor >= H moves to B. ---
    let handoff_anchor = cluster.next_anchor_number();
    assert_eq!(
        handoff_anchor, 5,
        "test assumes 1:1 zone-height:anchor mapping"
    );
    cluster.publish_transition(1, 1, handoff_anchor)?;

    // Produce blocks under B until the pending approval is included. B already retained the
    // transaction before the handoff, independently of A's post-demotion reconciliation.
    let receipt = tokio::time::timeout(HANDOFF_TIMEOUT, async {
        loop {
            cluster.inject_block(vec![])?;
            let height = cluster.next_anchor_number() - 1;
            cluster.nodes[1]
                .wait_for_block_number(height, HANDOFF_TIMEOUT)
                .await?;
            if let Some(receipt) = cluster.nodes[1]
                .provider()
                .get_transaction_receipt(transaction_hash)
                .await?
            {
                return Ok::<_, eyre::Report>(receipt);
            }
        }
    })
    .await
    .map_err(|_| eyre::eyre!("timed out waiting for the pending approval under leader B"))??;
    assert!(
        receipt.status(),
        "the pending approval must succeed under B"
    );
    let inclusion_block = receipt
        .block_number
        .ok_or_else(|| eyre::eyre!("receipt missing block number"))?;
    assert!(
        inclusion_block >= handoff_anchor,
        "the pending transaction must be included by B (block {inclusion_block}), not by the \
         demoted leader"
    );

    // --- Convergence: every node holds the identical chain; the producer switches exactly
    // at the activation boundary (block height == embedded anchor in this harness). ---
    let final_height = cluster.nodes[1].provider().get_block_number().await?;
    wait_all_at(&cluster.nodes, final_height, HANDOFF_TIMEOUT).await?;
    let a_producer = cluster.sequencer_signers[0].address();
    let b_producer = cluster.sequencer_signers[1].address();
    for height in 1..=final_height {
        let header = assert_same_block(&cluster.nodes, height).await?;
        let expected = if height < handoff_anchor {
            a_producer
        } else {
            b_producer
        };
        assert_eq!(
            header.beneficiary(),
            expected,
            "block {height} has the wrong producer (boundary at {handoff_anchor})"
        );
    }

    // --- A remains a live follower of B: it imports the next B-produced block. ---
    cluster.inject_block(vec![])?;
    let next = final_height + 1;
    wait_all_at(&cluster.nodes, next, HANDOFF_TIMEOUT).await?;
    let header = assert_same_block(&cluster.nodes, next).await?;
    assert_eq!(header.beneficiary(), b_producer);

    // Every node observes the included approval.
    for node in &cluster.nodes {
        assert_eq!(
            ITIP20::new(PATH_USD_ADDRESS, node.provider())
                .allowance(sender, spender)
                .from(sender)
                .call()
                .await?,
            U256::from(approval_amount)
        );
    }
    Ok(())
}

/// A transition finalizes while the selected node is several blocks behind.
///
/// The alive outgoing leader keeps producing through `H - 1`; the lagging node produces
/// nothing until its own consumption reaches the boundary (the next-anchor rule), then
/// catches up, satisfies the promotion barrier, and produces `H` exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_lagged_follower_promotes_only_after_catching_up() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut cluster = start_local_p2p_cluster(24).await?;
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Blocks 1..=2 are observed by everyone.
    for height in 1..=2 {
        cluster.inject_block(vec![])?;
        wait_all_at(&cluster.nodes, height, HANDOFF_TIMEOUT).await?;
    }

    // Blocks 3..=5: node B (index 1) does not observe the anchors, so it cannot import the
    // corresponding zone blocks — it lags at height 2 while A and C advance. Each anchor is
    // consumed before the next is injected so A cannot checkpoint several into one Zone block.
    let mut withheld = Vec::new();
    for height in 3..=5 {
        withheld.push(cluster.inject_block_observed_by(vec![], &[0, 2])?);
        cluster.nodes[0]
            .wait_for_block_number(height, DEFAULT_TIMEOUT)
            .await?;
        cluster.nodes[2]
            .wait_for_block_number(height, DEFAULT_TIMEOUT)
            .await?;
    }
    assert_eq!(cluster.nodes[1].provider().get_block_number().await?, 2);

    // Leadership of anchors >= 6 moves to the lagging B.
    let handoff_anchor = cluster.next_anchor_number();
    assert_eq!(handoff_anchor, 6);
    cluster.publish_transition(1, 1, handoff_anchor)?;

    // Anchor 6 arrives. A's permit denies it (leader_for(6) = B), so A halts exactly at the
    // boundary; B cannot produce it either because its consumption is still before the
    // boundary (next anchor 3 is governed by A).
    let boundary = cluster.inject_block_observed_by(vec![], &[0, 2])?;
    tokio::time::sleep(QUIESCENCE).await;
    assert_eq!(
        cluster.nodes[0].provider().get_block_number().await?,
        5,
        "the demoted leader must not produce the boundary anchor"
    );
    assert_eq!(
        cluster.nodes[1].provider().get_block_number().await?,
        2,
        "the lagging node must not produce before catching up"
    );
    assert_eq!(
        cluster.nodes[2].provider().get_block_number().await?,
        5,
        "a follower must not accept a block nobody may produce"
    );

    // Deliver the withheld observations: B imports 3..=5, satisfies the promotion barrier
    // against the outgoing leader's tip evidence, and produces the boundary block itself.
    for anchor in withheld {
        cluster.record_anchor(1, anchor, vec![])?;
    }
    cluster.record_anchor(1, boundary, vec![])?;
    wait_all_at(&cluster.nodes, 6, HANDOFF_TIMEOUT).await?;

    let a_producer = cluster.sequencer_signers[0].address();
    let b_producer = cluster.sequencer_signers[1].address();
    for height in 1..=6 {
        let header = assert_same_block(&cluster.nodes, height).await?;
        let expected = if height < handoff_anchor {
            a_producer
        } else {
            b_producer
        };
        assert_eq!(
            header.beneficiary(),
            expected,
            "block {height} has the wrong producer (boundary at {handoff_anchor})"
        );
    }

    // B keeps producing; everyone follows.
    cluster.inject_block(vec![])?;
    wait_all_at(&cluster.nodes, 7, HANDOFF_TIMEOUT).await?;
    assert_eq!(
        assert_same_block(&cluster.nodes, 7).await?.beneficiary(),
        b_producer
    );
    Ok(())
}

/// A transition is observed several anchors before its activation boundary.
///
/// Between observation and activation the outgoing leader must keep operating at full
/// service: its blocks reach every node live (not via the 30-second backfill probe, and
/// including the incoming leader), a transaction submitted to a follower is forwarded to it
/// and included before the boundary — and production still switches to B exactly at the
/// boundary. Guards the routing regression where P2P commands follow the most recently
/// observed leadership record instead of the leader of the relevant anchor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_advance_scheduled_handoff_keeps_outgoing_leader_live() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut cluster = start_local_p2p_cluster(24).await?;
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Blocks 1..=3 are produced by A (the manifest bootstrap leader).
    // Consume each anchor before injecting the next so checkpoint catch-up cannot batch
    // multiple anchors into one Zone block and break the 1:1 mapping asserted below.
    for height in 1..=3 {
        cluster.inject_block(vec![])?;
        wait_all_at(&cluster.nodes, height, HANDOFF_TIMEOUT).await?;
    }

    // Block 4 funds a sender used during the window.
    let (sender_wallet, sender) = local_dev_zone_account(&cluster.nodes[2])?;
    let amount = 1_000_000_u128;
    cluster.inject_block(vec![L1Fixture::make_deposit_for_block(
        PATH_USD_ADDRESS,
        sender,
        sender,
        amount,
    )])?;
    wait_all_at(&cluster.nodes, 4, DEFAULT_TIMEOUT).await?;
    cluster.nodes[2]
        .wait_for_balance(
            PATH_USD_ADDRESS,
            sender,
            U256::from(amount),
            DEFAULT_TIMEOUT,
        )
        .await?;

    // Publish A→B three anchors ahead of the boundary: every node observes B's upcoming
    // leadership while A still rightfully produces anchors 5..=7.
    let next_anchor = cluster.next_anchor_number();
    assert_eq!(
        next_anchor, 5,
        "test assumes 1:1 zone-height:anchor mapping"
    );
    let handoff_anchor = next_anchor + 3;
    cluster.publish_transition(1, 1, handoff_anchor)?;

    // An approval submitted to follower C during the window is forwarded to every quorum peer,
    // including both still-active leader A and not-yet-active leader B.
    let spender = address!("0x00000000000000000000000000000000000ffff2");
    let approval_amount = 123_456_u128;
    let pending = ITIP20::new(PATH_USD_ADDRESS, sender_wallet)
        .approve(spender, U256::from(approval_amount))
        .gas_price(u128::from(TEMPO_T0_BASE_FEE))
        .gas(TIP20_TX_GAS)
        .send()
        .await?;
    let transaction_hash = *pending.tx_hash();
    let outgoing_leader_provider = cluster.nodes[0].provider();
    poll_until(
        LIVE_PROPAGATION_TIMEOUT,
        DEFAULT_POLL,
        "forwarded transaction in the outgoing leader's pool during the window",
        || {
            let provider = &outgoing_leader_provider;
            async move { Ok(provider.get_transaction_by_hash(transaction_hash).await?) }
        },
    )
    .await?;

    // A produces 5..=7 through the window; each block reaches every node live.
    for height in 5..=7 {
        cluster.inject_block(vec![])?;
        wait_all_at(&cluster.nodes, height, LIVE_PROPAGATION_TIMEOUT).await?;
    }

    // The forwarded approval was included by A before the boundary.
    let receipt = cluster.nodes[0]
        .provider()
        .get_transaction_receipt(transaction_hash)
        .await?
        .ok_or_else(|| eyre::eyre!("approval was not included during the window"))?;
    assert!(receipt.status(), "the window approval must succeed under A");
    let inclusion_block = receipt
        .block_number
        .ok_or_else(|| eyre::eyre!("receipt missing block number"))?;
    assert!(
        inclusion_block < handoff_anchor,
        "the approval must be included by the outgoing leader (block {inclusion_block}), \
         before the boundary at {handoff_anchor}"
    );

    // The boundary block and everything after it is produced by B; A follows.
    cluster.inject_block(vec![])?;
    wait_all_at(&cluster.nodes, handoff_anchor, HANDOFF_TIMEOUT).await?;
    cluster.inject_block(vec![])?;
    wait_all_at(&cluster.nodes, handoff_anchor + 1, HANDOFF_TIMEOUT).await?;

    let a_producer = cluster.sequencer_signers[0].address();
    let b_producer = cluster.sequencer_signers[1].address();
    for height in 1..=handoff_anchor + 1 {
        let header = assert_same_block(&cluster.nodes, height).await?;
        let expected = if height < handoff_anchor {
            a_producer
        } else {
            b_producer
        };
        assert_eq!(
            header.beneficiary(),
            expected,
            "block {height} has the wrong producer (boundary at {handoff_anchor})"
        );
    }

    // Every node observes the included approval.
    for node in &cluster.nodes {
        assert_eq!(
            ITIP20::new(PATH_USD_ADDRESS, node.provider())
                .allowance(sender, spender)
                .from(sender)
                .call()
                .await?,
            U256::from(approval_amount)
        );
    }
    Ok(())
}

/// A follower observes a transition after the incoming leader has already produced under it.
///
/// The portal activates a leader in the same L1 block that announces it, so a follower whose
/// subscriber lags can receive the incoming leader's first live block before that leader is in
/// its schedule. The P2P transport drops it (the sender is not a retained leader), and publishing
/// the transition must trigger backfill for the dropped block well before the 30-second
/// inactivity probe would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_follower_backfills_incoming_leader_block_dropped_before_transition()
-> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let mut cluster = start_local_p2p_cluster(24).await?;
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Blocks 1..=3 are produced by A (the manifest bootstrap leader).
    for height in 1..=3 {
        cluster.inject_block(vec![])?;
        wait_all_at(&cluster.nodes, height, HANDOFF_TIMEOUT).await?;
    }

    // A and B observe A→B at the next anchor; follower C does not yet.
    let handoff_anchor = cluster.next_anchor_number();
    assert_eq!(
        handoff_anchor, 4,
        "test assumes 1:1 zone-height:anchor mapping"
    );
    let transition = LeadershipState::new(1, cluster.p2p_public_keys[1].clone(), handoff_anchor);
    for node in &cluster.nodes[..2] {
        assert!(node.leadership().publish(transition.clone())?);
    }

    // B produces the boundary block. A imports it live; C drops it at the transport because B is
    // not a retained leader in C's schedule, even though C observed the anchor.
    cluster.inject_block(vec![])?;
    wait_all_at(&cluster.nodes[..2], handoff_anchor, HANDOFF_TIMEOUT).await?;
    tokio::time::sleep(QUIESCENCE).await;
    assert_eq!(
        cluster.nodes[2].provider().get_block_number().await?,
        handoff_anchor - 1,
        "a follower must drop live blocks from a sender it does not know as a leader"
    );

    // C observes the transition. The schedule change starts backfill, which fetches the dropped
    // block without waiting for the inactivity probe.
    assert!(cluster.nodes[2].leadership().publish(transition)?);
    cluster.nodes[2]
        .wait_for_block_number(handoff_anchor, LIVE_PROPAGATION_TIMEOUT)
        .await?;

    // C now accepts B's live blocks.
    cluster.inject_block(vec![])?;
    wait_all_at(&cluster.nodes, handoff_anchor + 1, LIVE_PROPAGATION_TIMEOUT).await?;

    let a_producer = cluster.sequencer_signers[0].address();
    let b_producer = cluster.sequencer_signers[1].address();
    for height in 1..=handoff_anchor + 1 {
        let header = assert_same_block(&cluster.nodes, height).await?;
        let expected = if height < handoff_anchor {
            a_producer
        } else {
            b_producer
        };
        assert_eq!(
            header.beneficiary(),
            expected,
            "block {height} has the wrong producer (boundary at {handoff_anchor})"
        );
    }
    Ok(())
}

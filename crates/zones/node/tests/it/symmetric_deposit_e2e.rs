//! TIP-1196 end to end: a code from the sequencer's key ring, deposited with `depositSymmetric` on a
//! real L1, is opened by the sequencer and minted to the hidden recipient, and the batch that
//! carries the opening proves.

use std::{sync::Arc, time::Duration};

use alloy::{
    primitives::{Address, B256, U256},
    providers::Provider as _,
};
use alloy_rpc_types_eth::BlockId;
use tempo_alloy::test_utils::CallBuilderExt;
use tempo_contracts::{
    precompiles::ITIP20,
    zones::{IZoneOutbox, ZONE_OUTBOX_ADDRESS, ZONE_TOKEN_ADDRESS, ZonePortal},
};
use tempo_precompiles::PATH_USD_ADDRESS;
use zone_l1::{LocalSymmetricKeyService, SymmetricKeyService as _};
use zone_primitives::constants::zone_chain_id;
use zone_spf::{SpfConfig, TempoImport, prove_zone_batch};

use crate::{
    hardfork_settlement_e2e::batch_witness,
    utils::{DEFAULT_POLL, L1TestNode, ZoneAccount, ZoneLaunch, ZoneTestNode, poll_until},
};

const L1_TIMEOUT: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread")]
async fn test_symmetric_deposit_is_opened_minted_and_proven() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let l1 = L1TestNode::start_at_t15().await?;
    let portal_address = l1.deploy_zone().await?;
    let zone_id = ZonePortal::new(portal_address, l1.provider())
        .zoneId()
        .call()
        .await?;
    let keys = Arc::new(LocalSymmetricKeyService::from_json(
        &format!(
            r#"{{"issuanceVersion":1,"keys":[{{"version":1,"depositKey":"{}","blindingKey":"{}","expiresAt":{}}}]}}"#,
            B256::repeat_byte(0x10),
            B256::repeat_byte(0x11),
            u64::MAX,
        ),
        zone_chain_id(l1.provider().get_chain_id().await?, zone_id)?,
    )?);
    let zone = ZoneTestNode::launch(ZoneLaunch {
        symmetric_deposit_keys: Some(keys.clone()),
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    let provider = zone.provider();
    let mut from = provider.get_block_number().await? + 1;

    // The depositor asks the sequencer for a code and deposits it like any other payload.
    let sender = ZoneAccount::from_l1_and_zone(&l1, &zone, portal_address);
    l1.fund_user(sender.address(), 10_000_000).await?;
    let receipt = ITIP20::new(PATH_USD_ADDRESS, sender.l1_provider())
        .approve(portal_address, U256::MAX)
        .mined()
        .await?;
    eyre::ensure!(receipt.status(), "L1 portal approval failed");
    let recipient = Address::repeat_byte(0xbe);
    let memo = B256::repeat_byte(0x4d);
    let code = keys.issue(recipient, memo, 1, B256::ZERO)?.codes.remove(0);
    let amount = 2_000_000u128;
    let portal = ZonePortal::new(portal_address, sender.l1_provider());
    let fee = portal.calculateDepositFee().call().await?;
    let receipt = portal
        .depositSymmetric(
            PATH_USD_ADDRESS,
            amount,
            ZonePortal::SymmetricPayload {
                c0: code.c0,
                c1: code.c1,
                tag: code.tag,
            },
            sender.address(),
        )
        .mined()
        .await?;
    eyre::ensure!(receipt.status(), "depositSymmetric failed");
    zone.wait_for_balance(
        ZONE_TOKEN_ADDRESS,
        recipient,
        U256::from(amount - fee),
        L1_TIMEOUT,
    )
    .await?;

    // Prove from the block with the deposit, because an earlier one can finalize withdrawals too.
    let token = ITIP20::new(ZONE_TOKEN_ADDRESS, &provider);
    while token
        .balanceOf(recipient)
        .from(recipient)
        .block(BlockId::number(from))
        .call()
        .await?
        .is_zero()
    {
        from += 1;
    }

    // Prove through the first block that finalizes withdrawals after the deposit.
    let outbox = IZoneOutbox::new(ZONE_OUTBOX_ADDRESS, &provider);
    let finalized = outbox
        .lastBatch()
        .block(BlockId::number(from - 1))
        .call()
        .await?
        .withdrawalBatchIndex;
    let to = poll_until(
        L1_TIMEOUT,
        DEFAULT_POLL,
        "a zone block finalizes withdrawals",
        || async {
            for number in from..=provider.get_block_number().await? {
                let batch = outbox
                    .lastBatch()
                    .block(BlockId::number(number))
                    .call()
                    .await?;
                if batch.withdrawalBatchIndex != finalized {
                    return Ok(Some(number));
                }
            }
            Ok(None)
        },
    )
    .await?;
    let witness = batch_witness(&l1, &zone, portal_address, from, to).await?;
    let openings: Vec<_> = witness
        .zone_blocks
        .iter()
        .filter_map(|block| match &block.tempo_import {
            TempoImport::Full {
                symmetric_openings: Some(openings),
                ..
            } => Some(openings.iter()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(
        openings.len(),
        1,
        "one opening for the one symmetric deposit"
    );
    assert!(openings[0].opened);
    assert_eq!(
        (openings[0].recipient, openings[0].memo, openings[0].blind),
        (recipient, memo, code.blind)
    );

    let config = SpfConfig::new(zone.chain_spec());
    let output = prove_zone_batch(&config, witness.clone())?;
    let head = provider
        .get_block_by_number(to.into())
        .await?
        .ok_or_else(|| eyre::eyre!("the batch's last block is missing"))?;
    assert_eq!(output.next_zone_height, to);
    assert_eq!(output.block_transition.nextBlockHash, head.header.hash);

    // The proof needs the opening: replaying the batch without it fails.
    let mut without_openings = witness;
    for block in &mut without_openings.zone_blocks {
        if let TempoImport::Full {
            symmetric_openings: Some(openings),
            ..
        } = &mut block.tempo_import
        {
            openings.clear();
        }
    }
    assert!(prove_zone_batch(&config, without_openings).is_err());
    Ok(())
}

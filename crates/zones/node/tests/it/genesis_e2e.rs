//! TIP-1210: a Zone created at T16 settles its first batch from its canonical genesis.

use alloy_consensus::Sealable as _;
use alloy_primitives::B256;
use alloy_provider::{Provider, ProviderBuilder};
use alloy_rpc_types_eth::BlockId;
use reth_chainspec::EthChainSpec as _;
use tempo_alloy::TempoNetwork;
use tempo_contracts::zones::{
    IZoneOutbox, TEMPO_STATE_ADDRESS, TempoState, ZONE_OUTBOX_ADDRESS, ZonePortal,
};
use zone_sequencer::{BatchSubmitter, ZoneCreationProofs};
use zone_spf::{SpfConfig, prove_zone_batch};

use crate::{
    hardfork_settlement_e2e::{batch_from_output, batch_witness},
    utils::{
        DEFAULT_POLL, L1_TIMEOUT, L1TestNode, ZoneCreationConfig, ZoneGenesis, ZoneLaunch,
        ZoneTestNode, poll_until,
    },
};

/// `createZone` at T16, then Zone block 1's witness with the creation proofs, `prove_zone_batch`
/// from the canonical genesis, and `submitBatch` on the native portal.
#[tokio::test(flavor = "multi_thread")]
async fn test_t16_zone_settles_first_batch_from_canonical_genesis() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();
    let l1 = L1TestNode::start().await?;
    let factory = l1.native_zone_factory().await?;
    let (portal_address, creation_block) = l1
        .create_zone_with_admin_sequencers_and_config(
            factory,
            l1.admin_address(),
            vec![l1.dev_address()],
            1,
            ZoneCreationConfig::open(),
        )
        .await?;
    let portal = ZonePortal::new(portal_address, l1.provider());
    assert!(
        portal.genesisVerified().call().await?,
        "a Zone created from T16 is verified from creation"
    );
    let zone_id = portal.zoneId().call().await?;

    let initial_tempo_block_number = creation_block - 1;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        genesis: ZoneGenesis::L1(initial_tempo_block_number.into()),
        withdrawal_batch_interval_blocks: 2,
        dev_org: false,
        ..ZoneLaunch::from_l1(&l1, portal_address)
    })
    .await?;
    let chain_spec = zone.chain_spec();
    let l1_provider = ProviderBuilder::new_with_network::<TempoNetwork>()
        .wallet(l1.dev_signer())
        .connect_http(l1.http_url().clone())
        .erased();
    let creation_proofs =
        ZoneCreationProofs::fetch(&l1_provider, zone_id, initial_tempo_block_number).await?;
    creation_proofs.ensure_canonical_genesis(zone_id, &chain_spec, chain_spec.genesis_header())?;

    // The first batch ends at the first block that finalizes withdrawals.
    let provider = zone.provider();
    let outbox = IZoneOutbox::new(ZONE_OUTBOX_ADDRESS, &provider);
    let to = poll_until(
        L1_TIMEOUT,
        DEFAULT_POLL,
        "the Zone finalizes its first withdrawal batch",
        || async {
            for number in 1..=provider.get_block_number().await? {
                let batch = outbox
                    .lastBatch()
                    .block(BlockId::number(number))
                    .call()
                    .await?;
                if batch.withdrawalBatchIndex == 1 {
                    return Ok(Some(number));
                }
            }
            Ok(None)
        },
    )
    .await?;
    let mut witness = batch_witness(&l1, &zone, portal_address, 1, to).await?;
    let node_pool = &mut witness.tempo_state_witness.node_pool;
    node_pool.extend(creation_proofs.node_pool);
    node_pool.sort_unstable();
    node_pool.dedup();

    let output = prove_zone_batch(&SpfConfig::new(chain_spec.clone()), witness)?;
    let head = provider
        .get_block_by_number(to.into())
        .await?
        .expect("the batch's last block");
    assert_eq!(output.block_transition.prevBlockHash, B256::ZERO);
    assert_eq!(output.block_transition.nextBlockHash, head.header.hash);
    assert_eq!(
        chain_spec.genesis_header().hash_slow(),
        provider
            .get_block_by_number(0.into())
            .await?
            .expect("genesis")
            .header
            .hash
    );

    let tempo_block_number = TempoState::new(TEMPO_STATE_ADDRESS, &provider)
        .tempoBlockNumber()
        .block(BlockId::number(to))
        .call()
        .await?;
    let submitter = BatchSubmitter::with_signer_and_anchor_config(
        portal_address,
        l1_provider,
        chain_spec,
        l1.dev_signer(),
        Default::default(),
    );
    let prepared = submitter
        .prepare_batch(batch_from_output(to, tempo_block_number, &output))
        .await?;
    // The harness redirects the portal's proof call to a verifier stub, since it has no Nitro
    // attestation service.
    let settled = submitter
        .submit_batch(&prepared, None, None, zone_prover::VerifierMode::NitroV1)
        .await
        .map_err(|err| eyre::eyre!("first batch settlement: {err:?}"))?;
    assert_eq!(settled.withdrawalBatchIndex, 1);
    assert_eq!(
        portal.blockHash().call().await?,
        output.block_transition.nextBlockHash
    );
    Ok(())
}

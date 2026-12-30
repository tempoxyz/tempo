//! Tells the whole story of the TIP-1126 demo (`crates/zones/demo`) on in-process nodes, so the
//! demo can't drift from the code it shows.

use crate::utils::{
    L1_TIMEOUT, L1TestNode, ZoneLaunch, ZoneTestNode, spawn_sequencer, start_redacted_rpc_url,
};
use alloy_provider::Provider as _;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::zones::ZonePortal;
use zone_demo::{
    Demo, Endpoints,
    board::Board,
    cast::Cast,
    collect::first_view,
    state::{Phase, Place, Status},
    steps,
    story::StepId,
};

#[tokio::test(flavor = "multi_thread")]
async fn test_every_step_of_the_demo_ends_in_its_exact_numbers() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let l1 = L1TestNode::start_at(TempoHardfork::T17).await?;
    let portal = l1.deploy_zone().await?;
    let zone = ZoneTestNode::launch(ZoneLaunch {
        // The demo makes the only organisation itself.
        dev_org: false,
        ..ZoneLaunch::from_l1(&l1, portal)
    })
    .await?;
    zone.wait_for_l2_tempo_finalized(0, L1_TIMEOUT).await?;
    // Everybody may come in, as in the zone of `tempo-zone dev`.
    zone.set_access_mode(false).await?;
    let _sequencer = spawn_sequencer(&l1, &zone, portal, l1.dev_signer()).await;

    let zone_id = ZonePortal::new(portal, l1.provider())
        .zoneId()
        .call()
        .await?;
    let zone_private = start_redacted_rpc_url(
        &zone,
        zone_node::rpc::RedactedRpcConfig {
            listen_addr: ([127, 0, 0, 1], 0).into(),
            zone_id,
            chain_id: zone.provider().get_chain_id().await?,
            max_auth_token_validity: zone_node::rpc::auth::DEFAULT_MAX_AUTH_TOKEN_VALIDITY,
            max_response_size: 16 * 1024 * 1024,
            zone_portal: portal,
        },
    )
    .await?;

    let operator = l1.admin_signer();
    // The operator hands out fees to everybody else.
    l1.fund_user(l1.admin_address(), 100_000_000_000).await?;
    let demo = Demo::connect(Endpoints {
        tempo: l1.http_url().clone(),
        zone: zone.http_url().clone(),
        zone_private,
        portal,
        zone_id,
        operator: operator.clone(),
    })
    .await?;
    let board = Board::new(first_view(&Cast::new(operator)?));

    for step in StepId::ALL {
        steps::run(&demo, &board, step, async || {}).await?;
    }

    let document = board.document();
    assert_eq!(document.phase, Phase::Ready);
    for step in document.steps {
        assert_eq!(
            (step.status, step.error),
            (Status::Done, None),
            "{}",
            step.title
        );
        assert!(!step.checks.is_empty(), "{} compares nothing", step.title);
    }
    // For these steps alone, the page says that nothing happens in the private zone.
    let events = board.events();
    let silent = StepId::ALL.into_iter().filter(|step| {
        !events
            .iter()
            .any(|event| event.step == *step && event.place == Place::Zone)
    });
    assert_eq!(
        silent.collect::<Vec<_>>(),
        [StepId::Block, StepId::Reconcile]
    );
    Ok(())
}

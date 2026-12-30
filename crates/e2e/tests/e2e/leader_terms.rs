//! Round-robin leader terms used by benchmark networks.

use std::time::Duration;

use commonware_macros::test_traced;
use commonware_p2p::simulated::Link;
use commonware_runtime::{
    Runner as _,
    deterministic::{Config, Runner},
};
use commonware_utils::NZU32;
use futures::future::join_all;
use reth_ethereum::provider::BlockReader as _;
use tempo_consensus::LeaderTerms;
use tempo_primitives::TempoHeader;

use tempo_e2e::{Setup, metrics::wait_for_height, setup_validators};

/// Runs `setup` until every validator reaches `height` and returns the headers from height 1.
fn finalized_headers(setup: Setup, height: u64) -> Vec<TempoHeader> {
    let cfg = Config::default()
        .with_seed(setup.seed)
        .with_timeout(Some(Duration::from_secs(120)));

    Runner::from(cfg).start(|mut context| async move {
        let (mut nodes, _execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(nodes.iter_mut().map(|node| node.start(&context))).await;
        join_all(
            nodes
                .iter()
                .map(|node| wait_for_height(&context, node, height)),
        )
        .await;

        let provider = nodes[0].execution_provider();
        (1..=height)
            .map(|height| provider.block_by_number(height).unwrap().unwrap().header)
            .collect()
    })
}

fn setup(length: u32) -> Setup {
    Setup::new()
        .how_many_signers(4)
        .epoch_length(100)
        .linkage(Link {
            latency: Duration::from_millis(80),
            jitter: Duration::from_millis(5),
            success_rate: commonware_utils::probability!(1.0),
        })
        .leader_terms(LeaderTerms {
            length: NZU32!(length),
            optimistic_views: 4,
        })
}

#[track_caller]
fn assert_leaders_follow_terms(headers: &[TempoHeader], length: u64) {
    let contexts: Vec<_> = headers
        .iter()
        .map(|header| header.consensus_context.unwrap())
        .collect();
    // Every view produced a block, so no term was cut short.
    for (index, context) in contexts.iter().enumerate() {
        assert_eq!(context.view, index as u64 + 1);
    }
    for pair in contexts.windows(2) {
        let same_term = (pair[0].view - 1) / length == (pair[1].view - 1) / length;
        assert_eq!(pair[0].proposer == pair[1].proposer, same_term);
    }
}

#[test_traced]
fn leader_keeps_its_term_of_20_views() {
    let _ = tempo_eyre::install();
    assert_leaders_follow_terms(&finalized_headers(setup(20), 50), 20);
}

#[test_traced]
fn leader_rotates_every_view_with_a_term_of_1() {
    let _ = tempo_eyre::install();
    assert_leaders_follow_terms(&finalized_headers(setup(1), 10), 1);
}

#[test_traced]
fn terms_continue_across_epochs() {
    let _ = tempo_eyre::install();
    let headers = finalized_headers(setup(20).epoch_length(30), 65);
    assert_eq!(headers[64].consensus_context.unwrap().epoch, 2);
}

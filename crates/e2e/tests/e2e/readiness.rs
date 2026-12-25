//! Tests for the readiness check behind `/readyz`.

use std::time::{Duration, Instant};

use commonware_macros::test_traced;
use commonware_runtime::{
    Clock, Runner as _,
    deterministic::{self, Context, Runner},
};
use futures::future::join_all;
use tempo_consensus::{
    feed::FeedStateHandle,
    readiness::{NotReady, Readiness},
};
use tempo_e2e::{Setup, metrics::wait_for_height, setup_validators, testing_node::TestingNode};

/// Simulated time within which a running validator must become ready.
const READY_TIMEOUT: Duration = Duration::from_secs(120);

fn readiness(node: &TestingNode<Context>, requires_progress: bool) -> Readiness {
    Readiness {
        execution_node: node.execution().clone().into(),
        feed_state: node.feed_state.clone(),
        requires_progress,
        started_at: Instant::now(),
    }
}

async fn wait_until_ready(context: &Context, readiness: &Readiness) {
    let deadline = context.current() + READY_TIMEOUT;
    while let Err(reason) = readiness.check() {
        assert!(context.current() < deadline, "not ready in time: {reason}");
        context.sleep(Duration::from_millis(100)).await;
    }
}

#[test_traced]
fn restarted_validator_is_ready_only_after_new_progress() {
    let _ = tempo_eyre::install();

    let setup = Setup::new().how_many_signers(3).epoch_length(100);
    let cfg = deterministic::Config::default().with_seed(setup.seed);

    Runner::from(cfg).start(|mut context| async move {
        let (mut validators, _execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|node| node.start(&context))).await;
        wait_for_height(&context, &validators[0], 15).await;
        for validator in &validators {
            wait_until_ready(&context, &readiness(validator, true)).await;
        }

        // Three validators cannot finalize with one missing, so this halts the chain.
        validators[0].stop().await;
        context.sleep(Duration::from_secs(5)).await;
        let halted_at = validators[1].feed_state.finalized_heights().unwrap().latest;
        assert_eq!(readiness(&validators[1], true).check(), Ok(()));

        // The feed state does not outlive the process in production.
        validators[1].stop().await;
        let feed_state = FeedStateHandle::new();
        validators[1].feed_state = feed_state.clone();
        validators[1].execution_config.feed_state = Some(feed_state);
        validators[1].start(&context).await;
        assert_eq!(
            readiness(&validators[1], true).check(),
            Err(NotReady::NoFinalizedTip)
        );

        // The chain is still halted: only a node that needs no progress becomes ready, once it
        // has waited long enough for a new block.
        let mut follower = readiness(&validators[1], false);
        follower.started_at -= Duration::from_secs(30);
        wait_until_ready(&context, &follower).await;
        assert_eq!(
            readiness(&validators[1], false).check(),
            Err(NotReady::NoNewBlock)
        );
        let target = halted_at + 10;
        assert!(matches!(
            readiness(&validators[1], true).check(),
            Err(NotReady::NoProgress { target: actual, .. }) if actual == target
        ));

        validators[0].start(&context).await;
        wait_until_ready(&context, &readiness(&validators[1], true)).await;
        assert!(validators[1].feed_state.finalized_heights().unwrap().latest >= target);
    });
}

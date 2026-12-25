//! Tests for the readiness check behind `/readyz`.

use std::time::Duration;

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
use tempo_e2e::{Setup, setup_validators, testing_node::TestingNode};

/// Simulated time within which a running node must reach an expected status.
const STATUS_TIMEOUT: Duration = Duration::from_secs(120);

/// Status of a validator that passes every check before the one for peers, which the simulated
/// network never passes because it does not export the metrics of the real one.
const JOINED: Result<(), NotReady> = Err(NotReady::NotEnoughPeers {
    connected: 0,
    required: 2,
});

fn readiness(node: &TestingNode<Context>, is_validator: bool) -> Readiness {
    Readiness::new(
        node.execution().clone().into(),
        node.feed_state.clone(),
        is_validator,
    )
}

async fn wait_for_status(context: &Context, readiness: &Readiness, expected: Result<(), NotReady>) {
    let deadline = context.current() + STATUS_TIMEOUT;
    loop {
        let status = readiness.check(context);
        if status == expected {
            return;
        }
        assert!(context.current() < deadline, "stuck at {status:?}");
        context.sleep(Duration::from_millis(100)).await;
    }
}

#[test_traced]
fn restarted_node_is_ready_only_after_hearing_from_the_network() {
    let _ = tempo_eyre::install();

    let setup = Setup::new().how_many_signers(3).epoch_length(100);
    let cfg = deterministic::Config::default().with_seed(setup.seed);

    Runner::from(cfg).start(|mut context| async move {
        let (mut validators, _execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|node| node.start(&context))).await;
        for validator in &validators {
            wait_for_status(&context, &readiness(validator, true), JOINED).await;
        }

        // Three validators cannot finalize with one missing, so this halts the chain.
        validators[0].stop().await;
        context.sleep(Duration::from_secs(5)).await;
        let halted_at = validators[1].feed_state.observed_tip().unwrap().latest;

        // The feed state does not outlive the process in production.
        validators[1].stop().await;
        let feed_state = FeedStateHandle::new();
        validators[1].feed_state = feed_state.clone();
        validators[1].execution_config.feed_state = Some(feed_state);
        validators[1].start(&context).await;
        let validator = readiness(&validators[1], true);
        let follower = readiness(&validators[1], false);
        assert_eq!(validator.check(&context), Err(NotReady::NoFinalizedTip));

        // The chain is still halted, so the node only knows the tip it stored.
        wait_for_status(&context, &follower, Err(NotReady::UnconfirmedTip)).await;
        assert!(matches!(
            validator.check(&context),
            Err(NotReady::NoProgress { target, .. }) if target == halted_at + 10
        ));

        validators[0].start(&context).await;
        wait_for_status(&context, &follower, Ok(())).await;
        wait_for_status(&context, &validator, JOINED).await;
    });
}

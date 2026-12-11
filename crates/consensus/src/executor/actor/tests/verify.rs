//! Scenario tests for block-validation requests: latency-critical
//! new-payload probes whose responses consensus is waiting on to vote.

use std::time::Duration;

use alloy_rpc_types_engine::PayloadStatusEnum;
use commonware_macros::test_traced;
use commonware_runtime::{Runner as _, deterministic};
use futures::future::Either;

use crate::executor::ingress::Verified;

use super::harness::{
    FakeExecution, GENESIS, Harness, HarnessOptions, built_payload, make_block, round,
};

#[test_traced]
fn valid_block_resolves_with_a_duration() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let verdict = h
            .verify(round(1), b1.clone())
            .await
            .expect("verification should complete");
        assert!(
            verdict.is_some_and(|valid| matches!(valid.verified, Verified::Executed(_))),
            "a valid block resolves with its duration"
        );
        assert_eq!(h.execution.new_payloads(), vec![b1.digest()]);
    });
}

#[test_traced]
fn a_verdict_reached_through_ancestors_reports_no_latency() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);
        // Keep independent HEAD convergence out of the engine calls.
        drop(h.build(round(3), GENESIS));
        let parent = make_block(1, 1, GENESIS);
        let candidate = make_block(2, 2, parent.digest());
        let (parent_digest, candidate_digest) = (parent.digest(), candidate.digest());
        h.execution
            .script_new_payload(candidate_digest, Ok(PayloadStatusEnum::Syncing));
        h.execution
            .script_new_payload(candidate_digest, Ok(PayloadStatusEnum::Valid));
        h.execution
            .script_new_payload(parent_digest, Ok(PayloadStatusEnum::Valid));
        let mut verify = Box::pin(h.verify(round(2), candidate));
        assert!(futures::poll!(&mut verify).is_pending());
        h.wait_until(|| {
            h.marshal
                .fulfill_subscription(parent_digest, parent.clone())
        })
        .await;
        let valid = verify
            .await
            .unwrap()
            .expect("the candidate is valid once its parent is delivered");
        assert!(
            matches!(
                valid.verified,
                Verified::CaughtUp {
                    ancestors: 1,
                    probes: 2,
                    ..
                }
            ),
            "the parent's delivery may execute the buffered candidate, so the walk is not its latency: {valid:?}"
        );
        assert_eq!(valid.validation_latency(), None);
        assert!(
            h.metrics()
                .lines()
                .any(|line| line == "executor_verifications_caught_up_total 1"),
            "the skipped sample is counted"
        );
        assert_eq!(
            h.execution.new_payloads(),
            vec![candidate_digest, parent_digest, candidate_digest]
        );
    });
}

#[test_traced]
fn a_target_another_walk_delivered_reports_no_latency() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);
        // Keep independent HEAD convergence out of the engine calls.
        drop(h.build(round(3), GENESIS));
        let parent = make_block(1, 1, GENESIS);
        let candidate = make_block(2, 2, parent.digest());
        let (parent_digest, candidate_digest) = (parent.digest(), candidate.digest());
        h.execution
            .script_new_payload(candidate_digest, Ok(PayloadStatusEnum::Syncing));
        h.execution
            .script_new_payload(candidate_digest, Ok(PayloadStatusEnum::Valid));
        h.execution
            .script_new_payload(parent_digest, Ok(PayloadStatusEnum::Valid));
        h.execution
            .script_new_payload(parent_digest, Ok(PayloadStatusEnum::Valid));
        let mut verify = Box::pin(h.verify(round(2), candidate));
        assert!(futures::poll!(&mut verify).is_pending());
        h.wait_until(|| {
            h.marshal
                .fulfill_subscription(parent_digest, parent.clone())
        })
        .await;
        verify
            .await
            .unwrap()
            .expect("the candidate is valid once its parent is delivered");

        // The candidate's walk already delivered the parent, so the parent's
        // own first probe answers from a block the engine executed earlier.
        let valid = h
            .verify(round(1), parent)
            .await
            .unwrap()
            .expect("the delivered parent is valid");
        assert!(
            matches!(valid.verified, Verified::AlreadyDelivered(_)),
            "a probe of a block another walk delivered does not time its execution: {valid:?}"
        );
        assert_eq!(valid.validation_latency(), None);
        let metrics = h.metrics();
        for line in [
            "executor_verifications_caught_up_total 1",
            "executor_verifications_already_delivered_total 1",
        ] {
            assert!(
                metrics.lines().any(|l| l == line),
                "each skipped sample is counted by reason: {line}"
            );
        }
        assert_eq!(
            h.execution.new_payloads(),
            vec![
                candidate_digest,
                parent_digest,
                candidate_digest,
                parent_digest
            ]
        );
    });
}

#[test_traced]
fn verification_selects_only_its_parent_even_when_the_candidate_is_invalid() {
    for status in [
        PayloadStatusEnum::Valid,
        PayloadStatusEnum::Invalid {
            validation_error: "bad state root".into(),
        },
    ] {
        deterministic::Runner::default().start(|context| async move {
            let h = Harness::start_at_genesis(&context);
            let parent = make_block(1, 1, GENESIS);
            let parent_digest = parent.digest();
            h.verify(round(1), parent).await.unwrap().unwrap();
            assert_eq!(h.execution.head(), GENESIS);

            let candidate = make_block(2, 2, parent_digest);
            let candidate_digest = candidate.digest();
            let is_valid = status.is_valid();
            h.execution.script_new_payload(candidate_digest, Ok(status));
            let verdict = h.verify(round(2), candidate).await.unwrap();
            assert_eq!(verdict.is_some(), is_valid);
            h.wait_until(|| h.execution.head() == parent_digest).await;
            assert!(
                h.execution
                    .fcus()
                    .iter()
                    .all(|(head, _, _)| *head != candidate_digest),
                "the candidate must never become head through its own verification",
            );

            // The target survives verification completion. A delayed build
            // from an older round runs, then convergence restores the parent.
            h.execution
                .script_built_payload(built_payload(&make_block(1, 1, GENESIS)));
            h.build(round(1), GENESIS)
                .await
                .expect("older build should still run");
            h.wait_until(|| h.execution.head() == parent_digest).await;
        });
    }
}

#[test_traced]
fn older_verification_completion_does_not_restore_its_parent_target() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);
        let parent = make_block(1, 1, GENESIS);
        let parent_digest = parent.digest();
        h.verify(round(1), parent).await.unwrap().unwrap();
        let candidate = make_block(2, 2, parent_digest);
        let candidate_digest = candidate.digest();
        let release = h
            .execution
            .script_delayed_new_payload(candidate_digest, Ok(PayloadStatusEnum::Valid));
        let verify = Box::pin(h.verify(round(2), candidate));
        let started =
            Box::pin(h.wait_until(|| h.execution.new_payloads().contains(&candidate_digest)));
        let verify = match futures::future::select(verify, started).await {
            Either::Left(_) => panic!("verification must remain gated"),
            Either::Right(((), verify)) => verify,
        };

        // A higher round after nullifications builds on the older ancestor.
        // Record it while the older verification is still in flight.
        let proposal = make_block(3, 1, GENESIS);
        h.execution.script_built_payload(built_payload(&proposal));
        let build = h.build(round(3), GENESIS);
        h.run_for(Duration::from_millis(10)).await;
        release
            .send(())
            .expect("verification should still be gated");
        assert!(
            verify.await.unwrap().is_some(),
            "the newer build does not displace the in-flight verification"
        );
        build.await.expect("newer build should complete on genesis");
        assert_eq!(h.execution.head(), GENESIS);
        assert!(
            h.execution
                .fcus()
                .iter()
                .all(|(head, _, _)| *head != candidate_digest)
        );
    });
}

#[test_traced]
fn canceled_verification_keeps_its_parent_convergence_target() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);
        let parent = make_block(1, 1, GENESIS);
        let parent_digest = parent.digest();
        h.verify(round(1), parent).await.unwrap().unwrap();
        let release_parent = h
            .execution
            .script_delayed_new_payload(parent_digest, Ok(PayloadStatusEnum::Valid));
        let candidate = make_block(2, 2, parent_digest);
        let candidate_digest = candidate.digest();
        let release = h
            .execution
            .script_delayed_new_payload(candidate_digest, Ok(PayloadStatusEnum::Valid));
        let verify = Box::pin(h.verify(round(2), candidate));
        let started =
            Box::pin(h.wait_until(|| h.execution.new_payloads().contains(&candidate_digest)));
        let verify = match futures::future::select(verify, started).await {
            Either::Left(_) => panic!("verification must remain gated"),
            Either::Right(((), verify)) => verify,
        };
        drop(verify);
        h.run_for(Duration::from_millis(10)).await;
        assert_eq!(
            h.execution.new_payloads(),
            vec![parent_digest, candidate_digest]
        );
        release
            .send(())
            .expect("delivery must still be waiting for the EL");

        // The first verification did not select this block as HEAD. Its
        // execution status was not retained, so convergence re-probes it
        // through the EL lookup and waits for VALID before forkchoice.
        h.wait_until(|| h.execution.new_payloads().len() == 3).await;
        assert_eq!(
            h.execution.new_payloads(),
            vec![parent_digest, candidate_digest, parent_digest]
        );
        assert_eq!(h.execution.head(), GENESIS);
        release_parent.send(()).unwrap();
        h.wait_until(|| h.execution.head() == parent_digest).await;
        assert!(h.marshal.subscribe_log().is_empty());
        assert!(
            h.execution
                .fcus()
                .iter()
                .all(|(head, _, _)| *head != candidate_digest)
        );
    });
}

#[test_traced]
fn invalid_block_resolves_with_a_rejection() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        h.execution.script_new_payload(
            b1.digest(),
            Ok(PayloadStatusEnum::Invalid {
                validation_error: "bad state root".into(),
            }),
        );

        let verdict = h
            .verify(round(1), b1)
            .await
            .expect("verification should complete");
        assert!(
            verdict.is_none(),
            "consensus treats the None verdict as a rejected proposal",
        );
    });
}

#[test_traced]
fn unknown_parent_keeps_verification_pending() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        // b2's parent b1 was never seen. SYNCING keeps the candidate pending
        // and requests its parent's body.
        let b1 = make_block(1, 1, GENESIS);
        let b2 = make_block(2, 2, b1.digest());
        let mut verify = Box::pin(h.verify(round(2), b2.clone()));
        assert!(futures::poll!(&mut verify).is_pending());
        h.wait_until(|| h.marshal.open_subscriptions() == vec![(b1.digest(), round(1))])
            .await;
        assert!(futures::poll!(&mut verify).is_pending());

        assert_eq!(
            h.execution.new_payloads(),
            vec![b2.digest()],
            "the candidate is probed before fetching its parent",
        );
        assert_eq!(h.execution.head(), GENESIS);
    });
}

#[test_traced]
fn syncing_at_the_finalized_tip_waits_for_finalization_delivery() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let b2 = make_block(2, 2, b1.digest());
        let (d1, d2) = (b1.digest(), b2.digest());

        // The network tip names b1 and marshal will deliver it imminently;
        // SYNCING keeps verification pending until that delivery.
        h.deliver_tip(round(1), 1, d1);

        let verify = h.verify(round(2), b2.clone());
        futures::pin_mut!(verify);
        let sleep = h.run_for(Duration::from_millis(500));
        futures::pin_mut!(sleep);
        let verify = match futures::future::select(verify, sleep).await {
            Either::Left((verdict, _)) => {
                panic!("verification resolved before the parent was delivered: {verdict:?}")
            }
            Either::Right(((), verify)) => verify,
        };
        assert_eq!(h.execution.new_payloads(), vec![d2]);
        assert!(
            h.marshal.subscribe_log().is_empty(),
            "finalization supplies the parent"
        );

        // The finalized parent arrives; its delivery wakes the candidate retry.
        h.deliver_finalized(b1)
            .await
            .expect("finalized block should be acknowledged");
        let verdict = verify.await.expect("verification should complete");
        assert!(verdict.is_some(), "the deferred block validates cleanly");
        assert_eq!(h.execution.new_payloads(), vec![d2, d1, d2]);
    });
}

#[test_traced]
fn syncing_ancestor_at_the_finalized_tip_waits_for_finalization_delivery() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);
        let ancestor = make_block(1, 1, GENESIS);
        let target = make_block(2, 2, ancestor.digest());
        let (a, t) = (ancestor.digest(), target.digest());
        h.marshal.add_block(ancestor.clone());
        let release = h
            .execution
            .script_delayed_new_payload(a, Ok(PayloadStatusEnum::Syncing));
        h.execution
            .script_new_payload(a, Ok(PayloadStatusEnum::Valid));
        let mut verify = Box::pin(h.verify(round(3), target));
        assert!(futures::poll!(&mut verify).is_pending());
        h.wait_until(|| h.execution.new_payloads() == vec![t, a])
            .await;

        h.deliver_tip(round(1), 1, a);
        h.run_for(Duration::from_millis(10)).await;
        release.send(()).unwrap();
        h.run_for(Duration::from_millis(10)).await;
        assert!(futures::poll!(&mut verify).is_pending());
        // Do not retry the target until finalization delivers the ancestor.
        assert_eq!(h.execution.new_payloads(), vec![t, a]);

        h.deliver_finalized(ancestor).await.unwrap();
        assert!(verify.await.unwrap().is_some());
        assert_eq!(h.execution.new_payloads(), vec![t, a, a, t]);
    });
}

#[test_traced]
fn historical_verification_is_abandoned_without_execution() {
    for execution_ahead in [false, true] {
        deterministic::Runner::default().start(|context| async move {
            let b1 = make_block(1, 1, GENESIS);
            let b2 = make_block(2, 2, b1.digest());
            let b3 = make_block(3, 3, b2.digest());
            let b4 = make_block(4, 4, b3.digest());
            let execution = FakeExecution::new();
            if execution_ahead {
                for block in [&b1, &b2, &b3, &b4] {
                    execution.seed_canonical_block(block);
                }
                execution.set_finalized(4, b4.digest());
            }
            let h = Harness::builder()
                .execution(execution)
                .harness_options(HarnessOptions {
                    finalized_floor: if execution_ahead { 1 } else { 0 },
                    finalized_tip: (round(3), 3, b3.digest()),
                    ..Default::default()
                })
                .start(&context);

            // Both canonical and conflicting historical targets are dropped,
            // even when their request round is newer than network finality.
            for target in [b2, make_block(4, 2, b1.digest())] {
                assert!(h.verify(round(5), target).await.is_err());
            }
            assert!(h.execution.new_payloads().is_empty());
            assert!(h.marshal.subscribe_log().is_empty());
        });
    }
}

#[test_traced]
fn verification_of_the_finalized_tip_waits_for_its_execution() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);
        let b1 = make_block(1, 1, GENESIS);
        let b2 = make_block(2, 2, b1.digest());
        let digest = b2.digest();
        h.deliver_tip(round(2), 2, digest);
        let mut verify = Box::pin(h.verify(round(3), b2.clone()));
        assert!(futures::poll!(&mut verify).is_pending());
        h.wait_until(|| h.execution.new_payloads() == vec![digest])
            .await;
        h.run_for(Duration::from_millis(10)).await;
        assert!(futures::poll!(&mut verify).is_pending());
        assert!(h.marshal.subscribe_log().is_empty());
        h.deliver_finalized(b1).await.unwrap();
        assert!(futures::poll!(&mut verify).is_pending());
        h.deliver_finalized(b2).await.unwrap();
        assert!(verify.await.unwrap().is_some());
    });
}

#[test_traced]
fn verification_abandons_a_digest_conflict_at_the_finalized_height() {
    for status in [PayloadStatusEnum::Valid, PayloadStatusEnum::Syncing] {
        for height in [1, 2] {
            let status = status.clone();
            deterministic::Runner::default().start(|context| async move {
                let mut h = Harness::start_at_genesis(&context);
                let finalized = make_block(1, 1, GENESIS);
                let other = make_block(2, 1, GENESIS);
                h.execution.add_body(other.clone());
                let candidate = if height == 1 {
                    other.clone()
                } else {
                    make_block(3, 2, other.digest())
                };
                h.deliver_tip(round(1), 1, finalized.digest());
                h.execution
                    .script_new_payload(candidate.digest(), Ok(status));
                assert!(h.verify(round(4), candidate).await.is_err());
                assert!(h.marshal.subscribe_log().is_empty());
            });
        }
    }
}

#[test_traced]
fn finality_overtaking_an_in_flight_target_abandons_verification() {
    for status in [
        PayloadStatusEnum::Valid,
        PayloadStatusEnum::Syncing,
        PayloadStatusEnum::Invalid {
            validation_error: "rejected before finality advanced".into(),
        },
        PayloadStatusEnum::Accepted,
    ] {
        deterministic::Runner::default().start(|context| async move {
            let mut h = Harness::start_at_genesis(&context);
            let b1 = make_block(1, 1, GENESIS);
            let b2 = make_block(2, 2, b1.digest());
            let (d1, d2) = (b1.digest(), b2.digest());
            let release = h.execution.script_delayed_new_payload(d1, Ok(status));
            h.execution
                .script_new_payload(d1, Ok(PayloadStatusEnum::Valid));
            let mut verify = Box::pin(h.verify(round(3), b1.clone()));
            assert!(futures::poll!(&mut verify).is_pending());
            h.wait_until(|| h.execution.new_payloads() == vec![d1])
                .await;

            h.deliver_tip(round(2), 2, d2);
            // Drop the request before its in-flight engine response arrives.
            assert!(verify.await.is_err());
            release.send(()).unwrap();
            h.run_for(Duration::from_millis(10)).await;
            assert_eq!(h.execution.new_payloads(), vec![d1]);

            // Ignoring the old response must leave finalization able to progress.
            h.deliver_finalized(b1).await.unwrap();
            h.deliver_finalized(b2).await.unwrap();
            assert_eq!(h.execution.new_payloads(), vec![d1, d1, d2]);
        });
    }
}

#[test_traced]
fn accepted_payload_status_fails_the_validation() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        h.execution
            .script_new_payload(b1.digest(), Ok(PayloadStatusEnum::Accepted));
        h.execution
            .script_new_payload(b1.digest(), Ok(PayloadStatusEnum::Valid));
        let _ = h
            .verify(round(1), b1)
            .await
            .expect_err("ACCEPTED means the block was not actually executed");

        // The failure is not fatal: the actor keeps serving requests.
        let b1_again = make_block(1, 1, GENESIS);
        let verdict = h
            .verify(round(1), b1_again)
            .await
            .expect("verification should complete");
        assert!(verdict.is_some());
    });
}

#[test_traced]
fn new_payload_engine_error_is_fatal() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        // The engine call itself failed, not the block: the execution layer
        // runs in-process, so this means its engine task died or its
        // database is failing. Nothing later can succeed.
        let b1 = make_block(1, 1, GENESIS);
        h.execution
            .script_new_payload(b1.digest(), Err("engine task stopped"));
        let _ = h
            .verify(round(1), b1)
            .await
            .expect_err("a failed new-payload call must not produce a verdict");
        h.actor
            .await
            .expect("actor should shut down cleanly on a failed new-payload call");
    });
}

#[test_traced]
fn queued_verifications_from_different_rounds_both_complete() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let b2a = make_block(2, 2, b1.digest());
        let b2b = make_block(3, 2, b1.digest());
        let (d1, d2a, d2b) = (b1.digest(), b2a.digest(), b2b.digest());

        // Keep the engine slot occupied so both requests queue before
        // either verification starts.
        let release = h
            .execution
            .script_delayed_new_payload(d1, Ok(PayloadStatusEnum::Valid));
        h.deliver_tip(round(1), 1, d1);
        let finalized = h.deliver_finalized(b1);
        h.wait_until(|| h.execution.new_payloads() == vec![d1])
            .await;

        let mut older = Box::pin(h.verify(round(2), b2a));
        let mut newer = Box::pin(h.verify(round(3), b2b));
        assert!(futures::poll!(&mut older).is_pending());
        assert!(futures::poll!(&mut newer).is_pending());
        h.run_for(Duration::from_millis(50)).await;
        assert!(futures::poll!(&mut older).is_pending());
        assert!(futures::poll!(&mut newer).is_pending());
        assert_eq!(h.execution.new_payloads(), vec![d1]);

        release.send(()).unwrap();
        finalized
            .await
            .expect("finalized block should be acknowledged");
        assert!(newer.await.unwrap().is_some());
        assert!(older.await.unwrap().is_some());
        assert_eq!(
            h.execution.new_payloads(),
            vec![d1, d2b, d2a],
            "the newest round probes first, then the older one",
        );
    });
}
#[test_traced]
fn equivocating_candidates_for_the_same_round_both_complete() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let b2a = make_block(2, 2, b1.digest());
        let b2b = make_block(3, 2, b1.digest());
        let (d1, d2a, d2b) = (b1.digest(), b2a.digest(), b2b.digest());

        // Keep the engine slot occupied so both requests queue before
        // either verification starts.
        let release = h
            .execution
            .script_delayed_new_payload(d1, Ok(PayloadStatusEnum::Valid));
        h.deliver_tip(round(1), 1, d1);
        let finalized = h.deliver_finalized(b1);
        h.wait_until(|| h.execution.new_payloads() == vec![d1])
            .await;

        // Two candidates for one round: the second must not cancel the first.
        let mut first = Box::pin(h.verify(round(2), b2a));
        let mut second = Box::pin(h.verify(round(2), b2b));
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        h.run_for(Duration::from_millis(50)).await;
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());

        release.send(()).unwrap();
        finalized
            .await
            .expect("finalized block should be acknowledged");
        assert!(first.await.unwrap().is_some());
        assert!(second.await.unwrap().is_some());
        let mut probed = h.execution.new_payloads();
        probed.sort();
        let mut expected = vec![d1, d2a, d2b];
        expected.sort();
        assert_eq!(probed, expected);
    });
}

#[test_traced]
fn requests_for_the_same_round_and_candidate_both_receive_the_verdict() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();

        // Hold the probe so the second request arrives while the first one
        // is in flight.
        let release = h
            .execution
            .script_delayed_new_payload(d1, Ok(PayloadStatusEnum::Valid));
        let mut first = Box::pin(h.verify(round(1), b1.clone()));
        assert!(futures::poll!(&mut first).is_pending());
        h.wait_until(|| h.execution.new_payloads() == vec![d1])
            .await;
        let mut second = Box::pin(h.verify(round(1), b1));
        assert!(futures::poll!(&mut second).is_pending());
        h.run_for(Duration::from_millis(50)).await;
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());

        release.send(()).unwrap();
        assert!(first.await.unwrap().is_some());
        assert!(second.await.unwrap().is_some());
        assert_eq!(
            h.execution.new_payloads(),
            vec![d1],
            "the candidate is probed once for both requesters",
        );
    });
}

#[test_traced]
fn a_later_build_waits_for_canceled_verification_delivery() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();

        // Start validation, then abandon it while newPayload is held open
        // (consensus moved on from the view). Dropping the future drops the
        // response receiver.
        let release_validation = h
            .execution
            .script_delayed_new_payload(d1, Ok(PayloadStatusEnum::Valid));
        h.execution
            .script_new_payload(d1, Ok(PayloadStatusEnum::Valid));
        let verify = Box::pin(h.verify(round(1), b1.clone()));
        let sleep = Box::pin(h.run_for(Duration::from_millis(1)));
        let verify = match futures::future::select(verify, sleep).await {
            Either::Left(_) => panic!("verification resolved before it could be abandoned"),
            Either::Right(((), verify)) => verify,
        };
        h.wait_until(|| h.execution.new_payloads() == vec![d1])
            .await;
        assert_eq!(h.execution.new_payloads(), vec![d1]);
        drop(verify);
        h.run_for(Duration::from_millis(50)).await;

        // A later build waits for the EL response, then looks up its parent.
        let proposal = make_block(2, 2, d1);
        h.execution.script_built_payload(built_payload(&proposal));
        let build = h.build(round(2), d1);
        h.run_for(Duration::from_millis(10)).await;
        assert_eq!(h.execution.new_payloads(), vec![d1]);
        assert!(h.marshal.subscribe_log().is_empty());
        release_validation
            .send(())
            .expect("delivery must still be waiting for the EL");
        build.await.expect("build should complete");
        h.wait_until(|| h.execution.head() == d1).await;
        assert_eq!(h.execution.new_payloads(), vec![d1, d1]);
        assert!(h.marshal.subscribe_log().is_empty());
    });
}

#[test_traced]
fn verifications_at_or_below_the_finalized_round_are_dropped() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);

        // Both candidates wait for their missing parents. Finality then
        // passes the older one's round:
        // its request is dropped and its fetch released; the newer one's
        // missing parent stays above finality, so it keeps waiting.
        let parent_a = make_block(1, 1, GENESIS);
        let candidate_a = make_block(2, 2, parent_a.digest());
        let finalized = make_block(2, 1, GENESIS);
        let parent_b = make_block(3, 2, finalized.digest());
        let candidate_b = make_block(4, 3, parent_b.digest());
        let (pa, pb) = (parent_a.digest(), parent_b.digest());
        let mut verify_a = Box::pin(h.verify(round(2), candidate_a));
        let mut verify_b = Box::pin(h.verify(round(4), candidate_b));
        assert!(futures::poll!(&mut verify_a).is_pending());
        assert!(futures::poll!(&mut verify_b).is_pending());
        h.wait_until(|| h.marshal.open_subscriptions() == vec![(pa, round(1)), (pb, round(3))])
            .await;

        h.deliver_tip(round(2), 1, finalized.digest());
        let _ = verify_a
            .await
            .expect_err("a verification at the finalized round is dropped");
        h.wait_until(|| h.marshal.open_subscriptions() == vec![(pb, round(3))])
            .await;
        assert!(futures::poll!(&mut verify_b).is_pending());
    });
}

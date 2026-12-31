//! Scenario tests for notarized-chain convergence: the executor drives the
//! execution layer's head onto the parent selected by consensus requests,
//! fetching missing bodies from the marshal actor, and never runs ahead of
//! the finalization pipeline.

use std::time::Duration;

use alloy_rpc_types_engine::{ForkchoiceState, PayloadStatusEnum};
use commonware_macros::test_traced;
use commonware_runtime::{Runner as _, deterministic};

use super::harness::{
    ForkchoiceStateExt as _, GENESIS, Harness, STARTUP_FCU, built_payload, make_block, round,
};

#[test_traced]
fn consensus_parent_converges_without_a_verification_or_build() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);
        let parent = make_block(1, 1, GENESIS);
        let digest = parent.digest();
        h.marshal.add_block(parent);

        // A rejected header never reaches verify_block, but its consensus
        // context still selects the parent that the EL should converge onto.
        h.mailbox
            .report_pending_head(round(2), (round(1).view(), digest))
            .unwrap();
        h.wait_until(|| h.execution.head() == digest).await;
        assert_eq!(h.execution.new_payloads(), vec![digest]);
        assert_eq!(
            h.execution.fcus(),
            vec![STARTUP_FCU, (digest, GENESIS, false)]
        );

        // A late report from an older verification must not move the head back.
        h.mailbox
            .report_pending_head(round(1), (round(0).view(), GENESIS))
            .unwrap();
        h.run_for(Duration::from_millis(10)).await;
        assert_eq!(h.execution.head(), digest);
        assert_eq!(h.execution.fcus().len(), 2);
    });
}

#[test_traced]
fn build_converges_onto_its_verified_parent() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();

        // Verification delivers the body to the EL; the later build request
        // retrieves it there, selects it as the convergence target and builds on it.
        h.verify(round(1), b1)
            .await
            .expect("verification should complete")
            .expect("block should be valid");
        let proposal = make_block(2, 2, d1);
        h.execution.script_built_payload(built_payload(&proposal));
        h.build(round(2), d1).await.expect("build should complete");

        assert_eq!(h.execution.head(), d1);
        assert_eq!(
            h.execution.fcus().last(),
            Some(&(d1, GENESIS, true)),
            "convergence must move the head without touching the finalized tip",
        );
        assert!(
            h.marshal.subscribe_log().is_empty(),
            "the body is available from the EL; no marshal fetch is needed",
        );
    });
}

#[test_traced]
fn an_in_flight_valid_target_can_prove_ancestry_to_the_new_finalized_tip() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);
        let finalized = make_block(1, 1, GENESIS);
        let target = make_block(2, 2, finalized.digest());
        let (f, t) = (finalized.digest(), target.digest());
        h.verify(round(1), finalized.clone())
            .await
            .unwrap()
            .unwrap();
        h.execution.add_body(target);
        let release_old = h
            .execution
            .script_delayed_new_payload(t, Ok(PayloadStatusEnum::Valid));
        drop(h.build(round(3), t));
        h.wait_until(|| h.execution.new_payloads() == vec![f, t])
            .await;

        // The target's parent becomes finalized while delivery is in flight.
        // Its VALID response proves ancestry to the current tip directly.
        h.deliver_tip(round(1), 1, f);
        h.run_for(Duration::from_millis(10)).await;
        release_old.send(()).unwrap();
        h.wait_until(|| h.execution.head() == t).await;
        assert_eq!(h.execution.new_payloads(), vec![f, t]);
        assert_eq!(h.execution.fcus(), vec![STARTUP_FCU, (t, GENESIS, false)]);

        // Delivery of the already-announced finality preserves the proof.
        // Only the FCU's finalized field needs to advance.
        h.deliver_finalized(finalized).await.unwrap();
        assert_eq!(h.execution.fcus().last(), Some(&(t, f, false)));
    });
}

#[test_traced]
fn an_in_flight_ancestor_can_become_the_finalized_tip() {
    for status in [PayloadStatusEnum::Valid, PayloadStatusEnum::Syncing] {
        deterministic::Runner::default().start(|context| async move {
            let mut h = Harness::start_at_genesis(&context);
            let ancestor = make_block(1, 1, GENESIS);
            let target = make_block(2, 2, ancestor.digest());
            let (a, t) = (ancestor.digest(), target.digest());
            h.marshal.add_block(ancestor.clone());
            h.marshal.add_block(target);
            let syncing = status.is_syncing();
            let release = h.execution.script_delayed_new_payload(a, Ok(status));
            if syncing {
                h.execution
                    .script_new_payload(a, Ok(PayloadStatusEnum::Valid));
            }

            drop(h.build(round(3), t));
            h.wait_until(|| h.execution.new_payloads() == vec![t, a])
                .await;
            // The cursor itself becomes finalized while its delivery is in flight.
            h.deliver_tip(round(1), 1, a);
            h.run_for(Duration::from_millis(10)).await;
            assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);

            release.send(()).unwrap();
            if syncing {
                h.run_for(Duration::from_millis(10)).await;
                // Do not retry the pending head before the ancestor is delivered.
                assert_eq!(h.execution.new_payloads(), vec![t, a]);
                assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);
                h.deliver_finalized(ancestor).await.unwrap();
            }
            h.wait_until(|| h.execution.head() == t).await;
            if syncing {
                assert_eq!(h.execution.new_payloads(), vec![t, a, a, t]);
                assert_eq!(h.execution.fcus().last(), Some(&(t, a, false)));
            } else {
                assert_eq!(h.execution.new_payloads(), vec![t, a, t]);
                assert_eq!(h.execution.fcus(), vec![STARTUP_FCU, (t, GENESIS, false)]);
            }
        });
    }
}

#[test_traced]
fn finality_overtaking_an_in_flight_ancestor_reprobes_the_target() {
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
            let b3 = make_block(3, 3, b2.digest());
            let target = make_block(4, 4, b3.digest());
            let (d1, d2, d3, t) = (b1.digest(), b2.digest(), b3.digest(), target.digest());
            for block in [&b1, &b2, &b3, &target] {
                h.marshal.add_block(block.clone());
            }
            let needs_finalization = !status.is_valid();
            let release = h.execution.script_delayed_new_payload(d1, Ok(status));
            if needs_finalization {
                h.execution
                    .script_new_payload(d1, Ok(PayloadStatusEnum::Valid));
            }

            drop(h.build(round(5), t));
            h.wait_until(|| h.execution.new_payloads() == vec![t, d3, d2, d1])
                .await;
            // Finality advances above the cursor while its engine response is
            // pending. The target still descends from the new finalized tip.
            h.deliver_tip(round(3), 3, d3);
            h.run_for(Duration::from_millis(10)).await;
            assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);

            release.send(()).unwrap();
            h.wait_until(|| h.execution.new_payloads() == vec![t, d3, d2, d1, t])
                .await;
            if needs_finalization {
                // The stale response must not stop convergence.
                // Finalization supplies the execution history it now owns.
                h.deliver_finalized(b1).await.unwrap();
                h.deliver_finalized(b2).await.unwrap();
                h.deliver_finalized(b3).await.unwrap();
            }
            h.wait_until(|| h.execution.head() == t).await;
            if needs_finalization {
                assert_eq!(
                    h.execution.new_payloads(),
                    vec![t, d3, d2, d1, t, d1, d2, d3, t]
                );
                assert_eq!(h.execution.fcus().last(), Some(&(t, d3, false)));
            } else {
                assert_eq!(h.execution.new_payloads(), vec![t, d3, d2, d1, t]);
                assert_eq!(h.execution.fcus(), vec![STARTUP_FCU, (t, GENESIS, false)]);
            }
            assert!(h.marshal.subscribe_log().is_empty());
        });
    }
}

#[test_traced]
fn valid_blocks_do_not_end_convergence_before_reaching_finality() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);
        let b1 = make_block(1, 1, GENESIS);
        let b2 = make_block(2, 2, b1.digest());
        let head = make_block(3, 3, b2.digest());
        let (d1, d2, target) = (b1.digest(), b2.digest(), head.digest());
        for block in [b1, b2, head] {
            h.marshal.add_block(block);
        }
        for digest in [target, d2, target] {
            h.execution
                .script_new_payload(digest, Ok(PayloadStatusEnum::Valid));
        }
        let release = h
            .execution
            .script_delayed_new_payload(d1, Ok(PayloadStatusEnum::Valid));

        drop(h.build(round(4), target));
        h.wait_until(|| h.execution.new_payloads() == vec![target, d2, d1])
            .await;
        assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);

        release.send(()).unwrap();
        h.wait_until(|| h.execution.head() == target).await;
        assert_eq!(h.execution.new_payloads(), vec![target, d2, d1, target]);
        assert_eq!(
            h.execution.fcus(),
            vec![STARTUP_FCU, (target, GENESIS, false)]
        );
    });
}

#[test_traced]
fn a_valid_pending_head_on_another_finalized_branch_is_ineligible() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);
        let other = make_block(1, 1, GENESIS);
        let finalized = make_block(3, 1, GENESIS);
        let ancestor = make_block(5, 2, other.digest());
        let head = make_block(6, 3, ancestor.digest());
        let (f, a, target) = (finalized.digest(), ancestor.digest(), head.digest());
        h.deliver_tip(round(3), 1, f);
        h.deliver_finalized(finalized).await.unwrap();
        for block in [ancestor, head] {
            h.marshal.add_block(block);
        }
        for digest in [target, a] {
            h.execution
                .script_new_payload(digest, Ok(PayloadStatusEnum::Valid));
        }

        drop(h.build(round(7), target));
        h.wait_until(|| h.execution.new_payloads() == vec![f, target, a])
            .await;
        h.run_for(Duration::from_millis(10)).await;
        assert_eq!(h.execution.fcus(), vec![STARTUP_FCU, (f, f, false)]);
        assert_eq!(h.execution.head(), f);
        assert!(h.marshal.open_subscriptions().is_empty());
    });
}

#[test_traced]
fn a_new_finalized_tip_invalidates_an_in_flight_targets_ancestry_proof() {
    for conflicting in [false, true] {
        deterministic::Runner::default().start(|context| async move {
            let mut h = Harness::start_at_genesis(&context);
            let b1 = make_block(1, 1, GENESIS);
            let b2 = make_block(2, 2, b1.digest());
            let b3 = make_block(4, 3, b2.digest());
            let head = make_block(5, 4, b3.digest());
            let (d1, d2, d3, target) = (b1.digest(), b2.digest(), b3.digest(), head.digest());
            let tip = if conflicting {
                make_block(3, 2, d1)
            } else {
                b2.clone()
            };
            for block in [b1, b2, b3, head] {
                h.marshal.add_block(block);
            }
            h.execution
                .script_new_payload(target, Ok(PayloadStatusEnum::Valid));
            let release = h
                .execution
                .script_delayed_new_payload(target, Ok(PayloadStatusEnum::Valid));
            if !conflicting {
                h.execution
                    .script_new_payload(target, Ok(PayloadStatusEnum::Valid));
            }

            drop(h.build(round(6), target));
            h.wait_until(|| h.execution.new_payloads() == vec![target, d3, d2, d1, target])
                .await;
            assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);
            h.deliver_tip(round(if conflicting { 3 } else { 2 }), 2, tip.digest());
            h.run_for(Duration::from_millis(10)).await;
            release.send(()).unwrap();

            if conflicting {
                h.wait_until(|| h.execution.new_payloads() == vec![target, d3, d2, d1, target, d3])
                    .await;
                h.run_for(Duration::from_millis(10)).await;
                assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);
            } else {
                h.wait_until(|| h.execution.head() == target).await;
                assert_eq!(
                    h.execution.new_payloads(),
                    vec![target, d3, d2, d1, target, d3, target]
                );
                assert_eq!(
                    h.execution.fcus(),
                    vec![STARTUP_FCU, (target, GENESIS, false)]
                );
            }
        });
    }
}

#[test_traced]
fn a_late_fcu_response_does_not_restore_invalidated_head_eligibility() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);
        let finalized = make_block(1, 1, GENESIS);
        let target = make_block(2, 2, finalized.digest());
        let (f, t) = (finalized.digest(), target.digest());
        h.verify(round(1), finalized).await.unwrap().unwrap();
        h.execution.add_body(target);
        h.execution
            .script_new_payload(t, Ok(PayloadStatusEnum::Valid));
        // The first VALID target still has to walk through f to genesis,
        // then return to the target before its initial FCU.
        h.execution
            .script_new_payload(t, Ok(PayloadStatusEnum::Valid));
        let release_fresh = h
            .execution
            .script_delayed_new_payload(t, Ok(PayloadStatusEnum::Valid));
        let state = ForkchoiceState::from_finalized_head(GENESIS, t);
        let release_fcu = h
            .execution
            .script_delayed_fcu(state, Ok(PayloadStatusEnum::Valid));
        h.execution.script_fcu(state, Ok(PayloadStatusEnum::Valid));
        drop(h.build(round(3), t));
        h.wait_until(|| h.execution.fcus().contains(&(t, GENESIS, false)))
            .await;

        h.deliver_tip(round(1), 1, f);
        h.run_for(Duration::from_millis(10)).await;
        release_fcu.send(()).unwrap();
        h.wait_until(|| h.execution.new_payloads() == vec![f, t, f, t, t])
            .await;
        assert_eq!(h.execution.head(), GENESIS);
        assert_eq!(
            h.execution.fcus(),
            vec![STARTUP_FCU, (t, GENESIS, false), (GENESIS, GENESIS, false)]
        );

        release_fresh.send(()).unwrap();
        h.wait_until(|| h.execution.head() == t).await;
    });
}

#[test_traced]
fn a_valid_child_does_not_establish_the_current_targets_head_eligibility() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);
        let parent = make_block(1, 1, GENESIS);
        let child = make_block(2, 2, parent.digest());
        let (p, c) = (parent.digest(), child.digest());
        h.verify(round(1), parent).await.unwrap().unwrap();
        h.execution.add_body(child);
        let release_child = h
            .execution
            .script_delayed_new_payload(c, Ok(PayloadStatusEnum::Valid));
        let release_parent = h
            .execution
            .script_delayed_new_payload(p, Ok(PayloadStatusEnum::Valid));
        drop(h.build(round(3), c));
        h.wait_until(|| h.execution.new_payloads() == vec![p, c])
            .await;

        // Select the parent while the old target's delivery is active.
        // The child's VALID response must not promote its parent to HEAD.
        drop(h.build_on(round(4), 1, p));
        h.run_for(Duration::from_millis(10)).await;
        release_child.send(()).unwrap();
        h.wait_until(|| h.execution.new_payloads() == vec![p, c, p])
            .await;
        assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);
        assert_eq!(h.execution.head(), GENESIS);

        release_parent.send(()).unwrap();
        h.wait_until(|| h.execution.head() == p).await;
        assert_eq!(h.execution.fcus(), vec![STARTUP_FCU, (p, GENESIS, false)]);
    });
}

#[test_traced]
fn pending_head_syncing_drives_ancestor_fetches_and_deliveries() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let b2 = make_block(2, 2, b1.digest());
        let b3 = make_block(3, 3, b2.digest());
        let (d1, d2, d3) = (b1.digest(), b2.digest(), b3.digest());

        // Only the pending head is known; every body on its ancestry is
        // missing and must be fetched, walking the path tip-down.
        // The canceled request still selects the independent convergence target.
        drop(h.build(round(4), d3));

        h.wait_until(|| h.marshal.fulfill_subscription(d3, b3.clone()))
            .await;
        h.wait_until(|| h.marshal.fulfill_subscription(d2, b2.clone()))
            .await;
        h.wait_until(|| h.marshal.fulfill_subscription(d1, b1.clone()))
            .await;

        h.wait_until(|| h.execution.head() == d3).await;
        assert_eq!(h.execution.head(), d3);
        assert_eq!(
            h.marshal.subscribe_log(),
            vec![(d3, round(3)), (d2, round(2)), (d1, round(1))],
            "gaps are discovered tip-down, one fetch at a time",
        );
        assert_eq!(
            h.execution.new_payloads(),
            vec![d3, d2, d1, d3],
            "each SYNCING response requests a parent, then the target is re-probed",
        );
        assert_eq!(
            h.execution.fcus(),
            vec![STARTUP_FCU, (d3, GENESIS, false)],
            "one update converges across the delivered run",
        );
    });
}

#[test_traced]
fn advancing_finality_cancels_the_ancestor_fetch_and_reprobes_the_pending_head() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);
        let b1 = make_block(1, 1, GENESIS);
        let b2 = make_block(2, 2, b1.digest());
        let b3 = make_block(3, 3, b2.digest());
        let (d1, d2, d3) = (b1.digest(), b2.digest(), b3.digest());
        h.marshal.add_block(b3);
        drop(h.build(round(4), d3));
        h.wait_until(|| h.marshal.open_subscriptions() == vec![(d2, round(2))])
            .await;

        h.deliver_tip(round(2), 2, d2);
        h.wait_until(|| {
            h.marshal.open_subscriptions().is_empty() && h.execution.new_payloads() == vec![d3, d3]
        })
        .await;
        assert_eq!(h.execution.head(), GENESIS);
        h.deliver_finalized(b1).await.unwrap();
        assert_eq!(h.execution.new_payloads(), vec![d3, d3, d1]);
        h.deliver_finalized(b2).await.unwrap();
        h.wait_until(|| h.execution.head() == d3).await;
        assert_eq!(h.execution.new_payloads(), vec![d3, d3, d1, d2, d3]);
        assert_eq!(h.marshal.subscribe_log(), vec![(d2, round(2))]);
    });
}

#[test_traced]
fn advancing_finalized_round_cancels_a_fetch_above_the_finalized_height() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);
        let b1 = make_block(1, 1, GENESIS);
        let parent = make_block(2, 2, b1.digest());
        let target = make_block(3, 3, parent.digest());
        let finalized = make_block(2, 1, GENESIS);
        let (p, t) = (parent.digest(), target.digest());
        h.marshal.add_block(target);
        drop(h.build(round(4), t));
        h.wait_until(|| h.marshal.open_subscriptions() == vec![(p, round(2))])
            .await;

        // The head remains above finality, but its ancestry crosses the
        // round boundary before reaching the finalized height.
        h.deliver_tip(round(2), 1, finalized.digest());
        h.wait_until(|| {
            h.marshal.open_subscriptions().is_empty() && h.execution.new_payloads() == vec![t, t]
        })
        .await;
        h.run_for(Duration::from_millis(10)).await;
        assert_eq!(h.execution.new_payloads(), vec![t, t]);
        assert_eq!(h.marshal.subscribe_log(), vec![(p, round(2))]);
        assert_eq!(h.execution.head(), GENESIS);
    });
}

#[test_traced]
fn pending_head_walk_uses_execution_layer_bodies_without_marshal() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);
        let b1 = make_block(1, 1, GENESIS);
        let b2 = make_block(2, 2, b1.digest());
        let (d1, d2) = (b1.digest(), b2.digest());
        h.execution.add_body(b1);
        h.execution.add_body(b2);

        // Canceling the build leaves only independent head convergence.
        drop(h.build(round(3), d2));
        h.wait_until(|| h.execution.head() == d2).await;
        assert!(h.marshal.subscribe_log().is_empty());
        assert_eq!(h.execution.new_payloads(), vec![d2, d1, d2]);
        assert_eq!(h.execution.fcus(), vec![STARTUP_FCU, (d2, GENESIS, false)]);
    });
}

#[test_traced]
fn a_long_syncing_walk_waits_for_a_valid_target_before_updating_head() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        // Ten notarized blocks above genesis, all bodies fetched tip-down.
        let mut blocks = Vec::new();
        let mut parent = GENESIS;
        for height in 1..=10 {
            let block = make_block(height, height, parent);
            parent = block.digest();
            blocks.push(block);
        }
        let digests = blocks.iter().map(|b| b.digest()).collect::<Vec<_>>();
        // The canceled request still selects the independent convergence target.
        drop(h.build(round(11), digests[9]));
        for block in blocks.iter().rev() {
            h.wait_until(|| {
                h.marshal
                    .fulfill_subscription(block.digest(), block.clone())
            })
            .await;
        }

        // After eight deliveries, the forced FCU reaffirms genesis. The head
        // only moves to the target once the target itself returns VALID.
        h.wait_until(|| h.execution.head() == digests[9]).await;
        assert_eq!(h.execution.head(), digests[9]);
        let mut deliveries = digests.iter().rev().copied().collect::<Vec<_>>();
        deliveries.push(digests[9]);
        assert_eq!(h.execution.new_payloads(), deliveries);
        assert_eq!(
            h.execution.fcus(),
            vec![
                STARTUP_FCU,
                (GENESIS, GENESIS, false),
                (digests[9], GENESIS, false),
            ],
        );
    });
}

#[test_traced]
fn dropped_body_fetch_is_retried() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();
        // The canceled request still selects the independent convergence target.
        drop(h.build(round(2), d1));

        // Marshal gives up on the first subscription; the block is still on
        // the canonical notarized path, so the fetch must be re-issued.
        h.wait_until(|| h.marshal.drop_subscription(d1)).await;
        h.wait_until(|| h.marshal.subscribe_log().len() == 2).await;

        h.wait_until(|| h.marshal.fulfill_subscription(d1, b1.clone()))
            .await;
        h.wait_until(|| h.execution.head() == d1).await;
        assert_eq!(h.execution.head(), d1);
    });
}

#[test_traced]
fn stale_body_fetch_is_dropped_when_the_pending_head_moves() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let a1 = make_block(5, 1, GENESIS);
        let (d1, da1) = (b1.digest(), a1.digest());

        // Cancel the build so only its independent HEAD fetch remains.
        drop(h.build(round(2), d1));
        h.wait_until(|| !h.marshal.open_subscriptions().is_empty())
            .await;

        // A newer context re-anchors the pending head onto a different
        // block; the in-flight fetch is now pointless and must be dropped
        // (nobody is required to serve a forked-out block).
        let proposal = make_block(6, 2, da1);
        h.execution.script_built_payload(built_payload(&proposal));
        let second = h.build(round(6), da1);
        h.wait_until(|| h.marshal.open_subscriptions() == vec![(da1, round(5))])
            .await;

        assert!(
            !h.marshal.fulfill_subscription(d1, b1),
            "the stale subscription must have been dropped",
        );

        h.wait_until(|| h.marshal.fulfill_subscription(da1, a1.clone()))
            .await;
        second
            .await
            .expect("build on the new branch should complete");
        assert_eq!(h.execution.head(), da1);
    });
}

#[test_traced]
fn rejected_pending_head_delivery_waits_for_a_newer_context() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();
        h.execution.script_new_payload(
            d1,
            Ok(PayloadStatusEnum::Invalid {
                validation_error: "transient".into(),
            }),
        );
        h.execution
            .script_new_payload(d1, Ok(PayloadStatusEnum::Valid));

        // The canceled request still selects the independent convergence target.
        drop(h.build(round(2), d1));
        h.wait_until(|| h.marshal.fulfill_subscription(d1, b1.clone()))
            .await;

        // The forward is rejected. The execution layer would answer INVALID
        // again from its cache, so no timer retries the block. The harness
        // parks the FCU heartbeat, so no actor timer is due in this window.
        h.wait_until(|| h.execution.new_payloads() == vec![d1])
            .await;
        h.run_for(Duration::from_secs(2)).await;
        assert_eq!(
            h.execution.new_payloads(),
            vec![d1],
            "a rejected block must not be retried on its own",
        );
        assert_eq!(h.execution.head(), GENESIS);

        // A newer consensus context selecting the same head restarts the
        // delivery from the retained body.
        drop(h.build(round(3), d1));
        h.wait_until(|| h.execution.head() == d1).await;
        assert_eq!(h.execution.new_payloads(), vec![d1, d1]);
        assert_eq!(h.marshal.subscribe_log().len(), 1);
    });
}

#[test_traced]
fn new_payload_engine_error_is_fatal() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();
        h.execution
            .script_new_payload(d1, Err("engine task stopped"));

        // The canceled request still selects the independent convergence target.
        drop(h.build(round(2), d1));
        h.wait_until(|| h.marshal.fulfill_subscription(d1, b1.clone()))
            .await;

        h.actor
            .await
            .expect("actor should shut down cleanly on a failed convergence delivery");
        assert_eq!(h.execution.new_payloads(), vec![d1]);
        assert_eq!(h.execution.head(), GENESIS);
    });
}

#[test_traced]
fn rejected_notarized_fcu_is_fatal() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        // The forkchoice update names a block the execution layer accepted
        // through its delivery. A rejection means the executor's view of the
        // execution layer has diverged from it: the node shuts down.
        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();
        h.execution.script_fcu(
            ForkchoiceState::from_finalized_head(GENESIS, d1),
            Ok(PayloadStatusEnum::Invalid {
                validation_error: "rejected".into(),
            }),
        );

        // The canceled request still selects the independent convergence target.
        drop(h.build(round(2), d1));
        h.wait_until(|| h.marshal.fulfill_subscription(d1, b1.clone()))
            .await;

        h.actor
            .await
            .expect("actor should shut down cleanly on a rejected forkchoice update");
        assert!(
            h.execution.knows_block(d1),
            "the successful new-payload call must leave the block known to the EL",
        );
        assert_eq!(h.execution.fcus().len(), 2);
        assert_eq!(
            h.execution.head(),
            GENESIS,
            "the rejected FCU must not move the EL head",
        );
    });
}

#[test_traced]
fn notarized_fcu_transport_error_is_fatal() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();
        h.execution.script_fcu(
            ForkchoiceState::from_finalized_head(GENESIS, d1),
            Err("connection closed"),
        );

        // The canceled request still selects the independent convergence target.
        drop(h.build(round(2), d1));
        h.wait_until(|| h.marshal.fulfill_subscription(d1, b1.clone()))
            .await;

        h.actor
            .await
            .expect("actor should shut down cleanly on a forkchoice transport error");
        assert_eq!(h.execution.new_payloads(), vec![d1]);
        assert_eq!(h.execution.head(), GENESIS);
    });
}

#[test_traced]
fn syncing_at_the_finalized_boundary_waits_without_updating_forkchoice() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();
        h.execution
            .script_new_payload(d1, Ok(PayloadStatusEnum::Syncing));

        // The canceled request still selects the independent convergence target.
        drop(h.build(round(2), d1));
        h.wait_until(|| h.marshal.fulfill_subscription(d1, b1.clone()))
            .await;
        h.wait_until(|| h.execution.new_payloads() == vec![d1])
            .await;
        h.run_for(Duration::from_millis(10)).await;

        assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);
        assert_eq!(h.execution.head(), GENESIS);

        let candidate = make_block(3, 1, GENESIS);
        assert!(
            h.verify(round(3), candidate)
                .await
                .expect("the actor should survive a SYNCING notarized payload")
                .is_some(),
        );
    });
}

#[test_traced]
fn accepted_notarized_payload_is_rejected_without_updating_forkchoice() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let b1 = make_block(1, 1, GENESIS);
        let d1 = b1.digest();
        h.execution
            .script_new_payload(d1, Ok(PayloadStatusEnum::Accepted));

        // The canceled request still selects the independent convergence target.
        drop(h.build(round(2), d1));
        h.wait_until(|| h.marshal.fulfill_subscription(d1, b1.clone()))
            .await;
        h.wait_until(|| h.execution.new_payloads() == vec![d1])
            .await;
        h.run_for(Duration::from_millis(10)).await;

        assert_eq!(h.execution.fcus(), vec![STARTUP_FCU]);
        assert_eq!(h.execution.head(), GENESIS);

        let candidate = make_block(3, 1, GENESIS);
        assert!(
            h.verify(round(3), candidate)
                .await
                .expect("the actor should survive an ACCEPTED notarized payload")
                .is_some(),
        );
    });
}

#[test_traced]
fn stranded_head_is_repointed_onto_the_finalized_tip() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        // The head converges onto notarized a1. After nullifications,
        // consensus builds on the finalized tip (genesis), delivering it
        // before the build FCU re-anchors the head.
        let a1 = make_block(1, 1, GENESIS);
        let da1 = a1.digest();
        h.verify(round(1), a1)
            .await
            .expect("verification should complete")
            .expect("block should be valid");
        let proposal = make_block(2, 2, da1);
        h.execution.script_built_payload(built_payload(&proposal));
        h.build(round(2), da1).await.expect("build should complete");
        assert_eq!(h.execution.head(), da1);

        let mut expected_payloads = h.execution.new_payloads();
        expected_payloads.push(GENESIS);
        let proposal = make_block(5, 1, GENESIS);
        h.execution.script_built_payload(built_payload(&proposal));
        h.build(round(5), GENESIS)
            .await
            .expect("build should complete");
        assert_eq!(h.execution.head(), GENESIS);

        assert_eq!(
            h.execution.new_payloads(),
            expected_payloads,
            "the build delivers genesis before its forkchoice update",
        );
        assert!(h.execution.fcus().ends_with(&[(GENESIS, GENESIS, true)]));
    });
}

#[test_traced]
fn failed_repoint_is_fatal() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let a1 = make_block(1, 1, GENESIS);
        let da1 = a1.digest();
        h.verify(round(1), a1)
            .await
            .expect("verification should complete")
            .expect("block should be valid");
        let proposal = make_block(2, 2, da1);
        h.execution.script_built_payload(built_payload(&proposal));
        h.build(round(2), da1).await.expect("build should complete");
        assert_eq!(h.execution.head(), da1);

        // A repoint targets an ancestor the execution layer provably has;
        // failure means consensus and execution disagree fundamentally.
        h.execution.script_fcu(
            ForkchoiceState::from_finalized_head(GENESIS, GENESIS),
            Ok(PayloadStatusEnum::Invalid {
                validation_error: "corrupt".into(),
            }),
        );
        h.build(round(5), GENESIS)
            .await
            .expect_err("failed repoint must fail the build");

        h.actor
            .await
            .expect("actor should shut down cleanly on a failed repoint");
    });
}

// A repoint transport error is fatal because repointing is currently limited
// to the local finalized tip, which the execution layer must already know.
// TODO: Adjust this policy once repointing can target any block between the
// finalized and pending heads.
#[test_traced]
fn repoint_transport_error_is_fatal() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let a1 = make_block(1, 1, GENESIS);
        let da1 = a1.digest();
        h.verify(round(1), a1)
            .await
            .expect("verification should complete")
            .expect("block should be valid");
        let proposal = make_block(2, 2, da1);
        h.execution.script_built_payload(built_payload(&proposal));
        h.build(round(2), da1).await.expect("build should complete");
        assert_eq!(h.execution.head(), da1);

        h.execution.script_fcu(
            ForkchoiceState::from_finalized_head(GENESIS, GENESIS),
            Err("connection closed"),
        );
        h.build(round(5), GENESIS)
            .await
            .expect_err("failed repoint must fail the build");

        h.actor
            .await
            .expect("actor should shut down cleanly on a repoint transport error");
    });
}

#[test_traced]
fn repoint_canonical_lookup_error_is_fatal() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let a1 = make_block(1, 1, GENESIS);
        let da1 = a1.digest();
        h.verify(round(1), a1)
            .await
            .expect("verification should complete")
            .expect("block should be valid");
        let proposal = make_block(2, 2, da1);
        h.execution.script_built_payload(built_payload(&proposal));
        h.build(round(2), da1).await.expect("build should complete");
        assert_eq!(h.execution.head(), da1);
        let accepted_fcus = h.execution.fcus();

        // Repointing checks the locally tracked finalized hash through the
        // Reth provider before sending the forkchoice update.
        h.execution.set_finalized(0, GENESIS);
        h.execution
            .script_canonical_block_hash(0, Err("database unavailable"));
        h.build(round(5), GENESIS)
            .await
            .expect_err("failed repoint must fail the build");

        let execution = h.execution.clone();
        h.actor
            .await
            .expect("actor should shut down cleanly when the canonical lookup fails");
        assert_eq!(
            execution.fcus(),
            accepted_fcus,
            "the provider error must be detected before the repoint FCU reaches the EL",
        );
    });
}

#[test_traced]
fn branch_flip_flop_reconverges_from_resident_bodies() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        // Chain B: g -> b1 -> b2, converged through validations.
        let b1 = make_block(1, 1, GENESIS);
        let b2 = make_block(2, 2, b1.digest());
        let d2 = b2.digest();
        for (view, block) in [(1, b1), (2, b2)] {
            h.verify(round(view), block)
                .await
                .expect("verification should complete")
                .expect("block should be valid");
        }
        let proposal = make_block(3, 3, d2);
        h.execution.script_built_payload(built_payload(&proposal));
        h.build(round(3), d2).await.expect("build should complete");
        h.wait_until(|| h.execution.head() == d2).await;

        // Branch A: a1 at the same height as b1, body fetched from marshal.
        let a1 = make_block(3, 1, GENESIS);
        let da1 = a1.digest();
        let proposal = make_block(4, 2, da1);
        h.execution.script_built_payload(built_payload(&proposal));
        let build = h.build(round(4), da1);
        h.wait_until(|| h.marshal.fulfill_subscription(da1, a1.clone()))
            .await;
        build.await.expect("build on branch A should complete");
        assert_eq!(h.execution.head(), da1);
        let fetches = h.marshal.subscribe_log().len();

        // Flip back to branch B using the locally available body. The build
        // still delivers its parent before issuing the forkchoice update.
        let mut expected_payloads = h.execution.new_payloads();
        expected_payloads.push(d2);
        let proposal = make_block(5, 3, d2);
        h.execution.script_built_payload(built_payload(&proposal));
        h.build_on(round(5), 2, d2)
            .await
            .expect("build should complete");
        h.wait_until(|| h.execution.head() == d2).await;
        assert_eq!(
            h.marshal.subscribe_log().len(),
            fetches,
            "flip-flopping between branches must reuse resident bodies",
        );
        assert_eq!(
            h.execution.new_payloads(),
            expected_payloads,
            "the build re-delivers the known parent before forkchoice",
        );
        assert!(h.execution.fcus().ends_with(&[(d2, GENESIS, true)]));
    });
}

#[test_traced]
fn advancing_finalized_tip_prevents_building_on_an_old_verified_branch() {
    deterministic::Runner::default().start(|context| async move {
        let mut h = Harness::start_at_genesis(&context);

        // The EL executes a1, but it never becomes the pending head.
        let a1 = make_block(1, 1, GENESIS);
        let da1 = a1.digest();
        h.verify(round(1), a1.clone())
            .await
            .expect("verification should complete")
            .expect("block should be valid");

        // The network finalizes b1 at the same height in a later round.
        let b1 = make_block(5, 1, GENESIS);
        let db1 = b1.digest();
        h.deliver_tip(round(5), 1, db1);
        h.deliver_finalized(b1)
            .await
            .expect("finalized block should be acknowledged");
        h.wait_until(|| h.execution.head() == db1).await;

        // The parent's certified round is already covered by finality, so
        // reject the build before fetching or delivering the old parent.
        let build = h.build_on(round(2), 1, da1);
        build
            .await
            .expect_err("a build on a parent conflicting with finality must fail");

        assert!(h.marshal.subscribe_log().is_empty());
        assert_eq!(h.execution.head(), db1);
        // The validation request itself submitted a1 once.
        assert_eq!(
            h.execution
                .new_payloads()
                .into_iter()
                .filter(|d| *d == da1)
                .count(),
            1,
        );
    });
}

#[test_traced]
fn a_built_pending_head_is_delivered_without_another_wakeup() {
    deterministic::Runner::default().start(|context| async move {
        let h = Harness::start_at_genesis(&context);

        let proposal = make_block(1, 1, GENESIS);
        let digest = proposal.digest();
        h.execution.script_built_payload(built_payload(&proposal));
        h.build(round(1), GENESIS)
            .await
            .expect("build should complete");
        assert!(!h.execution.knows_block(digest));
        let payloads = h.execution.new_payloads().len();

        // Consensus selects the block this node built. Its body is retained,
        // so convergence starts without a marshal fetch, and nothing else
        // wakes the actor before the forkchoice heartbeat.
        h.mailbox
            .report_pending_head(round(2), (round(1).view(), digest))
            .unwrap();
        h.run_for(Duration::from_secs(1)).await;
        assert_eq!(h.execution.new_payloads()[payloads..], [digest]);
        assert_eq!(h.execution.head(), digest);
        assert!(h.marshal.subscribe_log().is_empty());
    });
}

//! Scenarios for finalization gossip over `tempo/2`.
//!
//! The scenarios check how quickly followers verify rounds, how many
//! certificates they receive and whether honest peers stay connected.
//! Each node can push certificates to at most eight peers.
//!
//! Each seed has a separate test so failures can be replayed by name.
//! The seed controls scheduling and link jitter. In random networks it
//! also determines which nodes connect and the latency of each link.
//! Tests that change the topology track each graft by session. A follower
//! can verify the latest round after a partition without replaying the gap.
//!
//! The runtime's `external` feature makes each simulated second take a
//! real second. Keep the scenarios short.

mod harness;

use std::{collections::BTreeSet, time::Duration};

use commonware_runtime::{Runner as _, deterministic};
use tempo_node::gossip_v2::{Delivery, wire};
use test_case::test_matrix;
use tokio::sync::mpsc;

use harness::{Adversary, Observations, Simulation, round};

/// The quorum certificate of a committee of 20 validators signing with ML-DSA-65.
const ML_DSA_20: (wire::Scheme, usize) = (wire::Scheme::MlDsa65, 46_347);

/// Today's threshold certificate.
const BLS: (wire::Scheme, usize) = (wire::Scheme::Bls12381Threshold, 132);

/// Three validators and 24 followers, each follower connected to four random
/// nodes. Returns what was observed over `rounds` rounds.
fn tree(seed: u64, rounds: u64, size: (wire::Scheme, usize)) -> Observations {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 27, size).await;
        for _ in 0..3 {
            simulation.validator().await;
        }
        for _ in 0..24 {
            simulation.follower().await;
        }
        simulation.connect_at_random(3..27, 4).await;

        simulation.produce(1..=rounds).await;
        simulation.sleep(Duration::from_secs(1)).await;
        simulation.finish()
    })
}

/// With honest peers, every follower gets every round soon after it was
/// produced, from about one copy per round, and nobody is blamed.
#[test_matrix([0, 1, 2, 3, 5])]
fn followers_form_a_tree(seed: u64) {
    const ROUNDS: u64 = 20;
    /// Rounds a follower needs to find its place before it is measured.
    const WARM_UP: u64 = 5;
    let observations = tree(seed, ROUNDS, ML_DSA_20);
    let pushing = &observations.pushing;

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    assert!(
        pushing.iter().all(|pushed| (0..=8).contains(pushed)),
        "a node pushes to at most 8 peers: {pushing:?}",
    );

    let mut received = 0;
    for follower in 3..27 {
        let lag = observations.lag(follower, WARM_UP..=ROUNDS);
        assert!(
            lag < Duration::from_millis(1500),
            "follower {follower} was {lag:?} behind",
        );
        received += observations.certificates_received(follower);
    }
    // One copy per follower and round, plus what the occasional late
    // certificate costs.
    let once = 24 * ROUNDS;
    assert!(
        received <= once * 5 / 4,
        "followers received {received} certificates where one each makes {once}",
    );

    // A validator sends each round to the peers it pushes to and answers at
    // most two requests a second.
    for validator in 0..3 {
        let sent = observations
            .sent
            .get(&validator)
            .copied()
            .unwrap_or_default();
        assert!(
            sent <= (8 + 2) * ROUNDS,
            "validator {validator} sent {sent}"
        );
    }
    // A follower that found a parent keeps it.
    for follower in 3..27 {
        let grafted = observations.grafted[&follower].len();
        assert!(grafted <= 3, "follower {follower} grafted {grafted} times");
    }
}

/// The same seed gives the same run, so a failure can be replayed.
#[test]
fn same_seed_gives_the_same_run() {
    let first = tree(7, 6, ML_DSA_20);

    assert_eq!(tree(7, 6, ML_DSA_20), first);
    assert_ne!(tree(8, 6, ML_DSA_20), first);
}

/// The tree carries every scheme, from today's 132-byte certificate to the
/// largest frame, over links that take longer for more bytes.
#[test_matrix([0, 1, 2, 3, 5], [BLS, ML_DSA_20, (wire::Scheme::MlDsa65, wire::MAX_FRAME_BYTES)])]
fn tree_carries_every_scheme_and_size(seed: u64, size: (wire::Scheme, usize)) {
    const ROUNDS: u64 = 10;
    let observations = deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 8, size).await;
        simulation.validator().await;
        for _ in 1..8 {
            simulation.follower().await;
        }
        // A chain makes every follower depend on the one before it.
        for node in 1..8 {
            simulation
                .connect(node - 1, node, Duration::from_millis(20))
                .await;
            // 2 MB/s moves the largest certificate in 131 ms.
            simulation.limit_bandwidth(node, 2_000_000).await;
        }

        simulation.produce(1..=ROUNDS).await;
        simulation.sleep(Duration::from_secs(2)).await;
        simulation.finish()
    });

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    for follower in 1..8 {
        assert_eq!(
            observations.verified[&follower].len() as u64,
            ROUNDS,
            "follower {follower} verified every round",
        );
        assert_eq!(observations.certificates_received(follower), ROUNDS);
        let (_, bytes) = observations.received[&follower];
        assert_eq!(bytes, ROUNDS * size.1 as u64);
    }
}

/// A relay and its child lose their only path to the validator. Restoring
/// that link must bring both up to the current tip before the next round.
#[test_matrix([0, 1, 2, 3, 5])]
fn followers_recover_after_a_partition(seed: u64) {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 4, ML_DSA_20).await;
        let validator = simulation.validator().await;
        let source = simulation.follower().await;
        let relay = simulation.follower().await;
        let leaf = simulation.follower().await;
        let latency = Duration::from_millis(20);
        simulation.connect(validator, source, latency).await;
        simulation.connect(source, relay, latency).await;
        simulation.connect(relay, leaf, latency).await;
        simulation.produce(1..=3).await;

        simulation.disconnect(source, relay).await;
        simulation.produce(4..=7).await;
        assert_eq!(simulation.latest_verified(source), Some(7));
        for follower in [relay, leaf] {
            assert_eq!(simulation.latest_verified(follower), Some(3));
        }

        simulation.connect(source, relay, latency).await;
        simulation.sleep(Duration::from_millis(500)).await;
        for follower in [relay, leaf] {
            assert_eq!(simulation.latest_verified(follower), Some(7));
        }
        simulation.produce(8..=10).await;

        let observations = simulation.finish();
        assert_eq!(observations.penalized, []);
        assert_eq!(observations.disconnected, []);
        assert!(observations.lag(source, 4..=7) < Duration::from_millis(300));
        for follower in [relay, leaf] {
            assert!(observations.lag(follower, 8..=10) < Duration::from_millis(300));
        }
    });
}

/// The returning peer can become the parent again if the replacement leaves.
/// The second graft to that peer must use the new session.
#[test_matrix([0, 1, 2, 3, 5])]
fn follower_reconnects_to_a_former_parent(seed: u64) {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 3, ML_DSA_20).await;
        let first = simulation.validator().await;
        let second = simulation.validator().await;
        let leaf = simulation.follower().await;
        let latency = Duration::from_millis(20);
        let original = simulation.connect(leaf, first, latency).await;
        simulation.produce(1..=2).await;
        let backup = simulation.connect(leaf, second, latency).await;
        simulation.produce(3..=3).await;

        simulation.disconnect(leaf, first).await;
        simulation.produce(4..=5).await;
        let returning = simulation.connect(leaf, first, latency).await;
        simulation.produce(6..=7).await;
        simulation.disconnect(leaf, second).await;
        simulation.produce(8..=10).await;

        let observations = simulation.finish();
        assert_ne!(original, returning);
        assert_eq!(observations.grafted[&leaf], [original, backup, returning]);
        assert_eq!(observations.pushing, [1, 0, 0]);
        assert!(observations.lag(leaf, 1..=10) < Duration::from_millis(300));
        assert_eq!(observations.penalized, []);
        assert_eq!(observations.disconnected, []);
    });
}

/// A frame still in flight when a link closes cannot arrive on its replacement.
#[test]
fn reconnect_discards_frames_from_the_old_session() {
    deterministic::Runner::seeded(0).start(|context| async move {
        let mut simulation = Simulation::new(context, 2, BLS).await;
        let (a, sender) = simulation.peer().await;
        let (b, mut receiver) = simulation.peer().await;
        let announce = |peer, view| {
            let frame = wire::encode(&wire::Message::Announce(round(view)));
            sender
                .sender
                .try_send(peer, Delivery::Ordered, frame)
                .unwrap();
        };
        let old = simulation.connect(a, b, Duration::from_millis(100)).await;
        announce(old, 1);
        simulation.sleep(Duration::from_millis(20)).await;
        simulation.disconnect(a, b).await;
        let new = simulation.connect(a, b, Duration::from_millis(5)).await;
        announce(new, 2);
        simulation.sleep(Duration::from_millis(200)).await;

        let frame = receiver.frames.try_recv().unwrap();
        assert_eq!(frame.session.generation, new.generation);
        assert_eq!(
            wire::decode(&frame.frame).unwrap(),
            wire::Message::Announce(round(2))
        );
        assert!(receiver.frames.is_empty());
    });
}

/// The first parent can send every certificate, but each takes about 464 ms
/// to transmit. Requests to the second validator beat those pushes often
/// enough to replace the parent after its 30 s minimum tenure.
#[test_matrix([0, 1, 2, 3, 5])]
fn follower_replaces_a_slow_parent(seed: u64) {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 3, ML_DSA_20).await;
        let slow = simulation.validator().await;
        let fast = simulation.validator().await;
        let leaf = simulation.follower().await;
        let latency = Duration::from_millis(10);
        simulation.limit_bandwidth(slow, 100_000).await;
        let original = simulation.connect(leaf, slow, latency).await;
        simulation.produce(1..=3).await;
        assert_eq!(simulation.latest_verified(leaf), Some(3));
        let replacement = simulation.connect(leaf, fast, latency).await;
        simulation.produce(4..=64).await;

        let observations = simulation.finish();
        assert_eq!(observations.penalized, []);
        assert_eq!(observations.disconnected, []);
        assert_eq!(observations.grafted[&leaf], [original, replacement]);
        assert_eq!(observations.pushing, [0, 1, 0]);
        assert!(observations.requested[&leaf] >= 8);
        assert!(observations.lag(leaf, 45..=50) > Duration::from_millis(300));
        assert!(observations.lag(leaf, 60..=64) < Duration::from_millis(300));
    });
}

/// The forger announces before the honest peers in the mesh. While followers
/// find a new parent they also receive unsolicited frames from a flooder.
#[test_matrix([0, 1, 2, 3, 5])]
fn followers_isolate_a_forger_and_a_flooder_in_a_random_mesh(seed: u64) {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 16, ML_DSA_20).await;
        let followers = 2..14;
        simulation.validator().await;
        simulation.validator().await;
        for _ in followers.clone() {
            simulation.follower().await;
        }
        simulation.connect_at_random(followers.clone(), 3).await;
        let forger = simulation
            .adversary(Adversary::Forger {
                grafted: BTreeSet::new(),
            })
            .await;
        let flooder = simulation.adversary(Adversary::Flooder).await;
        for follower in followers.clone() {
            for peer in [forger, flooder] {
                simulation
                    .connect(follower, peer, Duration::from_millis(2))
                    .await;
            }
        }
        simulation.produce(1..=12).await;
        simulation.sleep(Duration::from_secs(1)).await;

        let observations = simulation.finish();
        let mut penalized = BTreeSet::new();
        let mut disconnected = BTreeSet::new();
        for follower in followers {
            penalized.insert((follower, forger));
            disconnected.extend([(follower, forger), (follower, flooder)]);
            let lag = observations.lag(follower, 5..=12);
            assert!(
                lag < Duration::from_millis(1500),
                "follower {follower} was {lag:?} behind"
            );
        }
        assert_eq!(BTreeSet::from_iter(observations.penalized), penalized);
        assert_eq!(BTreeSet::from_iter(observations.disconnected), disconnected);
    });
}

/// The node of the adversary in [`with_adversary`].
const ADVERSARY: usize = 5;

/// One validator, four followers and one adversary that every follower is
/// connected to. For the first two rounds the followers know only the
/// adversary, or only the honest nodes if `adversary_first` is not set.
fn with_adversary(
    seed: u64,
    behavior: Adversary,
    adversary_first: bool,
    rounds: u64,
) -> Observations {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 6, ML_DSA_20).await;
        simulation.validator().await;
        for _ in 1..5 {
            simulation.follower().await;
        }
        assert_eq!(simulation.adversary(behavior).await, ADVERSARY);

        for (adversary, views) in [(adversary_first, 1..=2), (!adversary_first, 3..=rounds)] {
            if adversary {
                // The adversary is closer to every follower than the validator
                // is, so its messages arrive first.
                for follower in 1..5 {
                    simulation
                        .connect(follower, ADVERSARY, Duration::from_millis(5))
                        .await;
                }
            } else {
                let latency = Duration::from_millis(40);
                for follower in 1..5 {
                    simulation.connect(0, follower, latency).await;
                }
                simulation.connect(1, 2, latency).await;
                simulation.connect(3, 4, latency).await;
            }
            simulation.produce(views).await;
        }

        simulation.sleep(Duration::from_secs(1)).await;
        simulation.finish()
    })
}

/// Every follower paired with the adversary, as `(node, peer)`.
fn every_follower_and_the_adversary() -> BTreeSet<(usize, usize)> {
    (1..5).map(|follower| (follower, ADVERSARY)).collect()
}

/// A peer that sends certificates nobody asked for is disconnected by each of
/// its peers after one frame, and its reputation is left alone.
#[test_matrix([0, 1, 2, 3, 5])]
fn flooder_is_disconnected_after_one_certificate(seed: u64) {
    const ROUNDS: u64 = 10;
    let observations = with_adversary(seed, Adversary::Flooder, true, ROUNDS);

    assert_eq!(observations.penalized, []);
    assert_eq!(
        BTreeSet::from_iter(observations.disconnected.iter().copied()),
        every_follower_and_the_adversary(),
    );
    for follower in 1..5 {
        assert!(observations.lag(follower, 4..=ROUNDS) < Duration::from_millis(500));
        // The flooder's frames are the largest, so the bytes tell how many of
        // them arrived. One that was on the way when the connection closed
        // still arrives.
        let (count, bytes) = observations.received[&follower];
        let honest = ML_DSA_20.1 as u64;
        let from_flooder = (bytes - count * honest) / (wire::MAX_FRAME_BYTES as u64 - honest);
        assert!(
            (1..=2).contains(&from_flooder),
            "follower {follower} received {from_flooder} certificates from the flooder",
        );
    }
}

/// A peer that announces rounds it cannot deliver is asked once and then
/// ignored. Followers keep their parent and keep up.
#[test_matrix([0, 1, 2, 3, 5])]
fn liar_is_asked_once(seed: u64) {
    const ROUNDS: u64 = 14;
    let observations = with_adversary(seed, Adversary::Liar, false, ROUNDS);

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    for follower in 1..5 {
        assert!(observations.lag(follower, 2..=ROUNDS) < Duration::from_millis(500));
        assert_eq!(observations.requested[&follower], 1);
        assert_eq!(observations.grafted[&follower].len(), 1);
    }
}

/// A liar that a follower grafted before it knew anyone else has four seconds
/// to push its first certificate. Until then the follower asks the honest
/// peers for the rounds they announce. The liar is then pruned for announcing
/// instead of pushing, and disconnected when it does not confirm.
#[test_matrix([0, 1, 2, 3, 5])]
fn liar_that_was_grafted_is_disconnected(seed: u64) {
    const ROUNDS: u64 = 20;
    /// The round by which the liar is pruned and an honest peer pushes.
    const PRUNED_BY: u64 = 10;
    let observations = with_adversary(seed, Adversary::Liar, true, ROUNDS);

    assert_eq!(observations.penalized, []);
    assert_eq!(
        BTreeSet::from_iter(observations.disconnected.iter().copied()),
        every_follower_and_the_adversary(),
    );
    for follower in 1..5 {
        // While the liar is the parent, a round waits to be asked for, and
        // an honest peer answers one request a second.
        assert!(observations.lag(follower, 4..=PRUNED_BY) < Duration::from_secs(3));
        assert!(observations.lag(follower, PRUNED_BY..=ROUNDS) < Duration::from_millis(500));
        let requested = observations.requested.get(&follower).copied();
        assert!(
            requested.unwrap_or_default() <= 8,
            "follower {follower} asked {requested:?} times"
        );
        assert_eq!(observations.grafted[&follower].len(), 2);
    }
}

/// A peer that answers with certificates that do not verify is penalized and
/// disconnected by each follower it answered. Followers keep up through honest
/// peers.
#[test_matrix([0, 1, 2, 3, 5])]
fn forger_is_penalized_and_disconnected(seed: u64) {
    const ROUNDS: u64 = 10;
    let observations = with_adversary(
        seed,
        Adversary::Forger {
            grafted: BTreeSet::new(),
        },
        true,
        ROUNDS,
    );

    assert_eq!(
        BTreeSet::from_iter(observations.penalized.iter().copied()),
        every_follower_and_the_adversary(),
    );
    assert_eq!(
        BTreeSet::from_iter(observations.disconnected.iter().copied()),
        every_follower_and_the_adversary(),
    );
    for follower in 1..5 {
        assert!(observations.lag(follower, 4..=ROUNDS) < Duration::from_millis(500));
    }
}

/// A parent that accepts a graft and then sends nothing costs its followers
/// the wait for a rescue on a few rounds. It is replaced once another peer
/// delivered three rounds, and disconnected when it does not confirm the prune.
/// The round it announced to be grafted makes no difference.
#[test_matrix([0, 1, 2, 3, 5], [
    Adversary::Silent { grafted: BTreeSet::new() },
    Adversary::Squatter { grafted: BTreeSet::new() },
])]
fn silent_parent_is_rescued_then_replaced(seed: u64, behavior: Adversary) {
    const ROUNDS: u64 = 24;
    /// Rounds a follower may need to see three rescues and replace its parent.
    const REPLACED_BY: u64 = 14;
    let observations = with_adversary(seed, behavior, true, ROUNDS);

    assert_eq!(observations.penalized, []);
    assert_eq!(
        BTreeSet::from_iter(observations.disconnected.iter().copied()),
        every_follower_and_the_adversary(),
    );
    for follower in 1..5 {
        // While the silent peer is the parent, a round waits 300 ms for the
        // rescue, which a peer that has answered enough may refuse.
        assert!(observations.lag(follower, 4..=REPLACED_BY) < Duration::from_secs(4));
        // With an honest parent it does not.
        assert!(observations.lag(follower, REPLACED_BY..=ROUNDS) < Duration::from_millis(300));
        assert_eq!(observations.grafted[&follower].len(), 2);
    }
}

#[test_matrix([0, 1, 2, 3, 7])]
fn incoming_frames_do_not_delay_the_hogs_requests(seed: u64) {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 2, BLS).await;
        let (peer, mut transport) = simulation.peer().await;
        let hog = simulation.adversary(Adversary::Hog).await;
        let session = simulation
            .connect(peer, hog, Duration::from_millis(5))
            .await;

        // A fresh timer after each frame would never expire.
        for view in 1..=5 {
            let frame = wire::encode(&wire::Message::Announce(round(view)));
            transport
                .sender
                .try_send(session, Delivery::Ordered, frame)
                .unwrap();
            simulation.sleep(Duration::from_millis(50)).await;
        }
        for _ in 0..2 {
            let frame = transport.frames.try_recv().unwrap();
            assert_eq!(
                wire::decode(&frame.frame).unwrap(),
                wire::Message::Get { after: round(0) }
            );
        }
        assert!(matches!(
            transport.frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    });
}

/// A validator pushes to eight of its nine followers, so one of them at a time
/// depends on its answers to requests. Two peers that ask ten times a second
/// do not take those answers from it.
#[test_matrix([0, 1, 2, 3, 7])]
fn followers_are_answered_while_other_peers_ask_all_the_time(seed: u64) {
    const ROUNDS: u64 = 24;
    let observations = deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 12, ML_DSA_20).await;
        simulation.validator().await;
        for _ in 1..10 {
            simulation.follower().await;
        }
        for _ in 10..12 {
            simulation.adversary(Adversary::Hog).await;
        }
        for peer in 1..12 {
            simulation.connect(0, peer, Duration::from_millis(40)).await;
        }

        simulation.produce(1..=ROUNDS).await;
        simulation.sleep(Duration::from_secs(1)).await;
        simulation.finish()
    });

    assert_eq!(observations.penalized, []);
    assert_eq!(observations.disconnected, []);
    for follower in 1..10 {
        // Four peers share two answers a second, so each waits up to two
        // seconds for one.
        assert!(observations.lag(follower, 2..=ROUNDS - 4) < Duration::from_secs(3));
    }
}

/// A validator pushes to eight of its twelve followers and refuses the other
/// four. The chain stops after one round, so no later round is announced.
/// The four still reach that round: each asks for it when its graft is
/// refused, and asks again when the validator has no answer left.
#[test_matrix([0, 1, 2, 3, 5])]
fn refused_followers_reach_the_tip_of_a_chain_that_stopped(seed: u64) {
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 13, BLS).await;
        let validator = simulation.validator().await;
        let mut followers = Vec::new();
        for _ in 0..12 {
            let follower = simulation.follower().await;
            simulation
                .connect(validator, follower, Duration::from_millis(20))
                .await;
            followers.push(follower);
        }

        simulation.produce(1..=1).await;
        simulation.sleep(Duration::from_secs(4)).await;

        for follower in followers {
            assert_eq!(
                simulation.latest_verified(follower),
                Some(1),
                "follower {follower} reached the tip",
            );
        }
        let observations = simulation.finish();
        assert_eq!(observations.penalized, []);
        assert_eq!(observations.disconnected, []);
    });
}

/// A validator pushes to eight of its 25 followers and answers two requests
/// a second from the others. One of them is on a slower link, so its requests
/// always arrive after theirs. It is still answered in its turn.
///
/// Over the slowest link a refusal and the next request take a second each to
/// arrive, so the follower asks every three seconds.
#[test_matrix([0, 2], [80, 1_000])]
fn follower_on_a_slower_link_is_answered_in_turn(seed: u64, latency: u64) {
    const ROUNDS: u64 = 40;
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 26, BLS).await;
        let validator = simulation.validator().await;
        for _ in 0..24 {
            let follower = simulation.follower().await;
            simulation
                .connect(validator, follower, Duration::from_millis(10))
                .await;
        }
        let slow = simulation.follower().await;
        simulation
            .connect(validator, slow, Duration::from_millis(latency))
            .await;

        simulation.produce(1..=ROUNDS).await;
        let observations = simulation.finish();

        // Seventeen followers share the two answers a second, so each of
        // them verifies a few of the rounds.
        let verified = observations
            .verified
            .get(&slow)
            .map_or(0, |rounds| rounds.len());
        assert!(
            verified > 0,
            "the follower on the slower link verified no round"
        );
        assert_eq!(observations.penalized, []);
        assert_eq!(observations.disconnected, []);
    });
}

/// A follower gets the scheme of a new epoch late. The certificate of the
/// epoch's first round waits for the scheme, and the follower prunes its
/// parent. The chain stops two rounds later, so no later round is announced.
/// Once the follower has the scheme it still reaches the tip.
///
/// On the fast links the pruned parent only announces the two rounds. On the
/// slow links it pushes one or both of them before the prune reaches it, and
/// would not send those again.
#[test_matrix([0, 1, 2], [20, 600])]
fn follower_that_gets_a_scheme_late_reaches_the_tip_of_a_chain_that_stopped(
    seed: u64,
    latency: u64,
) {
    const TIP: u64 = 10;
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 3, BLS).await;
        let validator = simulation.validator().await;
        let relay = simulation.follower().await;
        let late = simulation.follower().await;
        let latency = Duration::from_millis(latency);
        simulation
            .connect(validator, relay, Duration::from_millis(20))
            .await;
        simulation.connect(validator, late, latency).await;
        simulation.connect(relay, late, latency).await;
        simulation.withhold_scheme(late, TIP - 2);

        simulation.produce(1..=TIP).await;
        simulation.sleep(Duration::from_secs(3)).await;
        assert_eq!(simulation.latest_verified(relay), Some(TIP));
        assert_eq!(
            simulation.latest_verified(late),
            Some(TIP - 3),
            "the follower waits for the scheme",
        );

        simulation.install_scheme(late);
        simulation.sleep(Duration::from_secs(5)).await;
        assert_eq!(
            simulation.latest_verified(late),
            Some(TIP),
            "the follower reached the tip",
        );
        let observations = simulation.finish();
        assert_eq!(observations.penalized, []);
        assert_eq!(observations.disconnected, []);
    });
}

/// A follower's only link takes up to 1.5 seconds each way. Its graft reaches
/// the validator after later rounds were announced, and the first pushed
/// certificate arrives a round trip after the graft. The follower keeps its
/// parent meanwhile and receives every later round from it.
#[test_matrix([0, 1], [800, 1_500])]
fn follower_on_a_slow_link_keeps_its_parent(seed: u64, latency: u64) {
    const ROUNDS: u64 = 30;
    // The rounds published while the first announcement and the graft are on
    // their way are not pushed.
    let missed = 2 * latency / 500 + 1;
    deterministic::Runner::seeded(seed).start(|context| async move {
        let mut simulation = Simulation::new(context, 2, BLS).await;
        let validator = simulation.validator().await;
        let follower = simulation.follower().await;
        simulation
            .connect(validator, follower, Duration::from_millis(latency))
            .await;

        simulation.produce(1..=ROUNDS).await;
        simulation.sleep(Duration::from_secs(2)).await;
        let observations = simulation.finish();

        assert_eq!(observations.grafted[&follower].len(), 1);
        assert_eq!(observations.requested.get(&follower), None);
        let verified = observations.verified[&follower].len() as u64;
        assert!(
            verified >= ROUNDS - missed,
            "the follower verified {verified} of {ROUNDS} rounds"
        );
        assert_eq!(observations.penalized, []);
        assert_eq!(observations.disconnected, []);
    });
}

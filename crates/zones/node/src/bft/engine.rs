//! Wires simplex consensus, marshal, buffered broadcast, and the marshal resolver together.

use std::{future::Future, num::NonZeroUsize, time::Duration};

use commonware_actor::Feedback;
use commonware_broadcast::buffered;
use commonware_consensus::{
    Reporter,
    marshal::{
        self, Update,
        standard::{Inline, Standard},
    },
    simplex::{
        self,
        config::{Floor, ForwardPolicy, SkipPolicy},
        elector::{Config as _, Elector as _, RoundRobin, RoundRobinElector},
        scheme::ed25519,
        types::{Activity, Context},
    },
    types::{Epoch, FixedEpocher, Round, TermLength, View, ViewDelta},
};
use commonware_cryptography::{
    Digested, Signer as _,
    certificate::{ConstantProvider, Verifier as _},
    ed25519::{PrivateKey, PublicKey},
};
use commonware_p2p::{Blocker, Provider, Receiver, Sender};
use commonware_parallel::Sequential;
use commonware_runtime::{Clock, Handle, Metrics, Spawner, Storage, buffer::paged::CacheRef};
use commonware_storage::archive::immutable;
use commonware_utils::{NZDuration, NZU16, NZU64, NZUsize, acknowledgement::Exact, ordered::Set};
use eyre::{OptionExt as _, WrapErr as _};
use rand_core::CryptoRng;
use tracing::info;
use zone_p2p::{ConsensusLeader, CurrentLeader};

use super::block::{Block, Digest};

const MAILBOX_SIZE: NonZeroUsize = NZUsize!(1024);
const PAGE_SIZE: std::num::NonZeroU16 = NZU16!(4_096);
const PAGE_CACHE_CAPACITY: NonZeroUsize = NZUsize!(4_096);
const REPLAY_BUFFER: NonZeroUsize = NZUsize!(8 * 1024 * 1024);
const WRITE_BUFFER: NonZeroUsize = NZUsize!(1024 * 1024);
const IMMUTABLE_ITEMS_PER_SECTION: std::num::NonZeroU64 = NZU64!(262_144);
const PRUNABLE_ITEMS_PER_SECTION: std::num::NonZeroU64 = NZU64!(4_096);
/// Views of votes and unfinalized blocks retained behind the latest finalization.
const VIEW_RETENTION: ViewDelta = ViewDelta::new(256);
/// Proposed blocks the broadcast buffer keeps per peer.
const BROADCAST_DEQUE_SIZE: usize = 16;
const MAX_REPAIR: NonZeroUsize = NZUsize!(20);
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);
const FETCH_RETRY_DELAY: Duration = Duration::from_millis(100);
/// How often a participant rebroadcasts its nullify vote for a timed-out view.
const TIMEOUT_RETRY: Duration = Duration::from_secs(10);

/// Zone consensus signs with the members' Ed25519 P2P identities, without a DKG.
pub(crate) type Scheme = ed25519::Scheme;
/// Marshal mailbox for zone blocks.
pub(crate) type Mailbox = marshal::core::Mailbox<Scheme, Standard<Block>>;

/// Consensus settings. Only `term_length` must match across members; the timeouts are local.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Config {
    /// Consecutive views one member leads, from the manifest.
    pub(crate) term_length: TermLength,
    /// How long to wait for the leader's proposal before voting to nullify the view.
    pub(crate) leader_timeout: Duration,
    /// How long to wait for a proposal to certify before voting to nullify the view.
    pub(crate) certification_timeout: Duration,
    /// How long an entered view may stay unfinalized before this member abandons the term,
    /// evicting a leader that keeps views alive without finalizing them.
    pub(crate) stall_timeout: Duration,
}

impl Config {
    /// Round-robin stable leaders: one member leads every view of a term, and a nullified term
    /// passes leadership to the next member in key order.
    pub(crate) fn elector(&self) -> RoundRobin {
        // No optimistic views: proposals and verification run on certified parents only.
        RoundRobin::default().with_term(self.term_length, self.stall_timeout, ViewDelta::zero())
    }
}

/// Resolves the leader of a consensus round.
#[derive(Clone)]
struct Leaders {
    participants: Set<PublicKey>,
    elector: RoundRobinElector<Scheme>,
}

impl Leaders {
    /// Builds the elector every member runs for `participants`.
    fn new(config: &Config, participants: Set<PublicKey>) -> Self {
        let elector = config.elector().build(&participants);
        Self {
            participants,
            elector,
        }
    }

    /// The member that leads `round`.
    fn leader(&self, round: Round) -> PublicKey {
        self.participants[usize::from(self.elector.elect(round, ()))].clone()
    }

    /// The leader of the term containing `view`.
    fn of_view(&self, view: View) -> ConsensusLeader {
        ConsensusLeader {
            term: view.term_index(self.elector.terms().length()),
            leader: self.leader(Round::new(Epoch::zero(), view)),
        }
    }

    /// The leader of the view the local voter enters once simplex reports `activity`, or
    /// `None` when the activity enters no view.
    ///
    /// Mirrors the simplex voter, which reports every certificate it advances on: a certified
    /// notarization or a finalization enters the next view, and a nullification skips the rest
    /// of its term to the next term's first view.
    fn entered(&self, activity: &Activity<Scheme, Digest>) -> Option<ConsensusLeader> {
        let view = match activity {
            Activity::Certification(notarization) => notarization.proposal.round.view().next(),
            Activity::Finalization(finalization) => finalization.proposal.round.view().next(),
            Activity::Nullification(nullification) => nullification
                .round
                .view()
                .next_term_start(self.elector.terms().length()),
            _ => return None,
        };
        Some(self.of_view(view))
    }
}

/// Simplex reporter that publishes the leader of every term the local voter enters, then
/// forwards the activity.
#[derive(Clone)]
struct LeaderReporter<R> {
    inner: R,
    leaders: Leaders,
    current: CurrentLeader,
}

impl<R> LeaderReporter<R> {
    /// Wraps `inner` and publishes the leader of view 1, which simplex enters on start before
    /// replaying the certificates it journaled.
    fn new(inner: R, leaders: Leaders, current: CurrentLeader) -> Self {
        let reporter = Self {
            inner,
            leaders,
            current,
        };
        reporter.publish(reporter.leaders.of_view(View::new(1)));
        reporter
    }

    fn publish(&self, entered: ConsensusLeader) {
        let (term, leader) = (entered.term, entered.leader.clone());
        if self.current.advance(entered) {
            info!(target: "zone::consensus", term, %leader, "Entered consensus term");
        }
    }
}

impl<R> Reporter for LeaderReporter<R>
where
    R: Reporter<Activity = Activity<Scheme, Digest>>,
{
    type Activity = Activity<Scheme, Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Some(entered) = self.leaders.entered(&activity) {
            self.publish(entered);
        }
        self.inner.report(activity)
    }
}

/// The five P2P channels consensus runs on.
pub(crate) struct Channels<S, R> {
    pub(crate) votes: (S, R),
    pub(crate) certificates: (S, R),
    pub(crate) resolver: (S, R),
    pub(crate) broadcast: (S, R),
    pub(crate) marshal: (S, R),
}

/// One member's consensus engine.
pub(crate) struct Engine<TPeers, TBlocker> {
    pub(crate) config: Config,
    /// This member's Ed25519 identity, which signs its votes.
    pub(crate) signer: PrivateKey,
    /// Every voter, i.e. the manifest's quorum members.
    pub(crate) participants: Set<PublicKey>,
    /// Domain separator for votes.
    pub(crate) namespace: Vec<u8>,
    /// Peer sets of the network the channels belong to.
    pub(crate) peers: TPeers,
    /// Blocks misbehaving peers on that network.
    pub(crate) blocker: TBlocker,
    /// Prefix of every storage partition.
    pub(crate) partition_prefix: String,
    /// The block consensus starts from.
    pub(crate) genesis: Block,
    /// Finalized blocks marshal hands out before the application acknowledges them.
    pub(crate) max_pending_acks: NonZeroUsize,
    /// Receives the leader of every term this member's voter enters.
    pub(crate) leader: CurrentLeader,
}

impl<TPeers, TBlocker> Engine<TPeers, TBlocker>
where
    TPeers: Provider<PublicKey = PublicKey>,
    TBlocker: Blocker<PublicKey = PublicKey> + Sync,
{
    /// Initializes storage and runs consensus until one of its actors stops.
    ///
    /// `application` receives the marshal mailbox and returns the application and a task
    /// that runs beside the actors, such as the one applying finalized blocks.
    pub(crate) async fn run<E, S, R, A, F>(
        self,
        context: E,
        channels: Channels<S, R>,
        application: impl FnOnce(Mailbox) -> eyre::Result<(A, F)>,
    ) -> eyre::Result<()>
    where
        E: Clock + CryptoRng + rand_core::Rng + Spawner + Storage + Metrics,
        S: Sender<PublicKey = PublicKey>,
        R: Receiver<PublicKey = PublicKey>,
        A: commonware_consensus::Application<
                E,
                Block = Block,
                SigningScheme = Scheme,
                Context = Context<Digest, PublicKey>,
                Input = (),
            > + Reporter<Activity = Update<Block, Exact>>,
        F: Future<Output = eyre::Result<()>> + Send + 'static,
    {
        let Self {
            config,
            signer,
            participants,
            namespace,
            peers,
            blocker,
            partition_prefix,
            genesis,
            max_pending_acks,
            leader,
        } = self;
        let public_key = signer.public_key();
        let leaders = Leaders::new(&config, participants.clone());
        let scheme = Scheme::signer(&namespace, participants, signer)
            .ok_or_eyre("this node's Ed25519 key is not a consensus participant")?;
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_CAPACITY);
        // Zones have a fixed voter set, so consensus runs in one epoch that never ends.
        let epocher = FixedEpocher::new(NZU64!(u64::MAX));
        let genesis_digest = commonware_cryptography::Digestible::digest(&genesis);

        let finalizations_by_height = immutable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(
                &format!("{partition_prefix}-finalizations-by-height"),
                &page_cache,
                Scheme::certificate_codec_config_unbounded(),
            ),
        )
        .await
        .wrap_err("failed to initialize the finalizations archive")?;
        // TODO: serve old blocks from reth instead of keeping every finalized block twice.
        let finalized_blocks = immutable::Archive::init(
            context.child("finalized_blocks"),
            archive_config(
                &format!("{partition_prefix}-finalized-blocks"),
                &page_cache,
                (),
            ),
        )
        .await
        .wrap_err("failed to initialize the finalized blocks archive")?;

        let (marshal, mailbox, _) = marshal::core::Actor::init(
            context.child("marshal"),
            finalizations_by_height,
            finalized_blocks,
            marshal::Config {
                provider: ConstantProvider::new(scheme.clone()),
                epocher: epocher.clone(),
                start: marshal::Start::Genesis(Digested::from(genesis)),
                partition_prefix: format!("{partition_prefix}-marshal"),
                mailbox_size: MAILBOX_SIZE,
                view_retention: VIEW_RETENTION,
                prunable_items_per_section: PRUNABLE_ITEMS_PER_SECTION,
                page_cache: page_cache.clone(),
                replay_buffer: REPLAY_BUFFER,
                key_write_buffer: WRITE_BUFFER,
                value_write_buffer: WRITE_BUFFER,
                block_codec_config: (),
                max_repair: MAX_REPAIR,
                max_pending_acks,
                strategy: Sequential,
            },
        )
        .await;

        let (broadcast, buffer) = buffered::Engine::new(
            context.child("broadcast"),
            buffered::Config {
                public_key: public_key.clone(),
                mailbox_size: MAILBOX_SIZE,
                deque_size: BROADCAST_DEQUE_SIZE,
                priority: false,
                codec_config: (),
                peer_provider: peers.clone(),
                blocker: blocker.clone(),
                strategy: Sequential,
            },
        );
        let resolver = marshal::resolver::p2p::init(
            context.child("marshal_resolver"),
            marshal::resolver::p2p::Config {
                public_key,
                peer_provider: peers,
                mailbox_size: MAILBOX_SIZE,
                blocker: blocker.clone(),
                fetch_timeout: NZDuration!(FETCH_TIMEOUT),
                fetch_retry_delay: FETCH_RETRY_DELAY,
                priority_requests: false,
                priority_responses: false,
            },
            channels.marshal,
        );

        let (application, task) = application(mailbox.clone())?;
        let inline = Inline::new(
            context.child("application"),
            application.clone(),
            mailbox,
            epocher,
        );
        let simplex = simplex::Engine::new(
            context.child("simplex"),
            simplex::Config {
                scheme,
                elector: config.elector(),
                blocker,
                automaton: inline.clone(),
                relay: inline.clone(),
                reporter: LeaderReporter::new(inline, leaders, leader),
                track_historical_votes: false,
                strategy: Sequential,
                partition: format!("{partition_prefix}-simplex"),
                mailbox_size: MAILBOX_SIZE,
                epoch: Epoch::zero(),
                floor: Floor::Genesis(genesis_digest),
                replay_buffer: REPLAY_BUFFER,
                write_buffer: WRITE_BUFFER,
                page_cache,
                leader_timeout: config.leader_timeout,
                certification_timeout: config.certification_timeout,
                timeout_retry: TIMEOUT_RETRY,
                view_retention: VIEW_RETENTION,
                skip: SkipPolicy::Disabled,
                fetch_timeout: NZDuration!(FETCH_TIMEOUT),
                fetch_retry_delay: FETCH_RETRY_DELAY,
                forward: ForwardPolicy::Disabled,
            },
        );

        let task = context.child("application_task").spawn(|_| task);
        let tasks = [
            broadcast.start(channels.broadcast),
            marshal.start(application, buffer, resolver),
            simplex.start(channels.votes, channels.certificates, channels.resolver),
        ];
        tokio::select! {
            result = Handle::select(tasks) => {
                result.wrap_err("a consensus actor failed")?;
                eyre::bail!("a consensus actor stopped unexpectedly")
            }
            result = task => result.wrap_err("the consensus application task failed")?,
        }
    }
}

fn archive_config<C>(
    partition: &str,
    page_cache: &CacheRef,
    codec_config: C,
) -> immutable::Config<C> {
    immutable::Config {
        metadata_partition: format!("{partition}-metadata"),
        freezer_table_partition: format!("{partition}-freezer-table"),
        freezer_table_initial_size: 1 << 16,
        freezer_table_resize_frequency: 4,
        freezer_table_resize_chunk_size: 1 << 16,
        freezer_key_partition: format!("{partition}-freezer-key"),
        freezer_key_page_cache: page_cache.clone(),
        freezer_value_partition: format!("{partition}-freezer-value"),
        freezer_value_target_size: 1 << 30,
        freezer_value_compression: Some(3),
        ordinal_partition: format!("{partition}-ordinal"),
        items_per_section: IMMUTABLE_ITEMS_PER_SECTION,
        codec_config,
        replay_buffer: REPLAY_BUFFER,
        freezer_key_write_buffer: WRITE_BUFFER,
        freezer_value_write_buffer: WRITE_BUFFER,
        ordinal_write_buffer: WRITE_BUFFER,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bft::block::{digest, tests::block};
    use alloy_consensus::BlockHeader as _;
    use alloy_primitives::B256;
    use commonware_consensus::{
        marshal::ancestry::Ancestry,
        simplex::types::{
            Finalization, Finalize, Notarization, Notarize, Nullification, Nullify, Proposal,
        },
        types::Height,
    };
    use commonware_p2p::simulated::{self, Link};
    use commonware_runtime::{Quota, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{Acknowledgement as _, NZU32, non_empty, probability};
    use futures::StreamExt as _;
    use std::sync::{Arc, Mutex};
    use test_case::test_case;

    const MEMBERS: u64 = 4;
    const NAMESPACE: &[u8] = b"zone-consensus-test";

    /// Each finalized tip with the leader of its round, in report order.
    type FinalizedLog = Arc<Mutex<Vec<(Height, PublicKey)>>>;
    const QUOTA: Quota = Quota::per_second(NZU32!(10_000));

    fn config(term_length: u32) -> Config {
        Config {
            term_length: TermLength::new(std::num::NonZeroU32::new(term_length).unwrap()),
            leader_timeout: Duration::from_secs(1),
            certification_timeout: Duration::from_secs(2),
            stall_timeout: Duration::from_secs(3),
        }
    }

    fn members() -> (Vec<PrivateKey>, Set<PublicKey>) {
        let keys = (0..MEMBERS).map(PrivateKey::from_seed).collect::<Vec<_>>();
        let participants = Set::from_iter_dedup(keys.iter().map(|key| key.public_key()));
        (keys, participants)
    }

    #[test]
    fn stable_leader_keeps_its_whole_term_then_rotates() {
        let (_, participants) = members();
        let leaders = Leaders::new(&config(4), participants);
        let leader = |view| leaders.leader(Round::new(Epoch::zero(), View::new(view)));

        assert!((2..=4).all(|view| leader(view) == leader(1)));
        assert_ne!(leader(5), leader(1));
        assert!((6..=8).all(|view| leader(view) == leader(5)));
        // Every member leads one term per rotation.
        let rotation = (0..MEMBERS)
            .map(|term| leader(term * 4 + 1))
            .collect::<Vec<_>>();
        assert_eq!(Set::from_iter_dedup(rotation).len(), MEMBERS as usize);
    }

    fn signers() -> Vec<Scheme> {
        let (keys, participants) = members();
        keys.into_iter()
            .map(|key| Scheme::signer(NAMESPACE, participants.clone(), key).unwrap())
            .collect()
    }

    fn proposal(view: u64) -> Proposal<Digest> {
        Proposal::new(
            Round::new(Epoch::zero(), View::new(view)),
            View::new(view - 1),
            digest(B256::ZERO),
        )
    }

    fn notarization(view: u64) -> Notarization<Scheme, Digest> {
        let signers = signers();
        let votes = signers
            .iter()
            .map(|signer| Notarize::sign(signer, proposal(view)).unwrap());
        Notarization::from_owned_notarizes(&signers[0], non_empty![@votes], &Sequential).unwrap()
    }

    fn finalization(view: u64) -> Finalization<Scheme, Digest> {
        let signers = signers();
        let votes = signers
            .iter()
            .map(|signer| Finalize::sign(signer, proposal(view)).unwrap());
        Finalization::from_owned_finalizes(&signers[0], non_empty![@votes], &Sequential).unwrap()
    }

    fn nullification(view: u64) -> Nullification<Scheme> {
        let signers = signers();
        let round = Round::new(Epoch::zero(), View::new(view));
        let votes = signers
            .iter()
            .map(|signer| Nullify::sign::<Digest>(signer, round).unwrap());
        Nullification::from_owned_nullifies(&signers[0], non_empty![@votes], &Sequential).unwrap()
    }

    #[test_case(Activity::Certification(notarization(1)) => Some(1); "certification within a term")]
    #[test_case(Activity::Certification(notarization(4)) => Some(2); "certification of the last view of a term")]
    #[test_case(Activity::Finalization(finalization(3)) => Some(1); "finalization within a term")]
    #[test_case(Activity::Finalization(finalization(4)) => Some(2); "finalization of the last view of a term")]
    #[test_case(Activity::Nullification(nullification(2)) => Some(2); "nullification skips to the next term start")]
    #[test_case(Activity::Nullification(nullification(5)) => Some(3); "nullification of the first view of a term")]
    #[test_case(Activity::Nullification(nullification(8)) => Some(3); "nullification of the last view of a term")]
    #[test_case(Activity::Notarization(notarization(4)) => None; "notarization enters no view")]
    fn activity_enters_the_term_its_view_belongs_to(
        activity: Activity<Scheme, Digest>,
    ) -> Option<u64> {
        let (_, participants) = members();
        let leaders = Leaders::new(&config(4), participants);
        let entered = leaders.entered(&activity)?;
        // Every view of a term shares its leader, so the last view's names it too.
        let last_view = Round::new(Epoch::zero(), View::new(entered.term * 4));
        assert_eq!(entered.leader, leaders.leader(last_view));
        Some(entered.term)
    }

    /// Proposes empty child blocks, accepts every proposal, and records the leader of every
    /// finalized round.
    #[derive(Clone)]
    struct TestApplication {
        leaders: Leaders,
        finalized: FinalizedLog,
    }

    impl<E: Send> commonware_consensus::Application<E> for TestApplication {
        type SigningScheme = Scheme;
        type Context = Context<Digest, PublicKey>;
        type Block = Block;
        type Input = ();

        async fn propose(
            &mut self,
            (_, context): (E, Self::Context),
            mut ancestry: impl Ancestry<Block>,
            (): (),
        ) -> Option<Digested<Block>> {
            let parent = ancestry.next().await?;
            let parent = parent.inner().sealed_block();
            Some(
                block(
                    parent.number() + 1,
                    parent.hash(),
                    context.round.view().get(),
                )
                .into(),
            )
        }

        async fn verify(&mut self, _: (E, Self::Context), _: impl Ancestry<Block>) -> bool {
            true
        }
    }

    impl Reporter for TestApplication {
        type Activity = Update<Block, Exact>;

        fn report(&mut self, activity: Self::Activity) -> commonware_actor::Feedback {
            match activity {
                Update::Tip(round, height, _) => self
                    .finalized
                    .lock()
                    .unwrap()
                    .push((height, self.leaders.leader(round))),
                Update::Block(_, ack) => ack.acknowledge(),
            }
            commonware_actor::Feedback::Ok
        }
    }

    async fn wait_for_tip(
        context: &deterministic::Context,
        finalized: &[(PublicKey, FinalizedLog)],
        height: u64,
    ) {
        while !finalized.iter().all(|(_, log)| {
            log.lock()
                .unwrap()
                .last()
                .is_some_and(|(tip, _)| tip.get() >= height)
        }) {
            commonware_runtime::Clock::sleep(context, Duration::from_millis(50)).await;
        }
    }

    #[test]
    fn blocks_finalize_and_leadership_moves_after_the_leader_is_partitioned() {
        deterministic::Runner::timed(Duration::from_secs(300)).start(|context| async move {
            let (keys, participants) = members();
            let (network, oracle) = simulated::Network::new_with_peers(
                context.child("network"),
                simulated::Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(MEMBERS as usize),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
                participants.clone(),
            )
            .await;
            network.start();
            for from in participants.iter() {
                for to in participants.iter().filter(|to| *to != from) {
                    oracle
                        .add_link(
                            from.clone(),
                            to.clone(),
                            Link {
                                latency: Duration::from_millis(10),
                                jitter: Duration::from_millis(1),
                                success_rate: probability!(1.0),
                            },
                        )
                        .await
                        .unwrap();
                }
            }

            // Long terms: only a stall moves leadership within this test.
            let config = config(1_000);
            let leaders = Leaders::new(&config, participants.clone());
            let genesis = block(0, B256::ZERO, 0);
            let mut finalized = Vec::new();
            let mut current_leaders = Vec::new();
            for (index, key) in keys.into_iter().enumerate() {
                let control = oracle.control(key.public_key());
                let channels = Channels {
                    votes: control.register(0, QUOTA).await.unwrap(),
                    certificates: control.register(1, QUOTA).await.unwrap(),
                    resolver: control.register(2, QUOTA).await.unwrap(),
                    broadcast: control.register(3, QUOTA).await.unwrap(),
                    marshal: control.register(4, QUOTA).await.unwrap(),
                };
                let log = Arc::new(Mutex::new(Vec::new()));
                finalized.push((key.public_key(), log.clone()));
                let current = CurrentLeader::default();
                current_leaders.push((key.public_key(), current.clone()));
                let application = TestApplication {
                    leaders: leaders.clone(),
                    finalized: log,
                };
                let engine = Engine {
                    config,
                    signer: key,
                    participants: participants.clone(),
                    namespace: NAMESPACE.to_vec(),
                    peers: oracle.manager(),
                    blocker: control,
                    partition_prefix: format!("member-{index}"),
                    genesis: genesis.clone(),
                    max_pending_acks: NZUsize!(16),
                    leader: current,
                };
                context
                    .child("member")
                    .with_attribute("index", index)
                    .spawn(move |context| {
                        engine.run(context, channels, move |_| {
                            Ok((application, std::future::pending()))
                        })
                    });
            }

            wait_for_tip(&context, &finalized, 10).await;
            let first_term = leaders.of_view(View::new(1));
            let first_leader = first_term.leader.clone();
            for (_, log) in &finalized {
                assert!(
                    log.lock()
                        .unwrap()
                        .iter()
                        .all(|(_, leader)| *leader == first_leader)
                );
            }
            for (_, current) in &current_leaders {
                assert_eq!(current.get(), Some(first_term.clone()));
            }

            // Partition the leader away. The others nullify its term and the next member takes
            // over.
            for peer in participants.iter().filter(|peer| **peer != first_leader) {
                oracle
                    .remove_link(first_leader.clone(), peer.clone())
                    .await
                    .unwrap();
                oracle
                    .remove_link(peer.clone(), first_leader.clone())
                    .await
                    .unwrap();
            }
            finalized.retain(|(member, _)| *member != first_leader);
            let crash_height = finalized[0].1.lock().unwrap().last().unwrap().0.get();
            wait_for_tip(&context, &finalized, crash_height + 10).await;
            for (_, log) in &finalized {
                let (_, leader) = log.lock().unwrap().last().unwrap().clone();
                assert_ne!(leader, first_leader);
            }
            // The nullification skips the rest of the first term, so the survivors enter the
            // second term at its first view and follow its leader.
            let second_term = leaders.of_view(View::new(1_001));
            assert_eq!(second_term.term, 2);
            assert_ne!(second_term.leader, first_leader);
            for (_, current) in current_leaders
                .iter()
                .filter(|(member, _)| *member != first_leader)
            {
                assert_eq!(current.get(), Some(second_term.clone()));
            }
        });
    }
}

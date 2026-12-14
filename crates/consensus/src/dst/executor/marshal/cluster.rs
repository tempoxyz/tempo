//! Four real Simplex engines over the simulated P2P transport. Each validator
//! has its own marshal, broadcast buffer, resolver, executor and block store.

use std::{
    collections::BTreeMap,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use commonware_broadcast::buffered;
use commonware_codec::{Copying, DecodeExt as _, Encode as _};
use commonware_consensus::{
    Heightable as _, Reporters,
    marshal::{
        self, core,
        resolver::p2p,
        standard::{Deferred, Standard},
    },
    simplex::{
        self,
        config::{Floor, ForwardPolicy, SkipBudget, SkipPolicy},
        elector,
        scheme::bls12381_threshold::vrf::Scheme,
    },
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Digested, Signer as _,
    bls12381::primitives::variant::MinSig,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_p2p::{
    simulated::{self, Link, Network},
    utils::mux::{Builder as _, MuxHandle, Muxer},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Handle, Quota, Spawner as _, Supervisor as _, buffer::paged::CacheRef,
    deterministic,
};
use commonware_storage::archive::immutable;
use commonware_utils::{
    NZDuration, NZU16, NZU32, NZUsize, TryFromIterator as _, acknowledgement::Exact, ordered,
    probability, vec::NonEmptyVec,
};
use eyre::{OptionExt as _, ensure};
use futures::FutureExt as _;
use parking_lot::Mutex;
use rand::{SeedableRng as _, rngs::StdRng};
use reth_node_core::primitives::SealedBlock;
use tempo_chainspec::NetworkIdentity;
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;

mod application;
mod observer;

use application::{BoundaryGate, Builder, Epochs, Transition};
use observer::{Journal, Witness};

use super::{Dispatch, Publication};
use crate::{
    alias,
    consensus::{Digest, block::Block},
    dkg::manager,
    dst::executor::{Features, Heights, Op, Report, SLEEPS, Setup, count},
    epoch::SchemeProvider,
    executor::{
        self, ExecutionLayer as _,
        harness::{FakeExecution, FinalizedRecorder, built_payload, make_block_with_parent_view},
    },
    gossip::Certificate,
    storage,
    test_utils::dkg_for_players,
};

const QUOTA: Quota = Quota::per_second(NZU32!(4096));
const LEADER_TIMEOUT: Duration = Duration::from_millis(80);
const PROMPT: Duration = Duration::from_millis(1);
const LATE: Duration = Duration::from_millis(200);
const TICK: Duration = Duration::from_millis(2);
const DRAIN: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkFault {
    Healthy,
    Isolated,
    NoSend,
    NoReceive,
    Loss,
    Delay,
}

impl LinkFault {
    /// Apply both ends of a directed link. Loss and delay are symmetric.
    fn outgoing(self, destination: Self) -> Option<Self> {
        if matches!(self, Self::Isolated | Self::NoSend)
            || matches!(destination, Self::Isolated | Self::NoReceive)
        {
            return None;
        }
        if self == Self::Delay || destination == Self::Delay {
            return Some(Self::Delay);
        }
        if self == Self::Loss || destination == Self::Loss {
            return Some(Self::Loss);
        }
        Some(Self::Healthy)
    }
}

struct Validator {
    /// Long-lived tasks that must stay up while Simplex restarts.
    tasks: Vec<Handle<()>>,
    /// This validator's independent engine state and payload queue.
    execution: FakeExecution,
    /// Finalized block queries and catch-up hints to the local marshal.
    marshal: alias::marshal::Mailbox,
    /// Heights published by the executor, in delivery order.
    reports: FinalizedRecorder,
    /// Blocks sent by marshal, including those awaiting execution.
    deliveries: Arc<Mutex<Vec<(u64, Digest)>>>,
    /// Last observed application acknowledgement cursor.
    processed: u64,
    /// Parent of the short-lived engine tasks.
    context: deterministic::Context,
    /// Persistent journal namespace for this validator only.
    prefix: String,
    /// Peer handle for registering channels and reporting misbehavior.
    control: simulated::Control<PublicKey, deterministic::Context>,
    /// Vote routes keyed by epoch, with a fallback for future votes.
    votes: MuxHandle<simulated::Sender<PublicKey, deterministic::Context>>,
    /// Certificate routes keyed by epoch.
    certificates: MuxHandle<simulated::Sender<PublicKey, deterministic::Context>>,
    /// Simplex fetch routes keyed by epoch, separate from marshal's resolver.
    resolver: MuxHandle<simulated::Sender<PublicKey, deterministic::Context>>,
    /// Epoch used by the fallback vote route; absent between engines.
    watching: Arc<Mutex<Option<Epoch>>>,
    /// Schemes marshal uses to verify certificates, including past epochs.
    provider: SchemeProvider,
    /// Last epoch entered, initially zero.
    epoch: Epoch,
    /// Genesis digest or the finalized boundary that opened this epoch.
    anchor: Digest,
    /// Unique engine task index, including same-epoch restarts.
    generation: u64,
    /// Local signer or verifier installed by the DKG manager.
    scheme: Scheme<PublicKey, MinSig>,
    /// Vote and certificate history shared by all peers and generations.
    witness: Arc<Mutex<Witness>>,
    /// Pending DKG instructions in emission order.
    transitions: Epochs,
    /// Current engine task, absent before entry and after exit.
    active: Option<Handle<()>>,
    /// Application retained across engine restarts.
    builder: Builder,
    /// Fixed mapping from block heights to epochs.
    epocher: FixedEpocher,
    /// Enable inactive-leader skipping when setup flag 3 is set.
    skip: bool,
    /// Journal page cache shared across engines on this validator.
    pages: CacheRef,
}

impl Validator {
    async fn start_simplex(&mut self) -> eyre::Result<()> {
        let runtime = self
            .context
            .child("engine")
            .with_attribute("generation", self.generation);
        self.generation += 1;
        let events = self.builder.events.clone();
        let witness = self.witness.clone();

        let scheme = self.scheme.clone();
        let control = self.control.clone();
        let channel = self.epoch.get();
        let votes = self.votes.register(channel).await?;
        let certificates = self.certificates.register(channel).await?;
        let resolver = self.resolver.register(channel).await?;
        let builder = self.builder.clone();
        let marshal = self.marshal.clone();
        let epocher = self.epocher.clone();
        let epoch = self.epoch;
        let prefix = self.prefix.clone();
        let anchor = self.anchor;
        let pages = self.pages.clone();
        let skip = if self.skip {
            SkipPolicy::Enabled {
                timeout: Duration::from_millis(350),
                budget: SkipBudget::Participants,
            }
        } else {
            SkipPolicy::Disabled
        };
        // Construct inside the generation task so aborting it also cancels
        // the batcher, voter and resolver, not just the outer engine.
        self.active = Some(runtime.spawn(move |runtime| async move {
            let adapter = Deferred::new(runtime.child("adapter"), builder, marshal, epocher);
            let consensus = simplex::Engine::new(
                runtime.child("simplex"),
                simplex::Config {
                    scheme,
                    elector: elector::Random::<commonware_cryptography::Sha256>::new(
                        elector::RandomVersion::V1,
                    ),
                    epoch,
                    floor: Floor::Genesis(anchor),
                    partition: format!("{prefix}-simplex-{epoch}"),
                    blocker: control.clone(),
                    strategy: Sequential,
                    reporter: Journal {
                        witness,
                        relay: adapter.clone(),
                        events: events.clone(),
                    },
                    automaton: adapter.clone(),
                    relay: adapter,
                    mailbox_size: NZUsize!(128),
                    replay_buffer: NZUsize!(16384),
                    write_buffer: NZUsize!(4096),
                    page_cache: pages,
                    leader_timeout: LEADER_TIMEOUT,
                    certification_timeout: Duration::from_millis(150),
                    timeout_retry: Duration::from_millis(100),
                    fetch_timeout: NZDuration!(Duration::from_millis(100)),
                    fetch_retry_delay: Duration::from_millis(10),
                    view_retention: ViewDelta::new(10),
                    skip,
                    forward: ForwardPolicy::Disabled,
                    track_historical_votes: true,
                },
            );
            consensus
                .start(votes, certificates, resolver)
                .await
                .expect("engine task stopped");
        }));
        *self.watching.lock() = Some(self.epoch);
        Ok(())
    }
}

/// Run one bounded network trace, then reconnect every validator and check
/// that they process the same final block and install the same polynomial.
pub(in crate::dst::executor) async fn simulate(
    context: deterministic::Context,
    setup: Setup,
    ops: Vec<Op>,
    progress: Arc<Mutex<usize>>,
) -> eyre::Result<Report> {
    let epoch_len = 6 + setup.prehistory;
    let epochs = if setup.validator { 2 } else { 1 };
    let length = epochs * epoch_len - 1;
    let epocher = FixedEpocher::new(NonZeroU64::new(epoch_len).expect("nonempty epoch"));
    let keys: BTreeMap<_, _> = (0..4)
        .map(|i| {
            let private = PrivateKey::from_seed(100 + i);
            (private.public_key(), private)
        })
        .collect();
    let players = ordered::Set::try_from_iter(keys.keys().cloned()).expect("distinct validators");
    let fixture = dkg_for_players(&mut StdRng::seed_from_u64(7), Epoch::zero(), players);
    let validators: Vec<_> = fixture.outcome.players().iter().cloned().collect();
    let mut genesis = tempo_primitives::Block::default();
    genesis.header.inner.extra_data = fixture.outcome.encode().into();
    let genesis = &Block::from_execution_block_unchecked(SealedBlock::seal_slow(genesis));
    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        simulated::Config {
            max_size: 1024 * 1024,
            max_peers_per_set: NZUsize!(4),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        validators.clone(),
    )
    .await;
    let network = network.start();
    let good = Link {
        latency: setup.latency,
        jitter: setup.jitter,
        success_rate: probability!(1.0),
    };
    for source in &validators {
        for dest in &validators {
            if source != dest {
                oracle
                    .add_link(source.clone(), dest.clone(), good.clone())
                    .await?;
            }
        }
    }
    let events = Arc::new(Mutex::new(Features::default()));
    let gate = Arc::new(Mutex::new(BoundaryGate::Idle));
    let witness = Arc::<Mutex<Witness>>::default();
    let mut nodes = Vec::new();
    for (index, (key, scheme)) in validators.iter().zip(fixture.schemes).enumerate() {
        let node = context.child("validator").with_attribute("id", index);
        let control = oracle.control(key.clone());
        let pages = CacheRef::new(NZU16!(4096), NZUsize!(128));
        let prefix = format!("v{index}");
        let execution = FakeExecution::from_genesis(genesis.clone());
        if setup.side_branch_head {
            execution.retain_canonical_head();
        }
        let mut cfg = storage::finalizations_config(&prefix, pages.clone());
        cfg.freezer_table_initial_size = 256;
        cfg.replay_buffer = NZUsize!(16384);
        cfg.freezer_key_write_buffer = NZUsize!(4096);
        cfg.freezer_value_write_buffer = NZUsize!(4096);
        cfg.ordinal_write_buffer = NZUsize!(4096);
        let certificates =
            immutable::Archive::<_, Digest, Certificate>::init(node.child("certificates"), cfg)
                .await?;
        let blocks =
            storage::init_finalized_blocks(&node, &prefix, pages.clone(), execution.clone(), 8)
                .await?;
        let provider = SchemeProvider::new();
        assert!(provider.register(Epoch::zero(), scheme.clone()));
        let (actor, marshal, _) = core::Actor::<_, Standard<Block>, _, _, _, _, _, Exact>::init(
            node.child("marshal"),
            certificates,
            blocks,
            marshal::Config {
                provider: provider.clone(),
                epocher: epocher.clone(),
                start: marshal::Start::Genesis(Digested::from(genesis.clone())),
                partition_prefix: prefix.clone(),
                mailbox_size: NZUsize!(128),
                view_retention: ViewDelta::new(10),
                prunable_items_per_section: commonware_utils::NZU64!(4),
                page_cache: pages.clone(),
                replay_buffer: NZUsize!(16384),
                key_write_buffer: NZUsize!(4096),
                value_write_buffer: NZUsize!(4096),
                max_repair: NZUsize!(4),
                max_pending_acks: NZUsize!(2),
                block_codec_config: (),
                strategy: Sequential,
            },
        )
        .await;
        let reports = FinalizedRecorder::default();
        let deliveries = Arc::default();
        let (executor, mailbox) = executor::init(
            node.child("executor"),
            executor::Config {
                execution_node: execution.clone(),
                finalized_floor: Height::zero(),
                finalized_tip: (Round::zero(), Height::zero(), genesis.digest()),
                marshal: marshal.clone(),
                fcu_heartbeat_interval: setup.heartbeat,
                public_key: Some(key.clone()),
                finalized_reporter: Publication {
                    startup_floor: 0,
                    execution: execution.clone(),
                    deliveries: Arc::clone(&deliveries),
                    reports: reports.clone(),
                },
            },
        )?;
        let (sender, buffer) = buffered::Engine::new(
            node.child("broadcast"),
            buffered::Config {
                public_key: key.clone(),
                mailbox_size: NZUsize!(128),
                deque_size: 10,
                priority: true,
                codec_config: (),
                peer_provider: oracle.manager(),
                blocker: control.clone(),
                strategy: Sequential,
            },
        );
        let resolver = p2p::init(
            node.child("resolver"),
            p2p::Config {
                public_key: key.clone(),
                peer_provider: oracle.manager(),
                blocker: control.clone(),
                mailbox_size: NZUsize!(128),
                fetch_timeout: NZDuration!(Duration::from_millis(100)),
                fetch_retry_delay: Duration::from_millis(10),
                priority_requests: false,
                priority_responses: false,
            },
            control.register(3, QUOTA).await?,
        );
        let transitions = Epochs::default();
        let (dkg, manager) = manager::init(
            node.child("dkg"),
            manager::Config {
                epoch_strategy: epocher.clone(),
                namespace: crate::config::NAMESPACE.to_vec(),
                me: keys[key].clone(),
                blocker: control.clone(),
                marshal: marshal.clone(),
                last_finalized_height: Height::zero(),
                finalized_tip: None,
                network_identity: NetworkIdentity {
                    from_epoch: 0,
                    identity: *fixture.outcome.network_identity(),
                },
                scheme_provider: provider.clone(),
                partition_prefix: format!("{prefix}-dkg"),
                execution_node: execution.clone(),
                initial_share: scheme.share().cloned(),
            },
        )
        .await?;
        let (tx, rx) = control.register(0, QUOTA).await?;
        let (vote_task, votes, mut backup) = Muxer::builder(node.child("votes"), tx, rx)
            .with_backup()
            .build();
        let (tx, rx) = control.register(1, QUOTA).await?;
        let (certificate_task, certificates) = Muxer::new(node.child("certificates_mux"), tx, rx);
        let (tx, rx) = control.register(2, QUOTA).await?;
        let (resolver_task, resolver_mux) = Muxer::new(node.child("resolver_mux"), tx, rx);
        vote_task.start();
        certificate_task.start();
        resolver_task.start();
        let watching = Arc::new(Mutex::new(None::<Epoch>));
        // As in the epoch manager, a vote for a future epoch suggests that
        // our current boundary certificate can be fetched from its sender.
        let hints = {
            let current = watching.clone();
            let events = events.clone();
            let marshal = marshal.clone();
            node.child("hints").spawn(move |_| async move {
                while let Some((future, (sender, _))) = backup.recv().await {
                    if let Some(epoch) = *current.lock()
                        && future > epoch.get()
                    {
                        let boundary = Height::new((epoch.get() + 1) * epoch_len - 1);
                        marshal.hint_finalized(boundary, NonEmptyVec::new(sender));
                        events.lock().boundary_hints += 1;
                    }
                }
            })
        };
        let tasks = vec![
            hints,
            executor.start(),
            sender.start(control.register(4, QUOTA).await?),
            actor.start(
                Reporters::from((
                    Dispatch {
                        mailbox: mailbox.clone(),
                        deliveries: Arc::clone(&deliveries),
                    },
                    manager.clone(),
                )),
                buffer,
                resolver,
            ),
            dkg.start(transitions.clone(), control.register(5, QUOTA).await?),
        ];
        let builder = Builder {
            mailbox,
            epoch_len,
            epochs,
            committee: fixture.outcome.players().clone(),
            manager,
            gate: gate.clone(),
            ceremony_delay: Arc::new(Mutex::new(PROMPT)),
            events: events.clone(),
        };
        let validator = Validator {
            tasks,
            execution,
            marshal,
            reports,
            deliveries,
            processed: 0,
            context: node,
            prefix,
            control,
            votes,
            certificates,
            resolver: resolver_mux,
            watching,
            provider,
            epoch: Epoch::zero(),
            anchor: genesis.digest(),
            generation: 0,
            scheme,
            witness: witness.clone(),
            transitions,
            active: None,
            builder,
            epocher: epocher.clone(),
            skip: setup.pruned_marshal,
            pages,
        };
        nodes.push(validator);
    }
    let mut target = 0;
    let mut cut = [LinkFault::Healthy; 4];
    // Milestone waits are bounded even when the selected validator cannot progress.
    let mut await_height = None;
    let mut next_observation = context.current() + Duration::from_millis(40);
    let mut ops = ops.into_iter().take(20);
    let mut draining = None;
    let mut next = context.current();
    // Every finalized height must name the same block on every validator.
    let mut expected = BTreeMap::new();
    loop {
        if let Some(height) = await_height
            && nodes[target]
                .reports
                .reports()
                .last()
                .is_some_and(|(h, _)| *h >= height)
        {
            next = context.current();
        }
        if matches!(*gate.lock(), BoundaryGate::Held(_)) {
            next = context.current();
        }
        if draining.is_none() && context.current() >= next {
            await_height = None;
            let op = ops.next();
            // A following timing command controls this request only. Any
            // other command, including end of tape, resumes its local policy.
            let timing = match op {
                Some(Op::Ceremony { success }) => Some(if success { PROMPT } else { LATE }),
                _ => None,
            };
            if let BoundaryGate::Held(tx) = std::mem::take(&mut *gate.lock()) {
                if tx.send(timing).is_err() {
                    tracing::trace!("leader canceled the intercepted proposal");
                }
            } else if let Some(delay) = timing {
                *nodes[target].builder.ceremony_delay.lock() = delay;
            }
            if op.is_some() {
                *progress.lock() += 1;
            }
            let mut delay = Duration::from_millis(10);
            let old = cut;
            match op {
                Some(Op::Sleep(class)) => {
                    delay = SLEEPS[usize::from(class) % 8].min(Duration::from_millis(500))
                }
                Some(Op::PendingHead { node }) => target = usize::from(node) % 4,
                Some(Op::DropFetch { which }) => {
                    target = usize::from(which) % 4;
                    cut[target] = match (which / 4) % 5 {
                        0 => LinkFault::Isolated,
                        1 => LinkFault::NoSend,
                        2 => LinkFault::NoReceive,
                        3 => LinkFault::Loss,
                        _ => LinkFault::Delay,
                    };
                }
                Some(Op::FulfilFetches { which }) => {
                    cut[usize::from(which) % 4] = LinkFault::Healthy
                }
                Some(Op::AdvanceEpoch { cross }) => {
                    let last = (nodes[target].epoch.get() + 1) * epoch_len - 1;
                    await_height = Some(if cross { last } else { last - 1 });
                    delay = Duration::from_millis(1200);
                }
                Some(Op::BoundaryBuild) => {
                    *gate.lock() = BoundaryGate::Armed;
                    delay = Duration::from_millis(1200);
                }
                Some(Op::OmitPayloadJob(omit)) => nodes[target].execution.omit_payload_job(omit),
                Some(Op::Restart { .. })
                    if events.lock().simplex_restarts < 3 && nodes[target].active.is_some() =>
                {
                    let node = &mut nodes[target];
                    let active = node.active.take().expect("running engine");
                    active.abort();
                    ensure!(
                        matches!(active.await, Err(commonware_runtime::Error::Closed)),
                        "Simplex did not abort"
                    );
                    // Let the old subchannel receivers drop their mux routes.
                    context.sleep(TICK).await;
                    node.start_simplex().await?;
                    events.lock().simplex_restarts += 1;
                }
                Some(Op::HoldEngine(hold)) => nodes[target].execution.hold_engine(hold),
                Some(Op::ManualPersistence(manual)) => {
                    nodes[target].execution.set_manual_persistence(manual)
                }
                Some(Op::SuppressPayloadIds(suppress)) => {
                    nodes[target].execution.suppress_payload_ids(suppress)
                }
                Some(Op::AbortBuild { .. }) => {
                    for job in nodes[target].execution.pending_payload_jobs() {
                        nodes[target].execution.abort_payload(job);
                    }
                }
                None => {
                    cut = [LinkFault::Healthy; 4];
                    for node in &nodes {
                        *node.builder.ceremony_delay.lock() = PROMPT;
                        node.execution.hold_engine(false);
                        node.execution.suppress_payload_ids(false);
                        node.execution.omit_payload_job(false);
                        node.execution.set_manual_persistence(false);
                        let head = node.execution.head();
                        let h = node
                            .execution
                            .block_by_digest(head)?
                            .ok_or_eyre("missing head")?
                            .height()
                            .get();
                        node.execution.persist(h, head);
                    }
                    draining =
                        Some(context.current() + DRAIN + Duration::from_millis(length * 120));
                }
                _ => {}
            }
            next = context.current() + delay;
            if old != cut {
                for (i, source) in validators.iter().enumerate() {
                    for (j, dest) in validators.iter().enumerate() {
                        if i == j {
                            continue;
                        }
                        let before = old[i].outgoing(old[j]);
                        let after = cut[i].outgoing(cut[j]);
                        if before == after {
                            continue;
                        }
                        if before.is_some() {
                            oracle.remove_link(source.clone(), dest.clone()).await?;
                        }
                        if let Some(link) = after {
                            let mut settings = good.clone();
                            if link == LinkFault::Loss {
                                settings.success_rate = probability!(0.5);
                                events.lock().impaired_links += 1;
                            } else if link == LinkFault::Delay {
                                settings.latency = Duration::from_millis(70);
                                settings.jitter = Duration::from_millis(20);
                                events.lock().impaired_links += 1;
                            }
                            oracle
                                .add_link(source.clone(), dest.clone(), settings)
                                .await?;
                        }
                        events.lock().link_changes += 1;
                    }
                }
            }
        }
        context.sleep(TICK).await;
        let mut completed = 0;
        for (i, node) in nodes.iter_mut().enumerate() {
            for (k, task) in node.tasks.iter_mut().enumerate() {
                if let Some(exit) = task.now_or_never() {
                    eyre::bail!("peer {i}, task {k} exited: {exit:?}");
                }
            }
            for job in node.execution.pending_payload_jobs() {
                let parent = node
                    .execution
                    .payload_parent(job)
                    .ok_or_eyre("no build parent")?;
                let ctx = node
                    .execution
                    .payload_context(job)
                    .ok_or_eyre("no context")?;
                let h = node
                    .execution
                    .block_by_digest(parent)?
                    .ok_or_eyre("unexecuted parent")?
                    .height()
                    .next()
                    .get();
                let block = make_block_with_parent_view(
                    Round::new(Epoch::new(ctx.epoch), View::new(ctx.view)),
                    ctx.parent_view,
                    h,
                    parent,
                    ctx.proposer,
                );
                let attributes = node.execution.payload_attributes();
                let args = attributes
                    .iter()
                    .rev()
                    .find(|a| a.consensus_context() == Some(ctx))
                    .ok_or_eyre("missing FCU context")?;
                ensure!(
                    (h + 1).is_multiple_of(epoch_len) == args.dkg_ceremony_output().is_some(),
                    "missing or unexpected DKG output at {h}"
                );
                let mut payload = block.block().clone().unseal();
                payload.header.inner.extra_data = if let Some(output) = args.dkg_ceremony_output() {
                    node.builder
                        .outcome(Epoch::new(ctx.epoch), output.clone())
                        .encode()
                        .into()
                } else {
                    args.extra_data().clone()
                };
                let block = Block::from_execution_block_unchecked(SealedBlock::seal_slow(payload));
                node.execution.deliver_payload(job, built_payload(&block));
            }
            let reports = node.reports.reports();
            ensure!(
                reports.windows(2).all(|s| s[0].0 < s[1].0),
                "peer {i} published older finality"
            );
            for &(h, d) in &reports {
                ensure!(*expected.entry(h).or_insert(d) == d, "disagreement at {h}");
            }
            if let Some(engine) = &mut node.active
                && let Some(exit) = engine.now_or_never()
            {
                eyre::bail!("Simplex exited on {i}: {exit:?}");
            }
            let pending = std::mem::take(&mut *node.transitions.0.lock());
            for transition in pending {
                match transition {
                    Transition::Enter(epoch, scheme) => {
                        let scheme = *scheme;
                        ensure!(node.active.is_none(), "overlapping epochs on {i}");
                        // Scheme::signer checks the polynomial at the supplied index.
                        // This fixed committee also requires the share to belong to this peer.
                        ensure!(
                            scheme.share().is_some_and(|share| {
                                scheme.participants().get(usize::from(share.index))
                                    == Some(&validators[i])
                            }),
                            "peer {i} entered epoch {epoch} without its own signing share"
                        );
                        events.lock().dkg_enters += 1;
                        if !epoch.is_zero() {
                            if node.scheme.polynomial() != scheme.polynomial() {
                                events.lock().reshared += 1;
                            }
                            events.lock().next_signers += 1;
                            ensure!(epoch == node.epoch.next(), "skipped epoch");
                            node.provider.register(epoch, scheme.clone());
                            let h = epoch.get() * epoch_len - 1;
                            let mailbox = node.marshal.clone();
                            let boundary = context
                                .timeout(Duration::from_millis(300), async move {
                                    mailbox.get_block(Height::new(h)).await
                                })
                                .await?
                                .ok_or_eyre("boundary not available locally")?;
                            // Agreement between peers alone would allow all four to reuse
                            // an earlier polynomial. A failed reshare may legitimately carry
                            // it forward, but only when the finalized outcome does too.
                            let extra = &boundary.inner().header().inner.extra_data;
                            let outcome = OnchainDkgOutcome::decode(Copying(extra.as_ref()))?;
                            ensure!(
                                outcome.epoch() == epoch
                                    && scheme.polynomial() == outcome.sharing()
                                    && scheme.participants() == outcome.players(),
                                "peer {i} installed a different DKG outcome than boundary {h}"
                            );
                            node.anchor = boundary.inner().digest();
                        }
                        node.scheme = scheme;
                        node.epoch = epoch;
                        node.start_simplex().await?;
                    }
                    Transition::Exit(epoch) => {
                        ensure!(node.epoch == epoch, "out-of-order exit at peer {i}");
                        *node.watching.lock() = None;
                        let handle = node.active.take().ok_or_eyre("no active engine")?;
                        handle.abort();
                        ensure!(
                            matches!(handle.await, Err(commonware_runtime::Error::Closed)),
                            "unexpected engine shutdown"
                        );
                    }
                }
            }
            if node.epoch.get() == epochs && reports.last().is_some_and(|&(h, _)| h == length) {
                completed += 1;
            }
        }
        let observe = context.current() >= next_observation;
        if observe
            || draining.is_some_and(|deadline| completed == 4 || context.current() >= deadline)
        {
            next_observation = context.current() + Duration::from_millis(40);
            for (i, node) in nodes.iter_mut().enumerate() {
                let mailbox = node.marshal.clone();
                let cursor = context
                    .timeout(Duration::from_millis(250), async move {
                        mailbox.get_processed().await
                    })
                    .await?
                    .map_or(0, |c| c.height().get());
                // A persisted side branch can be just as tall as the
                // acknowledged chain. Match the actual block at the cursor.
                let durable = node.execution.durable_block_at_or_below(cursor)?;
                let dispatched = if cursor == 0 {
                    genesis.digest()
                } else {
                    node.deliveries
                        .lock()
                        .get(usize::try_from(cursor)?)
                        .map(|&(_, digest)| digest)
                        .ok_or_eyre("processed an undispatched height")?
                };
                ensure!(
                    cursor >= node.processed
                        && cursor == durable.number
                        && durable.hash == dispatched.0
                        && cursor <= node.execution.accepted_forkchoice().1.0,
                    "peer {i}: cursor={cursor}, expected {dispatched}, durable={durable:?}"
                );
                if draining.is_none() {
                    events.lock().live_cursor_checks += 1;
                }
                node.processed = cursor;
            }
            let Some(deadline) = draining else { continue };
            if completed == 4 && nodes.iter().all(|n| n.processed == length) {
                break;
            }
            ensure!(
                context.current() < deadline,
                "timeout: target {length}, cursors {:?}, events {:?}",
                nodes.iter().map(|n| n.processed).collect::<Vec<_>>(),
                *events.lock()
            );
        }
    }
    let tip = *expected.get(&length).ok_or_eyre("no boundary report")?;
    let mut features = *events.lock();
    features.epochs = epochs;
    {
        let observed = witness.lock();
        features.checked_votes = count(observed.notarize.keys()) + count(observed.decide.keys());
        for (round, decision) in &observed.decided {
            if let Some(finalized) = decision
                && let Some(notarized) = observed.notarized.get(round)
            {
                ensure!(
                    finalized == notarized,
                    "disagreement between notarization and finalization at {round}"
                );
            }
        }
    }
    ensure!(
        features.rejected_verifications == 0,
        "rejected a valid block"
    );
    for (i, node) in nodes.iter().enumerate() {
        ensure!(
            node.scheme.polynomial() == nodes[0].scheme.polynomial()
                && node.execution.finalized() == Some((length, tip))
                && node.execution.head() == tip
                && node.reports.reports().last() == Some(&(length, tip)),
            "peer {i} did not converge"
        );
        for (index, &(h, d)) in node.deliveries.lock().iter().enumerate() {
            ensure!(
                h == u64::try_from(index)? && node.execution.canonical_block_hash(h)? == Some(d.0),
                "invalid delivery {h} on {i}"
            );
            features.marshal_blocks += 1;
        }
        features.marshal_processed += node.processed;
        features.finalized_reports += count(node.reports.reports().iter());
        features.forkchoice_updates += count(node.execution.fcus().iter());
        features.new_payloads += count(node.execution.new_payloads().iter());
    }
    let blocked = oracle.blocked().await?;
    ensure!(
        blocked.is_empty(),
        "an honest peer was blocked: {blocked:?}"
    );
    network.abort();
    Ok(Report {
        ops_executed: *progress.lock(),
        heights: Heights {
            floor: 0,
            network_tip: length,
            delivered_finalized: length,
            execution_finalized: length,
            execution_head: length,
            last_reported: Some(length),
            max_block: length,
        },
        features,
        auditor_digest: context.auditor().state(),
        simulated_ms: u64::try_from(context.current().duration_since(UNIX_EPOCH)?.as_millis())?,
        ..Report::default()
    })
}

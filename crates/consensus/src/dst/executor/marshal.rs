//! Run the executor with the real Commonware marshal, its persistence pipeline and the
//! opaque resolver. A deterministic peer serves encoded blocks and signed certificates.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, LazyLock},
    time::{Duration, UNIX_EPOCH},
};

use alloy_primitives::B256;
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::Encode as _;
use commonware_consensus::{
    Application, Automaton as _, CertifiableAutomaton as _, CertifiableBlock as _, Heightable as _,
    Relay as _, Reporter,
    marshal::{
        self, Update,
        ancestry::Ancestry,
        core,
        resolver::handler,
        standard::{Deferred, Standard},
    },
    simplex::{
        Plan,
        scheme::bls12381_threshold::vrf::Scheme,
        types::{Activity, Context, Notarization, Notarize, Proposal},
    },
    types::{Epoch, FixedEpocher, Height, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Digested, bls12381::primitives::variant::MinSig, ed25519::PublicKey,
};
use commonware_parallel::Sequential;
use commonware_resolver::opaque;
use commonware_runtime::{
    Clock as _, Handle, Spawner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::archive::{Archive as _, Identifier, immutable};
use commonware_utils::{NZU16, NZU64, NZUsize, acknowledgement::Exact, non_empty};
use eyre::{OptionExt as _, ensure};
use futures::{FutureExt as _, StreamExt as _};
use parking_lot::Mutex;
use rand::{SeedableRng as _, rngs::StdRng};
use reth_node_core::primitives::SealedBlock;
use reth_provider::ProviderResult;
use tempo_payload_types::TempoPayloadAttributes;
use tempo_primitives::{Block as TempoBlock, TempoHeader};

use super::{
    ElCall, FakeExecution, Features, Heights, Op, Report, SLEEPS, Setup, built_payload, count,
    make_block_with_parent_view,
};
use crate::{
    alias,
    consensus::{Digest, block::Block},
    epoch::SchemeProvider,
    executor::{self, ExecutionLayer as _, harness::FinalizedRecorder},
    gossip::Certificate,
    storage::{self, FinalizedBlocksProvider},
    test_utils::{dkg_fixture, sign_finalization},
};

pub(super) mod cluster;

const EPOCH_LENGTH: u64 = 4;
const STEP: Duration = Duration::from_millis(10);
const LIMIT: Duration = Duration::from_secs(5);
const MAX_HEIGHT: u64 = 10;
/// Sign each fixture once. Stores, clocks, peer availability and actor state are per input.
static CHAIN: LazyLock<Chain> = LazyLock::new(|| Chain::new(MAX_HEIGHT));

/// The peer can be unavailable or send a truncated reply. The resolver still coalesces requests and retries
/// misses, and marshal decodes the returned bytes and checks the certificates itself.
#[derive(Default)]
struct Peer {
    available: bool,
    announced: u64,
    fetches: u64,
    truncate_next: bool,
    truncated: u64,
}

#[derive(Clone, Default)]
struct Network(Arc<Mutex<Peer>>);

impl opaque::Fetcher for Network {
    type Key = handler::Key<Digest>;
    type Value = Bytes;

    async fn fetch(&self, key: Self::Key) -> Option<Bytes> {
        let mut peer = self.0.lock();
        peer.fetches += 1;
        if !peer.available
            || matches!(key, handler::Key::Finalized { height } if height.get() > peer.announced)
        {
            return None;
        }
        let response = CHAIN.responses.get(&key)?;
        if std::mem::take(&mut peer.truncate_next) {
            peer.truncated += 1;
            return Some(response.slice(..response.len() - 1));
        }
        Some(response.clone())
    }
}

impl FinalizedBlocksProvider for FakeExecution {
    fn finalized_height(&self) -> Option<u64> {
        self.finalized().map(|(height, _)| height)
    }

    fn block_by_height(&self, height: u64) -> ProviderResult<Option<Block>> {
        if height > self.finalized_height().unwrap_or_default() {
            return Ok(None);
        }
        let Some(hash) = self
            .canonical_block_hash(height)
            .expect("no lookup faults on this lane")
        else {
            return Ok(None);
        };
        self.block_by_hash(hash)
    }

    fn block_by_hash(&self, hash: B256) -> ProviderResult<Option<Block>> {
        let block = self
            .block_by_digest(Digest(hash))
            .expect("no lookup faults on this lane");
        Ok(block.filter(|block| {
            self.canonical_block_hash(block.height().get())
                .expect("no lookup faults on this lane")
                == Some(hash)
        }))
    }

    fn header_by_height(&self, height: u64) -> ProviderResult<Option<TempoHeader>> {
        Ok(self
            .block_by_height(height)?
            .map(|block| block.header().clone()))
    }

    fn header_by_hash(&self, hash: B256) -> ProviderResult<Option<TempoHeader>> {
        Ok(self
            .block_by_digest(Digest(hash))
            .expect("no lookup faults on this lane")
            .map(|block| block.header().clone()))
    }
}

/// Check publication against what was dispatched and canonical *at this instant*.
/// Healing at the end can otherwise hide a premature report.
#[derive(Clone)]
struct Publication {
    startup_floor: u64,
    execution: FakeExecution,
    deliveries: Arc<Mutex<Vec<(u64, Digest)>>>,
    reports: FinalizedRecorder,
}

impl Reporter for Publication {
    type Activity = executor::Finalized;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let height = activity.height.get();
        let delivered = self
            .deliveries
            .lock()
            .last()
            .map_or(self.startup_floor, |(h, _)| *h);
        assert!(
            height <= delivered,
            "published {height} before dispatch (at {delivered})"
        );
        assert_eq!(
            self.execution
                .canonical_block_hash(height)
                .expect("no lookup errors"),
            Some(activity.digest.0),
            "published a noncanonical block at {height}"
        );
        self.reports.report(activity)
    }
}

#[derive(Clone)]
struct Dispatch {
    mailbox: executor::Mailbox,
    deliveries: Arc<Mutex<Vec<(u64, Digest)>>>,
}

impl Reporter for Dispatch {
    type Activity = Update<Block>;

    fn report(&mut self, update: Self::Activity) -> Feedback {
        if let Update::Block(block, _) = &update {
            self.deliveries
                .lock()
                .push((block.height().get(), block.inner().digest()));
        }
        self.mailbox.report(update)
    }
}

struct Chain {
    blocks: Vec<Block>,
    certificates: Vec<Certificate>,
    notarizations: Vec<Notarization<Scheme<PublicKey, MinSig>, Digest>>,
    responses: BTreeMap<handler::Key<Digest>, Bytes>,
    schemes: BTreeMap<Epoch, Scheme<PublicKey, MinSig>>,
}

impl Chain {
    fn new(length: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(7);
        let fixtures: BTreeMap<_, _> = (0..=(length + 1) / EPOCH_LENGTH)
            .map(|e| (Epoch::new(e), dkg_fixture(&mut rng, Epoch::new(e))))
            .collect();
        let mut genesis = TempoBlock::default();
        genesis.header.inner.extra_data = fixtures[&Epoch::zero()].outcome.encode().into();
        let mut blocks = vec![Block::from_execution_block_unchecked(
            SealedBlock::seal_slow(genesis),
        )];
        let mut certificates = Vec::new();
        let mut notarizations = Vec::new();
        let mut responses = BTreeMap::new();
        for height in 1..=length {
            let epoch = Epoch::new(height / EPOCH_LENGTH);
            let fixture = &fixtures[&epoch];
            let view = if epoch == Epoch::zero() {
                height
            } else {
                height % EPOCH_LENGTH + 1
            };
            let round = Round::new(epoch, View::new(view));
            let parent = blocks.last().expect("genesis").digest();
            let block = make_block_with_parent_view(
                round,
                view - 1,
                height,
                parent,
                tempo_primitives::ed25519::PublicKey::from_seed(7),
            );
            let block = if (height + 1).is_multiple_of(EPOCH_LENGTH) {
                let mut block = block.block().clone().unseal();
                block.header.inner.extra_data = fixtures[&epoch.next()].outcome.encode().into();
                Block::from_execution_block_unchecked(SealedBlock::seal_slow(block))
            } else {
                block
            };
            let proposal = Proposal::new(round, View::new(view - 1), block.digest());
            let finalization = sign_finalization(proposal.clone(), &fixture.schemes);
            let votes = fixture
                .schemes
                .iter()
                .map(|signer| Notarize::sign(signer, proposal.clone()).expect("fixture signer"))
                .collect::<Vec<_>>();
            let notarization =
                Notarization::from_notarizes(&fixture.schemes[0], non_empty![@&votes], &Sequential)
                    .expect("fixture quorum");
            responses.insert(handler::Key::Block(block.digest()), block.encode());
            responses.insert(
                handler::Key::Finalized {
                    height: Height::new(height),
                },
                (finalization.clone(), block.clone()).encode(),
            );
            responses.insert(
                handler::Key::Notarized { round },
                (notarization.clone(), block.clone()).encode(),
            );
            blocks.push(block);
            certificates.push(finalization);
            notarizations.push(notarization);
        }
        Self {
            blocks,
            certificates,
            notarizations,
            responses,
            schemes: fixtures
                .into_iter()
                .map(|(epoch, fixture)| {
                    let outcome = fixture.outcome;
                    (
                        epoch,
                        Scheme::verifier(
                            crate::config::NAMESPACE,
                            outcome.players().clone(),
                            outcome.sharing().clone(),
                        ),
                    )
                })
                .collect(),
        }
    }

    fn block(&self, height: u64) -> &Block {
        &self.blocks[usize::try_from(height).expect("short chain")]
    }
}

/// Only the signing and payload policy is scripted. Commonware owns the vote,
/// certification and relay gates; execution still goes through the real mailbox.
#[derive(Clone)]
struct Bridge {
    /// The executor for the generation that received the request.
    executor: executor::Mailbox,
    /// Shared across generations, including late proposals after a restart.
    outcomes: Arc<Mutex<Features>>,
}

impl Application<deterministic::Context> for Bridge {
    type SigningScheme = Scheme<PublicKey, MinSig>;
    type Context = Context<Digest, PublicKey>;
    type Block = Block;
    type Input = ();

    async fn propose(
        &mut self,
        (_, context): (deterministic::Context, Self::Context),
        mut ancestry: impl Ancestry<Block>,
        (): (),
    ) -> Option<Digested<Block>> {
        let height = ancestry.next().await?.height().next().get();
        let expected = CHAIN.block(height);
        assert_eq!(
            expected.context(),
            context,
            "proposal parent did not match the fixture"
        );
        let attrs =
            TempoPayloadAttributes::new(None, 0, 0, Default::default(), expected.consensus_context);
        // A deferred proposal can race a restart and use the old mailbox.
        // Pair::processed separately checks that the current executor is alive.
        let response = match self.executor.build_proposal(context, attrs, None) {
            Ok(response) => response,
            Err(error) => {
                self.outcomes.lock().closed_proposals += 1;
                tracing::trace!(%error, "skipping proposal on a closed executor mailbox");
                return None;
            }
        };
        // A newer proposal can cancel an outstanding payload job.
        let Ok(payload) = response.await else {
            return None;
        };
        let block = Block::try_from_execution_block(payload.into_execution_data().block)
            .expect("valid fixture payload");
        assert_eq!(
            block.digest(),
            expected.digest(),
            "proposal changed during execution"
        );
        Some(Digested::from(block))
    }

    async fn verify(
        &mut self,
        (_, context): (deterministic::Context, Self::Context),
        mut ancestry: impl Ancestry<Block>,
    ) -> bool {
        let block = ancestry
            .next()
            .await
            .expect("a gate starts at the proposed block");
        assert_eq!(
            block.inner().context(),
            context,
            "embedded context mismatch"
        );
        match self.executor.verify_block(context, block).await {
            Ok(duration) => duration.is_some(),
            // Tempo abstains rather than casting a negative vote after cancellation.
            Err(_) => std::future::pending().await,
        }
    }
}

struct Pair {
    marshal: alias::marshal::Mailbox,
    adapter:
        Deferred<deterministic::Context, Scheme<PublicKey, MinSig>, Bridge, Block, FixedEpocher>,
    issued: BTreeSet<(u64, u8)>,
    marshal_task: Handle<()>,
    executor: executor::Mailbox,
    executor_task: Handle<()>,
    reports: FinalizedRecorder,
    deliveries: Arc<Mutex<Vec<(u64, Digest)>>>,
    floor: Option<u64>,
    last_processed: Option<u64>,
    startup_floor: u64,
    repair: bool,
}

impl Pair {
    async fn start(
        mut context: deterministic::Context,
        network: &Network,
        execution: &FakeExecution,
        outcomes: &Arc<Mutex<Features>>,
        max_acks: usize,
    ) -> eyre::Result<Self> {
        let pages = CacheRef::new(NZU16!(4096), NZUsize!(128));
        let epocher = FixedEpocher::new(NZU64!(EPOCH_LENGTH));
        let prefix = "executor-dst";
        let mut config = storage::finalizations_config(prefix, pages.clone());
        config.freezer_table_initial_size = 256;
        config.replay_buffer = NZUsize!(16384);
        config.freezer_key_write_buffer = NZUsize!(4096);
        config.freezer_value_write_buffer = NZUsize!(4096);
        config.ordinal_write_buffer = NZUsize!(4096);
        let certificates = immutable::Archive::<_, Digest, Certificate>::init(
            context.child("certificates"),
            config,
        )
        .await?;
        let blocks =
            storage::init_finalized_blocks(&context, prefix, pages.clone(), execution.clone(), 8)
                .await?;
        let finalized_tip = match certificates.last_index() {
            Some(height) => {
                let cert = certificates
                    .get(Identifier::Index(height))
                    .await?
                    .ok_or_eyre("no tip certificate")?;
                (
                    cert.proposal.round,
                    Height::new(height),
                    cert.proposal.payload,
                )
            }
            None => (Round::zero(), Height::zero(), CHAIN.block(0).digest()),
        };
        let provider = SchemeProvider::new();
        for (&epoch, scheme) in &CHAIN.schemes {
            assert!(provider.register(epoch, scheme.clone()));
        }
        let first = certificates.first_index();
        let (anchor, start) = if let Some(height) = first {
            let cert = certificates
                .get(Identifier::Index(height))
                .await?
                .ok_or_eyre("no floor certificate")?;
            alias::marshal::register_scheme(&mut context, &epocher, &provider, &blocks, &cert)
                .await?;
            alias::marshal::start_from_certificate(
                &blocks,
                CHAIN.block(0).digest(),
                finalized_tip.0.epoch(),
                Height::new(height),
                cert,
            )
            .await?
        } else {
            (
                Height::zero(),
                marshal::Start::Genesis(Digested::from(CHAIN.block(0).clone())),
            )
        };
        let repair = first.is_some() && anchor.is_zero();
        let (actor, marshal, floor) =
            core::Actor::<_, Standard<Block>, _, _, _, _, _, Exact>::init(
                context.child("marshal"),
                certificates,
                blocks,
                marshal::Config {
                    provider,
                    epocher: epocher.clone(),
                    start,
                    partition_prefix: prefix.to_string(),
                    mailbox_size: NZUsize!(32),
                    view_retention: ViewDelta::new(4),
                    prunable_items_per_section: NZU64!(4),
                    page_cache: pages,
                    replay_buffer: NZUsize!(16384),
                    key_write_buffer: NZUsize!(4096),
                    value_write_buffer: NZUsize!(4096),
                    max_repair: NZUsize!(4),
                    max_pending_acks: std::num::NonZeroUsize::new(max_acks)
                        .expect("nonzero window"),
                    block_codec_config: (),
                    strategy: Sequential,
                },
            )
            .await;
        let floor = floor.processed().map(|cursor| cursor.height().get());
        let startup_floor = anchor.get().max(floor.unwrap_or_default());
        let deliveries = Arc::default();
        let reports = FinalizedRecorder::default();
        let (actor_executor, executor) = executor::init(
            context.child("executor"),
            executor::Config {
                execution_node: execution.clone(),
                finalized_floor: Height::new(startup_floor),
                finalized_tip,
                marshal: marshal.clone(),
                fcu_heartbeat_interval: Duration::from_secs(300),
                public_key: None,
                finalized_reporter: Publication {
                    startup_floor,
                    execution: execution.clone(),
                    deliveries: Arc::clone(&deliveries),
                    reports: reports.clone(),
                },
            },
        )?;
        let (receiver, handler) = handler::init(context.child("handler"), NZUsize!(32));
        let resolver = opaque::init::<_, _, _, PublicKey>(
            context.child("resolver"),
            network.clone(),
            handler,
            NZUsize!(32),
            STEP,
        );
        let executor_task = actor_executor.start();
        let marshal_task = actor.start_unbuffered(
            Dispatch {
                mailbox: executor.clone(),
                deliveries: Arc::clone(&deliveries),
            },
            (receiver, resolver),
        );
        let adapter = Deferred::new(
            context.child("adapter"),
            Bridge {
                executor: executor.clone(),
                outcomes: outcomes.clone(),
            },
            marshal.clone(),
            epocher,
        );
        Ok(Self {
            marshal,
            adapter,
            issued: BTreeSet::new(),
            marshal_task,
            executor,
            executor_task,
            reports,
            deliveries,
            floor,
            last_processed: floor,
            startup_floor,
            repair,
        })
    }

    // The real DKG manager gets these same deliveries. It cannot start Simplex for
    // the next epoch until the previous epoch's closing block is available.
    fn ceiling(&self, length: u64) -> u64 {
        let delivered = self
            .deliveries
            .lock()
            .last()
            .map_or(self.startup_floor, |(height, _)| *height);
        length.min((delivered + 1) / EPOCH_LENGTH * EPOCH_LENGTH + EPOCH_LENGTH - 1)
    }

    fn announce(&mut self, network: &Network, height: u64) -> eyre::Result<()> {
        let certificate =
            CHAIN.certificates[usize::try_from(height - 1).expect("positive height")].clone();
        network.0.lock().announced = height;
        ensure!(
            self.adapter
                .report(Activity::Finalization(certificate))
                .accepted(),
            "marshal rejected finalization {height}"
        );
        Ok(())
    }

    fn check_deliveries(&self) -> eyre::Result<u64> {
        let deliveries = self.deliveries.lock();
        // A fresh store dispatches genesis; an installed floor can jump to its own anchor.
        let first = self
            .floor
            .map_or(0, |height| height + 1)
            .max(self.startup_floor);
        for (index, &(height, digest)) in deliveries.iter().enumerate() {
            let expected = first + u64::try_from(index)?;
            ensure!(
                height == expected && digest == CHAIN.block(expected).digest(),
                "marshal sent {height} at delivery {expected} (cursor {:?}, startup {})",
                self.floor,
                self.startup_floor
            );
        }
        let reports = self.reports.reports();
        ensure!(
            reports.windows(2).all(|pair| pair[0].0 < pair[1].0)
                && reports.iter().all(|&(h, d)| d == CHAIN.block(h).digest()),
            "regressing or noncanonical finalized reports: {reports:?}"
        );
        Ok(count(deliveries.iter()))
    }

    async fn processed(
        &mut self,
        context: &deterministic::Context,
        execution: &FakeExecution,
    ) -> eyre::Result<u64> {
        if let Some(status) = (&mut self.executor_task).now_or_never() {
            eyre::bail!("executor exited: {status:?}");
        }
        if let Some(status) = (&mut self.marshal_task).now_or_never() {
            eyre::bail!("marshal exited: {status:?}");
        }
        let mailbox = self.marshal.clone();
        let cursor = context
            .timeout(Duration::from_secs(1), async move {
                mailbox.get_processed().await
            })
            .await?;
        let cursor = cursor.map(|cursor| cursor.height().get());
        ensure!(
            cursor >= self.last_processed,
            "marshal cursor regressed from {:?} to {cursor:?}",
            self.last_processed
        );
        self.last_processed = cursor;
        let processed = cursor.unwrap_or_default();
        let durable = execution.durable_block_at_or_below(u64::MAX)?.number;
        let (_, (finalized, _)) = execution.accepted_forkchoice();
        ensure!(
            // Installing a floor marks its predecessor as processed without an application ack.
            processed + 1 == self.startup_floor || (processed <= durable && processed <= finalized),
            "marshal processed {processed} ahead of durable {durable} or finalized {finalized}"
        );
        Ok(processed)
    }
}

pub(super) async fn simulate(
    context: deterministic::Context,
    setup: Setup,
    ops: Vec<Op>,
    progress: Arc<Mutex<usize>>,
) -> eyre::Result<Report> {
    let length = 3 + setup.prehistory % (MAX_HEIGHT - 2);
    let network = Network::default();
    let execution = FakeExecution::from_genesis(CHAIN.block(0).clone());
    if matches!(ops.first(), Some(Op::RetainCanonicalHead)) {
        execution.retain_canonical_head();
    }
    execution.set_manual_persistence(setup.manual_persistence);
    network.0.lock().available = !setup.pruned_marshal;
    let max_acks = 1 + usize::try_from(setup.floor % 4)?;
    let outcomes = Arc::new(Mutex::new(Features::default()));
    let mut pair = Pair::start(
        context.child("node"),
        &network,
        &execution,
        &outcomes,
        max_acks,
    )
    .await?;
    let mut tip = 0;
    let mut cached = 0;
    let mut restarts = 0;
    let mut prefix_repairs = 0;
    let mut probe = None;
    let mut requests: Vec<Handle<()>> = Vec::new();
    let mut reported = 0;
    let mut dispatched = 0;
    let mut replay_backlog = 0;
    for op in ops {
        *progress.lock() += 1;
        let ceiling = pair.ceiling(length);
        match op {
            Op::Sleep(class) => {
                context
                    .sleep(SLEEPS[usize::from(class) % SLEEPS.len()].min(Duration::from_millis(50)))
                    .await
            }
            Op::Extend | Op::Fork { .. } if cached < ceiling => {
                cached += 1;
                if cached > tip {
                    let block = CHAIN.block(cached).clone();
                    let marshal = pair.marshal.clone();
                    ensure!(
                        context
                            .timeout(LIMIT, async move {
                                marshal.verified(block.context().round, block).await
                            })
                            .await?,
                        "unable to cache block {cached}"
                    );
                }
            }
            Op::AnnounceTip { pick } if tip < ceiling => {
                tip = ceiling.min(tip + 1 + u64::from(pick % 4));
                pair.announce(&network, tip)?;
            }
            Op::PendingHead { node } if tip < ceiling => {
                let height = tip + 1 + u64::from(node) % (ceiling - tip);
                let context = CHAIN.block(height).context();
                pair.executor
                    .report_pending_head(context.round, context.parent)?;
            }
            Op::ProbeCertification { verify, deep } => probe = Some((verify, deep)),
            Op::Gate { phase, offset } if tip < ceiling => {
                let height = tip + 1 + u64::from(offset) % (ceiling - tip);
                // One local proposal or optimistic verification per round. A later
                // certification can also arrive without either (process recovery).
                let key = if phase == 2 { 0 } else { phase };
                if (key == 0 && pair.issued.contains(&(height, 1)))
                    || !pair.issued.insert((height, key))
                {
                    continue;
                }
                let block = CHAIN.block(height);
                let proposal = block.context();
                let round = proposal.round;
                let digest = block.digest();
                let stats = outcomes.clone();
                let mut adapter = pair.adapter.clone();
                if phase == 3 {
                    let cert = CHAIN.notarizations[usize::try_from(height - 1)?].clone();
                    ensure!(
                        adapter.report(Activity::Notarization(cert)).accepted(),
                        "notarization rejected at {height}"
                    );
                    stats.lock().notarizations += 1;
                } else if phase == 2 {
                    let built = adapter.propose(proposal).await;
                    requests.push(context.child("propose").spawn(move |_| async move {
                        if let Ok(actual) = built.await {
                            assert_eq!(actual, digest, "adapter proposed an unexpected block");
                            if adapter
                                .broadcast(actual, Plan::Propose { round })
                                .accepted()
                            {
                                stats.lock().relayed += 1;
                            }
                        }
                    }));
                } else {
                    let verdict = if phase == 0 {
                        adapter.verify(proposal, digest).await
                    } else {
                        adapter.certify(round, digest).await
                    };
                    requests.push(context.child("verdict").spawn(move |_| async move {
                        if let Ok(ok) = verdict.await {
                            let mut stats = stats.lock();
                            if !ok {
                                stats.rejected_verifications += 1;
                            } else if phase == 0 {
                                stats.votes += 1;
                            } else {
                                stats.certifications += 1;
                            }
                        }
                    }));
                }
            }
            Op::Verify { node } | Op::Propose { parent: node, .. } if tip < ceiling => {
                let height = tip + 1 + u64::from(node) % (ceiling - tip);
                let block = CHAIN.block(height).clone();
                let mailbox = pair.executor.clone();
                let marshal = pair.marshal.clone();
                let stats = outcomes.clone();
                requests.push(context.child("verify").spawn(move |_| async move {
                    let context = block.context();
                    match mailbox
                        .verify_block(context.clone(), Digested::from(block.clone()))
                        .await
                    {
                        Ok(Some(_)) => {
                            if marshal.verified(context.round, block).await {
                                stats.lock().accepted_verifications += 1;
                            } else {
                                stats.lock().dropped_verifications += 1;
                            }
                        }
                        Ok(None) => stats.lock().rejected_verifications += 1,
                        Err(_) => stats.lock().dropped_verifications += 1,
                    }
                }));
            }
            Op::Build { node } if tip < ceiling => {
                let height = tip + 1 + u64::from(node) % (ceiling - tip);
                let block = CHAIN.block(height);
                let attrs = TempoPayloadAttributes::new(
                    None,
                    0,
                    0,
                    Default::default(),
                    block.consensus_context,
                );
                let receiver = pair.executor.build_proposal(block.context(), attrs, None)?;
                let stats = outcomes.clone();
                requests.push(context.child("builder").spawn(move |_| async move {
                    if let Ok(payload) = receiver.await {
                        let built = Block::from_execution_block_unchecked(
                            payload.into_execution_data().block,
                        );
                        assert_eq!(built.digest(), block.digest(), "wrong proposal response");
                        stats.lock().delivered_builds += 1;
                    } else {
                        stats.lock().failed_builds += 1;
                    }
                }));
            }
            Op::DeliverBuilds => {
                for job in execution.pending_payload_jobs() {
                    let parent = execution
                        .payload_parent(job)
                        .ok_or_eyre("job without parent")?;
                    let block = CHAIN
                        .blocks
                        .iter()
                        .skip(1)
                        .find(|b| b.parent_digest() == parent)
                        .ok_or_eyre("job outside fixture chain")?;
                    execution.deliver_payload(job, built_payload(block));
                }
            }
            Op::AbortBuild { job } => {
                let jobs = execution.pending_payload_jobs();
                if !jobs.is_empty() {
                    execution.abort_payload(jobs[usize::from(job) % jobs.len()]);
                }
            }
            Op::Cancel { request } if !requests.is_empty() => {
                let i = usize::from(request) % requests.len();
                requests.swap_remove(i).abort();
            }
            Op::Restart { .. } if restarts < 2 => {
                let processed = pair.processed(&context, &execution).await?;
                let delivered = pair.check_deliveries()?;
                dispatched += delivered;
                reported += count(pair.reports.reports().iter());
                let last = pair
                    .deliveries
                    .lock()
                    .last()
                    .map_or(processed, |(height, _)| *height);
                replay_backlog += last.saturating_sub(processed);
                for task in requests.drain(..) {
                    task.abort();
                }
                for job in execution.pending_payload_jobs() {
                    execution.abort_payload(job);
                }
                // Keep None distinct from Some(0): re-dispatching an acknowledged
                // genesis is a rollback even though both map to height zero.
                let before = pair.last_processed;
                pair.marshal_task.abort();
                pair.executor_task.abort();
                ensure!(
                    matches!(
                        pair.marshal_task.await,
                        Err(commonware_runtime::Error::Closed)
                    ),
                    "marshal did not stop"
                );
                ensure!(
                    matches!(
                        pair.executor_task.await,
                        Err(commonware_runtime::Error::Closed)
                    ),
                    "executor did not stop"
                );
                restarts += 1;
                pair = Pair::start(
                    context
                        .child("restart")
                        .with_attribute("generation", restarts),
                    &network,
                    &execution,
                    &outcomes,
                    max_acks,
                )
                .await?;
                prefix_repairs += u64::from(pair.repair);
                ensure!(
                    pair.floor >= before,
                    "marshal reopened at {:?} after acknowledging {before:?}",
                    pair.floor
                );
                if tip > 0 {
                    pair.announce(&network, tip)?;
                }
            }
            Op::HoldEngine(hold) => execution.hold_engine(hold),
            Op::ManualPersistence(manual) => execution.set_manual_persistence(manual),
            Op::Persist { .. } => {
                let head = execution.head();
                let block = execution
                    .block_by_digest(head)?
                    .ok_or_eyre("head missing")?;
                execution.persist(block.height().get(), head);
            }
            Op::FailBlockLookups(truncate) => network.0.lock().truncate_next = truncate,
            Op::DropFetch { .. } => network.0.lock().available = false,
            Op::FulfilFetches { .. } => network.0.lock().available = true,
            Op::DeliverFinalized { .. } => {
                context.sleep(STEP).await;
                pair.processed(&context, &execution).await?;
            }
            _ => {}
        }
    }
    for task in requests {
        task.abort();
    }
    execution.hold_engine(false);
    execution.set_manual_persistence(false);
    let head = execution.head();
    let block = execution
        .block_by_digest(head)?
        .ok_or_eyre("head missing during healing")?;
    execution.persist(block.height().get(), head);
    {
        let mut peer = network.0.lock();
        peer.available = true;
        peer.truncate_next = false;
    }

    // Earlier requests may have been abandoned, overtaken by finality, or canceled.
    // A new adapter has no old certification gates. Require a fresh request on its
    // live chain to finish without a later finalization waking it up.
    if let Some((verify, deep)) = probe
        && tip < length
    {
        let deadline = context.current() + LIMIT;
        while pair.processed(&context, &execution).await? < tip {
            ensure!(
                context.current() < deadline,
                "marshal did not catch up to {tip} before certification"
            );
            context.sleep(STEP).await;
        }
        let height = if deep { pair.ceiling(length) } else { tip + 1 };
        let block = CHAIN.block(height);
        let digest = block.digest();
        let proposal = block.context();
        let mut fresh = Deferred::<_, Scheme<PublicKey, MinSig>, _, Block, _>::new(
            context.child("recovery"),
            Bridge {
                executor: pair.executor.clone(),
                outcomes: outcomes.clone(),
            },
            pair.marshal.clone(),
            FixedEpocher::new(NZU64!(EPOCH_LENGTH)),
        );
        let vote = if verify {
            Some(fresh.verify(proposal.clone(), digest).await)
        } else {
            None
        };
        let result = fresh.certify(proposal.round, digest).await;
        let verdict = context.timeout(LIMIT, result).await;
        ensure!(
            matches!(verdict, Ok(Ok(true))),
            "certifying {height} after {tip} (verify={verify}): {verdict:?}"
        );
        if let Some(vote) = vote {
            ensure!(
                matches!(vote.await, Ok(true)),
                "certified {height} without a positive verification"
            );
            outcomes.lock().votes += 1;
        }
        let mut stats = outcomes.lock();
        stats.certifications += 1;
        stats.certification_probe = true;
    }

    let deadline = context.current() + LIMIT;
    let processed = loop {
        let ceiling = pair.ceiling(length);
        if tip < ceiling {
            tip = ceiling;
            pair.announce(&network, tip)?;
        }
        context.sleep(STEP).await;
        let processed = pair.processed(&context, &execution).await?;
        if processed == length || context.current() >= deadline {
            break processed;
        }
    };
    dispatched += pair.check_deliveries()?;
    let reports = pair.reports.reports();
    let calls = execution.calls();
    let tip = CHAIN.block(length).digest();
    let fetches = network.0.lock().fetches;
    ensure!(
        processed == length
            && execution.finalized() == Some((length, tip))
            && execution.head() == tip
            && reports.last() == Some(&(length, tip)),
        "processed {processed}/{length}, sent {}, execution {:?}, last report {:?}, fetches {fetches}",
        dispatched,
        execution.finalized(),
        reports.last()
    );
    let outcomes = *outcomes.lock();
    ensure!(
        outcomes.rejected_verifications == 0,
        "rejected a valid proposal"
    );
    Ok(Report {
        ops_executed: *progress.lock(),
        heights: Heights {
            floor: pair.startup_floor,
            network_tip: length,
            delivered_finalized: processed,
            execution_finalized: length,
            execution_head: length,
            last_reported: Some(length),
            max_block: length,
        },
        features: Features {
            marshal_fetches: fetches,
            ancestor_updates: execution.ancestor_updates(),
            truncated_replies: network.0.lock().truncated,
            marshal_blocks: dispatched,
            restarts,
            replay_backlog,
            marshal_processed: processed,
            prefix_repairs,
            finalized_reports: reported + count(reports.iter()),
            forkchoice_updates: count(
                calls
                    .iter()
                    .filter(|call| matches!(call, ElCall::Fcu { .. })),
            ),
            new_payloads: count(
                calls
                    .iter()
                    .filter(|call| matches!(call, ElCall::NewPayload(_))),
            ),
            epochs: (length + 1) / EPOCH_LENGTH,
            ..outcomes
        },
        auditor_digest: context.auditor().state(),
        simulated_ms: u64::try_from(context.current().duration_since(UNIX_EPOCH)?.as_millis())?,
        ..Report::default()
    })
}

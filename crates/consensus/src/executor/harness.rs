//! Test doubles and a driver for exercising the executor actor against a
//! controllable execution layer and marshal actor.
//!
//! The execution-layer fake is *stateful*: it maintains a block tree, a
//! canonical index, and a finalized marker the way a real engine would, and
//! accepts/rejects payloads and forkchoice updates against that state by
//! default. The actor's trickiest logic (`finalization_target`,
//! the stale-FCU guard in `submit_forkchoice_update`) reads the canonical
//! index and expects it to be consistent with previously accepted forkchoice
//! updates; a stateful fake keeps that consistency without per-test
//! scripting. Fault injection (scripted payload statuses, FCU rejections,
//! call gating) is layered on top.

use commonware_cryptography::{Digested, Digestible as _};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use alloy_primitives::{B256, Bytes, U256};
use alloy_rpc_types_engine::{
    ForkchoiceState, ForkchoiceUpdated, PayloadId, PayloadStatus, PayloadStatusEnum,
};
use commonware_consensus::{
    CertifiableBlock as _, Heightable as _, Reporter as _,
    marshal::{Identifier, Update},
    simplex::types::Context,
    types::{Epoch, Height, Round, View},
};
use commonware_runtime::{Clock, Handle, Metrics, Spawner, deterministic};
use commonware_utils::{Acknowledgement as _, acknowledgement::Exact};
use eyre::{OptionExt as _, Report, WrapErr as _};
use parking_lot::Mutex;
use reth_ethereum::rpc::eth::primitives::BlockNumHash;
use reth_ethereum_engine_primitives::EthBuiltPayload;
use reth_node_core::primitives::{RecoveredBlock, SealedBlock};
use tempo_node::TempoExecutionData;
use tempo_payload_types::{EncodedBlock, TempoBuiltPayload, TempoPayloadAttributes};
use tempo_primitives::{Block as TempoBlock, TempoConsensusContext, TempoHeader};
use tokio::sync::{oneshot, watch};

use crate::{
    consensus::{Digest, block::Block},
    executor::{Config, DeferredCeremonyOutput, ExecutionLayer, Finalized, Mailbox, Marshal, init},
};

/// The genesis digest all harness chains hang off.
pub(crate) const GENESIS: Digest = Digest(B256::repeat_byte(0x1e));

/// How many 1ms polls [`Harness::wait_until`] attempts before failing.
const WAIT_ATTEMPTS: usize = 5_000;

pub(crate) fn round(view: u64) -> Round {
    Round::new(Epoch::zero(), View::new(view))
}

/// Builds a block constructed in `view` at `height` on top of `parent`.
pub(crate) fn make_block(view: u64, height: u64, parent: Digest) -> Block {
    make_block_with_proposer(
        view,
        height,
        parent,
        tempo_primitives::ed25519::PublicKey::from_seed(42),
    )
}

pub(crate) fn make_block_with_proposer(
    view: u64,
    height: u64,
    parent: Digest,
    proposer: tempo_primitives::ed25519::PublicKey,
) -> Block {
    make_block_with_parent_view(
        round(view),
        view.saturating_sub(1),
        height,
        parent,
        proposer,
    )
}

/// Builds a block constructed in `round`; a parent in the previous epoch has view zero.
pub(crate) fn make_block_with_parent_view(
    round: Round,
    parent_view: u64,
    height: u64,
    parent: Digest,
    proposer: tempo_primitives::ed25519::PublicKey,
) -> Block {
    Block::from_execution_block_unchecked(SealedBlock::seal_slow(TempoBlock {
        header: TempoHeader {
            inner: alloy_consensus::Header {
                number: height,
                parent_hash: parent.0,
                ..Default::default()
            },
            consensus_context: Some(TempoConsensusContext {
                epoch: round.epoch().get(),
                view: round.view().get(),
                parent_view,
                proposer,
            }),
            ..Default::default()
        },
        body: Default::default(),
    }))
}

/// Wraps `block` in a [`TempoBuiltPayload`] the way the payload builder
/// would deliver it.
pub(crate) fn built_payload(block: &Block) -> TempoBuiltPayload {
    let recovered = RecoveredBlock::new_sealed(block.block().clone(), Vec::new());
    TempoBuiltPayload::new(
        EthBuiltPayload::new(Arc::new(recovered), U256::ZERO, None, None),
        None,
        Duration::ZERO,
        Duration::ZERO,
        0,
        EncodedBlock::default(),
    )
}

/// Payload attributes for build requests; contents are irrelevant to the
/// executor, which passes them through opaquely.
pub(crate) fn attributes() -> TempoPayloadAttributes {
    TempoPayloadAttributes::new(None, 0, 0, Bytes::new(), None)
}

/// A recorded engine-API call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ElCall {
    NewPayload(Digest),
    Fcu {
        head: Digest,
        finalized: Digest,
        with_attrs: bool,
    },
    Resolve(PayloadId),
}

/// The ordinary FCU sent when a genesis-only fake has no finalized marker.
/// Zero is the Engine API's "unset" sentinel for safe/finalized, not the head.
pub(crate) const STARTUP_FCU: (Digest, Digest, bool) = (GENESIS, Digest(B256::ZERO), false);

pub(crate) const STARTUP_FCU_CALL: ElCall = ElCall::Fcu {
    head: GENESIS,
    finalized: Digest(B256::ZERO),
    with_attrs: false,
};

/// Test constructor for the executor's forkchoice-state convention.
pub(crate) trait ForkchoiceStateExt {
    /// Constructs a state from its `(finalized, head)` pair, setting safe to
    /// finalized as the executor does.
    fn from_finalized_head(finalized: Digest, head: Digest) -> Self;
}

impl ForkchoiceStateExt for ForkchoiceState {
    fn from_finalized_head(finalized: Digest, head: Digest) -> Self {
        Self {
            head_block_hash: head.0,
            safe_block_hash: finalized.0,
            finalized_block_hash: finalized.0,
        }
    }
}

struct ElState {
    /// Blocks known to the execution layer: hash -> (height, parent hash).
    blocks: HashMap<B256, (u64, B256)>,
    /// Disconnected payloads. Accepting their missing ancestor connects them,
    /// like Reth's engine tree, without another newPayload for each descendant.
    buffered: HashMap<B256, (u64, B256)>,
    /// The canonical index: height -> hash, derived from accepted
    /// forkchoice updates (plus seeded history).
    canonical: BTreeMap<u64, B256>,
    head: B256,
    finalized: Option<BlockNumHash>,
    /// In reth mode, count accepted FCUs to strict ancestors and keep the last
    /// such request separate from the engine's unchanged canonical markers.
    #[cfg(feature = "dst")]
    ancestor_updates: Option<u64>,
    #[cfg(feature = "dst")]
    retained_request: Option<ForkchoiceState>,
    /// Blocks the execution layer rejects, together with every descendant
    /// submitted after them, like Reth's invalid-header cache.
    invalid: HashSet<B256>,
}

enum ScriptedResult<T> {
    Immediate(Result<T, &'static str>),
    Delayed {
        response: Result<T, &'static str>,
        release: oneshot::Receiver<()>,
    },
}

impl<T> ScriptedResult<T> {
    async fn resolve(self) -> Result<T, &'static str> {
        match self {
            Self::Immediate(result) => result,
            Self::Delayed { response, release } => match release.await {
                Ok(()) => response,
                Err(_) => Err("delayed scripted result sender was dropped"),
            },
        }
    }
}

struct ScriptedResults<K, T>(Mutex<Vec<(K, VecDeque<T>)>>);

enum NextScriptedResult<T> {
    Unscripted,
    Scripted(T),
    Exhausted,
}

impl<K, T> ScriptedResults<K, T>
where
    K: Eq,
{
    fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    fn push(&self, key: K, result: T) {
        let mut scripts = self.0.lock();
        if let Some((_, results)) = scripts.iter_mut().find(|(existing, _)| existing == &key) {
            results.push_back(result);
        } else {
            scripts.push((key, VecDeque::from([result])));
        }
    }

    fn pop(&self, key: &K) -> Option<T> {
        self.0
            .lock()
            .iter_mut()
            .find(|(existing, _)| existing == key)
            .and_then(|(_, results)| results.pop_front())
    }

    fn next_scripted(&self, key: &K) -> NextScriptedResult<T> {
        let mut scripts = self.0.lock();
        let Some((_, results)) = scripts.iter_mut().find(|(existing, _)| existing == key) else {
            return NextScriptedResult::Unscripted;
        };
        match results.pop_front() {
            Some(result) => NextScriptedResult::Scripted(result),
            None => NextScriptedResult::Exhausted,
        }
    }
}

struct FakeExecutionInner {
    genesis: B256,
    state: Mutex<ElState>,
    calls: Mutex<Vec<ElCall>>,
    /// Complete new-payload outcome sequences keyed by block hash. A digest
    /// absent from this map uses the fake's stateful default behavior; a
    /// digest present in it must not receive more calls than scripted.
    /// A scripted `Ok(Valid)` still marks the block as known to the execution layer.
    payload_overrides: ScriptedResults<B256, ScriptedResult<PayloadStatusEnum>>,
    /// Payload attributes received with forkchoice-update requests.
    payload_attributes: Mutex<Vec<TempoPayloadAttributes>>,
    /// Complete FCU outcome sequences keyed by forkchoice state. An absent
    /// state uses the fake's stateful default; a present state must not receive
    /// more calls than scripted.
    fcu_overrides: ScriptedResults<ForkchoiceState, ScriptedResult<PayloadStatusEnum>>,
    /// Scripted canonical-hash lookup outcomes keyed by height.
    canonical_hash_overrides: ScriptedResults<u64, Result<Option<B256>, &'static str>>,
    /// Scripted block lookup outcomes keyed by digest.
    block_overrides: ScriptedResults<B256, Result<Option<Block>, &'static str>>,
    /// Rejects every FCU while set.
    reject_all_fcus: AtomicBool,
    /// Accepts attribute-carrying FCUs without registering a payload build.
    suppress_payload_ids: AtomicBool,
    /// Returns a payload ID without registering a job under it.
    omit_payload_job: AtomicBool,
    next_payload_id: AtomicU64,
    /// Sender halves of registered payload build jobs, for the test to
    /// deliver (or abort) builds.
    payload_senders: Mutex<HashMap<PayloadId, oneshot::Sender<TempoBuiltPayload>>>,
    /// Receiver halves handed out on `resolve_payload`.
    payload_receivers: Mutex<HashMap<PayloadId, oneshot::Receiver<TempoBuiltPayload>>>,
    /// Payload resolutions dropped before the builder returned a result.
    canceled_payload_jobs: Mutex<Vec<PayloadId>>,
    /// Payloads to auto-deliver to the next registered build jobs.
    scripted_builds: Mutex<VecDeque<TempoBuiltPayload>>,
    /// Blocks servable through `block_by_digest`.
    bodies: Mutex<HashMap<B256, Block>>,
    /// The durable tip. Follows the head of every accepted FCU and seeded
    /// block unless persistence is manual.
    durable: watch::Sender<Option<BlockNumHash>>,
    /// Only [`FakeExecution::persist`] moves the durable tip while set.
    manual_persistence: AtomicBool,
    /// Holds every new-payload and forkchoice-update response while set.
    engine_held: watch::Sender<bool>,
    /// The parent and proposal context of each job, even if delivery crosses an epoch.
    payload_parents: Mutex<HashMap<PayloadId, (B256, Option<TempoConsensusContext>)>>,
    /// Fails the next new-payload request with a transport error.
    fail_next_new_payload: AtomicBool,
    /// Fails the next forkchoice update with a transport error.
    fail_next_fcu: AtomicBool,
    /// The position in [`FakeExecutionInner::calls`] of the first engine call
    /// that failed with an injected transport error.
    failed_engine_call: Mutex<Option<usize>>,
    #[cfg(feature = "dst")]
    fail_durable_read: AtomicBool,
    /// Fails every block lookup while set.
    fail_block_lookups: AtomicBool,
    /// Block lookups that failed because of [`Self::fail_block_lookups`].
    failed_block_lookups: AtomicU64,
    /// Give a single unexecuted proposal an ACCEPTED response, without caching it as invalid.
    accept_once: Mutex<Option<Digest>>,
    /// Deliveries actually answered ACCEPTED, in response order.
    unexecuted: Mutex<Vec<Digest>>,
    /// Readiness checks still to answer "not ready" without asking the engine.
    not_ready: Mutex<u64>,
}

/// Records cancellation when an unresolved fake payload future is dropped.
struct PayloadResolutionGuard {
    inner: Arc<FakeExecutionInner>,
    payload_id: PayloadId,
    completed: bool,
}

impl Drop for PayloadResolutionGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.inner.payload_senders.lock().remove(&self.payload_id);
        self.inner
            .canceled_payload_jobs
            .lock()
            .push(self.payload_id);
    }
}

/// A stateful fake of the execution layer.
#[derive(Clone)]
pub(crate) struct FakeExecution {
    inner: Arc<FakeExecutionInner>,
}

impl FakeExecution {
    /// A fake whose chain consists only of the genesis block, with no
    /// finalized marker set.
    pub(crate) fn new() -> Self {
        Self::from_genesis(Block::from_execution_block_unchecked(
            SealedBlock::new_unchecked(TempoBlock::default(), GENESIS.0),
        ))
    }

    /// A marshal archive round-trips block bytes, so its genesis needs an actual header hash.
    pub(crate) fn from_genesis(block: Block) -> Self {
        let genesis = block.digest().0;
        Self {
            inner: Arc::new(FakeExecutionInner {
                genesis,
                state: Mutex::new(ElState {
                    blocks: HashMap::from([(genesis, (0, B256::ZERO))]),
                    buffered: HashMap::new(),
                    canonical: BTreeMap::from([(0, genesis)]),
                    head: genesis,
                    finalized: None,
                    #[cfg(feature = "dst")]
                    ancestor_updates: None,
                    #[cfg(feature = "dst")]
                    retained_request: None,
                    invalid: HashSet::new(),
                }),
                calls: Mutex::new(Vec::new()),
                payload_overrides: ScriptedResults::new(),
                payload_attributes: Mutex::new(Vec::new()),
                fcu_overrides: ScriptedResults::new(),
                canonical_hash_overrides: ScriptedResults::new(),
                block_overrides: ScriptedResults::new(),
                reject_all_fcus: AtomicBool::new(false),
                suppress_payload_ids: AtomicBool::new(false),
                omit_payload_job: AtomicBool::new(false),
                next_payload_id: AtomicU64::new(1),
                payload_senders: Mutex::new(HashMap::new()),
                payload_receivers: Mutex::new(HashMap::new()),
                canceled_payload_jobs: Mutex::new(Vec::new()),
                scripted_builds: Mutex::new(VecDeque::new()),
                bodies: Mutex::new(HashMap::from([(genesis, block)])),
                durable: watch::Sender::new(Some(BlockNumHash::new(0, genesis))),
                manual_persistence: AtomicBool::new(false),
                engine_held: watch::Sender::new(false),
                payload_parents: Mutex::new(HashMap::new()),
                fail_next_new_payload: AtomicBool::new(false),
                fail_next_fcu: AtomicBool::new(false),
                failed_engine_call: Mutex::new(None),
                #[cfg(feature = "dst")]
                fail_durable_read: AtomicBool::new(false),
                fail_block_lookups: AtomicBool::new(false),
                failed_block_lookups: AtomicU64::new(0),
                accept_once: Mutex::new(None),
                unexecuted: Mutex::default(),
                not_ready: Mutex::new(0),
            }),
        }
    }

    // ---- state seeding ----

    /// Seeds `block` as known and canonical, moving the head onto it.
    pub(crate) fn seed_canonical_block(&self, block: &Block) {
        self.add_body(block.clone());
        let mut state = self.inner.state.lock();
        let (height, digest, parent) = (
            block.height().get(),
            block.digest().0,
            block.parent_digest().0,
        );
        state.blocks.insert(digest, (height, parent));
        state.canonical.insert(height, digest);
        state.head = digest;
        self.persist_head(&state);
    }

    /// Stops the durable tip from following the head; only
    /// [`Self::persist`] moves it afterwards.
    pub(crate) fn persist_manually(&self) {
        self.set_manual_persistence(true);
    }

    /// Sets whether only [`Self::persist`] moves the durable tip. While
    /// unset, the durable tip follows the head of every accepted FCU.
    pub(crate) fn set_manual_persistence(&self, manual: bool) {
        self.inner
            .manual_persistence
            .store(manual, Ordering::SeqCst);
    }

    /// Moves the durable tip to `digest` at `height` and notifies the
    /// executor, like a completed persistence run.
    pub(crate) fn persist(&self, height: u64, digest: Digest) {
        self.inner
            .durable
            .send_replace(Some(BlockNumHash::new(height, digest.0)));
    }

    fn persist_head(&self, state: &ElState) {
        if self.inner.manual_persistence.load(Ordering::SeqCst) {
            return;
        }
        let height = state.blocks[&state.head].0;
        self.inner
            .durable
            .send_replace(Some(BlockNumHash::new(height, state.head)));
    }

    pub(crate) fn set_finalized(&self, height: u64, digest: Digest) {
        self.inner.state.lock().finalized = Some(BlockNumHash::new(height, digest.0));
    }

    /// Makes `block` servable through `block_by_digest`.
    pub(crate) fn add_body(&self, block: Block) {
        self.inner.bodies.lock().insert(block.digest().0, block);
    }

    // ---- fault injection ----

    /// Appends a new-payload response for `digest` to its scripted sequence.
    /// Requests consume responses in FIFO order; a request beyond the supplied
    /// responses fails the test instead of falling back to default behavior.
    ///
    /// A digest without a script uses the stateful default: `Valid` if the
    /// block or its parent is known to the fake execution layer, otherwise `Syncing`.
    /// `Ok(PayloadStatusEnum::Invalid)` models a successfully delivered Engine
    /// API response that rejects the payload, while `Err` models a request or
    /// transport failure before the execution layer returns any payload status.
    pub(crate) fn script_new_payload(
        &self,
        digest: Digest,
        response: Result<PayloadStatusEnum, &'static str>,
    ) {
        self.inner
            .payload_overrides
            .push(digest.0, ScriptedResult::Immediate(response));
    }

    /// Appends a delayed new-payload response for `digest` and returns the
    /// sender that releases it.
    pub(crate) fn script_delayed_new_payload(
        &self,
        digest: Digest,
        response: Result<PayloadStatusEnum, &'static str>,
    ) -> oneshot::Sender<()> {
        let (sender, release) = oneshot::channel();
        self.inner
            .payload_overrides
            .push(digest.0, ScriptedResult::Delayed { response, release });
        sender
    }

    /// Appends an FCU response for `state` to its scripted sequence.
    /// Matching requests consume responses in FIFO order; a request beyond
    /// the supplied responses fails the test instead of falling back to
    /// default behavior. Payload attributes do not participate in matching;
    /// another forkchoice state uses the stateful default.
    ///
    /// The default applies the requested forkchoice state, returning `Valid`
    /// when the head is known and `Syncing` otherwise. A scripted `Ok(Valid)`
    /// also applies the state, keeping the fake's response and state coherent.
    /// `Ok(Invalid)` models a delivered Engine API rejection, while `Err`
    /// models a request or transport failure before a status is returned.
    pub(crate) fn script_fcu(
        &self,
        state: ForkchoiceState,
        response: Result<PayloadStatusEnum, &'static str>,
    ) {
        self.inner
            .fcu_overrides
            .push(state, ScriptedResult::Immediate(response));
    }

    /// Holds an FCU response until the test releases it.
    pub(crate) fn script_delayed_fcu(
        &self,
        state: ForkchoiceState,
        response: Result<PayloadStatusEnum, &'static str>,
    ) -> oneshot::Sender<()> {
        let (sender, release) = oneshot::channel();
        self.inner
            .fcu_overrides
            .push(state, ScriptedResult::Delayed { response, release });
        sender
    }

    /// Scripts the outcome of the next canonical block lookup at `height`.
    pub(crate) fn script_canonical_block_hash(
        &self,
        height: u64,
        outcome: Result<Option<B256>, &'static str>,
    ) {
        self.inner.canonical_hash_overrides.push(height, outcome);
    }

    /// Scripts the outcome of the next block lookup for `digest`.
    pub(crate) fn script_block_by_digest(
        &self,
        digest: Digest,
        outcome: Result<Option<Block>, &'static str>,
    ) {
        self.inner.block_overrides.push(digest.0, outcome);
    }

    /// Makes the stateful default answer `INVALID` for `digest` and for
    /// every block submitted on top of it.
    pub(crate) fn mark_invalid(&self, digest: Digest) {
        self.inner.state.lock().invalid.insert(digest.0);
    }

    /// Holds new-payload and forkchoice-update responses while `hold` is
    /// set, like a busy engine; releasing answers them against the state at
    /// that time.
    pub(crate) fn hold_engine(&self, hold: bool) {
        self.inner.engine_held.send_replace(hold);
    }

    /// Rejects all forkchoice updates until re-enabled.
    pub(crate) fn reject_all_fcus(&self, reject: bool) {
        self.inner.reject_all_fcus.store(reject, Ordering::SeqCst);
    }

    /// Accepts attribute-carrying FCUs without returning a payload ID,
    /// simulating an execution layer that failed to register the build.
    pub(crate) fn suppress_payload_ids(&self, suppress: bool) {
        self.inner
            .suppress_payload_ids
            .store(suppress, Ordering::SeqCst);
    }

    /// Returns payload IDs from build FCUs without registering their jobs,
    /// making payload resolution report that no job exists under the ID.
    pub(crate) fn omit_payload_job(&self, omit: bool) {
        self.inner.omit_payload_job.store(omit, Ordering::SeqCst);
    }

    /// Record the call which failed, including a request held across fault injection.
    fn record_engine_failure(&self, position: usize) {
        self.inner.failed_engine_call.lock().get_or_insert(position);
    }

    // ---- payload builds ----

    /// Auto-delivers `payload` to the next payload build registered by an
    /// attribute-carrying FCU.
    pub(crate) fn script_built_payload(&self, payload: TempoBuiltPayload) {
        self.inner.scripted_builds.lock().push_back(payload);
    }

    /// IDs of undelivered payload builds in deterministic registration order.
    pub(crate) fn pending_payload_jobs(&self) -> Vec<PayloadId> {
        let mut jobs: Vec<_> = self.inner.payload_senders.lock().keys().copied().collect();
        jobs.sort_unstable_by_key(|job| job.0);
        jobs
    }

    /// The head of the forkchoice update that registered `payload_id`.
    pub(crate) fn payload_parent(&self, payload_id: PayloadId) -> Option<Digest> {
        self.inner
            .payload_parents
            .lock()
            .get(&payload_id)
            .map(|(parent, _)| Digest(*parent))
    }

    pub(crate) fn canceled_payload_jobs(&self) -> Vec<PayloadId> {
        self.inner.canceled_payload_jobs.lock().clone()
    }

    /// Delivers `payload` for the build registered under `payload_id`.
    pub(crate) fn deliver_payload(&self, payload_id: PayloadId, payload: TempoBuiltPayload) {
        let sender = self
            .inner
            .payload_senders
            .lock()
            .remove(&payload_id)
            .expect("no payload job registered under the ID");
        let _ = sender.send(payload);
    }

    /// Aborts the build registered under `payload_id`: resolving it will
    /// report a build failure.
    pub(crate) fn abort_payload(&self, payload_id: PayloadId) {
        self.inner.payload_senders.lock().remove(&payload_id);
    }

    // ---- observation ----

    pub(crate) fn calls(&self) -> Vec<ElCall> {
        self.inner.calls.lock().clone()
    }

    pub(crate) fn new_payloads(&self) -> Vec<Digest> {
        self.calls()
            .into_iter()
            .filter_map(|call| match call {
                ElCall::NewPayload(digest) => Some(digest),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn payload_attributes(&self) -> Vec<TempoPayloadAttributes> {
        self.inner.payload_attributes.lock().clone()
    }

    pub(crate) fn fcus(&self) -> Vec<(Digest, Digest, bool)> {
        self.calls()
            .into_iter()
            .filter_map(|call| match call {
                ElCall::Fcu {
                    head,
                    finalized,
                    with_attrs,
                } => Some((head, finalized, with_attrs)),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn head(&self) -> Digest {
        Digest(self.inner.state.lock().head)
    }

    pub(crate) fn finalized(&self) -> Option<(u64, Digest)> {
        self.inner
            .state
            .lock()
            .finalized
            .map(|nh| (nh.number, Digest(nh.hash)))
    }

    pub(crate) fn knows_block(&self, digest: Digest) -> bool {
        self.inner.state.lock().blocks.contains_key(&digest.0)
    }

    fn record(&self, call: ElCall) -> usize {
        let mut calls = self.inner.calls.lock();
        let position = calls.len();
        calls.push(call);
        position
    }

    /// Applies an accepted forkchoice update to the fake chain state.
    fn apply_forkchoice(&self, fcu: &ForkchoiceState) -> PayloadStatusEnum {
        let mut state = self.inner.state.lock();
        let Some(&(head_height, _)) = state.blocks.get(&fcu.head_block_hash) else {
            return PayloadStatusEnum::Syncing;
        };

        #[cfg(feature = "dst")]
        {
            // Reth's canonical ancestor path can return VALID (and start a payload
            // job) without unwinding the chain or moving safe/finalized markers.
            if state.head != fcu.head_block_hash
                && state.canonical.get(&head_height) == Some(&fcu.head_block_hash)
                && let Some(count) = &mut state.ancestor_updates
            {
                *count += 1;
                state.retained_request = Some(*fcu);
                return PayloadStatusEnum::Valid;
            }
            state.retained_request = None;
        }

        // Rebuild the canonical index: everything above the new head is
        // gone; the head's ancestry becomes canonical down to where it
        // links up with the existing index.
        state.canonical.split_off(&(head_height + 1));
        let mut digest = fcu.head_block_hash;
        let mut height = head_height;
        loop {
            if state.canonical.insert(height, digest) == Some(digest) {
                break;
            }
            if height == 0 {
                break;
            }
            let Some(&(_, parent)) = state.blocks.get(&digest) else {
                break;
            };
            digest = parent;
            height -= 1;
        }
        state.head = fcu.head_block_hash;
        self.persist_head(&state);

        if let Some(&(finalized_height, _)) = state.blocks.get(&fcu.finalized_block_hash) {
            state.finalized = Some(BlockNumHash::new(
                finalized_height,
                fcu.finalized_block_hash,
            ));
        }

        PayloadStatusEnum::Valid
    }
}

#[cfg(feature = "dst")]
impl FakeExecution {
    /// Fail the first read of the durable frontier after the next notification.
    pub(crate) fn fail_next_durable_read(&self) {
        self.inner.fail_durable_read.store(true, Ordering::SeqCst);
    }

    /// Keep reth's canonical head when an FCU targets one of its ancestors.
    pub(crate) fn retain_canonical_head(&self) {
        self.inner.state.lock().ancestor_updates = Some(0);
    }

    /// Number of FCUs that returned VALID without updating canonical markers.
    pub(crate) fn ancestor_updates(&self) -> u64 {
        self.inner.state.lock().ancestor_updates.unwrap_or_default()
    }

    /// Last accepted target, distinct from the markers exposed to the actor. The
    /// actor must still finalize and persist a block before acknowledging it.
    pub(crate) fn accepted_forkchoice(&self) -> (Digest, (u64, Digest)) {
        let state = self.inner.state.lock();
        if let Some(request) = state.retained_request {
            let finalized = request.finalized_block_hash;
            let (height, _) = state.blocks[&finalized];
            return (Digest(request.head_block_hash), (height, Digest(finalized)));
        }
        let finalized = state
            .finalized
            .unwrap_or_else(|| BlockNumHash::new(0, self.inner.genesis));
        (
            Digest(state.head),
            (finalized.number, Digest(finalized.hash)),
        )
    }

    /// Fails the next new-payload request with a transport error, or stops
    /// doing so if it has not been sent yet.
    pub(crate) fn fail_next_new_payload(&self, fail: bool) {
        self.inner
            .fail_next_new_payload
            .store(fail, Ordering::SeqCst);
    }

    /// Fails the next forkchoice update with a transport error, or stops
    /// doing so if it has not been sent yet.
    pub(crate) fn fail_next_fcu(&self, fail: bool) {
        self.inner.fail_next_fcu.store(fail, Ordering::SeqCst);
    }

    /// The position in [`Self::calls`] of the first engine call that failed
    /// with an injected transport error.
    pub(crate) fn failed_engine_call(&self) -> Option<usize> {
        *self.inner.failed_engine_call.lock()
    }

    /// Fails every block lookup while `fail` is set.
    pub(crate) fn fail_block_lookups(&self, fail: bool) {
        self.inner.fail_block_lookups.store(fail, Ordering::SeqCst);
    }

    /// Block lookups that failed because of [`Self::fail_block_lookups`].
    pub(crate) fn failed_block_lookups(&self) -> u64 {
        self.inner.failed_block_lookups.load(Ordering::SeqCst)
    }

    /// The context attached to the FCU for this payload, absent for unregistered jobs.
    pub(crate) fn payload_context(&self, job: PayloadId) -> Option<TempoConsensusContext> {
        self.inner.payload_parents.lock().get(&job)?.1
    }

    /// Payloads accepted without execution by the one-shot fault, excluding unused faults.
    pub(crate) fn unexecuted_payloads(&self) -> Vec<Digest> {
        self.inner.unexecuted.lock().clone()
    }

    /// Answer ACCEPTED the next time this digest is delivered. None disarms the fault.
    pub(crate) fn accept_once(&self, digest: Option<Digest>) {
        *self.inner.accept_once.lock() = digest;
    }

    /// Answers the next `checks` readiness checks with "not ready".
    pub(crate) fn delay_readiness(&self, checks: u64) {
        *self.inner.not_ready.lock() = checks;
    }
}

impl ExecutionLayer for FakeExecution {
    fn current_forkchoice_state(&self) -> eyre::Result<ForkchoiceState> {
        let state = self.inner.state.lock();
        eyre::ensure!(!state.head.is_zero(), "fake has a zero canonical head");
        let finalized_block_hash = state
            .finalized
            .map_or(B256::ZERO, |finalized| finalized.hash);
        Ok(ForkchoiceState {
            head_block_hash: state.head,
            safe_block_hash: finalized_block_hash,
            finalized_block_hash,
        })
    }

    fn finalized_num_hash(&self) -> BlockNumHash {
        self.inner
            .state
            .lock()
            .finalized
            .unwrap_or_else(|| BlockNumHash::new(0, self.genesis_hash()))
    }

    fn genesis_hash(&self) -> B256 {
        self.inner.genesis
    }

    fn canonical_block_hash(&self, height: u64) -> eyre::Result<Option<B256>> {
        if let Some(outcome) = self.inner.canonical_hash_overrides.pop(&height) {
            return outcome.map_err(Report::msg).wrap_err_with(|| {
                format!("scripted canonical block lookup failed at height `{height}`")
            });
        }
        Ok(self.inner.state.lock().canonical.get(&height).copied())
    }

    fn durable_block_at_or_below(&self, height: u64) -> eyre::Result<BlockNumHash> {
        #[cfg(feature = "dst")]
        if self.inner.fail_durable_read.swap(false, Ordering::SeqCst) {
            eyre::bail!("durability lookup unavailable");
        }
        let mut durable = self
            .inner
            .durable
            .borrow()
            .expect("the fake always has a durable tip");
        let state = self.inner.state.lock();
        while durable.number > height {
            let &(_, parent) = state
                .blocks
                .get(&durable.hash)
                .ok_or_eyre("the fake's durable chain has an unknown block")?;
            durable = BlockNumHash::new(durable.number - 1, parent);
        }
        Ok(durable)
    }

    fn subscribe_persisted_block(&self) -> watch::Receiver<Option<BlockNumHash>> {
        self.inner.durable.subscribe()
    }

    fn block_by_digest(&self, digest: Digest) -> eyre::Result<Option<Block>> {
        if self.inner.fail_block_lookups.load(Ordering::SeqCst) {
            self.inner
                .failed_block_lookups
                .fetch_add(1, Ordering::SeqCst);
            eyre::bail!("injected block lookup failure for `{digest}`");
        }
        if let Some(outcome) = self.inner.block_overrides.pop(&digest.0) {
            return outcome
                .map_err(Report::msg)
                .wrap_err_with(|| format!("scripted block lookup failed for `{digest}"));
        }
        Ok(self.inner.bodies.lock().get(&digest.0).cloned())
    }

    fn new_payload(
        &self,
        payload: TempoExecutionData,
    ) -> impl Future<Output = eyre::Result<PayloadStatus>> + Send + 'static {
        let block = Block::from_execution_block_unchecked(payload.block);
        let (digest, height, parent) = (
            block.digest().0,
            block.height().get(),
            block.parent_digest().0,
        );
        let position = self.record(ElCall::NewPayload(Digest(digest)));
        let fail = self
            .inner
            .fail_next_new_payload
            .swap(false, Ordering::SeqCst);
        if fail {
            self.record_engine_failure(position);
        }
        let scripted_result = match self.inner.payload_overrides.next_scripted(&digest) {
            NextScriptedResult::Scripted(result) => Some(result),
            NextScriptedResult::Unscripted => None,
            NextScriptedResult::Exhausted => panic!(
                "new-payload request for `{}` exceeded its scripted outcome sequence",
                Digest(digest),
            ),
        };
        let inner = self.inner.clone();
        let mut engine_held = self.inner.engine_held.subscribe();

        async move {
            wait_for_engine(&mut engine_held).await;
            if fail {
                eyre::bail!(
                    "injected new-payload transport error for `{}`",
                    Digest(digest)
                );
            }
            if inner
                .accept_once
                .lock()
                .take_if(|target| target.0 == digest)
                .is_some()
            {
                inner.unexecuted.lock().push(Digest(digest));
                return Ok(PayloadStatus::from_status(PayloadStatusEnum::Accepted));
            }
            let outcome = match scripted_result {
                Some(result) => result.resolve().await,
                None => {
                    let mut state = inner.state.lock();
                    Ok(
                        if state.invalid.contains(&digest) || state.invalid.contains(&parent) {
                            state.invalid.insert(digest);
                            PayloadStatusEnum::Invalid {
                                validation_error: "marked invalid".into(),
                            }
                        } else if state.blocks.contains_key(&digest)
                            || state.blocks.contains_key(&parent)
                        {
                            PayloadStatusEnum::Valid
                        } else {
                            PayloadStatusEnum::Syncing
                        },
                    )
                }
            };
            let status = outcome.map_err(Report::msg).wrap_err_with(|| {
                format!(
                    "scripted new-payload request failed for `{}`",
                    Digest(digest)
                )
            })?;
            if status.is_valid() {
                inner.bodies.lock().insert(digest, block);
                let mut state = inner.state.lock();
                state.buffered.remove(&digest);
                state.blocks.insert(digest, (height, parent));
                while let Some((hash, block)) = state
                    .buffered
                    .iter()
                    .find(|(_, (_, parent))| state.blocks.contains_key(parent))
                    .map(|(hash, block)| (*hash, *block))
                {
                    state.buffered.remove(&hash);
                    state.blocks.insert(hash, block);
                }
            } else if status.is_syncing() {
                inner.state.lock().buffered.insert(digest, (height, parent));
            }
            Ok(PayloadStatus::from_status(status))
        }
    }

    fn fork_choice_updated(
        &self,
        state: ForkchoiceState,
        attributes: Option<TempoPayloadAttributes>,
    ) -> impl Future<Output = eyre::Result<ForkchoiceUpdated>> + Send + 'static {
        let position = self.record(ElCall::Fcu {
            head: Digest(state.head_block_hash),
            finalized: Digest(state.finalized_block_hash),
            with_attrs: attributes.is_some(),
        });
        if let Some(attributes) = attributes.as_ref() {
            self.inner
                .payload_attributes
                .lock()
                .push(attributes.clone());
        }

        let fail = self.inner.fail_next_fcu.swap(false, Ordering::SeqCst);
        if fail {
            self.record_engine_failure(position);
        }
        let execution = self.clone();
        let mut engine_held = self.inner.engine_held.subscribe();
        async move {
            wait_for_engine(&mut engine_held).await;
            if fail {
                eyre::bail!(
                    "injected forkchoice-update transport error for head `{}`",
                    Digest(state.head_block_hash)
                );
            }
            let not_ready = {
                let mut remaining = execution.inner.not_ready.lock();
                let delayed = *remaining > 0;
                *remaining = remaining.saturating_sub(1);
                delayed
            };
            let outcome = if execution.inner.reject_all_fcus.load(Ordering::SeqCst) {
                execution.record_engine_failure(position);
                Ok(PayloadStatusEnum::Invalid {
                    validation_error: "rejected by test".into(),
                })
            } else if not_ready {
                Ok(PayloadStatusEnum::Syncing)
            } else {
                match execution.inner.fcu_overrides.next_scripted(&state) {
                    NextScriptedResult::Scripted(outcome) => {
                        let outcome = outcome.resolve().await;
                        if matches!(outcome, Ok(PayloadStatusEnum::Valid)) {
                            let applied = execution.apply_forkchoice(&state);
                            assert_eq!(
                                applied,
                                PayloadStatusEnum::Valid,
                                "scripted VALID FCU could not be applied to the fake state: {state:?}",
                            );
                        }
                        outcome
                    }
                    NextScriptedResult::Unscripted => Ok(execution.apply_forkchoice(&state)),
                    NextScriptedResult::Exhausted => {
                        panic!("FCU request exceeded its scripted outcome sequence: {state:?}")
                    }
                }
            };

            let outcome = outcome.map_err(Report::msg).wrap_err_with(|| {
                format!(
                    "scripted forkchoice update failed for head `{}`",
                    Digest(state.head_block_hash)
                )
            });
            match outcome {
                Ok(status) => {
                    let mut response = ForkchoiceUpdated::from_status(status);
                    if response.is_valid()
                        && attributes.is_some()
                        && !execution.inner.suppress_payload_ids.load(Ordering::SeqCst)
                    {
                        let payload_id = PayloadId::new(
                            execution
                                .inner
                                .next_payload_id
                                .fetch_add(1, Ordering::SeqCst)
                                .to_be_bytes(),
                        );
                        if !execution.inner.omit_payload_job.load(Ordering::SeqCst) {
                            execution.inner.payload_parents.lock().insert(
                                payload_id,
                                (
                                    state.head_block_hash,
                                    attributes
                                        .as_ref()
                                        .and_then(TempoPayloadAttributes::consensus_context),
                                ),
                            );
                            let (sender, receiver) = oneshot::channel();
                            match execution.inner.scripted_builds.lock().pop_front() {
                                Some(payload) => {
                                    let _ = sender.send(payload);
                                }
                                None => {
                                    execution
                                        .inner
                                        .payload_senders
                                        .lock()
                                        .insert(payload_id, sender);
                                }
                            }
                            execution
                                .inner
                                .payload_receivers
                                .lock()
                                .insert(payload_id, receiver);
                        }
                        response = response.with_payload_id(payload_id);
                    }
                    Ok(response)
                }
                Err(error) => Err(error),
            }
        }
    }

    fn resolve_payload(
        &self,
        payload_id: PayloadId,
    ) -> impl Future<Output = Option<eyre::Result<TempoBuiltPayload>>> + Send + 'static {
        self.record(ElCall::Resolve(payload_id));
        let receiver = self.inner.payload_receivers.lock().remove(&payload_id);
        let mut guard = receiver.as_ref().map(|_| PayloadResolutionGuard {
            inner: self.inner.clone(),
            payload_id,
            completed: false,
        });
        async move {
            match receiver {
                Some(receiver) => {
                    let result = receiver
                        .await
                        .map_err(|_| Report::msg("payload build was aborted"));
                    guard
                        .as_mut()
                        .expect("guard exists with receiver")
                        .completed = true;
                    Some(result)
                }
                None => None,
            }
        }
    }
}

/// One block the fake marshal was asked for, with every waiter for it. Like
/// the real marshal actor, several subscriptions for the same digest share
/// one fetch and are notified together.
struct MarshalSubscription {
    digest: Digest,
    notarized_in: Round,
    senders: Vec<oneshot::Sender<Digested<Block>>>,
}

struct MarshalSubscriptions(Mutex<Vec<MarshalSubscription>>);

impl MarshalSubscriptions {
    fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    /// Subscribes for `digest`. Returns whether this opened a new fetch
    /// rather than joining one already open.
    fn subscribe(
        &self,
        digest: Digest,
        notarized_in: Round,
    ) -> (oneshot::Receiver<Digested<Block>>, bool) {
        let (sender, receiver) = oneshot::channel();
        let mut subscriptions = self.0.lock();
        Self::prune(&mut subscriptions);
        if let Some(subscription) = subscriptions
            .iter_mut()
            .find(|subscription| subscription.digest == digest)
        {
            subscription.senders.push(sender);
            return (receiver, false);
        }
        subscriptions.push(MarshalSubscription {
            digest,
            notarized_in,
            senders: vec![sender],
        });
        (receiver, true)
    }

    /// Forgets waiters that went away, and fetches nobody waits for anymore.
    fn prune(subscriptions: &mut Vec<MarshalSubscription>) {
        for subscription in subscriptions.iter_mut() {
            subscription.senders.retain(|sender| !sender.is_closed());
        }
        subscriptions.retain(|subscription| !subscription.senders.is_empty());
    }

    fn open(&self) -> Vec<(Digest, Round)> {
        let mut subscriptions = self.0.lock();
        Self::prune(&mut subscriptions);
        subscriptions
            .iter()
            .map(|subscription| (subscription.digest, subscription.notarized_in))
            .collect()
    }

    /// How many waiters share the open fetch for `digest`.
    fn waiters(&self, digest: Digest) -> usize {
        let mut subscriptions = self.0.lock();
        Self::prune(&mut subscriptions);
        subscriptions
            .iter()
            .find(|subscription| subscription.digest == digest)
            .map_or(0, |subscription| subscription.senders.len())
    }

    /// Delivers `block` to every waiter for `digest`. Every waiter is
    /// served, not only the first; returns whether any received it.
    fn fulfill(&self, digest: Digest, block: Digested<Block>) -> bool {
        let Some(subscription) = self.take(digest) else {
            return false;
        };
        let mut delivered = false;
        for sender in subscription.senders {
            delivered |= sender.send(block.clone()).is_ok();
        }
        delivered
    }

    fn discard(&self, digest: Digest) -> bool {
        self.take(digest).is_some()
    }

    fn take(&self, digest: Digest) -> Option<MarshalSubscription> {
        let mut subscriptions = self.0.lock();
        Self::prune(&mut subscriptions);
        let position = subscriptions
            .iter()
            .position(|subscription| subscription.digest == digest)?;
        Some(subscriptions.swap_remove(position))
    }
}

struct FakeMarshalInner {
    /// Finalized blocks served through `get_block`, keyed by height.
    blocks: Mutex<HashMap<u64, Block>>,
    /// Finalization info served through `get_info`, keyed by height.
    infos: Mutex<HashMap<u64, Digest>>,
    /// Open digest subscriptions the test can fulfill or drop.
    subscriptions: MarshalSubscriptions,
    /// Every fetch ever opened, in order. A subscription joining an open
    /// fetch for the same digest is not a new fetch.
    subscribe_log: Mutex<Vec<(Digest, Round)>>,
    get_block_log: Mutex<Vec<u64>>,
}

/// A fake of the marshal actor's mailbox.
#[derive(Clone)]
pub(crate) struct FakeMarshal {
    inner: Arc<FakeMarshalInner>,
}

impl FakeMarshal {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(FakeMarshalInner {
                blocks: Mutex::new(HashMap::new()),
                infos: Mutex::new(HashMap::new()),
                subscriptions: MarshalSubscriptions::new(),
                subscribe_log: Mutex::new(Vec::new()),
                get_block_log: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Serves `block` through `get_block` at its height.
    pub(crate) fn add_block(&self, block: Block) {
        self.inner.blocks.lock().insert(block.height().get(), block);
    }

    /// Serves finalization info for `height` through `get_info`.
    pub(crate) fn add_info(&self, height: u64, digest: Digest) {
        self.inner.infos.lock().insert(height, digest);
    }

    /// Digests (and fetch rounds) of the currently open subscriptions.
    ///
    /// Subscriptions whose receiver the actor dropped are pruned: they are
    /// no longer open.
    pub(crate) fn open_subscriptions(&self) -> Vec<(Digest, Round)> {
        self.inner.subscriptions.open()
    }

    /// How many subscriptions share the open fetch for `digest`.
    pub(crate) fn waiters(&self, digest: Digest) -> usize {
        self.inner.subscriptions.waiters(digest)
    }

    /// Every fetch ever opened, in order. A subscription joining an open
    /// fetch for the same digest is not a new fetch.
    pub(crate) fn subscribe_log(&self) -> Vec<(Digest, Round)> {
        self.inner.subscribe_log.lock().clone()
    }

    /// Heights requested through `get_block`, in order.
    pub(crate) fn get_block_log(&self) -> Vec<u64> {
        self.inner.get_block_log.lock().clone()
    }

    /// Fulfills the open subscription for `digest` with `block`.
    ///
    /// Returns false if no subscription for the digest is open.
    pub(crate) fn fulfill_subscription(
        &self,
        digest: Digest,
        block: impl Into<Arc<Block>>,
    ) -> bool {
        let block: Arc<Block> = block.into();
        let block_digest = block.digest();
        self.inner
            .subscriptions
            .fulfill(digest, Digested::precomputed(block, block_digest))
    }

    /// Drops the open subscription for `digest`, simulating marshal giving
    /// up on the block. Returns false if none is open.
    pub(crate) fn drop_subscription(&self, digest: Digest) -> bool {
        self.inner.subscriptions.discard(digest)
    }
}

impl Marshal for FakeMarshal {
    fn get_block(
        &self,
        identifier: impl Into<Identifier<Digest>>,
    ) -> impl Future<Output = Option<Digested<Block>>> + Send {
        let block = match identifier.into() {
            Identifier::Height(height) => {
                self.inner.get_block_log.lock().push(height.get());
                self.inner.blocks.lock().get(&height.get()).cloned()
            }
            Identifier::Digest(digest) => self
                .inner
                .blocks
                .lock()
                .values()
                .find(|block| block.digest() == digest)
                .cloned(),
            Identifier::Latest => self
                .inner
                .blocks
                .lock()
                .values()
                .max_by_key(|block| block.height())
                .cloned(),
        };
        let block = block.map(Digested::from);
        async move { block }
    }

    fn get_info(&self, height: Height) -> impl Future<Output = Option<(Height, Digest)>> + Send {
        let info = self
            .inner
            .infos
            .lock()
            .get(&height.get())
            .map(|digest| (height, *digest));
        async move { info }
    }

    fn subscribe_by_digest(
        &self,
        digest: Digest,
        notarized_in: Round,
    ) -> oneshot::Receiver<Digested<Block>> {
        let (receiver, opened) = self.inner.subscriptions.subscribe(digest, notarized_in);
        if opened {
            self.inner.subscribe_log.lock().push((digest, notarized_in));
        }
        receiver
    }
}

/// Records the executor's finalized reports.
#[derive(Clone, Default)]
pub(crate) struct FinalizedRecorder {
    reports: Arc<Mutex<Vec<Finalized>>>,
}

impl FinalizedRecorder {
    /// The reported `(height, digest)` pairs, in order.
    pub(crate) fn reports(&self) -> Vec<(u64, Digest)> {
        self.reports
            .lock()
            .iter()
            .map(|finalized| (finalized.height.get(), finalized.digest))
            .collect()
    }
}

impl commonware_consensus::Reporter for FinalizedRecorder {
    type Activity = Finalized;

    fn report(&mut self, activity: Finalized) -> commonware_actor::Feedback {
        self.reports.lock().push(activity);
        commonware_actor::Feedback::Ok
    }
}

/// Options for starting the actor under test.
pub(crate) struct HarnessOptions {
    pub(crate) finalized_floor: u64,
    pub(crate) finalized_tip: (Round, u64, Digest),
    pub(crate) fcu_heartbeat_interval: Duration,
    pub(crate) public_key: Option<commonware_cryptography::ed25519::PublicKey>,
}

impl Default for HarnessOptions {
    fn default() -> Self {
        Self {
            finalized_floor: 0,
            finalized_tip: (Round::zero(), 0, GENESIS),
            // Keeps the heartbeat out of tests that do not target it.
            fcu_heartbeat_interval: Duration::from_secs(3_600),
            public_key: None,
        }
    }
}

/// Builder for an executor actor harness with default execution and marshal
/// fakes.
pub(crate) struct HarnessBuilder {
    execution: FakeExecution,
    marshal: FakeMarshal,
    options: HarnessOptions,
}

impl Default for HarnessBuilder {
    fn default() -> Self {
        Self {
            execution: FakeExecution::new(),
            marshal: FakeMarshal::new(),
            options: HarnessOptions::default(),
        }
    }
}

impl HarnessBuilder {
    pub(crate) fn execution(mut self, execution: FakeExecution) -> Self {
        self.execution = execution;
        self
    }

    pub(crate) fn marshal(mut self, marshal: FakeMarshal) -> Self {
        self.marshal = marshal;
        self
    }

    pub(crate) fn harness_options(mut self, options: HarnessOptions) -> Self {
        self.options = options;
        self
    }

    pub(crate) fn start<TContext>(self, context: &TContext) -> Harness<TContext>
    where
        TContext: Clock + Metrics + Spawner,
    {
        self.try_start(context)
            .expect("executor actor should initialize")
    }

    pub(crate) fn try_start<TContext>(self, context: &TContext) -> eyre::Result<Harness<TContext>>
    where
        TContext: Clock + Metrics + Spawner,
    {
        let Self {
            execution,
            marshal,
            options,
        } = self;
        let finalized_reports = FinalizedRecorder::default();
        let (actor, mailbox) = init(
            context.child("executor"),
            Config {
                execution_node: execution.clone(),
                finalized_floor: Height::new(options.finalized_floor),
                finalized_tip: (
                    options.finalized_tip.0,
                    Height::new(options.finalized_tip.1),
                    options.finalized_tip.2,
                ),
                marshal: marshal.clone(),
                fcu_heartbeat_interval: options.fcu_heartbeat_interval,
                public_key: options.public_key,
                finalized_reporter: finalized_reports.clone(),
            },
        )?;
        let actor = actor.start();
        Ok(Harness {
            context: context.child("harness"),
            execution,
            marshal,
            finalized_reports,
            mailbox,
            actor,
        })
    }
}

/// The actor under test together with its fakes and mailbox.
pub(crate) struct Harness<TContext = deterministic::Context> {
    pub(crate) context: TContext,
    pub(crate) execution: FakeExecution,
    pub(crate) marshal: FakeMarshal,
    pub(crate) finalized_reports: FinalizedRecorder,
    pub(crate) mailbox: Mailbox,
    pub(crate) actor: Handle<()>,
}

impl Harness {
    pub(crate) fn builder() -> HarnessBuilder {
        HarnessBuilder::default()
    }
}

impl<TContext> Harness<TContext>
where
    TContext: Clock + Metrics + Spawner,
{
    /// Starts the actor on a genesis-only chain: empty fakes, floor and tip
    /// at genesis.
    pub(crate) fn start_at_genesis(context: &TContext) -> Self {
        Harness::builder().start(context)
    }

    /// Polls `cond` (sleeping 1ms of virtual time between attempts) until it
    /// holds, panicking after [`WAIT_ATTEMPTS`].
    pub(crate) async fn wait_until(&self, mut cond: impl FnMut() -> bool) {
        for _ in 0..WAIT_ATTEMPTS {
            if cond() {
                return;
            }
            self.context.sleep(Duration::from_millis(1)).await;
        }
        panic!("condition was not met before the test deadline");
    }

    /// Lets the actor run for `duration` of virtual time.
    pub(crate) fn run_for(&self, duration: Duration) -> impl Future<Output = ()> + use<TContext> {
        let context = self.context.child("run_for");
        async move { context.sleep(duration).await }
    }

    pub(crate) fn metrics(&self) -> String {
        self.context.encode()
    }

    /// Reports a new finalized network tip.
    pub(crate) fn deliver_tip(&mut self, round: Round, height: u64, digest: Digest) {
        assert!(
            self.mailbox
                .report(Update::Tip(round, Height::new(height), digest))
                .accepted(),
            "actor should accept the finalized tip",
        );
    }

    /// Delivers a finalized block, returning the acknowledgement waiter.
    ///
    /// The waiter resolves once the actor acknowledges the block, and fails
    /// if the actor drops the block without acknowledging it.
    pub(crate) fn deliver_finalized(
        &mut self,
        block: Block,
    ) -> impl Future<Output = Result<(), commonware_utils::acknowledgement::Canceled>> + use<TContext>
    {
        let (ack, waiter) = Exact::handle();
        assert!(
            self.mailbox
                .report(Update::Block(block.into(), ack))
                .accepted(),
            "actor should accept the finalized block",
        );
        waiter
    }

    /// Requests validation of `block`, resolving to the verdict.
    pub(crate) fn verify(
        &self,
        round: Round,
        block: Block,
    ) -> impl Future<Output = eyre::Result<Option<Duration>>> + use<TContext> {
        let mailbox = self.mailbox.clone();
        let mut context = block.context();
        context.round = round;
        async move { mailbox.verify_block(context, Digested::from(block)).await }
    }

    /// Requests a proposal build on top of `parent`, returning the payload
    /// subscription.
    pub(crate) fn build(
        &self,
        round: Round,
        parent: Digest,
    ) -> futures::channel::oneshot::Receiver<TempoBuiltPayload> {
        self.build_with_attributes(round, parent, attributes())
    }

    pub(crate) fn build_with_attributes(
        &self,
        round: Round,
        parent: Digest,
        attributes: TempoPayloadAttributes,
    ) -> futures::channel::oneshot::Receiver<TempoBuiltPayload> {
        self.request_build(round, parent, attributes, None)
    }

    /// Requests a build with a deferred DKG ceremony output, which the executor resolves
    /// after `parent` returned VALID.
    pub(crate) fn build_with_deferred_ceremony_output(
        &self,
        round: Round,
        parent: Digest,
        attributes: TempoPayloadAttributes,
        deferred_ceremony_output: DeferredCeremonyOutput,
    ) -> futures::channel::oneshot::Receiver<TempoBuiltPayload> {
        self.request_build(round, parent, attributes, Some(deferred_ceremony_output))
    }

    fn request_build(
        &self,
        round: Round,
        parent: Digest,
        attributes: TempoPayloadAttributes,
        deferred_ceremony_output: Option<DeferredCeremonyOutput>,
    ) -> futures::channel::oneshot::Receiver<TempoBuiltPayload> {
        let parent_view = if parent == GENESIS {
            0
        } else {
            round.view().get().saturating_sub(1)
        };
        self.mailbox
            .build_proposal(
                Context {
                    round,
                    leader: tempo_primitives::ed25519::PublicKey::from_seed(42).to_inner(),
                    parent: (View::new(parent_view), parent),
                },
                attributes,
                deferred_ceremony_output,
            )
            .expect("actor should accept the build request")
    }

    pub(crate) fn build_on(
        &self,
        round: Round,
        parent_view: u64,
        parent: Digest,
    ) -> futures::channel::oneshot::Receiver<TempoBuiltPayload> {
        self.mailbox
            .build_proposal(
                Context {
                    round,
                    leader: tempo_primitives::ed25519::PublicKey::from_seed(42).to_inner(),
                    parent: (View::new(parent_view), parent),
                },
                attributes(),
                None,
            )
            .expect("actor should accept the build request")
    }
}

/// Waits until the engine is no longer held.
async fn wait_for_engine(engine_held: &mut watch::Receiver<bool>) {
    engine_held
        .wait_for(|held| !held)
        .await
        .expect("in-flight calls keep the fake, and with it the sender, alive");
}

#[cfg(test)]
mod scripted_results_tests {
    use super::{NextScriptedResult, ScriptedResults};

    #[test]
    fn absent_and_exhausted_scripts_are_distinct() {
        let results = ScriptedResults::<u8, Result<u8, &'static str>>::new();

        assert!(matches!(
            results.next_scripted(&1),
            NextScriptedResult::Unscripted
        ));

        results.push(1, Ok(7));
        assert!(matches!(
            results.next_scripted(&1),
            NextScriptedResult::Scripted(Ok(7))
        ));
        assert!(matches!(
            results.next_scripted(&1),
            NextScriptedResult::Exhausted
        ));
    }
}

#[cfg(test)]
mod fake_execution_tests {
    use std::{pin::pin, time::Duration};

    use alloy_rpc_types_engine::{ForkchoiceState, PayloadStatusEnum};
    use commonware_runtime::{Clock as _, Runner as _, deterministic};
    use futures::poll;
    use tempo_node::TempoExecutionData;

    use super::{
        Block, FakeExecution, ForkchoiceStateExt as _, GENESIS, attributes, built_payload,
        make_block,
    };
    use crate::executor::ExecutionLayer as _;

    fn execution_data(block: &Block) -> TempoExecutionData {
        built_payload(block).into_execution_data()
    }

    #[test]
    fn invalid_marks_cover_descendants() {
        deterministic::Runner::default().start(|_| async move {
            let execution = FakeExecution::new();
            let b1 = make_block(1, 1, GENESIS);
            let b2 = make_block(2, 2, b1.digest());
            execution.mark_invalid(b1.digest());

            for block in [&b1, &b2] {
                let status = execution
                    .new_payload(execution_data(block))
                    .await
                    .unwrap()
                    .status;
                assert!(status.is_invalid(), "{status:?}");
                assert!(!execution.knows_block(block.digest()));
            }
        });
    }

    #[test]
    fn held_engine_answers_after_release() {
        deterministic::Runner::default().start(|context| async move {
            let execution = FakeExecution::new();
            let b1 = make_block(1, 1, GENESIS);
            execution.hold_engine(true);
            let mut new_payload = pin!(execution.new_payload(execution_data(&b1)));
            let mut forkchoice = pin!(execution.fork_choice_updated(
                ForkchoiceState::from_finalized_head(GENESIS, b1.digest()),
                None,
            ));
            context.sleep(Duration::from_millis(10)).await;
            assert!(poll!(&mut new_payload).is_pending());
            assert!(poll!(&mut forkchoice).is_pending());

            execution.hold_engine(false);
            assert_eq!(new_payload.await.unwrap().status, PayloadStatusEnum::Valid);
            // Answered against the state at release, after the payload landed.
            assert!(forkchoice.await.unwrap().is_valid());
            assert_eq!(execution.head(), b1.digest());
        });
    }

    #[test]
    fn payload_builds_record_their_parent() {
        deterministic::Runner::default().start(|_| async move {
            let execution = FakeExecution::new();
            let payload_id = execution
                .fork_choice_updated(
                    ForkchoiceState::from_finalized_head(GENESIS, GENESIS),
                    Some(attributes()),
                )
                .await
                .unwrap()
                .payload_id
                .expect("the build should be registered");
            assert_eq!(execution.payload_parent(payload_id), Some(GENESIS));
        });
    }
}

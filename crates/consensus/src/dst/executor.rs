//! A deterministic simulation scenario for the executor actor.
//!
//! [`run`] turns any byte string into a scenario. A structured prefix selects the harness
//! options and a bounded sequence of operations; the remaining bytes are the entropy from which
//! the deterministic runtime orders tasks. The scenario drives the executor actor through the
//! operations against the stateful execution-layer and marshal fakes of the executor harness,
//! heals every injected fault, lets the actor settle, and checks the guarantees documented on the
//! actor and on `crate::executor::Finalized`.
//!
//! An input beginning with [`MARSHAL_PREFIX`] runs with the Commonware marshal, archive,
//! resolver, and signed certificates instead of the scripted marshal.
//!
//! Except for explicit negative controls (conflicting snapshot, historical head or malformed
//! build), inputs model what marshal, simplex consensus and an execution layer can produce:
//! finalized blocks extend one chain and arrive in height order no further than the
//! announced tip; blocks and consensus contexts only build on descendants of the announced
//! finalized tip; a block or context in view `v` on a parent from view `p` nullifies every view
//! between them, and a block in a nullified view is never finalized; an invalid block is only
//! ever a verification candidate; and the execution layer only persists blocks of its canonical
//! chain.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    num::NonZeroU64,
    ops::Range,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    task::{Wake, Waker},
    time::{Duration, UNIX_EPOCH},
};

use alloy_primitives::{B256, Bytes};
use commonware_consensus::{
    simplex::types::Context,
    types::{Epoch, Epocher as _, FixedEpocher, Height, Round, View},
};
use commonware_cryptography::Digestible as _;
use commonware_runtime::{
    Clock as _, Handle, Runner as _, Spawner as _, Supervisor as _, deterministic,
};
use commonware_utils::rng::FuzzRng;
use futures::FutureExt as _;
use parking_lot::Mutex;
use reth_node_core::primitives::SealedBlock;
use tempo_dkg_onchain_artifacts::{CeremonyOutput, OnchainDkgOutcome};
use tempo_payload_types::TempoPayloadAttributes;
use tempo_primitives::{TempoConsensusContext, ed25519::PublicKey};
use tokio::sync::oneshot;

use crate::{
    consensus::{
        Digest,
        block::{Block, round_from_context},
    },
    executor::{
        DeferredCeremonyOutput, ExecutionLayer as _,
        harness::{
            ElCall, FakeExecution, FakeMarshal, GENESIS, Harness, HarnessOptions, built_payload,
            make_block_with_parent_view,
        },
    },
};

mod marshal;

/// Prefix a normal input with these bytes to run the integration lane instead of the fake marshal.
pub const MARSHAL_PREFIX: &[u8] = b"MRSH\0";

/// Start a four-validator network with real Simplex, broadcast, marshal and executor actors.
pub const SIMPLEX_PREFIX: &[u8] = b"SMPL\0";

/// The most operations a scenario runs.
pub const MAX_OPS: usize = 128;

/// Bound the cost of reconstructing a long snapshot and re-delivering its suffix.
const MAX_RESTARTS: u64 = 4;

/// The longest finalized chain that exists before the actor starts.
const MAX_PREHISTORY: u8 = 24;

const SLEEPS: [Duration; 8] = [
    Duration::ZERO,
    Duration::from_millis(1),
    Duration::from_millis(5),
    Duration::from_millis(20),
    Duration::from_millis(100),
    Duration::from_millis(500),
    Duration::from_secs(2),
    Duration::from_secs(10),
];

const HEARTBEATS: [Duration; 6] = [
    Duration::from_millis(50),
    Duration::from_millis(300),
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(3_600),
];

/// Simulated time after which the runtime aborts a scenario. Operations sleep for at most
/// [`MAX_OPS`] times ten seconds, and shutdown after a fatal fault waits two heartbeats.
const SIMULATED_DEADLINE: Duration = Duration::from_secs(6 * 3_600);

/// After healing, the scenario serves marshal fetches and payload builds every
/// [`SETTLE_FAST_STEP`] for [`SETTLE_FAST_STEPS`], then every [`SETTLE_SLOW_STEP`].
const SETTLE_FAST_STEP: Duration = Duration::from_millis(5);
const SETTLE_FAST_STEPS: u32 = 200;
const SETTLE_SLOW_STEP: Duration = Duration::from_secs(1);
const SETTLE_SLOW_STEPS: u32 = 60;

/// How long past two heartbeats the actor may take to exit after a fatal fault.
const FATAL_GRACE: Duration = Duration::from_secs(60);

/// The parameter byte that turns the last operation tag into the fatal fault.
const FATAL_PARAM: u8 = 0xfa;

/// The extended operations share the existing two-byte sleep encoding.
const EXTENDED: u8 = 0xbf;

/// The proposer seed of this node's own proposals; the validator key derives from it.
const OWN_PROPOSER_SEED: u64 = 42;
const OTHER_PROPOSER_SEED: u64 = 7;

/// Stable violation signatures.
pub mod signature {
    /// Validators disagreed or did not all process the target boundary.
    pub const SIMPLEX: &str = "EXEC-SIMPLEX";
    /// The real marshal or its integration with the executor failed.
    pub const MARSHAL: &str = "EXEC-MARSHAL";
    /// The actor failed to initialize from a generated configuration.
    pub const INIT_FAILED: &str = "EXEC-INIT-FAILED";
    /// A panic inside the simulation, other than the runtime's own aborts.
    pub const PANIC: &str = "EXEC-PANIC";
    /// The scenario ran past its simulated deadline.
    pub const RUNTIME_TIMEOUT: &str = "EXEC-RUNTIME-TIMEOUT";
    /// No task could make progress and nothing was sleeping.
    pub const RUNTIME_STALLED: &str = "EXEC-RUNTIME-STALLED";
    /// The actor exited without a fatal fault being injected.
    pub const ACTOR_EXITED: &str = "EXEC-ACTOR-EXITED";
    /// Rejection was armed, but the running actor never sent another forkchoice update.
    pub const FATAL_NO_FORKCHOICE: &str = "EXEC-FATAL-NO-FORKCHOICE";
    /// The actor kept running after the execution layer rejected one of its forkchoice updates,
    /// or after an engine call failed with a transport error.
    pub const FATAL_NO_SHUTDOWN: &str = "EXEC-FATAL-NO-SHUTDOWN";
    /// The actor submitted an update after it could not confirm the finalized canonical hash.
    pub const SNAPSHOT_FCU: &str = "EXEC-SNAPSHOT-FCU";
    /// The actor called the engine again after the execution layer rejected a forkchoice update,
    /// or after an engine call failed with a transport error.
    pub const FATAL_CALLS_AFTER_REJECTION: &str = "EXEC-FATAL-CALLS-AFTER-REJECTION";
    /// Finalized reports did not strictly increase in height.
    pub const FINALIZED_NOT_MONOTONIC: &str = "EXEC-FINALIZED-NOT-MONOTONIC";
    /// A finalized report named a block off the finalized chain, or above what was delivered.
    pub const FINALIZED_WRONG_BLOCK: &str = "EXEC-FINALIZED-WRONG-BLOCK";
    /// The first finalized report was not the block the actor started from.
    pub const FINALIZED_FIRST_NOT_STARTUP: &str = "EXEC-FINALIZED-FIRST-NOT-STARTUP";
    /// A historical sibling from a negative control became the forkchoice head.
    pub const FCU_HISTORICAL_HEAD: &str = "EXEC-FCU-HISTORICAL-HEAD";
    /// A forkchoice update named a block the scenario never created.
    pub const FCU_UNKNOWN_BLOCK: &str = "EXEC-FCU-UNKNOWN-BLOCK";
    /// A forkchoice update finalized a block off the finalized chain.
    pub const FCU_FINALIZED_NOT_FINAL: &str = "EXEC-FCU-FINALIZED-NOT-FINAL";
    /// A forkchoice update finalized a block before marshal delivered it.
    pub const FCU_FINALIZED_UNDELIVERED: &str = "EXEC-FCU-FINALIZED-UNDELIVERED";
    /// A forkchoice update finalized a lower block than an earlier one.
    pub const FCU_FINALIZED_REGRESSED: &str = "EXEC-FCU-FINALIZED-REGRESSED";
    /// A forkchoice update's head did not descend from its finalized block.
    pub const FCU_HEAD_NOT_DESCENDANT: &str = "EXEC-FCU-HEAD-NOT-DESCENDANT";
    /// A forkchoice update selected an invalid block as head.
    pub const FCU_INVALID_HEAD: &str = "EXEC-FCU-INVALID-HEAD";
    /// A forkchoice update with payload attributes built on a parent no build asked for.
    pub const FCU_UNREQUESTED_BUILD_HEAD: &str = "EXEC-FCU-UNREQUESTED-BUILD-HEAD";
    /// A verification accepted an invalid candidate.
    pub const VERIFY_ACCEPTED_INVALID: &str = "EXEC-VERIFY-ACCEPTED-INVALID";
    /// A verification rejected a valid candidate.
    pub const VERIFY_REJECTED_VALID: &str = "EXEC-VERIFY-REJECTED-VALID";
    /// A live verification lost its response without a fetch or execution failure.
    pub const VERIFY_DROPPED: &str = "EXEC-VERIFY-DROPPED";
    /// A build delivered a payload on another parent than requested.
    pub const BUILD_WRONG_PARENT: &str = "EXEC-BUILD-WRONG-PARENT";
    /// The old executor left an in-flight payload resolver alive across a restart.
    pub const BUILD_NOT_CANCELED: &str = "EXEC-BUILD-NOT-CANCELED";
    /// The executor asked for a ceremony before validating its parent or used the wrong output.
    pub const BUILD_CEREMONY: &str = "EXEC-BUILD-CEREMONY";
    /// A proposal with an inconsistent body was retained for later delivery.
    pub const MALFORMED_RETAINED: &str = "EXEC-BUILD-MALFORMED-RETAINED";
    /// A finalized block was acknowledged before a forkchoice update finalized it.
    pub const ACK_BEFORE_FINALIZED: &str = "EXEC-ACK-BEFORE-FINALIZED";
    /// A finalized block was acknowledged before the execution layer persisted it.
    pub const ACK_NOT_DURABLE: &str = "EXEC-ACK-NOT-DURABLE";
    /// A running actor dropped a finalized block without acknowledging it.
    pub const ACK_DROPPED: &str = "EXEC-ACK-DROPPED";
    /// After healing, the execution layer was not finalized at the network finalized tip.
    pub const LIVENESS_NOT_FINALIZED: &str = "EXEC-LIVENESS-NOT-FINALIZED";
    /// After healing, the network finalized tip was not the last finalized report.
    pub const LIVENESS_NOT_REPORTED: &str = "EXEC-LIVENESS-NOT-REPORTED";
    /// After healing, a delivered finalized block was not acknowledged.
    pub const LIVENESS_NOT_ACKNOWLEDGED: &str = "EXEC-LIVENESS-NOT-ACKNOWLEDGED";
    /// After healing, the execution layer's head was not the latest consensus parent.
    pub const LIVENESS_HEAD_NOT_CONVERGED: &str = "EXEC-LIVENESS-HEAD-NOT-CONVERGED";
    /// After healing, a verification had no answer.
    pub const LIVENESS_VERIFY_PENDING: &str = "EXEC-LIVENESS-VERIFY-PENDING";
    /// After healing, a build had no answer.
    pub const LIVENESS_BUILD_PENDING: &str = "EXEC-LIVENESS-BUILD-PENDING";
}

/// The outcome of one scenario.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Broken guarantees, one per signature, in the order they were found.
    pub violations: Vec<Violation>,
    /// Operations decoded from the input.
    pub ops_decoded: usize,
    /// Operations run before the scenario ended, stopped, or aborted.
    pub ops_executed: usize,
    /// Chain heights at the end of the scenario.
    pub heights: Heights,
    /// Coarse counts describing what the scenario exercised.
    pub features: Features,
    /// The hex digest of the runtime's event history. Empty when the runtime aborted.
    pub auditor_digest: String,
    /// Simulated milliseconds the scenario took.
    pub simulated_ms: u64,
}

/// A broken guarantee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// The stable signature, one of [`signature`].
    pub signature: &'static str,
    /// What was observed.
    pub details: String,
}

/// Chain heights at the end of a scenario.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heights {
    /// The marshal floor the actor started with.
    pub floor: u64,
    /// The finalized tip last announced to the actor.
    pub network_tip: u64,
    /// The highest finalized block delivered to the actor.
    pub delivered_finalized: u64,
    /// The execution layer's finalized block, 0 when unset.
    pub execution_finalized: u64,
    /// The execution layer's head.
    pub execution_head: u64,
    /// The last finalized report, if any.
    pub last_reported: Option<u64>,
    /// The highest block created.
    pub max_block: u64,
}

/// Coarse counts describing what a scenario exercised.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    /// Forkchoice updates the execution layer received, the readiness probe included.
    pub forkchoice_updates: u64,
    /// New-payload requests the execution layer received.
    pub new_payloads: u64,
    /// Forkchoice updates whose head did not descend from the previous one's.
    pub reorgs: u64,
    /// The most blocks one of those updates rolled back.
    pub max_reorg_depth: u64,
    /// Blocks that ended up off the finalized chain and below no live block.
    pub orphaned_blocks: u64,
    /// Verifications answered valid.
    pub accepted_verifications: u64,
    /// Verifications answered invalid.
    pub rejected_verifications: u64,
    /// Verifications the actor dropped without an answer.
    pub dropped_verifications: u64,
    /// Builds that delivered a payload.
    pub delivered_builds: u64,
    /// Builds the actor failed.
    pub failed_builds: u64,
    /// Block fetches the actor opened with marshal.
    pub marshal_fetches: u64,
    /// Finalized reports.
    pub finalized_reports: u64,
    /// Open subscriptions for an ancestor of the selected head that marshal dropped.
    pub ancestor_drops: u64,
    /// Malformed payloads returned by the builder instead of a proposal.
    pub malformed_builds: u64,
    /// Completed cold starts on the same engine and marshal, excluding the initial start.
    pub restarts: u64,
    /// In-flight payload resolutions the old executor dropped during shutdown.
    pub restart_cancellations: u64,
    /// Delivered blocks above the recovered marshal cursor at each interruption.
    pub replay_backlog: u64,
    /// Finalized epoch boundaries crossed.
    pub epochs: u64,
    /// Boundary proposal requests, including those canceled before their parent executed.
    pub boundary_builds: u64,
    /// Deferred output requests the executor made after validating the parent.
    pub ceremonies: u64,
    /// Deferred requests answered with an error.
    pub ceremony_failures: u64,
    /// Finalized blocks dispatched by the real marshal.
    pub marshal_blocks: u64,
    /// Last height the real marshal recorded as processed.
    pub marshal_processed: u64,
    /// The runner rejected the deliberately inconsistent startup state before spawning.
    pub rejected_start: bool,
    /// FCUs returning VALID for a strict canonical ancestor without moving markers.
    pub ancestor_updates: u64,
    /// An isolated certification completed after healing the network and engine.
    pub certification_probe: bool,
    /// Optimistic votes for a block with the requested embedded context.
    pub votes: u64,
    /// Completed certifications, including recovery without a local verification task.
    pub certifications: u64,
    /// Locally proposed blocks handed to the relay.
    pub relayed: u64,
    /// Deferred proposals that reached a closed executor mailbox.
    pub closed_proposals: u64,
    /// Signed notarizations reported through the adapter.
    pub notarizations: u64,
    /// Changes to the simulated validator network.
    pub link_changes: u64,
    /// Simplex journal reopens with the other actors still running.
    pub simplex_restarts: u64,
    /// Requests for the current boundary triggered by future-epoch votes.
    pub boundary_hints: u64,
    /// Epochs entered through the DKG manager, summed over validators.
    pub dkg_enters: u64,
    /// Accepted signed dealer log checks, including repeat verifications.
    pub dealer_logs: u64,
    /// Local signers entering a post-genesis epoch with a matching share.
    pub next_signers: u64,
    /// Validator transitions to a different public polynomial.
    pub reshared: u64,
    /// Distinct signer/round pairs per voting phase, across engine lifetimes.
    pub checked_votes: u64,
    /// Changes to lossy or delayed directed links.
    pub impaired_links: u64,
    /// Cursor samples before the network heals.
    pub live_cursor_checks: u64,
    /// Observed ceremony requests that received an explicit delay on the next command.
    pub held_ceremonies: u64,
    /// Deferred resolutions that began a delay longer than the proposal timeout.
    pub late_ceremonies: u64,
    /// Quorum certificates from the Simplex engines across all validators.
    pub quorum_reports: u64,
    /// Total nullification certificates reported by the validators.
    pub nullifications: u64,
    /// Truncated replies sent by the simulated peer to the real resolver.
    pub truncated_replies: u64,
    /// Restarts where the first archived certificate lacked a contiguous local prefix.
    pub prefix_repairs: u64,
    /// Whether a fatal fault was injected.
    pub fatal_fault_injected: bool,
    /// Whether the actor exited.
    pub actor_exited: bool,
}

/// Runs the scenario that `input` describes. Every byte string is a valid input; the same input
/// always yields the same report.
pub fn run(input: &[u8]) -> Report {
    let cluster = input.strip_prefix(SIMPLEX_PREFIX);
    let integration = cluster.or_else(|| input.strip_prefix(MARSHAL_PREFIX));
    let input = integration.unwrap_or(input);
    let mut cursor = Cursor {
        bytes: input,
        position: 0,
    };
    let setup = Setup::decode(&mut cursor);
    let count = usize::from(cursor.next()) % (MAX_OPS + 1);
    let ops: Vec<Op> = (0..count)
        .map(|index| Op::decode(&mut cursor, index == 0, integration.is_some()))
        .collect();
    let ops_decoded = ops.len();
    // Network commands wait at most 1.2 seconds each for a milestone,
    // with at most 20 commands and a final catch-up window under 12 s.
    let deadline = if cluster.is_some() {
        Duration::from_secs(60)
    } else {
        SIMULATED_DEADLINE
    };
    let config = deterministic::Config::new()
        .with_rng(FuzzRng::new(cursor.rest().to_vec()))
        .with_timeout(Some(deadline))
        .with_catch_panics(false);

    let ops_executed = Arc::new(Mutex::new(0));
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let progress = ops_executed.clone();
        deterministic::Runner::new(config).start(|context| async move {
            if integration.is_some() {
                let result = if cluster.is_some() {
                    marshal::cluster::simulate(context, setup, ops, progress.clone()).await
                } else {
                    marshal::simulate(context, setup, ops, progress.clone()).await
                };
                match result {
                    Ok(report) => report,
                    Err(error) => Report {
                        ops_executed: *progress.lock(),
                        violations: vec![Violation {
                            signature: if cluster.is_some() {
                                signature::SIMPLEX
                            } else {
                                signature::MARSHAL
                            },
                            details: format!("{error:#}"),
                        }],
                        ..Report::default()
                    },
                }
            } else {
                simulate(context, setup, ops, progress).await
            }
        })
    }));
    match outcome {
        Ok(report) => Report {
            ops_decoded,
            ..report
        },
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|message| (*message).to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "non-string panic payload".to_string());
            let signature = match message.as_str() {
                "runtime timeout" => signature::RUNTIME_TIMEOUT,
                "runtime stalled" => signature::RUNTIME_STALLED,
                _ => signature::PANIC,
            };
            Report {
                violations: vec![Violation {
                    signature,
                    details: message,
                }],
                ops_decoded,
                ops_executed: *ops_executed.lock(),
                ..Report::default()
            }
        }
    }
}

/// Reads the structured prefix one byte at a time. Reads past the end return 0.
struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn next(&mut self) -> u8 {
        let byte = self.bytes.get(self.position).copied().unwrap_or(0);
        self.position = self.position.saturating_add(1);
        byte
    }

    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.position..).unwrap_or_default()
    }
}

/// The state the actor starts from.
struct Setup {
    /// Blocks of one chain that exist at startup, at views twice their heights. The finalized
    /// chain is its prefix up to `network_tip`.
    prehistory: u64,
    /// Simulated network delay before each message is delivered, independent of epoch length.
    latency: Duration,
    /// Simulated link jitter; independent of the selected latency.
    jitter: Duration,
    execution_head: u64,
    execution_finalized: u64,
    network_tip: u64,
    floor: u64,
    heartbeat: Duration,
    validator: bool,
    manual_persistence: bool,
    /// The execution layer's head is a block of a nullified view instead of the chain's block at
    /// its height, as after a crash while consensus moved on.
    side_branch_head: bool,
    /// Marshal pruned its finalized blocks up to the floor that the execution layer still has, so
    /// the startup backfill reads them from the execution layer.
    pruned_marshal: bool,
    /// Readiness checks the execution layer answers "not ready" at startup.
    readiness_delay: u64,
}

impl Setup {
    fn decode(cursor: &mut Cursor<'_>) -> Self {
        let prehistory = u64::from(cursor.next() % (MAX_PREHISTORY + 1));
        let head = cursor.next();
        let finalized = cursor.next();
        let execution_head = pick(head, prehistory);
        let execution_finalized = pick(finalized, execution_head);
        // The execution layer is never finalized past the finalized tip marshal reports.
        let network_tip =
            execution_finalized + pick(cursor.next(), prehistory - execution_finalized);
        let floor = pick(cursor.next(), network_tip);
        let heartbeat = HEARTBEATS[usize::from(cursor.next()) % HEARTBEATS.len()];
        let flags = cursor.next();
        Self {
            prehistory,
            latency: Duration::from_millis(1 + u64::from(head % 5)),
            jitter: Duration::from_millis(u64::from(finalized % 2)),
            execution_head,
            execution_finalized,
            network_tip,
            floor,
            heartbeat,
            validator: flags & 1 == 1,
            manual_persistence: flags & 2 == 2,
            side_branch_head: flags & 4 == 4,
            pruned_marshal: flags & 8 == 8,
            readiness_delay: u64::from((flags >> 4) & 3),
        }
    }
}

/// One step of a scenario. Byte parameters pick among the candidates that exist when the step
/// runs; a step without candidates does nothing.
#[derive(Clone, Copy, Debug)]
enum Op {
    /// Lets the actor run for one of [`SLEEPS`].
    Sleep(u8),
    /// Creates a block on the highest live block.
    Extend,
    /// Creates a block on a live block.
    Fork { parent: u8 },
    /// Finalizes a live block up to four heights above the announced tip whose ancestry above the
    /// tip has no nullified view, and announces it as the finalized tip.
    AnnounceTip { pick: u8 },
    /// Delivers the next finalized blocks up to the announced tip.
    DeliverFinalized { count: u8 },
    /// Verifies an existing block in the round it was proposed in.
    Verify { node: u8 },
    /// Proposes a new block on a live block and verifies it.
    Propose { parent: u8, invalid: bool },
    /// Reports a consensus context selecting a live block as parent.
    PendingHead { node: u8 },
    /// Requests a build on a live block.
    Build { node: u8 },
    /// Completes every pending payload build with a new block on its parent.
    DeliverBuilds,
    /// Aborts one pending payload build.
    AbortBuild { job: u8 },
    /// Drops one pending verification or build request.
    Cancel { request: u8 },
    /// Serves one open marshal fetch, or all of them.
    FulfilFetches { which: u8 },
    /// Makes marshal give up on one open fetch, or on all of them for [`u8::MAX`].
    DropFetch { which: u8 },
    /// Holds or releases every engine response.
    HoldEngine(bool),
    /// Accepts build forkchoice updates without registering the build, or stops doing so.
    SuppressPayloadIds(bool),
    /// Returns payload ids without registering their jobs, or stops doing so.
    OmitPayloadJob(bool),
    /// Switches between persistence following the head and persistence runs.
    ManualPersistence(bool),
    /// Runs a persistence run up to a canonical block at or above the durable fork point.
    Persist { height: u8 },
    /// Rejects every forkchoice update, which the actor must treat as fatal. Ends the scenario.
    RejectForkchoiceUpdates,
    /// Fails the next new-payload request with a transport error, which the actor must treat as
    /// fatal. The scenario ends once it is sent.
    FailNewPayload,
    /// Fails the next forkchoice update with a transport error, which the actor must treat as
    /// fatal. The scenario ends once it is sent.
    FailForkchoiceUpdate,
    /// Fails every execution-layer block lookup, or stops doing so. The actor falls back to
    /// marshal.
    FailBlockLookups(bool),
    /// Reports a new consensus context selecting the newest context's parent again.
    Reselect,
    /// Return ACCEPTED once for an unexecuted, non-finalized block.
    DeferHead,
    /// Supply a late, conflicting sibling whose body is at the finalized height.
    HistoricalHead,
    /// Deliver a built payload with a transaction root inconsistent with its body.
    MalformedBuild,
    /// Replay the floor as the first block after a snapshot restore.
    RedeliverFloor,
    /// Drop only open ancestor subscriptions for the selected head.
    DropAncestor,
    /// Fail the first canonicality check after startup, before other commands.
    SnapshotFault { kind: u8 },
    /// Abort the executor and resume at the acknowledged prefix or an older checkpoint.
    Restart { rewind: bool },
    /// Finalize through the boundary's parent, optionally including the boundary itself.
    AdvanceEpoch { cross: bool },
    /// Ask for the closing proposal on the current finalized tip, if it is the boundary's parent.
    BoundaryBuild,
    /// Set the restored floor higher than the archived tip.
    FloorAboveTip,
    /// Remove the restored floor's hash during initialization.
    MissingFloorHash,
    /// Fail the lookup of the restored floor's hash during initialization.
    UnreadableFloorHash,
    /// Exercise an optimistic vote, certification, relay or notarization through the real adapter.
    Gate { phase: u8, offset: u8 },
    /// Require a fresh certification to complete before advancing finality during healing.
    ProbeCertification { verify: bool, deep: bool },
    /// Fail a canonical read when marshal re-delivers a finalized block.
    RedeliveryFault,
    /// Fail a durability read on notification, not in the FCU completion path.
    PersistenceFault,
    /// Use reth's non-unwinding canonical ancestor behavior for the whole input.
    RetainCanonicalHead,
    /// Release all outstanding deferred DKG responses with outputs or an error.
    Ceremony { success: bool },
}

impl Op {
    fn decode(cursor: &mut Cursor<'_>, first: bool, marshal: bool) -> Self {
        let raw = cursor.next();
        let tag = raw % 64;
        match tag {
            0..=7 => Self::Sleep(tag),
            8..=13 | 18 => Self::Extend,
            14..=17 | 19 => Self::Fork {
                parent: cursor.next(),
            },
            20..=23 => Self::AnnounceTip {
                pick: cursor.next(),
            },
            24..=29 => Self::DeliverFinalized {
                count: cursor.next(),
            },
            30..=32 => Self::Verify {
                node: cursor.next(),
            },
            33..=37 => Self::Propose {
                parent: cursor.next(),
                invalid: cursor.next().is_multiple_of(4),
            },
            38..=40 => Self::PendingHead {
                node: cursor.next(),
            },
            41..=43 => Self::Build {
                node: cursor.next(),
            },
            44..=45 => Self::DeliverBuilds,
            46 => Self::AbortBuild { job: cursor.next() },
            47 => Self::Cancel {
                request: cursor.next(),
            },
            48..=50 => Self::FulfilFetches {
                which: cursor.next(),
            },
            51 => Self::DropFetch {
                which: cursor.next(),
            },
            52..=53 => Self::HoldEngine(cursor.next() & 1 == 1),
            54 => Self::SuppressPayloadIds(cursor.next() & 1 == 1),
            55 => Self::OmitPayloadJob(cursor.next() & 1 == 1),
            56 => Self::ManualPersistence(cursor.next() & 1 == 1),
            57..=58 => Self::Persist {
                height: cursor.next(),
            },
            59 => Self::FailNewPayload,
            60 => Self::FailForkchoiceUpdate,
            61 => Self::FailBlockLookups(cursor.next() & 1 == 1),
            62 => Self::Reselect,
            _ => match (raw, cursor.next()) {
                (_, FATAL_PARAM) => Self::RejectForkchoiceUpdates,
                (EXTENDED, 0x30) => Self::DeferHead,
                (EXTENDED, 0x31) => Self::HistoricalHead,
                (EXTENDED, 0x32) => Self::MalformedBuild,
                (EXTENDED, 0x33) => Self::RedeliverFloor,
                (EXTENDED, 0x34) => Self::DropAncestor,
                (EXTENDED, kind @ 0x35..=0x37) => Self::SnapshotFault { kind },
                (EXTENDED, kind @ 0x38..=0x3f) => Self::Restart {
                    rewind: kind & 1 != 0,
                },
                (EXTENDED, kind @ 0x40..=0x43) => Self::AdvanceEpoch {
                    cross: kind & 1 == 0,
                },
                (EXTENDED, 0x44..=0x45) => Self::BoundaryBuild,
                (EXTENDED, kind @ 0x46..=0x49) => Self::Ceremony {
                    success: kind & 1 == 0,
                },
                (EXTENDED, 0x4a) if first => Self::RetainCanonicalHead,
                (EXTENDED, 0x4b) if first => Self::FloorAboveTip,
                (EXTENDED, 0x4c) if first => Self::MissingFloorHash,
                (EXTENDED, 0x4d) if first => Self::UnreadableFloorHash,
                (EXTENDED, 0x4e) if first => Self::RedeliveryFault,
                (EXTENDED, 0x4f) if first => Self::PersistenceFault,
                (EXTENDED, kind @ 0x50..=0x5f) if marshal => Self::Gate {
                    phase: kind & 3,
                    offset: (kind - 0x50) >> 2,
                },
                (EXTENDED, kind @ 0x60..=0x63) if marshal => Self::ProbeCertification {
                    verify: kind & 1 != 0,
                    deep: kind & 2 != 0,
                },
                (_, other) => Self::Sleep(other),
            },
        }
    }
}

struct Node {
    /// `None` for genesis only.
    block: Option<Block>,
    digest: Digest,
    parent: Option<usize>,
    height: u64,
    view: u64,
    invalid: bool,
}

/// Every block of the scenario, the finalized chain, and the nullified views.
struct Tree {
    nodes: Vec<Node>,
    by_digest: HashMap<B256, usize>,
    /// The finalized chain by height, up to the announced tip.
    finalized: Vec<usize>,
    /// Views strictly between the bounds of each pair were nullified: a block or consensus
    /// context in the upper view selected a parent from the lower one.
    nullified: Vec<(u64, u64)>,
    // Logical view numbers order the whole trace. On the wire views restart at one;
    // view zero names the boundary in the previous epoch.
    next_view: u64,
    epoch_bases: Vec<u64>,
    epocher: Option<FixedEpocher>,
}

impl Tree {
    fn new(epocher: Option<FixedEpocher>) -> Self {
        Self {
            nodes: vec![Node {
                block: None,
                digest: GENESIS,
                parent: None,
                height: 0,
                view: 0,
                invalid: false,
            }],
            by_digest: HashMap::from([(GENESIS.0, 0)]),
            finalized: vec![0],
            nullified: Vec::new(),
            next_view: 1,
            epoch_bases: vec![0],
            epocher,
        }
    }

    fn round(&self, logical: u64) -> Round {
        if logical == 0 {
            return Round::zero();
        }
        let index = self
            .epoch_bases
            .partition_point(|base| *base < logical)
            .checked_sub(1)
            .expect("every positive view follows the genesis epoch base");
        Round::new(
            Epoch::new(u64::try_from(index).expect("bounded epochs")),
            View::new(logical - self.epoch_bases[index]),
        )
    }

    fn logical_view(&self, context: TempoConsensusContext) -> u64 {
        self.epoch_bases[usize::try_from(context.epoch).expect("bounded epochs")] + context.view
    }

    fn parent_view(&self, view: u64, parent: usize) -> View {
        let base = view - self.round(view).view().get();
        View::new(self.nodes[parent].view.saturating_sub(base))
    }

    fn boundary(&self) -> Option<u64> {
        let next = Height::new(self.nodes[self.finalized_tip()].height + 1);
        self.epocher
            .as_ref()?
            .containing(next)
            .map(|epoch| epoch.last().get())
    }

    /// Creates a block on `parent` in a fresh view.
    fn add_child(&mut self, parent: usize, proposer_seed: u64, invalid: bool) -> usize {
        let view = self.take_view();
        self.nullified.push((self.nodes[parent].view, view));
        self.add_child_in_view(parent, view, proposer_seed, invalid)
    }

    /// Record a body in an assigned view. Only a proposal or build request
    /// can nullify views; replayed bodies and historical siblings cannot.
    fn add_child_in_view(
        &mut self,
        parent: usize,
        view: u64,
        proposer_seed: u64,
        invalid: bool,
    ) -> usize {
        let height = self.nodes[parent].height + 1;
        let parent_digest = self.nodes[parent].digest;
        let block = make_block_with_parent_view(
            self.round(view),
            self.parent_view(view, parent).get(),
            height,
            parent_digest,
            PublicKey::from_seed(proposer_seed),
        );
        let index = self.nodes.len();
        self.by_digest.insert(block.digest().0, index);
        self.nodes.push(Node {
            digest: block.digest(),
            block: Some(block),
            parent: Some(parent),
            height,
            view,
            invalid,
        });
        index
    }

    /// A view no block or context used before.
    fn take_view(&mut self) -> u64 {
        let view = self.next_view;
        self.next_view += 1;
        view
    }

    fn block(&self, index: usize) -> &Block {
        self.nodes[index]
            .block
            .as_ref()
            .expect("only genesis has no block, and it is never asked for")
    }

    fn finalized_at(&self, height: u64) -> usize {
        self.finalized[usize::try_from(height).expect("heights stay small")]
    }

    fn finalized_tip(&self) -> usize {
        *self
            .finalized
            .last()
            .expect("the finalized chain starts at genesis")
    }

    fn is_nullified(&self, view: u64) -> bool {
        self.nullified
            .iter()
            .any(|&(lower, upper)| lower < view && view < upper)
    }

    /// Whether `node` can become the finalized tip: it descends from the current one and no block
    /// between them sits in a nullified view.
    fn is_finalizable(&self, mut node: usize) -> bool {
        let tip = self.finalized_tip();
        if !self.descends_from(node, tip) || self.nodes[node].invalid {
            return false;
        }
        while node != tip {
            if self.is_nullified(self.nodes[node].view) {
                return false;
            }
            node = self.nodes[node].parent.expect("the tip is an ancestor");
        }
        true
    }

    fn ancestor_at(&self, mut node: usize, height: u64) -> usize {
        while self.nodes[node].height > height {
            node = self.nodes[node]
                .parent
                .expect("only genesis has no parent, at height 0");
        }
        node
    }

    fn descends_from(&self, node: usize, ancestor: usize) -> bool {
        let height = self.nodes[ancestor].height;
        self.nodes[node].height >= height && self.ancestor_at(node, height) == ancestor
    }

    fn common_ancestor_height(&self, a: usize, b: usize) -> u64 {
        let height = self.nodes[a].height.min(self.nodes[b].height);
        let (mut a, mut b) = (self.ancestor_at(a, height), self.ancestor_at(b, height));
        while a != b {
            a = self.nodes[a].parent.expect("genesis is a common ancestor");
            b = self.nodes[b].parent.expect("genesis is a common ancestor");
        }
        self.nodes[a].height
    }

    /// Even an invalid candidate needs a verdict while it extends the announced chain.
    fn needs_verdict(&self, node: usize) -> bool {
        let tip = self.finalized_tip();
        node != tip && self.descends_from(node, tip)
    }

    /// Blocks consensus can still build on: valid descendants of the announced tip.
    fn live(&self) -> Vec<usize> {
        let tip = self.finalized_tip();
        (0..self.nodes.len())
            .filter(|&node| !self.nodes[node].invalid && self.descends_from(node, tip))
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestOutcome {
    Pending,
    Accepted,
    Rejected,
    Dropped,
    Canceled,
}

struct Verification {
    /// Candidate in the scenario tree.
    node: usize,
    /// Response observed by this requester, independent of other requests for the same block.
    outcome: RequestOutcome,
    /// Finality, a restart or a failed ancestor fetch excused this request while it was outstanding.
    may_drop: bool,
    /// ACCEPTED responses between submission and observation of a dropped channel.
    unexecuted: Range<usize>,
}

/// What the tasks awaiting the actor's answers observed.
#[derive(Default)]
struct Records {
    /// Verified block and outcome.
    verifications: Vec<Verification>,
    /// Requested parent and outcome; `Accepted` is a delivered payload, `Rejected` a failed build.
    builds: Vec<(Digest, RequestOutcome)>,
    /// Delivered height and outcome; `Accepted` is an acknowledgement.
    acknowledgements: Vec<(u64, RequestOutcome)>,
    violations: Vec<Violation>,
    /// A boundary build must not reach forkchoice until its exact output is known.
    boundaries: BTreeMap<Round, Option<CeremonyOutput>>,
    ceremonies: u64,
    ceremony_failures: u64,
}

/// Exact wakes its waiter synchronously on acknowledgment or cancellation. Sample
/// engine state there: even one more poll of the actor can move both frontiers.
struct AckObserver {
    execution: FakeExecution,
    height: u64,
    digest: Digest,
    snapshot: Mutex<Option<oneshot::Sender<Vec<Violation>>>>,
}

impl Wake for AckObserver {
    fn wake(self: Arc<Self>) {
        let Some(snapshot) = self.snapshot.lock().take() else {
            return;
        };
        let mut violations = Vec::new();
        let (_, (finalized, _)) = self.execution.accepted_forkchoice();
        if finalized < self.height {
            violations.push(Violation {
                signature: signature::ACK_BEFORE_FINALIZED,
                details: format!(
                    "acknowledged {} at height {} while finalized at {finalized}",
                    self.digest, self.height
                ),
            });
        }
        match self.execution.durable_block_at_or_below(self.height) {
            Ok(durable) if durable.number == self.height && durable.hash == self.digest.0 => {}
            durable => violations.push(Violation {
                signature: signature::ACK_NOT_DURABLE,
                details: format!(
                    "acknowledged {} at height {} with durable block {durable:?}",
                    self.digest, self.height
                ),
            }),
        }
        // The collector may have been dropped when the simulation stopped.
        drop(snapshot.send(violations));
    }
}

#[derive(Clone, Copy)]
enum Request {
    Verification(usize),
    Build(usize),
}

/// The engine and reporter histories just before sending a block to the executor. The
/// deterministic runtime cannot run the actor between these snapshots and the send.
struct Delivery {
    calls: usize,
    reports: usize,
    height: u64,
}

struct Scenario {
    harness: Harness,
    tree: Tree,
    floor: u64,
    heartbeat: Duration,
    validator: bool,
    network_tip: u64,
    delivered: u64,
    deliveries: Vec<Delivery>,
    /// Boundaries of this lifetime in the shared engine, waiter and lookup histories.
    first_call: usize,
    first_ack: usize,
    prior_lookup_failures: u64,
    prior: Features,
    ceremonies: Vec<oneshot::Sender<bool>>,
    build_parents: BTreeSet<B256>,
    /// The newest consensus context's view and the block it selected.
    latest_context: Option<(u64, usize)>,
    /// The parent the healing context selected.
    expected_head: Option<usize>,
    requests: Vec<(Handle<()>, Request)>,
    records: Arc<Mutex<Records>>,
    /// The fake is armed; the recorded failure position comes from the actual response.
    rejecting_fcus: bool,
    /// Initial readiness probes that return SYNCING before the normal readiness update.
    readiness_retries: usize,
    /// A canonicality failure in a restored snapshot must stop the actor before its first update.
    snapshot_fault: bool,
    /// Engine call count at the first failed storage read. No subsequent work is allowed.
    storage_fault: Option<usize>,
    ancestor_drops: u64,
    malformed: BTreeSet<B256>,
    /// Conflicting siblings of announced finality, even before its delivery.
    historical: BTreeSet<B256>,
    actor_exit: Option<String>,
    liveness_checked: bool,
}

async fn simulate(
    context: deterministic::Context,
    setup: Setup,
    ops: Vec<Op>,
    ops_executed: Arc<Mutex<usize>>,
) -> Report {
    // Keep the prehistory in epoch zero. Without a boundary operation, preserve
    // the original single-epoch interpretation even for long imported traces.
    let epocher = ops
        .iter()
        .any(|op| matches!(op, Op::AdvanceEpoch { .. } | Op::BoundaryBuild))
        .then(|| {
            FixedEpocher::new(
                NonZeroU64::new((setup.prehistory + 2).max(4)).expect("at least four"),
            )
        });
    let mut tree = Tree::new(epocher);
    // One chain at views twice its heights, so that every other view was nullified; the finalized
    // chain is its prefix up to the tip.
    let mut chain = vec![0];
    for _ in 0..setup.prehistory {
        tree.take_view();
        let child = tree.add_child(
            *chain.last().expect("never empty"),
            OTHER_PROPOSER_SEED,
            false,
        );
        chain.push(child);
    }
    let at = |height: u64| chain[usize::try_from(height).expect("heights stay small")];
    tree.finalized =
        chain[..=usize::try_from(setup.network_tip).expect("heights stay small")].to_vec();
    let execution = FakeExecution::new();
    if matches!(ops.first(), Some(Op::RetainCanonicalHead)) {
        execution.retain_canonical_head();
    }
    // A side branch replaces the execution layer's head with a block in the nullified view
    // just before the chain's block at that height.
    let side_branch = setup.side_branch_head && setup.execution_head > setup.execution_finalized;
    let canonical_height = setup.execution_head - u64::from(side_branch);
    for height in 1..=canonical_height {
        execution.seed_canonical_block(tree.block(at(height)));
    }
    if side_branch {
        let parent = at(canonical_height);
        let view = tree.nodes[parent].view + 1;
        let side = tree.add_child_in_view(parent, view, OTHER_PROPOSER_SEED, false);
        execution.seed_canonical_block(tree.block(side));
    }
    execution.delay_readiness(setup.readiness_delay);
    if setup.execution_finalized > 0 {
        let finalized = at(setup.execution_finalized);
        execution.set_finalized(setup.execution_finalized, tree.nodes[finalized].digest);
    }
    execution.set_manual_persistence(setup.manual_persistence);
    let marshal = FakeMarshal::new();
    // Marshal serves genesis like any finalized block, also while execution-layer lookups fail.
    if let Ok(Some(genesis)) = execution.block_by_digest(GENESIS) {
        marshal.add_block(genesis);
    }
    let pruned = if setup.pruned_marshal {
        setup.floor.min(canonical_height)
    } else {
        0
    };
    for height in 1..=setup.network_tip {
        let node = tree.finalized_at(height);
        if height > pruned {
            marshal.add_block(tree.block(node).clone());
        }
        marshal.add_info(height, tree.nodes[node].digest);
    }
    let tip = &tree.nodes[tree.finalized_at(setup.network_tip)];
    let mut options = HarnessOptions {
        finalized_floor: setup.floor,
        finalized_tip: (tree.round(tip.view), setup.network_tip, tip.digest),
        fcu_heartbeat_interval: setup.heartbeat,
        public_key: setup
            .validator
            .then(|| PublicKey::from_seed(OWN_PROPOSER_SEED).to_inner()),
    };
    let expected_error = match ops.first() {
        Some(Op::FloorAboveTip) => {
            options.finalized_floor = setup.network_tip + 1;
            Some("is below the finalized floor")
        }
        Some(Op::MissingFloorHash) if setup.floor < setup.execution_finalized => {
            execution.script_canonical_block_hash(setup.floor, Ok(None));
            Some("no canonical execution block hash at the finalized floor")
        }
        Some(Op::UnreadableFloorHash) if setup.floor < setup.execution_finalized => {
            execution.script_canonical_block_hash(setup.floor, Err("canonical index unavailable"));
            Some("canonical index unavailable")
        }
        _ => None,
    };
    let harness = match Harness::builder()
        .execution(execution)
        .marshal(marshal)
        .harness_options(options)
        .try_start(&context)
    {
        Err(error)
            if expected_error.is_some_and(|message| format!("{error:#}").contains(message)) =>
        {
            return Report {
                ops_executed: 1,
                features: Features {
                    rejected_start: true,
                    fatal_fault_injected: true,
                    ..Features::default()
                },
                auditor_digest: context.auditor().state(),
                ..Report::default()
            };
        }
        Ok(_) if expected_error.is_some() => {
            return Report {
                ops_executed: 1,
                violations: vec![Violation {
                    signature: signature::INIT_FAILED,
                    details: format!("accepted startup despite {expected_error:?}"),
                }],
                ..Report::default()
            };
        }
        Ok(harness) => harness,
        Err(error) => {
            return Report {
                violations: vec![Violation {
                    signature: signature::INIT_FAILED,
                    details: format!("{error:#}"),
                }],
                ..Report::default()
            };
        }
    };

    let mut scenario = Scenario {
        harness,
        tree,
        floor: setup.floor,
        heartbeat: setup.heartbeat,
        validator: setup.validator,
        network_tip: setup.network_tip,
        delivered: setup.floor,
        deliveries: Vec::new(),
        first_call: 0,
        first_ack: 0,
        prior_lookup_failures: 0,
        prior: Features::default(),
        ceremonies: Vec::new(),
        build_parents: BTreeSet::new(),
        latest_context: None,
        expected_head: None,
        requests: Vec::new(),
        records: Arc::default(),
        rejecting_fcus: false,
        readiness_retries: usize::try_from(setup.readiness_delay).expect("at most three delays"),
        snapshot_fault: false,
        storage_fault: None,
        ancestor_drops: 0,
        malformed: BTreeSet::new(),
        historical: BTreeSet::new(),
        actor_exit: None,
        liveness_checked: false,
    };
    for (position, op) in ops.into_iter().enumerate() {
        if scenario.actor_exited() {
            break;
        }
        scenario.apply(position, op).await;
        *ops_executed.lock() += 1;
        if scenario.fatal_fault() {
            break;
        }
    }
    if scenario.fatal_fault() {
        scenario.await_shutdown().await;
    } else if !scenario.actor_exited() {
        scenario.heal_and_settle().await;
    }
    scenario.finish(&context, *ops_executed.lock())
}

impl Scenario {
    /// Whether a fault the actor must treat as fatal was injected or hit.
    fn fatal_fault(&self) -> bool {
        self.snapshot_fault
            || self.storage_fault.is_some()
            || self.rejecting_fcus
            || self.harness.execution.failed_engine_call().is_some()
    }

    /// Whether the actor exited, recording how the first time it is seen.
    fn actor_exited(&mut self) -> bool {
        if self.actor_exit.is_none()
            && let Some(result) = (&mut self.harness.actor).now_or_never()
        {
            self.actor_exit = Some(match result {
                Ok(()) => "exited".to_string(),
                Err(error) => format!("failed: {error}"),
            });
        }
        self.actor_exit.is_some()
    }

    fn pick_live(&self, byte: u8) -> usize {
        let mut live = self.tree.live();
        if let Some(boundary) = self.tree.boundary() {
            live.retain(|&node| self.tree.nodes[node].height < boundary);
        }
        live[usize::from(byte) % live.len()]
    }

    async fn apply(&mut self, position: usize, op: Op) {
        let execution = self.harness.execution.clone();
        match op {
            Op::Sleep(class) => {
                self.harness
                    .context
                    .sleep(SLEEPS[usize::from(class) % SLEEPS.len()])
                    .await;
            }
            Op::Extend => {
                let live = self.tree.live();
                let boundary = self.tree.boundary();
                let highest = live
                    .into_iter()
                    .filter(|&node| boundary != Some(self.tree.nodes[node].height))
                    .max_by_key(|&node| (self.tree.nodes[node].height, self.tree.nodes[node].view))
                    .expect("the finalized tip is live");
                self.tree.add_child(highest, OTHER_PROPOSER_SEED, false);
            }
            Op::Fork { parent } => {
                let parent = self.pick_live(parent);
                self.tree.add_child(parent, OTHER_PROPOSER_SEED, false);
            }
            Op::AnnounceTip { pick } => {
                let tip_height = self.network_tip;
                let candidates: Vec<usize> = self
                    .tree
                    .live()
                    .into_iter()
                    .filter(|&node| {
                        let height = self.tree.nodes[node].height;
                        height > tip_height
                            && height <= tip_height + 4
                            && self.tree.is_finalizable(node)
                    })
                    .collect();
                if candidates.is_empty() {
                    return;
                }
                let tip = candidates[usize::from(pick) % candidates.len()];
                self.announce_tip(tip);
            }
            Op::DeliverFinalized { count } => {
                for _ in 0..=count % 4 {
                    self.deliver_next_finalized();
                }
            }
            Op::Verify { node } => {
                let node = 1 + usize::from(node) % (self.tree.nodes.len() - 1).max(1);
                if node < self.tree.nodes.len() {
                    self.verify(node);
                }
            }
            Op::Propose { parent, invalid } => {
                let parent = self.pick_live(parent);
                let candidate = self.tree.add_child(parent, OTHER_PROPOSER_SEED, invalid);
                if invalid {
                    execution.mark_invalid(self.tree.nodes[candidate].digest);
                }
                self.verify(candidate);
            }
            Op::PendingHead { node } => {
                let node = self.pick_live(node);
                self.report_pending_head(node);
            }
            Op::Build { node } => {
                let parent = self.pick_live(node);
                self.build(parent);
            }
            Op::DeliverBuilds => self.deliver_builds(),
            Op::AbortBuild { job } => {
                let jobs = self.harness.execution.pending_payload_jobs();
                if !jobs.is_empty() {
                    execution.abort_payload(jobs[usize::from(job) % jobs.len()]);
                }
            }
            Op::Cancel { request } => {
                let mut records = self.records.lock();
                let pending: Vec<usize> = (0..self.requests.len())
                    .filter(|&index| match self.requests[index].1 {
                        Request::Verification(record) => {
                            records.verifications[record].outcome == RequestOutcome::Pending
                        }
                        Request::Build(record) => {
                            records.builds[record].1 == RequestOutcome::Pending
                        }
                    })
                    .collect();
                if pending.is_empty() {
                    return;
                }
                let (handle, request) =
                    &self.requests[pending[usize::from(request) % pending.len()]];
                handle.abort();
                match *request {
                    Request::Verification(record) => {
                        records.verifications[record].outcome = RequestOutcome::Canceled;
                    }
                    Request::Build(record) => records.builds[record].1 = RequestOutcome::Canceled,
                }
            }
            Op::FulfilFetches { which } => {
                let fetches = self.harness.marshal.open_subscriptions();
                if fetches.is_empty() {
                    return;
                }
                // Picking one past the last serves all of them.
                let selected = usize::from(which) % (fetches.len() + 1);
                for (index, (digest, _)) in fetches.iter().enumerate() {
                    if selected == index || selected == fetches.len() {
                        self.fulfil_fetch(*digest);
                    }
                }
            }
            Op::DropFetch { which } => {
                let fetches = self.harness.marshal.open_subscriptions();
                if which == u8::MAX {
                    for (digest, _) in fetches {
                        self.drop_fetch(digest);
                    }
                } else if !fetches.is_empty() {
                    let (digest, _) = fetches[usize::from(which) % fetches.len()];
                    self.drop_fetch(digest);
                }
            }
            Op::HoldEngine(hold) => execution.hold_engine(hold),
            Op::SuppressPayloadIds(suppress) => execution.suppress_payload_ids(suppress),
            Op::OmitPayloadJob(omit) => execution.omit_payload_job(omit),
            Op::ManualPersistence(manual) => execution.set_manual_persistence(manual),
            Op::Persist { height } => self.persist(height),
            Op::RejectForkchoiceUpdates => {
                execution.hold_engine(false);
                execution.reject_all_fcus(true);
                self.rejecting_fcus = true;
            }
            Op::FailNewPayload => execution.fail_next_new_payload(true),
            Op::FailForkchoiceUpdate => execution.fail_next_fcu(true),
            Op::FailBlockLookups(fail) => execution.fail_block_lookups(fail),
            Op::Restart { rewind } => self.restart(rewind).await,
            Op::AdvanceEpoch { cross } => {
                // Limit automatic chain growth. Ordinary block operations are still available.
                if let Some(boundary) = self.tree.boundary()
                    && self.tree.epoch_bases.len() <= 4
                {
                    let end = boundary - u64::from(!cross);
                    let mut tip = self.tree.finalized_tip();
                    while self.tree.nodes[tip].height < end {
                        tip = self.tree.add_child(tip, OTHER_PROPOSER_SEED, false);
                    }
                    if end > self.network_tip {
                        self.announce_tip(tip);
                    }
                }
            }
            Op::BoundaryBuild => {
                if self.tree.boundary() == Some(self.network_tip + 1) {
                    self.build(self.tree.finalized_tip());
                }
            }
            Op::Ceremony { success } => self.answer_ceremonies(success),
            Op::DeferHead => {
                let target = self
                    .tree
                    .live()
                    .into_iter()
                    .rev()
                    .map(|index| &self.tree.nodes[index])
                    .find(|node| {
                        node.height > self.network_tip && !execution.knows_block(node.digest)
                    });
                execution.accept_once(target.map(|node| node.digest));
            }
            Op::HistoricalHead => {
                // Negative input, not a new finalized fork: the context's parent is from a
                // later round but its body is already at the finalized height. Never make it
                // an eligible parent, even when the execution layer has the body locally.
                if self.network_tip > 0 {
                    let parent = self.tree.finalized_at(self.network_tip - 1);
                    let view = self.tree.take_view();
                    let sibling =
                        self.tree
                            .add_child_in_view(parent, view, OTHER_PROPOSER_SEED, false);
                    self.historical.insert(self.tree.nodes[sibling].digest.0);
                    execution.add_body(self.tree.block(sibling).clone());
                    self.report_pending_head(sibling);
                }
            }
            Op::MalformedBuild => {
                if let Some(job) = self
                    .harness
                    .execution
                    .pending_payload_jobs()
                    .first()
                    .copied()
                    && let Some(parent) = execution.payload_parent(job)
                    && let Some(&index) = self.tree.by_digest.get(&parent.0)
                {
                    let context = execution
                        .payload_context(job)
                        .expect("every simulation build has a context");
                    let view = self.tree.logical_view(context);
                    let block = make_block_with_parent_view(
                        self.tree.round(view),
                        context.parent_view,
                        self.tree.nodes[index].height + 1,
                        parent,
                        PublicKey::from_seed(OWN_PROPOSER_SEED),
                    );
                    let mut bad = block.block().clone_block();
                    bad.header.inner.transactions_root = B256::ZERO;
                    let malformed =
                        Block::from_execution_block_unchecked(SealedBlock::seal_slow(bad));
                    execution.deliver_payload(job, built_payload(&malformed));
                    self.malformed.insert(malformed.digest().0);
                    // An application that validates the body would discard it. Even if a
                    // context later names the digest, it must not be served from built_blocks.
                    let next = self.tree.take_view();
                    if let Err(error) = self.harness.mailbox.report_pending_head(
                        self.tree.round(next),
                        (self.tree.round(view).view(), malformed.digest()),
                    ) {
                        self.actor_exit = Some(format!("{error:#}"));
                    }
                }
            }
            Op::RedeliverFloor => {
                if self.floor > 0
                    && self.deliveries.is_empty()
                    && execution
                        .finalized()
                        .is_some_and(|(height, _)| height >= self.floor)
                {
                    self.deliver_finalized(self.floor);
                }
            }
            Op::DropAncestor => {
                if let Some((_, head)) = self.latest_context {
                    for (digest, _) in self.harness.marshal.open_subscriptions() {
                        if let Some(&index) = self.tree.by_digest.get(&digest.0)
                            && index != head
                            && self.tree.descends_from(head, index)
                            && self.drop_fetch(digest)
                        {
                            self.ancestor_drops += 1;
                        }
                    }
                }
            }
            Op::SnapshotFault { kind } => {
                // Keep this negative control separate from normal operations. The first
                // heartbeat must validate the restored floor, even when it would skip the FCU.
                if position == 0
                    && execution
                        .finalized()
                        .is_some_and(|(height, _)| height > self.floor)
                {
                    let result = match kind {
                        0x35 => Ok(Some(B256::repeat_byte(0xab))),
                        0x36 => Ok(None),
                        _ => Err("canonical hash unavailable"),
                    };
                    execution.script_canonical_block_hash(self.floor, result);
                    self.snapshot_fault = true;
                }
            }
            // Applied before actor startup.
            Op::FloorAboveTip
            | Op::MissingFloorHash
            | Op::UnreadableFloorHash
            | Op::RetainCanonicalHead => {}
            Op::Gate { .. } | Op::ProbeCertification { .. } => {
                unreachable!("only the marshal adapter decodes gate commands")
            }
            Op::RedeliveryFault => {
                if self.floor > 0 && execution.finalized_num_hash().number >= self.floor {
                    execution.script_canonical_block_hash(
                        self.floor,
                        Err("redelivered block unavailable"),
                    );
                    self.deliver_finalized(self.floor);
                    // Readiness probes and the replayed newPayload are the only allowed calls.
                    self.storage_fault = Some(self.readiness_retries + 2);
                }
            }
            Op::PersistenceFault => {
                if self.floor == 0
                    && self.network_tip > 0
                    && execution.head() == GENESIS
                    && self.readiness_retries == 0
                {
                    execution.persist_manually();
                    self.deliver_next_finalized();
                    // Wait for the FCU without making the block durable. Its ack is now
                    // pending, so the next read occurs in the watch notification arm.
                    self.harness.context.sleep(SETTLE_FAST_STEP).await;
                    if let Some((1, digest)) = execution.finalized() {
                        self.storage_fault = Some(execution.calls().len());
                        execution.fail_next_durable_read();
                        execution.persist(1, digest);
                    }
                }
            }
            Op::Reselect => {
                let tip = self.tree.finalized_tip();
                if let Some((_, parent)) = self.latest_context
                    && self.tree.descends_from(parent, tip)
                {
                    self.report_pending_head(parent);
                }
            }
        }
    }
}

impl Scenario {
    fn announce_tip(&mut self, tip: usize) {
        let boundary = self.tree.boundary();
        let mut path = vec![tip];
        while let Some(parent) = self.tree.nodes[*path.last().expect("never empty")].parent
            && parent != self.tree.finalized_tip()
        {
            path.push(parent);
        }
        for node in path.into_iter().rev() {
            self.tree.finalized.push(node);
            let height = self.tree.nodes[node].height;
            self.harness
                .marshal
                .add_block(self.tree.block(node).clone());
            self.harness
                .marshal
                .add_info(height, self.tree.nodes[node].digest);
        }
        let node = &self.tree.nodes[tip];
        self.network_tip = node.height;
        // Later finality must not excuse a drop we already observed.
        for request in &mut self.records.lock().verifications {
            if request.outcome == RequestOutcome::Pending && !self.tree.needs_verdict(request.node)
            {
                request.may_drop = true;
            }
        }
        self.harness.execution.accept_once(None);
        self.harness
            .deliver_tip(self.tree.round(node.view), node.height, node.digest);
        if boundary == Some(node.height) {
            self.tree.epoch_bases.push(self.tree.next_view - 1);
        }
    }

    fn answer_ceremonies(&mut self, success: bool) {
        for answer in self.ceremonies.drain(..) {
            // A build canceled or superseded before the answer drops the receiver.
            if answer.send(success).is_err() {
                continue;
            }
        }
    }

    /// Stop only the executor. Its mailbox, jobs, walks and retained builds disappear,
    /// but the engine and marshal keep their stores. The new actor gets no old requests.
    async fn restart(&mut self, rewind: bool) {
        if self.prior.restarts >= MAX_RESTARTS {
            return;
        }
        let execution = self.harness.execution.clone();
        let mut floor = self.floor;
        {
            let mut records = self.records.lock();
            // An acknowledgment only counts if marshal observed it before the crash.
            // A later acknowledgment cannot cover a hole in the prefix.
            for &(height, outcome) in &records.acknowledgements[self.first_ack..] {
                if outcome == RequestOutcome::Dropped {
                    records.violations.push(Violation {
                        signature: signature::ACK_DROPPED,
                        details: format!("dropped height {height} before restart"),
                    });
                    break;
                }
                if !rewind && outcome == RequestOutcome::Accepted && height == floor + 1 {
                    floor = height;
                }
            }
            self.first_ack = records.acknowledgements.len();
            for request in &mut records.verifications {
                if request.outcome == RequestOutcome::Pending {
                    request.may_drop = true;
                }
            }
        }
        let calls = execution.calls();
        let reports = self.harness.finalized_reports.reports();
        let mut violations = Vec::new();
        let mut prior = self.prior;
        self.check_forkchoice_updates(&calls, &mut violations, &mut prior);
        self.check_reports(&reports, &mut violations);
        prior.finalized_reports += count(reports.iter());
        self.records.lock().violations.extend(violations);

        // An FCU may have registered a job that the actor never polled. Only a
        // resolver that took ownership of the receiver must cancel it on drop.
        let resolving = execution
            .pending_payload_jobs()
            .into_iter()
            .filter(|job| calls[self.first_call..].contains(&ElCall::Resolve(*job)));
        self.harness.actor.abort();
        // Wait for the abort to actually drop the engine future and every outstanding
        // subscription before the new actor can race it. The runtime bounds all waits.
        if !matches!(
            (&mut self.harness.actor).await,
            Err(commonware_runtime::Error::Closed)
        ) {
            self.actor_exit = Some("unexpected completion while restarting".into());
            return;
        }
        let canceled = execution.canceled_payload_jobs();
        let remaining = execution.pending_payload_jobs();
        for job in resolving {
            if canceled.contains(&job) && !remaining.contains(&job) {
                prior.restart_cancellations += 1;
            } else {
                self.records.lock().violations.push(Violation {
                    signature: signature::BUILD_NOT_CANCELED,
                    details: format!("payload resolver {job:?} survived executor shutdown"),
                });
            }
        }
        for (handle, _) in self.requests.drain(..) {
            match handle.await {
                Ok(()) | Err(commonware_runtime::Error::Closed) => {}
                Err(error) => {
                    self.records.lock().violations.push(Violation {
                        signature: signature::PANIC,
                        details: format!("request task failed on restart: {error}"),
                    });
                }
            }
        }
        for job in remaining {
            execution.abort_payload(job);
        }
        execution.fail_block_lookups(false);
        execution.fail_next_fcu(false);
        execution.fail_next_new_payload(false);
        execution.accept_once(None);
        execution.delay_readiness(0);
        self.readiness_retries = 0;
        self.prior_lookup_failures = execution.failed_block_lookups();
        self.ceremonies.clear();
        let tip = &self.tree.nodes[self.tree.finalized_tip()];
        let options = HarnessOptions {
            finalized_floor: floor,
            finalized_tip: (self.tree.round(tip.view), self.network_tip, tip.digest),
            fcu_heartbeat_interval: self.heartbeat,
            public_key: self
                .validator
                .then(|| PublicKey::from_seed(OWN_PROPOSER_SEED).to_inner()),
        };
        let harness = Harness::builder()
            .execution(execution)
            .marshal(self.harness.marshal.clone())
            .harness_options(options)
            .try_start(&self.harness.context);
        let harness = match harness {
            Ok(harness) => harness,
            Err(error) => {
                self.actor_exit = Some(format!("{error:#}"));
                self.records.lock().violations.push(Violation {
                    signature: signature::INIT_FAILED,
                    details: format!("restart from height {floor}: {error:#}"),
                });
                return;
            }
        };
        self.harness = harness;
        prior.restarts += 1;
        prior.replay_backlog += self.delivered - floor;
        self.prior = prior;
        self.first_call = calls.len();
        self.floor = floor;
        self.delivered = floor;
        self.deliveries.clear();
        self.build_parents.clear();
        self.latest_context = None;
    }

    fn height_index(&self, node: usize) -> usize {
        usize::try_from(self.tree.nodes[node].height).expect("heights stay small")
    }

    /// Records a consensus context, keeping the parent of the newest round.
    fn observe_context(&mut self, view: u64, parent: usize) {
        if self
            .latest_context
            .is_none_or(|(latest_view, _)| view >= latest_view)
        {
            self.latest_context = Some((view, parent));
        }
    }

    fn deliver_next_finalized(&mut self) {
        if self.delivered >= self.network_tip {
            return;
        }
        self.deliver_finalized(self.delivered + 1);
    }

    fn deliver_finalized(&mut self, height: u64) {
        self.delivered = height;
        let node = self.tree.finalized_at(height);
        let digest = self.tree.nodes[node].digest;
        self.deliveries.push(Delivery {
            calls: self.harness.execution.calls().len(),
            reports: self.harness.finalized_reports.reports().len(),
            height,
        });
        let mut acknowledged = Box::pin(
            self.harness
                .deliver_finalized(self.tree.block(node).clone()),
        );
        let (snapshot, observation) = oneshot::channel();
        let waker = Waker::from(Arc::new(AckObserver {
            execution: self.harness.execution.clone(),
            height,
            digest,
            snapshot: Mutex::new(Some(snapshot)),
        }));
        // No actor poll can intervene between the send and registering this observer.
        assert!(
            acknowledged
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&waker))
                .is_pending()
        );
        let records = self.records.clone();
        let record = {
            let mut records = records.lock();
            records
                .acknowledgements
                .push((height, RequestOutcome::Pending));
            records.acknowledgements.len() - 1
        };
        self.harness
            .context
            .child("acknowledgement")
            .spawn(move |_| async move {
                let Ok(violations) = observation.await else {
                    return;
                };
                let outcome = match acknowledged.await {
                    Ok(()) => {
                        records.lock().violations.extend(violations);
                        RequestOutcome::Accepted
                    }
                    Err(_canceled) => RequestOutcome::Dropped,
                };
                records.lock().acknowledgements[record].1 = outcome;
            });
    }

    fn verify(&mut self, node: usize) {
        let candidate = &self.tree.nodes[node];
        let view = candidate.view;
        let parent = candidate.parent.expect("genesis is never verified");
        let verdict = self
            .harness
            .verify(self.tree.round(view), self.tree.block(node).clone());
        self.observe_context(view, parent);
        let execution = self.harness.execution.clone();
        let start = execution.unexecuted_payloads().len();
        let records = self.records.clone();
        let record = {
            let mut records = records.lock();
            records.verifications.push(Verification {
                unexecuted: start..start,
                node,
                outcome: RequestOutcome::Pending,
                may_drop: !self.tree.needs_verdict(node),
            });
            records.verifications.len() - 1
        };
        let handle = self
            .harness
            .context
            .child("verification")
            .spawn(move |_| async move {
                let outcome = match verdict.await {
                    Ok(Some(_)) => RequestOutcome::Accepted,
                    Ok(None) => RequestOutcome::Rejected,
                    Err(_) => RequestOutcome::Dropped,
                };
                let mut records = records.lock();
                let request = &mut records.verifications[record];
                request.outcome = outcome;
                if outcome == RequestOutcome::Dropped {
                    request.unexecuted.end = execution.unexecuted_payloads().len();
                }
            });
        self.requests.push((handle, Request::Verification(record)));
    }

    fn report_pending_head(&mut self, node: usize) {
        let view = self.tree.take_view();
        let (target_view, target) = (self.tree.nodes[node].view, self.tree.nodes[node].digest);
        self.tree.nullified.push((target_view, view));
        // Fails only once the actor exited, which the next step observes.
        if self
            .harness
            .mailbox
            .report_pending_head(
                self.tree.round(view),
                (self.tree.parent_view(view, node), target),
            )
            .is_ok()
        {
            self.observe_context(view, node);
        }
    }

    fn build(&mut self, parent: usize) {
        let view = self.tree.take_view();
        let (parent_view, digest) = (self.tree.nodes[parent].view, self.tree.nodes[parent].digest);
        self.tree.nullified.push((parent_view, view));
        let round = self.tree.round(view);
        let parent_view = self.tree.parent_view(view, parent);
        let proposer = PublicKey::from_seed(OWN_PROPOSER_SEED);
        let block_context = TempoConsensusContext {
            epoch: round.epoch().get(),
            view: round.view().get(),
            parent_view: parent_view.get(),
            proposer,
        };
        let attributes = TempoPayloadAttributes::new(None, 0, 0, Bytes::new(), Some(block_context));
        let boundary = self.tree.boundary() == Some(self.tree.nodes[parent].height + 1);
        let deferred = boundary.then(|| {
            let (answer, response) = oneshot::channel();
            self.ceremonies.push(answer);
            let records = self.records.clone();
            let execution = self.harness.execution.clone();
            records.lock().boundaries.insert(round, None);
            DeferredCeremonyOutput::new(move |block| {
                if block.digest() != digest
                    || !execution.knows_block(digest)
                    || execution.calls().last() != Some(&ElCall::NewPayload(digest))
                {
                    records.lock().violations.push(Violation {
                        signature: signature::BUILD_CEREMONY,
                        details: format!(
                            "ceremony for {round} requested without valid parent {digest}"
                        ),
                    });
                }
                records.lock().ceremonies += 1;
                async move {
                    if !response.await? {
                        records.lock().ceremony_failures += 1;
                        eyre::bail!("ceremony output unavailable");
                    }
                    let output = OnchainDkgOutcome::dealt(round.epoch().get() + 1, 3).output;
                    records
                        .lock()
                        .boundaries
                        .insert(round, Some(output.clone()));
                    Ok(output)
                }
                .boxed()
            })
        });
        let payload = self
            .harness
            .mailbox
            .build_proposal(
                Context {
                    round,
                    leader: proposer.to_inner(),
                    parent: (parent_view, digest),
                },
                attributes,
                deferred,
            )
            .expect("the executor is running");
        self.build_parents.insert(digest.0);
        self.observe_context(view, parent);
        let records = self.records.clone();
        let record = {
            let mut records = records.lock();
            records.builds.push((digest, RequestOutcome::Pending));
            records.builds.len() - 1
        };
        let handle = self
            .harness
            .context
            .child("build")
            .spawn(move |_| async move {
                let outcome = match payload.await {
                    Ok(payload) => {
                        let built = Block::from_execution_block_unchecked(
                            payload.into_execution_data().block,
                        );
                        if built.parent_digest() != digest {
                            records.lock().violations.push(Violation {
                                signature: signature::BUILD_WRONG_PARENT,
                                details: format!(
                                    "a build on {digest} delivered block {} on {}",
                                    built.digest(),
                                    built.parent_digest(),
                                ),
                            });
                        }
                        RequestOutcome::Accepted
                    }
                    Err(_canceled) => RequestOutcome::Rejected,
                };
                records.lock().builds[record].1 = outcome;
            });
        self.requests.push((handle, Request::Build(record)));
    }

    /// Completes every pending build with a new block on the parent it was registered for.
    fn deliver_builds(&mut self) {
        for job in self.harness.execution.pending_payload_jobs() {
            let parent = self
                .harness
                .execution
                .payload_parent(job)
                .and_then(|parent| self.tree.by_digest.get(&parent.0).copied());
            match parent {
                Some(parent) => {
                    let context = self
                        .harness
                        .execution
                        .payload_context(job)
                        .expect("every simulation build has a context");
                    let view = self.tree.logical_view(context);
                    let block = self
                        .tree
                        .add_child_in_view(parent, view, OWN_PROPOSER_SEED, false);
                    self.harness
                        .execution
                        .deliver_payload(job, built_payload(self.tree.block(block)));
                }
                None => self.harness.execution.abort_payload(job),
            }
        }
    }

    fn drop_fetch(&self, digest: Digest) -> bool {
        if !self.harness.marshal.drop_subscription(digest) {
            return false;
        }
        if let Some(&ancestor) = self.tree.by_digest.get(&digest.0) {
            for request in &mut self.records.lock().verifications {
                if request.outcome == RequestOutcome::Pending
                    && request.node != ancestor
                    && self.tree.descends_from(request.node, ancestor)
                {
                    request.may_drop = true;
                }
            }
        }
        true
    }

    /// Serves an open marshal fetch: every block of the scenario was broadcast, so peers have it.
    fn fulfil_fetch(&self, digest: Digest) {
        if let Some(block) = self
            .tree
            .by_digest
            .get(&digest.0)
            .and_then(|&node| self.tree.nodes[node].block.clone())
        {
            self.harness.marshal.fulfill_subscription(digest, block);
        }
    }

    fn persist(&self, pick: u8) {
        let execution = &self.harness.execution;
        let Some(&head) = self.tree.by_digest.get(&execution.head().0) else {
            return;
        };
        let head_height = self.tree.nodes[head].height;
        let Ok(durable) = execution.durable_block_at_or_below(u64::MAX) else {
            return;
        };
        // A persistence run unwinds at most to where the durable chain meets the canonical one.
        let fork_point = (0..=durable.number.min(head_height))
            .rev()
            .find(|&height| {
                execution
                    .durable_block_at_or_below(height)
                    .is_ok_and(|block| {
                        execution
                            .canonical_block_hash(height)
                            .is_ok_and(|hash| hash == Some(block.hash))
                    })
            })
            .unwrap_or(0);
        let height = fork_point + u64::from(pick) % (head_height - fork_point + 1);
        if let Ok(Some(hash)) = execution.canonical_block_hash(height) {
            execution.persist(height, Digest(hash));
        }
    }

    fn serve(&mut self) {
        self.answer_ceremonies(true);
        for (digest, _) in self.harness.marshal.open_subscriptions() {
            self.fulfil_fetch(digest);
        }
        self.deliver_builds();
    }

    /// Waits for the actor to exit after a fatal fault, for two heartbeats and a grace period.
    /// Delivers the finalized chain up to the announced tip first: an actor whose tracked
    /// finality is below the execution layer's skips its forkchoice updates as stale.
    async fn await_shutdown(&mut self) {
        // A held engine would keep a failing call from answering.
        self.harness.execution.hold_engine(false);
        while !self.snapshot_fault
            && self.storage_fault.is_none()
            && self.delivered < self.network_tip
            && !self.actor_exited()
        {
            self.deliver_next_finalized();
        }
        let deadline = self.harness.context.current() + self.heartbeat * 2 + FATAL_GRACE;
        while !self.actor_exited() && self.harness.context.current() < deadline {
            self.serve();
            self.harness
                .context
                .sleep(SETTLE_SLOW_STEP.min(self.heartbeat))
                .await;
        }

        // Arming rejection ends the input, but only a recorded failure
        // can justify the actor exiting. An idle actor must hit a heartbeat.
        self.rejecting_fcus = false;
        if !self.actor_exited() && !self.fatal_fault() {
            self.records.lock().violations.push(Violation {
                signature: signature::FATAL_NO_FORKCHOICE,
                details: format!(
                    "no rejected call within two {:?} heartbeats plus {FATAL_GRACE:?}",
                    self.heartbeat
                ),
            });
        }
    }

    /// Lifts every fault, delivers the finalized chain up to the announced tip, selects a live
    /// parent in a new consensus context, and serves fetches and builds while the actor settles.
    async fn heal_and_settle(&mut self) {
        let execution = self.harness.execution.clone();
        execution.hold_engine(false);
        execution.suppress_payload_ids(false);
        execution.omit_payload_job(false);
        execution.set_manual_persistence(false);
        execution.accept_once(None);
        execution.fail_next_new_payload(false);
        execution.fail_next_fcu(false);
        execution.fail_block_lookups(false);
        let head = execution.head();
        if let Some(&node) = self.tree.by_digest.get(&head.0) {
            execution.persist(self.tree.nodes[node].height, head);
        }
        while self.delivered < self.network_tip {
            self.deliver_next_finalized();
        }
        let tip = self.tree.finalized_at(self.network_tip);
        let parent = self
            .latest_context
            .map(|(_, parent)| parent)
            .filter(|&parent| self.tree.descends_from(parent, tip))
            .unwrap_or(tip);
        self.expected_head = Some(parent);
        self.report_pending_head(parent);

        for step in 0..SETTLE_FAST_STEPS + SETTLE_SLOW_STEPS {
            self.serve();
            let pause = if step < SETTLE_FAST_STEPS {
                SETTLE_FAST_STEP
            } else {
                SETTLE_SLOW_STEP
            };
            self.harness.context.sleep(pause).await;
            if self.actor_exited() {
                return;
            }
        }
        self.liveness_checked = true;
    }

    /// Use the frontier at the event, not the one reached after healing.
    fn delivered_before(&self, event: impl Fn(&Delivery) -> bool) -> u64 {
        self.deliveries
            .iter()
            .rfind(|delivery| event(delivery))
            .map_or(self.floor, |delivery| delivery.height)
    }

    fn check_forkchoice_updates(
        &self,
        calls: &[ElCall],
        violations: &mut Vec<Violation>,
        features: &mut Features,
    ) {
        // Each lifetime starts with the engine's own readiness probe. It may name finality
        // above the restored floor, but no later update can go back below its marker.
        let mut previous: Option<(u64, usize)> = None;
        let updates = calls.iter().enumerate().skip(self.first_call).filter_map(
            |(position, call)| match *call {
                ElCall::Fcu {
                    head,
                    finalized,
                    with_attrs,
                } => Some((position, head, finalized, with_attrs)),
                _ => None,
            },
        );
        for (position, head, finalized, with_attrs) in updates {
            if position <= self.first_call + self.readiness_retries && !with_attrs {
                let height = self
                    .tree
                    .by_digest
                    .get(&finalized.0)
                    .map_or(0, |&index| self.tree.nodes[index].height);
                previous = self.tree.by_digest.get(&head.0).map(|&node| (height, node));
                continue;
            }
            let (Some(&head_node), Some(&finalized_node)) = (
                self.tree.by_digest.get(&head.0),
                self.tree.by_digest.get(&finalized.0),
            ) else {
                violations.push(Violation {
                    signature: signature::FCU_UNKNOWN_BLOCK,
                    details: format!("head {head}, finalized {finalized}"),
                });
                continue;
            };
            let finalized_height = self.tree.nodes[finalized_node].height;
            let delivered = self.delivered_before(|delivery| delivery.calls <= position);
            if self.tree.finalized.get(self.height_index(finalized_node)) != Some(&finalized_node)
                || finalized_height > self.network_tip
            {
                violations.push(Violation {
                    signature: signature::FCU_FINALIZED_NOT_FINAL,
                    details: format!("finalized {finalized} at height {finalized_height}"),
                });
            } else if finalized_height > delivered {
                violations.push(Violation {
                    signature: signature::FCU_FINALIZED_UNDELIVERED,
                    details: format!(
                        "finalized {finalized} at height {finalized_height} with height {delivered} delivered",
                    ),
                });
            }
            if let Some((previous_finalized, previous_head)) = previous {
                if finalized_height < previous_finalized {
                    violations.push(Violation {
                        signature: signature::FCU_FINALIZED_REGRESSED,
                        details: format!(
                            "finalized height {finalized_height} after {previous_finalized}"
                        ),
                    });
                }
                if !self.tree.descends_from(head_node, previous_head) {
                    features.reorgs += 1;
                    let depth = self.tree.nodes[previous_head].height
                        - self.tree.common_ancestor_height(head_node, previous_head);
                    features.max_reorg_depth = features.max_reorg_depth.max(depth);
                }
            }
            if !self.tree.descends_from(head_node, finalized_node) {
                violations.push(Violation {
                    signature: signature::FCU_HEAD_NOT_DESCENDANT,
                    details: format!("head {head}, finalized {finalized}"),
                });
            }
            if self.historical.contains(&head.0) {
                violations.push(Violation {
                    signature: signature::FCU_HISTORICAL_HEAD,
                    details: format!(
                        "selected sibling {head} at height {}",
                        self.tree.nodes[head_node].height
                    ),
                });
            }
            if self.tree.nodes[head_node].invalid {
                violations.push(Violation {
                    signature: signature::FCU_INVALID_HEAD,
                    details: format!("head {head}"),
                });
            }
            if with_attrs && !self.build_parents.contains(&head.0) {
                violations.push(Violation {
                    signature: signature::FCU_UNREQUESTED_BUILD_HEAD,
                    details: format!("head {head}"),
                });
            }
            previous = Some((finalized_height, head_node));
        }
    }

    fn check_reports(&self, reports: &[(u64, Digest)], violations: &mut Vec<Violation>) {
        let startup = (
            self.floor,
            self.tree.nodes[self.tree.finalized_at(self.floor)].digest,
        );
        if let Some(&first) = reports.first()
            && first != startup
        {
            violations.push(Violation {
                signature: signature::FINALIZED_FIRST_NOT_STARTUP,
                details: format!("first report {first:?}, started from {startup:?}"),
            });
        }
        for pair in reports.windows(2) {
            if pair[1].0 <= pair[0].0 {
                violations.push(Violation {
                    signature: signature::FINALIZED_NOT_MONOTONIC,
                    details: format!("report at height {} after {}", pair[1].0, pair[0].0),
                });
            }
        }
        for (position, &(height, digest)) in reports.iter().enumerate() {
            let delivered = self.delivered_before(|delivery| delivery.reports <= position);
            let on_chain = height <= delivered
                && usize::try_from(height)
                    .ok()
                    .and_then(|height| self.tree.finalized.get(height))
                    .is_some_and(|&node| self.tree.nodes[node].digest == digest);
            if !on_chain {
                violations.push(Violation {
                    signature: signature::FINALIZED_WRONG_BLOCK,
                    details: format!(
                        "report {digest} at height {height}, delivered up to {delivered}"
                    ),
                });
            }
        }
    }

    fn finish(mut self, context: &deterministic::Context, ops_executed: usize) -> Report {
        let actor_exited = self.actor_exited();
        let mut violations = std::mem::take(&mut self.records.lock().violations);
        let calls = self.harness.execution.calls();
        let mut features = Features {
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
            orphaned_blocks: count((0..self.tree.nodes.len()).filter(|&node| {
                let tip = self.tree.finalized_tip();
                !self.tree.descends_from(node, tip) && !self.tree.descends_from(tip, node)
            })),
            marshal_fetches: count(self.harness.marshal.subscribe_log().iter()),
            epochs: count(self.tree.epoch_bases.iter().skip(1)),
            ancestor_drops: self.ancestor_drops,
            ancestor_updates: self.harness.execution.ancestor_updates(),
            malformed_builds: count(self.malformed.iter()),
            fatal_fault_injected: self.fatal_fault(),
            actor_exited,
            ..self.prior
        };

        // The first engine call that failed: a forkchoice update the execution layer rejected,
        // or one that failed with an injected transport error.
        let rejected = self.harness.execution.failed_engine_call();
        // A failed block lookup is fatal during the startup backfill, which can overlap the
        // first operations, and is not afterwards.
        let exit_expected = self.fatal_fault()
            || (self.harness.finalized_reports.reports().is_empty()
                && self.harness.execution.failed_block_lookups() > self.prior_lookup_failures);
        match (&self.actor_exit, exit_expected, rejected) {
            (Some(exit), false, _) => violations.push(Violation {
                signature: signature::ACTOR_EXITED,
                details: format!(
                    "actor {exit}; last engine calls: {:?}",
                    &calls[calls.len().saturating_sub(4)..],
                ),
            }),
            (None, _, Some(position)) => violations.push(Violation {
                signature: signature::FATAL_NO_SHUTDOWN,
                details: format!("failed engine call {:?}", calls[position]),
            }),
            _ => {}
        }
        if let Some(position) = rejected
            && let Some(call) = calls[position + 1..]
                .iter()
                .find(|call| matches!(call, ElCall::Fcu { .. } | ElCall::NewPayload(_)))
        {
            violations.push(Violation {
                signature: signature::FATAL_CALLS_AFTER_REJECTION,
                details: format!("{call:?} after failed {:?}", calls[position]),
            });
        }

        self.check_forkchoice_updates(&calls, &mut violations, &mut features);
        if let Some(digest) = calls.iter().find_map(|call| match call {
            ElCall::NewPayload(digest) if self.malformed.contains(&digest.0) => Some(digest),
            _ => None,
        }) {
            violations.push(Violation {
                signature: signature::MALFORMED_RETAINED,
                details: format!("malformed proposal {digest} reached newPayload"),
            });
        }

        if let Some(expected_calls) = self.storage_fault {
            if !actor_exited {
                violations.push(Violation {
                    signature: signature::FATAL_NO_SHUTDOWN,
                    details: "continued after a failed storage read".into(),
                });
            }
            if calls.len() != expected_calls {
                violations.push(Violation {
                    signature: signature::FATAL_CALLS_AFTER_REJECTION,
                    details: format!(
                        "storage fault: expected {expected_calls} calls, got {calls:?}"
                    ),
                });
            }
        }
        if self.snapshot_fault {
            if !actor_exited {
                violations.push(Violation {
                    signature: signature::FATAL_NO_SHUTDOWN,
                    details: "continued after an unverifiable restored floor".into(),
                });
            }
            if calls.len() != self.readiness_retries + 1
                || !calls.iter().all(|call| {
                    matches!(
                        call,
                        ElCall::Fcu {
                            with_attrs: false,
                            ..
                        }
                    )
                })
            {
                violations.push(Violation {
                    signature: signature::SNAPSHOT_FCU,
                    details: format!("expected only the readiness probe, got {calls:?}"),
                });
            }
        }
        let reports = self.harness.finalized_reports.reports();
        features.finalized_reports += count(reports.iter());
        self.check_reports(&reports, &mut violations);

        {
            let records = self.records.lock();
            features.boundary_builds = count(records.boundaries.iter());
            features.ceremonies = records.ceremonies;
            features.ceremony_failures = records.ceremony_failures;
            for attributes in self.harness.execution.payload_attributes() {
                let Some(context) = attributes.consensus_context() else {
                    violations.push(Violation {
                        signature: signature::BUILD_CEREMONY,
                        details: "build lost its consensus context".into(),
                    });
                    continue;
                };
                let round = round_from_context(context);
                let valid = match records.boundaries.get(&round) {
                    Some(Some(expected)) => attributes.dkg_ceremony_output() == Some(expected),
                    Some(None) => false,
                    None => attributes.dkg_ceremony_output().is_none(),
                };
                if !valid {
                    violations.push(Violation {
                        signature: signature::BUILD_CEREMONY,
                        details: format!("wrong or premature ceremony output in build for {round}"),
                    });
                }
            }
            let unexecuted = self.harness.execution.unexecuted_payloads();
            for request in &records.verifications {
                let candidate = &self.tree.nodes[request.node];
                match request.outcome {
                    RequestOutcome::Accepted => {
                        features.accepted_verifications += 1;
                        if candidate.invalid {
                            violations.push(Violation {
                                signature: signature::VERIFY_ACCEPTED_INVALID,
                                details: format!("candidate {}", candidate.digest),
                            });
                        }
                    }
                    RequestOutcome::Rejected => {
                        features.rejected_verifications += 1;
                        if !candidate.invalid {
                            violations.push(Violation {
                                signature: signature::VERIFY_REJECTED_VALID,
                                details: format!("candidate {}", candidate.digest),
                            });
                        }
                    }
                    RequestOutcome::Dropped => {
                        features.dropped_verifications += 1;
                        // ACCEPTED ends a walk without a validity verdict. Arming the
                        // fault alone or consuming it on a different fork does not.
                        let deferred =
                            unexecuted[request.unexecuted.clone()].iter().any(|digest| {
                                self.tree.by_digest.get(&digest.0).is_some_and(|&node| {
                                    self.tree.descends_from(request.node, node)
                                })
                            });
                        if !actor_exited && !request.may_drop && !deferred {
                            violations.push(Violation {
                                signature: signature::VERIFY_DROPPED,
                                details: format!(
                                    "candidate {} in view {}",
                                    candidate.digest, candidate.view
                                ),
                            });
                        }
                    }
                    RequestOutcome::Pending if self.liveness_checked => {
                        violations.push(Violation {
                            signature: signature::LIVENESS_VERIFY_PENDING,
                            details: format!(
                                "candidate {} at height {} in view {}",
                                candidate.digest, candidate.height, candidate.view
                            ),
                        });
                    }
                    RequestOutcome::Pending | RequestOutcome::Canceled => {}
                }
            }
            for &(parent, outcome) in &records.builds {
                match outcome {
                    RequestOutcome::Accepted => features.delivered_builds += 1,
                    RequestOutcome::Rejected => features.failed_builds += 1,
                    RequestOutcome::Pending if self.liveness_checked => {
                        violations.push(Violation {
                            signature: signature::LIVENESS_BUILD_PENDING,
                            details: format!("build on {parent}"),
                        });
                    }
                    RequestOutcome::Pending
                    | RequestOutcome::Dropped
                    | RequestOutcome::Canceled => {}
                }
            }
            for &(height, outcome) in &records.acknowledgements[self.first_ack..] {
                match outcome {
                    RequestOutcome::Dropped if !actor_exited => violations.push(Violation {
                        signature: signature::ACK_DROPPED,
                        details: format!("finalized block at height {height}"),
                    }),
                    RequestOutcome::Pending if self.liveness_checked => {
                        violations.push(Violation {
                            signature: signature::LIVENESS_NOT_ACKNOWLEDGED,
                            details: format!("finalized block at height {height}"),
                        });
                    }
                    _ => {}
                }
            }
        }

        let execution = &self.harness.execution;
        let tip = (
            self.network_tip,
            self.tree.nodes[self.tree.finalized_at(self.network_tip)].digest,
        );
        let execution_finalized = execution.finalized().unwrap_or((0, GENESIS));
        if self.liveness_checked {
            let (accepted_head, accepted_finalized) = execution.accepted_forkchoice();
            if accepted_finalized != tip {
                violations.push(Violation {
                    signature: signature::LIVENESS_NOT_FINALIZED,
                    details: format!(
                        "accepted {accepted_finalized:?}, engine marker {execution_finalized:?}, network tip {tip:?}"
                    ),
                });
            }
            if reports.last() != Some(&tip) {
                violations.push(Violation {
                    signature: signature::LIVENESS_NOT_REPORTED,
                    details: format!("last report {:?}, network tip {tip:?}", reports.last()),
                });
            }
            let expected_head = self.expected_head.map(|node| self.tree.nodes[node].digest);
            // Selecting the finalized tip needs no forkchoice update while the tracked head is
            // already there, as after a restart, so the head may stay on a descendant.
            let converged = match (
                self.expected_head,
                self.tree.by_digest.get(&accepted_head.0),
            ) {
                (Some(expected), Some(&head)) if expected == self.tree.finalized_tip() => {
                    self.tree.descends_from(head, expected)
                }
                (Some(expected), _) => self.tree.nodes[expected].digest == accepted_head,
                (None, _) => false,
            };
            if !converged {
                violations.push(Violation {
                    signature: signature::LIVENESS_HEAD_NOT_CONVERGED,
                    details: format!(
                        "accepted {accepted_head}, engine head {}, consensus selected {expected_head:?}",
                        execution.head(),
                    ),
                });
            }
        }

        let mut signatures = BTreeSet::new();
        violations.retain(|violation| signatures.insert(violation.signature));
        Report {
            violations,
            ops_decoded: 0,
            ops_executed,
            heights: Heights {
                floor: self.floor,
                network_tip: self.network_tip,
                delivered_finalized: self.delivered,
                execution_finalized: execution_finalized.0,
                execution_head: self
                    .tree
                    .by_digest
                    .get(&execution.head().0)
                    .map_or(0, |&node| self.tree.nodes[node].height),
                last_reported: reports.last().map(|(height, _)| *height),
                max_block: self
                    .tree
                    .nodes
                    .iter()
                    .map(|node| node.height)
                    .max()
                    .unwrap_or(0),
            },
            features,
            auditor_digest: context.auditor().state(),
            simulated_ms: context
                .current()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| {
                    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
                }),
        }
    }
}

fn pick(byte: u8, bound: u64) -> u64 {
    u64::from(byte) % (bound + 1)
}

fn count<T>(items: impl Iterator<Item = T>) -> u64 {
    u64::try_from(items.count()).expect("counts stay small")
}

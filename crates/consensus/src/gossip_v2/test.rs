//! Standalone `tempo/2` actor tests.
//!
//! The tests drive the actor through its transport channels. Stub certificate
//! and peer-control services avoid starting a driver or marshal.

use std::{
    collections::{HashMap, VecDeque},
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use alloy_primitives::{B256, B512, Bytes};
use commonware_codec::Encode as _;
use commonware_consensus::{
    Reporter as _,
    marshal::Update,
    types::{Epoch, Epocher as _, FixedEpocher, Height, Round, View},
};
use commonware_macros::test_traced;
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
use commonware_utils::{Acknowledgement as _, acknowledgement::Exact};
use parking_lot::Mutex;
use tempo_node::gossip_v2::{
    self, Delivery, Frame, PeerControl, PeerEvent, Session, TransportSender, wire,
};
use test_case::{test_case, test_matrix};
use tokio::sync::{mpsc, oneshot};

use super::{
    CertificateError, CertificateMailbox, Marshal,
    server::{ANNOUNCE, CERTIFICATE},
};
use crate::{
    consensus::Digest,
    follow::test_utils::{EPOCH_LENGTH, make_block},
    test_utils::{DkgFixture, dkg_fixture, make_certificate},
};

const WAIT_ATTEMPTS: usize = 200;

async fn wait_until<T: commonware_runtime::Clock>(context: &T, mut cond: impl FnMut() -> bool) {
    for _ in 0..WAIT_ATTEMPTS {
        if cond() {
            return;
        }
        context.sleep(Duration::from_millis(1)).await;
    }
    assert!(cond(), "condition was not met before the test deadline");
}

fn peer(byte: u8) -> B512 {
    B512::with_last_byte(byte)
}

fn round(view: u64) -> Round {
    Round::new(Epoch::zero(), View::new(view))
}

fn metric(context: &impl commonware_runtime::Metrics, name: &str) -> i64 {
    let prefix = format!("{name} ");
    context
        .encode()
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("metric `{name}` was not registered"))
}

/// Received and verified certificates, respectively.
fn delivery_counts(context: &impl commonware_runtime::Metrics, source: &str) -> (i64, i64) {
    let count = |event: &str| {
        metric(
            context,
            &format!(r#"gossip_certificates_{event}_total{{source="{source}"}}"#),
        )
    };
    (count("received"), count("verified"))
}

/// Records verification requests and returns outcomes chosen by each test.
#[derive(Clone)]
struct StubSink {
    inner: Arc<StubSinkInner>,
}

struct StubSinkInner {
    requests: Mutex<Vec<wire::Certificate>>,
    answers: Mutex<VecDeque<eyre::Result<(), CertificateError>>>,
    fallback: Mutex<Option<eyre::Result<(), CertificateError>>>,
    /// Requests held open while a test changes other actor state.
    held: Mutex<Vec<oneshot::Sender<eyre::Result<(), CertificateError>>>>,
}

impl StubSink {
    fn new() -> Self {
        Self {
            inner: Arc::new(StubSinkInner {
                requests: Mutex::new(Vec::new()),
                answers: Mutex::new(VecDeque::new()),
                fallback: Mutex::new(None),
                held: Mutex::new(Vec::new()),
            }),
        }
    }

    fn answer(&self, result: eyre::Result<(), CertificateError>) {
        self.inner.answers.lock().push_back(result);
    }

    fn always(&self, result: eyre::Result<(), CertificateError>) {
        *self.inner.fallback.lock() = Some(result);
    }

    fn requests(&self) -> Vec<Round> {
        self.judged().iter().map(wire::Certificate::round).collect()
    }

    /// Returns the certificates submitted for verification, byte for byte.
    fn judged(&self) -> Vec<wire::Certificate> {
        self.inner.requests.lock().clone()
    }

    fn release(&self, result: eyre::Result<(), CertificateError>) {
        let sender = self
            .inner
            .held
            .lock()
            .pop()
            .expect("a request should be awaiting a judgement");
        let _ = sender.send(result);
    }
}

impl CertificateMailbox for StubSink {
    fn process_certificate(
        &self,
        certificate: wire::Certificate,
    ) -> oneshot::Receiver<eyre::Result<(), CertificateError>> {
        let (sender, receiver) = oneshot::channel();
        self.inner.requests.lock().push(certificate);

        let answer = self
            .inner
            .answers
            .lock()
            .pop_front()
            .or_else(|| *self.inner.fallback.lock());
        match answer {
            Some(answer) => {
                let _ = sender.send(answer);
            }
            // Keep it open so a test can answer once it has done something else.
            None => self.inner.held.lock().push(sender),
        }

        receiver
    }
}

#[derive(Clone, Default)]
struct StubMarshal {
    finalizations: Arc<Mutex<HashMap<u64, wire::Certificate>>>,
    /// Keeps the next lookup waiting until the test lets it go on.
    gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
}

impl StubMarshal {
    fn insert(&self, height: Height, certificate: wire::Certificate) {
        self.finalizations.lock().insert(height.get(), certificate);
    }

    /// Makes the next lookup wait, which keeps the actor from handling
    /// anything else, until the returned sender is used or dropped.
    fn hold(&self) -> oneshot::Sender<()> {
        let (release, gate) = oneshot::channel();
        *self.gate.lock() = Some(gate);
        release
    }
}

impl Marshal for StubMarshal {
    async fn get_finalization(&self, height: Height) -> Option<wire::Certificate> {
        let gate = self.gate.lock().take();
        if let Some(gate) = gate {
            let _ = gate.await;
        }
        self.finalizations.lock().get(&height.get()).cloned()
    }
}

/// Records the peers the actor penalized and the sessions it closed. The
/// session stays connected until the test disconnects it.
#[derive(Clone, Default)]
struct StubPeerControl {
    penalized: Arc<Mutex<Vec<B512>>>,
    closed: Arc<Mutex<Vec<Session>>>,
}

impl StubPeerControl {
    fn penalized(&self) -> Vec<B512> {
        self.penalized.lock().clone()
    }

    /// The peers whose sessions the actor closed.
    fn disconnected(&self) -> Vec<B512> {
        self.closed
            .lock()
            .iter()
            .map(|session| session.peer_id)
            .collect()
    }

    /// The sessions the actor closed.
    fn closed(&self) -> Vec<Session> {
        self.closed.lock().clone()
    }
}

impl PeerControl for StubPeerControl {
    fn penalize(&self, peer: B512) {
        self.penalized.lock().push(peer);
    }
}

type SentFrame = (Delivery, Bytes);

struct Rig {
    control: mpsc::UnboundedSender<PeerEvent>,
    frames: mpsc::Sender<Frame>,
    mailbox: super::Mailbox,
    marshal: StubMarshal,
    sink: StubSink,
    peer_control: StubPeerControl,
    routes: Arc<Mutex<HashMap<Session, mpsc::Sender<SentFrame>>>>,
    /// Keep the last session after disconnect so tests can inject delayed frames.
    outbound: HashMap<B512, (Session, mpsc::Receiver<SentFrame>)>,
    seen: HashMap<B512, Vec<SentFrame>>,
    fixture: DkgFixture,
}

impl Rig {
    fn connect(&mut self, peer: B512) {
        let (outbound, receiver) = mpsc::channel(8);
        let generation = self
            .outbound
            .get(&peer)
            .map_or(0, |(last, _)| last.generation + 1);
        let session = Session {
            peer_id: peer,
            generation,
        };
        self.routes.lock().insert(session, outbound);
        self.outbound.insert(peer, (session, receiver));
        self.control
            .send(PeerEvent::Up(session))
            .expect("actor is running");
    }

    fn session(&self, peer: B512) -> Session {
        self.outbound[&peer].0
    }

    fn disconnect(&self, peer: B512) {
        let session = self.session(peer);
        self.routes.lock().remove(&session);
        self.control
            .send(PeerEvent::Down(session))
            .expect("actor is running");
    }

    fn exit_epoch(&mut self, epoch: Epoch) {
        let boundary = FixedEpocher::new(EPOCH_LENGTH)
            .last(epoch)
            .expect("fixed epoch strategy supports every epoch");
        let (acknowledgement, _acknowledged) = Exact::handle();
        let _ = self.mailbox.report(Update::Block(
            make_block(boundary.get(), None).into(),
            acknowledgement,
        ));
    }

    fn certificate(&self, view: u64) -> wire::Certificate {
        wire::Certificate::new(
            wire::Scheme::Bls12381Threshold,
            &make_certificate(
                Digest(B256::with_last_byte(view as u8)),
                Epoch::zero(),
                view,
                &self.fixture.schemes,
            ),
        )
    }

    fn publish(&mut self, view: u64) {
        self.tip(view);
    }

    fn tip(&mut self, view: u64) {
        let height = Height::new(view);
        self.marshal.insert(height, self.certificate(view));
        let _ = self.mailbox.report(Update::Tip(
            round(view),
            height,
            Digest(B256::with_last_byte(view as u8)),
        ));
    }

    async fn send(&self, peer: B512, frame: Bytes) {
        self.frames
            .send(Frame::new(self.session(peer), frame))
            .await
            .expect("actor is running");
    }

    /// Returns all frames relayed to a peer so far.
    ///
    /// Results are kept after each read so a wait loop cannot consume frames
    /// before an assertion checks them.
    fn sent(&mut self, peer: B512) -> &[SentFrame] {
        let (_, receiver) = self.outbound.get_mut(&peer).expect("connected peer");
        let seen = self.seen.entry(peer).or_default();
        while let Ok(frame) = receiver.try_recv() {
            seen.push(frame);
        }
        seen
    }

    fn relayed(&mut self, peer: B512) -> Vec<Bytes> {
        self.sent(peer)
            .iter()
            .map(|(_, frame)| frame.clone())
            .collect()
    }

    fn deliveries(&mut self, peer: B512) -> Vec<Delivery> {
        self.sent(peer)
            .iter()
            .map(|(delivery, _)| *delivery)
            .collect()
    }
}

/// A rate high enough that tests do not reach the verify limit.
const UNLIMITED_VERIFY_RATE: NonZeroU32 = NonZeroU32::new(1_000).expect("test rate is non-zero");

fn start(context: &mut deterministic::Context) -> Rig {
    start_with(context, UNLIMITED_VERIFY_RATE, true)
}

fn start_with(context: &mut deterministic::Context, verify_rate: NonZeroU32, ingest: bool) -> Rig {
    let fixture = dkg_fixture(context, Epoch::zero());

    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (frames_tx, frames_rx) = mpsc::channel(64);
    let routes = Arc::new(Mutex::new(
        HashMap::<Session, mpsc::Sender<SentFrame>>::new(),
    ));
    let peer_control = StubPeerControl::default();
    let sender = TransportSender::new(
        {
            let routes = Arc::clone(&routes);
            move |peer, delivery, frame| {
                let Some(outbound) = routes.lock().get(&peer).cloned() else {
                    return Err(mpsc::error::TrySendError::Closed(frame));
                };
                match outbound.try_send((delivery, frame)) {
                    Ok(()) => Ok(()),
                    Err(mpsc::error::TrySendError::Full((_, frame))) => {
                        Err(mpsc::error::TrySendError::Full(frame))
                    }
                    Err(mpsc::error::TrySendError::Closed((_, frame))) => {
                        Err(mpsc::error::TrySendError::Closed(frame))
                    }
                }
            }
        },
        {
            let closed = Arc::clone(&peer_control.closed);
            move |session| closed.lock().push(session)
        },
    );
    let transport = gossip_v2::TransportHandle {
        control: control_rx,
        frames: frames_rx,
        sender,
    };

    let sink = StubSink::new();
    let marshal = StubMarshal::default();
    let (actor, mailbox) = super::init(
        context.child("gossip"),
        super::actor::Config {
            verify_rate,
            transport,
            ingest,
            epoch_strategy: FixedEpocher::new(EPOCH_LENGTH),
            finalized_floor: Height::zero(),
            peer_control: peer_control.clone(),
            driver: sink.clone(),
            marshal: marshal.clone(),
        },
    );
    actor.start();

    Rig {
        control: control_tx,
        frames: frames_tx,
        mailbox,
        marshal,
        sink,
        peer_control,
        routes,
        outbound: HashMap::new(),
        seen: HashMap::new(),
        fixture,
    }
}

/// Sends a message as `peer`.
async fn say(rig: &Rig, peer: B512, message: wire::Message) {
    rig.send(peer, wire::encode(&message)).await;
}

/// Returns every message sent to a peer so far.
fn heard(rig: &mut Rig, peer: B512) -> Vec<wire::Message> {
    rig.relayed(peer)
        .iter()
        .map(|frame| wire::decode(frame).expect("the actor sends valid frames"))
        .collect()
}

/// A certificate of any scheme and size. Stub services judge it, so its
/// signatures are filler.
fn opaque(scheme: wire::Scheme, view: u64, len: usize) -> wire::Certificate {
    let mut frame = vec![0x01, scheme as u8];
    frame.extend(round(view).encode());
    frame.resize(len, 0xaa);
    let wire::Message::Finalization(certificate) = wire::decode(&frame.into()).unwrap() else {
        panic!("frame is a finalization");
    };
    certificate
}

/// Connects a peer, has it announce `view`, and delivers the
/// certificate once the follower has grafted it.
async fn adopt_parent(context: &deterministic::Context, rig: &mut Rig, parent: B512, view: u64) {
    rig.connect(parent);
    say(rig, parent, wire::Message::Announce(round(view))).await;
    wait_until(context, || heard(rig, parent) == [wire::Message::Graft]).await;
    rig.sink.answer(Ok(()));
    say(
        rig,
        parent,
        wire::Message::Finalization(rig.certificate(view)),
    )
    .await;
    wait_until(context, || rig.sink.requests().last() == Some(&round(view))).await;
}

/// Connects a peer and has the follower graft it, so that the peer may push
/// any certificate.
async fn graft(context: &deterministic::Context, rig: &mut Rig, parent: B512) {
    rig.connect(parent);
    say(rig, parent, wire::Message::Announce(round(1))).await;
    wait_until(context, || {
        heard(rig, parent).last() == Some(&wire::Message::Graft)
    })
    .await;
}

/// Connects a peer that announces `view` to a follower that has a parent, and
/// waits until the follower asks the peer for the certificate.
async fn ask(context: &deterministic::Context, rig: &mut Rig, announcer: B512, view: u64) {
    rig.connect(announcer);
    say(rig, announcer, wire::Message::Announce(round(view))).await;
    context.sleep(Duration::from_millis(300)).await;
    wait_until(context, || {
        matches!(
            heard(rig, announcer).last(),
            Some(wire::Message::Get { .. })
        )
    })
    .await;
}

/// Counts the requests for single certificates sent to a peer so far.
fn requests_to(rig: &mut Rig, peer: B512) -> usize {
    heard(rig, peer)
        .iter()
        .filter(|message| matches!(message, wire::Message::Get { .. }))
        .count()
}

/// Sends a real certificate for `view` as `peer`.
async fn push(rig: &Rig, peer: B512, view: u64) {
    say(
        rig,
        peer,
        wire::Message::Finalization(rig.certificate(view)),
    )
    .await;
}

/// The actor must verify a claimed round before it can trust it. A peer may
/// claim a very high round, but that must not block certificates from other peers.
#[test_traced]
fn scheduling_is_fair_across_peers() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Err(CertificateError::Invalid));
        graft(&context, &mut rig, peer(1)).await;
        ask(&context, &mut rig, peer(2), 5).await;

        // One peer claims a much higher round than the other.
        push(&rig, peer(1), 1_000_000).await;
        push(&rig, peer(2), 5).await;

        wait_until(&context, || rig.sink.requests().len() >= 2).await;

        let mut requested = rig.sink.requests();
        requested.sort_unstable();
        assert_eq!(requested, [round(5), round(1_000_000)]);
    });
}

/// A terminal outcome applies to the exact certificate bytes and settles every
/// copy. A key based on the block would let a forged certificate suppress a
/// valid certificate for the same block.
#[test_traced]
fn terminal_outcome_settles_certificate_for_every_peer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;
        ask(&context, &mut rig, peer(2), 7).await;

        // Hold the first judgment open so both peers retain the same
        // certificate in their own slots.
        push(&rig, peer(1), 7).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;
        push(&rig, peer(2), 7).await;
        wait_until(&context, || metric(&context, "gossip_slots") == 2).await;

        rig.sink.release(Err(CertificateError::Invalid));
        wait_until(&context, || rig.peer_control.penalized().len() == 2).await;

        assert_eq!(
            rig.sink.requests().len(),
            1,
            "the same bytes are only judged once",
        );
        let mut penalized = rig.peer_control.penalized();
        penalized.sort_unstable();
        assert_eq!(penalized, vec![peer(1), peer(2)]);
        assert_eq!(metric(&context, "gossip_slots"), 0);
    });
}

/// A live peer can only advance the round of the certificates it sends.
/// Replaying the same round or an older one does not consume another driver
/// judgment.
#[test_traced]
fn inbound_rounds_are_strictly_increasing_per_peer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Err(CertificateError::Invalid));
        graft(&context, &mut rig, peer(1)).await;

        push(&rig, peer(1), 10).await;
        wait_until(&context, || rig.peer_control.penalized().len() == 1).await;
        push(&rig, peer(1), 10).await;
        push(&rig, peer(1), 9).await;
        wait_until(&context, || {
            metric(&context, "gossip_dropped_replay_total") == 2
        })
        .await;

        assert_eq!(rig.sink.requests(), vec![round(10)]);

        push(&rig, peer(1), 11).await;
        wait_until(&context, || rig.sink.requests().len() == 2).await;
        assert_eq!(rig.sink.requests(), vec![round(10), round(11)]);
    });
}

/// A certificate settled by the driver is not propagated until marshal reports
/// that its block and certificate are durable.
#[test_traced]
fn settled_certificate_is_not_optimistically_relayed() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;
        rig.connect(peer(2));

        rig.sink.answer(Ok(()));
        push(&rig, peer(1), 9).await;
        wait_until(&context, || !rig.sink.requests().is_empty()).await;
        context.sleep(Duration::from_millis(10)).await;

        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);
        assert!(rig.relayed(peer(2)).is_empty());
    });
}

/// Quarantine is sticky until marshal processes the required boundary. Time
/// and later offers cannot cause another verification or peer penalty. Of the
/// later offers the newest is kept.
#[test_traced]
fn certificate_awaiting_scheme_is_held_without_retrying() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        rig.sink.always(Err(CertificateError::Invalid));

        push(&rig, peer(1), 11).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        push(&rig, peer(1), 12).await;
        push(&rig, peer(1), 13).await;
        wait_until(&context, || {
            metric(&context, "gossip_dropped_locked_replacement_total") == 1
        })
        .await;

        context.sleep(Duration::from_secs(3)).await;
        assert_eq!(rig.sink.requests().len(), 1, "no retry loop");
        assert!(
            rig.peer_control.penalized().is_empty(),
            "this is not the sender's fault",
        );

        // A scheme for an earlier epoch cannot verify it, so it stays held.
        rig.exit_epoch(Epoch::new(2));
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.sink.requests().len(), 1, "still held");
        assert_eq!(metric(&context, "gossip_quarantined"), 1);

        // The scheme it was waiting for releases it.
        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.sink.requests().len() == 2).await;
        wait_until(&context, || !rig.peer_control.penalized().is_empty()).await;
        assert_eq!(rig.peer_control.penalized(), vec![peer(1)]);
        assert_eq!(metric(&context, "gossip_quarantined"), 0);
    });
}

/// A boundary block may race with an in-flight driver judgement. Retaining the
/// processed epoch ensures an earlier update is not lost.
#[test_traced]
fn boundary_processed_during_judgement_is_not_missed() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;

        push(&rig, peer(1), 11).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;

        rig.exit_epoch(Epoch::new(3));
        rig.sink.answer(Err(CertificateError::Invalid));
        rig.sink.release(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        wait_until(&context, || rig.sink.requests().len() == 2).await;
        wait_until(&context, || !rig.peer_control.penalized().is_empty()).await;
        assert_eq!(rig.peer_control.penalized(), vec![peer(1)]);
        assert_eq!(metric(&context, "gossip_quarantined"), 0);
    });
}

/// Every certificate that fails an installed scheme is reported to reth.
#[test_traced]
fn repeated_invalid_certificates_are_penalized() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Err(CertificateError::Invalid));
        graft(&context, &mut rig, peer(1)).await;

        push(&rig, peer(1), 21).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;

        push(&rig, peer(1), 22).await;
        wait_until(&context, || rig.peer_control.penalized().len() == 2).await;

        assert_eq!(rig.peer_control.penalized().len(), 2);
    });
}

/// A malformed frame never reaches the driver, and its sender is penalized.
#[test_traced]
fn malformed_frames_are_penalized_without_reaching_the_driver() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));

        rig.send(peer(1), Bytes::from_static(&[0x00, 0xff])).await;
        wait_until(&context, || !rig.peer_control.penalized().is_empty()).await;

        assert!(rig.sink.requests().is_empty());
    });
}

/// Slot locking applies only after decoding. A quarantined peer cannot hide
/// malformed protocol data behind its existing certificate.
#[test_traced]
fn malformed_frame_from_a_quarantined_peer_is_penalized() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        push(&rig, peer(1), 11).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.send(peer(1), Bytes::from_static(&[0x00, 0xff])).await;
        wait_until(&context, || !rig.peer_control.penalized().is_empty()).await;

        assert_eq!(rig.sink.requests(), vec![round(11)]);
        assert_eq!(metric(&context, "gossip_quarantined"), 1);
    });
}

/// Once judgment begins, a higher-round offer cannot replace the attributed
/// certificate. It waits for the judgement and is judged next, because the
/// peer does not send a certificate twice and no later round may follow. Of
/// several offers the newest is kept.
#[test_traced]
fn certificate_that_arrives_during_a_judgement_is_judged_next() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;
        rig.connect(peer(2));

        // Hold the judgment open while the peer sends two more.
        push(&rig, peer(1), 70).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;
        push(&rig, peer(1), 71).await;
        push(&rig, peer(1), 72).await;
        wait_until(&context, || {
            metric(&context, "gossip_dropped_locked_replacement_total") == 1
        })
        .await;
        assert_eq!(rig.sink.requests(), vec![round(70)]);

        rig.sink.answer(Ok(()));
        rig.sink.release(Ok(()));

        wait_until(&context, || rig.sink.requests().len() == 2).await;
        assert_eq!(rig.sink.requests(), vec![round(70), round(72)]);
        wait_until(&context, || metric(&context, "gossip_settled_total") == 2).await;
        assert_eq!(metric(&context, "gossip_slots"), 0);
        // Only marshal's durable tip is relayed.
        assert!(rig.relayed(peer(2)).is_empty());
    });
}

/// A certificate that waits for a judgement is dropped with the judged one
/// if that one is invalid, and if the peer disconnects.
#[test_case(Some(Err(CertificateError::Invalid)) ; "invalid")]
#[test_case(None ; "disconnected")]
fn certificate_that_arrives_during_a_judgement_is_dropped(
    outcome: Option<eyre::Result<(), CertificateError>>,
) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;

        push(&rig, peer(1), 70).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;
        push(&rig, peer(1), 71).await;
        context.sleep(Duration::from_millis(10)).await;

        match outcome {
            Some(outcome) => rig.sink.release(outcome),
            None => {
                rig.disconnect(peer(1));
                context.sleep(Duration::from_millis(10)).await;
                rig.sink.release(Ok(()));
            }
        }

        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.sink.requests(), vec![round(70)]);
    });
}

/// A certificate that follows one that waits for its epoch waits with it and
/// is judged after it, whether it arrived during the judgement or during the
/// wait. The peer does not send a certificate twice and no later round may
/// follow.
#[test_case(true ; "arrived during the judgement")]
#[test_case(false ; "arrived during the wait")]
fn certificate_that_follows_one_awaiting_its_epoch_is_judged_after_it(during_judgement: bool) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;

        push(&rig, peer(1), 70).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;
        if during_judgement {
            push(&rig, peer(1), 71).await;
            context.sleep(Duration::from_millis(10)).await;
        }
        rig.sink.release(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;
        if !during_judgement {
            // It was on its way when the follower pruned the peer.
            push(&rig, peer(1), 71).await;
        }
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.sink.requests(), vec![round(70)]);

        rig.sink.answer(Ok(()));
        rig.sink.answer(Ok(()));
        rig.exit_epoch(Epoch::new(3));

        wait_until(&context, || rig.sink.requests().len() == 3).await;
        assert_eq!(rig.sink.requests(), vec![round(70), round(70), round(71)]);
        wait_until(&context, || {
            metric(&context, "gossip_latest_verified_view") == 71
        })
        .await;
        assert_eq!(metric(&context, "gossip_slots"), 0);
        assert!(rig.peer_control.penalized().is_empty());
    });
}

/// The durable tip can pass a certificate that waits for its epoch. The
/// certificate that followed it is of a later round and is judged.
#[test_traced]
fn certificate_that_follows_a_stale_quarantine_is_judged() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        push(&rig, peer(1), 11).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;
        push(&rig, peer(1), 12).await;
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.sink.requests(), vec![round(11)]);

        rig.sink.answer(Ok(()));
        rig.tip(11);

        wait_until(&context, || rig.sink.requests().len() == 2).await;
        assert_eq!(rig.sink.requests(), vec![round(11), round(12)]);
        wait_until(&context, || {
            metric(&context, "gossip_latest_verified_view") == 12
        })
        .await;
        assert_eq!(metric(&context, "gossip_quarantined"), 0);
        assert!(rig.peer_control.penalized().is_empty());
    });
}

/// A rate-limited slot has not consumed verification work, so the peer may
/// still replace it with a more useful certificate.
#[test_traced]
fn higher_round_replaces_a_ready_slot() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start_with(&mut context, NonZeroU32::MIN, true);
        rig.sink.always(Err(CertificateError::Invalid));
        graft(&context, &mut rig, peer(1)).await;

        push(&rig, peer(1), 90).await;
        wait_until(&context, || rig.peer_control.penalized().len() == 1).await;

        push(&rig, peer(1), 91).await;
        context.sleep(Duration::from_millis(100)).await;
        push(&rig, peer(1), 92).await;
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(rig.sink.requests(), vec![round(90)]);

        context.sleep(Duration::from_secs(2)).await;
        assert_eq!(rig.sink.requests(), vec![round(90), round(92)]);
    });
}

/// Once the latest verified round passes a quarantined certificate, processing
/// its boundary only removes it. The actor does not spend another verification
/// to rediscover that it is stale.
#[test_traced]
fn stale_quarantine_is_pruned_without_reverification() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        push(&rig, peer(1), 11).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.tip(11);
        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || metric(&context, "gossip_quarantined") == 0).await;

        assert_eq!(rig.sink.requests(), vec![round(11)]);
        assert!(rig.peer_control.penalized().is_empty());
    });
}

/// A relevant boundary releases a live certificate through the normal
/// admission path. A durable marshal tip can publish and prune it while its
/// judgment is pending.
#[test_traced]
fn durable_tip_supersedes_pending_quarantine_retry() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;
        rig.connect(peer(2));
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        push(&rig, peer(1), 11).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.sink.requests().len() == 2).await;
        rig.tip(11);
        rig.sink.release(Ok(()));

        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [wire::Message::Announce(round(11))]
        );
        // The quarantine pruned the parent, which already holds the round.
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        assert_eq!(metric(&context, "gossip_latest_verified_view"), 11);
        assert!(rig.peer_control.penalized().is_empty());
        assert_eq!(metric(&context, "gossip_quarantined"), 0);
    });
}

/// Quarantine belongs to a live session. Disconnect drops it, and
/// reconnecting the same peer starts with an empty slot.
#[test_traced]
fn disconnect_discards_quarantine() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        push(&rig, peer(1), 11).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.disconnect(peer(1));
        wait_until(&context, || metric(&context, "gossip_quarantined") == 0).await;
        rig.exit_epoch(Epoch::new(3));
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.sink.requests().len(), 1);

        graft(&context, &mut rig, peer(1)).await;
        rig.sink.answer(Err(CertificateError::Invalid));
        push(&rig, peer(1), 11).await;
        wait_until(&context, || rig.sink.requests().len() == 2).await;
    });
}

/// A rate-limited candidate stays in its slot. The actor must schedule its own
/// wakeup because no other message is guaranteed to arrive.
#[test_traced]
fn shed_candidate_is_retried_when_budget_replenishes() {
    deterministic::Runner::default().start(|mut context| async move {
        // One judgement per second, and the first certificate consumes the burst.
        let mut rig = start_with(&mut context, NonZeroU32::MIN, true);
        rig.sink.always(Err(CertificateError::Invalid));
        graft(&context, &mut rig, peer(1)).await;

        push(&rig, peer(1), 90).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;

        // The second is rate limited, and no new message wakes the loop.
        push(&rig, peer(1), 91).await;
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(
            rig.sink.requests().len(),
            1,
            "shed while the budget is spent"
        );

        // Only the actor's own wake-up can pick it back up.
        context.sleep(Duration::from_secs(2)).await;
        assert_eq!(
            rig.sink.requests().len(),
            2,
            "the shed candidate was retried once the budget replenished",
        );
    });
}

/// A peer that did not graft learns the round and nothing else.
#[test_traced]
fn publication_is_announced_to_peers_that_did_not_graft() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));

        rig.publish(5);
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        rig.publish(6);
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [
                wire::Message::Announce(round(5)),
                wire::Message::Announce(round(6)),
            ]
        );
    });
}

/// A graft is answered with the latest certificate and every later one.
#[test_traced]
fn grafted_peer_is_pushed_every_certificate() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.publish(5);
        context.sleep(Duration::from_millis(1)).await;
        rig.connect(peer(1));
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        say(&rig, peer(1), wire::Message::Graft).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        rig.publish(6);
        wait_until(&context, || rig.relayed(peer(1)).len() == 3).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [
                wire::Message::Announce(round(5)),
                wire::Message::Finalization(rig.certificate(5)),
                wire::Message::Finalization(rig.certificate(6)),
            ]
        );
        assert_ne!(ANNOUNCE, CERTIFICATE);
        assert_eq!(
            rig.deliveries(peer(1)),
            [ANNOUNCE, CERTIFICATE, CERTIFICATE]
        );
        assert_eq!(metric(&context, "gossip_pushing"), 1);
    });
}

/// A prune is confirmed once. After it the peer is announced to again.
#[test_traced]
fn prune_is_confirmed_and_ends_pushing() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));

        say(&rig, peer(1), wire::Message::Graft).await;
        say(&rig, peer(1), wire::Message::Prune).await;
        // The peer is no longer pushed to, so it was already told.
        say(&rig, peer(1), wire::Message::Prune).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        rig.publish(5);
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Choke, wire::Message::Announce(round(5))]
        );
        assert_eq!(metric(&context, "gossip_pushing"), 0);
    });
}

/// A node pushes to a bounded number of peers. When it refuses one, it stops
/// pushing to the peer it has pushed to longest, at most once in 30 seconds.
#[test_traced]
fn graft_beyond_capacity_is_refused_and_rotates() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        for id in 1..=11 {
            rig.connect(peer(id));
        }
        for id in 1..=8 {
            say(&rig, peer(id), wire::Message::Graft).await;
        }
        wait_until(&context, || metric(&context, "gossip_pushing") == 8).await;

        say(&rig, peer(9), wire::Message::Graft).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(9)), [wire::Message::Choke]);
        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Choke]);
        assert_eq!(metric(&context, "gossip_pushing"), 7);

        // The freed place goes to whoever asks next.
        say(&rig, peer(10), wire::Message::Graft).await;
        wait_until(&context, || metric(&context, "gossip_pushing") == 8).await;
        assert!(rig.relayed(peer(10)).is_empty());

        // A second refusal within the 30 seconds frees nothing.
        say(&rig, peer(11), wire::Message::Graft).await;
        wait_until(&context, || !rig.relayed(peer(11)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(11)), [wire::Message::Choke]);
        assert!(rig.relayed(peer(2)).is_empty());
        assert_eq!(metric(&context, "gossip_pushing"), 8);

        context.sleep(Duration::from_secs(30)).await;
        say(&rig, peer(11), wire::Message::Graft).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(2)), [wire::Message::Choke]);
        assert_eq!(metric(&context, "gossip_grafts_refused_total"), 3);
    });
}

/// A request is answered with the latest certificate, at most once a second
/// per peer and once per certificate. A refused request is answered too, so
/// the peer does not wait.
#[test_traced]
fn request_is_answered_once_a_second_and_once_per_certificate() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.publish(5);
        context.sleep(Duration::from_millis(1)).await;
        rig.connect(peer(1));

        say(&rig, peer(1), wire::Message::Get { after: round(4) }).await;
        say(&rig, peer(1), wire::Message::Get { after: round(4) }).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 3).await;
        context.sleep(Duration::from_secs(1)).await;
        // The peer was sent this certificate.
        say(&rig, peer(1), wire::Message::Get { after: round(4) }).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 4).await;
        rig.publish(6);
        wait_until(&context, || rig.relayed(peer(1)).len() == 5).await;
        say(&rig, peer(1), wire::Message::Get { after: round(4) }).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 6).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [
                wire::Message::Announce(round(5)),
                wire::Message::Finalization(rig.certificate(5)),
                wire::Message::Choke,
                wire::Message::Choke,
                wire::Message::Announce(round(6)),
                wire::Message::Finalization(rig.certificate(6)),
            ]
        );
        assert_eq!(
            rig.deliveries(peer(1)),
            [
                ANNOUNCE,
                CERTIFICATE,
                Delivery::Ordered,
                Delivery::Ordered,
                ANNOUNCE,
                CERTIFICATE,
            ]
        );
    });
}

/// Requests share one budget, so many peers cannot multiply a node's egress.
#[test_traced]
fn requests_share_a_budget_across_peers() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        for id in 1..=3 {
            rig.connect(peer(id));
        }
        context.sleep(Duration::from_millis(1)).await;
        rig.publish(5);
        for id in 1..=3 {
            say(&rig, peer(id), wire::Message::Get { after: round(4) }).await;
        }
        wait_until(&context, || rig.relayed(peer(3)).len() == 2).await;

        for id in 1..=2 {
            assert_eq!(
                heard(&mut rig, peer(id)),
                [
                    wire::Message::Announce(round(5)),
                    wire::Message::Finalization(rig.certificate(5)),
                ]
            );
        }
        assert_eq!(
            heard(&mut rig, peer(3)),
            [wire::Message::Announce(round(5)), wire::Message::Choke]
        );
        assert_eq!(metric(&context, "gossip_requests_answered_total"), 2);
        assert_eq!(metric(&context, "gossip_requests_refused_total"), 1);
    });
}

/// A node that was not asked for a while has two answers saved up, and no
/// more. It earns the next ones half a second apart, and each goes to the
/// peer that has waited longest.
#[test_traced]
fn node_saves_up_two_answers_and_earns_one_every_half_second() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        for id in 1..=4 {
            rig.connect(peer(id));
        }
        context.sleep(Duration::from_secs(10)).await;
        rig.publish(5);
        let get = wire::Message::Get { after: round(4) };
        let answered =
            |context: &deterministic::Context| metric(context, "gossip_requests_answered_total");
        let refused =
            |context: &deterministic::Context| metric(context, "gossip_requests_refused_total");

        for id in 1..=3 {
            say(&rig, peer(id), get.clone()).await;
        }
        wait_until(&context, || rig.relayed(peer(3)).len() == 2).await;
        assert_eq!((answered(&context), refused(&context)), (2, 1));

        // Nothing is earned yet.
        context.sleep(Duration::from_millis(250)).await;
        say(&rig, peer(4), get.clone()).await;
        wait_until(&context, || rig.relayed(peer(4)).len() == 2).await;
        assert_eq!((answered(&context), refused(&context)), (2, 2));

        // The first answer earned goes to the peer refused first.
        context.sleep(Duration::from_millis(300)).await;
        say(&rig, peer(4), get.clone()).await;
        say(&rig, peer(3), get.clone()).await;
        wait_until(&context, || rig.relayed(peer(3)).len() == 3).await;
        assert_eq!((answered(&context), refused(&context)), (3, 3));

        context.sleep(Duration::from_millis(550)).await;
        say(&rig, peer(4), get).await;
        wait_until(&context, || rig.relayed(peer(4)).len() == 4).await;
        assert_eq!((answered(&context), refused(&context)), (4, 3));

        assert_eq!(
            heard(&mut rig, peer(3)),
            [
                wire::Message::Announce(round(5)),
                wire::Message::Choke,
                wire::Message::Finalization(rig.certificate(5)),
            ]
        );
        assert_eq!(
            heard(&mut rig, peer(4)),
            [
                wire::Message::Announce(round(5)),
                wire::Message::Choke,
                wire::Message::Choke,
                wire::Message::Finalization(rig.certificate(5)),
            ]
        );
    });
}

/// A request that nothing newer can answer is refused, not left open.
#[test_case(None)]
#[test_case(Some(5))]
fn request_without_a_newer_certificate_is_refused(published: Option<u64>) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));
        if let Some(view) = published {
            // The peer already claims the round, so it is not announced to.
            say(&rig, peer(1), wire::Message::Get { after: round(view) }).await;
            wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
            rig.publish(view);
            context.sleep(Duration::from_millis(1)).await;
        }

        say(&rig, peer(1), wire::Message::Get { after: round(5) }).await;
        let expected = published.map_or(1, |_| 3);
        wait_until(&context, || rig.relayed(peer(1)).len() == expected).await;

        assert_eq!(heard(&mut rig, peer(1)).last(), Some(&wire::Message::Choke));
        assert_eq!(metric(&context, "gossip_requests_answered_total"), 0);
    });
}

/// A validator asks for nothing, so a certificate ends the connection before
/// any verification. Announcements are ignored.
#[test_traced]
fn validator_ends_the_connection_of_a_peer_that_sends_a_certificate() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start_with(&mut context, UNLIMITED_VERIFY_RATE, false);
        rig.connect(peer(1));
        rig.connect(peer(2));

        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        say(&rig, peer(1), wire::Message::Choke).await;
        say(
            &rig,
            peer(2),
            wire::Message::Finalization(rig.certificate(5)),
        )
        .await;
        wait_until(&context, || !rig.peer_control.disconnected().is_empty()).await;

        assert_eq!(rig.peer_control.disconnected(), [peer(2)]);
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.sink.requests().is_empty());
        assert!(rig.relayed(peer(1)).is_empty());
    });
}

/// A follower grafts the first peer that announces a round it lacks, and no
/// other.
#[test_traced]
fn first_newer_announcement_is_grafted() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));
        rig.connect(peer(2));

        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        say(&rig, peer(2), wire::Message::Announce(round(5))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        context.sleep(Duration::from_millis(10)).await;

        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);
        assert!(rig.relayed(peer(2)).is_empty());
        assert_eq!(metric(&context, "gossip_grafts_total"), 1);
    });
}

/// A certificate nobody asked for ends the connection before any verification.
/// The peer's reputation is left alone.
#[test_traced]
fn unsolicited_certificate_ends_the_connection() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));

        say(
            &rig,
            peer(1),
            wire::Message::Finalization(rig.certificate(5)),
        )
        .await;
        wait_until(&context, || !rig.peer_control.disconnected().is_empty()).await;

        assert_eq!(rig.peer_control.disconnected(), [peer(1)]);
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.sink.requests().is_empty());
        assert_eq!(metric(&context, "gossip_unsolicited_total"), 1);
        assert_eq!(delivery_counts(&context, "push"), (0, 0));
    });
}

/// Lifecycle events can overtake a requested certificate still in the frame queue.
#[test_traced]
fn queued_certificate_never_belongs_to_a_reconnected_peer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        let source = peer(1);
        rig.connect(source);
        say(&rig, source, wire::Message::Announce(round(5))).await;
        wait_until(&context, || {
            heard(&mut rig, source) == [wire::Message::Graft]
        })
        .await;

        // Queue all three events without yielding to the actor.
        let old = wire::encode(&wire::Message::Finalization(rig.certificate(5)));
        rig.frames
            .try_send(Frame::new(rig.session(source), old))
            .unwrap();
        rig.disconnect(source);
        rig.connect(source);

        // A fresh frame behind the stale one proves the actor processed both.
        rig.sink.answer(Ok(()));
        say(&rig, source, wire::Message::Announce(round(6))).await;
        wait_until(&context, || metric(&context, "gossip_grafts_total") == 2).await;
        say(
            &rig,
            source,
            wire::Message::Finalization(rig.certificate(6)),
        )
        .await;
        wait_until(&context, || {
            metric(&context, "gossip_latest_verified_view") == 6
        })
        .await;
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.peer_control.disconnected().is_empty());
        assert_eq!(rig.sink.requests(), [round(6)]);
        assert_eq!(
            metric(&context, "gossip_dropped_disconnected_peer_total"),
            1
        );
    });
}

/// A round the driver verified another way must not look like a working push
/// path. Only a push the driver verified counts for the parent.
#[test_traced]
fn only_verified_pushes_are_attributed_to_the_parent() {
    let config =
        deterministic::Config::default().with_start_time(UNIX_EPOCH + Duration::from_secs(10));
    deterministic::Runner::new(config).start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));
        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        wait_until(&context, || metric(&context, "gossip_parent_present") == 1).await;
        assert_eq!(metric(&context, "gossip_peers"), 1);

        rig.sink.answer(Err(CertificateError::Stale));
        say(
            &rig,
            peer(1),
            wire::Message::Finalization(rig.certificate(5)),
        )
        .await;
        wait_until(&context, || {
            metric(&context, "gossip_dropped_stale_total") == 1
        })
        .await;
        assert_eq!(delivery_counts(&context, "push"), (1, 0));
        assert_eq!(
            metric(&context, "gossip_parent_last_verified_timestamp_seconds"),
            0
        );
        assert_eq!(
            metric(&context, "gossip_announcement_to_verified_seconds_count"),
            0
        );

        rig.sink.answer(Ok(()));
        say(
            &rig,
            peer(1),
            wire::Message::Finalization(rig.certificate(6)),
        )
        .await;
        wait_until(&context, || metric(&context, "gossip_settled_total") == 1).await;
        assert_eq!(delivery_counts(&context, "push"), (2, 1));
        assert_eq!(
            metric(&context, "gossip_parent_last_verified_timestamp_seconds"),
            10
        );
        // A push without a prior announcement is not a zero-latency sample.
        assert_eq!(
            metric(&context, "gossip_announcement_to_verified_seconds_count"),
            0
        );
        rig.disconnect(peer(1));
        wait_until(&context, || metric(&context, "gossip_peers") == 0).await;
        assert_eq!(metric(&context, "gossip_parent_present"), 0);
        assert_eq!(
            metric(&context, "gossip_parent_last_verified_timestamp_seconds"),
            0
        );
    });
}

#[test_traced]
fn verification_from_a_previous_graft_does_not_refresh_the_new_parent() {
    let config =
        deterministic::Config::default().with_start_time(UNIX_EPOCH + Duration::from_secs(10));
    deterministic::Runner::new(config).start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));
        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        wait_until(&context, || metric(&context, "gossip_parent_present") == 1).await;
        say(
            &rig,
            peer(1),
            wire::Message::Finalization(rig.certificate(5)),
        )
        .await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;
        rig.disconnect(peer(1));
        rig.connect(peer(1));
        say(&rig, peer(1), wire::Message::Announce(round(6))).await;
        wait_until(&context, || metric(&context, "gossip_grafts_total") == 2).await;
        rig.sink.release(Ok(()));
        wait_until(&context, || metric(&context, "gossip_settled_total") == 1).await;
        assert_eq!(metric(&context, "gossip_latest_verified_view"), 5);
        assert_eq!(metric(&context, "gossip_parent_present"), 1);
        assert_eq!(
            metric(&context, "gossip_parent_last_verified_timestamp_seconds"),
            0
        );
    });
}

/// The original sender remains accountable, but disconnect the replacement
/// only if it independently sent the same bad certificate.
#[test_case(false)]
#[test_case(true)]
fn invalid_judgement_after_reconnect(resent: bool) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        let source = peer(1);
        let bad = wire::Message::Finalization(rig.certificate(5));
        rig.connect(source);
        say(&rig, source, wire::Message::Announce(round(5))).await;
        wait_until(&context, || metric(&context, "gossip_grafts_total") == 1).await;
        say(&rig, source, bad.clone()).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;

        rig.disconnect(source);
        rig.connect(source);
        say(&rig, source, wire::Message::Announce(round(5))).await;
        wait_until(&context, || metric(&context, "gossip_grafts_total") == 2).await;
        if resent {
            say(&rig, source, bad).await;
            wait_until(&context, || metric(&context, "gossip_slots") == 1).await;
        }

        rig.sink.release(Err(CertificateError::Invalid));
        wait_until(&context, || !rig.peer_control.penalized().is_empty()).await;
        assert_eq!(rig.peer_control.penalized(), [source]);
        assert_eq!(
            rig.peer_control.disconnected(),
            if resent { vec![source] } else { vec![] }
        );
        assert_eq!(rig.sink.requests(), [round(5)]);
    });
}

/// A certificate that arrives in time needs no request.
#[test_traced]
fn certificate_in_time_is_not_requested() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));

        say(&rig, peer(2), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(200)).await;
        rig.sink.answer(Ok(()));
        say(
            &rig,
            peer(1),
            wire::Message::Finalization(rig.certificate(6)),
        )
        .await;
        context.sleep(Duration::from_secs(1)).await;

        assert_eq!(rig.sink.requests(), [round(5), round(6)]);
        assert!(rig.relayed(peer(2)).is_empty());
        assert_eq!(metric(&context, "gossip_rescues_total"), 0);
    });
}

/// A certificate that trails its announcement is requested from the announcer,
/// and the parent is kept.
#[test_traced]
fn late_certificate_is_requested_from_the_announcer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));

        say(&rig, peer(2), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(290)).await;
        assert!(rig.relayed(peer(2)).is_empty());
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [wire::Message::Get { after: round(5) }]
        );

        context.sleep(Duration::from_millis(50)).await;
        rig.sink.answer(Ok(()));
        say(
            &rig,
            peer(2),
            wire::Message::Finalization(rig.certificate(6)),
        )
        .await;
        wait_until(&context, || metric(&context, "gossip_settled_total") == 2).await;
        assert_eq!(delivery_counts(&context, "get"), (1, 1));
        assert_eq!(
            metric(&context, "gossip_announcement_to_verified_seconds_count"),
            2
        );
        assert_eq!(
            metric(
                &context,
                r#"gossip_announcement_to_verified_seconds_bucket{le="0.3"}"#
            ),
            1
        );

        assert_eq!(rig.sink.requests(), [round(5), round(6)]);
        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);
        assert!(rig.peer_control.disconnected().is_empty());
        assert_eq!(metric(&context, "gossip_rescues_total"), 1);
    });
}

/// A peer that leaves a request unanswered is not asked again, so that two
/// answers never wait for it together. A peer that refuses is asked again.
#[test_case(false => 4)]
#[test_case(true => 1)]
fn unanswered_request_is_not_repeated(silent: bool) -> usize {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));

        for view in 6..=9 {
            say(&rig, peer(2), wire::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            if !silent {
                say(&rig, peer(2), wire::Message::Choke).await;
            }
            context.sleep(Duration::from_secs(1)).await;
        }

        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.peer_control.disconnected().is_empty());
        assert_eq!(
            metric(&context, "gossip_requests_unanswered_total"),
            i64::from(silent),
        );
        requests_to(&mut rig, peer(2))
    })
}

/// The answer to an overdue request is still accepted, and the peer is asked
/// again once it arrived.
#[test_traced]
fn late_answer_lets_the_peer_be_asked_again() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));

        say(&rig, peer(2), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(1400)).await;
        say(&rig, peer(2), wire::Message::Announce(round(7))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [wire::Message::Get { after: round(5) }]
        );
        assert_eq!(metric(&context, "gossip_requests_unanswered_total"), 1);

        rig.sink.answer(Ok(()));
        say(
            &rig,
            peer(2),
            wire::Message::Finalization(rig.certificate(7)),
        )
        .await;
        wait_until(&context, || metric(&context, "gossip_settled_total") == 2).await;
        assert_eq!(delivery_counts(&context, "get"), (1, 1));

        say(&rig, peer(2), wire::Message::Announce(round(8))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [
                wire::Message::Get { after: round(5) },
                wire::Message::Get { after: round(7) }
            ]
        );
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// A peer that was grafted before its answer was due, and then neither
/// answers nor pushes, is pruned as a parent that announces.
#[test_traced]
fn silent_parent_is_still_pruned_for_announcing() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));

        say(&rig, peer(2), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(400)).await;
        rig.disconnect(peer(1));
        wait_until(&context, || metric(&context, "gossip_parent_present") == 0).await;
        say(&rig, peer(2), wire::Message::Announce(round(7))).await;
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [wire::Message::Get { after: round(5) }, wire::Message::Graft]
        );
        assert_eq!(metric(&context, "gossip_requests_unanswered_total"), 1);

        // The graft is a second old, and the peer has four to push.
        say(&rig, peer(2), wire::Message::Announce(round(8))).await;
        context.sleep(Duration::from_millis(3_100)).await;
        assert_eq!(heard(&mut rig, peer(2)).last(), Some(&wire::Message::Prune));

        context.sleep(Duration::from_secs(4)).await;
        assert_eq!(rig.peer_control.disconnected(), [peer(2)]);
        assert!(rig.peer_control.penalized().is_empty());
    });
}

/// A parent that another peer was faster than in 8 of the last 32 rounds is
/// replaced by the peer that delivered first, but not before it was kept for
/// 30 seconds.
#[test_traced]
fn slow_parent_is_replaced_by_the_first_announcer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));
        rig.sink.always(Ok(()));

        // Eight rescues in 16 seconds are enough to replace the parent but
        // come too early.
        for view in 6..=13 {
            say(&rig, peer(2), wire::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            say(
                &rig,
                peer(2),
                wire::Message::Finalization(rig.certificate(view)),
            )
            .await;
            context.sleep(Duration::from_millis(1600)).await;
            // Read the request so the peer's queue does not fill.
            assert_eq!(
                heard(&mut rig, peer(2)).last(),
                Some(&wire::Message::Get {
                    after: round(view - 1)
                })
            );
        }
        assert_eq!(metric(&context, "gossip_rescues_total"), 8);
        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);

        context.sleep(Duration::from_secs(14)).await;
        say(&rig, peer(2), wire::Message::Announce(round(14))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);
        say(
            &rig,
            peer(2),
            wire::Message::Finalization(rig.certificate(14)),
        )
        .await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        context.sleep(Duration::from_millis(1)).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        let to_replacement = heard(&mut rig, peer(2));
        assert_eq!(
            to_replacement[to_replacement.len() - 2..],
            [
                wire::Message::Get { after: round(13) },
                wire::Message::Graft,
            ]
        );
        assert_eq!(metric(&context, "gossip_parent_changes_total"), 1);

        // The old parent confirms and stays connected.
        say(&rig, peer(1), wire::Message::Choke).await;
        context.sleep(Duration::from_secs(3)).await;
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// A parent that has delivered nothing is not kept for 30 seconds. It is
/// replaced once another peer delivered three rounds, whichever round it
/// announced to be grafted.
#[test_case(5 ; "announced a round that exists")]
#[test_case(u64::MAX ; "announced a round far ahead")]
fn parent_that_never_delivers_is_replaced_after_three_rounds(announced: u64) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Ok(()));
        rig.connect(peer(1));
        rig.connect(peer(2));
        say(&rig, peer(1), wire::Message::Announce(round(announced))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        for view in 5..=7 {
            assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);
            say(&rig, peer(2), wire::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            say(
                &rig,
                peer(2),
                wire::Message::Finalization(rig.certificate(view)),
            )
            .await;
            context.sleep(Duration::from_millis(100)).await;
        }

        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        assert_eq!(heard(&mut rig, peer(2)).last(), Some(&wire::Message::Graft));
        assert_eq!(metric(&context, "gossip_parent_changes_total"), 1);
    });
}

/// A peer that refuses a graft is asked for single certificates until it may
/// be grafted again, and another peer becomes the parent.
#[test_traced]
fn refused_graft_falls_back_to_requests() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));
        rig.connect(peer(2));

        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        say(&rig, peer(1), wire::Message::Choke).await;
        say(&rig, peer(1), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Get { after: round(0) },]
        );

        say(&rig, peer(2), wire::Message::Announce(round(7))).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(2)), [wire::Message::Graft]);

        // Ten seconds after the refusal the peer may be grafted again.
        say(&rig, peer(2), wire::Message::Choke).await;
        context.sleep(Duration::from_secs(10)).await;
        assert_eq!(metric(&context, "gossip_parent_present"), 0);
        say(&rig, peer(1), wire::Message::Choke).await;
        say(&rig, peer(1), wire::Message::Announce(round(8))).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 3).await;
        assert_eq!(heard(&mut rig, peer(1)).last(), Some(&wire::Message::Graft));
    });
}

/// A parent that announces a round does not push it. It is pruned, and if it
/// does not confirm, the two sides disagree and the connection is closed.
#[test_traced]
fn parent_that_announces_instead_of_pushing_is_pruned() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;

        say(&rig, peer(1), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        assert_eq!(metric(&context, "gossip_parent_present"), 0);
        assert!(rig.peer_control.disconnected().is_empty());

        context.sleep(Duration::from_secs(4)).await;
        wait_until(&context, || !rig.peer_control.disconnected().is_empty()).await;
        assert_eq!(rig.peer_control.disconnected(), [peer(1)]);
        assert!(rig.peer_control.penalized().is_empty());
    });
}

/// A parent announces the rounds it publishes before the graft reaches it, and
/// its first certificate takes a round trip to arrive. Over a slow link that
/// is longer than the 300 ms an announcer has, and the parent is kept. Once
/// it has pushed, the graft does not explain an announcement any more.
#[test_traced]
fn parent_that_announced_before_the_graft_reached_it_is_kept() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;

        context.sleep(Duration::from_millis(500)).await;
        say(&rig, peer(1), wire::Message::Announce(round(2))).await;
        // 3.8 seconds after the graft.
        context.sleep(Duration::from_millis(3_300)).await;
        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);

        rig.sink.answer(Ok(()));
        push(&rig, peer(1), 2).await;
        wait_until(&context, || rig.sink.requests().last() == Some(&round(2))).await;
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);
        assert_eq!(metric(&context, "gossip_parent_present"), 1);

        say(&rig, peer(1), wire::Message::Announce(round(3))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// A parent that announces and has pushed nothing four seconds after the
/// graft is pruned.
#[test_traced]
fn parent_that_never_pushes_is_pruned_four_seconds_after_the_graft() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        graft(&context, &mut rig, peer(1)).await;

        context.sleep(Duration::from_millis(500)).await;
        say(&rig, peer(1), wire::Message::Announce(round(2))).await;
        context.sleep(Duration::from_millis(3_300)).await;
        say(&rig, peer(1), wire::Message::Announce(round(3))).await;
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);

        context.sleep(Duration::from_millis(100)).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        assert_eq!(metric(&context, "gossip_parent_present"), 0);
    });
}

/// While a certificate waits for the scheme of its epoch, later ones would wait
/// too. The follower stops receiving them until the epoch boundary is processed.
#[test_traced]
fn quarantine_stops_the_flow_of_certificates() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));
        rig.connect(peer(2));
        say(&rig, peer(1), wire::Message::Announce(round(11))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        say(
            &rig,
            peer(1),
            wire::Message::Finalization(rig.certificate(11)),
        )
        .await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        say(&rig, peer(1), wire::Message::Choke).await;

        say(&rig, peer(2), wire::Message::Announce(round(12))).await;
        context.sleep(Duration::from_secs(1)).await;
        assert!(rig.relayed(peer(2)).is_empty());
        assert!(rig.peer_control.disconnected().is_empty());

        rig.sink.answer(Ok(()));
        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.sink.requests().len() == 2).await;
        say(&rig, peer(2), wire::Message::Announce(round(13))).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(2)), [wire::Message::Graft]);
    });
}

/// While a certificate waits for its epoch the follower sets aside what its
/// peers announce and drops the requests that are due. Once the wait is over
/// it follows up the rounds its peers hold, because no later round may be
/// announced: the first peer becomes its parent and the others are asked.
#[test_case(false ; "announced during the wait")]
#[test_case(true ; "announced before the wait")]
fn rounds_set_aside_while_awaiting_an_epoch_are_followed_up(before: bool) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));
        rig.connect(peer(2));
        rig.connect(peer(3));
        say(&rig, peer(1), wire::Message::Announce(round(11))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        if before {
            // The request for it is due after the wait has begun.
            say(&rig, peer(2), wire::Message::Announce(round(12))).await;
            say(&rig, peer(3), wire::Message::Announce(round(12))).await;
        }

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        push(&rig, peer(1), 11).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        // The chain stops at the next round. The pruned peer announces it.
        say(&rig, peer(1), wire::Message::Choke).await;
        say(&rig, peer(1), wire::Message::Announce(round(12))).await;
        if !before {
            say(&rig, peer(2), wire::Message::Announce(round(12))).await;
            say(&rig, peer(3), wire::Message::Announce(round(12))).await;
        }
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!(rig.relayed(peer(1)).len(), 2);
        assert!(rig.relayed(peer(2)).is_empty());
        assert!(rig.relayed(peer(3)).is_empty());

        rig.sink.answer(Ok(()));
        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.relayed(peer(1)).len() == 3).await;
        assert_eq!(rig.sink.requests(), vec![round(11), round(11)]);
        assert_eq!(heard(&mut rig, peer(1)).last(), Some(&wire::Message::Graft));
        assert!(rig.relayed(peer(2)).is_empty());

        // The new parent does not deliver, so another peer is asked.
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [wire::Message::Get { after: round(11) }]
        );

        rig.sink.answer(Ok(()));
        push(&rig, peer(2), 12).await;
        wait_until(&context, || {
            metric(&context, "gossip_latest_verified_view") == 12
        })
        .await;
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// A peer whose certificate fails verification is penalized and is no longer
/// asked for certificates.
#[test_traced]
fn invalid_certificate_ends_the_connection() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1));
        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        rig.sink.answer(Err(CertificateError::Invalid));
        say(
            &rig,
            peer(1),
            wire::Message::Finalization(rig.certificate(5)),
        )
        .await;
        wait_until(&context, || !rig.peer_control.disconnected().is_empty()).await;

        assert_eq!(rig.peer_control.penalized(), [peer(1)]);
        assert_eq!(rig.peer_control.disconnected(), [peer(1)]);
    });
}

/// The actor reads only the round of a certificate. Certificates of every
/// scheme and size reach the driver and the next peers byte for byte.
#[test_matrix([wire::Scheme::Bls12381Threshold], [64, 1024])]
#[test_matrix([wire::Scheme::MlDsa65], [64, 1024, 256 * 1024])]
fn certificate_of_any_scheme_is_judged_and_relayed_unchanged(scheme: wire::Scheme, len: usize) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        let certificate = opaque(scheme, 5, len);
        rig.connect(peer(1));
        rig.connect(peer(2));

        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        say(&rig, peer(2), wire::Message::Graft).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        rig.sink.answer(Ok(()));
        say(
            &rig,
            peer(1),
            wire::Message::Finalization(certificate.clone()),
        )
        .await;
        wait_until(&context, || !rig.sink.requests().is_empty()).await;
        assert_eq!(rig.sink.judged(), std::slice::from_ref(&certificate));

        // Marshal stored the certificate and its block.
        rig.marshal.insert(Height::new(5), certificate.clone());
        let _ = rig
            .mailbox
            .report(Update::Tip(round(5), Height::new(5), Digest(B256::ZERO)));
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        context.sleep(Duration::from_millis(1)).await;

        assert_eq!(
            heard(&mut rig, peer(2)),
            [wire::Message::Finalization(certificate.clone())]
        );
        // The parent already holds the round.
        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);
    });
}

/// Only the announcer or a verified certificate ends the wait for a round. A
/// forged certificate for that round from the parent does not, so the
/// announcer is still asked.
#[test_traced]
fn forged_certificate_does_not_cancel_a_request() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));

        say(&rig, peer(2), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(100)).await;
        rig.sink.answer(Err(CertificateError::Invalid));
        let forged = opaque(wire::Scheme::Bls12381Threshold, 6, 200);
        say(&rig, peer(1), wire::Message::Finalization(forged)).await;
        wait_until(&context, || rig.peer_control.penalized() == [peer(1)]).await;
        assert_eq!(delivery_counts(&context, "push"), (2, 1));
        assert_eq!(
            metric(&context, "gossip_announcement_to_verified_seconds_count"),
            1
        );
        assert!(rig.relayed(peer(2)).is_empty());

        context.sleep(Duration::from_millis(200)).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [wire::Message::Get { after: round(5) }]
        );
        assert_eq!(metric(&context, "gossip_rescues_total"), 1);
    });
}

/// A node with no room answers a request and then refuses a graft from the same
/// peer. Both answers are queued, in that order, which is the order the peer
/// counts them in.
#[test_traced]
fn full_node_queues_its_answer_before_its_refusal() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        for id in 1..=9 {
            rig.connect(peer(id));
        }
        for id in 1..=8 {
            say(&rig, peer(id), wire::Message::Graft).await;
        }
        wait_until(&context, || metric(&context, "gossip_pushing") == 8).await;
        rig.publish(5);
        wait_until(&context, || !rig.relayed(peer(9)).is_empty()).await;

        say(&rig, peer(9), wire::Message::Get { after: round(4) }).await;
        say(&rig, peer(9), wire::Message::Graft).await;
        wait_until(&context, || rig.relayed(peer(9)).len() == 3).await;

        assert_eq!(
            heard(&mut rig, peer(9)),
            [
                wire::Message::Announce(round(5)),
                wire::Message::Finalization(rig.certificate(5)),
                wire::Message::Choke,
            ]
        );
    });
}

/// A follower with a request and a graft on the way to one peer takes the
/// certificate for the answer and the `Choke` for the refusal. The peer stays
/// connected and is asked again.
#[test_traced]
fn answer_and_refusal_of_one_peer_are_told_apart() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Ok(()));
        rig.connect(peer(1));

        // A refused graft, so that the peer is asked for single certificates.
        // It leaves the first request open until just before it may be
        // grafted again.
        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        say(&rig, peer(1), wire::Message::Choke).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        context.sleep(Duration::from_millis(9_800)).await;
        say(&rig, peer(1), wire::Message::Choke).await;
        // The request leaves 300 ms later, just after the peer may be grafted again.
        say(&rig, peer(1), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(310)).await;
        say(&rig, peer(1), wire::Message::Announce(round(7))).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 4).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [
                wire::Message::Graft,
                wire::Message::Get { after: round(0) },
                wire::Message::Get { after: round(0) },
                wire::Message::Graft,
            ]
        );
        assert_eq!(rig.deliveries(peer(1)), [Delivery::Ordered; 4]);

        say(
            &rig,
            peer(1),
            wire::Message::Finalization(rig.certificate(7)),
        )
        .await;
        say(&rig, peer(1), wire::Message::Choke).await;
        wait_until(&context, || rig.sink.requests() == [round(7)]).await;

        // The peer refused the graft, so it announces and is asked.
        say(&rig, peer(1), wire::Message::Announce(round(8))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(
            heard(&mut rig, peer(1)).last(),
            Some(&wire::Message::Get { after: round(7) })
        );
        context.sleep(Duration::from_secs(3)).await;
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// The answers are shared between the peers that ask. Two peers that ask for
/// every round as soon as it exists do not keep a third from being answered.
#[test_traced]
fn peers_that_ask_most_do_not_take_every_answer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        for id in 1..=3 {
            rig.connect(peer(id));
        }

        // 18 rounds in 9 seconds.
        for view in 5..=22 {
            rig.publish(view);
            context.sleep(Duration::from_millis(10)).await;
            for id in 1..=2 {
                say(&rig, peer(id), wire::Message::Get { after: round(0) }).await;
            }
            context.sleep(Duration::from_millis(240)).await;
            say(
                &rig,
                peer(3),
                wire::Message::Get {
                    after: round(view - 1),
                },
            )
            .await;
            context.sleep(Duration::from_millis(250)).await;
            // Read the answers so the peers' queues do not fill.
            for id in 1..=3 {
                let _ = rig.relayed(peer(id));
            }
        }

        let answers = |rig: &mut Rig, id| {
            heard(rig, peer(id))
                .iter()
                .filter(|message| matches!(message, wire::Message::Finalization(_)))
                .count()
        };
        let answered = [1, 2, 3].map(|id| answers(&mut rig, id));
        // Three peers share two answers a second, so each is answered about
        // every 1.5 seconds.
        assert!(
            answered.iter().all(|answers| (5..=6).contains(answers)),
            "answers per peer: {answered:?}",
        );
    });
}

/// A certificate for a round the driver already passed is not checked. Its
/// round is final, but its sender has shown nothing, so it earns no credit
/// against a parent that never delivers.
#[test_traced]
fn certificate_the_driver_did_not_check_earns_no_credit() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Err(CertificateError::Stale));
        rig.connect(peer(1));
        rig.connect(peer(2));
        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        for view in 5..=10 {
            say(&rig, peer(2), wire::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            say(
                &rig,
                peer(2),
                wire::Message::Finalization(rig.certificate(view)),
            )
            .await;
            context.sleep(Duration::from_millis(100)).await;
            // Read the request so the peer's queue does not fill.
            let _ = heard(&mut rig, peer(2));
        }

        assert_eq!(heard(&mut rig, peer(1)), [wire::Message::Graft]);
        assert_eq!(metric(&context, "gossip_parent_changes_total"), 0);
        assert_eq!(metric(&context, "gossip_latest_verified_view"), 10);
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// A parent pruned for announcing instead of pushing is not grafted again for
/// ten seconds, whether it confirms the prune or reconnects. Until then it is
/// asked for single certificates: for the round it announced as the parent,
/// unless it reconnected, and for the next round it announces. It refuses
/// 100 ms after each request and is asked again a second later.
#[test_case(false => 10 ; "confirms the prune")]
#[test_case(true => 9 ; "reconnects")]
fn pruned_parent_is_not_grafted_again_for_ten_seconds(reconnects: bool) -> usize {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;

        say(&rig, peer(1), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );

        if reconnects {
            rig.disconnect(peer(1));
            rig.connect(peer(1));
        } else {
            say(&rig, peer(1), wire::Message::Choke).await;
        }
        say(&rig, peer(1), wire::Message::Announce(round(7))).await;

        // The peer refuses every request for ten seconds.
        let mut refused = 0;
        for _ in 0..100 {
            context.sleep(Duration::from_millis(100)).await;
            if requests_to(&mut rig, peer(1)) > refused {
                say(&rig, peer(1), wire::Message::Choke).await;
                refused += 1;
            }
        }
        assert_eq!(metric(&context, "gossip_grafts_total"), 1);
        assert_eq!(metric(&context, "gossip_parent_present"), 0);

        say(&rig, peer(1), wire::Message::Announce(round(8))).await;
        wait_until(&context, || {
            heard(&mut rig, peer(1)).last() == Some(&wire::Message::Graft)
        })
        .await;
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.peer_control.disconnected().is_empty());
        refused
    })
}

/// Two peers announce a round that the parent does not deliver. The first is
/// asked for it. The second is asked 300 ms later if the first refuses, and
/// not at all if the first delivers.
#[test_case(false => 1 ; "the first refuses")]
#[test_case(true => 0 ; "the first delivers")]
fn second_announcer_is_asked_if_the_first_does_not_deliver(delivers: bool) -> usize {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Ok(()));
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));
        rig.connect(peer(3));

        say(&rig, peer(2), wire::Message::Announce(round(6))).await;
        say(&rig, peer(3), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [wire::Message::Get { after: round(5) }]
        );
        assert!(rig.relayed(peer(3)).is_empty());

        if delivers {
            push(&rig, peer(2), 6).await;
        } else {
            say(&rig, peer(2), wire::Message::Choke).await;
        }
        context.sleep(Duration::from_millis(290)).await;
        assert!(rig.relayed(peer(3)).is_empty());
        context.sleep(Duration::from_millis(100)).await;

        assert_eq!(requests_to(&mut rig, peer(2)), 1);
        requests_to(&mut rig, peer(3))
    })
}

/// A peer that has not answered its last request cannot be asked again. What
/// it announces meanwhile does not keep another announcer from being asked.
#[test_traced]
fn peer_that_cannot_be_asked_does_not_hold_up_another_announcer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(3));
        ask(&context, &mut rig, peer(2), 6).await;

        say(&rig, peer(2), wire::Message::Announce(round(7))).await;
        say(&rig, peer(3), wire::Message::Announce(round(7))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || !rig.relayed(peer(3)).is_empty()).await;

        assert_eq!(
            heard(&mut rig, peer(3)),
            [wire::Message::Get { after: round(5) }]
        );
        assert_eq!(requests_to(&mut rig, peer(2)), 1);
    });
}

/// Of two peers that announced at the same time, the one whose last request
/// brought no certificate is asked second, whichever announced first.
#[test_traced]
fn peer_that_delivered_nothing_is_asked_after_the_others() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(3));
        ask(&context, &mut rig, peer(2), 100).await;

        say(&rig, peer(2), wire::Message::Choke).await;
        say(&rig, peer(2), wire::Message::Announce(round(101))).await;
        say(&rig, peer(3), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || !rig.relayed(peer(3)).is_empty()).await;
        assert_eq!(
            heard(&mut rig, peer(3)),
            [wire::Message::Get { after: round(5) }]
        );
        assert_eq!(requests_to(&mut rig, peer(2)), 1);

        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || requests_to(&mut rig, peer(2)) == 2).await;
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// A parent that never delivers is replaced once another peer delivered three
/// rounds, also while a third peer announces ten rounds a second, ahead of
/// everyone, and refuses every request for them.
#[test_traced]
fn refusing_announcer_does_not_shield_a_parent_that_never_delivers() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Ok(()));
        for id in 1..=3 {
            rig.connect(peer(id));
        }
        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        let (mut refused, mut answered, mut view) = (0, 0, 5);
        // Three seconds. Without the refuser the parent is replaced after 1.4.
        for step in 0..30 {
            say(&rig, peer(2), wire::Message::Announce(round(1_000 + step))).await;
            // The honest peer has a new round every 500 ms.
            if step % 5 == 0 {
                view += 1;
                say(&rig, peer(3), wire::Message::Announce(round(view))).await;
            }
            context.sleep(Duration::from_millis(100)).await;

            if requests_to(&mut rig, peer(2)) > refused {
                say(&rig, peer(2), wire::Message::Choke).await;
                refused += 1;
            }
            if requests_to(&mut rig, peer(3)) > answered {
                push(&rig, peer(3), view).await;
                answered += 1;
            }
            if heard(&mut rig, peer(1)).len() == 2 {
                break;
            }
        }

        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Prune]
        );
        assert_eq!(heard(&mut rig, peer(3)).last(), Some(&wire::Message::Graft));
        assert_eq!(answered, 3);
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// A parent that was pruned and does not confirm is disconnected. The
/// disconnect names the session the prune was sent on. A connection the peer
/// opened meanwhile stays up, also when the actor learns of it only after the
/// time to confirm has passed.
#[test_traced]
fn unconfirmed_prune_closes_the_session_it_was_sent_on() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        let pruned = rig.session(peer(1));

        say(&rig, peer(1), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || {
            heard(&mut rig, peer(1)).last() == Some(&wire::Message::Prune)
        })
        .await;

        // The actor is busy while the peer connects again and the time to
        // confirm the prune passes.
        let release = rig.marshal.hold();
        rig.tip(6);
        context.sleep(Duration::from_millis(10)).await;
        rig.disconnect(peer(1));
        rig.connect(peer(1));
        let replacement = rig.session(peer(1));
        assert_ne!(replacement, pruned);
        context.sleep(Duration::from_secs(4)).await;
        drop(release);

        wait_until(&context, || !rig.peer_control.closed().is_empty()).await;
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(rig.peer_control.closed(), [pruned]);
        assert_eq!(metric(&context, "gossip_peers"), 1);
        assert!(rig.peer_control.penalized().is_empty());
    });
}

/// A peer that refuses a graft is asked for the certificate it announced. No
/// later round has to be announced for that.
#[test_traced]
fn refused_graft_is_followed_by_a_request() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Ok(()));
        rig.connect(peer(1));

        say(&rig, peer(1), wire::Message::Announce(round(5))).await;
        wait_until(&context, || {
            heard(&mut rig, peer(1)) == [wire::Message::Graft]
        })
        .await;
        say(&rig, peer(1), wire::Message::Choke).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [wire::Message::Graft, wire::Message::Get { after: round(0) }]
        );

        push(&rig, peer(1), 5).await;
        wait_until(&context, || rig.sink.requests() == [round(5)]).await;
        context.sleep(Duration::from_secs(3)).await;
        assert_eq!(requests_to(&mut rig, peer(1)), 1);
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

/// A peer that refuses a request is asked again a second later, for as long
/// as it holds a round this node lacks. No later round has to be announced
/// for that.
#[test_case(false => 3 ; "until it answers")]
#[test_case(true => 1 ; "until the round is verified another way")]
fn refused_request_is_repeated(verified_meanwhile: bool) -> usize {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Ok(()));
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2));

        say(&rig, peer(2), wire::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || requests_to(&mut rig, peer(2)) == 1).await;
        say(&rig, peer(2), wire::Message::Choke).await;

        if verified_meanwhile {
            rig.tip(6);
        } else {
            context.sleep(Duration::from_millis(990)).await;
            assert_eq!(requests_to(&mut rig, peer(2)), 1);
            wait_until(&context, || requests_to(&mut rig, peer(2)) == 2).await;
            say(&rig, peer(2), wire::Message::Choke).await;
            context.sleep(Duration::from_secs(1)).await;
            wait_until(&context, || requests_to(&mut rig, peer(2)) == 3).await;
            push(&rig, peer(2), 6).await;
            wait_until(&context, || rig.sink.requests().last() == Some(&round(6))).await;
        }

        context.sleep(Duration::from_secs(5)).await;
        assert!(rig.peer_control.disconnected().is_empty());
        requests_to(&mut rig, peer(2))
    })
}

/// When more peers are due an answer than the limit allows, the answers go to
/// the requests that arrive first. The last answer the node has is kept for
/// the peer that was refused for longest, so a peer whose requests always
/// arrive after those of four others is answered as often as they are.
#[test_traced]
fn peer_that_always_asks_last_is_answered_in_turn() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        for id in 1..=5 {
            rig.connect(peer(id));
        }

        // 20 rounds in 14 seconds.
        for view in 5..=24 {
            rig.publish(view);
            context.sleep(Duration::from_millis(10)).await;
            let get = wire::Message::Get {
                after: round(view - 1),
            };
            for id in 1..=4 {
                say(&rig, peer(id), get.clone()).await;
            }
            context.sleep(Duration::from_millis(100)).await;
            say(&rig, peer(5), get).await;
            context.sleep(Duration::from_millis(590)).await;
            // Read the answers so the peers' queues do not fill.
            for id in 1..=5 {
                let _ = rig.relayed(peer(id));
            }
        }

        let answers = |rig: &mut Rig, id| {
            heard(rig, peer(id))
                .iter()
                .filter(|message| matches!(message, wire::Message::Finalization(_)))
                .count()
        };
        let answered = [1, 2, 3, 4, 5].map(|id| answers(&mut rig, id));
        assert_eq!(answered, [5; 5]);
    });
}

/// A peer on a slow link asks again long after it was refused: a second after
/// the refusal reaches it, which is three seconds after its last request when
/// the round trip takes two. It keeps its place among the peers that wait and
/// is answered in its turn, while six others ask for every round.
#[test_traced]
fn peer_that_asks_every_three_seconds_is_answered_in_turn() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        for id in 1..=7 {
            rig.connect(peer(id));
        }

        // 48 rounds in 24 seconds.
        for view in 5..=52 {
            rig.publish(view);
            context.sleep(Duration::from_millis(10)).await;
            let get = wire::Message::Get {
                after: round(view - 1),
            };
            for id in 1..=6 {
                say(&rig, peer(id), get.clone()).await;
            }
            context.sleep(Duration::from_millis(100)).await;
            if view % 6 == 0 {
                say(&rig, peer(7), get).await;
            }
            context.sleep(Duration::from_millis(390)).await;
            // Read the answers so the peers' queues do not fill.
            for id in 1..=7 {
                let _ = rig.relayed(peer(id));
            }
        }

        let answers = |rig: &mut Rig, id| {
            heard(rig, peer(id))
                .iter()
                .filter(|message| matches!(message, wire::Message::Finalization(_)))
                .count()
        };
        let answered = [1, 2, 3, 4, 5, 6, 7].map(|id| answers(&mut rig, id));
        // It asked eight times.
        assert!(answered[6] >= 3, "answers per peer: {answered:?}");
        // The answer kept for it was not taken from the others: seven peers
        // share two answers a second, so each is answered every 3.5 seconds.
        assert!(
            answered[..6].iter().all(|answers| *answers >= 6),
            "answers per peer: {answered:?}",
        );
    });
}

//! Standalone gossip actor tests.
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
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_consensus::{
    Reporter as _,
    marshal::Update,
    types::{Epoch, Epocher as _, FixedEpocher, Height, Round, View},
};
use commonware_macros::test_traced;
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic};
use commonware_utils::{Acknowledgement as _, acknowledgement::Exact};
use parking_lot::Mutex;
use tempo_node::gossip::{
    self, Delivery, Frame, PeerControl, PeerEvent, Session, TransportSender,
    wire::{self, Version, v1, v2},
};
use test_case::{test_case, test_matrix};
use tokio::sync::{mpsc, oneshot};

use super::{
    Certificate, CertificateError, CertificateMailbox, Marshal,
    actor::{ANNOUNCE, CERTIFICATE},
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
}

impl StubMarshal {
    fn insert(&self, height: Height, certificate: wire::Certificate) {
        self.finalizations.lock().insert(height.get(), certificate);
    }
}

impl Marshal for StubMarshal {
    async fn get_finalization(&self, height: Height) -> Option<wire::Certificate> {
        self.finalizations.lock().get(&height.get()).cloned()
    }
}

#[derive(Clone, Default)]
struct StubPeerControl {
    penalized: Arc<Mutex<Vec<B512>>>,
    disconnected: Arc<Mutex<Vec<B512>>>,
}

impl StubPeerControl {
    fn penalized(&self) -> Vec<B512> {
        self.penalized.lock().clone()
    }

    fn disconnected(&self) -> Vec<B512> {
        self.disconnected.lock().clone()
    }
}

impl PeerControl for StubPeerControl {
    fn penalize(&self, peer: B512) {
        self.penalized.lock().push(peer);
    }

    fn disconnect(&self, peer: B512) {
        self.disconnected.lock().push(peer);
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
    fn connect(&mut self, peer: B512, version: Version) {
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
            .send(PeerEvent::Up(session, version))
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

    /// Builds a `tempo/1` frame carrying a real certificate over a synthetic block.
    fn frame(&self, view: u64) -> Bytes {
        v1::encode(&self.certificate(view)).expect("tempo/1 carries threshold certificates")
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

fn start_with_verify_rate(context: &mut deterministic::Context, verify_rate: u32) -> Rig {
    start_with(
        context,
        NonZeroU32::new(verify_rate).expect("test rate is non-zero"),
        true,
    )
}

fn start_with(context: &mut deterministic::Context, verify_rate: NonZeroU32, ingest: bool) -> Rig {
    let fixture = dkg_fixture(context, Epoch::zero());

    let (control_tx, control_rx) = mpsc::unbounded_channel();
    let (frames_tx, frames_rx) = mpsc::channel(64);
    let routes = Arc::new(Mutex::new(
        HashMap::<Session, mpsc::Sender<SentFrame>>::new(),
    ));
    let sender = TransportSender::new({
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
    });
    let transport = gossip::TransportHandle {
        control: control_rx,
        frames: frames_rx,
        sender,
    };

    let sink = StubSink::new();
    let marshal = StubMarshal::default();
    let peer_control = StubPeerControl::default();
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

/// Peers negotiate only the protocol version. The envelope and certificate
/// layout must therefore stay readable for the lifetime of `tempo/1`.
#[test]
fn full_frame_layout_is_frozen() {
    let frame = alloy_primitives::hex::decode(
        "000001000000000000000000000000000000000000000000000000000000000000000001893a6fba4f0630edd4f1f610258f9b3a1e1fbf9c1abefaea77a62bfd27b0dea1d448c4b4b992fa094bf96c8789b49cfa8565f0bc98152e274fd6d0e3b85955736432cdca1a52201ff244bf69a65b566ffbcf642a53a23e66b4d9bd6819dd95cc",
    )
    .expect("golden frame is valid hex");
    let certificate =
        v1::decode(&frame.clone().into()).expect("golden finalization frame still decodes");
    let finalization = Certificate::decode(commonware_codec::Copying(certificate.finalization()))
        .expect("golden finalization still decodes");

    assert_eq!(finalization.round(), round(1));
    assert_eq!(
        v1::encode(&wire::Certificate::new(
            wire::Scheme::Bls12381Threshold,
            &finalization,
        ))
        .expect("tempo/1 carries threshold certificates")
        .as_ref(),
        frame.as_slice(),
    );
}

/// The actor must verify a claimed round before it can trust it. A peer may
/// claim a very high round, but that must not block certificates from other peers.
#[test_traced]
fn scheduling_is_fair_across_peers() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Err(CertificateError::Invalid));
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        // One peer claims a much higher round than the other.
        let liar = rig.frame(1_000_000);
        let honest = rig.frame(5);
        rig.send(peer(1), liar).await;
        rig.send(peer(2), honest).await;

        wait_until(&context, || rig.sink.requests().len() >= 2).await;

        let mut requested = rig.sink.requests();
        requested.sort_unstable();
        assert_eq!(requested, [round(5), round(1_000_000)]);
    });
}

/// Rate-limit misses and attacker-controlled slot churn must not move later
/// arrivals ahead of a peer that is already waiting for verification.
#[test_traced]
fn rate_limited_churn_preserves_admission_order() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start_with_verify_rate(&mut context, 1);
        rig.sink.always(Err(CertificateError::Invalid));
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);
        rig.connect(peer(3), Version::V1);

        // Spend the initial burst so the remaining slots accumulate behind the
        // same rate-limit deadline.
        rig.send(peer(3), rig.frame(1)).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;

        rig.send(peer(1), rig.frame(10)).await;
        wait_until(&context, || metric(&context, "gossip_slots") == 1).await;
        rig.send(peer(2), rig.frame(20)).await;
        wait_until(&context, || metric(&context, "gossip_slots") == 2).await;

        rig.send(peer(1), rig.frame(11)).await;
        context.sleep(Duration::from_millis(10)).await;

        for view in 21..=23 {
            rig.disconnect(peer(2));
            wait_until(&context, || metric(&context, "gossip_slots") == 1).await;
            rig.connect(peer(2), Version::V1);
            rig.send(peer(2), rig.frame(view)).await;
            wait_until(&context, || metric(&context, "gossip_slots") == 2).await;
        }

        assert_eq!(rig.sink.requests(), vec![round(1)]);
        assert_eq!(
            metric(&context, "gossip_shed_total"),
            1,
            "frames do not retry dispatch before the budget wakeup",
        );

        context.sleep(Duration::from_secs(2)).await;
        wait_until(&context, || rig.sink.requests().len() >= 2).await;
        assert_eq!(rig.sink.requests()[1], round(11));
    });
}

/// A terminal outcome applies to the exact frame bytes and settles every copy.
/// A key based on the block would let a forged certificate suppress a valid
/// certificate for the same block.
#[test_traced]
fn terminal_outcome_settles_frame_for_every_peer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        // Hold the first judgment open so both peers retain the same frame in
        // their own slots.
        let shared = rig.frame(7);
        rig.send(peer(1), shared.clone()).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;
        rig.send(peer(2), shared).await;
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

/// A live peer can only advance its claimed round. Replaying the same round or
/// an older one does not consume another driver judgment.
#[test_traced]
fn inbound_rounds_are_strictly_increasing_per_peer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Err(CertificateError::Invalid));
        rig.connect(peer(1), Version::V1);

        rig.send(peer(1), rig.frame(10)).await;
        wait_until(&context, || rig.peer_control.penalized().len() == 1).await;
        rig.send(peer(1), rig.frame(10)).await;
        rig.send(peer(1), rig.frame(9)).await;
        wait_until(&context, || {
            metric(&context, "gossip_dropped_replay_total") == 2
        })
        .await;

        assert_eq!(rig.sink.requests(), vec![round(10)]);

        rig.send(peer(1), rig.frame(11)).await;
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
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        rig.sink.answer(Ok(()));

        let frame = rig.frame(9);
        rig.send(peer(1), frame).await;
        wait_until(&context, || !rig.sink.requests().is_empty()).await;
        context.sleep(Duration::from_millis(10)).await;

        assert!(rig.relayed(peer(1)).is_empty());
        assert!(rig.relayed(peer(2)).is_empty());
    });
}

/// Frames received after the transport reports its logical peer down are ignored.
#[test_traced]
fn disconnected_peer_is_ignored() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.sink.always(Err(CertificateError::Invalid));
        rig.connect(peer(1), Version::V1);
        rig.disconnect(peer(1));

        let disconnected = rig.frame(3);
        rig.send(peer(1), disconnected).await;
        context.sleep(Duration::from_millis(30)).await;
        assert!(
            rig.sink.requests().is_empty(),
            "a frame from the disconnected peer is ignored",
        );

        rig.connect(peer(1), Version::V1);
        let current = rig.frame(4);
        rig.send(peer(1), current).await;
        wait_until(&context, || !rig.sink.requests().is_empty()).await;
    });
}

/// Quarantine is sticky until marshal processes the required boundary. Time
/// and replacement offers cannot cause another verification or peer penalty.
#[test_traced]
fn certificate_awaiting_scheme_is_held_without_retrying() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        rig.sink.always(Err(CertificateError::Invalid));

        let frame = rig.frame(11);
        rig.send(peer(1), frame).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.send(peer(1), rig.frame(12)).await;
        rig.send(peer(1), rig.frame(13)).await;
        wait_until(&context, || {
            metric(&context, "gossip_dropped_locked_replacement_total") == 2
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
        rig.connect(peer(1), Version::V1);

        rig.send(peer(1), rig.frame(11)).await;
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
        rig.connect(peer(1), Version::V1);

        let first = rig.frame(21);
        rig.send(peer(1), first).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;

        let second = rig.frame(22);
        rig.send(peer(1), second).await;
        wait_until(&context, || rig.peer_control.penalized().len() == 2).await;

        assert_eq!(rig.peer_control.penalized().len(), 2);
    });
}

/// A malformed frame never reaches the driver, and its sender is penalized.
#[test_traced]
fn malformed_frames_are_penalized_without_reaching_the_driver() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);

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
        rig.connect(peer(1), Version::V1);
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        rig.send(peer(1), rig.frame(11)).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.send(peer(1), Bytes::from_static(&[0x00, 0xff])).await;
        wait_until(&context, || !rig.peer_control.penalized().is_empty()).await;

        assert_eq!(rig.sink.requests(), vec![round(11)]);
        assert_eq!(metric(&context, "gossip_quarantined"), 1);
    });
}

/// Once judgment begins, a higher-round offer cannot replace the attributed
/// frame or become a second verification request.
#[test_traced]
fn higher_round_cannot_replace_a_slot_being_judged() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        // Hold the judgment open while the peer offers a replacement.
        let verified = rig.frame(70);
        let replacement = rig.frame(71);
        rig.send(peer(1), verified.clone()).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;
        rig.send(peer(1), replacement.clone()).await;
        wait_until(&context, || {
            metric(&context, "gossip_dropped_locked_replacement_total") == 1
        })
        .await;

        rig.sink.release(Ok(()));

        context.sleep(Duration::from_millis(10)).await;
        assert!(rig.relayed(peer(2)).is_empty());
        assert_eq!(rig.sink.requests(), vec![round(70)]);
    });
}

/// A rate-limited slot has not consumed verification work, so the peer may
/// still replace it with a more useful certificate.
#[test_traced]
fn higher_round_replaces_a_ready_slot() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start_with_verify_rate(&mut context, 1);
        rig.sink.always(Err(CertificateError::Invalid));
        rig.connect(peer(1), Version::V1);

        rig.send(peer(1), rig.frame(90)).await;
        wait_until(&context, || rig.peer_control.penalized().len() == 1).await;

        rig.send(peer(1), rig.frame(91)).await;
        context.sleep(Duration::from_millis(100)).await;
        rig.send(peer(1), rig.frame(92)).await;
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
        rig.connect(peer(1), Version::V1);
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        rig.send(peer(1), rig.frame(11)).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.tip(11);
        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || metric(&context, "gossip_quarantined") == 0).await;

        assert_eq!(rig.sink.requests(), vec![round(11)]);
        assert!(rig.peer_control.penalized().is_empty());
    });
}

/// A relevant boundary releases a live certificate through the
/// normal admission path. A durable marshal tip can publish and prune it while
/// its judgment is pending.
#[test_traced]
fn durable_tip_supersedes_pending_quarantine_retry() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        let frame = rig.frame(11);
        rig.send(peer(1), frame.clone()).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.sink.requests().len() == 2).await;
        rig.tip(11);
        rig.sink.release(Ok(()));

        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(rig.relayed(peer(2)), vec![frame]);
        assert!(rig.relayed(peer(1)).is_empty());
        assert_eq!(metric(&context, "gossip_latest_verified_view"), 11);
        assert!(rig.peer_control.penalized().is_empty());
        assert_eq!(metric(&context, "gossip_quarantined"), 0);
    });
}

/// Progress from the first useful retry settles lower quarantines before their
/// boundaries are processed, avoiding retrospective verification work.
#[test_traced]
fn successful_retry_prunes_lower_quarantines() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(5),
        }));
        rig.send(peer(1), rig.frame(9)).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        rig.send(peer(2), rig.frame(10)).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 2).await;

        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.sink.requests().len() == 3).await;
        rig.sink.release(Ok(()));
        wait_until(&context, || metric(&context, "gossip_quarantined") == 0).await;

        rig.exit_epoch(Epoch::new(4));
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.sink.requests(), vec![round(9), round(10), round(10)],);
    });
}

/// If a live retry fails the newly installed scheme, only the source of that
/// retry is penalized. Other quarantined peers are not reverified for blame.
#[test_traced]
fn failed_retry_penalizes_only_its_source() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        rig.send(peer(1), rig.frame(10)).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(5),
        }));
        rig.send(peer(2), rig.frame(20)).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 2).await;

        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.sink.requests().len() == 3).await;
        rig.sink.release(Err(CertificateError::Invalid));
        wait_until(&context, || !rig.peer_control.penalized().is_empty()).await;

        assert_eq!(rig.peer_control.penalized(), vec![peer(1)]);
        assert_eq!(metric(&context, "gossip_quarantined"), 1);
        assert_eq!(rig.sink.requests().len(), 3);
    });
}

/// Quarantine belongs to a live logical connection. Disconnect drops it, and
/// reconnecting the same peer starts with an empty slot.
#[test_traced]
fn disconnect_discards_quarantine() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        let frame = rig.frame(11);
        rig.send(peer(1), frame.clone()).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.disconnect(peer(1));
        wait_until(&context, || metric(&context, "gossip_quarantined") == 0).await;
        rig.exit_epoch(Epoch::new(3));
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.sink.requests().len(), 1);

        rig.connect(peer(1), Version::V1);
        rig.sink.answer(Err(CertificateError::Invalid));
        rig.send(peer(1), frame).await;
        wait_until(&context, || rig.sink.requests().len() == 2).await;
    });
}

/// Released quarantines re-enter the same global rate limiter as fresh
/// candidates; processing a boundary cannot trigger a verification burst.
#[test_traced]
fn released_quarantines_share_the_global_verify_limit() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start_with_verify_rate(&mut context, 1);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));

        rig.send(peer(1), rig.frame(11)).await;
        rig.send(peer(2), rig.frame(12)).await;
        context.sleep(Duration::from_secs(2)).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 2).await;
        assert_eq!(rig.sink.requests().len(), 2);

        rig.sink.always(Err(CertificateError::Invalid));
        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.sink.requests().len() == 3).await;
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(
            rig.sink.requests().len(),
            3,
            "only one retry used the burst"
        );

        context.sleep(Duration::from_secs(2)).await;
        assert_eq!(rig.sink.requests().len(), 4);
    });
}

/// A quarantine has already consumed a turn. When it becomes ready again, it
/// must wait behind a slot that remained ready while the scheme was unavailable.
#[test_traced]
fn released_quarantine_rejoins_behind_ready_slot() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start_with_verify_rate(&mut context, 1);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);
        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        rig.sink.always(Err(CertificateError::Invalid));

        rig.send(peer(1), rig.frame(10)).await;
        wait_until(&context, || metric(&context, "gossip_quarantined") == 1).await;

        rig.send(peer(2), rig.frame(20)).await;
        wait_until(&context, || metric(&context, "gossip_slots") == 2).await;
        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || metric(&context, "gossip_quarantined") == 0).await;

        assert_eq!(rig.sink.requests(), vec![round(10)]);

        context.sleep(Duration::from_secs(2)).await;
        wait_until(&context, || rig.sink.requests().len() >= 2).await;
        assert_eq!(rig.sink.requests()[1], round(20));
    });
}

/// A rate-limited candidate stays in its slot. The actor must schedule its own
/// wakeup because no other message is guaranteed to arrive.
#[test_traced]
fn shed_candidate_is_retried_when_budget_replenishes() {
    deterministic::Runner::default().start(|mut context| async move {
        // One judgement per second, and the first frame consumes the burst.
        let mut rig = start_with_verify_rate(&mut context, 1);
        rig.sink.always(Err(CertificateError::Invalid));
        rig.connect(peer(1), Version::V1);

        let first = rig.frame(90);
        rig.send(peer(1), first).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;

        // The second is rate limited, and no new message wakes the loop.
        let second = rig.frame(91);
        rig.send(peer(1), second).await;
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

/// A settled certificate is propagated once marshal reports its durable tip.
#[test_traced]
fn settled_certificate_is_published_after_tip() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        rig.sink.answer(Ok(()));

        let frame = rig.frame(50);
        rig.send(peer(1), frame.clone()).await;
        wait_until(&context, || !rig.sink.requests().is_empty()).await;
        assert!(rig.relayed(peer(2)).is_empty());

        rig.publish(50);
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(rig.relayed(peer(2)), vec![frame]);
        assert!(rig.relayed(peer(1)).is_empty());
    });
}

/// Local publication must not wait behind unauthenticated traffic. Sending the
/// same frame on both paths shows the order: publication records it before the
/// peer copy can consume verification work.
#[test_traced]
fn local_publication_takes_priority_over_peer_traffic() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);
        context.sleep(Duration::from_millis(1)).await;

        let frame = rig.frame(51);
        rig.frames
            .try_send(Frame::new(rig.session(peer(1)), frame.clone()))
            .expect("frame queue has capacity");
        rig.publish(51);

        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert!(
            rig.sink.requests().is_empty(),
            "the peer copy must not get ahead of local publication",
        );
    });
}

/// A settled peer certificate waits for durable publication, which still skips
/// a peer that claimed a newer round.
#[test_traced]
fn durable_publication_skips_peer_with_newer_claim() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        rig.sink.answer(Ok(()));
        let claimed = rig.frame(63);
        rig.send(peer(1), claimed).await;

        wait_until(&context, || !rig.sink.requests().is_empty()).await;
        context.sleep(Duration::from_millis(10)).await;
        assert!(
            rig.relayed(peer(2)).is_empty(),
            "a settled frame must wait for durable publication",
        );

        let published = rig.frame(62);
        rig.publish(62);
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(rig.relayed(peer(2)), vec![published]);
        assert!(
            rig.relayed(peer(1)).is_empty(),
            "the source peer already claimed a newer round",
        );
    });
}

/// A stored certificate is offered to each peer that has not claimed the same
/// round or a later one.
#[test_traced]
fn publishing_an_unseen_frame_reaches_every_peer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);
        rig.connect(peer(2), Version::V1);

        let frame = rig.frame(60);
        rig.publish(60);

        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(rig.relayed(peer(1)), vec![frame.clone()]);
        assert_eq!(rig.relayed(peer(2)), vec![frame]);
    });
}

/// A publication remains useful after its first send. A peer that connects
/// later receives the newest certificate with a locally stored block.
#[test_traced]
fn new_peer_receives_latest_publication() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);

        rig.publish(63);
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        let latest = rig.frame(64);
        rig.publish(64);
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;

        rig.connect(peer(2), Version::V1);
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(rig.relayed(peer(2)), vec![latest]);
    });
}

/// A full outbound queue does not mark the peer as having seen a publication.
/// Publishing the same stored certificate again retries that peer.
#[test_traced]
fn failed_publication_can_be_retried() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);

        for view in 1..=8 {
            rig.publish(view);
        }
        let latest = rig.frame(9);
        rig.publish(9);

        context.sleep(Duration::from_millis(20)).await;
        assert_eq!(rig.relayed(peer(1)).len(), 8, "the queue filled");

        rig.publish(9);
        wait_until(&context, || rig.relayed(peer(1)).len() == 9).await;
        assert_eq!(rig.relayed(peer(1)).last(), Some(&latest));
    });
}

/// Sends a `tempo/2` message as `peer`.
async fn say(rig: &Rig, peer: B512, message: v2::Message) {
    rig.send(peer, v2::encode(&message)).await;
}

/// Returns every `tempo/2` message sent to a peer so far.
fn heard(rig: &mut Rig, peer: B512) -> Vec<v2::Message> {
    rig.relayed(peer)
        .iter()
        .map(|frame| v2::decode(frame).expect("the actor sends valid frames"))
        .collect()
}

/// A certificate of any scheme and size. Stub services judge it, so its
/// signatures are filler.
fn opaque(scheme: wire::Scheme, view: u64, len: usize) -> wire::Certificate {
    let mut frame = vec![0x01, scheme as u8];
    frame.extend(round(view).encode());
    frame.resize(len, 0xaa);
    let v2::Message::Finalization(certificate) = v2::decode(&frame.into()).unwrap() else {
        panic!("frame is a finalization");
    };
    certificate
}

/// Connects a `tempo/2` peer, has it announce `view`, and delivers the
/// certificate once the follower has grafted it.
async fn adopt_parent(context: &deterministic::Context, rig: &mut Rig, parent: B512, view: u64) {
    rig.connect(parent, Version::V2);
    say(rig, parent, v2::Message::Announce(round(view))).await;
    wait_until(context, || heard(rig, parent) == [v2::Message::Graft]).await;
    rig.sink.answer(Ok(()));
    say(
        rig,
        parent,
        v2::Message::Finalization(rig.certificate(view)),
    )
    .await;
    wait_until(context, || rig.sink.requests().last() == Some(&round(view))).await;
}

/// A peer that did not graft learns the round and nothing else.
#[test_traced]
fn publication_is_announced_to_peers_that_did_not_graft() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V2);

        rig.publish(5);
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        rig.publish(6);
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [
                v2::Message::Announce(round(5)),
                v2::Message::Announce(round(6)),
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
        rig.connect(peer(1), Version::V2);
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        say(&rig, peer(1), v2::Message::Graft).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        rig.publish(6);
        wait_until(&context, || rig.relayed(peer(1)).len() == 3).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [
                v2::Message::Announce(round(5)),
                v2::Message::Finalization(rig.certificate(5)),
                v2::Message::Finalization(rig.certificate(6)),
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
        rig.connect(peer(1), Version::V2);

        say(&rig, peer(1), v2::Message::Graft).await;
        say(&rig, peer(1), v2::Message::Prune).await;
        // The peer is no longer pushed to, so it was already told.
        say(&rig, peer(1), v2::Message::Prune).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        rig.publish(5);
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [v2::Message::Choke, v2::Message::Announce(round(5))]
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
            rig.connect(peer(id), Version::V2);
        }
        for id in 1..=8 {
            say(&rig, peer(id), v2::Message::Graft).await;
        }
        wait_until(&context, || metric(&context, "gossip_pushing") == 8).await;

        say(&rig, peer(9), v2::Message::Graft).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(9)), [v2::Message::Choke]);
        assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Choke]);
        assert_eq!(metric(&context, "gossip_pushing"), 7);

        // The freed place goes to whoever asks next.
        say(&rig, peer(10), v2::Message::Graft).await;
        wait_until(&context, || metric(&context, "gossip_pushing") == 8).await;
        assert!(rig.relayed(peer(10)).is_empty());

        // A second refusal within the 30 seconds frees nothing.
        say(&rig, peer(11), v2::Message::Graft).await;
        wait_until(&context, || !rig.relayed(peer(11)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(11)), [v2::Message::Choke]);
        assert!(rig.relayed(peer(2)).is_empty());
        assert_eq!(metric(&context, "gossip_pushing"), 8);

        context.sleep(Duration::from_secs(30)).await;
        say(&rig, peer(11), v2::Message::Graft).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(2)), [v2::Message::Choke]);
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
        rig.connect(peer(1), Version::V2);

        say(&rig, peer(1), v2::Message::Get { after: round(4) }).await;
        say(&rig, peer(1), v2::Message::Get { after: round(4) }).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 3).await;
        context.sleep(Duration::from_secs(1)).await;
        // The peer was sent this certificate.
        say(&rig, peer(1), v2::Message::Get { after: round(4) }).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 4).await;
        rig.publish(6);
        wait_until(&context, || rig.relayed(peer(1)).len() == 5).await;
        say(&rig, peer(1), v2::Message::Get { after: round(4) }).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 6).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [
                v2::Message::Announce(round(5)),
                v2::Message::Finalization(rig.certificate(5)),
                v2::Message::Choke,
                v2::Message::Choke,
                v2::Message::Announce(round(6)),
                v2::Message::Finalization(rig.certificate(6)),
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
            rig.connect(peer(id), Version::V2);
        }
        context.sleep(Duration::from_millis(1)).await;
        rig.publish(5);
        for id in 1..=3 {
            say(&rig, peer(id), v2::Message::Get { after: round(4) }).await;
        }
        wait_until(&context, || rig.relayed(peer(3)).len() == 2).await;

        for id in 1..=2 {
            assert_eq!(
                heard(&mut rig, peer(id)),
                [
                    v2::Message::Announce(round(5)),
                    v2::Message::Finalization(rig.certificate(5)),
                ]
            );
        }
        assert_eq!(
            heard(&mut rig, peer(3)),
            [v2::Message::Announce(round(5)), v2::Message::Choke]
        );
        assert_eq!(metric(&context, "gossip_requests_answered_total"), 2);
        assert_eq!(metric(&context, "gossip_requests_refused_total"), 1);
    });
}

/// A request that nothing newer can answer is refused, not left open.
#[test_case(None)]
#[test_case(Some(5))]
fn request_without_a_newer_certificate_is_refused(published: Option<u64>) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V2);
        if let Some(view) = published {
            // The peer already claims the round, so it is not announced to.
            say(&rig, peer(1), v2::Message::Get { after: round(view) }).await;
            wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
            rig.publish(view);
            context.sleep(Duration::from_millis(1)).await;
        }

        say(&rig, peer(1), v2::Message::Get { after: round(5) }).await;
        let expected = published.map_or(1, |_| 3);
        wait_until(&context, || rig.relayed(peer(1)).len() == expected).await;

        assert_eq!(heard(&mut rig, peer(1)).last(), Some(&v2::Message::Choke));
        assert_eq!(metric(&context, "gossip_requests_answered_total"), 0);
    });
}

/// A validator asks for nothing, so a `tempo/2` certificate ends the
/// connection before any verification. Announcements are ignored.
#[test_traced]
fn validator_ends_the_connection_of_a_peer_that_sends_a_certificate() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start_with(&mut context, UNLIMITED_VERIFY_RATE, false);
        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V2);

        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        say(&rig, peer(1), v2::Message::Choke).await;
        say(&rig, peer(2), v2::Message::Finalization(rig.certificate(5))).await;
        wait_until(&context, || !rig.peer_control.disconnected().is_empty()).await;

        assert_eq!(rig.peer_control.disconnected(), [peer(2)]);
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.sink.requests().is_empty());
        assert!(rig.relayed(peer(1)).is_empty());
    });
}

/// The requests of `tempo/2` do not exist in `tempo/1`.
#[test_traced]
fn tempo_1_peer_cannot_send_requests() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V1);

        say(&rig, peer(1), v2::Message::Graft).await;
        wait_until(&context, || !rig.peer_control.penalized().is_empty()).await;

        assert_eq!(rig.peer_control.penalized(), [peer(1)]);
        assert_eq!(metric(&context, "gossip_pushing"), 0);
    });
}

/// A follower grafts the first peer that announces a round it lacks, and no
/// other.
#[test_traced]
fn first_newer_announcement_is_grafted() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V2);

        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        say(&rig, peer(2), v2::Message::Announce(round(5))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        context.sleep(Duration::from_millis(10)).await;

        assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Graft]);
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
        rig.connect(peer(1), Version::V2);

        say(&rig, peer(1), v2::Message::Finalization(rig.certificate(5))).await;
        wait_until(&context, || !rig.peer_control.disconnected().is_empty()).await;

        assert_eq!(rig.peer_control.disconnected(), [peer(1)]);
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.sink.requests().is_empty());
        assert_eq!(metric(&context, "gossip_unsolicited_total"), 1);
        assert_eq!(delivery_counts(&context, "v2_push"), (0, 0));
    });
}

/// Lifecycle events can overtake a requested certificate still in the frame queue.
#[test_case(Version::V1)]
#[test_case(Version::V2)]
fn queued_certificate_never_belongs_to_a_reconnected_peer(version: Version) {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        let source = peer(1);
        rig.connect(source, Version::V2);
        say(&rig, source, v2::Message::Announce(round(5))).await;
        wait_until(&context, || heard(&mut rig, source) == [v2::Message::Graft]).await;

        // Queue all three events without yielding to the actor.
        let old = v2::encode(&v2::Message::Finalization(rig.certificate(5)));
        rig.frames
            .try_send(Frame::new(rig.session(source), old))
            .unwrap();
        rig.disconnect(source);
        rig.connect(source, version);

        // A fresh frame behind the stale one proves the actor processed both.
        rig.sink.answer(Ok(()));
        match version {
            Version::V1 => rig.send(source, rig.frame(6)).await,
            Version::V2 => {
                say(&rig, source, v2::Message::Announce(round(6))).await;
                wait_until(&context, || metric(&context, "gossip_grafts_total") == 2).await;
                say(&rig, source, v2::Message::Finalization(rig.certificate(6))).await;
            }
        }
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

/// A healthy v1 fallback must not look like a working push path.
#[test_traced]
fn mixed_versions_attribute_only_verified_deliveries_to_their_source() {
    let config =
        deterministic::Config::default().with_start_time(UNIX_EPOCH + Duration::from_secs(10));
    deterministic::Runner::new(config).start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V1);
        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        wait_until(&context, || metric(&context, "gossip_parent_present") == 1).await;
        assert_eq!(metric(&context, "gossip_peers_v1"), 1);
        assert_eq!(metric(&context, "gossip_peers_v2"), 1);

        rig.sink.answer(Ok(()));
        rig.send(peer(2), rig.frame(5)).await;
        wait_until(&context, || metric(&context, "gossip_settled_total") == 1).await;
        say(&rig, peer(1), v2::Message::Finalization(rig.certificate(5))).await;
        wait_until(&context, || {
            metric(&context, "gossip_dropped_stale_total") == 1
        })
        .await;
        assert_eq!(delivery_counts(&context, "v1"), (1, 1));
        assert_eq!(delivery_counts(&context, "v2_push"), (1, 0));
        assert_eq!(
            metric(&context, "gossip_parent_last_verified_timestamp_seconds"),
            0
        );
        assert_eq!(
            metric(&context, "gossip_announcement_to_verified_seconds_count"),
            1
        );

        rig.sink.answer(Ok(()));
        say(&rig, peer(1), v2::Message::Finalization(rig.certificate(6))).await;
        wait_until(&context, || metric(&context, "gossip_settled_total") == 2).await;
        assert_eq!(delivery_counts(&context, "v2_push"), (2, 1));
        assert_eq!(
            metric(&context, "gossip_parent_last_verified_timestamp_seconds"),
            10
        );
        // A push without a prior announcement is not a zero-latency sample.
        assert_eq!(
            metric(&context, "gossip_announcement_to_verified_seconds_count"),
            1
        );
        rig.disconnect(peer(1));
        wait_until(&context, || metric(&context, "gossip_peers_v2") == 0).await;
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
        rig.connect(peer(1), Version::V2);
        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        wait_until(&context, || metric(&context, "gossip_parent_present") == 1).await;
        say(&rig, peer(1), v2::Message::Finalization(rig.certificate(5))).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;
        rig.disconnect(peer(1));
        rig.connect(peer(1), Version::V2);
        say(&rig, peer(1), v2::Message::Announce(round(6))).await;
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
        let bad = v2::Message::Finalization(rig.certificate(5));
        rig.connect(source, Version::V2);
        say(&rig, source, v2::Message::Announce(round(5))).await;
        wait_until(&context, || metric(&context, "gossip_grafts_total") == 1).await;
        say(&rig, source, bad.clone()).await;
        wait_until(&context, || rig.sink.requests().len() == 1).await;

        rig.disconnect(source);
        rig.connect(source, Version::V2);
        say(&rig, source, v2::Message::Announce(round(5))).await;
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
        rig.connect(peer(2), Version::V2);

        say(&rig, peer(2), v2::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(200)).await;
        rig.sink.answer(Ok(()));
        say(&rig, peer(1), v2::Message::Finalization(rig.certificate(6))).await;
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
        rig.connect(peer(2), Version::V2);

        say(&rig, peer(2), v2::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(290)).await;
        assert!(rig.relayed(peer(2)).is_empty());
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [v2::Message::Get { after: round(5) }]
        );

        context.sleep(Duration::from_millis(50)).await;
        rig.sink.answer(Ok(()));
        say(&rig, peer(2), v2::Message::Finalization(rig.certificate(6))).await;
        wait_until(&context, || metric(&context, "gossip_settled_total") == 2).await;
        assert_eq!(delivery_counts(&context, "v2_get"), (1, 1));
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
        assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Graft]);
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
        rig.connect(peer(2), Version::V2);

        for view in 6..=9 {
            say(&rig, peer(2), v2::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            if !silent {
                say(&rig, peer(2), v2::Message::Choke).await;
            }
            context.sleep(Duration::from_secs(1)).await;
        }

        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.peer_control.disconnected().is_empty());
        assert_eq!(
            metric(&context, "gossip_requests_unanswered_total"),
            i64::from(silent),
        );
        heard(&mut rig, peer(2))
            .into_iter()
            .filter(|message| matches!(message, v2::Message::Get { .. }))
            .count()
    })
}

/// The answer to an overdue request is still accepted, and the peer is asked
/// again once it arrived.
#[test_traced]
fn late_answer_lets_the_peer_be_asked_again() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2), Version::V2);

        say(&rig, peer(2), v2::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(1400)).await;
        say(&rig, peer(2), v2::Message::Announce(round(7))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [v2::Message::Get { after: round(5) }]
        );
        assert_eq!(metric(&context, "gossip_requests_unanswered_total"), 1);

        rig.sink.answer(Ok(()));
        say(&rig, peer(2), v2::Message::Finalization(rig.certificate(7))).await;
        wait_until(&context, || metric(&context, "gossip_settled_total") == 2).await;
        assert_eq!(delivery_counts(&context, "v2_get"), (1, 1));

        say(&rig, peer(2), v2::Message::Announce(round(8))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [
                v2::Message::Get { after: round(5) },
                v2::Message::Get { after: round(7) }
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
        rig.connect(peer(2), Version::V2);

        say(&rig, peer(2), v2::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(400)).await;
        rig.disconnect(peer(1));
        wait_until(&context, || metric(&context, "gossip_parent_present") == 0).await;
        say(&rig, peer(2), v2::Message::Announce(round(7))).await;
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [v2::Message::Get { after: round(5) }, v2::Message::Graft]
        );
        assert_eq!(metric(&context, "gossip_requests_unanswered_total"), 1);

        say(&rig, peer(2), v2::Message::Announce(round(8))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(heard(&mut rig, peer(2)).last(), Some(&v2::Message::Prune));

        context.sleep(Duration::from_secs(2)).await;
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
        rig.connect(peer(2), Version::V2);
        rig.sink.always(Ok(()));

        // Eight rescues in 16 seconds are enough to replace the parent but
        // come too early.
        for view in 6..=13 {
            say(&rig, peer(2), v2::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            say(
                &rig,
                peer(2),
                v2::Message::Finalization(rig.certificate(view)),
            )
            .await;
            context.sleep(Duration::from_millis(1600)).await;
            // Read the request so the peer's queue does not fill.
            assert_eq!(
                heard(&mut rig, peer(2)).last(),
                Some(&v2::Message::Get {
                    after: round(view - 1)
                })
            );
        }
        assert_eq!(metric(&context, "gossip_rescues_total"), 8);
        assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Graft]);

        context.sleep(Duration::from_secs(14)).await;
        say(&rig, peer(2), v2::Message::Announce(round(14))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Graft]);
        say(
            &rig,
            peer(2),
            v2::Message::Finalization(rig.certificate(14)),
        )
        .await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        context.sleep(Duration::from_millis(1)).await;

        assert_eq!(
            heard(&mut rig, peer(1)),
            [v2::Message::Graft, v2::Message::Prune]
        );
        let to_replacement = heard(&mut rig, peer(2));
        assert_eq!(
            to_replacement[to_replacement.len() - 2..],
            [v2::Message::Get { after: round(13) }, v2::Message::Graft,]
        );
        assert_eq!(metric(&context, "gossip_parent_changes_total"), 1);

        // The old parent confirms and stays connected.
        say(&rig, peer(1), v2::Message::Choke).await;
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
        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V2);
        say(&rig, peer(1), v2::Message::Announce(round(announced))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        for view in 5..=7 {
            assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Graft]);
            say(&rig, peer(2), v2::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            say(
                &rig,
                peer(2),
                v2::Message::Finalization(rig.certificate(view)),
            )
            .await;
            context.sleep(Duration::from_millis(100)).await;
        }

        assert_eq!(
            heard(&mut rig, peer(1)),
            [v2::Message::Graft, v2::Message::Prune]
        );
        assert_eq!(heard(&mut rig, peer(2)).last(), Some(&v2::Message::Graft));
        assert_eq!(metric(&context, "gossip_parent_changes_total"), 1);
    });
}

/// A peer that refuses a graft is asked for single certificates until it may
/// be grafted again, and another peer becomes the parent.
#[test_traced]
fn refused_graft_falls_back_to_requests() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V2);

        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        say(&rig, peer(1), v2::Message::Choke).await;
        say(&rig, peer(1), v2::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [v2::Message::Graft, v2::Message::Get { after: round(0) },]
        );

        say(&rig, peer(2), v2::Message::Announce(round(7))).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(2)), [v2::Message::Graft]);

        // Ten seconds after the refusal the peer may be grafted again.
        say(&rig, peer(2), v2::Message::Choke).await;
        context.sleep(Duration::from_secs(10)).await;
        assert_eq!(metric(&context, "gossip_parent_present"), 0);
        say(&rig, peer(1), v2::Message::Choke).await;
        say(&rig, peer(1), v2::Message::Announce(round(8))).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 3).await;
        assert_eq!(heard(&mut rig, peer(1)).last(), Some(&v2::Message::Graft));
    });
}

/// A parent that announces a round does not push it. It is pruned, and if it
/// does not confirm, the two sides disagree and the connection is closed.
#[test_traced]
fn parent_that_announces_instead_of_pushing_is_pruned() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;

        say(&rig, peer(1), v2::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(300)).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [v2::Message::Graft, v2::Message::Prune]
        );
        assert_eq!(metric(&context, "gossip_parent_present"), 0);
        assert!(rig.peer_control.disconnected().is_empty());

        context.sleep(Duration::from_secs(2)).await;
        wait_until(&context, || !rig.peer_control.disconnected().is_empty()).await;
        assert_eq!(rig.peer_control.disconnected(), [peer(1)]);
        assert!(rig.peer_control.penalized().is_empty());
    });
}

/// While a certificate waits for the scheme of its epoch, later ones would wait
/// too. The follower stops receiving them until the epoch boundary is processed.
#[test_traced]
fn quarantine_stops_the_flow_of_certificates() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V2);
        say(&rig, peer(1), v2::Message::Announce(round(11))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        rig.sink.answer(Err(CertificateError::NeedsScheme {
            epoch: Epoch::new(4),
        }));
        say(
            &rig,
            peer(1),
            v2::Message::Finalization(rig.certificate(11)),
        )
        .await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 2).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [v2::Message::Graft, v2::Message::Prune]
        );
        say(&rig, peer(1), v2::Message::Choke).await;

        say(&rig, peer(2), v2::Message::Announce(round(12))).await;
        context.sleep(Duration::from_secs(1)).await;
        assert!(rig.relayed(peer(2)).is_empty());
        assert!(rig.peer_control.disconnected().is_empty());

        rig.sink.answer(Ok(()));
        rig.exit_epoch(Epoch::new(3));
        wait_until(&context, || rig.sink.requests().len() == 2).await;
        say(&rig, peer(2), v2::Message::Announce(round(13))).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(heard(&mut rig, peer(2)), [v2::Message::Graft]);
    });
}

/// A `tempo/2` peer whose certificate fails verification is penalized like
/// any other, and is no longer asked for certificates.
#[test_traced]
fn invalid_certificate_ends_the_connection_of_a_tempo_2_peer() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(1), Version::V2);
        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        rig.sink.answer(Err(CertificateError::Invalid));
        say(&rig, peer(1), v2::Message::Finalization(rig.certificate(5))).await;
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
        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V2);
        rig.connect(peer(3), Version::V1);

        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        say(&rig, peer(2), v2::Message::Graft).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;
        rig.sink.answer(Ok(()));
        say(
            &rig,
            peer(1),
            v2::Message::Finalization(certificate.clone()),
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
            [v2::Message::Finalization(certificate.clone())]
        );
        // The parent already holds the round.
        assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Graft]);
        // tempo/1 carries only the threshold scheme.
        let to_v1 = rig.relayed(peer(3));
        match scheme {
            wire::Scheme::Bls12381Threshold => {
                assert_eq!(to_v1, [v1::encode(&certificate).unwrap()])
            }
            wire::Scheme::MlDsa65 => assert!(to_v1.is_empty()),
        }
    });
}

/// A round is a claim until its certificate is verified. A forged `tempo/1`
/// certificate for a round far ahead costs its sender a penalty and changes
/// nothing else: a parent that never delivers is still replaced.
#[test_traced]
fn forged_round_does_not_keep_a_parent_that_never_delivers() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        rig.connect(peer(9), Version::V1);
        rig.sink.answer(Err(CertificateError::Invalid));
        rig.sink.always(Ok(()));
        let forged = v1::encode(&opaque(wire::Scheme::Bls12381Threshold, u64::MAX, 200)).unwrap();
        rig.send(peer(9), forged).await;
        wait_until(&context, || rig.peer_control.penalized() == [peer(9)]).await;
        rig.disconnect(peer(9));

        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V2);
        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        for view in 5..=7 {
            assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Graft]);
            say(&rig, peer(2), v2::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            say(
                &rig,
                peer(2),
                v2::Message::Finalization(rig.certificate(view)),
            )
            .await;
            context.sleep(Duration::from_millis(100)).await;
        }

        assert_eq!(
            heard(&mut rig, peer(1)),
            [v2::Message::Graft, v2::Message::Prune]
        );
        assert_eq!(heard(&mut rig, peer(2)).last(), Some(&v2::Message::Graft));
        assert_eq!(metric(&context, "gossip_parent_changes_total"), 1);
    });
}

/// Only the announcer or a verified certificate ends the wait for a round. A
/// forged `tempo/1` certificate for that round does not, so the announcer is
/// still asked.
#[test_traced]
fn forged_certificate_does_not_cancel_a_request() {
    deterministic::Runner::default().start(|mut context| async move {
        let mut rig = start(&mut context);
        adopt_parent(&context, &mut rig, peer(1), 5).await;
        rig.connect(peer(2), Version::V2);
        rig.connect(peer(9), Version::V1);

        say(&rig, peer(2), v2::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(100)).await;
        rig.sink.answer(Err(CertificateError::Invalid));
        let forged = v1::encode(&opaque(wire::Scheme::Bls12381Threshold, 6, 200)).unwrap();
        rig.send(peer(9), forged).await;
        wait_until(&context, || rig.peer_control.penalized() == [peer(9)]).await;
        assert_eq!(delivery_counts(&context, "v1"), (1, 0));
        assert_eq!(
            metric(&context, "gossip_announcement_to_verified_seconds_count"),
            1
        );
        assert!(rig.relayed(peer(2)).is_empty());

        context.sleep(Duration::from_millis(200)).await;
        wait_until(&context, || !rig.relayed(peer(2)).is_empty()).await;
        assert_eq!(
            heard(&mut rig, peer(2)),
            [v2::Message::Get { after: round(5) }]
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
            rig.connect(peer(id), Version::V2);
        }
        for id in 1..=8 {
            say(&rig, peer(id), v2::Message::Graft).await;
        }
        wait_until(&context, || metric(&context, "gossip_pushing") == 8).await;
        rig.publish(5);
        wait_until(&context, || !rig.relayed(peer(9)).is_empty()).await;

        say(&rig, peer(9), v2::Message::Get { after: round(4) }).await;
        say(&rig, peer(9), v2::Message::Graft).await;
        wait_until(&context, || rig.relayed(peer(9)).len() == 3).await;

        assert_eq!(
            heard(&mut rig, peer(9)),
            [
                v2::Message::Announce(round(5)),
                v2::Message::Finalization(rig.certificate(5)),
                v2::Message::Choke,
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
        rig.connect(peer(1), Version::V2);

        // A refused graft, so that the peer is asked for single certificates.
        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        say(&rig, peer(1), v2::Message::Choke).await;
        context.sleep(Duration::from_millis(9_800)).await;
        // The request leaves 300 ms later, just after the peer may be grafted again.
        say(&rig, peer(1), v2::Message::Announce(round(6))).await;
        context.sleep(Duration::from_millis(310)).await;
        say(&rig, peer(1), v2::Message::Announce(round(7))).await;
        wait_until(&context, || rig.relayed(peer(1)).len() == 3).await;
        assert_eq!(
            heard(&mut rig, peer(1)),
            [
                v2::Message::Graft,
                v2::Message::Get { after: round(0) },
                v2::Message::Graft,
            ]
        );
        assert_eq!(rig.deliveries(peer(1)), [Delivery::Ordered; 3]);

        say(&rig, peer(1), v2::Message::Finalization(rig.certificate(7))).await;
        say(&rig, peer(1), v2::Message::Choke).await;
        wait_until(&context, || rig.sink.requests() == [round(7)]).await;

        // The peer refused the graft, so it announces and is asked.
        say(&rig, peer(1), v2::Message::Announce(round(8))).await;
        context.sleep(Duration::from_millis(400)).await;
        assert_eq!(
            heard(&mut rig, peer(1)).last(),
            Some(&v2::Message::Get { after: round(7) })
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
            rig.connect(peer(id), Version::V2);
        }

        // 18 rounds in 9 seconds.
        for view in 5..=22 {
            rig.publish(view);
            context.sleep(Duration::from_millis(10)).await;
            for id in 1..=2 {
                say(&rig, peer(id), v2::Message::Get { after: round(0) }).await;
            }
            context.sleep(Duration::from_millis(240)).await;
            say(
                &rig,
                peer(3),
                v2::Message::Get {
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
                .filter(|message| matches!(message, v2::Message::Finalization(_)))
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
        rig.connect(peer(1), Version::V2);
        rig.connect(peer(2), Version::V2);
        say(&rig, peer(1), v2::Message::Announce(round(5))).await;
        wait_until(&context, || !rig.relayed(peer(1)).is_empty()).await;

        for view in 5..=10 {
            say(&rig, peer(2), v2::Message::Announce(round(view))).await;
            context.sleep(Duration::from_millis(400)).await;
            say(
                &rig,
                peer(2),
                v2::Message::Finalization(rig.certificate(view)),
            )
            .await;
            context.sleep(Duration::from_millis(100)).await;
            // Read the request so the peer's queue does not fill.
            let _ = heard(&mut rig, peer(2));
        }

        assert_eq!(heard(&mut rig, peer(1)), [v2::Message::Graft]);
        assert_eq!(metric(&context, "gossip_parent_changes_total"), 0);
        assert_eq!(metric(&context, "gossip_latest_verified_view"), 10);
        assert!(rig.peer_control.penalized().is_empty());
        assert!(rig.peer_control.disconnected().is_empty());
    });
}

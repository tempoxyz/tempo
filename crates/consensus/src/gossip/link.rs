//! Who asked whom for certificates on one `tempo/2` link.
//!
//! In `tempo/2` a certificate is welcome only if its receiver asked for it. This
//! type records what each side of a link asked of the other. It holds no clock
//! and does no I/O: the actor tells it which messages it sent and received, and
//! follows its answers.
//!
//! The rules assume that messages arrive once, in the order they were sent,
//! and that none is lost. A session has one connection, which guarantees the
//! order. The transport loses none: a frame that finds no room waits, and a
//! peer too slow to read its frames is disconnected. The one thing it leaves
//! out is a certificate that a newer certificate replaced before it was sent,
//! which the rules allow for. They are:
//!
//! - The puller sends `Graft` or `Get` only while it is not grafted, and
//!   `Prune` only while it is.
//! - The puller sends `Get` only once its last `Get` was answered. The
//!   answers to two requests could otherwise wait in the transport together
//!   and leave as one.
//! - The pusher answers every `Get` with a certificate or a `Choke`.
//! - The pusher sends `Choke` to refuse a `Graft`, and whenever it stops
//!   pushing, whether it was pruned or decided to stop.
//!
//! A `Choke` does not say which request it answers. Answers arrive in the
//! order of their requests, so a `Choke` answers the unanswered `Get` if
//! there is one, and otherwise ends the graft.

/// What this node asked the peer to push.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Pull {
    /// The peer is not asked to push.
    #[default]
    Idle,
    /// This node sent `Graft`. The peer pushes, or its refusal is on the way.
    Grafted,
    /// This node sent `Prune` and waits for the peer's `Choke`.
    Pruning,
}

/// What a `Choke` from the peer answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Choked {
    /// The peer refused a `Get`.
    Get,
    /// The peer refused a `Graft` or stopped pushing on its own.
    Graft,
    /// The peer confirmed a `Prune`.
    Prune,
    /// This node had asked for nothing. The peer stopped pushing just as this
    /// node pruned it, and both messages crossed.
    Nothing,
}

/// How a certificate reached the follower.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    /// Unconditional broadcast on `tempo/1`.
    V1,
    /// A push on a grafted link, possibly still in flight after a prune.
    V2Push,
    /// The answer to an outstanding `Get`, even if a graft followed it.
    V2Get,
}

/// The requests in force on one link, in both directions.
#[derive(Debug, Default)]
pub(super) struct Link {
    pull: Pull,
    /// Whether this node sent a `Get` that the peer has not answered.
    asked: bool,
    /// Whether this node pushes every certificate to the peer.
    pushing: bool,
}

impl Link {
    /// Whether this node may send `Graft`, or `Get` once its last one was
    /// answered.
    pub(super) fn is_idle(&self) -> bool {
        self.pull == Pull::Idle
    }

    /// Whether the peer has not answered this node's `Get`.
    pub(super) fn is_asked(&self) -> bool {
        self.asked
    }

    /// Whether this node asked the peer to push and has not pruned it.
    pub(super) fn is_grafted(&self) -> bool {
        self.pull == Pull::Grafted
    }

    /// Records that this node sent `Graft`. The link must be idle.
    pub(super) fn graft(&mut self) {
        debug_assert!(self.is_idle());
        self.pull = Pull::Grafted;
    }

    /// Records that this node sent `Prune`. The link must be grafted.
    pub(super) fn prune(&mut self) {
        debug_assert!(self.is_grafted());
        self.pull = Pull::Pruning;
    }

    /// Records that this node sent `Get`. The link must be idle and its last
    /// `Get` answered.
    pub(super) fn get(&mut self) {
        debug_assert!(self.is_idle() && !self.asked);
        self.asked = true;
    }

    /// Records a `Choke` from the peer and returns what it answered.
    pub(super) fn on_choke(&mut self) -> Choked {
        if std::mem::take(&mut self.asked) {
            return Choked::Get;
        }
        match std::mem::take(&mut self.pull) {
            Pull::Idle => Choked::Nothing,
            Pull::Grafted => Choked::Graft,
            Pull::Pruning => Choked::Prune,
        }
    }

    /// Records a certificate and returns its source, or `None` if unsolicited.
    pub(super) fn on_certificate(&mut self) -> Option<Source> {
        if std::mem::take(&mut self.asked) {
            return Some(Source::V2Get);
        }
        (self.pull != Pull::Idle).then_some(Source::V2Push)
    }

    /// Whether this node pushes every certificate to the peer.
    pub(super) fn is_pushing(&self) -> bool {
        self.pushing
    }

    /// Starts pushing, after this node accepted the peer's `Graft`.
    pub(super) fn push(&mut self) {
        self.pushing = true;
    }

    /// Stops pushing and returns whether this node owes the peer a `Choke`.
    ///
    /// A peer that is not pushed to was already told so.
    pub(super) fn stop(&mut self) -> bool {
        std::mem::take(&mut self.pushing)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use proptest::prelude::*;

    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Message {
        Graft,
        Prune,
        Get,
        Choke,
        Certificate,
    }

    /// One thing that happens next on a link between a puller and a pusher.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        /// The puller grafts, if the rules allow it.
        Graft,
        /// The puller prunes, if the rules allow it.
        Prune,
        /// The puller asks for one certificate, if the rules allow it.
        Get,
        /// The pusher has a new certificate.
        Publish,
        /// The pusher stops pushing on its own.
        Evict,
        /// The puller's oldest message arrives. The pusher accepts a graft or
        /// answers a request with a certificate only if `grant` is set.
        ToPusher { grant: bool },
        /// The pusher's oldest message arrives.
        ToPuller,
    }

    fn any_step() -> impl Strategy<Value = Step> {
        prop_oneof![
            Just(Step::Graft),
            Just(Step::Prune),
            Just(Step::Get),
            Just(Step::Publish),
            Just(Step::Evict),
            any::<bool>().prop_map(|grant| Step::ToPusher { grant }),
            Just(Step::ToPuller),
            // Deliveries are listed twice so that queues drain.
            any::<bool>().prop_map(|grant| Step::ToPusher { grant }),
            Just(Step::ToPuller),
        ]
    }

    /// What waits to be sent to the puller, kept as the transport keeps it: a
    /// newer certificate replaces one that has not left, and everything leaves
    /// in the order it was queued.
    #[derive(Default)]
    struct Outbound {
        queued: u64,
        chokes: VecDeque<u64>,
        certificate: Option<u64>,
    }

    impl Outbound {
        fn push_back(&mut self, message: Message) {
            self.queued += 1;
            match message {
                Message::Certificate => self.certificate = Some(self.queued),
                Message::Choke => self.chokes.push_back(self.queued),
                Message::Graft | Message::Prune | Message::Get => {
                    unreachable!("a pusher sends certificates and chokes")
                }
            }
        }

        fn pop_front(&mut self) -> Option<Message> {
            match (self.chokes.front(), self.certificate) {
                (Some(choke), Some(certificate)) if *choke > certificate => {
                    self.certificate = None;
                    Some(Message::Certificate)
                }
                (Some(_), _) => {
                    self.chokes.pop_front();
                    Some(Message::Choke)
                }
                (None, certificate) => {
                    self.certificate = None;
                    certificate.map(|_| Message::Certificate)
                }
            }
        }

        fn is_empty(&self) -> bool {
            self.chokes.is_empty() && self.certificate.is_none()
        }
    }

    /// Two nodes that follow the rules. The puller's messages reach the pusher
    /// through a queue, and the pusher's through the transport's buffer.
    #[derive(Default)]
    struct Pair {
        puller: Link,
        pusher: Link,
        to_pusher: VecDeque<Message>,
        to_puller: Outbound,
        /// Certificates the puller judged unsolicited.
        unsolicited: usize,
        /// Certificates the puller accepted.
        accepted: usize,
    }

    impl Pair {
        fn step(&mut self, step: Step) {
            match step {
                Step::Graft if self.puller.is_idle() => {
                    self.puller.graft();
                    self.to_pusher.push_back(Message::Graft);
                }
                Step::Prune if self.puller.is_grafted() => {
                    self.puller.prune();
                    self.to_pusher.push_back(Message::Prune);
                }
                Step::Get if self.puller.is_idle() && !self.puller.is_asked() => {
                    self.puller.get();
                    self.to_pusher.push_back(Message::Get);
                }
                Step::Publish if self.pusher.is_pushing() => {
                    self.to_puller.push_back(Message::Certificate);
                }
                Step::Evict if self.pusher.stop() => {
                    self.to_puller.push_back(Message::Choke);
                }
                Step::ToPusher { grant } => match self.to_pusher.pop_front() {
                    Some(Message::Graft) if grant => self.pusher.push(),
                    Some(Message::Graft) => self.to_puller.push_back(Message::Choke),
                    Some(Message::Prune) => {
                        if self.pusher.stop() {
                            self.to_puller.push_back(Message::Choke);
                        }
                    }
                    Some(Message::Get) if grant => self.to_puller.push_back(Message::Certificate),
                    Some(Message::Get) => self.to_puller.push_back(Message::Choke),
                    Some(Message::Choke | Message::Certificate) | None => {}
                },
                Step::ToPuller => self.deliver_to_puller(),
                Step::Graft | Step::Prune | Step::Get | Step::Publish | Step::Evict => {}
            }
        }

        fn deliver_to_puller(&mut self) {
            match self.to_puller.pop_front() {
                Some(Message::Certificate) if self.puller.on_certificate().is_some() => {
                    self.accepted += 1
                }
                Some(Message::Certificate) => self.unsolicited += 1,
                Some(Message::Choke) => {
                    self.puller.on_choke();
                }
                Some(Message::Graft | Message::Prune | Message::Get) | None => {}
            }
        }

        /// Delivers every message in flight, with the pusher granting nothing new.
        fn settle(&mut self) {
            while !self.to_pusher.is_empty() || !self.to_puller.is_empty() {
                self.step(Step::ToPusher { grant: false });
                self.deliver_to_puller();
            }
        }
    }

    proptest! {
        // No false blame: whatever the two sides do and however their messages
        // interleave, a pusher that follows the rules never sends a certificate
        // the puller did not ask for.
        #[test]
        fn honest_pusher_is_never_unsolicited(
            steps in proptest::collection::vec(any_step(), 0..200),
        ) {
            let mut pair = Pair::default();
            for step in steps {
                pair.step(step);
                prop_assert_eq!(pair.unsolicited, 0);
            }
            pair.settle();
            prop_assert_eq!(pair.unsolicited, 0);
        }

        // Once every message has arrived, both sides agree on whether the
        // pusher pushes, and no request is left unanswered.
        #[test]
        fn both_sides_agree_once_messages_arrive(
            steps in proptest::collection::vec(any_step(), 0..200),
        ) {
            let mut pair = Pair::default();
            for step in steps {
                pair.step(step);
            }
            pair.settle();

            prop_assert!(pair.puller.is_idle() || pair.puller.is_grafted());
            prop_assert_eq!(pair.puller.is_grafted(), pair.pusher.is_pushing());
            prop_assert!(!pair.puller.is_asked());
        }

        // Bounded work: a puller that never grafts accepts at most one
        // certificate per request, however many the peer sends.
        #[test]
        fn requests_bound_the_certificates_accepted(
            sent in proptest::collection::vec(any::<bool>(), 0..200),
        ) {
            let mut puller = Link::default();
            let (mut requests, mut accepted) = (0usize, 0usize);
            for request in sent {
                if request {
                    if !puller.is_asked() {
                        puller.get();
                        requests += 1;
                    }
                } else if puller.on_certificate().is_some() {
                    accepted += 1;
                }
                prop_assert!(accepted <= requests);
            }
        }

        // A certificate after the peer's choke was not asked for.
        #[test]
        fn certificate_after_choke_is_unsolicited(grafted in any::<bool>()) {
            let mut puller = Link::default();
            if grafted {
                puller.graft();
                prop_assert_eq!(puller.on_certificate(), Some(Source::V2Push));
                prop_assert_eq!(puller.on_choke(), Choked::Graft);
            } else {
                puller.get();
                prop_assert_eq!(puller.on_choke(), Choked::Get);
            }
            prop_assert_eq!(puller.on_certificate(), None);
        }
    }

    #[test]
    fn choke_answers_requests_before_it_ends_a_graft() {
        let mut puller = Link::default();
        puller.get();
        puller.graft();

        assert_eq!(puller.on_choke(), Choked::Get);
        assert!(puller.is_grafted());
        assert_eq!(puller.on_choke(), Choked::Graft);
        assert!(puller.is_idle());
        assert_eq!(puller.on_choke(), Choked::Nothing);
    }

    #[test]
    fn certificate_answers_an_older_get_before_counting_as_a_push() {
        let mut puller = Link::default();
        puller.get();
        puller.graft();
        assert_eq!(puller.on_certificate(), Some(Source::V2Get));
        assert_eq!(puller.on_certificate(), Some(Source::V2Push));
    }

    #[test]
    fn prune_waits_for_its_choke() {
        let mut puller = Link::default();
        puller.graft();
        puller.prune();

        assert!(!puller.is_grafted());
        assert!(!puller.is_idle());
        // Certificates sent before the peer read the prune are still welcome.
        assert_eq!(puller.on_certificate(), Some(Source::V2Push));
        assert_eq!(puller.on_choke(), Choked::Prune);
        assert!(puller.is_idle());
    }

    #[test]
    fn pusher_owes_a_choke_only_while_pushing() {
        let mut pusher = Link::default();
        assert!(!pusher.stop());

        pusher.push();
        assert!(pusher.is_pushing());
        assert!(pusher.stop());
        assert!(!pusher.stop());
    }
}

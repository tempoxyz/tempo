use commonware_consensus::types::Epoch;
#[cfg(not(feature = "pq-consensus"))]
use commonware_cryptography::{
    bls12381::primitives::{group::Share, sharing::Sharing, variant::MinSig},
    ed25519::PublicKey,
};
#[cfg(not(feature = "pq-consensus"))]
use commonware_utils::ordered;
use eyre::WrapErr as _;
use futures::channel::mpsc;
use tracing::Span;

#[derive(Clone, Debug)]
pub(crate) struct Mailbox {
    inner: mpsc::UnboundedSender<Message>,
}

impl Mailbox {
    pub(super) fn new(inner: mpsc::UnboundedSender<Message>) -> Self {
        Self { inner }
    }

    #[cfg(not(feature = "pq-consensus"))]
    pub(crate) fn enter(
        &mut self,
        epoch: Epoch,
        public: Sharing<MinSig>,
        share: Option<Share>,
        participants: ordered::Set<PublicKey>,
    ) -> eyre::Result<()> {
        self.inner
            .unbounded_send(Message::in_current_span(EpochTransition {
                epoch,
                public,
                share,
                participants,
            }))
            .wrap_err("epoch manager no longer running")
    }

    /// Starts consensus for `epoch` with the static validator set's scheme.
    #[cfg(feature = "pq-consensus")]
    pub(crate) fn enter(&mut self, epoch: Epoch) -> eyre::Result<()> {
        self.inner
            .unbounded_send(Message::in_current_span(EpochTransition { epoch }))
            .wrap_err("epoch manager no longer running")
    }

    pub(crate) fn exit(&mut self, epoch: Epoch) -> eyre::Result<()> {
        self.inner
            .unbounded_send(Message::in_current_span(Exit { epoch }))
            .wrap_err("epoch manager no longer running")
    }
}

#[derive(Debug)]
pub(super) struct Message {
    pub(super) cause: Span,
    pub(super) content: Content,
}

impl Message {
    fn in_current_span(activity: impl Into<Content>) -> Self {
        Self {
            cause: Span::current(),
            content: activity.into(),
        }
    }
}

#[derive(Debug)]
pub(super) enum Content {
    Enter(EpochTransition),
    Exit(Exit),
}

impl From<EpochTransition> for Content {
    fn from(value: EpochTransition) -> Self {
        Self::Enter(value)
    }
}

impl From<Exit> for Content {
    fn from(value: Exit) -> Self {
        Self::Exit(value)
    }
}

#[derive(Debug)]
pub(super) struct EpochTransition {
    pub(super) epoch: Epoch,
    #[cfg(not(feature = "pq-consensus"))]
    pub(super) public: Sharing<MinSig>,
    #[cfg(not(feature = "pq-consensus"))]
    pub(super) share: Option<Share>,
    #[cfg(not(feature = "pq-consensus"))]
    pub(super) participants: ordered::Set<PublicKey>,
}

#[derive(Debug)]
pub(super) struct Exit {
    pub(super) epoch: Epoch,
}

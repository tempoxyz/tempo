use commonware_actor::Feedback;
use commonware_consensus::Reporter;
use commonware_p2p::{PeerSetSubscription, Provider, TrackedPeers};
use futures::channel::{mpsc, oneshot};
use tracing::{Span, error};

use commonware_cryptography::ed25519::PublicKey;
use commonware_utils::ordered::Set;

use crate::executor;

#[derive(Clone, Debug)]
pub(crate) struct Mailbox {
    inner: mpsc::UnboundedSender<MessageWithCause>,
}

impl Mailbox {
    pub(super) fn new(inner: mpsc::UnboundedSender<MessageWithCause>) -> Self {
        Self { inner }
    }
}

pub(super) struct MessageWithCause {
    pub(super) cause: Span,
    pub(super) message: Message,
}

impl MessageWithCause {
    fn in_current_span(cmd: impl Into<Message>) -> Self {
        Self {
            cause: Span::current(),
            message: cmd.into(),
        }
    }
}

pub(super) enum Message {
    PeerSet {
        id: u64,
        response: oneshot::Sender<Option<TrackedPeers<Set<PublicKey>>>>,
    },
    Subscribe {
        response: oneshot::Sender<PeerSetSubscription<PublicKey>>,
    },
    Finalized(executor::Finalized),
}

impl From<executor::Finalized> for Message {
    fn from(value: executor::Finalized) -> Self {
        Self::Finalized(value)
    }
}

impl Provider for Mailbox {
    type Name = PublicKey;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Set<Self::Name>>> {
        let (tx, rx) = oneshot::channel();
        if let Err(error) =
            self.inner
                .unbounded_send(MessageWithCause::in_current_span(Message::PeerSet {
                    id,
                    response: tx,
                }))
        {
            error!(%error, "failed to send message to peer_manager");
            return None;
        }
        rx.await.ok().flatten()
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::Name> {
        let (tx, rx) = oneshot::channel();

        let (_, fallback_rx) = commonware_utils::channel::mpsc::unbounded_channel();

        if let Err(error) =
            self.inner
                .unbounded_send(MessageWithCause::in_current_span(Message::Subscribe {
                    response: tx,
                }))
        {
            error!(%error, "failed to send message to peer_manager");
            return fallback_rx;
        }

        if let Ok(subscription) = rx.await {
            return subscription;
        }

        error!(
            error = "actor dropped channel before returning subscription",
            "failed to send message to peer_manager",
        );

        fallback_rx
    }
}

impl Reporter for Mailbox {
    type Activity = executor::Finalized;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Err(error) = self
            .inner
            .unbounded_send(MessageWithCause::in_current_span(activity))
        {
            error!(%error, "failed to send message to peer_manager");
            Feedback::Closed
        } else {
            Feedback::Ok
        }
    }
}

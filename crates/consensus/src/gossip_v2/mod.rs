//! Consensus-side half of the `tempo/2` subprotocol.
//!
//! The transport in `tempo-node` treats frame payloads as opaque and presents a
//! logical peer lifecycle. Consensus decides what each frame means. This module
//! defines the types shared by the transport-facing actor and follower driver.
//! In follow mode, the actor delegates inbound certificate verification to the
//! driver. Validator instances publish and answer requests, and ingest nothing.
//!
//! Nothing here depends on `tempo/1` in [`crate::gossip`]. A node that offers
//! both runs one actor for each, and both hand certificates to the same driver.
//! Each actor publishes a certificate once marshal stored it, whichever actor
//! received it, so such a node relays from one version to the other.
//!
//! This actor sees a `tempo/1` delivery only as a round that was verified
//! another way. A parent whose certificate arrives after it is neither
//! credited nor replaced, so the parent and delivery metrics of a node that
//! `tempo/1` peers also feed say little about `tempo/2`.

use std::{future::Future, num::NonZeroU32};

pub(crate) mod actor;
mod follower;
mod ingress;
mod link;
mod metrics;
mod server;
#[cfg(test)]
mod simulation;
#[cfg(test)]
mod test;

pub(crate) use actor::Actor;
pub(crate) use ingress::Mailbox;

use commonware_consensus::types::{Epoch, Height};
use commonware_runtime::{Clock, Metrics as RuntimeMetrics, Spawner};
pub(crate) use tempo_node::gossip_v2::wire;
use tokio::sync::oneshot;

/// Transport and policy settings for `tempo/2`.
pub struct Config {
    /// The consensus layer's end of the `tempo/2` transport.
    pub transport: tempo_node::gossip_v2::TransportHandle,
    /// Maximum inbound certificate judgements per second across all peers.
    pub verify_rate: NonZeroU32,
}

pub(crate) fn init<TContext, K, P, M>(
    context: TContext,
    config: actor::Config<K, P, M>,
) -> (Actor<TContext, K, P, M>, Mailbox)
where
    TContext: Clock + RuntimeMetrics + Spawner,
{
    let (mailbox, receiver) = ingress::channel();
    let actor = actor::init(context, config, receiver);
    (actor, mailbox)
}

pub(crate) type NetworkPeerControl = reth_ethereum::network::NetworkHandle<
    reth_ethereum::network::primitives::BasicNetworkPrimitives<
        tempo_primitives::TempoPrimitives,
        tempo_primitives::TempoTxEnvelope,
    >,
>;

/// Persisted certificate lookup used when marshal announces a finalized tip.
pub(crate) trait Marshal: Clone + Send + Sync + 'static {
    fn get_finalization(
        &self,
        height: Height,
    ) -> impl Future<Output = Option<wire::Certificate>> + Send;
}

impl Marshal for crate::alias::marshal::Mailbox {
    fn get_finalization(
        &self,
        height: Height,
    ) -> impl Future<Output = Option<wire::Certificate>> + Send {
        let mailbox = self.clone();
        async move {
            let finalization = mailbox.get_finalization(height).await?;
            Some(wire::Certificate::new(
                wire::Scheme::Bls12381Threshold,
                &finalization,
            ))
        }
    }
}

/// A certificate the driver could not settle normally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CertificateError {
    /// The signature failed with an available scheme, so the sender is
    /// responsible.
    #[error("certificate failed verification")]
    Invalid,
    /// No authenticated epoch scheme can currently verify the certificate.
    ///
    /// Do not blame the sender. The network-identity fallback can reject an
    /// honest certificate after an identity rotation but before this node learns
    /// the new key from an authenticated boundary.
    #[error("certificate requires a scheme for epoch {epoch}")]
    NeedsScheme {
        /// Certificate epoch, used to retry after its boundary is processed.
        epoch: Epoch,
    },
    /// The driver already verified this round or a later one, so it did not
    /// check the certificate.
    ///
    /// The round is final. The sender is neither to blame nor shown to hold a
    /// valid certificate.
    #[error("certificate is not newer than the latest verified round")]
    Stale,
}

/// Verifies certificates and applies them to the consensus layer.
///
/// This trait lets transport-facing actor tests use a stub instead of a driver,
/// marshal, and scheme provider.
pub(crate) trait CertificateMailbox: Clone + Send + 'static {
    /// Submits a certificate for verification.
    ///
    /// A certificate that does not decode in the layout of its scheme, or
    /// whose scheme is not the one its epoch uses, is
    /// [`CertificateError::Invalid`].
    ///
    /// The receiver returns the mailbox's result. It can close without a value
    /// if the driver cannot judge the certificate, such as during shutdown or
    /// on a publish-only node.
    fn process_certificate(
        &self,
        certificate: wire::Certificate,
    ) -> oneshot::Receiver<eyre::Result<(), CertificateError>>;
}

/// A certificate mailbox for nodes that publish but never ingest.
///
/// Validators use this mailbox because they receive certificates over their
/// authenticated consensus network. Their actor refuses certificates, so
/// this mailbox is not called.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PublishOnlySink;

impl CertificateMailbox for PublishOnlySink {
    fn process_certificate(
        &self,
        _certificate: wire::Certificate,
    ) -> oneshot::Receiver<eyre::Result<(), CertificateError>> {
        let (_sender, receiver) = oneshot::channel();
        receiver
    }
}

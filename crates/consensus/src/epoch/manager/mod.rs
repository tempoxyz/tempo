mod actor;
pub(super) mod ingress;

use std::{
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

pub(crate) use actor::Actor;
use commonware_cryptography::ed25519::PublicKey;
pub(crate) use ingress::Mailbox;

use commonware_consensus::{
    simplex::elector::RoundRobin,
    types::{FixedEpocher, TermLength, ViewDelta},
};
use commonware_p2p::Blocker;
use commonware_runtime::{Clock, Metrics, Network, Spawner, Storage, buffer::paged::CacheRef};
use rand_core::{CryptoRng, Rng};
use tempo_node::TempoFullNode;

use crate::{consensus::application, epoch::scheme_provider::SchemeProvider};

/// Round-robin leader terms, identical on every validator of a network.
#[derive(Clone, Copy, Debug)]
pub struct LeaderTerms {
    /// Consecutive views led by the same validator.
    pub length: NonZeroU32,
    /// Views a validator may vote ahead of certified ancestry within a term.
    pub optimistic_views: u64,
}

impl LeaderTerms {
    /// The same schedule drives simplex and local payload preparation.
    pub(crate) fn elector(self, time_to_collect_notarizations: Duration) -> RoundRobin {
        let elector = RoundRobin::default();
        if self.length.get() == 1 {
            elector
        } else {
            elector.with_term(
                TermLength::new(self.length),
                time_to_collect_notarizations * 2,
                ViewDelta::new(self.optimistic_views),
            )
        }
    }
}

pub(crate) struct Config<TContext, TBlocker>
where
    TContext: Rng + Spawner + Metrics + Clock,
{
    pub(crate) application: application::Application<TContext>,
    pub(crate) execution_node: Arc<TempoFullNode>,
    pub(crate) blocker: TBlocker,
    pub(crate) page_cache: CacheRef,
    pub(crate) epoch_strategy: FixedEpocher,
    pub(crate) time_for_peer_response: Duration,
    pub(crate) time_to_propose: Duration,
    pub(crate) mailbox_size: NonZeroUsize,
    pub(crate) marshal: crate::alias::marshal::Mailbox,
    pub(crate) scheme_provider: SchemeProvider,
    pub(crate) time_to_collect_notarizations: Duration,
    pub(crate) time_to_retry_nullify_broadcast: Duration,
    pub(crate) partition_prefix: String,
    pub(crate) views_to_track: ViewDelta,
    /// Benchmark leader schedule. Other chains use the epoch's random elector.
    pub(crate) round_robin: Option<RoundRobin>,
    pub(crate) inactive_time_before_leader_skip: Duration,
}

pub(crate) fn init<TContext, TBlocker>(
    context: TContext,
    config: Config<TContext, TBlocker>,
) -> (Actor<TContext, TBlocker>, Mailbox)
where
    TBlocker: Blocker<PublicKey = PublicKey>,
    TContext:
        Spawner + Metrics + Rng + CryptoRng + Clock + governor::clock::Clock + Storage + Network,
{
    let (tx, rx) = futures::channel::mpsc::unbounded();
    let actor = Actor::new(config, context, rx);
    let mailbox = Mailbox::new(tx);
    (actor, mailbox)
}

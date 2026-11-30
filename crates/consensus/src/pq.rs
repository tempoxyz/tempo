//! The static epoch driver that replaces the DKG manager when consensus runs
//! with SLH-DSA certificates (feature `pq-consensus`).
//!
//! The validator set never changes: one [`NodeValidatorSet`] is read from a
//! validator file at startup, and its scheme is registered for every epoch
//! (see [`crate::epoch::SchemeProvider`]). The driver enters the epoch of the
//! finalized floor at startup and, whenever a boundary block is finalized,
//! exits its epoch and enters the next one.
//!
//! Boundary blocks keep the DKG outcome format so that execution validates
//! them unchanged: the ceremony output is the genesis output, repeated in
//! every boundary block, and the payload builder fills in the rest of the
//! outcome from the parent state as usual. The validator set commitment is
//! not written on chain. Regular blocks carry no DKG dealer logs.
//!
//! [`NodeValidatorSet`]: tempo_pq_consensus::devnet::NodeValidatorSet

use std::sync::Arc;

use commonware_actor::Feedback;
use commonware_consensus::{
    Heightable as _, Reporter,
    marshal::Update,
    types::{Epoch, Epocher as _, FixedEpocher, Height},
};
use commonware_runtime::{ContextCell, Handle, Spawner, spawn_cell};
use commonware_utils::{Acknowledgement as _, acknowledgement::Exact};
use eyre::WrapErr as _;
use futures::{
    StreamExt as _,
    channel::{mpsc, oneshot},
};
use tempo_dkg_onchain_artifacts::CeremonyOutput;
use tracing::{info, warn};

use crate::{consensus::block::Block, epoch};

/// Settings of the static epoch driver.
pub(crate) struct Config {
    /// Maps heights to epochs.
    pub(crate) epoch_strategy: FixedEpocher,

    /// The finalized floor reported by marshal at startup, which selects the
    /// epoch to enter first.
    pub(crate) last_finalized_height: Height,

    /// The ceremony output that every boundary block repeats: the genesis
    /// DKG outcome's.
    pub(crate) ceremony_output: CeremonyOutput,
}

/// Creates the driver and its mailbox.
pub(crate) fn init<TContext: Spawner>(
    context: TContext,
    config: Config,
) -> (Actor<TContext>, Mailbox) {
    let (updates, receiver) = mpsc::unbounded();
    let mailbox = Mailbox {
        updates,
        ceremony_output: Arc::new(config.ceremony_output),
    };
    let actor = Actor {
        context: ContextCell::new(context),
        epoch_strategy: config.epoch_strategy,
        last_finalized_height: config.last_finalized_height,
        updates: receiver,
    };
    (actor, mailbox)
}

/// Enters and exits epochs as boundary blocks are finalized.
pub(crate) struct Actor<TContext> {
    context: ContextCell<TContext>,
    epoch_strategy: FixedEpocher,
    last_finalized_height: Height,
    updates: mpsc::UnboundedReceiver<Update<Block>>,
}

impl<TContext: Spawner> Actor<TContext> {
    /// Starts the driver, which tells `epoch_manager` which epochs to run.
    pub(crate) fn start(mut self, epoch_manager: epoch::manager::Mailbox) -> Handle<()> {
        spawn_cell!(self.context, self.run(epoch_manager))
    }

    async fn run(mut self, mut epoch_manager: epoch::manager::Mailbox) {
        if let Err(error) = self.drive(&mut epoch_manager).await {
            warn!(%error, "static epoch driver exited");
        }
    }

    async fn drive(&mut self, epoch_manager: &mut epoch::manager::Mailbox) -> eyre::Result<()> {
        let floor = self
            .epoch_strategy
            .containing(self.last_finalized_height)
            .expect("the epoch strategy covers every height");
        // A finalized boundary block completes its epoch.
        let mut epoch = if floor.last() == self.last_finalized_height {
            floor.epoch().next()
        } else {
            floor.epoch()
        };
        info!(%epoch, last_finalized_height = %self.last_finalized_height, "entering the epoch of the finalized floor");
        epoch_manager.enter(epoch)?;

        while let Some(update) = self.updates.next().await {
            let Update::Block(block, acknowledgement) = update else {
                continue;
            };
            if block.height() == self.boundary(epoch) {
                info!(%epoch, height = %block.height(), "boundary block finalized; entering the next epoch");
                epoch_manager.exit(epoch)?;
                epoch = epoch.next();
                epoch_manager.enter(epoch)?;
            }
            acknowledgement.acknowledge();
        }
        Ok(())
    }

    fn boundary(&self, epoch: Epoch) -> Height {
        self.epoch_strategy
            .last(epoch)
            .expect("the epoch strategy covers every epoch")
    }
}

/// Reports finalized blocks to the driver, and supplies the ceremony output of
/// boundary blocks to the application.
#[derive(Clone, Debug)]
pub(crate) struct Mailbox {
    updates: mpsc::UnboundedSender<Update<Block>>,
    ceremony_output: Arc<CeremonyOutput>,
}

impl Mailbox {
    /// Returns the ceremony output that a boundary block must carry, which is
    /// the same for every boundary block.
    pub(crate) fn ceremony_output(&self) -> oneshot::Receiver<CeremonyOutput> {
        let (sender, receiver) = oneshot::channel();
        sender
            .send(CeremonyOutput::clone(&self.ceremony_output))
            .unwrap_or_else(|_| unreachable!("the receiver is held here"));
        receiver
    }
}

impl Reporter for Mailbox {
    type Activity = Update<Block, Exact>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match self
            .updates
            .unbounded_send(activity)
            .wrap_err("static epoch driver no longer running")
        {
            Ok(()) => Feedback::Ok,
            Err(error) => {
                warn!(%error, "failed to report finalization activity to the static epoch driver");
                Feedback::Closed
            }
        }
    }
}

//! Authenticate the startup tip and register its trusted identity before actors start.

use crate::alias::verification_strategy;
use commonware_consensus::types::{Epoch, Height};
use commonware_cryptography::certificate::Provider as _;
use eyre::{OptionExt as _, ensure};
use rand_core::CryptoRng;
use tempo_chainspec::NetworkIdentity;
use tracing::{info, instrument, warn};

use crate::{epoch::SchemeProvider, gossip::Certificate};

/// Select the newest configured or persisted identity, authenticate the tip, and register its schemes.
/// Returns the selected identity. Historical tips are accepted with the future identity pinned.
#[instrument(skip_all, err)]
pub(crate) fn verify_finalized_tip(
    rng: &mut impl CryptoRng,
    configured_identity: &NetworkIdentity,
    persisted: Option<&NetworkIdentity>,
    tip: Option<(Height, &Certificate)>,
    finalized_floor: Height,
    scheme_provider: &SchemeProvider,
) -> eyre::Result<NetworkIdentity> {
    let mut trusted = configured_identity.clone();
    if let Some(persisted) = persisted {
        if persisted.from_epoch == configured_identity.from_epoch {
            ensure!(
                persisted.identity == configured_identity.identity,
                "persisted DKG network identity differs from the configured identity in epoch `{}`",
                persisted.from_epoch,
            );
        }
        if persisted.from_epoch > configured_identity.from_epoch {
            if persisted.identity != configured_identity.identity {
                warn!(
                    configured_from_epoch = configured_identity.from_epoch,
                    configured_network_identity = %configured_identity.identity,
                    persisted_from_epoch = persisted.from_epoch,
                    persisted_network_identity = %persisted.identity,
                    "Persisted network identity differs from the configured network identity!!! Using the persisted identity; update the binary with the latest network identity"
                );
            }
            trusted = persisted.clone();
        }
    }

    if let Some((height, certificate)) = tip {
        ensure!(!height.is_zero(), "genesis must not have a certificate");
        ensure!(height >= finalized_floor, "tip is below the floor");

        let cert_epoch = certificate.proposal.round.epoch();
        if cert_epoch.get() < trusted.from_epoch {
            // A rotation's outgoing boundary certificate can precede the latest
            // persisted DKG identity. This means historical certs are trusted
            // by default, but all future certs must are verified against the
            // trusted identity by marshal.
            info!(
                tip_height = %height,
                tip_epoch = %cert_epoch,
                identity_from_epoch = trusted.from_epoch,
                "finalized tip predates the trusted network identity; accepting historical bootstrap",
            );
        } else {
            let scheme = scheme_provider
                .scheme(cert_epoch)
                .ok_or_eyre("missing registered ML-DSA-65 scheme for finalized tip epoch")?;
            ensure!(
                certificate.verify(rng, scheme.as_ref(), &verification_strategy()),
                "finalized tip certificate at height `{}` in epoch `{cert_epoch}` failed ML-DSA-65 verification",
                height,
            );
        }
    } else {
        ensure!(
            finalized_floor.is_zero(),
            "only genesis may lack a finalized tip certificate"
        );
    }
    Ok(trusted)
}

/// Ensures a startup DKG outcome is at most one epoch past the finalized tip's epoch.
///
/// [`verify_finalized_tip`] accepts a tip older than the trusted identity without
/// verifying it. Bounding the startup outcome by that tip forces the node to cross every
/// boundary up to the identity's epoch, where the pinned identity is checked.
pub(crate) fn ensure_outcome_within_tip_epoch(
    outcome_epoch: Epoch,
    tip: Option<&Certificate>,
) -> eyre::Result<()> {
    if let Some(tip) = tip {
        let tip_epoch = tip.proposal.round.epoch();
        ensure!(
            outcome_epoch <= tip_epoch.next(),
            "startup DKG outcome is for epoch `{outcome_epoch}`, past the epoch after the \
             finalized tip's epoch `{tip_epoch}`",
        );
    }
    Ok(())
}

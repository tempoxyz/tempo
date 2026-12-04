//! Epoch logic used by tempo.
//!
//! All logic is written with the assumption that there are at least 3 heights
//! per epoch. Having less heights per epoch will not immediately break the
//! logic, but it might lead to strange behavior and is not supported.
//!
//! Note that either way, 3 blocks per epoch is a highly unreasonable number.

pub(crate) mod manager;
mod scheme_provider;

pub(crate) use scheme_provider::SchemeProvider;

use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;
use tempo_pq::scheme::Scheme;

/// Returns the scheme that verifies both halves of the votes and certificates of the epoch that
/// `outcome` starts: its signers, their polynomial, and the Falcon keys it carries.
pub(crate) fn verifier_for_outcome(outcome: &OnchainDkgOutcome) -> Scheme {
    Scheme::verifier(
        crate::config::NAMESPACE,
        outcome.players().clone(),
        outcome.sharing().clone(),
        outcome.pq_keys.clone(),
    )
    .expect("decoding an outcome rejects keys of identities that are not signers")
}

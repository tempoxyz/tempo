//! Reports the certificates of one epoch's simplex engine to the application.

use commonware_actor::Feedback;
use commonware_consensus::{
    Reporter,
    simplex::{
        scheme::bls12381_threshold::vrf::{CertificateVerifier, Scheme},
        types::{Activity, CertificateActivity, Finalization, Notarization, Nullification},
    },
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, ed25519::PublicKey};
use commonware_runtime::{Clock, Metrics, Spawner};
use rand_core::Rng;

use crate::consensus::{Digest, application::Application};

/// Forwards certificates from an engine that votes with [`Scheme`] to an
/// application that only verifies them with [`CertificateVerifier`].
///
/// Both use the same certificate type, so forwarding only changes the type the
/// activity is generic over. Votes and faults are dropped because marshal reads
/// none. Nullifications are forwarded because the application wrapper releases
/// the state of earlier epochs on any certificate of a later one.
pub(super) struct CertificateReporter<TContext>(pub(super) Application<TContext>)
where
    TContext: Rng + Spawner + Metrics + Clock;

impl<TContext> Clone for CertificateReporter<TContext>
where
    TContext: Rng + Spawner + Metrics + Clock,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<TContext> Reporter for CertificateReporter<TContext>
where
    TContext: Rng + Spawner + Metrics + Clock,
{
    type Activity = Activity<Scheme<PublicKey, MinSig>, Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let certificate = match activity {
            Activity::Notarization(notarization) => {
                CertificateActivity::Notarization(to_verifier_notarization(notarization))
            }
            Activity::Certification(notarization) => {
                CertificateActivity::Certification(to_verifier_notarization(notarization))
            }
            Activity::Nullification(nullification) => {
                CertificateActivity::Nullification(Nullification {
                    round: nullification.round,
                    certificate: nullification.certificate,
                })
            }
            Activity::Finalization(finalization) => {
                CertificateActivity::Finalization(Finalization {
                    proposal: finalization.proposal,
                    certificate: finalization.certificate,
                })
            }
            Activity::Notarize(_)
            | Activity::Nullify(_)
            | Activity::Finalize(_)
            | Activity::ConflictingNotarize(_)
            | Activity::ConflictingFinalize(_)
            | Activity::NullifyFinalize(_) => return Feedback::Ok,
        };
        self.0.report_certificate(certificate)
    }
}

fn to_verifier_notarization(
    notarization: Notarization<Scheme<PublicKey, MinSig>, Digest>,
) -> Notarization<CertificateVerifier<MinSig>, Digest> {
    Notarization {
        proposal: notarization.proposal,
        certificate: notarization.certificate,
    }
}

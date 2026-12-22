//! Epoch aware schemes and peers.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use commonware_consensus::{
    simplex::scheme::bls12381_threshold::vrf::CertificateVerifier, types::Epoch,
};
use commonware_cryptography::{
    bls12381::primitives::variant::MinSig,
    certificate::{Provider, Scoped},
};

/// Verifies the certificates of the epochs this node knows.
///
/// Holds only what certificate verification needs. Voting schemes, and the
/// key shares in them, stay with the epoch's simplex engine.
#[derive(Clone)]
pub(crate) struct SchemeProvider {
    inner: Arc<Mutex<HashMap<Epoch, Arc<CertificateVerifier<MinSig>>>>>,
}

impl SchemeProvider {
    pub(crate) fn new() -> Self {
        Self {
            inner: Default::default(),
        }
    }

    /// Replace an epoch's verifier only if its network identity is unchanged.
    ///
    /// Panics if the epoch already has a verifier with a different network identity.
    pub(crate) fn register(&self, epoch: Epoch, verifier: CertificateVerifier<MinSig>) -> bool {
        let mut verifiers = self.inner.lock().unwrap();
        if let Some(existing) = verifiers.get(&epoch) {
            assert_eq!(
                existing.identity(),
                verifier.identity(),
                "network identity mismatch in epoch `{epoch}`: registered `{}`, got `{}`; \
                refusing to replace registered verifier",
                existing.identity(),
                verifier.identity(),
            );
        }
        verifiers.insert(epoch, Arc::new(verifier)).is_none()
    }

    pub(crate) fn delete(&self, epoch: &Epoch) -> bool {
        self.inner.lock().unwrap().remove(epoch).is_some()
    }
}

impl Provider for SchemeProvider {
    type Scope = Epoch;
    type Verifier = CertificateVerifier<MinSig>;

    fn scoped(&self, scope: Self::Scope) -> Option<Scoped<Self::Verifier>> {
        self.inner
            .lock()
            .unwrap()
            .get(&scope)
            .cloned()
            .map(Scoped::full)
    }

    fn certificate_codec_config_unbounded(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::dkg_fixture;
    use commonware_runtime::{Runner as _, deterministic};

    #[test]
    fn registered_identity_allows_replacement() {
        deterministic::Runner::default().start(|mut context| async move {
            let epoch = Epoch::new(2);
            let fixture = dkg_fixture(&mut context, epoch);
            let provider = SchemeProvider::new();
            assert!(provider.register(epoch, fixture.verifier()));
            assert!(!provider.register(epoch, fixture.verifier()));
            assert_eq!(
                provider.verifier(epoch).unwrap().identity(),
                fixture.outcome.network_identity(),
            );
        });
    }

    #[test]
    fn registered_identity_allows_earlier_and_later_epochs() {
        deterministic::Runner::default().start(|mut context| async move {
            let epoch = Epoch::new(2);
            let fixture = dkg_fixture(&mut context, epoch);
            let rotated = dkg_fixture(&mut context, epoch.next());
            let provider = SchemeProvider::new();
            provider.register(epoch, fixture.verifier());
            assert!(provider.register(epoch.previous().unwrap(), rotated.verifier()));
            assert!(provider.register(epoch.next(), rotated.verifier()));
            assert_eq!(
                provider.verifier(epoch).unwrap().identity(),
                fixture.outcome.network_identity(),
            );
        });
    }

    #[test]
    #[should_panic(expected = "network identity mismatch")]
    fn conflicting_identity_panics() {
        deterministic::Runner::default().start(|mut context| async move {
            let epoch = Epoch::new(2);
            let fixture = dkg_fixture(&mut context, epoch);
            let rotated = dkg_fixture(&mut context, epoch.next());
            let provider = SchemeProvider::new();
            provider.register(epoch, fixture.verifier());
            provider.register(epoch, rotated.verifier());
        });
    }
}

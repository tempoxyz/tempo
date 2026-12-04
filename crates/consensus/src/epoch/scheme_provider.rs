//! Epoch aware schemes and peers.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::{Provider, Scheme as _, Scoped};

use crate::alias::ConsensusScheme;

#[derive(Clone)]
pub(crate) struct SchemeProvider {
    inner: Arc<Mutex<HashMap<Epoch, Arc<ConsensusScheme>>>>,
}

impl std::fmt::Debug for SchemeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let epochs: Vec<Epoch> = self.inner.lock().unwrap().keys().copied().collect();
        f.debug_struct("SchemeProvider")
            .field("epochs", &epochs)
            .finish()
    }
}

impl SchemeProvider {
    pub(crate) fn new() -> Self {
        Self {
            inner: Default::default(),
        }
    }

    /// Replace an epoch's scheme only if its network identity is unchanged.
    ///
    /// Panics if the epoch already has a scheme with a different network identity.
    pub(crate) fn register(&self, epoch: Epoch, scheme: ConsensusScheme) -> bool {
        let mut schemes = self.inner.lock().unwrap();
        if let Some(existing) = schemes.get(&epoch) {
            assert_eq!(
                existing.participants(),
                scheme.participants(),
                "participant set mismatch in epoch `{epoch}`; refusing to replace registered scheme",
            );
        }
        schemes.insert(epoch, Arc::new(scheme)).is_none()
    }

    pub(crate) fn delete(&self, epoch: &Epoch) -> bool {
        self.inner.lock().unwrap().remove(epoch).is_some()
    }
}

impl Provider for SchemeProvider {
    type Scope = Epoch;
    type Scheme = ConsensusScheme;

    fn scoped(&self, scope: Self::Scope) -> Option<Scoped<Self::Scheme>> {
        self.inner
            .lock()
            .unwrap()
            .get(&scope)
            .cloned()
            .map(Scoped::scheme)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::NAMESPACE, test_utils::dkg_fixture};
    use commonware_runtime::{Runner as _, deterministic};

    #[test]
    fn registered_identity_allows_scheme_upgrades() {
        deterministic::Runner::default().start(|mut context| async move {
            let epoch = Epoch::new(2);
            let fixture = dkg_fixture(&mut context, epoch);
            let provider = SchemeProvider::new();
            assert!(provider.register(
                epoch,
                ConsensusScheme::verifier(NAMESPACE, fixture.participants.clone()),
            ));
            assert_eq!(
                provider.scheme(epoch).unwrap().participants(),
                fixture.outcome.players(),
            );
            assert!(!provider.register(epoch, fixture.schemes[0].clone()));
            let installed = provider.scheme(epoch).unwrap();
            assert_eq!(installed.participants(), fixture.outcome.players());
            assert!(installed.me().is_some());
        });
    }

    #[test]
    fn registered_identity_allows_earlier_and_later_epochs() {
        deterministic::Runner::default().start(|mut context| async move {
            let epoch = Epoch::new(2);
            let fixture = dkg_fixture(&mut context, epoch);
            let rotated = dkg_fixture(&mut context, epoch.next());
            let provider = SchemeProvider::new();
            provider.register(
                epoch,
                ConsensusScheme::verifier(NAMESPACE, fixture.participants.clone()),
            );
            assert!(provider.register(epoch.previous().unwrap(), rotated.schemes[0].clone()));
            assert!(provider.register(epoch.next(), rotated.schemes[0].clone()));
            assert_eq!(
                provider.scheme(epoch).unwrap().participants(),
                fixture.outcome.players()
            );
        });
    }

    fn register_conflicting_identity(kind: usize) {
        deterministic::Runner::default().start(|mut context| async move {
            let epoch = Epoch::new(2);
            let fixture = dkg_fixture(&mut context, epoch);
            let rotated = dkg_fixture(&mut context, epoch.next());
            let provider = SchemeProvider::new();
            provider.register(
                epoch,
                ConsensusScheme::verifier(NAMESPACE, fixture.participants),
            );
            let candidate = match kind {
                0 => ConsensusScheme::verifier(NAMESPACE, rotated.participants),
                _ => rotated.schemes[0].clone(),
            };
            provider.register(epoch, candidate);
        });
    }

    #[test]
    #[should_panic(expected = "participant set mismatch")]
    fn conflicting_verifier_panics() {
        register_conflicting_identity(0);
    }

    #[test]
    #[should_panic(expected = "participant set mismatch")]
    fn conflicting_signer_panics() {
        register_conflicting_identity(1);
    }
}

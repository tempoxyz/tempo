//! Epoch aware schemes and peers.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use commonware_consensus::{
    simplex::{
        elector::{Config as _, Elector as _, RoundRobin, RoundRobinElector},
        scheme::bls12381_threshold::vrf::Scheme,
    },
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    bls12381::primitives::variant::MinSig,
    certificate::{Provider, Scoped},
    ed25519::PublicKey,
};
#[derive(Clone)]
#[expect(clippy::type_complexity)]
pub(crate) struct SchemeProvider {
    inner: Arc<Mutex<HashMap<Epoch, Arc<Scheme<PublicKey, MinSig>>>>>,
}

impl SchemeProvider {
    pub(crate) fn new() -> Self {
        Self {
            inner: Default::default(),
        }
    }

    /// Whether our local share leads the view immediately following this proposal.
    /// A boundary block becomes genesis for the next committee. If that committee
    /// isn't installed yet, wait for an actual proposal request instead.
    pub(crate) fn leads_child(&self, elector: &RoundRobin, parent: Round, boundary: bool) -> bool {
        let child = if boundary {
            let Some(epoch) = parent.epoch().get().checked_add(1) else {
                return false;
            };
            Round::new(Epoch::new(epoch), View::new(1))
        } else {
            let Some(view) = parent.view().get().checked_add(1) else {
                return false;
            };
            Round::new(parent.epoch(), View::new(view))
        };
        let Some(scheme) = self.scheme(child.epoch()) else {
            return false;
        };
        // Certificate-only schemes have neither a share nor a participant list.
        let Some(share) = scheme.share() else {
            return false;
        };
        let election: RoundRobinElector<Scheme<PublicKey, MinSig>> =
            elector.clone().build(scheme.participants());
        election.elect(child, ()) == share.index
    }

    /// Replace an epoch's scheme only if its network identity is unchanged.
    ///
    /// Panics if the epoch already has a scheme with a different network identity.
    pub(crate) fn register(&self, epoch: Epoch, scheme: Scheme<PublicKey, MinSig>) -> bool {
        let mut schemes = self.inner.lock().unwrap();
        if let Some(existing) = schemes.get(&epoch) {
            assert_eq!(
                existing.identity(),
                scheme.identity(),
                "network identity mismatch in epoch `{epoch}`: registered `{}`, got `{}`; \
                refusing to replace registered scheme",
                existing.identity(),
                scheme.identity(),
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
    type Scheme = Scheme<PublicKey, MinSig>;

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
    use crate::{LeaderTerms, config::NAMESPACE, test_utils::dkg_fixture};
    use commonware_runtime::{Runner as _, deterministic};
    use commonware_utils::NZU32;
    use std::time::Duration;
    use test_case::test_case;

    #[test_case(20, 0, 1 => vec![1])]
    #[test_case(20, 0, 19 => vec![1])]
    #[test_case(20, 0, 20 => vec![2])]
    #[test_case(20, 0, 21 => vec![2])]
    #[test_case(20, 0, 60 => vec![0])]
    #[test_case(20, 2, 20 => vec![0])]
    #[test_case(1, 0, 1 => vec![2])]
    #[test_case(50, 1, 49 => vec![2])]
    #[test_case(50, 1, 50 => vec![3])]
    #[test_case(20, 0, u64::MAX => Vec::<u32>::new())]
    fn only_the_child_leader_prepares_a_draft(length: u32, epoch: u64, view: u64) -> Vec<u32> {
        deterministic::Runner::default().start(|mut context| async move {
            let parent = Round::new(Epoch::new(epoch), View::new(view));
            let fixture = dkg_fixture(&mut context, parent.epoch());
            let elector = LeaderTerms {
                length: NZU32!(length),
                optimistic_views: 4,
            }
            .elector(Duration::from_secs(2));

            fixture
                .schemes
                .into_iter()
                .filter_map(|scheme| {
                    let index = scheme.share().unwrap().index.get();
                    let provider = SchemeProvider::new();
                    assert!(provider.register(parent.epoch(), scheme));
                    provider
                        .leads_child(&elector, parent, false)
                        .then_some(index)
                })
                .collect()
        })
    }

    #[test]
    fn boundary_requires_a_signing_share_for_view_one_of_the_new_epoch() {
        deterministic::Runner::default().start(|mut context| async move {
            let parent = Round::new(Epoch::zero(), View::new(45));
            let epoch = parent.epoch().next();
            let fixture = dkg_fixture(&mut context, epoch);
            let elector = LeaderTerms {
                length: NZU32!(20),
                optimistic_views: 4,
            }
            .elector(Duration::from_secs(2));
            let provider = SchemeProvider::new();
            assert!(!provider.leads_child(&elector, parent, true));
            assert!(provider.register(
                epoch,
                Scheme::certificate_verifier(NAMESPACE, *fixture.outcome.network_identity()),
            ));
            assert!(!provider.leads_child(&elector, parent, true));
            let leader = fixture
                .schemes
                .into_iter()
                .find(|scheme| scheme.share().unwrap().index.get() == 2)
                .unwrap();
            assert!(!provider.register(epoch, leader));
            assert!(provider.leads_child(&elector, parent, true));
            assert!(!provider.leads_child(
                &elector,
                Round::new(Epoch::new(u64::MAX), View::new(45)),
                true
            ));
        });
    }

    #[test]
    fn registered_identity_allows_scheme_upgrades() {
        deterministic::Runner::default().start(|mut context| async move {
            let epoch = Epoch::new(2);
            let fixture = dkg_fixture(&mut context, epoch);
            let provider = SchemeProvider::new();
            assert!(provider.register(
                epoch,
                Scheme::certificate_verifier(NAMESPACE, *fixture.outcome.network_identity()),
            ));
            assert!(!provider.register(
                epoch,
                Scheme::verifier(
                    NAMESPACE,
                    fixture.outcome.players().clone(),
                    fixture.outcome.sharing().clone(),
                ),
            ));
            assert_eq!(
                provider.scheme(epoch).unwrap().participants(),
                fixture.outcome.players(),
            );
            assert!(!provider.register(epoch, fixture.schemes[0].clone()));
            let installed = provider.scheme(epoch).unwrap();
            assert_eq!(installed.identity(), fixture.outcome.network_identity());
            assert!(installed.share().is_some());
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
                Scheme::certificate_verifier(NAMESPACE, *fixture.outcome.network_identity()),
            );
            assert!(provider.register(epoch.previous().unwrap(), rotated.schemes[0].clone()));
            assert!(provider.register(epoch.next(), rotated.schemes[0].clone()));
            assert_eq!(
                provider.scheme(epoch).unwrap().identity(),
                fixture.outcome.network_identity()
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
                Scheme::certificate_verifier(NAMESPACE, *fixture.outcome.network_identity()),
            );
            let candidate = match kind {
                0 => Scheme::certificate_verifier(NAMESPACE, *rotated.outcome.network_identity()),
                1 => Scheme::verifier(
                    NAMESPACE,
                    rotated.outcome.players().clone(),
                    rotated.outcome.sharing().clone(),
                ),
                _ => rotated.schemes[0].clone(),
            };
            provider.register(epoch, candidate);
        });
    }

    #[test]
    #[should_panic(expected = "network identity mismatch")]
    fn conflicting_certificate_verifier_panics() {
        register_conflicting_identity(0);
    }

    #[test]
    #[should_panic(expected = "network identity mismatch")]
    fn conflicting_verifier_panics() {
        register_conflicting_identity(1);
    }

    #[test]
    #[should_panic(expected = "network identity mismatch")]
    fn conflicting_signer_panics() {
        register_conflicting_identity(2);
    }
}

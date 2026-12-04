//! The registry that binds each validator's Ed25519 identity to its ML-DSA-65 key.

use crate::hybrid;
use commonware_cryptography::{
    ed25519,
    ml_dsa::{self, MlDsa65},
};
use commonware_utils::sync::RwLock;
use std::{collections::HashMap, sync::Arc};

use super::Suite;

/// Binds Ed25519 identities to ML-DSA-65 keys, so the handshake can authenticate a peer known
/// only by its Ed25519 identity with both halves of a hybrid signature.
///
/// The node fills it from onchain state. Clones share one map, so an update is seen by every
/// clone. The p2p network does not read it while connecting: a peer's key enters the network in
/// the [Suite] that [Self::suite] returns when the peer's set is tracked, and the network keeps
/// that suite for as long as it tracks the set.
///
/// Invariant: every stored hybrid key's Ed25519 half equals its map key, as [Self::insert] and
/// [Self::replace] build it from the pair.
#[derive(Clone, Default, Debug)]
pub struct Directory {
    keys: Arc<RwLock<HashMap<ed25519::PublicKey, hybrid::PublicKey>>>,
}

impl Directory {
    /// Binds `ed25519` to `ml_dsa`, replacing any key it was bound to.
    pub fn insert(&self, ed25519: ed25519::PublicKey, ml_dsa: ml_dsa::PublicKey<MlDsa65>) {
        let key = hybrid::PublicKey::from_parts(ed25519.clone(), ml_dsa);
        self.keys.write().insert(ed25519, key);
    }

    /// Replaces every binding with `keys`. Identities absent from `keys` are no longer
    /// accepted. If `keys` binds an identity twice, the last binding wins.
    pub fn replace(
        &self,
        keys: impl IntoIterator<Item = (ed25519::PublicKey, ml_dsa::PublicKey<MlDsa65>)>,
    ) {
        let keys = bindings(keys);
        *self.keys.write() = keys;
    }

    /// Returns the hybrid identity bound to `ed25519`, or `None` if it has no ML-DSA-65 key.
    pub fn get(&self, ed25519: &ed25519::PublicKey) -> Option<hybrid::PublicKey> {
        self.keys.read().get(ed25519).cloned()
    }

    /// Returns the suite to register for the peer named `ed25519`.
    ///
    /// A peer with a key gets a labeled suite carrying its hybrid identity, which runs SAKE V2.
    /// A peer without one gets the keyed suite, which no peer named by an Ed25519 key can
    /// satisfy: its name does not decode as a hybrid key, so a dial fails before it sends
    /// anything and a listener passes the suite over. Such a peer stays tracked but cannot
    /// connect, until a later peer set registers its key.
    pub fn suite(&self, ed25519: &ed25519::PublicKey) -> Suite {
        self.get(ed25519).map_or_else(Suite::keyed, Suite::labeled)
    }
}

impl FromIterator<(ed25519::PublicKey, ml_dsa::PublicKey<MlDsa65>)> for Directory {
    fn from_iter<T: IntoIterator<Item = (ed25519::PublicKey, ml_dsa::PublicKey<MlDsa65>)>>(
        keys: T,
    ) -> Self {
        Self {
            keys: Arc::new(RwLock::new(bindings(keys))),
        }
    }
}

/// Builds the map from Ed25519 identities to the hybrid keys they form with their ML-DSA-65 keys.
fn bindings(
    keys: impl IntoIterator<Item = (ed25519::PublicKey, ml_dsa::PublicKey<MlDsa65>)>,
) -> HashMap<ed25519::PublicKey, hybrid::PublicKey> {
    keys.into_iter()
        .map(|(ed25519, ml_dsa)| {
            let key = hybrid::PublicKey::from_parts(ed25519.clone(), ml_dsa);
            (ed25519, key)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_stream::sake;
    use commonware_utils::test_rng;

    #[test]
    fn insert_replace_get() {
        let mut rng = test_rng();
        let keys: Vec<_> = (0..3)
            .map(|_| hybrid::PrivateKey::random(&mut rng).public_key())
            .collect();
        let pair = |key: &hybrid::PublicKey| (key.ed25519().clone(), key.ml_dsa().clone());

        let directory: Directory = keys[..2].iter().map(pair).collect();
        let clone = directory.clone();
        assert_eq!(clone.get(keys[0].ed25519()), Some(keys[0].clone()));
        assert_eq!(clone.get(keys[1].ed25519()), Some(keys[1].clone()));
        assert_eq!(clone.get(keys[2].ed25519()), None);

        // Updates through one clone are seen through the other.
        let (ed25519, ml_dsa) = pair(&keys[2]);
        directory.insert(ed25519, ml_dsa);
        assert_eq!(clone.get(keys[2].ed25519()), Some(keys[2].clone()));

        // Rebinding an identity replaces its ML-DSA-65 key.
        let rebound =
            hybrid::PublicKey::from_parts(keys[0].ed25519().clone(), keys[1].ml_dsa().clone());
        directory.insert(rebound.ed25519().clone(), rebound.ml_dsa().clone());
        assert_eq!(clone.get(keys[0].ed25519()), Some(rebound));

        // Replacing drops every identity absent from the new set.
        directory.replace([pair(&keys[1])]);
        assert_eq!(clone.get(keys[0].ed25519()), None);
        assert_eq!(clone.get(keys[1].ed25519()), Some(keys[1].clone()));
        assert_eq!(clone.get(keys[2].ed25519()), None);
    }

    #[test]
    fn suite_carries_the_registered_key() {
        let key = hybrid::PrivateKey::random(test_rng()).public_key();
        let directory: Directory = [(key.ed25519().clone(), key.ml_dsa().clone())]
            .into_iter()
            .collect();
        assert_eq!(directory.suite(key.ed25519()), Suite::labeled(key.clone()));

        let unknown = ed25519::PrivateKey::from_seed(u64::MAX).public_key();
        let suite = directory.suite(&unknown);
        assert_eq!(suite, Suite::keyed());
        assert!(matches!(
            suite.handshake,
            sake::Suite::Keyed { version: None }
        ));
    }
}

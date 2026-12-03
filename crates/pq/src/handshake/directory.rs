//! The registry that binds each validator's Ed25519 identity to its Falcon-512 key.

use crate::{
    slhdsa::{self, SlhDsaSha2_128f},
    hybrid,
};
use commonware_cryptography::ed25519;
use commonware_utils::sync::RwLock;
use std::{collections::HashMap, sync::Arc};

/// Binds Ed25519 identities to Falcon-512 keys, so a handshake can authenticate a peer known
/// only by its Ed25519 identity with both halves of a hybrid signature.
///
/// The node fills it from onchain state. Clones share one map, so an update is seen by every
/// clone, including those held by handshakes in progress. A handshake looks a peer up once,
/// before it sends or verifies anything.
///
/// Invariant: every stored hybrid key's Ed25519 half equals its map key, as [Self::insert] and
/// [Self::replace] build it from the pair.
#[derive(Clone, Default)]
pub struct Directory {
    keys: Arc<RwLock<HashMap<ed25519::PublicKey, hybrid::PublicKey>>>,
}

impl Directory {
    /// Binds `ed25519` to `falcon`, replacing any key it was bound to.
    pub fn insert(&self, ed25519: ed25519::PublicKey, falcon: slhdsa::PublicKey<SlhDsaSha2_128f>) {
        let key = hybrid::PublicKey::from_parts(ed25519.clone(), falcon);
        self.keys.write().insert(ed25519, key);
    }

    /// Replaces every binding with `keys`. Identities absent from `keys` are no longer
    /// accepted. If `keys` binds an identity twice, the last binding wins.
    pub fn replace(
        &self,
        keys: impl IntoIterator<Item = (ed25519::PublicKey, slhdsa::PublicKey<SlhDsaSha2_128f>)>,
    ) {
        let keys = bindings(keys);
        *self.keys.write() = keys;
    }

    /// Returns the hybrid identity bound to `ed25519`, or `None` if it has no Falcon-512 key.
    pub fn get(&self, ed25519: &ed25519::PublicKey) -> Option<hybrid::PublicKey> {
        self.keys.read().get(ed25519).cloned()
    }
}

impl FromIterator<(ed25519::PublicKey, slhdsa::PublicKey<SlhDsaSha2_128f>)> for Directory {
    fn from_iter<T: IntoIterator<Item = (ed25519::PublicKey, slhdsa::PublicKey<SlhDsaSha2_128f>)>>(
        keys: T,
    ) -> Self {
        Self {
            keys: Arc::new(RwLock::new(bindings(keys))),
        }
    }
}

/// Builds the map from Ed25519 identities to the hybrid keys they form with their Falcon-512 keys.
fn bindings(
    keys: impl IntoIterator<Item = (ed25519::PublicKey, slhdsa::PublicKey<SlhDsaSha2_128f>)>,
) -> HashMap<ed25519::PublicKey, hybrid::PublicKey> {
    keys.into_iter()
        .map(|(ed25519, falcon)| {
            let key = hybrid::PublicKey::from_parts(ed25519.clone(), falcon);
            (ed25519, key)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_utils::test_rng;

    #[test]
    fn insert_replace_get() {
        let mut rng = test_rng();
        let keys: Vec<_> = (0..3)
            .map(|_| hybrid::PrivateKey::random(&mut rng).public_key())
            .collect();
        let pair = |key: &hybrid::PublicKey| (key.ed25519().clone(), key.falcon().clone());

        let directory: Directory = keys[..2].iter().map(pair).collect();
        let clone = directory.clone();
        assert_eq!(clone.get(keys[0].ed25519()), Some(keys[0].clone()));
        assert_eq!(clone.get(keys[1].ed25519()), Some(keys[1].clone()));
        assert_eq!(clone.get(keys[2].ed25519()), None);

        // Updates through one clone are seen through the other.
        let (ed25519, falcon) = pair(&keys[2]);
        directory.insert(ed25519, falcon);
        assert_eq!(clone.get(keys[2].ed25519()), Some(keys[2].clone()));

        // Rebinding an identity replaces its Falcon-512 key.
        let rebound =
            hybrid::PublicKey::from_parts(keys[0].ed25519().clone(), keys[1].falcon().clone());
        directory.insert(rebound.ed25519().clone(), rebound.falcon().clone());
        assert_eq!(clone.get(keys[0].ed25519()), Some(rebound));

        // Replacing drops every identity absent from the new set.
        directory.replace([pair(&keys[1])]);
        assert_eq!(clone.get(keys[0].ed25519()), None);
        assert_eq!(clone.get(keys[1].ed25519()), Some(keys[1].clone()));
        assert_eq!(clone.get(keys[2].ed25519()), None);
    }
}

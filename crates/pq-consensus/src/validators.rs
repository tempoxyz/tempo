//! A static validator set and its hash commitment.
//!
//! Without a DKG there is no BLS group key to act as the network identity.
//! The commitment to the validator set takes its place: a SHA-256 binary
//! Merkle tree over `(identity, SLH-DSA key)` pairs in participant order,
//! bound to the parameter set. A light client that trusts the commitment can
//! check a certificate given the signers' keys and their inclusion proofs.

use commonware_cryptography::{Hasher as _, PublicKey as IdentityKey, Sha256, sha256};
use commonware_storage::bmt;
use commonware_utils::{TryCollect as _, ordered::BiMap};

use crate::{
    scheme::{self, Scheme},
    slh_dsa::{self, ParameterSet},
};

/// Domain separator of a validator set commitment.
const COMMITMENT_DOMAIN: &[u8] = b"TEMPO_PQ_VALIDATOR_SET_V1";

/// The validators of an epoch: each identity and the SLH-DSA key it votes with.
#[derive(Clone, Debug)]
pub struct ValidatorSet<P: IdentityKey, PS: ParameterSet> {
    validators: BiMap<P, slh_dsa::PublicKey<PS>>,
}

impl<P: IdentityKey, PS: ParameterSet> ValidatorSet<P, PS> {
    /// Builds a set from `(identity, signing key)` pairs.
    ///
    /// Fails if the set is empty or an identity or signing key repeats.
    pub fn new(
        validators: impl IntoIterator<Item = (P, slh_dsa::PublicKey<PS>)>,
    ) -> Result<Self, Error> {
        let validators: BiMap<_, _> = validators
            .into_iter()
            .try_collect()
            .map_err(|_| Error::Duplicate)?;
        if validators.is_empty() {
            return Err(Error::Empty);
        }
        Ok(Self { validators })
    }

    /// The identity and signing key of each validator, in participant order.
    pub const fn validators(&self) -> &BiMap<P, slh_dsa::PublicKey<PS>> {
        &self.validators
    }

    /// The commitment that stands in for the network identity:
    /// `SHA-256(domain ‖ parameter set name ‖ n ‖ merkle root)`.
    pub fn commitment(&self) -> sha256::Digest {
        let mut tree = bmt::Builder::<Sha256>::new(self.validators.len());
        for (identity, key) in self.validators.iter_pairs() {
            tree.add(&Sha256::hash(&[identity.as_ref(), key.as_ref()]));
        }
        let root = tree.build().root();
        let count = u32::try_from(self.validators.len()).expect("validator count fits u32");
        Sha256::hash(&[
            COMMITMENT_DOMAIN,
            PS::NAME.as_bytes(),
            &count.to_be_bytes(),
            root.as_ref(),
        ])
    }

    /// A scheme that verifies this set's votes and certificates.
    pub fn verifier(&self, namespace: &[u8]) -> Result<Scheme<P, PS>, scheme::Error> {
        Scheme::verifier(namespace, self.validators.clone())
    }

    /// A scheme that signs with `private_key`, one of this set's signing keys.
    pub fn signer(
        &self,
        namespace: &[u8],
        private_key: slh_dsa::PrivateKey<PS>,
    ) -> Result<Scheme<P, PS>, scheme::Error> {
        Scheme::signer(namespace, self.validators.clone(), private_key)
    }
}

/// Errors building a [`ValidatorSet`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The set has no validators.
    #[error("validator set is empty")]
    Empty,
    /// Two validators share an identity or a signing key.
    #[error("validator set repeats an identity or signing key")]
    Duplicate,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Sha2_128f, Sha2_128s};
    use commonware_cryptography::{Signer as _, ed25519};

    fn validators(seeds: &[u64]) -> Vec<(ed25519::PublicKey, slh_dsa::PublicKey<Sha2_128f>)> {
        seeds
            .iter()
            .map(|seed| {
                (
                    ed25519::PrivateKey::from_seed(*seed).public_key(),
                    slh_dsa::PrivateKey::<Sha2_128f>::from_seed(*seed).public_key(),
                )
            })
            .collect()
    }

    #[test]
    fn commitment_binds_every_key() {
        let set = ValidatorSet::new(validators(&[1, 2, 3, 4])).unwrap();
        let reordered = ValidatorSet::new(validators(&[4, 3, 2, 1])).unwrap();
        assert_eq!(set.commitment(), reordered.commitment());

        let other = ValidatorSet::new(validators(&[1, 2, 3, 5])).unwrap();
        assert_ne!(set.commitment(), other.commitment());

        let mut swapped = validators(&[1, 2, 3, 4]);
        swapped[0].1 = slh_dsa::PrivateKey::<Sha2_128f>::from_seed(9).public_key();
        assert_ne!(
            set.commitment(),
            ValidatorSet::new(swapped).unwrap().commitment()
        );
    }

    #[test]
    fn commitment_binds_parameter_set() {
        let identity = ed25519::PrivateKey::from_seed(1).public_key();
        let fast = ValidatorSet::new([(
            identity.clone(),
            slh_dsa::PrivateKey::<Sha2_128f>::from_seed(1).public_key(),
        )])
        .unwrap();
        // Same key bytes under another parameter set.
        let small = ValidatorSet::new([(
            identity,
            commonware_codec::DecodeExt::decode(commonware_codec::Encode::encode(
                &fast.validators().values()[0],
            ))
            .unwrap(),
        )])
        .unwrap();
        let _: &ValidatorSet<_, Sha2_128s> = &small;
        assert_ne!(fast.commitment(), small.commitment());
    }

    #[test]
    fn rejects_empty_and_duplicate_sets() {
        assert_eq!(
            ValidatorSet::<ed25519::PublicKey, Sha2_128f>::new([]).unwrap_err(),
            Error::Empty
        );
        let mut duplicate = validators(&[1, 2]);
        duplicate[1].1 = duplicate[0].1.clone();
        assert_eq!(ValidatorSet::new(duplicate).unwrap_err(), Error::Duplicate);
    }
}

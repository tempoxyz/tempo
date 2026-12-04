//! Devnet key material for running the node with SLH-DSA consensus.
//!
//! **Insecure outside devnets.** A validator's SLH-DSA key is derived from
//! its Ed25519 consensus signing key, so both keys fall together, and the
//! SLH-DSA key gains no protection the Ed25519 key lacks. A production
//! deployment would generate SLH-DSA keys independently and register them
//! on chain.
//!
//! The SLH-DSA public keys are distributed in a validator file, one
//! validator per line: the hex Ed25519 identity, a space, and the hex
//! SLH-DSA public key. Blank lines and lines starting with `#` are ignored.

use bytes::Bytes;
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::{Hasher as _, Sha256, Signer as _, ed25519};

use crate::{
    VoteParameterSet,
    slh_dsa::{self, ParameterSet as _},
    validators::{self, ValidatorSet},
};

/// Domain separator of the SLH-DSA seed derivation.
const DERIVATION_DOMAIN: &[u8] = b"TEMPO_PQ_DEVNET_INSECURE_SLH_DSA_SEED_V1";

/// The validator set the node runs consensus with: Ed25519 identities, which
/// stay the p2p identities, voting with SLH-DSA keys.
pub type NodeValidatorSet = ValidatorSet<ed25519::PublicKey, VoteParameterSet>;

/// Derives the SLH-DSA vote key of the validator with Ed25519 signing key
/// `ed25519`: the seed is `SHA-256(domain ‖ i ‖ ed25519 secret)` for
/// `i = 0, 1, …`, concatenated and cut to the parameter set's seed length.
///
/// Insecure outside devnets, see the module documentation.
pub fn derive_signing_key(ed25519: &ed25519::PrivateKey) -> slh_dsa::PrivateKey<VoteParameterSet> {
    let secret = ed25519.encode();
    let mut seed = Vec::with_capacity(VoteParameterSet::SEED_BYTES);
    let mut counter = 0u8;
    while seed.len() < VoteParameterSet::SEED_BYTES {
        seed.extend_from_slice(Sha256::hash(&[DERIVATION_DOMAIN, &[counter], &secret]).as_ref());
        counter += 1;
    }
    seed.truncate(VoteParameterSet::SEED_BYTES);
    slh_dsa::PrivateKey::from_seed_bytes(&seed).expect("seed has the parameter set's length")
}

/// Formats the validator file line of the validator with Ed25519 signing key
/// `ed25519`, deriving its SLH-DSA key with [`derive_signing_key`].
pub fn validator_line(ed25519: &ed25519::PrivateKey) -> String {
    format!(
        "{} {}",
        const_hex::encode(ed25519.public_key().encode()),
        const_hex::encode(derive_signing_key(ed25519).public_key()),
    )
}

/// Parses a validator file, see the module documentation.
pub fn parse_validator_file(contents: &str) -> Result<NodeValidatorSet, Error> {
    let validators = contents
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(line_number, line)| {
            let invalid = || Error::InvalidLine(line_number);
            let (identity, signing_key) = line.split_once(' ').ok_or_else(invalid)?;
            let identity = const_hex::decode(identity.trim()).map_err(|_| invalid())?;
            let identity =
                ed25519::PublicKey::decode(Bytes::from(identity)).map_err(|_| invalid())?;
            let signing_key = const_hex::decode(signing_key.trim()).map_err(|_| invalid())?;
            let signing_key =
                slh_dsa::PublicKey::decode(Bytes::from(signing_key)).map_err(|_| invalid())?;
            Ok((identity, signing_key))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    ValidatorSet::new(validators).map_err(Error::Set)
}

/// Why a validator file could not be parsed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line is not two hex keys of the right lengths separated by a space.
    #[error("line {0} is not `<ed25519 key hex> <slh-dsa key hex>`")]
    InvalidLine(usize),
    /// The keys do not form a validator set.
    #[error("invalid validator set")]
    Set(#[source] validators::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(n: u64) -> Vec<ed25519::PrivateKey> {
        (0..n).map(ed25519::PrivateKey::from_seed).collect()
    }

    #[test]
    fn validator_file_roundtrips_derived_keys() {
        let keys = keys(4);
        let contents = format!(
            "# devnet\n\n{}\n",
            keys.iter()
                .map(validator_line)
                .collect::<Vec<_>>()
                .join("\n")
        );
        let set = parse_validator_file(&contents).unwrap();
        assert_eq!(set.validators().len(), keys.len());
        for key in &keys {
            assert_eq!(
                set.validators().get_value(&key.public_key()),
                Some(&derive_signing_key(key).public_key()),
            );
        }
    }

    #[test]
    fn derivation_is_deterministic_and_key_specific() {
        let keys = keys(2);
        assert_eq!(
            derive_signing_key(&keys[0]).public_key(),
            derive_signing_key(&keys[0].clone()).public_key(),
        );
        assert_ne!(
            derive_signing_key(&keys[0]).public_key(),
            derive_signing_key(&keys[1]).public_key(),
        );
    }

    #[test]
    fn malformed_line_is_rejected() {
        assert!(matches!(
            parse_validator_file("# header\nnot-hex"),
            Err(Error::InvalidLine(2))
        ));
        assert!(matches!(
            parse_validator_file(""),
            Err(Error::Set(validators::Error::Empty))
        ));
    }
}

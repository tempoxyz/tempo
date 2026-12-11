//! Hybrid X25519 + ML-KEM-768 key encapsulation in the X25519MLKEM768 layout of
//! [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).
//!
//! ```text
//! encapsulation key  | ML-KEM-768 encapsulation key (1184) | X25519 share (32)  |  1216 B
//! ciphertext         | ML-KEM-768 ciphertext (1088)        | X25519 share (32)  |  1120 B
//! shared secret      | ML-KEM-768 secret (32)              | X25519 secret (32) |    64 B
//! ```
//!
//! The two secrets are joined by plain concatenation. **This is not a general-purpose KEM**: the
//! concatenation does not bind the public values, so a caller must commit the whole encapsulation
//! key and the whole ciphertext to an authenticated transcript before the shared secret and
//! confirm the result, as the [handshake](crate::handshake) does (and as TLS does for RFC 10024).
//! A caller without such a transcript needs a combiner that hashes the public values in, such as
//! X-Wing.
//!
//! - An all-zero (non-contributory) X25519 result is rejected with [Error::NonContributory].
//! - ML-KEM decapsulation uses implicit rejection: a modified ML-KEM ciphertext yields an
//!   unrelated secret rather than an error, so the peers' key confirmations disagree.
//! - Every key pair is ephemeral: [DecapsulationKey::decapsulate] consumes the key.
//! - Given the same RNG output, generation and encapsulation are deterministic.
//!
//! Decapsulation keys, X25519 secrets and shared secrets zeroize on drop.

use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt as _, Write};
use commonware_cryptography::Secret;
use commonware_formatting::Hex;
use core::fmt::Debug;
use ml_kem::{Decapsulate as _, Encapsulate as _, KeyExport as _, KeyInit as _};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

const NAME: &str = "x25519_ml_kem_768";
const ML_KEM_ENCAPSULATION_KEY_LENGTH: usize = 1184;
const ML_KEM_CIPHERTEXT_LENGTH: usize = 1088;
const ML_KEM_SHARED_SECRET_LENGTH: usize = 32;
const X25519_LENGTH: usize = 32;

/// Length of a [SharedSecret]: the ML-KEM-768 secret followed by the X25519 secret.
pub const SHARED_SECRET_LENGTH: usize = ML_KEM_SHARED_SECRET_LENGTH + X25519_LENGTH;

/// The ML-KEM-768 shared secret followed by the X25519 shared secret, zeroized on drop.
pub type SharedSecret = Secret<[u8; SHARED_SECRET_LENGTH]>;

/// Errors returned by encapsulation and decapsulation.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The peer's X25519 share is a low-order point, so the X25519 result is all zeros.
    #[error("non-contributory X25519 share")]
    NonContributory,
}

/// Ephemeral hybrid decapsulation key: an ML-KEM-768 decapsulation key and an X25519 secret.
pub struct DecapsulationKey {
    ml_kem: ml_kem::DecapsulationKey768,
    x25519: Secret<x25519_dalek::EphemeralSecret>,
}

impl DecapsulationKey {
    /// Generates a fresh key pair, drawing the 64-byte ML-KEM-768 seed first and the X25519
    /// secret second.
    pub fn generate(mut rng: impl CryptoRng) -> (Self, EncapsulationKey) {
        let mut seed = Zeroizing::new(ml_kem::Seed::default());
        rng.fill_bytes(seed.as_mut_slice());
        let ml_kem = ml_kem::DecapsulationKey768::new(&seed);
        let x25519 = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
        let ek = EncapsulationKey {
            ml_kem: ml_kem.encapsulation_key().clone(),
            x25519: x25519_dalek::PublicKey::from(&x25519),
        };
        (
            Self {
                ml_kem,
                x25519: Secret::new(x25519),
            },
            ek,
        )
    }

    /// Recovers the shared secret from `ct`.
    ///
    /// A modified ML-KEM-768 half yields an unrelated ML-KEM secret (implicit rejection), not an
    /// error.
    ///
    /// # Errors
    ///
    /// Returns [Error::NonContributory] if the X25519 half of `ct` is a low-order point.
    pub fn decapsulate(self, ct: &Ciphertext) -> Result<SharedSecret, Error> {
        let ml_kem = Zeroizing::new(self.ml_kem.decapsulate(&ct.ml_kem));
        let x25519 = self.x25519.expose_unwrap().diffie_hellman(&ct.x25519);
        combine(&ml_kem, &x25519)
    }
}

/// Hybrid encapsulation key: an ML-KEM-768 encapsulation key followed by an X25519 share.
///
/// Decoding validates the ML-KEM-768 half (FIPS 203's modulus check), so a decoded key has
/// exactly one encoding. Any 32 bytes decode as an X25519 share; low-order shares are rejected by
/// [EncapsulationKey::encapsulate].
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsulationKey {
    ml_kem: ml_kem::EncapsulationKey768,
    x25519: x25519_dalek::PublicKey,
}

impl EncapsulationKey {
    /// Encapsulates a fresh shared secret to this key, drawing the ML-KEM-768 randomness first
    /// and the X25519 secret second.
    ///
    /// # Errors
    ///
    /// Returns [Error::NonContributory] if the X25519 half of this key is a low-order point.
    pub fn encapsulate(
        &self,
        mut rng: impl CryptoRng,
    ) -> Result<(Ciphertext, SharedSecret), Error> {
        let (ml_kem_ct, ml_kem_secret) = self.ml_kem.encapsulate_with_rng(&mut rng);
        let ml_kem_secret = Zeroizing::new(ml_kem_secret);
        let x25519 = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
        let ct = Ciphertext {
            ml_kem: ml_kem_ct,
            x25519: x25519_dalek::PublicKey::from(&x25519),
        };
        let secret = combine(&ml_kem_secret, &x25519.diffie_hellman(&self.x25519))?;
        Ok((ct, secret))
    }
}

impl Write for EncapsulationKey {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.ml_kem.to_bytes());
        buf.put_slice(self.x25519.as_bytes());
    }
}

impl Read for EncapsulationKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let ml_kem = <[u8; ML_KEM_ENCAPSULATION_KEY_LENGTH]>::read(buf)?;
        let ml_kem = ml_kem::EncapsulationKey768::new(&ml_kem.into())
            .map_err(|_| CodecError::Invalid(NAME, "invalid ML-KEM-768 encapsulation key"))?;
        let x25519 = <[u8; X25519_LENGTH]>::read(buf)?.into();
        Ok(Self { ml_kem, x25519 })
    }
}

impl FixedSize for EncapsulationKey {
    const SIZE: usize = ML_KEM_ENCAPSULATION_KEY_LENGTH + X25519_LENGTH;
}

impl Debug for EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}{}",
            Hex(self.ml_kem.to_bytes()),
            Hex(self.x25519.as_bytes())
        )
    }
}

/// Hybrid ciphertext: an ML-KEM-768 ciphertext followed by an X25519 share.
///
/// Every encoding of this length decodes. Its authenticity is established by the transcript that
/// commits it and by confirming the shared secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext {
    ml_kem: ml_kem::ml_kem_768::Ciphertext,
    x25519: x25519_dalek::PublicKey,
}

impl Write for Ciphertext {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.ml_kem);
        buf.put_slice(self.x25519.as_bytes());
    }
}

impl Read for Ciphertext {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let ml_kem = <[u8; ML_KEM_CIPHERTEXT_LENGTH]>::read(buf)?.into();
        let x25519 = <[u8; X25519_LENGTH]>::read(buf)?.into();
        Ok(Self { ml_kem, x25519 })
    }
}

impl FixedSize for Ciphertext {
    const SIZE: usize = ML_KEM_CIPHERTEXT_LENGTH + X25519_LENGTH;
}

impl Debug for Ciphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}{}", Hex(&self.ml_kem), Hex(self.x25519.as_bytes()))
    }
}

/// Concatenates the ML-KEM-768 secret and the X25519 secret, rejecting an all-zero X25519
/// result.
fn combine(
    ml_kem: &ml_kem::SharedKey,
    x25519: &x25519_dalek::SharedSecret,
) -> Result<SharedSecret, Error> {
    if !x25519.was_contributory() {
        return Err(Error::NonContributory);
    }
    let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
    let (ml_kem_half, x25519_half) = secret.split_at_mut(ML_KEM_SHARED_SECRET_LENGTH);
    ml_kem_half.copy_from_slice(ml_kem);
    x25519_half.copy_from_slice(x25519.as_bytes());
    Ok(Secret::new(*secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_formatting::hex;
    use commonware_utils::test_rng;
    use test_case::test_case;

    /// X25519 shares of order dividing 8 (u = 0 and u = 1), whose result is all zeros.
    const LOW_ORDER_SHARES: [[u8; X25519_LENGTH]; 2] = [[0; 32], {
        let mut one = [0; 32];
        one[0] = 1;
        one
    }];

    fn bytes(secret: &SharedSecret) -> [u8; SHARED_SECRET_LENGTH] {
        secret.expose(|secret| *secret)
    }

    /// Returns `encoded` with its last 32 bytes (the X25519 share) replaced by `share`.
    fn with_x25519_share(encoded: &[u8], share: [u8; X25519_LENGTH]) -> Vec<u8> {
        [&encoded[..encoded.len() - X25519_LENGTH], &share].concat()
    }

    #[test]
    fn sizes() {
        assert_eq!(EncapsulationKey::SIZE, 1216);
        assert_eq!(Ciphertext::SIZE, 1120);
        assert_eq!(SHARED_SECRET_LENGTH, 64);
        let mut rng = test_rng();
        let (_, ek) = DecapsulationKey::generate(&mut rng);
        let (ct, _) = ek.encapsulate(&mut rng).unwrap();
        assert_eq!(ek.encode().len(), 1216);
        assert_eq!(ct.encode().len(), 1120);
    }

    #[test]
    fn roundtrip() {
        let mut rng = test_rng();
        let (dk, ek) = DecapsulationKey::generate(&mut rng);
        let (ct, sent) = ek.encapsulate(&mut rng).unwrap();
        let received = dk.decapsulate(&ct).unwrap();
        assert_eq!(bytes(&sent), bytes(&received));
    }

    #[test]
    fn codec_roundtrip() {
        let mut rng = test_rng();
        let (_, ek) = DecapsulationKey::generate(&mut rng);
        let (ct, _) = ek.encapsulate(&mut rng).unwrap();
        assert_eq!(EncapsulationKey::decode(ek.encode()).unwrap(), ek);
        assert_eq!(Ciphertext::decode(ct.encode()).unwrap(), ct);
    }

    #[test]
    fn layout_is_ml_kem_then_x25519() {
        let mut rng = test_rng();
        let (_, ek) = DecapsulationKey::generate(&mut rng);
        let (ct, _) = ek.encapsulate(&mut rng).unwrap();
        let (encoded_ek, encoded_ct) = (ek.encode(), ct.encode());
        assert_eq!(encoded_ek[..1184], ek.ml_kem.to_bytes()[..]);
        assert_eq!(encoded_ek[1184..], ek.x25519.as_bytes()[..]);
        assert_eq!(encoded_ct[..1088], ct.ml_kem[..]);
        assert_eq!(encoded_ct[1088..], ct.x25519.as_bytes()[..]);
    }

    /// Pins the SHA-256 digest of `ek || ct || secret` derived from the test RNG, so that a change
    /// to either half, the layout, or the order of RNG draws fails here.
    #[test]
    fn conformance() {
        let mut rng = test_rng();
        let (_, ek) = DecapsulationKey::generate(&mut rng);
        let (ct, secret) = ek.encapsulate(&mut rng).unwrap();
        let digest = Sha256::hash(&[&ek.encode(), &ct.encode(), &bytes(&secret)]);
        assert_eq!(
            hex(&digest),
            "5b97b3186d10554b9258b173931d56d910d21eb4d44afca45ce7a270b6ef0160"
        );
    }

    #[test]
    fn deterministic_given_rng() {
        let run = || {
            let mut rng = test_rng();
            let (dk, ek) = DecapsulationKey::generate(&mut rng);
            let (ct, secret) = ek.encapsulate(&mut rng).unwrap();
            (dk.decapsulate(&ct).unwrap(), ek, ct, secret)
        };
        let (received_a, ek_a, ct_a, sent_a) = run();
        let (received_b, ek_b, ct_b, sent_b) = run();
        assert_eq!(ek_a, ek_b);
        assert_eq!(ct_a, ct_b);
        assert_eq!(bytes(&sent_a), bytes(&sent_b));
        assert_eq!(bytes(&received_a), bytes(&received_b));
    }

    /// Flipping a bit of either ciphertext half changes exactly the matching half of the
    /// decapsulated secret: ML-KEM's implicit rejection returns an unrelated ML-KEM secret, and
    /// X25519 computes a different (still contributory) result.
    #[test_case(0, 0..32 ; "ml-kem half")]
    #[test_case(1088, 32..64 ; "x25519 half")]
    fn tampered_ciphertext_changes_its_half_of_the_secret(
        index: usize,
        changed: core::ops::Range<usize>,
    ) {
        // Two copies of the same decapsulation key: decapsulation consumes it.
        let (dk, ek) = DecapsulationKey::generate(test_rng());
        let (tampered_dk, _) = DecapsulationKey::generate(test_rng());
        let (ct, sent) = ek.encapsulate(test_rng()).unwrap();
        let mut raw = ct.encode().to_vec();
        raw[index] ^= 1;
        let tampered = Ciphertext::decode(raw.to_vec()).unwrap();

        let (sent, received) = (
            bytes(&sent),
            bytes(&tampered_dk.decapsulate(&tampered).unwrap()),
        );
        assert_eq!(bytes(&dk.decapsulate(&ct).unwrap()), sent);
        for i in 0..SHARED_SECRET_LENGTH {
            if !changed.contains(&i) {
                assert_eq!(sent[i], received[i]);
            }
        }
        assert_ne!(sent[changed.clone()], received[changed]);
    }

    /// Encapsulating to a tampered key yields a secret the key's owner does not derive.
    #[test_case(0 ; "ml-kem half")]
    #[test_case(1184 ; "x25519 half")]
    fn tampered_encapsulation_key_changes_the_secret(index: usize) {
        let (dk, ek) = DecapsulationKey::generate(test_rng());
        let mut raw = ek.encode().to_vec();
        raw[index] ^= 1;
        let tampered = EncapsulationKey::decode(raw.to_vec()).unwrap();
        let (ct, sent) = tampered.encapsulate(test_rng()).unwrap();
        assert_ne!(bytes(&dk.decapsulate(&ct).unwrap()), bytes(&sent));
    }

    #[test]
    fn decode_rejects_invalid_ml_kem_encapsulation_key() {
        // Every 12-bit coefficient would be 4095, above the modulus 3329.
        let raw = [0xFF; EncapsulationKey::SIZE];
        assert!(matches!(
            EncapsulationKey::decode(raw.to_vec()),
            Err(CodecError::Invalid(
                NAME,
                "invalid ML-KEM-768 encapsulation key"
            ))
        ));
    }

    #[test]
    fn decode_rejects_wrong_length() {
        assert!(matches!(
            EncapsulationKey::decode(vec![0u8; EncapsulationKey::SIZE - 1]),
            Err(CodecError::EndOfBuffer)
        ));
        assert!(matches!(
            Ciphertext::decode(vec![0u8; Ciphertext::SIZE - 1]),
            Err(CodecError::EndOfBuffer)
        ));
        assert!(matches!(
            Ciphertext::decode(vec![0u8; Ciphertext::SIZE + 1]),
            Err(CodecError::ExtraData(1))
        ));
    }

    #[test_case(LOW_ORDER_SHARES[0] ; "zero")]
    #[test_case(LOW_ORDER_SHARES[1] ; "one")]
    fn low_order_encapsulation_key_share_rejected(share: [u8; X25519_LENGTH]) {
        let (_, ek) = DecapsulationKey::generate(test_rng());
        let ek = EncapsulationKey::decode(with_x25519_share(&ek.encode(), share).to_vec()).unwrap();
        assert_eq!(
            ek.encapsulate(test_rng()).err(),
            Some(Error::NonContributory)
        );
    }

    #[test_case(LOW_ORDER_SHARES[0] ; "zero")]
    #[test_case(LOW_ORDER_SHARES[1] ; "one")]
    fn low_order_ciphertext_share_rejected(share: [u8; X25519_LENGTH]) {
        let mut rng = test_rng();
        let (dk, ek) = DecapsulationKey::generate(&mut rng);
        let (ct, _) = ek.encapsulate(&mut rng).unwrap();
        let ct = Ciphertext::decode(with_x25519_share(&ct.encode(), share).to_vec()).unwrap();
        assert_eq!(dk.decapsulate(&ct).err(), Some(Error::NonContributory));
    }
}

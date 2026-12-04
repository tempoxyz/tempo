//! Hybrid X25519 + ML-KEM-768 key encapsulation for SAKE, in the X25519MLKEM768 layout of
//! [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).
//!
//! [X25519MlKem768] implements commonware's [Kem] by running commonware's two KEMs side by side:
//! [MlKem768] (FIPS 203, on aws-lc) and SAKE's [X25519]. Each half keeps its own checks.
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
//! confirm the result. SAKE does: it commits `X` (the encapsulation key) and `Y` (the ciphertext)
//! before the shared secret and derives both key confirmations from the transcript that follows.
//! TLS does the same for RFC 10024. A caller without such a transcript needs a combiner that hashes
//! the public values in, such as X-Wing.
//!
//! - Encapsulation returns `None` if either half of the key is rejected: an ML-KEM key that fails
//!   the FIPS 203 modulus check, or a low-order X25519 share.
//! - Decapsulation returns `None` for a low-order X25519 share. ML-KEM uses implicit rejection: a
//!   modified ML-KEM ciphertext yields an unrelated secret rather than `None`, and SAKE's key
//!   confirmation fails.
//! - Every key pair is ephemeral: decapsulation consumes the key.
//! - Given the same RNG output, generation and encapsulation are deterministic. The ML-KEM half
//!   draws first.
//!
//! Decapsulation keys and shared secrets zeroize on drop.

use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{
    Kem, Secret,
    handshake::sake::{EphemeralPublicKey, SecretKey, X25519},
    ml_kem::{self, MlKem768},
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

const ML_KEM_SHARED_SECRET_LENGTH: usize = 32;
const X25519_LENGTH: usize = 32;

/// Length of a shared secret: the ML-KEM-768 secret followed by the X25519 secret.
pub const SHARED_SECRET_LENGTH: usize = ML_KEM_SHARED_SECRET_LENGTH + X25519_LENGTH;

/// Hybrid X25519 + ML-KEM-768. The value names the type and holds no state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X25519MlKem768;

/// Ephemeral hybrid decapsulation key: an ML-KEM-768 decapsulation key and an X25519 secret.
pub struct DecapsulationKey {
    ml_kem: ml_kem::DecapsulationKey<MlKem768>,
    x25519: SecretKey,
}

/// Hybrid encapsulation key: an ML-KEM-768 encapsulation key followed by an X25519 share.
///
/// Any bytes of the right length decode. Encapsulation rejects an invalid ML-KEM half and a
/// low-order X25519 half.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulationKey {
    ml_kem: ml_kem::EncapsulationKey<MlKem768>,
    x25519: EphemeralPublicKey,
}

/// Hybrid ciphertext: an ML-KEM-768 ciphertext followed by an X25519 share.
///
/// Every encoding of this length decodes. Its authenticity is established by the transcript that
/// commits it and by confirming the shared secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    ml_kem: ml_kem::Ciphertext<MlKem768>,
    x25519: EphemeralPublicKey,
}

impl Kem for X25519MlKem768 {
    type DecapsulationKey = DecapsulationKey;
    type EncapsulationKey = EncapsulationKey;
    type Ciphertext = Ciphertext;
    type SharedSecret = [u8; SHARED_SECRET_LENGTH];

    fn generate(mut rng: impl CryptoRng) -> (DecapsulationKey, EncapsulationKey) {
        let (ml_kem_dk, ml_kem_ek) = MlKem768::generate(&mut rng);
        let (x25519_dk, x25519_ek) = X25519::generate(&mut rng);
        (
            DecapsulationKey {
                ml_kem: ml_kem_dk,
                x25519: x25519_dk,
            },
            EncapsulationKey {
                ml_kem: ml_kem_ek,
                x25519: x25519_ek,
            },
        )
    }

    fn encapsulate(
        mut rng: impl CryptoRng,
        ek: &EncapsulationKey,
    ) -> Option<(Ciphertext, Secret<Self::SharedSecret>)> {
        let (ml_kem_ct, ml_kem_secret) = MlKem768::encapsulate(&mut rng, &ek.ml_kem)?;
        let (x25519_ct, x25519_secret) = X25519::encapsulate(&mut rng, &ek.x25519)?;
        Some((
            Ciphertext {
                ml_kem: ml_kem_ct,
                x25519: x25519_ct,
            },
            combine(&ml_kem_secret, &x25519_secret),
        ))
    }

    fn decapsulate(dk: DecapsulationKey, ct: &Ciphertext) -> Option<Secret<Self::SharedSecret>> {
        let ml_kem_secret = MlKem768::decapsulate(dk.ml_kem, &ct.ml_kem)?;
        let x25519_secret = X25519::decapsulate(dk.x25519, &ct.x25519)?;
        Some(combine(&ml_kem_secret, &x25519_secret))
    }
}

/// Concatenates the ML-KEM-768 secret and the X25519 secret.
fn combine(
    ml_kem: &Secret<<MlKem768 as Kem>::SharedSecret>,
    x25519: &Secret<<X25519 as Kem>::SharedSecret>,
) -> Secret<[u8; SHARED_SECRET_LENGTH]> {
    let mut secret = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
    let (ml_kem_half, x25519_half) = secret.split_at_mut(ML_KEM_SHARED_SECRET_LENGTH);
    ml_kem.expose(|s| ml_kem_half.copy_from_slice(s.as_ref()));
    x25519.expose(|s| x25519_half.copy_from_slice(s.as_ref()));
    Secret::new(*secret)
}

impl Write for EncapsulationKey {
    fn write(&self, buf: &mut impl BufMut) {
        self.ml_kem.write(buf);
        self.x25519.write(buf);
    }
}

impl Read for EncapsulationKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            ml_kem: ReadExt::read(buf)?,
            x25519: ReadExt::read(buf)?,
        })
    }
}

impl FixedSize for EncapsulationKey {
    const SIZE: usize = ml_kem::EncapsulationKey::<MlKem768>::SIZE + EphemeralPublicKey::SIZE;
}

impl Write for Ciphertext {
    fn write(&self, buf: &mut impl BufMut) {
        self.ml_kem.write(buf);
        self.x25519.write(buf);
    }
}

impl Read for Ciphertext {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            ml_kem: ReadExt::read(buf)?,
            x25519: ReadExt::read(buf)?,
        })
    }
}

impl FixedSize for Ciphertext {
    const SIZE: usize = ml_kem::Ciphertext::<MlKem768>::SIZE + EphemeralPublicKey::SIZE;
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

    fn bytes(secret: &Secret<[u8; SHARED_SECRET_LENGTH]>) -> [u8; SHARED_SECRET_LENGTH] {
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
    }

    #[test]
    fn roundtrip() {
        let mut rng = test_rng();
        let (dk, ek) = X25519MlKem768::generate(&mut rng);
        let (ct, sent) = X25519MlKem768::encapsulate(&mut rng, &ek).unwrap();
        let received = X25519MlKem768::decapsulate(dk, &ct).unwrap();
        assert_eq!(bytes(&sent), bytes(&received));
    }

    #[test]
    fn codec_roundtrip() {
        let mut rng = test_rng();
        let (_, ek) = X25519MlKem768::generate(&mut rng);
        let (ct, _) = X25519MlKem768::encapsulate(&mut rng, &ek).unwrap();
        assert_eq!(EncapsulationKey::decode(ek.encode()).unwrap(), ek);
        assert_eq!(Ciphertext::decode(ct.encode()).unwrap(), ct);
    }

    #[test]
    fn layout_is_ml_kem_then_x25519() {
        let mut rng = test_rng();
        let (_, ek) = X25519MlKem768::generate(&mut rng);
        let (ct, _) = X25519MlKem768::encapsulate(&mut rng, &ek).unwrap();
        let (encoded_ek, encoded_ct) = (ek.encode(), ct.encode());
        assert_eq!(encoded_ek[..1184], ek.ml_kem.encode()[..]);
        assert_eq!(encoded_ek[1184..], ek.x25519.encode()[..]);
        assert_eq!(encoded_ct[..1088], ct.ml_kem.encode()[..]);
        assert_eq!(encoded_ct[1088..], ct.x25519.encode()[..]);
    }

    /// Each half of the shared secret is the secret of that half's KEM, so the hybrid adds no
    /// derivation of its own.
    #[test]
    fn secret_is_the_concatenation_of_both_halves() {
        let mut rng = test_rng();
        let (ml_kem_dk, ml_kem_ek) = MlKem768::generate(&mut rng);
        let (x25519_dk, x25519_ek) = X25519::generate(&mut rng);
        let (ct, secret) = X25519MlKem768::encapsulate(
            &mut rng,
            &EncapsulationKey {
                ml_kem: ml_kem_ek,
                x25519: x25519_ek,
            },
        )
        .unwrap();
        let ml_kem = MlKem768::decapsulate(ml_kem_dk, &ct.ml_kem).unwrap();
        let x25519 = X25519::decapsulate(x25519_dk, &ct.x25519).unwrap();
        let secret = bytes(&secret);
        ml_kem.expose(|s| assert_eq!(&secret[..32], s.as_ref()));
        x25519.expose(|s| assert_eq!(&secret[32..], s.as_ref()));
    }

    /// Pins the SHA-256 digest of `ek || ct || secret` derived from the test RNG, so that a change
    /// to either half, the layout, or the order of RNG draws fails here.
    #[test]
    fn conformance() {
        let mut rng = test_rng();
        let (_, ek) = X25519MlKem768::generate(&mut rng);
        let (ct, secret) = X25519MlKem768::encapsulate(&mut rng, &ek).unwrap();
        let digest = Sha256::hash(&[&ek.encode()[..], &ct.encode()[..], &bytes(&secret)[..]]);
        // The same digest as RustCrypto's ml-kem and x25519-dalek give for the same RNG draws, so this
        // matches an independent implementation of X25519MLKEM768.
        assert_eq!(
            hex(&digest),
            "5b97b3186d10554b9258b173931d56d910d21eb4d44afca45ce7a270b6ef0160"
        );
    }

    #[test]
    fn deterministic_given_rng() {
        let run = || {
            let mut rng = test_rng();
            let (dk, ek) = X25519MlKem768::generate(&mut rng);
            let (ct, secret) = X25519MlKem768::encapsulate(&mut rng, &ek).unwrap();
            (
                bytes(&X25519MlKem768::decapsulate(dk, &ct).unwrap()),
                ek,
                ct,
                bytes(&secret),
            )
        };
        assert_eq!(run(), run());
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
        let (dk, ek) = X25519MlKem768::generate(test_rng());
        let (tampered_dk, _) = X25519MlKem768::generate(test_rng());
        let (ct, sent) = X25519MlKem768::encapsulate(test_rng(), &ek).unwrap();
        let mut raw = ct.encode().to_vec();
        raw[index] ^= 1;
        let tampered = Ciphertext::decode(raw.to_vec()).unwrap();

        let sent = bytes(&sent);
        let received = bytes(&X25519MlKem768::decapsulate(tampered_dk, &tampered).unwrap());
        assert_eq!(bytes(&X25519MlKem768::decapsulate(dk, &ct).unwrap()), sent);
        for i in 0..SHARED_SECRET_LENGTH {
            if !changed.contains(&i) {
                assert_eq!(sent[i], received[i]);
            }
        }
        assert_ne!(sent[changed.clone()], received[changed]);
    }

    #[test]
    fn encapsulation_rejects_invalid_ml_kem_key() {
        // Every 12-bit coefficient would be 4095, above the modulus 3329.
        let (_, ek) = X25519MlKem768::generate(test_rng());
        let mut raw = ek.encode().to_vec();
        raw[..1184].fill(0xFF);
        let ek = EncapsulationKey::decode(raw.to_vec()).unwrap();
        assert!(X25519MlKem768::encapsulate(test_rng(), &ek).is_none());
    }

    #[test]
    fn decode_rejects_wrong_length() {
        assert!(matches!(
            EncapsulationKey::decode(vec![0u8; EncapsulationKey::SIZE - 1]),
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
        let (_, ek) = X25519MlKem768::generate(test_rng());
        let ek = EncapsulationKey::decode(with_x25519_share(&ek.encode(), share).to_vec()).unwrap();
        assert!(X25519MlKem768::encapsulate(test_rng(), &ek).is_none());
    }

    #[test_case(LOW_ORDER_SHARES[0] ; "zero")]
    #[test_case(LOW_ORDER_SHARES[1] ; "one")]
    fn low_order_ciphertext_share_rejected(share: [u8; X25519_LENGTH]) {
        let mut rng = test_rng();
        let (dk, ek) = X25519MlKem768::generate(&mut rng);
        let (ct, _) = X25519MlKem768::encapsulate(&mut rng, &ek).unwrap();
        let ct = Ciphertext::decode(with_x25519_share(&ct.encode(), share).to_vec()).unwrap();
        assert!(X25519MlKem768::decapsulate(dk, &ct).is_none());
    }
}

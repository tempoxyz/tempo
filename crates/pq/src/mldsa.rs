//! ML-DSA (FIPS 204) signatures implementing commonware's [Signer] and [Verifier], backed by
//! aws-lc-rs.
//!
//! A drop-in alternative to [crate::falcon] with the same key, signature and codec shape:
//! private keys are 32-byte seeds (the FIPS 204 ξ), public keys and signatures use the raw
//! FIPS 204 encodings at their fixed lengths. Signing is hedged: aws-lc mixes fresh randomness
//! into every signature, so two signatures of one message differ and both verify.
//!
//! [Signer]: commonware_cryptography::Signer
//! [Verifier]: commonware_cryptography::Verifier

use aws_lc_rs::signature::{
    ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
    ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
};
use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, Write, util::at_least};
use commonware_cryptography::Secret;
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span, union_unique};
use core::{
    cmp::Ordering,
    fmt::{Debug, Display},
    hash::{Hash, Hasher},
    marker::PhantomData,
    ops::Deref,
};
use ctutils::CtEq as _;
use rand_core::CryptoRng;
use std::sync::Arc;
use zeroize::Zeroizing;

const NAME: &str = "ml_dsa";
const PRIVATE_KEY_LENGTH: usize = 32;

mod sealed {
    /// Binds a [super::Variant] to its aws-lc-rs algorithms and encoding lengths.
    #[expect(unnameable_types, reason = "sealed: no other crate may implement it")]
    pub trait Sealed {
        const SIGNING: &'static super::PqdsaSigningAlgorithm;
        const VERIFICATION: &'static super::PqdsaVerificationAlgorithm;
        const PUBLIC_KEY_LENGTH: usize;
        const SIGNATURE_LENGTH: usize;
    }
}

/// An ML-DSA parameter set.
///
/// The trait is sealed: it is implemented only by [MlDsa44], [MlDsa65] and [MlDsa87].
pub trait Variant:
    sealed::Sealed
    + Clone
    + Copy
    + Debug
    + PartialEq
    + Eq
    + PartialOrd
    + Ord
    + Hash
    + Send
    + Sync
    + 'static
{
}

macro_rules! variant {
    ($(#[$doc:meta])* $name:ident, $signing:ident, $verification:ident, $pk:literal, $sig:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name;

        impl sealed::Sealed for $name {
            const SIGNING: &'static PqdsaSigningAlgorithm = &$signing;
            const VERIFICATION: &'static PqdsaVerificationAlgorithm = &$verification;
            const PUBLIC_KEY_LENGTH: usize = $pk;
            const SIGNATURE_LENGTH: usize = $sig;
        }

        impl Variant for $name {}
    };
}

variant!(
    /// ML-DSA-44 (NIST security category 2): 1312-byte public keys, 2420-byte signatures.
    MlDsa44,
    ML_DSA_44_SIGNING,
    ML_DSA_44,
    1312,
    2420
);
variant!(
    /// ML-DSA-65 (NIST security category 3, the level of ML-KEM-768): 1952-byte public keys,
    /// 3309-byte signatures.
    MlDsa65,
    ML_DSA_65_SIGNING,
    ML_DSA_65,
    1952,
    3309
);
variant!(
    /// ML-DSA-87 (NIST security category 5): 2592-byte public keys, 4627-byte signatures.
    MlDsa87,
    ML_DSA_87_SIGNING,
    ML_DSA_87,
    2592,
    4627
);

/// ML-DSA Private Key.
///
/// The key is identified by its 32-byte seed. The expanded key pair and the derived
/// [PublicKey] are computed once when the key is created or decoded and are shared between
/// clones.
#[derive(Clone)]
pub struct PrivateKey<V: Variant> {
    seed: Secret<[u8; PRIVATE_KEY_LENGTH]>,
    key_pair: Arc<PqdsaKeyPair>,
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    /// Generates the key pair determined by a seed.
    fn expand(seed: &[u8; PRIVATE_KEY_LENGTH]) -> Self {
        let key_pair =
            PqdsaKeyPair::from_seed(V::SIGNING, seed).expect("every 32-byte seed is a valid key");
        let raw = aws_lc_rs::signature::KeyPair::public_key(&key_pair)
            .as_ref()
            .to_vec();
        let public_key = PublicKey::new(raw).expect("generated public keys always decode");
        Self {
            seed: Secret::new(*seed),
            key_pair: Arc::new(key_pair),
            public_key,
        }
    }
}

impl<V: Variant> commonware_cryptography::PrivateKey for PrivateKey<V> {}

impl<V: Variant> commonware_cryptography::Signer for PrivateKey<V> {
    type Signature = Signature<V>;
    type PublicKey = PublicKey<V>;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        let payload = union_unique(namespace, msg);
        let mut raw = vec![0u8; V::SIGNATURE_LENGTH];
        let written = self
            .key_pair
            .sign(&payload, &mut raw)
            .expect("signing with a generated key cannot fail");
        debug_assert_eq!(written, V::SIGNATURE_LENGTH);
        Signature {
            raw: Bytes::from(raw),
            _variant: PhantomData,
        }
    }

    fn public_key(&self) -> Self::PublicKey {
        self.public_key.clone()
    }
}

impl<V: Variant> Random for PrivateKey<V> {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0u8; PRIVATE_KEY_LENGTH]);
        rng.fill_bytes(seed.as_mut_slice());
        Self::expand(&seed)
    }
}

impl<V: Variant> Write for PrivateKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.seed.expose(|seed| buf.put_slice(seed));
    }
}

impl<V: Variant> Read for PrivateKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        at_least(buf, PRIVATE_KEY_LENGTH)?;
        let mut seed = Zeroizing::new([0u8; PRIVATE_KEY_LENGTH]);
        buf.copy_to_slice(seed.as_mut_slice());
        Ok(Self::expand(&seed))
    }
}

impl<V: Variant> FixedSize for PrivateKey<V> {
    const SIZE: usize = PRIVATE_KEY_LENGTH;
}

impl<V: Variant> PartialEq for PrivateKey<V> {
    fn eq(&self, other: &Self) -> bool {
        self.seed.expose(|a| {
            other
                .seed
                .expose(|b| a.as_slice().ct_eq(b.as_slice()).into())
        })
    }
}

impl<V: Variant> Eq for PrivateKey<V> {}

impl<V: Variant> Debug for PrivateKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("seed", &self.seed)
            .finish_non_exhaustive()
    }
}

impl<V: Variant> Display for PrivateKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// ML-DSA Public Key.
///
/// Equality, ordering, and hashing use the raw FIPS 204 encoding. Decoding reads exactly the
/// variant's public key length; every byte string of that length is a valid encoding, so each
/// key has exactly one. Decoding parses the key once, and clones share it.
#[derive(Clone)]
pub struct PublicKey<V: Variant> {
    inner: Arc<PublicKeyInner>,
    _variant: PhantomData<V>,
}

struct PublicKeyInner {
    raw: Vec<u8>,
    key: ParsedPublicKey,
}

impl<V: Variant> PublicKey<V> {
    fn new(raw: Vec<u8>) -> Option<Self> {
        if raw.len() != V::PUBLIC_KEY_LENGTH {
            return None;
        }
        let key = ParsedPublicKey::new(V::VERIFICATION, &raw).ok()?;
        Some(Self {
            inner: Arc::new(PublicKeyInner { raw, key }),
            _variant: PhantomData,
        })
    }
}

impl<V: Variant> From<PrivateKey<V>> for PublicKey<V> {
    fn from(value: PrivateKey<V>) -> Self {
        value.public_key
    }
}

impl<V: Variant> commonware_cryptography::PublicKey for PublicKey<V> {}

impl<V: Variant> commonware_cryptography::Verifier for PublicKey<V> {
    type Signature = Signature<V>;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        self.inner
            .key
            .verify_sig(&union_unique(namespace, msg), &sig.raw)
            .is_ok()
    }
}

impl<V: Variant> Write for PublicKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.inner.raw);
    }
}

impl<V: Variant> Read for PublicKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        at_least(buf, Self::SIZE)?;
        let mut raw = vec![0u8; Self::SIZE];
        buf.copy_to_slice(&mut raw);
        Self::new(raw).ok_or(CodecError::Invalid(NAME, "Invalid PublicKey"))
    }
}

impl<V: Variant> FixedSize for PublicKey<V> {
    const SIZE: usize = V::PUBLIC_KEY_LENGTH;
}

impl<V: Variant> Span for PublicKey<V> {}

impl<V: Variant> Array for PublicKey<V> {}

impl<V: Variant> PartialEq for PublicKey<V> {
    fn eq(&self, other: &Self) -> bool {
        self.inner.raw == other.inner.raw
    }
}

impl<V: Variant> Eq for PublicKey<V> {}

impl<V: Variant> Ord for PublicKey<V> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.inner.raw.cmp(&other.inner.raw)
    }
}

impl<V: Variant> PartialOrd for PublicKey<V> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<V: Variant> Hash for PublicKey<V> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.inner.raw.hash(state);
    }
}

impl<V: Variant> AsRef<[u8]> for PublicKey<V> {
    fn as_ref(&self) -> &[u8] {
        &self.inner.raw
    }
}

impl<V: Variant> Deref for PublicKey<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.inner.raw
    }
}

impl<V: Variant> Debug for PublicKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.inner.raw))
    }
}

impl<V: Variant> Display for PublicKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.inner.raw))
    }
}

/// ML-DSA Signature.
///
/// Decoding checks only the length: FIPS 204 parses the hint encoding during verification,
/// which rejects every malformed signature. Decoding copies the signature out of its buffer:
/// signatures outlive the messages that carry them, so a retained signature must not keep a
/// pooled network buffer alive.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature<V: Variant> {
    raw: Bytes,
    _variant: PhantomData<V>,
}

impl<V: Variant> commonware_cryptography::Signature for Signature<V> {}

impl<V: Variant> Write for Signature<V> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.raw);
    }
}

impl<V: Variant> Read for Signature<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        at_least(buf, Self::SIZE)?;
        let mut raw = BytesMut::zeroed(Self::SIZE);
        buf.copy_to_slice(&mut raw);
        Ok(Self {
            raw: raw.freeze(),
            _variant: PhantomData,
        })
    }
}

impl<V: Variant> FixedSize for Signature<V> {
    const SIZE: usize = V::SIGNATURE_LENGTH;
}

impl<V: Variant> Span for Signature<V> {}

impl<V: Variant> Array for Signature<V> {}

impl<V: Variant> AsRef<[u8]> for Signature<V> {
    fn as_ref(&self) -> &[u8] {
        &self.raw
    }
}

impl<V: Variant> Deref for Signature<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.raw
    }
}

impl<V: Variant> Debug for Signature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for Signature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_utils::test_rng;

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test message";

    macro_rules! variant_tests {
        ($($test:ident),* $(,)?) => {
            mod ml_dsa_44 { $(#[test] fn $test() { super::$test::<super::MlDsa44>(); })* }
            mod ml_dsa_65 { $(#[test] fn $test() { super::$test::<super::MlDsa65>(); })* }
            mod ml_dsa_87 { $(#[test] fn $test() { super::$test::<super::MlDsa87>(); })* }
        };
    }

    fn private_key<V: Variant>(seed: u8) -> PrivateKey<V> {
        PrivateKey::decode([seed; PRIVATE_KEY_LENGTH].as_slice().to_vec()).unwrap()
    }

    fn sign_and_verify<V: Variant>() {
        let key = PrivateKey::<V>::random(test_rng());
        let public_key = key.public_key();
        let signature = key.sign(NAMESPACE, MESSAGE);
        assert_eq!(signature.len(), V::SIGNATURE_LENGTH);
        assert!(public_key.verify(NAMESPACE, MESSAGE, &signature));
        assert!(!public_key.verify(b"other-namespace", MESSAGE, &signature));
        assert!(!public_key.verify(NAMESPACE, b"other message", &signature));
        assert!(!public_key.verify(b"", MESSAGE, &signature));
        let other = private_key::<V>(9).public_key();
        assert!(!other.verify(NAMESPACE, MESSAGE, &signature));
    }

    fn hedged_signatures_differ_and_verify<V: Variant>() {
        let private_key = private_key::<V>(1);
        let a = private_key.sign(NAMESPACE, MESSAGE);
        let b = private_key.sign(NAMESPACE, MESSAGE);
        assert_ne!(a, b);
        assert!(private_key.public_key().verify(NAMESPACE, MESSAGE, &a));
        assert!(private_key.public_key().verify(NAMESPACE, MESSAGE, &b));
    }

    fn verify_rejects_tampered_signature<V: Variant>() {
        let private_key = private_key::<V>(2);
        let mut raw = private_key.sign(NAMESPACE, MESSAGE).to_vec();
        raw[V::SIGNATURE_LENGTH / 2] ^= 1;
        let tampered = Signature::<V>::decode(raw.clone()).unwrap();
        assert!(
            !private_key
                .public_key()
                .verify(NAMESPACE, MESSAGE, &tampered)
        );
        let mut raw = private_key.sign(NAMESPACE, MESSAGE).to_vec();
        *raw.last_mut().unwrap() ^= 0xff;
        let tampered = Signature::<V>::decode(raw.clone()).unwrap();
        assert!(
            !private_key
                .public_key()
                .verify(NAMESPACE, MESSAGE, &tampered)
        );
    }

    fn key_is_determined_by_seed<V: Variant>() {
        assert_eq!(
            private_key::<V>(3).public_key(),
            private_key::<V>(3).public_key()
        );
        assert_ne!(
            private_key::<V>(3).public_key(),
            private_key::<V>(4).public_key()
        );
    }

    fn codec_roundtrips<V: Variant>() {
        let private_key = private_key::<V>(5);
        let encoded = private_key.encode();
        assert_eq!(encoded.len(), PRIVATE_KEY_LENGTH);
        assert_eq!(PrivateKey::<V>::decode(encoded).unwrap(), private_key);

        let public_key = private_key.public_key();
        let encoded = public_key.encode();
        assert_eq!(encoded.len(), V::PUBLIC_KEY_LENGTH);
        assert_eq!(PublicKey::<V>::decode(encoded).unwrap(), public_key);

        let signature = private_key.sign(NAMESPACE, MESSAGE);
        let encoded = signature.encode();
        assert_eq!(encoded.len(), V::SIGNATURE_LENGTH);
        let decoded = Signature::<V>::decode(encoded).unwrap();
        assert_eq!(decoded, signature);
        assert!(public_key.verify(NAMESPACE, MESSAGE, &decoded));
    }

    fn decode_rejects_wrong_lengths<V: Variant>() {
        let public_key = private_key::<V>(6).public_key().to_vec();
        assert!(PublicKey::<V>::decode(public_key[..public_key.len() - 1].to_vec()).is_err());
        let mut long = public_key.clone();
        long.push(0);
        assert!(PublicKey::<V>::decode(long.clone()).is_err());

        let signature = private_key::<V>(6).sign(NAMESPACE, MESSAGE).to_vec();
        assert!(Signature::<V>::decode(signature[..signature.len() - 1].to_vec()).is_err());
        let mut long = signature.clone();
        long.push(0);
        assert!(Signature::<V>::decode(long.clone()).is_err());
    }

    fn private_key_redacted<V: Variant>() {
        let debug = format!("{:?}", private_key::<V>(7));
        assert!(!debug.contains("0707"));
    }

    variant_tests!(
        sign_and_verify,
        hedged_signatures_differ_and_verify,
        verify_rejects_tampered_signature,
        key_is_determined_by_seed,
        codec_roundtrips,
        decode_rejects_wrong_lengths,
        private_key_redacted,
    );
}

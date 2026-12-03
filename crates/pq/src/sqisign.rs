//! SQIsign (NIST additional signatures, round 3) signatures implementing commonware's [Signer]
//! and [Verifier], backed by the pure-Rust sqisign-rs.
//!
//! A drop-in alternative to [crate::falcon] with the same key, signature and codec shape:
//! private keys are 32-byte seeds that determine the key pair, public keys and signatures use
//! the round-3 specification encodings at their fixed lengths. Signing is deterministic: the
//! signing randomness is derived from the seed and the signed payload.
//!
//! SQIsign is not standardized, sqisign-rs is not audited, and SQIsign is not strongly
//! unforgeable: a valid signature has other encodings the verifier accepts. Nothing here may
//! rely on a signature's bytes being unique.
//!
//! [Signer]: commonware_cryptography::Signer
//! [Verifier]: commonware_cryptography::Verifier

use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, Write, util::at_least};
use commonware_cryptography::{Hasher as _, Secret, Sha256};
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
use rand_chacha_03::{ChaCha20Rng, rand_core::SeedableRng as _};
use rand_core::CryptoRng;
use std::sync::Arc;
use zeroize::Zeroizing;

const NAME: &str = "sqisign";
const PRIVATE_KEY_LENGTH: usize = 32;
const KEYGEN_DOMAIN: &[u8] = b"TEMPO_SQISIGN_KEYGEN_V1";
const SIGN_DOMAIN: &[u8] = b"TEMPO_SQISIGN_SIGN_V1";

mod sealed {
    /// Binds a [super::Variant] to its sqisign-rs level and encoding lengths.
    #[expect(unnameable_types, reason = "sealed: no other crate may implement it")]
    pub trait Sealed {
        type Level: sqisign_rs::SigningLevel<SecretKey: Send + Sync, Params: Send + Sync>
            + Send
            + Sync
            + 'static;
        const PUBLIC_KEY_LENGTH: usize;
        const SIGNATURE_LENGTH: usize;
    }
}

/// A SQIsign parameter set.
///
/// The trait is sealed: it is implemented only by [SqiSign1].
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

/// SQIsign NIST level I (round 3, `p = 3 * 2^324 - 1`): 83-byte public keys, 200-byte signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SqiSign1;

impl sealed::Sealed for SqiSign1 {
    type Level = sqisign_rs::Level1;
    const PUBLIC_KEY_LENGTH: usize = 83;
    const SIGNATURE_LENGTH: usize = 200;
}

impl Variant for SqiSign1 {}

/// Returns a ChaCha20 stream keyed by SHA-256 of the domain and the parts.
fn derived_rng(domain: &[u8], parts: &[&[u8]]) -> ChaCha20Rng {
    let mut hasher = Sha256::default();
    hasher.update(domain);
    for part in parts {
        hasher.update(&(part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let (_, digest) = hasher.finalize();
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(digest.as_ref());
    ChaCha20Rng::from_seed(*seed)
}

/// SQIsign Private Key.
///
/// The key is identified by its 32-byte seed. The signing key and the derived [PublicKey] are
/// computed once when the key is created or decoded and are shared between clones.
#[derive(Clone)]
pub struct PrivateKey<V: Variant> {
    seed: Secret<[u8; PRIVATE_KEY_LENGTH]>,
    signing_key: Arc<sqisign_rs::SigningKey<V::Level>>,
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    /// Generates the key pair determined by a seed.
    fn expand(seed: &[u8; PRIVATE_KEY_LENGTH]) -> Self {
        let (public_key, signing_key) =
            sqisign_rs::generate::<V::Level>(&mut derived_rng(KEYGEN_DOMAIN, &[seed]));
        let raw = public_key.to_bytes().to_vec();
        let public_key = PublicKey::new(raw).expect("generated public keys always decode");
        Self {
            seed: Secret::new(*seed),
            signing_key: Arc::new(signing_key),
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
        let mut rng = self
            .seed
            .expose(|seed| derived_rng(SIGN_DOMAIN, &[seed, &payload]));
        // The reference retries the negligible non-coprimality events; so does this.
        let signature = loop {
            if let Ok(signature) = self.signing_key.sign(&payload, &mut rng) {
                break signature;
            }
        };
        Signature {
            raw: Bytes::from(signature.to_bytes().to_vec()),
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

/// SQIsign Public Key.
///
/// Equality, ordering, and hashing use the encoding. Decoding rejects a non-canonical curve
/// coefficient, so each key has exactly one encoding. Decoding parses the key once, and clones
/// share it.
#[derive(Clone)]
pub struct PublicKey<V: Variant> {
    inner: Arc<PublicKeyInner<V>>,
}

struct PublicKeyInner<V: Variant> {
    raw: Vec<u8>,
    key: sqisign_rs::PublicKey<V::Level>,
}

impl<V: Variant> PublicKey<V> {
    fn new(raw: Vec<u8>) -> Option<Self> {
        let key = sqisign_rs::PublicKey::<V::Level>::from_bytes(&raw).ok()?;
        Some(Self {
            inner: Arc::new(PublicKeyInner { raw, key }),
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
        let Ok(signature) = sqisign_rs::Signature::<V::Level>::from_bytes(&sig.raw) else {
            return false;
        };
        self.inner
            .key
            .verify(&union_unique(namespace, msg), &signature)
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

/// SQIsign Signature.
///
/// Decoding rejects a non-canonical auxiliary curve coefficient; the verifier checks the rest.
/// Decoding copies the signature out of its buffer: signatures outlive the messages that carry
/// them, so a retained signature must not keep a pooled network buffer alive.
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
        let raw = raw.freeze();
        if sqisign_rs::Signature::<V::Level>::from_bytes(&raw).is_err() {
            return Err(CodecError::Invalid(NAME, "Invalid Signature"));
        }
        Ok(Self {
            raw,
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
    use super::{sealed::Sealed as _, *};
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_utils::test_rng;

    type V = SqiSign1;
    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test message";

    fn private_key(seed: u8) -> PrivateKey<V> {
        PrivateKey::decode([seed; PRIVATE_KEY_LENGTH].as_slice().to_vec()).unwrap()
    }

    #[test]
    fn sign_and_verify() {
        let key = PrivateKey::<V>::random(test_rng());
        let public_key = key.public_key();
        let signature = key.sign(NAMESPACE, MESSAGE);
        assert_eq!(signature.len(), V::SIGNATURE_LENGTH);
        assert!(public_key.verify(NAMESPACE, MESSAGE, &signature));
        assert!(!public_key.verify(b"other-namespace", MESSAGE, &signature));
        assert!(!public_key.verify(NAMESPACE, b"other message", &signature));
        assert!(
            !private_key(9)
                .public_key()
                .verify(NAMESPACE, MESSAGE, &signature)
        );
    }

    #[test]
    fn deterministic() {
        assert_eq!(private_key(3).public_key(), private_key(3).public_key());
        assert_ne!(private_key(3).public_key(), private_key(4).public_key());
        assert_eq!(
            private_key(3).sign(NAMESPACE, MESSAGE),
            private_key(3).sign(NAMESPACE, MESSAGE)
        );
    }

    #[test]
    fn codec_roundtrips() {
        let key = private_key(5);
        assert_eq!(PrivateKey::<V>::decode(key.encode()).unwrap(), key);
        let public_key = key.public_key();
        assert_eq!(public_key.encode().len(), V::PUBLIC_KEY_LENGTH);
        assert_eq!(
            PublicKey::<V>::decode(public_key.encode()).unwrap(),
            public_key
        );
        let signature = key.sign(NAMESPACE, MESSAGE);
        let decoded = Signature::<V>::decode(signature.encode()).unwrap();
        assert_eq!(decoded, signature);
        assert!(public_key.verify(NAMESPACE, MESSAGE, &decoded));
    }

    #[test]
    fn verify_rejects_tampered_signature() {
        let key = private_key(2);
        let mut raw = key.sign(NAMESPACE, MESSAGE).to_vec();
        *raw.last_mut().unwrap() ^= 1;
        if let Ok(tampered) = Signature::<V>::decode(raw) {
            assert!(!key.public_key().verify(NAMESPACE, MESSAGE, &tampered));
        }
    }

    #[test]
    fn decode_rejects_wrong_lengths() {
        let public_key = private_key(6).public_key().to_vec();
        assert!(PublicKey::<V>::decode(public_key[..public_key.len() - 1].to_vec()).is_err());
        let signature = private_key(6).sign(NAMESPACE, MESSAGE).to_vec();
        assert!(Signature::<V>::decode(signature[..signature.len() - 1].to_vec()).is_err());
    }

    #[test]
    fn private_key_redacted() {
        assert!(!format!("{:?}", private_key(7)).contains("0707"));
    }
}

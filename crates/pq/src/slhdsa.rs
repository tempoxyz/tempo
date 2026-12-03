//! SLH-DSA (FIPS 205) signatures implementing commonware's [Signer] and [Verifier], backed by
//! the slhdsa crate from danrobinson/rust-pq (the one tempoxyz/tempo#9660 uses).
//!
//! A drop-in alternative to [crate::falcon] with the same key, signature and codec shape:
//! private keys are 32-byte seeds that determine the key pair, public keys and signatures use
//! the FIPS 205 encodings at their fixed lengths. Signing is deterministic (FIPS 205
//! \`addrnd = PK.seed\`). The commonware namespace is bound into the signed message with
//! [union_unique] and the FIPS 205 context string is empty, as for the other schemes here.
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
    hash::Hash,
    marker::PhantomData,
    ops::Deref,
};
use ctutils::CtEq as _;
use rand_core::CryptoRng;
use std::sync::Arc;
use zeroize::Zeroizing;

const PRIVATE_KEY_LENGTH: usize = 32;
const KEYGEN_DOMAIN: &[u8] = b"TEMPO_SLHDSA_KEYGEN_V1";

mod sealed {
    /// Binds a [super::Variant] to its slhdsa parameter module.
    #[expect(unnameable_types, reason = "sealed: no other crate may implement it")]
    pub trait Sealed {
        const SEED_BYTES: usize;
        const PUBLIC_KEY_LENGTH: usize;
        const SIGNATURE_LENGTH: usize;
        /// Returns \`(SK, PK)\` for a seed of exactly SEED_BYTES.
        fn keygen(seed: &[u8]) -> (Vec<u8>, Vec<u8>);
        fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8>;
        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool;
    }
}

/// An SLH-DSA parameter set.
///
/// The trait is sealed: it is implemented only by [SlhDsaSha2_128f].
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

/// SLH-DSA-SHA2-128f: 32-byte public keys, 17,088-byte signatures, fast signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlhDsaSha2_128f;

impl sealed::Sealed for SlhDsaSha2_128f {
    const SEED_BYTES: usize = ::slhdsa::sha2_128f::params::SEED_BYTES;
    const PUBLIC_KEY_LENGTH: usize = ::slhdsa::sha2_128f::params::PK_BYTES;
    const SIGNATURE_LENGTH: usize = ::slhdsa::sha2_128f::params::SIG_BYTES;

    fn keygen(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let seed = seed.try_into().expect("seed is SEED_BYTES long");
        let mut sk = [0u8; ::slhdsa::sha2_128f::params::SK_BYTES];
        let mut pk = [0u8; ::slhdsa::sha2_128f::params::PK_BYTES];
        ::slhdsa::sha2_128f::keygen(seed, &mut sk, &mut pk);
        (sk.to_vec(), pk.to_vec())
    }

    fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
        let sk = sk.try_into().expect("private key is SK_BYTES long");
        ::slhdsa::sha2_128f::sign_deterministic(msg, &[], sk)
            .expect("the empty context is always accepted")
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let pk = pk.try_into().expect("public key is PK_BYTES long");
        ::slhdsa::sha2_128f::verify(msg, sig, &[], pk)
    }
}

impl Variant for SlhDsaSha2_128f {}

/// Expands a 32-byte seed into the SEED_BYTES of randomness FIPS 205 key generation takes.
fn expand_seed(seed: &[u8; PRIVATE_KEY_LENGTH], len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + 32));
    let mut counter = 0u8;
    while out.len() < len {
        let mut hasher = Sha256::default();
        hasher.update(KEYGEN_DOMAIN);
        hasher.update(&[counter]);
        hasher.update(seed);
        let (_, digest) = hasher.finalize();
        out.extend_from_slice(digest.as_ref());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// SLH-DSA Private Key.
///
/// The key is identified by its 32-byte seed. The expanded FIPS 205 secret key and the derived
/// [PublicKey] are computed once when the key is created or decoded and are shared between
/// clones.
#[derive(Clone)]
pub struct PrivateKey<V: Variant> {
    seed: Secret<[u8; PRIVATE_KEY_LENGTH]>,
    secret: Arc<Zeroizing<Vec<u8>>>,
    public_key: PublicKey<V>,
}

impl<V: Variant> PrivateKey<V> {
    fn expand(seed: &[u8; PRIVATE_KEY_LENGTH]) -> Self {
        let (secret, public) = V::keygen(&expand_seed(seed, V::SEED_BYTES));
        Self {
            seed: Secret::new(*seed),
            secret: Arc::new(Zeroizing::new(secret)),
            public_key: PublicKey {
                raw: Bytes::from(public),
                _variant: PhantomData,
            },
        }
    }
}

impl<V: Variant> commonware_cryptography::PrivateKey for PrivateKey<V> {}

impl<V: Variant> commonware_cryptography::Signer for PrivateKey<V> {
    type Signature = Signature<V>;
    type PublicKey = PublicKey<V>;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        let payload = union_unique(namespace, msg);
        Signature {
            raw: Bytes::from(V::sign(&self.secret, &payload)),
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

macro_rules! byte_array {
    ($(#[$doc:meta])* $name:ident, $len:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name<V: Variant> {
            raw: Bytes,
            _variant: PhantomData<V>,
        }

        impl<V: Variant> Write for $name<V> {
            fn write(&self, buf: &mut impl BufMut) {
                buf.put_slice(&self.raw);
            }
        }

        impl<V: Variant> Read for $name<V> {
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

        impl<V: Variant> FixedSize for $name<V> {
            const SIZE: usize = V::$len;
        }

        impl<V: Variant> Span for $name<V> {}

        impl<V: Variant> Array for $name<V> {}

        impl<V: Variant> Ord for $name<V> {
            fn cmp(&self, other: &Self) -> Ordering {
                self.raw.cmp(&other.raw)
            }
        }

        impl<V: Variant> PartialOrd for $name<V> {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        impl<V: Variant> AsRef<[u8]> for $name<V> {
            fn as_ref(&self) -> &[u8] {
                &self.raw
            }
        }

        impl<V: Variant> Deref for $name<V> {
            type Target = [u8];
            fn deref(&self) -> &[u8] {
                &self.raw
            }
        }

        impl<V: Variant> Debug for $name<V> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}", Hex(&self.raw))
            }
        }

        impl<V: Variant> Display for $name<V> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}", Hex(&self.raw))
            }
        }
    };
}

byte_array!(
    /// SLH-DSA Public Key (\`PK.seed || PK.root\`). Every encoding of the right length decodes.
    PublicKey,
    PUBLIC_KEY_LENGTH
);
byte_array!(
    /// SLH-DSA Signature. Every encoding of the right length decodes; the verifier checks it.
    /// Decoding copies the signature out of its buffer so a retained signature does not keep a
    /// pooled network buffer alive.
    Signature,
    SIGNATURE_LENGTH
);

impl<V: Variant> From<PrivateKey<V>> for PublicKey<V> {
    fn from(value: PrivateKey<V>) -> Self {
        value.public_key
    }
}

impl<V: Variant> commonware_cryptography::PublicKey for PublicKey<V> {}

impl<V: Variant> commonware_cryptography::Verifier for PublicKey<V> {
    type Signature = Signature<V>;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        V::verify(&self.raw, &union_unique(namespace, msg), &sig.raw)
    }
}

impl<V: Variant> commonware_cryptography::Signature for Signature<V> {}

#[cfg(test)]
mod tests {
    use super::{sealed::Sealed as _, *};
    use commonware_codec::{DecodeExt, Encode};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use commonware_utils::test_rng;

    type V = SlhDsaSha2_128f;
    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test message";

    fn private_key(seed: u8) -> PrivateKey<V> {
        PrivateKey::decode([seed; PRIVATE_KEY_LENGTH].as_slice().to_vec()).unwrap()
    }

    #[test]
    fn sizes() {
        assert_eq!(V::PUBLIC_KEY_LENGTH, 32);
        assert_eq!(V::SIGNATURE_LENGTH, 17_088);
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
        let tampered = Signature::<V>::decode(raw).unwrap();
        assert!(!key.public_key().verify(NAMESPACE, MESSAGE, &tampered));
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

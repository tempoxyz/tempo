//! SLH-DSA (FIPS 205) keys and signatures for Commonware's signing traits.
//!
//! The Commonware namespace of a signature is passed as the FIPS 205 context
//! string, so domain separation is native to the signature scheme rather than
//! prepended to the message. A context string is at most
//! [`MAX_CONTEXT_BYTES`] bytes: signing under a longer namespace panics and
//! verifying under one fails.
//!
//! Signing is deterministic (FIPS 205 `addrnd = PK.seed`), so the same key,
//! namespace and message always give the same signature.

use core::{
    fmt::{self, Debug, Display},
    hash::Hash,
    marker::PhantomData,
    ops::Deref,
};

use bytes::{BufMut, Bytes};
use commonware_codec::{Buf, Error, FixedSize, Read, Write};
use commonware_math::algebra::Random;
use commonware_utils::{Array, Span};
use rand_core::CryptoRng;

/// The longest context string FIPS 205 accepts.
pub const MAX_CONTEXT_BYTES: usize = 255;

/// Number of leading bytes [`Signature`]'s `Display` prints.
const DISPLAY_PREFIX_BYTES: usize = 8;

/// An SLH-DSA parameter set (FIPS 205, Table 2).
///
/// Implemented by zero-sized markers so that keys and signatures of different
/// sets are different types.
pub trait ParameterSet:
    Clone + Copy + Debug + Default + PartialEq + Eq + PartialOrd + Ord + Hash + Send + Sync + 'static
{
    /// The FIPS 205 name of the set, such as `SLH-DSA-SHA2-128f`.
    const NAME: &'static str;
    /// Bytes of randomness key generation consumes (`SK.seed ‖ SK.prf ‖ PK.seed`).
    const SEED_BYTES: usize;
    /// Length of an encoded private key (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`).
    const SK_BYTES: usize;
    /// Length of an encoded public key (`PK.seed ‖ PK.root`).
    const PK_BYTES: usize;
    /// Length of a signature.
    const SIG_BYTES: usize;

    /// Derives `(SK, PK)` from `seed`, which is exactly [`Self::SEED_BYTES`] long.
    fn keygen(seed: &[u8]) -> (Vec<u8>, Vec<u8>);

    /// Signs `msg` under context `ctx` with `sk`, which is exactly [`Self::SK_BYTES`]
    /// long. Returns `None` if `ctx` is longer than [`MAX_CONTEXT_BYTES`].
    fn sign(sk: &[u8], ctx: &[u8], msg: &[u8]) -> Option<Vec<u8>>;

    /// Verifies `sig` over `msg` under context `ctx` against `pk`, which is exactly
    /// [`Self::PK_BYTES`] long. False for a malformed signature or an overlong `ctx`.
    fn verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

macro_rules! parameter_set {
    ($(#[$doc:meta])* $marker:ident, $module:ident, $name:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $marker;

        impl ParameterSet for $marker {
            const NAME: &'static str = $name;
            const SEED_BYTES: usize = slhdsa::$module::params::SEED_BYTES;
            const SK_BYTES: usize = slhdsa::$module::params::SK_BYTES;
            const PK_BYTES: usize = slhdsa::$module::params::PK_BYTES;
            const SIG_BYTES: usize = slhdsa::$module::params::SIG_BYTES;

            fn keygen(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
                let seed = seed.try_into().expect("seed is SEED_BYTES long");
                let mut sk = [0u8; slhdsa::$module::params::SK_BYTES];
                let mut pk = [0u8; slhdsa::$module::params::PK_BYTES];
                slhdsa::$module::keygen(seed, &mut sk, &mut pk);
                (sk.to_vec(), pk.to_vec())
            }

            fn sign(sk: &[u8], ctx: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
                let sk = sk.try_into().expect("private key is SK_BYTES long");
                slhdsa::$module::sign_deterministic(msg, ctx, sk)
            }

            fn verify(pk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                let pk = pk.try_into().expect("public key is PK_BYTES long");
                slhdsa::$module::verify(msg, sig, ctx, pk)
            }
        }
    };
}

parameter_set!(
    /// SLH-DSA-SHA2-128f: 17,088-byte signatures, fast signing.
    Sha2_128f,
    sha2_128f,
    "SLH-DSA-SHA2-128f"
);
parameter_set!(
    /// SLH-DSA-SHA2-128s: 7,856-byte signatures, slow signing.
    Sha2_128s,
    sha2_128s,
    "SLH-DSA-SHA2-128s"
);

/// An SLH-DSA private key.
///
/// Holds its public key, which is the trailing half of the encoded private key.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKey<PS: ParameterSet> {
    secret: Bytes,
    public: PublicKey<PS>,
}

impl<PS: ParameterSet> PrivateKey<PS> {
    /// Derives a key pair from `seed`, which must be [`ParameterSet::SEED_BYTES`] long.
    ///
    /// Returns `None` for a seed of any other length.
    pub fn from_seed_bytes(seed: &[u8]) -> Option<Self> {
        if seed.len() != PS::SEED_BYTES {
            return None;
        }
        let (secret, public) = PS::keygen(seed);
        Some(Self {
            secret: secret.into(),
            public: PublicKey::from_bytes(public.into()),
        })
    }
}

impl<PS: ParameterSet> commonware_cryptography::Signer for PrivateKey<PS> {
    type Signature = Signature<PS>;
    type PublicKey = PublicKey<PS>;

    fn public_key(&self) -> Self::PublicKey {
        self.public.clone()
    }

    /// # Panics
    ///
    /// Panics if `namespace` is longer than [`MAX_CONTEXT_BYTES`]. Namespaces
    /// are local configuration, checked when a consensus scheme is built.
    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        let signature = PS::sign(&self.secret, namespace, msg)
            .expect("namespace must be at most MAX_CONTEXT_BYTES long");
        Signature::from_bytes(signature.into())
    }
}

impl<PS: ParameterSet> commonware_cryptography::PrivateKey for PrivateKey<PS> {}

impl<PS: ParameterSet> Random for PrivateKey<PS> {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = vec![0u8; PS::SEED_BYTES];
        rng.fill_bytes(&mut seed);
        Self::from_seed_bytes(&seed).expect("seed has SEED_BYTES")
    }
}

impl<PS: ParameterSet> Write for PrivateKey<PS> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.secret);
    }
}

impl<PS: ParameterSet> Read for PrivateKey<PS> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        let secret = read_exact(buf, PS::SK_BYTES)?;
        // FIPS 205 lays the private key out as `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`.
        let public = PublicKey::from_bytes(secret.slice(PS::SK_BYTES - PS::PK_BYTES..));
        Ok(Self { secret, public })
    }
}

impl<PS: ParameterSet> FixedSize for PrivateKey<PS> {
    const SIZE: usize = PS::SK_BYTES;
}

impl<PS: ParameterSet> Debug for PrivateKey<PS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// An SLH-DSA public key.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey<PS: ParameterSet> {
    bytes: Bytes,
    _set: PhantomData<PS>,
}

impl<PS: ParameterSet> PublicKey<PS> {
    const fn from_bytes(bytes: Bytes) -> Self {
        Self {
            bytes,
            _set: PhantomData,
        }
    }
}

impl<PS: ParameterSet> commonware_cryptography::Verifier for PublicKey<PS> {
    type Signature = Signature<PS>;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        PS::verify(&self.bytes, namespace, msg, &sig.bytes)
    }
}

impl<PS: ParameterSet> commonware_cryptography::PublicKey for PublicKey<PS> {}

impl<PS: ParameterSet> Write for PublicKey<PS> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.bytes);
    }
}

impl<PS: ParameterSet> Read for PublicKey<PS> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        read_exact(buf, PS::PK_BYTES).map(Self::from_bytes)
    }
}

impl<PS: ParameterSet> FixedSize for PublicKey<PS> {
    const SIZE: usize = PS::PK_BYTES;
}

impl<PS: ParameterSet> Span for PublicKey<PS> {}

impl<PS: ParameterSet> Array for PublicKey<PS> {}

impl<PS: ParameterSet> AsRef<[u8]> for PublicKey<PS> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<PS: ParameterSet> Deref for PublicKey<PS> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<PS: ParameterSet> Debug for PublicKey<PS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.bytes)
    }
}

impl<PS: ParameterSet> Display for PublicKey<PS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.bytes)
    }
}

/// An SLH-DSA signature.
///
/// Backed by reference-counted bytes, so clones of these multi-kilobyte
/// values are cheap.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature<PS: ParameterSet> {
    bytes: Bytes,
    _set: PhantomData<PS>,
}

impl<PS: ParameterSet> Signature<PS> {
    const fn from_bytes(bytes: Bytes) -> Self {
        Self {
            bytes,
            _set: PhantomData,
        }
    }
}

impl<PS: ParameterSet> commonware_cryptography::Signature for Signature<PS> {}

impl<PS: ParameterSet> Write for Signature<PS> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.bytes);
    }
}

impl<PS: ParameterSet> Read for Signature<PS> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
        read_exact(buf, PS::SIG_BYTES).map(Self::from_bytes)
    }
}

impl<PS: ParameterSet> FixedSize for Signature<PS> {
    const SIZE: usize = PS::SIG_BYTES;
}

impl<PS: ParameterSet> Span for Signature<PS> {}

impl<PS: ParameterSet> Array for Signature<PS> {}

impl<PS: ParameterSet> AsRef<[u8]> for Signature<PS> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<PS: ParameterSet> Deref for Signature<PS> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<PS: ParameterSet> Debug for Signature<PS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl<PS: ParameterSet> Display for Signature<PS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.bytes[..DISPLAY_PREFIX_BYTES.min(self.bytes.len())])?;
        write!(f, "…({} bytes)", self.bytes.len())
    }
}

fn read_exact(buf: &mut impl Buf, len: usize) -> Result<Bytes, Error> {
    if buf.remaining() < len {
        return Err(Error::EndOfBuffer);
    }
    Ok(buf.copy_to_bytes(len))
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::{Signer as _, Verifier as _};
    use test_case::test_case;

    const NAMESPACE: &[u8] = b"tempo-pq-test";

    fn sign_and_verify<PS: ParameterSet>() {
        let key = PrivateKey::<PS>::from_seed(7);
        let public = key.public_key();
        let signature = key.sign(NAMESPACE, b"message");
        assert_eq!(signature.len(), PS::SIG_BYTES);
        assert!(public.verify(NAMESPACE, b"message", &signature));
        assert!(!public.verify(NAMESPACE, b"other", &signature));
        assert!(!public.verify(b"other-namespace", b"message", &signature));
        assert!(
            !PrivateKey::<PS>::from_seed(8)
                .public_key()
                .verify(NAMESPACE, b"message", &signature)
        );
    }

    #[test]
    fn sign_and_verify_128f() {
        sign_and_verify::<Sha2_128f>();
    }

    #[test]
    fn sign_and_verify_128s() {
        sign_and_verify::<Sha2_128s>();
    }

    #[test]
    fn signing_is_deterministic() {
        let key = PrivateKey::<Sha2_128f>::from_seed(1);
        assert_eq!(key.sign(NAMESPACE, b"m"), key.sign(NAMESPACE, b"m"));
    }

    #[test]
    fn codec_round_trips() {
        let key = PrivateKey::<Sha2_128f>::from_seed(3);
        let decoded = PrivateKey::<Sha2_128f>::decode(key.encode()).unwrap();
        assert_eq!(decoded, key);
        assert_eq!(decoded.public_key(), key.public_key());

        let public = key.public_key();
        assert_eq!(public.encode().len(), Sha2_128f::PK_BYTES);
        assert_eq!(
            PublicKey::<Sha2_128f>::decode(public.encode()).unwrap(),
            public
        );

        let signature = key.sign(NAMESPACE, b"m");
        assert_eq!(
            Signature::<Sha2_128f>::decode(signature.encode()).unwrap(),
            signature
        );
    }

    #[test_case(0)]
    #[test_case(Sha2_128f::SIG_BYTES - 1)]
    fn short_signature_is_rejected(len: usize) {
        assert!(matches!(
            Signature::<Sha2_128f>::decode(Bytes::from(vec![0u8; len])),
            Err(Error::EndOfBuffer)
        ));
    }

    #[test]
    fn overlong_namespace_fails_verification() {
        let key = PrivateKey::<Sha2_128f>::from_seed(1);
        let signature = key.sign(NAMESPACE, b"m");
        let namespace = [0u8; MAX_CONTEXT_BYTES + 1];
        assert!(!key.public_key().verify(&namespace, b"m", &signature));
    }

    #[test]
    fn wrong_seed_length_is_rejected() {
        assert!(PrivateKey::<Sha2_128f>::from_seed_bytes(&[0u8; 47]).is_none());
        assert!(PrivateKey::<Sha2_128f>::from_seed_bytes(&[0u8; 48]).is_some());
    }
}

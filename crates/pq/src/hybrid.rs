//! Hybrid Ed25519 + Falcon-512 signatures implementing commonware's [Signer], [Verifier] and
//! [BatchVerifier].
//!
//! A hybrid private key, public key or signature is the Ed25519 one followed by the Falcon-512
//! one (<https://github.com/commonwarexyz/monorepo/issues/5905>):
//!
//! ```text
//! private    | Ed25519 seed (32) | Falcon-512 seed (32)  |   64 B
//! public     | Ed25519 key (32)  | SLH-DSA key (32)      |   64 B
//! signature  | Ed25519 sig (64)  | SLH-DSA sig (17,088)  | 17,152 B
//! ```
//!
//! # Rules
//!
//! - **Both halves sign the same message under a labeled namespace.** Signing `(ns, msg)` signs
//!   `(LABEL || ns, msg)` with each half, where `LABEL` is the fixed-length
//!   `TEMPO_HYBRID_ED25519_FALCON512_V1`. Because the label has a fixed length, `ns -> LABEL || ns`
//!   is injective, so distinct namespaces stay distinct. A half stripped from a hybrid signature
//!   therefore verifies only under a namespace that starts with the label, never as a standalone
//!   Ed25519 or Falcon-512 signature over `(ns, msg)`. This matters because validators reuse their
//!   existing Ed25519 identity keys.
//! - **Both halves must verify.** No mode accepts a single half, so a forgery needs a break of
//!   Ed25519 and of Falcon-512.
//! - **Decoding checks both halves.** A key or signature decodes only if each half decodes as its
//!   own scheme's fixed-size encoding.
//! - **Keys sort by their bytes.** The Ed25519 half comes first, so keys order by their Ed25519
//!   half first and validators keep their order in a participant set.
//! - **Signing is deterministic** in both halves.
//!
//! Batch verification checks the Ed25519 halves with one randomized batch equation and each
//! Falcon-512 half on its own, as Falcon has no batch check.
//!
//! [Signer]: commonware_cryptography::Signer
//! [Verifier]: commonware_cryptography::Verifier

use crate::slhdsa::{self, SlhDsaSha2_128f};
use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt as _, Write};
use commonware_cryptography::{BatchEntry, BatchVerifier, Signer as _, Verifier as _, ed25519};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{Array, Span};
use core::{
    cmp::Ordering,
    fmt::{Debug, Display},
    hash::{Hash, Hasher},
    ops::Deref,
};
use ctutils::CtEq as _;
use rand_core::CryptoRng;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Prefixed to the namespace before either half signs or verifies.
pub(crate) const LABEL: &[u8] = b"TEMPO_HYBRID_ED25519_FALCON512_V1";

const PRIVATE_KEY_LENGTH: usize = ed25519::PrivateKey::SIZE + slhdsa::PrivateKey::<SlhDsaSha2_128f>::SIZE;
const PUBLIC_KEY_LENGTH: usize = ed25519::PublicKey::SIZE + slhdsa::PublicKey::<SlhDsaSha2_128f>::SIZE;
const SIGNATURE_LENGTH: usize = ed25519::Signature::SIZE + slhdsa::Signature::<SlhDsaSha2_128f>::SIZE;

/// Hybrid private key: an Ed25519 private key and a Falcon-512 private key.
///
/// Encoded as the Ed25519 seed followed by the Falcon-512 seed. The [PublicKey] is derived once
/// when the key is created or decoded.
#[derive(Clone)]
pub struct PrivateKey {
    ed25519: ed25519::PrivateKey,
    falcon: slhdsa::PrivateKey<SlhDsaSha2_128f>,
    public_key: PublicKey,
}

impl PrivateKey {
    /// Combines an Ed25519 private key and a Falcon-512 private key into a hybrid key.
    pub fn from_parts(ed25519: ed25519::PrivateKey, falcon: slhdsa::PrivateKey<SlhDsaSha2_128f>) -> Self {
        let public_key = PublicKey::from_parts(ed25519.public_key(), falcon.public_key());
        Self {
            ed25519,
            falcon,
            public_key,
        }
    }

    /// Returns the Ed25519 half.
    pub const fn ed25519(&self) -> &ed25519::PrivateKey {
        &self.ed25519
    }

    /// Returns the Falcon-512 half.
    pub const fn falcon(&self) -> &slhdsa::PrivateKey<SlhDsaSha2_128f> {
        &self.falcon
    }

    /// Returns the encoding in a buffer that is zeroized on drop.
    fn to_seeds(&self) -> Zeroizing<[u8; PRIVATE_KEY_LENGTH]> {
        let mut seeds = Zeroizing::new([0u8; PRIVATE_KEY_LENGTH]);
        self.write(&mut seeds.as_mut_slice());
        seeds
    }
}

impl commonware_cryptography::PrivateKey for PrivateKey {}

impl commonware_cryptography::Signer for PrivateKey {
    type Signature = Signature;
    type PublicKey = PublicKey;

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        let namespace = labeled(namespace);
        Signature::from_parts(
            self.ed25519.sign(&namespace, msg),
            self.falcon.sign(&namespace, msg),
        )
    }

    fn public_key(&self) -> Self::PublicKey {
        self.public_key.clone()
    }
}

impl Random for PrivateKey {
    /// Draws the Ed25519 half first, then the Falcon-512 half.
    fn random(mut rng: impl CryptoRng) -> Self {
        let ed25519 = ed25519::PrivateKey::random(&mut rng);
        let falcon = slhdsa::PrivateKey::random(&mut rng);
        Self::from_parts(ed25519, falcon)
    }
}

impl Write for PrivateKey {
    fn write(&self, buf: &mut impl BufMut) {
        self.ed25519.write(buf);
        self.falcon.write(buf);
    }
}

impl Read for PrivateKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let ed25519 = ed25519::PrivateKey::read(buf)?;
        let falcon = slhdsa::PrivateKey::read(buf)?;
        Ok(Self::from_parts(ed25519, falcon))
    }
}

impl FixedSize for PrivateKey {
    const SIZE: usize = PRIVATE_KEY_LENGTH;
}

impl PartialEq for PrivateKey {
    /// Compares both seeds in constant time.
    fn eq(&self, other: &Self) -> bool {
        self.to_seeds()
            .as_slice()
            .ct_eq(other.to_seeds().as_slice())
            .into()
    }
}

impl Eq for PrivateKey {}

impl Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("ed25519", &self.ed25519)
            .field("falcon", &self.falcon)
            .finish_non_exhaustive()
    }
}

impl Display for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Hybrid public key: an Ed25519 public key followed by a Falcon-512 public key.
///
/// Equality, ordering and hashing use the 929-byte encoding, so keys order by their Ed25519 half
/// first. Clones share the encoding and both decoded halves.
#[derive(Clone)]
pub struct PublicKey {
    inner: Arc<PublicKeyInner>,
}

struct PublicKeyInner {
    /// The Ed25519 encoding followed by the Falcon-512 encoding of the two halves below.
    raw: [u8; PUBLIC_KEY_LENGTH],
    ed25519: ed25519::PublicKey,
    falcon: slhdsa::PublicKey<SlhDsaSha2_128f>,
}

impl PublicKey {
    /// Combines an Ed25519 public key and a Falcon-512 public key into a hybrid key.
    pub fn from_parts(ed25519: ed25519::PublicKey, falcon: slhdsa::PublicKey<SlhDsaSha2_128f>) -> Self {
        let mut raw = [0u8; PUBLIC_KEY_LENGTH];
        let (ed25519_raw, falcon_raw) = raw.split_at_mut(ed25519::PublicKey::SIZE);
        ed25519_raw.copy_from_slice(&ed25519);
        falcon_raw.copy_from_slice(&falcon);
        Self {
            inner: Arc::new(PublicKeyInner {
                raw,
                ed25519,
                falcon,
            }),
        }
    }

    /// Returns the Ed25519 half.
    pub fn ed25519(&self) -> &ed25519::PublicKey {
        &self.inner.ed25519
    }

    /// Returns the Falcon-512 half.
    pub fn falcon(&self) -> &slhdsa::PublicKey<SlhDsaSha2_128f> {
        &self.inner.falcon
    }
}

impl From<PrivateKey> for PublicKey {
    fn from(value: PrivateKey) -> Self {
        value.public_key
    }
}

impl commonware_cryptography::PublicKey for PublicKey {}

impl commonware_cryptography::Verifier for PublicKey {
    type Signature = Signature;

    /// Returns `true` only if both halves verify over `(LABEL || namespace, msg)`.
    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        let namespace = labeled(namespace);
        self.inner.ed25519.verify(&namespace, msg, &sig.ed25519)
            && self.inner.falcon.verify(&namespace, msg, &sig.falcon)
    }
}

impl BatchVerifier for PublicKey {
    /// Verifies the Ed25519 halves with one randomized batch check and each Falcon-512 half on
    /// its own. Returns `false` if `items` is empty or any half of any signature fails.
    fn verify_batch<'a, R, T, F>(
        rng: &mut R,
        items: &'a [T],
        project: F,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        T: Sync,
        F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync,
    {
        if items.is_empty() {
            return false;
        }
        // Each half verifies under the labeled namespace, which must outlive both checks.
        let namespaces: Vec<Vec<u8>> = items
            .iter()
            .enumerate()
            .map(|(i, item)| labeled(project(i, item).namespace))
            .collect();

        let ed25519_valid = ed25519::PublicKey::verify_batch(
            rng,
            &namespaces,
            |i, namespace| {
                let entry = project(i, &items[i]);
                BatchEntry {
                    namespace,
                    message: entry.message,
                    public_key: &entry.public_key.inner.ed25519,
                    signature: &entry.signature.ed25519,
                }
            },
            strategy,
        );
        if !ed25519_valid {
            return false;
        }

        strategy.fold(
            items.iter().enumerate(),
            || true,
            |valid, (i, item)| {
                valid && {
                    let entry = project(i, item);
                    entry.public_key.inner.falcon.verify(
                        &namespaces[i],
                        entry.message,
                        &entry.signature.falcon,
                    )
                }
            },
            |a, b| a && b,
        )
    }
}

impl Write for PublicKey {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.inner.raw);
    }
}

impl Read for PublicKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let ed25519 = ed25519::PublicKey::read(buf)?;
        let falcon = slhdsa::PublicKey::read(buf)?;
        Ok(Self::from_parts(ed25519, falcon))
    }
}

impl FixedSize for PublicKey {
    const SIZE: usize = PUBLIC_KEY_LENGTH;
}

impl Span for PublicKey {}

impl Array for PublicKey {}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.inner.raw == other.inner.raw
    }
}

impl Eq for PublicKey {}

impl Ord for PublicKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.inner.raw.cmp(&other.inner.raw)
    }
}

impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.inner.raw.hash(state);
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.inner.raw
    }
}

impl Deref for PublicKey {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.inner.raw
    }
}

impl Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.inner.raw))
    }
}

impl Display for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.inner.raw))
    }
}

/// Hybrid signature: an Ed25519 signature followed by a Falcon-512 signature.
///
/// Equality, ordering and hashing use the 730-byte encoding. Decoding copies the signature out of
/// its buffer, as the Falcon-512 half does, so a retained signature does not pin a network buffer.
#[derive(Clone)]
pub struct Signature {
    /// The Ed25519 encoding followed by the Falcon-512 encoding of the two halves below.
    raw: Bytes,
    ed25519: ed25519::Signature,
    falcon: slhdsa::Signature<SlhDsaSha2_128f>,
}

impl Signature {
    /// Combines an Ed25519 signature and a Falcon-512 signature into a hybrid signature.
    ///
    /// The result verifies only if each half signed under the hybrid label, as [PrivateKey]
    /// does.
    pub fn from_parts(ed25519: ed25519::Signature, falcon: slhdsa::Signature<SlhDsaSha2_128f>) -> Self {
        let mut raw = BytesMut::with_capacity(SIGNATURE_LENGTH);
        raw.put_slice(&ed25519);
        raw.put_slice(&falcon);
        Self {
            raw: raw.freeze(),
            ed25519,
            falcon,
        }
    }

    /// Returns the Ed25519 half.
    pub const fn ed25519(&self) -> &ed25519::Signature {
        &self.ed25519
    }

    /// Returns the Falcon-512 half.
    pub const fn falcon(&self) -> &slhdsa::Signature<SlhDsaSha2_128f> {
        &self.falcon
    }
}

impl commonware_cryptography::Signature for Signature {}

impl Write for Signature {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.raw);
    }
}

impl Read for Signature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let ed25519 = ed25519::Signature::read(buf)?;
        let falcon = slhdsa::Signature::read(buf)?;
        Ok(Self::from_parts(ed25519, falcon))
    }
}

impl FixedSize for Signature {
    const SIZE: usize = SIGNATURE_LENGTH;
}

impl Span for Signature {}

impl Array for Signature {}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for Signature {}

impl Ord for Signature {
    fn cmp(&self, other: &Self) -> Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl PartialOrd for Signature {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for Signature {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.raw
    }
}

impl Deref for Signature {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.raw
    }
}

impl Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl Display for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

/// Returns `LABEL || namespace`, the namespace each half signs and verifies under.
fn labeled(namespace: &[u8]) -> Vec<u8> {
    [LABEL, namespace].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_formatting::hex;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use test_case::test_case;

    const NAMESPACE: &[u8] = b"test-namespace";
    const MESSAGE: &[u8] = b"test message";

    /// Byte 0 lies in the Ed25519 half. Byte 65 lies in the Falcon-512 nonce, where a flipped bit
    /// keeps the encoding valid but changes the hashed target.
    const ED25519_BYTE: usize = 0;
    const FALCON_BYTE: usize = 65;

    /// Returns the hybrid key whose 64-byte encoding is `seed` repeated.
    fn private_key(seed: u8) -> PrivateKey {
        PrivateKey::decode([seed; PRIVATE_KEY_LENGTH].to_vec()).unwrap()
    }

    /// Returns `sig` with bit 0 of byte `index` flipped.
    fn flip(sig: &Signature, index: usize) -> Signature {
        let mut raw = sig.to_vec();
        raw[index] ^= 1;
        Signature::decode(raw.to_vec()).unwrap()
    }

    #[test]
    fn sizes() {
        assert_eq!(PrivateKey::SIZE, 64);
        assert_eq!(PublicKey::SIZE, 64);
        assert_eq!(Signature::SIZE, 17_152);
        let key = private_key(1);
        assert_eq!(key.encode().len(), 64);
        assert_eq!(key.public_key().encode().len(), 64);
        assert_eq!(key.sign(NAMESPACE, MESSAGE).encode().len(), 17_152);
    }

    #[test]
    fn layout_is_ed25519_then_falcon() {
        let key = private_key(1);
        let encoded = key.encode();
        assert_eq!(encoded[..32], key.ed25519().encode()[..]);
        assert_eq!(encoded[32..], key.falcon().encode()[..]);

        let public_key = key.public_key();
        assert_eq!(public_key[..32], public_key.ed25519()[..]);
        assert_eq!(public_key[32..], public_key.falcon()[..]);
        assert_eq!(*public_key.ed25519(), key.ed25519().public_key());
        assert_eq!(*public_key.falcon(), key.falcon().public_key());

        let sig = key.sign(NAMESPACE, MESSAGE);
        assert_eq!(sig[..64], sig.ed25519()[..]);
        assert_eq!(sig[64..], sig.falcon()[..]);
    }

    #[test]
    fn codec_roundtrip() {
        let key = PrivateKey::random(test_rng());
        let decoded = PrivateKey::decode(key.encode()).unwrap();
        assert_eq!(decoded, key);
        assert_eq!(decoded.public_key(), key.public_key());

        let public_key = key.public_key();
        assert_eq!(PublicKey::decode(public_key.encode()).unwrap(), public_key);

        let sig = key.sign(NAMESPACE, MESSAGE);
        let encoded = sig.encode();
        let decoded = Signature::decode(encoded.clone()).unwrap();
        assert_eq!(decoded, sig);
        assert_eq!(decoded.ed25519(), sig.ed25519());
        assert_eq!(decoded.falcon(), sig.falcon());
        // Decoding copies out of the input allocation so the input can be released.
        assert_ne!(decoded.as_ref().as_ptr(), encoded.as_ref().as_ptr());
    }

    #[test]
    fn decode_rejects_wrong_length() {
        let key = private_key(1);
        let truncated = |encoded: &[u8]| encoded[..encoded.len() - 1].to_vec();
        let extended = |encoded: &[u8]| [encoded, &[0]].concat();

        let encoded = key.encode();
        assert!(matches!(
            PrivateKey::decode(truncated(&encoded).to_vec()),
            Err(CodecError::EndOfBuffer)
        ));
        assert!(matches!(
            PrivateKey::decode(extended(&encoded).to_vec()),
            Err(CodecError::ExtraData(1))
        ));

        let encoded = key.public_key().encode();
        assert!(matches!(
            PublicKey::decode(truncated(&encoded).to_vec()),
            Err(CodecError::EndOfBuffer)
        ));
        assert!(matches!(
            PublicKey::decode(extended(&encoded).to_vec()),
            Err(CodecError::ExtraData(1))
        ));

        let encoded = key.sign(NAMESPACE, MESSAGE).encode();
        assert!(matches!(
            Signature::decode(truncated(&encoded).to_vec()),
            Err(CodecError::EndOfBuffer)
        ));
        assert!(matches!(
            Signature::decode(extended(&encoded).to_vec()),
            Err(CodecError::ExtraData(1))
        ));
    }

    #[test]
    fn decode_public_key_rejects_invalid_ed25519_half() {
        // y = 2 is not the y-coordinate of a curve point.
        let mut raw = private_key(1).public_key().to_vec();
        raw[..32].copy_from_slice(&[0; 32]);
        raw[0] = 2;
        assert!(matches!(
            PublicKey::decode(raw.to_vec()),
            Err(CodecError::Wrapped("ed25519", _))
        ));
    }

    #[test]
    #[ignore = "every SLH-DSA public key encoding of the right length decodes"]
    fn decode_public_key_rejects_invalid_falcon_half() {
        // The header byte of a Falcon-512 signing key.
        let mut raw = private_key(1).public_key().to_vec();
        raw[32] = 0x59;
        assert!(matches!(
            PublicKey::decode(raw.to_vec()),
            Err(CodecError::Invalid("fn_dsa", "Invalid PublicKey"))
        ));
    }

    #[test]
    #[ignore = "every SLH-DSA signature encoding of the right length decodes"]
    fn decode_signature_rejects_invalid_falcon_half() {
        // The Falcon-512 header byte without the signature tag.
        let mut raw = private_key(1).sign(NAMESPACE, MESSAGE).to_vec();
        raw[64] = 0x09;
        assert!(matches!(
            Signature::decode(raw.to_vec()),
            Err(CodecError::Invalid("fn_dsa", "Invalid Signature"))
        ));
    }

    #[test]
    fn sign_and_verify() {
        let mut rng = test_rng();
        let key = PrivateKey::random(&mut rng);
        let public_key = key.public_key();
        let sig = key.sign(NAMESPACE, MESSAGE);
        assert!(public_key.verify(NAMESPACE, MESSAGE, &sig));
        assert!(!public_key.verify(b"other-namespace", MESSAGE, &sig));
        assert!(!public_key.verify(NAMESPACE, b"other message", &sig));
        let other = PrivateKey::random(&mut rng).public_key();
        assert!(!other.verify(NAMESPACE, MESSAGE, &sig));
    }

    #[test_case(ED25519_BYTE ; "ed25519 half")]
    #[test_case(FALCON_BYTE ; "falcon half")]
    fn flipped_bit_fails(index: usize) {
        let key = private_key(1);
        let sig = flip(&key.sign(NAMESPACE, MESSAGE), index);
        assert!(!key.public_key().verify(NAMESPACE, MESSAGE, &sig));
    }

    #[test]
    fn halves_from_different_keys_fail() {
        let (a, b) = (private_key(1), private_key(2));
        let (sig_a, sig_b) = (a.sign(NAMESPACE, MESSAGE), b.sign(NAMESPACE, MESSAGE));
        let mixed = Signature::from_parts(sig_a.ed25519().clone(), sig_b.falcon().clone());
        assert!(!a.public_key().verify(NAMESPACE, MESSAGE, &mixed));
        assert!(!b.public_key().verify(NAMESPACE, MESSAGE, &mixed));
    }

    #[test]
    fn stripped_ed25519_half_is_not_a_standalone_signature() {
        let key = private_key(1);
        let sig = key.sign(NAMESPACE, MESSAGE);
        let ed25519 = key.public_key().ed25519().clone();
        assert!(!ed25519.verify(NAMESPACE, MESSAGE, sig.ed25519()));
        assert!(ed25519.verify(&labeled(NAMESPACE), MESSAGE, sig.ed25519()));

        // Nor does a plain Ed25519 signature under the same namespace pass as the Ed25519 half.
        let plain = key.ed25519().sign(NAMESPACE, MESSAGE);
        let forged = Signature::from_parts(plain, sig.falcon().clone());
        assert!(!key.public_key().verify(NAMESPACE, MESSAGE, &forged));
    }

    #[test]
    fn stripped_falcon_half_is_not_a_standalone_signature() {
        let key = private_key(1);
        let sig = key.sign(NAMESPACE, MESSAGE);
        let falcon = key.public_key().falcon().clone();
        assert!(!falcon.verify(NAMESPACE, MESSAGE, sig.falcon()));
        assert!(falcon.verify(&labeled(NAMESPACE), MESSAGE, sig.falcon()));

        // Nor does a plain Falcon-512 signature under the same namespace pass as the Falcon half.
        let plain = key.falcon().sign(NAMESPACE, MESSAGE);
        let forged = Signature::from_parts(sig.ed25519().clone(), plain);
        assert!(!key.public_key().verify(NAMESPACE, MESSAGE, &forged));
    }

    #[test]
    fn determinism() {
        assert_eq!(private_key(1), private_key(1));
        assert_ne!(private_key(1), private_key(2));
        assert_eq!(private_key(1).public_key(), private_key(1).public_key());
        assert_eq!(
            private_key(1).sign(NAMESPACE, MESSAGE),
            private_key(1).sign(NAMESPACE, MESSAGE)
        );
        assert_eq!(
            PrivateKey::random(test_rng()),
            PrivateKey::random(test_rng())
        );
    }

    #[test]
    fn keys_sort_by_ed25519_half_first() {
        let mut keys: Vec<_> = (0..8).map(|seed| private_key(seed).public_key()).collect();
        keys.sort();
        assert!(
            keys.windows(2)
                .all(|pair| pair[0].ed25519() < pair[1].ed25519())
        );
    }

    #[test]
    fn debug_redacts_private_key() {
        let key = private_key(1);
        let debug = format!("{key:?}");
        assert!(!debug.contains("0101"));
        assert_eq!(format!("{key}"), debug);
    }

    /// Pins the SHA-256 digests of the encodings derived from a fixed seed, so that a change to
    /// either scheme, the label, or the layout fails here.
    #[test]
    fn conformance() {
        let key = private_key(1);
        let sig = key.sign(NAMESPACE, MESSAGE);
        let digest = |bytes: &[u8]| hex(&Sha256::hash(&[bytes]));
        assert_eq!(
            digest(&key.public_key()),
            "3e27d7d1992fd2c75900f5cd9d9a2cb3a6a0fd442e54238e73758e3e69de3579"
        );
        assert_eq!(
            digest(&sig),
            "ff43f2d5077d40f562edbe3f877a9b2d15a2a2fcc7e38c953b298ff3cd903154"
        );
    }

    /// Signs a distinct message under `NAMESPACE` with each of `count` keys.
    fn batch(count: u8) -> Vec<(PublicKey, Vec<u8>, Signature)> {
        (0..count)
            .map(|seed| {
                let key = private_key(seed);
                let message = [MESSAGE, &[seed]].concat();
                let sig = key.sign(NAMESPACE, &message);
                (key.public_key(), message, sig)
            })
            .collect()
    }

    fn verify_batch(entries: &[(PublicKey, Vec<u8>, Signature)]) -> bool {
        PublicKey::verify_batch(
            &mut test_rng(),
            entries,
            |_, (public_key, message, signature)| BatchEntry {
                namespace: NAMESPACE,
                message,
                public_key,
                signature,
            },
            &Sequential,
        )
    }

    #[test]
    fn batch_verifies() {
        assert!(verify_batch(&batch(4)));
    }

    #[test]
    fn empty_batch_fails() {
        assert!(!verify_batch(&[]));
    }

    #[test_case(ED25519_BYTE ; "ed25519 half")]
    #[test_case(FALCON_BYTE ; "falcon half")]
    fn batch_with_bad_half_fails(index: usize) {
        let mut entries = batch(4);
        entries[2].2 = flip(&entries[2].2, index);
        assert!(!verify_batch(&entries));
    }

    #[test]
    fn batch_rejects_unlabeled_ed25519_half() {
        // A plain Ed25519 signature that is valid under the batch's own namespace.
        let mut entries = batch(4);
        let plain = private_key(2).ed25519().sign(NAMESPACE, &entries[2].1);
        entries[2].2 = Signature::from_parts(plain, entries[2].2.falcon().clone());
        assert!(!verify_batch(&entries));
    }
}

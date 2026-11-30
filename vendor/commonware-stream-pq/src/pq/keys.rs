//! Long-term key material and the peer key directory used by [super::PqSake].

use classic_mceliece_rust as mceliece;
use commonware_codec::Encode;
use commonware_cryptography::{
    Signer,
    transcript::{self, Summary, Transcript},
};
use rand_core::{CryptoRng, Rng};
use std::{
    collections::HashMap,
    fmt,
    hash::Hash,
    marker::PhantomData,
    sync::{Arc, PoisonError, RwLock},
};
use zeroize::{Zeroize, Zeroizing};

/// FIPS 205 context string for SLH-DSA signatures over handshake transcripts.
pub(crate) const SLH_DSA_CONTEXT: &[u8] = b"_COMMONWARE_STREAM_PQ_SAKE";

/// Namespace of the transcript that fingerprints a Classic McEliece public key.
const MCELIECE_FINGERPRINT_NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_PQ_MCELIECE_PK";

/// Namespace of the transcript that expands a seed into a Classic McEliece key pair.
const MCELIECE_KEYGEN_NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_PQ_MCELIECE_KEYGEN";

/// Stack reserved for Classic McEliece key generation, which keeps its matrices on the stack.
const MCELIECE_KEYGEN_STACK: usize = 64 * 1024 * 1024;

/// Name of the Classic McEliece parameter set, committed to every handshake transcript.
pub const MCELIECE_NAME: &str = mceliece::CRYPTO_PRIMITIVE;

/// Size of a Classic McEliece public key, in bytes.
pub const MCELIECE_PUBLIC_KEY_BYTES: usize = mceliece::CRYPTO_PUBLICKEYBYTES;

/// Size of a Classic McEliece secret key, in bytes.
pub const MCELIECE_SECRET_KEY_BYTES: usize = mceliece::CRYPTO_SECRETKEYBYTES;

/// Size of a Classic McEliece ciphertext, in bytes.
pub const MCELIECE_CIPHERTEXT_BYTES: usize = mceliece::CRYPTO_CIPHERTEXTBYTES;

/// Name of the HQC parameter set, committed to every handshake transcript.
pub const HQC_NAME: &str = "HQC-128";

/// Size of an HQC-128 encapsulation key, in bytes.
pub const HQC_ENCAPSULATION_KEY_BYTES: usize = 2241;

/// Size of an HQC-128 ciphertext, in bytes.
pub const HQC_CIPHERTEXT_BYTES: usize = 4433;

/// A 32-byte KEM or Diffie-Hellman shared secret, erased on drop.
pub(crate) type SharedSecret = Zeroizing<[u8; 32]>;

/// Adapts a `rand_core` 0.10 generator to the 0.6 traits Classic McEliece expects.
struct LegacyRng<'a, R>(&'a mut R);

impl<R: Rng> rand_core06::RngCore for LegacyRng<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core06::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}

impl<R: CryptoRng> rand_core06::CryptoRng for LegacyRng<'_, R> {}

/// An SLH-DSA (FIPS 205) parameter set.
pub trait SlhDsa: Send + Sync + 'static {
    /// Name of the parameter set, committed to every handshake transcript.
    const NAME: &'static str;
    /// Size of a public key, in bytes.
    const PUBLIC_KEY_BYTES: usize;
    /// Size of a secret key, in bytes.
    const SECRET_KEY_BYTES: usize;
    /// Size of a signature, in bytes.
    const SIGNATURE_BYTES: usize;
    /// Size of the key generation seed (`SK.seed ‖ SK.prf ‖ PK.seed`), in bytes.
    const SEED_BYTES: usize;
    /// Size of the per-signature randomizer, in bytes.
    const RANDOMIZER_BYTES: usize;

    /// Derives `(secret key, public key)` from `seed`.
    ///
    /// # Panics
    ///
    /// Panics if `seed` is not [Self::SEED_BYTES] long.
    fn keygen(seed: &[u8]) -> (Zeroizing<Vec<u8>>, Vec<u8>);

    /// Signs `message` under [SLH_DSA_CONTEXT] with hedged randomizer `randomizer`.
    ///
    /// # Panics
    ///
    /// Panics if `secret_key` or `randomizer` has the wrong length.
    fn sign(message: &[u8], secret_key: &[u8], randomizer: &[u8]) -> Vec<u8>;

    /// Verifies `signature` over `message` under [SLH_DSA_CONTEXT].
    fn verify(message: &[u8], signature: &[u8], public_key: &[u8]) -> bool;
}

macro_rules! slh_dsa_set {
    ($ty:ident, $module:ident, $name:literal) => {
        #[doc = concat!("The ", $name, " parameter set.")]
        #[derive(Clone, Copy, Debug)]
        pub struct $ty;

        impl SlhDsa for $ty {
            const NAME: &'static str = $name;
            const PUBLIC_KEY_BYTES: usize = slhdsa::$module::params::PK_BYTES;
            const SECRET_KEY_BYTES: usize = slhdsa::$module::params::SK_BYTES;
            const SIGNATURE_BYTES: usize = slhdsa::$module::params::SIG_BYTES;
            const SEED_BYTES: usize = slhdsa::$module::params::SEED_BYTES;
            const RANDOMIZER_BYTES: usize = slhdsa::$module::params::N;

            fn keygen(seed: &[u8]) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
                let seed = <&[u8; slhdsa::$module::params::SEED_BYTES]>::try_from(seed)
                    .expect("SLH-DSA seed has the wrong length");
                let mut sk = [0u8; slhdsa::$module::params::SK_BYTES];
                let mut pk = [0u8; slhdsa::$module::params::PK_BYTES];
                slhdsa::$module::keygen(seed, &mut sk, &mut pk);
                let secret = Zeroizing::new(sk.to_vec());
                sk.zeroize();
                (secret, pk.to_vec())
            }

            fn sign(message: &[u8], secret_key: &[u8], randomizer: &[u8]) -> Vec<u8> {
                let sk = <&[u8; slhdsa::$module::params::SK_BYTES]>::try_from(secret_key)
                    .expect("SLH-DSA secret key has the wrong length");
                let randomizer = <&[u8; slhdsa::$module::params::N]>::try_from(randomizer)
                    .expect("SLH-DSA randomizer has the wrong length");
                slhdsa::$module::sign(message, SLH_DSA_CONTEXT, sk, randomizer)
                    .expect("context is shorter than 256 bytes")
            }

            fn verify(message: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
                let Ok(pk) = <&[u8; slhdsa::$module::params::PK_BYTES]>::try_from(public_key)
                else {
                    return false;
                };
                slhdsa::$module::verify(message, signature, SLH_DSA_CONTEXT, pk)
            }
        }
    };
}

slh_dsa_set!(Sha2_128f, sha2_128f, "SLH-DSA-SHA2-128f");
slh_dsa_set!(Sha2_128s, sha2_128s, "SLH-DSA-SHA2-128s");

/// A static Classic McEliece public key with its fingerprint. Clones share the key.
#[derive(Clone)]
pub struct McEliecePublicKey {
    key: Arc<mceliece::PublicKey<'static>>,
    pub(crate) fingerprint: Summary,
}

impl McEliecePublicKey {
    /// Parses a public key, returning `None` if `bytes` has the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let boxed: Box<[u8; MCELIECE_PUBLIC_KEY_BYTES]> =
            bytes.to_vec().into_boxed_slice().try_into().ok()?;
        Some(Self::from_key(mceliece::PublicKey::from(boxed)))
    }

    fn from_key(key: mceliece::PublicKey<'static>) -> Self {
        let fingerprint = Transcript::new(MCELIECE_FINGERPRINT_NAMESPACE, transcript::Version::V1)
            .commit(&key.as_array()[..])
            .summarize();
        Self {
            key: Arc::new(key),
            fingerprint,
        }
    }

    /// Returns the encoded public key.
    pub fn as_bytes(&self) -> &[u8] {
        self.key.as_array()
    }

    /// Returns the 32-byte fingerprint committed to handshake transcripts.
    pub const fn fingerprint(&self) -> &Summary {
        &self.fingerprint
    }

    /// Encapsulates a fresh shared secret to this key.
    pub(crate) fn encapsulate(
        &self,
        rng: &mut impl CryptoRng,
    ) -> ([u8; MCELIECE_CIPHERTEXT_BYTES], SharedSecret) {
        let (ciphertext, shared) = mceliece::encapsulate_boxed(&self.key, &mut LegacyRng(rng));
        (*ciphertext.as_array(), Zeroizing::new(*shared.as_array()))
    }
}

impl fmt::Debug for McEliecePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "McEliecePublicKey({})", self.fingerprint)
    }
}

/// A static Classic McEliece secret key, erased on drop.
pub struct McElieceSecretKey(mceliece::SecretKey<'static>);

impl McElieceSecretKey {
    /// Parses a secret key, returning `None` if `bytes` has the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let boxed: Box<[u8; MCELIECE_SECRET_KEY_BYTES]> =
            bytes.to_vec().into_boxed_slice().try_into().ok()?;
        Some(Self(mceliece::SecretKey::from(boxed)))
    }

    /// Returns the encoded secret key.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_array()
    }

    /// Decapsulates `ciphertext`.
    ///
    /// Classic McEliece rejects implicitly: an invalid ciphertext yields a pseudorandom secret
    /// that fails key confirmation later.
    pub(crate) fn decapsulate(&self, ciphertext: &[u8; MCELIECE_CIPHERTEXT_BYTES]) -> SharedSecret {
        let ciphertext = mceliece::Ciphertext::from(*ciphertext);
        let shared = mceliece::decapsulate_boxed(&ciphertext, &self.0);
        Zeroizing::new(*shared.as_array())
    }
}

impl Clone for McElieceSecretKey {
    fn clone(&self) -> Self {
        Self(self.0.to_owned())
    }
}

/// Generates the Classic McEliece key pair determined by `seed`.
///
/// Key generation needs several megabytes of stack, so it runs on a dedicated thread and blocks
/// the caller until it completes.
pub fn mceliece_keypair(seed: &[u8; 32]) -> (McEliecePublicKey, McElieceSecretKey) {
    let seed = Zeroizing::new(*seed);
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("mceliece-keygen".into())
            .stack_size(MCELIECE_KEYGEN_STACK)
            .spawn_scoped(scope, || {
                let mut transcript =
                    Transcript::new(MCELIECE_KEYGEN_NAMESPACE, transcript::Version::V1);
                transcript.commit(&seed[..]);
                let mut rng = transcript.noise(b"keypair");
                let (public, secret) = mceliece::keypair_boxed(&mut LegacyRng(&mut rng));
                (
                    McEliecePublicKey::from_key(public),
                    McElieceSecretKey(secret),
                )
            })
            .expect("failed to spawn key generation thread")
            .join()
            .expect("key generation panicked")
    })
}

/// The post-quantum public keys a peer publishes alongside its identity.
#[derive(Clone, Debug)]
pub struct PeerKeys {
    /// SLH-DSA public key that co-signs the peer's handshake transcripts.
    pub slh_dsa: Vec<u8>,
    /// Static Classic McEliece key that handshakes encapsulate to.
    pub mceliece: McEliecePublicKey,
}

/// The local peer's identity signer and post-quantum secret keys.
pub struct LocalKeys<S, P> {
    pub(crate) signer: S,
    pub(crate) slh_dsa_secret: Zeroizing<Vec<u8>>,
    pub(crate) mceliece_secret: McElieceSecretKey,
    pub(crate) public: PeerKeys,
    _set: PhantomData<fn() -> P>,
}

impl<S: Clone, P> Clone for LocalKeys<S, P> {
    fn clone(&self) -> Self {
        Self {
            signer: self.signer.clone(),
            slh_dsa_secret: self.slh_dsa_secret.clone(),
            mceliece_secret: self.mceliece_secret.clone(),
            public: self.public.clone(),
            _set: PhantomData,
        }
    }
}

impl<S: Signer, P: SlhDsa> LocalKeys<S, P> {
    /// Builds local keys from an identity signer, an SLH-DSA seed, and a McEliece key pair.
    ///
    /// # Panics
    ///
    /// Panics if `slh_dsa_seed` is not [SlhDsa::SEED_BYTES] long.
    pub fn new(
        signer: S,
        slh_dsa_seed: &[u8],
        mceliece: (McEliecePublicKey, McElieceSecretKey),
    ) -> Self {
        let (slh_dsa_secret, slh_dsa) = P::keygen(slh_dsa_seed);
        Self {
            signer,
            slh_dsa_secret,
            mceliece_secret: mceliece.1,
            public: PeerKeys {
                slh_dsa,
                mceliece: mceliece.0,
            },
            _set: PhantomData,
        }
    }

    /// Generates fresh post-quantum keys for `signer`.
    pub fn generate(signer: S, rng: &mut impl CryptoRng) -> Self {
        let mut slh_dsa_seed = Zeroizing::new(vec![0u8; P::SEED_BYTES]);
        rng.fill_bytes(&mut slh_dsa_seed);
        let mut mceliece_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut mceliece_seed[..]);
        Self::new(signer, &slh_dsa_seed, mceliece_keypair(&mceliece_seed))
    }

    /// Returns the identity signer.
    pub const fn signer(&self) -> &S {
        &self.signer
    }

    /// Returns the public keys other peers need to reach this peer.
    pub const fn public_keys(&self) -> &PeerKeys {
        &self.public
    }
}

/// Resolves keys for identities missing from a [Directory].
type Resolver<K> = Box<dyn Fn(&K) -> Option<PeerKeys> + Send + Sync>;

/// Maps peer identities to their published post-quantum public keys.
///
/// A handshake succeeds only with a peer whose keys the directory holds. Callers keep it in sync
/// with the registry that publishes the keys, for example once per epoch.
pub struct Directory<K> {
    keys: RwLock<HashMap<K, Arc<PeerKeys>>>,
    resolver: Option<Resolver<K>>,
}

impl<K: Eq + Hash + Clone> Default for Directory<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + Hash + Clone> Directory<K> {
    /// Returns an empty directory.
    pub fn new() -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
            resolver: None,
        }
    }

    /// Returns an empty directory that asks `resolver` for identities it does not hold and caches
    /// the answers.
    pub fn with_resolver(
        resolver: impl Fn(&K) -> Option<PeerKeys> + Send + Sync + 'static,
    ) -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
            resolver: Some(Box::new(resolver)),
        }
    }

    /// Sets the keys of `identity`, replacing any previous keys.
    pub fn insert(&self, identity: K, keys: PeerKeys) {
        self.keys
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(identity, Arc::new(keys));
    }

    /// Removes the keys of `identity`.
    pub fn remove(&self, identity: &K) {
        self.keys
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(identity);
    }

    /// Returns the keys of `identity`, consulting the resolver if the directory lacks them.
    pub fn get(&self, identity: &K) -> Option<Arc<PeerKeys>> {
        if let Some(keys) = self
            .keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(identity)
        {
            return Some(keys.clone());
        }
        let keys = Arc::new((self.resolver.as_ref()?)(identity)?);
        Some(
            self.keys
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(identity.clone())
                .or_insert(keys)
                .clone(),
        )
    }
}

/// Deterministic key derivation for development networks.
///
/// # Warning
///
/// Every key here derives from the public identity alone, so anyone can compute the secret keys.
/// It exists only to run a devnet before keys are published in a registry. Never use it for a
/// network carrying value.
pub mod devnet {
    use super::*;

    const DEVNET_NAMESPACE: &[u8] = b"_COMMONWARE_STREAM_PQ_INSECURE_DEVNET_KEYS";

    fn seeds<P: SlhDsa>(identity: &[u8]) -> (Zeroizing<Vec<u8>>, Zeroizing<[u8; 32]>) {
        let mut transcript = Transcript::new(DEVNET_NAMESPACE, transcript::Version::V1);
        transcript.commit(identity);
        let mut slh_dsa_seed = Zeroizing::new(vec![0u8; P::SEED_BYTES]);
        transcript.noise(b"slh_dsa").fill_bytes(&mut slh_dsa_seed);
        let mut mceliece_seed = Zeroizing::new([0u8; 32]);
        transcript
            .noise(b"mceliece")
            .fill_bytes(&mut mceliece_seed[..]);
        (slh_dsa_seed, mceliece_seed)
    }

    /// Derives the local keys of `signer` from its public identity.
    pub fn local_keys<S: Signer, P: SlhDsa>(signer: S) -> LocalKeys<S, P> {
        let (slh_dsa_seed, mceliece_seed) = seeds::<P>(&signer.public_key().encode());
        LocalKeys::new(signer, &slh_dsa_seed, mceliece_keypair(&mceliece_seed))
    }

    /// Derives the public keys of `identity`.
    pub fn peer_keys<K: Encode, P: SlhDsa>(identity: &K) -> PeerKeys {
        let (slh_dsa_seed, mceliece_seed) = seeds::<P>(&identity.encode());
        PeerKeys {
            slh_dsa: P::keygen(&slh_dsa_seed).1,
            mceliece: mceliece_keypair(&mceliece_seed).0,
        }
    }

    /// Returns a directory that derives the keys of any identity on first use.
    pub fn directory<K: Encode + Eq + Hash + Clone, P: SlhDsa>() -> Directory<K> {
        Directory::with_resolver(|identity| Some(peer_keys::<K, P>(identity)))
    }
}

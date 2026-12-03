//! Simplex certificates that need a break of both BLS12-381 and Falcon-512 to forge.
//!
//! Tempo's committee signs with a BLS12-381 threshold key from its DKG. Its certificates are
//! constant-size and carry the seed the leader elector draws from, but a quantum computer can
//! recover the group secret from the public polynomial and forge any of them. This scheme keeps
//! the threshold signature as the classical half and adds a post-quantum half: one Falcon-512
//! signature per signer, from a key each validator registers next to its Ed25519 identity.
//!
//! ```text
//! vote          +---------------------------------+------------------------+
//! 762 B         | BLS vote + seed partials (96)   | Falcon-512 sig (666)   |
//!               +---------------------------------+------------------------+
//!
//! certificate   +----------------------------+---------+-----------------------+
//! 96 + ~k*666 B | BLS vote + seed (96)       | signers | k x Falcon-512 (666)  |
//!               +----------------------------+---------+-----------------------+
//! ```
//!
//! # Rules
//!
//! - **Both halves must verify.** An attestation or certificate is valid only if its BLS half
//!   verifies under the committee's polynomial and every Falcon half verifies under its signer's
//!   registered key. No signer or verifier accepts one half alone.
//! - **Each half has its own namespace.** The Falcon half signs under the simplex namespace
//!   prefixed with [`PQ_NAMESPACE_LABEL`], so neither half is valid where the other scheme is
//!   checked.
//! - **A certificate's Falcon half is a quorum of its own.** It carries a signer bitmap over the
//!   whole committee and one Falcon signature per set bit; it must hold at least a quorum of
//!   distinct signers, independent of the threshold half.
//! - **Leader election is unchanged.** [`Elector`] draws from the BLS seed, as today. A quantum
//!   adversary could predict or bias leaders (a liveness and fairness concern), but cannot forge
//!   a certificate.
//!
//! The only scheme that checks the BLS half alone is
//! [`Scheme::classical_certificate_verifier`], for callers that hold nothing but the network
//! identity. Certificates it accepts are only as hard to forge as BLS12-381.

use std::{collections::BTreeSet, sync::Arc};

use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt as _, ReadRangeExt as _, Write,
    types::lazy::Lazy, util::max_items_size,
};
use commonware_consensus::{
    simplex::{
        elector::{self, Dynamic, Random, Terms},
        scheme::{Namespace, bls12381_threshold::vrf as threshold},
        types::Subject,
    },
    types::Round,
};
use commonware_cryptography::{
    Digest, Signer as _, Verifier as _,
    bls12381::primitives::{
        group::Share,
        sharing::Sharing,
        variant::{MinSig, Variant},
    },
    certificate::{
        self, AssemblyError, Attestation, Membership, Signers, Subject as _, Verification,
    },
    ed25519,
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults as _, N3f1, Participant, Widen, bitmap::BitMap, iter::NonEmpty, ordered, union_unique,
};
use rand_core::CryptoRng;

use crate::falcon::{self, FnDsa512};

/// Label prefixed to the simplex namespace before the Falcon half signs or verifies.
pub const PQ_NAMESPACE_LABEL: &[u8] = b"_TEMPO_PQ_FALCON512_V1";

/// The classical half: Tempo's BLS12-381 threshold VRF scheme.
pub type Classical = threshold::Scheme<ed25519::PublicKey, MinSig>;

/// The network identity: the committee's BLS12-381 group public key.
pub type Identity = <MinSig as Variant>::Public;

/// A validator's Falcon-512 public key.
pub type FalconPublicKey = falcon::PublicKey<FnDsa512>;

/// A validator's Falcon-512 private key.
pub type FalconPrivateKey = falcon::PrivateKey<FnDsa512>;

/// A Falcon-512 signature.
pub type FalconSignature = falcon::Signature<FnDsa512>;

/// The Falcon-512 keys of a committee, keyed by the Ed25519 identity they are registered under.
///
/// The keys may cover only part of the committee: a participant without a key cannot sign, as if
/// it were offline.
pub type FalconKeys = ordered::Map<ed25519::PublicKey, FalconPublicKey>;

/// Errors from constructing a [`Scheme`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// A Falcon key is registered for an identity outside the committee.
    #[error("a falcon key is registered for an identity outside the committee")]
    KeysOutsideCommittee,
    /// The local BLS share does not match the committee's polynomial.
    #[error("the local share does not match the committee's polynomial")]
    ShareDoesNotMatchPolynomial,
    /// The local Falcon key differs from the one registered for the local share's index.
    #[error("the local falcon key is not the one registered for participant {0}")]
    FalconKeyNotRegistered(Participant),
}

/// The post-quantum half of the scheme.
#[derive(Clone, Debug)]
struct PostQuantum {
    /// Falcon keys of (part of) the committee.
    keys: Arc<FalconKeys>,
    /// The Falcon key of each participant, by participant index.
    by_index: Arc<[Option<FalconPublicKey>]>,
    /// The local Falcon key, present only on a signer.
    signer: Option<FalconPrivateKey>,
    /// Simplex namespaces derived from the labelled base namespace.
    namespace: Namespace,
}

/// A simplex signing scheme whose attestations and certificates are a BLS12-381 threshold
/// signature and Falcon-512 signatures, both required.
#[derive(Clone, Debug)]
pub struct Scheme {
    classical: Classical,
    /// `None` only for [`Scheme::classical_certificate_verifier`].
    post_quantum: Option<PostQuantum>,
}

fn post_quantum_namespace(namespace: &[u8]) -> Namespace {
    Namespace::new(&union_unique(PQ_NAMESPACE_LABEL, namespace))
}

/// Returns each participant's Falcon key by participant index.
fn keys_by_index(
    participants: &ordered::Set<ed25519::PublicKey>,
    keys: &FalconKeys,
) -> Result<Arc<[Option<FalconPublicKey>]>, Error> {
    if keys.iter().any(|identity| participants.position(identity).is_none()) {
        return Err(Error::KeysOutsideCommittee);
    }
    Ok(participants
        .iter()
        .map(|identity| keys.get_value(identity).cloned())
        .collect())
}

impl PostQuantum {
    fn new(
        namespace: &[u8],
        participants: &ordered::Set<ed25519::PublicKey>,
        keys: FalconKeys,
        signer: Option<FalconPrivateKey>,
    ) -> Result<Self, Error> {
        Ok(Self {
            by_index: keys_by_index(participants, &keys)?,
            keys: Arc::new(keys),
            signer,
            namespace: post_quantum_namespace(namespace),
        })
    }

    /// Returns the Falcon key of participant §index§, if it registered one.
    fn key(&self, index: Participant) -> Option<&FalconPublicKey> {
        self.by_index.get(usize::from(index))?.as_ref()
    }

    /// Returns the size of the committee.
    fn participants(&self) -> usize {
        self.by_index.len()
    }
}

impl Scheme {
    /// Creates a scheme that signs and verifies both halves.
    ///
    /// `falcon_keys` may only hold keys of identities in `participants`, and `falcon_signer` must
    /// be the key registered for the participant that holds `share`.
    pub fn signer(
        namespace: &[u8],
        participants: ordered::Set<ed25519::PublicKey>,
        polynomial: Sharing<MinSig>,
        share: Share,
        falcon_keys: FalconKeys,
        falcon_signer: FalconPrivateKey,
    ) -> Result<Self, Error> {
        let index = share.index;
        let post_quantum =
            PostQuantum::new(namespace, &participants, falcon_keys, Some(falcon_signer.clone()))?;
        if post_quantum.key(index) != Some(&falcon_signer.public_key()) {
            return Err(Error::FalconKeyNotRegistered(index));
        }
        let classical = Classical::signer(namespace, participants, polynomial, share)
            .ok_or(Error::ShareDoesNotMatchPolynomial)?;
        Ok(Self {
            classical,
            post_quantum: Some(post_quantum),
        })
    }

    /// Creates a scheme that verifies both halves of attestations and certificates.
    pub fn verifier(
        namespace: &[u8],
        participants: ordered::Set<ed25519::PublicKey>,
        polynomial: Sharing<MinSig>,
        falcon_keys: FalconKeys,
    ) -> Result<Self, Error> {
        let post_quantum = PostQuantum::new(namespace, &participants, falcon_keys, None)?;
        Ok(Self {
            classical: Classical::verifier(namespace, participants, polynomial),
            post_quantum: Some(post_quantum),
        })
    }

    /// Creates a certificate verifier that checks **only the BLS12-381 half**.
    ///
    /// For callers that hold the network identity but not the committee's Falcon keys. A
    /// certificate it accepts is only as hard to forge as BLS12-381, which a quantum computer
    /// breaks. It rejects every attestation, and [`Scheme::participants`] panics.
    pub fn classical_certificate_verifier(namespace: &[u8], identity: Identity) -> Self {
        Self {
            classical: Classical::certificate_verifier(namespace, identity),
            post_quantum: None,
        }
    }

    /// Returns the classical half.
    pub const fn classical(&self) -> &Classical {
        &self.classical
    }

    /// Returns whether this scheme checks the Falcon half.
    pub const fn checks_post_quantum(&self) -> bool {
        self.post_quantum.is_some()
    }

    /// Returns the committee's Falcon keys, if this scheme checks the Falcon half.
    pub fn falcon_keys(&self) -> Option<&FalconKeys> {
        self.post_quantum.as_ref().map(|pq| pq.keys.as_ref())
    }

    /// Returns the network identity (the BLS group public key).
    pub fn identity(&self) -> &Identity {
        self.classical.identity()
    }

    /// Returns the committee's public polynomial.
    ///
    /// # Panics
    ///
    /// Panics for [`Scheme::classical_certificate_verifier`].
    pub fn polynomial(&self) -> &Sharing<MinSig> {
        self.classical.polynomial()
    }

    /// Returns the local BLS share, if this scheme signs.
    pub const fn share(&self) -> Option<&Share> {
        self.classical.share()
    }

    /// Returns the committee.
    ///
    /// # Panics
    ///
    /// Panics for [`Scheme::classical_certificate_verifier`].
    pub fn participants(&self) -> &ordered::Set<ed25519::PublicKey> {
        self.classical.participants()
    }

    fn classical_attestation(attestation: &Attestation<Self>) -> Option<Attestation<Classical>> {
        let signature = attestation.signature.get()?;
        Some(Attestation {
            signer: attestation.signer,
            signature: Lazy::from(signature.classical.clone()),
        })
    }
}

/// Verifies the Falcon half of `certificate` against `pq`.
fn verify_falcon_certificate<D: Digest>(
    pq: &PostQuantum,
    subject: &Subject<'_, D>,
    certificate: &Certificate,
    strategy: &impl Strategy,
) -> bool {
    let signers = &certificate.signers;
    if signers.len() != pq.participants()
        || signers.count() != certificate.falcon.len()
        || signers.count() < Widen::widen(N3f1::quorum(pq.participants()))
    {
        return false;
    }
    let namespace = subject.namespace(&pq.namespace);
    let message = subject.message();
    let entries: Vec<_> = signers.iter().zip(&certificate.falcon).collect();
    strategy
        .map_collect_vec(entries, |(signer, signature)| {
            let (Some(key), Some(signature)) = (pq.key(signer), signature.get())
            else {
                return false;
            };
            key.verify(namespace, &message, signature)
        })
        .into_iter()
        .all(|valid| valid)
}

impl certificate::Verifier for Scheme {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = ed25519::PublicKey;
    type Certificate = Certificate;

    fn verify_certificate<R, D>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        certificate: &Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        if let Some(pq) = &self.post_quantum
            && !verify_falcon_certificate(pq, &subject, certificate, strategy)
        {
            return false;
        }
        self.classical
            .verify_certificate(rng, subject, &certificate.classical, strategy)
    }

    fn verify_certificates<'a, R, D, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
        I: Iterator<Item = (Subject<'a, D>, &'a Certificate)>,
    {
        let certificates: Vec<_> = certificates.into_iter().collect();
        if let Some(pq) = &self.post_quantum
            && !certificates.iter().all(|(subject, certificate)| {
                verify_falcon_certificate(pq, subject, certificate, strategy)
            })
        {
            return false;
        }
        let Some(classical) = NonEmpty::try_new(
            certificates
                .into_iter()
                .map(|(subject, certificate)| (subject, &certificate.classical)),
        ) else {
            return true;
        };
        self.classical
            .verify_certificates::<_, D, _>(rng, classical, strategy)
    }

    fn is_batchable() -> bool {
        Classical::is_batchable()
    }

    fn max_certificate_size(participants: u32) -> usize {
        threshold::Certificate::<MinSig>::SIZE
            + BitMap::<1>::max_encode_size(u64::from(participants))
            + max_items_size(Widen::widen(participants), FalconSignature::SIZE)
    }

    fn certificate_codec_config(&self) -> usize {
        self.post_quantum
            .as_ref()
            .map_or_else(Self::certificate_codec_config_unbounded, PostQuantum::participants)
    }

    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl certificate::Scheme for Scheme {
    type Signature = Signature;

    fn me(&self) -> Option<Membership> {
        self.classical.me()
    }

    fn participants(&self) -> &ordered::Set<ed25519::PublicKey> {
        self.classical.participants()
    }

    fn sign<D: Digest>(&self, subject: Subject<'_, D>) -> Option<Attestation<Self>> {
        let pq = self.post_quantum.as_ref()?;
        let falcon_signer = pq.signer.as_ref()?;
        let falcon = falcon_signer.sign(subject.namespace(&pq.namespace), &subject.message());
        let classical = self.classical.sign(subject)?;
        let classical_signature = classical
            .signature
            .get()
            .expect("a locally produced signature is decoded")
            .clone();
        Some(Attestation {
            signer: classical.signer,
            signature: Lazy::from(Signature {
                classical: classical_signature,
                falcon,
            }),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestation: &Attestation<Self>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        let Some(pq) = &self.post_quantum else {
            return false;
        };
        let (Some(signature), Some(key)) = (
            attestation.signature.get(),
            pq.key(attestation.signer),
        ) else {
            return false;
        };
        if !key.verify(
            subject.namespace(&pq.namespace),
            &subject.message(),
            &signature.falcon,
        ) {
            return false;
        }
        let Some(classical) = Self::classical_attestation(attestation) else {
            return false;
        };
        self.classical
            .verify_attestation(rng, subject, &classical, strategy)
    }

    fn verify_attestations<R, D, I>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: Send,
    {
        let attestations: Vec<_> = attestations.into_iter().collect();
        let Some(pq) = &self.post_quantum else {
            let invalid: BTreeSet<_> = attestations.iter().map(|a| a.signer).collect();
            return Verification::new(Vec::new(), invalid.into_iter().collect());
        };

        // Falcon has no batch verification: check each half alone, so a failure names its signer.
        let namespace = subject.namespace(&pq.namespace);
        let message = subject.message();
        let falcon_valid = strategy.map_collect_vec(&attestations, |attestation| {
            let (Some(signature), Some(key)) = (
                attestation.signature.get(),
                pq.key(attestation.signer),
            ) else {
                return false;
            };
            key.verify(namespace, &message, &signature.falcon)
        });

        let mut invalid = BTreeSet::new();
        let mut classical = Vec::with_capacity(attestations.len());
        for (attestation, falcon_valid) in attestations.iter().zip(falcon_valid) {
            match Self::classical_attestation(attestation) {
                Some(converted) if falcon_valid => classical.push(converted),
                _ => {
                    invalid.insert(attestation.signer);
                }
            }
        }

        // The BLS halves batch-verify and fall back to naming their bad signers themselves.
        let classical = self
            .classical
            .verify_attestations::<_, D, _>(rng, subject, classical, strategy);
        invalid.extend(classical.invalid);
        let verified_signers: BTreeSet<_> = classical.verified.iter().map(|a| a.signer).collect();

        let verified = attestations
            .into_iter()
            .filter(|a| verified_signers.contains(&a.signer) && !invalid.contains(&a.signer))
            .collect();
        Verification::new(verified, invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        certificate::optimistic_assemble::<Self, _, D, _, _>(
            self, rng, subject, pending, verified, strategy,
        )
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> Result<Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let Some(pq) = &self.post_quantum else {
            return Err(AssemblyError::RecoveryFailed);
        };

        let mut entries = Vec::new();
        let mut classical = Vec::new();
        for attestation in attestations {
            let signer = attestation.signer;
            pq.key(signer).ok_or(AssemblyError::UnknownSigner(signer))?;
            let signature = attestation
                .signature
                .get()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            entries.push((signer, signature.falcon.clone()));
            classical.push(Attestation::<Classical> {
                signer,
                signature: Lazy::from(signature.classical.clone()),
            });
        }

        entries.sort_by_key(|(signer, _)| *signer);
        let (signers, falcon): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        let signers = Signers::try_from((self.classical.participants(), signers))?;
        let quorum = N3f1::quorum(pq.participants());
        let found = u32::try_from(signers.count()).expect("signer count fits in u32");
        if found < quorum {
            return Err(AssemblyError::InsufficientAttestations(quorum, found));
        }

        let classical = NonEmpty::try_new(classical.into_iter())
            .expect("a quorum of attestations is non-empty");
        let classical = self.classical.assemble(classical, strategy)?;
        Ok(Certificate {
            classical,
            signers,
            falcon: falcon.into_iter().map(Lazy::from).collect(),
        })
    }

    fn is_attributable() -> bool {
        // The Falcon halves are attributable, but evidence handling stays as it is for the
        // threshold scheme alone until it is reviewed for the combined scheme.
        false
    }
}

/// A vote's signature: the BLS vote and seed partials and a Falcon-512 signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signature {
    /// The BLS12-381 vote and seed partial signatures.
    pub classical: threshold::Signature<MinSig>,
    /// The Falcon-512 signature over the same subject.
    pub falcon: FalconSignature,
}

impl Write for Signature {
    fn write(&self, buf: &mut impl BufMut) {
        self.classical.write(buf);
        self.falcon.write(buf);
    }
}

impl Read for Signature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            classical: threshold::Signature::read(buf)?,
            falcon: FalconSignature::read(buf)?,
        })
    }
}

impl FixedSize for Signature {
    const SIZE: usize = threshold::Signature::<MinSig>::SIZE + FalconSignature::SIZE;
}

/// A certificate: the recovered BLS threshold signature, then a signer bitmap over the
/// committee and one Falcon-512 signature per signer in ascending signer order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate {
    /// The recovered BLS12-381 vote and seed signatures.
    pub classical: threshold::Certificate<MinSig>,
    /// The participants whose Falcon signatures follow.
    pub signers: Signers,
    /// Falcon-512 signatures ordered by signer index.
    pub falcon: Vec<Lazy<FalconSignature>>,
}

impl Write for Certificate {
    fn write(&self, buf: &mut impl BufMut) {
        self.classical.write(buf);
        self.signers.write(buf);
        self.falcon.write(buf);
    }
}

impl EncodeSize for Certificate {
    fn encode_size(&self) -> usize {
        self.classical.encode_size() + self.signers.encode_size() + self.falcon.encode_size()
    }
}

impl Read for Certificate {
    /// The largest committee the certificate may be over.
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, participants: &usize) -> Result<Self, CodecError> {
        const NAME: &str = "tempo_pq::scheme::Certificate";
        let classical = threshold::Certificate::read(buf)?;
        let signers = Signers::read_cfg(buf, participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid(NAME, "certificate contains no signers"));
        }
        let falcon = Vec::<Lazy<FalconSignature>>::read_range(buf, ..=*participants)?;
        if signers.count() != falcon.len() {
            return Err(CodecError::Invalid(
                NAME,
                "signer and signature counts differ",
            ));
        }
        Ok(Self {
            classical,
            signers,
            falcon,
        })
    }
}

/// Leader election from the BLS seed, as [`Random`] does for the threshold scheme alone.
#[derive(Clone, Debug)]
pub struct Elector(pub Random);

impl elector::Config<Scheme> for Elector {
    type Elector = RandomElector;

    fn build(self, participants: &ordered::Set<ed25519::PublicKey>) -> RandomElector {
        assert!(!participants.is_empty(), "no participants");
        RandomElector {
            n: u32::try_from(participants.len()).expect("participant count fits in u32"),
            random: self.0,
        }
    }
}

/// An initialized [`Elector`].
#[derive(Clone, Debug)]
pub struct RandomElector {
    n: u32,
    random: Random,
}

impl elector::Elector<Scheme> for RandomElector {
    type Mode = Dynamic;

    fn terms(&self) -> Terms {
        Terms::rotating()
    }

    /// Selects the leader from the seed of `certificate`'s BLS half, or round-robin for view 1.
    ///
    /// # Panics
    ///
    /// Panics if `certificate` is `None` for a view other than 1, or if it was not verified and
    /// its BLS signature fails to decode.
    fn elect(&self, round: Round, certificate: Option<&Certificate>) -> Participant {
        self.random.select_leader::<MinSig>(
            round,
            self.n,
            certificate.map(|c| {
                c.classical
                    .get()
                    .expect("verified certificate must decode")
                    .seed_signature
            }),
        )
    }
}

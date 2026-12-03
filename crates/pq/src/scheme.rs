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
//!   whole committee and one Falcon signature per set bit; it must hold at least a quorum of the
//!   whole committee's distinct signers, independent of the threshold half.
//! - **A participant without a Falcon key is silent.** The Falcon keys may cover a subset of the
//!   committee. A participant without one cannot contribute attestations or certificate
//!   signatures, but still counts toward the committee size the quorum is drawn from.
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
    Faults as _, N3f1, Participant, Widen, bitmap::BitMap, iter::NonEmpty, ordered,
    ordered::Quorum as _, union_unique,
};
use rand_core::CryptoRng;

use crate::mldsa::{self, MlDsa65};

/// Label prefixed to the simplex namespace before the Falcon half signs or verifies.
pub const PQ_NAMESPACE_LABEL: &[u8] = b"_TEMPO_PQ_FALCON512_V1";

/// The classical half: Tempo's BLS12-381 threshold VRF scheme.
pub type Classical = threshold::Scheme<ed25519::PublicKey, MinSig>;

/// The network identity: the committee's BLS12-381 group public key.
pub type Identity = <MinSig as Variant>::Public;

/// A validator's Falcon-512 public key.
pub type FalconPublicKey = mldsa::PublicKey<MlDsa65>;

/// A validator's Falcon-512 private key.
pub type FalconPrivateKey = mldsa::PrivateKey<MlDsa65>;

/// A Falcon-512 signature.
pub type FalconSignature = mldsa::Signature<MlDsa65>;

/// The Falcon-512 keys of a committee, keyed by the Ed25519 identity they are registered under.
///
/// The keys may cover a subset of the committee, so a participant's key is looked up by its
/// identity, never by its position in this map.
pub type FalconKeys = ordered::Map<ed25519::PublicKey, FalconPublicKey>;

/// Errors from constructing a [`Scheme`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// A Falcon key is registered for an identity outside the committee.
    #[error("falcon keys are registered for identities outside the committee")]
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
    /// Falcon keys by identity, for a subset of the committee.
    keys: Arc<FalconKeys>,
    /// The committee size, which Falcon quorums and signer bitmaps are over.
    participants: u32,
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

fn require_keys_in_committee(
    participants: &ordered::Set<ed25519::PublicKey>,
    keys: &FalconKeys,
) -> Result<(), Error> {
    if keys
        .iter()
        .any(|identity| participants.index(identity).is_none())
    {
        return Err(Error::KeysOutsideCommittee);
    }
    Ok(())
}

fn committee_size(participants: &ordered::Set<ed25519::PublicKey>) -> u32 {
    u32::try_from(participants.len()).expect("participant count fits in u32")
}

impl Scheme {
    /// Creates a scheme that signs and verifies both halves.
    ///
    /// `falcon_keys` may only hold keys for identities in `participants`, and `falcon_signer`
    /// must be the key registered for the participant that holds `share`.
    pub fn signer(
        namespace: &[u8],
        participants: ordered::Set<ed25519::PublicKey>,
        polynomial: Sharing<MinSig>,
        share: Share,
        falcon_keys: FalconKeys,
        falcon_signer: FalconPrivateKey,
    ) -> Result<Self, Error> {
        require_keys_in_committee(&participants, &falcon_keys)?;
        let index = share.index;
        let registered = participants
            .key(index)
            .and_then(|identity| falcon_keys.get_value(identity))
            .ok_or(Error::FalconKeyNotRegistered(index))?;
        if *registered != falcon_signer.public_key() {
            return Err(Error::FalconKeyNotRegistered(index));
        }
        let size = committee_size(&participants);
        let classical = Classical::signer(namespace, participants, polynomial, share)
            .ok_or(Error::ShareDoesNotMatchPolynomial)?;
        Ok(Self {
            classical,
            post_quantum: Some(PostQuantum {
                keys: Arc::new(falcon_keys),
                participants: size,
                signer: Some(falcon_signer),
                namespace: post_quantum_namespace(namespace),
            }),
        })
    }

    /// Creates a scheme that verifies both halves of attestations and certificates.
    ///
    /// `falcon_keys` may only hold keys for identities in `participants`.
    pub fn verifier(
        namespace: &[u8],
        participants: ordered::Set<ed25519::PublicKey>,
        polynomial: Sharing<MinSig>,
        falcon_keys: FalconKeys,
    ) -> Result<Self, Error> {
        require_keys_in_committee(&participants, &falcon_keys)?;
        let size = committee_size(&participants);
        Ok(Self {
            classical: Classical::verifier(namespace, participants, polynomial),
            post_quantum: Some(PostQuantum {
                keys: Arc::new(falcon_keys),
                participants: size,
                signer: None,
                namespace: post_quantum_namespace(namespace),
            }),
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

    /// Returns the committee's Falcon keys, if this scheme checks the Falcon half. They may cover
    /// a subset of the committee.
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

    /// Returns the Falcon key registered for participant `signer`, or `None` if this scheme does
    /// not check the Falcon half, `signer` is not a participant, or it registered no key.
    fn falcon_key(&self, signer: Participant) -> Option<&FalconPublicKey> {
        let pq = self.post_quantum.as_ref()?;
        let identity = self.classical.participants().key(signer)?;
        pq.keys.get_value(identity)
    }

    /// Verifies the Falcon half of `certificate` against `pq`, this scheme's post-quantum half.
    fn verify_falcon_certificate<D: Digest>(
        &self,
        pq: &PostQuantum,
        subject: &Subject<'_, D>,
        certificate: &Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        let signers = &certificate.signers;
        if signers.len() != Widen::widen(pq.participants)
            || signers.count() != certificate.falcon.len()
            || signers.count() < Widen::widen(N3f1::quorum(pq.participants))
        {
            return false;
        }
        let namespace = subject.namespace(&pq.namespace);
        let message = subject.message();
        let entries: Vec<_> = signers.iter().zip(&certificate.falcon).collect();
        strategy
            .map_collect_vec(entries, |(signer, signature)| {
                let (Some(key), Some(signature)) = (self.falcon_key(signer), signature.get())
                else {
                    return false;
                };
                key.verify(namespace, &message, signature)
            })
            .into_iter()
            .all(|valid| valid)
    }

    fn classical_attestation(attestation: &Attestation<Self>) -> Option<Attestation<Classical>> {
        let signature = attestation.signature.get()?;
        Some(Attestation {
            signer: attestation.signer,
            signature: Lazy::from(signature.classical.clone()),
        })
    }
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
            && !self.verify_falcon_certificate(pq, &subject, certificate, strategy)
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
                self.verify_falcon_certificate(pq, subject, certificate, strategy)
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
            .map_or_else(Self::certificate_codec_config_unbounded, |pq| {
                Widen::widen(pq.participants)
            })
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
            self.falcon_key(attestation.signer),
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
                self.falcon_key(attestation.signer),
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
            self.falcon_key(signer)
                .ok_or(AssemblyError::UnknownSigner(signer))?;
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
        let quorum = N3f1::quorum(pq.participants);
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

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Decode as _, DecodeExt as _, Encode as _};
    use commonware_consensus::{
        simplex::{
            elector::{Config as _, Elector as _, RandomVersion},
            types::Proposal,
        },
        types::{Epoch, View},
    };
    use commonware_cryptography::{
        Hasher as _, Sha256,
        certificate::{Scheme as _, Verifier as _, mocks::Fixture},
        sha256::Digest as Sha256Digest,
    };
    use commonware_formatting::hex;
    use commonware_math::algebra::Random as _;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    mod simplex;

    const NAMESPACE: &[u8] = b"tempo-pq-scheme-tests";
    const N: u32 = 5;

    /// Index of a byte inside the Falcon nonce: flipping it keeps the signature decodable but
    /// breaks verification.
    const FALCON_NONCE_BYTE: usize = 7;

    /// SHA-256 of the encoded finalization certificate built by [`pinned_certificate_encoding`].
    const PINNED_CERTIFICATE_SHA256: &str =
        "5123b85b178ffb89dd63b252c82a8010de580e3a9bf32dc6b5e3fbf3d11b7cc4";

    /// Builds the Falcon key map that registers each key under the identity it is paired with.
    fn falcon_keys<'a>(
        entries: impl IntoIterator<Item = (&'a ed25519::PublicKey, &'a FalconPrivateKey)>,
    ) -> FalconKeys {
        entries
            .into_iter()
            .map(|(identity, key)| (identity.clone(), key.public_key()))
            .collect::<Vec<_>>()
            .try_into()
            .expect("identities are distinct")
    }

    /// Builds hybrid signers and a verifier over commonware's BLS threshold fixture, with one
    /// Falcon-512 key per participant.
    pub(super) fn fixture<R: CryptoRng>(rng: &mut R, namespace: &[u8], n: u32) -> Fixture<Scheme> {
        fixture_with_unregistered(rng, namespace, n, &[])
    }

    /// Like [`fixture`], but the committee's key map leaves out the Falcon keys of
    /// `unregistered`. Each of their own schemes registers every key, its own included, so it
    /// still signs, and every other scheme rejects what it signs.
    pub(super) fn fixture_with_unregistered<R: CryptoRng>(
        rng: &mut R,
        namespace: &[u8],
        n: u32,
        unregistered: &[Participant],
    ) -> Fixture<Scheme> {
        let classical = threshold::fixture::<MinSig, _>(rng, namespace, n);
        let participants = classical.verifier.participants().clone();
        let falcon: Vec<_> = (0..n)
            .map(|_| FalconPrivateKey::random(&mut *rng))
            .collect();
        let all = falcon_keys(participants.iter().zip(&falcon));
        let committee = falcon_keys(
            participants
                .iter()
                .zip(&falcon)
                .enumerate()
                .filter(|(index, _)| !unregistered.contains(&Participant::from_usize(*index)))
                .map(|(_, entry)| entry),
        );
        let schemes = classical
            .schemes
            .iter()
            .map(|scheme| {
                let share = scheme.share().expect("fixture schemes sign").clone();
                let keys = if unregistered.contains(&share.index) {
                    all.clone()
                } else {
                    committee.clone()
                };
                let falcon = falcon[usize::from(share.index)].clone();
                Scheme::signer(
                    namespace,
                    participants.clone(),
                    scheme.polynomial().clone(),
                    share,
                    keys,
                    falcon,
                )
                .expect("fixture keys are registered")
            })
            .collect();
        let verifier = Scheme::verifier(
            namespace,
            participants,
            classical.verifier.polynomial().clone(),
            committee,
        )
        .expect("fixture keys are in the committee");
        Fixture {
            participants: classical.participants,
            private_keys: classical.private_keys,
            schemes,
            verifier,
        }
    }

    fn proposal(view: u64, tag: u8) -> Proposal<Sha256Digest> {
        Proposal::new(
            Round::new(Epoch::new(7), View::new(view)),
            View::new(view - 1),
            Sha256::hash(&[&[tag]]),
        )
    }

    fn subjects(proposal: &Proposal<Sha256Digest>) -> [Subject<'_, Sha256Digest>; 3] {
        [
            Subject::Notarize { proposal },
            Subject::Nullify {
                round: proposal.round,
            },
            Subject::Finalize { proposal },
        ]
    }

    fn sign_all(
        schemes: &[Scheme],
        subject: Subject<'_, Sha256Digest>,
    ) -> Vec<Attestation<Scheme>> {
        schemes
            .iter()
            .map(|scheme| scheme.sign(subject).expect("signer signs"))
            .collect()
    }

    fn assemble(scheme: &Scheme, attestations: &[Attestation<Scheme>]) -> Certificate {
        scheme
            .assemble(
                NonEmpty::try_new(attestations.iter().cloned()).expect("non-empty"),
                &Sequential,
            )
            .expect("quorum assembles")
    }

    fn quorum() -> usize {
        Widen::widen(N3f1::quorum(N))
    }

    fn signature(attestation: &Attestation<Scheme>) -> &Signature {
        attestation.signature.get().expect("decodes")
    }

    fn with_signature(
        attestation: &Attestation<Scheme>,
        signature: Signature,
    ) -> Attestation<Scheme> {
        Attestation {
            signer: attestation.signer,
            signature: Lazy::from(signature),
        }
    }

    /// Returns `signature` with one nonce bit flipped.
    fn flip_falcon(signature: &FalconSignature) -> FalconSignature {
        let mut raw = signature.encode().to_vec();
        raw[FALCON_NONCE_BYTE] ^= 1;
        FalconSignature::decode(bytes::Bytes::from(raw)).expect("nonce bits do not affect decoding")
    }

    fn verify_attestation(
        scheme: &Scheme,
        subject: Subject<'_, Sha256Digest>,
        attestation: &Attestation<Scheme>,
    ) -> bool {
        scheme.verify_attestation(&mut test_rng(), subject, attestation, &Sequential)
    }

    fn verify_certificate(
        scheme: &Scheme,
        subject: Subject<'_, Sha256Digest>,
        certificate: &Certificate,
    ) -> bool {
        scheme.verify_certificate(&mut test_rng(), subject, certificate, &Sequential)
    }

    #[test]
    fn sign_verify_assemble_and_codec_roundtrip() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let proposal = proposal(3, 1);
        let mut certificates = Vec::new();
        for subject in subjects(&proposal) {
            let attestations = sign_all(&schemes, subject);
            for attestation in &attestations {
                assert!(verify_attestation(&verifier, subject, attestation));
                assert!(verify_attestation(&schemes[0], subject, attestation));

                let encoded = signature(attestation).encode();
                assert_eq!(encoded.len(), Signature::SIZE);
                assert_eq!(
                    &Signature::decode(encoded).expect("decodes"),
                    signature(attestation)
                );
            }

            for certificate in [
                assemble(&verifier, &attestations[..quorum()]),
                assemble(&schemes[1], &attestations),
            ] {
                assert!(verify_certificate(&verifier, subject, &certificate));
                assert!(verify_certificate(&schemes[2], subject, &certificate));

                let encoded = certificate.encode();
                assert_eq!(encoded.len(), certificate.encode_size());
                assert!(encoded.len() <= Scheme::max_certificate_size(N));
                let decoded =
                    Certificate::decode_cfg(encoded, &verifier.certificate_codec_config())
                        .expect("decodes");
                assert_eq!(decoded, certificate);
                assert!(verify_certificate(&verifier, subject, &decoded));
                certificates.push((subject, certificate));
            }
        }

        assert!(
            verifier.verify_certificates(
                &mut test_rng(),
                NonEmpty::try_new(
                    certificates
                        .iter()
                        .map(|(subject, certificate)| (*subject, certificate))
                )
                .expect("non-empty"),
                &Sequential,
            )
        );
    }

    #[test]
    fn attestation_rejects_bad_falcon_half() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let proposal = proposal(3, 1);
        let [notarize, nullify, _] = subjects(&proposal);
        let attestation = schemes[0].sign(notarize).expect("signs");
        let other = schemes[1].sign(notarize).expect("signs");
        let nullified = schemes[0].sign(nullify).expect("signs");

        // A flipped bit.
        let flipped = with_signature(
            &attestation,
            Signature {
                classical: signature(&attestation).classical.clone(),
                falcon: flip_falcon(&signature(&attestation).falcon),
            },
        );
        assert!(!verify_attestation(&verifier, notarize, &flipped));

        // Another signer's Falcon half over the same subject.
        let swapped = with_signature(
            &attestation,
            Signature {
                classical: signature(&attestation).classical.clone(),
                falcon: signature(&other).falcon.clone(),
            },
        );
        assert!(!verify_attestation(&verifier, notarize, &swapped));

        // The signer's own Falcon half over another subject.
        let wrong_subject = with_signature(
            &attestation,
            Signature {
                classical: signature(&attestation).classical.clone(),
                falcon: signature(&nullified).falcon.clone(),
            },
        );
        assert!(!verify_attestation(&verifier, notarize, &wrong_subject));

        // A Falcon half that does not decode.
        let mut raw = signature(&attestation).encode().to_vec();
        raw[threshold::Signature::<MinSig>::SIZE] ^= 0xff;
        let undecodable = Attestation::<Scheme> {
            signer: attestation.signer,
            signature: Lazy::deferred(&mut bytes::Bytes::from(raw), ()),
        };
        // Every ML-DSA signature of the right length decodes; verification rejects it.
        assert!(!verify_attestation(&verifier, notarize, &undecodable));

        assert!(verify_attestation(&verifier, notarize, &attestation));
    }

    #[test]
    fn attestation_rejects_bad_bls_half() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let proposal = proposal(3, 1);
        let [notarize, nullify, finalize] = subjects(&proposal);
        let attestation = schemes[0].sign(notarize).expect("signs");

        // Another signer's partials over the same subject.
        let other = schemes[1].sign(notarize).expect("signs");
        let swapped = with_signature(
            &attestation,
            Signature {
                classical: signature(&other).classical.clone(),
                falcon: signature(&attestation).falcon.clone(),
            },
        );
        assert!(!verify_attestation(&verifier, notarize, &swapped));

        // The signer's own partials over other subjects of the same round.
        for subject in [nullify, finalize] {
            let other = schemes[0].sign(subject).expect("signs");
            let wrong_subject = with_signature(
                &attestation,
                Signature {
                    classical: signature(&other).classical.clone(),
                    falcon: signature(&attestation).falcon.clone(),
                },
            );
            assert!(!verify_attestation(&verifier, notarize, &wrong_subject));
        }

        // Attributed to another signer, with a valid hybrid signature of the original.
        let misattributed = Attestation {
            signer: other.signer,
            signature: attestation.signature.clone(),
        };
        assert!(!verify_attestation(&verifier, notarize, &misattributed));

        // Attributed to no participant.
        let unknown = Attestation {
            signer: Participant::new(N),
            signature: attestation.signature,
        };
        assert!(!verify_attestation(&verifier, notarize, &unknown));
    }

    #[test]
    fn verify_attestations_names_each_bad_half() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let proposal = proposal(3, 1);
        let [notarize, ..] = subjects(&proposal);
        let mut attestations = sign_all(&schemes, notarize);
        let bad_falcon = attestations[1].signer;
        let bad_bls = attestations[3].signer;
        attestations[1] = with_signature(
            &attestations[1],
            Signature {
                classical: signature(&attestations[1]).classical.clone(),
                falcon: flip_falcon(&signature(&attestations[1]).falcon),
            },
        );
        attestations[3] = with_signature(
            &attestations[3],
            Signature {
                classical: signature(&attestations[4]).classical.clone(),
                falcon: signature(&attestations[3]).falcon.clone(),
            },
        );

        let verification = verifier.verify_attestations(
            &mut test_rng(),
            notarize,
            attestations.clone(),
            &Sequential,
        );
        let mut invalid = verification.invalid.clone();
        invalid.sort();
        assert_eq!(invalid, vec![bad_falcon, bad_bls]);
        let expected: Vec<_> = attestations
            .iter()
            .filter(|a| a.signer != bad_falcon && a.signer != bad_bls)
            .cloned()
            .collect();
        assert_eq!(verification.verified, expected);
    }

    #[test]
    fn certificate_rejects_tampering() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let proposal = proposal(3, 1);
        let [notarize, nullify, _] = subjects(&proposal);
        let quorum = quorum();
        let certificate = assemble(&verifier, &sign_all(&schemes, notarize)[..quorum]);
        let nullification = assemble(&verifier, &sign_all(&schemes, nullify)[..quorum]);
        assert!(verify_certificate(&verifier, notarize, &certificate));
        assert!(verify_certificate(&verifier, nullify, &nullification));

        // A flipped bit in one Falcon signature.
        let mut flipped = certificate.clone();
        flipped.falcon[1] = Lazy::from(flip_falcon(flipped.falcon[1].get().expect("decodes")));
        assert!(!verify_certificate(&verifier, notarize, &flipped));

        // One Falcon signature (and its signer) removed: below quorum.
        let mut short = certificate.clone();
        let signers: Vec<_> = certificate.signers.iter().collect();
        short.signers = Signers::new(N, signers[1..].iter().copied()).expect("valid signers");
        short.falcon.remove(0);
        assert!(!verify_certificate(&verifier, notarize, &short));

        // One Falcon signature removed but its signer kept.
        let mut missing = certificate.clone();
        missing.falcon.pop();
        assert!(!verify_certificate(&verifier, notarize, &missing));

        // A signer bitmap over a larger committee.
        let mut wide = certificate.clone();
        wide.signers = Signers::new(N + 1, signers.iter().copied()).expect("valid signers");
        assert!(!verify_certificate(&verifier, notarize, &wide));

        // A signer bitmap that names a different quorum than the one that signed.
        let mut renamed = certificate.clone();
        renamed.signers = Signers::new(
            N,
            signers[1..]
                .iter()
                .copied()
                .chain([Participant::new(N - 1)]),
        )
        .expect("valid signers");
        assert_ne!(renamed.signers, certificate.signers);
        assert!(!verify_certificate(&verifier, notarize, &renamed));

        // The classical half of the nullification, checked against the notarization's subject:
        // the Falcon half is valid but the BLS half is for another subject.
        let mut classical_swapped = certificate.clone();
        classical_swapped.classical = nullification.classical;
        assert!(!verify_certificate(&verifier, notarize, &classical_swapped));

        // The same certificate checked against the nullification's subject: the BLS half is valid
        // but the Falcon half is for another subject.
        assert!(!verify_certificate(&verifier, nullify, &classical_swapped));

        // A batch with one bad certificate fails.
        assert!(
            !verifier.verify_certificates(
                &mut test_rng(),
                NonEmpty::try_new(
                    [(notarize, &certificate), (nullify, &classical_swapped)].into_iter()
                )
                .expect("non-empty"),
                &Sequential,
            )
        );

        // A certificate is for one subject only.
        assert!(!verify_certificate(&verifier, nullify, &certificate));
    }

    #[test]
    fn certificate_decoding_rejects_inconsistent_signers() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let proposal = proposal(3, 1);
        let [notarize, ..] = subjects(&proposal);
        let certificate = assemble(&verifier, &sign_all(&schemes, notarize));

        let mut missing = certificate.clone();
        missing.falcon.pop();
        assert!(matches!(
            Certificate::decode_cfg(missing.encode(), &Widen::widen(N)),
            Err(CodecError::Invalid(_, "signer and signature counts differ"))
        ));

        let empty = Certificate {
            classical: certificate.classical.clone(),
            signers: Signers::new(N, []).expect("valid signers"),
            falcon: Vec::new(),
        };
        assert!(matches!(
            Certificate::decode_cfg(empty.encode(), &Widen::widen(N)),
            Err(CodecError::Invalid(_, "certificate contains no signers"))
        ));

        assert!(Certificate::decode_cfg(certificate.encode(), &(Widen::widen(N) - 1)).is_err());
    }

    #[test]
    fn assemble_rejects_bad_signer_sets() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let proposal = proposal(3, 1);
        let [notarize, ..] = subjects(&proposal);
        let attestations = sign_all(&schemes, notarize);
        let quorum = quorum();
        let assemble = |attestations: Vec<Attestation<Scheme>>| {
            verifier.assemble(
                NonEmpty::try_new(attestations.into_iter()).expect("non-empty"),
                &Sequential,
            )
        };

        assert_eq!(
            assemble(attestations[..quorum - 1].to_vec()),
            Err(AssemblyError::InsufficientAttestations(
                N3f1::quorum(N),
                N3f1::quorum(N) - 1
            ))
        );
        let mut duplicate = attestations[..quorum - 1].to_vec();
        duplicate.push(attestations[0].clone());
        assert_eq!(
            assemble(duplicate),
            Err(AssemblyError::DuplicateSigner(attestations[0].signer))
        );
        let mut unknown = attestations[..quorum].to_vec();
        unknown[0].signer = Participant::new(N);
        assert_eq!(
            assemble(unknown),
            Err(AssemblyError::UnknownSigner(Participant::new(N)))
        );
    }

    #[test]
    fn falcon_half_does_not_verify_without_label() {
        let mut rng = test_rng();
        let classical = threshold::fixture::<MinSig, _>(&mut rng, NAMESPACE, N);
        let participants = classical.verifier.participants().clone();
        let falcon: Vec<_> = (0..N).map(|_| FalconPrivateKey::random(&mut rng)).collect();
        let keys = falcon_keys(participants.iter().zip(&falcon));
        let share = classical.schemes[0].share().expect("signs").clone();
        let index = usize::from(share.index);
        let scheme = Scheme::signer(
            NAMESPACE,
            participants,
            classical.verifier.polynomial().clone(),
            share,
            keys,
            falcon[index].clone(),
        )
        .expect("keys match");

        let proposal = proposal(3, 1);
        let plain = Namespace::new(NAMESPACE);
        let labelled = post_quantum_namespace(NAMESPACE);
        for subject in subjects(&proposal) {
            let attestation = scheme.sign(subject).expect("signs");
            let half = &signature(&attestation).falcon;
            let key = falcon[index].public_key();
            assert!(key.verify(subject.namespace(&labelled), &subject.message(), half));
            assert!(!key.verify(subject.namespace(&plain), &subject.message(), half));

            // A Falcon signature under the plain simplex namespace is not a valid Falcon half.
            let unlabelled = with_signature(
                &attestation,
                Signature {
                    classical: signature(&attestation).classical.clone(),
                    falcon: falcon[index].sign(subject.namespace(&plain), &subject.message()),
                },
            );
            assert!(!verify_attestation(&scheme, subject, &unlabelled));
        }
    }

    #[test]
    fn classical_certificate_verifier_checks_only_bls() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let classical_only =
            Scheme::classical_certificate_verifier(NAMESPACE, *verifier.identity());
        assert!(!classical_only.checks_post_quantum());
        assert!(classical_only.falcon_keys().is_none());
        assert_eq!(
            classical_only.certificate_codec_config(),
            Scheme::certificate_codec_config_unbounded()
        );

        let proposal = proposal(3, 1);
        let [notarize, nullify, _] = subjects(&proposal);
        let attestations = sign_all(&schemes, notarize);
        let certificate = assemble(&verifier, &attestations[..quorum()]);
        assert!(verify_certificate(&classical_only, notarize, &certificate));
        assert!(!verify_certificate(&classical_only, nullify, &certificate));

        // It does not look at the Falcon half: a certificate the full verifier rejects for its
        // Falcon half passes. This is the documented weakening, not a property to rely on.
        let mut flipped = certificate;
        flipped.falcon[0] = Lazy::from(flip_falcon(flipped.falcon[0].get().expect("decodes")));
        assert!(!verify_certificate(&verifier, notarize, &flipped));
        assert!(verify_certificate(&classical_only, notarize, &flipped));

        // It rejects every attestation and cannot sign or assemble.
        for attestation in &attestations {
            assert!(!verify_attestation(&classical_only, notarize, attestation));
        }
        let verification = classical_only.verify_attestations(
            &mut test_rng(),
            notarize,
            attestations.clone(),
            &Sequential,
        );
        assert!(verification.verified.is_empty());
        assert_eq!(
            verification.invalid,
            attestations.iter().map(|a| a.signer).collect::<Vec<_>>()
        );
        assert!(classical_only.sign(notarize).is_none());
        assert_eq!(
            classical_only.assemble(
                NonEmpty::try_new(attestations.into_iter()).expect("non-empty"),
                &Sequential
            ),
            Err(AssemblyError::RecoveryFailed)
        );
        assert!(classical_only.me().is_none());
    }

    #[test]
    fn constructors_reject_mismatched_keys() {
        let mut rng = test_rng();
        let classical = threshold::fixture::<MinSig, _>(&mut rng, NAMESPACE, N);
        let participants = classical.verifier.participants().clone();
        let polynomial = classical.verifier.polynomial().clone();
        let share = classical.schemes[0].share().expect("signs").clone();
        let index = usize::from(share.index);
        let falcon: Vec<_> = (0..N).map(|_| FalconPrivateKey::random(&mut rng)).collect();
        let keys = falcon_keys(participants.iter().zip(&falcon));
        let signer = |keys: FalconKeys, share: Share, falcon: FalconPrivateKey| {
            Scheme::signer(
                NAMESPACE,
                participants.clone(),
                polynomial.clone(),
                share,
                keys,
                falcon,
            )
        };

        // A key registered for an identity outside the committee, alone or next to the others.
        let outsider = ed25519::PrivateKey::random(&mut rng).public_key();
        let mut identities: Vec<_> = participants.iter().cloned().collect();
        identities[index] = outsider;
        let replaced = falcon_keys(identities.iter().zip(&falcon));
        let mut identities: Vec<_> = participants.iter().cloned().collect();
        identities.push(ed25519::PrivateKey::random(&mut rng).public_key());
        let mut extra_keys = falcon.clone();
        extra_keys.push(FalconPrivateKey::random(&mut rng));
        let extra = falcon_keys(identities.iter().zip(&extra_keys));
        for keys in [replaced, extra] {
            assert_eq!(
                signer(keys.clone(), share.clone(), falcon[index].clone()).unwrap_err(),
                Error::KeysOutsideCommittee
            );
            assert_eq!(
                Scheme::verifier(NAMESPACE, participants.clone(), polynomial.clone(), keys)
                    .unwrap_err(),
                Error::KeysOutsideCommittee
            );
        }

        // Another participant's Falcon key, and a key nobody registered.
        for falcon_signer in [
            falcon[(index + 1) % falcon.len()].clone(),
            FalconPrivateKey::random(&mut rng),
        ] {
            assert_eq!(
                signer(keys.clone(), share.clone(), falcon_signer).unwrap_err(),
                Error::FalconKeyNotRegistered(share.index)
            );
        }

        // Keys for a subset of the committee: a verifier and the registered participants
        // construct, the participant without a key cannot sign.
        let subset = falcon_keys(
            participants
                .iter()
                .zip(&falcon)
                .enumerate()
                .filter(|(i, _)| *i != index)
                .map(|(_, entry)| entry),
        );
        assert_eq!(
            signer(subset.clone(), share.clone(), falcon[index].clone()).unwrap_err(),
            Error::FalconKeyNotRegistered(share.index)
        );
        let registered_share = classical.schemes[1].share().expect("signs").clone();
        let registered = signer(
            subset.clone(),
            registered_share.clone(),
            falcon[usize::from(registered_share.index)].clone(),
        )
        .expect("registered participant signs");
        assert_eq!(
            registered.me(),
            Some(Membership::Signer(registered_share.index))
        );
        assert_eq!(registered.certificate_codec_config(), Widen::widen(N));
        let verifier = Scheme::verifier(
            NAMESPACE,
            participants.clone(),
            polynomial.clone(),
            subset.clone(),
        )
        .expect("subset is in the committee");
        assert_eq!(verifier.falcon_keys(), Some(&subset));
        assert_eq!(verifier.certificate_codec_config(), Widen::widen(N));
        assert!(verifier.me().is_none());

        // A share from another committee's polynomial.
        let other = threshold::fixture::<MinSig, _>(&mut rng, NAMESPACE, N);
        let foreign_share = other
            .schemes
            .iter()
            .find_map(|scheme| scheme.share().filter(|s| s.index == share.index).cloned())
            .expect("same index");
        assert_eq!(
            signer(keys.clone(), foreign_share, falcon[index].clone()).unwrap_err(),
            Error::ShareDoesNotMatchPolynomial
        );

        let scheme =
            signer(keys.clone(), share.clone(), falcon[index].clone()).expect("keys match");
        assert_eq!(scheme.me(), Some(Membership::Signer(share.index)));
        assert_eq!(scheme.falcon_keys(), Some(&keys));
        assert!(scheme.checks_post_quantum());
    }

    #[test]
    fn participant_without_falcon_key_cannot_contribute() {
        let unregistered = Participant::new(2);
        let Fixture {
            schemes, verifier, ..
        } = fixture_with_unregistered(&mut test_rng(), NAMESPACE, N, &[unregistered]);
        assert_eq!(
            verifier.falcon_keys().map(|keys| keys.len()),
            Some(Widen::widen(N - 1))
        );
        let own = schemes
            .iter()
            .find(|scheme| scheme.me() == Some(Membership::Signer(unregistered)))
            .expect("unregistered participant has a scheme");
        let peer = schemes
            .iter()
            .find(|scheme| scheme.me() != Some(Membership::Signer(unregistered)))
            .expect("registered participant has a scheme");

        let proposal = proposal(3, 1);
        let [notarize, ..] = subjects(&proposal);
        let attestations = sign_all(&schemes, notarize);
        for attestation in &attestations {
            let registered = attestation.signer != unregistered;
            assert_eq!(
                verify_attestation(&verifier, notarize, attestation),
                registered
            );
            assert_eq!(verify_attestation(peer, notarize, attestation), registered);
            // Its own scheme registers its key, so it disagrees with the committee.
            assert!(verify_attestation(own, notarize, attestation));
        }

        let verification = verifier.verify_attestations(
            &mut test_rng(),
            notarize,
            attestations.clone(),
            &Sequential,
        );
        assert_eq!(verification.invalid, vec![unregistered]);
        let (registered, rejected): (Vec<_>, Vec<_>) = attestations
            .iter()
            .cloned()
            .partition(|attestation| attestation.signer != unregistered);
        assert_eq!(verification.verified, registered);

        // Assembly rejects it, and the other four are a quorum of the whole committee.
        assert_eq!(
            verifier.assemble(
                NonEmpty::try_new(attestations.iter().cloned()).expect("non-empty"),
                &Sequential
            ),
            Err(AssemblyError::UnknownSigner(unregistered))
        );
        let certificate = assemble(&verifier, &registered);
        assert_eq!(certificate.signers.len(), Widen::widen(N));
        assert!(verify_certificate(&verifier, notarize, &certificate));
        assert!(verify_certificate(peer, notarize, &certificate));

        // The Falcon quorum is over the whole committee: three signatures would be a quorum of
        // the four registered keys, but not of the five participants.
        let mut short = certificate.clone();
        let signers: Vec<_> = certificate.signers.iter().collect();
        short.signers = Signers::new(N, signers[..3].iter().copied()).expect("valid signers");
        short.falcon.pop();
        assert!(!verify_certificate(&verifier, notarize, &short));

        // A certificate containing its signature, assembled where its key is registered, fails
        // wherever it is not: with every participant, and in a bare quorum.
        let with_unregistered = assemble(own, &attestations);
        assert!(verify_certificate(own, notarize, &with_unregistered));
        assert!(!verify_certificate(&verifier, notarize, &with_unregistered));
        assert!(!verify_certificate(peer, notarize, &with_unregistered));
        let mut quorum_with_unregistered = registered[..quorum() - 1].to_vec();
        quorum_with_unregistered.extend(rejected);
        let bare = assemble(own, &quorum_with_unregistered);
        assert!(verify_certificate(own, notarize, &bare));
        assert!(!verify_certificate(&verifier, notarize, &bare));
    }

    #[test]
    fn too_few_falcon_keys_cannot_reach_quorum() {
        let unregistered = [Participant::new(1), Participant::new(3)];
        let Fixture {
            schemes, verifier, ..
        } = fixture_with_unregistered(&mut test_rng(), NAMESPACE, N, &unregistered);
        let proposal = proposal(3, 1);
        let [notarize, ..] = subjects(&proposal);
        let registered: Vec<_> = sign_all(&schemes, notarize)
            .into_iter()
            .filter(|attestation| !unregistered.contains(&attestation.signer))
            .collect();
        assert_eq!(
            verifier.assemble(
                NonEmpty::try_new(registered.into_iter()).expect("non-empty"),
                &Sequential
            ),
            Err(AssemblyError::InsufficientAttestations(
                N3f1::quorum(N),
                N - 2
            ))
        );
    }

    #[test]
    fn elector_matches_threshold_random_elector() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), NAMESPACE, N);
        let participants = verifier.participants().clone();
        let hybrid = Elector(Random::new(RandomVersion::V1)).build(&participants);
        let classical: elector::RandomElector<Classical> =
            Random::new(RandomVersion::V1).build(&participants);

        let first = Round::new(Epoch::new(7), View::new(1));
        assert_eq!(hybrid.elect(first, None), classical.elect(first, None));
        assert_eq!(hybrid.terms(), classical.terms());

        let mut leaders = BTreeSet::new();
        for view in 2..40 {
            let proposal = proposal(view, 2);
            let [notarize, nullify, finalize] = subjects(&proposal);
            let next = Round::new(proposal.round.epoch(), View::new(view + 1));
            let mut elected = Vec::new();
            for subject in [notarize, nullify, finalize] {
                let certificate = assemble(&verifier, &sign_all(&schemes, subject)[..quorum()]);
                let leader = hybrid.elect(next, Some(&certificate));
                assert_eq!(leader, classical.elect(next, Some(&certificate.classical)));
                elected.push(leader);
            }
            // The seed is per round, so every certificate that unlocks the round elects the same
            // leader.
            assert!(elected.windows(2).all(|pair| pair[0] == pair[1]));
            leaders.insert(elected[0]);
        }
        assert!(leaders.len() > 1, "the seed varies the leader");
    }

    #[test]
    #[ignore = "aws-lc ML-DSA signing is hedged, so signature bytes differ run to run"]
    fn pinned_certificate_encoding() {
        let Fixture {
            schemes, verifier, ..
        } = fixture(&mut test_rng(), b"tempo-pq-conformance", N);
        let proposal = Proposal::new(
            Round::new(Epoch::new(1), View::new(2)),
            View::new(1),
            Sha256::hash(&[b"tempo-pq-conformance-payload"]),
        );
        let subject = Subject::Finalize {
            proposal: &proposal,
        };
        let certificate = assemble(&verifier, &sign_all(&schemes, subject)[..quorum()]);
        assert!(verify_certificate(&verifier, subject, &certificate));
        let encoded = certificate.encode();
        assert_eq!(hex(&Sha256::hash(&[&encoded])), PINNED_CERTIFICATE_SHA256);
    }
}

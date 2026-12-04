//! An attributable SLH-DSA certificate scheme for Simplex.
//!
//! Modeled on Commonware's Ed25519 scheme: every vote carries one SLH-DSA
//! signature, and a certificate is a bitmap of signers plus one signature per
//! signer. SLH-DSA signatures do not aggregate, so a certificate holds exactly
//! a quorum of signatures (the lowest-indexed signers of the attestations it
//! was assembled from): `2f + 1` signatures for `n = 3f + 1` participants
//! bounds both its size and the decoder.
//!
//! Each participant has an identity key `P` (the key peers know it by on the
//! network) and an SLH-DSA key it signs votes with, mapped one-to-one like
//! Commonware's BLS multisig scheme maps identities to BLS keys. A fully
//! post-quantum deployment uses the SLH-DSA key as the identity too.
//!
//! Verification has no batch shortcut: every signature is checked on its
//! own, spread across the [`Strategy`] given. The scheme still reports itself
//! as batchable so the vote verifier waits for a quorum and checks it in one
//! parallel pass instead of checking votes one at a time as they arrive.

use std::collections::BTreeSet;

use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadRangeExt, Write, types::lazy::Lazy,
    varint::MAX_U32_VARINT_SIZE,
};
use commonware_consensus::simplex::{scheme::Namespace, types::Subject};
use commonware_cryptography::{
    Digest, PublicKey as IdentityKey, Signer as _, Verifier as _,
    certificate::{
        self, AssemblyError, Attestation, Membership, Signers, Subject as _, Verification,
    },
};
use commonware_parallel::Strategy;
use commonware_utils::{
    Faults as _, N3f1, Participant, Widen,
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{BiMap, Quorum as _, Set},
};
use rand_core::CryptoRng;

use crate::slh_dsa::{self, MAX_CONTEXT_BYTES, ParameterSet};

/// An SLH-DSA signing scheme for Simplex votes and certificates.
///
/// `P` is the participants' identity key and `PS` the SLH-DSA parameter set.
#[derive(Clone, Debug)]
pub struct Scheme<P: IdentityKey, PS: ParameterSet> {
    participants: BiMap<P, slh_dsa::PublicKey<PS>>,
    signer: Option<(Participant, slh_dsa::PrivateKey<PS>)>,
    namespace: Namespace,
}

impl<P: IdentityKey, PS: ParameterSet> Scheme<P, PS> {
    /// Creates a scheme that signs with `private_key`.
    ///
    /// Fails if `private_key` is not one of `participants`' SLH-DSA keys, or
    /// if a vote namespace derived from `namespace` is too long for an
    /// SLH-DSA context string.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, slh_dsa::PublicKey<PS>>,
        private_key: slh_dsa::PrivateKey<PS>,
    ) -> Result<Self, Error> {
        let index = participants
            .values()
            .iter()
            .position(|key| *key == private_key.public_key())
            .ok_or(Error::NotAParticipant)?;
        let mut scheme = Self::verifier(namespace, participants)?;
        scheme.signer = Some((Participant::from_usize(index), private_key));
        Ok(scheme)
    }

    /// Creates a scheme that verifies votes and certificates but cannot sign.
    ///
    /// Fails if a vote namespace derived from `namespace` is too long for an
    /// SLH-DSA context string.
    pub fn verifier(
        namespace: &[u8],
        participants: BiMap<P, slh_dsa::PublicKey<PS>>,
    ) -> Result<Self, Error> {
        let namespace = Namespace::new(namespace);
        let longest = [&namespace.notarize, &namespace.nullify, &namespace.finalize]
            .into_iter()
            .map(Vec::len)
            .max()
            .expect("three namespaces");
        if longest > MAX_CONTEXT_BYTES {
            return Err(Error::NamespaceTooLong(longest));
        }
        Ok(Self {
            participants,
            signer: None,
            namespace,
        })
    }

    /// The SLH-DSA key of each participant, in participant order.
    pub fn signing_keys(&self) -> &[slh_dsa::PublicKey<PS>] {
        self.participants.values()
    }

    fn quorum(&self) -> usize {
        Widen::widen(self.participants.quorum::<N3f1>())
    }

    fn signing_key(&self, signer: Participant) -> Option<&slh_dsa::PublicKey<PS>> {
        self.participants.value(signer.into())
    }

    /// Collects the keys and signatures of a well-formed certificate, or
    /// `None` if it is malformed for this participant set.
    fn stage<'a>(
        &'a self,
        certificate: &'a Certificate<PS>,
    ) -> Option<Vec<(&'a slh_dsa::PublicKey<PS>, &'a slh_dsa::Signature<PS>)>> {
        if certificate.signers.len() != self.participants.len()
            || certificate.signers.count() != certificate.signatures.len()
            || certificate.signers.count() < self.quorum()
        {
            return None;
        }
        certificate
            .signers
            .iter()
            .zip(&certificate.signatures)
            .map(|(signer, signature)| Some((self.signing_key(signer)?, signature.get()?)))
            .collect()
    }
}

impl<P: IdentityKey, PS: ParameterSet> certificate::Verifier for Scheme<P, PS> {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = P;
    type Certificate = Certificate<PS>;

    fn verify_certificate<R, D>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        let Some(entries) = self.stage(certificate) else {
            return false;
        };
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        all_verify(
            strategy,
            entries
                .into_iter()
                .map(|(key, signature)| (key, namespace, &message[..], signature)),
        )
    }

    fn verify_certificates<'a, R, D, I>(
        &self,
        _rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
        I: Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
    {
        // Stage every certificate first, so one parallel pass checks all their signatures.
        let mut messages = Vec::new();
        let mut staged = Vec::new();
        for (subject, certificate) in certificates {
            let Some(entries) = self.stage(certificate) else {
                return false;
            };
            messages.push((subject.namespace(&self.namespace), subject.message()));
            staged.push(entries);
        }
        all_verify(
            strategy,
            staged
                .into_iter()
                .zip(&messages)
                .flat_map(|(entries, (namespace, message))| {
                    entries
                        .into_iter()
                        .map(move |(key, signature)| (key, *namespace, &message[..], signature))
                }),
        )
    }

    fn is_batchable() -> bool {
        true
    }

    fn max_certificate_size(participants: u32) -> usize {
        let signatures: usize = Widen::widen(N3f1::quorum(participants));
        BitMap::<1>::max_encode_size(participants.into())
            + MAX_U32_VARINT_SIZE
            + signatures * slh_dsa::Signature::<PS>::SIZE
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.participants.len()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        Widen::widen(u32::MAX)
    }
}

impl<P: IdentityKey, PS: ParameterSet> certificate::Scheme for Scheme<P, PS> {
    type Signature = slh_dsa::Signature<PS>;

    fn me(&self) -> Option<Membership> {
        self.signer
            .as_ref()
            .map(|(index, _)| Membership::Signer(*index))
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        &self.participants
    }

    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let (index, private_key) = self.signer.as_ref()?;
        let signature = private_key.sign(subject.namespace(&self.namespace), &subject.message());
        Some(Attestation {
            signer: *index,
            signature: signature.into(),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        _strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        let (Some(key), Some(signature)) = (
            self.signing_key(attestation.signer),
            attestation.signature.get(),
        ) else {
            return false;
        };
        key.verify(
            subject.namespace(&self.namespace),
            &subject.message(),
            signature,
        )
    }

    fn verify_attestations<R, D, I>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
    {
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        let attestations: Vec<_> = attestations.into_iter().collect();
        let checked = strategy.map_collect_vec(attestations, |attestation| {
            let valid = match (
                self.signing_key(attestation.signer),
                attestation.signature.get(),
            ) {
                (Some(key), Some(signature)) => key.verify(namespace, &message, signature),
                _ => false,
            };
            (attestation, valid)
        });

        let mut verified = Vec::with_capacity(checked.len());
        let mut invalid = BTreeSet::new();
        for (attestation, valid) in checked {
            if valid {
                verified.push(attestation);
            } else {
                invalid.insert(attestation.signer);
            }
        }
        Verification::new(verified, invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        // Optimistic assembly verifies the certificate and, if that fails, every
        // attestation again. Without batch verification that is pure overhead.
        certificate::verify_then_assemble::<Self, _, D, _, _>(
            self, rng, subject, pending, verified, strategy,
        )
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let mut entries = Vec::new();
        for Attestation { signer, signature } in attestations {
            self.signing_key(signer)
                .ok_or(AssemblyError::UnknownSigner(signer))?;
            if signature.get().is_none() {
                return Err(AssemblyError::MalformedSignature(signer));
            }
            entries.push((signer, signature));
        }
        entries.sort_by_key(|(signer, _)| *signer);

        let total = u32::try_from(self.participants.len()).expect("participant count fits u32");
        // Checks every attestation for duplicates before the surplus is dropped.
        let all = Signers::new(total, entries.iter().map(|(signer, _)| *signer))?;
        let quorum = self.quorum();
        if all.count() < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                u32::try_from(quorum).expect("quorum fits u32"),
                u32::try_from(all.count()).expect("signer count fits u32"),
            ));
        }

        entries.truncate(quorum);
        let signers = Signers::new(total, entries.iter().map(|(signer, _)| *signer))?;
        Ok(Certificate {
            signers,
            signatures: entries
                .into_iter()
                .map(|(_, signature)| signature)
                .collect(),
        })
    }

    fn is_attributable() -> bool {
        true
    }
}

/// A quorum certificate: which participants signed, and their signatures in
/// participant order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate<PS: ParameterSet> {
    /// The participants whose signatures the certificate holds.
    pub signers: Signers,
    /// One signature per signer, ordered by participant index.
    pub signatures: Vec<Lazy<slh_dsa::Signature<PS>>>,
}

impl<PS: ParameterSet> Write for Certificate<PS> {
    fn write(&self, writer: &mut impl BufMut) {
        self.signers.write(writer);
        self.signatures.write(writer);
    }
}

impl<PS: ParameterSet> EncodeSize for Certificate<PS> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signatures.encode_size()
    }
}

impl<PS: ParameterSet> Read for Certificate<PS> {
    /// The number of participants. A certificate carries at most a quorum of
    /// their signatures.
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(reader, participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid(
                "pq_consensus::Certificate",
                "certificate contains no signers",
            ));
        }
        let quorum: usize = Widen::widen(N3f1::quorum(*participants));
        let signatures = Vec::<Lazy<slh_dsa::Signature<PS>>>::read_range(reader, ..=quorum)?;
        if signers.count() != signatures.len() {
            return Err(CodecError::Invalid(
                "pq_consensus::Certificate",
                "signer and signature counts differ",
            ));
        }
        Ok(Self {
            signers,
            signatures,
        })
    }
}

/// Errors building a [`Scheme`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The signing key is not one of the participants' SLH-DSA keys.
    #[error("signing key is not a participant")]
    NotAParticipant,
    /// A derived vote namespace exceeds the SLH-DSA context string limit.
    #[error(
        "vote namespace is {0} bytes, more than the {MAX_CONTEXT_BYTES} an SLH-DSA context holds"
    )]
    NamespaceTooLong(usize),
}

/// Verifies every `(key, namespace, message, signature)` entry, spreading the
/// work over `strategy`. Stops early within a partition at the first failure.
fn all_verify<'a, PS: ParameterSet>(
    strategy: &impl Strategy,
    entries: impl Iterator<
        Item = (
            &'a slh_dsa::PublicKey<PS>,
            &'a [u8],
            &'a [u8],
            &'a slh_dsa::Signature<PS>,
        ),
    >,
) -> bool {
    let entries: Vec<_> = entries.collect();
    strategy.fold(
        entries,
        || true,
        |valid, (key, namespace, message, signature)| {
            valid && key.verify(namespace, message, signature)
        },
        |a, b| a && b,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Sha2_128f, Sha2_128s};
    use bytes::Bytes;
    use commonware_codec::{Decode as _, DecodeExt as _, Encode as _};
    use commonware_consensus::{
        simplex::types::Proposal,
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{
        certificate::{Scheme as _, Verifier as _},
        ed25519, sha256,
    };
    use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
    use commonware_utils::{NZUsize, TryCollect as _, test_rng};
    use test_case::test_case;

    const NAMESPACE: &[u8] = b"tempo-pq-consensus-test";

    type TestScheme<PS> = Scheme<ed25519::PublicKey, PS>;

    fn fixture<PS: ParameterSet>(n: u32) -> (Vec<TestScheme<PS>>, TestScheme<PS>) {
        let keys: Vec<_> = (0..u64::from(n))
            .map(|seed| {
                (
                    ed25519::PrivateKey::from_seed(seed).public_key(),
                    slh_dsa::PrivateKey::<PS>::from_seed(seed),
                )
            })
            .collect();
        let participants: BiMap<_, _> = keys
            .iter()
            .map(|(identity, key)| (identity.clone(), key.public_key()))
            .try_collect()
            .unwrap();
        let signers = keys
            .into_iter()
            .map(|(_, key)| Scheme::signer(NAMESPACE, participants.clone(), key).unwrap())
            .collect();
        (signers, Scheme::verifier(NAMESPACE, participants).unwrap())
    }

    fn proposal(view: u64) -> Proposal<sha256::Digest> {
        Proposal::new(
            Round::new(Epoch::new(1), View::new(view)),
            View::new(view - 1),
            sha256::Digest::from([u8::try_from(view).unwrap(); 32]),
        )
    }

    fn attestations<PS: ParameterSet>(
        signers: &[TestScheme<PS>],
        subject: Subject<'_, sha256::Digest>,
    ) -> Vec<Attestation<TestScheme<PS>>> {
        signers
            .iter()
            .map(|signer| signer.sign(subject).unwrap())
            .collect()
    }

    fn assemble<PS: ParameterSet>(
        verifier: &TestScheme<PS>,
        attestations: Vec<Attestation<TestScheme<PS>>>,
    ) -> Result<Certificate<PS>, AssemblyError> {
        verifier.assemble(
            NonEmpty::try_new(attestations.into_iter()).unwrap(),
            &Sequential,
        )
    }

    fn certificate_round_trip<PS: ParameterSet>(n: u32) {
        let (signers, verifier) = fixture::<PS>(n);
        let proposal = proposal(3);
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let certificate = assemble(&verifier, attestations(&signers, subject)).unwrap();

        let quorum = usize::try_from(N3f1::quorum(n)).unwrap();
        assert_eq!(certificate.signatures.len(), quorum);
        assert!(verifier.verify_certificate(&mut test_rng(), subject, &certificate, &Sequential));

        let encoded = certificate.encode();
        assert!(encoded.len() <= TestScheme::<PS>::max_certificate_size(n));
        let decoded =
            Certificate::<PS>::decode_cfg(encoded, &verifier.certificate_codec_config()).unwrap();
        assert_eq!(decoded, certificate);
        assert!(verifier.verify_certificate(&mut test_rng(), subject, &decoded, &Sequential));
    }

    #[test_case(4)]
    #[test_case(7)]
    fn certificate_round_trips_128f(n: u32) {
        certificate_round_trip::<Sha2_128f>(n);
    }

    #[test]
    fn certificate_round_trips_128s() {
        certificate_round_trip::<Sha2_128s>(4);
    }

    #[test]
    fn attestation_binds_subject_and_signer() {
        let (signers, verifier) = fixture::<Sha2_128f>(4);
        let proposal = proposal(1);
        let notarize = Subject::Notarize {
            proposal: &proposal,
        };
        let finalize = Subject::Finalize {
            proposal: &proposal,
        };
        let attestation = signers[0].sign(notarize).unwrap();
        assert_eq!(
            signers[0].me(),
            Some(Membership::Signer(attestation.signer))
        );
        assert_eq!(verifier.me(), None);

        let mut rng = test_rng();
        assert!(verifier.verify_attestation(&mut rng, notarize, &attestation, &Sequential));
        // Same message, different namespace.
        assert!(!verifier.verify_attestation(&mut rng, finalize, &attestation, &Sequential));
        let other = proposal_with_payload(&proposal, 0xff);
        assert!(!verifier.verify_attestation(
            &mut rng,
            Subject::Notarize { proposal: &other },
            &attestation,
            &Sequential
        ));

        let mut misattributed = attestation.clone();
        misattributed.signer = signers[1].sign(notarize).unwrap().signer;
        assert!(!verifier.verify_attestation(&mut rng, notarize, &misattributed, &Sequential));

        let mut unknown = attestation;
        unknown.signer = Participant::new(4);
        assert!(!verifier.verify_attestation(&mut rng, notarize, &unknown, &Sequential));
    }

    #[test]
    fn verify_attestations_reports_invalid_signers() {
        let (signers, verifier) = fixture::<Sha2_128f>(4);
        let round = Round::new(Epoch::new(1), View::new(2));
        let subject = Subject::<sha256::Digest>::Nullify { round };
        let mut attestations = attestations(&signers, subject);
        let forged = attestations[1].signer;
        attestations[1].signature = signers[0].sign(subject).unwrap().signature;

        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();
        let verification =
            verifier.verify_attestations(&mut test_rng(), subject, attestations, &strategy);
        assert_eq!(verification.invalid, vec![forged]);
        assert_eq!(verification.verified.len(), 3);
    }

    #[test]
    fn assemble_rejects_insufficient_duplicate_and_unknown_signers() {
        let (signers, verifier) = fixture::<Sha2_128f>(4);
        let proposal = proposal(1);
        let subject = Subject::Finalize {
            proposal: &proposal,
        };
        let all = attestations(&signers, subject);

        assert_eq!(
            assemble(&verifier, all[..2].to_vec()).unwrap_err(),
            AssemblyError::InsufficientAttestations(3, 2)
        );

        let mut duplicate = all[..3].to_vec();
        duplicate[2] = duplicate[0].clone();
        assert_eq!(
            assemble(&verifier, duplicate).unwrap_err(),
            AssemblyError::DuplicateSigner(all[0].signer)
        );

        let mut unknown = all;
        unknown[3].signer = Participant::new(9);
        assert_eq!(
            assemble(&verifier, unknown).unwrap_err(),
            AssemblyError::UnknownSigner(Participant::new(9))
        );
    }

    #[test]
    fn verify_certificate_rejects_tampering() {
        let (signers, verifier) = fixture::<Sha2_128f>(4);
        let proposal = proposal(5);
        let subject = Subject::Finalize {
            proposal: &proposal,
        };
        let certificate = assemble(&verifier, attestations(&signers, subject)).unwrap();
        let mut rng = test_rng();

        let other = proposal_with_payload(&proposal, 0);
        assert!(!verifier.verify_certificate(
            &mut rng,
            Subject::Finalize { proposal: &other },
            &certificate,
            &Sequential
        ));
        assert!(!verifier.verify_certificate(
            &mut rng,
            Subject::Notarize {
                proposal: &proposal
            },
            &certificate,
            &Sequential
        ));

        // A flipped bit in one signature.
        let mut tampered = certificate.clone();
        let mut bytes = tampered.signatures[1].get().unwrap().encode_mut();
        bytes[100] ^= 1;
        tampered.signatures[1] = slh_dsa::Signature::<Sha2_128f>::decode(bytes.freeze())
            .unwrap()
            .into();
        assert!(!verifier.verify_certificate(&mut rng, subject, &tampered, &Sequential));

        // The signatures attributed to a different set of signers.
        let signed: Vec<_> = certificate.signers.iter().collect();
        let unsigned = (0..4)
            .map(Participant::new)
            .find(|participant| !signed.contains(participant))
            .unwrap();
        let mut misattributed = certificate.clone();
        misattributed.signers = Signers::new(
            4,
            [signed[0], signed[1], unsigned]
                .into_iter()
                .collect::<BTreeSet<_>>(),
        )
        .unwrap();
        assert!(!verifier.verify_certificate(&mut rng, subject, &misattributed, &Sequential));

        // Fewer signatures than a quorum.
        let mut short = certificate.clone();
        short.signatures.pop();
        short.signers = Signers::new(4, [signed[0], signed[1]]).unwrap();
        assert!(!verifier.verify_certificate(&mut rng, subject, &short, &Sequential));

        // A bitmap sized for another committee.
        let mut resized = certificate;
        resized.signers = Signers::new(5, signed.iter().copied()).unwrap();
        assert!(!verifier.verify_certificate(&mut rng, subject, &resized, &Sequential));
    }

    #[test]
    fn verify_certificates_checks_every_certificate() {
        let (signers, verifier) = fixture::<Sha2_128f>(4);
        let first = proposal(1);
        let second = proposal(2);
        let notarize = Subject::Notarize { proposal: &first };
        let finalize = Subject::Finalize { proposal: &second };
        let a = assemble(&verifier, attestations(&signers, notarize)).unwrap();
        let b = assemble(&verifier, attestations(&signers, finalize)).unwrap();
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).unwrap();

        assert!(verifier.verify_certificates(
            &mut test_rng(),
            NonEmpty::try_new([(notarize, &a), (finalize, &b)].into_iter()).unwrap(),
            &strategy
        ));
        assert!(!verifier.verify_certificates(
            &mut test_rng(),
            NonEmpty::try_new([(notarize, &a), (finalize, &a)].into_iter()).unwrap(),
            &strategy
        ));
    }

    #[test]
    fn decoding_rejects_more_than_a_quorum_of_signatures() {
        let (signers, verifier) = fixture::<Sha2_128f>(4);
        let proposal = proposal(1);
        let subject = Subject::Notarize {
            proposal: &proposal,
        };
        let attestations = attestations(&signers, subject);
        let mut indexed: Vec<_> = attestations
            .into_iter()
            .map(|attestation| (attestation.signer, attestation.signature))
            .collect();
        indexed.sort_by_key(|(signer, _)| *signer);
        let oversized = Certificate::<Sha2_128f> {
            signers: Signers::new(4, indexed.iter().map(|(signer, _)| *signer)).unwrap(),
            signatures: indexed
                .into_iter()
                .map(|(_, signature)| signature)
                .collect(),
        };
        assert!(matches!(
            Certificate::<Sha2_128f>::decode_cfg(
                oversized.encode(),
                &verifier.certificate_codec_config()
            ),
            Err(CodecError::InvalidLength(4))
        ));
    }

    #[test]
    fn decoding_rejects_empty_and_mismatched_certificates() {
        let empty = Certificate::<Sha2_128f> {
            signers: Signers::new(4, []).unwrap(),
            signatures: Vec::new(),
        };
        assert!(matches!(
            Certificate::<Sha2_128f>::decode_cfg(empty.encode(), &4),
            Err(CodecError::Invalid(_, "certificate contains no signers"))
        ));

        let (signers, _) = fixture::<Sha2_128f>(4);
        let proposal = proposal(1);
        let signature = signers[0]
            .sign(Subject::Notarize {
                proposal: &proposal,
            })
            .unwrap()
            .signature;
        let mismatched = Certificate::<Sha2_128f> {
            signers: Signers::new(4, (0..3).map(Participant::new)).unwrap(),
            signatures: vec![signature],
        };
        assert!(matches!(
            Certificate::<Sha2_128f>::decode_cfg(mismatched.encode(), &4),
            Err(CodecError::Invalid(_, "signer and signature counts differ"))
        ));
    }

    #[test]
    fn constructors_reject_bad_inputs() {
        let (_, verifier) = fixture::<Sha2_128f>(4);
        let participants: BiMap<_, _> = verifier
            .participants()
            .iter()
            .cloned()
            .zip(verifier.signing_keys().iter().cloned())
            .try_collect()
            .unwrap();
        assert_eq!(
            Scheme::signer(
                NAMESPACE,
                participants.clone(),
                slh_dsa::PrivateKey::<Sha2_128f>::from_seed(99)
            )
            .unwrap_err(),
            Error::NotAParticipant
        );
        assert_eq!(
            TestScheme::<Sha2_128f>::verifier(&[0u8; 250], participants).unwrap_err(),
            Error::NamespaceTooLong(259)
        );
    }

    fn proposal_with_payload(
        proposal: &Proposal<sha256::Digest>,
        byte: u8,
    ) -> Proposal<sha256::Digest> {
        Proposal::new(
            proposal.round,
            proposal.parent,
            sha256::Digest::from([byte; 32]),
        )
    }

    #[test]
    fn signature_bytes_survive_lazy_decoding() {
        let (signers, _) = fixture::<Sha2_128f>(4);
        let proposal = proposal(1);
        let attestation = signers[0]
            .sign(Subject::Notarize {
                proposal: &proposal,
            })
            .unwrap();
        let encoded: Bytes = attestation.encode();
        let decoded = Attestation::<TestScheme<Sha2_128f>>::decode(encoded).unwrap();
        assert_eq!(decoded, attestation);
    }
}

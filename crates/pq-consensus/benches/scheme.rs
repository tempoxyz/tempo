//! Sign and verify costs of the SLH-DSA consensus scheme, and its vote and
//! certificate sizes (printed once per parameter set).

use std::hint::black_box;

use commonware_codec::EncodeSize as _;
use commonware_consensus::{
    simplex::types::{Finalization, Notarize, Proposal, Subject},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Signer as _,
    certificate::{Scheme as _, Verifier as _},
    sha256,
};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_utils::{NZUsize, TryCollect as _, iter::NonEmpty, ordered::BiMap, test_rng};
use criterion::{Criterion, criterion_group, criterion_main};
use tempo_pq_consensus::{ParameterSet, Scheme, Sha2_128f, Sha2_128s, slh_dsa};

const NAMESPACE: &[u8] = b"tempo-pq-consensus-bench";
const COMMITTEES: [u32; 2] = [4, 20];

type BenchScheme<PS> = Scheme<slh_dsa::PublicKey<PS>, PS>;

fn schemes<PS: ParameterSet>(n: u32) -> Vec<BenchScheme<PS>> {
    let keys: Vec<_> = (0..u64::from(n))
        .map(slh_dsa::PrivateKey::<PS>::from_seed)
        .collect();
    let participants: BiMap<_, _> = keys
        .iter()
        .map(|key| (key.public_key(), key.public_key()))
        .try_collect()
        .unwrap();
    keys.into_iter()
        .map(|key| Scheme::signer(NAMESPACE, participants.clone(), key).unwrap())
        .collect()
}

fn proposal() -> Proposal<sha256::Digest> {
    Proposal::new(
        Round::new(Epoch::new(1), View::new(1_000)),
        View::new(999),
        sha256::Digest::from([7; 32]),
    )
}

fn bench_set<PS: ParameterSet>(c: &mut Criterion) {
    let proposal = proposal();
    let subject = Subject::Finalize {
        proposal: &proposal,
    };
    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap();

    let signers = schemes::<PS>(4);
    let vote = Notarize::sign(&signers[0], proposal.clone()).unwrap();
    eprintln!(
        "{}: signature {} B, notarize vote {} B",
        PS::NAME,
        PS::SIG_BYTES,
        vote.encode_size()
    );
    c.bench_function(&format!("{}/sign_vote", PS::NAME), |b| {
        b.iter(|| black_box(signers[0].sign(subject).unwrap()))
    });
    let attestation = signers[0].sign(subject).unwrap();
    c.bench_function(&format!("{}/verify_vote", PS::NAME), |b| {
        b.iter(|| {
            assert!(signers[1].verify_attestation(
                &mut test_rng(),
                subject,
                &attestation,
                &Sequential
            ))
        })
    });

    for n in COMMITTEES {
        let signers = schemes::<PS>(n);
        let attestations: Vec<_> = signers.iter().map(|s| s.sign(subject).unwrap()).collect();
        let certificate = signers[0]
            .assemble(
                NonEmpty::try_new(attestations.into_iter()).unwrap(),
                &Sequential,
            )
            .unwrap();
        let finalization = Finalization::<BenchScheme<PS>, _> {
            proposal: proposal.clone(),
            certificate: certificate.clone(),
        };
        eprintln!(
            "{} n={n}: certificate {} B ({} signatures), finalization {} B, bound {} B",
            PS::NAME,
            certificate.encode_size(),
            certificate.signatures.len(),
            finalization.encode_size(),
            BenchScheme::<PS>::max_certificate_size(n),
        );
        c.bench_function(
            &format!("{}/verify_certificate/n={n}/sequential", PS::NAME),
            |b| {
                b.iter(|| {
                    assert!(signers[0].verify_certificate(
                        &mut test_rng(),
                        subject,
                        &certificate,
                        &Sequential
                    ))
                })
            },
        );
        c.bench_function(
            &format!("{}/verify_certificate/n={n}/rayon4", PS::NAME),
            |b| {
                b.iter(|| {
                    assert!(signers[0].verify_certificate(
                        &mut test_rng(),
                        subject,
                        &certificate,
                        &rayon
                    ))
                })
            },
        );
    }
}

fn bench(c: &mut Criterion) {
    bench_set::<Sha2_128f>(c);
    bench_set::<Sha2_128s>(c);
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench
}
criterion_main!(benches);

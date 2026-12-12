//! Compare signatures and certificates before forwarding them to marshal.
//! Duplicate broadcasts are expected, including after replaying a journal.

use std::{collections::BTreeMap, sync::Arc};

use commonware_actor::Feedback;
use commonware_consensus::{
    Reporter,
    marshal::standard::Deferred,
    simplex::{
        scheme::bls12381_threshold::vrf::Scheme,
        types::{Activity, Attributable as _},
    },
    types::{FixedEpocher, Participant, Round, View},
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, ed25519::PublicKey};
use commonware_runtime::deterministic;
use parking_lot::Mutex;

use super::application::Builder;
use crate::{
    consensus::{Digest, block::Block},
    dst::executor::Features,
};

/// A single witness outlives every link and Simplex restart. A
/// validator may notarize and later nullify, but cannot finalize and
/// nullify, or sign two different proposals in the same voting phase.
#[derive(Default)]
pub(super) struct Witness {
    /// Proposal each signer voted to notarize.
    pub(super) notarize: BTreeMap<(Round, Participant), (View, Digest)>,
    /// A finalize vote, or None for a nullify vote.
    pub(super) decide: BTreeMap<(Round, Participant), Option<(View, Digest)>>,
    /// Proposal with a recovered notarization in each round.
    pub(super) notarized: BTreeMap<Round, (View, Digest)>,
    /// A recovered finalization, or None for a nullification.
    pub(super) decided: BTreeMap<Round, Option<(View, Digest)>>,
}

#[derive(Clone)]
pub(super) struct Journal {
    /// Forward activity through the same adapter that gated verification.
    pub(super) relay:
        Deferred<deterministic::Context, Scheme<PublicKey, MinSig>, Builder, Block, FixedEpocher>,
    /// Observed votes across all four validators.
    pub(super) witness: Arc<Mutex<Witness>>,
    /// Event counters, including duplicate reports.
    pub(super) events: Arc<Mutex<Features>>,
}

impl Reporter for Journal {
    type Activity = Activity<Scheme<PublicKey, MinSig>, Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let mut observed = self.witness.lock();
        match &activity {
            Activity::Notarize(v) => {
                let key = (v.proposal.round, v.signer());
                let value = (v.proposal.parent, v.proposal.payload);
                assert_eq!(
                    observed.notarize.entry(key).or_insert(value),
                    &value,
                    "different notarize votes at {key:?}"
                );
            }
            Activity::Nullify(v) => {
                let key = (v.round, v.signer());
                assert_eq!(
                    observed.decide.entry(key).or_default(),
                    &None,
                    "signed nullify after finalizing at {key:?}"
                );
            }
            Activity::Finalize(v) => {
                let key = (v.proposal.round, v.signer());
                let value = Some((v.proposal.parent, v.proposal.payload));
                assert_eq!(
                    observed.decide.entry(key).or_insert(value),
                    &value,
                    "different decisions at {key:?}"
                );
            }
            Activity::Finalization(f) => {
                let round = f.proposal.round;
                let value = Some((f.proposal.parent, f.proposal.payload));
                assert_eq!(
                    observed.decided.entry(round).or_insert(value),
                    &value,
                    "different decisions in {round}"
                );
                self.events.lock().quorum_reports += 1;
            }
            Activity::Nullification(f) => {
                assert_eq!(
                    observed.decided.entry(f.round).or_default(),
                    &None,
                    "nullified finalized round {}",
                    f.round
                );
                self.events.lock().nullifications += 1;
            }
            Activity::Notarization(f) | Activity::Certification(f) => {
                let round = f.proposal.round;
                let value = (f.proposal.parent, f.proposal.payload);
                assert_eq!(
                    observed.notarized.entry(round).or_insert(value),
                    &value,
                    "two notarizations in {round}"
                );
                if matches!(activity, Activity::Notarization(_)) {
                    self.events.lock().notarizations += 1;
                } else {
                    self.events.lock().certifications += 1;
                }
            }
            Activity::ConflictingNotarize(_)
            | Activity::ConflictingFinalize(_)
            | Activity::NullifyFinalize(_) => panic!("honest validator produced conflicting votes"),
        }
        drop(observed);
        self.relay.report(activity)
    }
}

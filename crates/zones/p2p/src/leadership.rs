use commonware_cryptography::ed25519::PublicKey;
use tokio::sync::watch;

use crate::{LeadershipSchedule, manifest::AuthoritySnapshot};

/// Who leads a zone.
#[derive(Debug, Clone)]
pub enum Leadership {
    /// Finalized portal leadership transitions, indexed by Tempo anchor.
    Schedule(LeadershipSchedule),
    /// The leader of the consensus term the local voter is in, when the manifest enables
    /// `[consensus]`.
    Consensus(CurrentLeader),
}

impl Leadership {
    /// The portal schedule, or `None` when consensus elects leaders.
    pub const fn schedule(&self) -> Option<&LeadershipSchedule> {
        match self {
            Self::Schedule(schedule) => Some(schedule),
            Self::Consensus(_) => None,
        }
    }

    /// The leader governing `next_anchor` with its epoch: the schedule's leader of that anchor,
    /// or the current consensus leader, whose term stands in for the epoch. `None` while
    /// nothing governs it.
    pub fn governing(&self, next_anchor: u64) -> Option<(PublicKey, u64)> {
        match self {
            Self::Schedule(schedule) => schedule
                .leader_for(next_anchor)
                .map(|record| (record.leader, record.epoch)),
            Self::Consensus(current) => current.get().map(|current| (current.leader, current.term)),
        }
    }

    /// Whether `member` belongs to the quorum that may lead. The manifest rejects `rpc_only`
    /// nodes under `[consensus]`, so every consensus participant may.
    pub fn is_quorum_member(&self, member: &PublicKey) -> bool {
        match self {
            Self::Schedule(schedule) => schedule.is_quorum_member(member),
            Self::Consensus(_) => true,
        }
    }

    /// Subscribes to leadership changes.
    pub fn subscribe(&self) -> LeadershipChanges {
        match self {
            Self::Schedule(schedule) => LeadershipChanges::Schedule(schedule.subscribe()),
            Self::Consensus(current) => LeadershipChanges::Consensus(current.subscribe()),
        }
    }

    /// The leader that produces the next block, which receives anchor-bound traffic such as
    /// forwarded transactions: the schedule's leader of the next anchor this node consumes, or
    /// the current consensus leader. `None` while leadership is uninitialized.
    pub fn next_leader(&self) -> Option<PublicKey> {
        match self {
            Self::Schedule(schedule) => schedule.next_anchor_record().map(|record| record.leader),
            Self::Consensus(current) => current.get().map(|current| current.leader),
        }
    }

    /// Captures routing authority from one read.
    pub(crate) fn authority_snapshot(&self) -> AuthoritySnapshot {
        match self {
            Self::Schedule(schedule) => schedule.authority_snapshot(),
            Self::Consensus(current) => {
                let leader = current.get().map(|current| current.leader);
                AuthoritySnapshot {
                    retained_leaders: leader.iter().cloned().collect(),
                    next_leader: leader,
                }
            }
        }
    }
}

/// Notifies of [`Leadership`] changes.
#[derive(Debug)]
pub enum LeadershipChanges {
    /// A schedule change.
    Schedule(watch::Receiver<()>),
    /// A consensus term change.
    Consensus(watch::Receiver<Option<ConsensusLeader>>),
}

impl LeadershipChanges {
    /// Waits for the next change. Errors once the notifier closes.
    pub async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        match self {
            Self::Schedule(changes) => changes.changed().await,
            Self::Consensus(changes) => changes.changed().await,
        }
    }
}

/// The leader of one consensus term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusLeader {
    /// Index of the term, which plays the role of a leadership epoch.
    pub term: u64,
    /// Ed25519 identity of the member that leads every view of the term.
    pub leader: PublicKey,
}

/// The leader of the consensus term the local voter is in.
///
/// Consensus publishes each term the voter enters. Empty until consensus starts.
#[derive(Debug, Clone)]
pub struct CurrentLeader {
    current: watch::Sender<Option<ConsensusLeader>>,
}

impl Default for CurrentLeader {
    fn default() -> Self {
        Self {
            current: watch::Sender::new(None),
        }
    }
}

impl CurrentLeader {
    /// The leader of the current term, or `None` before consensus enters its first view.
    pub fn get(&self) -> Option<ConsensusLeader> {
        self.current.borrow().clone()
    }

    /// Publishes the leader of a term the voter entered, unless it already published that term
    /// or a later one. Returns whether `entered` became current.
    pub fn advance(&self, entered: ConsensusLeader) -> bool {
        self.current.send_if_modified(|current| {
            if current
                .as_ref()
                .is_some_and(|current| current.term >= entered.term)
            {
                return false;
            }
            *current = Some(entered);
            true
        })
    }

    /// Subscribes to term changes.
    pub fn subscribe(&self) -> watch::Receiver<Option<ConsensusLeader>> {
        self.current.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};

    fn leader(term: u64, seed: u64) -> ConsensusLeader {
        ConsensusLeader {
            term,
            leader: PrivateKey::from_seed(seed).public_key(),
        }
    }

    #[test]
    fn advances_only_to_later_terms() {
        let current = CurrentLeader::default();
        let mut changes = current.subscribe();
        assert_eq!(current.get(), None);

        assert!(current.advance(leader(1, 1)));
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();

        assert!(!current.advance(leader(1, 1)));
        assert!(!changes.has_changed().unwrap());
        assert!(current.advance(leader(3, 2)));
        assert!(!current.advance(leader(2, 3)));
        assert_eq!(current.get(), Some(leader(3, 2)));
        assert!(changes.has_changed().unwrap());
    }

    #[test]
    fn consensus_authority_routes_to_the_current_leader_only() {
        let current = CurrentLeader::default();
        let leadership = Leadership::Consensus(current.clone());
        assert_eq!(leadership.next_leader(), None);
        assert!(leadership.authority_snapshot().retained_leaders.is_empty());

        assert!(current.advance(leader(1, 1)));
        assert!(current.advance(leader(2, 2)));
        let authority = leadership.authority_snapshot();
        assert_eq!(authority.next_leader, Some(leader(2, 2).leader));
        assert_eq!(
            authority.retained_leaders,
            [leader(2, 2).leader].into_iter().collect()
        );
        assert!(leadership.schedule().is_none());
    }
}

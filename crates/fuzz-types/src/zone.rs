//! The Tempo L1 state a zone harness input carries for the zone to read.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256};
use serde::{Deserialize, Serialize};

/// A zone input uses a fixed L1 state for generated blocks or recorded reads for corpus replay.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ZoneHarnessInput<L1 = L1StateInput> {
    /// The L1 data backing the zone's reads.
    pub l1: L1,
    /// The zone chain, pre-state and blocks.
    pub input: crate::TempoHarnessInput,
}

/// Tempo L1 storage and TIP-1108 commitments. An absent read is distinct from a recorded zero.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct L1StateInput {
    /// Storage by account, then slot.
    pub storage: BTreeMap<Address, BTreeMap<B256, B256>>,
    /// TIP-1108 configuration commitments by account.
    pub commitments: BTreeMap<Address, B256>,
}

impl L1StateInput {
    /// Storage recorded for this account and slot.
    pub fn storage(&self, account: &Address, slot: B256) -> Option<B256> {
        self.storage.get(account)?.get(&slot).copied()
    }

    /// The recorded TIP-1108 configuration commitment.
    pub fn commitment(&self, account: &Address) -> Option<B256> {
        self.commitments.get(account).copied()
    }
}

/// The Tempo L1 state a zone read at each L1 block, such as a corpus records for each zone block
/// it captures. A missing block or entry is an unrecorded read, not zero.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct L1RecordedInput {
    /// The state read at each L1 block, by block number.
    pub blocks: BTreeMap<u64, L1StateInput>,
}

impl L1RecordedInput {
    /// The state read at L1 block `number`, if any was recorded.
    pub fn at(&self, number: u64) -> Option<&L1StateInput> {
        self.blocks.get(&number)
    }
}

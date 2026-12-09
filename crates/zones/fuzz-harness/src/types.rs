//! What a zone harness input adds to a Tempo one: the Tempo L1 state the zone reads.

use serde::{Deserialize, Serialize};
pub use tempo_fuzz_types::zone::{L1RecordedInput, L1StateInput};
use tempo_fuzz_types::{TempoBlockchainInput, TempoHarnessInput};

/// A [`TempoHarnessInput`] executed on a zone, with the Tempo L1 state the zone reads.
///
/// The input's chain ID must be a zone chain ID, which names the zone and so its portal on L1.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ZoneHarnessInput {
    /// The Tempo L1 the zone reads.
    pub l1: L1Input,
    /// The chain, pre-state and blocks, as the Tempo harness takes them.
    pub input: TempoHarnessInput,
    /// `advanceTempo` calls a dishonest sequencer would open zone blocks with instead of the
    /// harness's own. The harness simulates each, without committing it, before the block's own
    /// `advanceTempo`, and judges how the zone answered.
    #[serde(default)]
    pub forged: Vec<ForgedAdvance>,
    /// Zone blocks the sequencer opens with `advanceTempoHeaders`, importing Tempo headers and
    /// nothing else, as a node catching up does. The portal work of the Tempo blocks they import
    /// waits for the next full block. A directive on a chain's first block, on a block with
    /// transactions or before T13 is ignored, and on a Tempo chain one never imports the Tempo
    /// blocks the zone blocks after it need.
    #[serde(default)]
    pub checkpoints: Vec<CheckpointOnly>,
}

/// A checkpoint-only zone block: `block`, opened with `advanceTempoHeaders` over the next
/// `headers` Tempo headers, taken between one and the most one zone block imports.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CheckpointOnly {
    /// The zone block's number.
    pub block: u64,
    pub headers: u16,
}

/// The `advanceTempo` the harness opens zone block `block` with, changed by `fault`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ForgedAdvance {
    /// The zone block's number.
    pub block: u64,
    pub fault: AdvanceFault,
    /// Which entry the fault changes, taken modulo the entries there are.
    pub entry: u32,
}

/// What a forged `advanceTempo` changes in the call the harness builds. A fault on entries the
/// call has none of is not simulated.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvanceFault {
    /// Leaves out a deposit's decryption.
    DropDecryption,
    /// Adds a decryption no deposit uses.
    ExtraDecryption,
    /// Changes every decryption's Chaum-Pedersen proof.
    CorruptProofs,
    /// Leaves out a queued deposit.
    DropDeposit,
    /// Changes a byte of a queued deposit's data.
    AlterDeposit,
    /// Adds a queued deposit the portal never queued.
    ExtraDeposit,
    /// Leaves out a newly enabled token.
    DropEnabledToken,
    /// Adds a token the portal never enabled.
    ExtraEnabledToken,
    /// Imports a Tempo header whose parent is not the block the zone last imported.
    WrongParent,
    /// Imports a Tempo header numbered past the next block.
    WrongNumber,
}

impl AdvanceFault {
    /// The fault's name, as the zone protocol checks report it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::DropDecryption => "a dropped decryption",
            Self::ExtraDecryption => "an extra decryption",
            Self::CorruptProofs => "corrupted decryption proofs",
            Self::DropDeposit => "a dropped deposit",
            Self::AlterDeposit => "an altered deposit",
            Self::ExtraDeposit => "an extra deposit",
            Self::DropEnabledToken => "a dropped token enablement",
            Self::ExtraEnabledToken => "an extra token enablement",
            Self::WrongParent => "a header off the imported parent",
            Self::WrongNumber => "a header skipping a Tempo block",
        }
    }
}

/// The Tempo L1 a zone reads.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum L1Input {
    /// The same storage at every L1 block. Each zone block imports a header made up as the child
    /// of the last one the zone imported.
    State(L1StateInput),
    /// A Tempo chain, which the harness executes first with the Tempo engine, keeping its state
    /// after each block. Zone block `i` imports Tempo block `i`'s header and reads Tempo at it, as
    /// a sequencer anchors each zone block to the next Tempo block.
    ///
    /// The chain's pre-state must be `PreState::Genesis` and its headers `BlockHeaderInput::Context`:
    /// the harness numbers its blocks from 1 and links their parent hashes from the genesis header,
    /// ignoring `block_number`. The zone input's chain ID must be one of the chain's zones, its
    /// headers contexts too, and it runs the chain's hardfork schedule, each block at its Tempo
    /// block's timestamp. Zone blocks past the last Tempo block that applied do not run.
    Chain(TempoBlockchainInput),
    /// The state a zone read at each L1 block, as a zone corpus records it: a read at L1 block
    /// `n` is served from block `n`'s state. For a recorded zone block given as its RLP header,
    /// which imports the real Tempo headers it imported, replay reads exactly what the node read.
    /// A block whose header the harness builds imports a header made up as the child of the last
    /// one the zone imported, as with [`Self::State`].
    Recorded(L1RecordedInput),
}

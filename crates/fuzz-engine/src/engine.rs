//! What a harness executes blocks with: Tempo L1's EVM and consensus, or those of a chain built on
//! Tempo's EVM, such as a zone. [`run`](crate::run) takes any [`Engine`], so a harness for such a
//! chain shares the input and outcome types, the execution loop and the invariants.

use std::sync::{Arc, OnceLock};

use alloy_consensus::transaction::Recovered;
use alloy_genesis::Genesis;
use alloy_primitives::{Address, Log, U256};
use invariants_core::{Frame, Report};
use reth_consensus::{Consensus, HeaderValidator};
use reth_evm::{BlockExecutionError, BlockExecutorFactory, ConfigureEvm, Database};
use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork, spec::TempoConsensusSpec};
use tempo_evm::{TempoEvm, TempoEvmConfig, TempoEvmEnv, consensus::TempoConsensus};
use tempo_fuzz_types::{ChainSpecInput, HarnessInputKind, InvariantInfo};
use tempo_invariants::Area;
use tempo_primitives::{Block, TempoHeader, TempoPrimitives, TempoReceipt, TempoTxEnvelope};

use crate::{CallState, GenesisState, Rejection, StepState, chain};

/// The genesis a [`tempo_fuzz_types::PreState::Genesis`] pre-state starts from on [`Tempo`], and
/// its allocation: the dev genesis unless [`set_genesis`] replaced it first. Fixed by the first
/// input that runs.
static GENESIS: OnceLock<(Genesis, GenesisState)> = OnceLock::new();

/// The dev genesis this build ships, whether or not [`set_genesis`] replaced it.
pub fn dev_genesis() -> &'static Genesis {
    &tempo_chainspec::spec::DEV.inner.genesis
}

/// Makes [`Tempo`]'s genesis pre-states start from `genesis`'s allocation instead of the dev
/// genesis, if no input ran yet. Returns whether it is the one in use. A differential run sets one
/// genesis on every revision, so a change to the dev genesis on one side does not change every
/// state root.
/// False, leaving the genesis as it is, if an account's code in `genesis` is not well-formed.
pub fn set_genesis(genesis: Genesis) -> bool {
    let Some(state) = GenesisState::try_new(&genesis) else {
        return false;
    };
    match GENESIS.set((genesis, state)) {
        Ok(()) => true,
        Err((genesis, _)) => GENESIS.get().is_some_and(|(set, _)| *set == genesis),
    }
}

/// An EVM configuration whose blocks execute on Tempo's EVM, as Tempo L1's and a zone's do.
pub trait EvmConfig:
    ConfigureEvm<Primitives = TempoPrimitives, BlockExecutorFactory = Self>
    + for<'a> BlockExecutorFactory<
        Evm<'a> = TempoEvm<'a>,
        EvmEnv = TempoEvmEnv,
        Transaction = TempoTxEnvelope,
        Receipt = TempoReceipt,
    >
{
}

impl<T> EvmConfig for T where
    T: ConfigureEvm<Primitives = TempoPrimitives, BlockExecutorFactory = Self>
        + for<'a> BlockExecutorFactory<
            Evm<'a> = TempoEvm<'a>,
            EvmEnv = TempoEvmEnv,
            Transaction = TempoTxEnvelope,
            Receipt = TempoReceipt,
        >
{
}

/// The rules a chain's blocks are validated by before they execute.
pub trait BlockConsensus: HeaderValidator<TempoHeader> + Consensus<Block> {}

impl<T: HeaderValidator<TempoHeader> + Consensus<Block>> BlockConsensus for T {}

/// A chain an input describes, ready to execute blocks.
pub struct Chain<E: Engine + ?Sized> {
    /// The chain spec headers are built from.
    pub spec: Arc<E::ChainSpec>,
    /// The EVM configuration blocks execute with.
    pub evm_config: E::EvmConfig,
    /// The consensus rules blocks are validated by.
    pub consensus: E::Consensus,
}

/// A chain built on Tempo's EVM, as the harness executes it.
pub trait Engine {
    /// The chain's spec.
    type ChainSpec: TempoConsensusSpec;
    /// The chain's EVM configuration.
    type EvmConfig: EvmConfig;
    /// The chain's consensus rules.
    type Consensus: BlockConsensus;
    /// What the chain's own checks carry from one step of a run to the next, such as what the state
    /// showed after the last step. Every run starts from its default.
    type Checks: Default;

    /// The implementation the harness's capabilities name.
    const IMPLEMENTATION: &'static str;
    /// The hardforks the chain's blocks execute at, in order.
    const HARDFORKS: &'static [TempoHardfork];
    /// The input modes the harness executes.
    const INPUTS: &'static [HarnessInputKind];

    /// The chain `input` describes, or why it is not executable.
    fn chain(&self, input: &ChainSpecInput) -> Result<Chain<Self>, Rejection>;

    /// Whether `area`'s checks apply to the chain, which runs its contracts. Every area by default.
    fn runs(_area: Area) -> bool {
        true
    }

    /// The state a [`tempo_fuzz_types::PreState::Genesis`] pre-state starts from.
    fn genesis(&self) -> &GenesisState;

    /// The account the view call `input` to `target` runs as: on a chain that answers an
    /// account-scoped view only to the account it reads, that account. `Address::ZERO` by default.
    fn view_caller(&self, _target: Address, _input: &[u8]) -> Address {
        Address::ZERO
    }

    /// Observes each traced call before execution, against its live state. The index identifies
    /// its frame in the transaction's trace and starts at zero for each transaction. The observer
    /// must clear any earlier transaction's observations at index zero, including ones from a
    /// transaction later left out as invalid. Does nothing by default.
    fn call_observer(&self) -> impl FnMut(usize, &Frame, &mut CallState<'_, '_>) + 'static {
        |_, _, _| {}
    }

    /// Reads `address`'s `slot` from `db` at `spec`, applying any chain-specific storage overlay.
    fn sload(
        &self,
        mut db: impl Database,
        _spec: TempoHardfork,
        address: Address,
        slot: U256,
    ) -> Option<U256> {
        db.get_storage(&address, &slot).ok()
    }

    /// Transactions that open a block (header built by the harness) before the input's, built
    /// against the state after pre-execution changes: None by default, `advanceTempo` on zones.
    fn open_block(
        &self,
        _evm: &mut TempoEvm<'_>,
        _header: &TempoHeader,
    ) -> Result<Vec<Recovered<TempoTxEnvelope>>, BlockExecutionError> {
        Ok(Vec::new())
    }

    /// Transactions to simulate, not execute, on the state a harness-built block opens on, which
    /// [`Self::open_block`] just built: none by default, forged `advanceTempo` calls on zones.
    fn probes(&self) -> Vec<Recovered<TempoTxEnvelope>> {
        Vec::new()
    }

    /// How each of [`Self::probes`] ended, in order: whether it succeeded and its logs, or
    /// `None` when it read a key an exact pre-state lacks, which leaves its end unknown.
    fn probed(&self, _ends: Vec<Option<(bool, Vec<Log>)>>) {}

    /// Transactions that close a block (header built by the harness) after the input's, built
    /// against the state they leave: None by default, `finalizeWithdrawalBatch` on zones.
    fn close_block(
        &self,
        _evm: &mut TempoEvm<'_>,
        _header: &TempoHeader,
    ) -> Result<Vec<Recovered<TempoTxEnvelope>>, BlockExecutionError> {
        Ok(Vec::new())
    }

    /// Checks the chain's own invariants on the state after each step, beyond the protocol's,
    /// recording what they find in `report`, with what the run's earlier steps left in `checks`.
    /// Runs after the protocol invariants, unless the process turns invariants off. None by
    /// default.
    fn check_step(
        &self,
        _checks: &mut Self::Checks,
        _state: &StepState<'_, Self::EvmConfig>,
        _report: &mut Report,
    ) {
    }

    /// Whether a block the harness builds leaves out each of the input's transactions that the
    /// chain's block builder would, rather than failing: one invalid at its position or needing
    /// more gas than the block has left, and a system or subblock transaction, which its pool never
    /// admits. A left-out transaction has no receipt and empty changes. A block given as an RLP
    /// header executes exactly its own transactions, as imported, and the chain's own
    /// transactions from [`Self::open_block`] and [`Self::close_block`] are never left out.
    fn skips_invalid_txs(&self) -> bool {
        false
    }

    /// Whether the input's system transaction `tx` is one the chain's sequencer adds to the blocks
    /// it builds, which a block the harness builds keeps where the input places it rather than
    /// leaving it out with the other system transactions. None by default.
    fn keeps_system_tx(&self, _tx: &TempoTxEnvelope) -> bool {
        false
    }

    /// The invariants [`Self::check_step`] checks, for the harness's catalog.
    fn own_invariants() -> Vec<InvariantInfo> {
        Vec::new()
    }
}

/// Tempo L1: the dev chain spec with the input's chain ID and hardforks, Tempo's EVM and consensus.
#[derive(Debug, Clone, Copy, Default)]
pub struct Tempo;

impl Engine for Tempo {
    type ChainSpec = TempoChainSpec;
    type EvmConfig = TempoEvmConfig;
    type Consensus = TempoConsensus;
    type Checks = ();

    const IMPLEMENTATION: &'static str = "tempo";
    const HARDFORKS: &'static [TempoHardfork] = TempoHardfork::VARIANTS;
    const INPUTS: &'static [HarnessInputKind] = &[
        HarnessInputKind::Transaction,
        HarnessInputKind::State,
        HarnessInputKind::Blockchain,
    ];

    fn chain(&self, input: &ChainSpecInput) -> Result<Chain<Self>, Rejection> {
        let spec = Arc::new(chain::chain_spec(input)?);
        Ok(Chain {
            evm_config: TempoEvmConfig::new(Arc::clone(&spec)),
            consensus: TempoConsensus::new(Arc::clone(&spec)),
            spec,
        })
    }

    fn genesis(&self) -> &GenesisState {
        &GENESIS
            .get_or_init(|| {
                let genesis = dev_genesis().clone();
                let state = GenesisState::new(&genesis);
                (genesis, state)
            })
            .1
    }
}

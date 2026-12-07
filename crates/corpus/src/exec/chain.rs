//! The chains the corpus captures and replays. Tempo L1 is implemented here; a zone implements
//! these traits where its EVM lives.

use crate::{
    exec::block::executor,
    types::{Input, L1Reads},
};
use alloy_primitives::Address;
use evm2::evm::Database;
use reth_chainspec::EthChainSpec;
use reth_evm::execute::BlockExecutor;
use reth_primitives_traits::RecoveredBlock;
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;
use tempo_chainspec::spec::TempoChainSpec;
use tempo_evm::{ExecutorState, TempoBlockExecutor, TempoEvm, TempoEvmConfig};
use tempo_primitives::{Block, TempoReceipt, TempoTxEnvelope};

/// Block execution the corpus drives, one transaction at a time.
pub trait Evm: Send + Sync {
    /// The executor of one block.
    type Executor<'a>: BlockExecutor<Transaction = TempoTxEnvelope, Receipt = TempoReceipt, Evm = TempoEvm<'a>>
    where
        Self: 'a;

    /// The executor's block-level state between transactions, stored as each transaction's
    /// boundary.
    type Boundary: Serialize + DeserializeOwned;

    /// An executor of `block` over `db`, the state before it.
    fn executor<'a, DB: Database + 'a>(
        &'a self,
        db: DB,
        block: &'a RecoveredBlock<Block>,
    ) -> eyre::Result<Self::Executor<'a>>;

    /// The block-level state after the transactions `executor` has committed.
    fn boundary(executor: &Self::Executor<'_>) -> Self::Boundary;

    /// Restores `boundary` into a fresh executor over the matching state, to execute one
    /// transaction alone.
    fn restore(executor: &mut Self::Executor<'_>, boundary: Self::Boundary);
}

/// A chain whose blocks the corpus replays from their records alone.
pub trait Chain: Send + Sync {
    /// Executes the chain's blocks.
    type Evm: Evm;

    /// The chain's specification.
    type Spec: EthChainSpec;

    /// The chain's specification, whose chain ID, genesis and forks a corpus is pinned to.
    fn chain_spec(&self) -> &Self::Spec;

    /// The zone portal on Tempo L1 whose zone this chain is, or `None` for Tempo L1 itself.
    fn portal(&self) -> Option<Address>;

    /// Executes `input`'s block from its record, serving L1 reads only from the ones it recorded.
    /// A read outside them fails the block. Fails if the chain reads no L1 state but `input`
    /// recorded some.
    fn replaying(&self, input: &Arc<Input>) -> eyre::Result<Self::Evm>;
}

/// A chain the corpus captures blocks of from an archive, reading L1 state from the source.
pub trait Source: Send + Sync {
    /// The chain the captured blocks replay on.
    type Chain: Chain;

    /// Executes a block during capture.
    type Capture: Evm;

    /// The chain the captured blocks replay on.
    fn chain(&self) -> &Self::Chain;

    /// Executes one block, recording the L1 reads it makes, which the returned function takes
    /// once the block executed.
    fn capturing(&self) -> (Self::Capture, impl FnOnce() -> L1Reads + Send + 'static);
}

impl Evm for TempoEvmConfig {
    type Executor<'a> = TempoBlockExecutor<'a>;
    type Boundary = ExecutorState;

    fn executor<'a, DB: Database + 'a>(
        &'a self,
        db: DB,
        block: &'a RecoveredBlock<Block>,
    ) -> eyre::Result<TempoBlockExecutor<'a>> {
        executor(self, db, block, false)
    }

    fn boundary(executor: &TempoBlockExecutor<'_>) -> ExecutorState {
        executor.executor_state()
    }

    fn restore(executor: &mut TempoBlockExecutor<'_>, boundary: ExecutorState) {
        executor.with_executor_state(boundary);
    }
}

impl Chain for TempoEvmConfig {
    type Evm = Self;
    type Spec = TempoChainSpec;

    fn chain_spec(&self) -> &TempoChainSpec {
        Self::chain_spec(self)
    }

    fn portal(&self) -> Option<Address> {
        None
    }

    fn replaying(&self, input: &Arc<Input>) -> eyre::Result<Self> {
        eyre::ensure!(input.l1.0.is_empty(), "Tempo L1 block records L1 reads");
        Ok(self.clone())
    }
}

impl Source for TempoEvmConfig {
    type Chain = Self;
    type Capture = Self;

    fn chain(&self) -> &Self {
        self
    }

    fn capturing(&self) -> (Self, impl FnOnce() -> L1Reads + Send + 'static) {
        (self.clone(), L1Reads::default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{exec::db::tests::input, types::L1Read};
    use tempo_chainspec::spec::DEV;

    #[test]
    fn tempo_replay_rejects_l1_reads() {
        let config = TempoEvmConfig::new(DEV.clone());
        let mut zone_block = input(&[], &[]);
        assert!(config.replaying(&zone_block).is_ok());
        let read = L1Read {
            block: 1,
            account: [1; 20],
            slot: None,
        };
        Arc::get_mut(&mut zone_block)
            .unwrap()
            .l1
            .0
            .insert(read, [2; 32]);
        let err = config.replaying(&zone_block).unwrap_err();
        assert_eq!(err.to_string(), "Tempo L1 block records L1 reads");
    }
}

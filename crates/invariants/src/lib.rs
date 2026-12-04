//! Tempo protocol invariants as predicates over state read through view
//! calls, and over the storage writes a step made.
//!
//! Each model module observes one contract's state through [`Views`] and
//! checks it, alone or against the events that changed it, wherever view calls
//! can be answered and logs read: an in-process EVM, or a node at a block hash.
//! [`storage`] checks a step's writes traced to the fields of the contracts'
//! storage layouts, which takes the slot derivations recorded while the step
//! executed. Invariant IDs follow the Tempo fuzz harness's
//! `TEMPO-<AREA>-<NAME>` scheme, though not every ID exists in the harness.

use std::{fmt, ops::Deref, sync::Arc};

use alloy_consensus::{
    BlockHeader as _,
    transaction::{Recovered, Transaction as _, TxHashRef as _},
};
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, TxHash, U256};
pub use invariants_core::{
    AnyCheck, Checked, Observe, ObserveError, Replay, Report, Step, StepChecked, Verdict, Views,
    Violation, view,
};
use invariants_core::{Batch, optional, view_many};
pub use tempo_hardfork::TempoHardfork;
use tempo_primitives::{TempoHeader, TempoTxEnvelope};

use crate::storage::Diff;

pub mod block;
pub mod configurable_account;
pub mod dex;
pub mod fee_amm;
pub mod keychain;
pub mod model;
pub mod receive_policy;
pub mod storage;
pub mod tip20;
pub mod tx;

/// A Tempo check, applying from and until the hardforks its metadata names.
pub type Check<C> = invariants_core::Check<C, TempoHardfork>;

/// A value before and after a step.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Change<V> {
    /// Value before the step.
    pub before: V,
    /// Value after the step.
    pub after: V,
}

/// Core account fields read directly from state before and after a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountState {
    /// Protocol nonce of the account.
    pub nonce: u64,
    /// Native balance of the account.
    pub balance: U256,
    /// Code hash, equal to `KECCAK256_EMPTY` when empty or absent.
    pub code_hash: B256,
    /// TIP-1107 configurable-account commitment, or zero when unset.
    pub commitment: B256,
}

impl AccountState {
    /// State of an account that does not exist.
    pub const EMPTY: Self = Self {
        nonce: 0,
        balance: U256::ZERO,
        code_hash: KECCAK256_EMPTY,
        commitment: B256::ZERO,
    };
}

/// Pre-execution block context shared across step, model, and block checks.
///
/// Built from a [`TempoHeader`] before execution, omitting post-execution header fields such as
/// `gas_used` and roots that are unset on synthetic fuzz blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockEnv {
    /// Active hardfork for the block.
    pub spec: TempoHardfork,
    /// Chain ID of the network.
    pub chain_id: u64,
    /// Block number.
    pub number: u64,
    /// Block timestamp in seconds.
    pub timestamp: u64,
    /// Block gas limit.
    pub gas_limit: u64,
    /// General (non-payment) lane gas limit.
    pub general_gas_limit: u64,
    /// Shared (subblock) gas limit.
    pub shared_gas_limit: u64,
    /// Block base fee per gas, in attodollars.
    pub basefee: u64,
    /// Block fee recipient.
    pub beneficiary: Address,
}

impl BlockEnv {
    /// Extracts the pre-execution block environment from `header`.
    pub fn from_header(header: &TempoHeader, spec: TempoHardfork, chain_id: u64) -> Self {
        Self {
            spec,
            chain_id,
            number: header.number(),
            timestamp: header.timestamp(),
            gas_limit: header.gas_limit(),
            general_gas_limit: header.general_gas_limit,
            shared_gas_limit: header.shared_gas_limit,
            basefee: header.base_fee_per_gas().unwrap_or_default(),
            beneficiary: header.beneficiary(),
        }
    }
}

/// Gas breakdown recorded from executing a transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxGas {
    /// Total gas spent before refunds, combining execution and state gas.
    pub spent: u64,
    /// State-creation gas component of `spent`.
    pub state_spent: u64,
    /// Gas refunded before applying the calldata floor.
    pub refunded: u64,
    /// EIP-7623 calldata gas floor.
    pub floor: u64,
}

impl TxGas {
    /// Net gas charged to the transaction after refunds and floor.
    pub const fn used(self) -> u64 {
        let net = self.spent.saturating_sub(self.refunded);
        if net > self.floor { net } else { self.floor }
    }
}

/// Execution outcome of a committed transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxOutcome {
    /// Execution returned without error.
    Success,
    /// Execution reverted.
    Revert,
    /// Execution halted.
    Halt,
}

/// Execution lane a transaction belongs to under a hardfork's classification rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxLane {
    /// Protocol-synthesized system transaction.
    System,
    /// Payment-lane transaction.
    Payment,
    /// General (non-payment) user transaction.
    General,
}

/// The transaction a step ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    /// Decoded transaction envelope with its recovered sender.
    pub tx: Recovered<TempoTxEnvelope>,
    /// Resolved fee payer, cached once from the fee-payer signature or the sender.
    pub fee_payer: Address,
    /// Block and fork context this transaction executed in.
    pub block: BlockEnv,
    /// Gas breakdown from EVM execution.
    pub gas: TxGas,
    /// Execution outcome.
    pub outcome: TxOutcome,
    /// Who its signatures authorize it for.
    pub authority: configurable_account::Authority,
}

impl Tx {
    /// Transaction hash.
    pub fn hash(&self) -> TxHash {
        *self.tx.tx_hash()
    }

    /// Recovered transaction sender.
    pub fn sender(&self) -> Address {
        self.tx.signer()
    }

    /// Maximum gas the transaction may spend.
    pub fn gas_limit(&self) -> u64 {
        self.tx.gas_limit()
    }

    /// Whether execution succeeded (not reverted or halted).
    pub const fn success(&self) -> bool {
        matches!(self.outcome, TxOutcome::Success)
    }

    /// Effective gas price in the transaction's block.
    pub fn effective_gas_price(&self) -> u128 {
        self.tx.effective_gas_price(Some(self.block.basefee))
    }

    /// Execution lane derived from the envelope and active hardfork.
    pub fn lane(&self) -> TxLane {
        if self.tx.is_system_tx() {
            return TxLane::System;
        }
        let is_payment = if self.block.spec.is_t15() {
            self.tx.is_payment_v3()
        } else if self.block.spec.is_t5() {
            self.tx.is_payment_v2()
        } else {
            self.tx.is_payment_v1()
        };
        if is_payment {
            TxLane::Payment
        } else {
            TxLane::General
        }
    }
}

impl Deref for Tx {
    type Target = Recovered<TempoTxEnvelope>;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl fmt::Display for Tx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tx {}", self.hash())
    }
}

/// What a step ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    PreBlock,
    Tx(Arc<Tx>),
    PostBlock,
}

impl Ran {
    /// The transaction, when the step ran one.
    pub fn tx(&self) -> Option<&Tx> {
        match self {
            Self::Tx(tx) => Some(tx.as_ref()),
            Self::PreBlock | Self::PostBlock => None,
        }
    }

    /// The shared transaction handle, when the step ran one.
    pub fn tx_arc(&self) -> Option<&Arc<Tx>> {
        match self {
            Self::Tx(tx) => Some(tx),
            Self::PreBlock | Self::PostBlock => None,
        }
    }
}

/// Declares [`Area`]: each area's checks by what they judge (a step's storage diff, its transaction,
/// a block's receipts, or the models its model function reads, or `unrun` while no function reads
/// them) and, for an area read through views, the ID and doc of its counter of reads that failed.
macro_rules! areas {
    (@view) => { None };
    (@view $view:expr, $doc:literal) => { Some(($view, $doc)) };
    ($($area:ident {
        $(diff: [$($diff:expr),+ $(,)?],)?
        $(tx: [$($tx:expr),+ $(,)?],)?
        $(block: [$($block:expr),+ $(,)?],)?
        $(model: $model:path => [$($models:expr),+ $(,)?],)?
        $(unrun: [$($unrun:expr),+ $(,)?],)?
        $(view: $view:expr => $view_doc:literal,)?
    })+) => {
        /// A protocol area whose checks run together, such as one precompile's.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Area {
            $($area,)+
        }

        impl Area {
            /// Every area, in catalog order.
            pub const ALL: &[Self] = &[$(Self::$area),+];

            /// Every check the area declares, `unrun` ones included.
            pub fn checks(self) -> Vec<&'static dyn AnyCheck<TempoHardfork>> {
                fn erased<C>(
                    checks: &'static [Check<C>],
                ) -> impl Iterator<Item = &'static dyn AnyCheck<TempoHardfork>> {
                    checks.iter().map(|check| check as &dyn AnyCheck<TempoHardfork>)
                }
                let mut checks = Vec::new();
                match self {
                    $(Self::$area => {
                        $($(checks.extend(erased($diff));)+)?
                        $($(checks.extend(erased($tx));)+)?
                        $($(checks.extend(erased($block));)+)?
                        $($(checks.extend(erased($models));)+)?
                        $($(checks.extend(erased($unrun));)+)?
                    })+
                }
                checks
            }

            /// Whether runners run the area's checks: not while they are `unrun`.
            pub const fn is_run(self) -> bool {
                match self {
                    $(Self::$area => true $(&& [$(stringify!($unrun)),+].is_empty())?,)+
                }
            }

            /// The checks of a step's storage diff.
            pub const fn diff_checks(self) -> &'static [&'static [Check<Diff>]] {
                match self {
                    $(Self::$area => &[$($($diff),+)?],)+
                }
            }

            /// The checks of a transaction once it has run.
            pub const fn tx_checks(self) -> &'static [&'static [Check<Tx>]] {
                match self {
                    $(Self::$area => &[$($($tx),+)?],)+
                }
            }

            /// The checks of a block once its transactions have run.
            pub const fn block_checks(self) -> &'static [&'static [Check<block::Block>]] {
                match self {
                    $(Self::$area => &[$($($block),+)?],)+
                }
            }

            /// Reads and checks the area's models that `scope`'s step could have changed.
            pub fn check<R: model::Reader>(self, reader: &mut R, scope: &model::Scope<'_>) {
                match self {
                    $(Self::$area => { $($model(reader, scope);)? })+
                }
            }

            /// The ID and doc of the area's counter of reads that failed, `None` for an area that
            /// reads no views.
            pub const fn view(self) -> Option<(&'static str, &'static str)> {
                match self {
                    $(Self::$area => areas!(@view $($view, $view_doc)?),)+
                }
            }
        }
    };
}

areas! {
    Tip20 {
        diff: [tip20::DIFF_CHECKS],
        model: tip20::check => [tip20::CHECKS, tip20::roles::CHECKS],
    }
    FeeAmm {
        model: fee_amm::check => [fee_amm::CHECKS, fee_amm::FLOW_CHECKS, fee_amm::exit::CHECKS],
        view: fee_amm::VIEW => "The fee manager's views answer.",
    }
    Dex {
        model: dex::check => [dex::CHECKS, dex::STEP_CHECKS],
        view: dex::VIEW => "The stablecoin DEX's views answer.",
    }
    ConfigurableAccount {
        model: configurable_account::check => [
            configurable_account::STEP_CHECKS,
            configurable_account::LEAF_CHECKS,
        ],
        view: configurable_account::VIEW => "The configurable account precompile's views answer.",
    }
    Keychain {
        unrun: [keychain::CHECKS],
    }
    ReceivePolicy {
        unrun: [receive_policy::CHECKS],
    }
    Tx {
        tx: [tx::CHECKS],
    }
    Block {
        block: [block::CHECKS],
    }
    Storage {
        diff: [storage::CHECKS],
    }
}

/// Every Tempo check, whatever its context.
pub fn all() -> impl Iterator<Item = &'static dyn AnyCheck<TempoHardfork>> {
    Area::ALL.iter().flat_map(|area| area.checks())
}

/// `value` as text, `missing` when there is none.
fn or_text(value: Option<U256>, missing: &str) -> String {
    value.map_or_else(|| missing.to_string(), |value| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runners count checks by ID, so two checks sharing one would merge their counts.
    #[test]
    fn check_ids_are_unique() {
        let mut ids: Vec<_> = all().map(|check| check.id()).collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count);
    }

    /// `INVARIANTS.md` is the catalog [`all`] renders, rewritten when `UPDATE_CATALOG` is set.
    #[test]
    fn the_catalog_lists_every_check() {
        let catalog = format!(
            "# Tempo invariants\n\nGenerated from each check's metadata by `the_catalog_lists_every_check`.\n\n{}",
            invariants_core::markdown(all())
        );
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/INVARIANTS.md");
        if std::env::var_os("UPDATE_CATALOG").is_some() {
            std::fs::write(path, &catalog).unwrap();
        }
        let written = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            written == catalog,
            "{path} is stale: rerun with UPDATE_CATALOG=1"
        );
    }
}

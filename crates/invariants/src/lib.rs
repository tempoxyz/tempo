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
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
pub use invariants_core::{
    AnyCheck, Checked, Observe, ObserveError, Replay, Report, Step, StepChecked, Verdict, Views,
    Violation, view,
};
use invariants_core::{Batch, SlotChange, optional, view_many};
pub use tempo_hardfork::TempoHardfork;
use tempo_hardfork::constants::{mainnet::MAINNET_CHAIN_ID, moderato::MODERATO_CHAIN_ID};
pub use tempo_primitives::TempoEvmKind;
use tempo_primitives::{TempoHeader, TempoTxEnvelope, transaction::calc_gas_balance_spending};

use crate::storage::Diff;

pub mod block;
pub mod configurable_account;
pub mod dex;
pub mod fee_amm;
pub mod keychain;
pub mod model;
pub mod nonce;
pub mod receive_policy;
pub mod signature_verifier;
pub mod storage;
pub mod storage_credits;
pub mod tip20;
pub mod tip403;
pub mod tx;
pub mod validator_config;
pub mod virtual_addresses;

/// The oldest hardfork whose blocks invariants judge; older blocks run unchecked, as corpus replay
/// covers their history. It is the hardfork before the latest one mainnet's or moderato's shipped
/// schedule activates, whichever is older, so no shipped network still produces blocks below it.
/// Zones launched on T13 and follow their L1's schedule.
pub const MIN_INV_HARDFORK: TempoHardfork = {
    /// The hardfork before the latest one `chain_id`'s shipped schedule activates.
    const fn before_latest(chain_id: u64) -> TempoHardfork {
        let latest = TempoHardfork::from_chain_and_timestamp(chain_id, u64::MAX).unwrap();
        TempoHardfork::from_variant_index(latest.variant_index() - 1).unwrap()
    }
    let mainnet = before_latest(MAINNET_CHAIN_ID);
    let moderato = before_latest(MODERATO_CHAIN_ID);
    if mainnet.variant_index() < moderato.variant_index() {
        mainnet
    } else {
        moderato
    }
};

/// A Tempo check, applying from and until the hardforks its metadata names.
pub type Check<C> = invariants_core::Check<C, TempoHardfork>;

/// A value before and after a step.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Change<V> {
    pub before: V,
    pub after: V,
}

/// Core account fields before or after a step (`commitment` is zero if unconfigured,
/// `code_hash` is `KECCAK256_EMPTY` when absent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountState {
    pub nonce: u64,
    pub balance: U256,
    pub commitment: B256,
    pub code_hash: B256,
}

impl AccountState {
    /// State of a non-existent account.
    pub const EMPTY: Self = Self {
        nonce: 0,
        balance: U256::ZERO,
        commitment: B256::ZERO,
        code_hash: KECCAK256_EMPTY,
    };
}

/// Pre-execution block context shared across transaction, block, and model checks (`basefee` in
/// attodollars).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockEnv {
    pub kind: TempoEvmKind,
    pub spec: TempoHardfork,
    pub chain_id: u64,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub general_gas_limit: u64,
    pub shared_gas_limit: u64,
    pub basefee: u64,
    pub beneficiary: Address,
}

impl BlockEnv {
    /// Builds the pre-execution block context from `header`.
    pub fn from_header(
        header: &TempoHeader,
        kind: TempoEvmKind,
        spec: TempoHardfork,
        chain_id: u64,
    ) -> Self {
        Self {
            kind,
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

/// The transaction a step ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    /// Signed transaction envelope with its recovered sender.
    pub tx: Recovered<TempoTxEnvelope>,
    /// Fee-payer signer, or the sender when unsponsored.
    pub fee_payer: Address,
    /// Block and hardfork context this transaction ran in.
    pub block: BlockEnv,
    /// Gas breakdown from execution.
    pub gas: TxGas,
    /// Execution result status.
    pub outcome: TxOutcome,
    /// Who its signatures authorize it for.
    pub authority: configurable_account::Authority,
    /// The storage writes a successful transaction kept, in the order it made them; `None` when
    /// it failed or they were not recorded.
    pub writes: Option<Vec<TxWrite>>,
}

/// A storage write a transaction made and kept, with the value it replaced and the one it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxWrite {
    /// A persistent storage slot changed.
    Persistent(SlotChange),
    /// A transient (EIP-1153) storage slot changed.
    Transient(SlotChange),
}

impl Tx {
    /// Maximum gas the transaction may spend.
    pub fn gas_limit(&self) -> u64 {
        self.tx.gas_limit()
    }

    /// Whether execution succeeded.
    pub const fn success(&self) -> bool {
        matches!(self.outcome, TxOutcome::Success)
    }

    /// Effective gas price under `self.block.basefee`.
    pub fn effective_gas_price(&self) -> u128 {
        self.tx.effective_gas_price(Some(self.block.basefee))
    }

    /// Maximum fee in fee-token base units, used by the fee manager to plan its fee swap.
    pub fn fee_limit(&self) -> U256 {
        calc_gas_balance_spending(self.gas_limit(), self.effective_gas_price())
    }

    /// Fee its gas used costs at its effective gas price, in fee-token base units.
    pub fn fee(&self) -> U256 {
        calc_gas_balance_spending(self.gas.used(), self.effective_gas_price())
    }

    /// Execution lane under `self.block.spec`.
    pub fn lane(&self) -> TxLane {
        if self.tx.is_system_tx() {
            return TxLane::System;
        }
        let payment = if self.block.spec.is_t15() {
            self.tx.is_payment_v3()
        } else {
            self.tx.is_payment_v2()
        };
        if payment {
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
        write!(f, "tx {}", self.tx.tx_hash())
    }
}

/// Gas breakdown recorded from executing a transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxGas {
    /// Total gas spent before refunds (execution and state gas combined).
    pub spent: u64,
    /// State-creation component of `spent`.
    pub state_spent: u64,
    /// Refund before applying the calldata floor.
    pub refunded: u64,
    /// EIP-7623 calldata gas floor.
    pub floor: u64,
}

impl TxGas {
    /// Net gas charged after refunds and calldata floor.
    pub fn used(self) -> u64 {
        self.spent.saturating_sub(self.refunded).max(self.floor)
    }
}

/// Execution outcome of a committed transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxOutcome {
    Success,
    Revert,
    Halt,
}

/// Execution lane a transaction belongs to under a hardfork's classification rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxLane {
    System,
    Payment,
    General,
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
    pub fn tx(&self) -> Option<&Arc<Tx>> {
        match self {
            Self::Tx(tx) => Some(tx),
            Self::PreBlock | Self::PostBlock => None,
        }
    }
}

/// Declares [`Area`]: each area's checks by what they judge (a step's storage diff, its transaction,
/// a block, or the models its model function reads, or `unrun` while no function reads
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
        model: tip20::check => [
            tip20::CHECKS,
            tip20::roles::CHECKS,
            tip20::calls::CHECKS,
            tip20::rewards::CHECKS,
            tip20::factory::CHECKS,
        ],
    }
    Tip403 {
        model: tip403::check => [tip403::CHECKS, tip403::probe::CHECKS, tip403::rewards::CHECKS],
        view: tip403::VIEW => "The TIP-403 registry's views answer.",
    }
    FeeAmm {
        diff: [fee_amm::DIFF_CHECKS],
        model: fee_amm::check => [
            fee_amm::CHECKS,
            fee_amm::exit::CHECKS,
            fee_amm::exit::PAYOUT_CHECKS,
        ],
        view: fee_amm::VIEW => "The fee manager's views answer.",
    }
    Dex {
        model: dex::check => [
            dex::CHECKS,
            dex::FLOW_CHECKS,
            dex::quote::STEP_CHECKS,
            dex::stale::CHECKS,
            dex::cancel::CHECKS,
        ],
        view: dex::VIEW => "The stablecoin DEX's views answer.",
    }
    ConfigurableAccount {
        model: configurable_account::check => [
            configurable_account::STEP_CHECKS,
            configurable_account::LEAF_CHECKS,
        ],
        view: configurable_account::VIEW => "The configurable account precompile's views answer.",
    }
    ValidatorConfig {
        diff: [validator_config::DIFF_CHECKS],
        model: validator_config::check => [validator_config::v1::CHECKS, validator_config::v2::CHECKS],
    }
    VirtualAddresses {
        model: virtual_addresses::check => [
            virtual_addresses::CHECKS,
            virtual_addresses::probe::CHECKS,
        ],
        view: virtual_addresses::VIEW => "The address registry's views answer.",
    }
    Keychain {
        model: keychain::check => [
            keychain::CHECKS,
            keychain::authorization::CHECKS,
            keychain::FLOW_CHECKS,
            keychain::probe::CHECKS,
        ],
        view: keychain::VIEW => "The account keychain's views answer.",
    }
    Nonce {
        model: nonce::check => [nonce::CHECKS, nonce::probe::CHECKS],
        view: nonce::VIEW => "The nonce manager's views answer.",
    }
    ReceivePolicy {
        unrun: [receive_policy::CHECKS],
    }
    SignatureVerifier {
        model: signature_verifier::check => [signature_verifier::CHECKS],
    }
    StorageCredits {
        diff: [storage_credits::DIFF_CHECKS],
        model: storage_credits::check => [
            storage_credits::CHECKS,
            storage_credits::MODEL_CHECKS,
        ],
    }
    Tx {
        tx: [tx::CHECKS],
        model: tx::check => [tx::STATE_CHECKS],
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fired<C>(checks: &[Check<C>], ctx: &C, spec: TempoHardfork) -> Vec<String> {
        let mut report = Report::default();
        report.run(checks, ctx, Some(&spec));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    /// Runners count checks by ID, so two checks sharing one would merge their counts.
    #[test]
    fn check_ids_are_unique() {
        let mut ids: Vec<_> = all().map(|check| check.id()).collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count);
    }

    /// Mainnet and moderato schedule T14 last.
    #[test]
    fn min_inv_hardfork_is_t13() {
        assert_eq!(MIN_INV_HARDFORK, TempoHardfork::T13);
    }

    /// Raising [`MIN_INV_HARDFORK`] leaves checks whose fork range it cuts to clean up.
    #[test]
    fn no_check_is_gated_at_or_below_min_inv_hardfork() {
        let stale: Vec<_> = all()
            .filter(|check| {
                let meta = check.meta();
                [meta.since, meta.until]
                    .into_iter()
                    .flatten()
                    .any(|fork| fork <= MIN_INV_HARDFORK)
            })
            .map(|check| check.id())
            .collect();
        assert_eq!(stale, [] as [&str; 0]);
    }

    /// Raising [`MIN_INV_HARDFORK`] leaves production fork gates it makes always true, and fork
    /// literals and wording it makes stale, to clean up.
    #[test]
    fn no_code_is_gated_at_or_below_min_inv_hardfork() {
        /// Production lines naming a fork at or below the floor as a protocol fact, by file and
        /// the text naming it.
        const FACTS: &[(&str, &str)] = &[
            // Zones launched on T13.
            ("zones/fuzz-harness/src/engine.rs", "TempoHardfork::T13"),
            // Moderato's books still hold the ghost orders placed before T1A.
            ("dex/flows.rs", "from before T1A"),
            ("dex/mod.rs", "from before T1A"),
        ];
        /// What precedes a fork name that gates on it or describes behaviour before or up to it.
        const PREFIXES: &[&str] = &["tempohardfork::", "before ", "pre-", "(-", "until "];

        let forks = &TempoHardfork::VARIANTS[..=MIN_INV_HARDFORK as usize];
        let names: Vec<_> = forks
            .iter()
            .map(|fork| fork.name().to_lowercase())
            .collect();
        let gates: Vec<_> = names.iter().map(|name| format!("is_{name}()")).collect();
        let is_stale = |line: &str| {
            let line = line.to_lowercase();
            gates.iter().any(|gate| line.contains(gate))
                || PREFIXES.iter().any(|prefix| {
                    line.match_indices(prefix).any(|(at, _)| {
                        let rest = &line[at + prefix.len()..];
                        let name = &rest[..rest
                            .find(|c: char| !c.is_ascii_alphanumeric())
                            .unwrap_or(rest.len())];
                        names.iter().any(|stale| stale == name)
                    })
                })
        };

        let mut files = Vec::new();
        let mut dirs: Vec<_> = ["src", "../fuzz-engine/src", "../zones/fuzz-harness/src"]
            .map(|dir| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir))
            .into();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.file_name().is_some_and(|name| name != "tests.rs") {
                    files.push(path);
                }
            }
        }
        let mut stale = Vec::new();
        for path in files {
            let source = std::fs::read_to_string(&path).unwrap();
            let (mut testing, mut depth) = (false, 0isize);
            for (index, line) in source.lines().enumerate() {
                if testing {
                    depth += line.matches('{').count() as isize;
                    depth -= line.matches('}').count() as isize;
                    // A test item ends where its braces close, or at its `;` if it has none.
                    testing = depth > 0 || !(line.contains('}') || line.trim_end().ends_with(';'));
                } else if line.trim() == "#[cfg(test)]" {
                    testing = true;
                } else if is_stale(line)
                    && !FACTS
                        .iter()
                        .any(|(file, fact)| path.ends_with(file) && line.contains(fact))
                {
                    stale.push(format!("{}:{}: {}", path.display(), index + 1, line.trim()));
                }
            }
        }
        stale.sort();
        assert_eq!(stale, [] as [String; 0]);
    }

    /// `INVARIANTS.md` is the catalog [`all`] renders, rewritten when `UPDATE_CATALOG` is set.
    #[test]
    fn the_catalog_lists_every_check() {
        let catalog = format!(
            "# Tempo invariants\n\nGenerated from each check's metadata by `the_catalog_lists_every_check`.\n\nInvariants judge only blocks from {MIN_INV_HARDFORK:?} (`MIN_INV_HARDFORK`) on; corpus replay covers older history.\n\n{}",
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

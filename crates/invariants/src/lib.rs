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

use std::fmt;

use alloy_primitives::{Address, TxHash, U256};
pub use invariants_core::{
    AnyCheck, Checked, Observe, ObserveError, Replay, Report, Step, StepChecked, Verdict, Views,
    Violation, view,
};
use invariants_core::{Batch, optional, view_many};
pub use tempo_hardfork::TempoHardfork;
use tempo_hardfork::constants::{mainnet::MAINNET_CHAIN_ID, moderato::MODERATO_CHAIN_ID};

use crate::storage::Diff;

pub mod block;
pub mod channel_reserve;
pub mod configurable_account;
pub mod dex;
pub mod fee_amm;
pub mod keychain;
pub mod liveness;
pub mod model;
pub mod receive_policy;
pub mod signature_verifier;
pub mod storage;
pub mod tip20;
pub mod tip403;
pub mod tx;
pub mod validator_config;
pub mod virtual_addresses;
pub mod zone_account;
pub mod zone_protocol;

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

/// The transaction a step ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    /// Its hash.
    pub hash: TxHash,
    /// The most gas it may spend.
    pub gas_limit: u64,
    /// Who sent it.
    pub sender: Address,
    /// Whether it carries the system signature: the chain's own transaction, which acts for no
    /// account, whoever its sender.
    pub system: bool,
    /// Whether execution succeeded (not reverted or halted).
    pub success: bool,
    /// The gas it spent before the refund, execution and state gas together.
    pub gas_spent: u64,
    /// The most fee it may pay, which the fee manager plans its fee swap for.
    pub fee_limit: U256,
    /// Who its signatures authorize it for.
    pub authority: configurable_account::Authority,
}

impl fmt::Display for Tx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tx {}", self.hash)
    }
}

/// What a step ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    PreBlock,
    Tx(Tx),
    PostBlock,
}

impl Ran {
    /// The transaction, when the step ran one.
    pub fn tx(&self) -> Option<&Tx> {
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

            /// The checks of a block's receipts.
            pub const fn block_checks(self) -> &'static [&'static [Check<block::Receipts>]] {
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
        model: fee_amm::check => [fee_amm::CHECKS, fee_amm::exit::CHECKS],
        view: fee_amm::VIEW => "The fee manager's views answer.",
    }
    Dex {
        model: dex::check => [dex::CHECKS, dex::FLOW_CHECKS, dex::stale::CHECKS],
        view: dex::VIEW => "The stablecoin DEX's views answer.",
    }
    ConfigurableAccount {
        model: configurable_account::check => [
            configurable_account::STEP_CHECKS,
            configurable_account::LEAF_CHECKS,
        ],
        view: configurable_account::VIEW => "The configurable account precompile's views answer.",
    }
    AccountSignatures {
        model: configurable_account::check_signatures => [
            configurable_account::SIGNATURE_CHECKS,
            configurable_account::DELEGATE_CHECKS,
        ],
        view: configurable_account::SIGNATURE_VIEW => "The keychain views the signature checks read answer.",
    }
    ValidatorConfig {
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
        model: keychain::check => [keychain::CHECKS],
        view: keychain::VIEW => "The keychain's views the spend checks read answer.",
    }
    // TODO: run once a model function reads claims and the key that set each receipt's recovery
    // authority, which needs the signer of the account's last setReceivePolicy kept across steps.
    ReceivePolicy {
        unrun: [receive_policy::CHECKS],
    }
    SignatureVerifier {
        model: signature_verifier::check => [signature_verifier::CHECKS],
    }
    ChannelReserve {
        model: channel_reserve::check => [channel_reserve::CHECKS],
    }
    ReserveLiveness {
        model: liveness::check_reserve => [liveness::RESERVE_CHECKS],
    }
    AccountLiveness {
        model: liveness::check_accounts => [liveness::ACCOUNT_CHECKS],
    }
    Tx {
        tx: [tx::CHECKS, configurable_account::TX_CHECKS],
    }
    Block {
        block: [block::CHECKS],
    }
    Storage {
        diff: [storage::CHECKS],
    }
}

/// Every Tempo check, whatever its context: each area's, then the zone account and protocol checks a
/// zone's harness runs itself.
pub fn all() -> impl Iterator<Item = &'static dyn AnyCheck<TempoHardfork>> {
    fn erased<C>(
        checks: &'static [Check<C>],
    ) -> impl Iterator<Item = &'static dyn AnyCheck<TempoHardfork>> {
        checks
            .iter()
            .map(|check| check as &dyn AnyCheck<TempoHardfork>)
    }
    Area::ALL
        .iter()
        .flat_map(|area| area.checks())
        .chain(erased(zone_account::CHECKS))
        .chain(erased(zone_account::STEP_CHECKS))
        .chain(erased(zone_account::LEAF_CHECKS))
        .chain(erased(zone_protocol::CHECKS))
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

    /// Raising [`MIN_INV_HARDFORK`] leaves production fork gates it makes always true to clean up.
    #[test]
    fn no_code_is_gated_at_or_below_min_inv_hardfork() {
        fn scan(dir: &std::path::Path, gates: &[String], stale: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    scan(&path, gates, stale);
                } else if path.file_name().is_some_and(|name| name != "tests.rs") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    // Each file's unit tests follow its production code.
                    let production = source.lines().take_while(|line| *line != "#[cfg(test)]");
                    for (index, line) in production.enumerate() {
                        if gates.iter().any(|gate| line.contains(gate)) {
                            stale.push(format!("{}:{}", path.display(), index + 1));
                        }
                    }
                }
            }
        }
        let gates: Vec<_> = TempoHardfork::VARIANTS[..=MIN_INV_HARDFORK as usize]
            .iter()
            .map(|fork| format!("is_{}()", fork.to_string().to_lowercase()))
            .collect();
        let mut stale = Vec::new();
        for dir in ["src", "../fuzz-engine/src"] {
            scan(
                &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir),
                &gates,
                &mut stale,
            );
        }
        assert_eq!(stale, [] as [String; 0]);
    }

    /// `INVARIANTS.md` is the catalog [`all`] renders, rewritten when `UPDATE_CATALOG` is set.
    #[test]
    fn the_catalog_lists_every_check() {
        let unrun: Vec<String> = Area::ALL
            .iter()
            .filter(|area| !area.is_run())
            .flat_map(|area| area.checks())
            .map(|check| format!("`{}`", check.id()))
            .collect();
        let unrun = if unrun.is_empty() {
            String::new()
        } else {
            format!(" No harness runs {} yet.", unrun.join(", "))
        };
        let catalog = format!(
            "# Tempo invariants\n\nGenerated from each check's metadata by `the_catalog_lists_every_check`.{unrun}\n\nInvariants judge only blocks from {MIN_INV_HARDFORK:?} (`MIN_INV_HARDFORK`) on; corpus replay covers older history.\n\n{}",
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

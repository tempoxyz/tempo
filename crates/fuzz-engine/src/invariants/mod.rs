//! Protocol invariants checked on state after a block's pre-execution changes and each transaction,
//! and on what each transaction changed.
//!
//! A check reads state only through view calls, over the accounts the state holds. On an exact
//! pre-state those are the accounts execution touched, so a check asserts only what holds for any
//! subset of accounts, and a view that reads a key the pre-state lacks answers nothing rather than
//! failing.

use alloy_primitives::{Address, Log};
use invariants_core::{Effects, Frame, Report, SlotChange, Step};
use std::{
    ops::Deref,
    sync::{Arc, LazyLock},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::{STABLECOIN_DEX_ADDRESS, TIP_FEE_MANAGER_ADDRESS};
use tempo_evm::TempoEvmEnv;
use tempo_fuzz_types::{InvariantFailure, InvariantInfo, InvariantScope, TxReceiptOutput};
use tempo_invariants::{
    Area, Checked as _, Ran, block, model,
    storage::{self, Changed, Diff},
    tip20, tx,
};
use tempo_precompiles::tip20::TIP20Token;
use tempo_primitives::is_tip20_prefix;

use crate::{
    engine::Engine,
    state::{Db, Net},
};

/// Whether invariants are checked: unless the process sets `TEMPO_FUZZ_INVARIANTS=0`, as callers that only
/// need coverage, such as a corpus minimizer, do.
pub(crate) static ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("TEMPO_FUZZ_INVARIANTS").is_none_or(|value| value != "0"));

use reader::EvmReader;
pub(crate) use views::ViewCache;

mod configurable_account;
mod reader;
mod views;

pub(crate) use configurable_account::authority;

/// Counts transactions, armed for each whose call trace was kept for the checks that read calls.
const TRACE: &str = "TEMPO-TRACE";

/// The areas whose checks the harness runs.
const CHECKED: [Area; 7] = [
    Area::Tip20,
    Area::FeeAmm,
    Area::Dex,
    Area::ConfigurableAccount,
    Area::Tx,
    Area::Block,
    Area::Storage,
];

/// What a step did: its net state changes, already written to the database, and what
/// every model's step shares, which it derefs to.
pub(crate) struct StepEffects<'a> {
    pub(crate) net: &'a Net,
    pub(crate) spec: TempoHardfork,
    shared: Arc<Effects<Ran>>,
}

impl<'a> StepEffects<'a> {
    /// The effects of `ran`, which made `net`'s changes, emitted `logs` and, when traced, made
    /// `calls`.
    pub(crate) fn new(
        net: &'a Net,
        logs: &[Log],
        calls: Option<Vec<Frame>>,
        ran: Ran,
        spec: TempoHardfork,
    ) -> Self {
        let changes = net
            .accounts()
            .flat_map(|(&address, account)| {
                account
                    .changed_slots()
                    .map(move |(slot, value)| SlotChange {
                        address,
                        slot: *slot,
                        before: value.original_value(),
                        after: value.present_value(),
                    })
            })
            .collect();
        let shared = Effects {
            changes,
            logs: logs.to_vec(),
            calls,
            ran,
        };
        Self {
            net,
            spec,
            shared: Arc::new(shared),
        }
    }

    /// The step from `pre` to `post`.
    fn step<M>(&self, pre: M, post: M) -> Step<M, Ran> {
        Step::new(pre, post, Arc::clone(&self.shared))
    }
}

impl Deref for StepEffects<'_> {
    type Target = Effects<Ran>;

    fn deref(&self) -> &Self::Target {
        &self.shared
    }
}

/// Appends to `failures`, at `scope`, each invariant the block's `receipts` break at `spec`, and adds
/// the counts to `report`.
pub(crate) fn check_block(
    receipts: &[TxReceiptOutput],
    spec: TempoHardfork,
    scope: &InvariantScope,
    failures: &mut Vec<InvariantFailure>,
    report: &mut Report,
) {
    if !*ENABLED {
        return;
    }
    let start = report.violations.len();
    let receipts = block::Receipts {
        cumulative_gas_used: receipts.iter().map(|r| r.cumulative_gas_used).collect(),
    };
    report.run(block::Receipts::CHECKS, &receipts, Some(&spec));
    take_failures(report, start, scope, failures);
}

/// Moves the violations `report` found past its first `start` to `failures`, at `scope`.
fn take_failures(
    report: &mut Report,
    start: usize,
    scope: &InvariantScope,
    failures: &mut Vec<InvariantFailure>,
) {
    let violations = report.violations.drain(start..);
    failures.extend(violations.map(|violation| InvariantFailure {
        violation,
        scope: scope.clone(),
    }));
}

/// Every invariant `E`'s harness checks, and each model's counter of reads that failed, of the areas
/// its chain runs.
pub(crate) fn catalog<E: Engine>() -> Vec<InvariantInfo> {
    let info = |id: &str, doc: &str| InvariantInfo {
        id: id.to_string(),
        doc: doc.to_string(),
        tip: None,
        covers: Vec::new(),
        since: None,
        until: None,
    };
    let areas = CHECKED.into_iter().filter(|&area| E::runs(area));
    let checks = areas.clone().flat_map(Area::checks).map(|check| {
        let meta = check.meta();
        InvariantInfo {
            tip: meta.tip.map(String::from),
            covers: meta.covers.iter().map(|&id| id.to_string()).collect(),
            since: meta.since,
            until: meta.until,
            ..info(check.id(), meta.doc)
        }
    });
    let views = areas.filter_map(Area::view).chain([(
        TRACE,
        "A transaction's call trace is kept for the checks that read its calls.",
    )]);
    checks.chain(views.map(|(id, doc)| info(id, doc))).collect()
}

/// Appends to `failures` each invariant `db` breaks, at `scope`, over the accounts `db` holds,
/// and adds how many subjects each judged, was armed for and found broken to `report`; `holders`
/// are read as balance holders too, but never checked as contracts. `env` is the block's
/// environment, which the views run in. Only contracts for which `selected` holds are checked, and
/// of those only the ones the step changed or whose token balances it moved, as no other
/// contract's invariants can have broken. With a transaction's `effects`, a model's step checks
/// also run on it before the step against it after. With any step's `effects`, the storage checks
/// judge its writes, traced through `db`'s slot keys. Views are answered from `view_cache`, the
/// calls the block's earlier steps made that this step left as they were.
/// Only the protocol contracts `engine`'s chain runs are checked, and views run as it calls them.
#[expect(clippy::too_many_arguments)]
pub(crate) fn check<E: Engine>(
    engine: &E,
    db: &Db,
    evm_config: &E::EvmConfig,
    env: TempoEvmEnv,
    scope: &InvariantScope,
    selected: impl Fn(&Address) -> bool,
    holders: &[Address],
    effects: Option<StepEffects<'_>>,
    view_cache: &ViewCache,
    failures: &mut Vec<InvariantFailure>,
    report: &mut Report,
) {
    if !*ENABLED {
        return;
    }
    // A step's own logs name holders its transitions touched only through a token's storage,
    // such as a transfer's recipient.
    let logged: Vec<Address> =
        model::logged_addresses(effects.iter().flat_map(|effects| &effects.logs)).collect();
    let diff = effects
        .as_ref()
        .map(|effects| Diff::new(Arc::clone(&effects.shared), &db.slot_keys.borrow()));
    // A step moves a contract's token balances in the tokens' storage.
    let moved: Vec<Address> = diff
        .iter()
        .flat_map(|diff| {
            diff.contracts()
                .filter(|contract| is_tip20_prefix(*contract))
                .flat_map(|token| {
                    TIP20Token::from_address_unchecked(token)
                        .balances
                        .changed(diff)
                })
        })
        .map(|(holder, _)| holder)
        .collect();
    let selected = |contract: &Address| {
        selected(contract)
            && effects
                .as_ref()
                .is_none_or(|effects| effects.net.contains(contract) || moved.contains(contract))
    };
    // The fee AMM's and DEX's models apply only on a chain that runs them.
    let runs = |contract: &Address| {
        selected(contract)
            && match *contract {
                TIP_FEE_MANAGER_ADDRESS => E::runs(Area::FeeAmm),
                STABLECOIN_DEX_ADDRESS => E::runs(Area::Dex),
                _ => true,
            }
    };
    let missed = db.pre.missed();
    if let Some(effects) = &effects {
        view_cache.advance(effects.net);
    }
    let accounts = db.held();
    let mut all_holders: Vec<Address> = accounts
        .iter()
        .chain(holders)
        .chain(&logged)
        .copied()
        .collect();
    all_holders.sort_unstable();
    all_holders.dedup();
    let tokens: Vec<Address> = {
        let cache = db.cache.borrow();
        all_holders
            .iter()
            .copied()
            .filter(|&account| {
                is_tip20_prefix(account)
                    && cache.accounts.get(&account).is_some_and(Option::is_some)
            })
            .collect()
    };

    let start = report.violations.len();
    if let Some(diff) = &diff {
        report.run(storage::CHECKS, diff, Some(&env.spec));
        report.run(tip20::DIFF_CHECKS, diff, Some(&env.spec));
    }
    {
        let mut reader = EvmReader::new(
            engine,
            db,
            evm_config,
            &env,
            effects.as_ref(),
            view_cache,
            report,
        );
        model::check(
            &mut reader,
            &model::Scope {
                tokens: &tokens,
                holders: &all_holders,
                beneficiary: env.block.beneficiary,
                diff: diff.as_ref(),
                selected: &runs,
            },
        );
        if let Some(effects) = &effects
            && let Some(tx) = effects.ran.tx()
        {
            configurable_account::check(&mut reader, db, effects, tx);
        }
    }
    if let Some(effects) = &effects
        && let Some(tx) = effects.ran.tx()
    {
        report.run(tx::CHECKS, tx, Some(&env.spec));
        let traced = report.counts.entry(TRACE).or_default();
        traced.evaluated += 1;
        traced.armed += u64::from(effects.calls.is_some());
    }

    take_failures(report, start, scope, failures);
    db.pre.restore_missed(missed);
}

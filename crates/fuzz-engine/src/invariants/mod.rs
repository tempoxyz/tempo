//! Protocol invariants checked after each step of a block, on what it wrote and did, and on the
//! state it left, read from storage and through view calls.
//!
//! Views read over the accounts the state holds. On an exact pre-state those are the accounts
//! execution touched, so a model asserts only what holds for any subset of accounts, and a view
//! that reads a key the pre-state lacks answers nothing rather than failing.

use alloy_primitives::{Address, Log};
use evm2::{block::BundleState, evm::AccountInfo};
use invariants_core::{Effects, Frame, Report, SlotChange, Step, Violation};
use std::{
    borrow::Cow,
    ops::Deref,
    sync::{Arc, LazyLock},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_evm::TempoEvmEnv;
use tempo_fuzz_types::{InvariantFailure, InvariantInfo, InvariantScope, TxReceiptOutput};
use tempo_invariants::{Area, Check, MIN_INV_HARDFORK, Ran, block, model, storage::Diff};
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
pub(crate) use views::{PreView, ViewCache};

mod reader;
mod views;

pub use reader::observed;
pub(crate) use reader::{account_at, leaf};

/// Counts transactions, armed for each whose call trace was kept for the checks that read calls.
const TRACE: &str = "TEMPO-TRACE";

/// The state a block's executor returns is the state its steps streamed, account by account and
/// slot by slot: what a node persists and what the checks judged.
const BUNDLE: &str = "TEMPO-BLOCK-BUNDLE";

/// The areas whose checks `E`'s harness runs.
fn areas<E: Engine>() -> impl Iterator<Item = Area> + Clone {
    Area::ALL
        .iter()
        .copied()
        .filter(|&area| area.is_run() && E::runs(area))
}

/// What a step did: its net state changes, already written to the database, and what
/// every model's step shares, which it derefs to.
pub(crate) struct StepEffects<'a> {
    pub(crate) net: &'a Net,
    shared: Arc<Effects<Ran>>,
}

impl<'a> StepEffects<'a> {
    /// The effects of `ran`, which made `net`'s changes, emitted `logs` and, when traced, made
    /// `calls`.
    pub(crate) fn new(net: &'a Net, logs: &[Log], calls: Option<Vec<Frame>>, ran: Ran) -> Self {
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
            shared: Arc::new(shared),
        }
    }

    /// What the step did, which every model's step shares.
    pub(crate) fn shared(&self) -> Arc<Effects<Ran>> {
        Arc::clone(&self.shared)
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

/// Each of `checks` as the harness's catalog describes it.
pub fn infos<C>(checks: &[Check<C>]) -> impl Iterator<Item = InvariantInfo> + '_ {
    checks.iter().map(|check| InvariantInfo {
        id: check.id.to_string(),
        doc: check.meta.doc.to_string(),
        tip: check.meta.tip.map(String::from),
        covers: check.meta.covers.iter().map(|&id| id.to_string()).collect(),
        since: check.meta.since,
        until: check.meta.until,
    })
}

/// Appends to `failures`, at `scope`, each invariant of `E`'s harness the block's `receipts` break
/// at `spec`, and adds the counts to `report`, unless `spec` is before [`MIN_INV_HARDFORK`].
pub(crate) fn check_block<E: Engine>(
    receipts: &[TxReceiptOutput],
    spec: TempoHardfork,
    scope: &InvariantScope,
    failures: &mut Vec<InvariantFailure>,
    report: &mut Report,
) {
    if !*ENABLED || spec < MIN_INV_HARDFORK {
        return;
    }
    let start = report.violations.len();
    let receipts = block::Receipts {
        cumulative_gas_used: receipts.iter().map(|r| r.cumulative_gas_used).collect(),
    };
    for &checks in areas::<E>().flat_map(Area::block_checks) {
        report.run(checks, &receipts, Some(&spec));
    }
    take_failures(report, start, scope, failures);
}

/// Moves the violations `report` found past its first `start` to `failures`, at `scope`.
/// Appends to `failures`, at `scope`, each account of `bundle`, the state a block's executor
/// returned, whose info or a slot differs from what `db` holds once the block's streamed changes
/// are committed, and counts them in `report`. An account an exact pre-state cannot say is left
/// unjudged. Nothing is judged at a `spec` before [`MIN_INV_HARDFORK`].
pub(crate) fn check_bundle(
    db: &Db,
    bundle: &BundleState,
    spec: TempoHardfork,
    scope: &InvariantScope,
    failures: &mut Vec<InvariantFailure>,
    report: &mut Report,
) {
    use evm2::evm::Database as _;
    if !*ENABLED || spec < MIN_INV_HARDFORK {
        return;
    }
    let missed = db.pre.missed();
    let counts = report.counts.entry(BUNDLE).or_default();
    for (address, account) in &bundle.state {
        counts.evaluated += 1;
        let Some(streamed) = account_at(db, None, *address) else {
            continue;
        };
        let mut differs = Vec::new();
        if streamed != account.info {
            differs.push(format!(
                "returned {}, streamed {}",
                summary(account.info.as_ref()),
                summary(streamed.as_ref())
            ));
        }
        let mut unread = false;
        for (slot, value) in &account.storage {
            db.pre.restore_missed(false);
            let held = db.view().get_storage(address, slot);
            match held {
                _ if db.pre.missed() => unread = true,
                Ok(held) if held == value.present_value => {}
                Ok(held) => differs.push(format!(
                    "returned slot {slot} = {}, streamed {held}",
                    value.present_value
                )),
                Err(_) => unread = true,
            }
        }
        if unread && differs.is_empty() {
            continue;
        }
        counts.armed += 1;
        if !differs.is_empty() {
            counts.fired += 1;
            failures.push(InvariantFailure {
                violation: Violation {
                    id: Cow::Borrowed(BUNDLE),
                    subject: address.to_string(),
                    detail: differs.join("; "),
                },
                scope: scope.clone(),
            });
        }
    }
    db.pre.restore_missed(missed);
}

/// An account's persisted fields, or that it is absent.
fn summary(info: Option<&AccountInfo>) -> String {
    info.map_or_else(
        || "no account".to_string(),
        |info| {
            format!(
                "balance {}, nonce {}, code hash {}, extension {:?}",
                info.balance, info.nonce, info.code_hash, info.extension
            )
        },
    )
}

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
/// its chain runs, then the engine's own.
pub(crate) fn catalog<E: Engine>() -> Vec<InvariantInfo> {
    let info = |id: &str, doc: &str| InvariantInfo {
        id: id.to_string(),
        doc: doc.to_string(),
        tip: None,
        covers: Vec::new(),
        since: None,
        until: None,
    };
    let checks = areas::<E>().flat_map(Area::checks).map(|check| {
        let meta = check.meta();
        InvariantInfo {
            tip: meta.tip.map(String::from),
            covers: meta.covers.iter().map(|&id| id.to_string()).collect(),
            since: Some(
                meta.since
                    .map_or(MIN_INV_HARDFORK, |since| since.max(MIN_INV_HARDFORK)),
            ),
            until: meta.until,
            ..info(check.id(), meta.doc)
        }
    });
    let views = areas::<E>().filter_map(Area::view).chain([
        (
            TRACE,
            "A transaction's call trace is kept for the checks that read its calls.",
        ),
        (
            BUNDLE,
            "The state a block's executor returns is the state its steps streamed.",
        ),
    ]);
    checks
        .chain(views.map(|(id, doc)| info(id, doc)))
        .chain(E::own_invariants())
        .collect()
}

/// Appends to `failures`, at `scope`, each invariant of the areas `E`'s harness runs that `db`
/// breaks, and adds how many subjects each judged, was armed for and found broken to `report`.
/// A step's `effects` are judged as its storage diff of the precompiles its chain runs, traced
/// through `db`'s slot keys, and a transaction's as the transaction too. Each area reads its models from `db`'s storage and through
/// views in `env`, run as `engine` calls them and answered from `view_cache` where the step left
/// their reads as they were, over the accounts `db` holds and `holders`. Only contracts for which
/// `selected` holds are read, and after a step only those it touched, as no other contract's
/// invariants can have broken. Nothing is judged before [`MIN_INV_HARDFORK`].
#[expect(clippy::too_many_arguments)]
pub(crate) fn check<E: Engine>(
    engine: &E,
    db: &Db,
    evm_config: &E::EvmConfig,
    env: &TempoEvmEnv,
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
    if let Some(effects) = &effects {
        view_cache.advance(effects.net);
    }
    if env.spec < MIN_INV_HARDFORK {
        return;
    }
    // A step's own logs name holders its transitions touched only through a token's storage,
    // such as a transfer's recipient.
    let logged: Vec<Address> =
        model::logged_addresses(effects.iter().flat_map(|effects| &effects.logs)).collect();
    let missed = db.pre.missed();
    let start = report.violations.len();
    let mut reader = EvmReader::new(
        engine,
        db,
        evm_config,
        env,
        effects.as_ref(),
        view_cache,
        report,
    );
    let diff = effects.as_ref().map(|effects| {
        // Code a pre-state puts at an address the chain doesn't run as a precompile writes freely.
        let views = model::Reader::after(&mut reader);
        Diff::new(
            Arc::clone(&effects.shared),
            &db.slot_keys.borrow(),
            |address| views.is_precompile(address),
        )
    });
    let selected = |contract: &Address| {
        selected(contract)
            && diff
                .as_ref()
                .is_none_or(|diff| model::touched(diff, *contract))
    };
    let changed: Vec<Address> = effects
        .iter()
        .flat_map(|effects| effects.net.addresses().copied())
        .collect();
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

    if let Some(diff) = &diff {
        for &checks in areas::<E>().flat_map(Area::diff_checks) {
            model::Reader::run(&mut reader, checks, diff);
        }
    }
    let model_scope = model::Scope {
        tokens: &tokens,
        holders: &all_holders,
        changed: &changed,
        beneficiary: env.block.beneficiary,
        timestamp: env.block.timestamp,
        chain_id: env.version.chain_id,
        block_number: env.block.number.saturating_to(),
        diff: diff.as_ref(),
        selected: &selected,
    };
    for area in areas::<E>() {
        area.check(&mut reader, &model_scope);
    }
    drop(reader);
    if let Some(effects) = &effects
        && let Some(tx) = effects.ran.tx()
    {
        for &checks in areas::<E>().flat_map(Area::tx_checks) {
            report.run(checks, tx, Some(&env.spec));
        }
        let traced = report.counts.entry(TRACE).or_default();
        traced.evaluated += 1;
        traced.armed += u64::from(effects.calls.is_some());
    }

    take_failures(report, start, scope, failures);
    db.pre.restore_missed(missed);
}

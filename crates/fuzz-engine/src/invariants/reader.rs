//! Reading models through views and checking them.

use std::fmt::{self, Display};

use alloy_primitives::{Address, KECCAK256_EMPTY, U256};
use evm2::evm::{AccountInfo, Database as _};
use invariants_core::{Checked, Observe, ObserveError, Probe, Report, StepChecked, Violation};
use tempo_evm::TempoEvmEnv;
use tempo_invariants::{AccountState, Change, Check, Ran, TempoHardfork, model};
use tempo_precompiles::storage::account_config_commitment;

use super::{
    StepEffects,
    views::{EvmViews, PreView, ViewCache, ViewFailed},
};
use crate::{
    engine::Engine,
    state::{Db, Net},
};

/// Reads models from the state after a step and, with its `effects`, from the state before it, and
/// checks them into a report at the step's hardfork. Views run as `E` calls them.
pub(super) struct EvmReader<'a, E> {
    db: &'a Db,
    /// Views of the state after the step.
    after: EvmViews<'a, E>,
    /// The step's effects and views of the state before it, which undo them.
    before: Option<(&'a StepEffects<'a>, EvmViews<'a, E>)>,
    report: &'a mut Report,
    spec: TempoHardfork,
}

impl<'a, E: Engine> EvmReader<'a, E> {
    /// Reads `db` in `env` on `engine`'s chain, answering views from `view_cache`, and checks
    /// into `report`.
    pub(super) fn new(
        engine: &'a E,
        db: &'a Db,
        evm_config: &E::EvmConfig,
        env: &TempoEvmEnv,
        effects: Option<&'a StepEffects<'a>>,
        view_cache: &'a ViewCache,
        report: &'a mut Report,
    ) -> Self {
        Self {
            db,
            after: EvmViews::new(
                engine,
                db.view(),
                evm_config,
                env.clone(),
                &db.pre,
                view_cache,
                false,
            ),
            before: effects.map(|effects| {
                let db_before = PreView {
                    reader: db.view(),
                    net: effects.net,
                };
                (
                    effects,
                    EvmViews::new(
                        engine,
                        db_before,
                        evm_config,
                        env.clone(),
                        &db.pre,
                        view_cache,
                        true,
                    ),
                )
            }),
            report,
            spec: env.spec,
        }
    }
}

impl<'a, E: Engine> model::Reader for EvmReader<'a, E> {
    type Views = EvmViews<'a, E>;

    fn after(&mut self) -> &mut EvmViews<'a, E> {
        &mut self.after
    }

    fn check<M>(&mut self, at: M::At<'_>, contract: Address, view: &'static str)
    where
        M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>,
    {
        let read = M::observe(&mut self.after, at);
        let Some(post) = observed(self.report, view, contract, read) else {
            return;
        };
        self.report.run(M::CHECKS, &post, Some(&self.spec));
        let Some((effects, before)) = self.before.as_mut().filter(|_| !M::STEP_CHECKS.is_empty())
        else {
            return;
        };
        // The executor drops a system call's logs, so a system step's step checks would judge its
        // changes against none.
        if effects.ran.tx().is_none() {
            return;
        }
        // A contract the step deployed has no state before it to read.
        let deployed = |address: &Address| {
            effects.net.get(address).is_some_and(|account| {
                account
                    .original()
                    .is_none_or(|info| info.code_hash == KECCAK256_EMPTY)
            })
        };
        if deployed(&contract) {
            return;
        }
        let read = M::observe(before, at);
        // Nor does one it reads, such as a token the step created, whose views revert.
        if let Err(ObserveError::Unexpected { to, .. }) = &read
            && deployed(to)
        {
            return;
        }
        let subject = fmt::from_fn(|f| write!(f, "{contract} before the step"));
        let Some(pre) = observed(self.report, view, subject, read) else {
            return;
        };
        self.report
            .run(M::STEP_CHECKS, &effects.step(pre, post), Some(&self.spec));
    }

    fn sload(&mut self, address: Address, slot: U256) -> Option<U256> {
        sload_db(self.db, address, slot)
    }

    fn sload_before(&mut self, address: Address, slot: U256) -> Option<U256> {
        let (effects, _) = self.before.as_ref()?;
        sload_before(self.db, effects.net, address, slot)
    }

    fn account(&mut self, account: Address) -> Option<Change<AccountState>> {
        let (effects, _) = self.before.as_ref()?;
        let before = account_at(self.db, Some(effects.net), account)?;
        Some(Change {
            before: account_state(before, self.spec)?,
            after: account_state(account_at(self.db, None, account)?, self.spec)?,
        })
    }

    fn run<C>(&mut self, checks: &[Check<C>], ctx: &C) {
        self.report.run(checks, ctx, Some(&self.spec));
    }

    fn probe<M>(&mut self, at: M::At<'_>, contract: Address, view: &'static str)
    where
        M: Probe + Checked<TempoHardfork>,
    {
        let read = M::probe(&mut self.after, at);
        if let Some(model) = observed(self.report, view, contract, read) {
            self.report.run(M::CHECKS, &model, Some(&self.spec));
        }
    }
}

/// `read`'s value, counting it under `view`: a read nothing answered is not armed, one that
/// failed otherwise breaks `view`.
fn observed<T>(
    report: &mut Report,
    view: &'static str,
    subject: impl Display,
    read: Result<T, ObserveError<ViewFailed>>,
) -> Option<T> {
    let counts = report.counts.entry(view).or_default();
    counts.evaluated += 1;
    match read {
        Ok(value) => {
            counts.armed += 1;
            Some(value)
        }
        Err(err) if err.is_not_answered() => None,
        Err(err) => {
            counts.armed += 1;
            counts.fired += 1;
            report.violations.push(Violation {
                id: view.into(),
                subject: subject.to_string(),
                detail: err.to_string(),
            });
            None
        }
    }
}

/// The word at `address`'s `slot` in `db`, or `None` when the pre-state lacks it.
fn sload_db(db: &Db, address: Address, slot: U256) -> Option<U256> {
    db.pre.restore_missed(false);
    let word = db.view().get_storage(&address, &slot).ok()?;
    (!db.pre.missed()).then_some(word)
}

/// The word at `address`'s `slot` before a step that committed `net` into `db`, or `None` when
/// the pre-state lacks it or the step wiped the existing account's storage.
fn sload_before(db: &Db, net: &Net, address: Address, slot: U256) -> Option<U256> {
    if let Some(account) = net.get(&address) {
        if account.original().is_none() {
            return Some(U256::ZERO);
        }
        if account.storage_cleared() {
            return None;
        }
        if let Some(word) = account.original_slot(&slot) {
            return Some(word);
        }
    }
    sload_db(db, address, slot)
}

/// The account at `address` after the step, or before it with `net`; `None` if the pre-state lacks it.
fn account_at(db: &Db, net: Option<&Net>, address: Address) -> Option<Option<AccountInfo>> {
    if let Some(change) = net.and_then(|net| net.get(&address)) {
        return Some(change.original().cloned());
    }
    db.pre.restore_missed(false);
    let info = db.view().get_account(&address).ok()?;
    (!db.pre.missed()).then_some(info)
}

/// Core account fields of `info` at `spec`.
fn account_state(info: Option<AccountInfo>, spec: TempoHardfork) -> Option<AccountState> {
    let Some(info) = info else {
        return Some(AccountState::EMPTY);
    };
    Some(AccountState {
        nonce: info.nonce,
        balance: info.balance,
        commitment: account_config_commitment(&info, spec).ok()?,
        code_hash: info.code_hash,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::address;
    use evm2::evm::Cache;
    use reth_execution_types::{AccountUpdate, StateUpdate};
    use reth_trie_common::bundle_state::StorageSlot;
    use tempo_fuzz_types::{AccountInput, PreState, StateInput};

    use super::*;
    use crate::state;

    #[test]
    fn sload_before_handles_modified_wiped_and_created_accounts() {
        let existing = address!("00000000000000000000000000000000000000aa");
        let wiped = address!("00000000000000000000000000000000000000bb");
        let created = address!("00000000000000000000000000000000000000cc");
        let slot_a = U256::from(1);
        let slot_b = U256::from(2);

        let pre_state = PreState::Genesis(StateInput {
            accounts: BTreeMap::from([
                (
                    existing,
                    AccountInput {
                        storage: BTreeMap::from([
                            (slot_a, U256::from(10)),
                            (slot_b, U256::from(20)),
                        ]),
                        ..Default::default()
                    },
                ),
                (
                    wiped,
                    AccountInput {
                        storage: BTreeMap::from([
                            (slot_a, U256::from(30)),
                            (slot_b, U256::from(40)),
                        ]),
                        ..Default::default()
                    },
                ),
            ]),
        });
        let db = state::seed(&pre_state, &Cache::default()).unwrap();
        let update = StateUpdate {
            accounts: vec![
                AccountUpdate {
                    address: existing,
                    original: Some(AccountInfo::default()),
                    current: Some(AccountInfo::default()),
                    created: false,
                    wiped: false,
                    storage: vec![(
                        slot_a,
                        StorageSlot::new_changed(U256::from(10), U256::from(99)),
                    )],
                },
                AccountUpdate {
                    address: wiped,
                    original: Some(AccountInfo::default()),
                    current: Some(AccountInfo::default()),
                    created: true,
                    wiped: true,
                    storage: vec![(slot_a, StorageSlot::new_changed(U256::ZERO, U256::from(77)))],
                },
                AccountUpdate {
                    address: created,
                    original: None,
                    current: Some(AccountInfo::default()),
                    created: true,
                    wiped: true,
                    storage: vec![(slot_a, StorageSlot::new_changed(U256::ZERO, U256::from(55)))],
                },
            ],
        };
        let net = Net::of([&update]);
        db.commit(&net, |_| None);

        assert_eq!(
            sload_before(&db, &net, existing, slot_a),
            Some(U256::from(10))
        );
        assert_eq!(
            sload_before(&db, &net, existing, slot_b),
            Some(U256::from(20))
        );
        assert_eq!(sload_before(&db, &net, wiped, slot_a), None);
        assert_eq!(sload_before(&db, &net, wiped, slot_b), None);
        assert_eq!(sload_before(&db, &net, created, slot_a), Some(U256::ZERO));
        assert_eq!(sload_before(&db, &net, created, slot_b), Some(U256::ZERO));
    }
}

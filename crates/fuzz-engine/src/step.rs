//! What an engine's own invariants read after an execution step.

use std::sync::Arc;

use alloy_primitives::Address;
use evm2::evm::AccountInfo;
use invariants_core::{Effects, Report};
use reth_evm::Database;
use tempo_evm::TempoEvmEnv;
use tempo_fuzz_types::{InvariantFailure, InvariantScope};
use tempo_invariants::{Ran, configurable_account::Leaf};

use crate::{
    engine::Engine,
    invariants::{self, PreView},
    state::{Db, Net},
};

/// The state after an execution step, with what the step did, as [`Engine::check_step`] reads it.
pub struct StepState<'a, C> {
    pub(crate) db: &'a Db,
    pub(crate) net: Option<&'a Net>,
    pub(crate) evm_config: &'a C,
    pub(crate) env: &'a TempoEvmEnv,
    /// The accounts the step changed or, for a pre-state checked on its own, the ones it lists.
    pub(crate) changed: Vec<Address>,
    /// Whether this is a pre-state checked on its own, before anything executed on it.
    pub(crate) start: bool,
    pub(crate) effects: Arc<Effects<Ran>>,
}

impl<C> StepState<'_, C> {
    /// The EVM configuration the step executed with.
    pub const fn evm_config(&self) -> &C {
        self.evm_config
    }

    /// The environment the step executed in.
    pub const fn env(&self) -> &TempoEvmEnv {
        self.env
    }

    /// What the step did and ran, shared with a model's step over it.
    pub const fn effects(&self) -> &Arc<Effects<Ran>> {
        &self.effects
    }

    /// Whether the state is a pre-state checked on its own, before anything executed on it:
    /// only failures the pre-state can cause, such as what it stores, count against it there, not
    /// how the chain reads or serves state, which a broken chain gets wrong on any pre-state.
    pub const fn start(&self) -> bool {
        self.start
    }

    /// The accounts the step changed or, for a pre-state checked on its own, the accounts it
    /// lists, which a broken one may have put anything in.
    pub fn changed(&self) -> impl Iterator<Item = Address> + '_ {
        self.changed.iter().copied()
    }

    /// The account at `address` after the step: `Some(None)` if it does not exist, `None` if the
    /// pre-state cannot say.
    pub fn account(&self, address: Address) -> Option<Option<AccountInfo>> {
        invariants::account_at(self.db, None, address)
    }

    /// The TIP-1108 commitment and code hash of the account at `address` after the step, `None` if
    /// the pre-state cannot say or the account's configuration does not encode.
    pub fn leaf(&self, address: Address) -> Option<Leaf> {
        invariants::leaf(self.account(address)?, self.env.spec)
    }

    /// Whether a read since [`Self::forget_missed`] needed a key an exact pre-state lacks, which
    /// leaves what it read unknown.
    pub fn missed(&self) -> bool {
        self.db.pre.missed()
    }

    /// Clears the record of reads that missed the pre-state, before a read whose miss to tell
    /// apart. The engine restores the execution's own record after [`Engine::check_step`].
    pub fn forget_missed(&self) {
        self.db.pre.restore_missed(false);
    }

    /// Whether the pre-state may lack keys a read needs: an exact one, holding only what execution
    /// touched.
    pub fn partial(&self) -> bool {
        self.db.pre.exact()
    }

    /// The state after the step, as a database to execute over.
    pub fn database(&self) -> impl Database + '_ {
        self.db.view()
    }

    /// The state before the step, as a database to execute over; `None` for a pre-state checked on
    /// its own.
    pub fn database_before(&self) -> Option<impl Database + '_> {
        let net = self.net?;
        Some(PreView {
            reader: self.db.view(),
            net,
        })
    }

    /// `address` in the state before the step; `None` when it is missing from an exact pre-state,
    /// `Some(None)` when it did not exist, `None` for a pre-state checked on its own.
    pub fn account_before(&self, address: Address) -> Option<Option<AccountInfo>> {
        self.net?;
        invariants::account_at(self.db, self.net, address)
    }
}

/// Runs `engine`'s own invariants on `state`, adding what they find at `scope` to `failures` and
/// `report`.
pub(crate) fn check<E: Engine>(
    engine: &E,
    checks: &mut E::Checks,
    state: &StepState<'_, E::EvmConfig>,
    scope: &InvariantScope,
    failures: &mut Vec<InvariantFailure>,
    report: &mut Report,
) {
    if !*invariants::ENABLED {
        return;
    }
    // The engine's reads are not part of execution.
    let missed = state.db.pre.missed();
    let start = report.violations.len();
    engine.check_step(checks, state, report);
    failures.extend(
        report
            .violations
            .drain(start..)
            .map(|violation| InvariantFailure {
                violation,
                scope: scope.clone(),
            }),
    );
    state.db.pre.restore_missed(missed);
}

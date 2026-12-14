//! Which models a step could have changed, read and checked through a runner's [`Reader`].

use std::collections::BTreeMap;

use alloy_primitives::{Address, Log, U256};
use invariants_core::{Frame, Probe};
use tempo_contracts::precompiles::{STORAGE_CREDITS_ADDRESS, TIP403_REGISTRY_ADDRESS};
use tempo_precompiles::{
    storage::{Slot, Storable},
    tip20::TIP20Token,
};
use tempo_primitives::is_tip20_prefix;

use crate::{
    AccountState, BlockEnv, Change, Check, Checked, Observe, Ran, StepChecked, TempoHardfork,
    TxWrite, Views,
    dex::{self, STABLECOIN_DEX_ADDRESS},
    fee_amm::TIP_FEE_MANAGER_ADDRESS,
    storage::{self, Changed, Diff},
};

/// What a runner checks: the accounts its state holds, and the step that led to it.
pub struct Scope<'a> {
    /// The TIP-20 tokens the state holds, sorted.
    pub tokens: &'a [Address],
    /// The accounts whose balances to read, sorted.
    pub holders: &'a [Address],
    /// Pre-execution block context.
    pub block: BlockEnv,
    /// The accounts the step changed, sorted.
    pub changed: &'a [Address],
    /// What the step did and wrote to the protocol contracts, `None` for a state checked on its
    /// own.
    pub diff: Option<&'a Diff>,
    /// Whether to check the contract at an address.
    pub selected: &'a dyn Fn(&Address) -> bool,
}

impl Scope<'_> {
    /// The step's logs, none for a state checked on its own.
    pub fn logs(&self) -> &[Log] {
        self.diff.map_or(&[], |diff| &diff.logs)
    }
}

/// Reads models from a runner's state and checks them.
pub trait Reader {
    /// The views reads go through.
    type Views: Views;

    /// Views of the state after the step, for reads that choose which models to check.
    fn after(&mut self) -> &mut Self::Views;

    /// The hardfork at which the step ran.
    fn spec(&self) -> TempoHardfork;

    /// Whether the chain runs `address` as a precompile.
    fn is_precompile(&self, address: &Address) -> bool;

    /// Reads the model `at` names at `contract` after the step and, with a step, before it, and
    /// runs its checks and step checks. A read that fails breaks `view`.
    fn check<M>(&mut self, at: M::At<'_>, contract: Address, view: &'static str)
    where
        M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>;

    /// The word at `address`'s `slot` after the step, `None` when the state lacks it.
    fn sload(&mut self, address: Address, slot: U256) -> Option<U256>;

    /// The value `slot` holds after the step, `None` when the state lacks it.
    fn read<T: Storable>(&mut self, slot: &Slot<T>) -> Option<T> {
        Some(storage::value(
            self.sload(slot.address(), slot.slot())?,
            slot.ctx(),
        ))
    }

    /// An account's state before and after the step, `None` for a state checked on its own or
    /// one that lacks the account.
    fn account(&mut self, account: Address) -> Option<Change<AccountState>>;

    /// Runs `checks` on `ctx`, a model the area built itself.
    fn run<C>(&mut self, checks: &[Check<C>], ctx: &C);

    /// Probes the model `at` names at `contract` on a throwaway copy of the state after the step,
    /// and runs its checks. A probe that fails breaks `view`.
    fn probe<M>(&mut self, at: M::At<'_>, contract: Address, view: &'static str)
    where
        M: Probe + Checked<TempoHardfork>;
}

/// Whether `diff` could break `contract`'s model: it wrote its storage, moved its balance of a
/// TIP-20 or logged its events; for the fee manager, paused or unpaused a token, which gates its
/// pools' LP exits; for the DEX, changed a transfer policy, which decides whether its orders are
/// stale, or opened a transaction with a swap on it, which the swap's quote decides even where it
/// reverted; for either, committed a call into it, which may wrongly leave its books unchanged. For
/// storage credits, it kept a transient write to it, or created or cleared any storage slot.
pub fn touched(diff: &Diff, contract: Address) -> bool {
    diff.logs_from(contract).next().is_some()
        || [TIP_FEE_MANAGER_ADDRESS, STABLECOIN_DEX_ADDRESS].contains(&contract)
            && diff.calls_to(contract).any(|f| f.committed)
        || contract == STABLECOIN_DEX_ADDRESS && dex::quote::opening_swap(diff).is_some()
        || contract == STORAGE_CREDITS_ADDRESS
            && (diff
                .changes
                .iter()
                .any(|change| change.before.is_zero() != change.after.is_zero())
                || diff
                    .ran
                    .tx()
                    .into_iter()
                    .flat_map(|tx| tx.writes.iter().flatten())
                    .any(|write| {
                        matches!(write, TxWrite::Transient(change) if change.address == contract)
                    }))
        || diff.contracts().any(|written| {
            written == contract
                || contract == STABLECOIN_DEX_ADDRESS && written == TIP403_REGISTRY_ADDRESS
                || is_tip20_prefix(written) && {
                    let token = TIP20Token::from_address_unchecked(written);
                    token
                        .balances
                        .changed(diff)
                        .iter()
                        .any(|(holder, _)| *holder == contract)
                        || contract == TIP_FEE_MANAGER_ADDRESS
                            && token.paused.changed(diff).is_some()
                        || contract == STABLECOIN_DEX_ADDRESS
                            && token.transfer_policy_id.changed(diff).is_some()
                }
        })
}

/// `contract`'s balance of each TIP-20 whose balance of it `diff` changed.
pub fn held(diff: &Diff, contract: Address) -> BTreeMap<Address, Change<U256>> {
    diff.contracts()
        .filter(|&token| is_tip20_prefix(token))
        .filter_map(|token| {
            let (_, balance) = TIP20Token::from_address_unchecked(token)
                .balances
                .changed(diff)
                .into_iter()
                .find(|(holder, _)| *holder == contract)?;
            Some((token, balance.changed(diff)?))
        })
        .collect()
}

/// The addresses in the topics of `logs`, such as the holders a `Transfer` names.
pub fn logged_addresses<'a>(
    logs: impl IntoIterator<Item = &'a Log>,
) -> impl Iterator<Item = Address> {
    logs.into_iter()
        .flat_map(|log| log.topics())
        .filter(|topic| topic[..12] == [0; 12])
        .map(|topic| Address::from_word(*topic))
}

/// First 4 bytes of a call frame's calldata.
pub(crate) fn selector(frame: &Frame) -> Option<[u8; 4]> {
    frame.input.get(..4)?.try_into().ok()
}

/// `slot`'s value before and after the step, `None` when the state lacks it.
pub(crate) fn around<R: Reader, T: Storable + Clone>(
    reader: &mut R,
    diff: &Diff,
    slot: &Slot<T>,
) -> Option<Change<T>> {
    slot.changed(diff).or_else(|| {
        reader.read(slot).map(|value| Change {
            before: value.clone(),
            after: value,
        })
    })
}

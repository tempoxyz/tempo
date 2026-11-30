//! ABI dispatch for the [`ConfigurableAccount`] precompile.

use super::ConfigurableAccount;
use crate::{
    Precompile, charge_input_cost, dispatch, dispatch::unknown_selector_result, mutate, view,
};
use alloy::{primitives::Address, sol_types::SolCall};
use evm2::precompiles::PrecompileResult;
use tempo_contracts::precompiles::IConfigurableAccount;

/// Whether `selector` belongs to a TIP-1183 recovery function.
fn is_recovery_selector(selector: [u8; 4]) -> bool {
    matches!(
        selector,
        IConfigurableAccount::setRecoverySetCall::SELECTOR
            | IConfigurableAccount::requestRecoveryCall::SELECTOR
            | IConfigurableAccount::cancelRecoveryCall::SELECTOR
            | IConfigurableAccount::applyRecoveryCall::SELECTOR
            | IConfigurableAccount::getRecoverySetCall::SELECTOR
            | IConfigurableAccount::getRecoveryRequestCall::SELECTOR
    )
}

impl Precompile for ConfigurableAccount {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }
        // TIP-1183 selectors are unknown before T16.
        if !self.storage.spec().is_t16()
            && calldata
                .first_chunk::<4>()
                .is_some_and(|selector| is_recovery_selector(*selector))
        {
            return unknown_selector_result(calldata);
        }

        dispatch!(
            calldata,
            |call| match call {
                IConfigurableAccount::IConfigurableAccountCalls {
                    deriveAccount(call) => view(call, |c| {
                        self.derive_account(c.salt, c.threshold, &c.owners)
                    }),
                    getConfigCommitment(call) => view(call, |c| {
                        self.get_config_commitment(c.account)
                    }),
                    updateConfig(call) => mutate(call, msg_sender, |sender, c| {
                        self.update_config(sender, &c.current, c.threshold, c.owners)
                    }),
                    upgradeAccount(call) => mutate(call, msg_sender, |sender, c| {
                        self.upgrade_account(sender, c.threshold, c.owners)
                    }),
                    setRecoverySet(call) => mutate(call, msg_sender, |sender, c| {
                        self.set_recovery_set(sender, &c.current, c.recovery)
                    }),
                    requestRecovery(call) => mutate(call, msg_sender, |_, c| {
                        self.request_recovery(c)
                    }),
                    cancelRecovery(call) => mutate(call, msg_sender, |sender, c| {
                        self.cancel_recovery(sender, c)
                    }),
                    applyRecovery(call) => mutate(call, msg_sender, |_, c| {
                        self.apply_recovery(c)
                    }),
                    getRecoverySet(call) => view(call, |c| self.get_recovery_set(c.account)),
                    getRecoveryRequest(call) => view(call, |c| {
                        self.get_recovery_request(c.account, c.owner)
                    }),
                }
            }
        )
    }
}

//! ABI dispatch for the [`GasBurn`] precompile.

use crate::{Precompile, charge_input_cost, dispatch, gas_burn::GasBurn, view};
use alloy::primitives::Address;
use evm2::precompiles::PrecompileResult;
use tempo_contracts::precompiles::IGasBurn;

impl Precompile for GasBurn {
    fn call(&mut self, calldata: &[u8], _msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        dispatch!(
            calldata,
            |call| match call {
                IGasBurn::IGasBurnCalls {
                    burnGas(call) => view(call, |c| self.burn_gas(c.amount).map(Into::into)),
                }
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{assert_full_coverage, check_selector_coverage},
    };
    use tempo_contracts::precompiles::IGasBurn::IGasBurnCalls;

    #[test]
    fn test_gas_burn_selector_coverage() {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut gas_burn = GasBurn::new();

            let unsupported = check_selector_coverage(
                &mut gas_burn,
                IGasBurnCalls::SELECTORS,
                "IGasBurn",
                IGasBurnCalls::name_by_selector,
            );

            assert_full_coverage([unsupported]);
        });
    }
}

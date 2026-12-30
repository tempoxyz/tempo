//! ABI dispatch for the [`TIP20Factory`] precompile.

use crate::{Precompile, charge_input_cost, dispatch, mutate, tip20_factory::TIP20Factory, view};
use alloy::primitives::Address;
use evm2::precompiles::PrecompileResult;
use tempo_contracts::precompiles::ITIP20Factory;

impl Precompile for TIP20Factory {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        dispatch!(
            calldata,
            |call| match call {
                ITIP20Factory::ITIP20FactoryCalls {
                    createToken_0(call) => mutate(call, msg_sender, |sender, c| self.create_token(sender, c)),
                    #[schedule(since = T5)]
                    createToken_1(call) => mutate(call, msg_sender, |sender, c| self.create_token_with_logo(sender, c)),
                    #[schedule(since = T17)]
                    createToken_2(call) => mutate(call, msg_sender, |sender, c| self.create_token_with_decimals(sender, c)),
                    isTIP20(call) => view(call, |c| self.is_tip20(c.token)),
                    getTokenAddress(call) => view(call, |c| self.get_token_address(c)),
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PATH_USD_ADDRESS,
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{
            TIP20Setup, assert_full_coverage, check_selector_coverage, revert_bytes, with_storage,
        },
        tip20_factory::compute_tip20_address,
        tip403_registry::ALLOW_ALL_POLICY_ID,
    };
    use alloy::{
        primitives::B256,
        sol_types::{SolCall, SolError},
    };
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::{
        ITIP20Factory::ITIP20FactoryCalls, UnknownFunctionSelector, createTokenWithDecimalsCall,
        createTokenWithLogoCall,
    };

    #[test]
    fn tip20_factory_test_selector_coverage() {
        // Use T17 hardfork so T17-gated `createTokenWithDecimals` selector is active.
        with_storage(TempoHardfork::T17, || {
            let mut factory = TIP20Factory::new();

            let unsupported = check_selector_coverage(
                &mut factory,
                ITIP20FactoryCalls::SELECTORS,
                "ITIP20Factory",
                ITIP20FactoryCalls::name_by_selector,
            );

            assert_full_coverage([unsupported]);
        })
    }

    #[test]
    fn test_create_token_with_logo_gated_behind_t5() -> eyre::Result<()> {
        // Pre-T5: createTokenWithLogo should return unknown selector.
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T4);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Factory::new();

            let calldata = createTokenWithLogoCall {
                name: "Logo".to_string(),
                symbol: "LOGO".to_string(),
                currency: "USD".to_string(),
                quoteToken: Address::ZERO,
                admin: sender,
                salt: B256::ZERO,
                logoURI: String::new(),
            }
            .abi_encode();

            let result = factory.call(&calldata, sender);
            assert!(UnknownFunctionSelector::abi_decode(revert_bytes(&result)).is_ok());

            Ok(())
        })
    }

    #[test]
    fn create_token_with_decimals_is_unknown_before_t17() -> eyre::Result<()> {
        let admin = Address::random();
        let calldata = createTokenWithDecimalsCall {
            name: "Acme Corp".to_string(),
            symbol: "ACME".to_string(),
            currency: "ACME".to_string(),
            quoteToken: PATH_USD_ADDRESS,
            admin,
            salt: B256::ZERO,
            logoURI: String::new(),
            decimals: 18,
            transferPolicyId: ALLOW_ALL_POLICY_ID,
        }
        .abi_encode();

        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        StorageCtx::enter(&mut storage, || {
            TIP20Setup::path_usd(admin).apply()?;
            let result = TIP20Setup::factory()?.call(&calldata, admin);
            UnknownFunctionSelector::abi_decode(revert_bytes(&result))?;
            eyre::Ok(())
        })?;

        storage.set_spec(TempoHardfork::T17);
        StorageCtx::enter(&mut storage, || {
            let output = TIP20Factory::new().call(&calldata, admin)?;
            assert_eq!(
                createTokenWithDecimalsCall::abi_decode_returns(output.bytes())?,
                compute_tip20_address(admin, B256::ZERO).0
            );
            Ok(())
        })
    }
}

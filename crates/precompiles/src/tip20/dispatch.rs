//! ABI dispatch for the [`TIP20Token`] precompile.

use crate::{
    Precompile, charge_input_cost, dispatch, mutate,
    storage::ContractStorage,
    tip20::{CORPORATE_ACTION_ROLE, FORCED_TRANSFER_ROLE, FREEZE_ROLE, ITIP20, TIP20Token},
    view,
};
use alloy::primitives::Address;
use evm2::precompiles::PrecompileResult;
use tempo_contracts::precompiles::{IRolesAuth, TIP20Error};

impl Precompile for TIP20Token {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        // Ensure that the token is initialized (has bytecode)
        let initialized = match self.is_initialized() {
            Ok(v) => v,
            Err(_) if !self.storage.spec().is_t4() => false,
            Err(e) => return self.storage.error_result(e),
        };
        if !initialized {
            return self.storage.error_result(TIP20Error::uninitialized());
        }

        dispatch!(
            calldata,
            |call| match call {
                ITIP20::ITIP20Calls {
                    // Metadata functions
                    name(call) => view(call, |_| self.name()),
                    symbol(call) => view(call, |_| self.symbol()),
                    decimals(call) => view(call, |_| self.decimals()),
                    currency(call) => view(call, |_| self.currency()),
                    totalSupply(call) => view(call, |_| self.total_supply()),
                    supplyCap(call) => view(call, |_| self.supply_cap()),
                    transferPolicyId(call) => view(call, |_| self.transfer_policy_id()),
                    paused(call) => view(call, |_| self.paused()),
                    #[schedule(since = T5)]
                    logoURI(call) => view(call, |_| self.logo_uri()),

                    // View functions
                    balanceOf(call) => view(call, |c| self.balance_of(c)),
                    allowance(call) => view(call, |c| self.allowance(c)),
                    quoteToken(call) => view(call, |_| self.quote_token()),
                    nextQuoteToken(call) => view(call, |_| self.next_quote_token()),
                    PAUSE_ROLE(call) => view(call, |_| Ok(Self::pause_role())),
                    UNPAUSE_ROLE(call) => view(call, |_| Ok(Self::unpause_role())),
                    ISSUER_ROLE(call) => view(call, |_| Ok(Self::issuer_role())),
                    BURN_BLOCKED_ROLE(call) => view(call, |_| Ok(Self::burn_blocked_role())),
                    #[schedule(since = T12)]
                    BURN_AT_ROLE(call) => view(call, |_| Ok(Self::burn_at_role())),

                    // State changing functions
                    transferFrom(call) => mutate(call, msg_sender, |sender, c| self.transfer_from(sender, c)),
                    transfer(call) => mutate(call, msg_sender, |sender, c| self.transfer(sender, c)),
                    approve(call) => mutate(call, msg_sender, |sender, c| self.approve(sender, c)),
                    changeTransferPolicyId(call) => mutate(call, msg_sender, |sender, c| {
                        self.change_transfer_policy_id(sender, c)
                    }),
                    setSupplyCap(call) => mutate(call, msg_sender, |sender, c| self.set_supply_cap(sender, c)),
                    #[schedule(since = T5)]
                    setLogoURI(call) => mutate(call, msg_sender, |sender, c| self.set_logo_uri(sender, c)),
                    pause(call) => mutate(call, msg_sender, |sender, c| self.pause(sender, c)),
                    unpause(call) => mutate(call, msg_sender, |sender, c| self.unpause(sender, c)),
                    setNextQuoteToken(call) => mutate(call, msg_sender, |sender, c| self.set_next_quote_token(sender, c)),
                    completeQuoteTokenUpdate(call) => mutate(call, msg_sender, |sender, c| {
                        self.complete_quote_token_update(sender, c)
                    }),
                    mint(call) => mutate(call, msg_sender, |sender, c| self.mint(sender, c)),
                    mintWithMemo(call) => mutate(call, msg_sender, |sender, c| self.mint_with_memo(sender, c)),
                    burn(call) => mutate(call, msg_sender, |sender, c| self.burn(sender, c)),
                    burnWithMemo(call) => mutate(call, msg_sender, |sender, c| self.burn_with_memo(sender, c)),
                    burnBlocked(call) => mutate(call, msg_sender, |sender, c| {
                        self.burn_blocked(sender, c.from, c.amount, true)
                    }),
                    #[schedule(since = T12)]
                    burnAt(call) => mutate(call, msg_sender, |sender, c| self.burn_at(sender, c)),
                    transferWithMemo(call) => mutate(call, msg_sender, |sender, c| self.transfer_with_memo(sender, c)),
                    transferFromWithMemo(call) => mutate(call, msg_sender, |sender, c| {
                        self.transfer_from_with_memo(sender, c)
                    }),
                    distributeReward(call) => mutate(call, msg_sender, |sender, c| self.distribute_reward(sender, c)),
                    setRewardRecipient(call) => mutate(call, msg_sender, |sender, c| self.set_reward_recipient(sender, c)),
                    claimRewards(call) => mutate(call, msg_sender, |sender, _| self.claim_rewards(sender)),
                    globalRewardPerToken(call) => view(call, |_| self.get_global_reward_per_token()),
                    optedInSupply(call) => view(call, |_| self.get_opted_in_supply()),
                    userRewardInfo(call) => view(call, |c| self.get_user_reward_info(c.account).map(|info| info.into())),
                    getPendingRewards(call) => view(call, |c| self.get_pending_rewards(c.account)),

                    #[schedule(since = T2)]
                    permit(call) => mutate(call, msg_sender, |_, c| self.permit(c)),
                    #[schedule(since = T2)]
                    nonces(call) => view(call, |c| self.nonces(c)),
                    #[schedule(since = T2)]
                    DOMAIN_SEPARATOR(call) => view(call, |_| self.domain_separator()),

                    // TIP-1126 asset token extensions
                    #[schedule(since = T17)]
                    forcedTransfer(call) => mutate(call, msg_sender, |sender, c| self.forced_transfer(sender, c)),
                    #[schedule(since = T17)]
                    setFrozenTokens(call) => mutate(call, msg_sender, |sender, c| self.set_frozen_tokens(sender, c)),
                    #[schedule(since = T17)]
                    getFrozenTokens(call) => view(call, |c| self.get_frozen_tokens(c)),
                    #[schedule(since = T17)]
                    canSend(call) => view(call, |c| self.can_send(c)),
                    #[schedule(since = T17)]
                    canReceive(call) => view(call, |c| self.can_receive(c)),
                    #[schedule(since = T17)]
                    canTransfer(call) => view(call, |c| self.can_transfer(c)),
                    #[schedule(since = T17)]
                    uiMultiplier(call) => view(call, |_| self.ui_multiplier()),
                    #[schedule(since = T17)]
                    newUIMultiplier(call) => view(call, |_| self.new_ui_multiplier()),
                    #[schedule(since = T17)]
                    effectiveAt(call) => view(call, |_| self.effective_at()),
                    #[schedule(since = T17)]
                    toUIAmount(call) => view(call, |c| self.to_ui_amount(c.rawAmount)),
                    #[schedule(since = T17)]
                    fromUIAmount(call) => view(call, |c| self.from_ui_amount(c.uiAmount)),
                    #[schedule(since = T17)]
                    balanceOfUI(call) => view(call, |c| self.balance_of_ui(c)),
                    #[schedule(since = T17)]
                    totalSupplyUI(call) => view(call, |_| self.total_supply_ui()),
                    #[schedule(since = T17)]
                    setUIMultiplier(call) => mutate(call, msg_sender, |sender, c| self.set_ui_multiplier(sender, c)),
                    #[schedule(since = T17)]
                    cancelUIMultiplierUpdate(call) => mutate(call, msg_sender, |sender, _| {
                        self.cancel_ui_multiplier_update(sender)
                    }),
                    #[schedule(since = T17)]
                    setName(call) => mutate(call, msg_sender, |sender, c| self.set_name(sender, c)),
                    #[schedule(since = T17)]
                    setSymbol(call) => mutate(call, msg_sender, |sender, c| self.set_symbol(sender, c)),
                    #[schedule(since = T17)]
                    contractURI(call) => view(call, |_| self.contract_uri()),
                    #[schedule(since = T17)]
                    setContractURI(call) => mutate(call, msg_sender, |sender, c| self.set_contract_uri(sender, c)),
                    #[schedule(since = T17)]
                    extraMetadata(call) => view(call, |c| self.extra_metadata(c)),
                    #[schedule(since = T17)]
                    setExtraMetadata(call) => mutate(call, msg_sender, |sender, c| self.set_extra_metadata(sender, c)),
                    #[schedule(since = T17)]
                    supportsInterface(call) => view(call, |c| Ok(Self::supports_interface(c))),
                    #[schedule(since = T17)]
                    FREEZE_ROLE(call) => view(call, |_| Ok(FREEZE_ROLE)),
                    #[schedule(since = T17)]
                    FORCED_TRANSFER_ROLE(call) => view(call, |_| Ok(FORCED_TRANSFER_ROLE)),
                    #[schedule(since = T17)]
                    CORPORATE_ACTION_ROLE(call) => view(call, |_| Ok(CORPORATE_ACTION_ROLE))
                }

                IRolesAuth::IRolesAuthCalls {
                    // RolesAuth functions
                    hasRole(call) => view(call, |c| self.has_role(c)),
                    getRoleAdmin(call) => view(call, |c| self.get_role_admin(c)),
                    grantRole(call) => mutate(call, msg_sender, |sender, c| self.grant_role(sender, c)),
                    revokeRole(call) => mutate(call, msg_sender, |sender, c| self.revoke_role(sender, c)),
                    renounceRole(call) => mutate(call, msg_sender, |sender, c| self.renounce_role(sender, c)),
                    setRoleAdmin(call) => mutate(call, msg_sender, |sender, c| self.set_role_admin(sender, c))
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
        test_util::{
            TIP20Setup, TIP403Setup, assert_full_coverage, check_selector_coverage, revert_bytes,
            setup_storage, with_storage,
        },
        tip20::{ISSUER_ROLE, PAUSE_ROLE, UNPAUSE_ROLE},
        tip403_registry::ALLOW_ALL_POLICY_ID,
    };
    use alloy::{
        primitives::{B256, Bytes, U256, address, fixed_bytes},
        sol_types::{SolCall, SolError, SolInterface, SolValue},
    };
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::{
        IRolesAuth::{self, IRolesAuthCalls},
        ITIP20::ITIP20Calls,
        RolesAuthError, TIP20Error, UnknownFunctionSelector,
    };
    use tempo_primitives::test_utils::actors;

    #[test]
    fn test_function_selector_dispatch() -> eyre::Result<()> {
        let (_, sender) = setup_storage();

        // T1: invalid selector returns reverted output
        with_storage(TempoHardfork::T1, || -> eyre::Result<()> {
            let mut token = TIP20Setup::create("Test", "TST", sender).apply()?;

            let result = token.call(&Bytes::from([0x12, 0x34, 0x56, 0x78]), sender);
            assert!(matches!(result, Err(evm2::PrecompileError::Revert(_))));

            // T1: insufficient calldata also returns reverted output
            let result = token.call(&Bytes::from([0x12, 0x34]), sender);
            assert!(matches!(result, Err(evm2::PrecompileError::Revert(_))));

            Ok(())
        })?;

        // Pre-T1 (T0): insufficient calldata returns halt
        with_storage(TempoHardfork::T0, || {
            let mut token = TIP20Setup::create("Test", "TST", sender).apply()?;

            let result = token.call(&Bytes::from([0x12, 0x34]), sender);
            assert!(matches!(result, Err(evm2::PrecompileError::Halt(_))));

            Ok(())
        })
    }

    #[test]
    fn test_balance_of_calldata_handling() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let sender = Address::random();
        let account = Address::random();
        let test_balance = U256::from(1000);

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(account, test_balance)
                .apply()?;

            let balance_of_call = ITIP20::balanceOfCall { account };
            let calldata = balance_of_call.abi_encode();

            let result = token.call(&calldata, sender)?;

            let decoded = U256::abi_decode(result.bytes())?;
            assert_eq!(decoded, test_balance);

            Ok(())
        })
    }

    #[test]
    fn test_mint_updates_storage() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let recipient = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .apply()?;

            let initial_balance = token.balance_of(ITIP20::balanceOfCall { account: recipient })?;
            assert_eq!(initial_balance, U256::ZERO);

            let mint_amount = U256::random().min(U256::from(u128::MAX)) % token.supply_cap()?;
            let mint_call = ITIP20::mintCall {
                to: recipient,
                amount: mint_amount,
            };
            let calldata = mint_call.abi_encode();

            token.call(&calldata, admin)?;

            let final_balance = token.balance_of(ITIP20::balanceOfCall { account: recipient })?;
            assert_eq!(final_balance, mint_amount);

            Ok(())
        })
    }

    #[test]
    fn test_transfer_updates_balances() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let sender = Address::random();
        let recipient = Address::random();
        let transfer_amount = U256::from(300);
        let initial_sender_balance = U256::from(1000);

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(sender, initial_sender_balance)
                .apply()?;

            assert_eq!(
                token.balance_of(ITIP20::balanceOfCall { account: sender })?,
                initial_sender_balance
            );
            assert_eq!(
                token.balance_of(ITIP20::balanceOfCall { account: recipient })?,
                U256::ZERO
            );

            let transfer_call = ITIP20::transferCall {
                to: recipient,
                amount: transfer_amount,
            };
            let calldata = transfer_call.abi_encode();
            let result = token.call(&calldata, sender)?;

            let success = bool::abi_decode(result.bytes())?;
            assert!(success);

            let final_sender_balance =
                token.balance_of(ITIP20::balanceOfCall { account: sender })?;
            let final_recipient_balance =
                token.balance_of(ITIP20::balanceOfCall { account: recipient })?;

            assert_eq!(
                final_sender_balance,
                initial_sender_balance - transfer_amount
            );
            assert_eq!(final_recipient_balance, transfer_amount);

            Ok(())
        })
    }

    #[test]
    fn test_approve_and_transfer_from() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let owner = Address::random();
        let spender = Address::random();
        let recipient = Address::random();
        let approve_amount = U256::from(500);
        let transfer_amount = U256::from(300);
        let initial_owner_balance = U256::from(1000);

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(owner, initial_owner_balance)
                .apply()?;

            let approve_call = ITIP20::approveCall {
                spender,
                amount: approve_amount,
            };
            let calldata = approve_call.abi_encode();
            let result = token.call(&calldata, owner)?;
            let success = bool::abi_decode(result.bytes())?;
            assert!(success);

            let allowance = token.allowance(ITIP20::allowanceCall { owner, spender })?;
            assert_eq!(allowance, approve_amount);

            let transfer_from_call = ITIP20::transferFromCall {
                from: owner,
                to: recipient,
                amount: transfer_amount,
            };
            let calldata = transfer_from_call.abi_encode();
            let result = token.call(&calldata, spender)?;
            let success = bool::abi_decode(result.bytes())?;
            assert!(success);

            // Verify balances
            assert_eq!(
                token.balance_of(ITIP20::balanceOfCall { account: owner })?,
                initial_owner_balance - transfer_amount
            );
            assert_eq!(
                token.balance_of(ITIP20::balanceOfCall { account: recipient })?,
                transfer_amount
            );

            // Verify allowance was reduced
            let remaining_allowance = token.allowance(ITIP20::allowanceCall { owner, spender })?;
            assert_eq!(remaining_allowance, approve_amount - transfer_amount);

            Ok(())
        })
    }

    #[test]
    fn test_pause_and_unpause() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let pauser = Address::random();
        let unpauser = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_role(pauser, PAUSE_ROLE)
                .with_role(unpauser, UNPAUSE_ROLE)
                .apply()?;
            assert!(!token.paused()?);

            // Pause the token
            let pause_call = ITIP20::pauseCall {};
            let calldata = pause_call.abi_encode();
            token.call(&calldata, pauser)?;
            assert!(token.paused()?);

            // Unpause the token
            let unpause_call = ITIP20::unpauseCall {};
            let calldata = unpause_call.abi_encode();
            token.call(&calldata, unpauser)?;
            assert!(!token.paused()?);

            Ok(())
        })
    }

    #[test]
    fn test_burn_functionality() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let burner = Address::random();
        let initial_balance = U256::from(1000);
        let burn_amount = U256::from(300);

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(burner, ISSUER_ROLE)
                .with_mint(burner, initial_balance)
                .apply()?;

            // Check initial state
            assert_eq!(
                token.balance_of(ITIP20::balanceOfCall { account: burner })?,
                initial_balance
            );
            assert_eq!(token.total_supply()?, initial_balance);

            // Burn tokens
            let burn_call = ITIP20::burnCall {
                amount: burn_amount,
            };
            let calldata = burn_call.abi_encode();
            token.call(&calldata, burner)?;
            assert_eq!(
                token.balance_of(ITIP20::balanceOfCall { account: burner })?,
                initial_balance - burn_amount
            );
            assert_eq!(token.total_supply()?, initial_balance - burn_amount);

            Ok(())
        })
    }

    #[test]
    fn test_metadata_functions() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let caller = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test Token", "TEST", admin).apply()?;

            // Test name()
            let name_call = ITIP20::nameCall {};
            let calldata = name_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            // HashMapStorageProvider does not do gas accounting, so we expect 0 here.
            let name = String::abi_decode(result.bytes())?;
            assert_eq!(name, "Test Token");

            // Test symbol()
            let symbol_call = ITIP20::symbolCall {};
            let calldata = symbol_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            let symbol = String::abi_decode(result.bytes())?;
            assert_eq!(symbol, "TEST");

            // Test decimals()
            let decimals_call = ITIP20::decimalsCall {};
            let calldata = decimals_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            let decimals = ITIP20::decimalsCall::abi_decode_returns(result.bytes())?;
            assert_eq!(decimals, 6);

            // Test currency()
            let currency_call = ITIP20::currencyCall {};
            let calldata = currency_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            let currency = String::abi_decode(result.bytes())?;
            assert_eq!(currency, "USD");

            // Test totalSupply()
            let total_supply_call = ITIP20::totalSupplyCall {};
            let calldata = total_supply_call.abi_encode();
            let result = token.call(&calldata, caller)?;
            // HashMapStorageProvider does not do gas accounting, so we expect 0 here.
            let total_supply = U256::abi_decode(result.bytes())?;
            assert_eq!(total_supply, U256::ZERO);

            Ok(())
        })
    }

    #[test]
    fn test_supply_cap_enforcement() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let recipient = Address::random();
        let supply_cap = U256::from(1000);
        let mint_amount = U256::from(1001);

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .apply()?;

            let set_cap_call = ITIP20::setSupplyCapCall {
                newSupplyCap: supply_cap,
            };
            let calldata = set_cap_call.abi_encode();
            token.call(&calldata, admin)?;

            let mint_call = ITIP20::mintCall {
                to: recipient,
                amount: mint_amount,
            };
            let calldata = mint_call.abi_encode();
            let output = token.call(&calldata, admin);
            let expected: Bytes = TIP20Error::supply_cap_exceeded().selector().into();
            assert_eq!(revert_bytes(&output), expected.as_ref());

            Ok(())
        })
    }

    #[test]
    fn test_role_based_access_control() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let user1 = Address::random();
        let user2 = Address::random();
        let unauthorized = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(user1, ISSUER_ROLE)
                .apply()?;

            let has_role_call = IRolesAuth::hasRoleCall {
                role: ISSUER_ROLE,
                account: user1,
            };
            let calldata = has_role_call.abi_encode();
            let result = token.call(&calldata, admin)?;
            let has_role = bool::abi_decode(result.bytes())?;
            assert!(has_role);

            let has_role_call = IRolesAuth::hasRoleCall {
                role: ISSUER_ROLE,
                account: user2,
            };
            let calldata = has_role_call.abi_encode();
            let result = token.call(&calldata, admin)?;
            let has_role = bool::abi_decode(result.bytes())?;
            assert!(!has_role);

            let mint_call = ITIP20::mintCall {
                to: user2,
                amount: U256::from(100),
            };
            let calldata = mint_call.abi_encode();
            let output = token.call(&Bytes::from(calldata.clone()), unauthorized);
            let expected: Bytes = RolesAuthError::unauthorized().selector().into();
            assert_eq!(revert_bytes(&output), expected.as_ref());

            token.call(&calldata, user1)?;

            Ok(())
        })
    }

    #[test]
    fn test_transfer_with_memo() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let sender = Address::random();
        let recipient = Address::random();
        let transfer_amount = U256::from(100);
        let initial_balance = U256::from(500);

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(sender, initial_balance)
                .apply()?;

            let memo = B256::repeat_byte(1u8);
            let transfer_call = ITIP20::transferWithMemoCall {
                to: recipient,
                amount: transfer_amount,
                memo,
            };
            let calldata = transfer_call.abi_encode();
            token.call(&calldata, sender)?;
            assert_eq!(
                token.balance_of(ITIP20::balanceOfCall { account: sender })?,
                initial_balance - transfer_amount
            );
            assert_eq!(
                token.balance_of(ITIP20::balanceOfCall { account: recipient })?,
                transfer_amount
            );

            Ok(())
        })
    }

    #[test]
    fn test_change_transfer_policy_id() -> eyre::Result<()> {
        let (mut storage, admin) = setup_storage();
        let non_admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin).apply()?;

            let new_policy_id = TIP403Setup::whitelist(admin).apply()?;

            let change_policy_call = ITIP20::changeTransferPolicyIdCall {
                newPolicyId: new_policy_id,
            };
            let calldata = change_policy_call.abi_encode();
            token.call(&calldata, admin)?;
            assert_eq!(token.transfer_policy_id()?, new_policy_id);

            // Create another valid policy for the unauthorized test
            let another_policy_id = TIP403Setup::blacklist(admin).apply()?;

            let change_policy_call = ITIP20::changeTransferPolicyIdCall {
                newPolicyId: another_policy_id,
            };
            let calldata = change_policy_call.abi_encode();
            let output = token.call(&calldata, non_admin);
            let expected: Bytes = RolesAuthError::unauthorized().selector().into();
            assert_eq!(revert_bytes(&output), expected.as_ref());

            Ok(())
        })
    }

    #[test]
    fn test_call_uninitialized_token_reverts() -> eyre::Result<()> {
        let (mut storage, _) = setup_storage();
        let caller = Address::random();

        StorageCtx::enter(&mut storage, || {
            let uninitialized_addr = address!("20C0000000000000000000000000000000000999");
            let mut token = TIP20Token::from_address(uninitialized_addr)?;

            let calldata = ITIP20::approveCall {
                spender: Address::random(),
                amount: U256::random(),
            }
            .abi_encode();
            let result = token.call(&calldata, caller);

            let expected: Bytes = TIP20Error::uninitialized().selector().into();
            assert_eq!(revert_bytes(&result), expected.as_ref());

            Ok(())
        })
    }

    #[test]
    fn tip20_test_selector_coverage() -> eyre::Result<()> {
        // Use T17 so the TIP-1006 and TIP-1126 selectors are active too.
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin).apply()?;

            let itip20_unsupported =
                check_selector_coverage(&mut token, ITIP20Calls::SELECTORS, "ITIP20", |s| {
                    ITIP20Calls::name_by_selector(s)
                });

            let roles_unsupported = check_selector_coverage(
                &mut token,
                IRolesAuthCalls::SELECTORS,
                "IRolesAuth",
                IRolesAuthCalls::name_by_selector,
            );

            assert_full_coverage([itip20_unsupported, roles_unsupported]);
            Ok(())
        })
    }

    #[test]
    fn test_logo_uri_selectors_gated_behind_t5() -> eyre::Result<()> {
        // Pre-T5: logoURI/setLogoURI should return unknown selector.
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T4);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin).apply()?;

            // logoURI selector is gated
            let logo_uri_calldata = ITIP20::logoURICall {}.abi_encode();
            let result = token.call(&logo_uri_calldata, admin);
            assert!(UnknownFunctionSelector::abi_decode(revert_bytes(&result)).is_ok());

            // setLogoURI selector is gated
            let set_logo_uri_calldata = ITIP20::setLogoURICall {
                newLogoURI: "https://example.com/icon.svg".to_string(),
            }
            .abi_encode();
            let result = token.call(&set_logo_uri_calldata, admin);
            assert!(UnknownFunctionSelector::abi_decode(revert_bytes(&result)).is_ok());

            Ok(())
        })
    }

    #[test]
    fn test_logo_uri_pre_t5_deploy_post_t5_read_returns_empty() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T4);
        let admin = Address::random();
        let token_address = StorageCtx::enter(&mut storage, || -> eyre::Result<Address> {
            let token = TIP20Setup::create("Test", "TST", admin).apply()?;
            Ok(token.address())
        })?;

        // Activate T5; the token deployed under T4 is now read under T5.
        storage.set_spec(TempoHardfork::T5);

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Token::from_address(token_address)?;

            // Direct accessor: empty by default for pre-T5-deployed tokens.
            assert_eq!(token.logo_uri()?, "");

            // ABI-level: the previously-gated selector now dispatches and returns "".
            let calldata = ITIP20::logoURICall {}.abi_encode();
            let result = token.call(&calldata, admin)?;
            let decoded = ITIP20::logoURICall::abi_decode_returns(result.bytes())?;
            assert_eq!(decoded, "");

            Ok(())
        })
    }

    #[test]
    fn test_permit_selectors_gated_behind_t2() -> eyre::Result<()> {
        // Pre-T2: permit/nonces/DOMAIN_SEPARATOR should return unknown selector
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin).apply()?;

            // Test permit selector is gated
            let permit_calldata = ITIP20::permitCall {
                owner: Address::random(),
                spender: Address::random(),
                value: U256::ZERO,
                deadline: U256::MAX,
                v: 27,
                r: alloy::primitives::B256::ZERO,
                s: alloy::primitives::B256::ZERO,
            }
            .abi_encode();
            let result = token.call(&permit_calldata, admin);
            assert!(UnknownFunctionSelector::abi_decode(revert_bytes(&result)).is_ok());

            // Test nonces selector is gated
            let nonces_calldata = ITIP20::noncesCall {
                owner: Address::random(),
            }
            .abi_encode();
            let result = token.call(&nonces_calldata, admin);
            assert!(UnknownFunctionSelector::abi_decode(revert_bytes(&result)).is_ok());

            // Test DOMAIN_SEPARATOR selector is gated
            let ds_calldata = ITIP20::DOMAIN_SEPARATORCall {}.abi_encode();
            let result = token.call(&ds_calldata, admin);
            assert!(UnknownFunctionSelector::abi_decode(revert_bytes(&result)).is_ok());

            Ok(())
        })
    }

    /// T17 adds exactly the functions of TIP-1126. Before it, they are unknown whatever their
    /// arguments look like.
    #[test]
    fn tip1126_functions_are_unknown_before_t17() -> eyre::Result<()> {
        with_storage(TempoHardfork::T16, || {
            let mut token = TIP20Setup::create("Test", "TST", Address::random()).apply()?;
            let mut unknown: Vec<_> = check_selector_coverage(
                &mut token,
                ITIP20Calls::SELECTORS,
                "ITIP20",
                ITIP20Calls::name_by_selector,
            )
            .into_iter()
            .map(|(_, name)| name)
            .collect();
            unknown.sort_unstable();
            assert_eq!(
                unknown,
                [
                    "CORPORATE_ACTION_ROLE",
                    "FORCED_TRANSFER_ROLE",
                    "FREEZE_ROLE",
                    "balanceOfUI",
                    "canReceive",
                    "canSend",
                    "canTransfer",
                    "cancelUIMultiplierUpdate",
                    "contractURI",
                    "effectiveAt",
                    "extraMetadata",
                    "forcedTransfer",
                    "fromUIAmount",
                    "getFrozenTokens",
                    "newUIMultiplier",
                    "setContractURI",
                    "setExtraMetadata",
                    "setFrozenTokens",
                    "setName",
                    "setSymbol",
                    "setUIMultiplier",
                    "supportsInterface",
                    "toUIAmount",
                    "totalSupplyUI",
                    "uiMultiplier",
                ]
            );
            Ok(())
        })
    }

    /// Calls the token through its ABI and returns the decoded answer.
    fn send<C: SolCall>(
        token: &mut TIP20Token,
        sender: Address,
        call: C,
    ) -> eyre::Result<C::Return> {
        let output = token.call(&call.abi_encode(), sender)?;
        Ok(C::abi_decode_returns(output.bytes())?)
    }

    /// Every function of TIP-1126 reaches its own handler, with the caller where a role is needed.
    #[test]
    fn tip1126_functions_answer_through_the_abi() -> eyre::Result<()> {
        let [admin, freezer, seizer, issuer, holder, recipient] = actors();
        with_storage(TempoHardfork::T17, || {
            StorageCtx.set_timestamp(U256::from(1000));
            let only = |account| {
                TIP403Setup::whitelist(admin)
                    .with_members([account])
                    .apply()
            };
            let policy =
                TIP403Setup::compound(only(holder)?, only(recipient)?, ALLOW_ALL_POLICY_ID);
            let token = &mut TIP20Setup::create("Test", "TST", admin)
                .with_role(freezer, FREEZE_ROLE)
                .with_role(seizer, FORCED_TRANSFER_ROLE)
                .with_role(issuer, CORPORATE_ACTION_ROLE)
                .with_mint(holder, U256::from(100))
                .with_transfer_policy(policy)
                .apply()?;
            let units = |amount: u64| U256::from(amount);
            let times = |n: u64| U256::from(n) * U256::from(10).pow(U256::from(18));

            assert!(send(
                token,
                freezer,
                ITIP20::setFrozenTokensCall {
                    account: holder,
                    amount: units(40)
                }
            )?);
            assert!(send(
                token,
                seizer,
                ITIP20::forcedTransferCall {
                    from: holder,
                    to: recipient,
                    amount: units(10)
                }
            )?);
            assert_eq!(
                send(
                    token,
                    holder,
                    ITIP20::getFrozenTokensCall { account: holder }
                )?,
                units(40)
            );
            assert_eq!(
                send(token, holder, ITIP20::balanceOfCall { account: holder })?,
                units(90)
            );

            assert!(send(
                token,
                holder,
                ITIP20::canSendCall { account: holder }
            )?);
            assert!(!send(
                token,
                holder,
                ITIP20::canSendCall { account: recipient }
            )?);
            assert!(!send(
                token,
                holder,
                ITIP20::canReceiveCall { account: holder }
            )?);
            assert!(send(
                token,
                holder,
                ITIP20::canReceiveCall { account: recipient }
            )?);
            let transfer = |amount| ITIP20::canTransferCall {
                from: holder,
                to: recipient,
                amount,
            };
            assert!(send(token, holder, transfer(units(50)))?);
            assert!(!send(token, holder, transfer(units(51)))?);

            let update = |multiplier, at| ITIP20::setUIMultiplierCall {
                newMultiplier: multiplier,
                effectiveAtTimestamp: at,
            };
            send(token, issuer, update(times(3), units(1001)))?;
            assert_eq!(send(token, holder, ITIP20::uiMultiplierCall {})?, times(1));
            assert_eq!(
                send(token, holder, ITIP20::newUIMultiplierCall {})?,
                times(3)
            );
            assert_eq!(
                send(token, holder, ITIP20::effectiveAtCall {})?,
                units(1001)
            );
            StorageCtx.set_timestamp(U256::from(1001));
            assert_eq!(
                send(
                    token,
                    holder,
                    ITIP20::toUIAmountCall {
                        rawAmount: units(5)
                    }
                )?,
                units(15)
            );
            assert_eq!(
                send(
                    token,
                    holder,
                    ITIP20::fromUIAmountCall { uiAmount: units(6) }
                )?,
                units(2)
            );
            assert_eq!(
                send(token, holder, ITIP20::balanceOfUICall { account: holder })?,
                units(270)
            );
            assert_eq!(
                send(token, holder, ITIP20::totalSupplyUICall {})?,
                units(300)
            );
            send(token, issuer, update(times(4), units(1002)))?;
            send(token, issuer, ITIP20::cancelUIMultiplierUpdateCall {})?;
            assert_eq!(send(token, holder, ITIP20::effectiveAtCall {})?, U256::ZERO);

            send(
                token,
                admin,
                ITIP20::setNameCall {
                    newName: "Acme Corp".into(),
                },
            )?;
            send(
                token,
                admin,
                ITIP20::setSymbolCall {
                    newSymbol: "ACME".into(),
                },
            )?;
            send(
                token,
                admin,
                ITIP20::setContractURICall {
                    newContractURI: "https://acme.example".into(),
                },
            )?;
            send(
                token,
                admin,
                ITIP20::setExtraMetadataCall {
                    key: "isin".into(),
                    newValue: "US0378331005".into(),
                },
            )?;
            assert_eq!(send(token, holder, ITIP20::nameCall {})?, "Acme Corp");
            assert_eq!(send(token, holder, ITIP20::symbolCall {})?, "ACME");
            assert_eq!(
                send(token, holder, ITIP20::contractURICall {})?,
                "https://acme.example"
            );
            assert_eq!(
                send(
                    token,
                    holder,
                    ITIP20::extraMetadataCall { key: "isin".into() }
                )?,
                "US0378331005"
            );

            assert!(send(
                token,
                holder,
                ITIP20::supportsInterfaceCall {
                    interfaceId: fixed_bytes!("3edbb4c4")
                }
            )?);
            assert!(!send(
                token,
                holder,
                ITIP20::supportsInterfaceCall {
                    interfaceId: fixed_bytes!("ffffffff")
                }
            )?);
            assert_eq!(
                send(token, holder, ITIP20::FREEZE_ROLECall {})?,
                FREEZE_ROLE
            );
            assert_eq!(
                send(token, holder, ITIP20::FORCED_TRANSFER_ROLECall {})?,
                FORCED_TRANSFER_ROLE
            );
            assert_eq!(
                send(token, holder, ITIP20::CORPORATE_ACTION_ROLECall {})?,
                CORPORATE_ACTION_ROLE
            );
            Ok(())
        })
    }
}

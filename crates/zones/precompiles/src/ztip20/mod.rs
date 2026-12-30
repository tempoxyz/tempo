//! Zone pre-execution rules for the upstream Tempo TIP20 precompile.
//!
//! `TIP20Token` remains the source of truth for token and TIP403 policy behavior, except that
//! inbounds blocked by a TIP-1028 receive policy revert on zones instead of diverting funds to
//! `ReceivePolicyGuard`. Before forwarding a call to Tempo, `TIP20Rules` applies only
//! zone-specific checks: privacy-gated reads, fixed gas for selected selectors, blocked
//! system/admin entry points, and, for zone-internal transfers, ZoneIdentity enforcement and org rules.
//!
//! Accepted calldata and callers are forwarded unchanged to Tempo. Ordinary token state remains
//! Zone-local while the EVM context's database adapter exposes selected policy values and, from
//! T15, the token's pause flag from the finalized Tempo L1 state. From T17 (TIP-1126) it also exposes
//! the token's metadata, and `TIP20Rules` answers the few views that the forwarded token would get
//! wrong.

use alloc::{string::String, vec::Vec};

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, SolError, SolInterface, SolValue};
use evm2::precompiles::PrecompileResult;
pub use tempo_contracts::zones::InsufficientBalance;
use tempo_contracts::zones::{
    Unauthorized, ZoneDepositAddress, ZoneIdentityError, ZoneIssuerActionsError,
};
use tempo_precompiles::{
    charge_input_cost,
    dispatch::abi_decoder_config_for_spec,
    error::Result,
    storage::{ContractStorage, Slot, StorageKey},
    tip20::{IRolesAuth, ITIP20, TIP20Token, tip20_slots},
    zone_issuer_actions::ZoneIssuerActions,
};

use crate::{
    L1State, L1StorageReader,
    execution::{CallCheck, CallRules},
    privacy::check_caller,
    storage::StorageCtx,
    zone_identity::{TransferKind, ZoneIdentity},
};

/// Fixed gas charged for TIP20 transfer and approval selectors on the zone.
///
/// A constant charge hides storage-dependent execution costs that could reveal whether a recipient
/// has previously received tokens. This intentionally replaces upstream variable gas pricing.
pub const TIP20_FIXED_TRANSFER_GAS: u64 = 100_000;

pub(crate) const TIP20_FIXED_GAS_SELECTORS: &[[u8; 4]] = &[
    ITIP20::transferCall::SELECTOR,
    ITIP20::transferFromCall::SELECTOR,
    ITIP20::transferWithMemoCall::SELECTOR,
    ITIP20::transferFromWithMemoCall::SELECTOR,
    ITIP20::approveCall::SELECTOR,
    ITIP20::permitCall::SELECTOR,
];

/// Token slots that a zone reads from Tempo from T17 (TIP-1126), so that what an issuer changes
/// there applies in the zone too. The zone must never persist a change to them.
pub const MIRRORED_METADATA_SLOTS: [U256; 6] = [
    tip20_slots::NAME,
    tip20_slots::SYMBOL,
    tip20_slots::DECIMALS,
    tip20_slots::UI_MULTIPLIER,
    tip20_slots::NEW_UI_MULTIPLIER,
    tip20_slots::EFFECTIVE_AT,
];

/// Zone-specific rules applied before forwarding to upstream `TIP20Token`.
#[derive(Clone)]
pub(crate) struct TIP20Rules<P> {
    /// Finalized Tempo state, used to read the portal's transfer opt-in.
    pub(crate) l1: L1State<P>,
    /// The token the call is made to.
    pub(crate) token: Address,
}

impl<P: L1StorageReader> TIP20Rules<P> {
    /// Admits a transfer of `from`'s funds to `to`; `spent` is `(spender, amount)` for `transferFrom`.
    ///
    /// Requires T15 and the portal's ZoneIdentity enforcement. A TIP-1094 zone deposit address is an invalid
    /// recipient on a zone: upstream TIP-20 routes it to a Tempo portal, which does not exist here,
    /// and the address has no owner who could spend a literal balance. Then a ZoneIdentity edge
    /// from `from` to `to` is required. Upstream TIP-20 then reverts, rather than diverts, a
    /// transfer the recipient's receive policy blocks on a zone.
    /// For `transferFrom` the edge is checked only when the spender's allowance covers a nonzero
    /// amount, so a spender without one can't learn `from`'s edges; TIP-20 rejects the rest.
    ///
    /// From T17, a token that its issuer cancelled in this zone is refused before all of this, so
    /// that a holder learns why it can't be moved.
    fn admit_transfer(
        &self,
        from: Address,
        to: Address,
        spent: Option<(Address, U256)>,
    ) -> Result<CallCheck> {
        if StorageCtx::default().spec().is_t17()
            && ZoneIssuerActions::new().is_asset_cancelled(self.token)?
        {
            return Ok(CallCheck::Revert(
                ZoneIssuerActionsError::asset_cancelled()
                    .abi_encode()
                    .into(),
            ));
        }
        // Before T15, and on a zone that doesn't enforce ZoneIdentity, private asset movement is
        // limited to the protocol-managed inbox and outbox paths. `enforced` is false before T15.
        if !ZoneIdentity::enforced(&self.l1)? {
            return Ok(CallCheck::Revert(Unauthorized {}.abi_encode().into()));
        }
        if ZoneDepositAddress::is_reserved(&to) {
            return Ok(CallCheck::Revert(
                ITIP20::InvalidRecipient {}.abi_encode().into(),
            ));
        }
        if let Some((spender, amount)) = spent {
            let allowance = TIP20Token::from_address_unchecked(self.token).allowance(
                ITIP20::allowanceCall {
                    owner: from,
                    spender,
                },
            )?;
            if amount.is_zero() || allowance < amount {
                return Ok(CallCheck::Continue);
            }
        }
        if ZoneIdentity::new().allows(self.token, from, to, TransferKind::InZone)? {
            return Ok(CallCheck::Continue);
        }
        Ok(CallCheck::Revert(
            ZoneIdentityError::org_policy_forbids(self.token, from, to)
                .abi_encode()
                .into(),
        ))
    }

    /// +T17 (TIP-1126): Answers an admitted view that the token would get wrong from its state in the
    /// zone. Returns `None` for every other call, which goes on to the token.
    pub(crate) fn answer(&self, data: &[u8]) -> Option<PrecompileResult> {
        let mut storage = StorageCtx::default();
        if !storage.spec().is_t17() {
            return None;
        }

        let config = abi_decoder_config_for_spec(storage.spec());
        let call = ITIP20::ITIP20Calls::abi_decode_with_config(data, config).ok()?;
        match self.view(call) {
            Ok(answer) => {
                let answer = answer?;
                Some(
                    charge_input_cost(&mut storage, data)
                        .unwrap_or_else(|| Ok(storage.success_output(answer.into()))),
                )
            }
            Err(error) => Some(storage.error_result(error)),
        }
    }

    /// Returns the ABI-encoded answer to `call`, if it is not the token's to give.
    fn view(&self, call: ITIP20::ITIP20Calls) -> Result<Option<Vec<u8>>> {
        // The token itself reports that the zone does not have it.
        let initialized = || TIP20Token::from_address_unchecked(self.token).is_initialized();
        // Texts can be longer than their slot, so the database adapter can't mirror them.
        let on_tempo = |slot| {
            let text = self.l1.read_l1(&Slot::<String>::new(slot, self.token))?;
            Ok(Some(text.abi_encode()))
        };
        match call {
            // The token keeps the balances of a cancelled asset: what they earned is paid later.
            ITIP20::ITIP20Calls::balanceOf(_) | ITIP20::ITIP20Calls::balanceOfUI(_) => {
                Ok(ZoneIssuerActions::new()
                    .is_asset_cancelled(self.token)?
                    .then(|| U256::ZERO.abi_encode()))
            }
            ITIP20::ITIP20Calls::canTransfer(call) if initialized()? => {
                let check = self.admit_transfer(call.from, call.to, None)?;
                Ok(matches!(check, CallCheck::Revert(_)).then(|| false.abi_encode()))
            }
            ITIP20::ITIP20Calls::logoURI(_) if initialized()? => on_tempo(tip20_slots::LOGO_URI),
            ITIP20::ITIP20Calls::contractURI(_) if initialized()? => {
                on_tempo(tip20_slots::CONTRACT_URI)
            }
            ITIP20::ITIP20Calls::extraMetadata(call) if initialized()? => {
                on_tempo(call.key.mapping_slot(tip20_slots::EXTRA_METADATA))
            }
            _ => Ok(None),
        }
    }
}

impl<P: L1StorageReader> CallRules for TIP20Rules<P> {
    fn fixed_gas(&self, selector: Option<[u8; 4]>) -> Option<u64> {
        selector
            .is_some_and(|selector| TIP20_FIXED_GAS_SELECTORS.contains(&selector))
            .then_some(TIP20_FIXED_TRANSFER_GAS)
    }

    /// Apply zone privacy and selector restrictions before upstream execution.
    fn admit(&self, data: &[u8], caller: Address) -> CallCheck {
        let config = abi_decoder_config_for_spec(StorageCtx::default().spec());
        if let Ok(call) = ITIP20::ITIP20Calls::abi_decode_with_config(data, config) {
            return match call {
                ITIP20::ITIP20Calls::balanceOf(call) => {
                    check_caller(caller, &[call.account])
                }
                ITIP20::ITIP20Calls::allowance(call) => {
                    check_caller(caller, &[call.owner, call.spender])
                }
                ITIP20::ITIP20Calls::nonces(call) => {
                    check_caller(caller, &[call.owner])
                }
                ITIP20::ITIP20Calls::transfer(ITIP20::transferCall { to, .. })
                | ITIP20::ITIP20Calls::transferWithMemo(ITIP20::transferWithMemoCall {
                    to,
                    ..
                }) => self.admit_transfer(caller, to, None).unwrap_or_else(CallCheck::Error),
                // Checked from the owner whose funds move, once the spender may move them.
                ITIP20::ITIP20Calls::transferFrom(ITIP20::transferFromCall {
                    from,
                    to,
                    amount,
                })
                | ITIP20::ITIP20Calls::transferFromWithMemo(ITIP20::transferFromWithMemoCall {
                    from,
                    to,
                    amount,
                    ..
                }) => self
                    .admit_transfer(from, to, Some((caller, amount)))
                    .unwrap_or_else(CallCheck::Error),
                // Inbox/outbox call TIP20 internally; public mint/burn entry points stay disabled.
                ITIP20::ITIP20Calls::mint(_)
                | ITIP20::ITIP20Calls::mintWithMemo(_)
                | ITIP20::ITIP20Calls::burn(_)
                | ITIP20::ITIP20Calls::burnWithMemo(_)
                // Rewards are deprecated and disabled.
                | ITIP20::ITIP20Calls::globalRewardPerToken(_)
                | ITIP20::ITIP20Calls::userRewardInfo(_)
                | ITIP20::ITIP20Calls::getPendingRewards(_)
                | ITIP20::ITIP20Calls::distributeReward(_)
                | ITIP20::ITIP20Calls::setRewardRecipient(_)
                | ITIP20::ITIP20Calls::claimRewards(_)
                | ITIP20::ITIP20Calls::optedInSupply(_)
                // Admin methods are disabled as TIP20 admin is the ZoneInbox.
                | ITIP20::ITIP20Calls::setSupplyCap(_)
                | ITIP20::ITIP20Calls::setLogoURI(_)
                | ITIP20::ITIP20Calls::pause(_)
                | ITIP20::ITIP20Calls::unpause(_)
                | ITIP20::ITIP20Calls::setNextQuoteToken(_)
                | ITIP20::ITIP20Calls::completeQuoteTokenUpdate(_)
                | ITIP20::ITIP20Calls::changeTransferPolicyId(_)
                | ITIP20::ITIP20Calls::burnBlocked(_) => {
                    CallCheck::Revert(Unauthorized {}.abi_encode().into())
                }
                ITIP20::ITIP20Calls::burnAt(_) => {
                    if StorageCtx::default().spec().is_t12() {
                        CallCheck::Revert(Unauthorized {}.abi_encode().into())
                    } else {
                        // Preserve upstream UnknownFunctionSelector before TIP-1006 activation.
                        CallCheck::Continue
                    }
                }
                ITIP20::ITIP20Calls::balanceOfUI(ITIP20::balanceOfUICall { account })
                | ITIP20::ITIP20Calls::getFrozenTokens(ITIP20::getFrozenTokensCall { account })
                | ITIP20::ITIP20Calls::canSend(ITIP20::canSendCall { account })
                | ITIP20::ITIP20Calls::canReceive(ITIP20::canReceiveCall { account })
                // The answer depends on the balance of `from`, so `to` may not ask.
                | ITIP20::ITIP20Calls::canTransfer(ITIP20::canTransferCall {
                    from: account, ..
                }) => since_t17(|| check_caller(caller, &[account])),
                // Issuers change a token on Tempo, and move zone balances through the portal.
                ITIP20::ITIP20Calls::forcedTransfer(_)
                | ITIP20::ITIP20Calls::setFrozenTokens(_)
                | ITIP20::ITIP20Calls::setUIMultiplier(_)
                | ITIP20::ITIP20Calls::cancelUIMultiplierUpdate(_)
                | ITIP20::ITIP20Calls::setName(_)
                | ITIP20::ITIP20Calls::setSymbol(_)
                | ITIP20::ITIP20Calls::setContractURI(_)
                | ITIP20::ITIP20Calls::setExtraMetadata(_) => {
                    since_t17(|| CallCheck::Revert(Unauthorized {}.abi_encode().into()))
                }
                ITIP20::ITIP20Calls::name(_)
                | ITIP20::ITIP20Calls::symbol(_)
                | ITIP20::ITIP20Calls::decimals(_)
                | ITIP20::ITIP20Calls::currency(_)
                | ITIP20::ITIP20Calls::totalSupply(_)
                | ITIP20::ITIP20Calls::supplyCap(_)
                | ITIP20::ITIP20Calls::transferPolicyId(_)
                | ITIP20::ITIP20Calls::paused(_)
                | ITIP20::ITIP20Calls::logoURI(_)
                | ITIP20::ITIP20Calls::quoteToken(_)
                | ITIP20::ITIP20Calls::nextQuoteToken(_)
                | ITIP20::ITIP20Calls::PAUSE_ROLE(_)
                | ITIP20::ITIP20Calls::UNPAUSE_ROLE(_)
                | ITIP20::ITIP20Calls::ISSUER_ROLE(_)
                | ITIP20::ITIP20Calls::BURN_BLOCKED_ROLE(_)
                | ITIP20::ITIP20Calls::BURN_AT_ROLE(_)
                | ITIP20::ITIP20Calls::approve(_)
                | ITIP20::ITIP20Calls::permit(_)
                | ITIP20::ITIP20Calls::DOMAIN_SEPARATOR(_)
                | ITIP20::ITIP20Calls::uiMultiplier(_)
                | ITIP20::ITIP20Calls::newUIMultiplier(_)
                | ITIP20::ITIP20Calls::effectiveAt(_)
                | ITIP20::ITIP20Calls::toUIAmount(_)
                | ITIP20::ITIP20Calls::fromUIAmount(_)
                | ITIP20::ITIP20Calls::totalSupplyUI(_)
                | ITIP20::ITIP20Calls::contractURI(_)
                | ITIP20::ITIP20Calls::extraMetadata(_)
                | ITIP20::ITIP20Calls::supportsInterface(_)
                | ITIP20::ITIP20Calls::FREEZE_ROLE(_)
                | ITIP20::ITIP20Calls::FORCED_TRANSFER_ROLE(_)
                | ITIP20::ITIP20Calls::CORPORATE_ACTION_ROLE(_) => CallCheck::Continue,
            };
        }

        let Ok(call) = IRolesAuth::IRolesAuthCalls::abi_decode_with_config(data, config) else {
            // Preserve the upstream error and gas behavior for malformed or unknown calldata.
            return CallCheck::Continue;
        };

        // Intentionally exhaustive: an upstream ABI addition must be classified here.
        match call {
            // All mutating role calls are disabled on zones.
            IRolesAuth::IRolesAuthCalls::grantRole(_)
            | IRolesAuth::IRolesAuthCalls::revokeRole(_)
            | IRolesAuth::IRolesAuthCalls::renounceRole(_)
            | IRolesAuth::IRolesAuthCalls::setRoleAdmin(_) => {
                CallCheck::Revert(Unauthorized {}.abi_encode().into())
            }
            IRolesAuth::IRolesAuthCalls::hasRole(_)
            | IRolesAuth::IRolesAuthCalls::getRoleAdmin(_) => CallCheck::Continue,
        }
    }
}

/// Applies `check` to a TIP-1126 function from T17. Earlier forks go on to upstream's
/// `UnknownFunctionSelector`.
fn since_t17(check: impl FnOnce() -> CallCheck) -> CallCheck {
    if StorageCtx::default().spec().is_t17() {
        check()
    } else {
        CallCheck::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, B256, Bytes, U256, address, fixed_bytes};
    use alloy_sol_types::{SolCall, SolError, SolInterface};
    use evm2::precompiles::PrecompileError;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::{
        precompiles::{ITIP403Registry, TIP20Error, UnknownFunctionSelector},
        zones::{Distribution, Unauthorized},
    };
    use tempo_precompiles::{
        PATH_USD_ADDRESS, Precompile, RECEIVE_POLICY_GUARD_ADDRESS,
        storage::{Handler, StorageCtx},
        test_util::TIP20Setup,
        tip20::{
            self, IRolesAuth, ISSUER_ROLE, ITIP20,
            ITIP20::InsufficientBalance as TIP20InsufficientBalance, TIP20Token,
        },
        tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID, TIP403Registry},
        zone_factory::ZonePortalStorage as ZonePortal,
    };
    use tempo_primitives::TempoAddressExt;
    use test_case::test_case;
    use zone_primitives::constants::{ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS};

    use crate::{
        TempoState,
        test_utils::{
            MockL1Reader, PrecompileResult, TestContext, TestPrecompiles, call_precompile,
            test_context, test_precompiles, test_storage_provider,
        },
    };

    const TEMPO_BLOCK_NUMBER: u64 = 7;
    const PORTAL_ADDRESS: Address = address!("0x0000000000000000000000000000000000000b01");

    type Rules = TIP20Rules<MockL1Reader>;

    fn rules() -> Rules {
        TIP20Rules {
            l1: L1State::new(MockL1Reader::default(), PORTAL_ADDRESS),
            token: PATH_USD_ADDRESS,
        }
    }

    fn admit_at(rules: &Rules, data: &[u8], caller: Address, spec: TempoHardfork) -> CallCheck {
        let mut ctx = test_context();
        ctx.cfg.spec = spec;
        let mut storage = test_storage_provider(&mut ctx, u64::MAX, true);
        StorageCtx::enter(&mut storage, || rules.admit(data, caller))
    }

    fn assert_allowed(rules: &Rules, call: impl SolCall, caller: Address) {
        assert!(matches!(
            admit_at(rules, &call.abi_encode(), caller, TempoHardfork::T8),
            CallCheck::Continue
        ));
    }

    fn assert_unauthorized(rules: &Rules, call: impl SolCall, caller: Address) {
        assert!(matches!(
            admit_at(rules, &call.abi_encode(), caller, TempoHardfork::T8),
            CallCheck::Revert(data) if data == Unauthorized {}.abi_encode()
        ));
    }

    struct PrecompileHarness {
        ctx: TestContext,
        token: Address,
        alice: Address,
        bob: Address,
        spender: Address,
        sequencer: Address,
        l1_reader: MockL1Reader,
        precompile: TestPrecompiles,
    }

    impl PrecompileHarness {
        fn new() -> eyre::Result<Self> {
            Self::new_at(TempoHardfork::T8)
        }

        fn new_at(spec: TempoHardfork) -> eyre::Result<Self> {
            let token = PATH_USD_ADDRESS;
            let admin = Address::with_last_byte(0xa1);
            let alice = Address::with_last_byte(0xa2);
            let bob = Address::with_last_byte(0xa3);
            let spender = Address::with_last_byte(0xa4);
            let issuer = Address::with_last_byte(0xa5);
            let sequencer = Address::with_last_byte(0xa6);
            let l1_reader = MockL1Reader::default();
            l1_reader.seed_active_sequencer(PORTAL_ADDRESS, TEMPO_BLOCK_NUMBER, sequencer);
            let mut ctx = test_context();
            ctx.cfg.spec = spec;

            {
                let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
                StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
                    TempoState::new()
                        .tempo_block_number
                        .write(TEMPO_BLOCK_NUMBER)?;
                    TIP20Setup::path_usd(admin)
                        .with_issuer(admin)
                        .with_issuer(issuer)
                        .with_issuer(ZONE_INBOX_ADDRESS)
                        .with_issuer(ZONE_OUTBOX_ADDRESS)
                        .with_mint(alice, U256::from(1_000_000u64))
                        .with_mint(ZONE_OUTBOX_ADDRESS, U256::from(10_000u64))
                        .with_approval(alice, spender, U256::from(300_000u64))
                        .apply()?;
                    Ok(())
                })?;
            }

            let precompile =
                test_precompiles(&ctx, crate::L1State::new(l1_reader.clone(), PORTAL_ADDRESS));

            Ok(Self {
                ctx,
                token,
                alice,
                bob,
                spender,
                sequencer,
                l1_reader,
                precompile,
            })
        }

        /// Calls the token, rolling back a call that does not succeed like an EVM call frame.
        fn call(
            &mut self,
            caller: Address,
            calldata: Bytes,
            gas: u64,
            is_static: bool,
        ) -> PrecompileResult {
            let checkpoint = self.ctx.checkpoint();
            let result = call_precompile(
                &mut self.ctx,
                &mut self.precompile,
                caller,
                &calldata,
                gas,
                is_static,
                self.token,
                self.token,
            );
            if !result.as_ref().is_ok_and(|output| output.is_success()) {
                self.ctx.checkpoint_revert(checkpoint);
            }
            result
        }

        /// Returns the gas a fixed-gas call with `calldata` is charged at the harness spec.
        fn fixed_gas(&self, calldata: &[u8]) -> eyre::Result<u64> {
            let mut gas = TIP20_FIXED_TRANSFER_GAS;
            if self.ctx.cfg.spec.is_t15() {
                gas += tempo_precompiles::input_cost(self.ctx.cfg.spec, calldata.len())?;
            }
            Ok(gas)
        }

        /// Returns each transfer-family call to `to` with its natural caller. Together they move
        /// 4_321 from Alice, of which 4_300 is spent from the spender's allowance.
        fn transfer_calls(&self, to: Address) -> [(Address, Bytes); 4] {
            let memo = B256::repeat_byte(0x33);
            [
                (
                    self.alice,
                    ITIP20::transferCall {
                        to,
                        amount: U256::from(1u64),
                    }
                    .abi_encode()
                    .into(),
                ),
                (
                    self.alice,
                    ITIP20::transferWithMemoCall {
                        to,
                        amount: U256::from(20u64),
                        memo,
                    }
                    .abi_encode()
                    .into(),
                ),
                (
                    self.spender,
                    ITIP20::transferFromCall {
                        from: self.alice,
                        to,
                        amount: U256::from(300u64),
                    }
                    .abi_encode()
                    .into(),
                ),
                (
                    self.spender,
                    ITIP20::transferFromWithMemoCall {
                        from: self.alice,
                        to,
                        amount: U256::from(4_000u64),
                        memo,
                    }
                    .abi_encode()
                    .into(),
                ),
            ]
        }

        /// Sets `account`'s receive policy to reject every sender, with an L1-only recovery
        /// authority.
        fn reject_all_receipts(&mut self, account: Address) -> eyre::Result<()> {
            let mut storage = test_storage_provider(&mut self.ctx, u64::MAX, false);
            Ok(StorageCtx::enter(&mut storage, || {
                TIP403Registry::new().set_receive_policy(
                    account,
                    ITIP403Registry::setReceivePolicyCall {
                        senderPolicyId: REJECT_ALL_POLICY_ID,
                        tokenFilterId: ALLOW_ALL_POLICY_ID,
                        recoveryAuthority: Address::repeat_byte(0xee),
                    },
                )
            })?)
        }

        /// Cancels the token in the zone, as a distribution of its issuer does.
        fn cancel_token(&mut self) -> eyre::Result<()> {
            let asset = self.token;
            let mut storage = test_storage_provider(&mut self.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                ZoneIssuerActions::new().apply_distribution(&Distribution {
                    asset,
                    payoutToken: Address::ZERO,
                    rate: U256::ZERO,
                    funding: U256::ZERO,
                    cancelAsset: true,
                    refundRecipient: Address::ZERO,
                })
            })?;
            Ok(())
        }

        /// Asserts no transfer-family call moved funds or spent the spender's allowance.
        fn assert_no_funds_moved(&mut self, to: Address) -> eyre::Result<()> {
            assert_eq!(self.balance_of(to)?, U256::ZERO);
            assert_eq!(self.balance_of(RECEIVE_POLICY_GUARD_ADDRESS)?, U256::ZERO);
            assert_eq!(self.balance_of(self.alice)?, U256::from(1_000_000u64));
            assert_eq!(
                self.allowance(self.alice, self.spender)?,
                U256::from(300_000u64)
            );
            Ok(())
        }

        fn set_identity_enforced(&self, enforced: bool) -> eyre::Result<()> {
            Ok(self.l1_reader.with_storage(TEMPO_BLOCK_NUMBER, || {
                ZonePortal::new(PORTAL_ADDRESS)
                    .identity_enforced
                    .write(enforced)
            })?)
        }

        /// Turns on ZoneIdentity enforcement and puts Alice, Bob and the spender in one org whose
        /// edge to itself is open for the token, so transfers between them are admitted.
        fn open_transfers(&mut self) -> eyre::Result<()> {
            use crate::zone_identity::ZoneIdentity;

            self.set_identity_enforced(true)?;
            let registrar = Address::with_last_byte(0xb0);
            let members = [self.alice, self.bob, self.spender];
            let token = self.token;
            let mut storage = test_storage_provider(&mut self.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
                let mut identity = ZoneIdentity::new();
                let org = identity.create_org(registrar, registrar, registrar)?;
                identity.add_members(registrar, org, &members)?;
                identity.set_edge(registrar, org, org, &[token], true)?;
                Ok(())
            })
        }

        fn balance_of(&mut self, account: Address) -> eyre::Result<U256> {
            let mut storage = test_storage_provider(&mut self.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                let token = TIP20Token::from_address(self.token).expect("token must exist");
                Ok(token.balance_of(ITIP20::balanceOfCall { account })?)
            })
        }

        fn allowance(&mut self, owner: Address, spender: Address) -> eyre::Result<U256> {
            let mut storage = test_storage_provider(&mut self.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                let token = TIP20Token::from_address(self.token).expect("token must exist");
                Ok(token.allowance(ITIP20::allowanceCall { owner, spender })?)
            })
        }
    }

    #[test]
    fn read_privacy_rules_allow_only_owner_and_spender() {
        let owner = Address::repeat_byte(0x11);
        let spender = Address::repeat_byte(0x22);
        let sequencer = Address::repeat_byte(0x33);
        let outsider = Address::repeat_byte(0x44);
        let rules = rules();
        let balance = ITIP20::balanceOfCall { account: owner };
        assert_allowed(&rules, balance.clone(), owner);
        assert_unauthorized(&rules, balance.clone(), sequencer);
        assert_unauthorized(&rules, balance, outsider);

        let allowance = ITIP20::allowanceCall { owner, spender };
        for caller in [owner, spender] {
            assert_allowed(&rules, allowance.clone(), caller);
        }
        assert_unauthorized(&rules, allowance.clone(), sequencer);
        assert_unauthorized(&rules, allowance, outsider);

        let nonce = ITIP20::noncesCall { owner };
        assert_allowed(&rules, nonce.clone(), owner);
        assert_unauthorized(&rules, nonce.clone(), sequencer);
        assert_unauthorized(&rules, nonce, outsider);
    }

    #[test]
    fn role_metadata_reads_are_allowed() {
        let caller = Address::repeat_byte(0x11);
        let account = Address::repeat_byte(0x22);
        let rules = rules();

        assert_allowed(&rules, ITIP20::BURN_AT_ROLECall {}, caller);

        assert_allowed(
            &rules,
            IRolesAuth::hasRoleCall {
                account,
                role: ISSUER_ROLE,
            },
            caller,
        );
        assert_allowed(
            &rules,
            IRolesAuth::getRoleAdminCall { role: ISSUER_ROLE },
            caller,
        );
    }

    #[test_case(TempoHardfork::T13, true, false)]
    #[test_case(TempoHardfork::T14, false, false)]
    #[test_case(TempoHardfork::T14, true, false)]
    #[test_case(TempoHardfork::T15, false, false)]
    #[test_case(TempoHardfork::T15, true, true)]
    fn transfers_require_t15_and_identity_enforcement(
        spec: TempoHardfork,
        enforced: bool,
        active: bool,
    ) -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(spec)?;
        if enforced {
            harness.open_transfers()?;
        }

        for (caller, calldata) in harness.transfer_calls(harness.bob) {
            let gas = harness.fixed_gas(&calldata)?;
            let result = harness.call(caller, calldata, gas, false)?;
            assert_eq!(result.gas_used, gas);
            if active {
                assert!(result.is_success());
            } else {
                assert!(result.is_revert());
                assert_eq!(result.bytes, Bytes::from(Unauthorized {}.abi_encode()));
            }
        }

        let moved = if active { 4_321u64 } else { 0 };
        assert_eq!(harness.balance_of(harness.bob)?, U256::from(moved));
        assert_eq!(
            harness.balance_of(harness.alice)?,
            U256::from(1_000_000u64 - moved)
        );
        let spent = if active { 4_300u64 } else { 0 };
        assert_eq!(
            harness.allowance(harness.alice, harness.spender)?,
            U256::from(300_000u64 - spent)
        );
        Ok(())
    }

    #[test]
    fn receive_policy_blocked_transfers_revert_instead_of_diverting() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T15)?;
        harness.open_transfers()?;
        harness.reject_all_receipts(harness.bob)?;

        for (caller, calldata) in harness.transfer_calls(harness.bob) {
            let gas = harness.fixed_gas(&calldata)?;
            let result = harness.call(caller, calldata, gas, false)?;
            assert!(result.is_revert());
            assert_eq!(
                result.bytes,
                Bytes::from(TIP20Error::policy_forbids().abi_encode())
            );
            assert_eq!(result.gas_used, gas);
        }
        harness.assert_no_funds_moved(harness.bob)?;
        Ok(())
    }

    #[test]
    fn paused_tokens_revert_before_the_receive_policy_check() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T15)?;
        harness.open_transfers()?;
        harness.reject_all_receipts(harness.bob)?;
        {
            let mut storage = test_storage_provider(&mut harness.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                StorageCtx.sstore(harness.token, tip20::slots::PAUSED, U256::ONE)
            })?;
        }

        for (caller, calldata) in harness.transfer_calls(harness.bob) {
            let gas = harness.fixed_gas(&calldata)?;
            let result = harness.call(caller, calldata, gas, false)?;
            assert!(result.is_revert());
            assert_eq!(
                result.bytes,
                Bytes::from(TIP20Error::contract_paused().abi_encode())
            );
        }
        harness.assert_no_funds_moved(harness.bob)?;
        Ok(())
    }

    #[test]
    fn transfers_to_virtual_addresses_revert() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T15)?;
        harness.open_transfers()?;
        let virtual_recipient =
            Address::new_virtual(fixed_bytes!("01020304"), fixed_bytes!("010203040506"));

        for (caller, calldata) in harness.transfer_calls(virtual_recipient) {
            let gas = harness.fixed_gas(&calldata)?;
            let result = harness.call(caller, calldata, gas, false)?;
            assert!(result.is_revert());
            // A virtual address is in no org, so the org check rejects it before upstream does.
            assert_eq!(
                result.bytes,
                Bytes::from(
                    ZoneIdentityError::org_policy_forbids(
                        harness.token,
                        harness.alice,
                        virtual_recipient
                    )
                    .abi_encode()
                )
            );
            assert_eq!(result.gas_used, gas);
        }
        harness.assert_no_funds_moved(virtual_recipient)?;
        Ok(())
    }

    #[test]
    fn transfers_to_zone_deposit_addresses_revert() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T15)?;
        harness.open_transfers()?;
        let deposit_address = ZoneDepositAddress {
            zone_id: 1,
            version: 1,
            ciphertext: fixed_bytes!("010203040506"),
        }
        .encode();

        for (caller, calldata) in harness.transfer_calls(deposit_address) {
            let gas = harness.fixed_gas(&calldata)?;
            let result = harness.call(caller, calldata, gas, false)?;
            assert!(result.is_revert());
            assert_eq!(
                result.bytes,
                Bytes::from(ITIP20::InvalidRecipient {}.abi_encode())
            );
            assert_eq!(result.gas_used, gas);
        }
        harness.assert_no_funds_moved(deposit_address)?;
        Ok(())
    }

    #[test]
    fn reward_reads_are_disallowed() {
        let caller = Address::repeat_byte(0x11);
        let account = Address::repeat_byte(0x22);
        let rules = rules();

        assert_unauthorized(&rules, ITIP20::globalRewardPerTokenCall {}, caller);
        assert_unauthorized(&rules, ITIP20::userRewardInfoCall { account }, caller);
        assert_unauthorized(&rules, ITIP20::getPendingRewardsCall { account }, caller);
    }

    #[test]
    fn token_admin_calls_are_disallowed() {
        let caller = Address::repeat_byte(0x11);
        let account = Address::repeat_byte(0x22);
        let rules = rules();

        assert_unauthorized(
            &rules,
            ITIP20::changeTransferPolicyIdCall { newPolicyId: 1 },
            caller,
        );
        assert_unauthorized(
            &rules,
            ITIP20::setSupplyCapCall {
                newSupplyCap: U256::MAX,
            },
            caller,
        );
        assert_unauthorized(
            &rules,
            ITIP20::setLogoURICall {
                newLogoURI: "https://example.com/token.svg".to_owned(),
            },
            caller,
        );
        assert_unauthorized(&rules, ITIP20::pauseCall {}, caller);
        assert_unauthorized(&rules, ITIP20::unpauseCall {}, caller);
        assert_unauthorized(
            &rules,
            ITIP20::setNextQuoteTokenCall {
                newQuoteToken: account,
            },
            caller,
        );
        assert_unauthorized(&rules, ITIP20::completeQuoteTokenUpdateCall {}, caller);
        assert_unauthorized(
            &rules,
            ITIP20::burnBlockedCall {
                from: account,
                amount: U256::ONE,
            },
            caller,
        );
    }

    #[test]
    fn role_mutations_are_disallowed() {
        let caller = Address::repeat_byte(0x11);
        let account = Address::repeat_byte(0x22);
        let role = ISSUER_ROLE;
        let rules = rules();

        assert_unauthorized(&rules, IRolesAuth::grantRoleCall { role, account }, caller);
        assert_unauthorized(&rules, IRolesAuth::revokeRoleCall { role, account }, caller);
        assert_unauthorized(&rules, IRolesAuth::renounceRoleCall { role }, caller);
        assert_unauthorized(
            &rules,
            IRolesAuth::setRoleAdminCall {
                role,
                adminRole: role,
            },
            caller,
        );
    }

    #[test]
    fn sequencer_privacy_access_is_denied_regardless_of_portal_state() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;
        let next_sequencer = Address::repeat_byte(0x77);
        let calldata: Bytes = ITIP20::balanceOfCall {
            account: harness.alice,
        }
        .abi_encode()
        .into();

        assert!(
            harness
                .call(harness.sequencer, calldata.clone(), 100_000, true)?
                .is_revert()
        );
        assert!(
            harness
                .call(next_sequencer, calldata.clone(), 100_000, true)?
                .is_revert()
        );

        harness.l1_reader.with_storage(TEMPO_BLOCK_NUMBER, || {
            let mut portal = ZonePortal::new(PORTAL_ADDRESS);
            portal.role[harness.sequencer]
                .write(u8::from(tempo_contracts::zones::ZonePortal::Role::None))?;
            portal.role[next_sequencer].write(u8::from(
                tempo_contracts::zones::ZonePortal::Role::Sequencer,
            ))
        })?;

        assert!(
            harness
                .call(next_sequencer, calldata.clone(), 100_000, true)?
                .is_revert()
        );
        assert!(
            harness
                .call(harness.sequencer, calldata, 100_000, true)?
                .is_revert()
        );

        Ok(())
    }

    #[test]
    fn non_canonical_address_padding_cannot_bypass_read_privacy() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;
        let mut calldata = ITIP20::balanceOfCall {
            account: harness.alice,
        }
        .abi_encode();

        calldata[4] = 1;
        assert!(ITIP20::balanceOfCall::abi_decode_raw_validate(&calldata[4..]).is_err());
        assert_eq!(
            ITIP20::balanceOfCall::abi_decode_raw(&calldata[4..])?.account,
            harness.alice
        );

        let allowed = harness.call(harness.alice, calldata.clone().into(), 100_000, true)?;
        assert!(allowed.is_success());

        let blocked = harness.call(harness.bob, calldata.into(), 100_000, true)?;
        assert!(blocked.is_revert());
        assert_eq!(blocked.bytes, Bytes::from(Unauthorized {}.abi_encode()));

        Ok(())
    }

    #[test]
    fn t11_strict_decoding_precedes_read_privacy() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T11)?;
        let mut calldata = ITIP20::balanceOfCall {
            account: harness.alice,
        }
        .abi_encode();
        calldata[4] = 1;

        for caller in [harness.alice, harness.bob] {
            let output = harness.call(caller, calldata.clone().into(), 100_000, true)?;
            assert!(output.is_revert());
            assert!(output.bytes.is_empty());
        }

        Ok(())
    }

    #[test]
    fn wrapper_still_enforces_privacy_and_fixed_gas() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;

        let private_balance = harness.call(
            harness.bob,
            ITIP20::balanceOfCall {
                account: harness.alice,
            }
            .abi_encode()
            .into(),
            TIP20_FIXED_TRANSFER_GAS,
            true,
        )?;
        assert!(private_balance.is_revert());
        assert_eq!(
            private_balance.bytes,
            Bytes::from(Unauthorized {}.abi_encode())
        );

        let approve = harness.call(
            harness.alice,
            ITIP20::approveCall {
                spender: harness.spender,
                amount: U256::from(12_345u64),
            }
            .abi_encode()
            .into(),
            TIP20_FIXED_TRANSFER_GAS,
            false,
        )?;
        assert!(approve.is_success());
        assert_eq!(approve.gas_used, TIP20_FIXED_TRANSFER_GAS);
        assert_eq!(
            harness.allowance(harness.alice, harness.spender)?,
            U256::from(12_345u64)
        );

        Ok(())
    }

    #[test]
    fn uninitialized_token_rejects_before_policy_read() -> eyre::Result<()> {
        let token = address!("20C0000000000000000000000000000000000999");
        let caller = Address::with_last_byte(0xa2);
        let spender = Address::with_last_byte(0xa3);
        let mut ctx = test_context();
        let mut precompile =
            test_precompiles(&ctx, crate::L1State::new(Default::default(), Address::ZERO));
        let calldata: Bytes = ITIP20::approveCall {
            spender,
            amount: U256::ONE,
        }
        .abi_encode()
        .into();

        let result = call_precompile(
            &mut ctx,
            &mut precompile,
            caller,
            &calldata,
            TIP20_FIXED_TRANSFER_GAS,
            false,
            token,
            token,
        )?;

        assert!(result.is_revert());
        assert_eq!(
            result.bytes,
            Bytes::from(TIP20Error::uninitialized().selector())
        );

        Ok(())
    }

    #[test]
    fn malformed_calldata_uses_upstream_dispatch() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;

        let balance_of = harness.call(
            harness.alice,
            ITIP20::balanceOfCall::SELECTOR.into(),
            100_000,
            true,
        )?;
        assert!(balance_of.is_revert());
        assert_eq!(balance_of.bytes, Bytes::new());

        let transfer = harness.call(
            harness.alice,
            ITIP20::transferCall::SELECTOR.into(),
            TIP20_FIXED_TRANSFER_GAS,
            false,
        )?;
        assert!(transfer.is_revert());
        assert_eq!(transfer.bytes, Bytes::new());
        assert_eq!(transfer.gas_used, TIP20_FIXED_TRANSFER_GAS);

        Ok(())
    }

    #[test]
    fn external_mint_and_burn_calls_are_disallowed() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;
        let calls = [
            (
                ZONE_INBOX_ADDRESS,
                ITIP20::mintCall {
                    to: harness.bob,
                    amount: U256::ONE,
                }
                .abi_encode(),
            ),
            (
                ZONE_INBOX_ADDRESS,
                ITIP20::mintWithMemoCall {
                    to: harness.bob,
                    amount: U256::ONE,
                    memo: Default::default(),
                }
                .abi_encode(),
            ),
            (
                ZONE_OUTBOX_ADDRESS,
                ITIP20::burnCall { amount: U256::ONE }.abi_encode(),
            ),
            (
                ZONE_OUTBOX_ADDRESS,
                ITIP20::burnWithMemoCall {
                    amount: U256::ONE,
                    memo: Default::default(),
                }
                .abi_encode(),
            ),
        ];

        for (caller, calldata) in calls {
            let result = harness.call(caller, calldata.into(), 100_000, false)?;
            assert!(result.is_revert());
            assert_eq!(result.bytes, Bytes::from(Unauthorized {}.abi_encode()));
        }

        assert_eq!(harness.balance_of(harness.bob)?, U256::ZERO);
        assert_eq!(
            harness.balance_of(ZONE_OUTBOX_ADDRESS)?,
            U256::from(10_000u64)
        );

        Ok(())
    }

    /// A spender whose allowance doesn't cover the amount gets TIP-20's own answer, never the org
    /// decision, so it can't probe the owner's edges.
    #[test]
    fn transfer_from_checks_org_edges_only_for_authorized_spenders() -> eyre::Result<()> {
        use crate::zone_identity::ZoneIdentity;
        use tempo_contracts::zones::ZoneIdentityError;

        let mut harness = PrecompileHarness::new_at(TempoHardfork::T15)?;
        harness.set_identity_enforced(true)?;
        // Alice's org opens no edges, so nothing she owns may reach Bob, who is in no org.
        let registrar = Address::with_last_byte(0xb0);
        {
            let mut storage = test_storage_provider(&mut harness.ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
                let mut identity = ZoneIdentity::new();
                let org = identity.create_org(registrar, registrar, registrar)?;
                identity.add_members(registrar, org, &[harness.alice])?;
                Ok(())
            })?;
        }
        let (alice, bob) = (harness.alice, harness.bob);
        let transfer_from = move |amount: u64| -> Bytes {
            ITIP20::transferFromCall {
                from: alice,
                to: bob,
                amount: U256::from(amount),
            }
            .abi_encode()
            .into()
        };
        let forbidden = Bytes::from(
            ZoneIdentityError::org_policy_forbids(harness.token, harness.alice, harness.bob)
                .abi_encode(),
        );
        let outsider = Address::with_last_byte(0xb1);

        // No allowance: TIP-20 rejects the amount, and a zero amount moves nothing.
        let call = transfer_from(1);
        let result = harness.call(outsider, call.clone(), harness.fixed_gas(&call)?, false)?;
        assert!(result.is_revert());
        assert_ne!(result.bytes, forbidden);
        let call = transfer_from(0);
        let result = harness.call(outsider, call.clone(), harness.fixed_gas(&call)?, false)?;
        assert!(result.is_success());

        // An allowance beyond what the spender holds is rejected the same way.
        let call = transfer_from(300_001);
        let result = harness.call(
            harness.spender,
            call.clone(),
            harness.fixed_gas(&call)?,
            false,
        )?;
        assert!(result.is_revert());
        assert_ne!(result.bytes, forbidden);

        // Within its allowance, the spender gets the org decision.
        let call = transfer_from(1);
        let result = harness.call(
            harness.spender,
            call.clone(),
            harness.fixed_gas(&call)?,
            false,
        )?;
        assert!(result.is_revert());
        assert_eq!(result.bytes, forbidden);

        assert_eq!(harness.balance_of(harness.bob)?, U256::ZERO);
        assert_eq!(harness.balance_of(harness.alice)?, U256::from(1_000_000u64));
        Ok(())
    }

    #[test]
    fn transfer_from_insufficient_balance_does_not_reveal_the_source_balance() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T15)?;
        harness.open_transfers()?;
        // Craft a successful allowance return whose first four bytes collide with the upstream
        // error selector, exercising the redaction filter's revert-status guard.
        let mut allowance_bytes = [0u8; 32];
        allowance_bytes[..4].copy_from_slice(&TIP20InsufficientBalance::SELECTOR);
        allowance_bytes[31] = 1;
        let allowance = U256::from_be_bytes(allowance_bytes);

        let approve: Bytes = ITIP20::approveCall {
            spender: harness.spender,
            amount: allowance,
        }
        .abi_encode()
        .into();
        let gas = harness.fixed_gas(&approve)?;
        harness.call(harness.alice, approve, gas, false)?;

        let allowance_result = harness.call(
            harness.alice,
            ITIP20::allowanceCall {
                owner: harness.alice,
                spender: harness.spender,
            }
            .abi_encode()
            .into(),
            100_000,
            true,
        )?;
        assert!(allowance_result.is_success());
        assert_eq!(allowance_result.bytes, Bytes::from(allowance_bytes));

        let transfer_from: Bytes = ITIP20::transferFromCall {
            from: harness.alice,
            to: harness.bob,
            amount: U256::from(1_000_001u64),
        }
        .abi_encode()
        .into();
        let gas = harness.fixed_gas(&transfer_from)?;
        let result = harness.call(harness.spender, transfer_from, gas, false)?;

        assert!(result.is_revert());
        assert_eq!(
            result.bytes,
            Bytes::from(InsufficientBalance {}.abi_encode())
        );
        assert_eq!(harness.balance_of(harness.alice)?, U256::from(1_000_000u64));

        Ok(())
    }

    #[test]
    fn fixed_gas_selectors_charge_exactly_one_hundred_thousand_gas() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;
        let calls: Vec<(Address, ITIP20::ITIP20Calls)> = vec![
            (
                harness.alice,
                ITIP20::ITIP20Calls::approve(ITIP20::approveCall {
                    spender: harness.spender,
                    amount: U256::from(111_111u64),
                }),
            ),
            (
                harness.alice,
                ITIP20::ITIP20Calls::approve(ITIP20::approveCall {
                    spender: harness.spender,
                    amount: U256::from(222_222u64),
                }),
            ),
            (
                harness.alice,
                ITIP20::ITIP20Calls::transfer(ITIP20::transferCall {
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                }),
            ),
            (
                harness.alice,
                ITIP20::ITIP20Calls::transfer(ITIP20::transferCall {
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                }),
            ),
            (
                harness.alice,
                ITIP20::ITIP20Calls::transferWithMemo(ITIP20::transferWithMemoCall {
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                    memo: Default::default(),
                }),
            ),
            (
                harness.spender,
                ITIP20::ITIP20Calls::transferFrom(ITIP20::transferFromCall {
                    from: harness.alice,
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                }),
            ),
            (
                harness.spender,
                ITIP20::ITIP20Calls::transferFromWithMemo(ITIP20::transferFromWithMemoCall {
                    from: harness.alice,
                    to: harness.bob,
                    amount: U256::from(10_000u64),
                    memo: Default::default(),
                }),
            ),
        ];

        for (caller, call) in calls {
            let calldata = call.abi_encode().into();
            let output = harness.call(caller, calldata, TIP20_FIXED_TRANSFER_GAS, false)?;
            assert_eq!(output.gas_used, TIP20_FIXED_TRANSFER_GAS);
            assert_eq!(output.state_gas_used, 0);
        }
        Ok(())
    }

    #[test]
    fn fixed_gas_selector_mapping_is_complete() {
        let rules = rules();
        for selector in TIP20_FIXED_GAS_SELECTORS {
            assert_eq!(
                rules.fixed_gas(Some(*selector)),
                Some(TIP20_FIXED_TRANSFER_GAS)
            );
        }
        assert_eq!(rules.fixed_gas(Some([0xff; 4])), None);
        assert_eq!(rules.fixed_gas(None), None);
    }

    #[test]
    fn fixed_gas_keeps_allowance_state_changes_intact() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new()?;

        let approve = harness.call(
            harness.alice,
            ITIP20::approveCall {
                spender: harness.spender,
                amount: U256::from(123_456u64),
            }
            .abi_encode()
            .into(),
            TIP20_FIXED_TRANSFER_GAS,
            false,
        )?;
        assert!(approve.is_success());
        assert_eq!(
            harness.allowance(harness.alice, harness.spender)?,
            U256::from(123_456u64)
        );

        Ok(())
    }

    #[test]
    fn burn_at_reverts_without_changing_balances_or_supply() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T12)?;
        for caller in [
            harness.alice,
            harness.sequencer,
            ZONE_INBOX_ADDRESS,
            ZONE_OUTBOX_ADDRESS,
        ] {
            for amount in [U256::ZERO, U256::ONE, U256::MAX] {
                let calldata = ITIP20::burnAtCall {
                    from: harness.alice,
                    amount,
                }
                .abi_encode();
                let result = harness.call(caller, calldata.into(), 100_000, false)?;
                assert!(result.is_revert());
                assert_eq!(result.bytes, Bytes::from(Unauthorized {}.abi_encode()));
            }
        }

        assert_eq!(harness.balance_of(harness.alice)?, U256::from(1_000_000u64));
        assert_eq!(
            harness.balance_of(ZONE_OUTBOX_ADDRESS)?,
            U256::from(10_000u64)
        );
        let mut storage = test_storage_provider(&mut harness.ctx, u64::MAX, false);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            assert_eq!(
                TIP20Token::from_address(harness.token)?.total_supply()?,
                U256::from(1_010_000u64)
            );
            Ok(())
        })
    }

    #[test]
    fn malformed_burn_at_calldata_uses_upstream_dispatch() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T12)?;
        let calldata = ITIP20::burnAtCall {
            from: harness.alice,
            amount: U256::ONE,
        }
        .abi_encode();
        for len in [0, 3, 4, calldata.len() - 1] {
            let data = &calldata[..len];
            assert!(matches!(
                admit_at(&rules(), data, harness.alice, harness.ctx.cfg.spec),
                CallCheck::Continue
            ));
            let mut storage = test_storage_provider(&mut harness.ctx, 100_000, false);
            let Err(PrecompileError::Revert(expected)) = StorageCtx::enter(&mut storage, || {
                TIP20Token::from_address(harness.token)
                    .expect("token must exist")
                    .call(data, harness.alice)
            }) else {
                panic!("upstream dispatch must revert malformed calldata");
            };
            drop(storage);
            let result =
                harness.call(harness.alice, Bytes::copy_from_slice(data), 100_000, false)?;
            assert!(result.is_revert());
            assert_eq!(result.bytes, expected);
        }
        Ok(())
    }

    /// Before T17 every caller must get upstream's `UnknownFunctionSelector`, whatever the function.
    #[test]
    fn asset_token_functions_are_classified_from_t17() {
        let rules = rules();
        let (holder, other) = (Address::with_last_byte(1), Address::with_last_byte(2));
        let text = String::from("x");
        let assert_rule = |call: Vec<u8>, caller: Address, allowed: bool| {
            assert!(matches!(
                admit_at(&rules, &call, caller, TempoHardfork::T16),
                CallCheck::Continue
            ));
            match admit_at(&rules, &call, caller, TempoHardfork::T17) {
                CallCheck::Continue => assert!(allowed, "{call:02x?}"),
                CallCheck::Revert(data) => {
                    assert!(!allowed, "{call:02x?}");
                    assert_eq!(data, Unauthorized {}.abi_encode());
                }
                _ => panic!("unexpected result for {call:02x?}"),
            }
        };

        for call in [
            ITIP20::forcedTransferCall {
                from: holder,
                to: other,
                amount: U256::ONE,
            }
            .abi_encode(),
            ITIP20::setFrozenTokensCall {
                account: holder,
                amount: U256::ONE,
            }
            .abi_encode(),
            ITIP20::setUIMultiplierCall {
                newMultiplier: U256::ONE,
                effectiveAtTimestamp: U256::ONE,
            }
            .abi_encode(),
            ITIP20::cancelUIMultiplierUpdateCall {}.abi_encode(),
            ITIP20::setNameCall {
                newName: text.clone(),
            }
            .abi_encode(),
            ITIP20::setSymbolCall {
                newSymbol: text.clone(),
            }
            .abi_encode(),
            ITIP20::setContractURICall {
                newContractURI: text.clone(),
            }
            .abi_encode(),
            ITIP20::setExtraMetadataCall {
                key: text.clone(),
                newValue: text.clone(),
            }
            .abi_encode(),
        ] {
            assert_rule(call, holder, false);
        }

        for call in [
            ITIP20::balanceOfUICall { account: holder }.abi_encode(),
            ITIP20::getFrozenTokensCall { account: holder }.abi_encode(),
            ITIP20::canSendCall { account: holder }.abi_encode(),
            ITIP20::canReceiveCall { account: holder }.abi_encode(),
            // Says whether `from` holds the amount, so the recipient may not ask either.
            ITIP20::canTransferCall {
                from: holder,
                to: other,
                amount: U256::ONE,
            }
            .abi_encode(),
        ] {
            assert_rule(call.clone(), holder, true);
            assert_rule(call, other, false);
        }

        for call in [
            ITIP20::uiMultiplierCall {}.abi_encode(),
            ITIP20::newUIMultiplierCall {}.abi_encode(),
            ITIP20::effectiveAtCall {}.abi_encode(),
            ITIP20::toUIAmountCall {
                rawAmount: U256::ONE,
            }
            .abi_encode(),
            ITIP20::fromUIAmountCall {
                uiAmount: U256::ONE,
            }
            .abi_encode(),
            ITIP20::totalSupplyUICall {}.abi_encode(),
            ITIP20::contractURICall {}.abi_encode(),
            ITIP20::extraMetadataCall { key: text }.abi_encode(),
            ITIP20::supportsInterfaceCall {
                interfaceId: fixed_bytes!("01ffc9a7"),
            }
            .abi_encode(),
            ITIP20::FREEZE_ROLECall {}.abi_encode(),
            ITIP20::FORCED_TRANSFER_ROLECall {}.abi_encode(),
            ITIP20::CORPORATE_ACTION_ROLECall {}.abi_encode(),
        ] {
            assert_rule(call, other, true);
        }
    }

    /// The rules of the zone would refuse these transfers too, but a holder must learn that the token
    /// is gone.
    #[test_case(TempoHardfork::T16, false; "before t17")]
    #[test_case(TempoHardfork::T17, true; "from t17")]
    fn a_cancelled_token_shows_no_balances_and_does_not_move(
        spec: TempoHardfork,
        active: bool,
    ) -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(spec)?;
        harness.cancel_token()?;

        let account = harness.alice;
        let balance = ITIP20::balanceOfCall { account }.abi_encode();
        let ui_balance = ITIP20::balanceOfUICall { account }.abi_encode();
        let output = harness.call(account, balance.into(), 100_000, true)?;
        let ui_output = harness.call(account, ui_balance.into(), 100_000, true)?;
        if active {
            assert_eq!(output.bytes, Bytes::from(U256::ZERO.abi_encode()));
            assert_eq!(ui_output.bytes, Bytes::from(U256::ZERO.abi_encode()));
        } else {
            assert_eq!(
                output.bytes,
                Bytes::from(U256::from(1_000_000).abi_encode())
            );
            assert_eq!(
                ui_output.bytes,
                Bytes::from(
                    UnknownFunctionSelector {
                        selector: ITIP20::balanceOfUICall::SELECTOR.into(),
                    }
                    .abi_encode()
                )
            );
        }

        for (caller, calldata) in harness.transfer_calls(harness.bob) {
            let gas = harness.fixed_gas(&calldata)?;
            let result = harness.call(caller, calldata, gas, false)?;
            assert!(result.is_revert());
            assert_eq!(result.gas_used, gas);
            let expected = if active {
                ZoneIssuerActionsError::asset_cancelled().abi_encode()
            } else {
                Unauthorized {}.abi_encode()
            };
            assert_eq!(result.bytes, Bytes::from(expected));
        }
        harness.assert_no_funds_moved(harness.bob)
    }

    #[test]
    fn can_transfer_follows_the_rules_of_the_zone() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T17)?;
        let (alice, bob) = (harness.alice, harness.bob);
        let can_transfer = |harness: &mut PrecompileHarness, to, amount| -> eyre::Result<bool> {
            let amount = U256::from(amount);
            let call = ITIP20::canTransferCall {
                from: alice,
                to,
                amount,
            };
            let output = harness.call(alice, call.abi_encode().into(), 100_000, true)?;
            assert!(output.is_success(), "{output:?}");
            Ok(bool::abi_decode(&output.bytes)?)
        };

        // Without the enforcement of ZoneIdentity nobody can transfer.
        assert!(!can_transfer(&mut harness, bob, 1)?);
        harness.open_transfers()?;
        let deposit_address = ZoneDepositAddress {
            zone_id: 1,
            version: 1,
            ciphertext: fixed_bytes!("010203040506"),
        };
        let outsider = Address::with_last_byte(0xee);
        for to in [deposit_address.encode(), outsider] {
            assert!(!can_transfer(&mut harness, to, 1)?);
        }
        // Everything else is up to the token.
        assert!(can_transfer(&mut harness, bob, 1_000_000)?);
        assert!(!can_transfer(&mut harness, bob, 1_000_001)?);

        harness.cancel_token()?;
        assert!(!can_transfer(&mut harness, bob, 1)?);

        let mut harness = PrecompileHarness::new_at(TempoHardfork::T16)?;
        let call = ITIP20::canTransferCall {
            from: alice,
            to: outsider,
            amount: U256::ONE,
        };
        let output = harness.call(alice, call.abi_encode().into(), 100_000, true)?;
        assert_eq!(
            output.bytes,
            Bytes::from(
                UnknownFunctionSelector {
                    selector: ITIP20::canTransferCall::SELECTOR.into(),
                }
                .abi_encode()
            )
        );
        Ok(())
    }

    /// A text that does not fit into its slot can't be mirrored by the database adapter.
    #[test]
    fn texts_of_the_issuer_are_read_from_tempo_from_t17() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T17)?;
        let token = harness.token;
        let long = "https://tempo.xyz/".repeat(10);
        let key = String::from("isin");
        let texts = [
            (tip20_slots::LOGO_URI, "https://tempo.xyz/logo.png"),
            (tip20_slots::CONTRACT_URI, long.as_str()),
            (
                key.mapping_slot(tip20_slots::EXTRA_METADATA),
                "US0378331005",
            ),
        ];
        harness.l1_reader.with_storage(TEMPO_BLOCK_NUMBER, || {
            for (slot, text) in texts {
                Slot::<String>::new(slot, token).write(text.into())?;
            }
            Ok(())
        })?;
        let calls = [
            ITIP20::logoURICall {}.abi_encode(),
            ITIP20::contractURICall {}.abi_encode(),
            ITIP20::extraMetadataCall { key }.abi_encode(),
        ];

        for (call, (_, text)) in calls.iter().zip(texts) {
            let output = harness.call(harness.bob, call.clone().into(), 100_000, true)?;
            assert!(output.is_success());
            assert_eq!(output.bytes, Bytes::from(text.abi_encode()));
        }

        // A token that is not in the zone is reported by the token, without asking Tempo.
        let requests = harness.l1_reader.storage_requests().len();
        harness.token = address!("20C0000000000000000000000000000000000999");
        for call in &calls {
            let output = harness.call(harness.bob, call.clone().into(), 100_000, true)?;
            assert!(output.is_revert());
            assert_eq!(
                output.bytes,
                Bytes::from(TIP20Error::uninitialized().abi_encode())
            );
        }
        assert_eq!(harness.l1_reader.storage_requests().len(), requests);

        // Before T17 the zone shows its own logo, which nobody can set.
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T16)?;
        let output = harness.call(harness.bob, calls[0].clone().into(), 100_000, true)?;
        assert_eq!(output.bytes, Bytes::from("".abi_encode()));
        assert!(harness.l1_reader.storage_requests().is_empty());
        Ok(())
    }

    /// The zone answers instead of the token, but a call costs what every call to the token costs.
    #[test]
    fn answered_views_pay_for_their_calldata() -> eyre::Result<()> {
        let cost_above_input = |key: String| -> eyre::Result<u64> {
            let mut harness = PrecompileHarness::new_at(TempoHardfork::T17)?;
            let call = ITIP20::extraMetadataCall { key }.abi_encode();
            let input = tempo_precompiles::input_cost(TempoHardfork::T17, call.len())?;
            let output = harness.call(harness.bob, call.into(), 100_000, true)?;
            assert_eq!(output.bytes, Bytes::from("".abi_encode()));
            Ok(output.gas_used - input)
        };
        assert_eq!(
            cost_above_input("isin".into())?,
            cost_above_input("isin".repeat(1_000))?
        );
        Ok(())
    }

    /// The zone holds no frozen tokens, so an account can always withdraw what it sees.
    #[test]
    fn frozen_tokens_of_an_account_on_tempo_do_not_matter() -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(TempoHardfork::T17)?;
        let account = harness.alice;
        let requests = harness.l1_reader.storage_requests().len();
        let output = harness.call(
            account,
            ITIP20::getFrozenTokensCall { account }.abi_encode().into(),
            100_000,
            true,
        )?;
        assert_eq!(output.bytes, Bytes::from(U256::ZERO.abi_encode()));
        assert_eq!(harness.l1_reader.storage_requests().len(), requests);
        Ok(())
    }

    #[test_case(TempoHardfork::T8, false)]
    #[test_case(TempoHardfork::T11, false)]
    #[test_case(TempoHardfork::T12, true)]
    #[test_case(TempoHardfork::T13, true)]
    fn burn_at_respects_t12_boundary(spec: TempoHardfork, active: bool) -> eyre::Result<()> {
        let mut harness = PrecompileHarness::new_at(spec)?;
        let calldata = ITIP20::burnAtCall {
            from: harness.alice,
            amount: U256::ONE,
        }
        .abi_encode();
        let admission = admit_at(&rules(), &calldata, harness.alice, spec);
        let expected = if active {
            assert!(matches!(admission, CallCheck::Revert(_)));
            Unauthorized {}.abi_encode()
        } else {
            assert!(matches!(admission, CallCheck::Continue));
            UnknownFunctionSelector {
                selector: ITIP20::burnAtCall::SELECTOR.into(),
            }
            .abi_encode()
        };
        let result = harness.call(harness.alice, calldata.into(), 100_000, false)?;
        assert!(result.is_revert());
        assert_eq!(result.bytes, Bytes::from(expected));
        assert_eq!(harness.balance_of(harness.alice)?, U256::from(1_000_000u64));
        Ok(())
    }
}

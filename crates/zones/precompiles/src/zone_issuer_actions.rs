//! Zone entry points of the TIP-1126 ledger, [`ZoneIssuerActions`].
//!
//! The ledger itself lives in `tempo-precompiles`, because TIP-20 settles a holder before every
//! balance change. [`ZoneInbox`](crate::ZoneInbox) applies the queued actions of issuers to it, and
//! holders claim here.

use alloy_primitives::Address;
use alloy_sol_types::SolInterface;
use evm2::precompiles::PrecompileResult;
use tempo_contracts::zones::IZoneIssuerActions;
use tempo_precompiles::{
    charge_input_cost, dispatch, dispatch::abi_decoder_config_for_spec, mutate, view,
    zone_issuer_actions::ZoneIssuerActions,
};

use crate::{
    execution::{CallCheck, CallRules},
    privacy::check_caller,
    storage::StorageCtx,
};

/// Keeps what a holder can claim private to the holder and the readers of its org.
pub(crate) struct ZoneIssuerActionsRules;

impl CallRules for ZoneIssuerActionsRules {
    fn admit(&self, data: &[u8], caller: Address) -> CallCheck {
        let Ok(call) = IZoneIssuerActions::IZoneIssuerActionsCalls::abi_decode_with_config(
            data,
            abi_decoder_config_for_spec(StorageCtx::default().spec()),
        ) else {
            // The dispatcher answers malformed or unknown calldata.
            return CallCheck::Continue;
        };

        // Intentionally exhaustive: an ABI addition must be classified here.
        match call {
            IZoneIssuerActions::IZoneIssuerActionsCalls::pendingDistribution(call) => {
                check_caller(caller, &[call.account])
            }
            IZoneIssuerActions::IZoneIssuerActionsCalls::claimDistributions(_)
            | IZoneIssuerActions::IZoneIssuerActionsCalls::payoutTokens(_)
            | IZoneIssuerActions::IZoneIssuerActionsCalls::isAssetCancelled(_) => {
                CallCheck::Continue
            }
        }
    }
}

/// Dispatches an ABI call to the ledger.
///
/// A claim doesn't ask ZoneIdentity: the ledger belongs to no org, so every payout would be refused.
pub(crate) fn call(calldata: &[u8], msg_sender: Address) -> PrecompileResult {
    if let Some(err) = charge_input_cost(&mut StorageCtx::default(), calldata) {
        return err;
    }
    let mut ledger = ZoneIssuerActions::new();

    dispatch!(
        calldata,
        |call| match call {
            IZoneIssuerActions::IZoneIssuerActionsCalls {
                claimDistributions(call) => mutate(call, msg_sender, |caller, call| {
                    ledger.claim(caller, call.asset, false)
                }),
                pendingDistribution(call) => view(call, |call| {
                    ledger.pending_distribution(call.asset, call.payoutToken, call.account)
                }),
                payoutTokens(call) => view(call, |call| ledger.payout_tokens(call.asset)),
                isAssetCancelled(call) => view(call, |call| ledger.is_asset_cancelled(call.asset)),
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, Bytes, IntoLogData, Log, U256, uint};
    use alloy_sol_types::{SolCall, SolError, SolValue};
    use evm2::precompiles::PrecompileHalt;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::{
        precompiles::UnknownFunctionSelector,
        zones::{Distribution, Unauthorized, ZoneIssuerActionsEvent},
    };
    use tempo_precompiles::{
        PATH_USD_ADDRESS, input_cost,
        storage::{ContractStorage, Handler},
        test_util::{TIP20Setup, TIP403Setup},
        tip20::{TIP20Error, TIP20Event},
        zone_issuer_actions::ZONE_ISSUER_ACTIONS_ADDRESS,
    };

    use crate::{
        test_utils::{PrecompileStatus, ZoneEnv, ZoneSpec, call_precompile},
        zone_identity::ZoneIdentity,
    };

    const PORTAL: Address = Address::repeat_byte(0x42);
    const SEQUENCER: Address = Address::repeat_byte(0x5e);
    const ISSUER: Address = Address::repeat_byte(0x15);
    const ALICE: Address = Address::repeat_byte(0xa1);
    const BOB: Address = Address::repeat_byte(0xb0);
    const ONE: U256 = uint!(1_000_000_000_000_000_000_U256);

    /// A zone in which Alice holds 100 of the returned stock and can claim as many pathUSD.
    fn zone_with_a_payout(path_usd: TIP20Setup) -> eyre::Result<(ZoneEnv, Address)> {
        let mut env = ZoneSpec {
            portal: PORTAL,
            sequencer: SEQUENCER,
            hardfork: TempoHardfork::T17,
            tokens: vec![path_usd],
            ..Default::default()
        }
        .apply()?;
        let asset = env.with_storage(|| -> tempo_precompiles::Result<_> {
            let asset = TIP20Setup::create("ACME", "ACME", ISSUER)
                .with_salt(B256::with_last_byte(1))
                .with_issuer(ISSUER)
                .with_mint(ALICE, U256::from(100))
                .apply()?
                .address();
            ZoneIssuerActions::new().apply_distribution(&Distribution {
                asset,
                payoutToken: PATH_USD_ADDRESS,
                rate: ONE,
                funding: U256::from(100),
                cancelAsset: false,
                refundRecipient: ISSUER,
            })?;
            Ok(asset)
        })?;
        Ok((env, asset))
    }

    fn claim(asset: Address) -> Vec<u8> {
        IZoneIssuerActions::claimDistributionsCall { asset }.abi_encode()
    }

    fn pending(asset: Address, account: Address) -> Vec<u8> {
        IZoneIssuerActions::pendingDistributionCall {
            asset,
            payoutToken: PATH_USD_ADDRESS,
            account,
        }
        .abi_encode()
    }

    #[test]
    fn a_holder_claims_what_it_is_owed() -> eyre::Result<()> {
        let (mut env, asset) = zone_with_a_payout(TIP20Setup::path_usd(ISSUER))?;
        // The ledger belongs to no org, so a claim must not be treated as a transfer.
        env.write_portal(0, |portal| portal.identity_enforced.write(true));

        let earlier = env.ctx.logs().len();
        let output = env.call(ALICE, ZONE_ISSUER_ACTIONS_ADDRESS, claim(asset))?;

        assert!(output.is_success() && output.bytes.is_empty(), "{output:?}");
        let amount = U256::from(100);
        assert_eq!(env.balance(PATH_USD_ADDRESS, ALICE), amount);
        assert_eq!(
            env.ctx.logs()[earlier..],
            [
                Log {
                    address: PATH_USD_ADDRESS,
                    data: TIP20Event::transfer(ZONE_ISSUER_ACTIONS_ADDRESS, ALICE, amount)
                        .into_log_data(),
                },
                Log {
                    address: ZONE_ISSUER_ACTIONS_ADDRESS,
                    data: ZoneIssuerActionsEvent::distribution_claimed(
                        ALICE,
                        asset,
                        PATH_USD_ADDRESS,
                        amount,
                    )
                    .into_log_data(),
                },
            ]
        );

        // Nothing left, and nothing at all for others.
        let earlier = env.ctx.logs().len();
        for caller in [ALICE, BOB] {
            let output = env.call(caller, ZONE_ISSUER_ACTIONS_ADDRESS, claim(asset))?;
            assert!(output.is_success(), "{output:?}");
        }
        assert_eq!(env.ctx.logs().len(), earlier);
        Ok(())
    }

    #[test]
    fn a_claim_fails_like_the_token_it_should_pay() -> eyre::Result<()> {
        let (mut env, asset) = zone_with_a_payout(
            TIP20Setup::path_usd(ISSUER).with_transfer_policy(TIP403Setup::whitelist(ISSUER)),
        )?;

        let output = env.call(ALICE, ZONE_ISSUER_ACTIONS_ADDRESS, claim(asset))?;
        assert!(output.is_revert());
        assert_eq!(output.bytes, TIP20Error::policy_forbids().abi_encode());

        let output = env.static_call(ALICE, ZONE_ISSUER_ACTIONS_ADDRESS, claim(asset))?;
        assert_eq!(
            output.status,
            PrecompileStatus::Halt(PrecompileHalt::Other(
                "state change during static call".into()
            ))
        );

        let output = env.call(ALICE, ZONE_ISSUER_ACTIONS_ADDRESS, [0xde, 0xad, 0xbe, 0xef])?;
        assert!(output.is_revert());
        assert_eq!(
            output.bytes,
            UnknownFunctionSelector {
                selector: [0xde, 0xad, 0xbe, 0xef].into(),
            }
            .abi_encode()
        );
        assert_eq!(output.gas_used, input_cost(TempoHardfork::T17, 4)?);
        Ok(())
    }

    /// Only a payout that the token refuses is left out of a claim. Any other error fails the claim,
    /// even if it already paid something.
    #[test]
    fn a_claim_that_runs_out_of_gas_fails() -> eyre::Result<()> {
        let claim_with_gas = |gas| -> eyre::Result<_> {
            let (mut env, asset) = zone_with_a_payout(TIP20Setup::path_usd(ISSUER))?;
            env.with_storage(|| {
                ZoneIssuerActions::new().apply_distribution(&Distribution {
                    asset,
                    payoutToken: asset,
                    rate: ONE,
                    funding: U256::from(100),
                    cancelAsset: false,
                    refundRecipient: ISSUER,
                })
            })?;
            Ok(call_precompile(
                &mut env.ctx,
                &mut env.precompiles,
                ALICE,
                &claim(asset),
                gas,
                false,
                ZONE_ISSUER_ACTIONS_ADDRESS,
                ZONE_ISSUER_ACTIONS_ADDRESS,
            )?)
        };
        let output = claim_with_gas(u64::MAX)?;
        assert!(output.is_success(), "{output:?}");

        // The event of the second payout is the last thing it pays for.
        let output = claim_with_gas(output.gas_used - 1)?;
        assert_eq!(
            output.status,
            PrecompileStatus::Halt(PrecompileHalt::OutOfGas)
        );
        Ok(())
    }

    #[test]
    fn only_a_holder_and_its_org_see_what_it_can_claim() -> eyre::Result<()> {
        let (mut env, asset) = zone_with_a_payout(TIP20Setup::path_usd(ISSUER))?;
        let [org_admin, org_reader, other_admin] = [0x21, 0x22, 0x23].map(Address::repeat_byte);
        env.with_storage(|| -> crate::ZoneResult<()> {
            let mut identity = ZoneIdentity::new();
            let org = identity.create_org(ISSUER, ISSUER, org_admin)?;
            identity.add_members(org_admin, org, &[ALICE])?;
            identity.set_reader(org_admin, org, &[org_reader], true)?;
            let other = identity.create_org(ISSUER, ISSUER, other_admin)?;
            identity.add_members(other_admin, other, &[BOB])
        })
        .unwrap();

        for caller in [ALICE, org_admin, org_reader] {
            let output =
                env.static_call(caller, ZONE_ISSUER_ACTIONS_ADDRESS, pending(asset, ALICE))?;
            assert!(output.is_success(), "{caller}");
            assert_eq!(output.bytes, Bytes::from(U256::from(100).abi_encode()));
        }
        for caller in [BOB, other_admin, ISSUER, SEQUENCER, Address::ZERO] {
            let output =
                env.static_call(caller, ZONE_ISSUER_ACTIONS_ADDRESS, pending(asset, ALICE))?;
            assert!(output.is_revert(), "{caller}");
            assert_eq!(output.bytes, Bytes::from(Unauthorized {}.abi_encode()));
        }
        Ok(())
    }

    #[test]
    fn what_an_issuer_did_with_an_asset_is_public() -> eyre::Result<()> {
        let (mut env, asset) = zone_with_a_payout(TIP20Setup::path_usd(ISSUER))?;

        for (asset, tokens) in [(asset, vec![PATH_USD_ADDRESS]), (PATH_USD_ADDRESS, vec![])] {
            let call = IZoneIssuerActions::payoutTokensCall { asset }.abi_encode();
            let output = env.static_call(BOB, ZONE_ISSUER_ACTIONS_ADDRESS, call)?;
            assert_eq!(output.bytes, Bytes::from(tokens.abi_encode()));
        }

        env.with_storage(|| {
            ZoneIssuerActions::new().apply_distribution(&Distribution {
                asset: PATH_USD_ADDRESS,
                payoutToken: Address::ZERO,
                rate: U256::ZERO,
                funding: U256::ZERO,
                cancelAsset: true,
                refundRecipient: ISSUER,
            })
        })?;
        for (asset, cancelled) in [(asset, false), (PATH_USD_ADDRESS, true)] {
            let call = IZoneIssuerActions::isAssetCancelledCall { asset }.abi_encode();
            let output = env.static_call(BOB, ZONE_ISSUER_ACTIONS_ADDRESS, call)?;
            assert_eq!(output.bytes, Bytes::from(cancelled.abi_encode()));
        }
        Ok(())
    }
}

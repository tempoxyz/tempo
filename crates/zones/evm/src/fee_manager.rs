//! Adapter between Tempo's protocol fee hooks and the Zone fee manager.

use alloy_primitives::{Address, U256};
use evm2::{Evm, registry::HandlerResult};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::DECIMALS as TIP20_DECIMALS;
use tempo_evm::{
    ProtocolFeeContext, ProtocolFeeManager, ResolvedFeeToken, TempoEvmTypes,
    TempoInvalidTransaction, TempoStateAccess, TempoTx, TempoTxEnv,
};
use tempo_precompiles::{
    error::Result,
    storage::{ContractStorage, StorageActions},
    tip20::TIP20Token,
    zone_issuer_actions::ZoneIssuerActions,
};
use zone_precompiles::ZoneFeeManager;

/// Resolves the fee token selected by a Zone transaction against the supplied state view.
///
/// Both protocol execution and RPC gas allowance use this function so omitted fee tokens always
/// resolve through the Zone fee manager at the state being executed or simulated.
///
/// The default is set at genesis and never changes. From T17 its issuer can cancel it (TIP-1126).
/// The default is then the token its holders are paid in or, if there is none, still the cancelled
/// one, which [`ZoneProtocolFeeManager::validate_fee_token`] refuses.
pub(crate) fn resolve_fee_token<S, M>(
    state: &mut S,
    tx: &TempoTxEnv,
    spec: TempoHardfork,
    actions: StorageActions,
) -> Result<Address>
where
    S: TempoStateAccess<M>,
{
    if let Some(token) = tx.fee_token() {
        return Ok(token);
    }

    state.with_read_only_storage_ctx(spec, actions, || {
        let default = ZoneFeeManager::new().default_fee_token()?;
        if !spec.is_t17() {
            return Ok(default);
        }

        let successor = ZoneIssuerActions::new().convert(default, U256::ZERO)?;
        Ok(successor.map_or(default, |(token, _)| token))
    })
}

/// Resolves and collects fees without Tempo token preferences or FeeAMM settlement.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ZoneProtocolFeeManager;

impl ZoneProtocolFeeManager {
    pub(crate) const fn new() -> Self {
        Self
    }
}

impl ProtocolFeeManager for ZoneProtocolFeeManager {
    fn get_fee_token(
        &self,
        host: &mut Evm<'_, TempoEvmTypes>,
        tx: &TempoTxEnv,
        _fee_payer: Address,
        _max_fee: U256,
        spec: TempoHardfork,
    ) -> Result<ResolvedFeeToken> {
        // Tempo's transaction handler calls this hook. The trait default reads the L1
        // TipFeeManager, so Zones must override it to resolve their genesis-configured default.
        let actions = host.ext().actions.clone();
        resolve_fee_token(host, tx, spec, actions).map(ResolvedFeeToken::Selected)
    }

    fn validate_fee_token(
        &self,
        host: &mut Evm<'_, TempoEvmTypes>,
        fee_token: Address,
        spec: TempoHardfork,
    ) -> HandlerResult<()> {
        let actions = host.ext().actions.clone();
        let valid = host.with_read_only_storage_ctx(spec, actions, || -> Result<bool> {
            // The handler validates the TIP-20 prefix before entering this hook.
            let token = TIP20Token::from_address_unchecked(fee_token);
            if !token.is_initialized()? {
                return Ok(false);
            }

            // Fees are computed for 6 decimals, and balances of a cancelled token can't change.
            Ok(!spec.is_t17()
                || (token.decimals()? == TIP20_DECIMALS
                    && !ZoneIssuerActions::new().is_asset_cancelled(fee_token)?))
        })?;

        if !valid {
            return Err(TempoInvalidTransaction::InvalidFeeToken(fee_token).into());
        }

        Ok(())
    }

    fn collect_fee_pre_tx(
        &self,
        ctx: ProtocolFeeContext<'_, '_>,
        fee_payer: Address,
        fee_token: Address,
        max_amount: U256,
        beneficiary: Address,
        _skip_liquidity_check: bool,
    ) -> Result<Address> {
        ctx.enter(|| {
            ZoneFeeManager::new().collect_fee_pre_tx(fee_payer, fee_token, max_amount, beneficiary)
        })
    }

    fn collect_fee_post_tx(
        &self,
        ctx: ProtocolFeeContext<'_, '_>,
        fee_payer: Address,
        actual_spending: U256,
        refund_amount: U256,
        fee_token: Address,
        beneficiary: Address,
    ) -> Result<U256> {
        ctx.enter(|| {
            ZoneFeeManager::new().collect_fee_post_tx(
                fee_payer,
                actual_spending,
                refund_amount,
                fee_token,
                beneficiary,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, Bytes, U256, address};
    use evm2::{
        bytecode::Bytecode,
        evm::{AccountInfo, InMemoryDB},
        registry::HandlerError,
    };
    use reth_evm::BlockExecutorFactory;
    use reth_primitives_traits::Recovered;
    use tempo_contracts::zones::Distribution;
    use tempo_evm::TempoEvmEnv;
    use tempo_precompiles::{
        storage::StorageCtx,
        test_util::TIP20Setup,
        tip20::{rewards::ACC_PRECISION, tip20_slots},
    };
    use tempo_primitives::{
        TempoTxEnvelope,
        transaction::{TempoSignature, TempoTransaction},
    };
    use zone_precompiles::{ZONE_FEE_MANAGER_ADDRESS, test_utils::MockL1Reader, zone_fee_manager};

    use crate::{L1OverlayDB, ZoneEvm, zone_evm::tests::config};

    fn tx_env(fee_token: Option<Address>) -> TempoTxEnv {
        Recovered::new_unchecked(
            TempoTxEnvelope::AA(
                TempoTransaction {
                    fee_token,
                    ..Default::default()
                }
                .into_signed(TempoSignature::default()),
            ),
            Address::ZERO,
        )
        .into()
    }

    #[test]
    fn resolves_explicit_token_or_zone_default() {
        let default_token = address!("0x20c00000000000000000000000000000000000d1");
        let explicit_token = address!("0x20c00000000000000000000000000000000000e1");
        let mut db = InMemoryDB::default();
        db.insert_account_info(&ZONE_FEE_MANAGER_ADDRESS, AccountInfo::default());
        db.insert_account_storage(
            &ZONE_FEE_MANAGER_ADDRESS,
            &zone_fee_manager::slots::DEFAULT_FEE_TOKEN,
            &U256::from_be_slice(default_token.as_slice()),
        );
        let mut evm = config(MockL1Reader::default()).evm_with_env(db, TempoEvmEnv::default());

        assert_eq!(
            resolve_fee_token(
                &mut evm,
                &tx_env(None),
                TempoHardfork::T1,
                StorageActions::disabled(),
            )
            .unwrap(),
            default_token,
        );
        assert_eq!(
            resolve_fee_token(
                &mut evm,
                &tx_env(Some(explicit_token)),
                TempoHardfork::T1,
                StorageActions::disabled(),
            )
            .unwrap(),
            explicit_token,
        );
    }

    #[test]
    fn accepts_any_initialized_zone_tip20_as_a_fee_token() {
        let initialized_token = address!("0x20c00000000000000000000000000000000000e1");
        let missing_token = address!("0x20c00000000000000000000000000000000000e2");
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &initialized_token,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        let mut evm = config(MockL1Reader::default()).evm_with_env(db, TempoEvmEnv::default());
        let manager = ZoneProtocolFeeManager::new();

        assert!(
            manager
                .validate_fee_token(&mut evm, initialized_token, TempoHardfork::T9)
                .is_ok()
        );
        assert!(matches!(
            manager.validate_fee_token(&mut evm, missing_token, TempoHardfork::T9),
            Err(HandlerError::External(error))
                if error.downcast_ref::<TempoInvalidTransaction>()
                    == Some(&TempoInvalidTransaction::InvalidFeeToken(missing_token))
        ));
    }

    /// Creates `N` tokens in a zone that has none of its own state yet, sets the first one as the
    /// default fee token, and hands them to `setup`.
    fn evm_with_tokens<const N: usize>(
        setup: impl FnOnce([Address; N]) -> Result<()>,
    ) -> (ZoneEvm<'static>, [Address; N]) {
        let env = TempoEvmEnv {
            spec: TempoHardfork::T17,
            ..Default::default()
        };
        let mut evm = config(MockL1Reader::default()).evm_with_env(InMemoryDB::default(), env);
        // The tokens' metadata is read from Tempo, which needs a block to read it at.
        evm.database_as::<L1OverlayDB<InMemoryDB, MockL1Reader>>()
            .unwrap()
            .l1_state()
            .begin_transaction(U256::ZERO);
        let tokens = StorageCtx::enter_evm(&mut evm, || {
            let mut tokens = [Address::ZERO; N];
            for (token, salt) in tokens.iter_mut().zip(1..) {
                *token = TIP20Setup::create("USD", "USD", Address::repeat_byte(0xad))
                    .with_salt(B256::with_last_byte(salt))
                    .apply()?
                    .address();
            }
            ZoneFeeManager::new().initialize(tokens[0])?;
            setup(tokens)?;
            Result::Ok(tokens)
        });
        (evm, tokens.unwrap())
    }

    /// Cancels `asset`, whose holders get one `payout_token` for each unit, or nothing.
    fn cancel(asset: Address, payout_token: Option<Address>) -> Result<()> {
        ZoneIssuerActions::new().apply_distribution(&Distribution {
            asset,
            payoutToken: payout_token.unwrap_or_default(),
            rate: payout_token.map_or(U256::ZERO, |_| ACC_PRECISION),
            funding: U256::ZERO,
            cancelAsset: true,
            refundRecipient: Address::ZERO,
        })?;
        Ok(())
    }

    #[test]
    fn a_fee_token_has_6_decimals_and_is_not_cancelled_from_t17() {
        let (mut evm, [usd, stock, cancelled]) = evm_with_tokens(|[_, stock, cancelled]| {
            StorageCtx.sstore(stock, tip20_slots::DECIMALS, U256::from(18))?;
            cancel(cancelled, None)
        });

        for (token, valid_from_t17) in [(usd, true), (stock, false), (cancelled, false)] {
            for (spec, valid) in [
                (TempoHardfork::T16, true),
                (TempoHardfork::T17, valid_from_t17),
            ] {
                let result =
                    ZoneProtocolFeeManager::new().validate_fee_token(&mut evm, token, spec);
                assert_eq!(result.is_ok(), valid, "{token} {spec:?}: {result:?}");
                if let Err(error) = result {
                    assert_eq!(
                        error.external_ref::<TempoInvalidTransaction>(),
                        Some(&TempoInvalidTransaction::InvalidFeeToken(token))
                    );
                }
            }
        }
    }

    #[test]
    fn the_default_fee_token_follows_its_cancellation_from_t17() {
        for cancelled in 0..=3 {
            let (mut evm, tokens) = evm_with_tokens(|tokens: [_; 3]| {
                for i in 0..cancelled {
                    // The last of the three has no successor.
                    cancel(tokens[i], tokens.get(i + 1).copied())?;
                }
                Ok(())
            });
            let mut resolve = |fee_token, spec| {
                resolve_fee_token(
                    &mut evm,
                    &tx_env(fee_token),
                    spec,
                    StorageActions::disabled(),
                )
                .unwrap()
            };

            let default = tokens[0];
            assert_eq!(resolve(None, TempoHardfork::T16), default);
            // Without a successor it stays the cancelled token, which is no valid fee token.
            let successor = tokens.get(cancelled).copied().unwrap_or(default);
            assert_eq!(resolve(None, TempoHardfork::T17), successor);
            assert_eq!(resolve(Some(default), TempoHardfork::T17), default);
        }
    }
}

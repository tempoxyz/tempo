use crate::{TempoEvmTypes, TempoInvalidTransaction, TempoTxEnv};
use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, Bytes, LogData, TxKind, U256};
use alloy_sol_types::SolCall;
use commonware_codec::DecodeExt as _;
use commonware_cryptography::{
    bls12381::{dkg::feldman_desmedt::Output, primitives::variant::MinSig},
    ed25519::PublicKey,
};
use commonware_utils::ordered;
use core::marker::PhantomData;
use evm2::{
    DatabaseError, Evm,
    evm::{AccountInfo, Database, DynDatabase, StateCheckpoint},
    registry::{HandlerError, HandlerResult},
};
use std::net::{IpAddr, SocketAddr};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;
use tempo_precompiles::{
    error::{Result as TempoResult, TempoPrecompileError},
    storage::{
        ConfigCommitmentWriteGas, Handler, PrecompileStorageProvider, Slot, StorageAction,
        StorageActions, StorageCtx, StorageKey, account_config_commitment,
        bytes_like::BytesLikeHandler,
    },
    tip20::{ITIP20, TIP20Error, TIP20Token, USD_CURRENCY, tip20_slots},
    validator_config_v2::{IValidatorConfigV2, ValidatorConfigV2, ValidatorConfigV2Error},
};
use tempo_primitives::{TempoAddressExt, TempoBlockEnv, TempoTxEnvelope};

/// The part of `ValidatorConfigV2` in the pre-state of a boundary block that sets the next DKG
/// ceremony.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgCeremonyConfig {
    /// The active validators, who are the players of the next ceremony.
    pub active_validators: Vec<IValidatorConfigV2::Validator>,
    /// The epoch of the next full DKG ceremony.
    pub next_full_dkg_epoch: u64,
}

impl DkgCeremonyConfig {
    /// Returns the DKG outcome that the boundary block before `epoch` carries for the ceremony
    /// `output`.
    ///
    /// The players of the ceremony in `epoch` are the active validators. Like consensus
    /// (`read_active_peers` in tempo-consensus), this skips validators whose public key or
    /// endpoints do not decode, and counts each public key once.
    pub fn boundary_outcome(
        self,
        epoch: u64,
        output: Output<MinSig, PublicKey>,
    ) -> OnchainDkgOutcome {
        let next_players = ordered::Set::from_iter_dedup(
            self.active_validators
                .into_iter()
                .filter(|validator| {
                    validator.ingress.parse::<SocketAddr>().is_ok()
                        && validator.egress.parse::<IpAddr>().is_ok()
                })
                .filter_map(|validator| {
                    PublicKey::decode(commonware_codec::Copying(validator.publicKey.as_slice()))
                        .ok()
                }),
        );
        OnchainDkgOutcome {
            epoch,
            output,
            next_players,
            is_next_full_dkg: self.next_full_dkg_epoch == epoch,
        }
    }
}

/// Returns true if the calldata is for a TIP-20 function that should trigger fee token inference.
/// `transfer` and `transferWithMemo` always qualify. `distributeReward` qualifies only before T7,
/// when the call still moves tokens.
pub(crate) fn is_tip20_fee_inference_call(spec: TempoHardfork, input: &[u8]) -> bool {
    input.first_chunk::<4>().is_some_and(|&s| {
        matches!(
            s,
            ITIP20::transferCall::SELECTOR | ITIP20::transferWithMemoCall::SELECTOR
        ) || (!spec.is_t7() && s == ITIP20::distributeRewardCall::SELECTOR)
    })
}

/// Helper trait to abstract over different representations of Tempo transactions.
#[auto_impl::auto_impl(&, Arc)]
pub trait TempoTx {
    /// Returns the transaction's `feeToken` field, if configured.
    fn fee_token(&self) -> Option<Address>;

    /// Returns true if this is an AA transaction.
    fn is_aa(&self) -> bool;

    /// Returns an iterator over the transaction's calls.
    fn calls(&self) -> impl Iterator<Item = (TxKind, &Bytes)>;

    /// Returns the transaction's caller address.
    fn caller(&self) -> Address;
}

impl TempoTx for TempoTxEnv {
    fn fee_token(&self) -> Option<Address> {
        self.evm_tx().fee_token()
    }

    fn is_aa(&self) -> bool {
        self.evm_tx().is_aa()
    }

    fn calls(&self) -> impl Iterator<Item = (TxKind, &Bytes)> {
        self.evm_tx().calls()
    }

    fn caller(&self) -> Address {
        self.evm_tx().signer()
    }
}

impl TempoTx for Recovered<TempoTxEnvelope> {
    fn fee_token(&self) -> Option<Address> {
        self.inner().fee_token()
    }

    fn is_aa(&self) -> bool {
        self.inner().is_aa()
    }

    fn calls(&self) -> impl Iterator<Item = (TxKind, &Bytes)> {
        self.inner().calls()
    }

    fn caller(&self) -> Address {
        self.signer()
    }
}

/// Helper trait to perform Tempo-specific operations on top of different state providers.
///
/// We provide implementations for EVM2 databases and live EVM state.
///
/// The generic marker is used as a workaround to avoid conflicting implementations.
pub trait TempoStateAccess<M = ()> {
    /// Returns [`AccountInfo`] for the given address.
    fn basic(&mut self, address: Address) -> Result<AccountInfo, DatabaseError>;

    /// Returns the storage value for the given address and key.
    fn sload(&mut self, address: Address, key: U256) -> Result<U256, DatabaseError>;

    /// Reads a slot for the read-only storage provider. Load the account first so that
    /// account errors precede slot errors, and warm both on a live EVM.
    fn sload_with_account(&mut self, address: Address, key: U256) -> TempoResult<U256> {
        self.basic(address)?;
        Ok(self.sload(address, key)?)
    }

    /// Returns a read-only storage provider for the given spec.
    fn with_read_only_storage_ctx<R>(
        &mut self,
        spec: TempoHardfork,
        actions: StorageActions,
        f: impl FnOnce() -> R,
    ) -> R
    where
        Self: Sized,
    {
        StorageCtx::enter(
            &mut ReadOnlyStorageProvider::new(self, spec).with_actions(actions),
            f,
        )
    }

    /// Checks if the given TIP20 token has USD currency.
    ///
    /// IMPORTANT: Caller must ensure `fee_token` has a valid TIP20 prefix.
    fn is_tip20_usd(
        &mut self,
        spec: TempoHardfork,
        fee_token: Address,
        actions: StorageActions,
    ) -> TempoResult<bool>
    where
        Self: Sized,
    {
        self.with_read_only_storage_ctx(spec, actions, || {
            let currency = tip20_currency(fee_token);
            Ok(currency.len()? == USD_CURRENCY.len() && currency.read()? == USD_CURRENCY)
        })
    }

    /// Ensures the given TIP20 token uses USD currency.
    ///
    /// IMPORTANT: Caller must ensure `fee_token` has a valid TIP20 prefix.
    fn ensure_tip20_usd(
        &mut self,
        spec: TempoHardfork,
        fee_token: Address,
        actions: StorageActions,
    ) -> HandlerResult<()>
    where
        Self: Sized,
    {
        self.with_read_only_storage_ctx(spec, actions, || {
            let currency = tip20_currency(fee_token);
            let len = currency.len()?;

            let currency = if len > 31 {
                format!("<{len} bytes>")
            } else {
                currency.read()?
            };

            if currency != USD_CURRENCY {
                return Ok(Err(HandlerError::external(
                    TempoInvalidTransaction::FeeTokenNotUsdCurrency {
                        address: fee_token,
                        currency,
                    },
                )));
            }

            Ok::<_, TempoPrecompileError>(Ok(()))
        })?
    }

    /// Checks if the given token can be used as a fee token.
    fn is_valid_fee_token(
        &mut self,
        spec: TempoHardfork,
        fee_token: Address,
        actions: StorageActions,
    ) -> TempoResult<bool>
    where
        Self: Sized,
    {
        // Must have TIP20 prefix to be a valid fee token
        if !fee_token.is_tip20() {
            return Ok(false);
        }

        // Ensure the currency is USD
        self.is_tip20_usd(spec, fee_token, actions)
    }

    /// Checks if a fee token is paused.
    fn is_fee_token_paused(
        &mut self,
        spec: TempoHardfork,
        fee_token: Address,
        actions: StorageActions,
    ) -> TempoResult<bool>
    where
        Self: Sized,
    {
        self.with_read_only_storage_ctx(spec, actions, || {
            let token = TIP20Token::from_address(fee_token)?;
            token.paused()
        })
    }

    /// Returns the balance of the given token for the given account.
    ///
    /// Returns `InvalidToken` if the address lacks the TIP-20 prefix.
    fn get_token_balance(
        &mut self,
        token: Address,
        account: Address,
        spec: TempoHardfork,
        actions: StorageActions,
    ) -> TempoResult<U256>
    where
        Self: Sized,
    {
        self.with_read_only_storage_ctx(spec, actions, || {
            if !token.is_tip20() {
                return Err(TIP20Error::invalid_token().into());
            }
            Slot::<U256>::new(account.mapping_slot(tip20_slots::BALANCES), token).read()
        })
    }

    /// Resolves the fee recipient registered for `proposer` in `ValidatorConfigV2`.
    ///
    /// Returns `None` before T2, when V2 is not initialized as of the parent block, or when
    /// `proposer` has no V2 record. A registered zero fee recipient is returned as
    /// `Some(Address::ZERO)`, which burns the fees. Reads bypass the journal, so this must be
    /// called before any changes of the current block are committed to see the parent state.
    fn proposer_fee_recipient(
        &mut self,
        spec: TempoHardfork,
        block_number: U256,
        proposer: B256,
    ) -> TempoResult<Option<Address>>
    where
        Self: Sized,
    {
        if !spec.is_t2() {
            return Ok(None);
        }
        let parent_number = block_number.saturating_to::<u64>().saturating_sub(1);

        // Read-only access keeps the slots out of the journal so gas accounting is unaffected.
        self.with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
            let config = ValidatorConfigV2::default();
            if !config.is_initialized()? || config.get_initialized_at_height()? > parent_number {
                return Ok(None);
            }
            match config.validator_by_public_key(proposer) {
                Ok(v) => Ok(Some(v.feeRecipient)),
                Err(TempoPrecompileError::ValidatorConfigV2Error(
                    ValidatorConfigV2Error::ValidatorNotFound(_),
                )) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    /// Returns the configuration of the DKG ceremony that the boundary block `block_number`
    /// starts, from `ValidatorConfigV2` in its pre-state.
    ///
    /// Returns `None` when V2 is not initialized as of the parent block. Such boundaries took
    /// their players from ValidatorConfig V1, so their outcomes are not derived from V2.
    ///
    /// Reads bypass the journal, so this must be called before any changes of the boundary block
    /// are committed to see the parent state.
    fn dkg_ceremony_config(
        &mut self,
        spec: TempoHardfork,
        block_number: u64,
    ) -> TempoResult<Option<DkgCeremonyConfig>>
    where
        Self: Sized,
    {
        let parent_number = block_number.saturating_sub(1);
        self.with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
            let config = ValidatorConfigV2::default();
            if !config.is_initialized()? || config.get_initialized_at_height()? > parent_number {
                return Ok(None);
            }
            Ok(Some(DkgCeremonyConfig {
                active_validators: config.get_active_validators()?,
                next_full_dkg_epoch: config.get_next_network_identity_rotation_epoch()?,
            }))
        })
    }
}

impl<DB: Database> TempoStateAccess<()> for DB {
    fn basic(&mut self, address: Address) -> Result<AccountInfo, DatabaseError> {
        self.get_account(&address)
            .map(Option::unwrap_or_default)
            .map_err(|error| {
                let fatal = DB::is_fatal(&error);
                DatabaseError::new(error, fatal)
            })
    }

    fn sload(&mut self, address: Address, key: U256) -> Result<U256, DatabaseError> {
        self.get_storage(&address, &key).map_err(|error| {
            let fatal = DB::is_fatal(&error);
            DatabaseError::new(error, fatal)
        })
    }
}

impl TempoStateAccess<((),)> for Evm<'_, TempoEvmTypes> {
    fn basic(&mut self, address: Address) -> Result<AccountInfo, DatabaseError> {
        self.state_mut().account(&address).map(|mut account| {
            account.warm();
            account.get().cloned().unwrap_or_default()
        })
    }

    fn sload(&mut self, address: Address, key: U256) -> Result<U256, DatabaseError> {
        self.state_mut()
            .storage_slot(&address, key)
            .map(|mut slot| {
                slot.warm();
                slot.current()
            })
    }

    fn sload_with_account(&mut self, address: Address, key: U256) -> TempoResult<U256> {
        // Keep the account handle instead of cloning its info and looking it up again.
        let mut account = self.state_mut().account(&address)?;
        account.warm();
        let (slot, _) = account.storage().into_slot_with_skip_and_warm(key, false)?;
        Ok(slot.current())
    }
}

impl TempoStateAccess<((), ())> for &mut dyn DynDatabase {
    fn basic(&mut self, address: Address) -> Result<AccountInfo, DatabaseError> {
        self.get_account(&address).map(Option::unwrap_or_default)
    }

    fn sload(&mut self, address: Address, key: U256) -> Result<U256, DatabaseError> {
        self.get_storage(&address, &key)
    }
}

impl<T: reth_storage_api::StateProvider> TempoStateAccess<((), (), ())> for T {
    fn basic(&mut self, address: Address) -> Result<AccountInfo, DatabaseError> {
        self.basic_account(&address)
            .map(Option::unwrap_or_default)
            .map(Into::into)
            .map_err(|error| DatabaseError::new(error, true))
    }

    fn sload(&mut self, address: Address, key: U256) -> Result<U256, DatabaseError> {
        self.storage(address, key.into())
            .map(Option::unwrap_or_default)
            .map_err(|error| DatabaseError::new(error, true))
    }
}

/// Read-only storage provider that wraps a `TempoStateAccess`.
///
/// Implements `PrecompileStorageProvider` by delegating read operations to the backend
/// and returning errors for write operations.
///
/// The marker generic `M` selects which `TempoStateAccess<M>` impl to use for the backend.
struct ReadOnlyStorageProvider<'a, S, M = ()> {
    state: &'a mut S,
    spec: TempoHardfork,
    actions: Option<StorageActions>,
    _marker: PhantomData<M>,
}

impl<'a, S, M> ReadOnlyStorageProvider<'a, S, M>
where
    S: TempoStateAccess<M>,
{
    /// Creates a new read-only storage provider.
    fn new(state: &'a mut S, spec: TempoHardfork) -> Self {
        Self {
            state,
            spec,
            actions: None,
            _marker: PhantomData,
        }
    }

    fn with_actions(mut self, actions: StorageActions) -> Self {
        self.actions = Some(actions);
        self
    }
}

impl<S, M> PrecompileStorageProvider for ReadOnlyStorageProvider<'_, S, M>
where
    S: TempoStateAccess<M>,
{
    fn spec(&self) -> TempoHardfork {
        self.spec
    }

    fn storage_actions(&self) -> StorageActions {
        self.actions
            .clone()
            .unwrap_or_else(StorageActions::disabled)
    }

    fn amsterdam_eip8037_enabled(&self) -> bool {
        // Read-only context never executes TIP-1016 state gas paths (set_code, fill_state_gas);
        // the flag is not propagated through `with_read_only_storage_ctx`, so default to `false`.
        false
    }

    fn gas_limit(&self) -> u64 {
        0
    }

    fn is_static(&self) -> bool {
        // read-only operations should always be static
        true
    }

    fn sload(&mut self, address: Address, key: U256) -> TempoResult<U256> {
        let value = self.state.sload_with_account(address, key)?;

        if let Some(actions) = &self.actions {
            actions.record(StorageAction::Sload(address, key, value));
        }

        Ok(value)
    }

    fn with_account_info(
        &mut self,
        address: Address,
        f: &mut dyn FnMut(&AccountInfo),
    ) -> TempoResult<()> {
        let info = self.state.basic(address)?;
        f(&info);
        Ok(())
    }

    fn with_warm_caller_info(
        &mut self,
        address: Address,
        f: &mut dyn FnMut(&AccountInfo),
    ) -> TempoResult<()> {
        // Read-only context charges no gas and tracks no warm set, so every read is already free.
        self.with_account_info(address, f)
    }

    // No-op methods are unimplemented in read-only context.
    fn chain_id(&self) -> u64 {
        unreachable!("'chain_id' not implemented in read-only context yet")
    }

    fn block_env(&self) -> &TempoBlockEnv {
        unreachable!("'block_env' not implemented in read-only context yet")
    }

    fn tload(&mut self, _: Address, _: U256) -> TempoResult<U256> {
        unreachable!("'tload' not implemented in read-only context yet")
    }

    fn gas_used(&self) -> u64 {
        unreachable!("'gas_used' not implemented in read-only context yet")
    }

    fn state_gas_used(&self) -> i64 {
        unreachable!("'state_gas_used' not implemented in read-only context yet")
    }

    fn state_gas_spilled(&self) -> u64 {
        unreachable!("'state_gas_spilled' not implemented in read-only context yet")
    }

    fn gas_refunded(&self) -> i64 {
        unreachable!("'gas_refunded' not implemented in read-only context yet")
    }

    fn reservoir(&self) -> u64 {
        unreachable!("'reservoir' not implemented in read-only context yet")
    }

    // Write operations are not supported in read-only context
    fn sstore(&mut self, _: Address, _: U256, _: U256) -> TempoResult<()> {
        unreachable!("'sstore' not supported in read-only context")
    }

    fn set_code(&mut self, _: Address, _: Bytes) -> TempoResult<()> {
        unreachable!("'set_code' not supported in read-only context")
    }

    fn emit_event(&mut self, _: Address, _: LogData) -> TempoResult<()> {
        unreachable!("'emit_event' not supported in read-only context")
    }

    fn tstore(&mut self, _: Address, _: U256, _: U256) -> TempoResult<()> {
        unreachable!("'tstore' not supported in read-only context")
    }

    fn deduct_gas(&mut self, _: u64) -> TempoResult<()> {
        unreachable!("'deduct_gas' not supported in read-only context")
    }

    fn refund_gas(&mut self, _: i64) {
        unreachable!("'refund_gas' not supported in read-only context")
    }

    fn checkpoint(&mut self) -> StateCheckpoint {
        unreachable!("'checkpoint' not supported in read-only context")
    }

    fn checkpoint_commit(&mut self, _: StateCheckpoint) {
        unreachable!("'checkpoint_commit' not supported in read-only context")
    }

    fn checkpoint_revert(&mut self, _: StateCheckpoint) {
        unreachable!("'checkpoint_revert' not supported in read-only context")
    }

    fn set_tip1060_storage_credits(&mut self, _enabled: bool) {
        // Read-only storage never runs TIP-1060 accounting.
    }

    fn config_commitment(&mut self, address: Address) -> TempoResult<B256> {
        let info = self.state.basic(address)?;
        account_config_commitment(&info, self.spec)
    }

    fn set_config_commitment(
        &mut self,
        _: Address,
        _: B256,
        _: ConfigCommitmentWriteGas,
    ) -> TempoResult<()> {
        // Read-only context rejects every write; the caller sees a revert, not a panic.
        Err(TempoPrecompileError::InvalidConfigCommitmentWrite)
    }
}

fn tip20_currency(token: Address) -> BytesLikeHandler<String> {
    debug_assert!(token.is_tip20(), "address must have TIP20 prefix");
    BytesLikeHandler::new(tip20_slots::CURRENCY, token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FeeTokenResolver, TempoBlockEnv, TempoEvmExt, TempoFeeManager, build_tempo_evm};
    use alloy_consensus::{SignableTransaction, TxLegacy};
    use alloy_primitives::{Signature, address, uint};
    use evm2::{
        evm::{Bal, BalContext, InMemoryDB, bal::BalError, precompile::NoPrecompiles},
        precompiles::PrecompileError,
    };
    use std::sync::Arc;
    use tempo_contracts::precompiles::{
        DEFAULT_FEE_TOKEN, IFeeManager, IStablecoinDEX, STABLECOIN_DEX_ADDRESS,
    };
    use tempo_precompiles::{
        PATH_USD_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
        tip_fee_manager::TipFeeManager,
        tip20::{IRolesAuth::*, ITIP20::*, TIP20Token},
    };
    use tempo_primitives::{
        AASigned, TempoSignature, TempoTransaction, transaction::tt_signature::PrimitiveSignature,
    };
    use test_case::test_case;

    fn legacy_env(caller: Address, to: TxKind, input: Bytes) -> TempoTxEnv {
        Recovered::new_unchecked(
            TempoTxEnvelope::Legacy(
                TxLegacy {
                    chain_id: Some(1),
                    gas_limit: 21_000,
                    to,
                    input,
                    ..Default::default()
                }
                .into_signed(Signature::test_signature()),
            ),
            caller,
        )
        .into()
    }

    fn aa_env(caller: Address, transaction: TempoTransaction) -> TempoTxEnv {
        Recovered::new_unchecked(
            TempoTxEnvelope::AA(AASigned::new_unhashed(
                transaction,
                TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                    Signature::test_signature(),
                )),
            )),
            caller,
        )
        .into()
    }

    #[test]
    fn test_get_fee_token_fee_token_set() -> eyre::Result<()> {
        let caller = Address::random();
        let fee_token = Address::random();

        let tx = aa_env(
            caller,
            TempoTransaction {
                fee_token: Some(fee_token),
                ..Default::default()
            },
        );

        let mut db = InMemoryDB::default();
        let token = TempoFeeManager.resolve_fee_token(
            &mut db,
            &tx,
            caller,
            TempoHardfork::Genesis,
            StorageActions::disabled(),
        )?;
        assert_eq!(token, fee_token);
        Ok(())
    }

    #[test]
    fn test_get_fee_token_fee_manager() -> eyre::Result<()> {
        let caller = Address::random();
        let token = Address::random();

        let tx = legacy_env(
            caller,
            TxKind::Call(TIP_FEE_MANAGER_ADDRESS),
            IFeeManager::setUserTokenCall { token }.abi_encode().into(),
        );

        let mut db = InMemoryDB::default();
        let result_token = TempoFeeManager.resolve_fee_token(
            &mut db,
            &tx,
            caller,
            TempoHardfork::Genesis,
            StorageActions::disabled(),
        )?;
        assert_eq!(result_token, token);
        Ok(())
    }

    #[test]
    fn test_get_fee_token_user_token_set() -> eyre::Result<()> {
        let caller = Address::random();
        let user_token = Address::random();

        // Set user stored token preference in the FeeManager
        let mut db = InMemoryDB::default();
        db.insert_account_storage(
            &TIP_FEE_MANAGER_ADDRESS,
            &TipFeeManager::new().user_tokens[caller].slot(),
            &U256::from_be_bytes(user_token.into_word().0),
        );

        let tx = legacy_env(caller, TxKind::Call(Address::ZERO), Bytes::new());
        let result_token = TempoFeeManager.resolve_fee_token(
            &mut db,
            &tx,
            caller,
            TempoHardfork::Genesis,
            StorageActions::disabled(),
        )?;
        assert_eq!(result_token, user_token);
        Ok(())
    }

    #[test]
    fn test_get_fee_token_tip20() -> eyre::Result<()> {
        let caller = Address::random();
        let tip20_token = Address::random();

        let tx = legacy_env(
            caller,
            TxKind::Call(tip20_token),
            Bytes::from_static(b"transfer_data"),
        );

        let mut db = InMemoryDB::default();
        let result_token = TempoFeeManager.resolve_fee_token(
            &mut db,
            &tx,
            caller,
            TempoHardfork::Genesis,
            StorageActions::disabled(),
        )?;
        assert_eq!(result_token, DEFAULT_FEE_TOKEN);
        Ok(())
    }

    #[test]
    fn test_get_fee_token_fallback() -> eyre::Result<()> {
        let caller = Address::random();
        let tx = legacy_env(caller, TxKind::Call(Address::ZERO), Bytes::new());

        let mut db = InMemoryDB::default();
        let result_token = TempoFeeManager.resolve_fee_token(
            &mut db,
            &tx,
            caller,
            TempoHardfork::Genesis,
            StorageActions::disabled(),
        )?;
        // Should fallback to DEFAULT_FEE_TOKEN when no preferences are found
        assert_eq!(result_token, DEFAULT_FEE_TOKEN);
        Ok(())
    }

    #[test]
    fn test_get_fee_token_stablecoin_dex() -> eyre::Result<()> {
        let caller = Address::random();
        // Use pathUSD as token_in since it's a known valid USD fee token
        let token_in = DEFAULT_FEE_TOKEN;
        let token_out = address!("0x20C0000000000000000000000000000000000001");

        // Test swapExactAmountIn
        let call = IStablecoinDEX::swapExactAmountInCall {
            tokenIn: token_in,
            tokenOut: token_out,
            amountIn: 1000,
            minAmountOut: 900,
        };

        let mut db = InMemoryDB::default();
        let tx = legacy_env(
            caller,
            TxKind::Call(STABLECOIN_DEX_ADDRESS),
            call.abi_encode().into(),
        );
        let token = TempoFeeManager.resolve_fee_token(
            &mut db,
            &tx,
            caller,
            TempoHardfork::Genesis,
            StorageActions::disabled(),
        )?;
        assert_eq!(token, token_in);

        // Test swapExactAmountOut
        let call = IStablecoinDEX::swapExactAmountOutCall {
            tokenIn: token_in,
            tokenOut: token_out,
            amountOut: 900,
            maxAmountIn: 1000,
        };

        let tx = legacy_env(
            caller,
            TxKind::Call(STABLECOIN_DEX_ADDRESS),
            call.abi_encode().into(),
        );

        let token = TempoFeeManager.resolve_fee_token(
            &mut db,
            &tx,
            caller,
            TempoHardfork::Genesis,
            StorageActions::disabled(),
        )?;
        assert_eq!(token, token_in);

        Ok(())
    }

    #[test]
    fn test_read_token_balance_typed_storage() -> eyre::Result<()> {
        let token_address = PATH_USD_ADDRESS;
        let account = Address::random();
        let expected_balance = U256::from(1000u64);

        // Set up CacheDB with balance
        let mut db = InMemoryDB::default();
        let balance_slot = TIP20Token::from_address(token_address)?.balances[account].slot();
        db.insert_account_storage(&token_address, &balance_slot, &expected_balance);

        // Read balance using typed storage
        let balance = db.get_token_balance(
            token_address,
            account,
            TempoHardfork::Genesis,
            StorageActions::disabled(),
        )?;
        assert_eq!(balance, expected_balance);

        Ok(())
    }

    #[test]
    fn invalid_balance_token_fails_before_storage_access() {
        let actions = StorageActions::enabled();
        let result = InMemoryDB::default().get_token_balance(
            Address::ZERO,
            Address::ZERO,
            TempoHardfork::T15,
            actions.clone(),
        );
        assert_eq!(
            result,
            Err(TempoPrecompileError::TIP20(TIP20Error::invalid_token()))
        );
        assert_eq!(actions.take_replay(), Some(Vec::new()));
    }

    #[test_case(false)]
    #[test_case(true)]
    fn read_only_balance_warmth_rolls_back(account_already_warm: bool) {
        let spec = TempoHardfork::T15;
        let payer = Address::random();
        let token = PATH_USD_ADDRESS;
        let slot = TIP20Token::from_address(token).unwrap().balances[payer].slot();
        let mut db = InMemoryDB::default();
        db.insert_account_info(&token, AccountInfo::default());
        db.insert_account_storage(&token, &slot, &U256::MAX);
        let mut evm = build_tempo_evm(
            spec,
            1,
            TempoBlockEnv::default(),
            db,
            NoPrecompiles::default(),
            TempoEvmExt::default(),
        );
        if account_already_warm {
            assert!(evm.state_mut().account(&token).unwrap().warm());
        }
        let checkpoint = evm.state().checkpoint();
        let actions = StorageActions::enabled();
        for _ in 0..2 {
            assert_eq!(
                evm.get_token_balance(token, payer, spec, actions.clone())
                    .unwrap(),
                U256::MAX
            );
        }
        assert_eq!(
            actions.take_replay().unwrap(),
            [StorageAction::Sload(token, slot, U256::MAX); 2]
        );
        {
            let mut account = evm.state_mut().account(&token).unwrap();
            assert!(account.is_warm());
            assert!(!account.is_touched());
            assert!(account.storage().is_warm(&slot));
        }
        let features = evm.version().features;
        evm.state_mut().rollback(checkpoint, features);
        let mut account = evm.state_mut().account(&token).unwrap();
        assert_eq!(account.is_warm(), account_already_warm);
        assert!(!account.storage().is_warm(&slot));
    }

    #[test]
    fn test_is_tip20_fee_inference_call() {
        for spec in [(TempoHardfork::T6), (TempoHardfork::T7)] {
            // Allowed selectors
            assert!(is_tip20_fee_inference_call(spec, &transferCall::SELECTOR));
            assert!(is_tip20_fee_inference_call(
                spec,
                &transferWithMemoCall::SELECTOR
            ));
            // Only allowed pre-T7
            assert_eq!(
                is_tip20_fee_inference_call(spec, &distributeRewardCall::SELECTOR),
                !spec.is_t7()
            );

            // Disallowed selectors
            assert!(!is_tip20_fee_inference_call(spec, &grantRoleCall::SELECTOR));
            assert!(!is_tip20_fee_inference_call(spec, &mintCall::SELECTOR));
            assert!(!is_tip20_fee_inference_call(spec, &approveCall::SELECTOR));

            // Edge cases
            assert!(!is_tip20_fee_inference_call(spec, &[]));
            assert!(!is_tip20_fee_inference_call(spec, &[0x00, 0x01, 0x02]));
        }
    }

    #[test]
    fn test_is_fee_token_paused() -> eyre::Result<()> {
        let token_address = PATH_USD_ADDRESS;
        let mut db = InMemoryDB::default();

        // Default (unpaused) returns false
        assert!(!db.is_fee_token_paused(
            TempoHardfork::Genesis,
            token_address,
            StorageActions::disabled()
        )?);

        // Set paused=true
        db.insert_account_storage(&token_address, &tip20_slots::PAUSED, &U256::from(1));
        assert!(db.is_fee_token_paused(
            TempoHardfork::Genesis,
            token_address,
            StorageActions::disabled()
        )?);

        Ok(())
    }

    // Short string encoding: left-aligned data + length*2 in LSB
    // "USD" = 0x555344, len=3, LSB=6 -> true
    #[test_case(uint!(0x5553440000000000000000000000000000000000000000000000000000000006_U256) => true; "USD")]
    // "EUR" = 0x455552, len=3, LSB=6 -> false (wrong content)
    #[test_case(uint!(0x4555520000000000000000000000000000000000000000000000000000000006_U256) => false; "EUR")]
    // "US" = 0x5553, len=2, LSB=4 -> false (wrong length)
    #[test_case(uint!(0x5553000000000000000000000000000000000000000000000000000000000004_U256) => false; "US")]
    // empty -> false
    #[test_case(U256::ZERO => false; "empty")]
    fn test_is_tip20_usd(currency_value: U256) -> bool {
        let fee_token = PATH_USD_ADDRESS;
        let mut db = InMemoryDB::default();
        db.insert_account_storage(&fee_token, &tip20_slots::CURRENCY, &currency_value);
        db.is_tip20_usd(
            TempoHardfork::Genesis,
            fee_token,
            StorageActions::disabled(),
        )
        .unwrap()
    }

    #[test]
    fn test_tip20_currency_for_error_does_not_read_long_currency() -> eyre::Result<()> {
        let fee_token = PATH_USD_ADDRESS;
        let mut db = InMemoryDB::default();
        let len = 1024usize;

        db.insert_account_storage(&fee_token, &tip20_slots::CURRENCY, &U256::from(len * 2 + 1));

        let err = db
            .ensure_tip20_usd(
                TempoHardfork::Genesis,
                fee_token,
                StorageActions::disabled(),
            )
            .expect_err("long non-USD currency returns an EVM error");
        assert!(matches!(
            err,
            HandlerError::External(ref error)
                if matches!(
                    error.downcast_ref::<TempoInvalidTransaction>(),
                    Some(TempoInvalidTransaction::FeeTokenNotUsdCurrency { currency, .. })
                        if currency == "<1024 bytes>"
                )
        ));

        Ok(())
    }

    #[test_case(false)]
    #[test_case(true)]
    fn owned_database_errors_survive_tempo_storage_adapters(account_in_bal: bool) {
        let slot =
            TIP20Token::from_address(PATH_USD_ADDRESS).unwrap().balances[Address::ZERO].slot();
        let mut bal = Bal::default();
        let expected = if account_in_bal {
            bal.accounts.entry(PATH_USD_ADDRESS).or_default();
            BalError::SlotNotFound {
                address: PATH_USD_ADDRESS,
                slot,
            }
        } else {
            BalError::AccountNotFound {
                address: PATH_USD_ADDRESS,
            }
        };
        let mut db = InMemoryDB {
            bal_context: BalContext::new()
                .with_bal(Arc::new(bal))
                .with_allow_db_fallback(false),
            ..InMemoryDB::default()
        };
        db.insert_account_info(&PATH_USD_ADDRESS, AccountInfo::default());
        let db_error = db
            .get_token_balance(
                PATH_USD_ADDRESS,
                Address::ZERO,
                TempoHardfork::T7,
                StorageActions::disabled(),
            )
            .unwrap_err();
        let mut evm = build_tempo_evm(
            TempoHardfork::T7,
            1,
            TempoBlockEnv::default(),
            db,
            NoPrecompiles::default(),
            TempoEvmExt::default(),
        );
        let live_error = evm
            .get_token_balance(
                PATH_USD_ADDRESS,
                Address::ZERO,
                TempoHardfork::T7,
                StorageActions::disabled(),
            )
            .unwrap_err();
        let precompile_error =
            StorageCtx::enter_evm(&mut evm, || StorageCtx.sload(PATH_USD_ADDRESS, slot))
                .unwrap_err();
        for error in [db_error, live_error, precompile_error] {
            let HandlerError::Database(handler_error) = HandlerError::from(error.clone()) else {
                panic!("expected database error at handler boundary");
            };
            let Err(PrecompileError::Database(precompile_error)) = error.into_precompile_result()
            else {
                panic!("expected database error at precompile boundary");
            };
            assert_eq!(handler_error, precompile_error);
            assert!(!handler_error.is_fatal());
            assert_eq!(handler_error.downcast_ref::<BalError>(), Some(&expected));
        }
    }
}

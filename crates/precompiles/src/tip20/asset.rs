//! TIP-1126 asset token extensions: frozen tokens, forced transfers, permission views, the UI
//! multiplier, renames and issuer metadata. All of it is dispatched from T17 on.

use crate::{
    RECEIVE_POLICY_GUARD_ADDRESS,
    error::{Result, TempoPrecompileError},
    storage::Handler,
    tip20::{
        CORPORATE_ACTION_ROLE, FORCED_TRANSFER_ROLE, FREEZE_ROLE, ITIP20, Recipient, TIP20Error,
        TIP20Event, TIP20Token, roles::DEFAULT_ADMIN_ROLE,
    },
    tip403_registry::AuthRole,
};
use alloy::primitives::{Address, U256, hex, uint};
use tempo_contracts::{precompiles::ReceivePolicyGuardError, zones::MAX_TOKEN_METADATA_BYTES};
use tempo_primitives::TempoAddressExt;

/// UI multiplier that displays raw amounts unchanged. Stored multipliers of 0 read as this value.
const UI_MULTIPLIER_ONE: U256 = uint!(1_000_000_000_000_000_000_U256);

/// Largest UI multiplier that can be set.
const MAX_UI_MULTIPLIER: U256 = uint!(1_000_000_000_000_000_000_000_000_000_000_000_000_U256);

/// Longest contract URI in bytes.
const MAX_CONTRACT_URI_BYTES: usize = 1024;

/// Longest extra metadata key in bytes.
const MAX_METADATA_KEY_BYTES: usize = 32;

/// Longest extra metadata value in bytes.
const MAX_METADATA_VALUE_BYTES: usize = 256;

/// ERC-165 ids of the interfaces a token implements.
const INTERFACE_IDS: [[u8; 4]; 6] = [
    hex!("01ffc9a7"), // ERC-165
    hex!("3edbb4c4"), // IERC7943Fungible
    hex!("a60bf13d"), // IScaledUIAmount
    hex!("4bd27648"), // IScaledUIAmountNewUIMultiplier
    hex!("57854fc3"), // IScaledUIAmountConversion
    hex!("d890fd71"), // IScaledUIAmountBalances
];

// Frozen tokens and forced transfers (ERC-7943)
impl TIP20Token {
    /// Returns how many of the account's tokens it cannot move.
    pub fn get_frozen_tokens(&self, call: ITIP20::getFrozenTokensCall) -> Result<U256> {
        self.frozen[call.account].read()
    }

    /// Sets how many of the account's tokens it cannot move, replacing the previous amount. Allowed
    /// while the token is paused.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `FREEZE_ROLE`
    /// - `ProtectedAddress` — `account` is a system custody address, a zone portal or the token
    /// - `VirtualAddressNotAllowed` — `account` is a virtual address: its master holds the tokens
    /// - `InsufficientBalance` — `amount` is more than the account's balance
    pub fn set_frozen_tokens(
        &mut self,
        msg_sender: Address,
        call: ITIP20::setFrozenTokensCall,
    ) -> Result<bool> {
        let ITIP20::setFrozenTokensCall { account, amount } = call;
        self.check_role(msg_sender, FREEZE_ROLE)?;
        self.check_not_protected(account)?;
        if account.is_virtual() {
            return Err(TIP20Error::virtual_address_not_allowed().into());
        }

        let balance = self.balance_of(ITIP20::balanceOfCall { account })?;
        let unfrozen = balance
            .checked_sub(amount)
            .ok_or_else(|| TIP20Error::insufficient_balance(balance, amount, self.address))?;
        self.set_balance(account, unfrozen)?;
        self.frozen[account].write(amount)?;

        self.emit_event(TIP20Event::frozen(account, amount))?;
        Ok(true)
    }

    /// Moves tokens without the holder's approval, frozen ones last. Allowed while the token is
    /// paused and for a holder that may not send.
    ///
    /// When `from` is the transaction origin, the transfer consumes the access key's spending limit,
    /// as [`Self::burn_at`] does.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `FORCED_TRANSFER_ROLE`
    /// - `ProtectedAddress` — `from` or the resolved recipient is a system custody address, a zone
    ///   portal or the token
    /// - `InvalidRecipient` — the resolved recipient is zero or a TIP-20 token
    /// - `ERC7943CannotReceive` — the transfer policy does not allow the recipient to receive
    /// - `PolicyForbids` — the recipient's own receive policy (TIP-1028) blocks the transfer
    /// - `SpendingLimitExceeded` — access key spending limit exceeded
    /// - `InsufficientBalance` — `amount` is more than the balance of `from`
    pub fn forced_transfer(
        &mut self,
        msg_sender: Address,
        call: ITIP20::forcedTransferCall,
    ) -> Result<bool> {
        let ITIP20::forcedTransferCall { from, to, amount } = call;
        self.check_role(msg_sender, FORCED_TRANSFER_ROLE)?;
        self.check_not_protected(from)?;

        let recipient = Recipient::resolve_transfer(to)?;
        recipient.validate()?;
        // Also refuses zone deposit addresses, which resolve to their portal: it would keep tokens
        // that no queued deposit accounts for.
        self.check_not_protected(recipient.target)?;
        if !passes(self.ensure_authorized_as(&[(recipient.target, AuthRole::recipient())]))? {
            return Err(TIP20Error::erc_7943_cannot_receive(to).into());
        }
        // Not redirected to `ReceivePolicyGuard`: its recovery path could return seized tokens.
        self.ensure_receive_policy_authorized(from, recipient.target)?;
        self.check_and_update_spending_limit(from, amount)?;

        self.move_tokens(from, &recipient, amount, true)?;
        if let Some(hop) = recipient.build_virtual_transfer_event(amount) {
            self.emit_event(hop)?;
        }

        self.emit_event(TIP20Event::forced_transfer(from, to, amount))?;
        Ok(true)
    }

    /// Returns whether the transfer policy lets the account send. `false` if the policy cannot be
    /// evaluated.
    pub fn can_send(&self, call: ITIP20::canSendCall) -> Result<bool> {
        passes(self.ensure_authorized_as(&[(call.account, AuthRole::sender())]))
    }

    /// Returns whether the account resolves to a valid recipient that the transfer policy lets
    /// receive. `false` if the policy cannot be evaluated.
    ///
    /// Does not evaluate the recipient's own receive policy (TIP-1028).
    pub fn can_receive(&self, call: ITIP20::canReceiveCall) -> Result<bool> {
        passes(Recipient::resolve_transfer(call.account).and_then(|to| {
            to.validate()?;
            // Every transfer to it reverts, although no policy can exclude it.
            if to.target == RECEIVE_POLICY_GUARD_ADDRESS {
                return Err(ReceivePolicyGuardError::address_reserved().into());
            }
            self.ensure_authorized_as(&[(to.target, AuthRole::recipient())])
        }))
    }

    /// Returns whether the token is not paused, both accounts pass [`Self::can_send`] and
    /// [`Self::can_receive`], and `amount` of the sender's tokens are not frozen.
    ///
    /// Does not evaluate allowances, spending limits and the recipient's own receive policy.
    pub fn can_transfer(&self, call: ITIP20::canTransferCall) -> Result<bool> {
        Ok(!self.paused()?
            && self.can_send(ITIP20::canSendCall { account: call.from })?
            && self.can_receive(ITIP20::canReceiveCall { account: call.to })?
            && call.amount <= self.get_balance(call.from)?)
    }
}

// UI multiplier (ERC-8056)
impl TIP20Token {
    /// Returns the multiplier in effect now.
    pub fn ui_multiplier(&self) -> Result<U256> {
        if self.storage.timestamp() < U256::from(self.effective_at.read()?) {
            self.ui_multiplier.read().map(or_one)
        } else {
            self.new_ui_multiplier()
        }
    }

    /// Returns the multiplier that applies from [`Self::effective_at`] on.
    pub fn new_ui_multiplier(&self) -> Result<U256> {
        self.new_ui_multiplier.read().map(or_one)
    }

    /// Returns the timestamp of the latest multiplier update, 0 if there is none.
    pub fn effective_at(&self) -> Result<U256> {
        self.effective_at.read().map(U256::from)
    }

    /// Converts a raw amount to the displayed one, rounded down.
    ///
    /// # Errors
    /// - `Panic(UnderOverflow)` — the product with the multiplier exceeds 256 bits
    pub fn to_ui_amount(&self, raw_amount: U256) -> Result<U256> {
        let scaled = raw_amount
            .checked_mul(self.ui_multiplier()?)
            .ok_or(TempoPrecompileError::under_overflow())?;
        Ok(scaled / UI_MULTIPLIER_ONE)
    }

    /// Converts a displayed amount to the raw one, rounded down.
    ///
    /// # Errors
    /// - `Panic(UnderOverflow)` — the product with 1e18 exceeds 256 bits
    pub fn from_ui_amount(&self, ui_amount: U256) -> Result<U256> {
        let scaled = ui_amount
            .checked_mul(UI_MULTIPLIER_ONE)
            .ok_or(TempoPrecompileError::under_overflow())?;
        Ok(scaled / self.ui_multiplier()?)
    }

    /// Returns the account's balance as displayed.
    pub fn balance_of_ui(&self, call: ITIP20::balanceOfUICall) -> Result<U256> {
        self.to_ui_amount(self.balance_of(ITIP20::balanceOfCall {
            account: call.account,
        })?)
    }

    /// Returns the total supply as displayed.
    pub fn total_supply_ui(&self) -> Result<U256> {
        self.to_ui_amount(self.total_supply()?)
    }

    /// Schedules a multiplier update and replaces a pending one. Allowed while the token is paused.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `CORPORATE_ACTION_ROLE`
    /// - `InvalidUIMultiplier` — the multiplier is 0 or above 1e36
    /// - `InvalidEffectiveAt` — the timestamp is not in the future or exceeds 64 bits
    pub fn set_ui_multiplier(
        &mut self,
        msg_sender: Address,
        call: ITIP20::setUIMultiplierCall,
    ) -> Result<()> {
        self.check_role(msg_sender, CORPORATE_ACTION_ROLE)?;
        if call.newMultiplier.is_zero() || call.newMultiplier > MAX_UI_MULTIPLIER {
            return Err(TIP20Error::invalid_ui_multiplier().into());
        }
        let now = self.storage.timestamp();
        let effective_at = match u64::try_from(call.effectiveAtTimestamp) {
            Ok(effective_at) if now < call.effectiveAtTimestamp => effective_at,
            _ => return Err(TIP20Error::invalid_effective_at().into()),
        };

        let previous_effective_at = self.effective_at()?;
        let current = if now < previous_effective_at {
            self.emit_event(TIP20Event::ui_multiplier_update_cancelled(
                self.new_ui_multiplier()?,
                previous_effective_at,
            ))?;
            self.ui_multiplier.read()?
        } else {
            // Copied as stored: writing 1e18 for a 0 would pay for a slot that changes nothing.
            let current = self.new_ui_multiplier.read()?;
            self.ui_multiplier.write(current)?;
            current
        };
        self.new_ui_multiplier.write(call.newMultiplier)?;
        self.effective_at.write(effective_at)?;

        self.emit_event(TIP20Event::ui_multiplier_updated(
            or_one(current),
            call.newMultiplier,
            call.effectiveAtTimestamp,
        ))
    }

    /// Cancels the pending multiplier update. Allowed while the token is paused.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `CORPORATE_ACTION_ROLE`
    /// - `NoPendingUIMultiplierUpdate` — no update is scheduled, or it is already in effect
    pub fn cancel_ui_multiplier_update(&mut self, msg_sender: Address) -> Result<()> {
        self.check_role(msg_sender, CORPORATE_ACTION_ROLE)?;
        let effective_at = self.effective_at()?;
        if self.storage.timestamp() >= effective_at {
            return Err(TIP20Error::no_pending_ui_multiplier_update().into());
        }

        self.emit_event(TIP20Event::ui_multiplier_update_cancelled(
            self.new_ui_multiplier()?,
            effective_at,
        ))?;
        let current = self.ui_multiplier.read()?;
        self.new_ui_multiplier.write(current)?;
        self.effective_at.write(0)
    }
}

// Name, symbol and metadata
impl TIP20Token {
    /// Renames the token. Allowed while the token is paused.
    ///
    /// The permit domain contains the name, so permits signed before are no longer valid.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `DEFAULT_ADMIN_ROLE`
    /// - `InvalidName` — the name is empty or longer than [`MAX_TOKEN_METADATA_BYTES`]
    pub fn set_name(&mut self, msg_sender: Address, call: ITIP20::setNameCall) -> Result<()> {
        self.check_role(msg_sender, DEFAULT_ADMIN_ROLE)?;
        Self::validate_name(&call.newName)?;

        self.name.write(call.newName.clone())?;
        self.emit_event(TIP20Event::name_updated(msg_sender, call.newName))
    }

    /// Changes the token's symbol. Allowed while the token is paused.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `DEFAULT_ADMIN_ROLE`
    /// - `InvalidSymbol` — the symbol is empty or longer than [`MAX_TOKEN_METADATA_BYTES`]
    pub fn set_symbol(&mut self, msg_sender: Address, call: ITIP20::setSymbolCall) -> Result<()> {
        self.check_role(msg_sender, DEFAULT_ADMIN_ROLE)?;
        Self::validate_symbol(&call.newSymbol)?;

        self.symbol.write(call.newSymbol.clone())?;
        self.emit_event(TIP20Event::symbol_updated(msg_sender, call.newSymbol))
    }

    /// Checks the length of a name given to `setName` or `createToken` with decimals.
    pub(crate) fn validate_name(name: &str) -> Result<()> {
        if name.is_empty() || name.len() > MAX_TOKEN_METADATA_BYTES {
            return Err(TIP20Error::invalid_name().into());
        }
        Ok(())
    }

    /// Checks the length of a symbol given to `setSymbol` or `createToken` with decimals.
    pub(crate) fn validate_symbol(symbol: &str) -> Result<()> {
        if symbol.is_empty() || symbol.len() > MAX_TOKEN_METADATA_BYTES {
            return Err(TIP20Error::invalid_symbol().into());
        }
        Ok(())
    }

    /// Returns the URI of the token's display metadata (ERC-7572), empty if not set.
    pub fn contract_uri(&self) -> Result<String> {
        self.contract_uri.read()
    }

    /// Sets the URI of the token's display metadata. An empty string clears it.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `DEFAULT_ADMIN_ROLE`
    /// - `ContractURITooLong` — the URI has more than 1024 bytes
    /// - `InvalidContractURI` — the URI's scheme is not allowed for a logo URI either
    pub fn set_contract_uri(
        &mut self,
        msg_sender: Address,
        call: ITIP20::setContractURICall,
    ) -> Result<()> {
        self.check_role(msg_sender, DEFAULT_ADMIN_ROLE)?;
        let uri = call.newContractURI;
        if uri.len() > MAX_CONTRACT_URI_BYTES {
            return Err(TIP20Error::contract_uri_too_long().into());
        }
        if !uri.is_empty() && !Self::has_allowed_uri_scheme(&uri) {
            return Err(TIP20Error::invalid_contract_uri().into());
        }

        self.contract_uri.write(uri)?;
        self.emit_event(TIP20Event::contract_uri_updated())
    }

    /// Returns the metadata value stored under `key`, empty if there is none.
    pub fn extra_metadata(&self, call: ITIP20::extraMetadataCall) -> Result<String> {
        if !is_metadata_key(&call.key) {
            return Ok(String::new());
        }
        self.extra_metadata.at(&call.key).read()
    }

    /// Stores a metadata value under a key. An empty value removes the entry.
    ///
    /// # Errors
    /// - `Unauthorized` — caller does not hold `DEFAULT_ADMIN_ROLE`
    /// - `InvalidExtraMetadataKey` — the key does not have 1 to 32 bytes
    /// - `ExtraMetadataValueTooLong` — the value has more than 256 bytes
    pub fn set_extra_metadata(
        &mut self,
        msg_sender: Address,
        call: ITIP20::setExtraMetadataCall,
    ) -> Result<()> {
        self.check_role(msg_sender, DEFAULT_ADMIN_ROLE)?;
        if !is_metadata_key(&call.key) {
            return Err(TIP20Error::invalid_extra_metadata_key().into());
        }
        if call.newValue.len() > MAX_METADATA_VALUE_BYTES {
            return Err(TIP20Error::extra_metadata_value_too_long().into());
        }

        self.extra_metadata
            .at_mut(&call.key)
            .write(call.newValue.clone())?;
        self.emit_event(TIP20Event::extra_metadata_updated(
            msg_sender,
            call.key,
            call.newValue,
        ))
    }

    /// Returns whether the token implements the interface (ERC-165).
    pub fn supports_interface(call: ITIP20::supportsInterfaceCall) -> bool {
        INTERFACE_IDS.contains(&call.interfaceId.0)
    }
}

/// Turns a failed check into the `false` of a permission view.
///
/// Running out of gas and faults of the node still propagate: a node that answers `false` where
/// others answer `true` computes a different block.
fn passes(check: Result<()>) -> Result<bool> {
    match check {
        Ok(()) => Ok(true),
        Err(err) if err.is_system_error() => Err(err),
        Err(_) => Ok(false),
    }
}

/// Resolves a stored multiplier, where 0 stands for [`UI_MULTIPLIER_ONE`].
fn or_one(stored: U256) -> U256 {
    if stored.is_zero() {
        UI_MULTIPLIER_ONE
    } else {
        stored
    }
}

/// Whether `key` can hold extra metadata.
fn is_metadata_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_METADATA_KEY_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PATH_USD_ADDRESS, STABLECOIN_DEX_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
        TIP20_CHANNEL_RESERVE_ADDRESS, TIP403_REGISTRY_ADDRESS, ZONE_FACTORY_ADDRESS,
        account_keychain::{AccountKeychain, KeyRestrictions, getRemainingLimitCall},
        address_registry::{AddressRegistry, MasterId, UserTag},
        receive_policy_guard::ReceivePolicyGuard,
        stablecoin_dex::{MIN_ORDER_AMOUNT, StablecoinDEX},
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{
            DexSetup, KeychainSetup, TIP20Setup, TIP403Setup, VIRTUAL_MASTER,
            register_virtual_master, with_storage,
        },
        tip_fee_manager::TipFeeManager,
        tip20::{BURN_AT_ROLE, BURN_BLOCKED_ROLE, PAUSE_ROLE},
        tip20_channel_reserve::TIP20ChannelReserve,
        tip403_registry::{
            self, ALLOW_ALL_POLICY_ID, ITIP403Registry, REJECT_ALL_POLICY_ID, TIP403Registry,
        },
        zone_factory::{self, portal_address},
    };
    use alloy::primitives::{B256, FixedBytes, aliases::U96, keccak256};
    use proptest::prelude::*;
    use std::collections::HashSet;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::{
        precompiles::{
            AccountKeychainError, AccountKeychainEvent, AddrRegistryError, ITIP20ChannelReserve,
            RolesAuthError,
        },
        zones::ZoneDepositAddress,
    };
    use test_case::test_case;

    /// Issuer of the test token, with every role.
    const ADMIN: Address = Address::repeat_byte(0xaa);
    const HOLDER: Address = Address::repeat_byte(0x11);
    const RECIPIENT: Address = Address::repeat_byte(0x22);
    const SPENDER: Address = Address::repeat_byte(0x33);

    /// Block time at which the tests with multipliers start.
    const NOW: u64 = 1_000;

    /// An asset token with 18 decimals whose admin holds every role but the one for unpausing.
    fn asset_token() -> TIP20Setup {
        TIP20Setup::create("Acme Corp", "ACME", ADMIN)
            .currency("ACME")
            .with_decimals(18)
            .with_role(ADMIN, FREEZE_ROLE)
            .with_role(ADMIN, FORCED_TRANSFER_ROLE)
            .with_role(ADMIN, CORPORATE_ACTION_ROLE)
            .with_role(ADMIN, BURN_AT_ROLE)
            .with_role(ADMIN, BURN_BLOCKED_ROLE)
            .with_role(ADMIN, PAUSE_ROLE)
    }

    /// An asset token of which [`HOLDER`] has 100, `frozen` of them frozen.
    fn token_with_frozen(frozen: u64) -> Result<TIP20Token> {
        let mut token = asset_token()
            .with_issuer(HOLDER)
            .with_mint(HOLDER, U256::from(100))
            .with_approval(HOLDER, SPENDER, U256::MAX)
            .apply()?;
        freeze(&mut token, HOLDER, frozen)?;
        token.clear_emitted_events();
        Ok(token)
    }

    fn freeze(token: &mut TIP20Token, account: Address, amount: u64) -> Result<bool> {
        let amount = U256::from(amount);
        token.set_frozen_tokens(ADMIN, ITIP20::setFrozenTokensCall { account, amount })
    }

    fn force(token: &mut TIP20Token, from: Address, to: Address, amount: u64) -> Result<bool> {
        let amount = U256::from(amount);
        token.forced_transfer(ADMIN, ITIP20::forcedTransferCall { from, to, amount })
    }

    /// The unfrozen and the frozen part of the account's balance.
    fn parts(token: &TIP20Token, account: Address) -> Result<(u64, u64)> {
        let (unfrozen, frozen) = (
            token.get_balance(account)?,
            token.get_frozen_tokens(ITIP20::getFrozenTokensCall { account })?,
        );
        assert_eq!(
            token.balance_of(ITIP20::balanceOfCall { account })?,
            unfrozen + frozen
        );
        Ok((unfrozen.to(), frozen.to()))
    }

    fn set_receive_policy(account: Address, senders: u64) -> Result<()> {
        TIP403Registry::new().set_receive_policy(
            account,
            ITIP403Registry::setReceivePolicyCall {
                senderPolicyId: senders,
                tokenFilterId: ALLOW_ALL_POLICY_ID,
                recoveryAuthority: Address::ZERO,
            },
        )
    }

    /// Registers zone 1 and returns a deposit address of it (TIP-1094).
    fn zone_deposit_address() -> Result<Address> {
        StorageCtx.sstore(
            ZONE_FACTORY_ADDRESS,
            zone_factory::slots::NEXT_ZONE_ID,
            U256::from(2),
        )?;
        Ok(ZoneDepositAddress {
            zone_id: 1,
            version: 1,
            ciphertext: [1, 2, 3, 4, 5, 6].into(),
        }
        .encode())
    }

    /// Tokens from before T17 need no migration: their new slots are empty and read as defaults.
    #[test]
    fn older_tokens_have_the_defaults() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        let address = StorageCtx::enter(&mut storage, || {
            TIP20Setup::create("Test", "TST", ADMIN)
                .with_mint(HOLDER, U256::from(100))
                .apply()
                .map(|token| token.address)
        })?;

        storage.set_spec(TempoHardfork::T17);
        StorageCtx::enter(&mut storage, || {
            let token = TIP20Token::from_address(address)?;
            assert_eq!(token.decimals()?, 6);
            assert_eq!(parts(&token, HOLDER)?, (100, 0));
            assert_eq!(token.ui_multiplier()?, UI_MULTIPLIER_ONE);
            assert_eq!(token.new_ui_multiplier()?, UI_MULTIPLIER_ONE);
            assert_eq!(token.effective_at()?, U256::ZERO);
            assert_eq!(token.total_supply_ui()?, U256::from(100));
            assert_eq!(token.contract_uri()?, "");
            Ok(())
        })
    }

    /// Before T17 the new slots are neither used nor paid for.
    #[test]
    fn new_slots_are_not_read_before_t17() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        let mut token = StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", ADMIN)
                .with_mint(HOLDER, U256::from(100))
                .apply()?;
            token.decimals.write(18)?;
            token.frozen[HOLDER].write(U256::from(60))?;
            Result::Ok(token)
        })?;
        let too_much = U256::from(101);
        let balance_of = ITIP20::balanceOfCall { account: HOLDER };

        storage.reset_counters();
        StorageCtx::enter(&mut storage, || {
            assert_eq!(token.decimals()?, 6);
            eyre::Ok(())
        })?;
        assert_eq!(storage.counter_sload(), 0);
        StorageCtx::enter(&mut storage, || {
            assert_eq!(token.balance_of(balance_of.clone())?, U256::from(100));
            assert_eq!(
                token.decrement_balance(HOLDER, too_much),
                Err(
                    TIP20Error::insufficient_balance(U256::from(100), too_much, token.address)
                        .into()
                )
            );
            eyre::Ok(())
        })?;
        assert_eq!(storage.counter_sload(), 2);

        storage.set_spec(TempoHardfork::T17);
        StorageCtx::enter(&mut storage, || {
            assert_eq!(token.decimals()?, 18);
            assert_eq!(token.balance_of(balance_of)?, U256::from(160));
            assert_eq!(
                token.decrement_balance(HOLDER, too_much),
                Err(TIP20Error::erc_7943_insufficient_unfrozen_balance(
                    HOLDER,
                    too_much,
                    U256::from(100)
                )
                .into())
            );
            Ok(())
        })
    }

    #[test]
    fn role_ids_are_the_hashes_of_their_names() {
        assert_eq!(FREEZE_ROLE, keccak256("FREEZE_ROLE"));
        assert_eq!(FORCED_TRANSFER_ROLE, keccak256("FORCED_TRANSFER_ROLE"));
        assert_eq!(CORPORATE_ACTION_ROLE, keccak256("CORPORATE_ACTION_ROLE"));
    }

    /// The amount replaces the previous one and only moves tokens between the two parts of the
    /// balance.
    #[test]
    fn set_frozen_tokens_replaces_the_amount() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(0)?;
            token.pause(ADMIN, ITIP20::pauseCall {})?;
            token.clear_emitted_events();

            let amounts = [40, 100, 10, 0];
            for amount in amounts {
                assert!(freeze(&mut token, HOLDER, amount)?);
                assert_eq!(parts(&token, HOLDER)?, (100 - amount, amount));
                assert_eq!(token.total_supply()?, U256::from(100));
            }
            token.assert_emitted_events(
                amounts
                    .map(|amount| TIP20Event::frozen(HOLDER, U256::from(amount)))
                    .to_vec(),
            );
            Ok(())
        })
    }

    #[test]
    fn set_frozen_tokens_checks_in_order() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(60)?;
            let (_, virtual_address) = register_virtual_master(&mut AddressRegistry::new())?;
            let amount = U256::from(101);

            assert_eq!(
                token.set_frozen_tokens(
                    HOLDER,
                    ITIP20::setFrozenTokensCall {
                        account: TIP_FEE_MANAGER_ADDRESS,
                        amount
                    }
                ),
                Err(RolesAuthError::unauthorized().into())
            );
            assert_eq!(
                freeze(&mut token, TIP_FEE_MANAGER_ADDRESS, 101),
                Err(TIP20Error::protected_address().into())
            );
            assert_eq!(
                freeze(&mut token, virtual_address, 101),
                Err(TIP20Error::virtual_address_not_allowed().into())
            );
            // What is frozen already counts as available.
            assert_eq!(
                freeze(&mut token, HOLDER, 101),
                Err(
                    TIP20Error::insufficient_balance(U256::from(100), amount, token.address).into()
                )
            );

            assert_eq!(parts(&token, HOLDER)?, (40, 60));
            assert!(token.emitted_events().is_empty());
            Ok(())
        })
    }

    /// These addresses hold tokens for others. Each gets a balance here, so that only its protection
    /// can refuse the call.
    #[test]
    fn custody_addresses_can_be_neither_frozen_nor_forced() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(0)?;
            let deposit_address = zone_deposit_address()?;
            let protected = Err(TIP20Error::protected_address().into());
            for account in [
                TIP_FEE_MANAGER_ADDRESS,
                STABLECOIN_DEX_ADDRESS,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                RECEIVE_POLICY_GUARD_ADDRESS,
                portal_address(1),
                token.address,
            ] {
                token.set_balance(account, U256::from(100))?;
                assert_eq!(freeze(&mut token, account, 1), protected);
                assert_eq!(freeze(&mut token, account, 0), protected);
                assert_eq!(force(&mut token, account, HOLDER, 1), protected);
                assert_eq!(force(&mut token, account, HOLDER, 0), protected);
                if account != token.address {
                    assert_eq!(force(&mut token, HOLDER, account, 1), protected);
                    assert_eq!(force(&mut token, HOLDER, account, 0), protected);
                }
            }
            // A deposit address of a zone is another name of its portal.
            assert_eq!(force(&mut token, HOLDER, deposit_address, 1), protected);

            assert_eq!(parts(&token, HOLDER)?, (100, 0));
            assert!(token.emitted_events().is_empty());
            Ok(())
        })
    }

    /// Whatever way a holder moves tokens, the frozen ones stay.
    #[test_case(
        |token, amount| token
            .transfer(HOLDER, ITIP20::transferCall { to: RECIPIENT, amount })
            .map(drop);
        "transfer"
    )]
    #[test_case(
        |token, amount| token.transfer_with_memo(
            HOLDER,
            ITIP20::transferWithMemoCall { to: RECIPIENT, amount, memo: B256::ZERO },
        );
        "transferWithMemo"
    )]
    #[test_case(
        |token, amount| token
            .transfer_from(
                SPENDER,
                ITIP20::transferFromCall { from: HOLDER, to: RECIPIENT, amount },
            )
            .map(drop);
        "transferFrom"
    )]
    #[test_case(
        |token, amount| token
            .transfer_from_with_memo(
                SPENDER,
                ITIP20::transferFromWithMemoCall {
                    from: HOLDER,
                    to: RECIPIENT,
                    amount,
                    memo: B256::ZERO,
                },
            )
            .map(drop);
        "transferFromWithMemo"
    )]
    #[test_case(
        |token, amount| {
            set_receive_policy(RECIPIENT, REJECT_ALL_POLICY_ID)?;
            token
                .transfer(HOLDER, ITIP20::transferCall { to: RECIPIENT, amount })
                .map(drop)
        };
        "transfer that ends at the receive policy guard"
    )]
    #[test_case(
        |token, amount| token.burn(HOLDER, ITIP20::burnCall { amount });
        "burn"
    )]
    #[test_case(
        |token, amount| token
            .burn_with_memo(HOLDER, ITIP20::burnWithMemoCall { amount, memo: B256::ZERO });
        "burnWithMemo"
    )]
    #[test_case(
        |token, amount| token
            .system_transfer_from(STABLECOIN_DEX_ADDRESS, HOLDER, amount)
            .map(drop);
        "payment to a precompile"
    )]
    #[test_case(
        |token, amount| token.channel_reserve_transfer(
            HOLDER,
            Recipient::direct(TIP20_CHANNEL_RESERVE_ADDRESS),
            amount,
            HOLDER,
        );
        "channel deposit"
    )]
    #[test_case(
        |token, amount| token.transfer_fee_pre_tx(HOLDER, amount);
        "fee payment"
    )]
    fn holders_can_move_only_unfrozen_tokens(
        debit: fn(&mut TIP20Token, U256) -> Result<()>,
    ) -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(60)?;
            let frozen = |amount: u64, unfrozen: u64| {
                Err(TIP20Error::erc_7943_insufficient_unfrozen_balance(
                    HOLDER,
                    U256::from(amount),
                    U256::from(unfrozen),
                )
                .into())
            };

            assert_eq!(debit(&mut token, U256::from(41)), frozen(41, 40));
            assert_eq!(debit(&mut token, U256::from(100)), frozen(100, 40));
            assert_eq!(
                debit(&mut token, U256::from(101)),
                Err(TIP20Error::insufficient_balance(
                    U256::from(100),
                    U256::from(101),
                    token.address
                )
                .into())
            );
            assert_eq!(parts(&token, HOLDER)?, (40, 60));
            assert!(token.emitted_events().is_empty());
            assert!(ReceivePolicyGuard::new().emitted_events().is_empty());

            debit(&mut token, U256::from(40))?;
            assert_eq!(parts(&token, HOLDER)?, (0, 60));
            debit(&mut token, U256::ZERO)?;
            assert_eq!(debit(&mut token, U256::ONE), frozen(1, 0));
            assert_eq!(parts(&token, HOLDER)?, (0, 60));
            Ok(())
        })
    }

    /// The precompiles that pull tokens without an allowance report the same error.
    #[test]
    fn precompiles_cannot_pull_frozen_tokens() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let amount = MIN_ORDER_AMOUNT;
            let (base, _) = DexSetup::new(ADMIN).trader(HOLDER, amount).apply()?;
            let mut token = TIP20Setup::config(base)
                .with_role(ADMIN, FREEZE_ROLE)
                .apply()?;
            token.set_frozen_tokens(
                ADMIN,
                ITIP20::setFrozenTokensCall {
                    account: HOLDER,
                    amount: U256::ONE,
                },
            )?;
            let amount = U256::from(amount);
            let error =
                TempoPrecompileError::from(TIP20Error::erc_7943_insufficient_unfrozen_balance(
                    HOLDER,
                    amount,
                    amount - U256::ONE,
                ));

            assert_eq!(
                StablecoinDEX::new()
                    .place(HOLDER, base, amount.to(), false, 0)
                    .unwrap_err(),
                error
            );
            let mut reserve = TIP20ChannelReserve::initialized()?;
            reserve.set_channel_open_context_hash(B256::repeat_byte(1))?;
            assert_eq!(
                reserve
                    .open(
                        HOLDER,
                        ITIP20ChannelReserve::openCall {
                            payee: RECIPIENT,
                            operator: Address::ZERO,
                            token: base,
                            deposit: U96::from(amount),
                            salt: B256::ZERO,
                            authorizedSigner: Address::ZERO,
                        },
                    )
                    .unwrap_err(),
                error
            );
            assert_eq!(
                TipFeeManager::new()
                    .collect_fee_pre_tx(HOLDER, base, amount, RECIPIENT, true)
                    .unwrap_err(),
                error
            );
            Ok(())
        })
    }

    /// Burns and forced transfers reach the frozen tokens, but only after the unfrozen ones, and
    /// report what is left frozen before the transfer.
    #[test_case(
        |token, amount| token.burn_at(ADMIN, ITIP20::burnAtCall { from: HOLDER, amount }),
        |amount| TIP20Event::burn_at(ADMIN, HOLDER, amount),
        Address::ZERO;
        "burnAt"
    )]
    #[test_case(
        |token, amount| token.burn_blocked(ADMIN, HOLDER, amount, true),
        |amount| TIP20Event::burn_blocked(HOLDER, amount),
        Address::ZERO;
        "burnBlocked"
    )]
    #[test_case(
        |token, amount| token
            .forced_transfer(
                ADMIN,
                ITIP20::forcedTransferCall { from: HOLDER, to: RECIPIENT, amount },
            )
            .map(drop),
        |amount| TIP20Event::forced_transfer(HOLDER, RECIPIENT, amount),
        RECIPIENT;
        "forcedTransfer"
    )]
    fn issuers_take_unfrozen_tokens_first(
        debit: fn(&mut TIP20Token, U256) -> Result<()>,
        action: fn(U256) -> TIP20Event,
        to: Address,
    ) -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(60)?;
            // `burnBlocked` needs a holder that may not send.
            let blocked = TIP403Setup::blacklist(ADMIN)
                .with_members([HOLDER])
                .apply()?;
            TIP403Registry::new().set_token_transfer_policy(token.address, blocked)?;
            let transfer = |amount| TIP20Event::transfer(HOLDER, to, amount);
            let frozen = |amount: u64| TIP20Event::frozen(HOLDER, U256::from(amount));

            let amount = U256::from(40);
            debit(&mut token, amount)?;
            assert_eq!(parts(&token, HOLDER)?, (0, 60));
            token.assert_emitted_events(vec![transfer(amount), action(amount)]);

            token.clear_emitted_events();
            let amount = U256::from(25);
            debit(&mut token, amount)?;
            assert_eq!(parts(&token, HOLDER)?, (0, 35));
            token.assert_emitted_events(vec![frozen(35), transfer(amount), action(amount)]);

            // 5 unfrozen and 1 frozen token.
            freeze(&mut token, HOLDER, 30)?;
            token.clear_emitted_events();
            let amount = U256::from(6);
            debit(&mut token, amount)?;
            assert_eq!(parts(&token, HOLDER)?, (0, 29));
            token.assert_emitted_events(vec![frozen(29), transfer(amount), action(amount)]);

            token.clear_emitted_events();
            let amount = U256::from(30);
            assert_eq!(
                debit(&mut token, amount),
                Err(TIP20Error::insufficient_balance(U256::from(29), amount, token.address).into())
            );
            assert_eq!(parts(&token, HOLDER)?, (0, 29));
            assert!(token.emitted_events().is_empty());

            let amount = U256::from(29);
            debit(&mut token, amount)?;
            assert_eq!(parts(&token, HOLDER)?, (0, 0));
            token.assert_emitted_events(vec![frozen(0), transfer(amount), action(amount)]);

            // Seized tokens arrive unfrozen, burned ones leave the supply.
            let moved = if to.is_zero() { 0 } else { 100 };
            assert_eq!(parts(&token, RECIPIENT)?, (moved, 0));
            assert_eq!(token.total_supply()?, U256::from(moved));
            Ok(())
        })
    }

    /// A seizure needs neither an allowance nor a holder that may send, and works on a paused token.
    #[test]
    fn forced_transfer_needs_no_approval() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(100)?;
            let recipients = TIP403Setup::whitelist(ADMIN)
                .with_members([RECIPIENT])
                .apply()?;
            let policy =
                TIP403Setup::compound(REJECT_ALL_POLICY_ID, recipients, ALLOW_ALL_POLICY_ID)
                    .apply()?;
            TIP403Registry::new().set_token_transfer_policy(token.address, policy)?;
            token.pause(ADMIN, ITIP20::pauseCall {})?;

            assert!(force(&mut token, HOLDER, RECIPIENT, 100)?);
            assert_eq!(parts(&token, HOLDER)?, (0, 0));
            assert_eq!(parts(&token, RECIPIENT)?, (100, 0));
            Ok(())
        })
    }

    #[test]
    fn forced_transfer_checks_in_order() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(60)?;
            let unregistered = Address::new_virtual(MasterId::ZERO, UserTag::ZERO);
            let key = Address::repeat_byte(0x99);
            KeychainSetup::new(HOLDER)
                .key(
                    key,
                    KeyRestrictions::unrestricted().limit(token.address, U256::from(101), 0),
                )
                .acting_as(key)
                .apply()?;
            let mut registry = TIP403Registry::new();
            registry.set_token_transfer_policy(token.address, REJECT_ALL_POLICY_ID)?;
            set_receive_policy(RECIPIENT, REJECT_ALL_POLICY_ID)?;

            // Everything is wrong at first. Each step repairs what was refused.
            assert_eq!(
                token.forced_transfer(
                    HOLDER,
                    ITIP20::forcedTransferCall {
                        from: TIP_FEE_MANAGER_ADDRESS,
                        to: unregistered,
                        amount: U256::from(102),
                    }
                ),
                Err(RolesAuthError::unauthorized().into())
            );
            assert_eq!(
                force(&mut token, TIP_FEE_MANAGER_ADDRESS, unregistered, 102),
                Err(TIP20Error::protected_address().into())
            );
            assert_eq!(
                force(&mut token, HOLDER, unregistered, 102),
                Err(AddrRegistryError::virtual_address_unregistered().into())
            );
            for to in [Address::ZERO, PATH_USD_ADDRESS, token.address] {
                assert_eq!(
                    force(&mut token, HOLDER, to, 102),
                    Err(TIP20Error::invalid_recipient().into())
                );
            }
            assert_eq!(
                force(&mut token, HOLDER, STABLECOIN_DEX_ADDRESS, 102),
                Err(TIP20Error::protected_address().into())
            );
            assert_eq!(
                force(&mut token, HOLDER, RECIPIENT, 102),
                Err(TIP20Error::erc_7943_cannot_receive(RECIPIENT).into())
            );
            registry.set_token_transfer_policy(token.address, ALLOW_ALL_POLICY_ID)?;
            assert_eq!(
                force(&mut token, HOLDER, RECIPIENT, 102),
                Err(TIP20Error::policy_forbids().into())
            );
            set_receive_policy(RECIPIENT, ALLOW_ALL_POLICY_ID)?;
            assert_eq!(
                force(&mut token, HOLDER, RECIPIENT, 102),
                Err(AccountKeychainError::spending_limit_exceeded().into())
            );
            assert_eq!(
                force(&mut token, HOLDER, RECIPIENT, 101),
                Err(TIP20Error::insufficient_balance(
                    U256::from(100),
                    U256::from(101),
                    token.address
                )
                .into())
            );
            assert_eq!(parts(&token, HOLDER)?, (40, 60));
            assert!(token.emitted_events().is_empty());
            Ok(())
        })
    }

    /// The policies judge the holder and the master behind a virtual address, the events and the
    /// error name the address the issuer used.
    #[test]
    fn forced_transfer_to_a_virtual_address_credits_its_master() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(0)?;
            let (_, virtual_address) = register_virtual_master(&mut AddressRegistry::new())?;
            let mut registry = TIP403Registry::new();
            let amount = U256::from(10);

            let blocked = TIP403Setup::blacklist(ADMIN)
                .with_members([VIRTUAL_MASTER])
                .apply()?;
            registry.set_token_transfer_policy(token.address, blocked)?;
            assert_eq!(
                force(&mut token, HOLDER, virtual_address, 10),
                Err(TIP20Error::erc_7943_cannot_receive(virtual_address).into())
            );

            registry.set_token_transfer_policy(token.address, ALLOW_ALL_POLICY_ID)?;
            let senders = TIP403Setup::blacklist(ADMIN)
                .with_members([HOLDER])
                .apply()?;
            set_receive_policy(VIRTUAL_MASTER, senders)?;
            assert_eq!(
                force(&mut token, HOLDER, virtual_address, 10),
                Err(TIP20Error::policy_forbids().into())
            );

            set_receive_policy(VIRTUAL_MASTER, ALLOW_ALL_POLICY_ID)?;
            assert!(force(&mut token, HOLDER, virtual_address, 10)?);
            assert_eq!(parts(&token, HOLDER)?, (90, 0));
            assert_eq!(parts(&token, VIRTUAL_MASTER)?, (10, 0));
            assert_eq!(parts(&token, virtual_address)?, (0, 0));
            token.assert_emitted_events(vec![
                TIP20Event::transfer(HOLDER, virtual_address, amount),
                TIP20Event::transfer(virtual_address, VIRTUAL_MASTER, amount),
                TIP20Event::forced_transfer(HOLDER, virtual_address, amount),
            ]);
            Ok(())
        })
    }

    /// Moving tokens to where they are changes nothing but what has to be unfrozen for it.
    #[test]
    fn forced_transfer_to_the_holder_and_of_nothing() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(60)?;

            assert!(force(&mut token, HOLDER, HOLDER, 70)?);
            assert_eq!(parts(&token, HOLDER)?, (70, 30));
            token.assert_emitted_events(vec![
                TIP20Event::frozen(HOLDER, U256::from(30)),
                TIP20Event::transfer(HOLDER, HOLDER, U256::from(70)),
                TIP20Event::forced_transfer(HOLDER, HOLDER, U256::from(70)),
            ]);

            token.clear_emitted_events();
            assert!(force(&mut token, HOLDER, RECIPIENT, 0)?);
            assert_eq!(parts(&token, HOLDER)?, (70, 30));
            assert_eq!(parts(&token, RECIPIENT)?, (0, 0));
            token.assert_emitted_events(vec![
                TIP20Event::transfer(HOLDER, RECIPIENT, U256::ZERO),
                TIP20Event::forced_transfer(HOLDER, RECIPIENT, U256::ZERO),
            ]);
            assert_eq!(token.total_supply()?, U256::from(100));
            Ok(())
        })
    }

    /// An access key of the transaction's origin cannot move the origin's own tokens past its limit,
    /// even if it may force transfers. Tokens of others do not count.
    #[test]
    fn forced_transfer_charges_the_access_key_of_the_holder() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(60)?;
            let key = Address::repeat_byte(0x99);
            let mut keychain = KeychainSetup::new(HOLDER)
                .key(
                    key,
                    KeyRestrictions::unrestricted().limit(token.address, U256::from(50), 0),
                )
                .acting_as(key)
                .apply()?;
            keychain.clear_emitted_events();

            force(&mut token, HOLDER, RECIPIENT, 45)?;
            keychain.assert_emitted_events(vec![AccountKeychainEvent::access_key_spend(
                HOLDER,
                key,
                token.address,
                U256::from(45),
                U256::from(5),
            )]);
            assert_eq!(
                force(&mut token, HOLDER, RECIPIENT, 6),
                Err(AccountKeychainError::spending_limit_exceeded().into())
            );

            force(&mut token, RECIPIENT, HOLDER, 45)?;
            assert_eq!(
                AccountKeychain::new().get_remaining_limit(getRemainingLimitCall {
                    account: HOLDER,
                    keyId: key,
                    token: token.address,
                })?,
                U256::from(5)
            );
            Ok(())
        })
    }

    fn can_send(token: &TIP20Token, account: Address) -> Result<bool> {
        token.can_send(ITIP20::canSendCall { account })
    }

    fn can_receive(token: &TIP20Token, account: Address) -> Result<bool> {
        token.can_receive(ITIP20::canReceiveCall { account })
    }

    fn can_transfer(token: &TIP20Token, from: Address, to: Address, amount: u64) -> Result<bool> {
        let amount = U256::from(amount);
        token.can_transfer(ITIP20::canTransferCall { from, to, amount })
    }

    #[test]
    fn permission_views_follow_the_transfer_policy() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(60)?;
            let (_, virtual_address) = register_virtual_master(&mut AddressRegistry::new())?;
            let senders = TIP403Setup::whitelist(ADMIN)
                .with_members([HOLDER])
                .apply()?;
            let recipients = TIP403Setup::whitelist(ADMIN)
                .with_members([RECIPIENT, VIRTUAL_MASTER])
                .apply()?;
            let policy =
                TIP403Setup::compound(senders, recipients, REJECT_ALL_POLICY_ID).apply()?;
            TIP403Registry::new().set_token_transfer_policy(token.address, policy)?;

            assert!(can_send(&token, HOLDER)?);
            assert!(!can_send(&token, RECIPIENT)?);
            assert!(can_receive(&token, RECIPIENT)?);
            assert!(!can_receive(&token, HOLDER)?);
            // Only its master has a balance, so nothing can be sent from a virtual address.
            assert!(can_receive(&token, virtual_address)?);
            assert!(!can_send(&token, virtual_address)?);

            assert!(can_transfer(&token, HOLDER, RECIPIENT, 40)?);
            assert!(can_transfer(&token, HOLDER, virtual_address, 40)?);
            assert!(!can_transfer(&token, HOLDER, RECIPIENT, 41)?);
            assert!(!can_transfer(&token, HOLDER, HOLDER, 40)?);
            assert!(!can_transfer(&token, RECIPIENT, RECIPIENT, 0)?);

            // Of the three only `canTransfer` depends on the pause.
            token.pause(ADMIN, ITIP20::pauseCall {})?;
            assert!(can_send(&token, HOLDER)?);
            assert!(can_receive(&token, RECIPIENT)?);
            assert!(!can_transfer(&token, HOLDER, RECIPIENT, 40)?);
            Ok(())
        })
    }

    /// These recipients are refused whatever the policy says.
    #[test]
    fn can_receive_is_false_for_addresses_no_transfer_reaches() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(0)?;
            let deposit_address = zone_deposit_address()?;
            let unregistered = Address::new_virtual(MasterId::ZERO, UserTag::ZERO);
            for account in [
                Address::ZERO,
                PATH_USD_ADDRESS,
                token.address,
                unregistered,
                RECEIVE_POLICY_GUARD_ADDRESS,
            ] {
                assert!(!can_receive(&token, account)?);
                assert!(!can_transfer(&token, HOLDER, account, 0)?);
                assert!(
                    token
                        .transfer(
                            HOLDER,
                            ITIP20::transferCall {
                                to: account,
                                amount: U256::ZERO
                            }
                        )
                        .is_err()
                );
            }
            // A deposit address of a zone can receive what its portal can receive.
            assert!(can_receive(&token, deposit_address)?);
            assert!(can_receive(&token, portal_address(1))?);
            let blocked = TIP403Setup::blacklist(ADMIN)
                .with_members([portal_address(1)])
                .apply()?;
            TIP403Registry::new().set_token_transfer_policy(token.address, blocked)?;
            assert!(!can_receive(&token, deposit_address)?);
            Ok(())
        })
    }

    /// An error of the policy is an answer, a fault of the node is not: other nodes would answer
    /// differently.
    #[test]
    fn permission_views_answer_false_only_for_ordinary_errors() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17);
        let token = StorageCtx::enter(&mut storage, || {
            let token = token_with_frozen(0)?;
            // No policy has this id, so every question to the registry reverts.
            TIP403Registry::new().set_token_transfer_policy(token.address, 99)?;
            assert_eq!(
                token.ensure_authorized_as(&[(HOLDER, AuthRole::sender())]),
                Err(tempo_contracts::precompiles::TIP403RegistryError::policy_not_found().into())
            );
            assert!(!can_send(&token, HOLDER)?);
            assert!(!can_receive(&token, RECIPIENT)?);
            assert!(!can_transfer(&token, HOLDER, RECIPIENT, 0)?);
            Result::Ok(token)
        })?;

        let binding = StorageCtx::enter(&mut storage, || {
            crate::storage::StorageKey::mapping_slot(
                &token.address,
                tip403_registry::slots::TOKEN_TRANSFER_POLICIES,
            )
        });
        storage.fail_next_sload_at(TIP403_REGISTRY_ADDRESS, binding);
        StorageCtx::enter(&mut storage, || {
            let fault = Err(TempoPrecompileError::Fatal("injected sload failure".into()));
            assert_eq!(can_send(&token, HOLDER), fault);
            assert_eq!(can_receive(&token, RECIPIENT), fault);
            assert_eq!(can_transfer(&token, HOLDER, RECIPIENT, 0), fault);
        });
        Ok(())
    }

    fn schedule(token: &mut TIP20Token, multiplier: U256, at: u64) -> Result<()> {
        token.set_ui_multiplier(
            ADMIN,
            ITIP20::setUIMultiplierCall {
                newMultiplier: multiplier,
                effectiveAtTimestamp: U256::from(at),
            },
        )
    }

    /// The multiplier in effect, the scheduled one and the time of the change.
    fn multipliers(token: &TIP20Token) -> Result<(U256, U256, U256)> {
        Ok((
            token.ui_multiplier()?,
            token.new_ui_multiplier()?,
            token.effective_at()?,
        ))
    }

    /// `n * 1e18`: a multiplier that displays `n` for every raw unit.
    fn times(n: u64) -> U256 {
        U256::from(n) * UI_MULTIPLIER_ONE
    }

    #[test]
    fn ui_multiplier_changes_at_its_timestamp() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            StorageCtx.set_timestamp(U256::from(NOW));
            let mut token = token_with_frozen(0)?;
            token.pause(ADMIN, ITIP20::pauseCall {})?;
            token.clear_emitted_events();
            let (first, second) = (U256::from(NOW + 100), U256::from(NOW + 101));

            schedule(&mut token, times(2), NOW + 100)?;
            assert_eq!(multipliers(&token)?, (times(1), times(2), first));
            StorageCtx.set_timestamp(first - U256::ONE);
            assert_eq!(multipliers(&token)?, (times(1), times(2), first));
            StorageCtx.set_timestamp(first);
            assert_eq!(multipliers(&token)?, (times(2), times(2), first));

            // The next update starts from the multiplier in effect.
            schedule(&mut token, times(6), NOW + 101)?;
            assert_eq!(multipliers(&token)?, (times(2), times(6), second));
            StorageCtx.set_timestamp(U256::MAX);
            assert_eq!(multipliers(&token)?, (times(6), times(6), second));
            token.assert_emitted_events(vec![
                TIP20Event::ui_multiplier_updated(times(1), times(2), first),
                TIP20Event::ui_multiplier_updated(times(2), times(6), second),
            ]);
            Ok(())
        })
    }

    #[test]
    fn ui_multiplier_update_replaces_a_pending_one() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            StorageCtx.set_timestamp(U256::from(NOW));
            let mut token = token_with_frozen(0)?;
            let (later, sooner) = (U256::from(NOW + 100), U256::from(NOW + 50));

            schedule(&mut token, times(2), NOW + 100)?;
            schedule(&mut token, times(3), NOW + 50)?;
            assert_eq!(multipliers(&token)?, (times(1), times(3), sooner));
            StorageCtx.set_timestamp(later);
            assert_eq!(multipliers(&token)?, (times(3), times(3), sooner));
            token.assert_emitted_events(vec![
                TIP20Event::ui_multiplier_updated(times(1), times(2), later),
                TIP20Event::ui_multiplier_update_cancelled(times(2), later),
                TIP20Event::ui_multiplier_updated(times(1), times(3), sooner),
            ]);
            Ok(())
        })
    }

    #[test]
    fn ui_multiplier_update_can_be_cancelled_until_it_applies() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            StorageCtx.set_timestamp(U256::from(NOW));
            let mut token = token_with_frozen(0)?;
            token.pause(ADMIN, ITIP20::pauseCall {})?;
            token.clear_emitted_events();
            let none = Err(TIP20Error::no_pending_ui_multiplier_update().into());
            let at = U256::from(NOW + 100);

            assert_eq!(
                token.cancel_ui_multiplier_update(HOLDER),
                Err(RolesAuthError::unauthorized().into())
            );
            assert_eq!(token.cancel_ui_multiplier_update(ADMIN), none);

            schedule(&mut token, times(2), NOW + 100)?;
            StorageCtx.set_timestamp(at - U256::ONE);
            token.cancel_ui_multiplier_update(ADMIN)?;
            assert_eq!(multipliers(&token)?, (times(1), times(1), U256::ZERO));
            // The defaults are not written out, so nothing is left of the update.
            assert_eq!(token.ui_multiplier.read()?, U256::ZERO);
            assert_eq!(token.new_ui_multiplier.read()?, U256::ZERO);
            assert_eq!(token.cancel_ui_multiplier_update(ADMIN), none);
            token.assert_emitted_events(vec![
                TIP20Event::ui_multiplier_updated(times(1), times(2), at),
                TIP20Event::ui_multiplier_update_cancelled(times(2), at),
            ]);

            schedule(&mut token, times(2), NOW + 100)?;
            StorageCtx.set_timestamp(at);
            assert_eq!(token.cancel_ui_multiplier_update(ADMIN), none);
            assert_eq!(multipliers(&token)?, (times(2), times(2), at));
            Ok(())
        })
    }

    #[test]
    fn set_ui_multiplier_checks_in_order() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            StorageCtx.set_timestamp(U256::from(NOW));
            let mut token = token_with_frozen(0)?;
            let mut set = |sender, multiplier, at| {
                token.set_ui_multiplier(
                    sender,
                    ITIP20::setUIMultiplierCall {
                        newMultiplier: multiplier,
                        effectiveAtTimestamp: at,
                    },
                )
            };
            let now = U256::from(NOW);
            let max_multiplier = U256::from(10).pow(U256::from(36));
            let max_timestamp = U256::from(u64::MAX);

            assert_eq!(
                set(HOLDER, U256::ZERO, now),
                Err(RolesAuthError::unauthorized().into())
            );
            for multiplier in [U256::ZERO, max_multiplier + U256::ONE, U256::MAX] {
                assert_eq!(
                    set(ADMIN, multiplier, now),
                    Err(TIP20Error::invalid_ui_multiplier().into())
                );
            }
            for at in [U256::ZERO, now, max_timestamp + U256::ONE, U256::MAX] {
                assert_eq!(
                    set(ADMIN, max_multiplier, at),
                    Err(TIP20Error::invalid_effective_at().into())
                );
            }
            set(ADMIN, max_multiplier, now + U256::ONE)?;
            set(ADMIN, U256::ONE, max_timestamp)?;
            assert_eq!(multipliers(&token)?, (times(1), U256::ONE, max_timestamp));
            Ok(())
        })
    }

    /// Displayed amounts are rounded down and count frozen tokens.
    #[test]
    fn ui_amounts_are_scaled_by_the_multiplier() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            StorageCtx.set_timestamp(U256::from(NOW));
            let mut token = asset_token()
                .with_mint(HOLDER, U256::from(7))
                .with_mint(RECIPIENT, U256::from(2))
                .apply()?;
            freeze(&mut token, HOLDER, 4)?;
            // One and a half.
            schedule(&mut token, times(3) / U256::from(2), NOW + 1)?;
            let ui_balance = |token: &TIP20Token, account| {
                token.balance_of_ui(ITIP20::balanceOfUICall { account })
            };
            assert_eq!(ui_balance(&token, HOLDER)?, U256::from(7));
            assert_eq!(token.total_supply_ui()?, U256::from(9));

            StorageCtx.set_timestamp(U256::from(NOW + 1));
            assert_eq!(ui_balance(&token, HOLDER)?, U256::from(10));
            assert_eq!(ui_balance(&token, RECIPIENT)?, U256::from(3));
            assert_eq!(token.total_supply_ui()?, U256::from(13));
            assert_eq!(token.to_ui_amount(U256::from(5))?, U256::from(7));
            assert_eq!(token.from_ui_amount(U256::from(7))?, U256::from(4));

            let overflow = Err(TempoPrecompileError::under_overflow());
            let largest_raw = U256::MAX / token.ui_multiplier()?;
            token.to_ui_amount(largest_raw)?;
            assert_eq!(token.to_ui_amount(largest_raw + U256::ONE), overflow);
            let largest_ui = U256::MAX / UI_MULTIPLIER_ONE;
            token.from_ui_amount(largest_ui)?;
            assert_eq!(token.from_ui_amount(largest_ui + U256::ONE), overflow);
            Ok(())
        })
    }

    fn set_name(token: &mut TIP20Token, sender: Address, name: &str) -> Result<()> {
        token.set_name(
            sender,
            ITIP20::setNameCall {
                newName: name.to_string(),
            },
        )
    }

    fn set_symbol(token: &mut TIP20Token, sender: Address, symbol: &str) -> Result<()> {
        token.set_symbol(
            sender,
            ITIP20::setSymbolCall {
                newSymbol: symbol.to_string(),
            },
        )
    }

    /// The limits count bytes: 11 euro signs have 33.
    #[test_case("", false; "empty")]
    #[test_case("A", true; "1 byte")]
    #[test_case("ABCDEFGHIJKLMNOPQRSTUVWXYZ01234", true; "31 bytes")]
    #[test_case("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", false; "32 bytes")]
    #[test_case("€€€€€€€€€€€", false; "11 characters")]
    fn names_and_symbols_have_1_to_31_bytes(text: &str, accepted: bool) -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(0)?;
            token.pause(ADMIN, ITIP20::pauseCall {})?;
            token.clear_emitted_events();

            assert_eq!(
                set_name(&mut token, HOLDER, text),
                Err(RolesAuthError::unauthorized().into())
            );
            assert_eq!(
                set_symbol(&mut token, HOLDER, text),
                Err(RolesAuthError::unauthorized().into())
            );
            if accepted {
                set_name(&mut token, ADMIN, text)?;
                assert_eq!(
                    (token.name()?, token.symbol()?),
                    (text.into(), "ACME".into())
                );
                set_symbol(&mut token, ADMIN, text)?;
                assert_eq!((token.name()?, token.symbol()?), (text.into(), text.into()));
                token.assert_emitted_events(vec![
                    TIP20Event::name_updated(ADMIN, text.into()),
                    TIP20Event::symbol_updated(ADMIN, text.into()),
                ]);
            } else {
                assert_eq!(
                    set_name(&mut token, ADMIN, text),
                    Err(TIP20Error::invalid_name().into())
                );
                assert_eq!(
                    set_symbol(&mut token, ADMIN, text),
                    Err(TIP20Error::invalid_symbol().into())
                );
                assert_eq!(
                    (token.name()?, token.symbol()?),
                    ("Acme Corp".into(), "ACME".into())
                );
                assert!(token.emitted_events().is_empty());
            }
            Ok(())
        })
    }

    /// Runs `f` on a token and returns the slots of the token that are not zero afterwards.
    fn slots_after(
        name: &'static str,
        f: impl FnOnce(&mut TIP20Token) -> Result<()>,
    ) -> eyre::Result<HashSet<(U256, U256)>> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17);
        let address = StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create(name, name, ADMIN)
                .with_salt(B256::ZERO)
                .apply()?;
            f(&mut token).map(|()| token.address)
        })?;
        Ok(storage
            .into_storage()
            .filter(|(account, _, value)| *account == address && !value.is_zero())
            .map(|(_, slot, value)| (slot, value))
            .collect())
    }

    /// The factory overloads without decimals accept names of any length, which take several slots.
    #[test]
    fn renaming_leaves_nothing_of_a_long_name() -> eyre::Result<()> {
        let long =
            "A name with more than sixty-four bytes, so that it fills three slots of its own";
        assert!(long.len() > 64);
        let renamed = slots_after(long, |token| {
            set_name(token, ADMIN, "Acme")?;
            set_symbol(token, ADMIN, "Acme")
        })?;
        assert_eq!(renamed, slots_after("Acme", |_| Ok(()))?);
        Ok(())
    }

    fn set_uri(token: &mut TIP20Token, sender: Address, uri: &str) -> Result<()> {
        token.set_contract_uri(
            sender,
            ITIP20::setContractURICall {
                newContractURI: uri.to_string(),
            },
        )
    }

    #[test]
    fn contract_uri_is_checked_and_replaced() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(0)?;
            let longest = format!("https://acme.example/{}", "a".repeat(1024 - 21));
            assert_eq!(longest.len(), 1024);
            // Has 513 characters, and a scheme that is not allowed.
            let too_long = format!("a{}", "é".repeat(512));

            assert_eq!(
                set_uri(&mut token, HOLDER, &too_long),
                Err(RolesAuthError::unauthorized().into())
            );
            assert_eq!(
                set_uri(&mut token, ADMIN, &too_long),
                Err(TIP20Error::contract_uri_too_long().into())
            );
            for uri in ["javascript:alert(1)", "ftp://acme.example", "acme.example"] {
                assert_eq!(
                    set_uri(&mut token, ADMIN, uri),
                    Err(TIP20Error::invalid_contract_uri().into())
                );
            }
            assert_eq!(token.contract_uri()?, "");
            assert!(token.emitted_events().is_empty());

            for uri in [longest.as_str(), "ipfs://acme", ""] {
                set_uri(&mut token, ADMIN, uri)?;
                assert_eq!(token.contract_uri()?, uri);
            }
            token.assert_emitted_events(vec![TIP20Event::contract_uri_updated(); 3]);
            Ok(())
        })
    }

    fn set_metadata(token: &mut TIP20Token, sender: Address, key: &str, value: &str) -> Result<()> {
        token.set_extra_metadata(
            sender,
            ITIP20::setExtraMetadataCall {
                key: key.to_string(),
                newValue: value.to_string(),
            },
        )
    }

    fn metadata(token: &TIP20Token, key: &str) -> Result<String> {
        let key = key.to_string();
        token.extra_metadata(ITIP20::extraMetadataCall { key })
    }

    #[test]
    fn extra_metadata_is_stored_by_key() -> eyre::Result<()> {
        with_storage(TempoHardfork::T17, || {
            let mut token = token_with_frozen(0)?;
            let (longest_key, longest_value) = ("k".repeat(32), "v".repeat(256));
            // The limits count bytes: these have 17 and 129 characters.
            let key_too_long = format!("k{}", "é".repeat(16));
            let value_too_long = format!("v{}", "é".repeat(128));

            assert_eq!(
                set_metadata(&mut token, HOLDER, "", &value_too_long),
                Err(RolesAuthError::unauthorized().into())
            );
            for key in ["", &key_too_long] {
                assert_eq!(
                    set_metadata(&mut token, ADMIN, key, &value_too_long),
                    Err(TIP20Error::invalid_extra_metadata_key().into())
                );
            }
            assert_eq!(
                set_metadata(&mut token, ADMIN, &longest_key, &value_too_long),
                Err(TIP20Error::extra_metadata_value_too_long().into())
            );
            assert!(token.emitted_events().is_empty());

            set_metadata(&mut token, ADMIN, &longest_key, &longest_value)?;
            set_metadata(&mut token, ADMIN, "isin", "US0378331005")?;
            set_metadata(&mut token, ADMIN, "isin", "US0378331006")?;
            assert_eq!(metadata(&token, &longest_key)?, longest_value);
            assert_eq!(metadata(&token, "isin")?, "US0378331006");
            assert_eq!(metadata(&token, "ISIN")?, "");
            assert_eq!(metadata(&token, &key_too_long)?, "");

            set_metadata(&mut token, ADMIN, "isin", "")?;
            assert_eq!(metadata(&token, "isin")?, "");
            assert_eq!(metadata(&token, &longest_key)?, longest_value);
            let updated = |key: &str, value: &str| {
                TIP20Event::extra_metadata_updated(ADMIN, key.into(), value.into())
            };
            token.assert_emitted_events(vec![
                updated(&longest_key, &longest_value),
                updated("isin", "US0378331005"),
                updated("isin", "US0378331006"),
                updated("isin", ""),
            ]);
            Ok(())
        })
    }

    /// An empty string removes the entry with all its slots.
    #[test]
    fn cleared_metadata_leaves_nothing_behind() -> eyre::Result<()> {
        let cleared = slots_after("Acme", |token| {
            set_uri(token, ADMIN, &format!("https://{}", "a".repeat(200)))?;
            set_uri(token, ADMIN, "https://acme.example")?;
            set_uri(token, ADMIN, "")?;
            set_metadata(token, ADMIN, "terms", &"v".repeat(256))?;
            set_metadata(token, ADMIN, "terms", &"v".repeat(40))?;
            set_metadata(token, ADMIN, "terms", "")
        })?;
        assert_eq!(cleared, slots_after("Acme", |_| Ok(()))?);
        Ok(())
    }

    #[test]
    fn supports_interface_only_of_implemented_standards() {
        let supports = |id: [u8; 4]| {
            TIP20Token::supports_interface(ITIP20::supportsInterfaceCall {
                interfaceId: FixedBytes(id),
            })
        };
        for id in [
            hex!("01ffc9a7"),
            hex!("3edbb4c4"),
            hex!("a60bf13d"),
            hex!("4bd27648"),
            hex!("57854fc3"),
            hex!("d890fd71"),
        ] {
            assert!(supports(id));
        }
        // ERC-165 demands `false` for the first. ERC-20 is not announced.
        assert!(!supports(hex!("ffffffff")));
        assert!(!supports(hex!("00000000")));
        assert!(!supports(hex!("36372b07")));
    }

    /// What a step of the property test does with the tokens of one account.
    #[derive(Debug, Clone, Copy)]
    enum Action {
        Transfer,
        TransferFrom,
        Burn,
        PayFee,
        ForcedTransfer,
        BurnAt,
        Freeze,
        Mint,
    }

    const ACCOUNTS: [Address; 3] = [HOLDER, RECIPIENT, SPENDER];

    /// An action, the indices of the paying and the receiving account, and an amount near what
    /// they have, so that many debits fail.
    fn step() -> impl Strategy<Value = (Action, usize, usize, u64)> {
        let actions = vec![
            Action::Transfer,
            Action::TransferFrom,
            Action::Burn,
            Action::PayFee,
            Action::ForcedTransfer,
            Action::BurnAt,
            Action::Freeze,
            Action::Mint,
        ];
        let account = 0..ACCOUNTS.len();
        (
            prop::sample::select(actions),
            account.clone(),
            account,
            0..150u64,
        )
    }

    proptest! {
        /// In whatever order things happen, every account has exactly the unfrozen and the frozen
        /// tokens that a simple model gives it, holders move only unfrozen ones, and all of them
        /// add up to the supply.
        #[test]
        fn balances_and_frozen_tokens_add_up_to_the_supply(
            steps in prop::collection::vec(step(), 1..60)
        ) {
            with_storage(TempoHardfork::T17, || -> Result<()> {
                let mut token = ACCOUNTS
                    .into_iter()
                    .fold(asset_token(), |setup, account| {
                        setup
                            .with_issuer(account)
                            .with_mint(account, U256::from(100))
                            .with_approval(account, SPENDER, U256::MAX)
                    })
                    .apply()?;
                let mut model = [(100u64, 0u64); ACCOUNTS.len()];
                let mut fees = 0u64;

                for (action, from, to, units) in steps {
                    let (payer, payee, amount) = (ACCOUNTS[from], ACCOUNTS[to], U256::from(units));
                    let (unfrozen, frozen) = model[from];
                    let balance = unfrozen + frozen;

                    let may_transfer = can_transfer(&token, payer, payee, units)?;
                    // Dropped after a failure, it reverts what the call wrote.
                    let checkpoint = StorageCtx.checkpoint();
                    let result = match action {
                        Action::Transfer => {
                            let result =
                                token.transfer(payer, ITIP20::transferCall { to: payee, amount });
                            assert_eq!(result.is_ok(), may_transfer);
                            result.map(drop)
                        }
                        Action::TransferFrom => token
                            .transfer_from(
                                SPENDER,
                                ITIP20::transferFromCall { from: payer, to: payee, amount },
                            )
                            .map(drop),
                        Action::Burn => token.burn(payer, ITIP20::burnCall { amount }),
                        Action::PayFee => token.transfer_fee_pre_tx(payer, amount),
                        Action::ForcedTransfer => force(&mut token, payer, payee, units).map(drop),
                        Action::BurnAt => {
                            token.burn_at(ADMIN, ITIP20::burnAtCall { from: payer, amount })
                        }
                        Action::Freeze => freeze(&mut token, payer, units).map(drop),
                        Action::Mint => token.mint(ADMIN, ITIP20::mintCall { to: payee, amount }),
                    };

                    let left = match action {
                        Action::Transfer | Action::TransferFrom | Action::Burn | Action::PayFee => {
                            unfrozen.checked_sub(units).map(|unfrozen| (unfrozen, frozen))
                        }
                        // Issuers take the frozen tokens last.
                        Action::ForcedTransfer | Action::BurnAt => balance
                            .checked_sub(units)
                            .map(|left| (left.saturating_sub(frozen), left.min(frozen))),
                        Action::Freeze => {
                            balance.checked_sub(units).map(|unfrozen| (unfrozen, units))
                        }
                        Action::Mint => Some((unfrozen, frozen)),
                    };
                    let Some(left) = left else {
                        let error = if units <= balance {
                            TIP20Error::erc_7943_insufficient_unfrozen_balance(
                                payer,
                                amount,
                                U256::from(unfrozen),
                            )
                        } else {
                            TIP20Error::insufficient_balance(
                                U256::from(balance),
                                amount,
                                token.address,
                            )
                        };
                        assert_eq!(result, Err(error.into()));
                        continue;
                    };
                    result?;
                    checkpoint.commit();
                    model[from] = left;
                    match action {
                        Action::Transfer
                        | Action::TransferFrom
                        | Action::ForcedTransfer
                        | Action::Mint => model[to].0 += units,
                        Action::PayFee => fees += units,
                        Action::Burn | Action::BurnAt | Action::Freeze => {}
                    }

                    let mut supply = fees;
                    for (account, expected) in ACCOUNTS.into_iter().zip(model) {
                        assert_eq!(parts(&token, account)?, expected);
                        supply += expected.0 + expected.1;
                    }
                    assert_eq!(parts(&token, TIP_FEE_MANAGER_ADDRESS)?, (fees, 0));
                    assert_eq!(token.total_supply()?, U256::from(supply));
                }
                Ok(())
            })
            .unwrap();
        }
    }
}

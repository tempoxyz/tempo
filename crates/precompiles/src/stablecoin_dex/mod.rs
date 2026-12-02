//! On-chain CLOB (Central Limit Order Book) for [stablecoin trading].
//!
//! Supports limit orders, market swaps, and flip orders across
//! TIP-20 token pairs with tick-based pricing and price-time priority.
//!
//! [stablecoin trading]: <https://docs.tempo.xyz/protocol/exchange>

pub mod dispatch;
pub mod error;
pub mod order;
pub mod orderbook;

pub use order::Order;
use order::{OrderMapping, OrderSlot};
use orderbook::{BookId, BookSlot, OrderbookData};
pub use orderbook::{
    MAX_TICK, MIN_TICK, OrderStep, Orderbook, PRICE_SCALE, RoundingDirection, TickLevel,
    base_to_quote, quote_to_base, step_exact_in, step_exact_out, taker_output, tick_to_price,
    validate_order_terms, validate_tick_spacing,
};
use tempo_contracts::precompiles::PATH_USD_ADDRESS;
pub use tempo_contracts::precompiles::{IStablecoinDEX, StablecoinDEXError, StablecoinDEXEvents};

use crate::{
    ACCOUNT_KEYCHAIN_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, STABLECOIN_DEX_ADDRESS,
    STORAGE_CREDITS_ADDRESS, TIP403_REGISTRY_ADDRESS,
    account_keychain::{self, AccountKeychain},
    error::{Result, TempoPrecompileError},
    receive_policy_guard::{InboundKind, ReceivePolicyGuard},
    stablecoin_dex::orderbook::{
        Fill, MAX_PRICE, MIN_PRICE, compute_book_key, walk_resting_orders_with,
    },
    storage::{
        Handler, Mapping, StorageCtx, StorageKey,
        slot_keys::{self, Derivation},
    },
    storage_credits::{CreditMode, TransientState},
    tip20::{ITIP20, Recipient, TIP20Error, TIP20Token, tip20_slots, validate_usd_currency},
    tip20_factory::TIP20Factory,
    tip403_registry::{
        ALLOW_ALL_POLICY_ID, AuthRole, ITIP403Registry, REJECT_ALL_POLICY_ID, TIP403Registry,
        is_policy_lookup_error, tip403_registry_slots,
    },
};
use alloy::{
    primitives::{Address, B256, Bytes, LogData, U256, map::AddressSet},
    sol_types::SolEvent,
};
use keccak_const::Keccak256;
use std::collections::BTreeMap;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{precompiles::TIP403RegistryError, zones::ZoneDepositAddress};
use tempo_precompiles_macros::contract;
use tempo_primitives::{TempoAddressExt, TempoEvmKind};

/// Minimum order size of $100 USD
pub const MIN_ORDER_AMOUNT: u128 = 100_000_000;

/// Allowed tick spacing for order placement
pub const TICK_SPACING: i16 = 10;

/// Precomputed keccak256(slots::BOOK_KEYS) for direct `book_keys` element slot lookup.
const BOOK_KEYS_DATA_SLOT: U256 = U256::from_be_bytes(
    Keccak256::new()
        .update(&slots::BOOK_KEYS.to_be_bytes::<32>())
        .finalize(),
);

const fn const_address_mapping_slot(addr: Address, base_slot: U256) -> U256 {
    let mut buf = [0u8; 64];
    let addr_bytes = addr.0.0;
    let slot_bytes = base_slot.to_be_bytes::<32>();
    let mut i = 0;
    while i < 20 {
        buf[12 + i] = addr_bytes[i];
        i += 1;
    }
    let mut j = 0;
    while j < 32 {
        buf[32 + j] = slot_bytes[j];
        j += 1;
    }
    U256::from_be_bytes(Keccak256::new().update(&buf).finalize())
}

/// Precomputed TIP-20 `balances[STABLECOIN_DEX_ADDRESS]` slot (shared across all TIP-20 tokens).
const DEX_TIP20_BALANCE_SLOT: U256 =
    const_address_mapping_slot(STABLECOIN_DEX_ADDRESS, tip20_slots::BALANCES);

/// Records that [`DEX_TIP20_BALANCE_SLOT`] is TIP-20 `balances[STABLECOIN_DEX_ADDRESS]`, as
/// `mapping_slot` would had it derived the slot, so storage-write tracing (the `slot-keys`
/// feature) can attribute writes to it. A no-op without that feature.
#[inline]
fn track_dex_tip20_balance_slot() {
    slot_keys::track(
        DEX_TIP20_BALANCE_SLOT,
        Derivation::Mapping {
            base: tip20_slots::BALANCES,
            key: STABLECOIN_DEX_ADDRESS.into_word().into(),
        },
    );
}

/// Precomputed TIP-403 `receive_policies[STABLECOIN_DEX_ADDRESS]` slot.
const DEX_RECEIVE_POLICY_SLOT: U256 = const_address_mapping_slot(
    STABLECOIN_DEX_ADDRESS,
    tip403_registry_slots::RECEIVE_POLICIES,
);

/// Precomputed TIP-403 `token_transfer_policies[PATH_USD_ADDRESS]` slot.
const PATH_USD_POLICY_SLOT: U256 = const_address_mapping_slot(
    PATH_USD_ADDRESS,
    tip403_registry_slots::TOKEN_TRANSFER_POLICIES,
);

/// Precomputed `StorageCredits::slot(STABLECOIN_DEX_ADDRESS)` key.
const fn const_address_to_u256(addr: Address) -> U256 {
    let mut buf = [0u8; 32];
    let bytes = addr.0.0;
    let mut i = 0;
    while i < 20 {
        buf[12 + i] = bytes[i];
        i += 1;
    }
    U256::from_be_bytes(buf)
}

const DEX_STORAGE_CREDITS_ACCOUNT_SLOT: U256 = const_address_to_u256(STABLECOIN_DEX_ADDRESS);

static ZERO_WORD: [u8; 32] = [0u8; 32];

const _: () = {
    assert!(tip20_slots::QUOTE_TOKEN_OFFSET == 0);
    assert!(tip20_slots::PAUSED_OFFSET == 0);
    assert!(tip20_slots::TRANSFER_POLICY_ID_OFFSET == 20);
    assert!(account_keychain::slots::TRANSACTION_KEY_OFFSET == 0);
    assert!(account_keychain::slots::TX_ORIGIN_OFFSET == 0);
};

/// Sets the DEX TIP-1060 storage-creation mode to `Preserve` directly in transient storage.
#[inline]
pub(crate) fn set_dex_preserve_mode() -> Result<()> {
    let raw = StorageCtx.tload(STORAGE_CREDITS_ADDRESS, DEX_STORAGE_CREDITS_ACCOUNT_SLOT)?;
    let mut state = TransientState::try_from(raw)?;
    state.mode = CreditMode::Preserve;
    state.budget = 0;
    StorageCtx.tstore(
        STORAGE_CREDITS_ADDRESS,
        DEX_STORAGE_CREDITS_ACCOUNT_SLOT,
        state.into(),
    )
}

#[inline]
fn read_dex_credit_balance() -> Result<u64> {
    let word = StorageCtx.sload(STORAGE_CREDITS_ADDRESS, DEX_STORAGE_CREDITS_ACCOUNT_SLOT)?;
    word.try_into()
        .map_err(|_| TempoPrecompileError::under_overflow())
}

#[inline]
fn with_dex_credit_budget<T>(
    limit: u64,
    spec: TempoHardfork,
    f: impl FnOnce() -> Result<T>,
) -> Result<(T, i128)> {
    if !spec.is_t7() {
        return f().map(|value| (value, 0));
    }

    if limit == 0 {
        let before = read_dex_credit_balance()?;
        let value = f()?;
        let after = read_dex_credit_balance()?;
        return Ok((value, i128::from(after) - i128::from(before)));
    }

    let raw = StorageCtx.tload(STORAGE_CREDITS_ADDRESS, DEX_STORAGE_CREDITS_ACCOUNT_SLOT)?;
    let mut state = TransientState::try_from(raw)?;
    state.mode = CreditMode::Direct;
    state.budget = limit;
    StorageCtx.tstore(
        STORAGE_CREDITS_ADDRESS,
        DEX_STORAGE_CREDITS_ACCOUNT_SLOT,
        state.into(),
    )?;

    let before = read_dex_credit_balance()?;
    let result = f();
    let after = read_dex_credit_balance()?;
    let delta = i128::from(after) - i128::from(before);

    let current_raw =
        StorageCtx.tload(STORAGE_CREDITS_ADDRESS, DEX_STORAGE_CREDITS_ACCOUNT_SLOT)?;
    let current_state = TransientState::try_from(current_raw)?;
    let reset_state = TransientState {
        budget: 0,
        mode: CreditMode::Preserve,
        pending_refunds: current_state.pending_refunds,
    };
    StorageCtx.tstore(
        STORAGE_CREDITS_ADDRESS,
        DEX_STORAGE_CREDITS_ACCOUNT_SLOT,
        reset_state.into(),
    )?;

    result.map(|value| (value, delta))
}

#[inline]
fn balance_slot(user: Address, token: Address) -> U256 {
    token.mapping_slot(user.mapping_slot(slots::BALANCES))
}

#[inline]
fn dex_storage_credits_slot(user: Address) -> U256 {
    user.mapping_slot(slots::DEX_STORAGE_CREDITS)
}

#[inline]
fn token_policy_slot(token: Address) -> U256 {
    if token == PATH_USD_ADDRESS {
        PATH_USD_POLICY_SLOT
    } else {
        token.mapping_slot(tip403_registry_slots::TOKEN_TRANSFER_POLICIES)
    }
}

#[inline]
fn tip20_quote_token_unchecked(token: Address) -> Result<Address> {
    let word = StorageCtx.sload(token, tip20_slots::QUOTE_TOKEN)?;
    Ok(Address::from_word(word.into()))
}

#[inline]
fn tip20_quote_token(token: Address) -> Result<Address> {
    if !token.is_tip20() {
        return Err(TIP20Error::invalid_token().into());
    }
    tip20_quote_token_unchecked(token)
}

#[inline]
fn tip20_check_not_paused_unchecked(token: Address) -> Result<()> {
    let word = StorageCtx.sload(token, tip20_slots::PAUSED)?;
    if !word.is_zero() {
        return Err(TIP20Error::contract_paused().into());
    }
    Ok(())
}

#[inline]
fn tip20_transfer_policy_id_with_slot(
    token: Address,
    reg_slot: U256,
    spec: TempoHardfork,
) -> Result<u64> {
    if spec.is_t9() {
        let word = StorageCtx.sload(TIP403_REGISTRY_ADDRESS, reg_slot)?;
        let limbs = word.as_limbs();
        // TokenTransferPolicy: policy_id: u64 at byte 0..8, is_set: bool at byte 8.
        if (limbs[1] & 0xFF) != 0 {
            return Ok(limbs[0]);
        }
    }

    // Legacy slot: transfer_policy_id is packed at byte offset 20 (bits 160..224).
    let word = StorageCtx.sload(token, tip20_slots::TRANSFER_POLICY_ID)?;
    let limbs = word.as_limbs();
    Ok((limbs[2] >> 32) | (limbs[3] << 32))
}

#[inline]
fn tip20_transfer_policy_id_unchecked(token: Address, spec: TempoHardfork) -> Result<u64> {
    let reg_slot = if spec.is_t9() {
        token_policy_slot(token)
    } else {
        U256::ZERO
    };
    tip20_transfer_policy_id_with_slot(token, reg_slot, spec)
}

#[inline]
fn is_always_authorized(user: Address, spec: TempoHardfork) -> bool {
    spec.is_t6() && user == RECEIVE_POLICY_GUARD_ADDRESS
}

#[inline]
fn tip20_ensure_transfer_authorized_with_slot(
    token: Address,
    reg_slot: U256,
    from: Address,
    to: Address,
    spec: TempoHardfork,
) -> Result<()> {
    let policy_id = tip20_transfer_policy_id_with_slot(token, reg_slot, spec)?;
    if policy_id == ALLOW_ALL_POLICY_ID {
        return Ok(());
    }
    if policy_id == REJECT_ALL_POLICY_ID {
        let sender_auth = is_always_authorized(from, spec);
        if spec.is_t2() && !sender_auth {
            return Err(TIP20Error::policy_forbids().into());
        }
        let recipient_auth = is_always_authorized(to, spec);
        if !(sender_auth && recipient_auth) {
            return Err(TIP20Error::policy_forbids().into());
        }
        return Ok(());
    }

    ensure_custom_transfer_authorized(policy_id, from, to, spec)
}

#[inline]
fn tip20_ensure_transfer_authorized_unchecked(
    token: Address,
    from: Address,
    to: Address,
    spec: TempoHardfork,
) -> Result<()> {
    let reg_slot = if spec.is_t9() {
        token_policy_slot(token)
    } else {
        U256::ZERO
    };
    tip20_ensure_transfer_authorized_with_slot(token, reg_slot, from, to, spec)
}

#[cold]
#[inline(never)]
fn ensure_custom_transfer_authorized(
    policy_id: u64,
    from: Address,
    to: Address,
    spec: TempoHardfork,
) -> Result<()> {
    let registry = TIP403Registry::new();
    let sender_role = if spec.is_t2() {
        AuthRole::Sender
    } else {
        AuthRole::Transfer
    };
    let sender_auth = registry.is_authorized_as(policy_id, from, sender_role)?;
    if spec.is_t2() && !sender_auth {
        return Err(TIP20Error::policy_forbids().into());
    }
    let recipient_role = if spec.is_t2() {
        AuthRole::Recipient
    } else {
        AuthRole::Transfer
    };
    let recipient_auth = registry.is_authorized_as(policy_id, to, recipient_role)?;
    if !(sender_auth && recipient_auth) {
        return Err(TIP20Error::policy_forbids().into());
    }
    Ok(())
}

#[inline]
fn tip20_ensure_transfer_authorized(
    token: Address,
    from: Address,
    to: Address,
    spec: TempoHardfork,
) -> Result<()> {
    if !token.is_tip20() {
        return Err(TIP20Error::invalid_token().into());
    }
    tip20_ensure_transfer_authorized_unchecked(token, from, to, spec)
}

#[inline]
fn emit_tip20_transfer(token: Address, from: Address, to: Address, amount: u128) -> Result<()> {
    let topics = vec![
        ITIP20::Transfer::SIGNATURE_HASH,
        from.into_word(),
        to.into_word(),
    ];
    let data = if amount == 0 {
        Bytes::from_static(&ZERO_WORD)
    } else {
        let mut buf = [0u8; 32];
        buf[16..32].copy_from_slice(&amount.to_be_bytes());
        Bytes::copy_from_slice(&buf)
    };
    StorageCtx.emit_event(token, LogData::new_unchecked(topics, data))
}

#[inline]
fn keychain_authorize_transfer_fast(account: Address, token: Address, amount: U256) -> Result<()> {
    let tx_key_word = StorageCtx.tload(
        ACCOUNT_KEYCHAIN_ADDRESS,
        account_keychain::slots::TRANSACTION_KEY,
    )?;
    if tx_key_word.is_zero() {
        return Ok(());
    }
    keychain_authorize_transfer_non_zero(account, tx_key_word, token, amount)
}

#[cold]
#[inline(never)]
fn keychain_authorize_transfer_non_zero(
    account: Address,
    tx_key_word: U256,
    token: Address,
    amount: U256,
) -> Result<()> {
    let tx_origin_word =
        StorageCtx.tload(ACCOUNT_KEYCHAIN_ADDRESS, account_keychain::slots::TX_ORIGIN)?;
    if account != Address::from_word(tx_origin_word.into()) {
        return Ok(());
    }
    AccountKeychain::new().verify_and_update_spending(
        account,
        Address::from_word(tx_key_word.into()),
        token,
        amount,
    )
}

#[inline]
fn tip20_check_receive_policy_fast(
    token: Address,
    from: Address,
    to: Address,
    recv_policy_slot: U256,
    amount: U256,
    spec: TempoHardfork,
) -> Result<bool> {
    let word = StorageCtx.sload(TIP403_REGISTRY_ADDRESS, recv_policy_slot)?;
    if word.is_zero() {
        return Ok(false);
    }
    let limbs = word.as_limbs();
    // ReceivePolicyConfig layout: byte 0 is has_receive_policy, byte 19 is recovery_mode (0..=2).
    if (limbs[0] & 0xFF) == 0 && ((limbs[2] >> 24) & 0xFF) <= 2 {
        return Ok(false);
    }
    tip20_check_receive_policy_cold(token, from, to, recv_policy_slot, word, amount, spec)
}

#[cold]
#[inline(never)]
fn tip20_check_receive_policy_cold(
    token: Address,
    from: Address,
    to: Address,
    recv_policy_slot: U256,
    word: U256,
    amount: U256,
    spec: TempoHardfork,
) -> Result<bool> {
    let limbs = word.as_limbs();
    let has_rp_byte = (limbs[0] & 0xFF) as u8;
    if has_rp_byte > 1 {
        return Err(TempoPrecompileError::under_overflow());
    }
    let recovery_mode = ((limbs[2] >> 24) & 0xFF) as u8;
    if recovery_mode > 2 {
        return Err(TempoPrecompileError::under_overflow());
    }
    if has_rp_byte == 0 {
        return Ok(false);
    }

    let sender_policy_id = (limbs[0] >> 8) | (limbs[1] << 56);
    let sender_policy_type = ((limbs[1] >> 8) & 0xFF) as u8;
    let token_filter_id = (limbs[1] >> 16) | (limbs[2] << 48);
    let token_filter_type = ((limbs[2] >> 16) & 0xFF) as u8;

    let check_simple = |policy_id: u64, policy_type: u8, addr: Address| -> Result<bool> {
        if policy_id == REJECT_ALL_POLICY_ID {
            return Ok(false);
        }
        if policy_id == ALLOW_ALL_POLICY_ID {
            return Ok(true);
        }
        let set_slot = addr.mapping_slot(policy_id.mapping_slot(tip403_registry_slots::POLICY_SET));
        let w = StorageCtx.sload(TIP403_REGISTRY_ADDRESS, set_slot)?;
        let in_set = match w.as_limbs() {
            [0, 0, 0, 0] => false,
            [1, 0, 0, 0] => true,
            _ => return Err(TempoPrecompileError::under_overflow()),
        };
        match policy_type {
            0 => Ok(in_set),
            1 => Ok(!in_set),
            2 if spec.is_t2() => Err(TIP403RegistryError::incompatible_policy_type().into()),
            _ => Err(if spec.is_t2() {
                TIP403RegistryError::invalid_policy_type().into()
            } else {
                TempoPrecompileError::under_overflow()
            }),
        }
    };

    let blocked_reason = if !check_simple(token_filter_id, token_filter_type, token)? {
        Some(ITIP403Registry::BlockedReason::TOKEN_FILTER)
    } else if !check_simple(sender_policy_id, sender_policy_type, from)? {
        Some(ITIP403Registry::BlockedReason::RECEIVE_POLICY)
    } else {
        None
    };

    let Some(reason) = blocked_reason else {
        return Ok(false);
    };

    let recovery_address = match recovery_mode {
        0 => Address::ZERO,
        1 => to,
        2 => {
            let rec_slot = recv_policy_slot.wrapping_add(U256::from_limbs([1, 0, 0, 0]));
            let w = StorageCtx.sload(TIP403_REGISTRY_ADDRESS, rec_slot)?;
            Address::from_word(w.into())
        }
        _ => unreachable!(),
    };

    if matches!(StorageCtx.kind(), TempoEvmKind::Zone) {
        return Err(TIP20Error::policy_forbids().into());
    }

    let guard = Recipient::direct(RECEIVE_POLICY_GUARD_ADDRESS);
    TIP20Token::from_address_unchecked(token)._transfer(from, &guard, amount)?;
    ReceivePolicyGuard::new().store_blocked(
        token,
        from,
        &Recipient::direct(to),
        recovery_address,
        amount,
        reason,
        InboundKind::TRANSFER,
        B256::ZERO,
    )?;
    Ok(true)
}

#[inline]
fn tip20_system_transfer_from_fast(
    token: Address,
    from: Address,
    amount: u128,
    policy_slot: U256,
    from_tip20_bal_slot: U256,
    spec: TempoHardfork,
) -> Result<()> {
    tip20_check_not_paused_unchecked(token)?;
    tip20_ensure_transfer_authorized_with_slot(
        token,
        policy_slot,
        from,
        STABLECOIN_DEX_ADDRESS,
        spec,
    )?;
    let amount_u256 = U256::from(amount);
    keychain_authorize_transfer_fast(from, token, amount_u256)?;
    if tip20_check_receive_policy_fast(
        token,
        from,
        STABLECOIN_DEX_ADDRESS,
        DEX_RECEIVE_POLICY_SLOT,
        amount_u256,
        spec,
    )? {
        return Ok(());
    }
    StorageCtx
        .sdec(token, from_tip20_bal_slot, amount_u256)
        .map_err(|err| match err {
            TempoPrecompileError::StorageDeltaUnderflow(current) => {
                TIP20Error::insufficient_balance(current, amount_u256, token).into()
            }
            err => err,
        })?;
    track_dex_tip20_balance_slot();
    StorageCtx
        .sinc(token, DEX_TIP20_BALANCE_SLOT, amount_u256)
        .map_err(|err| {
            if err == TempoPrecompileError::under_overflow() {
                TIP20Error::supply_cap_exceeded().into()
            } else {
                err
            }
        })?;
    emit_tip20_transfer(token, from, STABLECOIN_DEX_ADDRESS, amount)
}

#[inline]
fn tip20_transfer_fast(
    token: Address,
    to: Address,
    amount: u128,
    to_tip20_bal_slot: Option<U256>,
    spec: TempoHardfork,
) -> Result<()> {
    if !spec.is_t8()
        || to.is_zero()
        || to.is_tip20()
        || to == RECEIVE_POLICY_GUARD_ADDRESS
        || to.is_virtual()
        || (spec.is_t15() && ZoneDepositAddress::is_reserved(&to))
    {
        return tip20_transfer_slow(token, to, amount);
    }

    tip20_check_not_paused_unchecked(token)?;
    let policy_slot = token_policy_slot(token);
    tip20_ensure_transfer_authorized_with_slot(
        token,
        policy_slot,
        STABLECOIN_DEX_ADDRESS,
        to,
        spec,
    )?;
    let amount_u256 = U256::from(amount);
    keychain_authorize_transfer_fast(STABLECOIN_DEX_ADDRESS, token, amount_u256)?;
    let to_recv_slot = to.mapping_slot(tip403_registry_slots::RECEIVE_POLICIES);
    if tip20_check_receive_policy_fast(
        token,
        STABLECOIN_DEX_ADDRESS,
        to,
        to_recv_slot,
        amount_u256,
        spec,
    )? {
        return Ok(());
    }
    track_dex_tip20_balance_slot();
    StorageCtx
        .sdec(token, DEX_TIP20_BALANCE_SLOT, amount_u256)
        .map_err(|err| match err {
            TempoPrecompileError::StorageDeltaUnderflow(current) => {
                TIP20Error::insufficient_balance(current, amount_u256, token).into()
            }
            err => err,
        })?;
    let to_bal_slot = to_tip20_bal_slot.unwrap_or_else(|| to.mapping_slot(tip20_slots::BALANCES));
    StorageCtx
        .sinc(token, to_bal_slot, amount_u256)
        .map_err(|err| {
            if err == TempoPrecompileError::under_overflow() {
                TIP20Error::supply_cap_exceeded().into()
            } else {
                err
            }
        })?;
    emit_tip20_transfer(token, STABLECOIN_DEX_ADDRESS, to, amount)
}

#[cold]
#[inline(never)]
fn tip20_transfer_slow(token: Address, to: Address, amount: u128) -> Result<()> {
    TIP20Token::from_address_unchecked(token).transfer(
        STABLECOIN_DEX_ADDRESS,
        ITIP20::transferCall {
            to,
            amount: U256::from(amount),
        },
    )?;
    Ok(())
}

/// Resolves a book key by index without constructing `StablecoinDEX` or allocating a handler cache.
#[inline]
pub(crate) fn book_key_for_index_direct(index: u32) -> Result<B256> {
    let len_word = StorageCtx.sload(STABLECOIN_DEX_ADDRESS, slots::BOOK_KEYS)?;
    let len = usize::try_from(len_word).map_err(|_| {
        TempoPrecompileError::Fatal(format!("stored length {len_word} exceeds usize::MAX"))
    })?;
    if (index as usize) >= len {
        return Err(StablecoinDEXError::pair_does_not_exist().into());
    }
    let elem_slot = BOOK_KEYS_DATA_SLOT.wrapping_add(U256::from_limbs([u64::from(index), 0, 0, 0]));
    let word = StorageCtx.sload(STABLECOIN_DEX_ADDRESS, elem_slot)?;
    Ok(B256::from(word))
}

/// Resolves a book key's persisted index without constructing `StablecoinDEX`.
#[inline]
pub(crate) fn book_key_index_direct(book_key: B256) -> Result<Option<u32>> {
    let book = BookSlot::for_key(book_key).read_data()?;
    if !book.is_initialized() {
        return Err(StablecoinDEXError::pair_does_not_exist().into());
    }
    Ok(book.id().index())
}

#[inline]
fn u128_topic(v: u128) -> B256 {
    let mut word = [0u8; 32];
    word[16..32].copy_from_slice(&v.to_be_bytes());
    B256::new(word)
}

#[inline]
fn write_i16_word(dst: &mut [u8], v: i16) {
    if v < 0 {
        dst[..30].fill(0xff);
    }
    dst[30..32].copy_from_slice(&v.to_be_bytes());
}

const INLINE_PATH_CAP: usize = 8;

/// Small-buffer address list avoiding heap allocation for typical quote-token paths.
enum SmallAddrBuf {
    Inline {
        buf: [Address; INLINE_PATH_CAP],
        len: usize,
    },
    Heap(Vec<Address>),
}

impl SmallAddrBuf {
    #[inline]
    fn new() -> Self {
        Self::Inline {
            buf: [Address::ZERO; INLINE_PATH_CAP],
            len: 0,
        }
    }

    #[inline]
    fn with_first(first: Address) -> Self {
        let mut buf = [Address::ZERO; INLINE_PATH_CAP];
        buf[0] = first;
        Self::Inline { buf, len: 1 }
    }

    #[inline]
    fn push(&mut self, addr: Address) {
        match self {
            Self::Inline { buf, len } => {
                if *len < INLINE_PATH_CAP {
                    buf[*len] = addr;
                    *len += 1;
                } else {
                    let mut v = Vec::new();
                    v.extend_from_slice(buf);
                    v.push(addr);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => v.push(addr),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[Address] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

const INLINE_ROUTE_CAP: usize = 4;

#[derive(Clone, Copy)]
struct RouteHop {
    book_key: B256,
    book_slot: BookSlot,
    is_base_for_quote: bool,
}

impl RouteHop {
    const ZERO: Self = Self {
        book_key: B256::ZERO,
        book_slot: BookSlot(U256::ZERO),
        is_base_for_quote: false,
    };
}

/// Small-buffer trade route avoiding heap allocation for 1..=4 hop routes.
#[allow(
    clippy::large_enum_variant,
    reason = "inline variant avoids a heap allocation per call and lives on the stack for one call"
)]
enum TradeRoute {
    Inline {
        hops: [RouteHop; INLINE_ROUTE_CAP],
        len: usize,
    },
    Heap(Vec<RouteHop>),
}

impl TradeRoute {
    #[inline]
    fn new() -> Self {
        Self::Inline {
            hops: [RouteHop::ZERO; INLINE_ROUTE_CAP],
            len: 0,
        }
    }

    #[inline]
    fn single(hop: RouteHop) -> Self {
        let mut hops = [RouteHop::ZERO; INLINE_ROUTE_CAP];
        hops[0] = hop;
        Self::Inline { hops, len: 1 }
    }

    #[inline]
    fn push(&mut self, hop: RouteHop) {
        match self {
            Self::Inline { hops, len } => {
                if *len < INLINE_ROUTE_CAP {
                    hops[*len] = hop;
                    *len += 1;
                } else {
                    let mut v = Vec::new();
                    v.extend_from_slice(hops);
                    v.push(hop);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => v.push(hop),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[RouteHop] {
        match self {
            Self::Inline { hops, len } => &hops[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

const INLINE_CREDIT_DELTAS_CAP: usize = 16;

/// Stack-allocated sorted map for per-swap TIP-1060 storage credit deltas.
/// Preserves the exact ascending `Address` flush order of `StorageCreditDeltas`.
#[allow(
    clippy::large_enum_variant,
    reason = "inline variant avoids a heap allocation per call and lives on the stack for one call"
)]
enum SmallCreditDeltas {
    Inline {
        entries: [(Address, u64); INLINE_CREDIT_DELTAS_CAP],
        len: usize,
    },
    Heap(BTreeMap<Address, u64>),
}

impl SmallCreditDeltas {
    #[inline]
    fn new() -> Self {
        Self::Inline {
            entries: [(Address::ZERO, 0); INLINE_CREDIT_DELTAS_CAP],
            len: 0,
        }
    }

    #[inline]
    fn credit_slots(&mut self, user: Address, slots: u64) {
        if slots == 0 {
            return;
        }
        match self {
            Self::Inline { entries, len } => {
                let slice = &mut entries[..*len];
                match slice.binary_search_by_key(&user, |&(addr, _)| addr) {
                    Ok(idx) => {
                        slice[idx].1 = slice[idx].1.saturating_add(slots);
                    }
                    Err(idx) => {
                        if *len < INLINE_CREDIT_DELTAS_CAP {
                            entries.copy_within(idx..*len, idx + 1);
                            entries[idx] = (user, slots);
                            *len += 1;
                        } else {
                            let mut map: BTreeMap<Address, u64> = entries.iter().copied().collect();
                            map.entry(user)
                                .and_modify(|t| *t = t.saturating_add(slots))
                                .or_insert(slots);
                            *self = Self::Heap(map);
                        }
                    }
                }
            }
            Self::Heap(map) => {
                map.entry(user)
                    .and_modify(|total| *total = total.saturating_add(slots))
                    .or_insert(slots);
            }
        }
    }

    #[inline]
    fn flush(self, mut apply: impl FnMut(Address, u64) -> Result<()>) -> Result<()> {
        match self {
            Self::Inline { entries, len } => {
                for &(user, slots) in &entries[..len] {
                    apply(user, slots)?;
                }
                Ok(())
            }
            Self::Heap(map) => {
                for (user, slots) in map {
                    apply(user, slots)?;
                }
                Ok(())
            }
        }
    }
}

/// On-chain CLOB (Central Limit Order Book) for stablecoin trading.
///
/// Supports limit orders, market swaps, and flip orders across USD-denominated TIP-20 token pairs.
/// Orders use tick-based pricing with price-time priority.
///
/// The struct fields define the on-chain storage layout; the `#[contract]` macro generates the
/// storage handlers which provide an ergonomic way to interact with the EVM state.
#[contract(addr = STABLECOIN_DEX_ADDRESS)]
pub struct StablecoinDEX {
    books: Mapping<B256, Orderbook>,
    orders: OrderMapping,
    balances: Mapping<Address, Mapping<Address, u128>>,
    next_order_id: u128,
    book_keys: Vec<B256>,
    dex_storage_credits: Mapping<Address, u64>,
}

impl StablecoinDEX {
    /// Returns the [`StablecoinDEX`] address.
    pub fn address(&self) -> Address {
        self.address
    }

    /// Initializes the stablecoin DEX precompile.
    pub fn initialize(&mut self) -> Result<()> {
        // must ensure the account is not empty, by setting some code
        self.__initialize()
    }

    /// Creates and initializes the precompile, for tests that don't exercise initialization.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn initialized() -> Result<Self> {
        let mut this = Self::new();
        this.initialize()?;
        Ok(this)
    }

    /// Read next order ID (always at least 1)
    #[inline]
    pub(crate) fn next_order_id(&self) -> Result<u128> {
        let word = self.storage.sload(self.address, slots::NEXT_ORDER_ID)?;
        let val: u128 = word
            .try_into()
            .map_err(|_| TempoPrecompileError::under_overflow())?;
        Ok(val.max(1))
    }

    /// Write next order ID directly
    #[inline]
    fn write_next_order_id(&mut self, id: u128) -> Result<()> {
        self.storage
            .sstore(self.address, slots::NEXT_ORDER_ID, U256::from(id))
    }

    /// Increment next order ID
    #[inline]
    fn increment_next_order_id(&mut self) -> Result<()> {
        let next_order_id = self.next_order_id()?;
        self.write_next_order_id(next_order_id + 1)
    }

    /// Returns the user's DEX balance for `token`.
    #[inline]
    pub fn balance_of(&self, user: Address, token: Address) -> Result<u128> {
        self.read_balance_at(balance_slot(user, token))
    }

    #[inline]
    fn read_balance_at(&self, slot: U256) -> Result<u128> {
        let word = self.storage.sload(self.address, slot)?;
        word.try_into()
            .map_err(|_| TempoPrecompileError::under_overflow())
    }

    #[inline]
    fn write_balance_at(&mut self, slot: U256, amount: u128) -> Result<()> {
        self.storage.sstore(self.address, slot, U256::from(amount))
    }

    /// Returns the number of reusable order storage credits owned by `user`.
    #[inline]
    pub fn storage_credits(&self, user: Address) -> Result<u64> {
        self.read_storage_credits_at(dex_storage_credits_slot(user))
    }

    #[inline]
    fn read_storage_credits_at(&self, slot: U256) -> Result<u64> {
        let word = self.storage.sload(self.address, slot)?;
        word.try_into()
            .map_err(|_| TempoPrecompileError::under_overflow())
    }

    /// Adds reusable-order storage credits for `user` at an already-derived slot.
    #[inline]
    fn credit_dex_storage_slots_at(
        &mut self,
        credits_slot: U256,
        slots: u64,
        spec: TempoHardfork,
    ) -> Result<()> {
        if slots == 0 || !spec.is_t7() {
            return Ok(());
        }

        let current = self.read_storage_credits_at(credits_slot)?;
        let updated = current.saturating_add(slots);

        if current != 0 {
            return self
                .storage
                .sstore(self.address, credits_slot, U256::from(updated));
        }

        // Initializing this counter spends one DEX-owned credit from the newly granted slots.
        // We still store the full logical balance: the DEX balance is one credit short while the
        // counter exists, then gets that credit back when the counter is cleared.
        let (_, delta) = with_dex_credit_budget(1, spec, || {
            self.storage
                .sstore(self.address, credits_slot, U256::from(updated))
        })?;

        if delta != -1 {
            return Err(TempoPrecompileError::Fatal(format!(
                "DEX storage credit bookkeeping spend mismatch: reserved 1, delta {delta}"
            )));
        }

        Ok(())
    }

    /// Adds reusable-order storage credits for `user`.
    #[inline]
    fn credit_dex_storage_slots(
        &mut self,
        user: Address,
        slots: u64,
        spec: TempoHardfork,
    ) -> Result<()> {
        if slots == 0 || !spec.is_t7() {
            return Ok(());
        }
        self.credit_dex_storage_slots_at(dex_storage_credits_slot(user), slots, spec)
    }

    #[inline]
    fn track_minted_credits<T>(
        &mut self,
        spec: TempoHardfork,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<(T, u64)> {
        if !spec.is_t7() {
            return f(self).map(|v| (v, 0));
        }
        let before = read_dex_credit_balance()?;
        let value = f(self)?;
        let after = read_dex_credit_balance()?;
        if after < before {
            return Err(TempoPrecompileError::Fatal(format!(
                "storage credit operation for owner {} consumed credits (before: {before}, after: {after})",
                self.address
            )));
        }
        Ok((value, after - before))
    }

    /// Deletes an order and returns the number of DEX TIP-1060 credits minted.
    #[inline]
    fn delete_order(&mut self, order_slot: OrderSlot, spec: TempoHardfork) -> Result<u64> {
        self.track_minted_credits(spec, |_| order_slot.delete(spec))
            .map(|(_, credits)| credits)
    }

    /// Rewrites an order and returns the number of DEX TIP-1060 credits minted.
    #[inline]
    fn rewrite_order(
        &mut self,
        order: Order,
        order_slot: OrderSlot,
        id: BookId,
        spec: TempoHardfork,
    ) -> Result<u64> {
        self.track_minted_credits(spec, |_| order_slot.write_in_book(order, id, spec))
            .map(|(_, credits)| credits)
    }

    /// Updates an unlinked neighbor order-record and credits its maker for any minted credits.
    #[inline]
    fn unlink_neighbor_and_credit_maker(
        &mut self,
        neighbor_slot: OrderSlot,
        spec: TempoHardfork,
        update: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let (_, credits) = self.track_minted_credits(spec, update)?;
        if credits == 0 {
            return Ok(());
        }

        let maker = neighbor_slot.maker(spec)?;
        self.credit_dex_storage_slots(maker, credits, spec)
    }

    /// Deletes an order and tracks the maker's minted DEX TIP-1060 credits for deferred flush.
    #[inline]
    fn delete_order_and_track_deltas(
        &mut self,
        storage_credits: &mut SmallCreditDeltas,
        order: &Order,
        order_slot: OrderSlot,
        spec: TempoHardfork,
    ) -> Result<()> {
        let credits = self.delete_order(order_slot, spec)?;
        storage_credits.credit_slots(order.maker(), credits);
        Ok(())
    }

    /// Writes a reusable order record while spending at most the maker's DEX storage credits.
    ///
    /// Credits are scoped to the physical `Order` record. Shared book metadata writes performed by
    /// `commit_order_to_book` remain outside this budget and stay in preserve mode.
    #[inline]
    fn write_order_spending_dex_storage_credits(
        &mut self,
        order: Order,
        order_slot: OrderSlot,
        id: BookId,
        spec: TempoHardfork,
    ) -> Result<()> {
        let user = order.maker();
        let credits_slot = dex_storage_credits_slot(user);
        let user_credits = self.read_storage_credits_at(credits_slot)?;
        if user_credits == 0 {
            return order_slot.write_in_book(order, id, spec);
        }

        // Clear the user's bookkeeping slot before writing the order record. This makes the
        // TIP-1060 credit represented by that bookkeeping slot available to the direct budget.
        self.storage
            .sstore(self.address, credits_slot, U256::ZERO)?;

        let (_, delta) = with_dex_credit_budget(user_credits, spec, || {
            order_slot.write_in_book(order, id, spec)
        })?;
        let spent_credits = if delta < 0 { (-delta) as u64 } else { 0 };

        self.credit_dex_storage_slots_at(
            credits_slot,
            user_credits.saturating_sub(spent_credits),
            spec,
        )?;

        Ok(())
    }

    /// Returns the minimum representable scaled price (`MIN_PRICE`).
    #[inline]
    pub fn min_price(&self) -> u32 {
        MIN_PRICE
    }

    /// Returns the maximum representable scaled price (`MAX_PRICE`).
    #[inline]
    pub fn max_price(&self) -> u32 {
        MAX_PRICE
    }

    /// Validates that a trading pair exists or creates the pair
    #[inline]
    fn validate_or_create_pair(&mut self, book: OrderbookData, token: Address) -> Result<()> {
        if !book.is_initialized() {
            self.create_pair(token)?;
        }
        Ok(())
    }

    /// Fetches an active [`Order`] from storage by ID.
    ///
    /// # Errors
    /// - `OrderDoesNotExist` — order has a zero maker (already filled/deleted) or has not yet
    ///   been assigned (ID ≥ next order ID)
    pub fn get_order(&self, order_id: u128) -> Result<Order> {
        self.get_order_with_spec(order_id, self.storage.spec())
    }

    #[inline]
    pub(crate) fn get_order_with_spec(&self, order_id: u128, spec: TempoHardfork) -> Result<Order> {
        let order = OrderSlot::for_id(order_id).read(spec)?;

        // If the order is not filled and currently active
        if !order.maker().is_zero() && order.order_id() < self.next_order_id()? {
            Ok(order)
        } else {
            Err(StablecoinDEXError::order_does_not_exist().into())
        }
    }

    /// Set user's balance for a specific token
    #[cfg(test)]
    #[inline]
    fn set_balance(&mut self, user: Address, token: Address, amount: u128) -> Result<()> {
        self.write_balance_at(balance_slot(user, token), amount)
    }

    /// Add to user's balance and return the derived balance slot for reuse.
    #[inline]
    fn increment_balance_returning_slot(
        &mut self,
        user: Address,
        token: Address,
        amount: u128,
    ) -> Result<U256> {
        let slot = balance_slot(user, token);
        let current = self.read_balance_at(slot)?;
        self.write_balance_at(
            slot,
            current
                .checked_add(amount)
                .ok_or(TempoPrecompileError::under_overflow())?,
        )?;
        Ok(slot)
    }

    /// Add to user's balance
    #[inline]
    fn increment_balance(&mut self, user: Address, token: Address, amount: u128) -> Result<()> {
        let _ = self.increment_balance_returning_slot(user, token, amount)?;
        Ok(())
    }

    /// Subtract from user's balance at an already-derived slot.
    #[inline]
    fn sub_balance_at(&mut self, slot: U256, amount: u128) -> Result<()> {
        let current = self.read_balance_at(slot)?;
        self.write_balance_at(
            slot,
            current
                .checked_sub(amount)
                .ok_or(TempoPrecompileError::under_overflow())?,
        )
    }

    /// Emit the OrderFilled event directly as LogData.
    #[inline]
    fn emit_order_filled(
        &mut self,
        order_id: u128,
        maker: Address,
        taker: Address,
        amount_filled: u128,
        partial_fill: bool,
    ) -> Result<()> {
        let topics = vec![
            IStablecoinDEX::OrderFilled::SIGNATURE_HASH,
            u128_topic(order_id),
            maker.into_word(),
            taker.into_word(),
        ];
        let mut data = [0u8; 64];
        data[16..32].copy_from_slice(&amount_filled.to_be_bytes());
        data[63] = u8::from(partial_fill);
        self.storage.emit_event(
            self.address,
            LogData::new_unchecked(topics, Bytes::copy_from_slice(&data)),
        )
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn emit_order_placed(
        &mut self,
        order_id: u128,
        maker: Address,
        token: Address,
        amount: u128,
        is_bid: bool,
        tick: i16,
        is_flip: bool,
        flip_tick: i16,
    ) -> Result<()> {
        let topics = vec![
            IStablecoinDEX::OrderPlaced::SIGNATURE_HASH,
            u128_topic(order_id),
            maker.into_word(),
            token.into_word(),
        ];
        let mut data = [0u8; 160];
        data[16..32].copy_from_slice(&amount.to_be_bytes());
        data[63] = u8::from(is_bid);
        write_i16_word(&mut data[64..96], tick);
        data[127] = u8::from(is_flip);
        write_i16_word(&mut data[128..160], flip_tick);
        self.storage.emit_event(
            self.address,
            LogData::new_unchecked(topics, Bytes::copy_from_slice(&data)),
        )
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn emit_order_flipped(
        &mut self,
        order_id: u128,
        maker: Address,
        token: Address,
        amount: u128,
        is_bid: bool,
        tick: i16,
        flip_tick: i16,
    ) -> Result<()> {
        let topics = vec![
            IStablecoinDEX::OrderFlipped::SIGNATURE_HASH,
            u128_topic(order_id),
            maker.into_word(),
            token.into_word(),
        ];
        let mut data = [0u8; 128];
        data[16..32].copy_from_slice(&amount.to_be_bytes());
        data[63] = u8::from(is_bid);
        write_i16_word(&mut data[64..96], tick);
        write_i16_word(&mut data[96..128], flip_tick);
        self.storage.emit_event(
            self.address,
            LogData::new_unchecked(topics, Bytes::copy_from_slice(&data)),
        )
    }

    #[inline]
    fn emit_order_cancelled(&mut self, order_id: u128) -> Result<()> {
        let topics = vec![
            IStablecoinDEX::OrderCancelled::SIGNATURE_HASH,
            u128_topic(order_id),
        ];
        self.storage
            .emit_event(self.address, LogData::new_unchecked(topics, Bytes::new()))
    }

    #[inline]
    fn emit_pair_created(&mut self, book_key: B256, base: Address, quote: Address) -> Result<()> {
        let topics = vec![
            IStablecoinDEX::PairCreated::SIGNATURE_HASH,
            book_key,
            base.into_word(),
            quote.into_word(),
        ];
        self.storage
            .emit_event(self.address, LogData::new_unchecked(topics, Bytes::new()))
    }

    #[inline]
    fn emit_flip_failed(&mut self, order_id: u128, maker: Address, reason: [u8; 4]) -> Result<()> {
        let topics = vec![
            IStablecoinDEX::FlipFailed::SIGNATURE_HASH,
            u128_topic(order_id),
            maker.into_word(),
        ];
        let mut data = [0u8; 32];
        data[0..4].copy_from_slice(&reason);
        self.storage.emit_event(
            self.address,
            LogData::new_unchecked(topics, Bytes::copy_from_slice(&data)),
        )
    }

    /// Transfer tokens, accounting for pathUSD
    #[inline]
    fn transfer_with_spec(
        &mut self,
        token: Address,
        to: Address,
        amount: u128,
        spec: TempoHardfork,
    ) -> Result<()> {
        if !token.is_tip20() {
            return Err(TIP20Error::invalid_token().into());
        }
        tip20_transfer_fast(token, to, amount, None, spec)
    }

    /// Transfer tokens when caller has already verified `token.is_tip20()`.
    #[inline]
    fn transfer_unchecked_with_slot(
        &mut self,
        token: Address,
        to: Address,
        amount: u128,
        to_tip20_bal_slot: Option<U256>,
        spec: TempoHardfork,
    ) -> Result<()> {
        tip20_transfer_fast(token, to, amount, to_tip20_bal_slot, spec)
    }

    /// Transfer tokens from user when caller has already verified `token.is_tip20()`.
    #[inline]
    fn transfer_from_unchecked_with_policy_slot(
        &mut self,
        token: Address,
        sender: Address,
        amount: u128,
        policy_slot: U256,
        spec: TempoHardfork,
    ) -> Result<Option<U256>> {
        if spec.is_t8() {
            let sender_tip20_bal_slot = sender.mapping_slot(tip20_slots::BALANCES);
            tip20_system_transfer_from_fast(
                token,
                sender,
                amount,
                policy_slot,
                sender_tip20_bal_slot,
                spec,
            )?;
            return Ok(Some(sender_tip20_bal_slot));
        }

        let mut tip20 = TIP20Token::from_address_unchecked(token);
        if spec.is_t5() {
            tip20.system_transfer_from(self.address, sender, U256::from(amount))?;
        } else {
            tip20.transfer_from(
                self.address,
                ITIP20::transferFromCall {
                    from: sender,
                    to: self.address,
                    amount: U256::from(amount),
                },
            )?;
        }
        Ok(None)
    }

    /// Decrement user's internal balance or transfer from external wallet.
    ///
    /// When `check_pause` is true and the full amount is covered by internal balance,
    /// verifies the token is not paused (T4+). Callers that already check pause state
    /// (e.g. swaps via `validate_and_build_route`) should pass `false` to avoid a
    /// redundant SLOAD.
    #[inline]
    fn decrement_balance_or_transfer_from(
        &mut self,
        sender: Address,
        token: Address,
        amount: u128,
        check_pause: bool,
        spec: TempoHardfork,
    ) -> Result<Option<U256>> {
        // Ensure that the token can be transferred
        if !token.is_tip20() {
            return Err(TIP20Error::invalid_token().into());
        }
        let policy_slot = if spec.is_t9() {
            token_policy_slot(token)
        } else {
            U256::ZERO
        };
        tip20_ensure_transfer_authorized_with_slot(token, policy_slot, sender, self.address, spec)?;

        let bal_slot = balance_slot(sender, token);
        let user_balance = self.read_balance_at(bal_slot)?;
        if user_balance >= amount {
            // When fully covered by internal balance, TIP-20 transferFrom won't run,
            // so we must check the pause state ourselves (spec: T4+).
            if check_pause && spec.is_t4() {
                tip20_check_not_paused_unchecked(token)?;
            }
            self.sub_balance_at(bal_slot, amount)?;
            Ok(None)
        } else {
            let remaining = amount
                .checked_sub(user_balance)
                .ok_or(TempoPrecompileError::under_overflow())?;

            let sender_tip20_bal_slot = self.transfer_from_unchecked_with_policy_slot(
                token,
                sender,
                remaining,
                policy_slot,
                spec,
            )?;
            self.write_balance_at(bal_slot, 0)?;
            Ok(sender_tip20_bal_slot)
        }
    }

    /// Quotes the input amount required to receive exactly `amount_out` tokens, routing through
    /// one or more orderbooks without executing trades.
    ///
    /// # Errors
    /// - `IdenticalTokens` — `token_in` and `token_out` are the same address
    /// - `InvalidToken` — a token address does not have a valid TIP-20 prefix
    /// - `PairDoesNotExist` — no orderbook exists for one of the hops in the route
    /// - `InsufficientLiquidity` — not enough resting orders to fill `amount_out`
    pub fn quote_swap_exact_amount_out(
        &self,
        token_in: Address,
        token_out: Address,
        amount_out: u128,
    ) -> Result<u128> {
        self.quote_swap_exact_amount_out_with_spec(
            token_in,
            token_out,
            amount_out,
            self.storage.spec(),
        )
    }

    #[inline]
    pub(crate) fn quote_swap_exact_amount_out_with_spec(
        &self,
        token_in: Address,
        token_out: Address,
        amount_out: u128,
        spec: TempoHardfork,
    ) -> Result<u128> {
        // Find and validate the trade route (book keys + direction for each hop)
        let route = self.find_trade_path_fast(token_in, token_out, spec)?;

        // Execute quotes backwards from output to input
        let mut current_amount = amount_out;
        for hop in route.as_slice().iter().rev() {
            current_amount = self.quote_exact_out(
                hop.book_key,
                hop.book_slot,
                current_amount,
                hop.is_base_for_quote,
                spec,
            )?;
        }

        Ok(current_amount)
    }

    /// Quotes the output amount received for exactly `amount_in` input tokens, routing through
    /// one or more orderbooks without executing trades.
    ///
    /// # Errors
    /// - `IdenticalTokens` — `token_in` and `token_out` are the same address
    /// - `InvalidToken` — a token address does not have a valid TIP-20 prefix
    /// - `PairDoesNotExist` — no orderbook exists for one of the hops in the route
    /// - `InsufficientLiquidity` — not enough resting orders to fill `amount_in`
    pub fn quote_swap_exact_amount_in(
        &self,
        token_in: Address,
        token_out: Address,
        amount_in: u128,
    ) -> Result<u128> {
        self.quote_swap_exact_amount_in_with_spec(
            token_in,
            token_out,
            amount_in,
            self.storage.spec(),
        )
    }

    #[inline]
    pub(crate) fn quote_swap_exact_amount_in_with_spec(
        &self,
        token_in: Address,
        token_out: Address,
        amount_in: u128,
        spec: TempoHardfork,
    ) -> Result<u128> {
        // Find and validate the trade route (book keys + direction for each hop)
        let route = self.find_trade_path_fast(token_in, token_out, spec)?;

        // Execute quotes for each hop using precomputed book keys and directions
        let mut current_amount = amount_in;
        for hop in route.as_slice() {
            current_amount = self.quote_exact_in_fast(
                hop.book_key,
                hop.book_slot,
                current_amount,
                hop.is_base_for_quote,
                spec,
            )?;
        }

        Ok(current_amount)
    }

    /// Swaps `amount_in` of `token_in` for `token_out`, routing through
    /// one or more orderbooks. Deducts input via [`TIP20Token`] transfer
    /// or DEX balance, then fills orders at best price per hop.
    ///
    /// # Errors
    /// - `InvalidBaseToken` — token address does not have a valid TIP-20 prefix
    /// - `PairNotFound` — no orderbook exists for the token pair
    /// - `InsufficientOutput` — final output amount falls below `min_amount_out`
    /// - `InsufficientBalance` — sender balance lower than required input
    pub fn swap_exact_amount_in(
        &mut self,
        sender: Address,
        token_in: Address,
        token_out: Address,
        amount_in: u128,
        min_amount_out: u128,
    ) -> Result<u128> {
        self.swap_exact_amount_in_with_spec(
            sender,
            token_in,
            token_out,
            amount_in,
            min_amount_out,
            self.storage.spec(),
        )
    }

    #[inline]
    pub(crate) fn swap_exact_amount_in_with_spec(
        &mut self,
        sender: Address,
        token_in: Address,
        token_out: Address,
        amount_in: u128,
        min_amount_out: u128,
        spec: TempoHardfork,
    ) -> Result<u128> {
        // Find and validate the trade route (book keys + direction for each hop)
        let route = self.find_trade_path_fast(token_in, token_out, spec)?;

        // Deduct input tokens from sender (only once, at the start)
        // Pause already checked in validate_and_build_route
        let sender_tip20_bal_slot =
            self.decrement_balance_or_transfer_from(sender, token_in, amount_in, false, spec)?;

        // Execute swaps for each hop - intermediate balances are transitory
        let mut amount = amount_in;
        let mut storage_credits = SmallCreditDeltas::new();
        for hop in route.as_slice() {
            // Fill orders for this hop - no min check on intermediate hops
            amount = self.fill_orders_exact_in(
                &mut storage_credits,
                hop.book_key,
                hop.book_slot,
                hop.is_base_for_quote,
                amount,
                sender,
                spec,
            )?;
        }

        // Check final output meets minimum requirement
        if amount < min_amount_out {
            return Err(StablecoinDEXError::insufficient_output().into());
        }

        // token_out.is_tip20() was already verified in find_trade_path
        self.transfer_unchecked_with_slot(token_out, sender, amount, sender_tip20_bal_slot, spec)?;
        storage_credits.flush(|user, slots| self.credit_dex_storage_slots(user, slots, spec))?;

        Ok(amount)
    }

    /// Swaps to receive exactly `amount_out` of `token_out`, routing
    /// through one or more orderbooks. Works backwards from output to
    /// compute input, then deducts via [`TIP20Token`] or DEX balance.
    ///
    /// # Errors
    /// - `InvalidBaseToken` — token address does not have a valid TIP-20 prefix
    /// - `PairNotFound` — no orderbook exists for the token pair
    /// - `MaxInputExceeded` — required input exceeds `max_amount_in`
    /// - `InsufficientBalance` — sender balance lower than required input
    pub fn swap_exact_amount_out(
        &mut self,
        sender: Address,
        token_in: Address,
        token_out: Address,
        amount_out: u128,
        max_amount_in: u128,
    ) -> Result<u128> {
        self.swap_exact_amount_out_with_spec(
            sender,
            token_in,
            token_out,
            amount_out,
            max_amount_in,
            self.storage.spec(),
        )
    }

    #[inline]
    pub(crate) fn swap_exact_amount_out_with_spec(
        &mut self,
        sender: Address,
        token_in: Address,
        token_out: Address,
        amount_out: u128,
        max_amount_in: u128,
        spec: TempoHardfork,
    ) -> Result<u128> {
        // Find and validate the trade route (book keys + direction for each hop)
        let route = self.find_trade_path_fast(token_in, token_out, spec)?;

        // Work backwards from output to calculate input needed - intermediate amounts are TRANSITORY
        let mut amount = amount_out;
        let mut storage_credits = SmallCreditDeltas::new();
        for hop in route.as_slice().iter().rev() {
            amount = self.fill_orders_exact_out(
                &mut storage_credits,
                hop.book_key,
                hop.book_slot,
                hop.is_base_for_quote,
                amount,
                sender,
                spec,
            )?;
        }

        if amount > max_amount_in {
            return Err(StablecoinDEXError::max_input_exceeded().into());
        }

        // Deduct input tokens ONCE at end
        // Pause already checked in validate_and_build_route
        let sender_tip20_bal_slot =
            self.decrement_balance_or_transfer_from(sender, token_in, amount, false, spec)?;

        // Transfer only final output ONCE at end
        // token_out.is_tip20() was already verified in find_trade_path
        self.transfer_unchecked_with_slot(
            token_out,
            sender,
            amount_out,
            sender_tip20_bal_slot,
            spec,
        )?;
        storage_credits.flush(|user, slots| self.credit_dex_storage_slots(user, slots, spec))?;

        Ok(amount)
    }

    /// Returns the [`TickLevel`] for a given `base` token, `tick`, and side. Looks up the
    /// quote token via [`TIP20Token`] and derives the book key.
    ///
    /// # Errors
    /// - `InvalidBaseToken` — `base` address does not resolve to a valid [`TIP20Token`]
    pub fn get_price_level(&self, base: Address, tick: i16, is_bid: bool) -> Result<TickLevel> {
        self.get_price_level_with_spec(base, tick, is_bid, self.storage.spec())
    }

    #[inline]
    pub(crate) fn get_price_level_with_spec(
        &self,
        base: Address,
        tick: i16,
        is_bid: bool,
        spec: TempoHardfork,
    ) -> Result<TickLevel> {
        let quote = tip20_quote_token(base)?;
        let book_key = compute_book_key(base, quote);
        let book_slot = BookSlot::for_key(book_key);
        let level_slot = book_slot.tick_level_slot(tick, is_bid);
        let mut level = BookSlot::read_tick_level(level_slot, spec)?;

        if spec.is_t12() {
            // Sum the remaining amount of every order reachable from the tick's head.
            let mut order_id = level.links.head;
            level.total_liquidity = 0;
            while order_id != 0 {
                let (remaining, next) =
                    OrderSlot::for_id(order_id).read_remaining_and_next_in_book(book_key, spec)?;
                level.total_liquidity = level
                    .total_liquidity
                    .checked_add(remaining)
                    .ok_or(TempoPrecompileError::under_overflow())?;
                order_id = next;
            }
        }

        Ok(level)
    }

    /// Returns the [`Orderbook`] for a given pair key.
    pub fn books(&self, pair_key: B256) -> Result<Orderbook> {
        BookSlot::for_key(pair_key)
            .read_data()
            .map(OrderbookData::into_orderbook)
    }

    #[inline]
    pub(crate) fn book_data(&self, pair_key: B256) -> Result<OrderbookData> {
        BookSlot::for_key(pair_key).read_data()
    }

    /// Returns all registered orderbook keys.
    pub fn get_book_keys(&self) -> Result<Vec<B256>> {
        self.book_keys.read()
    }

    /// Returns the zero-based `book_keys` index persisted for `book_key`, if one is set.
    #[inline]
    pub(crate) fn book_key_index(&self, book_key: B256) -> Result<Option<u32>> {
        book_key_index_direct(book_key)
    }

    /// Resolves a book key by index from the append-only `book_keys` vector.
    #[inline]
    pub fn book_key_for_index(&self, index: u32) -> Result<B256> {
        book_key_for_index_direct(index)
    }

    /// Persists the `book_keys` vector index for an existing orderbook.
    pub fn set_book_index(&mut self, index: u32) -> Result<()> {
        let book_key = book_key_for_index_direct(index)?;
        let book_slot = BookSlot::for_key(book_key);
        let book = book_slot.read_data()?;
        if !book.is_initialized() {
            return Err(StablecoinDEXError::pair_does_not_exist().into());
        }
        if let Some(current_index) = book.id().index() {
            if index == current_index {
                return Ok(());
            }
            return Err(StablecoinDEXError::index_already_set().into());
        }

        book_slot.write_book_id(*BookId::from_index(index))
    }

    /// Converts a relative tick to a scaled price. On T2+ validates [`TICK_SPACING`] alignment.
    ///
    /// # Errors
    /// - `InvalidTick` — tick is not aligned to [`TICK_SPACING`] (T2+ only)
    pub fn tick_to_price(&self, tick: i16) -> Result<u32> {
        self.tick_to_price_with_spec(tick, self.storage.spec())
    }

    #[inline]
    pub(crate) fn tick_to_price_with_spec(&self, tick: i16, spec: TempoHardfork) -> Result<u32> {
        if spec.is_t2() {
            orderbook::validate_tick_spacing(tick)?;
        }

        Ok(orderbook::tick_to_price(tick))
    }

    /// Converts a scaled price to a relative tick. On T2+ validates [`TICK_SPACING`] alignment.
    ///
    /// # Errors
    /// - `TickOutOfBounds` — price is outside the `[MIN_PRICE, MAX_PRICE]` range
    /// - `InvalidTick` — resulting tick is not aligned to [`TICK_SPACING`] (T2+ only)
    pub fn price_to_tick(&self, price: u32) -> Result<i16> {
        self.price_to_tick_with_spec(price, self.storage.spec())
    }

    #[inline]
    pub(crate) fn price_to_tick_with_spec(&self, price: u32, spec: TempoHardfork) -> Result<i16> {
        let tick = orderbook::price_to_tick(price)?;

        if spec.is_t2() {
            orderbook::validate_tick_spacing(tick)?;
        }

        Ok(tick)
    }

    /// Creates a new trading pair between `base` and its quote token.
    /// Both must be USD-denominated tokens validated via
    /// [`TIP20Factory`]. Reverts if the pair already exists.
    ///
    /// # Errors
    /// - `InvalidBaseToken` — token address does not have a valid TIP-20 prefix
    /// - `InvalidCurrency` — both tokens must be USD-denominated (validated via [`TIP20Factory`]).
    /// - `PairAlreadyExists` — an orderbook for this pair is already initialized
    pub fn create_pair(&mut self, base: Address) -> Result<B256> {
        // Validate that base is a TIP20 token
        if !TIP20Factory::new().is_tip20(base)? {
            return Err(StablecoinDEXError::invalid_base_token().into());
        }

        let quote = tip20_quote_token(base)?;
        validate_usd_currency(base)?;
        validate_usd_currency(quote)?;

        let book_key = compute_book_key(base, quote);

        if BookSlot::for_key(book_key).read_data()?.is_initialized() {
            return Err(StablecoinDEXError::pair_already_exists().into());
        }

        let book = if self.storage.spec().is_t8() {
            Orderbook::new_with_index(base, quote, self.book_keys.len()? as u32)
        } else {
            Orderbook::new(base, quote)
        };
        self.books[book_key].write(book)?;
        self.book_keys.push(book_key)?;

        // Emit PairCreated event
        self.emit_pair_created(book_key, base, quote)?;

        Ok(book_key)
    }

    /// Places a limit order on the orderbook for `token` against its quote token.
    /// Escrows the appropriate amount via [`TIP20Token`] transfer or DEX balance and enforces
    /// compliance via the [`TIP403Registry`]. Auto-creates the trading pair if needed.
    ///
    /// # Errors
    /// - `InvalidBaseToken` — token address does not have a valid TIP-20 prefix
    /// - `TickOutOfBounds` — tick is outside the allowed `[MIN_TICK, MAX_TICK]` range
    /// - `InvalidTick` — tick is not aligned to `TICK_SPACING`
    /// - `BelowMinimumOrderSize` — order amount is below `MIN_ORDER_AMOUNT`
    /// - `InsufficientBalance` — sender balance lower than required
    /// - `PolicyForbids` — TIP-403 policy rejects the token transfer
    ///
    /// # Returns
    /// The assigned order ID
    pub fn place(
        &mut self,
        sender: Address,
        token: Address,
        amount: u128,
        is_bid: bool,
        tick: i16,
    ) -> Result<u128> {
        self.place_with_spec(sender, token, amount, is_bid, tick, self.storage.spec())
    }

    #[inline]
    pub(crate) fn place_with_spec(
        &mut self,
        sender: Address,
        token: Address,
        amount: u128,
        is_bid: bool,
        tick: i16,
        spec: TempoHardfork,
    ) -> Result<u128> {
        let quote_token = tip20_quote_token(token)?;

        // Compute book_key from token pair
        let book_key = compute_book_key(token, quote_token);
        let book_slot = BookSlot::for_key(book_key);

        let book = book_slot.read_data()?;
        self.validate_or_create_pair(book, token)?;

        validate_order_terms(amount, tick, None, is_bid, spec)?;

        // Calculate escrow amount and token based on order side
        let (escrow_token, escrow_amount, non_escrow_token) = if is_bid {
            // For bids, escrow quote tokens based on price
            let quote_amount = base_to_quote(amount, tick, RoundingDirection::Up)
                .ok_or(StablecoinDEXError::insufficient_balance())?;
            (quote_token, quote_amount, token)
        } else {
            // For asks, escrow base tokens
            (token, amount, quote_token)
        };

        // Check policy on non-escrow token (escrow token is checked in decrement_balance_or_transfer_from)
        // Direction: DEX → sender (order placer receives non-escrow token when filled)
        tip20_ensure_transfer_authorized(non_escrow_token, self.address, sender, spec)?;

        // On T4+, reject if the non-escrow token is paused. When this order fills, the
        // non-escrow token may be moved via internal-balance updates that bypass TIP-20's
        // pause check, so we enforce it at placement.
        if spec.is_t4() {
            tip20_check_not_paused_unchecked(non_escrow_token)?;
        }

        // Debit from user's balance or transfer from wallet
        self.decrement_balance_or_transfer_from(sender, escrow_token, escrow_amount, true, spec)?;

        // Create the order
        let order_id = self.next_order_id()?;
        self.increment_next_order_id()?;
        let order = if is_bid {
            Order::new_bid(order_id, sender, book_key, amount, tick)
        } else {
            Order::new_ask(order_id, sender, book_key, amount, tick)
        };
        self.commit_order_to_book(order, book_slot, None, true, spec)?;

        // Emit OrderPlaced event
        self.emit_order_placed(order_id, sender, token, amount, is_bid, tick, false, 0)?;

        Ok(order_id)
    }

    /// Commits an order to the specified orderbook, updating tick bits, best bid/ask, and total liquidity.
    ///
    /// On T7+, `charge_credits` spends maker credits. Keep it `false` for taker-triggered flips
    /// so takers cannot consume the maker's credit balance.
    fn commit_order_to_book(
        &mut self,
        mut order: Order,
        book_slot: BookSlot,
        order_slot: Option<OrderSlot>,
        charge_credits: bool,
        spec: TempoHardfork,
    ) -> Result<()> {
        let orderbook = book_slot.read_data()?;
        let book_id = orderbook.id();
        let level_slot = book_slot.tick_level_slot(order.tick(), order.is_bid());
        let mut level = BookSlot::read_tick_level(level_slot, spec)?;

        let prev_tail = level.links.tail;
        if prev_tail == 0 {
            level.links.head = order.order_id();
            level.links.tail = order.order_id();

            book_slot.set_tick_bit(order.tick(), order.is_bid())?;

            if order.is_bid() {
                if order.tick() > orderbook.best_bid_tick {
                    book_slot.write_best_bid_tick(order.tick())?;
                }
            } else if order.tick() < orderbook.best_ask_tick {
                book_slot.write_best_ask_tick(order.tick())?;
            }
        } else {
            // Update previous tail's next pointer.
            let prev_slot = OrderSlot::for_id(prev_tail);
            if spec.is_t8() {
                prev_slot.write_next(order.order_id(), spec)?;
            } else {
                let mut prev_order = prev_slot.read_in_book(order.book_key(), spec)?;
                prev_order.next = order.order_id();
                prev_slot.write_in_book(prev_order, book_id, spec)?;
            }

            // Set current order's prev pointer
            order.prev = prev_tail;
            level.links.tail = order.order_id();
        }

        if !spec.is_t12() {
            level.total_liquidity = level
                .total_liquidity
                .checked_add(order.remaining())
                .ok_or(TempoPrecompileError::under_overflow())?;
        }

        BookSlot::write_tick_level(level_slot, level, spec)?;

        let order_slot = order_slot.unwrap_or_else(|| OrderSlot::for_id(order.order_id()));
        match (charge_credits, spec) {
            // User placements: T7+ can spend maker credits for new reusable order storage.
            (true, spec) if spec.is_t7() => {
                self.write_order_spending_dex_storage_credits(order, order_slot, book_id, spec)
            }
            // T8+ flip rewrites credit deleted order slots without spending maker credits.
            (false, spec) if spec.is_t8() => {
                let maker = order.maker();
                let credits = self.rewrite_order(order, order_slot, book_id, spec)?;
                self.credit_dex_storage_slots(maker, credits, spec)
            }
            // Pre-T7 has no DEX credits; T7 non-charged writes never change credits behavior.
            _ => order_slot.write_in_book(order, book_id, spec),
        }
    }

    /// Places a flip order that auto-reverses to the opposite side when
    /// fully filled, acting as perpetual liquidity. Escrows tokens via
    /// [`TIP20Token`] and enforces compliance via [`TIP403Registry`].
    /// Pre-T5: for bids `flip_tick` must be > `tick`; for asks, < `tick`.
    /// T5+ (TIP-1030): for bids `flip_tick >= tick`; for asks `flip_tick <= tick`.
    ///
    /// # Errors
    /// - `InvalidBaseToken` — token address does not have a valid TIP-20 prefix
    /// - `TickOutOfBounds` — tick or flip_tick outside `[MIN_TICK, MAX_TICK]`
    /// - `InvalidTick` — tick is not aligned to `TICK_SPACING`
    /// - `InvalidFlipTick` — flip_tick on wrong side of tick for order direction
    /// - `BelowMinimumOrderSize` — order amount is below `MIN_ORDER_AMOUNT`
    /// - `InsufficientBalance` — sender balance lower than required escrow
    /// - `PolicyForbids` — TIP-403 policy rejects the token transfer
    #[allow(clippy::too_many_arguments)]
    pub fn place_flip(
        &mut self,
        sender: Address,
        token: Address,
        amount: u128,
        is_bid: bool,
        tick: i16,
        flip_tick: i16,
        internal_balance_only: bool,
    ) -> Result<u128> {
        self.place_flip_with_spec(
            sender,
            token,
            amount,
            is_bid,
            tick,
            flip_tick,
            internal_balance_only,
            self.storage.spec(),
        )
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn place_flip_with_spec(
        &mut self,
        sender: Address,
        token: Address,
        amount: u128,
        is_bid: bool,
        tick: i16,
        flip_tick: i16,
        internal_balance_only: bool,
        spec: TempoHardfork,
    ) -> Result<u128> {
        let quote_token = tip20_quote_token(token)?;

        // Compute book_key from token pair
        let book_key = compute_book_key(token, quote_token);
        let book_slot = BookSlot::for_key(book_key);

        // CHECKPOINT START: `place_flip` performs multiple state mutations that
        // must succeed or fail as a unit. The guard auto-reverts on drop.
        let batch = self.storage.checkpoint();

        // Check book existence
        let book = book_slot.read_data()?;
        self.validate_or_create_pair(book, token)?;

        // NOTE: `Order::new_flip` performs the same check defensively below; the early
        // check here is preserved to keep error semantics backwards-compatible
        // (invalid flip_tick fails with `invalid_flip_tick` before any escrow logic).
        validate_order_terms(amount, tick, Some(flip_tick), is_bid, spec)?;

        // Calculate escrow amount and token based on order side
        let (escrow_token, escrow_amount, non_escrow_token) = if is_bid {
            // For bids, escrow quote tokens based on price
            let quote_amount = base_to_quote(amount, tick, RoundingDirection::Up)
                .ok_or(StablecoinDEXError::insufficient_balance())?;
            (quote_token, quote_amount, token)
        } else {
            // For asks, escrow base tokens
            (token, amount, quote_token)
        };

        // Check policy on non-escrow token (escrow token is checked in decrement_balance_or_transfer_from or below)
        // Direction: DEX → sender (order placer receives non-escrow token when filled)
        tip20_ensure_transfer_authorized(non_escrow_token, self.address, sender, spec)?;

        // On T4+, reject if the non-escrow token is paused. When this order fills, the
        // non-escrow token may be moved via internal-balance updates that bypass TIP-20's
        // pause check, so we enforce it at placement.
        if spec.is_t4() {
            tip20_check_not_paused_unchecked(non_escrow_token)?;
        }

        // Debit from user's balance only. This is set to true after a flip order is filled and the
        // subsequent flip order is being placed.
        if internal_balance_only {
            tip20_ensure_transfer_authorized(escrow_token, sender, self.address, spec)?;
            // Internal-balance-only path bypasses TIP-20 transferFrom,
            // so we must check the pause state ourselves (spec: T4+).
            if spec.is_t4() {
                tip20_check_not_paused_unchecked(escrow_token)?;
            }
            let bal_slot = balance_slot(sender, escrow_token);
            let user_balance = self.read_balance_at(bal_slot)?;
            if user_balance < escrow_amount {
                return Err(StablecoinDEXError::insufficient_balance().into());
            }
            self.sub_balance_at(bal_slot, escrow_amount)?;
        } else {
            self.decrement_balance_or_transfer_from(
                sender,
                escrow_token,
                escrow_amount,
                true,
                spec,
            )?;
        }

        // Create the flip order
        let order_id = self.next_order_id()?;
        let order = Order::new_flip(
            order_id, sender, book_key, amount, tick, is_bid, flip_tick, spec,
        )
        .map_err(|_| StablecoinDEXError::invalid_flip_tick())?;

        // Commit the flip order
        if spec.is_t1c() {
            // PERF: skip 1 redundant SLOAD
            self.write_next_order_id(order_id + 1)?;
        } else {
            self.increment_next_order_id()?;
        }
        self.commit_order_to_book(order, book_slot, None, true, spec)?;

        // Emit OrderPlaced event for flip order
        self.emit_order_placed(
            order_id, sender, token, amount, is_bid, tick, true, flip_tick,
        )?;

        // CHECKPOINT END: commit the state-changing batch
        batch.commit();

        Ok(order_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn flip_in_place(
        &mut self,
        order: &Order,
        order_slot: OrderSlot,
        book_slot: BookSlot,
        base_token: Address,
        quote_token: Address,
        bal_slot: U256,
        book_policy_slots: &mut Option<(U256, U256)>,
        spec: TempoHardfork,
    ) -> Result<()> {
        // CHECKPOINT START: `flip_in_place` performs multiple state mutations that
        // must succeed or fail as a unit. The guard auto-reverts on drop.
        let batch = self.storage.checkpoint();

        // Prepare the flipped order
        let flipped = order.create_flipped_order(order.order_id);

        // Calculate escrow amount and token based on order side
        let (escrow_token, escrow_amount, non_escrow_token) = if flipped.is_bid {
            // For bids, escrow quote tokens based on price
            let quote_amount = base_to_quote(flipped.amount, flipped.tick, RoundingDirection::Up)
                .ok_or(StablecoinDEXError::insufficient_balance())?;
            (quote_token, quote_amount, base_token)
        } else {
            // For asks, escrow base tokens
            (base_token, flipped.amount, quote_token)
        };

        let user_balance = self.read_balance_at(bal_slot)?;
        if user_balance < escrow_amount {
            return Err(StablecoinDEXError::insufficient_balance().into());
        }

        let (base_policy_slot, quote_policy_slot) = if spec.is_t9() {
            *book_policy_slots.get_or_insert_with(|| {
                (
                    token_policy_slot(base_token),
                    token_policy_slot(quote_token),
                )
            })
        } else {
            (U256::ZERO, U256::ZERO)
        };
        let (escrow_policy_slot, non_escrow_policy_slot) = if flipped.is_bid {
            (quote_policy_slot, base_policy_slot)
        } else {
            (base_policy_slot, quote_policy_slot)
        };

        // Check policy and pause state on escrow token
        // Direction: maker → DEX
        if !escrow_token.is_tip20() {
            return Err(TIP20Error::invalid_token().into());
        }
        tip20_check_not_paused_unchecked(escrow_token)?;
        tip20_ensure_transfer_authorized_with_slot(
            escrow_token,
            escrow_policy_slot,
            flipped.maker,
            self.address,
            spec,
        )?;

        // Check policy and pause state on non-escrow token
        // Direction: DEX → maker (order placer receives non-escrow token when filled)
        if !non_escrow_token.is_tip20() {
            return Err(TIP20Error::invalid_token().into());
        }
        tip20_check_not_paused_unchecked(non_escrow_token)?;
        tip20_ensure_transfer_authorized_with_slot(
            non_escrow_token,
            non_escrow_policy_slot,
            self.address,
            flipped.maker,
            spec,
        )?;

        self.sub_balance_at(bal_slot, escrow_amount)?;

        debug_assert_eq!(order.order_id(), flipped.order_id());
        debug_assert_eq!(order.book_key(), flipped.book_key());
        // In-place flips are taker-triggered, so don't spend maker credits.
        self.commit_order_to_book(flipped, book_slot, Some(order_slot), false, spec)?;

        // Emit OrderFlipped event for flip order
        self.emit_order_flipped(
            flipped.order_id,
            flipped.maker,
            base_token,
            flipped.amount,
            flipped.is_bid,
            flipped.tick,
            flipped.flip_tick,
        )?;

        // CHECKPOINT END: commit the state-changing batch
        batch.commit();

        Ok(())
    }

    /// Partially fill an order with the specified amount. Fill amount is denominated in base token.
    #[allow(clippy::too_many_arguments)]
    fn partial_fill_order(
        &mut self,
        book_slot: BookSlot,
        order_slot: OrderSlot,
        order: &mut Order,
        level: &mut TickLevel,
        level_slot: U256,
        fill_amount: u128,
        taker: Address,
        spec: TempoHardfork,
    ) -> Result<()> {
        let orderbook = book_slot.read_data()?;

        // Update order remaining amount
        let new_remaining = order.remaining() - fill_amount;
        order_slot.write_remaining(new_remaining, spec)?;
        order.remaining = new_remaining;

        if order.is_bid() {
            // Bid order maker receives base tokens (exact amount).
            self.increment_balance(order.maker(), orderbook.base, fill_amount)?;
        } else {
            // Ask order maker receives quote tokens, rounded up to favor the maker.
            let quote_amount = base_to_quote(fill_amount, order.tick(), RoundingDirection::Up)
                .ok_or(TempoPrecompileError::under_overflow())?;
            self.increment_balance(order.maker(), orderbook.quote, quote_amount)?;
        }

        // Update price level total liquidity
        if !spec.is_t12() {
            level.total_liquidity = level
                .total_liquidity
                .checked_sub(fill_amount)
                .ok_or(TempoPrecompileError::under_overflow())?;

            BookSlot::write_tick_level(level_slot, *level, spec)?;
        }

        // Emit OrderFilled event for partial fill
        self.emit_order_filled(order.order_id(), order.maker(), taker, fill_amount, true)?;

        Ok(())
    }

    /// Fill an order and delete from storage. Returns the next best order and price level.
    ///
    /// NOTE: Maker transfer policy is not enforced here to not block swaps on the pair.
    /// Note that TIP403 checks on order placement and withdraws are enforced.
    /// [`cancel_stale_order`](Self::cancel_stale_order) can be used to remove orders.
    #[allow(clippy::too_many_arguments)]
    fn fill_order(
        &mut self,
        storage_credits: &mut SmallCreditDeltas,
        book_key: B256,
        book_slot: BookSlot,
        order_slot: OrderSlot,
        order: &mut Order,
        mut level: TickLevel,
        level_slot: U256,
        cached_bitmap_word: &mut Option<(i16, bool, U256)>,
        book_policy_slots: &mut Option<(U256, U256)>,
        taker: Address,
        spec: TempoHardfork,
    ) -> Result<Option<(TickLevel, U256, Order, OrderSlot)>> {
        debug_assert_eq!(order.book_key(), book_key);

        let orderbook = book_slot.read_data()?;
        let fill_amount = order.remaining();

        // Maker settlement: bid maker receives base (exact), ask maker receives quote
        // rounded UP to favor the maker. The credited slot is reused as the escrow slot if flipped.
        let maker_bal_slot = if order.is_bid() {
            self.increment_balance_returning_slot(order.maker(), orderbook.base, fill_amount)?
        } else {
            let quote_amount = base_to_quote(fill_amount, order.tick(), RoundingDirection::Up)
                .ok_or(TempoPrecompileError::under_overflow())?;
            self.increment_balance_returning_slot(order.maker(), orderbook.quote, quote_amount)?
        };

        // Emit OrderFilled event for complete fill
        self.emit_order_filled(order.order_id(), order.maker(), taker, fill_amount, false)?;

        if order.is_flip() {
            // Create a new flip order with flipped side and swapped ticks.
            // Bid becomes Ask, Ask becomes Bid.
            // The current tick becomes the new flip_tick, and flip_tick becomes the new tick.
            // Uses internal balance only, does not transfer from wallet.
            let res = if spec.is_t5() {
                // Post T5: flip the order in place, without creating a new one.
                self.flip_in_place(
                    order,
                    order_slot,
                    book_slot,
                    orderbook.base,
                    orderbook.quote,
                    maker_bal_slot,
                    book_policy_slots,
                    spec,
                )
            } else {
                self.place_flip_with_spec(
                    order.maker(),
                    orderbook.base,
                    order.amount(),
                    !order.is_bid(),
                    order.flip_tick(),
                    order.tick(),
                    true,
                    spec,
                )
                .map(|_| ())
            };

            // Business logic errors are ignored so that flip failure does not block the swap.
            // System errors (OOG, DB errors, panics) propagate because state may be inconsistent.
            if let Err(err) = &res {
                if err.is_system_error() && spec.is_t1a() {
                    return Err(res.unwrap_err());
                }

                if spec.is_t5() {
                    self.emit_flip_failed(order.order_id(), order.maker(), *err.selector())?;
                }
            }

            // T5+: a successful `flip_in_place` already rewrote the order
            // record under the same `orderId` (TIP-1056). In every other case
            // (pre-T5, or T5 with a swallowed flip failure) the filled order
            // record must be deleted to avoid leaving an orphan in storage.
            let keep_record = spec.is_t5() && res.is_ok();
            if !keep_record {
                self.delete_order_and_track_deltas(storage_credits, order, order_slot, spec)?;
            }
        } else {
            // Non-flip filled order: always delete.
            self.delete_order_and_track_deltas(storage_credits, order, order_slot, spec)?;
        }

        // Advance tick if liquidity is exhausted
        let next_tick_info = if order.next() == 0 {
            BookSlot::delete_tick_level(level_slot, spec)?;
            book_slot.delete_tick_bit_cached(order.tick(), order.is_bid(), cached_bitmap_word)?;

            let (tick, has_liquidity) = book_slot.next_initialized_tick_cached(
                order.tick(),
                order.is_bid(),
                cached_bitmap_word,
            )?;

            // Update best_tick when tick is exhausted
            if order.is_bid() {
                let new_best = if has_liquidity { tick } else { i16::MIN };
                book_slot.write_best_bid_tick(new_best)?;
            } else {
                let new_best = if has_liquidity { tick } else { i16::MAX };
                book_slot.write_best_ask_tick(new_best)?;
            }

            if !has_liquidity {
                // No more liquidity at better prices - return None to signal completion
                None
            } else {
                let new_level_slot = book_slot.tick_level_slot(tick, order.is_bid());
                let new_level = BookSlot::read_tick_level(new_level_slot, spec)?;
                let new_order_slot = OrderSlot::for_id(new_level.links.head);
                let new_order = new_order_slot.read_in_book(book_key, spec)?;
                #[cfg(feature = "fuzz")]
                antithesis_sdk::assert_always_or_unreachable!(
                    new_order.tick() == tick
                        && new_order.is_bid() == order.is_bid()
                        && if order.is_bid() {
                            tick < order.tick()
                        } else {
                            tick > order.tick()
                        },
                    "DEX swap advances to a worse tick whose head order rests there",
                    &serde_json::json!({
                        "filled_tick": order.tick(),
                        "next_tick": tick,
                        "is_bid": order.is_bid(),
                        "head_order_id": new_order.order_id().to_string(),
                        "head_order_tick": new_order.tick(),
                        "head_order_is_bid": new_order.is_bid(),
                    })
                );

                Some((new_level, new_level_slot, new_order, new_order_slot))
            }
        } else {
            // If there are subsequent orders at tick, advance to next order
            let next_id = order.next();
            level.links.head = next_id;
            let next_order_slot = OrderSlot::for_id(next_id);
            let (_, credits) =
                self.track_minted_credits(spec, |_| next_order_slot.delete_prev(spec))?;

            if !spec.is_t12() {
                level.total_liquidity = level
                    .total_liquidity
                    .checked_sub(fill_amount)
                    .ok_or(TempoPrecompileError::under_overflow())?;
            }

            BookSlot::write_tick_level(level_slot, level, spec)?;

            let new_order = next_order_slot.read_in_book(book_key, spec)?;
            #[cfg(feature = "fuzz")]
            antithesis_sdk::assert_always_or_unreachable!(
                new_order.tick() == order.tick()
                    && new_order.is_bid() == order.is_bid()
                    && new_order.remaining() > 0,
                "DEX next order in a tick level rests at the same tick and side with liquidity left",
                &serde_json::json!({
                    "filled_order_id": order.order_id().to_string(),
                    "tick": order.tick(),
                    "is_bid": order.is_bid(),
                    "next_order_id": new_order.order_id().to_string(),
                    "next_order_tick": new_order.tick(),
                    "next_order_is_bid": new_order.is_bid(),
                    "next_order_remaining": new_order.remaining().to_string(),
                })
            );
            storage_credits.credit_slots(new_order.maker(), credits);

            Some((level, level_slot, new_order, next_order_slot))
        };

        Ok(next_tick_info)
    }

    /// Fill orders for exact output amount
    #[allow(clippy::too_many_arguments)]
    fn fill_orders_exact_out(
        &mut self,
        storage_credits: &mut SmallCreditDeltas,
        book_key: B256,
        book_slot: BookSlot,
        is_bid: bool,
        amount_out: u128,
        taker: Address,
        spec: TempoHardfork,
    ) -> Result<u128> {
        let (mut level, mut level_slot) = self.get_best_price_level(book_slot, is_bid, spec)?;
        let order_slot = OrderSlot::for_id(level.links.head);
        let order = order_slot.read_in_book(book_key, spec)?;
        let mut cached_bitmap_word = None;
        let mut book_policy_slots = None;

        // Returns the total input spent to receive `amount_out`.
        walk_resting_orders_with(
            order_slot,
            order,
            amount_out,
            is_bid,
            step_exact_out,
            |order_slot, order, fill| {
                self.settle_fill(
                    storage_credits,
                    book_key,
                    book_slot,
                    taker,
                    &mut level,
                    &mut level_slot,
                    &mut cached_bitmap_word,
                    &mut book_policy_slots,
                    order_slot,
                    order,
                    fill,
                    spec,
                )
            },
        )
    }

    /// Fill orders with exact amount in
    #[allow(clippy::too_many_arguments)]
    fn fill_orders_exact_in(
        &mut self,
        storage_credits: &mut SmallCreditDeltas,
        book_key: B256,
        book_slot: BookSlot,
        is_bid: bool,
        amount_in: u128,
        taker: Address,
        spec: TempoHardfork,
    ) -> Result<u128> {
        let (mut level, mut level_slot) = self.get_best_price_level(book_slot, is_bid, spec)?;
        let order_slot = OrderSlot::for_id(level.links.head);
        let order = order_slot.read_in_book(book_key, spec)?;
        let mut cached_bitmap_word = None;
        let mut book_policy_slots = None;

        // Returns the total output received for spending `amount_in`.
        walk_resting_orders_with(
            order_slot,
            order,
            amount_in,
            is_bid,
            step_exact_in,
            |order_slot, order, fill| {
                self.settle_fill(
                    storage_credits,
                    book_key,
                    book_slot,
                    taker,
                    &mut level,
                    &mut level_slot,
                    &mut cached_bitmap_word,
                    &mut book_policy_slots,
                    order_slot,
                    order,
                    fill,
                    spec,
                )
            },
        )
    }

    /// Applies one order fill during swap execution and returns the next order to
    /// fill, or `None` when this order terminates the trade. Shared by the
    /// exact-in and exact-out swap walks so their settlement cannot diverge.
    #[allow(clippy::too_many_arguments)]
    fn settle_fill(
        &mut self,
        storage_credits: &mut SmallCreditDeltas,
        book_key: B256,
        book_slot: BookSlot,
        taker: Address,
        level: &mut TickLevel,
        level_slot: &mut U256,
        cached_bitmap_word: &mut Option<(i16, bool, U256)>,
        book_policy_slots: &mut Option<(U256, U256)>,
        order_slot: OrderSlot,
        mut order: Order,
        fill: Fill,
        spec: TempoHardfork,
    ) -> Result<Option<(OrderSlot, Order)>> {
        match fill {
            Fill::Partial(fill_amount) => {
                self.partial_fill_order(
                    book_slot,
                    order_slot,
                    &mut order,
                    level,
                    *level_slot,
                    fill_amount,
                    taker,
                    spec,
                )?;
                Ok(None)
            }
            Fill::Full => {
                let next = self.fill_order(
                    storage_credits,
                    book_key,
                    book_slot,
                    order_slot,
                    &mut order,
                    *level,
                    *level_slot,
                    cached_bitmap_word,
                    book_policy_slots,
                    taker,
                    spec,
                )?;
                match next {
                    Some((new_level, new_level_slot, new_order, new_order_slot)) => {
                        *level = new_level;
                        *level_slot = new_level_slot;
                        Ok(Some((new_order_slot, new_order)))
                    }
                    None => Ok(None),
                }
            }
        }
    }

    /// Helper function to get best tick from orderbook
    #[inline]
    fn get_best_price_level(
        &self,
        book_slot: BookSlot,
        is_bid: bool,
        spec: TempoHardfork,
    ) -> Result<(TickLevel, U256)> {
        let orderbook = book_slot.read_data()?;

        let current_tick = if is_bid {
            if orderbook.best_bid_tick == i16::MIN {
                return Err(StablecoinDEXError::insufficient_liquidity().into());
            }
            orderbook.best_bid_tick
        } else {
            if orderbook.best_ask_tick == i16::MAX {
                return Err(StablecoinDEXError::insufficient_liquidity().into());
            }
            orderbook.best_ask_tick
        };

        let level_slot = book_slot.tick_level_slot(current_tick, is_bid);
        let level = BookSlot::read_tick_level(level_slot, spec)?;
        Ok((level, level_slot))
    }

    /// Read-only traversal to the order that execution would fill after fully
    /// consuming `order`, mirroring the advancement inside [`Self::fill_order`]:
    /// stay on the same tick while more orders are linked, otherwise jump to the
    /// next initialized tick. Returns `None` when no further liquidity exists.
    ///
    /// Used by the per-order quote paths so quotes walk the book exactly like a
    /// swap does. Uses the order's in-memory `next`/`tick` (unchanged by a fill).
    fn next_order_after(
        &self,
        book_key: B256,
        book_slot: BookSlot,
        order: &Order,
        is_bid: bool,
        cached_bitmap_word: &mut Option<(i16, bool, U256)>,
        spec: TempoHardfork,
    ) -> Result<Option<Order>> {
        if order.next() != 0 {
            return Ok(Some(
                OrderSlot::for_id(order.next()).read_in_book(book_key, spec)?,
            ));
        }

        let (next_tick, has_liquidity) =
            book_slot.next_initialized_tick_cached(order.tick(), is_bid, cached_bitmap_word)?;
        if !has_liquidity {
            return Ok(None);
        }

        let next_level_slot = book_slot.tick_level_slot(next_tick, is_bid);
        let next_level = BookSlot::read_tick_level(next_level_slot, spec)?;
        OrderSlot::for_id(next_level.links.head)
            .read_in_book(book_key, spec)
            .map(Some)
    }

    /// Cancels an active order and refunds escrowed tokens to the maker.
    /// Only the order maker can cancel their own orders.
    ///
    /// # Errors
    /// - `OrderDoesNotExist` — order ID not found or already fully filled
    /// - `Unauthorized` — only the order maker can cancel their order
    pub fn cancel(&mut self, sender: Address, order_id: u128) -> Result<()> {
        self.cancel_with_spec(sender, order_id, self.storage.spec())
    }

    #[inline]
    pub(crate) fn cancel_with_spec(
        &mut self,
        sender: Address,
        order_id: u128,
        spec: TempoHardfork,
    ) -> Result<()> {
        let order_slot = OrderSlot::for_id(order_id);
        let order = order_slot.read(spec)?;

        if order.maker().is_zero() {
            return Err(StablecoinDEXError::order_does_not_exist().into());
        }

        if order.maker() != sender {
            return Err(StablecoinDEXError::unauthorized().into());
        }

        if order.remaining() == 0 {
            return Err(StablecoinDEXError::order_does_not_exist().into());
        }

        self.cancel_active_order(order, order_slot, spec)
    }

    /// Cancel an active order (already in the orderbook)
    fn cancel_active_order(
        &mut self,
        order: Order,
        order_slot: OrderSlot,
        spec: TempoHardfork,
    ) -> Result<()> {
        let book_slot = BookSlot::for_key(order.book_key());
        let level_slot = book_slot.tick_level_slot(order.tick(), order.is_bid());
        let mut level = BookSlot::read_tick_level(level_slot, spec)?;

        // Update linked list
        if order.prev() != 0 {
            let prev_slot = OrderSlot::for_id(order.prev());
            self.unlink_neighbor_and_credit_maker(prev_slot, spec, |_| {
                prev_slot.write_next(order.next(), spec)
            })?;
        } else {
            level.links.head = order.next();
        }

        if order.next() != 0 {
            let next_slot = OrderSlot::for_id(order.next());
            self.unlink_neighbor_and_credit_maker(next_slot, spec, |_| {
                next_slot.write_prev(order.prev(), spec)
            })?;
        } else {
            level.links.tail = order.prev();
        }

        let has_level_changed = if spec.is_t12() {
            // +T12: Only cancelling the head or tail changes tick-level storage.
            order.prev() == 0 || order.next() == 0
        } else {
            // pre-T12: Every cancellation changes the maintained liquidity aggregate.
            level.total_liquidity = level
                .total_liquidity
                .checked_sub(order.remaining())
                .ok_or(TempoPrecompileError::under_overflow())?;
            true
        };

        // If this was the last order at this tick, clear the bitmap bit
        if level.links.head == 0 {
            let cached_word = book_slot.delete_tick_bit(order.tick(), order.is_bid())?;

            // If this was the best tick, update it
            let orderbook = book_slot.read_data()?;
            let best_tick = if order.is_bid() {
                orderbook.best_bid_tick
            } else {
                orderbook.best_ask_tick
            };

            if best_tick == order.tick() {
                let (next_tick, has_liquidity) = book_slot.next_initialized_tick(
                    order.tick(),
                    order.is_bid(),
                    Some(cached_word),
                )?;

                if order.is_bid() {
                    let new_best = if has_liquidity { next_tick } else { i16::MIN };
                    book_slot.write_best_bid_tick(new_best)?;
                } else {
                    let new_best = if has_liquidity { next_tick } else { i16::MAX };
                    book_slot.write_best_ask_tick(new_best)?;
                }
            }
        }

        if has_level_changed {
            BookSlot::write_tick_level(level_slot, level, spec)?;
        }

        // Refund tokens to maker - must match the escrow amount
        let orderbook = book_slot.read_data()?;
        if order.is_bid() {
            // Bid orders escrowed quote tokens using RoundingDirection::Up,
            // so refund must also use Up to return the exact escrowed amount
            let quote_amount =
                base_to_quote(order.remaining(), order.tick(), RoundingDirection::Up)
                    .ok_or(TempoPrecompileError::under_overflow())?;

            self.increment_balance(order.maker(), orderbook.quote, quote_amount)?;
        } else {
            // Ask orders are in base token, refund base amount (exact)
            self.increment_balance(order.maker(), orderbook.base, order.remaining())?;
        }

        // Clear the order from storage
        let credits = self.delete_order(order_slot, spec)?;
        self.credit_dex_storage_slots(order.maker(), credits, spec)?;

        // Emit OrderCancelled event
        self.emit_order_cancelled(order.order_id())
    }

    /// Cancels an order whose maker is blocked by [`TIP403Registry`] policy, allowing anyone to
    /// clean up stale liquidity.
    ///
    /// [TIP-1015]: T4+ checks sender authorization on the escrow token and recipient
    /// authorization on the payout token. An order is stale if the maker fails either check.
    ///
    /// [TIP-1015]: <https://docs.tempo.xyz/protocol/tips/tip-1015>
    ///
    /// # Errors
    /// - `OrderDoesNotExist` — order ID not found or already fully filled
    /// - `OrderNotStale` — order maker is still authorized by TIP-403 policy
    pub fn cancel_stale_order(&mut self, order_id: u128) -> Result<()> {
        self.cancel_stale_order_with_spec(order_id, self.storage.spec())
    }

    #[inline]
    pub(crate) fn cancel_stale_order_with_spec(
        &mut self,
        order_id: u128,
        spec: TempoHardfork,
    ) -> Result<()> {
        let order_slot = OrderSlot::for_id(order_id);
        let order = order_slot.read(spec)?;

        if order.maker().is_zero() {
            return Err(StablecoinDEXError::order_does_not_exist().into());
        }

        if self.is_maker_authorized(&order, spec)? {
            Err(StablecoinDEXError::order_not_stale().into())
        } else {
            self.cancel_active_order(order, order_slot, spec)
        }
    }

    /// Returns `true` if the maker is authorized to keep the order open.
    ///
    /// Checks sender authorization on the escrow token (bid=quote, ask=base).
    /// T4+: also checks recipient authorization on the payout token (bid=base, ask=quote).
    fn is_maker_authorized(&self, order: &Order, spec: TempoHardfork) -> Result<bool> {
        let book = BookSlot::for_key(order.book_key()).read_data()?;

        let (token_in, token_out) = if order.is_bid() {
            (book.quote, book.base)
        } else {
            (book.base, book.quote)
        };

        let sender_role = if spec.is_t2() {
            AuthRole::Sender
        } else {
            AuthRole::Transfer
        };
        if !is_authorized_for_token(token_in, order.maker(), sender_role, spec)? {
            return Ok(false);
        }

        if spec.is_t4() {
            is_authorized_for_token(token_out, order.maker(), AuthRole::Recipient, spec)
        } else {
            Ok(true)
        }
    }

    /// Withdraws `amount` from the caller's DEX balance, transferring
    /// tokens back via [`TIP20Token`].
    ///
    /// # Errors
    /// - `InsufficientBalance` — DEX balance lower than withdrawal amount
    pub fn withdraw(&mut self, user: Address, token: Address, amount: u128) -> Result<()> {
        self.withdraw_with_spec(user, token, amount, self.storage.spec())
    }

    #[inline]
    pub(crate) fn withdraw_with_spec(
        &mut self,
        user: Address,
        token: Address,
        amount: u128,
        spec: TempoHardfork,
    ) -> Result<()> {
        let bal_slot = balance_slot(user, token);
        let current_balance = self.read_balance_at(bal_slot)?;
        if current_balance < amount {
            return Err(StablecoinDEXError::insufficient_balance().into());
        }
        self.sub_balance_at(bal_slot, amount)?;
        self.transfer_with_spec(token, user, amount, spec)?;

        Ok(())
    }

    /// Quotes the input required for exactly `amount_out` over a single book.
    ///
    /// On T12+ the quote walks the book order-by-order (via the same [`step_exact_out`]
    /// arithmetic the swap uses) so the quoted input equals what a swap would
    /// actually charge. The legacy per-tick quote rounds once per tick and can
    /// under-estimate the input across fragmented levels; it is kept for pre-T12
    /// historical determinism.
    fn quote_exact_out(
        &self,
        book_key: B256,
        book_slot: BookSlot,
        amount_out: u128,
        is_bid: bool,
        spec: TempoHardfork,
    ) -> Result<u128> {
        if spec.is_t12() {
            self.quote_per_order(
                book_key,
                book_slot,
                amount_out,
                is_bid,
                spec,
                step_exact_out,
            )
        } else {
            self.quote_exact_out_per_tick(book_slot, amount_out, is_bid, spec)
        }
    }

    /// Per-order quote that walks the book like swap execution but without
    /// mutating state, sharing the same `step` arithmetic so quoted amounts equal
    /// executed amounts.
    fn quote_per_order(
        &self,
        book_key: B256,
        book_slot: BookSlot,
        amount: u128,
        is_bid: bool,
        spec: TempoHardfork,
        step: impl Fn(u128, &Order, bool) -> Option<OrderStep>,
    ) -> Result<u128> {
        let (level, _) = self.get_best_price_level(book_slot, is_bid, spec)?;
        let order = OrderSlot::for_id(level.links.head).read_in_book(book_key, spec)?;
        let mut cached_bitmap_word = None;

        // Read-only walk: advance the cursor without settling, so the quote uses
        // the same per-order arithmetic and traversal as execution.
        walk_resting_orders_with(
            (),
            order,
            amount,
            is_bid,
            step,
            |(), order, fill| match fill {
                Fill::Partial(_) => Ok(None),
                Fill::Full => self
                    .next_order_after(
                        book_key,
                        book_slot,
                        &order,
                        is_bid,
                        &mut cached_bitmap_word,
                        spec,
                    )
                    .map(|opt| opt.map(|o| ((), o))),
            },
        )
    }

    /// Legacy pre-T12 exact-output quote. It walks by tick-level aggregate
    /// liquidity and rounds once per tick, so it is intentionally unused after T12
    /// where quotes must match order-by-order execution.
    fn quote_exact_out_per_tick(
        &self,
        book_slot: BookSlot,
        amount_out: u128,
        is_bid: bool,
        spec: TempoHardfork,
    ) -> Result<u128> {
        let mut remaining_out = amount_out;
        let mut amount_in = 0u128;
        let orderbook = book_slot.read_data()?;

        let mut current_tick = if is_bid {
            orderbook.best_bid_tick
        } else {
            orderbook.best_ask_tick
        };
        // Check for no liquidity: i16::MIN means no bids, i16::MAX means no asks
        if current_tick == i16::MIN || current_tick == i16::MAX {
            return Err(StablecoinDEXError::insufficient_liquidity().into());
        }

        while remaining_out > 0 {
            let level_slot = book_slot.tick_level_slot(current_tick, is_bid);
            let level = BookSlot::read_tick_level(level_slot, spec)?;

            // If no liquidity at this level, move to next tick
            if level.total_liquidity == 0 {
                let (next_tick, initialized) =
                    book_slot.next_initialized_tick(current_tick, is_bid, None)?;

                if !initialized {
                    return Err(StablecoinDEXError::insufficient_liquidity().into());
                }
                current_tick = next_tick;
                continue;
            }

            let (fill_amount, amount_in_tick) = if is_bid {
                // For bids: remaining_out is in quote, amount_in is in base
                // Round UP to ensure we collect enough base to cover exact output.
                // Note: this quote iterates per-tick, but execution iterates per-order.
                // If multiple orders exist at a tick, execution may charge slightly more
                // due to ceiling accumulation across order boundaries.
                let base_needed = quote_to_base(remaining_out, current_tick, RoundingDirection::Up)
                    .ok_or(TempoPrecompileError::under_overflow())?;
                let fill_amount = if base_needed > level.total_liquidity {
                    level.total_liquidity
                } else {
                    base_needed
                };
                (fill_amount, fill_amount)
            } else {
                // For asks: remaining_out is in base, amount_in is in quote
                // Taker pays quote, maker receives quote - round UP to favor maker
                let fill_amount = if remaining_out > level.total_liquidity {
                    level.total_liquidity
                } else {
                    remaining_out
                };
                let quote_needed = base_to_quote(fill_amount, current_tick, RoundingDirection::Up)
                    .ok_or(TempoPrecompileError::under_overflow())?;
                (fill_amount, quote_needed)
            };

            let amount_out_tick = if is_bid {
                // Round down amount_out_tick (user receives less quote).
                // Cap at remaining_out to avoid underflow from round-trip rounding:
                // when tick > 0, base_to_quote(quote_to_base(x, Up), Down) can exceed x by 1.
                base_to_quote(fill_amount, current_tick, RoundingDirection::Down)
                    .ok_or(TempoPrecompileError::under_overflow())?
                    .min(remaining_out)
            } else {
                fill_amount
            };

            remaining_out = remaining_out.saturating_sub(amount_out_tick);
            amount_in = amount_in
                .checked_add(amount_in_tick)
                .ok_or(TempoPrecompileError::under_overflow())?;

            // If we exhausted this level or filled our requirement, move to next tick
            if fill_amount == level.total_liquidity {
                let (next_tick, initialized) =
                    book_slot.next_initialized_tick(current_tick, is_bid, None)?;

                if !initialized && remaining_out > 0 {
                    return Err(StablecoinDEXError::insufficient_liquidity().into());
                }
                current_tick = next_tick;
            } else {
                break;
            }
        }

        Ok(amount_in)
    }

    /// Find the trade path between two tokens without heap allocations for typical paths.
    /// Returns book keys, precomputed book slots, and direction info for each hop.
    /// Also validates that all pairs exist and tokens are not paused.
    fn find_trade_path_fast(
        &self,
        token_in: Address,
        token_out: Address,
        spec: TempoHardfork,
    ) -> Result<TradeRoute> {
        // Cannot trade same token
        if token_in == token_out {
            return Err(StablecoinDEXError::identical_tokens().into());
        }

        // Validate that both tokens are TIP20 tokens
        if !token_in.is_tip20() || !token_out.is_tip20() {
            return Err(StablecoinDEXError::invalid_token().into());
        }

        // Check if direct or reverse pair exists
        let in_quote = tip20_quote_token_unchecked(token_in)?;
        let out_quote = tip20_quote_token_unchecked(token_out)?;

        if in_quote == token_out || out_quote == token_in {
            let hop = self.validate_hop(token_in, token_out, spec)?;
            return Ok(TradeRoute::single(hop));
        }

        // Multi-hop: Find LCA and build path without heap allocation
        let path_in = self.find_path_to_root_fast(token_in)?;
        let path_out = self.find_path_to_root_fast(token_out)?;

        let in_slice = path_in.as_slice();
        let out_slice = path_out.as_slice();

        // Find the lowest common ancestor (LCA): scan path_out directly for short paths,
        // otherwise build a HashSet from path_out for O(1) lookups, then iterate path_in
        let (lca_in_idx, lca_out_idx) = if out_slice.len() <= 16 {
            let mut found = None;
            for (i, &token_a) in in_slice.iter().enumerate() {
                if let Some(j) = out_slice.iter().position(|&t| t == token_a) {
                    found = Some((i, j));
                    break;
                }
            }
            found.ok_or_else(StablecoinDEXError::pair_does_not_exist)?
        } else {
            let path_out_set: AddressSet = out_slice.iter().copied().collect();
            let mut found = None;
            for (i, token_a) in in_slice.iter().enumerate() {
                if path_out_set.contains(token_a) {
                    let j = out_slice
                        .iter()
                        .position(|t| t == token_a)
                        .expect("lca present in path_out");
                    found = Some((i, j));
                    break;
                }
            }
            found.ok_or_else(StablecoinDEXError::pair_does_not_exist)?
        };

        // Build the trade path: token_in -> ... -> LCA -> ... -> token_out
        let mut trade_path = SmallAddrBuf::new();
        // Add path from token_in up to and including LCA
        for &token in &in_slice[..=lca_in_idx] {
            trade_path.push(token);
        }
        // Add path from LCA down to token_out (excluding LCA itself), reversed to get path from
        // LCA to token_out
        for &token in out_slice[..lca_out_idx].iter().rev() {
            trade_path.push(token);
        }

        self.validate_and_build_route(trade_path.as_slice(), spec)
    }

    #[inline]
    fn validate_hop(
        &self,
        token_in: Address,
        token_out: Address,
        spec: TempoHardfork,
    ) -> Result<RouteHop> {
        if !token_in.is_tip20() {
            return Err(TIP20Error::invalid_token().into());
        }

        // Ensure that the token is not paused (spec: T3+)
        // Necessary because TIP20 transfer checks don't cover internal DEX balance updates
        if spec.is_t3() {
            tip20_check_not_paused_unchecked(token_in)?;
        }

        let (base, quote) = if tip20_quote_token_unchecked(token_in)? == token_out {
            (token_in, token_out)
        } else if tip20_quote_token(token_out)? == token_in {
            (token_out, token_in)
        } else {
            return Err(StablecoinDEXError::pair_does_not_exist().into());
        };

        let book_key = compute_book_key(base, quote);
        let book_slot = BookSlot::for_key(book_key);
        let orderbook = book_slot.read_data()?;

        if orderbook.base.is_zero() {
            return Err(StablecoinDEXError::pair_does_not_exist().into());
        }

        Ok(RouteHop {
            book_key,
            book_slot,
            is_base_for_quote: token_in == base,
        })
    }

    /// Validates that all pairs in the path exist and returns book keys with direction info.
    ///
    /// Multi-hop intermediate amounts are transitory: every route token is checked for pause state,
    /// but TIP-403 transfer policy is only enforced for the taker's initial input transfer and final
    /// output receipt, not for intermediate route tokens.
    ///
    /// # Errors
    /// - `InvalidToken` — a token address does not have a valid TIP-20 prefix
    /// - `PairDoesNotExist` — no orderbook exists for a hop in the route
    /// - `Paused` — a token in the route is paused (T3+)
    fn validate_and_build_route(
        &self,
        path: &[Address],
        spec: TempoHardfork,
    ) -> Result<TradeRoute> {
        let mut route = TradeRoute::new();

        for [token_in, token_out] in path.array_windows::<2>().copied() {
            route.push(self.validate_hop(token_in, token_out, spec)?);
        }

        Ok(route)
    }

    /// Find the path from a token to the root (pathUSD)
    /// Returns the addresses starting with the token and ending with pathUSD
    fn find_path_to_root_fast(&self, mut token: Address) -> Result<SmallAddrBuf> {
        let mut path = SmallAddrBuf::with_first(token);

        while token != PATH_USD_ADDRESS {
            token = tip20_quote_token(token)?;
            path.push(token);
        }

        Ok(path)
    }

    /// Quotes the output for `amount_in` over a single book.
    ///
    /// On T12+ the quote walks the book order-by-order (via the same [`step_exact_in`]
    /// arithmetic the swap uses) so the quoted output equals what a swap would
    /// actually execute. The legacy per-tick quote aggregates `total_liquidity` and
    /// rounds once per tick, which over-estimates the output because summing
    /// per-order floors is `<=` the floor of the sum; it is kept for pre-T12
    /// historical determinism.
    fn quote_exact_in_fast(
        &self,
        book_key: B256,
        book_slot: BookSlot,
        amount_in: u128,
        is_bid: bool,
        spec: TempoHardfork,
    ) -> Result<u128> {
        if spec.is_t12() {
            self.quote_per_order(book_key, book_slot, amount_in, is_bid, spec, step_exact_in)
        } else {
            self.quote_exact_in_per_tick(book_slot, amount_in, is_bid, spec)
        }
    }

    /// Legacy pre-T12 exact-input quote. It walks by tick-level aggregate
    /// liquidity and rounds once per tick, so it is intentionally unused after T12
    /// where quotes must match order-by-order execution.
    fn quote_exact_in_per_tick(
        &self,
        book_slot: BookSlot,
        amount_in: u128,
        is_bid: bool,
        spec: TempoHardfork,
    ) -> Result<u128> {
        let mut remaining_in = amount_in;
        let mut amount_out = 0u128;
        let orderbook = book_slot.read_data()?;

        let mut current_tick = if is_bid {
            orderbook.best_bid_tick
        } else {
            orderbook.best_ask_tick
        };

        // Check for no liquidity: i16::MIN means no bids, i16::MAX means no asks
        if current_tick == i16::MIN || current_tick == i16::MAX {
            return Err(StablecoinDEXError::insufficient_liquidity().into());
        }

        while remaining_in > 0 {
            let level_slot = book_slot.tick_level_slot(current_tick, is_bid);
            let level = BookSlot::read_tick_level(level_slot, spec)?;

            // If no liquidity at this level, move to next tick
            if level.total_liquidity == 0 {
                let (next_tick, initialized) =
                    book_slot.next_initialized_tick(current_tick, is_bid, None)?;

                if !initialized {
                    return Err(StablecoinDEXError::insufficient_liquidity().into());
                }
                current_tick = next_tick;
                continue;
            }

            // Compute (fill_amount, amount_out_tick, amount_consumed) for this tick
            let (fill_amount, amount_out_tick, amount_consumed) = if is_bid {
                // For bids: remaining_in is base, amount_out is quote
                let fill = remaining_in.min(level.total_liquidity);
                // Round down quote_out (user receives less quote)
                let quote_out = base_to_quote(fill, current_tick, RoundingDirection::Down)
                    .ok_or(TempoPrecompileError::under_overflow())?;
                (fill, quote_out, fill)
            } else {
                // For asks: remaining_in is quote, amount_out is base
                // Taker pays quote, maker receives quote - round UP (zero-sum with maker)
                let base_to_get =
                    quote_to_base(remaining_in, current_tick, RoundingDirection::Down)
                        .ok_or(TempoPrecompileError::under_overflow())?;
                let fill = base_to_get.min(level.total_liquidity);
                let quote_consumed = base_to_quote(fill, current_tick, RoundingDirection::Up)
                    .ok_or(TempoPrecompileError::under_overflow())?;
                (fill, fill, quote_consumed)
            };

            remaining_in = remaining_in
                .checked_sub(amount_consumed)
                .ok_or(TempoPrecompileError::under_overflow())?;
            amount_out = amount_out
                .checked_add(amount_out_tick)
                .ok_or(TempoPrecompileError::under_overflow())?;

            // If we exhausted this level, move to next tick
            if fill_amount == level.total_liquidity {
                let (next_tick, initialized) =
                    book_slot.next_initialized_tick(current_tick, is_bid, None)?;

                if !initialized && remaining_in > 0 {
                    return Err(StablecoinDEXError::insufficient_liquidity().into());
                }
                current_tick = next_tick;
            } else {
                break;
            }
        }

        Ok(amount_out)
    }
}

/// Checks whether `address` is authorized under the transfer policy of `token` for the given
/// `role`. Returns `false` instead of erroring when the policy lookup fails.
fn is_authorized_for_token(
    token: Address,
    address: Address,
    role: AuthRole,
    spec: TempoHardfork,
) -> Result<bool> {
    if !token.is_tip20() {
        return Err(TIP20Error::invalid_token().into());
    }
    let policy_id = tip20_transfer_policy_id_unchecked(token, spec)?;
    if is_always_authorized(address, spec) {
        return Ok(true);
    }
    match policy_id {
        ALLOW_ALL_POLICY_ID => Ok(true),
        REJECT_ALL_POLICY_ID => Ok(false),
        _ => {
            let registry = TIP403Registry::new();
            match registry.is_authorized_as(policy_id, address, role) {
                Ok(authorized) => Ok(authorized),
                Err(e) if is_policy_lookup_error(&e) => Ok(false),
                Err(e) => Err(e),
            }
        }
    }
}

#[cfg(test)]
impl StablecoinDEX {
    /// Subtract from user's balance.
    fn sub_balance(&mut self, user: Address, token: Address, amount: u128) -> Result<()> {
        self.sub_balance_at(balance_slot(user, token), amount)
    }

    /// Find the path from a token to the root (pathUSD)
    /// Returns a vector of addresses starting with the token and ending with pathUSD
    fn find_path_to_root(&self, token: Address) -> Result<Vec<Address>> {
        Ok(self.find_path_to_root_fast(token)?.as_slice().to_vec())
    }

    /// Find the trade path between two tokens
    /// Returns a vector of (book_key, base_for_quote) tuples for each hop
    fn find_trade_path(&self, token_in: Address, token_out: Address) -> Result<Vec<(B256, bool)>> {
        Ok(self
            .find_trade_path_fast(token_in, token_out, self.storage.spec())?
            .as_slice()
            .iter()
            .map(|h| (h.book_key, h.is_base_for_quote))
            .collect())
    }

    fn quote_exact_in(&self, book_key: B256, amount_in: u128, is_bid: bool) -> Result<u128> {
        self.quote_exact_in_fast(
            book_key,
            BookSlot::for_key(book_key),
            amount_in,
            is_bid,
            self.storage.spec(),
        )
    }
}

#[cfg(test)]
mod tests {
    use alloy::{
        primitives::{FixedBytes, IntoLogData},
        sol_types::{SolEvent, SolInterface},
    };
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::TIP20Error;

    use crate::{
        error::TempoPrecompileError,
        storage::{ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{DexSetup, TIP20Setup, TIP403Setup},
        tip20::PAUSE_ROLE,
        tip403_registry::{ITIP403Registry, TIP403Registry},
    };
    use tempo_primitives::test_utils::{actors, actors_vec};

    use super::*;
    use crate::{STABLECOIN_DEX_ADDRESS, test_util::with_storage};
    use proptest::prelude::*;
    use test_case::test_case;

    #[test]
    fn test_t8_book_index_state_is_one_based() -> eyre::Result<()> {
        with_storage(TempoHardfork::T8, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin] = actors();
            let (base, quote) = DexSetup::new(admin).apply()?;
            let book_key = compute_book_key(base, quote);

            assert_eq!(exchange.book_key_index(book_key)?, Some(0));
            assert_eq!(exchange.book_key_for_index(0)?, book_key);

            exchange.set_book_index(0)?;
            assert_eq!(exchange.book_key_index(book_key)?, Some(0));

            Ok(())
        })
    }

    #[test]
    fn test_get_price_level_across_fork() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T11);
        let [maker, admin] = actors();
        let tick = 10;
        let amount = MIN_ORDER_AMOUNT;

        let (base, quote, book_key, first_order) = StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;
            let (base, quote) = DexSetup::new(admin).trader(maker, amount * 4).apply()?;
            let book_key = compute_book_key(base, quote);
            let first_order = exchange.place(maker, base, amount, true, tick)?;
            exchange.place(maker, base, amount, true, tick)?;

            let stored = exchange.books[book_key]
                .tick_level_handler(tick, true)
                .read()?;
            assert_eq!(stored.total_liquidity, amount * 2);
            assert_eq!(
                exchange.get_price_level(base, tick, true)?.total_liquidity,
                amount * 2,
                "pre-T12 must return the maintained aggregate"
            );

            Ok::<_, eyre::Report>((base, quote, book_key, first_order))
        })?;

        let mut storage = storage.with_spec(TempoHardfork::T12);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::new();

            assert_eq!(
                exchange.get_price_level(base, tick, true)?.total_liquidity,
                amount * 2,
                "T12 must derive the same liquidity at the fork boundary"
            );

            exchange.cancel(maker, first_order)?;

            let stored = Handler::<TickLevel>::read(
                exchange.books[book_key].tick_level_handler(tick, true),
            )?;
            assert_eq!(
                stored.total_liquidity,
                amount * 2,
                "T12 must leave the legacy aggregate stale"
            );
            assert_eq!(
                exchange.get_price_level(base, tick, true)?.total_liquidity,
                amount,
                "T12 must derive liquidity from the remaining order"
            );

            exchange.place(maker, base, amount * 2, true, tick)?;
            let stored = Handler::<TickLevel>::read(
                exchange.books[book_key].tick_level_handler(tick, true),
            )?;
            assert_eq!(
                stored.total_liquidity,
                amount * 2,
                "T12 placement must not write the legacy aggregate"
            );
            assert_eq!(
                exchange.get_price_level(base, tick, true)?.total_liquidity,
                amount * 3
            );

            exchange.swap_exact_amount_in(maker, base, quote, amount * 3, 0)?;
            let stored = Handler::<TickLevel>::read(
                exchange.books[book_key].tick_level_handler(tick, true),
            )?;
            assert_eq!(stored.links.head, 0);
            assert_eq!(stored.links.tail, 0);
            assert_eq!(
                stored.total_liquidity,
                amount * 2,
                "T12 tick exhaustion must not clear the legacy aggregate"
            );
            assert_eq!(
                exchange.get_price_level(base, tick, true)?.total_liquidity,
                0
            );

            let [maker_1, maker_2] = actors();
            let overflow_amount = u128::MAX / 2 + 1;
            let escrow = base_to_quote(overflow_amount, MIN_TICK, RoundingDirection::Up).unwrap();
            let mut quote_token = TIP20Token::from_address(quote)?;
            for maker in [maker_1, maker_2] {
                quote_token.mint(
                    admin,
                    ITIP20::mintCall {
                        to: maker,
                        amount: U256::from(escrow),
                    },
                )?;
                quote_token.approve(
                    maker,
                    ITIP20::approveCall {
                        spender: exchange.address,
                        amount: U256::MAX,
                    },
                )?;
            }
            let head = exchange.place(maker_1, base, overflow_amount, true, MIN_TICK)?;
            let tail = exchange.place(maker_2, base, overflow_amount, true, MIN_TICK)?;

            let links_before = exchange.books[book_key]
                .tick_level_handler(MIN_TICK, true)
                .read()?
                .links;
            assert_eq!(links_before.head, head);
            assert_eq!(links_before.tail, tail);
            assert_eq!(
                exchange.get_price_level(base, MIN_TICK, true),
                Err(TempoPrecompileError::under_overflow())
            );
            assert_eq!(
                exchange.books[book_key]
                    .tick_level_handler(MIN_TICK, true)
                    .read()?
                    .links,
                links_before
            );

            Ok::<_, eyre::Report>(())
        })
    }

    #[test]
    fn test_t8_book_index_rejects_uninitialized_book_key() -> eyre::Result<()> {
        with_storage(TempoHardfork::T8, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let book_key = B256::random();
            exchange.book_keys.push(book_key)?;

            assert_eq!(
                exchange.book_key_index(book_key),
                Err(StablecoinDEXError::pair_does_not_exist().into())
            );
            assert_eq!(
                exchange.set_book_index(0),
                Err(StablecoinDEXError::pair_does_not_exist().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_tick_to_price() {
        let test_ticks = [-2000i16, -1000, -100, -1, 0, 1, 100, 1000, 2000];
        for tick in test_ticks {
            let price = orderbook::tick_to_price(tick);
            let expected_price = (orderbook::PRICE_SCALE as i32 + i32::from(tick)) as u32;
            assert_eq!(price, expected_price);
        }
    }

    #[test]
    fn test_price_to_tick() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let exchange = StablecoinDEX::new();

            // Valid prices should succeed
            assert_eq!(exchange.price_to_tick(orderbook::PRICE_SCALE)?, 0);
            assert_eq!(exchange.price_to_tick(orderbook::MIN_PRICE)?, MIN_TICK);
            assert_eq!(exchange.price_to_tick(orderbook::MAX_PRICE)?, MAX_TICK);

            // Out of bounds prices should fail
            assert!(matches!(
                exchange.price_to_tick(orderbook::MIN_PRICE - 1),
                Err(TempoPrecompileError::StablecoinDEX(
                    StablecoinDEXError::TickOutOfBounds(_)
                ))
            ));

            assert!(matches!(
                exchange.price_to_tick(orderbook::MAX_PRICE + 1),
                Err(TempoPrecompileError::StablecoinDEX(
                    StablecoinDEXError::TickOutOfBounds(_)
                ))
            ));

            Ok(())
        })
    }

    // (floor, ceil) with price = PRICE_SCALE + tick
    #[test_case(100, 1 => (100, 101))] // 100.001
    #[test_case(999, 5 => (999, 1000))] // 999.04995
    #[test_case(100_000, 0 => (100_000, 100_000))] // exact division stays exact
    fn test_calculate_quote_amount_rounding(amount: u128, tick: i16) -> (u128, u128) {
        (
            base_to_quote(amount, tick, RoundingDirection::Down).unwrap(),
            base_to_quote(amount, tick, RoundingDirection::Up).unwrap(),
        )
    }

    #[test]
    fn test_settlement_rounding_favors_protocol() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();

            // Use an amount above MIN_ORDER_AMOUNT that causes rounding
            let base_amount = 100_000_003u128;
            let tick = 100i16;

            let price = u128::from(orderbook::tick_to_price(tick));
            let expected_quote_floor = (base_amount * price) / u128::from(orderbook::PRICE_SCALE);
            let expected_quote_ceil =
                (base_amount * price).div_ceil(u128::from(orderbook::PRICE_SCALE));

            let max_escrow = expected_quote_ceil * 2;

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, base_amount * 2)
                .trader(bob, max_escrow)
                .apply()?;

            exchange.place(alice, base_token, base_amount, false, tick)?;

            assert_eq!(exchange.balance_of(alice, quote_token)?, 0);

            exchange.swap_exact_amount_in(bob, quote_token, base_token, expected_quote_ceil, 0)?;

            let alice_quote_after = exchange.balance_of(alice, quote_token)?;

            // Ask order maker receives quote - round UP to favor maker
            assert_eq!(
                alice_quote_after, expected_quote_ceil,
                "Ask order maker should receive quote rounded UP. Got {alice_quote_after}, expected ceil {expected_quote_ceil}"
            );

            assert!(
                expected_quote_ceil > expected_quote_floor,
                "Test setup error: should have a non-zero remainder"
            );

            Ok(())
        })
    }

    #[test]
    fn test_cancellation_refund_equals_escrow_for_bid_orders() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();

            // Use an amount above MIN_ORDER_AMOUNT that causes rounding (not evenly divisible)
            let base_amount = 100_000_003u128;
            let tick = 100i16;

            let price = u128::from(orderbook::tick_to_price(tick));
            let escrow_ceil = (base_amount * price).div_ceil(u128::from(orderbook::PRICE_SCALE));

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, escrow_ceil).apply()?;

            let order_id = exchange.place(alice, base_token, base_amount, true, tick)?;

            // Verify escrow was taken
            assert_eq!(
                exchange.balance_of(alice, quote_token)?,
                0,
                "All quote tokens should be escrowed"
            );

            exchange.cancel(alice, order_id)?;

            let alice_refund = exchange.balance_of(alice, quote_token)?;

            // The refund should equal the escrow amount - user should not lose tokens
            // when placing and immediately canceling an order
            assert_eq!(
                alice_refund, escrow_ceil,
                "Cancellation refund must equal escrow amount. User escrowed {escrow_ceil} but got back {alice_refund}"
            );

            Ok(())
        })
    }

    #[test]
    fn test_dex_storage_credits_cancel_then_reuse_t7() -> eyre::Result<()> {
        with_storage(TempoHardfork::T7, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 0i16;

            let (base_token, _quote_token) = DexSetup::new(admin).trader(alice, amount).apply()?;

            let order_id = exchange.place(alice, base_token, amount, true, tick)?;
            assert_eq!(exchange.storage_credits(alice)?, 0);

            exchange.cancel(alice, order_id)?;
            let alice_credits = exchange.storage_credits(alice)?;
            let alice_order_slots = <Order as crate::storage::StorableType>::SLOTS as u64;
            assert!(alice_credits > 0 && alice_credits <= alice_order_slots);

            exchange.place(alice, base_token, amount, true, tick)?;
            assert_eq!(exchange.storage_credits(alice)?, 0);

            Ok(())
        })
    }

    #[test]
    fn test_dex_storage_credits_non_tail_cancel_credits_order_maker_t7() -> eyre::Result<()> {
        with_storage(TempoHardfork::T7, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 0i16;

            let (base_token, _) = DexSetup::new(admin)
                .trader(alice, amount)
                .trader(bob, amount)
                .apply()?;

            let alice_order_id = exchange.place(alice, base_token, amount, true, tick)?;
            let bob_order_id = exchange.place(bob, base_token, amount, true, tick)?;

            assert_eq!(exchange.orders[alice_order_id].read()?.next(), bob_order_id);

            exchange.cancel(alice, alice_order_id)?;

            let alice_credits = exchange.storage_credits(alice)?;
            let alice_order_slots = <Order as crate::storage::StorableType>::SLOTS as u64;
            assert!(alice_credits > 0 && alice_credits <= alice_order_slots);
            assert_eq!(exchange.storage_credits(bob)?, 0);

            Ok(())
        })
    }

    #[test]
    fn test_dex_storage_credits_non_tail_fill_credits_order_maker_t7() -> eyre::Result<()> {
        with_storage(TempoHardfork::T7, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, taker, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 0i16;

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, amount)
                .trader(bob, amount)
                .trader(taker, amount)
                .apply()?;

            let alice_order_id = exchange.place(alice, base_token, amount, false, tick)?;
            let bob_order_id = exchange.place(bob, base_token, amount, false, tick)?;

            assert_eq!(exchange.orders[alice_order_id].read()?.next(), bob_order_id);

            exchange.swap_exact_amount_in(taker, quote_token, base_token, amount, 0)?;

            let alice_credits = exchange.storage_credits(alice)?;
            let alice_order_slots = <Order as crate::storage::StorableType>::SLOTS as u64;
            assert!(alice_credits > 0 && alice_credits <= alice_order_slots);
            assert_eq!(exchange.storage_credits(bob)?, 0);

            Ok(())
        })
    }

    #[test]
    fn test_dex_storage_credits_tail_cancel_credits_predecessor_next_t7() -> eyre::Result<()> {
        with_storage(TempoHardfork::T7, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 0i16;

            let (base_token, _) = DexSetup::new(admin)
                .trader(alice, amount)
                .trader(bob, amount)
                .apply()?;

            let alice_order_id = exchange.place(alice, base_token, amount, true, tick)?;
            let bob_order_id = exchange.place(bob, base_token, amount, true, tick)?;

            assert_eq!(
                exchange.orders[alice_order_id].next()?.read()?,
                bob_order_id
            );
            assert_eq!(exchange.storage_credits(alice)?, 0);

            exchange.cancel(bob, bob_order_id)?;

            assert_eq!(exchange.orders[alice_order_id].next()?.read()?, 0);
            assert_eq!(exchange.storage_credits(alice)?, 1);

            Ok(())
        })
    }

    #[test]
    fn test_place_below_minimum_amount() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let below_minimum = MIN_ORDER_AMOUNT - 1;
            let tick = 100i16;

            let price = orderbook::tick_to_price(tick);
            let escrow_amount =
                (below_minimum * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            let (base_token, _quote_token) =
                DexSetup::new(admin).trader(alice, escrow_amount).apply()?;

            let expected = Err(StablecoinDEXError::below_minimum_order_size(below_minimum).into());
            assert_eq!(
                exchange.place(alice, base_token, below_minimum, true, tick),
                expected
            );
            assert_eq!(
                exchange.place_flip(alice, base_token, below_minimum, true, tick, 200, false),
                expected
            );

            Ok(())
        })
    }

    #[test_case(true, 100, None)]
    #[test_case(false, 50, None)]
    #[test_case(true, 100, Some(200))]
    fn test_place_order_rests_in_book(
        is_bid: bool,
        tick: i16,
        flip_tick: Option<i16>,
    ) -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let escrow = if is_bid {
                (MIN_ORDER_AMOUNT * u128::from(orderbook::tick_to_price(tick)))
                    / u128::from(orderbook::PRICE_SCALE)
            } else {
                MIN_ORDER_AMOUNT
            };

            let (base_token, quote_token) = DexSetup::new(admin).trader(alice, escrow).apply()?;

            let order_id = match flip_tick {
                Some(flip_tick) => exchange.place_flip(
                    alice,
                    base_token,
                    MIN_ORDER_AMOUNT,
                    is_bid,
                    tick,
                    flip_tick,
                    false,
                )?,
                None => exchange.place(alice, base_token, MIN_ORDER_AMOUNT, is_bid, tick)?,
            };

            assert_eq!(order_id, 1);
            assert_eq!(exchange.next_order_id()?, 2);

            // Verify the order was stored correctly
            let stored_order = exchange.orders[order_id].read()?;
            assert_eq!(stored_order.maker(), alice);
            assert_eq!(stored_order.amount(), MIN_ORDER_AMOUNT);
            assert_eq!(stored_order.remaining(), MIN_ORDER_AMOUNT);
            assert_eq!(stored_order.tick(), tick);
            assert_eq!(stored_order.is_bid(), is_bid);
            assert_eq!(stored_order.is_flip(), flip_tick.is_some());
            if let Some(flip_tick) = flip_tick {
                assert_eq!(stored_order.flip_tick(), flip_tick);
            }

            // Verify the order is immediately active in the orderbook
            let book_key = compute_book_key(base_token, quote_token);
            let level = exchange.books[book_key]
                .tick_level_handler(tick, is_bid)
                .read()?;
            assert_eq!(level.links.head, order_id);
            assert_eq!(level.links.tail, order_id);
            assert_eq!(level.total_liquidity, MIN_ORDER_AMOUNT);
            let book = exchange.books[book_key].read()?;
            let best_tick = if is_bid {
                book.best_bid_tick
            } else {
                book.best_ask_tick
            };
            assert_eq!(best_tick, tick);

            // Verify all of alice's escrow moved to the exchange
            let escrow_token =
                TIP20Token::from_address(if is_bid { quote_token } else { base_token })?;
            assert_eq!(
                escrow_token.balance_of(ITIP20::balanceOfCall { account: alice })?,
                U256::ZERO
            );
            assert_eq!(
                escrow_token.balance_of(ITIP20::balanceOfCall {
                    account: exchange.address
                })?,
                U256::from(escrow)
            );

            Ok(())
        })
    }

    /// TIP-1030 (T5): pins down the "locked book" implication called out in
    /// the spec. Same-tick flip orders can produce `best_bid_tick ==
    /// best_ask_tick`. When a same-tick flip bid fills while another resting
    /// bid remains at the same tick, the post-fill flip places a new ask at
    /// that tick; the bid level survives (head advances to the next bid). The
    /// resulting locked book is well-formed: the original flip is gone, the
    /// other bid remains, the new ask is owned by the same maker at the same
    /// tick with `flip_tick == tick`, and a follow-up swap on either side
    /// consumes only the intended level (it does not reach across into the
    /// resting bid on the opposite side). The follow-up swap also exercises
    /// the backrunning case the spec flags under MEV implications.
    #[test]
    fn test_flip_same_tick_locked_book_t5() -> eyre::Result<()> {
        with_storage(TempoHardfork::T5, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 100i16;

            let price = orderbook::tick_to_price(tick);
            let expected_escrow = (amount * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            // Alice escrows two bids' worth of quote; Bob holds enough base
            // and quote to drive two opposite-direction swaps. Mint externally
            // so that decrement_balance_or_transfer_from actually moves tokens
            // into the exchange (so the exchange has the inventory it needs to
            // pay out the second swap).
            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, expected_escrow * 4)
                .trader(bob, expected_escrow * 4)
                .apply()?;

            // Place same-tick flip bid FIRST so it sits at the head of the bid
            // level and is the order consumed by the next swap-sell.
            let flip_id =
                exchange.place_flip(alice, base_token, amount, true, tick, tick, false)?;

            // Place a regular bid at the same tick. It will remain after the
            // flip is consumed, keeping `best_bid_tick == tick`.
            let resting_bid_id = exchange.place(alice, base_token, amount, true, tick)?;

            // Bob sells exactly `amount` base, which fully consumes only the
            // flip bid (FIFO) and triggers the post-fill flip into an ask at
            // the same tick.
            exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0)?;

            // TIP-1056: regular bid remains untouched; the flip order keeps
            // its orderId and is rewritten in place as the new ask.
            let resting = exchange.orders[resting_bid_id].read()?;
            assert_eq!(resting.maker(), alice);
            assert_eq!(resting.remaining(), amount);
            assert!(resting.is_bid());

            // The post-fill flip rewrote the same orderId in place as an ask
            // at the same tick with `flip_tick == tick`. `next_order_id` did
            // not advance (no new allocation).
            let new_ask_id = flip_id;
            assert_eq!(exchange.next_order_id()?, resting_bid_id + 1);
            let new_ask = exchange.orders[new_ask_id].read()?;
            assert_eq!(new_ask.maker(), alice);
            assert!(new_ask.is_ask());
            assert!(new_ask.is_flip());
            assert_eq!(new_ask.tick(), tick);
            assert_eq!(new_ask.flip_tick(), tick);
            assert_eq!(new_ask.remaining(), amount);

            // Book invariants: bid level advanced to the resting bid; ask level
            // contains exactly the new flip ask; both bests point at `tick`.
            let book_key = compute_book_key(base_token, quote_token);
            let bid_level = exchange.books[book_key]
                .tick_level_handler(tick, true)
                .read()?;
            assert_eq!(bid_level.links.head, resting_bid_id);
            assert_eq!(bid_level.links.tail, resting_bid_id);
            assert_eq!(bid_level.total_liquidity, amount);

            let ask_level = exchange.books[book_key]
                .tick_level_handler(tick, false)
                .read()?;
            assert_eq!(ask_level.links.head, new_ask_id);
            assert_eq!(ask_level.links.tail, new_ask_id);
            assert_eq!(ask_level.total_liquidity, amount);

            let book = exchange.books[book_key].read()?;
            // TIP-1030 "locked book": best bid and best ask both at `tick`.
            assert_eq!(book.best_bid_tick, tick, "best bid should remain at tick");
            assert_eq!(book.best_ask_tick, tick, "best ask can't equal best bid");

            // Follow-up swap-buy at the locked tick consumes only the new ask
            // (not the resting bid on the other side) and the ask flips back
            // into a bid at the same tick. This is the backrunning shape the
            // TIP-1030 MEV implications section calls out.
            let quote_in =
                base_to_quote(amount, tick, RoundingDirection::Up).expect("quote_in should fit");
            exchange.swap_exact_amount_in(bob, quote_token, base_token, quote_in, 0)?;

            // Resting bid still untouched.
            let resting_after = exchange.orders[resting_bid_id].read()?;
            assert_eq!(resting_after.maker(), alice);
            assert_eq!(resting_after.remaining(), amount);

            // TIP-1056: the post-fill flip from the ask reuses the same
            // orderId and is rewritten in place as a bid at the same tick.
            // `next_order_id` is still unchanged.
            let flipped_back_id = new_ask_id;
            assert_eq!(exchange.next_order_id()?, resting_bid_id + 1);
            let flipped_back = exchange.orders[flipped_back_id].read()?;
            assert_eq!(flipped_back.maker(), alice);
            assert!(flipped_back.is_bid());
            assert!(flipped_back.is_flip());
            assert_eq!(flipped_back.tick(), tick);
            assert_eq!(flipped_back.flip_tick(), tick);

            // Ask level is empty (best_ask_tick reset), bid level holds both
            // the resting bid and the freshly flipped-back bid.
            let book_after = exchange.books[book_key].read()?;
            assert_eq!(book_after.best_bid_tick, tick);
            assert_eq!(book_after.best_ask_tick, i16::MAX);

            let bid_level_after = exchange.books[book_key]
                .tick_level_handler(tick, true)
                .read()?;
            assert_eq!(bid_level_after.links.head, resting_bid_id);
            assert_eq!(bid_level_after.links.tail, flipped_back_id);
            assert_eq!(bid_level_after.total_liquidity, amount * 2);

            Ok(())
        })
    }

    #[test]
    fn test_withdraw() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let tick = 100i16;
            let price = orderbook::tick_to_price(tick);
            let expected_escrow =
                (MIN_ORDER_AMOUNT * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            // Setup tokens
            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, expected_escrow)
                .apply()?;

            // Place the bid order and cancel
            let order_id = exchange.place(alice, base_token, MIN_ORDER_AMOUNT, true, tick)?;

            exchange.cancel(alice, order_id)?;

            assert_eq!(exchange.balance_of(alice, quote_token)?, expected_escrow);

            // Get balances before withdrawal
            exchange.withdraw(alice, quote_token, expected_escrow)?;
            assert_eq!(exchange.balance_of(alice, quote_token)?, 0);

            // Verify wallet balances changed correctly
            let quote_tip20 = TIP20Token::from_address(quote_token)?;
            assert_eq!(
                quote_tip20.balance_of(ITIP20::balanceOfCall { account: alice })?,
                expected_escrow
            );
            assert_eq!(
                quote_tip20.balance_of(ITIP20::balanceOfCall {
                    account: exchange.address
                })?,
                0
            );

            Ok(())
        })
    }

    #[test]
    fn test_withdraw_insufficient_balance() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();

            let (_base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, MIN_ORDER_AMOUNT)
                .without_pair()
                .apply()?;

            // Alice has 0 balance on the exchange
            assert_eq!(exchange.balance_of(alice, quote_token)?, 0);

            // Try to withdraw more than balance
            assert_eq!(
                exchange.withdraw(alice, quote_token, 100u128),
                Err(StablecoinDEXError::insufficient_balance().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_quote_swap_exact_amount_out() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let amount_out = 500_000u128;
            let tick = 10;

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 200_000_000).apply()?;

            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, false, tick)?;

            let amount_in =
                exchange.quote_swap_exact_amount_out(quote_token, base_token, amount_out)?;

            let price = orderbook::tick_to_price(tick);
            assert_eq!(
                amount_in,
                (amount_out * u128::from(price)) / u128::from(orderbook::PRICE_SCALE)
            );

            Ok(())
        })
    }

    #[test]
    fn test_quote_swap_exact_amount_in() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let amount_in = 500_000u128;
            let tick = 10;

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 200_000_000).apply()?;

            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, true, tick)?;

            let amount_out =
                exchange.quote_swap_exact_amount_in(base_token, quote_token, amount_in)?;

            // Calculate expected amount_out based on tick price
            let price = orderbook::tick_to_price(tick);
            assert_eq!(
                amount_out,
                (amount_in * u128::from(price)) / u128::from(orderbook::PRICE_SCALE)
            );

            Ok(())
        })
    }

    #[test]
    fn test_quote_swap_exact_amount_out_base_for_quote() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let amount_out = 500_000u128;
            let tick = 0;

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 200_000_000).apply()?;

            // Alice places a bid: willing to BUY base using quote
            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, true, tick)?;

            // Quote: sell base to get quote
            // Should match against Alice's bid (buyer of base)
            let amount_in =
                exchange.quote_swap_exact_amount_out(base_token, quote_token, amount_out)?;

            let price = orderbook::tick_to_price(tick);
            // Expected: ceil(amount_out * PRICE_SCALE / price)
            let expected_amount_in =
                (amount_out * u128::from(orderbook::PRICE_SCALE)).div_ceil(u128::from(price));
            assert_eq!(amount_in, expected_amount_in);

            Ok(())
        })
    }

    #[test]
    fn test_quote_exact_out_bid_positive_tick_no_underflow() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 200_000_000).apply()?;

            let tick = 10;
            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, true, tick)?;

            for amount_out in [100_001u128, 100_003, 100_007, 100_009, 100_011] {
                let amount_in = exchange
                    .quote_swap_exact_amount_out(base_token, quote_token, amount_out)
                    .unwrap_or_else(|_| {
                        panic!("quote_exact_out should not underflow for amount_out={amount_out}")
                    });

                let expected =
                    orderbook::quote_to_base(amount_out, tick, RoundingDirection::Up).unwrap();
                assert_eq!(
                    amount_in, expected,
                    "amount_in should equal quote_to_base(amount_out, tick, Up) for amount_out={amount_out}"
                );
            }

            Ok(())
        })
    }

    #[test]
    fn test_swap_exact_amount_out() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let amount_out = 500_000u128;
            let tick = 10;

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 200_000_000).apply()?;

            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, false, tick)?;

            exchange.set_balance(bob, quote_token, 200_000_000u128)?;

            let price = orderbook::tick_to_price(tick);
            let max_amount_in =
                (amount_out * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            let amount_in = exchange.swap_exact_amount_out(
                bob,
                quote_token,
                base_token,
                amount_out,
                max_amount_in,
            )?;

            let base_tip20 = TIP20Token::from_address(base_token)?;
            assert_eq!(
                base_tip20.balance_of(ITIP20::balanceOfCall { account: bob })?,
                U256::from(amount_out)
            );

            assert_eq!(exchange.balance_of(alice, quote_token)?, amount_in);

            Ok(())
        })
    }

    #[test]
    fn test_swap_exact_amount_in() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let amount_in = 500_000u128;
            let tick = 10;

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 200_000_000).apply()?;

            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, true, tick)?;

            exchange.set_balance(bob, base_token, 200_000_000u128)?;

            let price = orderbook::tick_to_price(tick);
            let min_amount_out =
                (amount_in * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            let amount_out = exchange.swap_exact_amount_in(
                bob,
                base_token,
                quote_token,
                amount_in,
                min_amount_out,
            )?;

            let quote_tip20 = TIP20Token::from_address(quote_token)?;
            assert_eq!(
                quote_tip20.balance_of(ITIP20::balanceOfCall { account: bob })?,
                U256::from(amount_out)
            );

            assert_eq!(exchange.balance_of(alice, base_token)?, amount_in);

            Ok(())
        })
    }

    #[test]
    fn test_flip_order_execution() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 100i16;
            let flip_tick = 200i16;

            let price = orderbook::tick_to_price(tick);
            let expected_escrow = (amount * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, expected_escrow * 2)
                .apply()?;

            // Place a flip bid order
            let flip_order_id =
                exchange.place_flip(alice, base_token, amount, true, tick, flip_tick, false)?;

            exchange.set_balance(bob, base_token, amount)?;

            exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0)?;

            // Assert that the order has filled (remaining should be 0)
            assert_eq!(exchange.orders[flip_order_id].read()?.remaining(), 0);

            // The flipped order should be created with id = flip_order_id + 1
            let new_order_id = exchange.next_order_id()? - 1;
            assert_eq!(new_order_id, flip_order_id + 1);

            let new_order = exchange.orders[new_order_id].read()?;
            assert_eq!(new_order.maker(), alice);
            assert_eq!(new_order.tick(), flip_tick);
            assert_eq!(new_order.flip_tick(), tick);
            assert!(new_order.is_ask());
            assert_eq!(new_order.amount(), amount);
            assert_eq!(new_order.remaining(), amount);

            Ok(())
        })
    }

    /// TIP-1030 happy-path mirror of `test_flip_order_execution` with
    /// `tick == flip_tick` on T5. Isolates the basic fill-and-flip-back
    /// behavior (separate from the locked-book scenario) so a regression in
    /// the inner `place_flip(internal_balance_only=true)` path bisects to
    /// just this case.
    #[test]
    fn test_flip_same_tick_execution_t5() -> eyre::Result<()> {
        with_storage(TempoHardfork::T5, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 100i16;
            // TIP-1030: flip_tick equal to tick is allowed on T5+.
            let flip_tick = tick;

            let price = orderbook::tick_to_price(tick);
            let expected_escrow = (amount * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, expected_escrow * 2)
                .apply()?;

            let flip_order_id =
                exchange.place_flip(alice, base_token, amount, true, tick, flip_tick, false)?;

            exchange.set_balance(bob, base_token, amount)?;
            let next_order_id_before = exchange.next_order_id()?;
            exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0)?;

            // TIP-1056: the original flip bid is rewritten in place as the
            // new ask under the same orderId. `next_order_id` does not advance.
            assert_eq!(exchange.next_order_id()?, next_order_id_before);

            let new_order = exchange.orders[flip_order_id].read()?;
            assert_eq!(new_order.order_id(), flip_order_id);
            assert_eq!(new_order.maker(), alice);
            assert!(new_order.is_ask());
            assert!(new_order.is_flip());
            assert_eq!(new_order.tick(), tick);
            assert_eq!(new_order.flip_tick(), tick);
            assert_eq!(new_order.amount(), amount);
            assert_eq!(new_order.remaining(), amount);

            // Internal-balance bookkeeping: the post-fill flip credited alice
            // with `amount` base from the fill and immediately debited the
            // same `amount` to escrow the new ask, so alice nets to zero.
            assert_eq!(exchange.balance_of(alice, base_token)?, 0);
            assert_eq!(exchange.balance_of(alice, quote_token)?, 0);

            // Best ask collapses to `tick` (no asks before, now one at tick).
            let book_key = compute_book_key(base_token, quote_token);
            let book = exchange.books[book_key].read()?;
            assert_eq!(book.best_ask_tick, tick);
            assert_eq!(book.best_bid_tick, i16::MIN);

            Ok(())
        })
    }

    /// TIP-1056: a fully-filled flip order is rewritten in place under the
    /// same `orderId`. `next_order_id` does not advance, the storage record
    /// holds the flipped resting state, `OrderFlipped` is emitted (and
    /// `OrderPlaced` is NOT emitted for the flipped liquidity), and a
    /// subsequent `cancel(orderId)` targets the flipped order.
    #[test]
    fn test_flip_in_place_keeps_order_id_t5() -> eyre::Result<()> {
        with_storage(TempoHardfork::T5, || {
            let FlipOrderTestCtx {
                mut exchange,
                alice,
                bob,
                base_token,
                quote_token,
                book_key,
                amount,
                flip_tick,
                ..
            } = setup_flip_order_test()?;

            // The flip bid was placed with id = 1 in the helper.
            let flip_order_id = 1u128;
            let next_order_id_before = exchange.next_order_id()?;

            // Fund bob and consume the flip bid in full.
            exchange.set_balance(bob, base_token, amount)?;
            let events_before = exchange.emitted_events().len();
            exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0)?;

            // Same orderId, no `next_order_id` advance.
            assert_eq!(exchange.next_order_id()?, next_order_id_before);

            // Storage now holds the flipped ask under the same orderId.
            let flipped = exchange.get_order(flip_order_id)?;
            assert_eq!(flipped.order_id(), flip_order_id);
            assert_eq!(flipped.maker(), alice);
            assert!(flipped.is_ask());
            assert!(flipped.is_flip());
            assert_eq!(flipped.tick(), flip_tick);
            assert_eq!(flipped.flip_tick(), 100i16); // old tick
            assert_eq!(flipped.amount(), amount);
            assert_eq!(flipped.remaining(), amount);

            // Events emitted during the swap: at least OrderFilled +
            // OrderFlipped, and no OrderPlaced for the flipped liquidity.
            let new_events = &exchange.emitted_events()[events_before..];
            let saw_flipped = new_events
                .iter()
                .any(|e| e.topics()[0] == IStablecoinDEX::OrderFlipped::SIGNATURE_HASH);
            let saw_placed = new_events
                .iter()
                .any(|e| e.topics()[0] == IStablecoinDEX::OrderPlaced::SIGNATURE_HASH);
            assert!(saw_flipped, "expected OrderFlipped to be emitted");
            assert!(
                !saw_placed,
                "OrderPlaced must NOT be emitted for an automatic flip"
            );

            // cancel(orderId) targets the currently-active (flipped) order
            // and refunds its escrow (base, since flipped is an ask).
            let alice_base_before = exchange.balance_of(alice, base_token)?;
            exchange.cancel(alice, flip_order_id)?;
            assert_eq!(
                exchange.balance_of(alice, base_token)?,
                alice_base_before + amount
            );

            // Order is now gone.
            assert!(exchange.get_order(flip_order_id).is_err());

            // Ask tick level at flip_tick is empty after cancel.
            let ask_level = exchange.books[book_key]
                .tick_level_handler(flip_tick, false)
                .read()?;
            assert_eq!(ask_level.links.head, 0);
            assert_eq!(ask_level.links.tail, 0);
            assert_eq!(ask_level.total_liquidity, 0);

            Ok(())
        })
    }

    /// TIP-1056: when `flip_in_place` fails with a business-logic error
    /// (e.g. policy/pause), the order must be removed from storage rather
    /// than leaving an orphan record under its `orderId`. Otherwise
    /// `getOrder(orderId)` and `cancel(orderId)` would observe stale state.
    #[test]
    fn test_flip_in_place_failure_no_orphan_t5() -> eyre::Result<()> {
        with_storage(TempoHardfork::T5, || {
            let FlipOrderTestCtx {
                mut exchange,
                alice,
                bob,
                admin,
                base_token,
                quote_token,
                book_key,
                amount,
                flip_tick,
            } = setup_flip_order_test()?;

            let flip_order_id = 1u128;

            // Blacklist alice on the base token AFTER order placement so the
            // post-fill flip's TIP-403 check fails (PolicyForbids = business
            // logic error → silently swallowed by fill_order).
            TIP20Setup::config(base_token)
                .with_transfer_policy(TIP403Setup::blacklist(admin).with_members([alice]))
                .apply()?;

            exchange.set_balance(bob, base_token, amount)?;
            let events_before = exchange.emitted_events().len();
            // Swap succeeds — flip failure is swallowed after emitting FlipFailed.
            exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0)?;

            let new_events = &exchange.emitted_events()[events_before..];
            let flip_failed = new_events
                .iter()
                .find(|event| event.topics()[0] == IStablecoinDEX::FlipFailed::SIGNATURE_HASH)
                .expect("expected FlipFailed event");
            let decoded = IStablecoinDEX::FlipFailed::decode_log_data(flip_failed)?;
            assert_eq!(decoded.orderId, flip_order_id);
            assert_eq!(decoded.maker, alice);
            assert_eq!(
                decoded.reason,
                FixedBytes::from(TIP20Error::policy_forbids().selector())
            );

            // No orphan: the original order record was deleted by fill_order
            // so getOrder/cancel observe "does not exist".
            assert!(
                exchange.get_order(flip_order_id).is_err(),
                "filled flip order must not remain in storage after a failed flip"
            );
            assert!(exchange.cancel(alice, flip_order_id).is_err());

            // Both sides of the book are empty at the relevant ticks: the
            // source bid was the only order at its tick (level dropped during
            // tick advancement), and the flip never placed an ask.
            let bid_level = exchange.books[book_key]
                .tick_level_handler(100i16, true)
                .read()?;
            assert_eq!(bid_level.total_liquidity, 0);
            let ask_level = exchange.books[book_key]
                .tick_level_handler(flip_tick, false)
                .read()?;
            assert_eq!(ask_level.total_liquidity, 0);

            Ok(())
        })
    }

    #[test]
    fn test_pair_created() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin] = actors();
            let (base_token, quote_token) = DexSetup::new(admin).without_pair().apply()?;

            let key = exchange.create_pair(base_token)?;
            exchange.assert_emitted_events(vec![StablecoinDEXEvents::pair_created(
                key,
                base_token,
                quote_token,
            )]);

            assert_eq!(
                exchange.create_pair(base_token),
                Err(StablecoinDEXError::pair_already_exists().into())
            );

            Ok(())
        })
    }

    /// Helper to verify a single hop in a route
    fn verify_hop(hop: (B256, bool), token_in: Address) -> eyre::Result<()> {
        let (book_key, is_base_for_quote) = hop;

        let exchange = StablecoinDEX::new();
        let orderbook = exchange.books[book_key].read()?;

        assert_eq!(
            book_key,
            compute_book_key(orderbook.base, orderbook.quote),
            "Book key should match"
        );

        let expected_direction = token_in == orderbook.base;
        assert_eq!(
            is_base_for_quote, expected_direction,
            "Direction should be correct: token_in={}, base={}, is_base_for_quote={}",
            token_in, orderbook.base, is_base_for_quote
        );

        Ok(())
    }

    #[test]
    fn test_find_path_to_root() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let exchange = StablecoinDEX::initialized()?;

            let admin = Address::random();

            // Setup: pathUSD <- USDC <- TokenA
            let usdc = TIP20Setup::create("USDC", "USDC", admin).apply()?;
            let token_a = TIP20Setup::create("TokenA", "TKA", admin)
                .quote_token(usdc.address())
                .apply()?;

            // Find path from TokenA to root
            let path = exchange.find_path_to_root(token_a.address())?;

            // Expected: [TokenA, USDC, pathUSD]
            assert_eq!(path.len(), 3);
            assert_eq!(path[0], token_a.address());
            assert_eq!(path[1], usdc.address());
            assert_eq!(path[2], PATH_USD_ADDRESS);

            Ok(())
        })
    }

    #[test]
    fn test_find_trade_path_same_token_errors() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let exchange = StablecoinDEX::initialized()?;

            let [admin] = actors();

            let (token, _) = DexSetup::new(admin).without_pair().apply()?;

            // Trading same token should error with IdenticalTokens
            assert_eq!(
                exchange.find_trade_path(token, token),
                Err(StablecoinDEXError::identical_tokens().into()),
                "Should return IdenticalTokens error when token_in == token_out"
            );

            Ok(())
        })
    }

    #[test]
    fn test_find_trade_path_direct_pair() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let exchange = StablecoinDEX::initialized()?;

            let [admin] = actors();

            // Setup: pathUSD <- Token (direct pair)
            let (token, path_usd) = DexSetup::new(admin).apply()?;

            // Both directions of a direct pair are a single hop
            for (token_in, token_out) in [(token, path_usd), (path_usd, token)] {
                let route = exchange.find_trade_path(token_in, token_out)?;
                assert_eq!(route.len(), 1, "Should have 1 hop for direct pair");
                verify_hop(route[0], token_in)?;
            }

            Ok(())
        })
    }

    #[test]
    fn test_find_trade_path_two_hop_siblings() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let admin = Address::random();

            // Setup: pathUSD <- USDC
            //        pathUSD <- EURC
            // (USDC and EURC are siblings, both have pathUSD as quote)
            let usdc = TIP20Setup::create("USDC", "USDC", admin).apply()?;
            let eurc = TIP20Setup::create("EURC", "EURC", admin).apply()?;

            // Create pairs first
            exchange.create_pair(usdc.address())?;
            exchange.create_pair(eurc.address())?;

            // Trade USDC -> EURC should go through pathUSD
            let route = exchange.find_trade_path(usdc.address(), eurc.address())?;

            // Expected: 2 hops (USDC -> pathUSD, pathUSD -> EURC)
            assert_eq!(route.len(), 2, "Should have 2 hops for sibling tokens");
            verify_hop(route[0], usdc.address())?;
            verify_hop(route[1], PATH_USD_ADDRESS)?;

            Ok(())
        })
    }

    /// Creates pathUSD <- USDC and pathUSD <- EURC, funds `alice` with all three and `bob`
    /// with USDC, then has `alice` rest 5 minimum orders at tick 0 bidding on USDC and asking
    /// on EURC, so USDC -> pathUSD -> EURC trades 1:1. Returns `(path_usd, usdc, eurc)`.
    fn setup_sibling_books(
        exchange: &mut StablecoinDEX,
        admin: Address,
        alice: Address,
        bob: Address,
    ) -> Result<(TIP20Token, TIP20Token, TIP20Token)> {
        let amount = U256::from(MIN_ORDER_AMOUNT * 10);
        let path_usd = TIP20Setup::path_usd(admin)
            .with_mint(alice, amount)
            .with_approval(alice, exchange.address, amount)
            .apply()?;
        let usdc = TIP20Setup::create("USDC", "USDC", admin)
            .with_mint(alice, amount)
            .with_approval(alice, exchange.address, amount)
            .with_mint(bob, amount)
            .with_approval(bob, exchange.address, amount)
            .apply()?;
        let eurc = TIP20Setup::create("EURC", "EURC", admin)
            .with_mint(alice, amount)
            .with_approval(alice, exchange.address, amount)
            .apply()?;

        exchange.place(alice, usdc.address(), MIN_ORDER_AMOUNT * 5, true, 0)?;
        exchange.place(alice, eurc.address(), MIN_ORDER_AMOUNT * 5, false, 0)?;
        Ok((path_usd, usdc, eurc))
    }

    #[test]
    fn test_quote_multi_hop() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin, alice, bob] = actors();
            let (_, usdc, eurc) = setup_sibling_books(&mut exchange, admin, alice, bob)?;

            // USDC -> pathUSD -> EURC at 1:1 per hop, with no fractional remainders
            assert_eq!(
                exchange.quote_swap_exact_amount_in(
                    usdc.address(),
                    eurc.address(),
                    MIN_ORDER_AMOUNT
                )?,
                MIN_ORDER_AMOUNT,
                "With 1:1 rates, output should equal input"
            );
            assert_eq!(
                exchange.quote_swap_exact_amount_out(
                    usdc.address(),
                    eurc.address(),
                    MIN_ORDER_AMOUNT
                )?,
                MIN_ORDER_AMOUNT,
                "With 1:1 rates and no rounding, input should equal output"
            );

            Ok(())
        })
    }

    #[test_case(true)]
    #[test_case(false)]
    fn test_swap_multi_hop_transitory_balances(exact_in: bool) -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin, alice, bob] = actors();
            let (path_usd, usdc, eurc) = setup_sibling_books(&mut exchange, admin, alice, bob)?;

            let bob_usdc_before = usdc.balance_of(ITIP20::balanceOfCall { account: bob })?;
            let bob_eurc_before = eurc.balance_of(ITIP20::balanceOfCall { account: bob })?;

            // Execute multi-hop swap: USDC -> pathUSD -> EURC
            let (usdc_in, eurc_out) = if exact_in {
                let amount_out = exchange.swap_exact_amount_in(
                    bob,
                    usdc.address(),
                    eurc.address(),
                    MIN_ORDER_AMOUNT,
                    0,
                )?;
                (MIN_ORDER_AMOUNT, amount_out)
            } else {
                let amount_in = exchange.swap_exact_amount_out(
                    bob,
                    usdc.address(),
                    eurc.address(),
                    90,
                    u128::MAX,
                )?;
                (amount_in, 90)
            };

            // Verify bob spent USDC and received EURC
            assert_eq!(
                bob_usdc_before - usdc.balance_of(ITIP20::balanceOfCall { account: bob })?,
                U256::from(usdc_in),
                "Bob should have spent amount_in USDC"
            );
            assert_eq!(
                eurc.balance_of(ITIP20::balanceOfCall { account: bob })? - bob_eurc_before,
                U256::from(eurc_out),
                "Bob should have received amount_out EURC"
            );

            // Verify bob has ZERO pathUSD (intermediate token should be transitory)
            assert_eq!(
                path_usd.balance_of(ITIP20::balanceOfCall { account: bob })?,
                U256::ZERO,
                "Bob should have ZERO pathUSD in wallet (transitory)"
            );
            assert_eq!(
                exchange.balance_of(bob, path_usd.address())?,
                0,
                "Bob should have ZERO pathUSD on exchange (transitory)"
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_pair_invalid_currency() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let admin = Address::random();

            // Create EUR token with PATH USD as quote (valid non-USD token)
            let token_0 = TIP20Setup::create("EuroToken", "EURO", admin)
                .currency("EUR")
                .apply()?;

            let mut exchange = StablecoinDEX::initialized()?;

            // Test: create_pair should reject non-USD token (EUR token has EUR currency)
            assert_eq!(
                exchange.create_pair(token_0.address()),
                Err(TIP20Error::invalid_currency().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_pair_rejects_non_tip20_base() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let admin = Address::random();
            let _path_usd = TIP20Setup::path_usd(admin).apply()?;

            let mut exchange = StablecoinDEX::initialized()?;

            // Test: create_pair should reject non-TIP20 address (random address without TIP20 prefix)
            let non_tip20_address = Address::random();
            assert_eq!(
                exchange.create_pair(non_tip20_address),
                Err(StablecoinDEXError::invalid_base_token().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_max_in_check() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 200_000_000).apply()?;

            let tick_50 = 50i16;
            let tick_100 = 100i16;

            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, false, tick_50)?;
            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, false, tick_100)?;

            exchange.set_balance(bob, quote_token, 200_000_000u128)?;

            let price_50 = orderbook::tick_to_price(tick_50);
            let price_100 = orderbook::tick_to_price(tick_100);
            // Taker pays quote with ceiling rounding
            let quote_for_first = (MIN_ORDER_AMOUNT * u128::from(price_50))
                .div_ceil(u128::from(orderbook::PRICE_SCALE));
            let quote_for_partial_second =
                (999 * u128::from(price_100)).div_ceil(u128::from(orderbook::PRICE_SCALE));
            let total_needed = quote_for_first + quote_for_partial_second;

            exchange.swap_exact_amount_out(
                bob,
                quote_token,
                base_token,
                MIN_ORDER_AMOUNT + 999,
                total_needed,
            )?;

            Ok(())
        })
    }

    #[test]
    fn test_exact_out_bid_side() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 1_000_000_000).apply()?;

            let tick = 1000i16;
            let price = tick_to_price(tick);

            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, true, tick)?;

            let amount_out_quote = 5_000_000u128;
            let base_needed = (amount_out_quote * u128::from(PRICE_SCALE)) / u128::from(price);
            let max_amount_in = base_needed + 10000;

            exchange.set_balance(bob, base_token, max_amount_in * 2)?;

            exchange.swap_exact_amount_out(
                bob,
                base_token,
                quote_token,
                amount_out_quote,
                max_amount_in,
            )?;

            // Verify Bob got exactly the quote amount requested
            let bob_quote_balance = TIP20Token::from_address(quote_token)?
                .balance_of(ITIP20::balanceOfCall { account: bob })?;
            assert_eq!(bob_quote_balance, U256::from(amount_out_quote));

            Ok(())
        })
    }

    #[test]
    fn test_exact_in_ask_side() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 1_000_000_000).apply()?;

            let tick = 1000i16;
            let price = tick_to_price(tick);

            exchange.place(alice, base_token, MIN_ORDER_AMOUNT, false, tick)?;

            let amount_in_quote = 5_000_000u128;
            exchange.set_balance(bob, quote_token, amount_in_quote * 2)?;

            let amount_out =
                exchange.swap_exact_amount_in(bob, quote_token, base_token, amount_in_quote, 0)?;

            assert_eq!(
                amount_out,
                (amount_in_quote * u128::from(PRICE_SCALE)) / u128::from(price)
            );

            Ok(())
        })
    }

    /// Regression test for Moderato block 35,497,031, where the route's `is_bid`
    /// differed from `order.is_bid()` in a historically corrupted DEX book.
    #[test]
    fn test_exact_in_moderato_corrupted_book_uses_order_is_bid() -> eyre::Result<()> {
        with_storage(TempoHardfork::T11, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [maker, taker, admin] = actors();
            let (base, quote) = DexSetup::new(admin).trader(maker, 1_000_000_000).apply()?;

            let tick = 480;
            let order_id = exchange.place(maker, base, MIN_ORDER_AMOUNT, true, tick)?;
            let book_key = compute_book_key(base, quote);

            // Reproduce the corrupted book: a bid level references an order marked as an ask.
            let mut order = exchange.orders[order_id].read_in_book(book_key)?;
            order.is_bid = false;
            let book_id = exchange.books[book_key].read()?.id();
            exchange.orders[order_id].write_in_book(order, book_id)?;

            let amount_in = 50_000_000;
            exchange.set_balance(taker, base, amount_in)?;
            let route_side_payout =
                base_to_quote(amount_in, tick, RoundingDirection::Down).unwrap();
            assert_ne!(
                amount_in, route_side_payout,
                "fixture must distinguish the two sides"
            );

            let amount_out = exchange.swap_exact_amount_in(taker, base, quote, amount_in, 0)?;
            // Payout follows `order.is_bid()` (ask), not the route's `is_bid` (bid).
            assert_eq!(amount_out, amount_in);
            Ok(())
        })
    }

    /// Regression test for Moderato's historically corrupted DEX books, where a full
    /// exact-out fill can carry output across orders whose `is_bid` differs from the route.
    #[test]
    fn test_exact_out_moderato_corrupted_book_uses_order_is_bid() {
        let remaining = 100_000_000;
        let tick = 480;
        let order = Order::new_ask(1, Address::ZERO, B256::ZERO, remaining, tick);
        let amount_out = 150_000_000;

        // Reproduce a bid route resolving to an order marked as an ask.
        let step = step_exact_out(amount_out, &order, true).unwrap();
        assert_eq!(step.fill_amount, remaining);
        assert_eq!(step.next_amount, amount_out - remaining);

        let route_side_payout = taker_output(remaining, tick, true).unwrap();
        assert_ne!(step.next_amount, amount_out - route_side_payout);
    }

    #[test]
    fn test_clear_order() -> eyre::Result<()> {
        const AMOUNT: u128 = 1_000_000_000;

        // Test that fill_order properly clears the prev pointer when advancing to the next order
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, carol, admin] = actors();

            let (base_token, quote_token) = DexSetup::new(admin).trader(alice, AMOUNT).apply()?;

            // Give bob base tokens and carol quote tokens
            TIP20Setup::config(base_token)
                .with_mint(bob, U256::from(AMOUNT))
                .with_approval(bob, exchange.address, U256::from(AMOUNT))
                .apply()?;
            TIP20Setup::config(quote_token)
                .with_mint(carol, U256::from(AMOUNT))
                .with_approval(carol, exchange.address, U256::from(AMOUNT))
                .apply()?;

            let tick = 100i16;

            // Place two ask orders at the same tick: Order 1 (alice), Order 2 (bob)

            let order1_id = exchange.place(alice, base_token, MIN_ORDER_AMOUNT, false, tick)?;
            let order2_id = exchange.place(bob, base_token, MIN_ORDER_AMOUNT, false, tick)?;

            // Verify linked list is set up correctly
            let order1 = exchange.orders[order1_id].read()?;
            let order2 = exchange.orders[order2_id].read()?;
            assert_eq!(order1.next(), order2_id);
            assert_eq!(order2.prev(), order1_id);

            // Swap to fill order1 completely
            exchange.swap_exact_amount_out(
                carol,
                quote_token,
                base_token,
                MIN_ORDER_AMOUNT,
                u128::MAX,
            )?;

            // After filling order1, order2 should be the new head with prev = 0
            assert_eq!(
                exchange.orders[order2_id].read()?.prev(),
                0,
                "New head order should have prev = 0 after previous head was filled"
            );

            Ok(())
        })
    }

    #[test]
    fn test_best_tick_updates_on_fill() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;

            // Use different ticks for bids (100, 90) and asks (50, 60)
            let (bid_tick_1, bid_tick_2) = (100_i16, 90_i16); // (best, second best)
            let (ask_tick_1, ask_tick_2) = (50_i16, 60_i16); // (best, second best)

            // Calculate escrow for all orders
            let bid_price_1 = orderbook::tick_to_price(bid_tick_1);
            let bid_price_2 = orderbook::tick_to_price(bid_tick_2);
            let bid_escrow_1 =
                (amount * u128::from(bid_price_1)) / u128::from(orderbook::PRICE_SCALE);
            let bid_escrow_2 =
                (amount * u128::from(bid_price_2)) / u128::from(orderbook::PRICE_SCALE);
            let total_bid_escrow = bid_escrow_1 + bid_escrow_2;

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, total_bid_escrow)
                .apply()?;
            let book_key = compute_book_key(base_token, quote_token);

            // Place bid orders at two different ticks
            exchange.place(alice, base_token, amount, true, bid_tick_1)?;
            exchange.place(alice, base_token, amount, true, bid_tick_2)?;

            // Place ask orders at two different ticks
            TIP20Setup::config(base_token)
                .with_mint(alice, U256::from(amount * 2))
                .with_approval(alice, exchange.address, U256::from(amount * 2))
                .apply()?;
            exchange.place(alice, base_token, amount, false, ask_tick_1)?;
            exchange.place(alice, base_token, amount, false, ask_tick_2)?;

            // Verify initial best ticks
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, bid_tick_1);
            assert_eq!(orderbook.best_ask_tick, ask_tick_1);

            // Fill all bids at tick 100 (bob sells base)
            exchange.set_balance(bob, base_token, amount)?;
            exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0)?;
            // Verify best_bid_tick moved to tick 90, best_ask_tick unchanged
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, bid_tick_2);
            assert_eq!(orderbook.best_ask_tick, ask_tick_1);

            // Fill remaining bid at tick 90
            exchange.set_balance(bob, base_token, amount)?;
            exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0)?;
            // Verify best_bid_tick is now i16::MIN, best_ask_tick unchanged
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, i16::MIN);
            assert_eq!(orderbook.best_ask_tick, ask_tick_1);

            // Fill all asks at tick 50 (bob buys base)
            let ask_price_1 = orderbook::tick_to_price(ask_tick_1);
            let quote_needed =
                (amount * u128::from(ask_price_1)) / u128::from(orderbook::PRICE_SCALE);
            exchange.set_balance(bob, quote_token, quote_needed)?;
            exchange.swap_exact_amount_in(bob, quote_token, base_token, quote_needed, 0)?;
            // Verify best_ask_tick moved to tick 60, best_bid_tick unchanged
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_ask_tick, ask_tick_2);
            assert_eq!(orderbook.best_bid_tick, i16::MIN);

            Ok(())
        })
    }

    #[test]
    fn test_best_tick_updates_on_cancel() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;

            let (bid_tick_1, bid_tick_2) = (100_i16, 90_i16); // (best, second best)
            let (ask_tick_1, ask_tick_2) = (50_i16, 60_i16); // (best, second best)

            // Calculate escrow for 3 bid orders (2 at tick 100, 1 at tick 90)
            let price_1 = orderbook::tick_to_price(bid_tick_1);
            let price_2 = orderbook::tick_to_price(bid_tick_2);
            let escrow_1 = (amount * u128::from(price_1)) / u128::from(orderbook::PRICE_SCALE);
            let escrow_2 = (amount * u128::from(price_2)) / u128::from(orderbook::PRICE_SCALE);
            let total_escrow = escrow_1 * 2 + escrow_2;

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, total_escrow).apply()?;
            let book_key = compute_book_key(base_token, quote_token);

            // Place 2 bid orders at tick 100, 1 at tick 90
            let bid_order_1 = exchange.place(alice, base_token, amount, true, bid_tick_1)?;
            let bid_order_2 = exchange.place(alice, base_token, amount, true, bid_tick_1)?;
            let bid_order_3 = exchange.place(alice, base_token, amount, true, bid_tick_2)?;

            // Place 2 ask orders at tick 50 and tick 60
            TIP20Setup::config(base_token)
                .with_mint(alice, U256::from(amount * 2))
                .with_approval(alice, exchange.address, U256::from(amount * 2))
                .apply()?;
            let ask_order_1 = exchange.place(alice, base_token, amount, false, ask_tick_1)?;
            let ask_order_2 = exchange.place(alice, base_token, amount, false, ask_tick_2)?;

            // Verify initial best ticks
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, bid_tick_1);
            assert_eq!(orderbook.best_ask_tick, ask_tick_1);

            // Cancel one bid at tick 100
            exchange.cancel(alice, bid_order_1)?;
            // Verify best_bid_tick remains 100, best_ask_tick unchanged
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, bid_tick_1);
            assert_eq!(orderbook.best_ask_tick, ask_tick_1);

            // Cancel remaining bid at tick 100
            exchange.cancel(alice, bid_order_2)?;
            // Verify best_bid_tick moved to 90, best_ask_tick unchanged
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, bid_tick_2);
            assert_eq!(orderbook.best_ask_tick, ask_tick_1);

            // Cancel ask at tick 50
            exchange.cancel(alice, ask_order_1)?;
            // Verify best_ask_tick moved to 60, best_bid_tick unchanged
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, bid_tick_2);
            assert_eq!(orderbook.best_ask_tick, ask_tick_2);

            // Cancel bid at tick 90
            exchange.cancel(alice, bid_order_3)?;
            // Verify best_bid_tick is now i16::MIN, best_ask_tick unchanged
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, i16::MIN);
            assert_eq!(orderbook.best_ask_tick, ask_tick_2);

            // Cancel ask at tick 60
            exchange.cancel(alice, ask_order_2)?;
            // Verify best_ask_tick is now i16::MAX, best_bid_tick unchanged
            let orderbook = exchange.books[book_key].read()?;
            assert_eq!(orderbook.best_bid_tick, i16::MIN);
            assert_eq!(orderbook.best_ask_tick, i16::MAX);

            Ok(())
        })
    }

    #[test]
    fn test_find_trade_path_rejects_non_tip20() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let exchange = StablecoinDEX::initialized()?;

            let [admin] = actors();

            let (_, quote_token) = DexSetup::new(admin).without_pair().apply()?;

            let non_tip20_address = Address::random();
            assert_eq!(
                exchange.find_trade_path(non_tip20_address, quote_token),
                Err(StablecoinDEXError::invalid_token().into()),
                "Should return InvalidToken error for non-TIP20 token"
            );

            Ok(())
        })
    }

    #[test]
    fn test_quote_exact_in_handles_both_directions() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 100_i16;
            let price = orderbook::tick_to_price(tick);

            // Calculate escrow for bid order (quote needed to buy `amount` base)
            let bid_escrow = (amount * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, bid_escrow)
                .without_pair()
                .apply()?;

            TIP20Setup::config(base_token)
                .with_mint(alice, U256::from(amount))
                .with_approval(alice, exchange.address, U256::from(amount))
                .apply()?;

            exchange.create_pair(base_token)?;
            let book_key = compute_book_key(base_token, quote_token);

            // Place a bid order (alice wants to buy base with quote)
            exchange.place(alice, base_token, amount, true, tick)?;

            // Test is_bid == true: base -> quote
            assert_eq!(
                exchange.quote_exact_in(book_key, amount, true)?,
                bid_escrow,
                "quote_exact_in with is_bid=true should return quote amount"
            );

            // Place an ask order (alice wants to sell base for quote)
            exchange.place(alice, base_token, amount, false, tick)?;

            // Test is_bid == false: quote -> base
            assert_eq!(
                exchange.quote_exact_in(book_key, bid_escrow, false)?,
                bid_escrow * u128::from(orderbook::PRICE_SCALE) / u128::from(price),
                "quote_exact_in with is_bid=false should return base amount"
            );

            Ok(())
        })
    }

    #[test_case(false)]
    #[test_case(true)]
    fn test_place_auto_creates_pair(flip: bool) -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;
            let [admin, user] = actors();

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(user, 100_000_000)
                .without_pair()
                .apply()?;

            // Before placing the order, verify pair doesn't exist
            let book_key = compute_book_key(base_token, quote_token);
            assert!(exchange.books[book_key].read()?.base.is_zero());

            // Place an order which should also create the pair
            if flip {
                exchange.place_flip(user, base_token, MIN_ORDER_AMOUNT, true, 0, 10, false)?;
            } else {
                exchange.place(user, base_token, MIN_ORDER_AMOUNT, true, 0)?;
            }
            assert_eq!(exchange.books[book_key].read()?.base, base_token);

            // Verify PairCreated event was emitted (along with OrderPlaced/FlipOrderPlaced)
            let events = exchange.emitted_events();
            assert_eq!(events.len(), 2);
            assert_eq!(
                events[0],
                StablecoinDEXEvents::pair_created(book_key, base_token, quote_token)
                    .into_log_data()
            );

            Ok(())
        })
    }

    #[test]
    fn test_decrement_balance_preserves_balance() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin, alice] = actors();

            let base = TIP20Setup::create("BASE", "BASE", admin).apply()?;
            let base_address = base.address();

            exchange.create_pair(base_address)?;

            let internal_balance = MIN_ORDER_AMOUNT / 2;
            exchange.set_balance(alice, base_address, internal_balance)?;

            assert_eq!(exchange.balance_of(alice, base_address)?, internal_balance);

            let result = exchange.place(alice, base_address, MIN_ORDER_AMOUNT * 2, false, 0);
            assert!(result.is_err());
            assert_eq!(exchange.balance_of(alice, base_address)?, internal_balance);

            Ok(())
        })
    }

    #[test]
    fn test_blacklisted_user_cannot_use_internal_balance() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();

            // Setup quote token (pathUSD) and base token with the same blacklist policy
            let mut registry = TIP403Registry::new();
            let policy_id = TIP403Setup::blacklist(admin).apply()?;
            let mut quote = TIP20Setup::path_usd(admin).apply()?;
            let mut base = TIP20Setup::create("BASE", "BASE", admin).apply()?;
            let base_address = base.address();
            for token in [&mut quote, &mut base] {
                token.change_transfer_policy_id(
                    admin,
                    ITIP20::changeTransferPolicyIdCall {
                        newPolicyId: policy_id,
                    },
                )?;
            }

            exchange.create_pair(base_address)?;

            // Set up internal balance for alice
            let internal_balance = MIN_ORDER_AMOUNT * 2;
            exchange.set_balance(alice, base_address, internal_balance)?;
            assert_eq!(exchange.balance_of(alice, base_address)?, internal_balance);

            // Blacklist alice
            registry.modify_policy_blacklist(
                admin,
                ITIP403Registry::modifyPolicyBlacklistCall {
                    policyId: policy_id,
                    account: alice,
                    restricted: true,
                },
            )?;
            assert!(!registry.is_authorized_as(policy_id, alice, AuthRole::sender())?);

            // Attempt to place order using internal balance - should fail
            let result = exchange.place(alice, base_address, MIN_ORDER_AMOUNT, false, 0);
            assert_eq!(result, Err(TIP20Error::policy_forbids().into()));
            assert_eq!(exchange.balance_of(alice, base_address)?, internal_balance);

            Ok(())
        })
    }

    #[test]
    fn test_cancel_stale_order() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();

            let base = TIP20Setup::create("USDC", "USDC", admin)
                .with_mint(alice, U256::from(MIN_ORDER_AMOUNT * 2))
                .with_approval(alice, exchange.address, U256::from(MIN_ORDER_AMOUNT * 2))
                .with_transfer_policy(TIP403Setup::blacklist(admin))
                .apply()?;

            exchange.create_pair(base.address())?;
            let order_id = exchange.place(alice, base.address(), MIN_ORDER_AMOUNT, false, 0)?;

            // Alice is still authorized, so the order is not stale
            assert_eq!(
                exchange.cancel_stale_order(order_id),
                Err(StablecoinDEXError::order_not_stale().into())
            );

            TIP403Registry::new().modify_policy_blacklist(
                admin,
                ITIP403Registry::modifyPolicyBlacklistCall {
                    policyId: base.transfer_policy_id()?,
                    account: alice,
                    restricted: true,
                },
            )?;

            exchange.cancel_stale_order(order_id)?;

            assert_eq!(
                exchange.balance_of(alice, base.address())?,
                MIN_ORDER_AMOUNT
            );

            Ok(())
        })
    }

    #[test]
    fn test_cancel_stale_order_with_invalid_policy_type() -> eyre::Result<()> {
        // An order whose token references a legacy-invalid policy (e.g. COMPOUND stored pre-T2)
        // should be cancellable as stale. The error returned by `policy_type()` changes at T2:
        //   - Pre-T2:  Panic(UnderOverflow)
        //   - T2+:     TIP403RegistryError::InvalidPolicyType
        // Both must be treated as "policy gone → stale".
        for spec in [TempoHardfork::T0, TempoHardfork::T1C, TempoHardfork::T2] {
            let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T0);

            let [alice, admin] = actors();

            let (order_id, base_token, invalid_policy_id) =
                StorageCtx::enter(&mut storage, || {
                    let mut exchange = StablecoinDEX::initialized()?;

                    let mut base = TIP20Setup::create("USDC", "USDC", admin)
                        .with_mint(alice, U256::from(MIN_ORDER_AMOUNT * 2))
                        .with_approval(alice, exchange.address, U256::from(MIN_ORDER_AMOUNT * 2))
                        .apply()?;

                    exchange.create_pair(base.address())?;
                    let order_id =
                        exchange.place(alice, base.address(), MIN_ORDER_AMOUNT, false, 0)?;

                    // Create an invalid policy (COMPOUND on T0 stores as __Invalid = 255)
                    // and reassign the token to it, simulating a legacy-broken policy reference.
                    let mut registry = TIP403Registry::new();
                    let invalid_policy_id = registry.create_policy(
                        admin,
                        ITIP403Registry::createPolicyCall {
                            admin,
                            policyType: ITIP403Registry::PolicyType::COMPOUND,
                        },
                    )?;
                    base.change_transfer_policy_id(
                        admin,
                        ITIP20::changeTransferPolicyIdCall {
                            newPolicyId: invalid_policy_id,
                        },
                    )?;

                    Ok::<_, TempoPrecompileError>((order_id, base.address(), invalid_policy_id))
                })?;

            // Upgrade to the target spec and attempt cancel
            let mut storage = storage.with_spec(spec);
            StorageCtx::enter(&mut storage, || {
                let mut exchange = StablecoinDEX::new();

                // Sanity: the policy lookup itself fails
                let registry = TIP403Registry::new();
                let auth_result =
                    registry.is_authorized_as(invalid_policy_id, alice, AuthRole::sender());
                assert!(
                    auth_result.is_err(),
                    "[{spec:?}] is_authorized_as should fail for invalid policy type"
                );

                // cancel_stale_order must succeed — the domain error means "policy gone → stale"
                exchange.cancel_stale_order(order_id)?;

                assert_eq!(
                    exchange.balance_of(alice, base_token)?,
                    MIN_ORDER_AMOUNT,
                    "[{spec:?}] alice should get her funds back"
                );

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_cancel_stale_order_recipient_blacklisted_on_payout_token() -> eyre::Result<()> {
        for spec in [TempoHardfork::T3, TempoHardfork::T4] {
            with_storage(spec, || {
                let mut exchange = StablecoinDEX::initialized()?;

                let [alice, admin] = actors();

                let (base_addr, quote_addr) = DexSetup::new(admin)
                    .trader(alice, MIN_ORDER_AMOUNT * 2)
                    .apply()?;

                let order_id = exchange.place(alice, base_addr, MIN_ORDER_AMOUNT, false, 0)?;

                TIP20Setup::config(quote_addr)
                    .with_transfer_policy(TIP403Setup::blacklist(admin).with_members([alice]))
                    .apply()?;

                let result = exchange.cancel_stale_order(order_id);
                if spec.is_t4() {
                    // T4+: recipient check on payout token kicks in, order is stale
                    result?;
                    assert_eq!(exchange.balance_of(alice, base_addr)?, MIN_ORDER_AMOUNT);
                } else {
                    // Pre-T4: recipient check on payout token is not performed, order is not stale
                    assert_eq!(result, Err(StablecoinDEXError::order_not_stale().into()));
                }

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    #[test_case(true)]
    #[test_case(false)]
    fn test_place_when_payout_token_blacklisted(is_bid: bool) -> eyre::Result<()> {
        // Bids pay out base and asks pay out quote: blacklisting alice on that token rejects
        // both place and placeFlip.
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();

            let (base_addr, quote_addr) = DexSetup::new(admin)
                .trader(alice, MIN_ORDER_AMOUNT * 4)
                .without_pair()
                .apply()?;

            TIP20Setup::config(if is_bid { base_addr } else { quote_addr })
                .with_transfer_policy(TIP403Setup::blacklist(admin).with_members([alice]))
                .apply()?;

            exchange.create_pair(base_addr)?;

            let (tick, flip_tick) = if is_bid { (0, 100) } else { (100, 0) };
            for result in [
                exchange.place(alice, base_addr, MIN_ORDER_AMOUNT, is_bid, 0),
                exchange.place_flip(
                    alice,
                    base_addr,
                    MIN_ORDER_AMOUNT,
                    is_bid,
                    tick,
                    flip_tick,
                    false,
                ),
            ] {
                assert_eq!(result, Err(TIP20Error::policy_forbids().into()));
            }

            Ok(())
        })
    }

    #[test]
    fn test_compound_policy_non_escrow_token_direction() -> eyre::Result<()> {
        with_storage(TempoHardfork::T2, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();

            // Create a sender policy that allows anyone (always-allow = policy 1)
            // Create a recipient whitelist that does NOT include alice
            let recipient_policy = TIP403Setup::whitelist(admin).apply()?;
            // Don't add alice to the recipient whitelist - she cannot receive

            // Setup tokens
            let (base_addr, quote_addr) = DexSetup::new(admin)
                .trader(alice, MIN_ORDER_AMOUNT * 4)
                .without_pair()
                .apply()?;

            // Apply compound policy to quote token (the non-escrow token for asks):
            // anyone can send, but only whitelisted can receive
            TIP20Setup::config(quote_addr)
                .with_transfer_policy(TIP403Setup::compound(
                    1,                // always-allow: anyone can send
                    recipient_policy, // whitelist: alice NOT included
                    1,                // always-allow: anyone can receive mints
                ))
                .apply()?;

            exchange.create_pair(base_addr)?;

            // Alice places an ask order: sells base token, receives quote token when filled
            // Since alice is NOT in the recipient whitelist for quote token,
            // and the non-escrow token (quote) flows DEX → alice, this should FAIL.
            let res_ask = exchange.place(alice, base_addr, MIN_ORDER_AMOUNT, false, 0);
            // Same for flip orders
            let res_flip =
                exchange.place_flip(alice, base_addr, MIN_ORDER_AMOUNT, false, 100, 0, false);

            for res in [res_ask, res_flip] {
                assert_eq!(
                    res,
                    Err(TIP20Error::policy_forbids().into()),
                    "Order should fail: alice cannot receive quote token (non-escrow) per compound policy"
                );
            }
            Ok(())
        })
    }

    #[test]
    fn test_swap_exact_amount_out_rounding() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, bob, admin] = actors();
            let tick = 10;

            let (base_token, quote_token) =
                DexSetup::new(admin).trader(alice, 200_000_000).apply()?;

            let order_amount = 100000000u128;

            let tip20_quote_token = TIP20Token::from_address(quote_token)?;
            let alice_initial_balance =
                tip20_quote_token.balance_of(ITIP20::balanceOfCall { account: alice })?;

            exchange.place(alice, base_token, order_amount, true, tick)?;

            let alice_balance_after_place =
                tip20_quote_token.balance_of(ITIP20::balanceOfCall { account: alice })?;
            let escrowed = alice_initial_balance - alice_balance_after_place;
            assert_eq!(escrowed, U256::from(100010000u128));

            exchange.set_balance(bob, base_token, 200_000_000u128)?;

            exchange.swap_exact_amount_out(bob, base_token, quote_token, 100009999, u128::MAX)?;

            Ok(())
        })
    }

    #[test]
    fn test_stablecoin_dex_address_returns_correct_precompile() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            assert_eq!(StablecoinDEX::new().address(), STABLECOIN_DEX_ADDRESS);
            Ok(())
        })
    }

    #[test]
    fn test_stablecoin_dex_initialize_sets_storage_state() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::new();

            // Before init, should not be initialized
            assert!(!exchange.is_initialized()?);

            // Initialize
            exchange.initialize()?;

            // After init, should be initialized
            assert!(exchange.is_initialized()?);

            // New handle should still see initialized state
            assert!(StablecoinDEX::new().is_initialized()?);

            Ok(())
        })
    }

    #[test]
    fn test_get_order_validates_maker_and_order_id() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin, alice] = actors();
            let tick = 100i16;

            let price = orderbook::tick_to_price(tick);
            let escrow =
                (MIN_ORDER_AMOUNT * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

            let (base_token, _quote_token) = DexSetup::new(admin).trader(alice, escrow).apply()?;

            let order_id = exchange.place(alice, base_token, MIN_ORDER_AMOUNT, true, tick)?;

            // Valid order should be retrievable
            let order = exchange.get_order(order_id)?;
            assert_eq!(order.maker(), alice);
            assert!(!order.maker().is_zero());
            assert!(order.order_id() < exchange.next_order_id()?);

            // Order with zero maker (non-existent) should fail
            assert_eq!(
                exchange.get_order(999),
                Err(StablecoinDEXError::order_does_not_exist().into())
            );

            // Order ID >= next_order_id should fail (tests the < boundary)
            assert_eq!(
                exchange.get_order(exchange.next_order_id()?),
                Err(StablecoinDEXError::order_does_not_exist().into())
            );

            Ok(())
        })
    }

    /// Common state produced by [`setup_flip_order_test`].
    struct FlipOrderTestCtx {
        exchange: StablecoinDEX,
        alice: Address,
        bob: Address,
        admin: Address,
        base_token: Address,
        quote_token: Address,
        book_key: B256,
        amount: u128,
        flip_tick: i16,
    }

    /// Sets up a [`StablecoinDEX`] with a flip bid order ready to be filled.
    fn setup_flip_order_test() -> eyre::Result<FlipOrderTestCtx> {
        let mut exchange = StablecoinDEX::initialized()?;

        let [alice, bob, admin] = actors();
        let amount = MIN_ORDER_AMOUNT;
        let tick = 100i16;
        let flip_tick = 200i16;

        let price = orderbook::tick_to_price(tick);
        let expected_escrow = (amount * u128::from(price)) / u128::from(orderbook::PRICE_SCALE);

        let (base_token, quote_token) = DexSetup::new(admin)
            .trader(alice, expected_escrow * 2)
            .apply()?;

        let book_key = compute_book_key(base_token, quote_token);

        // Place a flip bid order: when filled, it should flip to an ask at flip_tick
        exchange.place_flip(alice, base_token, amount, true, tick, flip_tick, false)?;

        Ok(FlipOrderTestCtx {
            exchange,
            alice,
            bob,
            admin,
            base_token,
            quote_token,
            book_key,
            amount,
            flip_tick,
        })
    }

    #[test]
    fn test_flip_order_fill_ignores_business_logic_error() -> eyre::Result<()> {
        // Business logic errors during flip are silently ignored (always).
        for spec in [TempoHardfork::T1, TempoHardfork::T1A, TempoHardfork::T2] {
            with_storage(spec, || {
                let FlipOrderTestCtx {
                    mut exchange,
                    alice,
                    bob,
                    admin,
                    base_token,
                    quote_token,
                    book_key,
                    amount,
                    flip_tick,
                } = setup_flip_order_test()?;

                // Blacklist alice on the base token AFTER order placement.
                // When the flip (ask) is placed during fill, ensure_transfer_authorized(alice, dex)
                // on the base token will fail with PolicyForbids — a business logic error.
                TIP20Setup::config(base_token)
                    .with_transfer_policy(TIP403Setup::blacklist(admin).with_members([alice]))
                    .apply()?;

                // Fund bob to fill the order
                exchange.set_balance(bob, base_token, amount)?;

                // The swap must succeed — PolicyForbids is not a system error, so it's ignored
                let result = exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0);
                assert!(
                    result.is_ok(),
                    "[{spec:?}] Swap should succeed when flip hits a business logic error"
                );

                // Alice keeps the fill proceeds (base tokens credited during fill, not escrowed)
                assert_eq!(exchange.balance_of(alice, base_token)?, amount);

                // No flipped order exists — the ask tick level at flip_tick is empty
                let level = exchange.books[book_key]
                    .tick_level_handler(flip_tick, false)
                    .read()?;
                assert_eq!(
                    level.total_liquidity, 0,
                    "[{spec:?}] No flipped order should exist"
                );

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_flip_order_fill_reverts_on_system_error_post_t1a() -> eyre::Result<()> {
        // System errors during flip propagate only on T1A+. Pre-T1A all errors are ignored.
        for spec in [TempoHardfork::T1, TempoHardfork::T1A, TempoHardfork::T2] {
            with_storage(spec, || {
                let FlipOrderTestCtx {
                    mut exchange,
                    alice,
                    bob,
                    base_token,
                    quote_token,
                    book_key,
                    amount,
                    flip_tick,
                    ..
                } = setup_flip_order_test()?;

                let alice_quote_before = exchange.balance_of(alice, quote_token)?;

                // Poison the flip target tick so commit_order_to_book overflows on checked_add
                let poisoned_level = TickLevel::with_values(0, 0, u128::MAX);
                exchange.books[book_key]
                    .tick_level_handler_mut(flip_tick, false)
                    .write(poisoned_level)?;

                // Fund bob to fill the order
                exchange.set_balance(bob, base_token, amount)?;

                let result = exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0);

                if spec.is_t1a() {
                    // T1A+: system errors propagate — swap must revert
                    assert!(
                        result.is_err(),
                        "Swap should revert when flip hits a system error"
                    );
                    assert!(
                        result.unwrap_err().is_system_error(),
                        "Error must be classified as a system error",
                    );

                    // Maker balance must be unchanged — no funds lost
                    assert_eq!(alice_quote_before, exchange.balance_of(alice, quote_token)?);
                } else {
                    // Pre-T1A: all flip errors are ignored — swap succeeds
                    assert!(
                        result.is_ok(),
                        "[{spec:?}] Swap should succeed when system error is pre-T1A"
                    );
                }

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_orderbook_invariants_after_all_orders_filled() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            // Verify initial next_order_id is 1
            assert_eq!(exchange.next_order_id()?, 1);

            let [alice, bob, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 100i16;

            let price = u128::from(orderbook::tick_to_price(tick));
            let quote_amount = (amount * price).div_ceil(u128::from(orderbook::PRICE_SCALE));

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, quote_amount * 4)
                .trader(bob, quote_amount * 4)
                .apply()?;
            let book_key = compute_book_key(base_token, quote_token);

            // Place a bid and an ask
            assert_eq!(exchange.place(alice, base_token, amount, true, tick)?, 1);
            assert_eq!(exchange.place(bob, base_token, amount, false, tick)?, 2);

            // Verify book has liquidity
            let book = exchange.books[book_key].read()?;
            assert_eq!(book.best_bid_tick, tick);
            assert_eq!(book.best_ask_tick, tick);

            // Fill the bid by selling base into it
            exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0)?;

            // Fill the ask by buying base from it
            exchange.swap_exact_amount_in(alice, quote_token, base_token, quote_amount, 0)?;

            // Verify sentinel values are restored
            let book = exchange.books[book_key].read()?;
            assert_eq!(
                book.best_bid_tick,
                i16::MIN,
                "best_bid_tick must be sentinel after all bids filled"
            );
            assert_eq!(
                book.best_ask_tick,
                i16::MAX,
                "best_ask_tick must be sentinel after all asks filled"
            );

            // Verify tick levels are cleared
            let bid_level = exchange.books[book_key]
                .tick_level_handler(tick, true)
                .read()?;
            assert_eq!(bid_level.links.head, 0, "bid level head must be 0 on drain");
            assert_eq!(bid_level.links.tail, 0, "bid level tail must be 0 on drain");
            assert_eq!(
                bid_level.total_liquidity, 0,
                "bid level liquidity must be 0 after drain"
            );

            let ask_level = exchange.books[book_key]
                .tick_level_handler(tick, false)
                .read()?;
            assert_eq!(ask_level.links.head, 0, "ask level head must be 0 on drain");
            assert_eq!(ask_level.links.tail, 0, "ask level tail must be 0 on drain");
            assert_eq!(
                ask_level.total_liquidity, 0,
                "ask level liquidity must be 0 after drain"
            );

            // Verify next_order_id is monotonic (never resets)
            assert_eq!(
                exchange.next_order_id()?,
                3,
                "next_order_id must remain monotonic after drain"
            );

            // Verify swaps against drained book return insufficient_liquidity
            // Sell base into (empty) bids
            let result = exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0);
            assert_eq!(
                result,
                Err(StablecoinDEXError::insufficient_liquidity().into()),
                "swap against drained bid side must fail"
            );
            // Buy base from (empty) asks
            let result =
                exchange.swap_exact_amount_in(alice, quote_token, base_token, quote_amount, 0);
            assert_eq!(
                result,
                Err(StablecoinDEXError::insufficient_liquidity().into()),
                "swap against drained ask side must fail"
            );

            Ok(())
        })
    }

    #[test]
    fn test_orderbook_invariants_after_all_orders_cancelled() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [alice, admin] = actors();
            let amount = MIN_ORDER_AMOUNT;
            let tick = 100i16;

            let price = u128::from(orderbook::tick_to_price(tick));
            let quote_amount = (amount * price).div_ceil(u128::from(orderbook::PRICE_SCALE));

            let (base_token, quote_token) = DexSetup::new(admin)
                .trader(alice, quote_amount * 2)
                .apply()?;
            let book_key = compute_book_key(base_token, quote_token);

            // Place a bid and an ask
            let bid_id = exchange.place(alice, base_token, amount, true, tick)?;
            let ask_id = exchange.place(alice, base_token, amount, false, tick)?;

            // Cancel both
            exchange.cancel(alice, bid_id)?;
            exchange.cancel(alice, ask_id)?;

            // Verify sentinel values are restored
            let book = exchange.books[book_key].read()?;
            assert_eq!(
                book.best_bid_tick,
                i16::MIN,
                "best_bid_tick must be sentinel after all bids cancelled"
            );
            assert_eq!(
                book.best_ask_tick,
                i16::MAX,
                "best_ask_tick must be sentinel after all asks cancelled"
            );

            // Verify tick levels are cleared
            let bid_level = exchange.books[book_key]
                .tick_level_handler(tick, true)
                .read()?;
            assert_eq!(bid_level.links.head, 0, "bid level head must be 0");
            assert_eq!(bid_level.links.tail, 0, "bid level tail must be 0");
            assert_eq!(bid_level.total_liquidity, 0, "bid liquidity must be 0");

            let ask_level = exchange.books[book_key]
                .tick_level_handler(tick, false)
                .read()?;
            assert_eq!(ask_level.links.head, 0, "ask level head must be 0");
            assert_eq!(ask_level.links.tail, 0, "ask level tail must be 0");
            assert_eq!(ask_level.total_liquidity, 0, "ask liquidity must be 0");

            // Verify swap against drained book fails
            let result = exchange.swap_exact_amount_in(alice, base_token, quote_token, amount, 0);
            assert_eq!(
                result,
                Err(StablecoinDEXError::insufficient_liquidity().into()),
                "swap against cancelled book must fail"
            );

            Ok(())
        })
    }

    #[test]
    fn test_sub_balance_errors_on_underflow() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [user, admin] = actors();

            let base = TIP20Setup::create("BASE", "BASE", admin).apply()?;
            let token = base.address();

            // Set a balance of 100
            exchange.set_balance(user, token, 100)?;
            assert_eq!(exchange.balance_of(user, token)?, 100);

            // Subtracting more than the balance should error, not silently clamp to 0
            assert_eq!(
                exchange.sub_balance(user, token, 101),
                Err(TempoPrecompileError::under_overflow()),
                "sub_balance should error on underflow instead of saturating"
            );

            // Balance should be unchanged
            assert_eq!(exchange.balance_of(user, token)?, 100);

            Ok(())
        })
    }

    #[test]
    fn test_flip_checkpoint_reverts_partial_state_post_t1c() -> eyre::Result<()> {
        // When commit_order_to_book fails inside place_flip:
        // - T1C+: checkpoint reverts sub_balance + next_order_id
        // - Pre-T1C: partial state leaks (balance debited, id bumped)
        //
        // All specs are T1A+ so system errors propagate and the swap itself fails.
        for spec in [TempoHardfork::T1A, TempoHardfork::T1C] {
            with_storage(spec, || {
                let FlipOrderTestCtx {
                    mut exchange,
                    alice,
                    bob,
                    base_token,
                    quote_token,
                    book_key,
                    amount,
                    flip_tick,
                    ..
                } = setup_flip_order_test()?;

                let next_id_before = exchange.next_order_id()?;

                // Poison the flip target tick so commit_order_to_book
                // overflows on checked_add — a system error.
                let poisoned = TickLevel::with_values(0, 0, u128::MAX);
                exchange.books[book_key]
                    .tick_level_handler_mut(flip_tick, false)
                    .write(poisoned)?;

                // Fund bob to fill the order
                exchange.set_balance(bob, base_token, amount)?;

                let result = exchange.swap_exact_amount_in(bob, base_token, quote_token, amount, 0);
                assert!(result.is_err(), "[{spec:?}] swap should fail");

                // 1. `fill_order` credited alice `amount` base before `place_flip`
                // 2. `sub_balance` debited it back
                // 3. `commit_order_to_book` failed
                let alice_base = exchange.balance_of(alice, base_token)?;
                let next_id_after = exchange.next_order_id()?;

                if spec.is_t1c() {
                    // Checkpoint reverts both sub_balance and order_id
                    assert_eq!(alice_base, amount);
                    assert_eq!(next_id_after, next_id_before);
                } else {
                    // No checkpoint — partial state leaks
                    assert_eq!(alice_base, 0);
                    assert_eq!(next_id_after, next_id_before + 1);
                }

                // verify that `OrderPlaced` event was never emitted due to poisoned tick's revert
                assert!(
                    exchange.emitted_events().last().is_some_and(
                        |e| e.topics()[0] != IStablecoinDEX::OrderPlaced::SIGNATURE_HASH
                    )
                );

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_swap_paused_token_allowed_pre_t3_blocked_on_t3() -> eyre::Result<()> {
        for spec in [TempoHardfork::T2, TempoHardfork::T3] {
            with_storage(spec, || {
                let mut exchange = StablecoinDEX::initialized()?;

                let [alice, bob, admin] = actors();
                let amount_in = 500_000u128;
                let tick = 10;

                let (base_token, quote_token) =
                    DexSetup::new(admin).trader(alice, 500_000_000).apply()?;

                // Alice places orders so Bob can swap base→quote (enough for both swaps)
                exchange.place(alice, base_token, MIN_ORDER_AMOUNT * 2, true, tick)?;

                // Give Bob internal DEX balance (enough for both swaps)
                exchange.set_balance(bob, base_token, amount_in * 2)?;

                // Pause the base token
                let mut base_tip20 = TIP20Token::from_address(base_token)?;
                base_tip20.grant_role_internal(admin, PAUSE_ROLE)?;
                base_tip20.pause(admin, ITIP20::pauseCall {})?;

                let res_in =
                    exchange.swap_exact_amount_in(bob, base_token, quote_token, amount_in, 0);
                let res_out = exchange.swap_exact_amount_out(
                    bob,
                    base_token,
                    quote_token,
                    amount_in,
                    u128::MAX,
                );

                if spec.is_t3() {
                    assert_eq!(res_in, res_out);
                    assert_eq!(res_in.unwrap_err(), TIP20Error::contract_paused().into());
                } else {
                    assert!(res_in.is_ok());
                    assert!(res_out.is_ok());
                }

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    /// Paused-token order placement across T3 (no enforcement) and T4 (rejection). For bids and
    /// asks, pauses either the escrow or non-escrow side of the pair and asserts whether placing
    /// succeeds based on the pause side, internal balance, and active hardfork. Places a flip
    /// order with `internal_balance_only = flip_internal_only` when given, otherwise a plain order.
    // Full internal balance uses the internal-only path pre-T4, but T4 still rejects
    // paused-token orders.
    #[test_case(true, MIN_ORDER_AMOUNT, None)]
    #[test_case(true, MIN_ORDER_AMOUNT, Some(true))]
    // Partial internal balance: the fallback transferFrom hits the paused escrow token and
    // fails on both T3 and T4 without consuming the partial balance.
    #[test_case(true, MIN_ORDER_AMOUNT - 1, None)]
    #[test_case(true, MIN_ORDER_AMOUNT - 1, Some(false))]
    // place and non-internal-only place_flip (transferFrom path, escrow is unpaused so this
    // succeeds pre-T4)
    #[test_case(false, 0, None)]
    #[test_case(false, 0, Some(false))]
    // place_flip internal-only (requires escrow internal balance)
    #[test_case(false, MIN_ORDER_AMOUNT, Some(true))]
    fn test_place_orders_on_paused_token(
        pause_escrow_side: bool,
        internal_balance_amount: u128,
        flip_internal_only: Option<bool>,
    ) -> eyre::Result<()> {
        for is_bid in [false, true] {
            for spec in [TempoHardfork::T3, TempoHardfork::T4] {
                with_storage(spec, || {
                    let mut exchange = StablecoinDEX::initialized()?;

                    let [alice, admin] = actors();
                    let amount = MIN_ORDER_AMOUNT;

                    let (base_token, quote_token) =
                        DexSetup::new(admin).trader(alice, 500_000_000).apply()?;

                    let (escrow_token, non_escrow_token) = if is_bid {
                        (quote_token, base_token)
                    } else {
                        (base_token, quote_token)
                    };
                    exchange.set_balance(alice, escrow_token, internal_balance_amount)?;

                    let mut tip20 = TIP20Token::from_address(if pause_escrow_side {
                        escrow_token
                    } else {
                        non_escrow_token
                    })?;
                    tip20.grant_role_internal(admin, PAUSE_ROLE)?;
                    tip20.pause(admin, ITIP20::pauseCall {})?;

                    let next_order_id_before = exchange.next_order_id()?;
                    let escrow_balance_before = exchange.balance_of(alice, escrow_token)?;
                    let res = match flip_internal_only {
                        Some(internal_only) => {
                            let (tick, flip_tick) = if is_bid { (0, 100) } else { (100, 0) };
                            exchange.place_flip(
                                alice,
                                base_token,
                                amount,
                                is_bid,
                                tick,
                                flip_tick,
                                internal_only,
                            )
                        }
                        None => exchange.place(alice, base_token, amount, is_bid, 0),
                    };

                    // Pre-T4: succeeds iff there's a debit path that doesn't touch the paused token.
                    // - escrow paused: only the internal-only fast path avoids it (requires
                    //   balance >= amount)
                    // - non-escrow paused: escrow itself is unpaused, so any debit path works
                    // T4: rejected regardless.
                    let should_succeed =
                        !spec.is_t4() && (!pause_escrow_side || internal_balance_amount >= amount);

                    if should_succeed {
                        assert_eq!(res?, next_order_id_before);
                        assert_eq!(exchange.next_order_id()?, next_order_id_before + 1);
                        assert_eq!(
                            exchange.balance_of(alice, escrow_token)?,
                            escrow_balance_before.saturating_sub(amount)
                        );
                    } else {
                        assert_eq!(res.unwrap_err(), TIP20Error::contract_paused().into());
                        assert_eq!(exchange.next_order_id()?, next_order_id_before);
                        assert_eq!(
                            exchange.balance_of(alice, escrow_token)?,
                            escrow_balance_before
                        );
                    }

                    Ok::<_, eyre::Report>(())
                })?;
            }
        }
        Ok(())
    }

    #[test]
    fn test_swap_paused_intermediate_token_allowed_pre_t3_blocked_on_t3() -> eyre::Result<()> {
        for spec in [TempoHardfork::T2, TempoHardfork::T3] {
            with_storage(spec, || {
                let mut exchange = StablecoinDEX::initialized()?;

                let [admin, alice, bob] = actors();
                let (mut path_usd, usdc, eurc) =
                    setup_sibling_books(&mut exchange, admin, alice, bob)?;

                // Pause pathUSD (the intermediate token)
                path_usd.grant_role_internal(admin, PAUSE_ROLE)?;
                path_usd.pause(admin, ITIP20::pauseCall {})?;

                // Bob tries multi-hop swap: USDC -> pathUSD -> EURC
                let res_in = exchange.swap_exact_amount_in(
                    bob,
                    usdc.address(),
                    eurc.address(),
                    MIN_ORDER_AMOUNT,
                    0,
                );
                let res_out = exchange.swap_exact_amount_out(
                    bob,
                    usdc.address(),
                    eurc.address(),
                    MIN_ORDER_AMOUNT,
                    u128::MAX,
                );

                if spec.is_t3() {
                    assert_eq!(res_in, res_out);
                    assert_eq!(res_in.unwrap_err(), TIP20Error::contract_paused().into());
                } else {
                    assert!(res_in.is_ok());
                    assert!(res_out.is_ok());
                }

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    // ----------------------------------------------------------------------
    // Per-order quote vs swap parity (T12+)
    // ----------------------------------------------------------------------

    fn fund_and_approve(
        mut setup: TIP20Setup,
        actors: impl IntoIterator<Item = Address>,
        spender: Address,
        amount: U256,
    ) -> TIP20Setup {
        for actor in actors {
            setup = setup
                .with_mint(actor, amount)
                .with_approval(actor, spender, amount);
        }
        setup
    }

    /// Runs `body` against a freshly initialized exchange at `spec`, seeded with a
    /// fragmented book of one resting order per `(size, tick)` in `book` on the
    /// given side (each order from a fresh maker, all funded with both tokens).
    /// `body` receives `(exchange, base, quote, taker)`.
    fn with_fragmented_book<R>(
        spec: TempoHardfork,
        book: &[(u128, i16)],
        maker_is_bid: bool,
        body: impl FnOnce(&mut StablecoinDEX, Address, Address, Address) -> eyre::Result<R>,
    ) -> eyre::Result<R> {
        with_storage(spec, || {
            let mut exchange = StablecoinDEX::initialized()?;
            let [admin, taker] = actors();
            let makers = actors_vec(book.len());

            let (base_token, quote_token) = makers
                .iter()
                .chain([&taker])
                .fold(DexSetup::new(admin), |dex, &trader| {
                    dex.trader(trader, 1_000_000_000_000_000_000)
                })
                .apply()?;
            for (&maker, &(size, tick)) in makers.iter().zip(book) {
                exchange.place(maker, base_token, size, maker_is_bid, tick)?;
            }

            body(&mut exchange, base_token, quote_token, taker)
        })
    }

    /// Runs `body` against a T12 two-hop route TOKEN_A -> pathUSD -> TOKEN_B with both
    /// books fragmented at non-zero ticks.
    fn with_fragmented_two_hop_books<R>(
        body: impl FnOnce(&mut StablecoinDEX, Address, Address, Address) -> eyre::Result<R>,
    ) -> eyre::Result<R> {
        with_storage(TempoHardfork::T12, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin, taker] = actors();
            let makers: [Address; 4] = actors();
            let fund = U256::from(1_000_000_000_000_000_000u128);
            let actors = makers.iter().copied().chain([taker]);

            let path_usd = fund_and_approve(
                TIP20Setup::path_usd(admin),
                actors.clone(),
                exchange.address,
                fund,
            )
            .apply()?;

            let token_a = fund_and_approve(
                TIP20Setup::create("TOKEN_A", "TOKEN_A", admin),
                actors.clone(),
                exchange.address,
                fund,
            )
            .apply()?;

            let token_b = fund_and_approve(
                TIP20Setup::create("TOKEN_B", "TOKEN_B", admin),
                actors,
                exchange.address,
                fund,
            )
            .apply()?;

            exchange.create_pair(token_a.address())?;
            exchange.create_pair(token_b.address())?;

            // TOKEN_A -> pathUSD consumes bids on TOKEN_A.
            exchange.place(makers[0], token_a.address(), 100_006_000, true, 10)?;
            exchange.place(makers[1], token_a.address(), 100_006_000, true, 10)?;

            // pathUSD -> TOKEN_B consumes asks on TOKEN_B.
            exchange.place(makers[2], token_b.address(), 100_000_003, false, 20)?;
            exchange.place(makers[3], token_b.address(), 150_000_009, false, 20)?;

            let result = body(&mut exchange, token_a.address(), token_b.address(), taker)?;
            assert_eq!(path_usd.address(), PATH_USD_ADDRESS);
            Ok(result)
        })
    }

    /// Two fragmented bid orders at the same tick: selling base across both makes
    /// the per-order execution round down twice (once per order) while the legacy
    /// per-tick quote rounds once over the aggregate. Numbers are hand-computed so
    /// the gap is exactly one unit.
    ///
    /// tick 10 -> price 100_010. base_to_quote(100_006_000) = 100_016_000 (per
    /// order, x2 = 200_032_000). Aggregate base_to_quote(200_012_000) = 200_032_001,
    /// so the legacy per-tick quote over-estimates the executed output by 1.
    #[test]
    fn test_quote_vs_swap_exact_in_fragmented() -> eyre::Result<()> {
        // Two bids of 100_006_000 base at tick 10; sell all 200_012_000 base.
        let run = |spec| {
            with_fragmented_book(
                spec,
                &[(100_006_000, 10), (100_006_000, 10)],
                true,
                |dex, base, quote, taker| {
                    let quoted = dex.quote_swap_exact_amount_in(base, quote, 200_012_000)?;
                    let executed = dex.swap_exact_amount_in(taker, base, quote, 200_012_000, 0)?;
                    Ok((quoted, executed))
                },
            )
        };

        // Pre-T12: the per-tick quote over-estimates the executed output by 1.
        let (quote, executed) = run(TempoHardfork::T11)?;
        assert_eq!(quote, 200_032_001);
        assert_eq!(executed, 200_032_000);
        assert!(
            quote > executed,
            "pre-T12 quote over-estimates executed output"
        );

        // T12: the per-order quote equals the executed output.
        let (quote, executed) = run(TempoHardfork::T12)?;
        assert_eq!(executed, 200_032_000);
        assert_eq!(quote, executed, "T12 quote must equal executed output");
        Ok(())
    }

    #[test]
    fn test_quote_matches_swap_t12_multi_hop_fragmented() -> eyre::Result<()> {
        with_fragmented_two_hop_books(|dex, token_a, token_b, taker| {
            let amount_in = 200_012_000;
            let quoted = dex.quote_swap_exact_amount_in(token_a, token_b, amount_in)?;
            let executed = dex.swap_exact_amount_in(taker, token_a, token_b, amount_in, quoted)?;
            assert_eq!(quoted, executed, "multi-hop exact-in quote/swap parity");
            Ok(())
        })?;

        with_fragmented_two_hop_books(|dex, token_a, token_b, taker| {
            let amount_out = 150_000_000;
            let quoted = dex.quote_swap_exact_amount_out(token_a, token_b, amount_out)?;
            let executed =
                dex.swap_exact_amount_out(taker, token_a, token_b, amount_out, quoted)?;
            assert_eq!(quoted, executed, "multi-hop exact-out quote/swap parity");
            Ok(())
        })
    }

    #[test]
    fn test_quote_matches_swap_t12_state_side_effects() -> eyre::Result<()> {
        with_storage(TempoHardfork::T12, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin, maker_1, maker_2, taker] = actors();
            let tick = 10;
            let size_1 = 100_000_005;
            let size_2 = 100_000_007;
            let amount_in = size_1 + 1;
            let fund = 1_000_000_000_000_000_000;

            let (base_token, quote_token) = [taker, maker_1, maker_2]
                .into_iter()
                .fold(DexSetup::new(admin), |dex, trader| dex.trader(trader, fund))
                .apply()?;
            let book_key = compute_book_key(base_token, quote_token);
            let order_1 = exchange.place(maker_1, base_token, size_1, true, tick)?;
            let order_2 = exchange.place(maker_2, base_token, size_2, true, tick)?;

            let quoted = exchange.quote_swap_exact_amount_in(base_token, quote_token, amount_in)?;
            let expected_out = base_to_quote(size_1, tick, RoundingDirection::Down)
                .unwrap()
                .checked_add(base_to_quote(1, tick, RoundingDirection::Down).unwrap())
                .unwrap();
            assert_eq!(
                quoted, expected_out,
                "test setup should cross one order boundary"
            );

            let events_before = exchange.emitted_events().len();
            let executed =
                exchange.swap_exact_amount_in(taker, base_token, quote_token, amount_in, quoted)?;
            assert_eq!(executed, quoted);

            assert_eq!(exchange.balance_of(maker_1, base_token)?, size_1);
            assert_eq!(exchange.balance_of(maker_2, base_token)?, 1);
            assert!(
                exchange.get_order(order_1).is_err(),
                "fully filled order deleted"
            );

            let residual = exchange.get_order(order_2)?;
            assert_eq!(residual.remaining(), size_2 - 1);
            assert_eq!(residual.maker(), maker_2);

            assert_eq!(exchange.books[book_key].read()?.best_bid_tick, tick);
            let level = exchange.books[book_key]
                .tick_level_handler(tick, true)
                .read()?;
            assert_eq!(level.links.head, order_2);
            assert_eq!(level.links.tail, order_2);
            assert_eq!(
                level.total_liquidity, 0,
                "stored T12 aggregate stays unused"
            );
            assert_eq!(
                exchange
                    .get_price_level(base_token, tick, true)?
                    .total_liquidity,
                size_2 - 1
            );

            let new_events = &exchange.emitted_events()[events_before..];
            let fill_events: Vec<_> = new_events
                .iter()
                .filter(|event| event.topics()[0] == IStablecoinDEX::OrderFilled::SIGNATURE_HASH)
                .collect();
            assert_eq!(fill_events.len(), 2, "expected full fill then partial fill");

            let expected_full =
                StablecoinDEXEvents::order_filled(order_1, maker_1, taker, size_1, false)
                    .into_log_data();
            let expected_partial =
                StablecoinDEXEvents::order_filled(order_2, maker_2, taker, 1, true).into_log_data();
            assert_eq!(fill_events[0], &expected_full);
            assert_eq!(fill_events[1], &expected_partial);

            Ok(())
        })
    }

    #[test]
    fn test_quote_matches_swap_t12_zero_amount_with_liquidity() -> eyre::Result<()> {
        let book = &[(100_000_005, 10), (100_000_007, 10)];

        with_fragmented_book(TempoHardfork::T12, book, true, |dex, base, quote, taker| {
            assert_eq!(dex.quote_swap_exact_amount_in(base, quote, 0)?, 0);
            assert_eq!(dex.swap_exact_amount_in(taker, base, quote, 0, 0)?, 0);
            assert_eq!(dex.quote_swap_exact_amount_out(base, quote, 0)?, 0);
            assert_eq!(dex.swap_exact_amount_out(taker, base, quote, 0, 0)?, 0);
            Ok(())
        })?;

        with_fragmented_book(
            TempoHardfork::T12,
            book,
            false,
            |dex, base, quote, taker| {
                assert_eq!(dex.quote_swap_exact_amount_in(quote, base, 0)?, 0);
                assert_eq!(dex.swap_exact_amount_in(taker, quote, base, 0, 0)?, 0);
                assert_eq!(dex.quote_swap_exact_amount_out(quote, base, 0)?, 0);
                assert_eq!(dex.swap_exact_amount_out(taker, quote, base, 0, 0)?, 0);
                Ok(())
            },
        )
    }

    /// Quote-vs-swap parity across fragmented book configs and all four per-order
    /// branches (bid/ask × exact-in/exact-out) under T12. The last config spans
    /// multiple ticks to exercise the tick-advancement path in `next_order_after`.
    #[test]
    fn test_quote_matches_swap_t12_parity() -> eyre::Result<()> {
        // Each config is a fragmented book of (size, tick) orders.
        let books: &[&[(u128, i16)]] = &[
            &[(100_000_005, 10), (100_000_007, 10)],
            &[(100_000_003, 20), (100_000_009, 20), (100_000_001, 20)],
            &[(123_456_789, 30), (100_000_000, 30)],
            &[(100_000_001, -10), (100_000_001, -10), (100_000_001, -10)],
            // Multi-tick: crosses two tick levels (exercises next_order_after).
            &[
                (100_000_005, 10),
                (100_000_007, 10),
                (100_000_003, -10),
                (100_000_009, -10),
            ],
        ];

        for book in books {
            let total_base: u128 = book.iter().map(|(s, _)| *s).sum();
            let partial = book[0].0 + book.get(1).map(|(s, _)| *s).unwrap_or(0) / 2;

            for target_base in [total_base, partial] {
                // bids: taker SELLS base exact-in
                check_quote_matches_swap_t12(book, true, true, target_base)?;
                // asks: taker BUYS base exact-out
                check_quote_matches_swap_t12(book, false, false, target_base)?;
            }

            // asks: taker spends the (T12-exact) quote input needed to buy all base
            check_quote_matches_swap_t12(book, false, true, total_base)?;
            // bids: taker targets the quote output of roughly half the base liquidity
            check_quote_matches_swap_t12(book, true, false, total_base / 2)?;
        }
        Ok(())
    }

    #[test]
    fn test_quote_matches_swap_t12_boundary_ticks() -> eyre::Result<()> {
        let boundary_books = [
            [
                (100_000_005, MAX_TICK),
                (100_000_007, 1280),
                (100_000_003, 1270),
            ],
            [
                (100_000_005, MIN_TICK),
                (100_000_007, -1280),
                (100_000_003, -1270),
            ],
        ];

        for book in &boundary_books {
            let total_base = book.iter().map(|(size, _)| *size).sum();
            for maker_is_bid in [true, false] {
                for exact_in in [true, false] {
                    check_quote_matches_swap_t12(book, maker_is_bid, exact_in, total_base)?;
                }
            }
        }

        Ok(())
    }

    #[test]
    fn test_quote_matches_swap_t12_tight_slippage_bounds() -> eyre::Result<()> {
        let book = &[(100_000_005, 10), (100_000_007, 10)];
        let target_base = 100_000_006;

        for maker_is_bid in [true, false] {
            for exact_in in [true, false] {
                // The quote itself is a sufficient slippage bound...
                check_quote_matches_swap_t12(book, maker_is_bid, exact_in, target_base)?;

                // ...and tightening it by one unit reverts the swap.
                let (_, result) =
                    quote_then_swap_t12(book, maker_is_bid, exact_in, target_base, |quoted| {
                        if exact_in { quoted + 1 } else { quoted - 1 }
                    })?;
                let expected = if exact_in {
                    StablecoinDEXError::insufficient_output()
                } else {
                    StablecoinDEXError::max_input_exceeded()
                };
                assert_eq!(result, Err(expected.into()));
            }
        }
        Ok(())
    }

    #[test]
    fn test_quote_matches_swap_t12_flip_order_read_only_advance() -> eyre::Result<()> {
        with_storage(TempoHardfork::T12, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let [admin, maker_flip, maker_next, taker] = actors();
            let tick = 10;
            let flip_tick = 20;
            let amount = MIN_ORDER_AMOUNT;
            let (base_token, quote_token) = [maker_flip, maker_next, taker]
                .into_iter()
                .fold(DexSetup::new(admin), |dex, trader| {
                    dex.trader(trader, 1_000_000_000_000_000_000)
                })
                .apply()?;
            let book_key = compute_book_key(base_token, quote_token);
            let flip_order = exchange
                .place_flip(maker_flip, base_token, amount, true, tick, flip_tick, false)?;
            let next_order = exchange.place(maker_next, base_token, amount + 7, true, tick)?;

            let bid_level_before = exchange.books[book_key]
                .tick_level_handler(tick, true)
                .read()?;
            assert_eq!(bid_level_before.links.head, flip_order);
            assert_eq!(bid_level_before.links.tail, next_order);

            let amount_in = amount + 1;
            let quoted = exchange.quote_swap_exact_amount_in(base_token, quote_token, amount_in)?;
            let expected = base_to_quote(amount, tick, RoundingDirection::Down)
                .unwrap()
                .checked_add(base_to_quote(1, tick, RoundingDirection::Down).unwrap())
                .unwrap();
            assert_eq!(quoted, expected);

            let flip_after_quote = exchange.get_order(flip_order)?;
            assert!(flip_after_quote.is_bid());
            assert_eq!(flip_after_quote.tick(), tick);
            assert_eq!(flip_after_quote.next(), next_order);
            assert_eq!(
                exchange.books[book_key]
                    .tick_level_handler(tick, true)
                    .read()?,
                bid_level_before
            );

            let executed =
                exchange.swap_exact_amount_in(taker, base_token, quote_token, amount_in, quoted)?;
            assert_eq!(executed, quoted);

            let flipped = exchange.get_order(flip_order)?;
            assert!(flipped.is_ask());
            assert_eq!(flipped.tick(), flip_tick);
            assert_eq!(flipped.remaining(), amount);

            assert_eq!(exchange.get_order(next_order)?.remaining(), amount + 6);
            let bid_level_after = exchange.books[book_key]
                .tick_level_handler(tick, true)
                .read()?;
            assert_eq!(bid_level_after.links.head, next_order);
            assert_eq!(bid_level_after.links.tail, next_order);
            assert_eq!(
                bid_level_after.total_liquidity, 0,
                "stored T12 aggregate stays unused"
            );
            assert_eq!(
                exchange
                    .get_price_level(base_token, tick, true)?
                    .total_liquidity,
                amount + 6
            );

            Ok(())
        })
    }

    /// Quotes a T12 swap of `target_base` base against a fresh fragmented `book` (the taker
    /// sells base into bids when `maker_is_bid`, else buys it from asks), then executes it with
    /// slippage bound `bound(quoted)`. Returns the quote and the swap result.
    fn quote_then_swap_t12(
        book: &[(u128, i16)],
        maker_is_bid: bool,
        exact_in: bool,
        target_base: u128,
        bound: impl FnOnce(u128) -> u128,
    ) -> eyre::Result<(u128, Result<u128>)> {
        with_fragmented_book(
            TempoHardfork::T12,
            book,
            maker_is_bid,
            |dex, base, quote, taker| {
                let (token_in, token_out) = if maker_is_bid {
                    (base, quote)
                } else {
                    (quote, base)
                };
                // The swap amount on the side `exact_in` fixes, sized to move `target_base` base.
                let amount = match (maker_is_bid, exact_in) {
                    (true, true) | (false, false) => target_base,
                    (true, false) => dex.quote_swap_exact_amount_in(base, quote, target_base)?,
                    (false, true) => dex.quote_swap_exact_amount_out(quote, base, target_base)?,
                };
                Ok(if exact_in {
                    let quoted = dex.quote_swap_exact_amount_in(token_in, token_out, amount)?;
                    let result =
                        dex.swap_exact_amount_in(taker, token_in, token_out, amount, bound(quoted));
                    (quoted, result)
                } else {
                    let quoted = dex.quote_swap_exact_amount_out(token_in, token_out, amount)?;
                    let result = dex.swap_exact_amount_out(
                        taker,
                        token_in,
                        token_out,
                        amount,
                        bound(quoted),
                    );
                    (quoted, result)
                })
            },
        )
    }

    /// Asserts a T12 quote equals the executed swap when the quote is the slippage bound.
    fn check_quote_matches_swap_t12(
        book: &[(u128, i16)],
        maker_is_bid: bool,
        exact_in: bool,
        target_base: u128,
    ) -> eyre::Result<()> {
        let (quoted, executed) =
            quote_then_swap_t12(book, maker_is_bid, exact_in, target_base, |quoted| quoted)?;
        assert_eq!(
            quoted, executed?,
            "quote/swap parity (book={book:?}, maker_is_bid={maker_is_bid}, exact_in={exact_in}, target_base={target_base})"
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(500))]

        #[test]
        fn proptest_quote_matches_swap_t12_fragmented_books(
            book in prop::collection::vec(
                (
                    MIN_ORDER_AMOUNT..=MIN_ORDER_AMOUNT * 5,
                    (-20i16..=20).prop_map(|n| n * TICK_SPACING),
                ),
                1..=5,
            ),
            maker_is_bid in any::<bool>(),
            exact_in in any::<bool>(),
            target_ppm in 1u16..=1_000,
        ) {
            let total_base = book.iter().map(|(size, _)| *size).sum::<u128>();
            let target_base = (total_base * u128::from(target_ppm) / 1_000).clamp(1, total_base);
            let result = check_quote_matches_swap_t12(&book, maker_is_bid, exact_in, target_base);

            prop_assert!(
                result.is_ok(),
                "quote/swap parity failed for book={book:?}, maker_is_bid={maker_is_bid}, exact_in={exact_in}, target_ppm={target_ppm}: {result:?}",
            );
        }
    }

    /// Liquidity-exhaustion parity (T12): a quote for more than the book holds and
    /// the matching swap MUST both fail with `InsufficientLiquidity`, at the same
    /// boundary. Exercises exact-in (bid) and exact-out (ask) over a fragmented
    /// book, one unit past the total resting liquidity.
    #[test]
    fn test_quote_matches_swap_t12_exhaustion() -> eyre::Result<()> {
        let book: &[(u128, i16)] = &[(100_000_005, 10), (100_000_007, 10)];
        let total_base: u128 = book.iter().map(|(s, _)| *s).sum();
        let expected: TempoPrecompileError = StablecoinDEXError::insufficient_liquidity().into();

        // bids: taker SELLS more base than the book can absorb.
        with_fragmented_book(TempoHardfork::T12, book, true, |dex, base, quote, taker| {
            let over = total_base + 1;
            let q = dex.quote_swap_exact_amount_in(base, quote, over);
            let ex = dex.swap_exact_amount_in(taker, base, quote, over, 0);
            assert_eq!(q.unwrap_err(), expected, "quote error parity");
            assert_eq!(ex.unwrap_err(), expected, "swap error parity");
            Ok(())
        })?;

        // bids: taker asks for one unit more quote than the bids can pay out.
        with_fragmented_book(TempoHardfork::T12, book, true, |dex, base, quote, taker| {
            let max_quote_out = book
                .iter()
                .map(|(size, tick)| base_to_quote(*size, *tick, RoundingDirection::Down).unwrap())
                .sum::<u128>();
            let q = dex.quote_swap_exact_amount_out(base, quote, max_quote_out + 1);
            let ex = dex.swap_exact_amount_out(taker, base, quote, max_quote_out + 1, u128::MAX);
            assert_eq!(q.unwrap_err(), expected, "quote error parity");
            assert_eq!(ex.unwrap_err(), expected, "swap error parity");
            Ok(())
        })?;

        // asks: taker spends enough quote to demand one unit more base than the asks hold.
        with_fragmented_book(
            TempoHardfork::T12,
            book,
            false,
            |dex, base, quote, taker| {
                let over_quote = base_to_quote(total_base * 2, book[0].1, RoundingDirection::Up)
                    .expect("over-liquidity quote should fit");
                let q = dex.quote_swap_exact_amount_in(quote, base, over_quote);
                let ex = dex.swap_exact_amount_in(taker, quote, base, over_quote, 0);
                assert_eq!(q.unwrap_err(), expected, "quote error parity");
                assert_eq!(ex.unwrap_err(), expected, "swap error parity");
                Ok(())
            },
        )?;

        // asks: taker BUYS more base (exact-out) than the book can supply.
        with_fragmented_book(
            TempoHardfork::T12,
            book,
            false,
            |dex, base, quote, taker| {
                let over = total_base + 1;
                let q = dex.quote_swap_exact_amount_out(quote, base, over);
                let ex = dex.swap_exact_amount_out(taker, quote, base, over, u128::MAX);
                assert_eq!(q.unwrap_err(), expected, "quote error parity");
                assert_eq!(ex.unwrap_err(), expected, "swap error parity");
                Ok(())
            },
        )?;

        Ok(())
    }

    // ---------------------------------------------------------------------------------------
    // Hand-encoded events vs the sol!-generated encoding they replaced.
    // ---------------------------------------------------------------------------------------

    /// Runs one hand-written emit_* function and returns the single log it emitted.
    fn emitted_log(emit: impl FnOnce(&mut StablecoinDEX) -> Result<()>) -> LogData {
        with_storage(TempoHardfork::latest(), || {
            let mut dex = StablecoinDEX::new();
            emit(&mut dex).expect("emit succeeds");
            let events = dex.emitted_events();
            assert_eq!(events.len(), 1, "exactly one log emitted");
            events[0].clone()
        })
    }

    const EDGE_TICKS: [i16; 9] = [
        i16::MIN,
        MIN_TICK,
        -TICK_SPACING,
        -1,
        0,
        1,
        TICK_SPACING,
        MAX_TICK,
        i16::MAX,
    ];
    const EDGE_U128: [u128; 5] = [0, 1, MIN_ORDER_AMOUNT, 1u128 << 127, u128::MAX];

    fn arb_edge_u128() -> impl Strategy<Value = u128> {
        prop_oneof![prop::sample::select(EDGE_U128.to_vec()), any::<u128>()]
    }

    fn arb_edge_i16() -> impl Strategy<Value = i16> {
        prop_oneof![prop::sample::select(EDGE_TICKS.to_vec()), any::<i16>()]
    }

    fn arb_edge_address() -> impl Strategy<Value = Address> {
        prop_oneof![
            Just(Address::ZERO),
            Just(Address::repeat_byte(0xff)),
            any::<[u8; 20]>().prop_map(Address::from),
        ]
    }

    #[test]
    fn test_hand_encoded_order_events_match_generated_edge_table() {
        let maker = Address::repeat_byte(0xff);
        let token = Address::ZERO;
        for &order_id in &EDGE_U128 {
            for &amount in &EDGE_U128 {
                for is_bid in [false, true] {
                    for &tick in &EDGE_TICKS {
                        for &flip_tick in &EDGE_TICKS {
                            for is_flip in [false, true] {
                                let hand = emitted_log(|dex| {
                                    dex.emit_order_placed(
                                        order_id, maker, token, amount, is_bid, tick, is_flip,
                                        flip_tick,
                                    )
                                });
                                let generated =
                                    StablecoinDEXEvents::OrderPlaced(IStablecoinDEX::OrderPlaced {
                                        orderId: order_id,
                                        maker,
                                        token,
                                        amount,
                                        isBid: is_bid,
                                        tick,
                                        isFlipOrder: is_flip,
                                        flipTick: flip_tick,
                                    })
                                    .into_log_data();
                                assert_eq!(hand, generated, "OrderPlaced");
                            }

                            let hand = emitted_log(|dex| {
                                dex.emit_order_flipped(
                                    order_id, maker, token, amount, is_bid, tick, flip_tick,
                                )
                            });
                            let generated =
                                StablecoinDEXEvents::OrderFlipped(IStablecoinDEX::OrderFlipped {
                                    orderId: order_id,
                                    maker,
                                    token,
                                    amount,
                                    isBid: is_bid,
                                    tick,
                                    flipTick: flip_tick,
                                })
                                .into_log_data();
                            assert_eq!(hand, generated, "OrderFlipped");
                        }
                    }

                    let hand = emitted_log(|dex| {
                        dex.emit_order_filled(order_id, maker, token, amount, is_bid)
                    });
                    let generated =
                        StablecoinDEXEvents::order_filled(order_id, maker, token, amount, is_bid)
                            .into_log_data();
                    assert_eq!(hand, generated, "OrderFilled");
                }
            }

            let hand = emitted_log(|dex| dex.emit_order_cancelled(order_id));
            let generated = StablecoinDEXEvents::OrderCancelled(IStablecoinDEX::OrderCancelled {
                orderId: order_id,
            })
            .into_log_data();
            assert_eq!(hand, generated, "OrderCancelled");

            for reason in [[0u8; 4], [0xff; 4], [0xde, 0xad, 0xbe, 0xef]] {
                let hand = emitted_log(|dex| dex.emit_flip_failed(order_id, maker, reason));
                let generated = StablecoinDEXEvents::FlipFailed(IStablecoinDEX::FlipFailed {
                    orderId: order_id,
                    maker,
                    reason: FixedBytes::from(reason),
                })
                .into_log_data();
                assert_eq!(hand, generated, "FlipFailed");
            }
        }

        for (key, base, quote) in [
            (B256::ZERO, Address::ZERO, Address::ZERO),
            (
                B256::repeat_byte(0xff),
                Address::repeat_byte(0xff),
                Address::repeat_byte(0x01),
            ),
        ] {
            let hand = emitted_log(|dex| dex.emit_pair_created(key, base, quote));
            let generated =
                StablecoinDEXEvents::PairCreated(IStablecoinDEX::PairCreated { key, base, quote })
                    .into_log_data();
            assert_eq!(hand, generated, "PairCreated");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_hand_encoded_order_placed_matches_generated(
            order_id in arb_edge_u128(),
            maker in arb_edge_address(),
            token in arb_edge_address(),
            amount in arb_edge_u128(),
            is_bid in any::<bool>(),
            tick in arb_edge_i16(),
            is_flip in any::<bool>(),
            flip_tick in arb_edge_i16(),
        ) {
            let hand = emitted_log(|dex| {
                dex.emit_order_placed(order_id, maker, token, amount, is_bid, tick, is_flip, flip_tick)
            });
            let generated = StablecoinDEXEvents::OrderPlaced(IStablecoinDEX::OrderPlaced {
                orderId: order_id,
                maker,
                token,
                amount,
                isBid: is_bid,
                tick,
                isFlipOrder: is_flip,
                flipTick: flip_tick,
            })
            .into_log_data();
            prop_assert_eq!(hand, generated);
        }

        #[test]
        fn proptest_hand_encoded_order_flipped_matches_generated(
            order_id in arb_edge_u128(),
            maker in arb_edge_address(),
            token in arb_edge_address(),
            amount in arb_edge_u128(),
            is_bid in any::<bool>(),
            tick in arb_edge_i16(),
            flip_tick in arb_edge_i16(),
        ) {
            let hand = emitted_log(|dex| {
                dex.emit_order_flipped(order_id, maker, token, amount, is_bid, tick, flip_tick)
            });
            let generated = StablecoinDEXEvents::OrderFlipped(IStablecoinDEX::OrderFlipped {
                orderId: order_id,
                maker,
                token,
                amount,
                isBid: is_bid,
                tick,
                flipTick: flip_tick,
            })
            .into_log_data();
            prop_assert_eq!(hand, generated);
        }

        #[test]
        fn proptest_hand_encoded_order_filled_matches_generated(
            order_id in arb_edge_u128(),
            maker in arb_edge_address(),
            taker in arb_edge_address(),
            amount_filled in arb_edge_u128(),
            partial_fill in any::<bool>(),
        ) {
            let hand = emitted_log(|dex| {
                dex.emit_order_filled(order_id, maker, taker, amount_filled, partial_fill)
            });
            let generated = StablecoinDEXEvents::OrderFilled(IStablecoinDEX::OrderFilled {
                orderId: order_id,
                maker,
                taker,
                amountFilled: amount_filled,
                partialFill: partial_fill,
            })
            .into_log_data();
            prop_assert_eq!(hand, generated);
        }

        #[test]
        fn proptest_hand_encoded_order_cancelled_matches_generated(order_id in arb_edge_u128()) {
            let hand = emitted_log(|dex| dex.emit_order_cancelled(order_id));
            let generated = StablecoinDEXEvents::OrderCancelled(IStablecoinDEX::OrderCancelled {
                orderId: order_id,
            })
            .into_log_data();
            prop_assert_eq!(hand, generated);
        }

        #[test]
        fn proptest_hand_encoded_pair_created_matches_generated(
            key in any::<[u8; 32]>(),
            base in arb_edge_address(),
            quote in arb_edge_address(),
        ) {
            let key = B256::from(key);
            let hand = emitted_log(|dex| dex.emit_pair_created(key, base, quote));
            let generated = StablecoinDEXEvents::PairCreated(IStablecoinDEX::PairCreated {
                key,
                base,
                quote,
            })
            .into_log_data();
            prop_assert_eq!(hand, generated);
        }

        #[test]
        fn proptest_hand_encoded_flip_failed_matches_generated(
            order_id in arb_edge_u128(),
            maker in arb_edge_address(),
            reason in any::<[u8; 4]>(),
        ) {
            let hand = emitted_log(|dex| dex.emit_flip_failed(order_id, maker, reason));
            let generated = StablecoinDEXEvents::FlipFailed(IStablecoinDEX::FlipFailed {
                orderId: order_id,
                maker,
                reason: FixedBytes::from(reason),
            })
            .into_log_data();
            prop_assert_eq!(hand, generated);
        }
    }
}

//! ABI dispatch for the [`StablecoinDEX`] precompile.

use alloy::{
    primitives::{Address, B256, Bytes},
    sol_types::{SolCall, SolError},
};
use evm2::{
    precompile::PrecompileOutput,
    precompiles::{PrecompileError, PrecompileHalt, PrecompileResult},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::IStablecoinDEX;

use crate::{
    EncodePrecompileResult, Precompile, StaticCallNotAllowed,
    error::TempoPrecompileError,
    input_cost,
    stablecoin_dex::{
        MAX_TICK, MIN_ORDER_AMOUNT, MIN_TICK, Order, PRICE_SCALE, StablecoinDEX, TICK_SPACING,
        TickLevel,
        orderbook::{BookId, OrderbookData, compute_book_key},
        set_dex_preserve_mode,
    },
};

static ZERO_WORD: [u8; 32] = [0u8; 32];

#[inline]
fn decode_err() -> PrecompileResult {
    Err(PrecompileError::Revert(Bytes::new()))
}

#[inline]
fn check_static_len(
    calldata: &[u8],
    words: usize,
    strict: bool,
    allow_trailing: bool,
) -> Result<&[u8], PrecompileResult> {
    let expected = 4 + words * 32;
    if calldata.len() < expected || (strict && !allow_trailing && calldata.len() != expected) {
        return Err(decode_err());
    }
    Ok(&calldata[4..expected])
}

#[inline]
fn word_at(args: &[u8], idx: usize) -> &[u8; 32] {
    let start = idx * 32;
    args[start..start + 32]
        .try_into()
        .expect("static ABI slice length validated")
}

#[inline]
fn decode_address(w: &[u8; 32], strict: bool) -> Result<Address, PrecompileResult> {
    if strict && w[..12] != [0u8; 12] {
        return Err(decode_err());
    }
    Ok(Address::from_slice(&w[12..32]))
}

#[inline]
fn decode_u128(w: &[u8; 32], strict: bool) -> Result<u128, PrecompileResult> {
    if strict && w[..16] != [0u8; 16] {
        return Err(decode_err());
    }
    Ok(u128::from_be_bytes(
        w[16..32].try_into().expect("16-byte slice"),
    ))
}

#[inline]
fn decode_bool(w: &[u8; 32], strict: bool) -> Result<bool, PrecompileResult> {
    if strict {
        if w[..31] != [0u8; 31] || w[31] > 1 {
            return Err(decode_err());
        }
        Ok(w[31] != 0)
    } else {
        Ok(*w != [0u8; 32])
    }
}

#[inline]
fn decode_i16(w: &[u8; 32], strict: bool) -> Result<i16, PrecompileResult> {
    let val = i16::from_be_bytes([w[30], w[31]]);
    if strict {
        let sign_word = if val < 0 { [0xffu8; 30] } else { [0x00u8; 30] };
        if w[..30] != sign_word {
            return Err(decode_err());
        }
    }
    Ok(val)
}

#[inline]
fn decode_u32(w: &[u8; 32], strict: bool) -> Result<u32, PrecompileResult> {
    if strict && w[..28] != [0u8; 28] {
        return Err(decode_err());
    }
    Ok(u32::from_be_bytes([w[28], w[29], w[30], w[31]]))
}

#[inline]
fn decode_b256(w: &[u8; 32]) -> B256 {
    B256::new(*w)
}

#[inline]
fn encode_u128(v: u128) -> Bytes {
    if v == 0 {
        return Bytes::from_static(&ZERO_WORD);
    }
    let mut buf = [0u8; 32];
    buf[16..32].copy_from_slice(&v.to_be_bytes());
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn encode_u64(v: u64) -> Bytes {
    if v == 0 {
        return Bytes::from_static(&ZERO_WORD);
    }
    let mut buf = [0u8; 32];
    buf[24..32].copy_from_slice(&v.to_be_bytes());
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn encode_u32(v: u32) -> Bytes {
    if v == 0 {
        return Bytes::from_static(&ZERO_WORD);
    }
    let mut buf = [0u8; 32];
    buf[28..32].copy_from_slice(&v.to_be_bytes());
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn write_i16_word(dst: &mut [u8], v: i16) {
    if v < 0 {
        dst[..30].fill(0xff);
    }
    dst[30..32].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn encode_i16(v: i16) -> Bytes {
    if v == 0 {
        return Bytes::from_static(&ZERO_WORD);
    }
    let mut buf = [0u8; 32];
    write_i16_word(&mut buf, v);
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn encode_b256(v: B256) -> Bytes {
    Bytes::copy_from_slice(v.as_slice())
}

#[inline]
fn encode_tick_level(level: TickLevel) -> Bytes {
    let mut buf = [0u8; 96];
    buf[16..32].copy_from_slice(&level.links.head.to_be_bytes());
    buf[48..64].copy_from_slice(&level.links.tail.to_be_bytes());
    buf[80..96].copy_from_slice(&level.total_liquidity.to_be_bytes());
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn encode_order(order: Order) -> Bytes {
    let mut buf = [0u8; 352];
    buf[16..32].copy_from_slice(&order.order_id.to_be_bytes());
    buf[44..64].copy_from_slice(order.maker.as_slice());
    buf[64..96].copy_from_slice(order.book_key.as_slice());
    buf[127] = u8::from(order.is_bid);
    write_i16_word(&mut buf[128..160], order.tick);
    buf[176..192].copy_from_slice(&order.amount.to_be_bytes());
    buf[208..224].copy_from_slice(&order.remaining.to_be_bytes());
    buf[240..256].copy_from_slice(&order.prev.to_be_bytes());
    buf[272..288].copy_from_slice(&order.next.to_be_bytes());
    buf[319] = u8::from(order.is_flip);
    write_i16_word(&mut buf[320..352], order.flip_tick);
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn encode_orderbook(book: OrderbookData) -> Bytes {
    let mut buf = [0u8; 128];
    buf[12..32].copy_from_slice(book.base.as_slice());
    buf[44..64].copy_from_slice(book.quote.as_slice());
    write_i16_word(&mut buf[64..96], book.best_bid_tick);
    write_i16_word(&mut buf[96..128], book.best_ask_tick);
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn encode_book_index(index: Option<u32>) -> Bytes {
    let mut buf = [0u8; 64];
    buf[31] = u8::from(index.is_some());
    let val = index.unwrap_or(*BookId::UNSET);
    buf[60..64].copy_from_slice(&val.to_be_bytes());
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn begin_mutate(dex: &mut StablecoinDEX, spec: TempoHardfork) -> Result<(), PrecompileResult> {
    if dex.storage.is_static() {
        return Err(if !spec.is_t12() {
            Err(PrecompileError::Revert(
                StaticCallNotAllowed {}.abi_encode().into(),
            ))
        } else {
            TempoPrecompileError::StaticCallNotAllowed.into_precompile_result()
        });
    }
    if spec.is_t7()
        && let Err(e) = set_dex_preserve_mode()
    {
        return Err(e.into_precompile_result());
    }
    Ok(())
}

impl Precompile for StablecoinDEX {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        let spec = self.storage.spec();
        if input_cost(spec, calldata.len())
            .and_then(|cost| self.storage.deduct_gas(cost))
            .is_err()
        {
            return Err(PrecompileHalt::OutOfGas.into());
        }

        let Some(&selector) = calldata.first_chunk::<4>() else {
            return if spec.is_t1() {
                Err(PrecompileError::Revert(Bytes::new()))
            } else {
                Err(PrecompileHalt::Other("Invalid input: missing function selector".into()).into())
            };
        };

        let strict = spec.is_t11();
        let allow_trailing = spec.is_t12();

        match selector {
            IStablecoinDEX::swapExactAmountInCall::SELECTOR => {
                let args = match check_static_len(calldata, 4, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (token_in, token_out, amount_in, min_amount_out) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_address(word_at(args, 1), strict),
                    decode_u128(word_at(args, 2), strict),
                    decode_u128(word_at(args, 3), strict),
                ) {
                    (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
                    _ => return decode_err(),
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.swap_exact_amount_in_with_spec(
                    msg_sender,
                    token_in,
                    token_out,
                    amount_in,
                    min_amount_out,
                    spec,
                )
                .encode_precompile_result(encode_u128)
            }
            IStablecoinDEX::swapExactAmountOutCall::SELECTOR => {
                let args = match check_static_len(calldata, 4, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (token_in, token_out, amount_out, max_amount_in) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_address(word_at(args, 1), strict),
                    decode_u128(word_at(args, 2), strict),
                    decode_u128(word_at(args, 3), strict),
                ) {
                    (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
                    _ => return decode_err(),
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.swap_exact_amount_out_with_spec(
                    msg_sender,
                    token_in,
                    token_out,
                    amount_out,
                    max_amount_in,
                    spec,
                )
                .encode_precompile_result(encode_u128)
            }
            IStablecoinDEX::placeCall::SELECTOR => {
                let args = match check_static_len(calldata, 4, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (token, amount, is_bid, tick) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_u128(word_at(args, 1), strict),
                    decode_bool(word_at(args, 2), strict),
                    decode_i16(word_at(args, 3), strict),
                ) {
                    (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
                    _ => return decode_err(),
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.place_with_spec(msg_sender, token, amount, is_bid, tick, spec)
                    .encode_precompile_result(encode_u128)
            }
            IStablecoinDEX::placeFlipCall::SELECTOR => {
                let args = match check_static_len(calldata, 5, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (token, amount, is_bid, tick, flip_tick) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_u128(word_at(args, 1), strict),
                    decode_bool(word_at(args, 2), strict),
                    decode_i16(word_at(args, 3), strict),
                    decode_i16(word_at(args, 4), strict),
                ) {
                    (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => (a, b, c, d, e),
                    _ => return decode_err(),
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.place_flip_with_spec(
                    msg_sender, token, amount, is_bid, tick, flip_tick, false, spec,
                )
                .encode_precompile_result(encode_u128)
            }
            IStablecoinDEX::cancelCall::SELECTOR => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let order_id = match decode_u128(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.cancel_with_spec(msg_sender, order_id, spec)
                    .encode_precompile_result(|()| Bytes::new())
            }
            IStablecoinDEX::quoteSwapExactAmountInCall::SELECTOR => {
                let args = match check_static_len(calldata, 3, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (token_in, token_out, amount_in) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_address(word_at(args, 1), strict),
                    decode_u128(word_at(args, 2), strict),
                ) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    _ => return decode_err(),
                };
                self.quote_swap_exact_amount_in_with_spec(token_in, token_out, amount_in, spec)
                    .encode_precompile_result(encode_u128)
            }
            IStablecoinDEX::quoteSwapExactAmountOutCall::SELECTOR => {
                let args = match check_static_len(calldata, 3, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (token_in, token_out, amount_out) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_address(word_at(args, 1), strict),
                    decode_u128(word_at(args, 2), strict),
                ) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    _ => return decode_err(),
                };
                self.quote_swap_exact_amount_out_with_spec(token_in, token_out, amount_out, spec)
                    .encode_precompile_result(encode_u128)
            }
            IStablecoinDEX::getTickLevelCall::SELECTOR => {
                let args = match check_static_len(calldata, 3, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (base, tick, is_bid) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_i16(word_at(args, 1), strict),
                    decode_bool(word_at(args, 2), strict),
                ) {
                    (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                    _ => return decode_err(),
                };
                self.get_price_level_with_spec(base, tick, is_bid, spec)
                    .encode_precompile_result(encode_tick_level)
            }
            IStablecoinDEX::getOrderCall::SELECTOR => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let order_id = match decode_u128(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                self.get_order_with_spec(order_id, spec)
                    .encode_precompile_result(encode_order)
            }
            IStablecoinDEX::balanceOfCall::SELECTOR => {
                let args = match check_static_len(calldata, 2, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (user, token) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_address(word_at(args, 1), strict),
                ) {
                    (Ok(a), Ok(b)) => (a, b),
                    _ => return decode_err(),
                };
                self.balance_of(user, token)
                    .encode_precompile_result(encode_u128)
            }
            IStablecoinDEX::withdrawCall::SELECTOR => {
                let args = match check_static_len(calldata, 2, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (token, amount) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_u128(word_at(args, 1), strict),
                ) {
                    (Ok(a), Ok(b)) => (a, b),
                    _ => return decode_err(),
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.withdraw_with_spec(msg_sender, token, amount, spec)
                    .encode_precompile_result(|()| Bytes::new())
            }
            IStablecoinDEX::nextOrderIdCall::SELECTOR => {
                if let Err(e) = check_static_len(calldata, 0, strict, allow_trailing) {
                    return e;
                }
                self.next_order_id().encode_precompile_result(encode_u128)
            }
            IStablecoinDEX::pairKeyCall::SELECTOR => {
                let args = match check_static_len(calldata, 2, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let (token_a, token_b) = match (
                    decode_address(word_at(args, 0), strict),
                    decode_address(word_at(args, 1), strict),
                ) {
                    (Ok(a), Ok(b)) => (a, b),
                    _ => return decode_err(),
                };
                Ok(PrecompileOutput::new(encode_b256(compute_book_key(
                    token_a, token_b,
                ))))
            }
            IStablecoinDEX::booksCall::SELECTOR => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let pair_key = decode_b256(word_at(args, 0));
                self.book_data(pair_key)
                    .encode_precompile_result(encode_orderbook)
            }
            IStablecoinDEX::createPairCall::SELECTOR => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let base = match decode_address(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.create_pair(base).encode_precompile_result(encode_b256)
            }
            IStablecoinDEX::cancelStaleOrderCall::SELECTOR => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let order_id = match decode_u128(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.cancel_stale_order_with_spec(order_id, spec)
                    .encode_precompile_result(|()| Bytes::new())
            }
            IStablecoinDEX::MIN_TICKCall::SELECTOR => {
                if let Err(e) = check_static_len(calldata, 0, strict, allow_trailing) {
                    return e;
                }
                Ok(PrecompileOutput::new(encode_i16(MIN_TICK)))
            }
            IStablecoinDEX::MAX_TICKCall::SELECTOR => {
                if let Err(e) = check_static_len(calldata, 0, strict, allow_trailing) {
                    return e;
                }
                Ok(PrecompileOutput::new(encode_i16(MAX_TICK)))
            }
            IStablecoinDEX::TICK_SPACINGCall::SELECTOR => {
                if let Err(e) = check_static_len(calldata, 0, strict, allow_trailing) {
                    return e;
                }
                Ok(PrecompileOutput::new(encode_i16(TICK_SPACING)))
            }
            IStablecoinDEX::PRICE_SCALECall::SELECTOR => {
                if let Err(e) = check_static_len(calldata, 0, strict, allow_trailing) {
                    return e;
                }
                Ok(PrecompileOutput::new(encode_u32(PRICE_SCALE)))
            }
            IStablecoinDEX::MIN_ORDER_AMOUNTCall::SELECTOR => {
                if let Err(e) = check_static_len(calldata, 0, strict, allow_trailing) {
                    return e;
                }
                Ok(PrecompileOutput::new(encode_u128(MIN_ORDER_AMOUNT)))
            }
            IStablecoinDEX::MIN_PRICECall::SELECTOR => {
                if let Err(e) = check_static_len(calldata, 0, strict, allow_trailing) {
                    return e;
                }
                Ok(PrecompileOutput::new(encode_u32(self.min_price())))
            }
            IStablecoinDEX::MAX_PRICECall::SELECTOR => {
                if let Err(e) = check_static_len(calldata, 0, strict, allow_trailing) {
                    return e;
                }
                Ok(PrecompileOutput::new(encode_u32(self.max_price())))
            }
            IStablecoinDEX::tickToPriceCall::SELECTOR => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let tick = match decode_i16(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                self.tick_to_price_with_spec(tick, spec)
                    .encode_precompile_result(encode_u32)
            }
            IStablecoinDEX::priceToTickCall::SELECTOR => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let price = match decode_u32(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                self.price_to_tick_with_spec(price, spec)
                    .encode_precompile_result(encode_i16)
            }
            IStablecoinDEX::storageCreditsCall::SELECTOR if spec.is_t7() => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let user = match decode_address(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                self.storage_credits(user)
                    .encode_precompile_result(encode_u64)
            }
            IStablecoinDEX::bookIndexForKeyCall::SELECTOR if spec.is_t8() => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let book_key = decode_b256(word_at(args, 0));
                self.book_key_index(book_key)
                    .encode_precompile_result(encode_book_index)
            }
            IStablecoinDEX::bookKeyForIndexCall::SELECTOR if spec.is_t8() => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let index = match decode_u32(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                self.book_key_for_index(index)
                    .encode_precompile_result(encode_b256)
            }
            IStablecoinDEX::setBookIndexCall::SELECTOR if spec.is_t8() => {
                let args = match check_static_len(calldata, 1, strict, allow_trailing) {
                    Ok(a) => a,
                    Err(e) => return e,
                };
                let index = match decode_u32(word_at(args, 0), strict) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                if let Err(e) = begin_mutate(self, spec) {
                    return e;
                }
                self.set_book_index(index)
                    .encode_precompile_result(|()| Bytes::new())
            }
            _ => self
                .storage
                .error_result(TempoPrecompileError::UnknownFunctionSelector(selector)),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Precompile,
        stablecoin_dex::{IStablecoinDEX, MIN_ORDER_AMOUNT, StablecoinDEX},
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{DexSetup, assert_full_coverage, check_selector_coverage, with_storage},
    };
    use alloy::{
        primitives::Address,
        sol_types::{SolCall, SolValue},
    };
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::IStablecoinDEX::IStablecoinDEXCalls;

    /// Setup a basic exchange with tokens and liquidity for swap tests
    fn setup_exchange_with_liquidity() -> eyre::Result<(StablecoinDEX, Address, Address, Address)> {
        let mut exchange = StablecoinDEX::initialized()?;

        let admin = Address::random();
        let user = Address::random();
        let (base, quote) = DexSetup::new(admin).trader(user, 200_000_000).apply()?;

        // Place an order to provide liquidity
        exchange.place(user, base, MIN_ORDER_AMOUNT, true, 0)?;

        Ok((exchange, base, quote, user))
    }

    #[test]
    fn test_place_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::random();
            let token = Address::random();

            let call = IStablecoinDEX::placeCall {
                token,
                amount: 100u128,
                isBid: true,
                tick: 0,
            };
            let calldata = call.abi_encode();

            // The selector dispatches and the intentionally incomplete setup is rejected by
            // business logic.
            let result = exchange.call(&calldata, sender);
            assert!(matches!(result, Err(evm2::PrecompileError::Revert(_))));

            Ok(())
        })
    }

    #[test]
    fn test_place_flip_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::random();
            let token = Address::random();

            let call = IStablecoinDEX::placeFlipCall {
                token,
                amount: 100u128,
                isBid: true,
                tick: 0,
                flipTick: 10,
            };
            let calldata = call.abi_encode();

            // The selector dispatches and the intentionally incomplete setup is rejected by
            // business logic.
            let result = exchange.call(&calldata, sender);
            assert!(matches!(result, Err(evm2::PrecompileError::Revert(_))));

            Ok(())
        })
    }

    #[test]
    fn test_balance_of_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::random();
            let token = Address::random();
            let user = Address::random();

            let call = IStablecoinDEX::balanceOfCall { user, token };
            let calldata = call.abi_encode();

            // Should dispatch to balance_of function and succeed (returns 0 for uninitialized)
            let result = exchange.call(&calldata, sender);
            assert!(result.is_ok());

            Ok(())
        })
    }

    #[test]
    fn test_min_price() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::ZERO;
            let call = IStablecoinDEX::MIN_PRICECall {};
            let calldata = call.abi_encode();

            let result = exchange.call(&calldata, sender);
            assert!(result.is_ok());

            let output = result?.into_bytes();
            let returned_value = u32::abi_decode(&output)?;

            assert_eq!(returned_value, 98_000, "MIN_PRICE should be 98_000");
            Ok(())
        })
    }

    #[test]
    fn test_tick_spacing() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::ZERO;
            let call = IStablecoinDEX::TICK_SPACINGCall {};
            let calldata = call.abi_encode();

            let result = exchange.call(&calldata, sender);
            assert!(result.is_ok());

            let output = result?.into_bytes();
            let returned_value = i16::abi_decode(&output)?;

            let expected = crate::stablecoin_dex::TICK_SPACING;
            assert_eq!(
                returned_value, expected,
                "TICK_SPACING should be {expected}"
            );
            Ok(())
        })
    }

    #[test]
    fn test_max_price() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::ZERO;
            let call = IStablecoinDEX::MAX_PRICECall {};
            let calldata = call.abi_encode();

            let result = exchange.call(&calldata, sender);
            assert!(result.is_ok());

            let output = result?.into_bytes();
            let returned_value = u32::abi_decode(&output)?;

            assert_eq!(returned_value, 102_000, "MAX_PRICE should be 102_000");
            Ok(())
        })
    }

    #[test]
    fn test_create_pair_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::random();
            let base = Address::repeat_byte(2u8);

            let call = IStablecoinDEX::createPairCall { base };
            let calldata = call.abi_encode();

            // The selector dispatches and the intentionally invalid pair is rejected by business
            // logic.
            let result = exchange.call(&calldata, sender);
            assert!(matches!(result, Err(evm2::PrecompileError::Revert(_))));
            Ok(())
        })
    }

    #[test]
    fn test_withdraw_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::random();
            let token = Address::random();

            let call = IStablecoinDEX::withdrawCall {
                token,
                amount: 100u128,
            };
            let calldata = call.abi_encode();

            // The selector dispatches and the missing balance is rejected by business logic.
            let result = exchange.call(&calldata, sender);
            assert!(matches!(result, Err(evm2::PrecompileError::Revert(_))));

            Ok(())
        })
    }

    #[test]
    fn test_cancel_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut exchange = StablecoinDEX::initialized()?;

            let sender = Address::random();

            let call = IStablecoinDEX::cancelCall { orderId: 1u128 };
            let calldata = call.abi_encode();

            // The selector dispatches and the missing order is rejected by business logic.
            let result = exchange.call(&calldata, sender);
            assert!(matches!(result, Err(evm2::PrecompileError::Revert(_))));
            Ok(())
        })
    }

    #[test]
    fn test_swap_exact_amount_in_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let (mut exchange, base_token, quote_token, user) = setup_exchange_with_liquidity()?;

            // Set balance for the swapper
            exchange.set_balance(user, base_token, 1_000_000u128)?;

            let call = IStablecoinDEX::swapExactAmountInCall {
                tokenIn: base_token,
                tokenOut: quote_token,
                amountIn: 100_000u128,
                minAmountOut: 90_000u128,
            };
            let calldata = call.abi_encode();

            // Should dispatch to swap_exact_amount_in function and succeed
            let result = exchange.call(&calldata, user);
            assert!(result.is_ok());

            Ok(())
        })
    }

    #[test]
    fn test_swap_exact_amount_out_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let (mut exchange, base_token, quote_token, user) = setup_exchange_with_liquidity()?;

            // Place an ask order to provide liquidity for selling base
            exchange.place(user, base_token, MIN_ORDER_AMOUNT, false, 0)?;

            // Set balance for the swapper
            exchange.set_balance(user, quote_token, 1_000_000u128)?;

            let call = IStablecoinDEX::swapExactAmountOutCall {
                tokenIn: quote_token,
                tokenOut: base_token,
                amountOut: 50_000u128,
                maxAmountIn: 60_000u128,
            };
            let calldata = call.abi_encode();

            // Should dispatch to swap_exact_amount_out function and succeed
            let result = exchange.call(&calldata, user);
            assert!(result.is_ok());

            Ok(())
        })
    }

    #[test]
    fn test_quote_swap_exact_amount_in_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let (mut exchange, base_token, quote_token, _user) = setup_exchange_with_liquidity()?;

            let sender = Address::random();

            let call = IStablecoinDEX::quoteSwapExactAmountInCall {
                tokenIn: base_token,
                tokenOut: quote_token,
                amountIn: 100_000u128,
            };
            let calldata = call.abi_encode();

            // Should dispatch to quote_swap_exact_amount_in function and succeed
            let result = exchange.call(&calldata, sender);
            assert!(result.is_ok());

            Ok(())
        })
    }

    #[test]
    fn test_quote_swap_exact_amount_out_call() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let (mut exchange, base_token, quote_token, user) = setup_exchange_with_liquidity()?;

            // Place an ask order to provide liquidity for selling base
            exchange.place(user, base_token, MIN_ORDER_AMOUNT, false, 0)?;

            let sender = Address::random();

            let call = IStablecoinDEX::quoteSwapExactAmountOutCall {
                tokenIn: quote_token,
                tokenOut: base_token,
                amountOut: 50_000u128,
            };
            let calldata = call.abi_encode();

            // Should dispatch to quote_swap_exact_amount_out function and succeed
            let result = exchange.call(&calldata, sender);
            assert!(result.is_ok());

            Ok(())
        })
    }

    #[test]
    fn stablecoin_dex_test_selector_coverage() -> eyre::Result<()> {
        with_storage(TempoHardfork::T8, || {
            let mut exchange = StablecoinDEX::new();

            let unsupported = check_selector_coverage(
                &mut exchange,
                IStablecoinDEXCalls::SELECTORS,
                "IStablecoinDEX",
                IStablecoinDEXCalls::name_by_selector,
            );

            // All selectors should be supported
            assert_full_coverage([unsupported]);

            Ok(())
        })
    }

    // ---------------------------------------------------------------------------------------
    // Differential tests: hand-written ABI decoding vs the sol!-generated decoder it replaced.
    // ---------------------------------------------------------------------------------------

    use super::{decode_address, decode_bool, decode_i16, decode_u32, decode_u128};
    use crate::dispatch::abi_decoder_config_for_spec;
    use alloy::{primitives::B256, sol_types::SolInterface};
    use evm2::precompiles::{PrecompileError, PrecompileResult};
    use proptest::prelude::*;
    use std::collections::HashMap;

    /// Hardforks whose decoding rules differ (lenient, T1 selector handling, strict from T11,
    /// strict with trailing bytes from T12) plus the latest one.
    const DECODE_SPECS: [TempoHardfork; 6] = [
        TempoHardfork::Genesis,
        TempoHardfork::T1,
        TempoHardfork::T10,
        TempoHardfork::T11,
        TempoHardfork::T12,
        TempoHardfork::latest(),
    ];

    const DIFF_SENDER: Address = Address::repeat_byte(0x5e);

    /// Argument values used to build canonical calldata for every handled selector.
    #[derive(Clone, Copy)]
    struct ArgVals {
        a: Address,
        b: Address,
        x: u128,
        y: u128,
        flag: bool,
        t: i16,
        u: i16,
        p: u32,
        k: B256,
    }

    const ARG_SETS: [ArgVals; 3] = [
        ArgVals {
            a: Address::repeat_byte(0x11),
            b: Address::repeat_byte(0xee),
            x: (1u128 << 127) | 7,
            y: 1,
            flag: true,
            t: -300,
            u: 300,
            p: 0x8000_0001,
            k: B256::repeat_byte(0xc3),
        },
        ArgVals {
            a: Address::ZERO,
            b: Address::repeat_byte(0x01),
            x: 0,
            y: u128::MAX,
            flag: false,
            t: i16::MAX,
            u: i16::MIN,
            p: u32::MAX,
            k: B256::ZERO,
        },
        ArgVals {
            a: Address::repeat_byte(0xff),
            b: Address::ZERO,
            x: u128::MAX,
            y: 0,
            flag: true,
            t: i16::MIN,
            u: -1,
            p: 0,
            k: B256::repeat_byte(0xff),
        },
    ];

    type Gate = fn(TempoHardfork) -> bool;

    /// Every selector the hand-written dispatcher handles, with the hardfork gate it applies.
    fn handled_calls(v: ArgVals) -> Vec<(IStablecoinDEXCalls, Gate)> {
        use IStablecoinDEX as I;
        use IStablecoinDEXCalls as C;
        let always: Gate = |_| true;
        let t7: Gate = |s| s.is_t7();
        let t8: Gate = |s| s.is_t8();
        vec![
            (
                C::swapExactAmountIn(I::swapExactAmountInCall {
                    tokenIn: v.a,
                    tokenOut: v.b,
                    amountIn: v.x,
                    minAmountOut: v.y,
                }),
                always,
            ),
            (
                C::swapExactAmountOut(I::swapExactAmountOutCall {
                    tokenIn: v.a,
                    tokenOut: v.b,
                    amountOut: v.x,
                    maxAmountIn: v.y,
                }),
                always,
            ),
            (
                C::place(I::placeCall {
                    token: v.a,
                    amount: v.x,
                    isBid: v.flag,
                    tick: v.t,
                }),
                always,
            ),
            (
                C::placeFlip(I::placeFlipCall {
                    token: v.a,
                    amount: v.x,
                    isBid: v.flag,
                    tick: v.t,
                    flipTick: v.u,
                }),
                always,
            ),
            (C::cancel(I::cancelCall { orderId: v.x }), always),
            (
                C::quoteSwapExactAmountIn(I::quoteSwapExactAmountInCall {
                    tokenIn: v.a,
                    tokenOut: v.b,
                    amountIn: v.x,
                }),
                always,
            ),
            (
                C::quoteSwapExactAmountOut(I::quoteSwapExactAmountOutCall {
                    tokenIn: v.a,
                    tokenOut: v.b,
                    amountOut: v.y,
                }),
                always,
            ),
            (
                C::getTickLevel(I::getTickLevelCall {
                    base: v.a,
                    tick: v.t,
                    isBid: v.flag,
                }),
                always,
            ),
            (C::getOrder(I::getOrderCall { orderId: v.x }), always),
            (
                C::balanceOf(I::balanceOfCall {
                    user: v.a,
                    token: v.b,
                }),
                always,
            ),
            (
                C::withdraw(I::withdrawCall {
                    token: v.a,
                    amount: v.x,
                }),
                always,
            ),
            (C::nextOrderId(I::nextOrderIdCall {}), always),
            (
                C::pairKey(I::pairKeyCall {
                    tokenA: v.a,
                    tokenB: v.b,
                }),
                always,
            ),
            (C::books(I::booksCall { pairKey: v.k }), always),
            (C::createPair(I::createPairCall { base: v.a }), always),
            (
                C::cancelStaleOrder(I::cancelStaleOrderCall { orderId: v.y }),
                always,
            ),
            (C::MIN_TICK(I::MIN_TICKCall {}), always),
            (C::MAX_TICK(I::MAX_TICKCall {}), always),
            (C::TICK_SPACING(I::TICK_SPACINGCall {}), always),
            (C::PRICE_SCALE(I::PRICE_SCALECall {}), always),
            (C::MIN_ORDER_AMOUNT(I::MIN_ORDER_AMOUNTCall {}), always),
            (C::MIN_PRICE(I::MIN_PRICECall {}), always),
            (C::MAX_PRICE(I::MAX_PRICECall {}), always),
            (C::tickToPrice(I::tickToPriceCall { tick: v.u }), always),
            (C::priceToTick(I::priceToTickCall { price: v.p }), always),
            (C::storageCredits(I::storageCreditsCall { user: v.b }), t7),
            (
                C::bookIndexForKey(I::bookIndexForKeyCall { bookKey: v.k }),
                t8,
            ),
            (
                C::bookKeyForIndex(I::bookKeyForIndexCall { index: v.p }),
                t8,
            ),
            (C::setBookIndex(I::setBookIndexCall { index: v.p }), t8),
        ]
    }

    /// Comparable view of a dispatch result. Gas is not compared because input cost depends on
    /// the calldata length.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Outcome {
        Ok(alloy::primitives::Bytes),
        /// Empty revert: what both the generated and the hand decoder return on a decode error.
        DecodeError,
        Revert(alloy::primitives::Bytes),
        Other(String),
    }

    fn outcome(result: PrecompileResult) -> Outcome {
        match result {
            Ok(out) => Outcome::Ok(out.into_bytes()),
            Err(PrecompileError::Revert(bytes)) if bytes.is_empty() => Outcome::DecodeError,
            Err(PrecompileError::Revert(bytes)) => Outcome::Revert(bytes),
            Err(other) => Outcome::Other(format!("{other:?}")),
        }
    }

    /// Dispatches calldata through [StablecoinDEX::call] on fresh storage.
    fn dispatch_fresh(spec: TempoHardfork, data: &[u8]) -> Outcome {
        let mut storage = HashMapStorageProvider::new_with_spec(1, spec);
        StorageCtx::enter(&mut storage, || {
            let mut dex = StablecoinDEX::initialized().expect("dex initializes");
            outcome(dex.call(data, DIFF_SENDER))
        })
    }

    /// Checks one calldata blob: the hand decoder must reject exactly what the generated
    /// decoder rejects, and an accepted input must behave like the canonical re-encoding of
    /// the values the generated decoder produced (which pins the decoded values end to end).
    fn assert_matches_generated(
        spec: TempoHardfork,
        data: &[u8],
        canonical_cache: &mut HashMap<Vec<u8>, Outcome>,
        what: &str,
    ) {
        let generated =
            IStablecoinDEXCalls::abi_decode_with_config(data, abi_decoder_config_for_spec(spec));
        let hand = dispatch_fresh(spec, data);
        match generated {
            Err(err) => assert_eq!(
                hand,
                Outcome::DecodeError,
                "{spec:?} {what}: generated decoder rejects ({err}) but hand dispatch returned {hand:?} for 0x{}",
                alloy::hex::encode(data)
            ),
            Ok(call) => {
                let canonical = call.abi_encode();
                let expected = canonical_cache
                    .entry(canonical.clone())
                    .or_insert_with(|| dispatch_fresh(spec, &canonical))
                    .clone();
                assert_ne!(
                    expected,
                    Outcome::DecodeError,
                    "{spec:?} {what}: canonical calldata must not hit the decode-error path"
                );
                assert_eq!(
                    hand,
                    expected,
                    "{spec:?} {what}: generated decoder accepts but hand dispatch differs for 0x{}",
                    alloy::hex::encode(data)
                );
            }
        }
    }

    /// Words that probe each static type's validity rules in strict mode.
    fn special_words() -> Vec<(&'static str, [u8; 32])> {
        let mut words = Vec::new();
        let mut w = [0u8; 32];
        words.push(("zero", w));
        w[31] = 1;
        words.push(("one", w));
        w[31] = 2;
        words.push(("bool 2", w));
        words.push(("all ff", [0xff; 32]));
        let mut w = [0u8; 32];
        w[0] = 0x01;
        w[31] = 0x01;
        words.push(("bool 1 dirty high", w));
        let mut w = [0xffu8; 32];
        w[30] = 0x00;
        w[31] = 0x05;
        words.push(("positive i16 sign-extended with ff", w));
        let mut w = [0u8; 32];
        w[30] = 0x80;
        words.push(("i16 MIN without sign extension", w));
        let mut w = [0xffu8; 32];
        w[30] = 0x80;
        w[31] = 0x00;
        words.push(("i16 MIN", w));
        let mut w = [0u8; 32];
        w[30] = 0x7f;
        w[31] = 0xff;
        words.push(("i16 MAX", w));
        let mut w = [0xffu8; 32];
        w[0] = 0x7f;
        w[30] = 0xff;
        w[31] = 0xfe;
        words.push(("negative i16 partially sign-extended", w));
        let mut w = [0xffu8; 32];
        w[29] = 0x00;
        words.push(("negative i16 gap in sign extension", w));
        let mut w = [0u8; 32];
        w[29] = 0x01;
        w[30] = 0x00;
        w[31] = 0x05;
        words.push(("positive i16 dirty byte 29", w));
        let mut w = [0u8; 32];
        w[16..].fill(0xff);
        words.push(("u128 MAX", w));
        let mut w = [0u8; 32];
        w[15] = 0x01;
        words.push(("u128 dirty byte 15", w));
        let mut w = [0u8; 32];
        w[28..].fill(0xff);
        words.push(("u32 MAX", w));
        let mut w = [0u8; 32];
        w[27] = 0x01;
        words.push(("u32 dirty byte 27", w));
        let mut w = [0u8; 32];
        w[12..].fill(0xff);
        words.push(("address all ff", w));
        let mut w = [0u8; 32];
        w[11] = 0x01;
        w[31] = 0x01;
        words.push(("address dirty byte 11", w));
        words
    }

    /// Valid calldata plus truncated, extended, dirty-word and special-word variants.
    fn mutations(canonical: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out = vec![("canonical".to_string(), canonical.to_vec())];
        for k in 1..=32usize {
            if canonical.len() >= 4 + k {
                out.push((
                    format!("truncated by {k}"),
                    canonical[..canonical.len() - k].to_vec(),
                ));
            }
        }
        for k in 1..=64usize {
            for fill in [0x00u8, 0xab] {
                let mut data = canonical.to_vec();
                data.extend(std::iter::repeat_n(fill, k));
                out.push((format!("extended by {k} x {fill:#04x}"), data));
            }
        }
        let words = (canonical.len() - 4) / 32;
        for i in 0..words {
            let start = 4 + 32 * i;
            for j in 0..32 {
                let mut data = canonical.to_vec();
                data[start + j] ^= 0xa5;
                out.push((format!("word {i} byte {j} flipped"), data));
            }
            for (name, word) in special_words() {
                let mut data = canonical.to_vec();
                data[start..start + 32].copy_from_slice(&word);
                out.push((format!("word {i} = {name}"), data.clone()));
                // Combine with trailing bytes to cover the strict + trailing rules together.
                data.push(0);
                out.push((format!("word {i} = {name} + 1 trailing byte"), data));
            }
        }
        out
    }

    #[test]
    fn handled_calls_cover_every_selector() {
        let mut covered: Vec<[u8; 4]> = handled_calls(ARG_SETS[0])
            .iter()
            .map(|(call, _)| call.selector())
            .collect();
        covered.sort_unstable();
        covered.dedup();
        let mut all = IStablecoinDEXCalls::SELECTORS.to_vec();
        all.sort_unstable();
        assert_eq!(
            covered, all,
            "differential tests must cover every IStablecoinDEX selector"
        );
    }

    #[test]
    fn hand_decoding_matches_generated_decoder_on_mutations() {
        for spec in DECODE_SPECS {
            let mut cache = HashMap::new();
            let mut checked = 0usize;
            for vals in ARG_SETS {
                for (call, gate) in handled_calls(vals) {
                    if !gate(spec) {
                        continue;
                    }
                    let name =
                        IStablecoinDEXCalls::name_by_selector(call.selector()).unwrap_or("unknown");
                    for (what, data) in mutations(&call.abi_encode()) {
                        assert_matches_generated(
                            spec,
                            &data,
                            &mut cache,
                            &format!("{name}: {what}"),
                        );
                        checked += 1;
                    }
                }
            }
            assert!(checked > 1000, "{spec:?}: only {checked} inputs checked");
        }
    }

    /// A 32-byte word with a random body and a uniformly filled high prefix, so that clean,
    /// sign-extended and dirty encodings of every static type are all likely.
    fn arb_word() -> impl Strategy<Value = [u8; 32]> {
        (
            any::<[u8; 32]>(),
            0usize..=32,
            prop_oneof![Just(0x00u8), Just(0xffu8), any::<u8>()],
        )
            .prop_map(|(mut word, prefix, fill)| {
                word[..prefix].fill(fill);
                word
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Random argument words, truncation and trailing bytes for a random handled selector.
        #[test]
        fn proptest_hand_dispatch_decoding_matches_generated(
            call_idx in any::<prop::sample::Index>(),
            words in prop::collection::vec(arb_word(), 5),
            cut in 0usize..=32,
            trailing in prop::collection::vec(any::<u8>(), 0..=64),
        ) {
            let calls = handled_calls(ARG_SETS[0]);
            let (call, gate) = &calls[call_idx.index(calls.len())];
            let canonical = call.abi_encode();
            let n = (canonical.len() - 4) / 32;
            let mut data = canonical[..4].to_vec();
            for word in words.iter().take(n) {
                data.extend_from_slice(word);
            }
            if cut > 0 && data.len() >= 4 + cut {
                data.truncate(data.len() - cut);
            } else {
                data.extend_from_slice(&trailing);
            }
            for spec in DECODE_SPECS {
                if gate(spec) {
                    assert_matches_generated(spec, &data, &mut HashMap::new(), "proptest");
                }
            }
        }

        /// Each primitive hand decoder returns exactly the value the generated decoder returns,
        /// and fails exactly when it fails, in lenient and strict mode.
        #[test]
        fn proptest_hand_word_decoders_match_generated(word in arb_word()) {
            for spec in DECODE_SPECS {
                let cfg = abi_decoder_config_for_spec(spec);
                let strict = spec.is_t11();
                let with = |selector: [u8; 4], prefix_words: usize| {
                    let mut data = selector.to_vec();
                    data.extend(std::iter::repeat_n(0u8, 32 * prefix_words));
                    data.extend_from_slice(&word);
                    data
                };

                let generated = IStablecoinDEX::createPairCall::abi_decode_with_config(
                    &with(IStablecoinDEX::createPairCall::SELECTOR, 0), cfg,
                ).ok().map(|c| c.base);
                prop_assert_eq!(decode_address(&word, strict).ok(), generated, "address {:?}", spec);

                let generated = IStablecoinDEX::getOrderCall::abi_decode_with_config(
                    &with(IStablecoinDEX::getOrderCall::SELECTOR, 0), cfg,
                ).ok().map(|c| c.orderId);
                prop_assert_eq!(decode_u128(&word, strict).ok(), generated, "uint128 {:?}", spec);

                let generated = IStablecoinDEX::tickToPriceCall::abi_decode_with_config(
                    &with(IStablecoinDEX::tickToPriceCall::SELECTOR, 0), cfg,
                ).ok().map(|c| c.tick);
                prop_assert_eq!(decode_i16(&word, strict).ok(), generated, "int16 {:?}", spec);

                let generated = IStablecoinDEX::priceToTickCall::abi_decode_with_config(
                    &with(IStablecoinDEX::priceToTickCall::SELECTOR, 0), cfg,
                ).ok().map(|c| c.price);
                prop_assert_eq!(decode_u32(&word, strict).ok(), generated, "uint32 {:?}", spec);

                // getTickLevel(address,int16,bool): zero address and tick, the word as bool.
                let generated = IStablecoinDEX::getTickLevelCall::abi_decode_with_config(
                    &with(IStablecoinDEX::getTickLevelCall::SELECTOR, 2), cfg,
                ).ok().map(|c| c.isBid);
                prop_assert_eq!(decode_bool(&word, strict).ok(), generated, "bool {:?}", spec);
            }
        }
    }
}

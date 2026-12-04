use crate::{
    error::{Result, TempoPrecompileError},
    storage::{
        ContractStorage, Handler, Slot, StorageAction, StorageCtx, StorageKey,
        packing::insert_into_word,
    },
    tip_fee_manager::{ITIPFeeAMM, TIPFeeAMMError, TIPFeeAMMEvent, TipFeeManager},
    tip20::{ITIP20, TIP20Token, validate_usd_currency},
    tip403_registry::AuthRole,
};
use alloy::primitives::{Address, B256, U256, keccak256, uint};
use tempo_precompiles_macros::Storable;

/// Fee multiplier for fee swaps: 0.9970 scaled by 10000 (30 bps fee).
pub const M: U256 = uint!(9970_U256);
/// Fee multiplier for rebalance swaps: 0.9985 scaled by 10000.
pub const N: U256 = uint!(9985_U256);
/// Scale factor for fixed-point AMM arithmetic (10000).
pub const SCALE: U256 = uint!(10000_U256);
/// Minimum liquidity locked permanently when initializing a pool.
pub const MIN_LIQUIDITY: U256 = uint!(1000_U256);

/// Computes the output amount for a fee swap: `amount_in * M / SCALE`.
///
/// # Errors
/// - `UnderOverflow` — multiplication of `amount_in * M` overflows
#[inline]
pub fn compute_amount_out(amount_in: U256) -> Result<U256> {
    // Fast path: amounts that fit in u64 (all realistic fees) cannot overflow u128 when
    // multiplied by M, so the result is computed exactly with native integer arithmetic.
    let limbs = amount_in.as_limbs();
    if limbs[1] == 0 && limbs[2] == 0 && limbs[3] == 0 {
        // Below this bound the product fits in u64, whose division by a constant compiles to a
        // multiply and shift instead of a call to the 128-bit division routine.
        if limbs[0] <= u64::MAX / 9970 {
            return Ok(U256::from(limbs[0] * 9970 / 10000));
        }
        return Ok(U256::from(u128::from(limbs[0]) * 9970 / 10000));
    }
    amount_in
        .checked_mul(M)
        .map(|product| product / SCALE)
        .ok_or(TempoPrecompileError::under_overflow())
}

/// AMM pool reserves for a user-token / validator-token pair.
#[derive(Debug, Clone, Default, Storable)]
pub struct Pool {
    /// Reserve of the user's fee token.
    pub reserve_user_token: u128,
    /// Reserve of the validator's fee token.
    pub reserve_validator_token: u128,
}

impl From<Pool> for ITIPFeeAMM::Pool {
    fn from(value: Pool) -> Self {
        Self {
            reserveUserToken: value.reserve_user_token,
            reserveValidatorToken: value.reserve_validator_token,
        }
    }
}

/// Identifies a directional token pair in the fee AMM.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Storable)]
pub struct PoolKey {
    /// The fee token chosen by the user (transaction sender).
    pub user_token: Address,
    /// The fee token chosen by the validator (block producer).
    pub validator_token: Address,
}

impl Pool {
    /// Decodes a [`Pool`] from a raw EVM storage slot value (needed from changeset diffs).
    pub fn decode_from_slot(slot_value: U256) -> Self {
        use crate::storage::{LayoutCtx, Storable, packing::PackedSlot};

        // NOTE: fine to expect, as `StorageOps` on `PackedSlot` are infallible
        Self::load(&PackedSlot(slot_value), U256::ZERO, LayoutCtx::FULL)
            .expect("unable to decode Pool from slot")
    }

    /// Encodes a [`Pool`] into the raw EVM storage slot value.
    pub fn encode_to_slot(&self) -> Result<U256> {
        let slot = insert_into_word(
            U256::ZERO,
            &self.reserve_user_token,
            __packing_pool::RESERVE_USER_TOKEN_LOC.offset_bytes,
            __packing_pool::RESERVE_USER_TOKEN_LOC.size,
        )?;
        let slot = insert_into_word(
            slot,
            &self.reserve_validator_token,
            __packing_pool::RESERVE_VALIDATOR_TOKEN_LOC.offset_bytes,
            __packing_pool::RESERVE_VALIDATOR_TOKEN_LOC.size,
        )?;
        Ok(slot)
    }

    /// Applies a fee swap to the pool.
    ///
    /// Checks `amount_out <= self.reserve_validator_token`, increments `self.reserve_user_token` by `amount_in`,
    /// and decrements `self.reserve_validator_token` by `amount_out`.
    pub fn apply_swap(&mut self, amount_in: U256, amount_out: U256) -> Result<()> {
        // Check if there's enough validatorToken available
        if amount_out > U256::from(self.reserve_validator_token) {
            return Err(TIPFeeAMMError::insufficient_liquidity().into());
        }

        let amount_in: u128 = amount_in
            .try_into()
            .map_err(|_| TempoPrecompileError::under_overflow())?;
        let amount_out: u128 = amount_out
            .try_into()
            .map_err(|_| TempoPrecompileError::under_overflow())?;

        // Update reserves
        self.reserve_user_token = self
            .reserve_user_token
            .checked_add(amount_in)
            .ok_or_else(TempoPrecompileError::under_overflow)?;
        self.reserve_validator_token = self
            .reserve_validator_token
            .checked_sub(amount_out)
            .ok_or_else(TempoPrecompileError::under_overflow)?;

        Ok(())
    }

    /// Returns whether the pool has enough reserve validator token to cover the given amount.
    pub fn has_enough_reserve_validator_token(&self, amount: U256) -> bool {
        // Reject empty pools, even for zero-output swaps, so no input lands in an LP-less pool.
        self.reserve_validator_token != 0 && U256::from(self.reserve_validator_token) >= amount
    }
}

impl PoolKey {
    /// Creates a new pool key from user and validator token addresses.
    /// This key uniquely identifies a trading pair in the AMM.
    pub fn new(user_token: Address, validator_token: Address) -> Self {
        Self {
            user_token,
            validator_token,
        }
    }

    /// Generates a unique pool ID by hashing the token pair addresses.
    /// Uses keccak256 to create a deterministic identifier for this pool.
    pub fn get_id(&self) -> B256 {
        // Equivalent to keccak256((user_token, validator_token).abi_encode()): each address is
        // left-padded to a 32-byte word. Encoded on the stack to avoid a heap allocation.
        let mut buf = [0u8; 64];
        buf[12..32].copy_from_slice(self.user_token.as_slice());
        buf[44..64].copy_from_slice(self.validator_token.as_slice());
        keccak256(buf)
    }
}

/// AMM path [`TipFeeManager`] will take to swap `user_token` into `validator_token` for fee collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeRoute {
    /// User and validator share the same fee token; no swap is performed.
    SameToken,
    /// Direct pool `(user_token, validator_token)` swap.
    Direct,
    /// Two-hop swap (T5+): routes through `intermediate = userToken.quoteToken()`.
    /// Each hop applies the standard `M = 9970/10000` rate sequentially.
    TwoHop(Address),
}

/// Pools read during planning, paired with their observed validator-token reserve.
pub type PoolData = ((Address, Address), u128);

/// Result of [`TipFeeManager::plan_fee_route_inner`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PlannedRoute {
    /// Selected route, `None` when no path has sufficient liquidity.
    pub(crate) route: Option<FeeRoute>,
    /// `userToken.quoteToken()` whenever it was read.
    pub(crate) intermediate: Option<Address>,
    /// Pool id of the direct pool (direct route) or of the first leg (two-hop route).
    pub(crate) first_pool: B256,
    /// Pool id of the second leg (two-hop route only).
    pub(crate) second_pool: B256,
    /// Output of the first swap for `max_amount`.
    pub(crate) amount_out: U256,
    /// Output of the second swap (two-hop route only).
    pub(crate) amount_out2: U256,
}

impl TipFeeManager {
    /// Returns the deterministic pool ID for a directional token pair. Note that the pool id is
    /// order-dependent: `(A, B)` produces a different ID than `(B, A)`.
    pub fn pool_id(&self, user_token: Address, validator_token: Address) -> B256 {
        PoolKey::new(user_token, validator_token).get_id()
    }

    /// Returns the [`Pool`] reserves for the given user/validator token pair.
    pub fn get_pool(&self, call: ITIPFeeAMM::getPoolCall) -> Result<Pool> {
        let pool_id = self.pool_id(call.userToken, call.validatorToken);
        self.pool_handler(pool_id).read()
    }

    /// Reserves pool liquidity in transient storage for a pending fee swap.
    #[inline]
    pub fn reserve_pool_liquidity(&mut self, pool_id: B256, amount: u128) -> Result<()> {
        self.reservation_slot(pool_id).t_write(amount)
    }

    /// Executes a rebalance swap: sells `amount_out` of user-token from the pool in exchange for
    /// validator-token at the rebalance rate (`N / SCALE`). Used by arbitrageurs to rebalance reserves.
    ///
    /// # Errors
    /// - `InvalidAmount` — `amount_out` is zero or exceeds `u128`
    /// - `InsufficientReserves` — adding `amount_in` overflows the validator reserve
    /// - `InsufficientLiquidity` — remaining reserve would violate the pending reservation (T1C+)
    /// - `UnderOverflow` — arithmetic overflow computing `amount_in`
    pub fn rebalance_swap(
        &mut self,
        msg_sender: Address,
        user_token: Address,
        validator_token: Address,
        amount_out: U256,
        to: Address,
    ) -> Result<U256> {
        if amount_out.is_zero() {
            return Err(TIPFeeAMMError::invalid_amount().into());
        }

        let pool_id = self.pool_id(user_token, validator_token);
        let mut pool_handler = self.pool_handler(pool_id);
        let mut pool = pool_handler.read()?;

        // Rebalancing swaps are always from validatorToken to userToken
        // Calculate input and update reserves
        let amount_in = amount_out
            .checked_mul(N)
            .and_then(|product| product.checked_div(SCALE))
            .and_then(|result| result.checked_add(U256::ONE))
            .ok_or(TempoPrecompileError::under_overflow())?;

        let amount_in: u128 = amount_in
            .try_into()
            .map_err(|_| TIPFeeAMMError::invalid_amount())?;
        let amount_out: u128 = amount_out
            .try_into()
            .map_err(|_| TIPFeeAMMError::invalid_amount())?;

        pool.reserve_validator_token = pool
            .reserve_validator_token
            .checked_add(amount_in)
            .ok_or(TIPFeeAMMError::insufficient_reserves())?;

        pool.reserve_user_token = pool
            .reserve_user_token
            .checked_sub(amount_out)
            .ok_or(TIPFeeAMMError::invalid_amount())?;

        if self.storage.spec().is_t1c() {
            let reserved = self.reservation_slot(pool_id).t_read()?;
            if pool.reserve_validator_token < reserved {
                return Err(TIPFeeAMMError::insufficient_liquidity().into());
            }
        }

        pool_handler.write(pool)?;

        let amount_in = U256::from(amount_in);
        let amount_out = U256::from(amount_out);
        let mut validator_token = TIP20Token::from_address(validator_token)?;
        validator_token.system_transfer_from(self.address, msg_sender, amount_in)?;

        // collect_fee_pre_tx creates FeeManager balance slots for free; do not convert them into storage credits.
        StorageCtx.set_tip1060_storage_credit_minting(false);
        let mut user_token = TIP20Token::from_address(user_token)?;
        user_token.transfer(
            self.address,
            ITIP20::transferCall {
                to,
                amount: amount_out,
            },
        )?;

        self.emit_event(TIPFeeAMMEvent::rebalance_swap(
            user_token.address(),
            validator_token.address(),
            msg_sender,
            amount_in,
            amount_out,
        ))?;

        Ok(amount_in)
    }

    /// Mints LP tokens by depositing validator-token into a pool.
    ///
    /// On first deposit the pool is initialized with equal reserves and [`MIN_LIQUIDITY`] is
    /// permanently locked. Subsequent deposits mint pro-rata to existing supply. Both tokens
    /// must be distinct, USD-denominated TIP-20s.
    ///
    /// NOTE: Validators who also provide liquidity have an information advantage over non-validator
    /// LPs. Because validators choose their preferred fee token and control transaction inclusion
    /// order as block producers, a validator-LP can predict which pool will receive fee-swap
    /// revenue and position liquidity accordingly.
    ///
    /// # Errors
    /// - `IdenticalAddresses` — `user_token` equals `validator_token`
    /// - `InvalidAmount` — `amount_validator_token` is zero or exceeds `u128`
    /// - `InvalidCurrency` — either token is not USD-denominated
    /// - `InsufficientLiquidity` — initial deposit ≤ `MIN_LIQUIDITY`, or zero liquidity minted
    /// - `InvalidSwapCalculation` — pro-rata arithmetic fails
    /// - `UnderOverflow` — supply or balance overflow
    pub fn mint(
        &mut self,
        msg_sender: Address,
        user_token: Address,
        validator_token: Address,
        amount_validator_token: U256,
        to: Address,
    ) -> Result<U256> {
        if user_token == validator_token {
            return Err(TIPFeeAMMError::identical_addresses().into());
        }

        if amount_validator_token.is_zero() {
            return Err(TIPFeeAMMError::invalid_amount().into());
        }

        // Validate both tokens are USD currency
        validate_usd_currency(user_token)?;
        validate_usd_currency(validator_token)?;

        let user_token = TIP20Token::from_address(user_token)?;
        let mut validator_token = TIP20Token::from_address(validator_token)?;
        if self.storage.spec().is_t8() {
            user_token.ensure_authorized_as(&[
                (msg_sender, AuthRole::sender()),
                (self.address, AuthRole::recipient()),
                (to, AuthRole::recipient()),
            ])?;
            validator_token.ensure_authorized_as(&[(to, AuthRole::recipient())])?;
        }

        let pool_id = self.pool_id(user_token.address(), validator_token.address());
        let mut pool_handler = self.pool_handler(pool_id);
        let mut pool = pool_handler.read()?;
        let mut total_supply_slot = self.total_supply_slot(pool_id);
        let mut total_supply = total_supply_slot.read()?;

        let liquidity = if pool.reserve_user_token == 0 && pool.reserve_validator_token == 0 {
            let half_amount = amount_validator_token
                .checked_div(uint!(2_U256))
                .ok_or(TempoPrecompileError::under_overflow())?;

            if half_amount <= MIN_LIQUIDITY {
                return Err(TIPFeeAMMError::insufficient_liquidity().into());
            }

            total_supply = total_supply
                .checked_add(MIN_LIQUIDITY)
                .ok_or(TempoPrecompileError::under_overflow())?;
            total_supply_slot.write(total_supply)?;

            half_amount
                .checked_sub(MIN_LIQUIDITY)
                .ok_or(TIPFeeAMMError::insufficient_liquidity())?
        } else {
            // Subsequent deposits: mint as if user called rebalanceSwap then minted with both
            // liquidity = amountValidatorToken * _totalSupply / (V + n * U), with n = N / SCALE
            let product = N
                .checked_mul(U256::from(pool.reserve_user_token))
                .and_then(|product| product.checked_div(SCALE))
                .ok_or(TIPFeeAMMError::invalid_swap_calculation())?;

            let denom = U256::from(pool.reserve_validator_token)
                .checked_add(product)
                .ok_or(TIPFeeAMMError::invalid_amount())?;

            if denom.is_zero() {
                return Err(TIPFeeAMMError::division_by_zero().into());
            }

            amount_validator_token
                .checked_mul(total_supply)
                .and_then(|numerator| numerator.checked_div(denom))
                .ok_or(TIPFeeAMMError::invalid_swap_calculation())?
        };

        if liquidity.is_zero() {
            return Err(TIPFeeAMMError::insufficient_liquidity().into());
        }

        // Transfer validator tokens from user
        let _ = validator_token.system_transfer_from(
            self.address,
            msg_sender,
            amount_validator_token,
        )?;

        // Update reserves
        let validator_amount: u128 = amount_validator_token
            .try_into()
            .map_err(|_| TIPFeeAMMError::invalid_amount())?;

        pool.reserve_validator_token = pool
            .reserve_validator_token
            .checked_add(validator_amount)
            .ok_or(TIPFeeAMMError::invalid_amount())?;

        pool_handler.write(pool)?;

        // Mint LP tokens
        total_supply_slot.write(
            total_supply
                .checked_add(liquidity)
                .ok_or(TempoPrecompileError::under_overflow())?,
        )?;

        let mut balance_slot = self.liquidity_balance_slot(pool_id, to);
        let balance = balance_slot.read()?;
        balance_slot.write(
            balance
                .checked_add(liquidity)
                .ok_or(TempoPrecompileError::under_overflow())?,
        )?;

        // Emit Mint event
        self.emit_event(TIPFeeAMMEvent::mint(
            msg_sender,
            to,
            user_token.address(),
            validator_token.address(),
            amount_validator_token,
            liquidity,
        ))?;

        Ok(liquidity)
    }

    /// Burns LP tokens and returns the pro-rata share of both pool tokens to `to`.
    ///
    /// On T1C+ the burn is rejected if the remaining validator-token reserve would fall below
    /// the pending fee-swap reservation set by [`TipFeeManager::reserve_pool_liquidity`].
    ///
    /// # Errors
    /// - `IdenticalAddresses` — `user_token` equals `validator_token`
    /// - `InvalidAmount` — `liquidity` is zero or amounts exceed `u128`
    /// - `InvalidCurrency` — either token is not USD-denominated
    /// - `InsufficientLiquidity` — caller's balance < `liquidity`, or remaining reserve would
    ///   violate the pending reservation (T1C+)
    /// - `InsufficientReserves` — pool reserves underflow after withdrawal
    /// - `UnderOverflow` — supply or balance arithmetic overflows
    pub fn burn(
        &mut self,
        msg_sender: Address,
        user_token: Address,
        validator_token: Address,
        liquidity: U256,
        to: Address,
    ) -> Result<(U256, U256)> {
        if user_token == validator_token {
            return Err(TIPFeeAMMError::identical_addresses().into());
        }

        if liquidity.is_zero() {
            return Err(TIPFeeAMMError::invalid_amount().into());
        }

        // Validate both tokens are USD currency
        validate_usd_currency(user_token)?;
        validate_usd_currency(validator_token)?;

        let mut user_token = TIP20Token::from_address(user_token)?;
        let mut validator_token = TIP20Token::from_address(validator_token)?;
        if self.storage.spec().is_t8() {
            user_token.ensure_authorized_as(&[(msg_sender, AuthRole::sender())])?;
            validator_token.ensure_authorized_as(&[(msg_sender, AuthRole::sender())])?;
        }

        let pool_id = self.pool_id(user_token.address(), validator_token.address());
        // Check user has sufficient liquidity
        let mut balance_slot = self.liquidity_balance_slot(pool_id, msg_sender);
        let balance = balance_slot.read()?;
        if balance < liquidity {
            return Err(TIPFeeAMMError::insufficient_liquidity().into());
        }

        let mut pool_handler = self.pool_handler(pool_id);
        let mut pool = pool_handler.read()?;
        // Calculate amounts to return
        let mut total_supply_slot = self.total_supply_slot(pool_id);
        let (amount_user_token, amount_validator_token) =
            Self::calculate_burn_amounts(&pool, total_supply_slot.read()?, liquidity)?;

        // T1C+: Check that burn leaves enough liquidity for pending fee swaps
        // Reservation is set by reserve_pool_liquidity() in collect_fee_pre_tx
        let validator_amount: u128 = amount_validator_token
            .try_into()
            .map_err(|_| TIPFeeAMMError::invalid_amount())?;
        let available_after_burn = pool
            .reserve_validator_token
            .checked_sub(validator_amount)
            .ok_or(TIPFeeAMMError::insufficient_reserves())?;
        if self.storage.spec().is_t1c() {
            let reserved = self.reservation_slot(pool_id).t_read()?;
            if available_after_burn < reserved {
                return Err(TIPFeeAMMError::insufficient_liquidity().into());
            }
        }

        // Burn LP tokens
        balance_slot.write(
            balance
                .checked_sub(liquidity)
                .ok_or(TempoPrecompileError::under_overflow())?,
        )?;
        let total_supply = total_supply_slot.read()?;
        #[cfg(feature = "fuzz")]
        antithesis_sdk::assert_always_or_unreachable!(
            liquidity <= total_supply,
            "Fee AMM LP burn stays within the pool's LP total supply",
            &serde_json::json!({
                "pool_id": pool_id.to_string(),
                "liquidity": liquidity.to_string(),
                "total_supply": total_supply.to_string(),
            })
        );
        total_supply_slot.write(
            total_supply
                .checked_sub(liquidity)
                .ok_or(TempoPrecompileError::under_overflow())?,
        )?;

        // Update reserves with underflow checks
        let user_amount: u128 = amount_user_token
            .try_into()
            .map_err(|_| TIPFeeAMMError::invalid_amount())?;
        let validator_amount: u128 = amount_validator_token
            .try_into()
            .map_err(|_| TIPFeeAMMError::invalid_amount())?;

        pool.reserve_user_token = pool
            .reserve_user_token
            .checked_sub(user_amount)
            .ok_or(TIPFeeAMMError::insufficient_reserves())?;
        pool.reserve_validator_token = pool
            .reserve_validator_token
            .checked_sub(validator_amount)
            .ok_or(TIPFeeAMMError::insufficient_reserves())?;
        pool_handler.write(pool)?;

        // Transfer tokens to user
        let _ = user_token.transfer(
            self.address,
            ITIP20::transferCall {
                to,
                amount: amount_user_token,
            },
        )?;

        let _ = validator_token.transfer(
            self.address,
            ITIP20::transferCall {
                to,
                amount: amount_validator_token,
            },
        )?;

        // Emit Burn event
        self.emit_event(TIPFeeAMMEvent::burn(
            msg_sender,
            user_token.address(),
            validator_token.address(),
            amount_user_token,
            amount_validator_token,
            liquidity,
            to,
        ))?;

        Ok((amount_user_token, amount_validator_token))
    }

    /// Calculate burn amounts for withdrawing `liquidity` out of `total_supply` LP tokens
    fn calculate_burn_amounts(
        pool: &Pool,
        total_supply: U256,
        liquidity: U256,
    ) -> Result<(U256, U256)> {
        let amount_user_token = liquidity
            .checked_mul(U256::from(pool.reserve_user_token))
            .and_then(|product| product.checked_div(total_supply))
            .ok_or(TempoPrecompileError::under_overflow())?;
        let amount_validator_token = liquidity
            .checked_mul(U256::from(pool.reserve_validator_token))
            .and_then(|product| product.checked_div(total_supply))
            .ok_or(TempoPrecompileError::under_overflow())?;

        Ok((amount_user_token, amount_validator_token))
    }

    /// Plans the AMM path needed to swap `max_amount` of `user_token` into `validator_token`
    /// under the active hardfork. Read-only; does not reserve.
    ///
    /// On T5+ falls back to a two-hop path through `userToken.quoteToken()` as per [TIP-1033].
    /// Returns `(route, queried_intermediate, pools)`:
    /// - `route` is `None` when no path has sufficient liquidity.
    /// - `queried_intermediate` is `Some(addr)` whenever `userToken.quoteToken()` was read,
    ///   regardless of whether the value is usable. Callers can cache it to skip the cold
    ///   storage read on subsequent admissions.
    /// - `pools` lists every pool slot read during planning, paired with its observed reserve.
    ///
    /// # Errors
    /// - `InvalidToken` — `user_token` does not have a valid TIP-20 prefix
    /// - `UnderOverflow` — fee-amount arithmetic overflows
    ///
    /// [TIP-1033]: <https://docs.tempo.xyz/protocol/tips/tip-1033>
    pub fn plan_fee_route(
        &self,
        user_token: Address,
        validator_token: Address,
        max_amount: U256,
    ) -> Result<(Option<FeeRoute>, Option<Address>, Vec<PoolData>)> {
        let mut data = Vec::new();
        let (route, intermediate) =
            self.plan_fee_route_with(user_token, validator_token, max_amount, |pool, _| {
                data.push(pool)
            })?;
        Ok((route, intermediate, data))
    }

    /// Same as [`Self::plan_fee_route`], but instead of collecting the pools read into a `Vec`,
    /// reports each one to `on_pool` together with its storage slot (the slot of
    /// `self.pools[pool_id]`), so callers that index pools by slot need not re-hash the pool id.
    pub fn plan_fee_route_with(
        &self,
        user_token: Address,
        validator_token: Address,
        max_amount: U256,
        on_pool: impl FnMut(PoolData, U256),
    ) -> Result<(Option<FeeRoute>, Option<Address>)> {
        let plan = self.plan_fee_route_inner(user_token, validator_token, max_amount, on_pool)?;
        Ok((plan.route, plan.intermediate))
    }

    /// Shared implementation of [`Self::plan_fee_route`].
    ///
    /// Performs exactly the same storage reads and recorded actions, reports every pool read
    /// (with its slot) to `on_pool` and returns the pool ids and swap outputs of the selected
    /// route, so callers can reserve liquidity without re-hashing.
    pub(crate) fn plan_fee_route_inner(
        &self,
        user_token: Address,
        validator_token: Address,
        max_amount: U256,
        mut on_pool: impl FnMut(PoolData, U256),
    ) -> Result<PlannedRoute> {
        let mut plan = PlannedRoute::default();

        if user_token == validator_token {
            plan.route = Some(FeeRoute::SameToken);
            return Ok(plan);
        }

        let actions = self.storage.actions();

        actions.unrecorded(|| {
            let amount_out = compute_amount_out(max_amount)?;
            plan.amount_out = amount_out;

            // Direct (single-hop) path — always checked.
            let direct_id = self.pool_id(user_token, validator_token);
            let (direct_slot, direct) = self.read_pool_for_planning(direct_id)?;
            on_pool(
                (
                    (user_token, validator_token),
                    direct.reserve_validator_token,
                ),
                direct_slot,
            );
            let has_enough_liquidity = direct.has_enough_reserve_validator_token(amount_out);
            actions.record_always(StorageAction::FeeAmmLiquidityCheck(
                direct_slot,
                direct.encode_to_slot()?,
                amount_out,
                has_enough_liquidity,
            ));
            if has_enough_liquidity {
                plan.route = Some(FeeRoute::Direct);
                plan.first_pool = direct_id;
                return Ok(plan);
            }

            // T5+: two-hop fallback through `userToken.quoteToken()`.
            if !self.storage.spec().is_t5() {
                return Ok(plan);
            }

            // TIP-20 token graph forbids self-quoting, so `intermediate == user_token` is unreachable.
            let mid_token =
                actions.recorded(|| TIP20Token::from_address(user_token)?.quote_token())?;
            plan.intermediate = Some(mid_token);
            if mid_token.is_zero() || mid_token == validator_token {
                return Ok(plan);
            }

            // First leg: user_token -> intermediate.
            let leg1_id = self.pool_id(user_token, mid_token);
            let (leg1_slot, leg1) = self.read_pool_for_planning(leg1_id)?;
            on_pool(
                ((user_token, mid_token), leg1.reserve_validator_token),
                leg1_slot,
            );
            let has_enough_liquidity = leg1.has_enough_reserve_validator_token(amount_out);
            actions.record_always(StorageAction::FeeAmmLiquidityCheck(
                leg1_slot,
                leg1.encode_to_slot()?,
                amount_out,
                has_enough_liquidity,
            ));
            if !has_enough_liquidity {
                return Ok(plan);
            }

            // Second leg: intermediate -> validator_token.
            let amount_out2 = compute_amount_out(amount_out)?;
            let leg2_id = self.pool_id(mid_token, validator_token);
            let (leg2_slot, leg2) = self.read_pool_for_planning(leg2_id)?;
            on_pool(
                ((mid_token, validator_token), leg2.reserve_validator_token),
                leg2_slot,
            );
            let has_enough_liquidity = leg2.has_enough_reserve_validator_token(amount_out2);
            actions.record_always(StorageAction::FeeAmmLiquidityCheck(
                leg2_slot,
                leg2.encode_to_slot()?,
                amount_out2,
                has_enough_liquidity,
            ));
            if !has_enough_liquidity {
                return Ok(plan);
            }

            plan.route = Some(FeeRoute::TwoHop(mid_token));
            plan.first_pool = leg1_id;
            plan.second_pool = leg2_id;
            plan.amount_out2 = amount_out2;
            Ok(plan)
        })
    }

    /// Reads a pool during route planning, returning its storage slot and value.
    #[inline]
    fn read_pool_for_planning(&self, pool_id: B256) -> Result<(U256, Pool)> {
        let handler = self.pool_handler(pool_id);
        Ok((handler.base_slot(), handler.read()?))
    }

    /// Returns a storage handler for the pool with the given id without going through the
    /// `pools` mapping's handler cache (no heap allocation for one-shot accesses). Reads and
    /// writes hit exactly the same slot as `self.pools[pool_id]`.
    #[inline]
    pub(crate) fn pool_handler(&self, pool_id: B256) -> PoolHandler {
        PoolHandler::new(pool_id.mapping_slot(self.pools.slot()), self.address)
    }

    /// Returns the transient reservation slot of the given pool, without going through the
    /// `pending_fee_swap_reservation` mapping's handler cache.
    #[inline]
    pub(crate) fn reservation_slot(&self, pool_id: B256) -> Slot<u128> {
        Slot::new(
            pool_id.mapping_slot(self.pending_fee_swap_reservation.slot()),
            self.address,
        )
    }

    /// Executes a fee swap, converting `user_token` to `validator_token` at a fixed rate m = 0.997
    /// Called internally by [`TipFeeManager::collect_fee_post_tx`] during post-tx fee collection.
    ///
    /// # Errors
    /// - `InsufficientLiquidity` — pool validator-token reserve is below the required output
    /// - `UnderOverflow` — reserve arithmetic overflows or amounts exceed `u128`
    pub fn execute_fee_swap(
        &mut self,
        user_token: Address,
        validator_token: Address,
        amount_in: U256,
    ) -> Result<U256> {
        let actions = self.storage.actions();
        // We suppress the actions recording to instead emit a single `FeeAmmSwap` action
        actions.unrecorded(|| {
            // Calculate output at fixed price m = 0.9970
            let amount_out = compute_amount_out(amount_in)?;

            let pool_id = self.pool_id(user_token, validator_token);
            let mut handler = self.pool_handler(pool_id);
            let mut pool = handler.read()?;
            let pool_slot = pool.encode_to_slot()?;
            pool.apply_swap(amount_in, amount_out)?;
            handler.write(pool)?;

            actions.record_always(StorageAction::FeeAmmSwap(
                handler.base_slot(),
                pool_slot,
                amount_in,
            ));

            Ok(amount_out)
        })
    }

    /// Returns the total supply of LP tokens for the given pool.
    pub fn get_total_supply(&self, pool_id: B256) -> Result<U256> {
        self.total_supply_slot(pool_id).read()
    }

    /// Returns the LP token balance for `user` in the given pool.
    pub fn get_liquidity_balances(&self, pool_id: B256, user: Address) -> Result<U256> {
        self.liquidity_balance_slot(pool_id, user).read()
    }

    /// Returns the slot of `self.total_supply[pool_id]`, without going through the mapping's
    /// handler cache (no heap allocation for one-shot accesses).
    #[inline]
    pub(crate) fn total_supply_slot(&self, pool_id: B256) -> Slot<U256> {
        Slot::new(pool_id.mapping_slot(self.total_supply.slot()), self.address)
    }

    /// Returns the slot of `self.liquidity_balances[pool_id][user]`, without going through the
    /// nested mappings' handler caches.
    #[inline]
    pub(crate) fn liquidity_balance_slot(&self, pool_id: B256, user: Address) -> Slot<U256> {
        let pool_balances = pool_id.mapping_slot(self.liquidity_balances.slot());
        Slot::new(user.mapping_slot(pool_balances), self.address)
    }
}

#[cfg(test)]
mod tests {
    use alloy::primitives::Address;
    use tempo_chainspec::hardfork::TempoHardfork;

    use super::*;
    use crate::{
        TIP_FEE_MANAGER_ADDRESS,
        storage::{ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{FeeAmmSetup, TIP20Setup, TIP403Setup, with_storage},
        tip_fee_manager::TIPFeeAMMError,
        tip20::TIP20Error,
    };
    use tempo_primitives::test_utils::actors;
    use test_case::test_case;

    /// Creates a pool holding `reserve` of each token: `admin` deposits validator tokens, then a
    /// fee swap of `reserve` user tokens, which the fee manager holds, balances it. Leaves `admin`
    /// `reserve` more validator tokens to rebalance with.
    fn setup_balanced_pool(admin: Address, reserve: U256) -> Result<(Address, Address)> {
        let (user_token, validator_token) = FeeAmmSetup::new(admin)
            .liquidity(admin, reserve + compute_amount_out(reserve)?)
            .apply()?;
        TIP20Setup::config(user_token)
            .with_mint(TIP_FEE_MANAGER_ADDRESS, reserve)
            .apply()?;
        TIP20Setup::config(validator_token)
            .with_mint(admin, reserve)
            .apply()?;
        TipFeeManager::new().execute_fee_swap(user_token, validator_token, reserve)?;
        Ok((user_token, validator_token))
    }

    #[test]
    fn test_mint_burn_identical_addresses() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        StorageCtx::enter(&mut storage, || {
            let token = TIP20Setup::create("Test", "TST", admin).apply()?.address();
            let mut amm = TipFeeManager::new();
            assert_eq!(
                amm.mint(admin, token, token, U256::from(1000), admin),
                Err(TIPFeeAMMError::identical_addresses().into())
            );
            assert_eq!(
                amm.burn(admin, token, token, U256::from(1000), admin),
                Err(TIPFeeAMMError::identical_addresses().into())
            );
            Ok(())
        })
    }

    #[test]
    fn test_rebalance_swap_insufficient_funds() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let [admin, to] = actors();
        StorageCtx::enter(&mut storage, || {
            let amount = uint!(100000_U256) * uint!(10_U256).pow(U256::from(6));
            let (user_token, validator_token) = setup_balanced_pool(admin, amount)?;

            let result = TipFeeManager::new().rebalance_swap(
                admin,
                user_token,
                validator_token,
                amount + U256::ONE,
                to,
            );
            assert_eq!(result, Err(TIPFeeAMMError::invalid_amount().into()));
            Ok(())
        })
    }

    #[test]
    fn test_mint_burn_reject_non_usd_tokens() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        StorageCtx::enter(&mut storage, || {
            let eur = TIP20Setup::create("EuroToken", "EUR", admin)
                .currency("EUR")
                .apply()?
                .address();
            let usd = TIP20Setup::create("USDToken", "USD", admin)
                .apply()?
                .address();
            let mut amm = TipFeeManager::new();

            for (user_token, validator_token) in [(eur, usd), (usd, eur)] {
                assert_eq!(
                    amm.mint(admin, user_token, validator_token, U256::from(1000), admin),
                    Err(TIP20Error::invalid_currency().into())
                );
                assert_eq!(
                    amm.burn(admin, user_token, validator_token, U256::from(1000), admin),
                    Err(TIP20Error::invalid_currency().into())
                );
            }
            Ok(())
        })
    }

    #[test]
    fn test_mint_requires_policy_authorization() -> eyre::Result<()> {
        let [admin, caller, to] = actors();
        let fee_manager = TIP_FEE_MANAGER_ADDRESS;
        // (user token whitelist, validator token whitelist, sender, recipient): each case lacks
        // one authorization: fee manager as user token recipient, sender on the user token,
        // `to` on the user token, `to` on the validator token.
        for (user_members, validator_members, sender, recipient) in [
            (vec![admin], None, admin, admin),
            (vec![admin, fee_manager], None, caller, admin),
            (vec![admin, fee_manager], None, admin, to),
            (
                vec![admin, fee_manager, to],
                Some([admin, fee_manager]),
                admin,
                to,
            ),
        ] {
            with_storage(TempoHardfork::T8, || {
                let user_token = TIP20Setup::create("UserToken", "UTK", admin)
                    .with_transfer_policy(TIP403Setup::whitelist(admin).with_members(user_members))
                    .apply()?
                    .address();
                let mut validator_token = TIP20Setup::create("ValidatorToken", "VTK", admin)
                    .with_mint(sender, U256::from(10000));
                if let Some(members) = validator_members {
                    validator_token = validator_token
                        .with_transfer_policy(TIP403Setup::whitelist(admin).with_members(members));
                }
                let validator_token = validator_token.apply()?.address();

                let result = TipFeeManager::new().mint(
                    sender,
                    user_token,
                    validator_token,
                    U256::from(10000),
                    recipient,
                );
                assert_eq!(result, Err(TIP20Error::policy_forbids().into()));
                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_burn_requires_lp_sender_authorization() -> eyre::Result<()> {
        let [admin, lp, to] = actors();
        let with_lp = [lp, TIP_FEE_MANAGER_ADDRESS, to];
        let without_lp = [TIP_FEE_MANAGER_ADDRESS, to];
        // (user token whitelist, validator token whitelist)
        for (user_members, validator_members) in [
            (&without_lp[..], &with_lp[..]),
            (&with_lp[..], &without_lp[..]),
        ] {
            with_storage(TempoHardfork::T8, || {
                let (user_token, validator_token) = FeeAmmSetup::new(admin)
                    .liquidity(lp, U256::from(10000))
                    .apply()?;
                for (token, members) in [
                    (user_token, user_members),
                    (validator_token, validator_members),
                ] {
                    TIP20Setup::config(token)
                        .with_transfer_policy(
                            TIP403Setup::whitelist(admin).with_members(members.iter().copied()),
                        )
                        .apply()?;
                }

                let result = TipFeeManager::new().burn(
                    lp,
                    user_token,
                    validator_token,
                    U256::from(1000),
                    to,
                );
                assert_eq!(result, Err(TIP20Error::policy_forbids().into()));
                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_mint_insufficient_amount() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        StorageCtx::enter(&mut storage, || {
            let (user_token, validator_token) = FeeAmmSetup::new(admin).apply()?;

            // MIN_LIQUIDITY = 1000, amount/2 must be > 1000, so 2000 should fail
            let result = TipFeeManager::new().mint(
                admin,
                user_token,
                validator_token,
                uint!(2000_U256),
                admin,
            );
            assert_eq!(result, Err(TIPFeeAMMError::insufficient_liquidity().into()));
            Ok(())
        })
    }

    #[test]
    fn test_add_liquidity() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let amount = uint!(10000_U256);
            let (token1, token2) = FeeAmmSetup::new(admin).liquidity(admin, amount).apply()?;

            let amm = TipFeeManager::new();
            let liquidity = amm.get_liquidity_balances(amm.pool_id(token1, token2), admin)?;
            assert_eq!(liquidity, amount / uint!(2_U256) - MIN_LIQUIDITY);

            Ok(())
        })
    }

    #[test]
    fn test_calculate_burn_amounts() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);

        StorageCtx::enter(&mut storage, || {
            let amm = TipFeeManager::new();

            let pool = Pool {
                reserve_user_token: 1000,
                reserve_validator_token: 1000,
            };
            amm.total_supply_slot(B256::ZERO)
                .write(uint!(1000000000000000_U256))?;

            let (amount_user, amount_validator) = TipFeeManager::calculate_burn_amounts(
                &pool,
                amm.get_total_supply(B256::ZERO)?,
                uint!(1_U256),
            )?;
            assert_eq!(amount_user, U256::ZERO);
            assert_eq!(amount_validator, U256::ZERO);

            Ok(())
        })
    }

    /// Test execute_fee_swap executes swap immediately, updates reserves and rounds consistently
    #[test_case(10_000, 100)]
    #[test_case(100_000_000_000, 10_000_000_000)]
    fn test_execute_fee_swap(liquidity: u64, amount_in: u64) -> eyre::Result<()> {
        let admin = Address::random();
        let (liquidity, amount_in) = (U256::from(liquidity), U256::from(amount_in));
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let (user_token, validator_token) = FeeAmmSetup::new(admin)
                .liquidity(admin, liquidity)
                .apply()?;
            let mut amm = TipFeeManager::new();

            // e.g. 100 * 9970 / 10000 = 99
            let expected_out = (amount_in * M) / SCALE;
            let amount_out = amm.execute_fee_swap(user_token, validator_token, amount_in)?;
            assert_eq!(amount_out, expected_out);

            let pool = amm.pools[amm.pool_id(user_token, validator_token)].read()?;
            assert_eq!(U256::from(pool.reserve_user_token), amount_in);
            assert_eq!(
                U256::from(pool.reserve_validator_token),
                liquidity - expected_out
            );
            Ok::<_, eyre::Report>(())
        })
    }

    /// Test execute_fee_swap fails with insufficient liquidity
    #[test]
    fn test_execute_fee_swap_insufficient_liquidity() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let (user_token, validator_token) = FeeAmmSetup::new(admin)
                .liquidity(admin, uint!(10000_U256))
                .apply()?;

            // Try to swap 20000 tokens (would need ~19940 output, but only 10000 available)
            let result = TipFeeManager::new().execute_fee_swap(
                user_token,
                validator_token,
                uint!(20000_U256),
            );
            assert_eq!(result, Err(TIPFeeAMMError::insufficient_liquidity().into()));

            Ok(())
        })
    }

    /// Test multiple consecutive fee swaps update reserves correctly
    #[test]
    fn test_multiple_consecutive_fee_swaps() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let unit = uint!(10_U256).pow(U256::from(6));
            let initial = uint!(100000_U256) * unit;
            let (user_token, validator_token) =
                FeeAmmSetup::new(admin).liquidity(admin, initial).apply()?;
            let mut amm = TipFeeManager::new();

            let (mut total_in, mut total_out) = (U256::ZERO, U256::ZERO);
            for swap in [uint!(1000_U256), uint!(2000_U256), uint!(3000_U256)] {
                let amount_in = swap * unit;
                let out = amm.execute_fee_swap(user_token, validator_token, amount_in)?;
                // Each swap output should be amount_in * M / SCALE
                assert_eq!(out, (amount_in * M) / SCALE);
                total_in += amount_in;
                total_out += out;
            }

            let pool = amm.pools[amm.pool_id(user_token, validator_token)].read()?;
            assert_eq!(U256::from(pool.reserve_user_token), total_in);
            assert_eq!(
                U256::from(pool.reserve_validator_token),
                initial - total_out
            );

            Ok(())
        })
    }

    /// Test pool boundary condition
    #[test]
    fn test_pool_liquidity_boundary() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let unit = uint!(10_U256).pow(U256::from(6));
            let (user_token, validator_token) = FeeAmmSetup::new(admin)
                .liquidity(admin, uint!(100_U256) * unit)
                .apply()?;
            let amm = TipFeeManager::new();
            let pool_id = amm.pool_id(user_token, validator_token);

            let reserve = U256::from(amm.pools[pool_id].read()?.reserve_validator_token);

            // Exactly at boundary should succeed (100 * 0.997 = 99.7, which is < 100)
            assert!(reserve >= compute_amount_out(uint!(100_U256) * unit)?);

            // Just over boundary should fail (101 * 0.997 = 100.697, which is > 100)
            assert!(reserve < compute_amount_out(uint!(101_U256) * unit)?);

            Ok(())
        })
    }

    /// Test zero amounts are rejected by burn, mint and rebalance swap
    #[test]
    fn test_zero_amount() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let [admin, to] = actors();

        StorageCtx::enter(&mut storage, || {
            let (user_token, validator_token) = FeeAmmSetup::new(admin).apply()?;
            let mut amm = TipFeeManager::new();

            for result in [
                amm.burn(admin, user_token, validator_token, U256::ZERO, admin)
                    .map(|_| ()),
                amm.mint(admin, user_token, validator_token, U256::ZERO, admin)
                    .map(|_| ()),
                amm.rebalance_swap(admin, user_token, validator_token, U256::ZERO, to)
                    .map(|_| ()),
            ] {
                assert_eq!(result, Err(TIPFeeAMMError::invalid_amount().into()));
            }

            Ok(())
        })
    }

    #[test]
    fn test_rebalance_swap() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let [admin, recipient] = actors();

        StorageCtx::enter(&mut storage, || {
            let liquidity = uint!(100000_U256);
            let (user_token, validator_token) = setup_balanced_pool(admin, liquidity)?;
            let mut amm = TipFeeManager::new();
            let pool_id = amm.pool_id(user_token, validator_token);

            let amount_out = uint!(1000_U256);
            let amount_in =
                amm.rebalance_swap(admin, user_token, validator_token, amount_out, recipient)?;
            assert_eq!(amount_in, (amount_out * N) / SCALE + U256::ONE);

            let pool = amm.pools[pool_id].read()?;
            assert_eq!(U256::from(pool.reserve_user_token), liquidity - amount_out);
            assert_eq!(
                U256::from(pool.reserve_validator_token),
                liquidity + amount_in
            );

            Ok(())
        })
    }

    #[test]
    fn test_mint_subsequent_deposit() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let [admin, second_user] = actors();

        StorageCtx::enter(&mut storage, || {
            let initial_amount = uint!(100000_U256);
            let second_amount = uint!(50000_U256);
            let (user_token, validator_token) = FeeAmmSetup::new(admin)
                .liquidity(admin, initial_amount)
                .apply()?;
            TIP20Setup::config(validator_token)
                .with_mint(second_user, second_amount)
                .apply()?;

            let mut amm = TipFeeManager::new();
            let pool_id = amm.pool_id(user_token, validator_token);

            let first_liquidity = amm.get_liquidity_balances(pool_id, admin)?;
            assert_eq!(
                first_liquidity,
                initial_amount / uint!(2_U256) - MIN_LIQUIDITY
            );

            let total_supply_after_first = amm.get_total_supply(pool_id)?;
            assert_eq!(total_supply_after_first, first_liquidity + MIN_LIQUIDITY);

            let reserve_val = U256::from(amm.pools[pool_id].read()?.reserve_validator_token);

            let second_liquidity = amm.mint(
                second_user,
                user_token,
                validator_token,
                second_amount,
                second_user,
            )?;
            assert_eq!(
                second_liquidity,
                second_amount * total_supply_after_first / reserve_val
            );

            assert_eq!(
                amm.get_total_supply(pool_id)?,
                total_supply_after_first + second_liquidity
            );
            assert_eq!(amm.get_liquidity_balances(pool_id, admin)?, first_liquidity);
            assert_eq!(
                amm.get_liquidity_balances(pool_id, second_user)?,
                second_liquidity
            );

            Ok(())
        })
    }

    #[test]
    fn test_burn() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let [admin, recipient] = actors();

        StorageCtx::enter(&mut storage, || {
            let deposit_amount = uint!(100000_U256);
            let (user_token, validator_token) = FeeAmmSetup::new(admin)
                .liquidity(admin, deposit_amount)
                .apply()?;

            let mut amm = TipFeeManager::new();
            let pool_id = amm.pool_id(user_token, validator_token);

            let liquidity = amm.get_liquidity_balances(pool_id, admin)?;
            assert_eq!(liquidity, deposit_amount / uint!(2_U256) - MIN_LIQUIDITY);

            let pool_before = amm.pools[pool_id].read()?;
            let total_supply_before = amm.get_total_supply(pool_id)?;

            let burn_amount = liquidity / uint!(2_U256);
            let (amount_user, amount_validator) =
                amm.burn(admin, user_token, validator_token, burn_amount, recipient)?;

            assert_eq!(
                amount_user,
                burn_amount * U256::from(pool_before.reserve_user_token) / total_supply_before
            );
            assert_eq!(
                amount_validator,
                burn_amount * U256::from(pool_before.reserve_validator_token) / total_supply_before
            );

            assert_eq!(
                amm.get_total_supply(pool_id)?,
                total_supply_before - burn_amount
            );
            assert_eq!(
                amm.get_liquidity_balances(pool_id, admin)?,
                liquidity - burn_amount
            );

            let pool_after = amm.pools[pool_id].read()?;
            assert_eq!(
                U256::from(pool_after.reserve_user_token),
                U256::from(pool_before.reserve_user_token) - amount_user
            );
            assert_eq!(
                U256::from(pool_after.reserve_validator_token),
                U256::from(pool_before.reserve_validator_token) - amount_validator
            );

            Ok(())
        })
    }

    #[test]
    fn test_burn_insufficient_balance() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let [admin, other_user] = actors();

        StorageCtx::enter(&mut storage, || {
            let (user_token, validator_token) = FeeAmmSetup::new(admin)
                .liquidity(admin, uint!(100000_U256))
                .apply()?;

            let mut amm = TipFeeManager::new();
            let liquidity =
                amm.get_liquidity_balances(amm.pool_id(user_token, validator_token), admin)?;

            let result = amm.burn(
                other_user,
                user_token,
                validator_token,
                liquidity,
                other_user,
            );
            assert_eq!(result, Err(TIPFeeAMMError::insufficient_liquidity().into()));

            Ok(())
        })
    }

    #[test]
    fn test_burn_respects_reservation_from_t1c() -> eyre::Result<()> {
        let [admin, recipient] = actors();

        for spec in [TempoHardfork::T1B, TempoHardfork::T1C] {
            with_storage(spec, || {
                let (user_token, validator_token) = FeeAmmSetup::new(admin)
                    .liquidity(admin, uint!(100000_U256))
                    .apply()?;

                let mut amm = TipFeeManager::new();
                let pool_id = amm.pool_id(user_token, validator_token);
                let liquidity = amm.get_liquidity_balances(pool_id, admin)?;

                // A small reservation leaves room for a partial burn
                let amount_out: u128 = compute_amount_out(uint!(1000_U256))?.try_into().unwrap();
                amm.reserve_pool_liquidity(pool_id, amount_out)?;
                assert_eq!(
                    amm.pending_fee_swap_reservation[pool_id].t_read()?,
                    amount_out
                );
                let small_burn = liquidity / uint!(10_U256);
                amm.burn(admin, user_token, validator_token, small_burn, recipient)?;

                // Reserve most of the validator token liquidity
                let pool = amm.pools[pool_id].read()?;
                let reserve_amount = U256::from(pool.reserve_validator_token) - uint!(100_U256);
                let amount_out: u128 = compute_amount_out(reserve_amount)?.try_into().unwrap();
                amm.reserve_pool_liquidity(pool_id, amount_out)?;

                let result = amm.burn(
                    admin,
                    user_token,
                    validator_token,
                    liquidity - small_burn,
                    recipient,
                );
                if spec.is_t1c() {
                    assert_eq!(result, Err(TIPFeeAMMError::insufficient_liquidity().into()));
                } else {
                    // Pre-T1C burns ignore the reservation
                    assert!(result.is_ok(), "{result:?}");
                }

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_rebalance_swap_with_reservation() -> eyre::Result<()> {
        let [admin, to] = actors();

        for spec in [TempoHardfork::T1B, TempoHardfork::T1C] {
            with_storage(spec, || {
                let (user_token, validator_token) = setup_balanced_pool(admin, uint!(100000_U256))?;
                let mut amm = TipFeeManager::new();
                let pool_id = amm.pool_id(user_token, validator_token);

                let amount_out: u128 = compute_amount_out(uint!(50000_U256))?.try_into().unwrap();
                amm.reserve_pool_liquidity(pool_id, amount_out)?;

                amm.rebalance_swap(admin, user_token, validator_token, uint!(5000_U256), to)?;
                let pool = amm.pools[pool_id].read()?;
                let reserved = amm.pending_fee_swap_reservation[pool_id].t_read()?;
                assert!(pool.reserve_validator_token >= reserved, "{spec:?}");

                Ok::<_, eyre::Report>(())
            })?;
        }
        Ok(())
    }
}

use std::{collections::VecDeque, sync::Arc};

use alloy_consensus::BlockHeader;
use alloy_primitives::{
    Address, U256,
    map::{AddressMap, FbBuildHasher, HashMap, U256Map},
};
use parking_lot::{Mutex, RwLock, RwLockWriteGuard};
use reth_chainspec::EthChainSpec;
use reth_primitives_traits::SealedHeader;
use reth_provider::{
    ChainSpecProvider, ExecutionOutcome, HeaderProvider, ProviderError, ProviderResult,
    StateProviderFactory,
};
use tempo_chainspec::hardfork::{TempoHardfork, TempoHardforks};
use tempo_evm::TempoStateAccess;
use tempo_precompiles::{
    DEFAULT_FEE_TOKEN, TIP_FEE_MANAGER_ADDRESS,
    error::Result as TempoResult,
    storage::StorageActions,
    tip_fee_manager::{
        TipFeeManager,
        amm::{Pool, compute_amount_out},
    },
    tip20,
};
use tempo_primitives::{TempoHeader, TempoReceipt};
use tracing::warn;

/// Number of recent validators/tokens to track.
const LAST_SEEN_WINDOW: usize = 10;

#[derive(Debug, Clone)]
pub struct AmmLiquidityCache {
    inner: Arc<RwLock<AmmLiquidityCacheInner>>,
}

impl AmmLiquidityCache {
    /// Creates a new [`AmmLiquidityCache`] and pre-populates the cache with
    /// validator fee tokens of the latest blocks.
    ///
    /// Starts with an empty cache when an interrupted pipeline sync leaves historical state
    /// unavailable; pool maintenance repopulates it on the first block committed after the
    /// pipeline finishes.
    pub fn new<Client>(client: Client) -> ProviderResult<Self>
    where
        Client: StateProviderFactory
            + HeaderProvider<Header = TempoHeader>
            + ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>,
    {
        let this = Self {
            inner: Default::default(),
        };
        match this.repopulate(&client) {
            // The pipeline only resumes after the node launches, so failing here would block it.
            Err(ProviderError::StateUnavailableDuringSync) => warn!(
                target: "txpool",
                "historical state is unavailable during pipeline sync, starting with an empty AMM liquidity cache"
            ),
            result => result?,
        }

        Ok(this)
    }

    /// Checks whether there's enough liquidity in at least one of the AMM pools used by recent
    /// validators for the given fee token and fee amount. On T5+, as per [TIP-1033], considers
    /// the two-hop fallback through an intermediate `userToken.quoteToken()`.
    ///
    /// [TIP-1033]: <https://docs.tempo.xyz/protocol/tips/tip-1033>
    pub fn has_enough_liquidity<S, M>(
        &self,
        user_token: Address,
        fee: U256,
        mut state_provider: S,
    ) -> Result<bool, ProviderError>
    where
        S: TempoStateAccess<M>,
    {
        let mut missing_in_cache = Vec::new();
        let hardfork;
        let generation;

        // Hot path: decide each `(user, validator)` pair entirely from the primitive cache.
        {
            let inner = self.inner.read();
            hardfork = inner.hardfork;
            generation = inner.generation;

            // Validators always accept fees in their own token, and this is the common case, so
            // answer it before doing any swap math.
            if inner.unique_tokens.contains(&user_token) {
                return Ok(true);
            }

            let calc_swap = |input| compute_amount_out(input).map_err(ProviderError::other);
            let out1 = calc_swap(fee)?;
            let out2 = hardfork.is_t5().then(|| calc_swap(out1)).transpose()?;

            // Answer from the user token's route summary (one lookup) when it decides the check;
            // otherwise fall through to the per-validator walk, which collects the missing pools.
            let mut summaries = inner.route_summaries.lock();
            let answer = match summaries.get(&user_token) {
                Some(summary) => summary.answer(out1, out2),
                None => {
                    // A deep direct pool into the first validator token answers without
                    // building the summary.
                    if let Some(&validator_token) = inner.unique_tokens.first()
                        && inner
                            .pool_cache
                            .get(&(user_token, validator_token))
                            .is_some_and(|&r| r >= out1)
                    {
                        return Ok(true);
                    }
                    let summary = inner.route_summary(user_token, out2.is_some());
                    let answer = summary.answer(out1, out2);
                    // A summary that defers is not kept: the slow path below warms the cache,
                    // which clears every summary.
                    if answer.is_some() {
                        summaries.insert(user_token, summary);
                    }
                    answer
                }
            };
            drop(summaries);
            if let Some(answer) = answer {
                return Ok(answer);
            }

            // The user token's quote token and the first two-hop leg `(user_token, hop)` are the
            // same for every validator token: look them up once, when first needed.
            let mut first_leg: Option<Option<(Address, Option<U256>)>> = None;

            for &validator_token in &inner.unique_tokens {
                let direct = inner
                    .pool_cache
                    .get(&(user_token, validator_token))
                    .copied();

                let mut defer = match direct {
                    Some(r) if r >= out1 => return Ok(true),
                    Some(_) => false, // Direct cached and not enough liquidity.
                    None => true,     // Direct reserve is missing.
                };

                if let Some(out2) = out2 {
                    let leg = *first_leg.get_or_insert_with(|| {
                        inner
                            .quote_token_cache
                            .get(&user_token)
                            .map(|&hop| (hop, inner.pool_cache.get(&(user_token, hop)).copied()))
                    });
                    if let Some((hop, r1)) = leg {
                        if !hop.is_zero() && hop != validator_token {
                            let r2 = inner.pool_cache.get(&(hop, validator_token)).copied();
                            match (r1, r2) {
                                (Some(r1), Some(r2)) if r1 >= out1 && r2 >= out2 => {
                                    return Ok(true);
                                }
                                (Some(_), Some(_)) => {} // Both cached and not enough liquidity.
                                // A cached leg without enough liquidity rules out the route,
                                // whatever the other leg holds. The planner stops at a short
                                // first leg without reading the second, so the second leg is
                                // often never cached.
                                (Some(r1), None) if r1 < out1 => {}
                                (None, Some(r2)) if r2 < out2 => {}
                                _ => defer = true, // A leg's reserve is missing.
                            }
                        }
                    } else {
                        defer = true; // Quote token not yet cached.
                    }
                }

                if defer {
                    missing_in_cache.push(validator_token);
                }
            }
        }

        if missing_in_cache.is_empty() {
            return Ok(false);
        }

        // Slow path: ask the planner and warm the cache with the pools it reports.
        state_provider
            .with_read_only_storage_ctx(
                hardfork,
                StorageActions::disabled(),
                || -> TempoResult<bool> {
                    let manager = TipFeeManager::new();
                    for validator_token in missing_in_cache {
                        // The planner reads at most three pools (direct, then both two-hop legs).
                        let mut pools = [(((Address::ZERO, Address::ZERO), 0u128), U256::ZERO); 3];
                        let mut n_pools = 0;
                        let (route, intermediate) = manager.plan_fee_route_with(
                            user_token,
                            validator_token,
                            fee,
                            |pool, slot| {
                                pools[n_pools] = (pool, slot);
                                n_pools += 1;
                            },
                        )?;
                        if n_pools != 0 || intermediate.is_some() {
                            let mut inner = self.inner.write();
                            // The state read here can be older than the cache: skip caching if
                            // newer state was applied since the lookup started, and never
                            // overwrite cached entries, which `on_new_state` keeps current.
                            if inner.generation == generation {
                                inner.route_summaries.get_mut().clear();
                                for &((pair, reserve), slot) in &pools[..n_pools] {
                                    inner.pool_cache.entry(pair).or_insert(U256::from(reserve));
                                    inner.slot_to_pool.insert(slot, pair);
                                }
                                if let Some(hop) = intermediate {
                                    inner.quote_token_cache.entry(user_token).or_insert(hop);
                                }
                            }
                        }
                        // If there is enough liquidity, short circuit and return `true`
                        if route.is_some() {
                            return Ok(true);
                        }
                    }

                    Ok(false)
                },
            )
            .map_err(ProviderError::other)
    }

    /// Returns `true` while the cache has not seen any block, which happens when [`Self::new`]
    /// ran during an interrupted pipeline sync.
    pub fn is_empty(&self) -> bool {
        self.inner.read().last_seen_validators.is_empty()
    }

    /// Clears all cached state. Used on reorg to invalidate stale entries
    /// from orphaned blocks.
    pub fn clear(&self) {
        let mut inner = self.inner.write();
        let generation = inner.generation + 1;
        *inner = AmmLiquidityCacheInner {
            generation,
            ..Default::default()
        };
    }

    /// Clears all cached state and repopulates from the current canonical chain.
    ///
    /// This should be called on reorg to ensure stale entries from orphaned
    /// blocks are replaced with data from the new canonical chain.
    pub fn repopulate<Client>(&self, client: &Client) -> ProviderResult<()>
    where
        Client: StateProviderFactory
            + HeaderProvider<Header = TempoHeader>
            + ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>,
    {
        self.clear();
        let tip = client.best_block_number()?;
        let headers =
            client.sealed_headers_range(tip.saturating_sub(LAST_SEEN_WINDOW as u64 + 1)..=tip)?;
        self.on_new_blocks(headers.iter(), client)
    }

    /// Processes a new [`ExecutionOutcome`] and caches new validator
    /// fee token preferences and AMM pool liquidity changes.
    ///
    /// On T5+ also invalidates `AmmLiquidityCacheInner::quote_token_cache` entries for TIP-20
    /// tokens whose `quoteToken` storage slot was written.
    pub fn on_new_state(&self, execution_outcome: &ExecutionOutcome<TempoReceipt>) {
        let mut inner = self.inner.write();
        inner.generation += 1;
        // Every summary may depend on a pool or quote token written here.
        inner.route_summaries.get_mut().clear();

        // Process FeeManager slot changes: update pool reserves and validator preferences.
        if let Some(storage) = execution_outcome
            .account_state(&TIP_FEE_MANAGER_ADDRESS)
            .map(|acc| &acc.storage)
        {
            for (slot, value) in storage.iter() {
                if let Some(pool) = inner.slot_to_pool.get(slot).copied() {
                    // Update AMM pools
                    let validator_reserve = U256::from(
                        Pool::decode_from_slot(value.present_value).reserve_validator_token,
                    );
                    inner.pool_cache.insert(pool, validator_reserve);
                } else if let Some(validator) = inner.slot_to_validator.get(slot).copied() {
                    // Update validator fee token preferences
                    inner
                        .validator_preferences
                        .insert(validator, Address::from_word(value.present_value.into()));
                }
            }
        }

        // Process TIP-20 quote token updates: invalidate stale entries. Walk whichever side is
        // smaller: the cached tokens (looking each up in the bundle) or the bundle's accounts
        // (dropping each that wrote its `quoteToken` slot). Both remove exactly the same entries.
        let accounts = &execution_outcome.bundle.state;
        if accounts.len() < inner.quote_token_cache.len() {
            for (token, acc) in accounts {
                if acc.storage.contains_key(&tip20::slots::QUOTE_TOKEN) {
                    inner.quote_token_cache.remove(token);
                }
            }
        } else if !inner.quote_token_cache.is_empty() {
            inner.quote_token_cache.retain(|token, _| {
                accounts
                    .get(token)
                    .is_none_or(|acc| !acc.storage.contains_key(&tip20::slots::QUOTE_TOKEN))
            });
        }
    }

    /// Processes new blocks and records recent validators and their fee token preferences in the cache.
    pub fn on_new_blocks<'a, P>(
        &self,
        headers: impl IntoIterator<Item = &'a SealedHeader<TempoHeader>>,
        client: P,
    ) -> ProviderResult<()>
    where
        P: StateProviderFactory + ChainSpecProvider<ChainSpec: TempoHardforks>,
    {
        // Split off the first header so the common single-header call allocates nothing
        // (collecting an empty iterator does not allocate).
        let mut headers = headers.into_iter();
        let Some(first) = headers.next() else {
            return Ok(());
        };
        let rest = headers.collect::<Vec<_>>();
        let latest = rest.last().copied().unwrap_or(first);
        let (latest_hash, latest_timestamp) = (latest.hash(), latest.timestamp());
        // The active hardfork only depends on the latest header; it is stored once every header
        // was processed.
        let hardfork = client.chain_spec().tempo_hardfork_at(latest_timestamp);

        let mut state = None;
        let mut guard = self.inner.write();

        for header in std::iter::once(first).chain(rest) {
            let beneficiary = header.beneficiary();

            let preference = if let Some(&cached) = guard.validator_preferences.get(&beneficiary) {
                cached
            } else {
                // If no cached preference, load it from state without holding the lock.
                let validator_token_slot = TipFeeManager::new().validator_token_slot(beneficiary);
                let preference = RwLockWriteGuard::unlocked(&mut guard, || {
                    // Lazily initialize the state provider for the latest block in the set
                    if state.is_none() {
                        state = Some(client.state_by_block_hash(latest_hash)?);
                    }

                    ProviderResult::Ok(Address::from_word(
                        state
                            .as_mut()
                            .expect("initialized above")
                            .storage(TIP_FEE_MANAGER_ADDRESS, validator_token_slot.into())?
                            .unwrap_or_default()
                            .into(),
                    ))
                })?;

                // Track the new fee token preference
                guard.validator_preferences.insert(beneficiary, preference);
                guard
                    .slot_to_validator
                    .insert(validator_token_slot, beneficiary);
                preference
            };

            // Get the actual fee token, accounting for defaults.
            let fee_token = if preference.is_zero() {
                DEFAULT_FEE_TOKEN
            } else {
                preference
            };

            let inner = &mut *guard;

            // Track the new observed fee token
            inner.last_seen_tokens.push_back(fee_token);
            if inner.last_seen_tokens.len() > LAST_SEEN_WINDOW {
                inner.last_seen_tokens.pop_front();
            }
            dedup_into(&inner.last_seen_tokens, &mut inner.unique_tokens);

            // Track the new observed validator (block producer)
            inner.last_seen_validators.push_back(beneficiary);
            if inner.last_seen_validators.len() > LAST_SEEN_WINDOW {
                inner.last_seen_validators.pop_front();
            }
            dedup_into(&inner.last_seen_validators, &mut inner.unique_validators);

            // Summaries depend on `unique_tokens`: drop them with every window update, so an
            // early return below cannot leave summaries of an older token set.
            inner.route_summaries.get_mut().clear();
        }

        // Refresh the cached active hardfork from the latest seen header. Route summaries depend on
        // the hardfork too.
        guard.hardfork = hardfork;
        guard.route_summaries.get_mut().clear();

        Ok(())
    }
}

/// Replaces `out` with the distinct addresses of `window` in first-seen order, reusing its
/// allocation (`window` holds at most [`LAST_SEEN_WINDOW`] entries, so a linear scan is cheapest).
fn dedup_into(window: &VecDeque<Address>, out: &mut Vec<Address>) {
    out.clear();
    for &address in window {
        if !out.contains(&address) {
            out.push(address);
        }
    }
}

/// Map keyed by a pair of addresses.
///
/// Hashing `(Address, Address)` only ever writes two 20-byte arrays (each address hashes as its
/// `[u8; 20]`), which is exactly the input [`FbBuildHasher<20>`] is built for, as in
/// [`AddressMap`]; it avoids the generic byte-slice hashing of the default hasher.
type PairMap<V> = HashMap<(Address, Address), V, FbBuildHasher<20>>;

#[derive(Debug, Default)]
struct AmmLiquidityCacheInner {
    /// Hardfork active at the most recently observed canonical header.
    hardfork: TempoHardfork,

    /// Cache for (user_token, validator_token) -> liquidity
    pool_cache: PairMap<U256>,

    /// Cached `userToken.quoteToken()` lookups.
    quote_token_cache: AddressMap<Address>,

    /// Reverse index from a FeeManager pool slot to its `(user_token, validator_token)` key.
    slot_to_pool: U256Map<(Address, Address)>,

    /// Latest observed validator tokens.
    last_seen_tokens: VecDeque<Address>,

    /// Unique tokens that have been seen in the last_seen_tokens.
    unique_tokens: Vec<Address>,

    /// Latest observed validators (block producers).
    last_seen_validators: VecDeque<Address>,

    /// Unique validators that have produced recent blocks.
    unique_validators: Vec<Address>,

    /// cache for validator fee token preferences configured in the fee manager
    validator_preferences: AddressMap<Address>,

    /// Reverse index for mapping validator preference slot to validator address.
    slot_to_validator: U256Map<Address>,

    /// Bumped whenever canonical state is applied or the cache is cleared, so a slow-path lookup
    /// can tell that the state it read may be older than the cache.
    generation: u64,

    /// Per user token, a [`RouteSummary`] of the cached pools over `unique_tokens`. Derived only
    /// from the fields above: cleared whenever `pool_cache`, `quote_token_cache`,
    /// `unique_tokens` or `hardfork` change. Filled under the read lock, hence the mutex.
    route_summaries: Mutex<AddressMap<RouteSummary>>,
}

/// What the cached pools say about every route from one user token into the recent validator
/// tokens, reduced so that any fee is answered with a few comparisons.
#[derive(Debug, Clone, Copy, Default)]
struct RouteSummary {
    /// Largest cached direct `(user_token, validator_token)` reserve.
    direct_max: Option<U256>,
    /// Some validator token has no cached direct pool.
    direct_missing: bool,
    /// The two-hop fallback through `userToken.quoteToken()` (T5+).
    two_hop: TwoHopSummary,
}

#[derive(Debug, Clone, Copy, Default)]
enum TwoHopSummary {
    /// Pre-T5, a zero quote token, or no validator token other than the quote token.
    #[default]
    None,
    /// The quote token is not cached yet.
    QuoteMissing,
    /// First leg `(user_token, hop)` reserve, the largest cached second leg `(hop, validator)`
    /// reserve, and whether some second leg is not cached.
    Hop {
        leg1: Option<U256>,
        leg2_max: Option<U256>,
        leg2_missing: bool,
    },
}

impl RouteSummary {
    /// The answer of the per-validator walk in [`AmmLiquidityCache::has_enough_liquidity`]
    /// when it needs no pool outside the cache, `None` when some validator token would defer
    /// to the slow path.
    fn answer(&self, out1: U256, out2: Option<U256>) -> Option<bool> {
        if self.direct_max.is_some_and(|r| r >= out1) {
            return Some(true);
        }
        let mut defer = self.direct_missing;
        if let Some(out2) = out2 {
            match self.two_hop {
                TwoHopSummary::None => {}
                TwoHopSummary::QuoteMissing => defer = true,
                TwoHopSummary::Hop {
                    leg1: Some(r1),
                    leg2_max,
                    leg2_missing,
                } => {
                    if r1 >= out1 {
                        if leg2_max.is_some_and(|r2| r2 >= out2) {
                            return Some(true);
                        }
                        defer |= leg2_missing;
                    }
                }
                TwoHopSummary::Hop {
                    leg1: None,
                    leg2_max,
                    leg2_missing,
                } => {
                    defer |= leg2_missing || leg2_max.is_some_and(|r2| r2 >= out2);
                }
            }
        }
        (!defer).then_some(false)
    }
}

impl AmmLiquidityCacheInner {
    /// Summarizes the cached pools of every route from `user_token` into `unique_tokens`.
    fn route_summary(&self, user_token: Address, two_hop: bool) -> RouteSummary {
        let mut summary = RouteSummary::default();
        for validator_token in &self.unique_tokens {
            match self.pool_cache.get(&(user_token, *validator_token)) {
                Some(&r) => summary.direct_max = summary.direct_max.max(Some(r)),
                None => summary.direct_missing = true,
            }
        }
        if !two_hop || self.unique_tokens.is_empty() {
            return summary;
        }
        let Some(&hop) = self.quote_token_cache.get(&user_token) else {
            summary.two_hop = TwoHopSummary::QuoteMissing;
            return summary;
        };
        if hop.is_zero() {
            return summary;
        }
        let (mut leg2_max, mut leg2_missing, mut any) = (None, false, false);
        for validator_token in &self.unique_tokens {
            if *validator_token == hop {
                continue;
            }
            any = true;
            match self.pool_cache.get(&(hop, *validator_token)) {
                Some(&r) => leg2_max = leg2_max.max(Some(r)),
                None => leg2_missing = true,
            }
        }
        if any {
            summary.two_hop = TwoHopSummary::Hop {
                leg1: self.pool_cache.get(&(user_token, hop)).copied(),
                leg2_max,
                leg2_missing,
            };
        }
        summary
    }
}

impl AmmLiquidityCache {
    /// Returns `true` if the given address is a validator that has produced recent blocks.
    ///
    /// Use this to filter validator token change events: only process changes from
    /// validators who actually produce blocks. This prevents permissionless
    /// `setValidatorToken` calls from triggering mass pending transaction eviction.
    pub fn is_active_validator(&self, validator: &Address) -> bool {
        self.inner.read().unique_validators.contains(validator)
    }

    /// Returns `true` if the given token is in the `unique_tokens` list (tokens used
    /// by recent block producers as their preferred fee token).
    pub fn is_active_validator_token(&self, token: &Address) -> bool {
        self.inner.read().unique_tokens.contains(token)
    }

    /// Injects tokens into `unique_tokens` so `has_enough_liquidity` sees them.
    /// Returns `true` if any of the input tokens is added to the `unique_tokens` list.
    ///
    /// NOTE: Bridges the gap between `setValidatorToken` events and the next block
    /// produced by that validator. Cleaned up on the next `on_new_block` call.
    pub fn track_tokens(&self, tokens: &[Address]) -> bool {
        let mut updated = false;
        if tokens.is_empty() {
            return updated;
        }

        let mut inner = self.inner.write();
        for &token in tokens {
            if !inner.unique_tokens.contains(&token) {
                inner.unique_tokens.push(token);
                updated = true;
            }
        }
        if updated {
            inner.route_summaries.get_mut().clear();
        }
        updated
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl AmmLiquidityCache {
    /// Creates a new [`AmmLiquidityCache`] with pre-populated unique tokens for testing.
    pub fn with_unique_tokens(unique_tokens: Vec<Address>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                unique_tokens,
                ..Default::default()
            })),
        }
    }

    /// Creates a new [`AmmLiquidityCache`] with pre-populated unique validators for testing.
    pub fn with_unique_validators(unique_validators: Vec<Address>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                unique_validators,
                ..Default::default()
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::create_mock_provider;
    use alloy_consensus::Header;
    use alloy_primitives::address;
    use reth_trie_common::bundle_state::{AccountStatus, BundleAccount, BundleState, StorageSlot};
    use test_case::test_case;

    const ACTIVE: Address = Address::repeat_byte(0x11);
    const INACTIVE: Address = address!("DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF");

    // ============================================
    // has_enough_liquidity tests (using MockEthProvider)
    // ============================================

    #[test]
    fn test_has_enough_liquidity_user_token_matches_validator_token() {
        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                unique_tokens: vec![Address::repeat_byte(0x11)],
                ..Default::default()
            })),
        };

        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        let user_token = Address::repeat_byte(0x11);
        let result = cache.has_enough_liquidity(user_token, U256::from(100), &state);

        assert!(result.is_ok());
        assert!(
            result.unwrap(),
            "Should return true when user token matches validator token"
        );
    }

    #[test]
    fn test_has_enough_liquidity_overflow_only_rejected_when_swap_needed() {
        let user_token = Address::repeat_byte(0x11);
        let other_token = Address::repeat_byte(0x22);
        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        for hardfork in [TempoHardfork::T4, TempoHardfork::T5] {
            for validator_token in [user_token, other_token] {
                let cache = AmmLiquidityCache {
                    inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                        hardfork,
                        unique_tokens: vec![validator_token],
                        ..Default::default()
                    })),
                };

                let result = cache.has_enough_liquidity(user_token, U256::MAX, &state);
                if validator_token == user_token {
                    assert!(result.unwrap(), "same-token fees need no swap arithmetic");
                } else {
                    assert!(
                        result.is_err(),
                        "swap arithmetic must still reject overflow"
                    );
                }
            }
        }
    }

    #[test]
    fn test_has_enough_liquidity_cached_pool_sufficient() {
        let user_token = Address::repeat_byte(0x22);
        let validator_token = Address::repeat_byte(0x33);

        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                unique_tokens: vec![validator_token],
                pool_cache: {
                    let mut m = HashMap::default();
                    m.insert((user_token, validator_token), U256::MAX);
                    m
                },
                ..Default::default()
            })),
        };

        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        let result = cache.has_enough_liquidity(user_token, U256::from(1000), &state);
        assert!(result.is_ok());
        assert!(
            result.unwrap(),
            "Should return true for sufficient cached reserve"
        );
    }

    #[test]
    fn test_has_enough_liquidity_cached_pool_insufficient() {
        let user_token = Address::repeat_byte(0x22);
        let validator_token = Address::repeat_byte(0x33);

        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                unique_tokens: vec![validator_token],
                pool_cache: {
                    let mut m = HashMap::default();
                    m.insert((user_token, validator_token), U256::ZERO);
                    m
                },
                ..Default::default()
            })),
        };

        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        let result = cache.has_enough_liquidity(user_token, U256::from(1000), &state);
        assert!(result.is_ok());
        assert!(
            !result.unwrap(),
            "Should return false for insufficient cached reserve"
        );
    }

    #[test]
    fn test_has_enough_liquidity_no_unique_tokens() {
        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner::default())),
        };

        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        let user_token = Address::repeat_byte(0x11);
        let result = cache.has_enough_liquidity(user_token, U256::from(1000), &state);
        assert!(result.is_ok());
        assert!(
            !result.unwrap(),
            "Should return false when no unique tokens"
        );
    }

    #[test]
    fn test_has_enough_liquidity_two_hop_cached() {
        let user = Address::repeat_byte(0x11);
        let hop = Address::repeat_byte(0x22);
        let validator = Address::repeat_byte(0x33);

        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                hardfork: TempoHardfork::T5,
                unique_tokens: vec![validator],
                pool_cache: {
                    let mut m = HashMap::default();
                    // Reserves easily cover floor(100*M) and floor(99*M) sequentially.
                    m.insert((user, hop), U256::from(1_000_000));
                    m.insert((hop, validator), U256::from(1_000_000));
                    m
                },
                quote_token_cache: {
                    let mut m = AddressMap::default();
                    m.insert(user, hop);
                    m
                },
                ..Default::default()
            })),
        };

        // Provider would return zero for any storage read; if the slow path runs we'd see
        // either a `false` result or a panic from the missing TIP-20 prefix on `user`.
        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        let result = cache.has_enough_liquidity(user, U256::from(100), &state);
        assert!(result.is_ok());
        assert!(
            result.unwrap(),
            "two-hop primitives cached should resolve from hot path",
        );
    }

    #[test]
    fn test_has_enough_liquidity_two_hop_short_first_leg_cached() {
        let user = Address::repeat_byte(0x11);
        let hop = Address::repeat_byte(0x22);
        let validator = Address::repeat_byte(0x33);

        // The direct pool and the first leg are cached without enough liquidity; the second leg
        // was never read (the planner stops at a short first leg).
        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                hardfork: TempoHardfork::T5,
                unique_tokens: vec![validator],
                pool_cache: {
                    let mut m = HashMap::default();
                    m.insert((user, validator), U256::from(10));
                    m.insert((user, hop), U256::from(10));
                    m
                },
                quote_token_cache: {
                    let mut m = AddressMap::default();
                    m.insert(user, hop);
                    m
                },
                ..Default::default()
            })),
        };

        // `user` has no TIP-20 prefix, so reaching the slow path would return an error.
        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        let result = cache.has_enough_liquidity(user, U256::from(1_000), &state);
        assert!(
            !result.unwrap(),
            "a cached short first leg should rule out the two-hop route without the slow path",
        );
    }

    #[test]
    fn test_route_summary_cleared_on_new_state() {
        let user_token = Address::repeat_byte(0x22);
        let uncached_validator_token = Address::repeat_byte(0x44);
        let validator_token = Address::repeat_byte(0x33);
        let pool_slot = U256::from(7);

        // The first validator token has no cached pool, so the first check builds and keeps a
        // route summary from the deep pool into the second one.
        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                hardfork: TempoHardfork::T4,
                unique_tokens: vec![uncached_validator_token, validator_token],
                pool_cache: {
                    let mut m = PairMap::default();
                    m.insert((user_token, validator_token), U256::from(1_000_000));
                    m
                },
                slot_to_pool: {
                    let mut m = U256Map::default();
                    m.insert(pool_slot, (user_token, validator_token));
                    m
                },
                ..Default::default()
            })),
        };
        let provider = create_mock_provider();
        let state = provider.latest().unwrap();
        assert!(
            cache
                .has_enough_liquidity(user_token, U256::from(1_000), &state)
                .unwrap()
        );

        assert!(
            cache
                .inner
                .read()
                .route_summaries
                .lock()
                .contains_key(&user_token)
        );

        // The pool drains to 10 validator tokens: the summary built by the first check must not
        // answer the next one (the slow path finds no pool into the first token either).
        let drained = Pool {
            reserve_user_token: 0,
            reserve_validator_token: 10,
        }
        .encode_to_slot()
        .unwrap();
        let mut storage = HashMap::default();
        storage.insert(pool_slot, StorageSlot::new_changed(U256::ZERO, drained));
        let mut accounts = AddressMap::default();
        accounts.insert(
            TIP_FEE_MANAGER_ADDRESS,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );
        cache.on_new_state(&ExecutionOutcome {
            bundle: BundleState {
                state: accounts,
                ..Default::default()
            },
            ..Default::default()
        });

        assert!(
            !cache
                .has_enough_liquidity(user_token, U256::from(1_000), &state)
                .unwrap()
        );
    }

    #[test]
    fn test_has_enough_liquidity_cache_miss_insufficient() {
        let user_token = Address::repeat_byte(0x22);
        let validator_token = Address::repeat_byte(0x33);

        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                unique_tokens: vec![validator_token],
                pool_cache: HashMap::default(),
                ..Default::default()
            })),
        };

        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        // Provider returns default (zero) storage values
        let result = cache.has_enough_liquidity(user_token, U256::from(1000), &state);
        assert!(result.is_ok());
        assert!(
            !result.unwrap(),
            "Should return false for insufficient reserve"
        );

        // Slow-path checks must populate `pool_cache` even when no plan was viable, so the
        // next admission resolves from the hot path without re-issuing SLOADs.
        let inner = cache.inner.read();
        assert_eq!(
            inner.pool_cache.get(&(user_token, validator_token)),
            Some(&U256::ZERO),
            "failed direct check should still warm pool_cache",
        );
        assert!(
            !inner.slot_to_pool.is_empty(),
            "slot_to_pool reverse index should be populated for the check pool",
        );
    }

    #[test]
    fn test_has_enough_liquidity_slow_path_keeps_cached_reserves() {
        // TIP-20 addresses, so the T5 planner can look up the user token's quote token.
        let user_token = address!("20C0000000000000000000000000000000000001");
        let validator_token = address!("20C0000000000000000000000000000000000002");

        // The direct reserve is cached but too low and the quote token isn't cached, so the
        // lookup falls through to the slow path, where the provider returns zero reserves.
        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                hardfork: TempoHardfork::T5,
                unique_tokens: vec![validator_token],
                pool_cache: {
                    let mut m = HashMap::default();
                    m.insert((user_token, validator_token), U256::ONE);
                    m
                },
                ..Default::default()
            })),
        };

        let provider = create_mock_provider();
        let state = provider.latest().unwrap();

        let result = cache.has_enough_liquidity(user_token, U256::from(1000), &state);
        assert!(!result.unwrap());
        assert_eq!(
            cache
                .inner
                .read()
                .pool_cache
                .get(&(user_token, validator_token)),
            Some(&U256::ONE),
            "slow path must not overwrite a cached reserve",
        );
    }

    // ============================================
    // on_new_state tests
    // ============================================

    #[test]
    fn test_on_new_state_early_return_no_fee_manager_account() {
        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner::default())),
        };

        let execution_outcome: ExecutionOutcome<TempoReceipt> = ExecutionOutcome::default();
        cache.on_new_state(&execution_outcome);

        let inner = cache.inner.read();
        assert!(inner.pool_cache.is_empty());
        assert!(inner.quote_token_cache.is_empty());
        assert!(inner.validator_preferences.is_empty());
    }

    #[test]
    fn test_on_new_state_invalidates_stale_quote_token_cache() {
        // TIP-20-prefixed addresses so `from_address_unchecked`'s debug_assert holds.
        let user_token = address!("20c0000000000000000000000000000000000001");
        let hop_old = address!("20c0000000000000000000000000000000000002");
        let hop_new = address!("20c0000000000000000000000000000000000003");
        let other_user = address!("20c0000000000000000000000000000000000099");

        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                quote_token_cache: {
                    let mut m = AddressMap::default();
                    m.insert(user_token, hop_old);
                    m.insert(other_user, hop_old);
                    m
                },
                ..Default::default()
            })),
        };

        // Build a bundle where `user_token`'s `quoteToken` slot was rewritten to `hop_new`.
        let mut storage = HashMap::default();
        storage.insert(
            tip20::slots::QUOTE_TOKEN,
            StorageSlot::new_changed(hop_old.into_word().into(), hop_new.into_word().into()),
        );
        let mut bundle_state = AddressMap::default();
        bundle_state.insert(
            user_token,
            BundleAccount::new(None, None, storage, AccountStatus::Changed),
        );
        let bundle = BundleState {
            state: bundle_state,
            ..Default::default()
        };
        let execution_outcome: ExecutionOutcome<TempoReceipt> = ExecutionOutcome {
            bundle,
            ..Default::default()
        };

        cache.on_new_state(&execution_outcome);

        let inner = cache.inner.read();
        assert!(
            !inner.quote_token_cache.contains_key(&user_token),
            "stale quote_token_cache entry must be dropped on slot write",
        );
        assert_eq!(
            inner.quote_token_cache.get(&other_user),
            Some(&hop_old),
            "untouched user tokens must keep their cached intermediate",
        );
    }

    // ============================================
    // Sliding window tests
    // ============================================

    #[test]
    fn test_sliding_window_max_size() {
        let mut inner = AmmLiquidityCacheInner::default();

        for i in 0..LAST_SEEN_WINDOW {
            let token = Address::repeat_byte(i as u8);
            inner.last_seen_tokens.push_back(token);
        }

        assert_eq!(inner.last_seen_tokens.len(), LAST_SEEN_WINDOW);

        let new_token = Address::repeat_byte(0xFF);
        inner.last_seen_tokens.push_back(new_token);
        if inner.last_seen_tokens.len() > LAST_SEEN_WINDOW {
            inner.last_seen_tokens.pop_front();
        }

        assert_eq!(inner.last_seen_tokens.len(), LAST_SEEN_WINDOW);
        assert_eq!(inner.last_seen_tokens.back(), Some(&new_token));
        assert_eq!(
            inner.last_seen_tokens.front(),
            Some(&Address::repeat_byte(1))
        );
    }

    #[test]
    fn test_sliding_window_validators() {
        let mut inner = AmmLiquidityCacheInner::default();

        for i in 0..LAST_SEEN_WINDOW {
            let validator = Address::repeat_byte(i as u8);
            inner.last_seen_validators.push_back(validator);
        }

        assert_eq!(inner.last_seen_validators.len(), LAST_SEEN_WINDOW);

        let new_validator = Address::repeat_byte(0xFF);
        inner.last_seen_validators.push_back(new_validator);
        if inner.last_seen_validators.len() > LAST_SEEN_WINDOW {
            inner.last_seen_validators.pop_front();
        }

        assert_eq!(inner.last_seen_validators.len(), LAST_SEEN_WINDOW);
        assert_eq!(inner.last_seen_validators.back(), Some(&new_validator));
        assert_eq!(
            inner.last_seen_validators.front(),
            Some(&Address::repeat_byte(1))
        );

        dedup_into(&inner.last_seen_validators, &mut inner.unique_validators);
        assert!(inner.unique_validators.contains(&new_validator));
    }

    #[test]
    fn test_unique_tokens_deduplication() {
        let mut inner = AmmLiquidityCacheInner::default();

        let token_a = Address::repeat_byte(0xaa);
        let token_b = Address::repeat_byte(0xbb);

        inner.last_seen_tokens.push_back(token_a);
        inner.last_seen_tokens.push_back(token_b);
        inner.last_seen_tokens.push_back(token_b);
        inner.last_seen_tokens.push_back(token_b);

        dedup_into(&inner.last_seen_tokens, &mut inner.unique_tokens);

        assert_eq!(inner.unique_tokens.len(), 2, "duplicates must be removed");
        assert_eq!(inner.unique_tokens[0], token_a);
        assert_eq!(inner.unique_tokens[1], token_b);
    }

    // ============================================
    // AmmLiquidityCacheInner direct manipulation tests
    // ============================================

    #[test]
    fn test_cache_insert_and_lookup() {
        let mut inner = AmmLiquidityCacheInner::default();

        let user_token = Address::repeat_byte(0x11);
        let validator_token = Address::repeat_byte(0x22);
        let reserve = U256::from(5000);

        inner
            .pool_cache
            .insert((user_token, validator_token), reserve);

        assert_eq!(
            inner.pool_cache.get(&(user_token, validator_token)),
            Some(&reserve)
        );
    }

    #[test]
    fn test_slot_to_pool_mapping() {
        let mut inner = AmmLiquidityCacheInner::default();

        let user_token = Address::repeat_byte(0x11);
        let validator_token = Address::repeat_byte(0x22);
        let slot = U256::from(12345);

        inner
            .slot_to_pool
            .insert(slot, (user_token, validator_token));

        assert_eq!(
            inner.slot_to_pool.get(&slot),
            Some(&(user_token, validator_token))
        );
    }

    #[test]
    fn test_validator_preferences_mapping() {
        let mut inner = AmmLiquidityCacheInner::default();

        let validator = Address::repeat_byte(0x33);
        let fee_token = Address::repeat_byte(0x44);

        inner.validator_preferences.insert(validator, fee_token);

        assert_eq!(
            inner.validator_preferences.get(&validator),
            Some(&fee_token)
        );
    }

    #[test]
    fn test_slot_to_validator_mapping() {
        let mut inner = AmmLiquidityCacheInner::default();

        let validator = Address::repeat_byte(0x33);
        let slot = U256::from(67890);

        inner.slot_to_validator.insert(slot, validator);

        assert_eq!(inner.slot_to_validator.get(&slot), Some(&validator));
    }

    #[test]
    fn test_clear_resets_all_state() {
        let user_token = Address::random();
        let validator_token = Address::random();
        let validator = Address::random();

        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                pool_cache: {
                    let mut m = HashMap::default();
                    m.insert((user_token, validator_token), U256::from(1000));
                    m
                },
                quote_token_cache: {
                    let mut m = AddressMap::default();
                    m.insert(user_token, validator_token);
                    m
                },
                slot_to_pool: {
                    let mut m = U256Map::default();
                    m.insert(U256::ONE, (user_token, validator_token));
                    m
                },
                last_seen_tokens: VecDeque::from(vec![validator_token]),
                unique_tokens: vec![validator_token],
                last_seen_validators: VecDeque::from(vec![validator]),
                unique_validators: vec![validator],
                validator_preferences: {
                    let mut m = AddressMap::default();
                    m.insert(validator, validator_token);
                    m
                },
                slot_to_validator: {
                    let mut m = U256Map::default();
                    m.insert(U256::from(2), validator);
                    m
                },
                ..Default::default()
            })),
        };

        cache.clear();

        let inner = cache.inner.read();
        assert!(
            inner.pool_cache.is_empty(),
            "pools should be empty after clear"
        );
        assert!(
            inner.quote_token_cache.is_empty(),
            "quote_tokens should be empty after clear"
        );
        assert!(
            inner.slot_to_pool.is_empty(),
            "slot_to_pool should be empty after clear"
        );
        assert!(
            inner.last_seen_tokens.is_empty(),
            "last_seen_tokens should be empty after clear"
        );
        assert!(
            inner.unique_tokens.is_empty(),
            "unique_tokens should be empty after clear"
        );
        assert!(
            inner.last_seen_validators.is_empty(),
            "last_seen_validators should be empty after clear"
        );
        assert!(
            inner.unique_validators.is_empty(),
            "unique_validators should be empty after clear"
        );
        assert!(
            inner.validator_preferences.is_empty(),
            "validator_preferences should be empty after clear"
        );
        assert!(
            inner.slot_to_validator.is_empty(),
            "slot_to_validator should be empty after clear"
        );
    }

    #[test]
    fn test_repopulate_clears_stale_data_and_rebuilds_from_canonical_chain() {
        let stale_validator = Address::random();
        let stale_token = Address::random();
        let stale_user_token = Address::random();

        let cache = AmmLiquidityCache {
            inner: Arc::new(RwLock::new(AmmLiquidityCacheInner {
                pool_cache: {
                    let mut m = HashMap::default();
                    m.insert((stale_user_token, stale_token), U256::from(9999));
                    m
                },
                slot_to_pool: {
                    let mut m = U256Map::default();
                    m.insert(U256::from(42), (stale_user_token, stale_token));
                    m
                },
                last_seen_tokens: VecDeque::from(vec![stale_token]),
                unique_tokens: vec![stale_token],
                last_seen_validators: VecDeque::from(vec![stale_validator]),
                unique_validators: vec![stale_validator],
                validator_preferences: {
                    let mut m = AddressMap::default();
                    m.insert(stale_validator, stale_token);
                    m
                },
                slot_to_validator: {
                    let mut m = U256Map::default();
                    m.insert(U256::from(99), stale_validator);
                    m
                },
                ..Default::default()
            })),
        };

        {
            let inner = cache.inner.read();
            assert!(inner.unique_validators.contains(&stale_validator));
            assert!(inner.unique_tokens.contains(&stale_token));
            assert_eq!(
                inner.pool_cache.get(&(stale_user_token, stale_token)),
                Some(&U256::from(9999))
            );
        }

        let new_validator = Address::random();
        let provider = create_mock_provider();
        for i in 0..3u64 {
            let header = TempoHeader {
                inner: Header {
                    number: i,
                    beneficiary: new_validator,
                    ..Default::default()
                },
                ..Default::default()
            };
            provider.add_header(alloy_primitives::B256::random(), header);
        }

        cache
            .repopulate(&provider)
            .expect("repopulate should succeed");

        let inner = cache.inner.read();

        assert!(
            !inner.unique_validators.contains(&stale_validator),
            "stale validator should be gone after repopulate"
        );
        assert!(
            !inner.unique_tokens.contains(&stale_token),
            "stale token should be gone after repopulate"
        );
        assert!(
            !inner
                .pool_cache
                .contains_key(&(stale_user_token, stale_token)),
            "stale liquidity entry should be gone after repopulate"
        );
        assert!(
            inner.slot_to_pool.is_empty(),
            "stale slot_to_pool should be gone after repopulate"
        );

        assert!(
            inner.unique_validators.contains(&new_validator),
            "new canonical validator should be present after repopulate"
        );
        assert_eq!(
            inner.last_seen_validators.len(),
            3,
            "should have 3 validators from new canonical headers"
        );
    }

    #[test_case(vec![ACTIVE], ACTIVE => true)]
    #[test_case(vec![ACTIVE], INACTIVE => false)]
    #[test_case(vec![], ACTIVE => false)]
    fn test_is_active_validator(unique_validators: Vec<Address>, query: Address) -> bool {
        AmmLiquidityCache::with_unique_validators(unique_validators).is_active_validator(&query)
    }

    #[test]
    fn test_track_tokens() {
        let token_a = Address::repeat_byte(0xaa);
        let token_b = Address::repeat_byte(0xbb);

        // Empty slice is a no-op
        let cache = AmmLiquidityCache::with_unique_tokens(vec![]);
        assert!(!cache.track_tokens(&[]));
        assert!(cache.inner.read().unique_tokens.is_empty());

        // New token is inserted
        let cache = AmmLiquidityCache::with_unique_tokens(vec![token_a]);
        assert!(cache.track_tokens(&[token_b]));
        assert_eq!(cache.inner.read().unique_tokens, vec![token_a, token_b]);

        // Already-tracked token returns false
        let cache = AmmLiquidityCache::with_unique_tokens(vec![token_a]);
        assert!(!cache.track_tokens(&[token_a]));
        assert_eq!(cache.inner.read().unique_tokens.len(), 1);

        // Duplicate input is deduplicated
        let cache = AmmLiquidityCache::with_unique_tokens(vec![token_a]);
        assert!(cache.track_tokens(&[token_b, token_b]));
        assert_eq!(cache.inner.read().unique_tokens.len(), 2);
    }
}

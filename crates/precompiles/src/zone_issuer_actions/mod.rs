//! Zone ledger of TIP-1126 issuer actions: the payouts that holders have not claimed yet and the
//! assets that their issuers cancelled.
//!
//! The ABI is served by `zone-precompiles`. The state lives here because TIP-20 settles a holder
//! before every balance change.

pub use tempo_contracts::zones::ZONE_ISSUER_ACTIONS_ADDRESS;

use crate::{
    error::{Result, TempoPrecompileError},
    storage::{ContractStorage, Handler, Mapping, StorageCtx},
    tip20::{Recipient, TIP20Error, TIP20Token, rewards::ACC_PRECISION},
    tip403_registry::{AuthRole, TIP403Registry},
};
use alloy::{
    primitives::{Address, U256},
    sol_types::SolError,
};
use tempo_contracts::zones::{Distribution, IZoneIssuerActions, ZoneIssuerActionsEvent};
use tempo_precompiles_macros::{Storable, contract};

/// Zone predeploy that keeps every payout an asset's holders are owed.
///
/// A distribution adds its rate to a running total for the pair of asset and payout token, and mints
/// the whole payout to this contract. A holder is settled against that total before its balance
/// changes, so what it earned always follows from the balance it had when the distribution was
/// applied.
#[contract(addr = ZONE_ISSUER_ACTIONS_ADDRESS)]
pub struct ZoneIssuerActions {
    /// By asset.
    assets: Mapping<Address, AssetState>,
    /// By asset, then by the position of the payout token in the order of first use.
    payouts: Mapping<Address, Mapping<u8, Payout>>,
    /// By asset, holder and position of the payout token.
    positions: Mapping<Address, Mapping<Address, Mapping<u8, Position>>>,
    /// By cancelled asset: what unclaimed payouts in that asset turned into.
    conversions: Mapping<Address, Conversion>,
}

/// What the ledger knows about one asset.
#[derive(Debug, Clone, Default, Storable)]
pub struct AssetState {
    /// Permanent. The raw balances of a cancelled asset stay in the token: they are what its holders
    /// are still paid for.
    pub cancelled: bool,
    /// Number of distinct payout tokens so far. The portal allows four, and a fifth one when it
    /// cancels the asset.
    pub payout_count: u8,
}

/// Everything an asset paid out in one token.
#[derive(Debug, Clone, Default, Storable)]
pub struct Payout {
    pub token: Address,
    /// Sum of all rates, in base units of `token` for each base unit of the asset, scaled by 1e18.
    pub index: U256,
}

/// What a holder of an asset earned in one payout token.
#[derive(Debug, Clone, Default, Storable)]
pub struct Position {
    /// `Payout::index` up to which `claimable` is complete.
    pub settled: U256,
    pub claimable: U256,
}

/// What one base unit of a cancelled asset is worth.
#[derive(Debug, Clone, Default, Storable)]
pub struct Conversion {
    /// Zero if the issuer cancelled the asset without a payout.
    pub payout_token: Address,
    /// In base units of `payout_token`, scaled by 1e18.
    pub rate: U256,
}

/// What a distribution changed in the zone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppliedDistribution {
    /// The rate that was paid. Lower than what the issuer asked for if the funding did not cover it.
    pub rate: U256,
    /// Units of the asset that were entitled to the payout.
    pub supply_at_record: U256,
    /// Funding that stays in the zone, minted to the ledger. The rest goes back to the issuer.
    pub kept: U256,
    /// Units of a cancelled asset that the zone took out of circulation for the issuer.
    pub returned: U256,
}

impl ZoneIssuerActions {
    /// Whether a distribution cancelled `asset` in this zone.
    pub fn is_asset_cancelled(&self, asset: Address) -> Result<bool> {
        Ok(self.assets[asset].read()?.cancelled)
    }

    /// Returns the tokens a claim for `asset` pays now, oldest first and without repetition.
    pub fn payout_tokens(&self, asset: Address) -> Result<Vec<Address>> {
        let mut tokens = Vec::new();
        for i in 0..self.assets[asset].read()?.payout_count {
            let token = self.payouts[asset][i].token.read()?;
            if let Some((token, _)) = self.convert(token, U256::ZERO)?
                && !tokens.contains(&token)
            {
                tokens.push(token);
            }
        }
        Ok(tokens)
    }

    /// Returns what a claim for `asset` would pay `account` in `payout_token` now, whether or not
    /// `account` may receive that token.
    pub fn pending_distribution(
        &self,
        asset: Address,
        payout_token: Address,
        account: Address,
    ) -> Result<U256> {
        let payout_count = self.assets[asset].read()?.payout_count;
        if payout_count == 0 {
            return Ok(U256::ZERO);
        }

        let balance = TIP20Token::from_address_unchecked(asset).get_balance(account)?;
        let mut pending = U256::ZERO;
        for i in 0..payout_count {
            let payout = self.payouts[asset][i].read()?;
            let position = self.positions[asset][account][i].read()?;
            let claimable =
                position
                    .claimable
                    .saturating_add(earned(balance, position.settled, payout.index));
            if let Some((token, amount)) = self.convert(payout.token, claimable)?
                && token == payout_token
            {
                pending = pending.saturating_add(amount);
            }
        }
        Ok(pending)
    }

    /// Follows cancelled tokens to the one that is still alive, and returns it with what `amount`
    /// base units of `token` are worth in it, rounded down at each step. Returns `None` if an issuer
    /// on the way cancelled its token without a payout.
    ///
    /// Always ends: a token is alive when another one is converted into it.
    pub fn convert(&self, mut token: Address, mut amount: U256) -> Result<Option<(Address, U256)>> {
        while self.is_asset_cancelled(token)? {
            let Conversion { payout_token, rate } = self.conversions[token].read()?;
            if payout_token.is_zero() {
                return Ok(None);
            }
            token = payout_token;
            amount = amount.saturating_mul(rate) / ACC_PRECISION;
        }
        Ok(Some((token, amount)))
    }

    /// Applies a distribution from the portal's deposit queue to everybody who holds the asset now.
    ///
    /// Mints what the holders earn to this contract, where they claim it. If the issuer cancels the
    /// asset, its supply drops to zero and no balance can change any more. The caller sends the unused
    /// funding and the supply of a cancelled asset back to Tempo.
    ///
    /// # Errors
    /// Every error leaves the zone as it was.
    /// - `InvalidToken`, `Uninitialized` — the zone does not have the asset or the payout token
    /// - `AssetCancelled` — the asset or the payout token is cancelled, or the asset would be
    ///   converted into itself
    /// - `SupplyCapExceeded` — the payout does not fit under the payout token's supply cap
    pub fn apply_distribution(
        &mut self,
        distribution: &Distribution,
    ) -> Result<AppliedDistribution> {
        let &Distribution {
            asset,
            payoutToken: payout_token,
            mut rate,
            funding,
            cancelAsset: cancel,
            ..
        } = distribution;
        let guard = self.storage.checkpoint();

        let mut token = self.live_token(asset)?;
        if !rate.is_zero() {
            self.live_token(payout_token)?;
            if cancel && payout_token == asset {
                return Err(asset_cancelled());
            }
        }

        // The ledger's own units belong to holders who have not claimed them. They earn nothing, but
        // a cancellation converts them like all others.
        let supply = token.total_supply()?;
        let base = if cancel {
            supply
        } else {
            supply.saturating_sub(token.get_balance(self.address)?)
        };

        // Rounded up, so that what the holders earn, each rounded down, never exceeds it.
        let payout_at = |rate: U256| rate.saturating_mul(base).div_ceil(ACC_PRECISION);
        let mut kept = payout_at(rate);
        if kept > funding {
            // The portal funds the rate for all it holds of the asset, and the zone has no more. This
            // only keeps the zone solvent if that is ever broken.
            rate = funding.saturating_mul(ACC_PRECISION) / base;
            kept = payout_at(rate);
        }

        let mut state = self.assets[asset].read()?;
        if !kept.is_zero() {
            let mut position = 0;
            while position < state.payout_count
                && self.payouts[asset][position].token.read()? != payout_token
            {
                position += 1;
            }
            let payout = &mut self.payouts[asset][position];
            if position == state.payout_count {
                payout.token.write(payout_token)?;
                state.payout_count += 1;
            }
            let index = payout.index.read()?;
            payout.index.write(index.saturating_add(rate))?;

            let mut payout_token = TIP20Token::from_address_unchecked(payout_token);
            let payout_supply = payout_token.total_supply()?;
            // Cannot overflow, which would stop the zone: `kept` is a quotient by 1e18.
            payout_token._mint(&Recipient::direct(self.address), payout_supply, kept)?;
        }

        let mut returned = U256::ZERO;
        if cancel {
            state.cancelled = true;
            if !rate.is_zero() {
                self.conversions[asset].write(Conversion { payout_token, rate })?;
            }
            token.set_total_supply(U256::ZERO)?;
            returned = supply;
        }
        self.assets[asset].write(state)?;

        guard.commit();
        Ok(AppliedDistribution {
            rate,
            supply_at_record: base,
            kept,
            returned,
        })
    }

    /// Pays `account` everything it is owed for holding `asset`.
    ///
    /// `forced` is a claim that the issuer of `asset` makes for `account`. It may pay an account that
    /// cannot receive the payout token, as long as the account cannot send it either: only the payout
    /// token's own issuer can then move the tokens.
    ///
    /// A payout that fails stays claimable and does not stop the others. A claim with nothing to pay
    /// succeeds.
    ///
    /// # Errors
    /// - the first reason a payout failed for, if none was paid. `PolicyForbids` if `account` may not
    ///   receive the payout token
    pub fn claim(&mut self, account: Address, asset: Address, forced: bool) -> Result<()> {
        let payout_count = self.assets[asset].read()?.payout_count;
        if payout_count == 0 {
            return Ok(());
        }
        let balance = TIP20Token::from_address_unchecked(asset).get_balance(account)?;
        self.settle(asset, account, balance, payout_count)?;

        let mut paid = false;
        let mut failure = None;
        for position in 0..payout_count {
            match self.pay(account, asset, position, forced) {
                Ok(any) => paid |= any,
                Err(err) if err.is_system_error() => return Err(err),
                Err(err) => failure = failure.or(Some(err)),
            }
        }
        match failure {
            Some(err) if !paid => Err(err),
            _ => Ok(()),
        }
    }

    /// Pays what `account` has claimable in one position and returns whether that was more than zero.
    /// Every error leaves it claimable.
    fn pay(
        &mut self,
        account: Address,
        asset: Address,
        position: u8,
        forced: bool,
    ) -> Result<bool> {
        let claimable = self.positions[asset][account][position].claimable.read()?;
        if claimable.is_zero() {
            return Ok(false);
        }

        let guard = self.storage.checkpoint();
        self.positions[asset][account][position]
            .claimable
            .delete()?;
        let payout_token = self.payouts[asset][position].token.read()?;
        let payout = self
            .convert(payout_token, claimable)?
            .filter(|(_, amount)| !amount.is_zero());
        if let Some((payout_token, amount)) = payout {
            let mut token = TIP20Token::from_address_unchecked(payout_token);
            let policy_id = token.transfer_policy_id()?;
            let registry = TIP403Registry::new();
            if !(registry.is_authorized_as(policy_id, account, AuthRole::recipient())?
                || forced && !registry.is_authorized_as(policy_id, account, AuthRole::sender())?)
            {
                return Err(TIP20Error::policy_forbids().into());
            }

            token._transfer(self.address, &Recipient::direct(account), amount)?;
            self.emit_event(ZoneIssuerActionsEvent::distribution_claimed(
                account,
                asset,
                payout_token,
                amount,
            ))?;
        }
        guard.commit();
        Ok(payout.is_some())
    }

    /// Returns the number of payout tokens to settle for a holder of `asset`.
    ///
    /// # Errors
    /// - `AssetCancelled` — balances of `asset` can no longer change
    pub(crate) fn active_payout_count(&self, asset: Address) -> Result<u8> {
        let state = self.assets[asset].read()?;
        if state.cancelled {
            return Err(asset_cancelled());
        }
        Ok(state.payout_count)
    }

    /// Adds what `holder` earned on `balance` units of `asset` since it was last settled.
    ///
    /// `balance` must be what the holder had since then. The new position is written for a balance of
    /// zero too, or the holder would be paid for earlier distributions once it buys.
    ///
    /// Runs with TIP-1060 storage credits off: a transfer must not cost more by a multiple because a
    /// distribution arrived after its gas was estimated.
    pub(crate) fn settle(
        &mut self,
        asset: Address,
        holder: Address,
        balance: U256,
        payout_count: u8,
    ) -> Result<()> {
        StorageCtx.without_tip1060_storage_credits(|| {
            for i in 0..payout_count {
                let index = self.payouts[asset][i].index.read()?;
                let position = &mut self.positions[asset][holder][i];
                let settled = position.settled.read()?;
                if settled == index {
                    continue;
                }

                let earned = earned(balance, settled, index);
                if !earned.is_zero() {
                    let claimable = position.claimable.read()?;
                    position.claimable.write(claimable.saturating_add(earned))?;
                }
                position.settled.write(index)?;
            }
            Ok(())
        })
    }

    /// Returns the token at `address`.
    ///
    /// # Errors
    /// - `InvalidToken`, `Uninitialized` — the zone has no such token
    /// - `AssetCancelled` — a distribution cancelled it
    fn live_token(&self, address: Address) -> Result<TIP20Token> {
        let token = TIP20Token::from_address(address)?;
        if !token.is_initialized()? {
            return Err(TIP20Error::uninitialized().into());
        }
        if self.is_asset_cancelled(address)? {
            return Err(asset_cancelled());
        }
        Ok(token)
    }
}

/// Returns what `balance` units of an asset earned while the payout index rose from `settled` to
/// `index`.
///
/// Cannot saturate for distributions the zone applied: it kept at least that much for this balance,
/// and all of it fits into the payout token's supply. An error here would stop the zone.
fn earned(balance: U256, settled: U256, index: U256) -> U256 {
    balance.saturating_mul(index.saturating_sub(settled)) / ACC_PRECISION
}

/// An ordinary revert, so that the zone can still turn a credit of the asset into a refund.
fn asset_cancelled() -> TempoPrecompileError {
    TempoPrecompileError::RawRevert(IZoneIssuerActions::AssetCancelled {}.abi_encode().into())
}

#[cfg(test)]
mod tests;

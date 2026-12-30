//! TIP-1126 behaviour of a token that only exists in zones.

use crate::{
    error::Result,
    tip20::{Recipient, TIP20Error, TIP20Event, TIP20Token},
    zone_issuer_actions::{ZONE_ISSUER_ACTIONS_ADDRESS, ZoneIssuerActions},
};
use alloy::primitives::{Address, U256};
use tempo_primitives::TempoEvmKind;

impl TIP20Token {
    /// Books what `account` earned on its balance before that balance changes, and refuses the
    /// change if the token's issuer cancelled it in this zone.
    ///
    /// Every balance change goes through here. Does nothing on Tempo and before T17, where it must
    /// not touch storage or charge gas. The ledger's own balance is what it owes to holders and earns
    /// nothing.
    ///
    /// # Errors
    /// - `AssetCancelled` — a distribution cancelled the token in this zone
    pub(super) fn settle_zone_distributions(&mut self, account: Address) -> Result<()> {
        if self.storage.kind() != TempoEvmKind::Zone || !self.storage.spec().is_t17() {
            return Ok(());
        }

        let mut ledger = ZoneIssuerActions::new();
        let payout_count = ledger.active_payout_count(self.address)?;
        if payout_count > 0 && account != ZONE_ISSUER_ACTIONS_ADDRESS {
            let balance = self.get_balance(account)?;
            ledger.settle(self.address, account, balance, payout_count)?;
        }
        Ok(())
    }

    /// Burns up to `amount` of the tokens of `account`, whose issuer withdraws them to Tempo, and
    /// returns how many that were.
    ///
    /// Only for system code that processes the portal's deposit queue. Asks for no approval: neither
    /// a pause nor the token's policy protects the account from its issuer. Burns nothing of a
    /// cancelled token, whose supply already went back to Tempo.
    ///
    /// Every error leaves the token as it was.
    pub fn zone_forced_burn(&mut self, account: Address, amount: U256) -> Result<U256> {
        let amount = amount.min(self.get_balance(account)?);
        if amount.is_zero() || ZoneIssuerActions::new().is_asset_cancelled(self.address)? {
            return Ok(U256::ZERO);
        }

        let guard = self.storage.checkpoint();
        self._transfer(account, &Recipient::direct(Address::ZERO), amount)?;
        let total_supply = self.total_supply()?;
        self.set_total_supply(total_supply.checked_sub(amount).ok_or_else(|| {
            TIP20Error::insufficient_balance(total_supply, amount, self.address)
        })?)?;
        self.emit_event(TIP20Event::burn(account, amount))?;
        guard.commit();
        Ok(amount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        storage::{ContractStorage, Handler, StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{TIP20Setup, TIP403Setup},
        tip20::{ITIP20, PAUSE_ROLE, rewards::ACC_PRECISION},
        zone_issuer_actions::{AssetState, Payout, Position},
    };
    use alloy::sol_types::SolError;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::zones::IZoneIssuerActions;
    use test_case::test_case;

    /// Counts the storage reads and writes of one credit and one debit.
    fn balance_change_cost(kind: TempoEvmKind, spec: TempoHardfork) -> eyre::Result<(u64, u64)> {
        let (admin, holder) = (Address::random(), Address::random());
        let mut storage = HashMapStorageProvider::new_with_spec(1, spec).with_kind(kind);
        let token = StorageCtx::enter(&mut storage, || {
            TIP20Setup::create("Test", "TST", admin)
                .apply()
                .map(|token| token.address())
        })?;
        storage.reset_counters();
        StorageCtx::enter(&mut storage, || -> Result<()> {
            let mut token = TIP20Token::from_address_unchecked(token);
            token.increment_balance(holder, U256::from(2))?;
            token.decrement_balance(holder, U256::ONE)
        })?;
        Ok((storage.counter_sload(), storage.counter_sstore()))
    }

    #[test]
    fn balance_changes_read_the_ledger_only_in_zones_from_t17() -> eyre::Result<()> {
        let before = balance_change_cost(TempoEvmKind::L1, TempoHardfork::T16)?;
        for (kind, spec) in [
            (TempoEvmKind::Zone, TempoHardfork::T16),
            (TempoEvmKind::L1, TempoHardfork::T17),
        ] {
            assert_eq!(
                balance_change_cost(kind, spec)?,
                before,
                "{kind:?} {spec:?}"
            );
        }

        let (reads, writes) = balance_change_cost(TempoEvmKind::Zone, TempoHardfork::T17)?;
        assert_eq!((reads, writes), (before.0 + 2, before.1));
        Ok(())
    }

    #[test_case(true; "credit")]
    #[test_case(false; "debit")]
    fn balance_change_settles_the_previous_balance(credit: bool) -> eyre::Result<()> {
        let (admin, holder, payout_token) =
            (Address::random(), Address::random(), Address::random());
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17)
            .with_kind(TempoEvmKind::Zone);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_mint(holder, U256::from(10))
                .apply()?;
            let asset = token.address();
            let mut ledger = ZoneIssuerActions::new();
            ledger.assets[asset].write(AssetState {
                cancelled: false,
                payout_count: 1,
            })?;
            ledger.payouts[asset][0].write(Payout {
                token: payout_token,
                index: ACC_PRECISION * U256::from(3),
            })?;

            // Both settle 10 units at a rate of 3. The second change finds nothing new.
            for _ in 0..2 {
                if credit {
                    token.increment_balance(holder, U256::from(5))?;
                } else {
                    token.decrement_balance(holder, U256::from(5))?;
                }
            }
            let position = ledger.positions[asset][holder][0].read()?;
            assert_eq!(
                (position.settled, position.claimable),
                (ACC_PRECISION * U256::from(3), U256::from(30))
            );

            // A new holder earns nothing for what was paid out before.
            let buyer = Address::random();
            token.increment_balance(buyer, U256::from(5))?;
            let position = ledger.positions[asset][buyer][0].read()?;
            assert_eq!(
                (position.settled, position.claimable),
                (ACC_PRECISION * U256::from(3), U256::ZERO)
            );

            // The ledger's own balance is not a holding.
            token.increment_balance(ZONE_ISSUER_ACTIONS_ADDRESS, U256::from(5))?;
            let Position { settled, claimable } =
                ledger.positions[asset][ZONE_ISSUER_ACTIONS_ADDRESS][0].read()?;
            assert_eq!((settled, claimable), (U256::ZERO, U256::ZERO));
            Ok(())
        })
    }

    #[test_case(TempoEvmKind::Zone, TempoHardfork::T17 => Ok(()))]
    #[test_case(TempoEvmKind::Zone, TempoHardfork::T16 => Err(TIP20Error::contract_paused().into()))]
    #[test_case(TempoEvmKind::L1, TempoHardfork::T17 => Err(TIP20Error::contract_paused().into()))]
    fn a_pause_stops_mints_except_zone_credits(
        kind: TempoEvmKind,
        spec: TempoHardfork,
    ) -> Result<()> {
        let (admin, holder) = (Address::random(), Address::random());
        let mut storage = HashMapStorageProvider::new_with_spec(1, spec).with_kind(kind);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_issuer(admin)
                .with_role(admin, PAUSE_ROLE)
                .apply()?;
            token.pause(admin, ITIP20::pauseCall {})?;
            let amount = U256::ONE;
            token.mint(admin, ITIP20::mintCall { to: holder, amount })?;
            assert_eq!(token.get_balance(holder)?, amount);
            // What arrived stays where it is until the issuer lifts the pause.
            assert_eq!(
                token.transfer(holder, ITIP20::transferCall { to: admin, amount }),
                Err(TIP20Error::contract_paused().into())
            );
            Ok(())
        })
    }

    #[test_case(7, 7; "part of the balance")]
    #[test_case(100, 10; "more than the balance")]
    #[test_case(0, 0; "nothing")]
    fn an_issuer_takes_tokens_without_approval(requested: u64, burned: u64) -> eyre::Result<()> {
        let (admin, holder) = (Address::random(), Address::random());
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17)
            .with_kind(TempoEvmKind::Zone);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_mint(holder, U256::from(10))
                .with_mint(admin, U256::from(5))
                .with_role(admin, PAUSE_ROLE)
                .with_transfer_policy(TIP403Setup::blacklist(admin).with_members([holder]))
                .apply()?;
            token.pause(admin, ITIP20::pauseCall {})?;
            token.clear_emitted_events();
            let asset = token.address();
            let mut ledger = ZoneIssuerActions::new();
            ledger.assets[asset].payout_count.write(1)?;
            ledger.payouts[asset][0].index.write(ACC_PRECISION)?;

            let (requested, burned) = (U256::from(requested), U256::from(burned));
            assert_eq!(token.zone_forced_burn(holder, requested)?, burned);

            assert_eq!(token.get_balance(holder)?, U256::from(10) - burned);
            assert_eq!(token.total_supply()?, U256::from(15) - burned);
            if burned.is_zero() {
                token.assert_emitted_events(Vec::<TIP20Event>::new());
            } else {
                token.assert_emitted_events(vec![
                    TIP20Event::transfer(holder, Address::ZERO, burned),
                    TIP20Event::burn(holder, burned),
                ]);
                // The holder keeps what it earned before.
                let position = ledger.positions[asset][holder][0].read()?;
                assert_eq!(position.claimable, U256::from(10));
            }
            Ok(())
        })
    }

    #[test]
    fn balances_of_a_cancelled_asset_cannot_change() -> eyre::Result<()> {
        let (admin, holder) = (Address::random(), Address::random());
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17)
            .with_kind(TempoEvmKind::Zone);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("Test", "TST", admin)
                .with_mint(holder, U256::from(10))
                .apply()?;
            ZoneIssuerActions::new().assets[token.address()].write(AssetState {
                cancelled: true,
                payout_count: 0,
            })?;

            // Anybody can name the ledger as the recipient of a refund.
            for result in [
                token.increment_balance(holder, U256::ONE),
                token.decrement_balance(holder, U256::ZERO),
                token.increment_balance(ZONE_ISSUER_ACTIONS_ADDRESS, U256::ONE),
            ] {
                let error = result.unwrap_err();
                assert_eq!(
                    error,
                    crate::error::TempoPrecompileError::RawRevert(
                        IZoneIssuerActions::AssetCancelled {}.abi_encode().into()
                    )
                );
                assert!(!error.is_system_error(), "a credit must stay refundable");
            }
            // The issuer already got the supply back.
            assert_eq!(token.zone_forced_burn(holder, U256::ONE)?, U256::ZERO);
            Ok(())
        })
    }
}

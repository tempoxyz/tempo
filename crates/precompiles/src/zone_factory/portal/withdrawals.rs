//! Withdrawal processing, callback delivery, bounce-backs and refunds.

use super::{
    CALLBACK_DEPOSIT_AVAILABLE, PortalQueuedWithdrawal, PortalWithdrawalLimit,
    WITHDRAWAL_NOT_ENTERED, WITHDRAWAL_PROCESSING, ZonePortalStorage,
};
use crate::{
    error::{Result, TempoPrecompileError},
    storage::{Handler, Slot},
};
use alloy::{
    primitives::{Address, B256, U256},
    sol,
    sol_types::{SolError, SolValue},
};
use tempo_contracts::{
    precompiles::{
        ADDRESS_REGISTRY_ADDRESS, IAddressRegistry, ITIP20, ITIP403Registry,
        TIP403_REGISTRY_ADDRESS, ZonePortalCapability, ZonePortalError, ZonePortalEvent,
        ZonePortalRole,
    },
    zones::{MAX_WITHDRAWAL_GAS_LIMIT, Withdrawal, ZoneMessenger, ZonePortal},
};
use tempo_primitives::TempoAddressExt;

sol! {
    /// `WithdrawalQueueLib.InvalidWithdrawalProof`.
    error InvalidWithdrawalProof();
}

impl ZonePortalStorage {
    /// Solidity `claimRefund`.
    pub fn claim_refund(
        &mut self,
        sender: Address,
        call: ZonePortal::claimRefundCall,
    ) -> Result<u128> {
        self.when_not_paused()?;
        self.require_allowed(sender)?;
        let token = call.token;
        let queue = &self.queued_withdrawals[token];
        let mut amount = 0;
        if queue.head.read()? == queue.tail.read()? {
            let owed = self.refunds[token][sender].read()?;
            amount = owed;
            let limit = self.withdrawal_limits[token].read()?;
            if limit.max_amount != 0 {
                let available = self.refilled_capacity(limit)?;
                amount = owed.min(available);
                self.set_available(token, available - amount)?;
            }
            self.refunds[token][sender].write(owed - amount)?;
        }
        if amount != 0 && !self.try_transfer(token, sender, amount, B256::ZERO)? {
            return Err(ZonePortalError::callback_rejected().into());
        }
        self.emit(ZonePortalEvent::refund_claimed(sender, call.token, amount))?;
        Ok(amount)
    }

    /// Solidity `deliverWithdrawal`.
    pub fn deliver_withdrawal(
        &mut self,
        sender: Address,
        call: ZonePortal::deliverWithdrawalCall,
    ) -> Result<()> {
        if sender != self.address {
            return Err(ZonePortalError::not_self().into());
        }
        let ZonePortal::deliverWithdrawalCall {
            token,
            target,
            amount,
            senderTag: sender_tag,
            senderOrg: sender_org,
            gasLimit: gas_limit,
            data,
        } = call;

        if self.is_gateway_enforced.read()?
            && !self.has_role_of(target, ZonePortalRole::CallbackGateway)?
        {
            return Err(ZonePortalError::invalid_callback_target().into());
        }
        let messenger = self.messenger.read()?;
        let transfer = ITIP20::transferCall {
            to: messenger,
            amount: U256::from(amount),
        };
        if !self.external_call(token, &transfer)? {
            return Err(ZonePortalError::transfer_failed().into());
        }

        let deposit_queue_hash_before = self.current_deposit_queue_hash.read()?;

        self.withdrawal_reentrancy_status
            .write(CALLBACK_DEPOSIT_AVAILABLE)?;

        let relay = ZoneMessenger::relayMessageCall {
            zoneId: self.zone_id.read()?,
            token,
            senderTag: sender_tag,
            target,
            amount,
            gasLimit: gas_limit,
            data,
        };
        // ZonePortal.sol declares a single transient variable, _callbackSenderOrg.
        let mut callback_org = Slot::<u64>::new(U256::ZERO, self.address);
        callback_org.t_write(sender_org)?;
        self.external_call(messenger, &relay)?;
        callback_org.t_delete()?;

        self.withdrawal_reentrancy_status
            .write(WITHDRAWAL_PROCESSING)?;

        if self.is_access_enforced.read()?
            && self.current_deposit_queue_hash.read()? == deposit_queue_hash_before
        {
            return Err(ZonePortalError::callback_did_not_return_to_zone().into());
        }
        Ok(())
    }

    /// Solidity `processWithdrawals`.
    pub fn process_withdrawals(
        &mut self,
        sender: Address,
        call: ZonePortal::processWithdrawalsCall,
    ) -> Result<()> {
        self.only_sequencer(sender)?;
        self.enter_withdrawal()?;
        let ZonePortal::processWithdrawalsCall {
            withdrawals,
            remainingQueue: remaining_queue,
        } = call;

        // Each entry is the withdrawal's queue link hash and the queue suffix after it.
        let mut links = vec![(B256::ZERO, B256::ZERO); withdrawals.len()];
        let mut next_queue = remaining_queue;
        for (withdrawal, link) in withdrawals.iter().zip(&mut links).rev() {
            // Org zero keeps the pre-T15 queue commitment.
            let encoded = if withdrawal.senderOrg == 0 {
                (withdrawal.to_legacy(), next_queue).abi_encode_params()
            } else {
                (withdrawal.clone(), next_queue).abi_encode_params()
            };
            *link = (self.storage.keccak256(&encoded)?, next_queue);
            next_queue = link.0;
        }

        self.prune_deposit_buckets()?;
        for (withdrawal, (hash, remaining)) in withdrawals.iter().zip(links) {
            self.process_withdrawal(withdrawal, hash, remaining)?;
        }

        self.withdrawal_reentrancy_status
            .write(WITHDRAWAL_NOT_ENTERED)
    }

    /// Solidity `withdrawalQueueHead`.
    pub fn withdrawal_queue_head(
        &self,
        _call: ZonePortal::withdrawalQueueHeadCall,
    ) -> Result<U256> {
        self.withdrawal_queue.head.read()
    }

    /// Solidity `withdrawalQueueSlot`.
    pub fn withdrawal_queue_slot(&self, call: ZonePortal::withdrawalQueueSlotCall) -> Result<B256> {
        self.withdrawal_queue.slots[call.queueIndex].read()
    }

    /// Solidity `withdrawalQueueTail`.
    pub fn withdrawal_queue_tail(
        &self,
        _call: ZonePortal::withdrawalQueueTailCall,
    ) -> Result<U256> {
        self.withdrawal_queue.tail.read()
    }

    fn enter_withdrawal(&mut self) -> Result<()> {
        self.when_not_paused()?;
        if self.withdrawal_reentrancy_status.read()? != WITHDRAWAL_NOT_ENTERED {
            return Err(ZonePortalError::reentrant_withdrawal().into());
        }
        self.withdrawal_reentrancy_status
            .write(WITHDRAWAL_PROCESSING)
    }

    fn refilled_capacity(&self, limit: PortalWithdrawalLimit) -> Result<u128> {
        if limit.max_amount == 0 {
            return Ok(0);
        }
        let elapsed = self
            .storage
            .timestamp()
            .checked_sub(U256::from(limit.updated_at))
            .ok_or_else(TempoPrecompileError::under_overflow)?;
        let rate = limit
            .max_amount
            .checked_div(u128::from(limit.period))
            .ok_or_else(TempoPrecompileError::under_overflow)?;
        let refilled = elapsed
            .checked_mul(U256::from(rate))
            .and_then(|n| n.checked_add(U256::from(limit.available)))
            .ok_or_else(TempoPrecompileError::under_overflow)?;
        Ok(refilled.min(U256::from(limit.max_amount)).to())
    }

    fn set_available(&mut self, token: Address, available: u128) -> Result<()> {
        let limit = &mut self.withdrawal_limits[token];
        limit.available.write(available)?;
        limit
            .updated_at
            .write(self.storage.timestamp().wrapping_to())
    }

    /// TIP-1150: a changed limit preserves the old refilled balance, capped at the new maximum.
    pub(super) fn set_withdrawal_limit(
        &mut self,
        sender: Address,
        call: ZonePortal::setWithdrawalLimitCall,
    ) -> Result<()> {
        self.only_admin(sender)?;
        let ZonePortal::setWithdrawalLimitCall {
            token,
            maxAmount: max,
            period,
        } = call;
        if (max == 0) != (period == 0) || (period != 0 && !max.is_multiple_of(u128::from(period))) {
            return Err(ZonePortalError::invalid_withdrawal_limit().into());
        }
        let old = self.withdrawal_limits[token].read()?;
        if self
            .abdication_effective_at_slot(ZonePortalCapability::PausePortal)
            .read()?
            != 0
            && max != 0
            && (old.max_amount == 0 || max < old.max_amount || period > old.period)
        {
            return Err(ZonePortalError::withdrawal_limit_tightened().into());
        }
        if max == 0 {
            self.withdrawal_limits[token].delete()?;
        } else {
            let available = if old.max_amount == 0 {
                max
            } else {
                self.refilled_capacity(old)?.min(max)
            };
            self.withdrawal_limits[token].write(PortalWithdrawalLimit {
                max_amount: max,
                period,
                available,
                updated_at: self.storage.timestamp().wrapping_to(),
            })?;
        }
        self.emit(ZonePortalEvent::withdrawal_limit_set(token, max, period))
    }

    /// Report capacity as of this block without advancing the refill clock.
    pub(super) fn withdrawal_limit(
        &self,
        call: ZonePortal::withdrawalLimitCall,
    ) -> Result<ZonePortal::withdrawalLimitReturn> {
        let limit = self.withdrawal_limits[call.token].read()?;
        Ok(ZonePortal::withdrawalLimitReturn {
            maxAmount: limit.max_amount,
            period: limit.period,
            available: self.refilled_capacity(limit)?,
        })
    }

    /// Read the per-token FIFO cursors.
    pub(super) fn queued_withdrawals(
        &self,
        call: ZonePortal::queuedWithdrawalsCall,
    ) -> Result<ZonePortal::queuedWithdrawalsReturn> {
        let queue = &self.queued_withdrawals[call.token];
        Ok(ZonePortal::queuedWithdrawalsReturn {
            head: queue.head.read()?,
            tail: queue.tail.read()?,
        })
    }

    /// Unwritten and cleared queue entries read as zero, as in Solidity.
    pub(super) fn queued_withdrawal_at(
        &self,
        call: ZonePortal::queuedWithdrawalAtCall,
    ) -> Result<ZonePortal::QueuedWithdrawal> {
        let e = self.queued_withdrawals[call.token].entries[call.index].read()?;
        Ok(ZonePortal::QueuedWithdrawal {
            to: e.to,
            fallbackNonce: e.fallback_nonce,
            partlyPaid: e.partly_paid,
            senderTag: e.sender_tag,
            remaining: e.remaining,
            memo: e.memo,
        })
    }

    fn process_withdrawal(
        &mut self,
        w: &Withdrawal,
        hash: B256,
        remaining_queue: B256,
    ) -> Result<()> {
        self.dequeue_withdrawal(hash, remaining_queue)?;
        let token = w.token;
        let user = w.fallbackNonce != 0;
        if user && w.gasLimit > MAX_WITHDRAWAL_GAS_LIMIT {
            return self.bounce(token, w.to, w.senderTag, w.amount, w.fallbackNonce);
        }
        let queue = &self.queued_withdrawals[token];
        if queue.head.read()? == queue.tail.read()? {
            let limit = self.withdrawal_limits[token].read()?;
            if limit.max_amount == 0 {
                self.pay_withdrawal(w)?;
                return Ok(());
            }
            let available = self.refilled_capacity(limit)?;
            if w.amount <= available {
                self.set_available(token, available - w.amount)?;
                let unpaid = self.pay_withdrawal(w)?;
                // A callback may have changed the limit; restore against the current cap.
                if unpaid != 0 {
                    let current = self.withdrawal_limits[token].read()?;
                    let restored = (U256::from(current.available) + U256::from(unpaid))
                        .min(U256::from(current.max_amount));
                    self.withdrawal_limits[token]
                        .available
                        .write(restored.to())?;
                }
                return Ok(());
            }
        }
        if user && w.gasLimit != 0 {
            return self.bounce(token, w.to, w.senderTag, w.amount, w.fallbackNonce);
        }
        if (user
            && (w.to.is_zero()
                || w.to.is_tip20()
                || !self.can_receive_plain(w.to)?
                || !self.authorized_recipient(token, w.to)?))
            || !self.can_pay_out(token)?
        {
            self.pay_withdrawal(w)?;
            return Ok(());
        }
        let queue = &mut self.queued_withdrawals[token];
        let index = queue.tail.read()?;
        let tag = if user { w.senderTag } else { B256::ZERO };
        queue.entries[U256::from(index)].write(PortalQueuedWithdrawal {
            to: w.to,
            fallback_nonce: w.fallbackNonce,
            partly_paid: false,
            sender_tag: tag,
            remaining: w.amount,
            memo: if user { w.memo } else { B256::ZERO },
        })?;
        queue.tail.write(
            index
                .checked_add(1)
                .ok_or_else(TempoPrecompileError::under_overflow)?,
        )?;
        self.emit(ZonePortalEvent::withdrawal_queued(
            token,
            U256::from(index),
            w.to,
            w.amount,
            tag,
            w.fallbackNonce,
        ))
    }

    fn pay_withdrawal(&mut self, w: &Withdrawal) -> Result<u128> {
        if w.fallbackNonce == 0 {
            let (refunded, fee) = self.refund_deposit(w.token, w.to, w.amount, w.amount, false)?;
            return Ok(if refunded { 0 } else { w.amount - fee });
        }
        let success = if w.gasLimit == 0 {
            self.deliver_plain(w.token, w.to, w.senderTag, w.amount, w.memo)?
        } else {
            let deliver = ZonePortal::deliverWithdrawalCall {
                token: w.token,
                target: w.to,
                amount: w.amount,
                senderTag: w.senderTag,
                senderOrg: w.senderOrg,
                gasLimit: w.gasLimit,
                data: w.callbackData.clone(),
            };
            if self
                .try_external_call(self.address, &deliver, false)?
                .is_some()
            {
                self.emit(ZonePortalEvent::withdrawal_processed(
                    w.to,
                    w.senderTag,
                    w.token,
                    w.amount,
                    true,
                ))?;
                true
            } else {
                false
            }
        };
        if success {
            return Ok(0);
        }
        self.bounce(w.token, w.to, w.senderTag, w.amount, w.fallbackNonce)?;
        Ok(w.amount)
    }

    fn can_receive_plain(&self, to: Address) -> Result<bool> {
        Ok((!self.is_gateway_enforced.read()?
            || !self.has_role_of(to, ZonePortalRole::CallbackGateway)?)
            && self.is_allowed(to)?)
    }

    fn deliver_plain(
        &mut self,
        token: Address,
        to: Address,
        tag: B256,
        amount: u128,
        memo: B256,
    ) -> Result<bool> {
        if !self.can_receive_plain(to)? || !self.try_transfer(token, to, amount, memo)? {
            return Ok(false);
        }
        self.emit(ZonePortalEvent::withdrawal_processed(
            to, tag, token, amount, true,
        ))?;
        Ok(true)
    }

    fn bounce(
        &mut self,
        token: Address,
        to: Address,
        tag: B256,
        amount: u128,
        nonce: u64,
    ) -> Result<()> {
        self.enqueue_bounce_back(token, amount, nonce)?;
        self.emit(ZonePortalEvent::withdrawal_processed(
            to, tag, token, amount, false,
        ))
    }

    fn can_pay_out(&mut self, token: Address) -> Result<bool> {
        if self.external_static_call(token, &ITIP20::pausedCall {})? {
            return Ok(false);
        }
        let policy_id = self.external_static_call(token, &ITIP20::transferPolicyIdCall {})?;
        Ok(self.try_external_call(
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::isAuthorizedSenderCall {
                policyId: policy_id,
                user: self.address,
            },
            true,
        )? == Some(true))
    }

    /// Permissionless drain. An installment consumes capacity but does not advance the FIFO head.
    pub(super) fn process_queued_withdrawals(
        &mut self,
        call: ZonePortal::processQueuedWithdrawalsCall,
    ) -> Result<U256> {
        self.enter_withdrawal()?;
        let token = call.token;
        let blocked = !self.can_pay_out(token)?;
        self.prune_deposit_buckets()?;
        let queue = &self.queued_withdrawals[token];
        let first = queue.head.read()?;
        let mut head = first;
        let tail = queue.tail.read()?;
        let limit = self.withdrawal_limits[token].read()?;
        let (max, mut available) = if limit.max_amount == 0 {
            (u128::MAX, u128::MAX)
        } else {
            (limit.max_amount, self.refilled_capacity(limit)?)
        };
        while head < tail && U256::from(head - first) < call.maxEntries {
            let index = U256::from(head);
            let e = self.queued_withdrawals[token].entries[index].read()?;
            let (paid, remaining) = if blocked {
                if e.fallback_nonce == 0 {
                    self.park_refund(token, e.to, e.remaining, 0)?;
                } else {
                    self.bounce(token, e.to, e.sender_tag, e.remaining, e.fallback_nonce)?;
                }
                (0, 0)
            } else if e.fallback_nonce != 0
                && (!self.can_receive_plain(e.to)? || !self.authorized_recipient(token, e.to)?)
            {
                self.bounce(token, e.to, e.sender_tag, e.remaining, e.fallback_nonce)?;
                (0, 0)
            } else {
                let pay = e.remaining.min(max);
                if available < pay {
                    break;
                }
                if e.fallback_nonce == 0 {
                    let (refunded, fee) =
                        self.refund_deposit(token, e.to, pay, e.remaining, e.partly_paid)?;
                    if refunded {
                        (pay, e.remaining - pay)
                    } else {
                        (fee, 0)
                    }
                } else if self.deliver_plain(token, e.to, e.sender_tag, pay, e.memo)? {
                    (pay, e.remaining - pay)
                } else {
                    self.bounce(token, e.to, e.sender_tag, e.remaining, e.fallback_nonce)?;
                    (0, 0)
                }
            };
            available -= paid;
            self.emit(ZonePortalEvent::queued_withdrawal_paid(
                token, index, paid, remaining,
            ))?;
            let entry = &mut self.queued_withdrawals[token].entries[index];
            if remaining != 0 {
                entry.remaining.write(remaining)?;
                if e.fallback_nonce == 0 {
                    entry.partly_paid.write(true)?;
                }
                break;
            }
            entry.delete()?;
            head += 1;
        }
        self.queued_withdrawals[token].head.write(head)?;
        if limit.max_amount != 0 {
            self.set_available(token, available)?;
        }
        self.withdrawal_reentrancy_status
            .write(WITHDRAWAL_NOT_ENTERED)?;
        Ok(U256::from(head - first))
    }

    /// `WithdrawalQueueLib.dequeue`: pops the head withdrawal whose link hash is `hash`.
    fn dequeue_withdrawal(&mut self, hash: B256, remaining_queue: B256) -> Result<()> {
        let head = self.withdrawal_queue.head.read()?;

        if hash != self.withdrawal_queue.slots[head].read()? {
            return Err(TempoPrecompileError::RawRevert(
                InvalidWithdrawalProof {}.abi_encode().into(),
            ));
        }

        self.withdrawal_queue.slots[head].write(remaining_queue)?;
        if remaining_queue.is_zero() {
            self.withdrawal_queue.head.write(
                head.checked_add(U256::ONE)
                    .ok_or_else(TempoPrecompileError::under_overflow)?,
            )?;
        }
        Ok(())
    }

    fn park_refund(&mut self, token: Address, to: Address, amount: u128, fee: u128) -> Result<()> {
        let refund = &mut self.refunds[token][to];
        refund.write(
            refund
                .read()?
                .checked_add(amount)
                .ok_or_else(TempoPrecompileError::under_overflow)?,
        )?;
        self.emit(ZonePortalEvent::deposit_bounce_back_pending(
            to, token, amount, fee,
        ))
    }

    fn refund_deposit(
        &mut self,
        token: Address,
        to: Address,
        amount: u128,
        remaining: u128,
        partly_paid: bool,
    ) -> Result<(bool, u128)> {
        let mut fee = if partly_paid {
            0
        } else {
            self.calculate_bounceback_fee(ZonePortal::calculateBouncebackFeeCall {})?
                .min(amount)
        };
        if fee > 0 && !self.try_transfer(token, self.admin.read()?, fee, B256::ZERO)? {
            fee = 0;
        }
        let refunded =
            self.is_allowed(to)? && self.try_transfer(token, to, amount - fee, B256::ZERO)?;
        if refunded {
            self.emit(ZonePortalEvent::deposit_bounce_back(
                to,
                token,
                amount - fee,
                fee,
            ))?;
        } else {
            self.park_refund(token, to, remaining - fee, fee)?;
        }
        Ok((refunded, fee))
    }

    fn authorized_recipient(&mut self, token: Address, to: Address) -> Result<bool> {
        let resolve = IAddressRegistry::resolveRecipientCall { to };
        let Some(effective_recipient) =
            self.try_external_call(ADDRESS_REGISTRY_ADDRESS, &resolve, true)?
        else {
            return Ok(false);
        };

        let Some(policy_id) =
            self.try_external_call(token, &ITIP20::transferPolicyIdCall {}, true)?
        else {
            return Ok(false);
        };
        if self.try_external_call(
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::isAuthorizedRecipientCall {
                policyId: policy_id,
                user: effective_recipient,
            },
            true,
        )? != Some(true)
        {
            return Ok(false);
        }
        let validate = ITIP403Registry::validateReceivePolicyCall {
            token,
            sender: self.address,
            receiver: effective_recipient,
        };
        Ok(self
            .try_external_call(TIP403_REGISTRY_ADDRESS, &validate, true)?
            .is_some_and(|policy| policy.authorized))
    }

    fn try_transfer(
        &mut self,
        token: Address,
        to: Address,
        amount: u128,
        memo: B256,
    ) -> Result<bool> {
        if !self.authorized_recipient(token, to)? {
            return Ok(false);
        }
        let amount = U256::from(amount);
        if !memo.is_zero() {
            return Ok(self
                .try_external_call(
                    token,
                    &ITIP20::transferWithMemoCall { to, amount, memo },
                    false,
                )?
                .is_some());
        }
        Ok(self
            .try_external_call(token, &ITIP20::transferCall { to, amount }, false)?
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PATH_USD_ADDRESS,
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::TIP20Setup,
        zone_factory::ZoneFactory,
    };
    use alloy::primitives::{Bytes, IntoLogData, LogData, b256};
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::IZoneFactory;

    const OWNER: Address = Address::with_last_byte(0x11);
    const ADMIN: Address = Address::with_last_byte(0x22);
    const SEQUENCER: Address = Address::with_last_byte(0x33);
    const RECIPIENT_1: Address = Address::with_last_byte(0x77);
    const RECIPIENT_2: Address = Address::with_last_byte(0x88);

    /// `keccak256(abi.encode(withdrawal_2(), bytes32(0)))`, from cast.
    const HASH_2: B256 =
        b256!("0x78cff9df50113aeee9333e32baddb186548b08b7f544398e0886a813995f005e");
    /// `keccak256(abi.encode(withdrawal_1(), HASH_2))`, from cast.
    const HASH_1: B256 =
        b256!("0x89cba4ee609f0f4baaf1860c298c98fd656950efcb2033c845ef13b366b0a801");

    /// Creates zone 1 in closed access and gateway mode, with one queued withdrawal batch whose
    /// hash chain is `[withdrawal_1(), withdrawal_2()]`.
    fn create_portal() -> eyre::Result<ZonePortalStorage> {
        TIP20Setup::path_usd(ADMIN).apply()?;
        let mut factory = ZoneFactory::new();
        factory.next_zone_id.write(1)?;
        factory.owner.write(OWNER)?;
        let created = factory.create_zone(
            OWNER,
            IZoneFactory::createZoneCall {
                params: IZoneFactory::CreateZoneParams {
                    initialToken: PATH_USD_ADDRESS,
                    accessMode: true,
                    gatewayMode: true,
                    allowedAccounts: vec![],
                    zoneGateways: vec![],
                    admin: ADMIN,
                    sequencers: vec![SEQUENCER],
                    threshold: 1,
                    rpcUrl: "https://zone.example".to_string(),
                },
            },
        )?;
        let mut portal = ZonePortalStorage::new(created.portal);
        portal.withdrawal_queue.slots[U256::ZERO].write(HASH_1)?;
        portal.withdrawal_queue.tail.write(U256::ONE)?;
        Ok(portal)
    }

    /// A deposit bounce-back (`fallbackNonce == 0`) to a recipient closed access rejects.
    fn withdrawal_1() -> Withdrawal {
        Withdrawal {
            token: PATH_USD_ADDRESS,
            senderTag: B256::repeat_byte(0x11),
            to: RECIPIENT_1,
            amount: 1000,
            memo: B256::repeat_byte(0x22),
            gasLimit: 0,
            fallbackNonce: 0,
            callbackData: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            senderOrg: 0,
            encryptedSender: Bytes::from_static(&[0xca, 0xfe]),
        }
    }

    fn withdrawal_2() -> Withdrawal {
        Withdrawal {
            token: PATH_USD_ADDRESS,
            senderTag: B256::repeat_byte(0x44),
            to: RECIPIENT_2,
            amount: 250,
            memo: B256::ZERO,
            gasLimit: 0,
            fallbackNonce: 0,
            callbackData: Bytes::new(),
            senderOrg: 0,
            encryptedSender: Bytes::new(),
        }
    }

    fn process(
        withdrawals: Vec<Withdrawal>,
        remaining_queue: B256,
    ) -> ZonePortal::processWithdrawalsCall {
        ZonePortal::processWithdrawalsCall {
            withdrawals,
            remainingQueue: remaining_queue,
        }
    }

    fn pending(to: Address, amount: u128) -> LogData {
        ZonePortalEvent::deposit_bounce_back_pending(to, PATH_USD_ADDRESS, amount, 0)
            .into_log_data()
    }

    #[test]
    fn limit_refills_without_resetting_on_reconfiguration() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let mut portal = create_portal()?;
            let token = PATH_USD_ADDRESS;
            let limit = |max, period| ZonePortal::setWithdrawalLimitCall {
                token,
                maxAmount: max,
                period,
            };
            let view = ZonePortal::withdrawalLimitCall { token };
            StorageCtx.set_timestamp(U256::from(100));
            assert_eq!(
                portal.set_withdrawal_limit(ADMIN, limit(11, 2)),
                Err(ZonePortalError::invalid_withdrawal_limit().into())
            );
            portal.set_withdrawal_limit(ADMIN, limit(100, 10))?;
            portal.set_available(token, 5)?;
            StorageCtx.set_timestamp(U256::from(103));
            assert_eq!(portal.withdrawal_limit(view.clone())?.available, 35);
            portal.set_withdrawal_limit(ADMIN, limit(200, 10))?;
            assert_eq!(portal.withdrawal_limit(view.clone())?.available, 35);
            StorageCtx.set_timestamp(U256::from(120));
            assert_eq!(portal.withdrawal_limit(view.clone())?.available, 200);
            portal.abdicate(
                ADMIN,
                ZonePortal::abdicateCall {
                    capability: ZonePortalCapability::PausePortal,
                },
            )?;
            assert_eq!(
                portal.set_withdrawal_limit(ADMIN, limit(100, 10)),
                Err(ZonePortalError::withdrawal_limit_tightened().into())
            );
            portal.set_withdrawal_limit(ADMIN, limit(0, 0))?;
            assert_eq!(portal.withdrawal_limit(view)?.maxAmount, 0);
            Ok(())
        })
    }

    #[test]
    fn process_withdrawals_matches_solidity_hash_chain() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        let portal_address = StorageCtx::enter(&mut storage, || -> eyre::Result<Address> {
            let mut portal = create_portal()?;
            portal.process_withdrawals(
                SEQUENCER,
                process(vec![withdrawal_1(), withdrawal_2()], B256::ZERO),
            )?;

            assert_eq!(
                portal.withdrawal_queue_head(ZonePortal::withdrawalQueueHeadCall {})?,
                U256::ONE
            );
            assert_eq!(
                portal.withdrawal_queue_tail(ZonePortal::withdrawalQueueTailCall {})?,
                U256::ONE
            );
            assert_eq!(
                portal.withdrawal_queue_slot(ZonePortal::withdrawalQueueSlotCall {
                    queueIndex: U256::ZERO
                })?,
                B256::ZERO
            );
            assert_eq!(portal.refunds[PATH_USD_ADDRESS][RECIPIENT_1].read()?, 1000);
            assert_eq!(portal.refunds[PATH_USD_ADDRESS][RECIPIENT_2].read()?, 250);
            assert_eq!(
                portal.withdrawal_reentrancy_status.read()?,
                WITHDRAWAL_NOT_ENTERED
            );
            Ok(portal.address)
        })?;
        let events = storage.get_events(portal_address);
        assert_eq!(
            events[events.len() - 2..],
            [pending(RECIPIENT_1, 1000), pending(RECIPIENT_2, 250)]
        );
        Ok(())
    }

    #[test]
    fn process_withdrawals_keeps_head_on_partial_batch() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        StorageCtx::enter(&mut storage, || {
            let mut portal = create_portal()?;
            portal.process_withdrawals(SEQUENCER, process(vec![withdrawal_1()], HASH_2))?;

            assert_eq!(portal.withdrawal_queue.head.read()?, U256::ZERO);
            assert_eq!(portal.withdrawal_queue.slots[U256::ZERO].read()?, HASH_2);
            assert_eq!(portal.refunds[PATH_USD_ADDRESS][RECIPIENT_1].read()?, 1000);
            Ok(())
        })
    }

    #[test]
    fn process_withdrawals_rejects() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        StorageCtx::enter(&mut storage, || {
            let mut portal = create_portal()?;

            assert_eq!(
                portal.process_withdrawals(ADMIN, process(vec![], B256::ZERO)),
                Err(ZonePortalError::not_sequencer().into())
            );

            // Out of order: the head link is withdrawal_1.
            assert_eq!(
                portal.process_withdrawals(SEQUENCER, process(vec![withdrawal_2()], B256::ZERO)),
                Err(TempoPrecompileError::RawRevert(
                    InvalidWithdrawalProof {}.abi_encode().into()
                ))
            );

            // Without an EVM frame to roll back, the failed call leaves the guard entered.
            assert_eq!(
                portal.withdrawal_reentrancy_status.read()?,
                WITHDRAWAL_PROCESSING
            );
            portal
                .withdrawal_reentrancy_status
                .write(WITHDRAWAL_NOT_ENTERED)?;

            portal
                .withdrawal_reentrancy_status
                .write(WITHDRAWAL_PROCESSING)?;
            assert_eq!(
                portal.process_withdrawals(SEQUENCER, process(vec![], B256::ZERO)),
                Err(ZonePortalError::reentrant_withdrawal().into())
            );

            portal.pause_expiry.write(u64::MAX)?;
            assert_eq!(
                portal.process_withdrawals(SEQUENCER, process(vec![], B256::ZERO)),
                Err(ZonePortalError::portal_is_paused().into())
            );
            Ok(())
        })
    }

    #[test]
    fn deliver_withdrawal_rejects() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        StorageCtx::enter(&mut storage, || {
            let mut portal = create_portal()?;
            let call = ZonePortal::deliverWithdrawalCall {
                token: PATH_USD_ADDRESS,
                target: RECIPIENT_1,
                amount: 1,
                senderTag: B256::ZERO,
                senderOrg: 0,
                gasLimit: 1,
                data: Bytes::new(),
            };

            assert_eq!(
                portal.deliver_withdrawal(SEQUENCER, call.clone()),
                Err(ZonePortalError::not_self().into())
            );
            assert_eq!(
                portal.deliver_withdrawal(portal.address, call),
                Err(ZonePortalError::invalid_callback_target().into())
            );
            Ok(())
        })
    }

    #[test]
    fn claim_refund_requires_allowed_account() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        StorageCtx::enter(&mut storage, || {
            let mut portal = create_portal()?;
            assert_eq!(
                portal.claim_refund(
                    RECIPIENT_1,
                    ZonePortal::claimRefundCall {
                        token: PATH_USD_ADDRESS
                    }
                ),
                Err(ZonePortalError::account_not_allowed(RECIPIENT_1).into())
            );
            Ok(())
        })
    }
}

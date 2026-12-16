//! ABI dispatch for native ZonePortal accounts (T16+).

use super::{
    DEPOSIT_BUCKETS_PRUNED_PER_CALL, DEPOSIT_GAS_FLOOR, ZonePortalConstants, ZonePortalStorage,
};
use crate::{
    Precompile, charge_input_cost, dispatch,
    error::TempoPrecompileError,
    mutate, selector_from_calldata,
    storage::{Handler, Slot},
    view,
};
use alloy::{
    primitives::{Address, Bytes, U256},
    sol_types::{SolCall, SolInterface},
};
use evm2::{
    evm::precompile::PrecompileOutput,
    precompiles::{PrecompileError, PrecompileHalt, PrecompileResult},
};
use tempo_contracts::zones::ZonePortal;

impl Precompile for ZonePortalStorage {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        // A portal address the factory has not created yet behaves like an empty account.
        match self.is_initialized() {
            Ok(true) => {}
            Ok(false) => return Ok(PrecompileOutput::new(Default::default())),
            Err(error) => return error.into_precompile_result(),
        }
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }
        // The Solidity runtime has no fallback: a selector it does not expose reverts with empty
        // data rather than Tempo's `UnknownFunctionSelector` error.
        if let Some(selector) = selector_from_calldata(calldata)
            && !is_portal_selector(selector)
        {
            return empty_revert();
        }

        dispatch!(
            calldata,
            |call| match call {
                ZonePortal::ZonePortalCalls {
                    FIXED_DEPOSIT_GAS(call) => view(call, |call| self.fixed_deposit_gas(call)),
                    MAX_GAS_FEE_RATE(call) => view(call, |call| self.max_gas_fee_rate(call)),
                    MAX_TOKEN_METADATA_BYTES(call) => view(call, |call| self.max_token_metadata_bytes(call)),
                    MAX_UNPROCESSED_DEPOSITS(_) => empty_revert(),
                    MAX_UNPROCESSED_TOKEN_ENABLEMENTS(call) => view(call, |call| self.max_unprocessed_token_enablements(call)),
                    MAX_WITHDRAWAL_GAS_LIMIT(call) => view(call, |call| self.max_withdrawal_gas_limit(call)),
                    abdicate(call) => mutate(call, msg_sender, |sender, call| self.abdicate(sender, call)),
                    abdicationEffectiveAt(call) => view(call, |call| self.abdication_effective_at(call.capability).read()),
                    acceptAdmin(call) => mutate(call, msg_sender, |sender, call| self.accept_admin(sender, call)),
                    admin(call) => view(call, |call| self.admin(call)),
                    areDepositsActive(call) => view(call, |call| self.are_deposits_active(call)),
                    blockHash(call) => view(call, |call| self.block_hash(call)),
                    bouncebackGas(call) => view(call, |call| self.bounceback_gas(call)),
                    calculateBouncebackFee(call) => view(call, |call| self.calculate_bounceback_fee(call)),
                    calculateDepositFee(call) => view(call, |call| self.calculate_deposit_fee(call)),
                    claimRefund(call) => mutate(call, msg_sender, |sender, call| self.claim_refund(sender, call)),
                    currentDepositQueueHash(call) => view(call, |call| self.current_deposit_queue_hash(call)),
                    deliverWithdrawal(call) => mutate(call, msg_sender, |sender, call| self.deliver_withdrawal(sender, call)),
                    deposit(call) => mutate(call, msg_sender, |sender, call| self.deposit(sender, call)),
                    depositCount(call) => view(call, |call| self.deposit_count(call)),
                    depositEncrypted(call) => mutate(call, msg_sender, |sender, call| self.deposit_encrypted(sender, call)),
                    enableToken(call) => mutate(call, msg_sender, |sender, call| self.enable_token(sender, call)),
                    enabledTokenAt(call) => view(call, |call| self.enabled_token_at(call)),
                    enabledTokenCount(call) => view(call, |call| self.enabled_token_count(call)),
                    encryptionKeyAt(call) => view(call, |call| self.encryption_key_at(call)),
                    encryptionKeyAtBlock(call) => view(call, |call| self.encryption_key_at_block(call)),
                    encryptionKeyCount(call) => view(call, |call| self.encryption_key_count(call)),
                    hasRole(call) => view(call, |call| self.has_role(call)),
                    initialize(call) => mutate(call, msg_sender, |sender, call| self.initialize(sender, call)),
                    isAccessEnforced(call) => view(call, |call| self.is_access_enforced(call)),
                    isEncryptionKeyValid(call) => view(call, |call| self.is_encryption_key_valid(call)),
                    isGatewayOpen(call) => view(call, |call| self.is_gateway_open(call)),
                    isSequencer(call) => view(call, |call| self.is_sequencer(call)),
                    isTokenEnabled(call) => view(call, |call| self.is_token_enabled(call)),
                    lastProcessedDepositNumber(call) => view(call, |call| self.last_processed_deposit_number(call)),
                    lastProcessedEnabledTokenCount(call) => view(call, |call| self.last_processed_enabled_token_count(call)),
                    lastSyncedTempoBlockNumber(call) => view(call, |call| self.last_synced_tempo_block_number(call)),
                    leader(call) => view(call, |call| self.leader(call)),
                    leaderActivationTempoBlock(call) => view(call, |call| self.leader_activation_tempo_block(call)),
                    leaderEpoch(call) => view(call, |call| self.leader_epoch(call)),
                    maxTempoGasRate(call) => view(call, |call| self.max_tempo_gas_rate(call)),
                    messenger(call) => view(call, |call| self.messenger(call)),
                    pause(call) => mutate(call, msg_sender, |sender, call| self.pause(sender, call)),
                    pauseDeposits(call) => mutate(call, msg_sender, |sender, call| self.pause_deposits(sender, call)),
                    pauseExpiry(call) => view(call, |_| self.pause_expiry().read()),
                    paused(call) => view(call, |call| self.paused(call)),
                    pendingAdmin(call) => view(call, |call| self.pending_admin(call)),
                    processWithdrawals(call) => mutate(call, msg_sender, |sender, call| self.process_withdrawals(sender, call)),
                    refunds(call) => view(call, |call| self.refunds(call)),
                    resume(call) => mutate(call, msg_sender, |sender, call| self.resume(sender, call)),
                    resumeDeposits(call) => mutate(call, msg_sender, |sender, call| self.resume_deposits(sender, call)),
                    rpcUrl(call) => view(call, |call| self.rpc_url(call)),
                    sequencerAt(call) => view(call, |call| self.sequencer_at(call)),
                    sequencerCount(call) => view(call, |call| self.sequencer_count(call)),
                    sequencerEncryptionKey(call) => view(call, |call| self.sequencer_encryption_key(call)),
                    sequencerSetVersion(call) => view(call, |call| self.sequencer_set_version(call)),
                    sequencerThreshold(call) => view(call, |call| self.sequencer_threshold(call)),
                    setAccessMode(call) => mutate(call, msg_sender, |sender, call| self.set_access_mode(sender, call)),
                    setAllowedAccount(call) => mutate(call, msg_sender, |sender, call| self.set_allowed_account(sender, call)),
                    setBouncebackGas(call) => mutate(call, msg_sender, |sender, call| self.set_bounceback_gas(sender, call)),
                    setGateway(call) => mutate(call, msg_sender, |sender, call| self.set_gateway(sender, call)),
                    setGatewayMode(call) => mutate(call, msg_sender, |sender, call| self.set_gateway_mode(sender, call)),
                    setLeader(call) => mutate(call, msg_sender, |sender, call| self.set_leader(sender, call)),
                    setMaxTempoGasRate(call) => mutate(call, msg_sender, |sender, call| self.set_max_tempo_gas_rate(sender, call)),
                    setPauseGuardian(call) => mutate(call, msg_sender, |sender, call| self.set_pause_guardian(sender, call)),
                    setRpcUrl(call) => mutate(call, msg_sender, |sender, call| self.set_rpc_url(sender, call)),
                    setSequencerEncryptionKey(call) => mutate(call, msg_sender, |sender, call| self.set_sequencer_encryption_key(sender, call)),
                    setSequencerSet(call) => mutate(call, msg_sender, |sender, call| self.set_sequencer_set(sender, call)),
                    setZoneGasRate(call) => mutate(call, msg_sender, |sender, call| self.set_zone_gas_rate(sender, call)),
                    submitBatch_1(call) => mutate(call, msg_sender, |sender, call| self.submit_batch(sender, call)),
                    tokenConfig(call) => view(call, |call| self.token_config(call)),
                    tokenEnablementCursorInitialized(call) => view(call, |call| self.token_enablement_cursor_initialized(call)),
                    tokenEnablementHash(call) => view(call, |call| self.token_enablement_hash(call)),
                    isIdentityEnforced(call) => view(call, |call| self.is_identity_enforced(call)),
                    setIdentityConfig(call) => mutate(call, msg_sender, |sender, call| self.set_identity_config(sender, call)),
                    transferAdmin(call) => mutate(call, msg_sender, |sender, call| self.transfer_admin(sender, call)),
                    verifier(call) => view(call, |call| self.verifier(call)),
                    withdrawalBatchIndex(call) => view(call, |call| self.withdrawal_batch_index(call)),
                    withdrawalQueueHead(call) => view(call, |call| self.withdrawal_queue_head(call)),
                    withdrawalQueueSlot(call) => view(call, |call| self.withdrawal_queue_slot(call)),
                    withdrawalQueueTail(call) => view(call, |call| self.withdrawal_queue_tail(call)),
                    zoneGasRate(call) => view(call, |call| self.zone_gas_rate(call)),
                    zoneHeight(call) => view(call, |call| self.zone_height(call)),
                    zoneId(call) => view(call, |call| self.zone_id(call)),
                    callbackSenderOrg(call) => view(call, |_| Slot::<u64>::new(U256::ZERO, self.address).t_read()),
                    DEPOSITS_PER_BUCKET(call) => view(call, |_| Ok(tempo_contracts::zones::DEPOSITS_PER_BUCKET as u64)),
                    DEPOSIT_BUCKETS_PRUNED_PER_CALL(call) => view(call, |_| Ok(DEPOSIT_BUCKETS_PRUNED_PER_CALL)),
                    DEPOSIT_GAS_FLOOR(call) => view(call, |_| Ok(U256::from(DEPOSIT_GAS_FLOOR))),
                    depositBucketBase(call) => view(call, |_| self.deposit_bucket_base.read()),
                    nextDepositBucketToPrune(call) => view(call, |_| self.next_deposit_bucket_to_prune.read()),
                    minimumAddressVersion(call) => view(call, |_| Ok(self.minimum_address_version.read()?.max(1))),
                    depositBuckets(call) => view(call, |call| {
                        // Solidity’s generated getter reverts without Panic data out of bounds.
                        let index = usize::try_from(call.index).map_err(|_| TempoPrecompileError::RawRevert(Bytes::new()))?;
                        self.deposit_buckets.at(index)?.ok_or_else(|| TempoPrecompileError::RawRevert(Bytes::new()))?.hash.read()
                    }),
                    depositVirtual(call) => mutate(call, msg_sender, |sender, call| self.deposit_virtual(sender, call)),
                    retireAddressVersionsBelow(call) => mutate(call, msg_sender, |sender, call| self.retire_address_versions_below(sender, call)),
                    setWithdrawalLimit(call) => mutate(call, msg_sender, |sender, call| self.set_withdrawal_limit(sender, call)),
                    withdrawalLimit(call) => view(call, |call| self.withdrawal_limit(call)),
                    queuedWithdrawals(call) => view(call, |call| self.queued_withdrawals(call)),
                    queuedWithdrawalAt(call) => view(call, |call| self.queued_withdrawal_at(call)),
                    processQueuedWithdrawals(call) => mutate(call, msg_sender, |_, call| self.process_queued_withdrawals(call)),
                    MAX_DEPOSITS_PER_TEMPO_BLOCK(_) => empty_revert(),
                    MAX_TOKENS_ENABLED_PER_TEMPO_BLOCK(_) => empty_revert(),
                    submitBatch_0(_) => empty_revert(),
                }
                ZonePortalConstants::ZonePortalConstantsCalls {
                    // The Solidity gas burner executes INVALID, consuming all forwarded gas.
                    burnForwardedGas(_) => Err(PrecompileHalt::OutOfGas.into()),
                    ABDICATION_DELAY(call) => view(call, |call| self.abdication_delay(call)),
                    MAX_SEQUENCERS(call) => view(call, |call| self.max_sequencers(call)),
                    PAUSE_DURATION(call) => view(call, |call| self.pause_duration(call)),
                }
            }
        )
    }
}

/// Whether the T15 Solidity runtime exposes `selector`.
fn is_portal_selector(selector: [u8; 4]) -> bool {
    let retired = [
        ZonePortal::MAX_UNPROCESSED_DEPOSITSCall::SELECTOR,
        ZonePortal::MAX_DEPOSITS_PER_TEMPO_BLOCKCall::SELECTOR,
        ZonePortal::MAX_TOKENS_ENABLED_PER_TEMPO_BLOCKCall::SELECTOR,
        ZonePortal::submitBatch_0Call::SELECTOR,
    ];
    (ZonePortal::ZonePortalCalls::valid_selector(selector) && !retired.contains(&selector))
        || ZonePortalConstants::ZonePortalConstantsCalls::valid_selector(selector)
}

/// A revert with empty data, as Solidity gives for a selector without a function.
fn empty_revert() -> PrecompileResult {
    Err(PrecompileError::Revert(Bytes::new()))
}

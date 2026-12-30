//! Native `ZoneInbox` precompile.
//!
//! The Inbox advances the Zone's finalized Tempo checkpoint and consumes the canonical L1 deposit
//! queue. The implementation shares one execution-local [`L1State`] with `TempoState` and the
//! Zone EVM database adapter: `finalizeTempo` selects the child anchor used by sequencer
//! admission and every subsequent deposit, policy, and portal read.
//!
//! From T15 (TIP-1171), each full block executes a bounded deposit-queue range and binds it to a
//! checkpoint or the queue head. Before T15 it binds every entry to the head.
//!
//! From T17 (TIP-1126), the queue also carries the actions of token issuers. The zone can't skip an
//! entry, so one that can't be applied must not fail: it changes nothing and returns its funding.

mod dispatch;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use alloy_primitives::{Address, B256, FixedBytes, IntoLogData, U256};
use alloy_sol_types::{SolCall, SolValue, abi::AbiDecoderConfig};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::zones::{
    DecryptionData, Deposit, DepositType, Distribution, EnabledToken, ForcedWithdrawal, IZoneInbox,
    IZoneOutbox, LegacyTempoAdvanced, QueuedDeposit, SymmetricDeposit, SymmetricOpening,
    TempoAdvanced, VirtualDeposit, WithdrawalBounceBackDeposit, ZoneDepositAddress, ZoneInboxError,
    ZoneInboxEvent, ZoneIssuerActionsEvent,
};
use tempo_precompiles::{
    PATH_USD_ADDRESS,
    error::TempoPrecompileError,
    storage::{Handler, Mapping, Slot, StorageCtx},
    tip20::{ISSUER_ROLE, ITIP20, TIP20Error, TIP20Token},
    tip403_registry::TIP403Registry,
    zone_issuer_actions::{AppliedDistribution, ZONE_ISSUER_ACTIONS_ADDRESS, ZoneIssuerActions},
};
use tempo_precompiles_macros::contract;
use zone_primitives::{
    constants::{ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS},
    deposit_queue::DepositRangeEnd,
};

use crate::{
    ZonePrecompileError, ZoneResult,
    address_registry::ZoneAddressRegistry,
    aes_gcm, chaum_pedersen,
    ecies::{ENCRYPTED_PAYLOAD_PLAINTEXT_SIZE, hkdf_info, hkdf_sha256},
    ff1,
    outbox::ZoneOutbox,
    storage::{L1State, L1StorageReader},
    symmetric_deposit,
    tempo_state::TempoState,
    zone_identity::{TransferKind, ZoneIdentity},
    ztip20::MIRRORED_METADATA_SLOTS,
};

/// ABI selector for the block-opening `advanceTempo` system call.
pub const ADVANCE_TEMPO_SELECTOR: [u8; 4] = IZoneInbox::advanceTempo_0Call::SELECTOR;
/// ABI selector for the TIP-1196 `advanceTempo` system call with symmetric openings (+T15).
pub const ADVANCE_TEMPO_SYMMETRIC_SELECTOR: [u8; 4] = IZoneInbox::advanceTempo_1Call::SELECTOR;
/// ABI selector for the checkpoint-only `advanceTempoHeaders` system call.
pub const ADVANCE_TEMPO_HEADERS_SELECTOR: [u8; 4] = IZoneInbox::advanceTempoHeadersCall::SELECTOR;

/// Zone-side bridge Inbox state and deposit-processing logic.
#[contract(addr = ZONE_INBOX_ADDRESS)]
pub struct ZoneInbox {
    /// Hash-chain head after the last processed L1 deposit.
    processed_deposit_queue_hash: B256,
    /// Monotonic number of deposits consumed from the L1 queue.
    processed_deposit_number: u64,
    /// Withdrawal bounce-back mints that failed and can be claimed later.
    withdrawal_bounce_backs: Mapping<Address, Mapping<Address, u128>>,
    /// Append-only token-enablement commitment already applied by this zone.
    processed_token_enablement_hash: B256,
    /// Number of entries from the portal's append-only enabled-token array applied by this zone.
    processed_enabled_token_count: u64,
    /// TIP-1094 address keys by version; zero means the version is not initialized.
    address_keys: Mapping<u8, B256>,
}

impl ZoneInbox {
    /// Initialize the precompile account marker without changing protocol storage.
    pub fn initialize(&mut self) -> tempo_precompiles::Result<()> {
        self.__initialize()
    }

    /// Advances the Tempo checkpoint and consumes deposits. The legacy overload is handled as a
    /// call with no symmetric openings.
    fn advance_tempo<P: L1StorageReader>(
        &mut self,
        l1: &L1State<P>,
        portal: Address,
        caller: Address,
        call: IZoneInbox::advanceTempo_1Call,
    ) -> ZoneResult<()> {
        if !caller.is_zero() {
            return Err(ZoneInboxError::only_sequencer().into());
        }

        // +T17: Nobody pays for this call, and the protocol fixes how much of the queue it processes.
        // With TIP-1060 credits, a full range could need more gas than the call gets.
        if StorageCtx.spec().is_t17() {
            self.storage.set_tip1060_storage_credits(false);
        }

        let deposit_count = u64::try_from(call.deposits.len())
            .map_err(|_| TempoPrecompileError::under_overflow())?;
        let deposits = decode_deposits(call.deposits, StorageCtx.spec())?;

        let mut tempo_state = TempoState::new();

        // Step 1: Advance Tempo state and select the child anchor used by all L1-backed reads.
        tempo_state.finalize_checkpoints(l1, &[call.header])?;
        let tempo_block_number = tempo_state.tempo_block_number()?;

        let has_token_enablements = !call.enabledTokens.is_empty();
        let enabled_token_count = call.enabledTokens.len();
        let previous_token_count = StorageCtx
            .spec()
            .is_t13()
            .then(|| self.processed_enabled_token_count.read())
            .transpose()?;
        let mut next_token_enablement_hash = self.processed_token_enablement_hash.read()?;
        for enabled in &call.enabledTokens {
            next_token_enablement_hash = enabled.hash_with_previous(next_token_enablement_hash);
        }

        let portal_enabled_token_count = if !portal.is_zero() {
            if l1.read_portal(|portal| &portal.token_enablement_hash)? != next_token_enablement_hash
            {
                return Err(ZoneInboxError::invalid_token_enablement_hash().into());
            }
            // T13 adds the count cursor after zones may already have applied a historical token
            // prefix. Bootstrap that prefix once; afterward the hash check authenticates the
            // supplied suffix, so the stored count can advance locally.
            if previous_token_count == Some(0) {
                Some(l1.read_portal_vec_len(|portal| &portal.enabled_tokens)?)
            } else {
                None
            }
        } else {
            None
        };

        self.enable_tokens(call.enabledTokens)?;
        if has_token_enablements {
            self.processed_token_enablement_hash
                .write(next_token_enablement_hash)?;
        }
        let processed_enabled_token_count = if let Some(previous_token_count) = previous_token_count
        {
            let next_token_count = if let Some(portal_count) = portal_enabled_token_count {
                u64::try_from(portal_count).map_err(|_| TempoPrecompileError::under_overflow())?
            } else {
                previous_token_count
                    .checked_add(
                        u64::try_from(enabled_token_count)
                            .map_err(|_| TempoPrecompileError::under_overflow())?,
                    )
                    .ok_or_else(TempoPrecompileError::under_overflow)?
            };
            self.processed_enabled_token_count.write(next_token_count)?;
            next_token_count
        } else {
            0
        };
        // Read only when a deposit needs it, so deposit-free batches stay free of L1 reads, as in
        // offline re-execution. Deposits already read the sequencer key from L1.
        let identity_enforced = if deposits.iter().any(DecodedQueuedDeposit::checks_identity) {
            ZoneIdentity::enforced(l1)?
        } else {
            false
        };

        // Step 2: Process deposits and build hash chain
        //
        // TODO: execute only the prefix within the TIP-1171 weight budget, and only hash the rest,
        // once an entry type weighs more than 1 unit (T16 forced exits).
        let tempo_block_hash = tempo_state.tempo_block_hash()?;
        let mut current_hash = self.processed_deposit_queue_hash.read()?;
        let mut decryptions = call.decryptions.into_iter();
        let mut symmetric_openings = call.symmetricOpenings.into_iter();
        let mut outbox = ZoneOutbox::new();
        let zone_id = crate::address_registry::zone_id(portal);
        // +T17: The portal and the zone name an issuer action by its number in the queue.
        let first_id = if StorageCtx.spec().is_t17() {
            self.processed_deposit_number.read()?.saturating_add(1)
        } else {
            0
        };

        for (queued, id) in deposits.into_iter().zip(first_id..) {
            current_hash = queued.hash_with_tail(current_hash)?;

            match queued {
                DecodedQueuedDeposit::WithdrawalBounceBack(deposit) => {
                    self.process_withdrawal_bounce_back(&mut outbox, deposit)
                }
                DecodedQueuedDeposit::Deposit(deposit) => {
                    let Some(decryption) = decryptions.next() else {
                        return Err(ZoneInboxError::missing_decryption_data().into());
                    };
                    let key = read_encryption_key(l1, deposit.keyIndex)?;
                    self.process_deposit(
                        &mut outbox,
                        portal,
                        current_hash,
                        deposit,
                        decryption,
                        key,
                        identity_enforced,
                    )
                }
                DecodedQueuedDeposit::ZoneVirtual {
                    deposit,
                    rejected: true,
                } => self.fail_virtual_deposit(
                    &mut outbox,
                    current_hash,
                    deposit,
                    VirtualDepositFailure::default(),
                ),
                DecodedQueuedDeposit::ZoneVirtual {
                    deposit,
                    rejected: false,
                } => self.process_virtual_deposit(
                    &mut outbox,
                    zone_id,
                    current_hash,
                    deposit,
                    identity_enforced,
                ),
                DecodedQueuedDeposit::Symmetric(deposit) => {
                    let Some(opening) = symmetric_openings.next() else {
                        return Err(ZoneInboxError::missing_symmetric_opening().into());
                    };
                    self.process_symmetric_deposit(
                        &mut outbox,
                        current_hash,
                        deposit,
                        opening,
                        identity_enforced,
                    )
                }
                DecodedQueuedDeposit::Distribution(distribution) => {
                    self.process_distribution(&mut outbox, id, distribution)
                }
                DecodedQueuedDeposit::ForcedWithdrawal(withdrawal) => {
                    self.process_forced_withdrawal(&mut outbox, id, withdrawal)
                }
            }?;
        }

        if decryptions.next().is_some() {
            return Err(ZoneInboxError::extra_decryption_data().into());
        }
        if symmetric_openings.next().is_some() {
            return Err(ZoneInboxError::extra_symmetric_opening().into());
        }

        // Step 3: Bind the supplied range to its commitment on Tempo.
        //
        // A range ending at a checkpoint must hash to it, and every other range to the queue head.
        // (+T15) the entries must be exactly the range up to the head or next checkpoint.
        //
        // NOTE: A zero portal denotes the explicit no-L1 mode used by local development and offline
        // execution. There is no canonical queue to bind in that mode.
        let previous_number = self.processed_deposit_number.read()?;
        if !portal.is_zero() {
            let checkpoint_hash = if StorageCtx.spec().is_t15() {
                let head = l1.read_portal(|portal| &portal.deposit_count)?;
                let bucket_count = l1.read_portal_vec_len(|portal| &portal.deposit_buckets)?;
                let checkpoint_base = (bucket_count != 0)
                    .then(|| l1.read_portal(|portal| &portal.deposit_bucket_base))
                    .transpose()?;
                let end = DepositRangeEnd::new(previous_number, head, checkpoint_base)
                    .ok_or_else(ZoneInboxError::invalid_deposit_queue_hash)?;
                if end.target.checked_sub(previous_number) != Some(deposit_count) {
                    return Err(ZoneInboxError::invalid_deposit_queue_hash().into());
                }
                match end.checkpoint_index {
                    None => None,
                    Some(index) => {
                        let index = usize::try_from(index)
                            .map_err(|_| TempoPrecompileError::under_overflow())?;
                        // Checkpoints between the settled position and the head are never pruned.
                        if index >= bucket_count {
                            return Err(ZoneInboxError::invalid_deposit_queue_hash().into());
                        }
                        Some(l1.read_portal(|p| &p.deposit_buckets[index].hash)?)
                    }
                }
            } else {
                None
            };
            let expected_hash = match checkpoint_hash {
                Some(checkpoint_hash) => checkpoint_hash,
                None => l1.read_portal(|portal| &portal.current_deposit_queue_hash)?,
            };
            if expected_hash != current_hash {
                return Err(ZoneInboxError::invalid_deposit_queue_hash().into());
            }
        }

        // Step 4: Update state
        self.processed_deposit_queue_hash.write(current_hash)?;
        let processed_number = previous_number
            .checked_add(deposit_count)
            .ok_or_else(TempoPrecompileError::under_overflow)?;
        self.processed_deposit_number.write(processed_number)?;

        if StorageCtx.spec().is_t13() {
            self.emit_event(TempoAdvanced {
                tempoBlockHash: tempo_block_hash,
                tempoBlockNumber: tempo_block_number,
                depositsProcessed: U256::from(deposit_count),
                newProcessedDepositQueueHash: current_hash,
                lastProcessedDepositNumber: processed_number,
                lastProcessedEnabledTokenCount: processed_enabled_token_count,
            })?;
        } else {
            self.emit_event(LegacyTempoAdvanced {
                tempoBlockHash: tempo_block_hash,
                tempoBlockNumber: tempo_block_number,
                depositsProcessed: U256::from(deposit_count),
                newProcessedDepositQueueHash: current_hash,
                lastProcessedDepositNumber: processed_number,
            })?;
        }

        Ok(())
    }

    /// Authenticate a bounded consecutive header range without observing Tempo state or applying
    /// any portal work. Transaction ordering makes this the only transaction in its Zone block.
    fn advance_tempo_headers<P: L1StorageReader>(
        &mut self,
        l1: &L1State<P>,
        caller: Address,
        call: IZoneInbox::advanceTempoHeadersCall,
    ) -> ZoneResult<()> {
        if !caller.is_zero() {
            return Err(ZoneInboxError::only_sequencer().into());
        }
        let mut tempo_state = TempoState::new();
        tempo_state.finalize_checkpoints(l1, &call.headers)
    }

    fn enable_tokens(&mut self, tokens: Vec<EnabledToken>) -> ZoneResult<()> {
        for enabled in tokens {
            // Since TIP-20 initialization writes the default policy ID into the L1-mirrored
            // TIP-403 registry, we cache the L1 value beforehand.
            let mut policy_registry = TIP403Registry::new();
            let l1_policy = policy_registry.token_transfer_policies[enabled.token].read()?;
            // +T17: The same for the token's metadata. Its name and symbol on Tempo may no longer be
            // the ones it was enabled with.
            let mut l1_metadata = Vec::new();
            if self.storage.spec().is_t17() {
                for slot in MIRRORED_METADATA_SLOTS {
                    l1_metadata.push((slot, self.storage.sload(enabled.token, slot)?));
                }
            }

            let mut token = TIP20Token::from_address(enabled.token)?;
            token.initialize(
                ZONE_INBOX_ADDRESS,
                &enabled.name,
                &enabled.symbol,
                &enabled.currency,
                PATH_USD_ADDRESS,
                ZONE_INBOX_ADDRESS,
            )?;
            token.grant_role_internal(ZONE_INBOX_ADDRESS, ISSUER_ROLE)?;
            token.grant_role_internal(ZONE_OUTBOX_ADDRESS, ISSUER_ROLE)?;
            policy_registry.token_transfer_policies[enabled.token].write(l1_policy)?;
            for (slot, value) in l1_metadata {
                self.storage.sstore(enabled.token, slot, value)?;
            }

            self.emit_event(enabled.enabled_event())?;
        }
        Ok(())
    }

    fn process_deposit(
        &mut self,
        outbox: &mut ZoneOutbox,
        portal: Address,
        current_hash: B256,
        deposit: Deposit,
        decryption: DecryptionData,
        key: (B256, u8),
        identity_enforced: bool,
    ) -> ZoneResult<()> {
        let Some((to, memo)) = recover_encrypted_payload(portal, &deposit, &decryption, key)?
        else {
            return self.fail_deposit(outbox, current_hash, deposit);
        };

        // Bounce a deposit whose recipient's org does not accept its L1 sender.
        if identity_enforced
            && !ZoneIdentity::new().allows(
                deposit.token,
                deposit.sender,
                to,
                TransferKind::Deposit,
            )?
        {
            return self.fail_deposit(outbox, current_hash, deposit);
        }

        // +T15: Credit a nonzero memo with `mintWithMemo`, as virtual deposits do.
        let mint_memo = (self.storage.spec().is_t15() && !memo.is_zero()).then_some(memo);
        if self.try_mint_with_memo(deposit.token, to, deposit.amount, mint_memo)? {
            self.emit_event(deposit.processed_event(current_hash, to, memo))?;
        } else {
            self.fail_deposit(outbox, current_hash, deposit)?;
        }
        Ok(())
    }

    fn fail_deposit(
        &mut self,
        outbox: &mut ZoneOutbox,
        current_hash: B256,
        deposit: Deposit,
    ) -> ZoneResult<()> {
        outbox.enqueue_deposit_bounce_back(
            ZONE_INBOX_ADDRESS,
            IZoneOutbox::enqueueDepositBounceBackCall {
                token: deposit.token,
                amount: deposit.amount,
                tempoRefundRecipient: deposit.tempoRefundRecipient,
            },
        )?;
        self.emit_event(deposit.failed_event(current_hash))?;
        Ok(())
    }

    /// TIP-1196: verify the sequencer's opening against the deposit's commitment and mint to the
    /// opened recipient, or bounce the deposit to its Tempo refund recipient.
    ///
    /// An unopened deposit bounces. An opening that is non-canonical or does not match the
    /// commitment is an invalid witness and reverts the whole call.
    fn process_symmetric_deposit(
        &mut self,
        outbox: &mut ZoneOutbox,
        current_hash: B256,
        deposit: SymmetricDeposit,
        opening: SymmetricOpening,
        identity_enforced: bool,
    ) -> ZoneResult<()> {
        if !opening.opened {
            if opening != SymmetricOpening::default() {
                return Err(ZoneInboxError::invalid_symmetric_opening().into());
            }
            return self.fail_symmetric_deposit(outbox, current_hash, deposit);
        }

        let preimage = symmetric_deposit::tag_preimage(
            self.storage.chain_id(),
            opening.blind,
            opening.recipient,
            opening.memo,
        );
        if self.storage.keccak256(&preimage)? != deposit.payload.tag {
            return Err(ZoneInboxError::invalid_symmetric_opening().into());
        }

        // Bounce a deposit whose recipient's org does not accept its L1 sender, as for encrypted
        // deposits.
        let memo = (!opening.memo.is_zero()).then_some(opening.memo);
        if (identity_enforced
            && !ZoneIdentity::new().allows(
                deposit.token,
                deposit.sender,
                opening.recipient,
                TransferKind::Deposit,
            )?)
            || !self.try_mint_with_memo(deposit.token, opening.recipient, deposit.amount, memo)?
        {
            return self.fail_symmetric_deposit(outbox, current_hash, deposit);
        }

        self.emit_event(deposit.processed_event(current_hash, opening.recipient, opening.memo))?;
        Ok(())
    }

    fn fail_symmetric_deposit(
        &mut self,
        outbox: &mut ZoneOutbox,
        current_hash: B256,
        deposit: SymmetricDeposit,
    ) -> ZoneResult<()> {
        outbox.enqueue_deposit_bounce_back(
            ZONE_INBOX_ADDRESS,
            IZoneOutbox::enqueueDepositBounceBackCall {
                token: deposit.token,
                amount: deposit.amount,
                tempoRefundRecipient: deposit.tempoRefundRecipient,
            },
        )?;
        self.emit_event(deposit.failed_event(current_hash))?;
        Ok(())
    }

    /// TIP-1094: decrypt the deposit address, look up its master ID and mint to the registered
    /// recipient, or refund `originator` on Tempo. No sequencer input reaches this path.
    fn process_virtual_deposit(
        &mut self,
        outbox: &mut ZoneOutbox,
        zone_id: u32,
        current_hash: B256,
        deposit: VirtualDeposit,
        identity_enforced: bool,
    ) -> ZoneResult<()> {
        let resolved = match self.resolve_virtual_deposit(zone_id, deposit.destination, true)? {
            Ok(resolved) => resolved,
            Err(failure) => {
                return self.fail_virtual_deposit(outbox, current_hash, deposit, failure);
            }
        };

        // Bounce a deposit whose recipient's org does not accept its L1 originator, as for
        // encrypted deposits.
        let memo = deposit.hasMemo.then_some(deposit.memo);
        if (identity_enforced
            && !ZoneIdentity::new().allows(
                deposit.token,
                deposit.originator,
                resolved.recipient,
                TransferKind::Deposit,
            )?)
            || !self.try_mint_with_memo(deposit.token, resolved.recipient, deposit.amount, memo)?
        {
            return self.fail_virtual_deposit(
                outbox,
                current_hash,
                deposit,
                VirtualDepositFailure {
                    to: resolved.recipient,
                    master_id: resolved.master_id,
                    user_tag: resolved.user_tag,
                },
            );
        }

        self.emit_event(ZoneInboxEvent::virtual_deposit_processed(
            resolved.recipient,
            deposit.originator,
            current_hash,
            deposit.token,
            deposit.amount,
            resolved.version,
            resolved.master_id,
            resolved.user_tag,
            deposit.memo,
        ))?;
        Ok(())
    }

    /// Resolves a deposit address to its registered recipient. A recipient failure returns the
    /// failure with the recipient if one was found; system failures (gas, missing witnesses)
    /// propagate as errors and never become a refund. `charge_gas` is false only for read-only
    /// node-side lookups, which run outside a metered call.
    pub fn resolve_virtual_deposit(
        &self,
        zone_id: u32,
        destination: Address,
        charge_gas: bool,
    ) -> ZoneResult<Result<ResolvedVirtualDeposit, VirtualDepositFailure>> {
        let Some(address) = ZoneDepositAddress::decode(&destination)
            .filter(|address| address.version != 0 && address.zone_id == zone_id)
        else {
            return Ok(Err(VirtualDepositFailure::default()));
        };
        let Some(key) = self.virtual_address_key(address.version)? else {
            return Ok(Err(VirtualDepositFailure::default()));
        };

        if charge_gas {
            ff1::charge_gas()?;
        }
        let plaintext = ff1::decrypt(&key.0, address.version, zone_id, address.ciphertext.0);
        let master_id = FixedBytes::<4>::from_slice(&plaintext[..4]);
        let user_tag = FixedBytes::<2>::from_slice(&plaintext[4..]);

        let recipient = ZoneAddressRegistry::new().recipient_of(master_id)?;
        if recipient.is_zero() {
            return Ok(Err(VirtualDepositFailure::default()));
        }
        Ok(Ok(ResolvedVirtualDeposit {
            recipient,
            version: address.version,
            master_id,
            user_tag,
        }))
    }

    fn fail_virtual_deposit(
        &mut self,
        outbox: &mut ZoneOutbox,
        current_hash: B256,
        deposit: VirtualDeposit,
        failure: VirtualDepositFailure,
    ) -> ZoneResult<()> {
        outbox.enqueue_deposit_bounce_back(
            ZONE_INBOX_ADDRESS,
            IZoneOutbox::enqueueDepositBounceBackCall {
                token: deposit.token,
                amount: deposit.amount,
                tempoRefundRecipient: deposit.originator,
            },
        )?;
        // Only a resolved recipient can be served this log; earlier failures are refunded
        // silently, like a rejected ECIES deposit.
        if !failure.to.is_zero() {
            self.emit_event(ZoneInboxEvent::virtual_deposit_failed(
                failure.to,
                deposit.originator,
                current_hash,
                deposit.token,
                deposit.amount,
                failure.master_id,
                failure.user_tag,
            ))?;
        }
        Ok(())
    }

    /// TIP-1094 key initialization: versions start at 1, run in order and are set exactly once.
    ///
    /// The zone block executor accepts at most one such call per block, only directly after
    /// `advanceTempo` and only in canonical encoding, which the prover replays.
    fn initialize_virtual_address_key(
        &mut self,
        caller: Address,
        version: u8,
        key: B256,
    ) -> ZoneResult<()> {
        if !caller.is_zero() {
            return Err(ZoneInboxError::only_sequencer().into());
        }
        let in_order = match version {
            0 => false,
            1 => true,
            _ => self.virtual_address_key(version - 1)?.is_some(),
        };
        if !in_order || self.virtual_address_key(version)?.is_some() {
            return Err(ZoneInboxError::invalid_address_key_version(version).into());
        }
        // A zero key would read back as an uninitialized version.
        if key.is_zero() {
            return Err(ZoneInboxError::invalid_address_key_version(version).into());
        }
        self.address_keys[version].write(key)?;
        self.emit_event(ZoneInboxEvent::virtual_address_key_initialized(version))?;
        Ok(())
    }

    /// Writes `key` as address key `version` directly, for tests in other crates.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn initialize_virtual_address_key_for_test(
        &mut self,
        version: u8,
        key: B256,
    ) -> tempo_precompiles::Result<()> {
        self.address_keys[version].write(key)
    }

    /// The committed key for `version`, or `None` when that version is not initialized.
    pub fn virtual_address_key(&self, version: u8) -> tempo_precompiles::Result<Option<B256>> {
        let key = self.address_keys[version].read()?;
        Ok((!key.is_zero()).then_some(key))
    }

    fn process_withdrawal_bounce_back(
        &mut self,
        outbox: &mut ZoneOutbox,
        deposit: WithdrawalBounceBackDeposit,
    ) -> ZoneResult<()> {
        let recipient =
            outbox.consume_fallback_recipient(ZONE_INBOX_ADDRESS, deposit.fallback_nonce())?;
        if self.try_mint(deposit.token, recipient, deposit.amount)? {
            // +T15: The event carries the withdrawal's `fallbackNonce`.
            if self.storage.spec().is_t15() {
                self.emit_event(deposit.withdrawal_bounce_back_processed_event(recipient))?;
            } else {
                self.emit_event(deposit.legacy_withdrawal_bounce_back_processed_event(recipient))?;
            }
        } else {
            let slot = self.withdrawal_bounce_backs[deposit.token][recipient].slot();
            Slot::<U256>::new(slot, self.address).sinc(U256::from(deposit.amount))?;
            self.emit_event(deposit.withdrawal_bounce_back_pending_event(recipient))?;
        }
        Ok(())
    }

    /// +T17 (TIP-1126): Pays everybody who holds an asset at this point of the queue, or cancels the
    /// asset, and sends the funding that isn't needed back to the issuer.
    fn process_distribution(
        &mut self,
        outbox: &mut ZoneOutbox,
        id: u64,
        distribution: Distribution,
    ) -> ZoneResult<()> {
        let applied = catch_revert(ZoneIssuerActions::new().apply_distribution(&distribution))?
            .unwrap_or(AppliedDistribution {
                rate: distribution.rate,
                ..Default::default()
            });
        let Distribution {
            asset,
            payoutToken: payout_token,
            funding,
            refundRecipient: to,
            ..
        } = distribution;
        let refund = funding.saturating_sub(applied.kept);
        outbox.enqueue_issuer_payout(payout_token, to, refund, id)?;
        outbox.enqueue_issuer_payout(asset, to, applied.returned, id)?;
        self.emit_issuer_action(ZoneIssuerActionsEvent::distribution_applied(
            U256::from(id),
            asset,
            payout_token,
            applied.rate,
            applied.supply_at_record,
            refund,
        ))
    }

    /// +T17 (TIP-1126): Pays an account what it is owed for an asset, and then sends up to the
    /// requested amount of the asset to the issuer's recipient on Tempo.
    fn process_forced_withdrawal(
        &mut self,
        outbox: &mut ZoneOutbox,
        id: u64,
        withdrawal: ForcedWithdrawal,
    ) -> ZoneResult<()> {
        let ForcedWithdrawal {
            asset,
            account,
            amount,
            to,
        } = withdrawal;
        // What the ledger holds belongs to other accounts.
        let debited = if account == ZONE_ISSUER_ACTIONS_ADDRESS {
            U256::ZERO
        } else {
            self.force_debit(asset, account, amount)?
        };
        outbox.enqueue_issuer_payout(asset, to, debited, id)?;
        self.emit_issuer_action(ZoneIssuerActionsEvent::forced_withdrawal_applied(
            account,
            asset,
            U256::from(id),
            debited,
        ))
    }

    /// Takes up to `amount` of `asset` from what `account` holds, then from the refunds it has not
    /// claimed, and returns how much that was. Pays the account's unclaimed payouts first, so that
    /// the issuers of those tokens can reach them too.
    fn force_debit(&mut self, asset: Address, account: Address, amount: U256) -> ZoneResult<U256> {
        let mut ledger = ZoneIssuerActions::new();
        // What can't be paid stays claimable.
        catch_revert(ledger.claim(account, asset, true))?;
        // The supply of a cancelled asset already went back to the issuer. Refunds can still be
        // claimed, and then go to their owner on Tempo.
        if ledger.is_asset_cancelled(asset)? {
            return Ok(U256::ZERO);
        }

        let burned = catch_revert(
            TIP20Token::from_address(asset)
                .and_then(|mut token| token.zone_forced_burn(account, amount)),
        )?
        .unwrap_or_default();

        let refund = &mut self.withdrawal_bounce_backs[asset][account];
        let parked = refund.read()?;
        let taken = parked.min((amount - burned).saturating_to());
        if taken != 0 {
            refund.write(parked - taken)?;
        }
        Ok(burned + U256::from(taken))
    }

    /// Emits an event of the TIP-1126 ledger about a queue entry.
    fn emit_issuer_action(&mut self, event: ZoneIssuerActionsEvent) -> ZoneResult<()> {
        self.storage
            .emit_event(ZONE_ISSUER_ACTIONS_ADDRESS, event.into_log_data())
            .map_err(Into::into)
    }

    /// Mint with Solidity `try/catch` semantics: ordinary reverts are caught while fatal and
    /// out-of-gas failures abort the outer Inbox call.
    fn try_mint(&mut self, token: Address, to: Address, amount: u128) -> ZoneResult<bool> {
        self.try_mint_with_memo(token, to, amount, None)
    }

    /// [`Self::try_mint`], minting with `mintWithMemo` when a memo is given.
    fn try_mint_with_memo(
        &mut self,
        token: Address,
        to: Address,
        amount: u128,
        memo: Option<B256>,
    ) -> ZoneResult<bool> {
        Ok(catch_revert(self.mint(token, to, amount, memo))?.is_some())
    }

    /// Mints bridged `amount` of `token` to `to`, with `mintWithMemo` when `memo` is given,
    /// discarding any changes on failure.
    ///
    /// Reverts with `PolicyForbids` when `to`'s receive policy blocks the Inbox, and otherwise
    /// with the token's own mint error.
    /// +T13: Bridged assets use TIP-403 `Recipient` authorization rather than `MintRecipient`.
    fn mint(
        &mut self,
        token: Address,
        to: Address,
        amount: u128,
        memo: Option<B256>,
    ) -> Result<(), TempoPrecompileError> {
        // TODO: Resolve virtual addresses through `AddressRegistry`precompile once it activates.
        if TIP403Registry::new()
            .validate_receive_policy(token, ZONE_INBOX_ADDRESS, to)?
            .is_some()
        {
            return Err(TIP20Error::policy_forbids().into());
        }

        let checkpoint = self.storage.checkpoint();
        let mut token = TIP20Token::from_address(token)?;
        let amount = U256::from(amount);
        match memo {
            None => token.mint(ZONE_INBOX_ADDRESS, ITIP20::mintCall { to, amount })?,
            Some(memo) => token.mint_with_memo(
                ZONE_INBOX_ADDRESS,
                ITIP20::mintWithMemoCall { to, amount, memo },
            )?,
        }
        checkpoint.commit();
        Ok(())
    }

    fn claim_refund(&mut self, caller: Address, token: Address) -> ZoneResult<u128> {
        let amount = self.withdrawal_bounce_backs[token][caller].read()?;
        if self.storage.spec().is_t13() && amount == 0 {
            return Err(ZoneInboxError::no_refund().into());
        }
        // +T17: A cancelled token can't be minted, so the refund goes to its owner on Tempo.
        if self.storage.spec().is_t17() && ZoneIssuerActions::new().is_asset_cancelled(token)? {
            ZoneOutbox::new().enqueue_deposit_bounce_back(
                ZONE_INBOX_ADDRESS,
                IZoneOutbox::enqueueDepositBounceBackCall {
                    token,
                    amount,
                    tempoRefundRecipient: caller,
                },
            )?;
        } else if self.storage.spec().is_t15() {
            // +T15: Revert with mint's own error, such as `ContractPaused` for a token paused on L1.
            self.mint(token, caller, amount, None)?;
        } else if !self.try_mint(token, caller, amount)? {
            return Err(TempoPrecompileError::from(TIP20Error::policy_forbids()).into());
        }

        self.withdrawal_bounce_backs[token][caller].delete()?;
        self.emit_event(ZoneInboxEvent::refund_claimed(caller, token, amount))?;
        Ok(amount)
    }

    fn view_refund<P: L1StorageReader>(
        &self,
        l1: &L1State<P>,
        msg_sender: Address,
        token: Address,
        owner: Address,
    ) -> ZoneResult<u128> {
        let authorized = if msg_sender == owner {
            true
        } else if self.storage.spec().is_t15() {
            msg_sender.is_zero() || ZoneIdentity::new().can_read(msg_sender, owner)?
        } else {
            l1.has_portal_role(
                msg_sender,
                tempo_contracts::zones::ZonePortal::Role::Sequencer,
            )?
        };
        if !authorized {
            return Err(ZonePrecompileError::Inbox(ZoneInboxError::Unauthorized(
                IZoneInbox::Unauthorized {},
            )));
        }
        Ok(self.withdrawal_bounce_backs[token][owner].read()?)
    }

    /// Returns the hash-chain head after the last processed L1 deposit.
    pub fn processed_deposit_queue_hash(&self) -> tempo_precompiles::Result<B256> {
        self.processed_deposit_queue_hash.read()
    }

    /// Returns the number of L1 deposits consumed by the Zone.
    pub fn processed_deposit_number(&self) -> tempo_precompiles::Result<u64> {
        self.processed_deposit_number.read()
    }
}

/// A virtual deposit whose address resolved to a registered recipient.
/// A failed virtual deposit, with the recipient and decrypted identifiers when lookup reached them.
#[derive(Debug, Default)]
pub struct VirtualDepositFailure {
    /// The registered recipient, or zero before a successful lookup.
    to: Address,
    master_id: FixedBytes<4>,
    user_tag: FixedBytes<2>,
}

/// A virtual deposit's registered recipient and decrypted identifiers.
#[derive(Debug)]
pub struct ResolvedVirtualDeposit {
    /// The recipient to credit.
    pub recipient: Address,
    version: u8,
    master_id: FixedBytes<4>,
    user_tag: FixedBytes<2>,
}

/// A queue entry whose nested ABI payload has been validated before execution begins.
enum DecodedQueuedDeposit {
    WithdrawalBounceBack(WithdrawalBounceBackDeposit),
    Deposit(Deposit),
    /// `rejected` is the sequencer's verdict: a rejected virtual deposit is refunded without being
    /// resolved. The flag is read only for virtual deposits; encrypted deposits are rejected by
    /// withholding decryption data, and bounce-backs cannot be rejected.
    ZoneVirtual {
        deposit: VirtualDeposit,
        rejected: bool,
    },
    /// TIP-1196 deposit, opened by the sequencer. The queue entry's `rejected` flag is ignored:
    /// an unopened opening already bounces it.
    Symmetric(SymmetricDeposit),
    /// TIP-1126 payout to the holders of an asset. The sequencer can't reject it.
    Distribution(Distribution),
    /// TIP-1126 withdrawal by an asset's issuer. The sequencer can't reject it.
    ForcedWithdrawal(ForcedWithdrawal),
}

impl DecodedQueuedDeposit {
    /// Whether processing this entry checks ZoneIdentity, so its batch must read the enforcement
    /// flag from Tempo. No wildcard: a new variant must decide.
    fn checks_identity(&self) -> bool {
        match self {
            Self::Deposit(_) | Self::Symmetric(_) => true,
            // A rejected virtual deposit is refunded without being resolved.
            Self::ZoneVirtual { rejected, .. } => !rejected,
            // An issuer's rights over its token don't depend on the zone's organisations.
            Self::WithdrawalBounceBack(_) | Self::Distribution(_) | Self::ForcedWithdrawal(_) => {
                false
            }
        }
    }

    fn hash_with_tail(&self, tail: B256) -> tempo_precompiles::Result<B256> {
        let encoded = match self {
            Self::WithdrawalBounceBack(deposit) => {
                (DepositType::WithdrawalBounceBack, deposit.clone(), tail).abi_encode_params()
            }
            Self::Deposit(deposit) => {
                (DepositType::Deposit, deposit.clone(), tail).abi_encode_params()
            }
            Self::ZoneVirtual { deposit, .. } => {
                (DepositType::ZoneVirtual, deposit.clone(), tail).abi_encode_params()
            }
            Self::Symmetric(deposit) => {
                (DepositType::SymmetricDeposit, deposit.clone(), tail).abi_encode_params()
            }
            Self::Distribution(distribution) => {
                (DepositType::Distribution, distribution.clone(), tail).abi_encode_params()
            }
            Self::ForcedWithdrawal(withdrawal) => {
                (DepositType::ForcedWithdrawal, withdrawal.clone(), tail).abi_encode_params()
            }
        };
        StorageCtx::default().keccak256(&encoded)
    }
}

/// Runs with Solidity `try/catch` semantics: an ordinary revert gives `None`, while fatal and
/// out-of-gas failures abort the outer Inbox call.
fn catch_revert<T>(result: tempo_precompiles::Result<T>) -> ZoneResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.is_system_error() => Err(err.into()),
        Err(_) => Ok(None),
    }
}

/// Decodes queued deposits. Zone virtual and symmetric deposits only exist from T15, and issuer
/// actions from T17.
fn decode_deposits(
    deposits: Vec<QueuedDeposit>,
    spec: TempoHardfork,
) -> ZoneResult<Vec<DecodedQueuedDeposit>> {
    // Nested deposits must match their canonical L1 event encoding on every hardfork.
    let config = AbiDecoderConfig::new().strict(true);

    deposits
        .into_iter()
        .map(|queued| {
            let rejected = queued.rejected;
            match queued.depositType {
                DepositType::WithdrawalBounceBack => {
                    WithdrawalBounceBackDeposit::abi_decode_with_config(&queued.depositData, config)
                        .map(DecodedQueuedDeposit::WithdrawalBounceBack)
                }
                DepositType::Deposit => {
                    Deposit::abi_decode_with_config(&queued.depositData, config)
                        .map(DecodedQueuedDeposit::Deposit)
                }
                DepositType::ZoneVirtual if spec.is_t15() => {
                    VirtualDeposit::abi_decode_with_config(&queued.depositData, config)
                        .map(|deposit| DecodedQueuedDeposit::ZoneVirtual { deposit, rejected })
                }
                DepositType::SymmetricDeposit if spec.is_t15() => {
                    SymmetricDeposit::abi_decode_with_config(&queued.depositData, config)
                        .map(DecodedQueuedDeposit::Symmetric)
                }
                DepositType::Distribution if spec.is_t17() => {
                    Distribution::abi_decode_with_config(&queued.depositData, config)
                        .map(DecodedQueuedDeposit::Distribution)
                }
                DepositType::ForcedWithdrawal if spec.is_t17() => {
                    ForcedWithdrawal::abi_decode_with_config(&queued.depositData, config)
                        .map(DecodedQueuedDeposit::ForcedWithdrawal)
                }
                _ => return Err(ZonePrecompileError::MalformedCalldata),
            }
            .map_err(|_| ZonePrecompileError::MalformedCalldata)
        })
        .collect()
}

fn recover_encrypted_payload(
    portal: Address,
    deposit: &Deposit,
    decryption: &DecryptionData,
    (key_x, key_y_parity): (B256, u8),
) -> ZoneResult<Option<(Address, B256)>> {
    chaum_pedersen::charge_gas()?;
    if !chaum_pedersen::verify(
        &deposit.encrypted.ephemeralPubkeyX.0,
        deposit.encrypted.ephemeralPubkeyYParity,
        &decryption.sharedSecret.0,
        decryption.sharedSecretYParity,
        &key_x.0,
        key_y_parity,
        &decryption.cpProof,
    ) {
        return Ok(None);
    }

    let info = hkdf_info(
        &portal,
        &deposit.keyIndex,
        &deposit.encrypted.ephemeralPubkeyX,
        &deposit.sender,
    );
    let key = hkdf_sha256(&decryption.sharedSecret.0, b"ecies-aes-key", &info);
    aes_gcm::charge_gas(deposit.encrypted.ciphertext.len(), 0)?;
    let (plaintext, valid) = aes_gcm::decrypt(
        &key,
        &deposit.encrypted.nonce.0,
        &deposit.encrypted.ciphertext,
        &[],
        &deposit.encrypted.tag.0,
    );
    if !valid || plaintext.len() != ENCRYPTED_PAYLOAD_PLAINTEXT_SIZE {
        return Ok(None);
    }

    Ok(Some((
        Address::from_slice(&plaintext[..20]),
        B256::from_slice(&plaintext[20..52]),
    )))
}

fn read_encryption_key<P: L1StorageReader>(
    l1: &L1State<P>,
    key_index: U256,
) -> ZoneResult<(B256, u8)> {
    let index = usize::try_from(key_index).map_err(|_| TempoPrecompileError::under_overflow())?;
    let x = l1.read_portal(|portal| &portal.encryption_keys[index].x)?;
    if x.is_zero() {
        return Err(ZoneInboxError::invalid_shared_secret_proof().into());
    }
    let y_parity = l1.read_portal(|portal| &portal.encryption_keys[index].y_parity)?;
    Ok((x, y_parity))
}

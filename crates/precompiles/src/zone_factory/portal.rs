//! Solidity-compatible storage layout for ZonePortal accounts created by the native factory.
//!
//! This type is only a storage handle. It is not registered as a precompile because the current
//! REVM precompile interface cannot make the external calls required by ZonePortal. Calls to a
//! portal continue to execute the ERC-1167 proxy and the canonical Solidity implementation.

use crate::{
    error::Result,
    storage::{Handler, Mapping, Slot},
};
use alloy::primitives::{Address, B256, Bytes, FixedBytes, U256, hex};
use tempo_contracts::precompiles::{
    IZoneFactory, ZONE_MESSENGER_ADDRESS, ZONE_VERIFIER_ADDRESS, ZoneFactoryError,
    ZonePortalCapability, ZonePortalRole,
};
use tempo_precompiles_macros::{Storable, contract};

/// Exact ERC-1167 deployed proxy runtime installed at every ZonePortal address.
pub const ZONE_PORTAL_PROXY_RUNTIME: [u8; 45] = hex!(
    "363d3d373d3d3d363d735ad10000000000000000000000000000000000005af43d82803e903d91602b57fd5bf3"
);

/// Packed `TokenConfig` stored in the portal token registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Storable)]
pub struct PortalTokenConfig {
    pub enabled: bool,
    pub deposits_active: bool,
}

/// Historical encryption-key entry stored by ZonePortal.
#[derive(Debug, Clone, Copy, Storable)]
pub struct PortalEncryptionKeyEntry {
    x: B256,
    y_parity: u8,
    activation_block: u64,
}

/// Deposit-queue checkpoint stored by ZonePortal every `DEPOSITS_PER_BUCKET` entries.
#[derive(Debug, Clone, Copy, Storable)]
pub struct PortalDepositBucket {
    /// Queue hash through the checkpoint entry.
    pub hash: B256,
}

/// Withdrawal queue stored by ZonePortal.
#[derive(Debug, Clone, Storable)]
pub struct PortalWithdrawalQueue {
    head: U256,
    tail: U256,
    #[expect(dead_code)]
    slots: Mapping<U256, B256>,
}

/// TIP-1150 `WithdrawalLimit` stored per token by ZonePortal, two slots.
#[derive(Debug, Clone, Copy, Storable)]
pub struct PortalWithdrawalLimit {
    max_amount: u128,
    period: u64,
    available: u128,
    updated_at: u64,
}

/// TIP-1150 queued withdrawal record, four slots per entry.
#[derive(Debug, Clone, Copy, Storable)]
pub struct PortalQueuedWithdrawal {
    to: Address,
    fallback_nonce: u64,
    partly_paid: bool,
    sender_tag: B256,
    remaining: u128,
    memo: B256,
}

/// TIP-1150 token queue stored per token by ZonePortal.
#[derive(Debug, Clone, Storable)]
pub struct PortalQueuedWithdrawals {
    head: u64,
    tail: u64,
    #[expect(dead_code)]
    entries: Mapping<U256, PortalQueuedWithdrawal>,
}

/// Canonical Solidity storage layout of the ZonePortal runtime installed at T10.
///
/// The generated handlers let the native factory initialize a portal without duplicating raw
/// slot numbers. This contract type is deliberately absent from the EVM precompile map.
#[contract]
pub struct ZonePortalStorage {
    admin: Address,
    zone_gas_rate: u128,
    withdrawal_batch_index: u64,
    block_hash: B256,
    current_deposit_queue_hash: B256,
    deposit_count: u64,
    last_processed_deposit_number: u64,
    last_synced_tempo_block_number: u64,
    bounceback_gas: u64,
    encryption_keys: Vec<PortalEncryptionKeyEntry>,
    token_configs: Mapping<Address, PortalTokenConfig>,
    enabled_tokens: Vec<Address>,
    refunds: Mapping<Address, Mapping<Address, u128>>,
    withdrawal_queue: PortalWithdrawalQueue,
    rpc_url: String,
    pending_admin: Address,
    withdrawal_reentrancy_status: U256,
    zone_id: u32,
    messenger: Address,
    /// TIP-1210 write-once bit, packed into slot 15 after `messenger`: every batch the portal
    /// accepted is reproduced from the Zone's canonical genesis.
    genesis_verified: bool,
    verifier: Address,
    initialized: bool,
    sequencer_set_version: u64,
    sequencer_threshold: u8,
    zone_height: U256,
    sequencers: Vec<Address>,
    /// Reserved slot 19, available for future use.
    _reserved_slot_19: U256,
    role: Mapping<Address, u8>,
    is_access_enforced: bool,
    is_gateway_enforced: bool,
    /// Reserved remainder of the enforcement modes slot.
    _reserved: FixedBytes<30>,
    /// Maximum Tempo gas rate, stored in slot 22.
    max_tempo_gas_rate: u128,
    /// Active block-producing leader, stored in slot 23.
    leader: Address,
    /// Monotonic leadership transition epoch, packed after `leader` in slot 23.
    leader_epoch: u64,
    /// Tempo block at which the current leader became active, stored in slot 24.
    leader_activation_tempo_block: u64,
    /// Per-block deposit and token-enablement counters occupying slots 24 and 25.
    deposit_count_block: u64,
    deposits_in_current_block: u64,
    token_enable_count_block: u64,
    tokens_enabled_in_current_block: u64,
    /// End of the bounded portal pause, packed in slot 25 after the token enablement counter.
    pause_expiry: u64,
    /// Append-only commitment to the enabled token sequence and metadata, stored in slot 26.
    token_enablement_hash: B256,
    /// Capability-keyed abdication timestamps, stored as a Solidity mapping in slot 27.
    abdication_effective_at: Mapping<u8, u64>,
    /// Enabled-token prefix confirmed by accepted Zone proofs, stored in slot 28.
    last_processed_enabled_token_count: u64,
    /// Whether the token cursor has been initialized, packed into slot 28.
    token_enablement_cursor_initialized: bool,
    /// ZoneIdentity registrar, packed into slot 28 after the token cursor flag.
    identity_registrar: Address,
    /// Whether the zone enforces ZoneIdentity org edges, packed into slot 28. Zone-internal TIP-20
    /// transfers are admitted only while it is set.
    identity_enforced: bool,
    /// Deposit-queue checkpoints, stored in slot 29. Empty before bootstrap.
    deposit_buckets: Vec<PortalDepositBucket>,
    /// `deposit_count` when checkpoints bootstrapped, stored in slot 30.
    deposit_bucket_base: u64,
    /// First checkpoint index not yet pruned, packed into slot 30.
    next_deposit_bucket_to_prune: u64,
    /// TIP-1150 per-token withdrawal limits, stored as a Solidity mapping in slot 31.
    withdrawal_limits: Mapping<Address, PortalWithdrawalLimit>,
    /// TIP-1150 per-token withdrawal queues, stored as a Solidity mapping in slot 32.
    queued_withdrawals: Mapping<Address, PortalQueuedWithdrawals>,
}

impl ZonePortalStorage {
    pub fn new(address: Address) -> Self {
        Self::__new(address)
    }

    /// Returns the storage handler for the current pause expiry timestamp.
    pub fn pause_expiry(&self) -> &Slot<u64> {
        &self.pause_expiry
    }

    /// Returns the storage handler for a capability's abdication timestamp.
    pub fn abdication_effective_at(&self, capability: ZonePortalCapability) -> &Slot<u64> {
        &self.abdication_effective_at[u8::from(capability)]
    }

    pub(super) fn initialize(
        &mut self,
        zone_id: u32,
        params: &IZoneFactory::CreateZoneParams,
        token_enablement_hash: B256,
    ) -> Result<()> {
        if self.initialized.read()? {
            return Err(ZoneFactoryError::already_initialized().into());
        }

        self.storage
            .set_code(self.address, Bytes::from_static(&ZONE_PORTAL_PROXY_RUNTIME))?;

        self.admin.write(params.admin)?;
        self.token_configs[params.initialToken].write(PortalTokenConfig {
            enabled: true,
            deposits_active: true,
        })?;
        self.enabled_tokens.write(vec![params.initialToken])?;
        self.rpc_url.write(params.rpcUrl.clone())?;
        self.zone_id.write(zone_id)?;
        self.messenger.write(ZONE_MESSENGER_ADDRESS)?;
        // From T16 the SPF only attests a first batch on the canonical genesis.
        if self.storage.spec().is_t16() {
            self.genesis_verified.write(true)?;
        }
        self.verifier.write(ZONE_VERIFIER_ADDRESS)?;
        self.initialized.write(true)?;
        self.sequencer_threshold.write(params.threshold)?;
        self.sequencers.write(params.sequencers.clone())?;
        for sequencer in &params.sequencers {
            self.role[*sequencer].write(u8::from(ZonePortalRole::Sequencer))?;
        }
        self.is_access_enforced.write(params.accessMode)?;
        self.is_gateway_enforced.write(params.gatewayMode)?;
        let leader = *params
            .sequencers
            .first()
            .ok_or_else(ZoneFactoryError::invalid_sequencer_set)?;
        self.leader.write(leader)?;
        self.leader_epoch.write(1)?;
        let creation_block = self.storage.block_number();
        self.leader_activation_tempo_block.write(creation_block)?;
        self.token_enable_count_block.write(creation_block)?;
        self.tokens_enabled_in_current_block.write(1)?;
        self.token_enablement_hash.write(token_enablement_hash)?;
        if self.storage.spec().is_t13() {
            self.token_enablement_cursor_initialized.write(true)?;
        }
        for gateway in &params.zoneGateways {
            self.role[*gateway].write(u8::from(ZonePortalRole::CallbackGateway))?;
        }
        for account in &params.allowedAccounts {
            self.role[*account].write(u8::from(ZonePortalRole::Account))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::storage_conformance::{
        RustStorageSlot, SolidityStorageLayout, compare_slots,
    };

    /// TIP-1210 proves these slots from Tempo state, so they must stay put in the native handlers
    /// and in the Solidity runtime's checked-in layout.
    #[test]
    fn genesis_proof_slots_match_solidity_layout() {
        assert_eq!(
            (slots::INITIALIZED, slots::INITIALIZED_OFFSET),
            (U256::from(16), 20)
        );
        assert_eq!(slots::ENABLED_TOKENS, U256::from(7));
        assert_eq!(
            (slots::GENESIS_VERIFIED, slots::GENESIS_VERIFIED_OFFSET),
            (U256::from(15), 24)
        );

        let solidity: SolidityStorageLayout = serde_json::from_str(include_str!(
            "../../../zones/contracts/storage-layouts/ZonePortal.json"
        ))
        .unwrap();
        assert_eq!(
            compare_slots(
                &solidity,
                &[
                    RustStorageSlot::new("_initialized", slots::INITIALIZED)
                        .with_offset(slots::INITIALIZED_OFFSET),
                    RustStorageSlot::new("_enabledTokens", slots::ENABLED_TOKENS),
                    RustStorageSlot::new("genesisVerified", slots::GENESIS_VERIFIED)
                        .with_offset(slots::GENESIS_VERIFIED_OFFSET),
                ],
            ),
            Ok(())
        );
    }
}
